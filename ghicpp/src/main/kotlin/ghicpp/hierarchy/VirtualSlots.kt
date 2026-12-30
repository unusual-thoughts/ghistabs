@file:UseSerializers(AddressSerializer::class)

package ghicpp.hierarchy

import ghicpp.*
import ghicpp.abi.*
import ghicpp.abi.gcc2.Gcc2Abi
import ghicpp.abi.gcc2.Gcc2Plain
import ghicpp.abi.generic.PlainVtables
import ghicpp.abi.itanium.Itanium
import ghicpp.abi.msvc.Msvc
import ghicpp.abi.msvc.MsvcStructor
import ghicpp.hierarchy.ClassHierarchy.ClassView
import ghicpp.hierarchy.ClassHierarchy.Origin
import ghicpp.hierarchy.VirtualSlots.Companion.declarerIn
import ghidra.program.model.address.Address
import ghidra.program.model.data.*
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.Namespace
import ghidra.program.model.symbol.SourceType
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink
import ghidrakt.diagnose.DummySink
import kotlinx.serialization.Serializable
import kotlinx.serialization.UseSerializers

/** A slot of a class's vftable:
 *  - [table] where the table is,
 *  - [label] its label
 *  - [index] the slot's place among its function pointers.
 */
@Serializable
data class VirtualSlot(val table: Address, val label: String, val index: Int) : Comparable<VirtualSlot> {
    /** like label but null for the primary one */
    val name get() = label.takeUnless { it == ClassNaming.VFTABLE }

    override fun compareTo(other: VirtualSlot) =
        compareValuesBy(this, other, { it.name != null }, { it.name }, { it.table }, { it.index })

    override fun toString() = "slot $index" + name?.let { " of $it" }.orEmpty()
}

private fun SlotTable.slotAt(i: Int) = VirtualSlot(address, label, i)
private val SlotTable.slots get() = pfns.indices.map { slotAt(it) }

/**
 * The program's classes' vftables, construction ones aside ([slotTables]), and which base's table each
 * one's slots begin with: the table of the base it is for, by its label (`vftable_for_B`), else its
 * primary base's, the first base no other of its tables is for. A slot overrides the slot at its index in
 * that table, while that table has one.
 *
 * Where a slot is, and what it holds, is read off memory by the ABI's geometry, laid or not; its name and
 * type are its field's ([field]), in whatever struct is laid over it, edited or not. A rename logs each function and
 * field it renames to [sink], as `function-renamed` or `vftable-slot-named`, and warns of each that kept its name.
 */
// One public query or edit per slot question the class tree and the decompiler ask.
@Suppress("TooManyFunctions")
class VirtualSlots(
    private val program: Program,
    private val hierarchy: ClassHierarchy,
    private val sink: DiagnosticSink = DummySink,
) {
    /** Each class's vftables, by its id. */
    private val tables: Map<Long, List<SlotTable>> =
        hierarchy.classes.associate { c -> c.id to program.resolve(c)?.slotTables().orEmpty() }

    /** Every vftable of [this]. */
    private val ClassView.vftables get() = tables[id].orEmpty()

    /** Every slot of [this]'s tables. */
    val ClassView.slots: List<VirtualSlot> get() = vftables.flatMap { t -> t.slots }

    private val owner: Map<Address, ClassView> =
        hierarchy.classes.flatMap { c -> c.vftables.map { it.address to c } }.toMap()

    private val byAddress: Map<Address, SlotTable> = tables.values.flatten().associateBy { it.address }

    private val primaries by lazy { tables.values.flatten().filter { it.base == null } }

    /** The unnamed pure virtual stubs the classes' primary tables hold ([unnamedPureStubs]). */
    private val unnamedStubs by lazy { primaries.map { t -> t.slots.map { it.held() } }.unnamedPureStubs() }

    /** The functions the classes' primary tables hold in different slots, which the linker folded. */
    private val acrossSlots by lazy { primaries.map { t -> t.slots.map { it.target() } }.foldedAcrossSlots() }

    private val allSlots by lazy { hierarchy.classes.flatMap { it.slots } }

    /** The slots that hold [this], or a thunk to it. */
    val Function.slots: List<VirtualSlot> get() = allSlots.filter { it.target()?.entryPoint == entryPoint }

    /** Where [this]'s pointer is, in its table. */
    val VirtualSlot.pfn: Address? get() = byAddress[table]?.pfns?.getOrNull(index)

    val pointerAt = MemoNull { addr: Address -> runCatching { program.pointerAt(addr) }.getOrNull() }
    val functionAt = MemoNull { addr: Address -> program.functionManager.getFunctionAt(addr)?.orThunked }

    /** What [this] points at, off memory. */
    private fun VirtualSlot.pointee(): Address? = pfn?.let(pointerAt)

    /** The function [this] holds, past a thunk; none for an empty or pure virtual slot, or an import. */
    fun VirtualSlot.target(): Function? = held()?.takeUnless { it in unnamedStubs }

    /** The function [this] holds, past a thunk; none for an empty slot, an import or a named pure virtual stub. */
    private fun VirtualSlot.held(): Function? = pointee()?.let { at ->
        functionAt(at)?.takeUnless { it.isExternal || PlainVtables.isPureVirtualStub(it.name) }
    }

    fun ClassView.enrich() = copy(
        members = members.map { m ->
            m.slot?.let { m.copy(introducedBy = it.introducedBy(), entry = it.pfn) } ?: m
        },
        inherited = inheritedSlots(),
    )

    /**
     * [this] with what its vftables say of its virtual functions: the class that first declares each one's
     * slot and where its pointer is ([ClassHierarchy.Member.introducedBy], [ClassHierarchy.Member.entry]),
     * and the base functions its tables hold that it doesn't override ([ClassView.inherited]).
     */
    fun ClassView.withSlots() = copy(
        members = members.map { m ->
            m.slot?.let { m.copy(introducedBy = it.introducedBy(), entry = it.pfn) } ?: m
        },
        inherited = inheritedSlots(),
        unfilled = slots.sorted().mapNotNull { slot ->
            val field = slot.field()?.second?.takeIf { slot.target() == null } ?: return@mapNotNull null
            ClassHierarchy.UnfilledSlot(
                field.fieldName ?: field.defaultFieldName,
                slot,
                slotNote(field.comment),
                slot.introducedBy(),
                slot.pfn,
            )
        },
    )

    /**
     * The slots of [this]'s tables that hold a function of another class's, a base's it doesn't override,
     * in slot order, each function once: none empty or pure virtual ([target]).
     */
    fun ClassView.inheritedSlots(): List<ClassHierarchy.InheritedSlot> {
        val seen = HashSet<Address>()
        return slots.sorted().mapNotNull { slot ->
            slot.target()?.takeIf { it.parentNamespace.path != path && seen.add(it.entryPoint) }?.run {
                val owner = parentNamespace.takeUnless { it.isGlobal }?.path.orEmpty()
                ClassHierarchy.InheritedSlot(
                    owner,
                    name,
                    entryPoint,
                    slot,
                    getPrototypeString(false, false),
                    folded = owner.isEmpty() && (this in acrossSlots || isTrivialStub()),
                    introducedBy = slot.introducedBy(),
                    entry = slot.pfn,
                )
            }
        }
    }

    /** The class that first declares [this]: a base, or the slot's own class for a slot it adds. */
    fun VirtualSlot.introducedBy(): List<String>? = owner[root().table]?.path

    /** The slot [this] overrides, up to the base that first declares it. */
    internal fun VirtualSlot.root(): VirtualSlot = overridden().lastOrNull() ?: this

    /** The slots [this] overrides, the nearest base's first, up to the base that first declares it. */
    private fun VirtualSlot.overridden(): Sequence<VirtualSlot> = sequence {
        var s = this@overridden
        val seen = mutableSetOf(s.table)
        while (true) {
            val up = byAddress[s.table]?.extended()?.takeIf { seen.add(it.address) } ?: break
            if (s.index >= up.pfns.size) break
            val next = up.slotAt(s.index)
            // A table's null terminator (gcc 2.x's) is read as one more slot: none to override. An Itanium
            // abstract class's destructor slots hold null too, and are overridden.
            if (s.index == up.pfns.lastIndex && next.pointee()?.offset == 0L &&
                CxxAbi.ofVftable(program, up.address).endsInNullEntry
            ) {
                break
            }
            s = next
            yield(s)
        }
    }

    /** Every slot of the virtual function [this]'s: the slots overriding what its own do, and theirs. */
    fun Function.implementingSlots(): List<VirtualSlot> = sameAs(slots)

    /** Every slot overriding the slot one of [slots] overrides, [slots] among them. */
    private fun sameAs(slots: List<VirtualSlot>): List<VirtualSlot> {
        val roots = slots.map { it.root() }.toSet()
        return allSlots.filter { it.root() in roots }
    }

    /**
     * Renames [this]'s virtual slot to [newName]: every function its slots hold, [this] with them, and the
     * slot's field in every table, with the definition the field points at, which shares its name. A name
     * starting with `~` names a destructor slot instead ([renameDestructor]); any other is refused on one. Returns how
     * many functions and fields it renamed.
     */
    fun Function.rename(newName: String): Int {
        val slots = implementingSlots()
        if (newName.startsWith("~")) return renameDestructor(slots)
        require(slots.none { it.isDestructor() }) {
            "$name fills a destructor slot: name it ~ to name every class's destructor after its class"
        }
        val functions = (slots.mapNotNull { it.target() } + this).distinct().count { it.takeName(newName) }
        return functions + namingSlots { slots.count { nameSlot(it, newName) } }
    }

    /** Renames [this] to [name] unless it already has that name. Returns whether it renamed it. */
    private fun Function.takeName(name: String): Boolean {
        val old = qualifiedName
        return this.name != name && runCatching { setName(name, SourceType.USER_DEFINED) }
            .onSuccess { sink.debug("function-renamed", "$old -> $name", entryPoint) }
            .onFailure { sink.warn("function-not-renamed", "$old: ${it.message}", entryPoint) }.isSuccess
    }

    /**
     * Renames the virtual slot [this] is one of to [newName], as [Function.rename] does from a function holding it.
     * A slot no table fills with a function, such as a pure virtual no class overrides, has only its fields renamed.
     */
    fun VirtualSlot.rename(newName: String): Int {
        val root = root()
        val slots = allSlots.filter { it.root() == root }
        slots.firstNotNullOfOrNull { it.target() }?.let { return it.rename(newName) }
        return namingSlots { slots.count { nameSlot(it, newName) } }
    }

    /**
     * The slots whose field is [struct]'s at [offset], in every table laid with [struct]: the slot a call the
     * decompiler shows through `vptr->field` goes through.
     */
    fun slotsAt(struct: Structure, offset: Int): List<VirtualSlot> {
        val dtm = program.dataTypeManager
        val id = dtm.getID(struct)
        val ordinal = struct.getComponentContaining(offset)?.ordinal ?: return emptyList()
        return allSlots.filter { slot ->
            slot.field()?.let { (laid, f) -> f.ordinal == ordinal && dtm.getID(laid) == id } == true
        }
    }

    /**
     * The functions the slot whose field is [struct]'s at [offset] ([slotsAt]) holds, each once, in the tables laid
     * with [struct]; where those hold none, empty or pure virtual, the overrides of it the tables deriving from
     * them hold.
     */
    fun targetsAt(struct: Structure, offset: Int): List<Function> {
        val at = slotsAt(struct, offset)
        return at.mapNotNull {
            it.target()
        }.ifEmpty { sameAs(at).mapNotNull { it.target() } }.distinctBy { it.entryPoint }
    }

    /**
     * Renames the slot whose field is [struct]'s at [offset] ([slotsAt]) to [newName], and the same slot in
     * every table, overriding it or overridden by it: as [rename] does, off a function one of them holds, else,
     * each being empty or pure virtual, its fields alone. Returns how many it renamed, and throws where no laid
     * table types a slot with that field.
     */
    fun renameField(struct: Structure, offset: Int, newName: String): Int {
        val at = slotsAt(struct, offset)
        require(at.isNotEmpty()) { "No vftable of a known class is laid with ${struct.name} there" }
        // The clicked table's own function first: a slot it fills is the one meant, whatever else shares it.
        (at + sameAs(at)).firstNotNullOfOrNull { it.target() }?.let { return it.rename(newName) }
        return at.first().rename(newName)
    }

    /**
     * Names each of [slots] after the function it holds, when that function has a name of its own. Returns how many
     * fields it renamed.
     */
    fun applyNames(slots: Collection<VirtualSlot>): Int = namingSlots {
        slots.count { s ->
            val name = s.target()?.takeUnless { it.symbol.source == SourceType.DEFAULT }?.name
            name != null && nameSlot(s, name)
        }
    }

    /**
     * Names [slot]'s field [name], or `name_1`… if the table has a field so named. Its definition is to take the
     * same name, once the [namingSlots] block that [this] queues it in is done.
     */
    private fun PendingRenames.nameSlot(slot: VirtualSlot, name: String): Boolean {
        val (struct, field) = slot.field() ?: return false
        if (field.fieldName == name) return false
        val unique = struct.freeFieldName(name, field)
        val old = "${struct.name}.${field.fieldName ?: field.defaultFieldName}"
        return field.fieldName != unique && runCatching {
            field.fieldName = unique
            field.definition?.let { rename(it, unique) }
        }.onSuccess { sink.debug("vftable-slot-named", "$old -> $unique", slot.pfn) }
            .onFailure { sink.warn("vftable-slot-not-named", "$old: ${it.message}", slot.pfn) }.isSuccess
    }

    /** Runs [block], which names slots ([nameSlot]), then renames the definitions it queued, together. */
    private fun <T> namingSlots(block: PendingRenames.() -> T): T =
        PendingRenames.of(program.dataTypeManager, block = block)

    /**
     * Types each pure virtual slot still typed as its ABI's stub (`__cxa_pure_virtual`, `_purecall`), in a
     * primary or a secondary table, off an override of it in a class deriving from the table's: that
     * override's signature as its function now has it, named as it is, with `this` the table's class. Of
     * several overrides, the one whose function's signature has the surest source ([SourceType]), then the
     * signature most of them share, then the nearest, then the first class by name ([pickOverride]). A slot
     * typed otherwise, by the debug info or by hand, stays. Returns how many slots it changed.
     */
    fun typePureSlots(monitor: TaskMonitor = TaskMonitor.DUMMY): Int {
        val found = mutableMapOf<VirtualSlot, MutableList<Override>>()
        for (slot in allSlots.monitored(monitor, "Typing pure virtual slots")) {
            val func = slot.target() ?: continue
            slot.overridden().forEachIndexed { hops, up ->
                if (up.holdsStub()) found.getOrPut(up) { mutableListOf() } += Override(slot, func, hops + 1)
            }
        }
        return namingSlots { found.count { (slot, overrides) -> typeFrom(slot, overrides) } }
    }

    /** An override of a pure virtual slot: [slot] holds [func], [hops] tables down from it. */
    private class Override(val slot: VirtualSlot, val func: Function, val hops: Int)

    /**
     * Types the pure virtual [slot] off the best of [overrides]; whether that changed it. A slot typed so
     * before is typed again in place, as the overrides' signatures may have grown since, and their names: the
     * rename is queued.
     */
    private fun PendingRenames.typeFrom(slot: VirtualSlot, overrides: List<Override>): Boolean = with(slot) {
        val (struct, field) = field() ?: return false
        val old = definition() ?: return false
        val dtm = program.dataTypeManager
        val thisType = owner[table]?.let(program::resolve)?.let(program::classStruct)
            ?.let { PointerDataType(it, dtm) }
        val typed = overrides.map { FunctionDefinitionDataType(it.func.signature, dtm).withThis(thisType) }
        val ranks = overrides.mapIndexed { i, o ->
            OverrideRank(
                o.func.signatureSource,
                typed[i].signatureKey(),
                o.hops,
                owner[o.slot.table]?.qualifiedName.orEmpty(),
            )
        }
        val chosen = pickOverride(ranks)
        val from = overrides[chosen].func
        val before = Triple(old.getPrototypeString(true), field.fieldName, field.comment)
        val again = field.isTypedOff()
        // The stub's own folder when it was laid for this table, so the name is free to take there.
        val category = old.categoryPath.takeIf { again || it.isAncestorOrSelf(struct.categoryPath) }
            ?: struct.categoryPath
        // A destructor is named after the table's own class, as [renameDestructor] names one.
        val leaf = owner[table]?.name?.takeIf { overrides[chosen].slot.isDestructor() }
            ?.let(vtableAbi::slotDestructorName)
            ?: from.name
        val name = struct.freeFieldName(leaf, field) { isFree(category.at(it), old.takeIf { again }) }
        val def = FunctionDefinitionDataType(category, name, typed[chosen], dtm)
        val comment = slotComment(declarerIn(field.comment), TYPED_OFF + from.qualifiedName)
        // Its prototype keeps the old name until the queued rename, so the name is compared apart.
        val renamed = again && old.name != name
        if (again) {
            if (renamed) rename(old, name)
            old.replaceWith(def)
            field.fieldName = name
            field.comment = comment
        } else {
            val added = dtm.addDataType(def, DataTypeConflictHandler.DEFAULT_HANDLER)
            struct.replace(field.ordinal, PointerDataType(added, dtm), field.length, name, comment)
        }
        val now = field()?.second ?: return true
        return renamed || before != Triple(definition()?.getPrototypeString(true), now.fieldName, now.comment)
    }

    /**
     * Whether [this] holds its ABI's pure virtual stub, typed as the stub is, taking nothing
     * ([ghicpp.abi.VftableBuilder.addSlot]), or as [typePureSlots] typed it before: the debug info gives a pure
     * virtual they declare its `this`.
     */
    private fun VirtualSlot.holdsStub(): Boolean {
        val def = definition() ?: return false
        return !(def.arguments.isNotEmpty() && field()?.second?.isTypedOff() != true) &&
            pointee()?.let { program.holdsPureVirtualStub(it, PlainVtables::isPureVirtualStub) } == true
    }

    /** Whether a definition can take [path]: no type has it but [mine], and no queued rename takes it. */
    private fun PendingRenames.isFree(path: DataTypePath, mine: DataType?) =
        !isClaimed(path) && program.dataTypeManager.getDataType(path).let { it == null || it == mine }

    private fun DataTypeComponent.isTypedOff() = slotNote(comment)?.startsWith(TYPED_OFF) == true

    /**
     * [this]'s field, with the struct holding it: whatever struct is laid over its pointer, a vftable's own or
     * one edited by hand, where the field there is a function pointer. None where nothing such is laid, as over
     * a gcc 2.x table the debug info types as a plain array.
     */
    private fun VirtualSlot.field() = pfn?.let(program::slotFieldAt)

    private fun VirtualSlot.definition() = field()?.second?.definition

    /**
     * The table of a base [this]'s slots begin with. For a table for a base `B`, the nearest ancestor's
     * table for `B` where one has it, as an abstract class's does for a base whose pure virtuals it leaves
     * pure, else `B`'s own.
     */
    private fun SlotTable.extended(): SlotTable? {
        val cls = owner[address] ?: return null
        ClassNaming.plainSubobjectOffset(ClassNaming.vftableForLabel(base.orEmpty()))?.let { offset ->
            return cls.baseAt(offset)?.primary()
        }
        if (base != null) {
            val ancestors = hierarchy.ancestorsOf(cls).toList()
            // A table names its base without template arguments while that tells the class's tables apart.
            val named = ancestors.firstOrNull { it.name == base }
                ?: ancestors.singleOrNull { canonTemplateName(it.name).substringBefore('<') == base }
            return ancestors.firstNotNullOfOrNull { a -> a.vftables.firstOrNull { it.base == base } }
                ?: named?.primary()
        }
        val others = cls.vftables.mapNotNull { it.base }.toSet()
        return cls.bases.mapNotNull(hierarchy::get).firstOrNull { it.name !in others && it.primary() != null }
            ?.primary()
    }

    /**
     * The base of [this] at [offset] in it that has a table, down its non-virtual bases, the nearer first: what a
     * no-RTTI table for `base_at_<offset>` is for.
     */
    private fun ClassView.baseAt(offset: Long): ClassView? {
        var level = listOf(this to 0L)
        val seen = mutableSetOf(id)
        while (level.isNotEmpty()) {
            level = level.flatMap { (c, at) ->
                c.bases.mapNotNull { b -> b.offset?.let { o -> hierarchy[b]?.takeIf { seen.add(it.id) }?.to(at + o) } }
            }
            level.firstOrNull { (c, at) -> at == offset && c.primary() != null }?.let { return it.first }
        }
        return null
    }

    /** [this]'s primary table: its own, else the one for its first base. */
    private fun ClassView.primary(): SlotTable? {
        val ts = tables[id].orEmpty()
        return ts.firstOrNull { it.base == null }
            ?: bases.firstNotNullOfOrNull { b -> ts.firstOrNull { it.base == b.name } }
    }

    /**
     * Names the destructor slot [this] fills, with [slots], those of every class's override of it: each
     * function after its own class, as its ABI spells the function a vftable holds, and each table's field
     * the same. Itanium's destructor takes two slots, complete then deleting, so the other one of the pair
     * is named with it: off [this]'s variant where its mangled name says, else the pair is taken to start
     * at an even slot, destructors being declared first. MSVC's slot holds the scalar deleting destructor,
     * gcc 2.x's the destructor itself. Returns how many functions and fields it renamed.
     */
    internal fun Function.renameDestructor(slots: List<VirtualSlot>): Int {
        val abi = destructorAbi()
        val all = if (abi.destructorSlots > 1) slots + pairedWith() else slots
        return namingSlots {
            all.distinct().sumOf { slot ->
                val f = slot.target()
                val cls = (f?.parentNamespace as? GhidraClass)?.name ?: owner[slot.table]?.name ?: return@sumOf 0
                val name = abi.slotDestructorName(cls)
                listOf(f?.takeName(name) == true, nameSlot(slot, name)).count { it }
            }
        }
    }

    private val vtableAbi by lazy { destructorAbi() }

    /** Whether [this] holds a destructor, by its name or its mangled one: `~Foo`, a deleting one, a `D` variant. */
    internal fun VirtualSlot.isDestructor(): Boolean {
        val f = target() ?: return false
        return f.program.symbolTable.getSymbols(f.entryPoint).map { it.name }.any { n ->
            n.startsWith("~") || CxxAbi.structorOf(n)?.isDestructor == true ||
                MsvcStructor.ofName(n, f.parentNamespace.name)?.isDestructor == true
        }
    }

    /** The ABI the program's vtables are laid by: gcc 2.x's by their labels, MSVC's by its RTTI, else Itanium. */
    private fun destructorAbi(): CxxAbi {
        val labels = owner.keys.asSequence().flatMap { program.symbolTable.getSymbols(it).asSequence() }
        return when {
            labels.any { CxxAbi.ofVtableSymbol(it.name) is Gcc2Abi } -> Gcc2Plain
            hierarchy.classes.any { it.origin == Origin.MSVC_RTTI } -> Msvc
            else -> Itanium
        }
    }

    /**
     * The slots of the other half of [this]'s destructor pair, where the ABI has two ([CxxAbi.destructorSlots]):
     * the complete destructor, then the deleting one.
     */
    private fun Function.pairedWith(): List<VirtualSlot> {
        val own = slots.firstOrNull() ?: return emptyList()
        val variant = program.symbolTable.getSymbols(entryPoint).firstNotNullOfOrNull {
            CxxAbi.structorOf(it.name)
        }
        val deleting = variant?.isDeleting ?: (own.index % 2 == 1)
        val partner = VirtualSlot(own.table, own.label, if (deleting) own.index - 1 else own.index + 1)
        if (partner.index < 0 || owner[own.table]?.slots?.contains(partner) != true) return emptyList()
        return sameAs(listOf(partner))
    }

    /**
     * Opens the comment of each slot of these classes' vftables with the base that first declares it
     * ([introducedBy]): `declared by Shape`. The rest is what the comment said: the address it was laid pointing
     * at ([ghicpp.abi.VftableBuilder.addSlot]), how [typePureSlots] typed it, or why it is null ([nameNullSlots]).
     * A slot laid pointing at a pure or a deleted virtual's stub says so in place of the address. A slot its own
     * table's class declares names no class. A comment written otherwise, by hand or by the debug info, stays.
     * How many comments it changed.
     */
    fun commentDeclarers(monitor: TaskMonitor = TaskMonitor.DUMMY): Int =
        allSlots.monitored(monitor, "Commenting declarers").count { slot ->
            val pfn = slot.pfn ?: return@count false
            val field = program.slotFieldAt(pfn)?.second ?: return@count false
            val note = slotNote(field.comment)
            val laid = "${slot.pointee()}"
            val declarer = slot.introducedBy()?.takeIf { it != owner[slot.table]?.path }?.joinToString("::")
            val ours = note == null || note == laid || note.startsWith(TYPED_OFF) || note in OUR_NOTES
            val comment = slotComment(declarer, if (note == laid) slot.stubNote() ?: note else note)
            (ours && field.comment != comment).also { if (it) field.comment = comment }
        }

    /** What [this] says in place of the address it was laid pointing at, when that is a pure or a deleted virtual. */
    private fun VirtualSlot.stubNote(): String? {
        val at = pointee() ?: return null
        return when {
            program.holdsPureVirtualStub(at, PlainVtables::isDeletedVirtualStub) -> DELETED_VIRTUAL
            program.holdsPureVirtualStub(at, PlainVtables::isPureVirtualStub) -> PURE_VIRTUAL
            else -> null
        }
    }

    /**
     * Names each null slot still as laid, and says in its comment why it is null. Returns how many it changed.
     *
     * gcc leaves a virtual destructor's slots null in an abstract class's vtable and in a construction vtable.
     * Such a slot takes the destructor name of its table's class, as an override's slot does. gcc also nulls a
     * slot whose only definition comes from a lost primary base: a virtual base another class took as its primary.
     */
    fun nameNullSlots(monitor: TaskMonitor = TaskMonitor.DUMMY): Int = namingSlots {
        allSlots.monitored(monitor, "Naming null slots").count { slot ->
            val laid = slot.pointee()?.takeIf { it.offset == 0L }?.toString() ?: return@count false
            slot.field()?.second?.comment?.let(::slotNote)?.takeIf { it == laid || it in OUR_NOTES }
                ?: return@count false
            val cls = owner[slot.table] ?: return@count false
            val destructor = overriders[slot].orEmpty().let { o ->
                o.any { it.isDestructor() } || (o.isEmpty() && cls.isAbstract && slot.index < vtableAbi.destructorSlots)
            }
            val renamed = destructor && nameSlot(slot, vtableAbi.slotDestructorName(cls.name))
            val field = slot.field()?.second ?: return@count renamed
            val comment = slotComment(declarerIn(field.comment), if (destructor) ABSTRACT_DESTRUCTOR else LOST_PRIMARY)
            val commented = field.comment != comment
            if (commented) field.comment = comment
            renamed || commented
        }
    }

    /** Each slot's overriders: the slots holding a function that override it, however far down. */
    private val overriders by lazy {
        allSlots.filter { it.target() != null }.flatMap { s -> s.overridden().map { it to s } }
            .groupBy({ it.first }, { it.second })
    }

    companion object {
        /** How a slot's comment naming the class that first declares it ([commentDeclarers]) begins. */
        private const val DECLARED_BY = "declared by "
        private const val NOTE_SEPARATOR = "; "
        private const val TYPED_OFF = "pure virtual, typed off "
        private const val PURE_VIRTUAL = "pure virtual"
        private const val DELETED_VIRTUAL = "deleted virtual"
        private const val ABSTRACT_DESTRUCTOR = "abstract destructor"
        private const val LOST_PRIMARY = "lost primary"

        /** The notes a slot's comment takes in place of the address it was laid pointing at. */
        private val OUR_NOTES = setOf(PURE_VIRTUAL, DELETED_VIRTUAL, ABSTRACT_DESTRUCTOR, LOST_PRIMARY)

        /** The class [comment] names as first declaring its slot ([commentDeclarers]), if it names one. */
        private fun declarerIn(comment: String?) =
            comment?.takeIf { it.startsWith(DECLARED_BY) }?.removePrefix(DECLARED_BY)?.substringBefore(NOTE_SEPARATOR)

        /** What [comment] says past the class it names ([declarerIn]): the whole of it, when it names none. */
        internal fun slotNote(comment: String?) =
            if (declarerIn(comment) == null) comment else comment?.substringAfter(NOTE_SEPARATOR, "")?.ifEmpty { null }

        private fun slotComment(declarer: String?, note: String?) =
            listOfNotNull(declarer?.let { DECLARED_BY + it }, note).joinToString(NOTE_SEPARATOR).ifEmpty { null }
    }
}

/**
 * The field laid over the slot pointer at [pfn], with the struct holding it: whatever struct is laid there,
 * a vftable's own or one edited by hand, where the field there is a function pointer. None where nothing such
 * is laid, as over a gcc 2.x table the debug info types as a plain array.
 */
private fun Program.slotFieldAt(pfn: Address): Pair<Structure, DataTypeComponent>? {
    val top = listing.getDataContaining(pfn) ?: return null
    val laid = top.getPrimitiveAt(pfn.subtract(top.address).toInt())
        ?.takeIf { it.address == pfn && (it.dataType as? Pointer)?.dataType is FunctionDefinition } ?: return null
    val struct = laid.parent?.dataType as? Structure ?: return null
    return struct to struct.getComponent(laid.componentIndex)
}

/**
 * Types [this]'s pure virtual slots off their overrides ([VirtualSlots.typePureSlots]), counted to [sink], names its
 * null slots ([VirtualSlots.nameNullSlots]), then names in each slot's comment the class that first declares it
 * ([VirtualSlots.commentDeclarers]).
 */
fun Program.typeAndCommentSlots(sink: DiagnosticSink, monitor: TaskMonitor) {
    val slots = VirtualSlots(this, ClassHierarchy.of(this, monitor, members = false))
    val typed = slots.typePureSlots(monitor)
    if (typed > 0) sink.debug("vftable-pure-slot-typed", count = typed.toLong())
    slots.nameNullSlots(monitor)
    slots.commentDeclarers(monitor)
}

/** Every function [this]'s vtables hold, a thunk's target with it, by its first slot, the primary table's first. */
internal fun Namespace.slots(): Map<Address, VirtualSlot> = buildMap {
    val slots = slotTables().flatMap { t ->
        t.pfns.mapIndexedNotNull { i, pfn ->
            runCatching { symbol.program.pointerAt(pfn) }.getOrNull()?.let { it to t.slotAt(i) }
        }
    }.sortedBy { it.second }
    for ((target, slot) in slots) {
        putIfAbsent(target, slot)
        symbol.program.functionManager.getFunctionAt(target)?.thunked?.let { putIfAbsent(it.entryPoint, slot) }
    }
}

/**
 * The definitions laid vftables type [this]'s slots with: a slot pointing at it or at a thunk to it. The class
 * pass gives each function one, shared by every table holding it.
 */
internal fun Function.slotDefinitions(): Set<FunctionDefinition> = slotFields().mapNotNull { it.definition }.toSet()

/** The fields of the laid vftables pointing at [this] or at a thunk to it. */
private fun Function.slotFields(): List<DataTypeComponent> =
    (listOf(entryPoint) + getFunctionThunkAddresses(false).orEmpty()).asSequence()
        .flatMap { program.referenceManager.getReferencesTo(it).seq }
        .mapNotNull { ref ->
            val table = program.listing.getDataContaining(ref.fromAddress)?.takeIf { it.dataType is Structure }
            val slot = table?.getPrimitiveAt(ref.fromAddress.subtract(table.address).toInt())
            (slot?.parent?.baseDataType as? Structure)?.getComponent(slot.componentIndex)
        }
        .distinct().toList()

private val DataTypeComponent.definition get() = (dataType as? Pointer)?.dataType as? FunctionDefinition

/**
 * Names and types each slot holding one of [funcs] that is still as it was laid, its comment the address it
 * points at ([ghicpp.abi.VftableBuilder.addSlot]), after its function as it is now. The field and its definition
 * take the function's name, and the definition its signature, so a table laid before a pass named the functions
 * and moved them into their classes reads as the pass left it. A slot typed otherwise, by hand or off an
 * override, stays. The definitions are renamed together, last. How many fields it changed.
 */
internal fun Program.syncLaidSlots(funcs: Collection<Function>): Int {
    val renames = mutableMapOf<FunctionDefinition, String>()
    val changed = funcs.sumOf { func ->
        val laid = (listOf(func.entryPoint) + func.getFunctionThunkAddresses(false).orEmpty()).map { "$it" }
        func.slotFields().count { field ->
            val def = field.definition?.takeIf { VirtualSlots.slotNote(field.comment) in laid } ?: return@count false
            val before = field.fieldName to def.getPrototypeString(true)
            // An overload, or a function in two slots of one table, takes a `_1` suffix, as the table was laid.
            // The definition, which tables share, takes the function's name alone.
            val name = (field.parent as Structure).freeFieldName(func.name, field)
            if (field.fieldName != name) runCatching { field.fieldName = name }
            val signed = slotDefinition(def.categoryPath, def.name, func.signature, dataTypeManager)
            if (signed.getPrototypeString(true) != before.second) def.replaceWith(signed)
            if (def.name != func.name) renames[def] = func.name
            before != (field.fieldName to def.getPrototypeString(true))
        }
    }
    dataTypeManager.renameAll(renames)
    return changed
}

/**
 * Copies [this]'s signature into each of its [slotDefinitions], as `ApplyClassFunctionSignatureUpdatesScript`
 * does for a whole class: every vftable holding it then calls it so. A definition keeps its name. Returns how many
 * it changed, and logs each to [sink] as `vftable-slot-signed`.
 */
internal fun Function.applySignatureToSlots(sink: DiagnosticSink): Int {
    val dtm = program.dataTypeManager
    val changed = slotDefinitions().map { it to slotDefinition(it.categoryPath, it.name, signature, dtm) }
        .filter { (def, signed) -> def.getPrototypeString(true) != signed.getPrototypeString(true) }
    for ((def, signed) in changed) {
        val change = "${def.getPrototypeString(true)} -> ${signed.getPrototypeString(true)}"
        sink.debug("vftable-slot-signed", "${def.pathName}: $change", entryPoint)
        def.replaceWith(signed)
    }
    return changed.size
}

/** [name], else the first of `name_1`, `name_2`… that no field of this struct but [field] has and [free] takes. */
private fun Structure.freeFieldName(
    name: String,
    field: DataTypeComponent,
    free: (String) -> Boolean = { true },
): String {
    val used = definedComponents.filter { it.ordinal != field.ordinal }.mapNotNullTo(HashSet()) { it.fieldName }
    return generateSequence(0) { it + 1 }.map { if (it == 0) name else "${name}_$it" }.first { it !in used && free(it) }
}

/** What [pickOverride] ranks an override of a pure virtual slot by. */
internal data class OverrideRank(val source: SourceType, val signature: String, val hops: Int, val cls: String)

/**
 * The index of the override among [ranks] a pure virtual slot is typed off: the surest signature source
 * first, then the signature the most of them share, then the fewest tables down, then the class first by name.
 */
internal fun pickOverride(ranks: List<OverrideRank>): Int {
    val shared = ranks.groupingBy { it.signature }.eachCount()
    return ranks.indices.sortedWith(
        compareByDescending<Int> { ranks[it].source.ordinal() }
            .thenByDescending { shared.getValue(ranks[it].signature) }
            .thenBy { ranks[it].hops }
            .thenBy { ranks[it].cls },
    ).first()
}

/** How sure a source is, `USER_DEFINED` the surest, as [SourceType.isHigherPriorityThan] orders them. */
private fun SourceType.ordinal() = SourceType.entries.count { isHigherPriorityThan(it) }

/** [this], `this` retyped to [thisType] where its first parameter is `this` and there is one. */
private fun FunctionDefinition.withThis(thisType: DataType?): FunctionDefinition = apply {
    arguments.firstOrNull()?.takeIf { thisType != null && it.name == Function.THIS_PARAM_NAME }?.let {
        replaceArgument(0, it.name, thisType, it.comment, SourceType.ANALYSIS)
    }
}

/** [this]'s signature, its name aside: what two overrides of a slot agree on. */
private fun FunctionDefinition.signatureKey() =
    (listOf(returnType) + arguments.map { it.dataType }).joinToString(",") { it.pathName } +
        "|$callingConventionName|${hasVarArgs()}"
