@file:UseSerializers(AddressSerializer::class)

package ghicpp.hierarchy

import ghicpp.ClassNaming
import ghicpp.CxxAbi
import ghicpp.abi.*
import ghicpp.abi.gcc2.Gcc2Abi
import ghicpp.abi.gcc2.Gcc2Plain
import ghicpp.abi.generic.PlainVtables
import ghicpp.abi.itanium.Itanium
import ghicpp.abi.msvc.Msvc
import ghicpp.abi.msvc.MsvcStructor
import ghicpp.classStruct
import ghicpp.hierarchy.ClassHierarchy.ClassView
import ghicpp.hierarchy.ClassHierarchy.Origin
import ghicpp.isTrivialStub
import ghidra.program.database.data.DataTypeManagerDB
import ghidra.program.model.address.Address
import ghidra.program.model.data.*
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.Namespace
import ghidra.program.model.symbol.SourceType
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink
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

/** The class that first declares [slot]: a base, or the slot's own class for a slot it adds. */
fun VirtualSlots.introducedBy(slot: VirtualSlot): List<String>? = owner[root(slot).table]?.path

/** Where [slot]'s pointer is, in its table. */
fun VirtualSlots.entry(slot: VirtualSlot): Address? = byAddress[slot.table]?.pfns?.getOrNull(slot.index)

/** How many functions and slot fields a rename changed, and what kept its old name, and why. */
data class SlotRenames(val functions: Int, val fields: Int, val skipped: List<String>)

/**
 * The program's classes' vftables, construction ones aside ([slotTablesOf]), and which base's table each
 * one's slots begin with: the table of the base it is for, by its label (`vftable_for_B`), else its
 * primary base's, the first base no other of its tables is for. A slot overrides the slot at its index in
 * that table, while that table has one.
 *
 * Where a slot is, and what it holds, is read off memory by the ABI's geometry, laid or not; its name and
 * type are its field's ([field]), in whatever struct is laid over it, edited or not.
 */
// One public query or edit per slot question the class tree and the decompiler ask.
@Suppress("TooManyFunctions")
class VirtualSlots(internal val program: Program, internal val hierarchy: ClassHierarchy) {
    private val tables: Map<Long, List<SlotTable>> =
        hierarchy.classes.associate { c -> c.id to program.resolve(c)?.let(program::slotTablesOf).orEmpty() }
    internal val owner: Map<Address, ClassView> =
        hierarchy.classes.flatMap { c -> tables[c.id].orEmpty().map { it.address to c } }.toMap()
    internal val byAddress: Map<Address, SlotTable> = tables.values.flatten().associateBy { it.address }

    private val primaries by lazy { tables.values.flatten().filter { it.base == null } }

    /** The unnamed pure virtual stubs the classes' primary tables hold ([unnamedPureStubs]). */
    private val unnamedStubs by lazy { primaries.map { t -> t.slots.map(::held) }.unnamedPureStubs() }

    /** The functions the classes' primary tables hold in different slots, which the linker folded. */
    private val acrossSlots by lazy { primaries.map { t -> t.slots.map(::target) }.foldedAcrossSlots() }

    private val SlotTable.slots get() = pfns.indices.map { VirtualSlot(address, label, it) }

    /** Every slot of every class's tables. */
    private val allSlots by lazy { tables.values.flatten().flatMap { it.slots } }

    /** Every slot of [cls]'s tables. */
    fun slotsOf(cls: ClassView): List<VirtualSlot> = tables[cls.id].orEmpty().flatMap { it.slots }

    /** The slots that hold [func], or a thunk to it. */
    fun slotsOf(func: Function): List<VirtualSlot> = allSlots.filter { target(it)?.entryPoint == func.entryPoint }

    /** The function [slot] holds, past a thunk; none for an empty or pure virtual slot, or an import. */
    fun target(slot: VirtualSlot): Function? = held(slot)?.takeUnless { it in unnamedStubs }

    /** The function [slot] holds, past a thunk; none for an empty slot, an import or a named pure virtual stub. */
    private fun held(slot: VirtualSlot): Function? {
        val at = pointee(slot) ?: return null
        val f = program.functionManager.getFunctionAt(at) ?: return null
        return f.orThunked.takeUnless { it.isExternal || PlainVtables.isPureVirtualStub(it.name) }
    }

    /**
     * The slots of [cls]'s tables that hold a function of another class's, a base's it doesn't override,
     * in slot order, each function once: none empty or pure virtual ([target]).
     */
    fun inheritedOf(cls: ClassView): List<ClassHierarchy.InheritedSlot> {
        val seen = HashSet<Address>()
        return slotsOf(cls).sorted().mapNotNull { slot ->
            target(slot)?.takeIf { it.parentNamespace.path != cls.path && seen.add(it.entryPoint) }?.run {
                val owner = parentNamespace.takeUnless { it.isGlobal }?.path.orEmpty()
                ClassHierarchy.InheritedSlot(
                    owner,
                    name,
                    entryPoint,
                    slot,
                    getPrototypeString(false, false),
                    folded = owner.isEmpty() && (this in acrossSlots || isTrivialStub()),
                    introducedBy = introducedBy(slot),
                    entry = entry(slot),
                )
            }
        }
    }

    /** The slot [slot] overrides, up to the base that first declares it. */
    fun root(slot: VirtualSlot): VirtualSlot = overridden(slot).lastOrNull() ?: slot

    /** The slots [slot] overrides, the nearest base's first, up to the base that first declares it. */
    private fun overridden(slot: VirtualSlot): Sequence<VirtualSlot> = sequence {
        var s = slot
        val seen = mutableSetOf(s.table)
        while (true) {
            val up = byAddress[s.table]?.let(::extended)?.takeIf { seen.add(it.address) } ?: break
            if (s.index >= up.pfns.size) break
            val next = VirtualSlot(up.address, up.label, s.index)
            // A table's null terminator (gcc 2.x's) is read as one more slot: none to override. An Itanium
            // abstract class's destructor slots hold null too, and are overridden.
            if (s.index == up.pfns.lastIndex && pointee(next)?.offset == 0L &&
                CxxAbi.ofVftable(program, up.address).endsInNullEntry
            ) {
                break
            }
            s = next
            yield(s)
        }
    }

    /** Every slot of the virtual function [func]'s: the slots overriding what its own do, and theirs. */
    fun implementing(func: Function): List<VirtualSlot> = sameAs(slotsOf(func))

    /** Every slot overriding the slot one of [slots] overrides, [slots] among them. */
    private fun sameAs(slots: List<VirtualSlot>): List<VirtualSlot> {
        val roots = slots.map(::root).toSet()
        return allSlots.filter { root(it) in roots }
    }

    /**
     * Renames [func]'s virtual slot to [newName]: every function its slots hold, [func] with them, and the
     * slot's field in every table, with the definition the field points at, which shares its name. A name
     * starting with `~` names a destructor slot instead ([renameDestructor]); any other is refused on one.
     */
    fun rename(func: Function, newName: String): SlotRenames {
        val slots = implementing(func)
        if (newName.startsWith("~")) return renameDestructor(func, slots)
        require(slots.none(::isDestructor)) {
            "${func.name} fills a destructor slot: name it ~ to name every class's destructor after its class"
        }
        val skipped = mutableListOf<String>()
        var functions = 0
        for (f in (slots.mapNotNull(::target) + func).distinct()) {
            if (f.name == newName) continue
            runCatching { f.setName(newName, SourceType.USER_DEFINED) }
                .onSuccess { functions++ }.onFailure { skipped += "${f.qualifiedName}: ${it.message}" }
        }
        return SlotRenames(functions, slots.count { nameSlot(it, newName, skipped) }, skipped)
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
            field(slot)?.let { (laid, f) -> f.ordinal == ordinal && dtm.getID(laid) == id } == true
        }
    }

    /**
     * The functions the slot whose field is [struct]'s at [offset] ([slotsAt]) holds, each once, in the tables laid
     * with [struct]; where those hold none, empty or pure virtual, the overrides of it the tables deriving from
     * them hold.
     */
    fun targetsAt(struct: Structure, offset: Int): List<Function> {
        val at = slotsAt(struct, offset)
        return at.mapNotNull(::target).ifEmpty { sameAs(at).mapNotNull(::target) }.distinctBy { it.entryPoint }
    }

    /**
     * Renames the slot whose field is [struct]'s at [offset] ([slotsAt]) to [newName], and the same slot in
     * every table, overriding it or overridden by it: as [rename] does, off a function one of them holds, else,
     * each being empty or pure virtual, its fields alone. Throws where no laid table types a slot with that field.
     */
    fun renameField(struct: Structure, offset: Int, newName: String): SlotRenames {
        val at = slotsAt(struct, offset)
        require(at.isNotEmpty()) { "No vftable of a known class is laid with ${struct.name} there" }
        val same = sameAs(at)
        // The clicked table's own function first: a slot it fills is the one meant, whatever else shares it.
        (at + same).firstNotNullOfOrNull(::target)?.let { return rename(it, newName) }
        val skipped = mutableListOf<String>()
        return SlotRenames(0, same.count { nameSlot(it, newName, skipped) }, skipped)
    }

    /** Names each of [slots] after the function it holds, when that function has a name of its own. */
    fun applyNames(slots: Collection<VirtualSlot>): SlotRenames {
        val skipped = mutableListOf<String>()
        val fields = slots.count { s ->
            val name = target(s)?.takeUnless { it.symbol.source == SourceType.DEFAULT }?.name
            name != null && nameSlot(s, name, skipped)
        }
        return SlotRenames(0, fields, skipped)
    }

    /** Names [slot]'s field [name], or `name_1`… if the table has a field so named, and its definition too. */
    private fun nameSlot(slot: VirtualSlot, name: String, skipped: MutableList<String>): Boolean {
        val (struct, field) = field(slot) ?: return false
        if (field.fieldName == name) return false
        val unique = struct.freeFieldName(name, field)
        return field.fieldName != unique && runCatching {
            field.fieldName = unique
            field.definition?.let { def -> runCatching { def.name = unique } }
        }.onFailure { skipped += "${struct.name}.${field.fieldName}: ${it.message}" }.isSuccess
    }

    /**
     * Types each pure virtual slot still typed as its ABI's stub (`__cxa_pure_virtual`, `_purecall`), in a
     * primary or a secondary table, off an override of it in a class deriving from the table's: that
     * override's signature as its function now has it, named as it is, with `this` the table's class. Of
     * several overrides, the one whose function's signature has the surest source ([SourceType]), then the
     * signature most of them share, then the nearest, then the first class by name ([pickOverride]). A slot
     * typed otherwise, by the debug info or by hand, stays. Returns how many slots it changed.
     */
    fun typePureSlots(): Int {
        val found = mutableMapOf<VirtualSlot, MutableList<Override>>()
        for (slot in allSlots) {
            val func = target(slot) ?: continue
            overridden(slot).forEachIndexed { hops, up ->
                if (holdsStub(up)) found.getOrPut(up) { mutableListOf() } += Override(slot, func, hops + 1)
            }
        }
        return found.count { (slot, overrides) -> typeFrom(slot, overrides) }
    }

    /** An override of a pure virtual slot: [slot] holds [func], [hops] tables down from it. */
    private class Override(val slot: VirtualSlot, val func: Function, val hops: Int)

    /**
     * Types the pure virtual [slot] off the best of [overrides]; whether that changed it. A slot typed so
     * before is typed again in place, as the overrides' signatures may have grown since, and their names.
     */
    private fun typeFrom(slot: VirtualSlot, overrides: List<Override>): Boolean {
        val (struct, field) = field(slot) ?: return false
        val old = definition(slot) ?: return false
        val dtm = program.dataTypeManager
        val thisType = owner[slot.table]?.let(program::resolve)?.let(program::classStruct)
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
        val again = isTypedOff(field)
        // The stub's own folder when it was laid for this table, so the name is free to take there.
        val category = old.categoryPath.takeIf { again || it.isAncestorOrSelf(struct.categoryPath) }
            ?: struct.categoryPath
        // A destructor is named after the table's own class, as [renameDestructor] names one.
        val leaf = owner[slot.table]?.name?.takeIf { isDestructor(overrides[chosen].slot) }
            ?.let(vtableAbi::slotDestructorName)
            ?: from.name
        val name = struct.freeFieldName(leaf, field) {
            dtm.getDataType(category, it).let { dt -> dt == null || (again && dt == old) }
        }
        val def = FunctionDefinitionDataType(category, name, typed[chosen], dtm)
        val comment = slotComment(declarerIn(field.comment), TYPED_OFF + from.qualifiedName)
        if (again) {
            if (old.name != name) old.name = name
            old.replaceWith(def)
            field.fieldName = name
            field.comment = comment
        } else {
            val added = dtm.addDataType(def, DataTypeConflictHandler.DEFAULT_HANDLER)
            struct.replace(field.ordinal, PointerDataType(added, dtm), field.length, name, comment)
        }
        val now = field(slot)?.second ?: return true
        return before != Triple(definition(slot)?.getPrototypeString(true), now.fieldName, now.comment)
    }

    /**
     * Whether [slot] holds its ABI's pure virtual stub, typed as the stub is, taking nothing
     * ([ghicpp.abi.VtableBuilder.addSlot]), or as [typePureSlots] typed it before: the debug info gives a pure
     * virtual they declare its `this`.
     */
    private fun holdsStub(slot: VirtualSlot): Boolean {
        val def = definition(slot) ?: return false
        return !(def.arguments.isNotEmpty() && field(slot)?.second?.let(::isTypedOff) != true) &&
            pointee(slot)?.let { program.holdsPureVirtualStub(it, PlainVtables::isPureVirtualStub) } == true
    }

    private fun isTypedOff(field: DataTypeComponent) = slotNote(field.comment)?.startsWith(TYPED_OFF) == true

    /**
     * [slot]'s field, with the struct holding it: whatever struct is laid over its pointer, a vftable's own or
     * one edited by hand, where the field there is a function pointer. None where nothing such is laid, as over
     * a gcc 2.x table the debug info types as a plain array.
     */
    private fun field(slot: VirtualSlot) = entry(slot)?.let(program::slotFieldAt)

    private fun definition(slot: VirtualSlot) = field(slot)?.second?.definition

    /** What [slot] points at, off memory. */
    private fun pointee(slot: VirtualSlot): Address? =
        entry(slot)?.let { runCatching { program.pointerAt(it) }.getOrNull() }

    /**
     * The table of a base [table]'s slots begin with. For a table for a base `B`, the nearest ancestor's
     * table for `B` where one has it, as an abstract class's does for a base whose pure virtuals it leaves
     * pure, else `B`'s own.
     */
    private fun extended(table: SlotTable): SlotTable? {
        val cls = owner[table.address] ?: return null
        val named = forBase(table)
        ClassNaming.plainSubobjectOffset(ClassNaming.vftableForLabel(named.orEmpty()))?.let { offset ->
            return baseAt(cls, offset)?.let(::primary)
        }
        if (named != null) {
            val ancestors = hierarchy.ancestorsOf(cls)
            return ancestors.firstNotNullOfOrNull { a -> tables[a.id].orEmpty().firstOrNull { forBase(it) == named } }
                ?: ancestors.firstOrNull { it.name == named }?.let(::primary)
        }
        val others = tables[cls.id].orEmpty().mapNotNull(::forBase).toSet()
        return cls.bases.mapNotNull(hierarchy::get).firstOrNull { it.name !in others && primary(it) != null }
            ?.let(::primary)
    }

    /**
     * The base of [cls] at [offset] in it that has a table, down its non-virtual bases, the nearer first: what a
     * no-RTTI table for `base_at_<offset>` is for.
     */
    private fun baseAt(cls: ClassView, offset: Long): ClassView? {
        var level = listOf(cls to 0L)
        val seen = mutableSetOf(cls.id)
        while (level.isNotEmpty()) {
            level = level.flatMap { (c, at) ->
                c.bases.mapNotNull { b -> b.offset?.let { o -> hierarchy[b]?.takeIf { seen.add(it.id) }?.to(at + o) } }
            }
            level.firstOrNull { (c, at) -> at == offset && primary(c) != null }?.let { return it.first }
        }
        return null
    }

    /** [cls]'s primary table: its own, else the one for its first base. */
    private fun primary(cls: ClassView): SlotTable? {
        val ts = tables[cls.id].orEmpty()
        return ts.firstOrNull { forBase(it) == null }
            ?: cls.bases.firstNotNullOfOrNull { b -> ts.firstOrNull { forBase(it) == b.name } }
    }

    /**
     * Names the destructor slot [func] fills, with [slots], those of every class's override of it: each
     * function after its own class, as its ABI spells the function a vftable holds, and each table's field
     * the same. Itanium's destructor takes two slots, complete then deleting, so the other one of the pair
     * is named with it: off [func]'s variant where its mangled name says, else the pair is taken to start
     * at an even slot, destructors being declared first. MSVC's slot holds the scalar deleting destructor,
     * gcc 2.x's the destructor itself.
     */
    internal fun renameDestructor(func: Function, slots: List<VirtualSlot>): SlotRenames {
        val abi = destructorAbi()
        val all = if (abi.destructorSlots > 1) slots + pairedWith(func) else slots
        val skipped = mutableListOf<String>()
        var functions = 0
        var fields = 0
        for (slot in all.distinct()) {
            val f = target(slot)
            val cls = (f?.parentNamespace as? GhidraClass)?.name ?: owner[slot.table]?.name ?: continue
            val name = abi.slotDestructorName(cls)
            if (f != null && f.name != name) {
                runCatching { f.setName(name, SourceType.USER_DEFINED) }
                    .onSuccess { functions++ }.onFailure { skipped += "${f.qualifiedName}: ${it.message}" }
            }
            if (nameSlot(slot, name, skipped)) fields++
        }
        return SlotRenames(functions, fields, skipped)
    }

    private val vtableAbi by lazy { destructorAbi() }

    /** Whether [slot] holds a destructor, by its name or its mangled one: `~Foo`, a deleting one, a `D` variant. */
    internal fun isDestructor(slot: VirtualSlot): Boolean {
        val f = target(slot) ?: return false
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
     * The slots of the other half of [func]'s destructor pair, where the ABI has two ([CxxAbi.destructorSlots]):
     * the complete destructor, then the deleting one.
     */
    private fun pairedWith(func: Function): List<VirtualSlot> {
        val own = slotsOf(func).firstOrNull() ?: return emptyList()
        val variant = program.symbolTable.getSymbols(func.entryPoint).firstNotNullOfOrNull {
            CxxAbi.structorOf(it.name)
        }
        val deleting = variant?.isDeleting ?: (own.index % 2 == 1)
        val partner = VirtualSlot(own.table, own.label, if (deleting) own.index - 1 else own.index + 1)
        if (partner.index < 0 || owner[own.table]?.let(::slotsOf)?.contains(partner) != true) return emptyList()
        return sameAs(listOf(partner))
    }

    private companion object {
        fun forBase(table: SlotTable): String? = table.base
    }
}

/**
 * Opens the comment of each slot of these classes' vftables with the class that first declares it
 * ([introducedBy]): `declared by Shape`, then what the comment said, the address it was laid pointing at
 * ([ghicpp.abi.VtableBuilder.addSlot]) or how [typePureSlots] typed it. A comment written otherwise, by hand
 * or by the debug info, stays. How many comments it changed.
 */
fun VirtualSlots.commentDeclarers(): Int = hierarchy.classes.flatMap(::slotsOf).count { slot ->
    val pfn = entry(slot) ?: return@count false
    val field = program.slotFieldAt(pfn)?.second ?: return@count false
    val note = slotNote(field.comment)
    val laid = runCatching { "${program.pointerAt(pfn)}" }.getOrNull()
    val declarer = introducedBy(slot)?.joinToString("::")
    val comment = slotComment(declarer, note)
    val ours = note == null || note.startsWith(TYPED_OFF) || note == laid
    (ours && declarer != null && field.comment != comment).also { if (it) field.comment = comment }
}

/** How a slot's comment naming the class that first declares it ([commentDeclarers]) begins. */
private const val DECLARED_BY = "declared by "
private const val NOTE_SEPARATOR = "; "
private const val TYPED_OFF = "pure virtual, typed off "

/** The class [comment] names as first declaring its slot ([commentDeclarers]), if it names one. */
private fun declarerIn(comment: String?) =
    comment?.takeIf { it.startsWith(DECLARED_BY) }?.removePrefix(DECLARED_BY)?.substringBefore(NOTE_SEPARATOR)

/** What [comment] says past the class it names ([declarerIn]): the whole of it, when it names none. */
private fun slotNote(comment: String?) =
    if (declarerIn(comment) == null) comment else comment?.substringAfter(NOTE_SEPARATOR, "")?.ifEmpty { null }

private fun slotComment(declarer: String?, note: String?) =
    listOfNotNull(declarer?.let { DECLARED_BY + it }, note).joinToString(NOTE_SEPARATOR).ifEmpty { null }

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
 * Types [this]'s pure virtual slots off their overrides ([VirtualSlots.typePureSlots]), counted to [sink], then
 * names in each slot's comment the class that first declares it ([VirtualSlots.commentDeclarers]).
 */
fun Program.typeAndCommentSlots(sink: DiagnosticSink) {
    val slots = VirtualSlots(this, ClassHierarchy.of(this))
    val typed = slots.typePureSlots()
    if (typed > 0) sink.debug("vftable-pure-slot-typed", count = typed.toLong())
    slots.commentDeclarers()
}

/** Every function [ns]'s vtables hold, a thunk's target with it, by its first slot, the primary table's first. */
internal fun Program.slotsOf(ns: Namespace): Map<Address, VirtualSlot> = buildMap {
    val slots = slotTablesOf(ns).flatMap { t ->
        t.pfns.mapIndexedNotNull { i, pfn ->
            runCatching { pointerAt(pfn) }.getOrNull()?.let { it to VirtualSlot(t.address, t.label, i) }
        }
    }.sortedBy { it.second }
    for ((target, slot) in slots) {
        putIfAbsent(target, slot)
        functionManager.getFunctionAt(target)?.thunked?.let { putIfAbsent(it.entryPoint, slot) }
    }
}

/**
 * The definitions laid vftables type [func]'s slots with: a slot pointing at it or at a thunk to it. The class
 * pass gives each function one, shared by every table holding it.
 */
internal fun Program.slotDefinitionsOf(func: Function): Set<FunctionDefinition> =
    slotFieldsOf(func).mapNotNull { it.definition }.toSet()

/** The fields of the laid vftables pointing at [func] or at a thunk to it. */
private fun Program.slotFieldsOf(func: Function): List<DataTypeComponent> =
    (listOf(func.entryPoint) + func.getFunctionThunkAddresses(false).orEmpty()).asSequence()
        .flatMap { referenceManager.getReferencesTo(it).seq }
        .mapNotNull { ref ->
            val table = listing.getDataContaining(ref.fromAddress)?.takeIf { it.dataType is Structure }
            val slot = table?.getPrimitiveAt(ref.fromAddress.subtract(table.address).toInt())
            (slot?.parent?.baseDataType as? Structure)?.getComponent(slot.componentIndex)
        }
        .distinct().toList()

private val DataTypeComponent.definition get() = (dataType as? Pointer)?.dataType as? FunctionDefinition

/**
 * Names and types each slot holding one of [funcs] that is still as it was laid, its comment the address it
 * points at ([ghicpp.abi.VtableBuilder.addSlot]), after its function as it is now. The field and its definition
 * take the function's name, and the definition its signature, so a table laid before a pass named the functions
 * and moved them into their classes reads as the pass left it. A slot typed otherwise, by hand or off an
 * override, stays. The definitions are renamed together, last. How many fields it changed.
 */
internal fun Program.syncLaidSlots(funcs: Collection<Function>): Int {
    val renames = mutableMapOf<FunctionDefinition, String>()
    val changed = funcs.sumOf { func ->
        val laid = (listOf(func.entryPoint) + func.getFunctionThunkAddresses(false).orEmpty()).map { "$it" }
        slotFieldsOf(func).count { field ->
            val def = field.definition?.takeIf { slotNote(field.comment) in laid } ?: return@count false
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
    // Ghidra 12.3 sorts its list of every type by name on each rename once anything asked for that list, as
    // reading a signature does. Dropping its caches first, once, lets the renames together sort nothing.
    if (renames.isNotEmpty()) (dataTypeManager as? DataTypeManagerDB)?.invalidateCache()
    renames.forEach { (def, name) -> runCatching { def.name = name } }
    return changed
}

/**
 * Copies [func]'s signature into each of its [slotDefinitionsOf], as `ApplyClassFunctionSignatureUpdatesScript`
 * does for a whole class: every vftable holding it then calls it so. A definition keeps its name. How many
 * it changed.
 */
internal fun Program.applySignatureToSlots(func: Function): Int {
    val defs = slotDefinitionsOf(func)
    for (def in defs) {
        def.replaceWith(slotDefinition(def.categoryPath, def.name, func.signature, dataTypeManager))
    }
    return defs.size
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
