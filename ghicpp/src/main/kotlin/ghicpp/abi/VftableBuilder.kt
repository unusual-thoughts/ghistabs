@file:UsesShims

package ghicpp.abi

import ghicpp.*
import ghicpp.abi.gcc2.Gcc2
import ghicpp.abi.itanium.Typeinfo
import ghicpp.abi.itanium.TypeinfoReader
import ghicpp.abi.itanium.rttiOf
import ghicpp.abi.itanium.secondaryVtables
import ghicpp.abi.itanium.vbaseOffset
import ghidra.app.util.demangler.DemangledDataType
import ghidra.app.util.demangler.DemangledFunction
import ghidra.program.model.address.Address
import ghidra.program.model.data.*
import ghidra.program.model.listing.CommentType
import ghidra.program.model.listing.Data
import ghidra.program.model.listing.FunctionSignature
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.Namespace
import ghidra.program.model.symbol.SourceType
import ghidrakt.*
import ghidrakt.compat.*
import ghidrakt.diagnose.DiagnosticSink
import ghidrakt.diagnose.DummySink

/**
 * Lays vftables and their slots, typed off the functions the slots point at: the toolkit a debug-info import,
 * the class pass ([ghicpp.recover.ClassStructFiller]) and the layout pass ([ghicpp.recover.GccVftableLayoutPass])
 * share.
 * [importedType] gives a demangled parameter's type as the import made it, before Ghidra's lookup, which misses
 * `std::_Ios_Openmode` filed under no namespace; null for none.
 */
class VftableBuilder(
    internal val registry: DtmRegistry,
    internal val program: Program,
    private val sink: DiagnosticSink = DummySink,
    private val importedType: (DemangledDataType) -> DataType? = { null },
) : DiagnosticSink by sink {
    internal val symtab = program.symbolTable
    val dtm = program.dataTypeManager

    fun DemangledDataType.slotParameterType(category: String, degrades: String) = importedType(this)
        ?: parameterType(dtm)
        ?: Undefined4DataType.dataType.also { degradation(category, degrades, "demangler gave no type for $this") }

    /**
     * gcc 2.x secondary vtables (`_vt.<class>.<base>`) by class, each with its base, one per record though
     * a.out labels each twice.
     */
    internal val gcc2SecondaryVtables: Map<String, List<Pair<String, VtableRecord>>> by lazy {
        buildMap {
            for (sym in symtab.symbolIterator) {
                val (cls, base) = Gcc2.secondaryVtableClasses(sym.name) ?: continue
                val abi = CxxAbi.ofVtableSymbol(sym.name) ?: continue
                getOrPut(cls) { mutableListOf() } +=
                    base to abi.recordAt(program, sym.address).copy(internal = true)
            }
        }.mapValues { (_, tables) -> tables.distinctBy { it.second.address }.sortedBy { it.second.address } }
    }

    /**
     * Labels and lays [record] as [ns]'s table serving [base], and returns its address point, where the
     * [vftable] struct and the `vftable` label go. A record starting before its address point is labelled
     * `vtable` at its start, and its [VtableRecord.header] is laid there. The ABI comments the header
     * ([VtableLayout.headerComments]), with [virtualBases] naming its vbase offsets.
     */
    fun lay(
        record: VtableRecord,
        vftable: Structure?,
        ns: Namespace,
        base: String? = null,
        virtualBases: List<String> = emptyList(),
        source: SourceType = SourceType.IMPORTED,
        plate: String = "Vtable for ${ns.qualifiedName}",
    ): Address {
        val at = record.addressPoint
        if (record.address != at) {
            val label = ClassNaming.vtableLabel(record.internal, record.construction)
            program.labelVtable(record.address, label, ns, source)
        }
        record.header?.let {
            program.listing.setComment(record.address, CommentType.PLATE, plate)
            program.forceCreateData(record.address, registry.resolveLayout(it))
        }
        for ((addr, comment) in record.abi.headerComments(record, virtualBases)) {
            program.listing.setComment(addr, CommentType.EOL, comment)
        }
        if (record.abi.laysVftableStruct) vftable?.let { program.forceCreateData(at, it) }
        program.labelVtable(at, ClassNaming.vftableLabel(record.internal, record.construction, base), ns, source)
        return at
    }

    /**
     * Lays the secondary vtables behind [primary], found off memory, as the debug info may declare fewer
     * virtuals than the table holds. Once there are several, each table, [primaryVftable] included, is
     * named after the base whose vptr points into it, as Ghidra's `RTTIGccClassRecoverer` does
     * ([ClassNaming.vftableName]). Each secondary's plate is [plate] followed by the subobject it serves.
     */
    fun laySecondaries(
        primary: VtableRecord,
        primaryVftable: Structure?,
        leaf: String,
        ns: Namespace,
        source: SourceType = SourceType.IMPORTED,
        plate: String = "Vtable for ${ns.qualifiedName}",
    ) {
        val abi = primary.abi
        val construction = primary.construction
        val rtti = primary.rttiOf(program) ?: return
        val ptr = program.defaultPointerSize.toLong()
        val slots = primary.slots(program).size
        // A record without slots has nothing to lay a struct over.
        val subs = program.secondaryVtables(primary.addressPoint.add(slots * ptr), rtti, construction)
            .filter { it.targets.isNotEmpty() }
        val offsets = listOfNotNull(primaryVftable?.let { 0L }) +
            subs.map { it.record.vfptrOffset(program) }
        val bases = if (offsets.size < 2) emptyList() else baseNames(offsets, baseSubobjects(primary, rtti))
        val path = ClassNaming.vftablePath(ns, leaf)
        primaryVftable?.let {
            val label = ClassNaming.vftableLabel(internal = false, construction, bases.firstOrNull())
            nameTable(it, ClassNaming.vftableName(path, 0, offsets.size, bases.firstOrNull()), label, leaf, 0L)
            program.renameVtableLabel(primary.addressPoint, ClassNaming.vftableLabel(false, construction), label, ns)
        }
        val first = offsets.size - subs.size
        subs.forEachIndexed { i, sub ->
            val index = first + i
            val base = bases.getOrNull(index)
            val at = path.categoryPath.at(ClassNaming.vftableName(path, index, offsets.size, base))
            val vftable = internalVftable(at, ClassNaming.internalSlotCategory(path, i), sub.targets, abi)
            vftable.describeVxTable(leaf, ClassNaming.vftableLabel(internal = true, construction, base), offsets[index])
            val subobject = base?.let { "its $it subobject" } ?: offsets[index]?.let { "its subobject at $it" }
            val subPlate = "$plate, for ${subobject ?: "a base"}"
            val laidAt = lay(sub.record, vftable, ns, base, source = source, plate = subPlate)
            debug("vtable-secondary", "class=$leaf index=$index base=$base slots=${sub.targets.size}", address = laidAt)
        }
    }

    /**
     * Lays [className]'s gcc 2.x secondaries, each a record with its own symbol (`_vt$9TeeStream$3ios`),
     * named as [laySecondaries] names an Itanium group, and tagged with its base's vptr offset in
     * [classStruct] where there is one. Records already laid are skipped, but still count towards the
     * names: a re-import lays the primary afresh, and naming it again, as [laySecondaries] does an
     * Itanium group's, puts it in place of the table the earlier import laid.
     */
    fun layGcc2Secondaries(
        className: String,
        leaf: String,
        ns: Namespace,
        classStruct: Structure?,
        source: SourceType = SourceType.IMPORTED,
    ) {
        val records = gcc2Secondaries(className)
        if (records.isEmpty()) return
        val path = ClassNaming.vftablePath(ns, leaf)
        val primaryAt = symtab.getSymbols(ClassNaming.VFTABLE, ns).firstOrNull()?.address
        // A struct the debug info filled stays `<leaf>_vftable` even with no primary record.
        val primaryVftable = dtm.getDataType(path) as? Structure
        val count = records.size + if (primaryVftable != null) 1 else 0
        val names = when {
            count >= 2 -> baseNames(
                listOfNotNull(primaryVftable?.let { 0L }) + records.indices.map { it + 1L },
                records.mapIndexed { i, (r, _) -> i + 1L to r.first }.plus(
                    listOfNotNull(classStruct?.primaryBase()?.let { 0L to it }),
                ).toMap(),
            )

            else -> emptyList()
        }
        if (primaryVftable != null && primaryAt != null) {
            val label = ClassNaming.vftableLabel(internal = false, base = names.first())
            val vfptrAt = classStruct?.vfptrOffset()?.toLong()
            nameTable(primaryVftable, ClassNaming.vftableName(path, 0, count, names.first()), label, leaf, vfptrAt)
            program.renameVtableLabel(primaryAt, ClassNaming.VFTABLE, label, ns)
        }
        val first = count - records.size
        records.forEachIndexed { i, (key, targets) ->
            val (base, record) = key
            if (targets == null) return@forEachIndexed
            val index = first + i
            val name = names.getOrNull(index)
            val at = path.categoryPath.at(ClassNaming.vftableName(path, index, count, name))
            val vftable = internalVftable(at, ClassNaming.internalSlotCategory(path, i), targets, record.abi)
            val vfptrAt = classStruct?.vfptrOffsetOfBase(base)?.toLong()
            vftable.describeVxTable(leaf, ClassNaming.vftableLabel(internal = true, base = name), vfptrAt)
            lay(record, vftable, ns, name, source = source)
            debug(
                "vtable-secondary",
                "class=$className index=$index base=$base slots=${targets.size}",
                address = record.address,
            )
        }
    }

    /**
     * [className]'s gcc 2.x secondaries, less any without slots, each with the slots to lay, or none when
     * a class already laid it.
     */
    private fun gcc2Secondaries(className: String) =
        gcc2SecondaryVtables[className].orEmpty().mapNotNull { (base, record) ->
            if (program.isVtableClaimed(record)) return@mapNotNull (base to record) to null
            record.slots(program).ifEmpty {
                degradation("vtable-secondary-empty", className, "no slots read for base $base", record.address)
                null
            }?.let { (base to record) to it }
        }

    /**
     * The bases of [primary]'s class by subobject offset, as its typeinfo [rtti] says: its non-virtual bases at any
     * depth, the outermost at an offset first, and its virtual bases.
     */
    private fun baseSubobjects(primary: VtableRecord, rtti: Address): Map<Long, String> = TypeinfoReader(program).run {
        val virtual = virtualBasesOf(rtti).mapNotNull { base ->
            // A virtual base's typeinfo offset locates its vbase offset in the vtable.
            primary.vbaseOffset(program, base)?.let { it to base.className }
        }
        nonVirtualSubobjects(rtti) + virtual
    }.distinctBy { it.first }.toMap()

    /**
     * The non-virtual bases of the class whose typeinfo is [zti], at any depth, each by its offset in the class
     * [zti] sits at [at] in: a base before its own bases, so the outermost at an offset comes first.
     */
    private fun TypeinfoReader.nonVirtualSubobjects(
        zti: Address,
        at: Long = 0,
        depth: Int = 0,
    ): List<Pair<Long, String>> =
        basesOf(zti).orEmpty().filterNot { it.isVirtual || depth > Typeinfo.MAX_BASE_DEPTH }.flatMap { base ->
            val off = at + base.offset
            listOf(off to base.className) + nonVirtualSubobjects(base.typeinfo, off, depth + 1)
        }

    /** The base each table at [offsets] is for, its template arguments dropped unless that makes two alike. */
    private fun baseNames(offsets: List<Long?>, subobjects: Map<Long, String>): List<String?> {
        val whole = offsets.map { off -> off?.let(subobjects::get)?.let { canonTemplateName(it.leafName) } }
        val short = whole.map { it?.substringBefore('<') }
        return whole.indices.map { i ->
            short[i]?.takeIf { s -> short.count { it == s } == 1 }
                ?: whole[i]?.takeIf { w -> whole.count { it == w } == 1 }
        }
    }

    /** Renames the primary tables [nameTable] names: at once, or together once [namingTables]' block is done. */
    private val renames = PendingRenames(dtm) { vftable, (name, e) ->
        degradation("vftable-rename-failed", vftable.name, "${vftable.name} -> $name: ${e.message}")
    }

    /**
     * Names a primary table [name]: at once, or once the block of an enclosing [namingTables] is done. It replaces
     * an earlier table of that name, so that no `.conflict` copy is forked.
     */
    private fun nameTable(vftable: Structure, name: String, label: String, leaf: String, vfptrAt: Long?) {
        if (vftable.name != name) {
            dtm.getDataType(vftable.categoryPath, name)?.takeIf { it != vftable }
                ?.let { dtm.replaceDataType(it, vftable, false) }
            renames.rename(vftable, name)
        }
        vftable.describeVxTable(leaf, label, vfptrAt)
    }

    /**
     * Runs [block], then renames the tables it named together ([PendingRenames]). A pass laying hundreds of tables
     * reads function signatures between the renames, which makes Ghidra sort its list of every type on each one.
     */
    fun <T> namingTables(block: () -> T): T = renames.naming { block() }

    /**
     * The secondary table at [at], typed off its [targets]. Its slot definitions go in their own
     * [slotCategory], or a thunk named like its target would fork a `.conflict`.
     */
    private fun internalVftable(
        at: DataTypePath,
        slotCategory: CategoryPath,
        targets: List<Address>,
        abi: CxxAbi,
    ): Structure {
        val vftable = registry.getOrRegister<Structure>(at) {
            StructureDataType(at.categoryPath, at.dataTypeName, 0, dtm)
        }
        if (vftable.numComponents == 0) addSlots(vftable, slotCategory, targets, abi)
        return vftable
    }

    /** Fills [vftable] off [targets]: [abi]'s reserved entry, then each slot with its adjustment. */
    internal fun addSlots(vftable: Structure, category: CategoryPath, targets: List<Address>, abi: CxxAbi) {
        val used = mutableSetOf<String>()
        with(abi) {
            vftable.addReservedHeader()
            targets.forEachIndexed { slot, target ->
                vftable.addEntryAdjustment(slot)
                addSlot(vftable, category, target, abi, used, slot = slot)
            }
        }
    }

    /**
     * Adds a slot pointing at [target], always as a function definition pointer, even to
     * `__cxa_pure_virtual`. The field and the definition share a name, as Ghidra's class recovery expects,
     * so an overload gets a `_1` suffix; [used] holds the names this table spent. A target [defined]
     * already, in another table, keeps its definition and its name, so an edit to it reaches every table;
     * not a pure virtual stub, whose slot each table types off its own overrides
     * ([ghicpp.hierarchy.VirtualSlots.typePureSlots]). Code at [target] with no function becomes one
     * ([functionAtOrCreate]).
     */
    fun addSlot(
        vftable: Structure,
        category: CategoryPath,
        target: Address,
        abi: CxxAbi,
        used: MutableSet<String> = mutableSetOf(),
        defined: SlotDefinitions? = null,
        slot: Int? = null,
    ) {
        val shared = defined?.takeUnless { isPureVirtualStub(target, abi) }
        val reused = shared?.get(target)
        // Code nothing reached but this pointer becomes a function first, so the slot is typed and named off it.
        val func = if (reused == null) program.functionAtOrCreate(target) else null
        val linkage = symtab.getSymbols(target).map { it.name }.firstOrNull(abi::isProbablyMangled)
            ?: symtab.getPrimarySymbol(target)?.name
            ?: "slot"
        // A function with no name yet takes the one a class pass would give it, so it needn't rename the definition.
        val unnamed = func?.takeIf { !it.isThunk && it.symbol.source == SourceType.DEFAULT }
        val leaf = reused?.name ?: slot?.let { s -> unnamed?.let { ClassNaming.slotName(s, it.entryPoint) } }
            ?: Demangler.of(linkage)?.name ?: linkage
        val name = generateSequence(0) { it + 1 }
            .map { if (it == 0) leaf else "${leaf}_$it" }
            .first(used::add)

        val funcDef = reused ?: func
            ?.let { slotDefinition(category, name, it.signature, dtm) }
            .let { it ?: demangledDefinition(category, name, linkage) }
            .let(registry::registerAgain)
        shared?.add(target, funcDef)
        vftable.add(PointerDataType(funcDef, dtm), name, "$target")
    }

    /** Whether [target], by a label at it or past a thunk, is [abi]'s pure virtual stub. */
    private fun isPureVirtualStub(target: Address, abi: CxxAbi) =
        symtab.getSymbols(target).any { abi.isPureVirtualStub(it.name) } ||
            program.functionManager.getFunctionAt(target)?.thunked?.name?.let(abi::isPureVirtualStub) == true

    /** The definition [name] for a target with only its [linkage] name to go by; untyped if that isn't mangled. */
    private fun demangledDefinition(category: CategoryPath, name: String, linkage: String) =
        FunctionDefinitionDataType(category, name, dtm).apply {
            fun DemangledDataType.dt() = slotParameterType("vftable-demangled-untyped", "$category/$name")
            (Demangler.of(linkage) as? DemangledFunction)?.let { df ->
                // `void` has no size either, but a return may be one.
                df.returnType?.let { t -> returnType = runCatching { t.getDataType(dtm) }.getOrNull() ?: t.dt() }
                setArguments(
                    *df.formals.mapIndexed { i, t -> ParameterDefinitionImpl("arg$i", t.dt(), null) }.toTypedArray(),
                )
            }
        }
}

/** Labels [at], raising an existing label to [SourceType.IMPORTED], which is what [isVtableClaimed] reads. */
internal fun Program.labelVtable(at: Address, label: String, ns: Namespace, source: SourceType) {
    val sym = symbolTable.createLabel(at, label, ns, source)
    if (source == SourceType.IMPORTED && sym.source != source) sym.source = source
}

/** Renames [ns]'s [from] label at [at] to [to], or drops it for a [to] already there. */
private fun Program.renameVtableLabel(at: Address, from: String, to: String, ns: Namespace) {
    if (from == to) return
    val here = symbolTable.getSymbols(at).filter { it.parentNamespace == ns }
    val old = here.firstOrNull { it.name == from } ?: return
    when (val existing = here.firstOrNull { it.name == to }) {
        null -> old.setName(to, old.source)

        else -> {
            if (old.source == SourceType.IMPORTED) existing.source = SourceType.IMPORTED
            old.delete()
        }
    }
}

/**
 * The definition a vftable slot holding a function with [signature] calls through, named [name] in [category]:
 * the signature, but never `noreturn`. A call through a slot reaches whichever override the object's vptr
 * names, so a base implementation that only throws doesn't make the call one that never returns; marked so,
 * the decompiler would drop everything after each virtual call to it.
 */
fun slotDefinition(category: CategoryPath, name: String, signature: FunctionSignature, dtm: DataTypeManager?) =
    FunctionDefinitionDataType(category, name, signature, dtm).apply { setNoReturn(false) }

/**
 * Each slot target's definition, by the first vftable defining it, so every table pointing at a function
 * shares the one definition, as `RecoverClassesFromRTTIScript` shares an inherited slot's.
 */
class SlotDefinitions(private val byTarget: MutableMap<Address, DataType> = mutableMapOf()) :
    Map<Address, DataType> by byTarget {

    /** Keeps [definition] for [target] unless one came first. */
    fun add(target: Address, definition: DataType) {
        byTarget.putIfAbsent(target, definition)
    }

    /** Keeps the definitions of a vftable laid as [table], by the function each slot points at. */
    fun addLaid(table: Data) {
        for (slot in table.components) {
            val target = slot.value as? Address ?: continue
            val definition = (slot.dataType as? Pointer)?.dataType as? FunctionDefinition ?: continue
            add(target, definition)
        }
    }
}
