package ghicpp.recover

import ghicpp.*
import ghicpp.abi.SlotDefinitions
import ghicpp.abi.VftableBuilder
import ghicpp.abi.slots
import ghicpp.dissect.Stores
import ghicpp.dissect.fillData
import ghicpp.dissect.fillRun
import ghidra.program.model.data.*
import ghidra.program.model.data.Pointer
import ghidra.program.model.gclass.ClassUtils
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink

/**
 * Fills each class struct a class pass sized but left empty, off what the pass knows of the class: each
 * non-virtual base at its offset, then a `{vfptr}` at each of its vptrs, typed to that vftable's struct. A
 * vptr inside a base subobject replaces the base's, which is split around it as [ghicpp.splitBase] splits an
 * imported class's primary base. In between, the virtual bases ([VirtualBasePass]), so their vptrs split them
 * too. A vftable no analysis typed gets a struct, a slot per function, as `RecoverClassesFromRTTIScript`
 * makes one. Bases go first, so a class embeds its bases filled: a base with virtual bases as its
 * non-virtual part alone, its "self-base", which the deriving class's own virtual bases follow.
 *
 * The split is [VfptrModel.SPLIT_BASE]'s, as for the debug-info import. Under [VfptrModel.INHERITED] a base
 * subobject keeps its own `{vfptr}`, typed to the base's vftable, and the class adds one only where no
 * base holds its vptr.
 */
class ClassStructFiller(
    private val program: Program,
    private val abi: CxxAbi,
    sink: DiagnosticSink,
    private val vfptrModel: VfptrModel = VfptrModel.OPTION.default,
) : DiagnosticSink by sink {
    private val dtm = program.dataTypeManager
    private val registry = DtmRegistry(dtm, sink)
    private val placer = VfptrPlacer(registry, vfptrModel)
    private val slots = VftableBuilder(registry, program)
    private val vbases = VirtualBasePass(program, abi, sink)

    /**
     * The slot definitions of the tables laid, a base's first, the bases going first, as
     * `RecoverClassesFromRTTIScript` files an inherited slot's in the ancestor's folder, so that its
     * `ApplyClassFunctionSignatureUpdatesScript` edits the one definition every table points at.
     */
    private val defined = SlotDefinitions()

    /**
     * Fills [classes]' empty structs, a base before the classes deriving from it, each with the fields its
     * constructors [stores] ([ghicpp.dissect.FoundStructors.constructorStores]); returns how many it filled.
     */
    fun fillAll(classes: Collection<ClassDecl>, stores: Map<ClassDecl, Stores>): Int =
        classes.sortedBy { it.ancestors.size }.count { it.fillStruct(stores[it].orEmpty()) }

    /**
     * Fills [this]'s struct, with the fields its constructors [store] at each offset as its own. A struct filled
     * already only has its `<Class>_data` fields refilled, so that running the pass again once the reverser has
     * typed more of the constructors types more of the fields.
     */
    private fun ClassDecl.fillStruct(store: Stores): Boolean {
        val ns = ns?.toClass() ?: return false
        val struct = program.classStruct(ns) ?: return false
        // Any struct with fields is another's, the debug-info import's, the script's, a PDB's, or an earlier pass's.
        if (struct.numDefinedComponents > 0 || struct.isZeroLength) return false.also { struct.fillData(store) }
        val bases = bases.filterNot { it.isVirtual }
        for (base in bases) struct.placeBase(base, bases, ns, store)
        for (at in vbptrs) struct.placeVbptr(at.toInt(), ns)
        vbases.placeAll(listOf(this))
        val records = vftables.mapNotNull { r ->
            r.vfptrOffset(program)?.let { r to it.toInt() }
        }.sortedBy { it.second }
        records.forEachIndexed { i, (record, at) ->
            val vftable = vftableStruct(ns, record, i, records.size)
            struct.placeVfptr(at, PointerDataType(vftable, dtm), ns)
        }
        struct.placeData(store, ns)
        struct.fillData(store)
        return true
    }

    /**
     * Points the `{vfptr}` each of [classes]' structs owns at the vftable laid where it points, and returns how many it
     * changed. gcc's DWARF types `_vptr.<Class>` as `int (**)(...)`, and clang's as `int (**)()`. Under
     * [VfptrModel.SPLIT_BASE], a primary vptr inside a base subobject is split out of the base, as the debug-info
     * import's [VfptrPlacer] does.
     *
     * A secondary vptr stays in its base subobject, typed to the base's own vftable. Ghidra 12.1 finds the class's
     * table for it by the offset tag [describeVxTable] puts on that table. A base goes before the classes deriving
     * from it, so a base it splits holds its own vptr already and nests its fields.
     */
    fun typeVfptrs(classes: Collection<ClassDecl>): Int =
        classes.sortedBy { it.ancestors.size }.count { it.typeVfptrs() }

    private fun ClassDecl.typeVfptrs(): Boolean {
        val ns = ns?.toClass() ?: return false
        val struct = vbases.structFor(this) ?: return false
        val records = vftables.mapNotNull { r -> r.vfptrOffset(program)?.let { r to it.toInt() } }
        val (record, at) = records.minByOrNull { it.second } ?: return false
        val vfptr = PointerDataType(vftableStruct(ns, record, 0, records.size), dtm)
        val old = struct.vfptrAt(at) ?: return false
        if ((old.dataType as? Pointer)?.dataType?.dataTypePath == vfptr.dataType.dataTypePath) return false
        if (struct.getComponentContaining(at)?.offset != at) return false
        // Ghidra's DWARF import packs a struct whose fields sit where packing puts them. Unpacked, the struct keeps
        // its offsets while a split puts two fields in place of one.
        struct.isPackingEnabled = false
        return placer.place(struct, ns.path, at, null, vfptr)
    }

    /** The `{vfptr}` component at [at], this struct's own or one inside its base subobjects. */
    private fun Structure.vfptrAt(at: Int): DataTypeComponent? = getComponentContaining(at)?.let { c ->
        when {
            c.fieldName == ClassUtils.VFPTR -> c.takeIf { it.offset == at }
            c.isBaseField() -> (c.dataType as? Structure)?.vfptrAt(at - c.offset)
            else -> null
        }
    }

    private fun Structure.placeBase(base: ClassBase, all: List<ClassBase>, ns: GhidraClass, store: Stores) {
        val count = all.size
        val at = base.offset?.toInt() ?: return
        val qualified = ns.qualifiedName
        val whole = base.cls.ns?.toClass()?.let(program::classStruct)?.takeUnless { it.isZeroLength }
            ?: guessed(base.cls, at, all, store, qualified.member(base.cls.name))
            ?: return degradation("base-undefined", qualified.member(base.cls.name), "no struct for it")
        val dt = (base.cls.nonVirtualSize?.toInt() ?: roomForNonVirtualPart(base.cls, at, whole, all))
            ?.takeIf { it < whole.length }?.let { selfBaseOf(whole, it) } ?: whole
        layoutProblem(at, dt)?.let { return degradation("base-layout-failed", qualified.member(dt.name), it) }
        placeBase(
            this,
            at,
            dt,
            isVirtual = false,
            listOfNotNull(base.access?.name?.lowercase(), base.cls.qualifiedName).joinToString(" "),
            ClassNaming.baseFieldName(false, dt.name, count),
            qualified,
        )
    }

    /**
     * A struct for [cls], a base at [at] that nothing defines, sized to the room this struct leaves it. It holds
     * the fields the deriving class's constructors [store] there.
     */
    private fun Structure.guessed(cls: ClassDecl, at: Int, all: List<ClassBase>, store: Stores, name: String) =
        program.guessBaseStruct(cls, roomFor(at, all))?.also {
            it.fillRun(0, store.mapKeys { (offset, _) -> offset - at }, flat = true)
            degradation("base-size-guessed", name, "${it.length} bytes from the deriving class")
        }

    /** The bytes this struct has at [at] up to the next of the class's bases ([all]), field laid already, or end. */
    private fun Structure.roomFor(at: Int, all: List<ClassBase>) =
        (all.mapNotNull { it.offset?.toInt()?.minus(at) }.filter { it > 0 } + roomAt(at)).min()

    /**
     * The room this struct has at [at] for [cls], a base whose virtual bases sit where nothing says: up to the next
     * of the class's bases ([all]), or field laid already, or the end. The non-virtual part fits there, where the
     * whole class, its virtual bases counted in its size, may run on over the fields after it. Null for a class
     * without virtual bases, or where the whole of it fits.
     */
    private fun Structure.roomForNonVirtualPart(
        cls: ClassDecl,
        at: Int,
        whole: Structure,
        all: List<ClassBase>,
    ): Int? {
        if (cls.allVirtualBases.isEmpty()) return null
        val room = roomFor(at, all)
        if (whole.length <= room && layoutProblem(at, whole) == null) return null
        return room.takeIf { it > 0 }
    }

    /**
     * [cls]'s first [size] bytes as a struct of their own, filed where Ghidra's PDB importer files a class's
     * self-base ([ClassUtils.getBaseClassDataTypePath]): its fields but its virtual bases.
     */
    private fun selfBaseOf(cls: Structure, size: Int): Structure {
        val path = ClassUtils.getBaseClassDataTypePath(cls)
        return registry.getOrRegister<Structure>(path) {
            StructureDataType(path.categoryPath, path.dataTypeName, size, dtm).apply {
                description = "${cls.name} as a base subobject"
                copyNonVirtualPart(cls)
            }
        }
    }

    /**
     * The fields [store] puts where no field is yet, the class's own, gathered in a `<Class>_data` struct
     * per gap between what is, as `RecoverClassesFromRTTIScript` gathers them: the fields a gap holds are those
     * the same existing field, or none, comes after. Where there are several, each is named for its offset. Where
     * nothing else is laid, they go in the class struct itself, each marked as inferred ([isFlatInferred]).
     */
    private fun Structure.placeData(store: Stores, ns: GhidraClass) {
        if (numDefinedComponents == 0) {
            fillRun(0, store.filterKeys { it >= 0 }, flat = true)
            return
        }
        val own = store.filter { (at, dt) -> at >= 0 && componentsOverlapping(at, dt.length).isEmpty() }
        // A zero-length field, an empty base's, divides nothing.
        val runs = own.toSortedMap().entries
            .groupBy { (at, _) -> definedComponents.firstOrNull { it.offset >= at && it.length > 0 }?.offset }
            .values
        for (run in runs) placeDataRun(run.associate { it.toPair() }, ns, several = runs.size > 1)
    }

    /**
     * A `<Class>_data` struct of [ns]'s [fields] in one gap, by offset into the class, held in a `_data` field:
     * `<Class>_data_0x18` and `_data_0x18` where the class has [several].
     */
    private fun Structure.placeDataRun(fields: Stores, ns: GhidraClass, several: Boolean) {
        val start = fields.keys.first()
        val end = fields.maxOf { (at, dt) -> at + dt.length }
        if (end > length) return
        val field = ClassNaming.dataFieldName(start.takeIf { several })
        val name = ns.name + field
        val data = registry.getOrRegister<Structure>(ClassNaming.vftableCategory(ns).at(name)) {
            StructureDataType(ClassNaming.vftableCategory(ns), name, end - start, dtm).apply {
                description = "${ns.name}'s own fields, where its constructors store them"
            }
        }
        runCatching { replaceAtOffset(start, data, data.length, field, "own fields") }
            .onFailure { degradation("class-data-unlaid", "${ns.qualifiedName}::$name", it.message) }
    }

    /** A `{vbptr}` at [at], where no base subobject holds it already. */
    private fun Structure.placeVbptr(at: Int, ns: GhidraClass) {
        val vbptr = PointerDataType(IntegerDataType.dataType, dtm)
        if (at < 0 || getComponentContaining(at)?.isBaseField() == true) return
        layoutProblem(at, vbptr)?.let { return degradation("vbptr-collision", ns.qualifiedName, it) }
        replaceAtOffset(at, vbptr, vbptr.length, ClassNaming.VBPTR, "vbtable pointer: its virtual bases' offsets")
    }

    /**
     * A `{vfptr}` of type [vfptr] at [at], in place of the one a base subobject there has, or of a generic one
     * ([GenericVfptrs]).
     */
    private fun Structure.placeVfptr(at: Int, vfptr: DataType, ns: GhidraClass) {
        getComponentAt(at)?.takeIf { it.offset == at && it.isGenericVfptr() }?.let { clearAtOffset(at) }
        val holder = getComponentContaining(at)?.takeIf { it.isBaseField() }
        if (holder != null) {
            val split = vfptrModel == VfptrModel.SPLIT_BASE && registry.splitBase(this, ns.path, at, holder, vfptr)
            if (!split) {
                debug("vfptr-inherited-from-base", ns.qualifiedName)
            }
            return
        }
        layoutProblem(at, vfptr)?.let { return degradation("vfptr-collision", ns.qualifiedName, it) }
        replaceAtOffset(at, vfptr, vfptr.length, ClassUtils.VFPTR, "vtable pointer")
    }

    /**
     * The struct of [this]'s vftable [record], table [index] of [count] by vptr offset: the one laid at its
     * address point, else one made off its slots and laid there, named for the base it serves.
     */
    private fun ClassDecl.vftableStruct(ns: GhidraClass, record: VtableRecord, index: Int, count: Int): Structure {
        val laid = program.listing.getDataAt(record.addressPoint)
        (laid?.dataType as? Structure)?.takeIf { "_${ClassNaming.VFTABLE}" in it.name }?.let {
            defined.addLaid(laid)
            return it
        }
        val label = program.symbolTable.getSymbols(record.addressPoint)
            .firstOrNull { it.parentNamespace == ns && ClassNaming.isClassVftableLabel(it.name) }

        val primary = ClassNaming.vftablePath(ns)
        // The class's own table, at the front of its object, is its plain `_vftable` whatever else it has.
        val served = servedBase(record, program)?.name
        val name = if (served == null && record.vfptrOffset(program) == 0L) {
            primary.dataTypeName
        } else {
            ClassNaming.vftableName(primary, index, count, served)
        }
        val category = if (index == 0) primary.categoryPath else ClassNaming.internalSlotCategory(primary, index)
        val vftable = registry.getOrRegister<Structure>(primary.categoryPath.at(name)) {
            StructureDataType(primary.categoryPath, name, 0, dtm)
        }
        if (vftable.isGenericVftable()) vftable.deleteAll()
        if (vftable.numComponents == 0) {
            record.slots(program).forEachIndexed { i, at ->
                slots.addSlot(vftable, category, at, abi, defined = defined, slot = i)
            }
        }
        vftable.describeVxTable(ns.name, label?.name ?: ClassNaming.VFTABLE, record.vfptrOffset(program))
        runCatching { program.forceCreateData(record.addressPoint, vftable) }
            .onSuccess(defined::addLaid)
            .onFailure { degradation("vftable-unlaid", "${ns.qualifiedName}::$name", it.message, record.addressPoint) }
        return vftable
    }
}
