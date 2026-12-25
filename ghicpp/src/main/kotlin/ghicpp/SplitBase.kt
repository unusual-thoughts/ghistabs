package ghicpp

import ghidra.program.model.data.*
import ghidra.program.model.gclass.ClassUtils
import ghidrakt.*
import ghidrakt.options.EnumOption

/**
 * Splits a polymorphic base subobject around the vptr a deriving class takes over, whatever laid the
 * class: the debug-info import's vfptr placement, or a class pass off the RTTI and the constructors.
 *
 * Give this class its own `{vfptr}` where a polymorphic base subobject would otherwise own it:
 * the pointer goes at the vptr offset and the base is re-embedded as its *fields*, the same
 * bytes minus the vptr it no longer holds ([VfptrModel.SPLIT_BASE]).
 *
 * What matters is the pointer's static type. A shared `{vfptr}` is typed with whichever class
 * declares it, so every derived slot indexes past the end of that class's vftable and the
 * decompiler falls back to `vfptr[4].~TiXmlBase`. The `_base_` component survives, so the
 * subobject still models the inheritance.
 *
 * False when the base cannot be split, leaving the caller to report the inherited case. [vfptr] is the
 * pointer put in, to the class's own vftable unless a secondary's.
 */
fun DtmRegistry.splitBase(
    structDt: Structure,
    classPath: List<String>,
    vptrOffset: Int,
    baseComp: DataTypeComponent?,
    vfptr: DataType = ownVfptr(classPath),
    /** A vptr's size: the data organization's, unless that has none of its own (an archive with no architecture). */
    ptr: Int = dataOrganization.pointerSize,
): Boolean {
    val className = classPath.last()
    val baseDt = baseComp?.dataType as? Structure ?: return false
    val vptrInBase = vptrInBase(baseDt, vptrOffset - baseComp.offset)
    // Ghidra's DWARF import lays a base with virtual bases as its non-virtual part, in a component shorter than
    // the base's struct.
    val split = splitAround(minOf(baseDt.length, baseComp.length), vptrInBase, ptr) ?: return false
    val baseOff = baseComp.offset
    val tailFrom = vptrInBase + ptr

    // The base's own fields first, so the runs below hold them by reference rather than a copy.
    val layouts = layoutsOf(baseDt)
    listOfNotNull(split.head, split.tail)
        .mapNotNull { ownSpan(baseDt, it) }
        .forEachIndexed { i, own ->
            val name = ClassNaming.FIELDS + "_tail".takeIf { i > 0 }.orEmpty()
            val run = baseFieldsRun(baseDt, own) ?: return@forEachIndexed
            // A runtime's layout stays as the archive has it: its deriving classes hold a copy.
            layouts.filterNot { it.isKnownLayout() }.forEach { embed(it, own, run, name) }
        }

    // A base sized past its vptr, whose fields its member objects only lay later, is as bare as one that is
    // nothing but it: a copy of its undefined bytes would never see them.
    val emptyTail = split.tail?.let { t -> baseDt.definedComponents.none { it.length > 0 && t.overlaps(it) } }
    val bareOnly = split.head == null && emptyTail != false
    val head = baseFieldsRun(baseDt, split.head)
    val tail = baseFieldsRun(baseDt, split.tail?.takeUnless { bareOnly })
    val bare = if (bareOnly) bareTail(baseDt, tailFrom, layouts) else null
    // Read before the replacements: the component is live, and the vfptr's once replaced.
    val (baseName, baseComment) = baseComp.fieldName to baseComp.comment
    return (head != null || tail != null || bare != null) && runCatching {
        head?.let { structDt.replaceAtOffset(baseOff, it, it.length, baseComp.fieldName, baseComp.comment) }
        structDt.replaceAtOffset(baseOff + vptrInBase, vfptr, vfptr.length, ClassUtils.VFPTR, "vtable pointer")
        tail?.let {
            val name = if (head == null) baseComp.fieldName else "${baseComp.fieldName}_tail"
            structDt.replaceAtOffset(baseOff + tailFrom, it, it.length, name, baseComp.comment)
        }
        // Zero-length, where a tail run starts, so it goes in without moving what follows.
        bare?.let { structDt.insertAtOffset(baseOff + tailFrom, it, 0, baseName, baseComment) }
    }.onFailure {
        degradation("vfptr-split-failed", className, "${baseDt.name} at +$baseOff: ${it.message}")
    }.isSuccess
}

/**
 * [base] and, when it is a self-base ([ClassUtils.getBaseClassDataTypePath], `<Class>/!internal/<Class>`),
 * the class it copies: every struct that holds its fields.
 */
private fun DataTypeManager.layoutsOf(base: Structure): List<Structure> = listOfNotNull(
    base,
    base.categoryPath.parent?.parent
        ?.let { getDataType(it, base.name) as? Structure }
        ?.takeIf { ClassUtils.getBaseClassDataTypePath(it) == base.dataTypePath },
)

/**
 * The span of [run] holding [baseDt]'s own data members: everything in it but `{vfptr}` and the
 * base subobjects, which stay where the class's inheritance is read off, and any component that
 * crosses the run's edge. The whole run when it holds none, so the base and its deriving classes
 * hold one struct. Null when there are no own
 * members, or when one of those sits between two of them and no one struct can hold them alone.
 */
private fun ownSpan(baseDt: Structure, run: IntRange): IntRange? {
    val inRun = baseDt.definedComponents.filter(run::holds)
    fun DataTypeComponent.isKept() = isBaseField() || fieldName == ClassUtils.VFPTR
    val own = inRun.filterNot { it.isKept() }.ifEmpty { return null }
    val kept = inRun.filter { it.isKept() } + baseDt.definedComponents.filter { run.overlaps(it) && !run.holds(it) }
    if (kept.isEmpty()) return run
    val span = own.minOf { it.offset }..<own.maxOf { it.offset + it.length }
    return span.takeUnless { kept.any { span.overlaps(it) } }
}

/**
 * Put [run] in [layout] over [span], in place of the fields it copies: the base then reads its own
 * fields through the struct every deriving class embeds, so an edit to one is an edit to all of
 * them and they cannot drift. A span whose edge falls inside a component of [layout] is left alone,
 * since embedding over it would drop that component, and so is a packed [layout], which clearing
 * a component shrinks (Ghidra's own `ClassTypeInfoStructure`).
 */
private fun DtmRegistry.embed(layout: Structure, span: IntRange, run: Structure, name: String) {
    if (layout.isPackingEnabled) return
    if (layout.getComponentAt(span.first)?.dataType?.dataTypePath == run.dataTypePath) return
    val (inside, crossing) = layout.definedComponents.filter(span::overlaps).partition(span::holds)
    if (crossing.isNotEmpty()) {
        degradation(
            "fields-run-unshared",
            layout.name,
            "${run.name}: ${crossing.first().fieldName} crosses its edge",
        )
        return
    }
    runCatching {
        // By ordinal, last first: clearing by offset would take a zero-length base there too.
        inside.sortedByDescending { it.ordinal }.forEach { layout.clearComponent(it.ordinal) }
        layout.replaceAtOffset(span.first, run, run.length, name, "own fields, shared with deriving classes")
    }.onFailure { degradation("fields-run-unshared", layout.name, "${run.name}: ${it.message}") }
}

/**
 * What is left of [base], nothing but its vptr, past [from], once the deriving class owns that: its tail, laid
 * zero-length after the vptr, so the `_base_` component still names the base the class derives from. It holds by
 * reference what the base holds there, as a run copied off any base does ([baseFieldsRun]): the empty runs of the
 * base's own bases, then the run of its own fields, which the base holds too ([embedBare]) and grows when it grows
 * past its end ([ghicpp.sizeClassStruct], [placeMember]). Packed, so each of them follows the one before as it
 * grows. With no base of its own there, the tail is that run itself. [layouts] hold the base.
 */
private fun DtmRegistry.bareTail(base: Structure, from: Int, layouts: List<Structure>): Structure {
    val there = base.definedComponents.filter { it.offset == from && it.length == 0 }
    val inherited = there.filter { it.isBaseField() }
    val tailName = "${base.name}${ClassNaming.FIELDS}_${from}_$from"
    val ownName = if (inherited.isEmpty()) tailName else "${base.name}${ClassNaming.FIELDS}_own_${from}_$from"
    val own = there.firstOrNull { base.isOwnFields(it) }?.dataType as? Structure ?: emptyRun(base, ownName)
    layouts.forEach { embedBare(it, from, own) }
    generateSequence(runSource(base)?.let { (src, at) -> src to at + from }) { (run, at) ->
        runSource(run)?.let { (src, shift) -> src to at + shift }
    }.take(MAX_RUN_DEPTH).forEach { (src, at) -> embedBare(src, at, own) }
    if (inherited.isEmpty() || own.name == tailName) return own
    val description = "${base.name} as a base subobject: its bases' and its own fields"
    return getOrRegister<Structure>(base.categoryPath.at(tailName)) {
        emptyStruct(base.categoryPath, tailName, description).apply {
            inherited.forEach { add(it.dataType, it.fieldName, it.comment) }
            add(own, ClassNaming.FIELDS, "own fields, shared with deriving classes")
        }
    }
}

/**
 * The base [run] is a run of ([baseFieldsRun]), with where the run starts in it: a base split again, as around a
 * second vptr a deriving class takes over, is that run. Null for a struct that is none.
 */
private fun DataTypeManager.runSource(run: Structure): Pair<Structure, Int>? {
    val (base, from) = RUN_NAME.matchEntire(run.name)?.destructured ?: return null
    val src = getDataType(run.categoryPath, base) as? Structure ?: return null
    return src to from.toInt()
}

/** An empty run of [base]'s own fields, named [name]. */
private fun DtmRegistry.emptyRun(base: Structure, name: String) = getOrRegister<Structure>(base.categoryPath.at(name)) {
    emptyStruct(base.categoryPath, name, "${base.name}'s own fields, none yet past the vptr")
}

// Unpacked, an empty struct is one not yet defined, which a component holds as a byte. Growing it unpacks it
// ([stretch]).
private fun DataTypeManager.emptyStruct(category: CategoryPath, name: String, description: String) =
    StructureDataType(category, name, 0, this).apply {
        this.description = description
        isPackingEnabled = true
    }

/** [run], a [bareTail] run, laid zero-length at [at] in [base] as its own fields, unless it is there already. */
private fun DtmRegistry.embedBare(base: Structure, at: Int, run: Structure) {
    if (base.isPackingEnabled || base.definedComponents.any { it.dataType == run }) return
    runCatching { base.insertAtOffset(at, run, 0, ClassNaming.FIELDS, "own fields, shared with deriving classes") }
        .onFailure { degradation("fields-run-unshared", base.name, "${run.name}: ${it.message}") }
}

/**
 * One contiguous run of [baseDt]'s bytes, in [range], as a struct: the base subobject's
 * fields with the vptr word taken out. Null when there is none or it is empty. Shared by every class deriving from
 * that base, so one extra type per polymorphic class rather than one per inheritance edge. A run
 * that is exactly the base's own fields is also the struct the base holds them in ([embed]).
 *
 * The bounds are in the name: the registry caches on (category, name) alone, so two runs of one
 * base differing only in extent would collide.
 */
private fun DtmRegistry.baseFieldsRun(baseDt: Structure, range: IntRange?): Structure? {
    if (range == null || range.isEmpty()) return null
    val (from, to) = range.first to range.last + 1
    val name = "${baseDt.name}${ClassNaming.FIELDS}_${from}_$to"
    return getOrRegister<Structure>(baseDt.categoryPath.at(name)) {
        StructureDataType(baseDt.categoryPath, name, to - from, this).apply {
            description = "${baseDt.name} as a base subobject (+$from..$to): its fields " +
                "without the vptr the deriving class now owns"
            for ((at, it) in baseDt.partsIn(range)) {
                runCatching {
                    if (it.length == 0) {
                        insertAtOffset(at - from, it.dataType, 0, it.fieldName, it.comment)
                    } else {
                        replaceAtOffset(at - from, it.dataType, it.length, it.fieldName, it.comment)
                    }
                }
            }
        }
    }
}

/**
 * This base's components in [range], by offset, with a base subobject or own `_fields` run that crosses its edge opened
 * into its own. A deriving class can lay the base in fewer bytes than its struct, reusing its tail padding, and a base
 * with no vftable of its own keeps its vptr in its own base, so a split around it starts inside that base.
 */
private fun Structure.partsIn(range: IntRange): List<Pair<Int, DataTypeComponent>> = definedComponents.flatMap { c ->
    val inner = c.dataType as? Structure
    when {
        range.holds(c) -> listOf(c.offset to c)

        inner != null && range.overlaps(c) && (c.isBaseField() || isOwnFields(c)) ->
            inner.partsIn(range.first - c.offset..range.last - c.offset).map { (at, f) -> c.offset + at to f }

        else -> emptyList()
    }
}

/** How many runs of runs [splitBase] follows back to the base they are cut from. */
private const val MAX_RUN_DEPTH = 4

/** A run's name, `<Base>_fields_<from>_<to>` ([splitBase]): the base, and where in it the run starts. */
private val RUN_NAME = Regex("(.+)${ClassNaming.FIELDS}_(\\d+)_\\d+")

/**
 * `<Class>_vftable` under `/ClassDataTypes/<ns>/<Class>/`, the function-pointer array `{vfptr}` points
 * at, where `RecoveredClassHelper` and shift-S round-trip expect it. [classPath] is the class's
 * namespace path, the class itself last. Empty until the class pass fills it.
 */
fun DtmRegistry.vftableOf(classPath: List<String>) = ClassNaming.vftablePath(classPath).let { dtPath ->
    getOrRegister<Structure>(dtPath) {
        StructureDataType(dtPath.categoryPath, dtPath.dataTypeName, 0, this)
    }
}

/** A `{vfptr}` to [vftableOf]'s struct: the function-pointer array at the vtable's address point, not the record. */
fun DtmRegistry.ownVfptr(classPath: List<String>): Pointer = PointerDataType.getPointer(vftableOf(classPath), this)

/**
 * Where the vptr a deriving class says is [expected] bytes into [base] sits *within* it, read off the base: there
 * where the base holds one, its own or a base subobject's, else at its first (gcc 2.x appends it after the
 * fields), else, where polymorphism was never proven, at [expected].
 */
fun vptrInBase(base: Structure, expected: Int): Int =
    expected.takeIf { base.holdsVfptrAt(it) } ?: base.vfptrOffset() ?: expected

/** What a vptr leaves of a base subobject: the fields before it and the fields after it. */
data class BaseSplit(val head: IntRange?, val tail: IntRange?)

/**
 * The runs a vptr at [vptrInBase] leaves of a [baseLength]-byte base. Null when the pointer does not
 * fit inside the base. Both runs are null when it covers the base whole, an interface's: the deriving
 * class still takes the vptr over, and keeps an empty `_base_` to name the base by.
 *
 * One run is empty whenever the vptr is at the start (Itanium) or the end (gcc 2.x at depth 1),
 * which keeps the subobject a single `_base_` component. Deeper in a gcc 2.x chain both are real:
 * `TiXmlElement` inherits `location`/`userData` before the vptr and `value` after.
 */
fun splitAround(baseLength: Int, vptrInBase: Int, ptrSize: Int): BaseSplit? {
    if (vptrInBase < 0 || vptrInBase + ptrSize > baseLength) return null
    val head = (0..<vptrInBase).takeUnless { it.isEmpty() }
    val tail = (vptrInBase + ptrSize..<baseLength).takeUnless { it.isEmpty() }
    return BaseSplit(head, tail)
}

/**
 * Where a polymorphic class's `{vfptr}` comes from, which decides whether a virtual call resolves to
 * a named slot or overruns into `vfptr[N]`. Whatever laid the class: the debug-info import, or a class pass
 * off the RTTI ([ghicpp.recover.ClassStructFiller]).
 *
 * The vptr sits inside a base subobject, so a derived class can only carry a pointer to
 * its **own** vftable if something gives way, and the static type of that field is what the
 * decompiler indexes. With one shared field typed `<Root>_vftable *`, every derived slot lands past
 * the end of the root's table: `xmltest_gcc421` renders 31 of its 40 virtual calls as
 * `vfptr[4].~TiXmlBase` and never mentions a derived vftable type at all.
 *
 * A third shape exists: Ghidra's own `RecoveredClassHelper` expands the base subobject away
 * entirely and puts `vftablePtr` at offset 0, trading the `_base_` component for the pointer.
 */
enum class VfptrModel {
    /** One `{vfptr}` on the root of each hierarchy, inherited through `_base_`. Derived slots overrun. */
    INHERITED,

    /**
     * Each polymorphic class owns a `{vfptr}` typed to its own vftable, and embeds the base holding the
     * vptr as that base's fields *without* it — one extra struct per polymorphic base, shared by every
     * class that derives from it. Keeps the `_base_` subobject component that [ClassNaming.baseFieldName]
     * models inheritance with.
     */
    SPLIT_BASE,

    ;

    companion object {
        /** The option choosing the model, under one name and default for the debug-info import and each class pass. */
        val OPTION = EnumOption(
            "Virtual function pointer model",
            "Where a polymorphic class's {vfptr} comes from. INHERITED keeps one on the root of each " +
                "hierarchy, shared through the base subobject — derived slots then sit past the end of " +
                "the root's vftable and virtual calls render as vfptr[N].field. SPLIT_BASE gives every " +
                "polymorphic class its own {vfptr} typed to its own vftable, embedding the base that holds " +
                "the vptr as that base's fields without it, so virtual calls resolve to named slots.",
            SPLIT_BASE,
        )
    }
}
