package ghicpp.hierarchy

import ghicpp.*
import ghicpp.ClassHierarchyRecords.Companion.readClassRecord
import ghicpp.ClassHierarchyRecords.Companion.writeClassEdit
import ghicpp.MemberAttrs.Companion.memberAttrs
import ghicpp.abi.SlotTable
import ghicpp.abi.slotTables
import ghicpp.hierarchy.ClassHierarchy.*
import ghicpp.recover.MethodClassPass
import ghicpp.recover.MethodFieldPass
import ghicpp.recover.ParameterTypePass
import ghidra.app.util.NamespaceUtils
import ghidra.program.model.data.Category
import ghidra.program.model.data.CategoryPath
import ghidra.program.model.data.DataTypeComponent
import ghidra.program.model.data.Structure
import ghidra.program.model.gclass.ClassUtils
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidra.program.model.listing.VariableUtilities
import ghidra.program.model.symbol.Namespace
import ghidra.program.model.symbol.SourceType
import ghidra.program.model.symbol.SymbolType
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink

sealed interface Drop {
    data class MoveBase(val detach: BaseEdit?, val attach: BaseEdit? = null) : Drop
    data class Illegal(val reason: String) : Drop

    // From one class's bases to another's: two edits, the removal first.
    val edits get() = (this as? MoveBase)?.run { listOfNotNull(detach, attach) }.orEmpty()
    val error get() = (this as? Illegal)?.reason
}

/** Why the namespace at [from] can't move under the one at [to], or null when it can. */
fun checkNamespaceMove(from: List<String>, to: List<String>): String? = when {
    to == from.dropLast(1) -> "${from.joinToString("::")} is already there"
    to.startsWith(from) -> "a namespace can't move into itself"
    else -> null
}

/**
 * A change to [of]'s bases that a drag in the Class Hierarchy window asks for: drop [removed] and
 * add [added], either one alone. Both at once is a move within one class: the new clause takes the old
 * one's place in the base list.
 */
data class BaseEdit(val of: ClassView, val removed: BaseRef?, val added: ClassView? = null)

/** An edit of [owner]'s base clause [edge] that keeps its base, to spell it anew; null for a base with no class. */
fun ClassHierarchy.reclause(owner: ClassView, edge: BaseRef): BaseEdit? =
    this[edge]?.takeIf { owner.origin != Origin.LIBRARY && edge in owner.bases }?.let { BaseEdit(owner, edge, it) }

/** Whether this keeps the base it removes, only spelling its clause anew. */
val BaseEdit.isReclause get() = added != null && removed?.targetId == added.id

/**
 * The edits a drop in the Class Hierarchy window asks for: [owner] gains [base], and [removedFrom] loses
 * [edge], the clause that put the dropped node where it was. [removedFrom] is null when copying or when
 * the node was filed under its namespace; it is [owner] itself when the clause moves within one class,
 * where the new base takes the old one's place. [base] null (a drop on the root or a namespace) only
 * removes, and [owner] then just names the dragged class.
 */
fun ClassHierarchy.planDrop(owner: ClassView, base: ClassView?, removedFrom: ClassView?, edge: BaseRef?): Drop {
    val replaced = edge.takeIf { removedFrom?.id == owner.id }
    return when {
        base == null && removedFrom != null -> Drop.MoveBase(BaseEdit(removedFrom, edge))

        base == null -> Drop.Illegal("${owner.qualifiedName} has no base here to remove")

        owner.origin == Origin.LIBRARY -> Drop.Illegal("${owner.qualifiedName} is only imported")

        owner.id == base.id -> Drop.Illegal("a class can't be its own base")

        derivesFrom(base, owner) -> Drop.Illegal(
            "${base.qualifiedName} derives from ${owner.qualifiedName}: drop it on the root or a common base first",
        )

        owner.bases.any { it.targetId == base.id && it != replaced } ->
            Drop.Illegal("${owner.qualifiedName} already derives from ${base.qualifiedName}")

        else -> Drop.MoveBase(
            removedFrom?.takeIf { it.id != owner.id }?.let { BaseEdit(it, edge) },
            BaseEdit(owner, replaced, base),
        )
    }
}

/** Whether [cls] is [ancestor] or derives from it, through the bases the program has classes for. */
internal fun ClassHierarchy.derivesFrom(cls: ClassView, ancestor: ClassView): Boolean {
    val seen = mutableSetOf<Long>()
    val todo = ArrayDeque(listOf(cls))
    while (todo.isNotEmpty()) {
        val c = todo.removeFirst()
        if (c.id == ancestor.id) return true
        if (seen.add(c.id)) c.bases.mapNotNull(::get).forEach(todo::add)
    }
    return false
}

/** Who stated each of a class's bases, or for a class that lists none, who stated that it has none. */
private val ClassView.baseSources
    get() = bases.map { it.source }.ifEmpty { listOf(if (basesEdited) SourceType.USER_DEFINED else origin.baseSource) }

/** What a class's bases come from when that is worth a warning before changing them: null if nothing solid. */
internal fun ClassView.solidSource(): String? = origin.source.takeIf { SourceType.IMPORTED in baseSources }

/** Whether the binary or the user stated all of a class's bases, so that none is a guess or unknown. */
internal val ClassView.basesStated get() = baseSources.all { it.isStated }

/** What ties [member] to its class when that is worth a warning before moving it: null if nothing does. */
fun Program.memberSource(member: Member): String? = when {
    memberAttrs(member.address)?.source == SourceType.IMPORTED ->
        ClassRecordSource.describing(this)?.name ?: "an import"

    symbolTable.getSymbols(member.address).any { it.name.startsWith("_Z") || it.name.startsWith("?") } ->
        "its mangled name"

    else -> null
}

/**
 * Sets [owner]'s bases to [bases], by hand ([ClassHierarchyRecords.EDITS]): the class then shows these
 * whatever its debug info or typeinfo say.
 */
fun Program.setBases(owner: ClassView, bases: List<BaseRef>) {
    val entries = bases.map {
        ClassHierarchyRecords.Base(
            it.targetId,
            it.name.takeIf { _ -> it.targetId == null },
            it.isVirtual,
            it.access ?: Access.PUBLIC,
            it.offset,
            it.source,
        )
    }
    writeClassEdit(owner.id, ClassHierarchyRecords.Entry(owner.structId, entries))
}

/** [this] applied to its owner's bases, [added] spelled as [clause] gives it. */
fun BaseEdit.bases(clause: BaseRef?): List<BaseRef> {
    val kept = of.bases.toMutableList()
    val at = removed?.let(kept::indexOf)?.takeIf { it >= 0 }
    at?.let(kept::removeAt)
    if (clause != null) kept.add(at ?: kept.size, clause)
    return kept
}

/** What [base] takes up embedded in a deriving class: its self-base, else its struct. Null for an empty one. */
fun Program.embeddingOf(base: ClassView): Structure? {
    val struct = base.structId?.let(dataTypeManager::getDataType) as? Structure ?: return null
    // Where ClassUtils.getSelfBaseType (11.1+) looks: the self-base sits at its base-class path.
    val selfBase = dataTypeManager.getDataType(ClassUtils.getBaseClassDataTypePath(struct)) as? Structure
    return (selfBase ?: struct).takeUnless { it.isZeroLength }
}

/** [cls]'s struct, if it has one to place a base in. */
internal fun Program.structOf(cls: ClassView): Structure? =
    cls.structId?.let(dataTypeManager::getDataType) as? Structure

/**
 * The fields of [cls]'s struct that [base] placed at [offset] would overwrite. Not the class's own
 * `{vfptr}` where the base holds one at the same place: [placeBase] keeps it, splitting the base around it.
 */
fun Program.overwrittenBy(cls: ClassView, base: ClassView, offset: Int): List<DataTypeComponent> {
    val struct = structOf(cls) ?: return emptyList()
    val part = embeddingOf(base) ?: return emptyList()
    val kept = struct.vfptrKeptOver(part, offset)
    return struct.componentsOverlapping(offset, part.length)
        .filterNot { it.offset == offset && it.dataType.isEquivalent(part) }
        .filterNot { it.offset == kept?.offset }
}

/**
 * This struct's own `{vfptr}` that [part] laid at [offset] would cover with a vptr of its own, at the same
 * place: the class owns its vptr ([ghicpp.VfptrModel.SPLIT_BASE]'s shape), so the base splits around it.
 */
private fun Structure.vfptrKeptOver(part: Structure, offset: Int): DataTypeComponent? =
    componentsOverlapping(offset, part.length).firstOrNull {
        it.fieldName == ClassUtils.VFPTR && it.offset >= offset && part.holdsVfptrAt(it.offset - offset)
    }

/**
 * Embeds [base] in [cls]'s struct at [offset], over whatever is there, growing the struct to hold it.
 * Named as the import names a base field: `_base_` alone while the class has one base, else
 * `_base_<Base>` (`_vbase_` for a virtual one), and a lone `_base_` already there takes its type's name
 * once [baseCount] makes it one of several. Where the class owns the `{vfptr}` the base's vptr would cover,
 * the base goes in split around it, as its `<Base>_fields_…` runs. A packed struct is unpacked first, each field
 * kept at its offset. Returns whether it placed the base. [sink] gets why not, as a `base-not-placed` warning, and
 * what splitting the base degraded.
 */
fun Program.placeBase(
    cls: ClassView,
    base: ClassView,
    offset: Int,
    isVirtual: Boolean,
    baseCount: Int,
    sink: DiagnosticSink,
): Boolean {
    fun notPlaced(why: String): Boolean {
        sink.warn("base-not-placed", why)
        return false
    }
    val struct = structOf(cls) ?: return notPlaced("${cls.qualifiedName} has no struct")
    val part = embeddingOf(base) ?: return notPlaced("${base.qualifiedName} has no struct with data")
    // Ghidra's DWARF import packs a class struct whenever packing reproduces the DWARF's offsets.
    struct.isPackingEnabled = false
    if (baseCount > 1) {
        struct.definedComponents.filter {
            it.fieldName == ClassNaming.BASE_PREFIX || it.fieldName == ClassNaming.VBASE_PREFIX
        }.forEach { it.fieldName += it.dataType.name.substringBefore(ClassNaming.FIELDS + "_") }
    }
    val name = ClassNaming.baseFieldName(isVirtual, base.name, baseCount)
    val comment = (if (isVirtual) "virtual " else "") + "base, placed by hand"
    // A class owning its vptr keeps it: the base goes in as its fields around it, as a class pass splits it.
    val kept = struct.vfptrKeptOver(part, offset)?.let { it.offset to it.dataType }
    val laid = struct.lay(offset, part, name, comment)
    // Where it can't be (no fields either side of the vptr), the base stays whole and its vptr serves, as
    // a class pass leaves it.
    kept?.let { (at, vfptr) ->
        DtmRegistry(dataTypeManager, sink).splitBase(struct, listOf(cls.name), at, laid, vfptr)
    }
    return true
}

/**
 * Renames the field of [cls]'s struct holding [base] for its new virtuality, leaving the layout as it is:
 * the field the base's struct or self-base takes, or, split around the class's own vfptr, its
 * `<Base>_fields_…` run. False when no field holds it.
 */
internal fun Program.respellBase(cls: ClassView, base: ClassView, isVirtual: Boolean, baseCount: Int): Boolean {
    val struct = structOf(cls) ?: return false
    val part = embeddingOf(base)
    val runs = base.name + ClassNaming.FIELDS + "_"
    val field = struct.definedComponents.firstOrNull {
        (part != null && it.dataType.isEquivalent(part)) || it.dataType.name.startsWith(runs)
    } ?: return false
    field.fieldName = ClassNaming.baseFieldName(isVirtual, base.name, baseCount)
    return true
}

/** Moves [member]'s symbol into [target]'s namespace. Throws what Ghidra does (a name taken there). */
fun Program.moveMember(member: Member, target: ClassView) {
    val ns = resolve(target) ?: error("no namespace for ${target.qualifiedName}")
    val sym = member.symbolId?.let(symbolTable::getSymbol) ?: error("no symbol for ${member.name}")
    sym.setNameAndNamespace(sym.name, ns, sym.source.takeUnless { it == SourceType.DEFAULT } ?: SourceType.USER_DEFINED)
}

/**
 * Moves [func] into the class at [path] (`ns::Cls`, from the global namespace) and makes it a method of that
 * class ([makeMethod]). Returns the class, and throws what Ghidra throws for a bad path or a taken name.
 *
 * A missing class is created, and a plain namespace at [path] becomes a class. A class with no struct gets an
 * empty one ([stubClassStruct]), so that `this` has a type.
 */
fun Program.moveIntoClass(func: Function, path: String): GhidraClass {
    val ns = NamespaceUtils.createNamespaceHierarchy(path, globalNamespace, this, SourceType.USER_DEFINED)
        ?: error("no namespace at $path")
    val cls = ns as? GhidraClass ?: NamespaceUtils.convertNamespaceToClass(ns)
    stubClassStruct(cls)
    if (func.parentNamespace != cls) func.setParentNamespace(cls)
    func.makeMethod()
    return cls
}

fun Program.resolve(cls: ClassView) = classWithId(cls.id)

/** The functions [this] holds, its thunks and imports aside. */
internal fun GhidraClass.methods(): List<Function> = children
    .filter { it.symbolType == SymbolType.FUNCTION && !it.isExternal }
    .mapNotNull { symbol.program.functionManager.getFunctionAt(it.address)?.takeUnless(Function::isThunk) }
    .toList()

/**
 * [methods] except those only [this]'s tables for a base hold. Those may take `this` at that base's vptr, so their
 * offsets go by the base.
 */
internal fun GhidraClass.ownMethods() = methods() - adjustedThis()

/** The functions only [this]'s tables for a base hold. */
private fun GhidraClass.adjustedThis(): Set<Function> {
    val program = symbol.program
    val (own, forBases) = slotTables().partition { it.base == null }
    fun held(tables: List<SlotTable>) = tables.flatMap { it.pfns }.mapNotNullTo(mutableSetOf()) {
        runCatching { program.pointerAt(it) }.getOrNull()?.let(program.functionManager::getFunctionAt)?.orThunked
    }
    return held(forBases) - held(own)
}

/** The function at [m]'s address, when it is a function member. */
internal fun Program.functionOf(m: Member): Function? = m.takeIf { it.kind == MemberKind.FUNCTION }
    ?.let { functionManager.getFunctionAt(it.address) }

/**
 * Types the fields of each class in [targets] from the methods paired with it, or from all of its own methods when
 * those are null, and returns how many it typed. [sink] gets each one, as `member-pointer-typed` or `field-typed`,
 * and the warnings. A field that holds a known class's object becomes a pointer to
 * that class ([MethodClassPass.typeFields]). The methods' parameters then take the classes of the objects their
 * callers pass ([ParameterTypePass]), each logged as `parameter-typed` and counted too. Last, the loads and stores
 * through `this` type the class's own fields ([MethodFieldPass.typeFields]), so a field a typed parameter is
 * stored in takes its type. Only fields still undefined and parameters still open change, so a type set by hand
 * stays.
 */
internal fun Program.typeFields(
    targets: List<Pair<ClassView, List<Function>?>>,
    monitor: TaskMonitor,
    sink: DiagnosticSink,
): Int {
    val methods = targets.flatMap { (cls, fs) -> fs ?: resolve(cls)?.ownMethods().orEmpty() }.toSet()
    val callers = methods.callers()
    return MethodClassPass(this, sink).typeFields(methods, monitor) +
        ParameterTypePass(this, sink).run(callers, monitor, callees = methods) +
        MethodFieldPass(this, sink).typeFields(methods, monitor, keepTyped = true)
}

/**
 * Rename [cls] to [newName] in [this], and everything spelled after it:
 *
 * - its namespace, which the class record and member attributes key by id, not name;
 * - its constructors and destructors (`Old`, `~Old`, every variant);
 * - its struct, its self-base (`…/Old/!internal/Old`) and their `Old_fields_…` runs, and each
 *   category whose trailing path is the class's (`/ClassDataTypes/…/Old`, a DWARF or Ghidra `…/Old`),
 *   so the vftable structs and nested classes' types follow it;
 * - its own fields' `Old_data…` structs;
 * - its vftable structs (`Old_vftable…`), and its derived classes' `vftable_for_Old` labels, their
 *   `…_vftable_for_Old` structs and `_base_Old` / `_vbase_Old` fields.
 *
 * Throws what renaming the namespace throws (a bad or taken name), before anything changes. [sink] gets each
 * rename as `class-renamed`, besides what [relocateNamespace] logs. Anything else that can't take its new name (a
 * datatype already so named) keeps the old one, with a `class-not-renamed` warning.
 */
fun Program.renameClass(
    hierarchy: ClassHierarchy,
    cls: ClassView,
    newName: String,
    sink: DiagnosticSink,
    monitor: TaskMonitor,
) {
    val ns = resolve(cls) ?: return sink.warn("class-not-renamed", "${cls.qualifiedName} has no class namespace")
    val old = ns.name
    if (newName == old) return
    fun attempt(what: String, to: String, rename: (String) -> Unit) {
        runCatching { rename(to) }
            .onSuccess { sink.debug("class-renamed", "$what -> $to") }
            .onFailure { sink.warn("class-not-renamed", "$what: ${it.message}") }
    }

    val structors = setOf(old, "~$old")
    val struct = cls.structId?.let(dataTypeManager::getDataType) as? Structure
    // Its "self-base", `…/Old/!internal/Old`: its category follows the rename, its name doesn't.
    val selfBase = struct?.let { dataTypeManager.getDataType(ClassUtils.getBaseClassDataTypePath(it)) }
    // The namespace, and the categories filed by its path (`/ClassDataTypes/…/Old`, `…/Old/!internal`).
    relocateNamespace(ns, ns.parentNamespace, sink, monitor, newName)
    for (sym in ns.children.filter { it.name in structors }.toList()) {
        attempt(sym.name, sym.name.replaceFirst(old, newName)) { sym.setName(it, SourceType.USER_DEFINED) }
    }

    struct?.let { attempt(it.pathName, newName) { name -> it.name = name } }
    selfBase?.let { attempt(it.pathName, newName) { name -> it.name = name } }
    // A split base's field runs, `Old_fields_<from>_<until>`, beside the struct and the self-base.
    val fieldsPrefix = old + ClassNaming.FIELDS + "_"
    listOfNotNull(struct, selfBase).mapNotNull { dataTypeManager.getCategory(it.categoryPath) }.distinct()
        .flatMap { it.dataTypes.filter { dt -> dt.name.startsWith(fieldsPrefix) } }
        .forEach { dt -> attempt(dt.pathName, newName + dt.name.removePrefix(old)) { dt.name = it } }

    renameData(ns, struct, old, newName, ::attempt)

    // Old_vftable, Old_vftable_for_Base, Old_vftable1: in the (renamed) class's category.
    val vftablePrefix = ClassNaming.vftableName(old)
    dataTypeManager.getCategory(ClassNaming.vftableCategory(ns))?.dataTypes.orEmpty()
        .filter { it.name.startsWith(vftablePrefix) }
        .forEach { dt ->
            val to = ClassNaming.vftableName(newName) + dt.name.removePrefix(vftablePrefix)
            attempt(dt.pathName, to) { dt.name = it }
        }

    // What derived classes name after it.
    for (d in hierarchy.derivedOf(cls).map { it.cls }) renameInDerived(d, old, newName, ::attempt)
}

/**
 * Renames [old]'s own fields' structs, `Old_data` or `Old_data_0x18`…, in its (renamed) class's category.
 * The fields holding them are `_data…`, named for no class, but those of its [struct] an earlier version
 * named as their structs are renamed with them.
 */
private fun Program.renameData(
    ns: Namespace,
    struct: Structure?,
    old: String,
    newName: String,
    attempt: (String, String, (String) -> Unit) -> Unit,
) {
    val dataName = old + ClassNaming.DATA
    fun isData(name: String?) = name == dataName || name?.startsWith(dataName + "_") == true
    dataTypeManager.getCategory(ClassNaming.vftableCategory(ns))?.dataTypes.orEmpty()
        .filter { isData(it.name) }
        .forEach { dt -> attempt(dt.pathName, newName + dt.name.removePrefix(old)) { dt.name = it } }
    struct?.definedComponents.orEmpty().filter { isData(it.fieldName) }.forEach { c ->
        attempt("${struct?.pathName}.${c.fieldName}", newName + c.fieldName.removePrefix(old)) { c.fieldName = it }
    }
}

/**
 * In derived class [d], rename what is named after its base [old]: `vftable_for_Old` labels and structs,
 * `_base_Old` and `_vbase_Old` fields.
 */
private fun Program.renameInDerived(
    d: ClassView,
    old: String,
    newName: String,
    attempt: (String, String, (String) -> Unit) -> Unit,
) {
    val dns = resolve(d) ?: return
    symbolTable.getSymbols(ClassNaming.vftableForLabel(old), dns).forEach { sym ->
        attempt(sym.getName(true), ClassNaming.vftableForLabel(newName)) { sym.setName(it, SourceType.USER_DEFINED) }
    }
    dataTypeManager.getCategory(ClassNaming.vftableCategory(dns))?.dataTypes.orEmpty()
        .filter { it.name.endsWith(ClassNaming.FOR_INFIX + old) }
        .forEach { dt -> attempt(dt.pathName, dt.name.removeSuffix(old) + newName) { dt.name = it } }
    val dStruct = d.structId?.let(dataTypeManager::getDataType) as? Structure ?: return
    for (c in dStruct.definedComponents) {
        val prefix = listOf(ClassNaming.BASE_PREFIX, ClassNaming.VBASE_PREFIX).firstOrNull { c.fieldName == it + old }
            ?: continue
        attempt("${dStruct.pathName}.${c.fieldName}", prefix + newName) { c.fieldName = it }
    }
}

/**
 * Moves [ns] under [newParent] as [newName], and what is filed by its path with it. Ghidra finds a
 * class's data by namespace path: its vftables under `/ClassDataTypes/<path>/`, DWARF's types under
 * `/DWARF/<path>/`, a class's own category (self-base, field runs) at `<struct category>/<Class>/`,
 * and its struct in a category ending with its parent namespace's path
 * (`DataTypeUtilities.findExistingClassStruct`, which types `this`). So every category ending in the
 * old path moves to the new one, and each class's struct that no longer sits where Ghidra looks for
 * it moves to where it does.
 *
 * Throws what moving or renaming the namespace throws (a name taken there, a namespace into itself),
 * before anything changes. [sink] gets the move and each category or struct moved with it as `namespace-moved`.
 * Anything else that can't move keeps its place, with a `namespace-not-moved` warning.
 */
fun Program.relocateNamespace(
    ns: Namespace,
    newParent: Namespace,
    sink: DiagnosticSink,
    monitor: TaskMonitor,
    newName: String = ns.name,
) {
    val oldPath = ns.path
    // Each class at or under it, with its struct and its path now.
    val classes = ns.nestedNamespaces().filterIsInstance<GhidraClass>()
        .map { it to structOf(it) }.toList()
    val oldPaths = classes.associate { (c, _) -> c.id to c.path }

    if (ns.parentNamespace != newParent) ns.parentNamespace = newParent
    if (ns.name != newName) ns.symbol.setName(newName, SourceType.USER_DEFINED)
    val newPath = ns.path
    if (newPath == oldPath) return
    sink.debug("namespace-moved", oldPath.joinToString("::") + " -> " + newPath.joinToString("::"))

    fun attempt(what: String, to: String, change: () -> Unit) {
        runCatching(change)
            .onSuccess { sink.debug("namespace-moved", "$what -> $to") }
            .onFailure { sink.warn("namespace-not-moved", "$what: ${it.message}") }
    }
    relocateCategories(oldPath, newPath, monitor, ::attempt)
    for ((cls, struct) in classes) {
        struct ?: continue
        val oldParent = oldPaths.getValue(cls.id).dropLast(1)
        val newParentPath = cls.path.dropLast(1)
        val elements = struct.categoryPath.pathElements.toList()
        if (newParentPath.isNotEmpty() && elements.endsWith(newParentPath)) continue
        val base = if (elements.endsWith(oldParent)) elements.dropLast(oldParent.size) else elements
        val target = (base + newParentPath).toCategoryPath()
        if (target != struct.categoryPath) attempt(struct.pathName, target.path) { struct.categoryPath = target }
    }
}

/**
 * Moves each category whose path ends with [oldPath] to end with [newPath] instead, deepest first.
 * A category whose path ends with a longer namespace path than [oldPath] is that other namespace's
 * (`/ClassDataTypes/other/Foo` for `other::Foo`, when `Foo` moves), and stays.
 */
private fun Program.relocateCategories(
    oldPath: List<String>,
    newPath: List<String>,
    monitor: TaskMonitor,
    attempt: (String, String, () -> Unit) -> Unit,
) {
    val matching = dataTypeManager.rootCategory.descendants().filter { c ->
        val elements = c.categoryPath.pathElements.toList()
        elements.endsWith(oldPath) && !isLongerNamespacePath(elements, oldPath.size)
    }.sortedByDescending { it.categoryPath.pathElements.size }.toList()
    for (category in matching) {
        val elements = category.categoryPath.pathElements.toList()
        val to = (elements.dropLast(oldPath.size) + newPath).toCategoryPath()
        attempt(category.categoryPathName, to.path) { moveCategory(category, to, monitor) }
    }
}

// Whether the category path's last [size] + 1 or more elements name a namespace the program has.
private fun Program.isLongerNamespacePath(elements: List<String>, size: Int) =
    (size + 1..elements.size).any { n -> namespaceAt(elements.takeLast(n))?.isGlobal == false }

private fun Program.moveCategory(category: Category, target: CategoryPath, monitor: TaskMonitor) {
    if (target.parent != category.categoryPath.parent) {
        dataTypeManager.createCategory(target.parent).moveCategory(category, monitor)
    }
    if (category.name != target.name) category.name = target.name
}

private fun Program.structOf(cls: GhidraClass): Structure? =
    readClassRecord().orEmpty()[cls.id]?.structId?.let(dataTypeManager::getDataType) as? Structure
        ?: VariableUtilities.findExistingClassStruct(cls, dataTypeManager)
