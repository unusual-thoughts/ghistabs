package ghicpp.dwarf

import ghicpp.Access
import ghicpp.ClassHierarchyRecords
import ghicpp.ClassHierarchyRecords.Companion.areClassesRecorded
import ghicpp.ClassHierarchyRecords.Companion.readClassRecord
import ghicpp.ClassHierarchyRecords.Companion.writeClassRecord
import ghicpp.ClassNaming
import ghicpp.ClassRecordSource
import ghicpp.MemberAttrs
import ghicpp.MemberAttrs.Companion.memberAttrs
import ghicpp.MemberAttrs.Companion.writeMember
import ghicpp.VirtKind
import ghicpp.nameSegments
import ghicpp.spelled
import ghidra.app.util.bin.format.dwarf.DIEAggregate
import ghidra.app.util.bin.format.dwarf.DWARFImportOptions
import ghidra.app.util.bin.format.dwarf.DWARFProgram
import ghidra.app.util.bin.format.dwarf.DWARFSourceInfo
import ghidra.app.util.bin.format.dwarf.DWARFTag
import ghidra.app.util.bin.format.dwarf.DWARFTag.*
import ghidra.app.util.bin.format.dwarf.DWARFUtil
import ghidra.app.util.bin.format.dwarf.attribs.DWARFAttributeId.*
import ghidra.app.util.bin.format.dwarf.sectionprovider.BaseSectionProvider
import ghidra.app.util.bin.format.dwarf.sectionprovider.CompressedSectionProvider
import ghidra.app.util.bin.format.dwarf.sectionprovider.DWARFSectionId
import ghidra.app.util.bin.format.dwarf.sectionprovider.DWARFSectionProviderFactory
import ghidra.program.model.data.CategoryPath
import ghidra.program.model.data.DataTypePath
import ghidra.program.model.data.Structure
import ghidra.program.model.gclass.ClassUtils
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.Namespace
import ghidra.program.model.symbol.SourceType
import ghidra.program.model.symbol.Symbol
import ghidra.program.model.symbol.SymbolIterator
import ghidra.program.model.symbol.SymbolType
import ghidra.util.task.TaskMonitor
import ghidrakt.options.IntOption
import ghidrakt.options.get
import ghidrakt.options.set
import ghidrakt.toClass

/**
 * How many classes and member functions [recordDwarfClasses] recorded, and whether it wrote the class record
 * ([first]) or only added to one another source, the stabs import, had written.
 */
data class DwarfClassCount(val classes: Int, val members: Int, val first: Boolean = true)

/**
 * The DWARF import of class records. Until [recordDwarfClasses] has run, a program with DWARF sections counts as
 * described by it unless another source wrote a class record. Afterwards it counts only if that wrote the record and
 * found a class. The DWARF of a
 * static C++ binary can be the C library's alone, and a stabs build can carry the DWARF of its startup code.
 */
class DwarfClassRecordSource : ClassRecordSource {
    override val name = "DWARF"

    override fun describes(program: Program) =
        program.dwarfClassesRecorded?.let { it > 0 } ?: (!program.areClassesRecorded() && program.hasDwarfSections)

    /**
     * Whether the program holds DWARF sections itself. [DWARFProgram.isDWARF] also says yes for a stripped ELF
     * whose build id could name a separate debug file, which is seldom at hand.
     */
    private val Program.hasDwarfSections
        get() = CompressedSectionProvider(BaseSectionProvider(this)).use {
            it.hasSection(*DWARFSectionId.MINIMAL_DWARF_SECTIONS)
        }

    override fun missingRecordHint(program: Program) =
        "no DWARF class record: the $ANALYZER analyzer has not run".takeIf { DWARFProgram.isDWARF(program) }

    companion object {
        /** The analyzer that records the classes, named here for the hint. */
        const val ANALYZER = "DWARF classes"
    }
}

/**
 * Whether [recordDwarfClasses] has run, and whether it wrote the class record: the classes it recorded when it wrote
 * the record first, 0 when something else had, -1 before it runs. DWARF sections alone don't say whose classes the
 * record holds: a stabs build's startup code and a static binary's libc carry DWARF of their own.
 */
private val RECORDED = IntOption(
    "DWARF classes recorded",
    "How many classes the DWARF classes analyzer wrote to the class record, 0 if another source wrote it first",
    -1,
)

/** How many classes [recordDwarfClasses] recorded when it wrote the record, 0 when it didn't; null if it hasn't run. */
val Program.dwarfClassesRecorded: Int?
    get() = getOptions(ClassHierarchyRecords.CATEGORY)[RECORDED].takeIf { it >= 0 }

/**
 * Records the classes [this] program's DWARF describes, as the stabs import records its own: each class's direct
 * bases in [ClassHierarchyRecords], and each member function's access, virtuality and cv-qualifiers in
 * [MemberAttrs]. A class that a record already describes, and a member whose attributes were stated already, keep
 * what they have. The base and vptr fields of each recorded class's struct take the names the class passes use.
 *
 * Ghidra's DWARF import keeps none of this. It lays each base as a `super_<Base>` field with no virtuality nor
 * access, drops a virtual base because its location is an expression that reads the vptr, and drops an empty base
 * whose field clashes with the first member.
 */
fun Program.recordDwarfClasses(monitor: TaskMonitor): DwarfClassCount {
    // Null when the DWARF a stripped binary's build id or debug link names is nowhere to be found.
    val sections = DWARFSectionProviderFactory.createSectionProviderFor(this, monitor)
    val count = sections?.let { DWARFProgram(this, DWARFImportOptions(), it) }?.use { prog ->
        prog.init(monitor)
        DwarfClassReader(prog).run {
            val old = readClassRecord().orEmpty()
            val entries = classEntries().filterKeys { it !in old }
            if (entries.isNotEmpty()) writeClassRecord(old + entries)
            DwarfClassCount(entries.size, recordMembers(), first = old.isEmpty())
        }
    } ?: DwarfClassCount(0, 0)
    getOptions(ClassHierarchyRecords.CATEGORY)[RECORDED] = if (count.first) count.classes else 0
    return count
}

private class DwarfClassReader(private val prog: DWARFProgram) {
    private val target = prog.ghidraProgram
    private val dtm = target.dataTypeManager

    /** The definitions of every class with a base or a member function, and of every class one names as a base. */
    private val classes: Map<String, DIEAggregate> by lazy {
        val defined = prog.allAggregates().asSequence()
            .filter { it.tag in CLASS_TAGS && !it.hasAttribute(DW_AT_declaration) && it.name != null }
            // A class defined by several CUs is one class: keep the fullest definition.
            .groupBy { it.key }
            .mapValues { (_, defs) -> defs.maxBy { it.headFragment.children.size } }
        val described = defined.filterValues { it.hasChildren(DW_TAG_inheritance) || it.hasChildren(DW_TAG_subprogram) }
        generateSequence(described) { found ->
            val bases = found.values.flatMap { it.bases() }.mapNotNull { it.baseClass() }
                .mapNotNull { defined[it.key] }.associateBy { it.key }
            (found + bases).takeIf { it.size > found.size }
        }.last()
    }

    private val DIEAggregate.key get() = prog.getName(this).namespacePath.toString()

    /** The program's namespaces that Ghidra's DWARF import didn't make, by [spelled] qualified name. */
    private val demangled: Map<String, List<Namespace>> by lazy {
        val dwarf = classes.values.mapTo(HashSet()) { prog.getName(it).asNamespace(target).id }
        val table = target.symbolTable
        generateSequence(listOf(target.globalNamespace.symbol)) { level ->
            level.flatMap { ns -> table.getChildren(ns).symbols().filter { it.symbolType in NAMESPACE_TYPES } }
                .ifEmpty { null }
        }.flatten().drop(1)
            .filter { !it.isExternal && it.id !in dwarf }
            .map { it.getObject() as Namespace }
            .groupBy { it.getName(true).spelled }
    }

    /**
     * Each class's namespace. Ghidra's DWARF import names a template's namespace as DWARF spells it, `A<B,_24>`,
     * where the demangler named its vtable and functions' `A<B,24u>`: the DWARF one folds into the demangler's, so
     * the class stays one class. Nested classes fold first, while their enclosing class still has its DWARF name.
     */
    private val namespaces: Map<String, GhidraClass> by lazy {
        classes.mapValues { (_, cls) -> prog.getName(cls).asNamespace(target) }.entries
            .sortedByDescending { it.value.getName(true).nameSegments.size }
            .mapNotNull { (key, ns) ->
                val into = demangled[ns.getName(true).spelled]?.singleOrNull()
                (into?.also { ns.foldInto(it) } ?: ns).toClass()?.let { key to it }
            }.toMap()
    }

    /** Moves every symbol and nested namespace in [this] namespace into [into], then deletes it. */
    private fun Namespace.foldInto(into: Namespace) {
        val table = target.symbolTable
        for (s in table.getSymbols(this).symbols().toList()) {
            val isNamespace = s.symbolType in NAMESPACE_TYPES
            val twin = table.getSymbols(s.name, into).firstOrNull { it.standsFor(s) }
            when {
                twin == null -> runCatching { s.setNamespace(into) }
                isNamespace -> (s.getObject() as Namespace).foldInto(twin.getObject() as Namespace)
                else -> s.delete()
            }
        }
        if (!table.getSymbols(this).hasNext()) symbol.delete()
    }

    /** Whether [this] symbol, in the namespace another folds into, is [s]'s: the same namespace, or at its address. */
    private fun Symbol.standsFor(s: Symbol) = if (s.symbolType in NAMESPACE_TYPES) {
        symbolType in NAMESPACE_TYPES
    } else {
        symbolType == s.symbolType && address == s.address
    }

    // A SymbolIterator is an Iterator and an Iterable, and `asSequence` is on both.
    private fun SymbolIterator.symbols(): Sequence<Symbol> = (this as Iterator<Symbol>).asSequence()

    /** The namespace of the class [cls] names, which the record need not describe. */
    private fun namespaceOf(cls: DIEAggregate): GhidraClass? = namespaces[cls.key]
        ?: demangled[prog.getName(cls).namespacePath.asFormattedString().spelled]?.singleOrNull()?.toClass()
        ?: cls.classNamespace()

    fun classEntries(): Map<Long, ClassHierarchyRecords.Entry> = classes.values.mapNotNull { cls ->
        val ns = namespaces[cls.key] ?: return@mapNotNull null
        val bases = cls.bases().map { base -> base.baseOf(cls) }
        val struct = structOf(cls)?.also { it.adoptFieldNames(bases) }
        ns.id to ClassHierarchyRecords.Entry(struct?.let(dtm::getID)?.takeIf { it >= 0 }, bases)
    }.toMap()

    /** Writes the attributes of each member function with code, and returns how many it wrote. */
    fun recordMembers(): Int = prog.allAggregates().asSequence()
        .filter { it.tag == DW_TAG_subprogram && it.declParent?.tag in CLASS_TAGS }
        .mapNotNull { fn -> fn.entry()?.let { it to fn.memberAttrs() } }
        .distinctBy { it.first }
        .count { (at, attrs) ->
            val old = target.memberAttrs(at)?.source
            (old != SourceType.IMPORTED && old != SourceType.USER_DEFINED).also {
                if (it) target.writeMember(at, attrs)
            }
        }

    private fun DIEAggregate.hasChildren(tag: DWARFTag) = getChildren(tag).isNotEmpty()

    private fun DIEAggregate.bases() = getChildren(DW_TAG_inheritance).map(prog.dieContainer::getAggregate)

    /** The class [this] `DW_TAG_inheritance` names, past typedefs and cv-qualifiers. */
    private fun DIEAggregate.baseClass() = typeRef?.unwrapped(WRAPPERS)?.takeIf { it.tag in CLASS_TAGS }

    private fun DIEAggregate.unwrapped(tags: Set<DWARFTag>) =
        generateSequence(this) { if (it.tag in tags) it.typeRef else null }.last()

    private fun DIEAggregate.classNamespace(): GhidraClass? = prog.getName(this).asNamespace(target).toClass()

    /** [this] `DW_TAG_inheritance` as a base of [derived]. A virtual base's offset is an expression, kept as null. */
    private fun DIEAggregate.baseOf(derived: DIEAggregate): ClassHierarchyRecords.Base {
        val type = baseClass()
        val ns = type?.let { namespaceOf(classes[it.key] ?: it) }
        val isVirtual = getUnsignedLong(DW_AT_virtuality, 0) != 0L
        return ClassHierarchyRecords.Base(
            ns?.id,
            if (ns == null) type?.name ?: typeRef?.name ?: "?" else null,
            isVirtual,
            access(derived),
            if (isVirtual) {
                null
            } else {
                runCatching {
                    parseDataMemberOffset(DW_AT_data_member_location, 0).toLong()
                }.getOrNull()
            },
        )
    }

    /**
     * DWARF leaves out the access a declaration has by default: from version 3, private in a `class` and public
     * otherwise; in version 2, private for a base and public for a member, whatever the class's keyword. clang keeps
     * version 3's rule at every version.
     */
    private fun DIEAggregate.access(owner: DIEAggregate?) = when (getUnsignedLong(DW_AT_accessibility, 0)) {
        1L -> Access.PUBLIC
        2L -> Access.PROTECTED
        3L -> Access.PRIVATE
        else -> if (privateByDefault(owner)) Access.PRIVATE else Access.PUBLIC
    }

    private fun DIEAggregate.privateByDefault(owner: DIEAggregate?) =
        if (compilationUnit.run { dwarfVersion < 3 && producer?.contains("clang") != true }) {
            tag == DW_TAG_inheritance
        } else {
            owner?.tag == DW_TAG_class_type
        }

    /**
     * Where Ghidra's DWARF import filed [cls]'s struct. It names the struct under `/DWARF/_UNCATEGORIZED_`, then
     * moves it under `/DWARF/<its source file>` when it knows that file.
     */
    private fun structOf(cls: DIEAggregate): Structure? {
        val path = prog.getName(cls).asDataTypePath()
        val unCat = prog.uncategorizedRootDNI.organizationalCategoryPath
        val moved = DWARFSourceInfo.create(cls)?.filename()?.takeIf { unCat.isAncestorOrSelf(path.categoryPath) }?.let {
            val rest = path.categoryPath.pathElements.drop(unCat.pathElements.size)
            val file = CategoryPath(prog.rootDNI.asCategoryPath(), it)
            DataTypePath(if (rest.isEmpty()) file else CategoryPath(file, rest), path.dataTypeName)
        }
        return listOfNotNull(moved, path).firstNotNullOfOrNull { dtm.getDataType(it) as? Structure }
    }

    /**
     * Renames the fields Ghidra's DWARF import gave [this] class's bases and vptr to the names the class passes look
     * for. A base's `super_<Base>` field becomes `_base_<Base>`, and gcc's `_vptr.<Class>` or clang's
     * `_vptr$<Class>` becomes `{vfptr}`.
     */
    private fun Structure.adoptFieldNames(bases: List<ClassHierarchyRecords.Base>) {
        val placed = bases.filterNot { it.isVirtual }
        for (c in definedComponents) {
            val name = when {
                c.fieldName.orEmpty().startsWith(GHIDRA_BASE_PREFIX) && placed.any { it.offset == c.offset.toLong() } ->
                    ClassNaming.baseFieldName(false, c.dataType.name, placed.size)

                VPTR.matches(c.fieldName.orEmpty()) -> ClassUtils.VFPTR

                else -> continue
            }
            runCatching { c.fieldName = name }
        }
    }

    private fun DIEAggregate.entry() = pcRange.takeUnless { it.isEmpty }?.let { prog.getCodeAddress(it.from) }

    /** A member function's attributes. Its `this` parameter points at a cv-qualified class when the method is. */
    private fun DIEAggregate.memberAttrs(): MemberAttrs {
        val self = functionParamList.firstOrNull()?.takeIf(DWARFUtil::isThisParam)
        val pointee = self?.typeRef?.unwrapped(CV)?.takeIf { it.tag == DW_TAG_pointer_type }?.typeRef
        val quals = generateSequence(pointee) { if (it.tag in WRAPPERS) it.typeRef else null }.map { it.tag }.toSet()
        val virt = when {
            getUnsignedLong(DW_AT_virtuality, 0) != 0L -> VirtKind.VIRTUAL
            self == null -> VirtKind.STATIC
            else -> VirtKind.NORMAL
        }
        return MemberAttrs(
            access(declParent),
            virt,
            DW_TAG_const_type in quals,
            DW_TAG_volatile_type in quals,
            SourceType.IMPORTED,
        )
    }

    companion object {
        val CLASS_TAGS = setOf(DW_TAG_class_type, DW_TAG_structure_type, DW_TAG_union_type)
        val CV = setOf(DW_TAG_const_type, DW_TAG_volatile_type)
        val WRAPPERS = CV + DW_TAG_typedef

        /** The field name Ghidra's DWARF import gives a base subobject: `super_<Base>`. */
        const val GHIDRA_BASE_PREFIX = "super_"
        val NAMESPACE_TYPES = setOf(SymbolType.NAMESPACE, SymbolType.CLASS)
        val VPTR = Regex("""_vptr[.$].+""")
    }
}
