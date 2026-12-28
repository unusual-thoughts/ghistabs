package ghicpp.dwarf

import ghicpp.*
import ghicpp.MemberAttrs.Companion.memberAttrs
import ghicpp.MemberAttrs.Companion.writeMember
import ghicpp.abi.gcc2.Gcc2
import ghicpp.abi.itanium.Itanium
import ghicpp.abi.itanium.ItaniumStructor
import ghidra.app.util.bin.format.dwarf.*
import ghidra.app.util.bin.format.dwarf.DWARFTag.*
import ghidra.app.util.bin.format.dwarf.attribs.DWARFAttributeId.*
import ghidra.program.database.data.DataTypeManagerDB
import ghidra.program.database.data.replaceDataTypesBatched
import ghidra.program.model.data.CategoryPath
import ghidra.program.model.data.DataTypePath
import ghidra.program.model.data.Pointer
import ghidra.program.model.data.Structure
import ghidra.program.model.gclass.ClassUtils
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Function.FunctionUpdateType
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.ParameterImpl
import ghidra.program.model.symbol.Namespace
import ghidra.program.model.symbol.SourceType
import ghidra.program.model.symbol.Symbol
import ghidrakt.*

internal class DwarfClassReader(private val dwarf: DWARFProgram) {
    private val program = dwarf.ghidraProgram
    private val dtm = program.dataTypeManager
    private val table = program.symbolTable

    /** The definition of every named class, by [key]. */
    private val defined: Map<String, DIEAggregate> by lazy {
        dwarf.allAggregates().asSequence()
            .filter { it.tag in CLASS_TAGS && !it.hasAttribute(DW_AT_declaration) && it.name != null }
            // A class defined by several CUs is one class: keep the fullest definition.
            .groupBy { it.key }
            .mapValues { (_, defs) -> defs.maxBy { it.headFragment.children.size } }
    }

    /** The struct Ghidra's DWARF import made for each class in [defined], by [key], before [adoptName] renames any. */
    private val structs: Map<String, Structure> by lazy {
        defined.mapNotNull { (key, cls) -> structOf(cls)?.let { key to it } }.toMap()
    }

    /** The definitions of every class with a base or a member function, and of every class one names as a base. */
    private val classes: Map<String, DIEAggregate> by lazy {
        val described = defined.filterValues { it.hasChildren(DW_TAG_inheritance) || it.hasChildren(DW_TAG_subprogram) }
        generateSequence(described) { found ->
            val bases = found.values.flatMap { it.bases }.mapNotNull { it.baseClass() }
                .mapNotNull { defined[it.key] }.associateBy { it.key }
            (found + bases).takeIf { it.size > found.size }
        }.last()
    }

    private val DIEAggregate.key get() = program.getName(this).namespacePath.toString()

    /** The program's namespaces that Ghidra's DWARF import didn't make, by [spelled] qualified name. */
    private val demangled: Map<String, List<Namespace>> by lazy {
        val dwarfIds = classes.values.mapTo(HashSet()) { dwarf.getName(it).asNamespace(program).id }
        program.globalNamespace.nestedNamespaces().drop(1)
            .filter { !it.isExternal && it.id !in dwarfIds }
            .groupBy { it.getName(true).spelled }
    }

    /**
     * Each class's namespace. Ghidra's DWARF import names a template's namespace as DWARF spells it, `A<B,_24>`,
     * where the demangler named its vtable and functions' `A<B,24u>`: the DWARF one folds into the demangler's, so
     * the class stays one class. Nested classes fold first, while their enclosing class still has its DWARF name.
     */
    private val namespaces: Map<String, GhidraClass> by lazy {
        classes.mapValues { (_, cls) -> dwarf.getName(cls).asNamespace(program) }.entries
            .sortedByDescending { it.value.getName(true).nameSegments.size }
            .mapNotNull { (key, ns) ->
                val into = demangled[ns.getName(true).spelled]?.singleOrNull()
                (into?.also { ns.foldInto(it) } ?: ns).toClass()?.let { key to it }
            }.toMap()
    }

    /** Moves every symbol and nested namespace in [this] namespace into [into], then deletes it. */
    private fun Namespace.foldInto(into: Namespace) {
        for (s in children.toList()) {
            val twin = table.getSymbols(s.name, into).firstOrNull { it.standsFor(s) }
            when {
                twin == null -> runCatching { s.setNamespace(into) }
                s.isNamespace -> twin.asNamespace()?.let { s.asNamespace()?.foldInto(it) }
                else -> s.delete()
            }
        }
        if (children.none()) symbol.delete()
    }

    /** Whether [this] symbol, in the namespace another folds into, is [s]'s: the same namespace, or at its address. */
    private fun Symbol.standsFor(s: Symbol) = when {
        s.isNamespace -> isNamespace
        else -> symbolType == s.symbolType && address == s.address
    }

    /** The namespace of the class [cls] names, which the record need not describe. */
    private fun namespaceOf(cls: DIEAggregate): GhidraClass? = namespaces[cls.key]
        ?: demangled[dwarf.getName(cls).namespacePath.asFormattedString().spelled]?.singleOrNull()?.toClass()
        ?: cls.classNamespace()

    fun classEntries(): Map<Long, ClassHierarchyRecords.Entry> = PendingRenames.of(dtm) {
        classes.values.mapNotNull { cls ->
            val ns = namespaces[cls.key] ?: return@mapNotNull null
            val bases = cls.bases.map { base -> base.baseOf(cls) }
            val struct = structs[cls.key]?.also {
                it.adoptFieldNames(bases)
                adoptName(it, ns)
            }
            ns.id to ClassHierarchyRecords.Entry(struct?.let(dtm::getID)?.takeIf { it >= 0 }, bases)
        }.toMap()
    }

    /**
     * Writes the attributes of each member function with code and each static data member with storage, and returns
     * how many it wrote. A static data member's definition is a `DW_TAG_variable` whose specification the class
     * declares.
     */
    fun recordMembers(): Int = dwarf.allAggregates().asSequence()
        .filter { it.declParent?.tag in CLASS_TAGS }
        .mapNotNull { m -> m.memberAddress?.let { it to m.memberAttrs() } }
        .distinctBy { it.first }
        .count { (at, attrs) ->
            val old = program.memberAttrs(at)?.source
            (old != SourceType.IMPORTED && old != SourceType.USER_DEFINED).also {
                if (it) program.writeMember(at, attrs)
            }
        }

    /**
     * Takes out of each Itanium constructor and destructor the artificial parameters its code is not passed, and
     * returns how many functions it changed.
     *
     * gcc's DWARF gives every variant of a structor the parameters of the one it was cloned from. That adds an
     * `int __in_chrg` to each destructor and to each constructor of a class with virtual bases, and the VTT pointer
     * to every variant of such a class. Under the Itanium ABI no variant is passed `__in_chrg`, and only the
     * base-object ones (C2, D2) are passed the VTT.
     */
    fun dropUnpassedParams(): Int = program.functions.count { f -> f.dropUnpassedParams() }

    fun Function.dropUnpassedParams(): Boolean {
        val variants = table.getSymbols(entryPoint).mapNotNull { ItaniumStructor.of(it.name) }
        val takesVtt = variants.any { it.isBaseObject }
        val unpassed = parameters.takeIf { variants.isNotEmpty() }?.filter {
            when (it.name) {
                Gcc2.IN_CHARGE -> it.dataType !is Pointer
                in Itanium.VTT_PARAMS -> !takesVtt && (it.dataType as? Pointer)?.dataType is Pointer
                else -> false
            }
        }.orEmpty().ifEmpty { return false }
        // Dynamic storage lays the parameters out again. Custom storage keeps each one where it was.
        replaceParameters(
            (parameters.filterNot { it.isAutoParameter } - unpassed.toSet()).map {
                ParameterImpl(it.name, it.dataType, it.variableStorage, program, it.source)
            },
            when {
                hasCustomVariableStorage() -> FunctionUpdateType.CUSTOM_STORAGE
                else -> FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS
            },
            true,
            signatureSource,
        )
        return true
    }

    /**
     * Turns back into plain namespaces the class namespaces that the DWARF describes only as namespaces, other than
     * the [recorded] classes, and returns how many it turned. Ghidra's demangler makes a class of the namespace of a
     * function it takes for a `__thiscall`, as when a free function returns a struct through a hidden pointer. Each
     * function left with `__thiscall` in such a namespace goes back to the default convention.
     */
    fun restoreNamespaces(recorded: Set<Long>): Int {
        val paths = dwarf.allAggregates().asSequence()
            .filter { it.tag == DW_TAG_namespace || it.tag in CLASS_TAGS }
            .groupBy({ dwarf.getName(it).namespacePath.asFormattedString() }, { it.tag })
            .filterValues { tags -> tags.all { it == DW_TAG_namespace } }.keys
        val classes = paths.mapNotNull { program.namespaceAt(it.split(Namespace.DELIMITER)) as? GhidraClass }
            .filter { it.id !in recorded }
        val convention = program.compilerSpec.defaultCallingConvention.name
        for (ns in classes) {
            ns.toNamespace().children.mapNotNull { it.`object` as? Function }
                .filter { it.callingConventionName == THISCALL }
                .forEach { runCatching { it.setCallingConvention(convention) } }
        }
        return classes.size
    }

    /**
     * Replaces each empty `/Demangler` struct with the struct Ghidra's DWARF import made for the same class, and
     * returns how many it replaced. The DWARF import spells a template's name as DWARF does, with an underscore for
     * each space: `A<B,_C<D>_>`. The demangler writes `A<B,C<D>>`, finds no struct by that name, and types the `this`
     * of the class's methods with an empty placeholder of its own. A name that several DWARF structs share keeps its
     * placeholder.
     */
    fun replaceDemanglerStubs(): Int {
        val bySpelling = defined.entries
            .mapNotNull { (key, cls) -> structs[key]?.let { cls.spelledName to it } }
            .groupBy({ it.first }, { it.second })
            .mapNotNull { (name, found) -> found.distinctBy { it.pathName }.singleOrNull()?.let { name to it } }.toMap()
        val pairs = dtm.allDataTypes.asSequence()
            .filter { it.categoryPath.isAncestorOrSelf(DEMANGLER_CATEGORY) }
            .filterIsInstance<Structure>()
            .filter { it.isZeroLength || it.numComponents == 0 }
            .mapNotNull { stub -> bySpelling[stub.qualifiedName.spelled]?.let { stub to it } }
            .toList()
        (dtm as DataTypeManagerDB).replaceDataTypesBatched(pairs)
        return pairs.size
    }

    private val DIEAggregate.spelledName get() = dwarf.getName(this).namespacePath.asFormattedString().spelled

    /** [this] `/Demangler` stub's name, qualified by the namespaces its category stands for. */
    private val Structure.qualifiedName get() =
        (categoryPath.pathElements.drop(DEMANGLER_CATEGORY.pathElements.size) + nameWithoutConflict)
            .joinToString(Namespace.DELIMITER)

    private fun DIEAggregate.hasChildren(tag: DWARFTag) = getChildren(tag).isNotEmpty()

    private val DIEAggregate.bases get() = getChildren(DW_TAG_inheritance).map(program.dieContainer::getAggregate)
    private val DIEAggregate.entry get() = pcRange.takeUnless { it.isEmpty }?.let { program.getCodeAddress(it.from) }

    private val DIEAggregate.memberAddress get() = when (tag) {
        DW_TAG_subprogram -> entry
        DW_TAG_variable -> DWARFVariable.readGlobalVariable(this)?.ramAddress
        else -> null
    }

    /** The class [this] `DW_TAG_inheritance` names, past typedefs and cv-qualifiers. */
    private fun DIEAggregate.baseClass() = typeRef?.unwrapped(WRAPPERS)?.takeIf { it.tag in CLASS_TAGS }

    private fun DIEAggregate.unwrapTags(tags: Set<DWARFTag>) =
        generateSequence(this) { if (it.tag in tags) it.typeRef else null }

    private fun DIEAggregate.unwrapped(tags: Set<DWARFTag>) = unwrapTags(tags).last()

    private fun DIEAggregate.classNamespace(): GhidraClass? =
        program.getName(this).asNamespace(program.ghidraProgram).toClass()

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
            when {
                isVirtual -> null
                else -> runCatching { parseDataMemberOffset(DW_AT_data_member_location, 0).toLong() }.getOrNull()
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
        val path = dwarf.getName(cls).asDataTypePath()
        val unCat = dwarf.uncategorizedRootDNI.organizationalCategoryPath
        val moved = DWARFSourceInfo.create(cls)?.filename()?.takeIf { path.categoryPath.isAncestorOrSelf(unCat) }?.let {
            val rest = path.categoryPath.pathElements.drop(unCat.pathElements.size)
            val file = CategoryPath(dwarf.rootDNI.asCategoryPath(), it)
            DataTypePath(if (rest.isEmpty()) file else CategoryPath(file, rest), path.dataTypeName)
        }
        return listOfNotNull(moved, path).firstNotNullOfOrNull { dtm.getDataType(it) as? Structure }
    }

    /**
     * Renames the class [struct] after [ns], when [ns] is the demangler's namespace the DWARF one folded into. Ghidra
     * types a method's `this` with the struct named after its class namespace, under a category ending in the
     * namespace's path, and makes an empty one when it finds none.
     */
    private fun PendingRenames.adoptName(struct: Structure, ns: GhidraClass) {
        if (struct.name != ns.name && struct.name.spelled == ns.name.spelled) rename(struct, ns.name)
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

                isVptrFieldName(c.fieldName.orEmpty()) -> ClassUtils.VFPTR

                else -> continue
            }
            runCatching { c.fieldName = name }
        }
    }

    /** A member's attributes. A method's `this` parameter points at a cv-qualified class when the method is. */
    private fun DIEAggregate.memberAttrs(): MemberAttrs {
        val self = functionParamList.firstOrNull()?.takeIf(DWARFUtil::isThisParam)
        val pointee = self?.typeRef?.unwrapped(CV)?.takeIf { it.tag == DW_TAG_pointer_type }?.typeRef
        val quals = pointee?.unwrapTags(WRAPPERS)?.map { it.tag }?.toSet().orEmpty()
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
    }
}
