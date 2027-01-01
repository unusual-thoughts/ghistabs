package ghicpp

import ghidra.program.model.address.Address
import ghidra.program.model.data.CategoryPath
import ghidra.program.model.data.Composite
import ghidra.program.model.data.DataTypePath
import ghidra.program.model.symbol.Namespace
import ghidrakt.*

/**
 * The names Ghidra's class recovery looks for, the same for every ABI: `<Class>_vftable` under
 * `/ClassDataTypes/<ns>/<Class>/`, `vftable_for_<Base>` once a class has several tables (both
 * recoverers), and gcc's `internal_vftable` and `construction-vftable` (`RTTIGccClassRecoverer`).
 */
object ClassNaming {
    val classDataTypesRoot by lazy { CategoryPath(CategoryPath.ROOT, "ClassDataTypes") }

    /** Spelled out rather than taken from ClassUtils.VFTABLE, which only arrives in 12.1. */
    const val VFTABLE = "vftable"

    /** Spelled out rather than taken from ClassUtils.VBPTR, which 10.4 lacks. */
    const val VBPTR = "vbptr"

    /**
     * What GnuDemangler names a `_ZTV…` symbol (no f) and a `_ZTI…` one, in the class's namespace: both
     * take GnuDemanglerParser's AddressTableHandler, whose name is the prefix before " for ".
     */
    const val VTABLE = "vtable"
    const val TYPEINFO = "typeinfo"

    /**
     * RTTIGccClassRecoverer#createVfunctionSymbol prefixes "internal_" onto VFTABLE_LABEL for any
     * non-primary vtable; nothing exposes that prefix as a constant, so it is spelled out here.
     */
    const val INTERNAL_PREFIX = "internal_"

    /** RTTIGccClassRecoverer#createVtableSymbol/createVfunctionSymbol, after INTERNAL_PREFIX. */
    const val CONSTRUCTION_PREFIX = "construction-"

    /** How the demangler spells a construction vtable's owner: `Left-in-Diamond`. */
    const val CONSTRUCTION_INFIX = "-in-"

    /** `RTTIGccClassRecoverer.updateMultiVftableLabels` and `RecoveredClassHelper.createEmptyVfTableStructs`. */
    const val FOR_INFIX: String = "_for_"
    const val VFTABLE_FOR = "$VFTABLE$FOR_INFIX"

    /** This extension's own base-subobject field naming, applied uniformly regardless of the class's ABI. */
    const val BASE_PREFIX = "_base_"
    const val VBASE_PREFIX = "_vbase_"

    /** A split base's own fields, embedded in it as the `<Base>_fields_<from>_<until>` its deriving classes hold. */
    const val FIELDS = "_fields"

    /**
     * RecoveredClassHelper.CLASS_DATA_STRUCT_NAME: the struct gathering a class's own fields, `<Class>_data`,
     * held in a `_data` field ([dataFieldName]).
     */
    const val DATA = "_data"

    /**
     * The comment on each field the class pass inferred from its constructors' stores and laid in the class
     * struct itself, where nothing else is: no `<Class>_data` struct wraps them then ([ghicpp.isFlatInferred]).
     */
    const val INFERRED = "inferred"

    /** The name a folded stub Ghidra named by default takes, `STUB_<address>` ([ghicpp.hierarchy.nameFoldedStubs]). */
    const val STUB_PREFIX = "STUB_"

    /** A name [slotName] gives, or `vfunctionN` as an earlier run and `RecoverClassesFromRTTIScript` gave. */
    private val SLOT_NAME = Regex("""vfun(ction)?\d+(_\p{XDigit}+)?(_for_.+)?""")

    /** The name a class pass gives the virtual function at [at] in [slot] of its class's table, from 0. */
    fun slotName(slot: Int, at: Address) = "vfun${slot}_$at"

    fun isSlotName(name: String) = SLOT_NAME.matches(name)

    fun vtableLabel(internal: Boolean, construction: Boolean = false) = prefix(internal, construction) + VTABLE

    /**
     * A vftable's label: `vftable_for_<base>` given a [base], else `vftable` with its prefixes. A construction
     * vftable's label starts with `construction-` either way.
     */
    fun vftableLabel(internal: Boolean, construction: Boolean = false, base: String? = null) = when {
        base != null -> prefix(internal = false, construction) + vftableForLabel(base)
        else -> prefix(internal, construction) + VFTABLE
    }

    private fun prefix(internal: Boolean, construction: Boolean) =
        INTERNAL_PREFIX.takeIf { internal }.orEmpty() + CONSTRUCTION_PREFIX.takeIf { construction }.orEmpty()

    /** The label of a class's table serving [base], once the class has more than one: `vftable_for_<base>`. */
    fun vftableForLabel(base: String) = VFTABLE_FOR + base

    /**
     * The label of a class's secondary table, found with no RTTI to name the base it serves: `vftable_for_base_at_<k>`,
     * for the subobject at offset [offset].
     */
    fun plainSecondaryLabel(offset: Long) = vftableForLabel("$BASE_AT$offset")

    /** The subobject offset a [plainSecondaryLabel] names; null for any other name. */
    fun plainSubobjectOffset(name: String): Long? =
        name.takeIf { it.startsWith(vftableForLabel(BASE_AT)) }?.removePrefix(vftableForLabel(BASE_AT))?.toLongOrNull()

    private const val BASE_AT = "base_at_"

    /** Whether [name] labels one of a class's own vftables: `vftable`, `internal_vftable`, `vftable_for_<Base>`. */
    fun isClassVftableLabel(name: String) =
        name == VFTABLE || name == vftableLabel(internal = true) || name.startsWith(vftableForLabel(""))

    /** Whether [name] labels any vftable, a construction one's included. */
    fun isVftableLabel(name: String) = isClassVftableLabel(name) || name == vftableLabel(false, true) ||
        name == vftableLabel(true, true) || name.startsWith(CONSTRUCTION_PREFIX + VFTABLE_FOR)

    fun isBaseField(name: String) = name.startsWith(BASE_PREFIX) || name.startsWith(VBASE_PREFIX)

    /**
     * `/ClassDataTypes/` plus the class's full namespace path, where Ghidra files vftables. shift-D reads
     * the class back from this path, so it must be the whole scope, not just the leaf.
     */
    fun vftableCategory(classPath: List<String>): CategoryPath = classPath.toCategoryPath(classDataTypesRoot)

    /** [vftableCategory] of the class [ns] is. */
    fun vftableCategory(ns: Namespace) = vftableCategory(ns.path)

    fun vftableName(className: String) = "${className}_$VFTABLE"

    /** `<leaf>_vftable` in the class [ns]'s category; [leaf] may spell the class otherwise than [ns] does. */
    fun vftablePath(ns: Namespace, leaf: String = ns.name) = vftableCategory(ns).at(vftableName(leaf))
    fun vftablePath(classPath: List<String>) = DataTypePath(vftableCategory(classPath), vftableName(classPath.last()))

    /**
     * The name of table [index] of [count] (0 the primary, then secondaries by address): `<leaf>_vftable`
     * when alone, else `<leaf>_vftable_for_<base>`, or `<leaf>_vftable<index>` without a [base].
     */
    fun vftableName(primary: DataTypePath, index: Int, count: Int, base: String?): String = when {
        count < 2 -> primary.dataTypeName
        base != null -> "${primary.dataTypeName}$FOR_INFIX$base"
        else -> "${primary.dataTypeName}$index"
    }

    /** Where that secondary's slot definitions go, apart from the primary's: `internal_<i>`. */
    fun internalSlotCategory(primary: DataTypePath, i: Int) = CategoryPath(primary.categoryPath, "$INTERNAL_PREFIX$i")

    /** The name of a field a class pass lays at [offset] into the class: `field_0x<offset>`, as Ghidra names one. */
    fun fieldName(offset: Int) = "field_0x${offset.toString(16)}"

    /** The field holding a class's own fields' `<Class>_data` struct: `_data`, or `_data_0x18` for its [offset]. */
    fun dataFieldName(offset: Int?) = DATA + offset?.let { "_0x${it.toString(16)}" }.orEmpty()

    fun baseFieldName(isVirtual: Boolean, simpleName: String, baseCount: Int) =
        (if (isVirtual) VBASE_PREFIX else BASE_PREFIX) + simpleName.takeIf { baseCount > 1 }.orEmpty()
}

/**
 * `<Struct>_vftable` in the category named after this struct, next to it: where Ghidra 12.1's
 * `ClassUtils.getClassPath` looks for a class struct's vxtables. For a class's struct, the same path as
 * [ClassNaming.vftablePath].
 */
fun Composite.vftablePath() = CategoryPath(categoryPath, name).at(ClassNaming.vftableName(name))
