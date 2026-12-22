package ghicpp

import ghidra.program.model.data.DataType
import ghidra.program.model.data.DataTypeComponent
import ghidra.program.model.data.Pointer
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.data.Structure
import ghidra.program.model.data.Undefined1DataType
import ghidra.program.model.gclass.ClassUtils
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink

/**
 * gcc's vtable-pointer member: `_vptr$<Class>` through 4.x, `_vptr.<Class>` from 12, `_vptr` between, and clang's
 * `_vptr$<Class>`. Its type is shared by every class, so only the name tells.
 */
fun isVptrFieldName(name: String) = name.startsWith("_vptr$") || name.startsWith("_vptr.") || name == "_vptr"

/**
 * Where a polymorphic class's `{vfptr}` goes, and what happens to the base subobject that would
 * otherwise own it. See [VfptrModel] for what the choice costs a virtual call.
 */
class VfptrPlacer(private val registry: DtmRegistry, private val model: VfptrModel, sink: DiagnosticSink) :
    DiagnosticSink by sink {
    private val dtm = registry.dtm
    private val splitter = BaseSplitter(registry, sink)

    /**
     * Put `{vfptr}` at [vptrOffset] in [structDt], or at 0 when the debug info names none, as [vfptr]: by default
     * a pointer to the own vftable of the class [classPath] names, its namespace path with the class itself last.
     * [polyBase] is the class's first polymorphic base, whose subobject owns the vptr the class inherits.
     * True when the struct changed.
     */
    fun place(
        structDt: Structure,
        classPath: List<String>,
        vptrOffset: Int?,
        polyBase: BaseDecl?,
        vfptr: DataType = ownVfptr(classPath),
    ): Boolean {
        val targetOffset = vptrOffset ?: 0
        val existingComp = runCatching { structDt.getComponentAt(targetOffset) }.getOrNull()
        val snapshot = existingComp?.let {
            FirstComponentSnapshot(
                fieldName = it.fieldName,
                offsetBytes = it.offset,
                isUndefined = it.dataType is Undefined1DataType,
                pointsAtStruct = (it.dataType as? Pointer)?.dataType is Structure,
            )
        }
        return when (val action = chooseVfptrAction(polyBase != null, vptrOffset, snapshot, ClassUtils.VFPTR)) {
            is VfptrAction.SkipInheritedFromBase -> {
                val owner = (polyBase?.ownerOfInheritedVptr(structDt) ?: existingComp)
                    ?.takeIf { polyBase == null || it.holdsVfptr() }
                val split = model == VfptrModel.SPLIT_BASE &&
                    splitter.splitBase(structDt, classPath, targetOffset, owner, vfptr)
                debug(if (split) "vfptr-split-from-base" else "vfptr-inherited-from-base")
                split
            }

            is VfptrAction.AlreadyCanonical -> false

            is VfptrAction.Insert -> {
                structDt.insertAtOffset(action.offsetBytes, vfptr, vfptr.length, ClassUtils.VFPTR, "vtable pointer")
                debug("vfptr-inserted")
                true
            }

            is VfptrAction.Replace -> {
                val was = action.wasFieldName.takeIf { it != ClassUtils.VFPTR }?.let { " (was: $it)" }.orEmpty()
                structDt.replaceAtOffset(
                    action.offsetBytes,
                    vfptr,
                    vfptr.length,
                    ClassUtils.VFPTR,
                    "vtable pointer$was",
                )
                debug("vfptr-normalized")
                true
            }

            is VfptrAction.CollisionAt -> {
                degradation(
                    "vfptr-collision",
                    classPath.last(),
                    "cannot place {vfptr} at +${action.offsetBytes} (occupied by ${action.occupantFieldName})",
                )
                false
            }
        }
    }

    /**
     * The base subobject whose vptr this class inherits: [polyBase]'s own component. Not whatever
     * sits at the class's declared vptr offset, which a class that declares none puts at 0: gcc 2.x
     * `Diamond : Left, Right, Named` inherits Named's vptr at +24, and splitting `Left` at 0 instead
     * wrote the pointer over its `_vb$`. Null for a virtual base, whose recorded offset is not where its
     * component sits (0 under gcc 2.x, a vtable offset under Itanium).
     */
    private fun BaseDecl.ownerOfInheritedVptr(structDt: Structure) = offset?.takeUnless { isVirtual }
        ?.let { at -> runCatching { structDt.getComponentAt(at.toInt()) }.getOrNull() }
        ?.takeIf(DataTypeComponent::isBaseField)

    /**
     * Whether this base subobject holds a vptr to take over. A base polymorphic only through a virtual base holds
     * none in its non-virtual part: gcc 2.x `iostream`'s vptr is its virtual `ios`'s, and `istream` at +0 holds the
     * `_vb$` pointer it reaches `ios` through, which a split would overwrite.
     */
    private fun DataTypeComponent.holdsVfptr() = (dataType as? Structure)?.vfptrOffset() != null

    /** {vfptr} points at the function-pointer array at the vtable's address point, not at the record. */
    private fun ownVfptr(classPath: List<String>) = PointerDataType.getPointer(registry.vftableOf(classPath), dtm)
}

/**
 * Component snapshot at a target offset, fed into [chooseVfptrAction]. [pointsAtStruct] tells a `{vfptr}` already
 * typed from one the debug info left as a pointer to function pointers, as DWARF does.
 */
data class FirstComponentSnapshot(
    val fieldName: String?,
    val offsetBytes: Int,
    val isUndefined: Boolean,
    val pointsAtStruct: Boolean = true,
)

sealed class VfptrAction {
    object SkipInheritedFromBase : VfptrAction()
    data class Insert(val offsetBytes: Int) : VfptrAction()
    data class Replace(val offsetBytes: Int, val wasFieldName: String) : VfptrAction()
    object AlreadyCanonical : VfptrAction()
    data class CollisionAt(val offsetBytes: Int, val occupantFieldName: String) : VfptrAction()
}

/** What to do with the component already sitting where the vptr belongs. Pure, so it unit-tests. */
fun chooseVfptrAction(
    hasPolymorphicBaseSubobject: Boolean,
    parserVptrOffsetBytes: Int?,
    componentAtTargetOffset: FirstComponentSnapshot?,
    canonicalVfptrFieldName: String,
): VfptrAction {
    if (hasPolymorphicBaseSubobject) return VfptrAction.SkipInheritedFromBase
    val targetOffset = parserVptrOffsetBytes ?: 0
    val at = componentAtTargetOffset?.takeIf { it.offsetBytes == targetOffset }
    if (at?.fieldName == canonicalVfptrFieldName && at.pointsAtStruct) return VfptrAction.AlreadyCanonical
    if (componentAtTargetOffset == null || componentAtTargetOffset.isUndefined) return VfptrAction.Insert(targetOffset)
    val name = componentAtTargetOffset.fieldName
    return when {
        // An unresolved or synthesized base at the vptr offset: polymorphism was never proven, but the
        // layout still says a base owns the word.
        name?.let(ClassNaming::isBaseField) == true -> VfptrAction.SkipInheritedFromBase

        at != null && name != null && (name == canonicalVfptrFieldName || isVptrFieldName(name)) ->
            VfptrAction.Replace(targetOffset, name)

        else -> VfptrAction.CollisionAt(targetOffset, name ?: "<anon>")
    }
}
