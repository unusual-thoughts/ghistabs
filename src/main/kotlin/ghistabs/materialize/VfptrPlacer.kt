package ghistabs.materialize

import ghicpp.*
import ghidra.program.model.data.*
import ghidra.program.model.gclass.ClassUtils
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink
import ghistabs.parse.isVptrFieldName

/**
 * Where a polymorphic class's `{vfptr}` goes, and what happens to the base subobject that would
 * otherwise own it. See [VfptrModel] for what the choice costs a virtual call.
 */
internal class VfptrPlacer(private val registry: DtmRegistry, private val model: VfptrModel, sink: DiagnosticSink) :
    DiagnosticSink by sink {
    private val dtm = registry.dtm
    private val splitter = BaseSplitter(registry, sink)

    /**
     * Put `{vfptr}` at [vptrOffset] in [structDt], or at 0 when the debug info names none, as [vfptr], else as a
     * pointer to the own vftable of the class [classPath] names, its namespace path with the class itself last, which
     * is only registered once a pointer goes in.
     * [polyBase] is the class's first polymorphic base, whose subobject owns the vptr the class inherits.
     * True when the struct changed.
     */
    fun place(
        structDt: Structure,
        classPath: List<String>,
        vptrOffset: Int?,
        polyBase: BaseDecl?,
        vfptr: DataType? = null,
    ) {
        val targetOffset = vptrOffset ?: 0
        val existingComp = runCatching { structDt.getComponentAt(targetOffset) }.getOrNull()
        val snapshot = existingComp?.let {
            FirstComponentSnapshot(
                fieldName = it.fieldName,
                offsetBytes = it.offset,
                isUndefined = it.dataType is Undefined1DataType,
            )
        }
        when (val action = chooseVfptrAction(polyBase != null, vptrOffset, snapshot, ClassUtils.VFPTR)) {
            is VfptrAction.SkipInheritedFromBase -> {
                val owner = polyBase?.ownerOfInheritedVptr(structDt) ?: existingComp
                val split = model == VfptrModel.SPLIT_BASE &&
                    splitter.splitBase(structDt, classPath, targetOffset, owner, vfptr ?: ownVfptr(classPath))
                debug(if (split) "vfptr-split-from-base" else "vfptr-inherited-from-base")
            }

            is VfptrAction.AlreadyCanonical -> return

            is VfptrAction.Insert -> {
                val ptr = vfptr ?: ownVfptr(classPath)
                structDt.insertAtOffset(action.offsetBytes, ptr, ptr.length, ClassUtils.VFPTR, "vtable pointer")
                debug("vfptr-inserted")
            }

            is VfptrAction.Replace -> {
                val was = action.wasFieldName.takeIf { it != ClassUtils.VFPTR }?.let { " (was: $it)" }.orEmpty()
                val ptr = vfptr ?: ownVfptr(classPath)
                structDt.replaceAtOffset(
                    action.offsetBytes,
                    ptr,
                    ptr.length,
                    ClassUtils.VFPTR,
                    "vtable pointer$was",
                )
                debug("vfptr-normalized")
            }

            is VfptrAction.CollisionAt -> degradation(
                "vfptr-collision",
                classPath.last(),
                "cannot place {vfptr} at +${action.offsetBytes} (occupied by ${action.occupantFieldName})",
            )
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

    /** {vfptr} points at the function-pointer array at the vtable's address point, not at the record. */
    private fun ownVfptr(classPath: List<String>) = PointerDataType.getPointer(registry.vftableOf(classPath), dtm)
}

/** Component snapshot at a target offset, fed into [chooseVfptrAction]. */
data class FirstComponentSnapshot(val fieldName: String?, val offsetBytes: Int, val isUndefined: Boolean)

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
    if (at?.fieldName == canonicalVfptrFieldName) return VfptrAction.AlreadyCanonical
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
