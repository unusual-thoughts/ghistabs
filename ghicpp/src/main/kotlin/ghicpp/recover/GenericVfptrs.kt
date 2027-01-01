@file:UsesShims

package ghicpp.recover

import ghicpp.ClassNaming
import ghicpp.THISCALL
import ghicpp.describeVxTable
import ghicpp.dissect.VirtualCall
import ghidra.program.model.data.*
import ghidra.program.model.gclass.ClassUtils
import ghidra.program.model.listing.Function.THIS_PARAM_NAME
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidrakt.*
import ghidrakt.compat.*
import ghidrakt.diagnose.DiagnosticSink

/**
 * Lays a `{vfptr}` where a class's methods call through a vtable pointer nothing types, at the front of the
 * class's struct: a pointer to a generic `<Class>_vftable` of `vfunN` slots, up to the highest one called, each
 * taking `this` and the arguments its calls pass. A vftable found for the class later takes its place
 * ([isGenericVftable]). An untyped field called through gets a struct of its own to hold one ([pointeeAt]).
 */
internal class GenericVfptrs(private val program: Program, sink: DiagnosticSink) : DiagnosticSink by sink {
    private val dtm = program.dataTypeManager
    private val ptr = program.defaultPointerSize

    /**
     * Lays [cls]'s vfptr at the front of [holder], [cls]'s [struct] or a struct at its front, where its bytes are
     * undefined or a field inferred there, or grows the generic table it points to to hold [calls]' slots. True
     * when it changed either.
     */
    fun place(cls: GhidraClass, struct: Structure, holder: Structure, calls: List<VirtualCall>) =
        place(cls.qualifiedName, ClassNaming.vftablePath(cls), struct, holder, calls)

    /**
     * Lays [pointeeAt]'s struct [pointee]'s vfptr at its front, to a generic vftable beside it, or grows the table
     * to hold [calls]' slots. True when it changed either.
     */
    fun place(pointee: Structure, calls: List<VirtualCall>) =
        place(pointee.name, pointee.categoryPath.at(ClassNaming.vftableName(pointee.name)), pointee, pointee, calls)

    /**
     * The struct the field [at] bytes into [struct] points to, of an object nothing else tells the class of, that
     * a generic vfptr goes in: `<Struct>_<field>`, the field laid as a pointer to it where it is free; null
     * where the field is something else.
     */
    fun pointeeAt(struct: Structure, at: Int): Structure? {
        val part = struct.getComponentAt(at)?.takeIf { it.offset == at }
        (part?.dataType?.pointee as? Structure)?.takeIf { it.isGenericPointee() }?.let { return it }
        if (!struct.isFreeAt(at)) return null
        val field = part?.fieldName ?: "field_0x${at.toString(16)}"
        val name = "${struct.name}_$field"
        // In a category of its own, as a class's struct is, with its vftable beside it.
        val pointee = StructureDataType(CategoryPath(struct.categoryPath, name), name, ptr, dtm).apply {
            description = "$GENERIC_POINTEE_TAG What ${struct.name}'s field at +0x${at.toString(16)} points to, " +
                REASON_VTABLE
        }
        return dtm.addDataType(pointee, DataTypeConflictHandler.KEEP_HANDLER).also { laid ->
            struct.replaceAtOffset(at, PointerDataType(laid, dtm), ptr, field, REASON_VTABLE)
        } as Structure
    }

    /**
     * Lays [owner]'s vfptr at the front of [holder], to the generic vftable at [path], for the two public [place]s:
     * a class's struct, or a placeholder's.
     */
    private fun place(
        owner: String,
        path: DataTypePath,
        struct: Structure,
        holder: Structure,
        calls: List<VirtualCall>,
    ): Boolean {
        val found = dtm.getDataType(path)
        if (found != null && !found.isGenericVftable()) return false
        val laid = holder.getComponentAt(0)?.isGenericVfptr() == true
        if (!fits(holder)) return false
        val vftable = found as Structure? ?: newVftable(struct.name, path)
        val grown = vftable.grow(struct, calls)
        if (!laid) {
            val comment = "vtable pointer, as ${calls.size} virtual call(s) show"
            holder.replaceAtOffset(0, PointerDataType(vftable, dtm), ptr, ClassUtils.VFPTR, comment)
            debug("vfptr-generic", "$owner: ${vftable.numComponents} slot(s)")
        }
        return grown || !laid
    }

    /**
     * Whether a generic vfptr may go at the front of [holder]: one is there, or its bytes there are undefined, or a
     * pointer-sized field inferred there.
     */
    private fun fits(holder: Structure) = holder.getComponentAt(0)?.isGenericVfptr() == true || holder.isFreeAt(0)

    private fun DataTypeComponent.isInferredAt(at: Int) =
        offset == at && length == ptr && comment == ClassNaming.INFERRED && dataType !is Structure

    /** Whether a pointer fits [at] bytes into this, over undefined bytes or a pointer-sized field inferred there. */
    private fun Structure.isFreeAt(at: Int) =
        at >= 0 && at + ptr <= length && componentsOverlapping(at, ptr).all { part ->
            part.dataType.isUndefined || part.isInferredAt(at)
        }

    private fun newVftable(owner: String, path: DataTypePath): Structure {
        val vftable = StructureDataType(path.categoryPath, path.dataTypeName, 0, dtm).apply {
            describeVxTable(owner, ClassNaming.VFTABLE, 0)
            description = "$GENERIC_VFTABLE_TAG $description, $REASON_VCALLS"
        }
        return dtm.addDataType(vftable, DataTypeConflictHandler.KEEP_HANDLER) as Structure
    }

    /** Adds the slots up to the highest [calls] goes through, each typed off the first call through it. */
    private fun Structure.grow(self: Structure, calls: List<VirtualCall>): Boolean {
        val bySlot = calls.groupBy { it.slot }
        val top = bySlot.keys.max()
        if (top < numComponents) return false
        for (slot in numComponents..top) {
            val sites = bySlot[slot].orEmpty()
            val call = sites.firstOrNull()
            val name = ClassNaming.slotName(slot, call?.at)
            val definition = FunctionDefinitionDataType(categoryPath, name, dtm).apply {
                val args = bySlot[slot]?.first()?.args.orEmpty()
                setArguments(
                    ParameterDefinitionImpl(THIS_PARAM_NAME, PointerDataType(self, dtm), null),
                    *args.mapIndexed { i, size ->
                        ParameterDefinitionImpl("param_${i + 2}", Undefined.getUndefinedDataType(size), null)
                    }.toTypedArray(),
                )
                if (program.compilerSpec.getCallingConvention(THISCALL) != null) setCallingConvention(THISCALL)
            }
            val slotType = dtm.addDataType(definition, DataTypeConflictHandler.REPLACE_HANDLER)
            add(PointerDataType(slotType, dtm), name, "called from ${sites.size} site(s)")
        }
        return true
    }
}

private const val REASON_VTABLE = "an object with a vtable, as the virtual calls through it show"
private const val REASON_VCALLS = "as the virtual calls through it show, no vftable being found"

/**
 * The tag in the description of a [GenericVfptrs.pointeeAt] struct, in the `{{name value}}` form of the `{{vtoffset}}`
 * tag Ghidra's `ClassUtils` keys vxtables off.
 */
private const val GENERIC_POINTEE_TAG = "{{generic object}}"

/** The tag in the description of a vftable laid off virtual calls alone, which a vftable found takes the place of. */
private const val GENERIC_VFTABLE_TAG = "{{generic vftable}}"

/** Whether this is a vftable laid off virtual calls alone ([GENERIC_VFTABLE_TAG]). */
fun DataType.isGenericVftable() = this is Structure && description.orEmpty().contains(GENERIC_VFTABLE_TAG)

/** Whether this is a `{vfptr}` to a vftable laid off virtual calls alone. */
fun DataTypeComponent.isGenericVfptr() = dataType.pointee?.isGenericVftable() == true

/** Whether this is a struct [GenericVfptrs.pointeeAt] laid for what an untyped field points to. */
internal fun DataType.isGenericPointee() = description.orEmpty().contains(GENERIC_POINTEE_TAG)

/** Whether this field points to a struct [GenericVfptrs.pointeeAt] laid. */
internal fun DataTypeComponent.isGenericPointer() = dataType.pointee?.isGenericPointee() == true
