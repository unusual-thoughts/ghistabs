@file:UsesShims

package ghicpp.recover

import ghicpp.ClassNaming
import ghicpp.THISCALL
import ghicpp.describeVxTable
import ghicpp.dissect.VirtualCall
import ghidra.program.model.data.*
import ghidra.program.model.gclass.ClassUtils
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
        val pointee = StructureDataType(struct.categoryPath, name, ptr, dtm).apply {
            description = "$GENERIC_POINTEE_TAG What ${struct.name}'s field at +0x${at.toString(16)} points to, an " +
                "object with a vtable, as the virtual calls through it show"
        }
        val laid = dtm.addDataType(pointee, DataTypeConflictHandler.KEEP_HANDLER) as Structure
        struct.replaceAtOffset(
            at,
            PointerDataType(laid, dtm),
            ptr,
            field,
            "points to an object with a vtable, as virtual calls through it show",
        )
        return laid
    }

    /** The vftable path of [pointeeAt]'s struct [pointee], in a category of its own so its slots' names don't clash. */
    fun vftablePathOf(pointee: Structure) =
        DataTypePath(CategoryPath(pointee.categoryPath, pointee.name), ClassNaming.vftableName(pointee.name))

    /**
     * Lays [owner]'s vfptr at the front of [holder], to the generic vftable at [path]; as the other [place], for a
     * struct of a class or not.
     */
    fun place(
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
            holder.replaceAtOffset(
                0,
                PointerDataType(vftable, dtm),
                ptr,
                ClassUtils.VFPTR,
                "vtable pointer, as ${calls.size} virtual call(s) show",
            )
            debug("vfptr-generic", "$owner: ${vftable.numComponents} slot(s)")
        }
        return grown || !laid
    }

    /**
     * Whether a generic vfptr may go at the front of [holder]: one is there, or its bytes there are undefined, or a
     * pointer-sized field inferred there.
     */
    private fun fits(holder: Structure) = holder.getComponentAt(0)?.isGenericVfptr() == true || holder.isFreeAt(0)

    /** Whether a pointer fits [at] bytes into this, over undefined bytes or a pointer-sized field inferred there. */
    private fun Structure.isFreeAt(at: Int) =
        at >= 0 && at + ptr <= length && componentsOverlapping(at, ptr).all { part ->
            part.dataType.isUndefined || (
                part.offset == at && part.length == ptr && part.comment == ClassNaming.INFERRED &&
                    part.dataType !is Structure
                )
        }

    private fun newVftable(owner: String, path: DataTypePath): Structure {
        val vftable = StructureDataType(path.categoryPath, path.dataTypeName, 0, dtm).apply {
            describeVxTable(owner, ClassNaming.VFTABLE, 0)
            description =
                "$GENERIC_VFTABLE_TAG $description, as the virtual calls through it show, no vftable being found"
        }
        return dtm.addDataType(vftable, DataTypeConflictHandler.KEEP_HANDLER) as Structure
    }

    /** Adds the slots up to the highest [calls] goes through, each typed off the first call through it. */
    private fun Structure.grow(self: Structure, calls: List<VirtualCall>): Boolean {
        val bySlot = calls.groupBy { it.slot }
        val top = bySlot.keys.max()
        if (top < numComponents) return false
        for (slot in numComponents..top) {
            val name = "vfun$slot"
            val definition = FunctionDefinitionDataType(categoryPath, name, dtm).apply {
                val args = bySlot[slot]?.first()?.args.orEmpty()
                setArguments(
                    ParameterDefinitionImpl("this", PointerDataType(self, dtm), null),
                    *args.mapIndexed { i, size ->
                        ParameterDefinitionImpl("param_${i + 2}", Undefined.getUndefinedDataType(size), null)
                    }.toTypedArray(),
                )
                if (program.compilerSpec.getCallingConvention(THISCALL) != null) setCallingConvention(THISCALL)
            }
            val slotType = dtm.addDataType(definition, DataTypeConflictHandler.REPLACE_HANDLER)
            add(PointerDataType(slotType, dtm), name, "called from ${bySlot[slot]?.size ?: 0} site(s)")
        }
        return true
    }
}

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
