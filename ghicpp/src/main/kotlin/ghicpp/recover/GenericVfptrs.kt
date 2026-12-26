package ghicpp.recover

import ghicpp.*
import ghicpp.dissect.VirtualCall
import ghidra.program.model.data.*
import ghidra.program.model.data.Pointer
import ghidra.program.model.gclass.ClassUtils
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink

/**
 * Lays a `{vfptr}` where a class's methods call through a vtable pointer nothing types, at the front of the
 * class's struct: a pointer to a generic `<Class>_vftable` of `vfunN` slots, up to the highest one called, each
 * taking `this` and the arguments its calls pass. A vftable found for the class later takes its place
 * ([isGenericVftable]).
 */
internal class GenericVfptrs(private val program: Program, sink: DiagnosticSink) : DiagnosticSink by sink {
    private val dtm = program.dataTypeManager
    private val ptr = program.defaultPointerSize

    /**
     * Lays [cls]'s vfptr at the front of [holder], [cls]'s [struct] or a struct at its front, where its bytes are
     * undefined or a field inferred there, or grows the generic table it points to to hold [calls]' slots. True
     * when it changed either.
     */
    fun place(cls: GhidraClass, struct: Structure, holder: Structure, calls: List<VirtualCall>): Boolean {
        val path = ClassNaming.vftablePath(cls)
        val found = dtm.getDataType(path)
        if (found != null && !found.isGenericVftable()) return false
        val laid = holder.getComponentAt(0)?.isGenericVfptr() == true
        if (!fits(holder)) return false
        val vftable = found as Structure? ?: newVftable(cls, path)
        val grown = vftable.grow(cls, struct, calls)
        if (!laid) {
            holder.replaceAtOffset(
                0,
                PointerDataType(vftable, dtm),
                ptr,
                ClassUtils.VFPTR,
                "vtable pointer, as ${calls.size} virtual call(s) show",
            )
            debug("vfptr-generic", "${cls.qualifiedName}: ${vftable.numComponents} slot(s)")
        }
        return grown || !laid
    }

    /**
     * Whether a generic vfptr may go at the front of [holder]: one is there, or its bytes there are undefined, or a
     * pointer-sized field inferred there.
     */
    fun fits(holder: Structure) = holder.getComponentAt(0)?.isGenericVfptr() == true || holder.isFreeAtFront()

    private fun Structure.isFreeAtFront() = ptr <= length && componentsOverlapping(0, ptr).all { part ->
        Undefined.isUndefined(part.dataType) || (
            part.offset == 0 && part.length == ptr && part.comment == ClassNaming.INFERRED &&
                part.dataType !is Structure
            )
    }

    private fun newVftable(cls: GhidraClass, path: DataTypePath): Structure {
        val vftable = StructureDataType(path.categoryPath, path.dataTypeName, 0, dtm).apply {
            describeVxTable(cls.name, ClassNaming.VFTABLE, 0)
            description += GENERIC_VFTABLE_NOTE
        }
        return dtm.addDataType(vftable, DataTypeConflictHandler.KEEP_HANDLER) as Structure
    }

    /** Adds the slots up to the highest [calls] goes through, each typed off the first call through it. */
    private fun Structure.grow(cls: GhidraClass, self: Structure, calls: List<VirtualCall>): Boolean {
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
            add(PointerDataType(slotType, dtm), name, "called from ${bySlot[slot]?.size ?: 0} site(s) in ${cls.name}")
        }
        return true
    }

    private companion object {
        const val THISCALL = "__thiscall"
    }
}

/** What ends the description of a vftable laid off virtual calls alone, which a vftable found takes the place of. */
const val GENERIC_VFTABLE_NOTE = ", as the virtual calls through it show, no vftable being found"

/** Whether this is a vftable laid off virtual calls alone ([GENERIC_VFTABLE_NOTE]). */
fun DataType.isGenericVftable() = this is Structure && description.orEmpty().endsWith(GENERIC_VFTABLE_NOTE)

/** Whether this is a `{vfptr}` to a vftable laid off virtual calls alone. */
fun DataTypeComponent.isGenericVfptr() = (dataType as? Pointer)?.dataType?.isGenericVftable() == true
