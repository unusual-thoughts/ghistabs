package ghicpp.dissect

import ghicpp.dissect.CalledObject.*
import ghicpp.returnsInSlot
import ghicpp.thisArgument
import ghicpp.thisIndex
import ghidra.program.model.address.Address
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Program
import ghidra.program.model.pcode.*
import ghidrakt.*

/** The object a call is made on, as the calling function has it. */
sealed interface CalledObject {
    /** What tells the object apart from the caller's others; none for `this`, which there is one of. */
    val id: Int?

    /** The caller's own incoming `this`. */
    data object This : CalledObject {
        override val id: Int? = null
    }

    /**
     * Another object, one a call at [madeAt] returned: [madeBy] that call's callee, with [arg] its first argument
     * where a constant, as `operator new(size)` is, out of [args].
     */
    data class Returned(
        override val id: Int,
        val madeAt: Address,
        val madeBy: Function?,
        val arg: Long?,
        val args: Int = 1,
    ) : CalledObject

    /**
     * Another object that the caller has, a local or an argument. [pointee] is the id of the data type that the
     * decompiler types its variable as pointing to, if any.
     */
    data class Local(override val id: Int, val pointee: Long? = null) : CalledObject

    /** The object a pointer field of the caller's `this` points to, the field at [at] bytes into `this`. */
    data class FieldPointee(val at: Long) : CalledObject {
        override val id: Int? = null
    }
}

/** Every varnode of a decompiled function is a [VarnodeAST]. */
private val Varnode.uniqueId get() = (this as VarnodeAST).uniqueId

/**
 * Whether [this] is a phi that one of its inputs moves on by a constant, as a pointer stepping through an array does.
 * The decompiler may keep such a pointer in the variable it started from, `this` among them.
 */
private fun Varnode.steps(): Boolean = def?.takeIf { it.opcode == PcodeOp.MULTIEQUAL }?.inputs.orEmpty()
    .any { input -> input.offsetFrom().let { (from, by) -> by != 0L && from.uniqueId == uniqueId } }

/**
 * The object that [pointer] points into, [root] being the variable that holds it. The decompiler may merge what two
 * calls return into one variable, for example the results of two `operator new` calls in EAX. The call that [pointer]
 * comes from tells those objects apart. The variable names the object only when no call is found.
 */
private fun Program.objectOf(pointer: Varnode, root: HighVariable, thisAt: Address?): CalledObject =
    This.takeIf { PointerInto(root, 0).isThis(thisAt) && !pointer.offsetFrom().first.steps() }
        ?: pointer.loadedFromThis(thisAt)?.let(::FieldPointee)
        ?: (pointer.returnedBy() ?: root.instances.firstOrNull { it.def?.opcode == PcodeOp.CALL })?.let { call ->
            Returned(
                call.uniqueId,
                call.def.seqnum.target,
                call.def.directCallee(this),
                call.def[1]?.asConstant(),
                call.def.numInputs - 1,
            )
        } ?: Local(root.representative.uniqueId, root.dataType?.pointee?.let(dataTypeManager::getID))

/**
 * A call at [at] of [callee], given as its `this` ([thisArgument]) a pointer [offset] bytes into [obj]. With
 * [slot], the pointer is instead the hidden pointer to what the call returns ([returnsInSlot]), which it builds.
 * [returns] is the object its result points into, if any. [next] is the constant address it passes right after
 * `this`, if any, such as the VTT pointer an Itanium base-object structor takes. [args] is how many arguments
 * it passes after `this`.
 *
 * [flag] is the integer constant passed right after `this`, if there is one. We need it for MSVC: the constructor of
 * a class with virtual bases takes a "most derived" flag there. A caller passes zero when it builds the object as a
 * base subobject of its own class, which tells a base apart from a member.
 */
data class ObjectCall(
    val at: Address,
    val callee: Function,
    val obj: CalledObject,
    val offset: Long,
    val returns: Returned? = null,
    val slot: Boolean = false,
    val next: Address? = null,
    val args: Int = 0,
    val flag: Long? = null,
)

/**
 * The calls [this] makes on an object, [thisAt] being the storage that its `this` arrives in (as `Function.thisAt`
 * gives it): each direct call whose callee's `this` argument points into a variable, and each one's result where it
 * points into one.
 */
internal fun HighFunction.objectCalls(thisAt: Address?): List<ObjectCall> = pcodeOps.asSequence().flatMap { op ->
    val callee = op.directCallee(function.program) ?: return@flatMap emptySequence()
    val returns = op.output?.let { out ->
        out.pointerInto()?.let { function.program.objectOf(out, it.root, thisAt) as? Returned }
    }
    val slot = op[1]?.takeIf { callee.returnsInSlot() }
    val after = op[callee.thisIndex() + 2]
    val next = after?.constantAddress(function.program)
    listOfNotNull(op.thisArgument(callee)?.let { it to false }, slot?.let { it to true }).asSequence()
        .mapNotNull { (arg, inSlot) ->
            val obj = arg.pointerInto() ?: return@mapNotNull null
            ObjectCall(
                op.seqnum.target,
                callee,
                function.program.objectOf(arg, obj.root, thisAt),
                obj.offset,
                returns,
                inSlot,
                next = next.takeUnless { inSlot },
                args = if (inSlot) 0 else (op.numInputs - callee.thisIndex() - 2).coerceAtLeast(0),
                flag = after?.takeUnless { inSlot }?.asConstant(),
            )
        }
}.toList()

/** How far into `this` the pointer [this] is offset from was loaded from; null where it wasn't loaded from `this`. */
private fun Varnode.loadedFromThis(thisAt: Address?): Long? =
    offsetFrom().first.def?.asLoad()?.pointerInto()?.takeIf { it.isThis(thisAt) }?.offset

/**
 * A call at [at] through slot [slot] of the vtable whose pointer sits [offset] bytes into [obj], passing it
 * arguments of [args] bytes each after `this`. The decompiler shows it raw, as
 * `(**(code **)(*(obj + offset) + slot * 4))(obj + offset)`, where nothing types that pointer.
 */
data class VirtualCall(val at: Address, val obj: CalledObject, val offset: Long, val slot: Int, val args: List<Int>)

private fun Program.virtualCall(op: PcodeOp, thisAt: Address?): VirtualCall? {
    if (op.opcode != PcodeOp.CALLIND) return null
    val (table, byte) = op[0]?.loadedFrom()?.offsetFrom() ?: return null
    val ptr = defaultPointerSize
    if (byte < 0 || byte % ptr != 0L) return null
    val vptrAt = table.loadedFrom() ?: return null
    val vptr = vptrAt.pointerInto() ?: return null
    val obj = objectOf(vptrAt, vptr.root, thisAt)
    val args = op.inputs.drop(if (op[1]?.pointerInto() == vptr) 2 else 1).map { it.size }
    return VirtualCall(op.seqnum.target, obj, vptr.offset, (byte / ptr).toInt(), args)
}

/**
 * The virtual calls [this] makes: each indirect call whose target is read from a pointer-aligned slot of a table,
 * where the table's address was itself read from memory, the vtable pointer. Each [VirtualCall] gives where that
 * pointer was read from, as an object ([CalledObject]: `this`, the object a field of `this` points to, one a call
 * returned, or a local) and an offset into it, the slot, and the sizes of the arguments. [thisAt] is the storage that
 * [function]'s own `this` arrives in (as `Function.thisAt` gives it), which tells `this` apart from the other
 * objects. The sizes leave out the object where the call passes it first; under `__thiscall` the decompiler may show
 * it in no argument, and then every argument counts.
 */
internal fun HighFunction.virtualCalls(thisAt: Address?): List<VirtualCall> =
    pcodeOps.asSequence().mapNotNull { function.program.virtualCall(it, thisAt) }.toList()

/** The address the value [this] is a copy of was loaded from; null where it wasn't loaded. */
private fun Varnode.loadedFrom(): Varnode? = offsetFrom().takeIf { it.second == 0L }?.first?.def?.asLoad()

/**
 * The objects that calls returned and [this] stores a pointer to into `this`, by the offset into `this` of each
 * field they go in, [thisAt] being the storage that its `this` arrives in (as `Function.thisAt` gives it).
 */
internal fun HighFunction.returnedStores(thisAt: Address?): Map<Long, List<Returned>> = buildGroup {
    for (op in pcodeOps) {
        val (dst, value) = op.asStore() ?: continue
        val at = dst.pointerInto()?.takeIf { it.isThis(thisAt) }?.offset ?: continue
        val obj = value.pointerInto()?.let { function.program.objectOf(value, it.root, thisAt) }
        if (obj is Returned) push(at, obj)
    }
}

/**
 * The object a call returned that [this] returns on every path that returns one, `this` being what comes in at
 * [thisAt]: what a factory builds and hands back; null where it returns none, or two.
 */
internal fun HighFunction.returnedObject(thisAt: Address?): Returned? = pcodeOps.asSequence()
    .filter { it.opcode == PcodeOp.RETURN }
    .mapNotNull { op -> op[1]?.takeIf { it.asConstant() == null } }
    .map { value -> value.pointerInto()?.let { function.program.objectOf(value, it.root, thisAt) } as? Returned }
    .toList().distinct().singleOrNull()

/**
 * The constant [this] stores last at the front of each object a call returned, `this` being what comes in at
 * [thisAt]: the vptr of the most derived constructor inlined after `operator new`, as an address.
 */
internal fun HighFunction.vptrsStored(thisAt: Address?): Map<Returned, Address> = buildMap {
    for (op in pcodeOps) {
        val (dst, src) = op.asStore() ?: continue
        val vptr = src.constantAddress(function.program) ?: continue
        val into = dst.pointerInto()?.takeIf { it.offset == 0L } ?: continue
        val obj = function.program.objectOf(dst, into.root, thisAt) as? Returned ?: continue
        put(obj, vptr)
    }
}

/**
 * The call [this] pointer is the result of, through copies, casts and constant offsets ([offsetFrom]); null for
 * none. A phi counts when every input that isn't a [constant] comes from that one call. The check after
 * `operator new` merges its result with a null that way.
 */
internal fun Varnode.returnedBy(): Varnode? = MemoNull<Varnode, Varnode> { vn ->
    // Each varnode traced once: phis that meet again would otherwise be traced once per path, which grows
    // exponentially with their number. A loop back to a varnode still being traced answers null.
    val from = vn.offsetFrom().first
    from.takeIf { it.def?.opcode == PcodeOp.CALL }
        ?: from.def?.asPhi()?.filter { it.constant() == null }?.map(this)?.distinct()?.singleOrNull()
}(this)
