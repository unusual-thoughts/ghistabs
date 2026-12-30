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

    /** Another object that the caller has, a local or an argument. */
    data class Local(override val id: Int) : CalledObject

    /** The object a pointer field of the caller's `this` points to, the field at [at] bytes into `this`. */
    data class FieldPointee(val at: Long) : CalledObject {
        override val id: Int? = null
    }
}

/** Every varnode of a decompiled function is a [VarnodeAST]. */
private val Varnode.uniqueId get() = (this as VarnodeAST).uniqueId

/**
 * The object that [pointer] points into, [root] being the variable that holds it. The decompiler may merge what two
 * calls return into one variable, for example the results of two `operator new` calls in EAX. The call that [pointer]
 * comes from tells those objects apart. The variable names the object only when no call is found.
 */
private fun Program.objectOf(pointer: Varnode, root: HighVariable, thisAt: Address?): CalledObject =
    This.takeIf { PointerInto(root, 0).isThis(thisAt) }
        ?: pointer.loadedFromThis(thisAt)?.let(::FieldPointee)
        ?: (pointer.returnedBy() ?: root.instances.firstOrNull { it.def?.opcode == PcodeOp.CALL })?.let { call ->
            Returned(
                call.uniqueId,
                call.def.seqnum.target,
                call.def.directCallee(this),
                call.def[1]?.asConstant(),
                call.def.numInputs - 1,
            )
        } ?: Local(root.representative.uniqueId)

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
 * The calls [this] makes on an object, `this` being what comes in at [thisAt]: each direct call whose
 * callee's `this` argument points into a variable, and each one's result where it points into one.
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
private fun Varnode.loadedFromThis(thisAt: Address?): Long? {
    val load = offsetFrom().first.def?.takeIf { it.opcode == PcodeOp.LOAD } ?: return null
    return load[1]?.pointerInto()?.takeIf { it.isThis(thisAt) }?.offset
}

/**
 * A call at [at] through slot [slot] of the vtable whose pointer sits [offset] bytes into [obj], passing it
 * arguments of [args] bytes each after `this`. The decompiler shows it raw, as
 * `(**(code **)(*(obj + offset) + slot * 4))(obj + offset)`, where nothing types that pointer.
 */
data class VirtualCall(val at: Address, val obj: CalledObject, val offset: Long, val slot: Int, val args: List<Int>)

/**
 * The calls through a vtable that [this] makes, `this` being what comes in at [thisAt]. The object the vtable
 * pointer is read from goes first where the call shows it passed; under `__thiscall` it may not.
 */
internal fun HighFunction.virtualCalls(thisAt: Address?): List<VirtualCall> {
    val ptr = function.program.defaultPointerSize
    return pcodeOps.asSequence().filter { it.opcode == PcodeOp.CALLIND }.mapNotNull { op ->
        val (table, byte) = op[0]?.loadedFrom()?.offsetFrom() ?: return@mapNotNull null
        val vptrAt = table.loadedFrom() ?: return@mapNotNull null
        val vptr = vptrAt.pointerInto() ?: return@mapNotNull null
        if (byte < 0 || byte % ptr != 0L) return@mapNotNull null
        val obj = function.program.objectOf(vptrAt, vptr.root, thisAt)
        val args = op.inputs.drop(if (op[1]?.pointerInto() == vptr) 2 else 1).map { it.size }
        VirtualCall(op.seqnum.target, obj, vptr.offset, (byte / ptr).toInt(), args)
    }.toList()
}

/** The address the value [this] is a copy of was loaded from; null where it wasn't loaded. */
private fun Varnode.loadedFrom(): Varnode? = offsetFrom().takeIf { it.second == 0L }?.first?.def
    ?.takeIf { it.opcode == PcodeOp.LOAD }?.get(1)

/**
 * The objects that calls returned and [this] stores a pointer to into `this`, by the offset into `this` of each
 * field they go in, `this` being what comes in at [thisAt].
 */
internal fun HighFunction.returnedStores(thisAt: Address?): Map<Long, List<Returned>> = buildGroup {
    for (op in pcodeOps) {
        if (op.opcode != PcodeOp.STORE) continue
        val at = op[1]?.pointerInto()?.takeIf { it.isThis(thisAt) }?.offset ?: continue
        val value = op[2] ?: continue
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
internal fun HighFunction.vptrsStored(thisAt: Address?): Map<Returned, Address> = pcodeOps.asSequence()
    .filter { it.opcode == PcodeOp.STORE }
    .mapNotNull { op ->
        // `&vftable` comes as a constant offset from a constant 0.
        val value = op[2]?.offsetFrom()?.let { (base, off) -> base.asConstant()?.plus(off) } ?: return@mapNotNull null
        val into = op[1]?.pointerInto()?.takeIf { it.offset == 0L } ?: return@mapNotNull null
        val obj = function.program.objectOf(op[1]!!, into.root, thisAt) as? Returned ?: return@mapNotNull null
        obj to function.program.addressFactory.defaultAddressSpace.getAddress(value)
    }
    .toList().groupBy({ it.first }, { it.second }).mapValues { (_, stored) -> stored.last() }

/**
 * The call [this] pointer is the result of, through copies, casts and constant offsets; null for none. A phi
 * counts when every input that isn't a constant comes from that one call. The check after `operator new` merges
 * its result with a null that way.
 */
internal fun Varnode.returnedBy(): Varnode? = returnedBy(0, HashMap())

/**
 * [seen] holds each varnode already traced, with its answer, so phis that meet again are traced once rather than
 * once per path, which grows exponentially with their number. A varnode still being traced, reached again
 * around a loop, answers null, as it did once [MAX_TRACE_BACK] cut it off.
 */
private fun Varnode.returnedBy(depth: Int, seen: MutableMap<Varnode, Varnode?>): Varnode? {
    if (this in seen) return seen[this]
    seen[this] = null
    val op = def ?: return null
    val call = when {
        op.opcode == PcodeOp.CALL -> this

        depth >= MAX_TRACE_BACK -> null

        op.opcode in TRACED -> op[0]?.returnedBy(depth + 1, seen)

        op.opcode == PcodeOp.MULTIEQUAL -> op.inputs.filter {
            // keep the phi inputs that are neither a constant nor a copy of one
            it.asConstant() == null && it.def?.asCopy()?.asConstant() == null
        }.map { it.returnedBy(depth + 1, seen) }.distinct().singleOrNull()

        else -> null
    }
    seen[this] = call
    return call
}

private val TRACED = setOf(PcodeOp.CAST, PcodeOp.COPY, PcodeOp.INT_ADD, PcodeOp.PTRSUB, PcodeOp.PTRADD)

private const val MAX_TRACE_BACK = 16
