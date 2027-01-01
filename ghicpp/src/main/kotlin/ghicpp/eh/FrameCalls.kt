package ghicpp.eh

import ghicpp.THISCALL
import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressSetView
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.data.VoidDataType
import ghidra.program.model.lang.PrototypeModel
import ghidra.program.model.lang.Register
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Instruction
import ghidra.program.model.listing.Program
import ghidra.program.model.pcode.PcodeOp
import ghidra.program.model.pcode.Varnode
import ghidra.program.util.VarnodeContext
import ghidra.util.task.TaskMonitor
import ghidrakt.*

/**
 * A call, or a jump that leaves the code read, as [frameCalls] reads it: whether the first argument it passes is an
 * address in the frame ([local]), and the constant the frame holds at the slot asked for when it runs, if known.
 */
internal data class FrameCall(val insn: Instruction, val local: Boolean, val slot: Long?)

/** Where a call passes its first argument, a pointer: in [register], or [stack] bytes above the stack's top. */
internal data class FirstArgument(val register: Register?, val stack: Long?)

/**
 * Where the default calling convention passes a call's first argument, and where `__thiscall` does if the
 * compiler spec has it: a pointer to an object goes one way or the other, as gcc passes `this` on 32-bit x86 the
 * first way and MSVC the second.
 */
internal fun Program.firstArguments(): List<FirstArgument> =
    listOfNotNull(compilerSpec.defaultCallingConvention, compilerSpec.getCallingConvention(THISCALL))
        .mapNotNull { firstArgument(it) }
        .distinct()

private fun Program.firstArgument(model: PrototypeModel): FirstArgument? {
    val storage = storageFor(model, PointerDataType(VoidDataType.dataType, dataTypeManager)).args.firstOrNull()
        ?: return null
    return when {
        storage.isRegisterStorage -> FirstArgument(storage.register, null)

        // A stack parameter's offset counts from the stack pointer on entry, past what the call pushes.
        storage.isStackStorage -> FirstArgument(null, storage.stackOffset.toLong() - model.stackshift)

        else -> null
    }
}

/**
 * The registers [function] points into its frame once its prologue has run, besides the stack pointer: those
 * calls leave alone that hold an address on the stack at its first call ([propagate]). A frame pointer, whichever
 * register the architecture or the compiler picks.
 */
internal fun Program.framePointers(function: Function, monitor: TaskMonitor = TaskMonitor.DUMMY): Set<Register> {
    val kept = compilerSpec.defaultCallingConvention.unaffectedList.filter { it.isRegister }
        .mapNotNull { getRegister(it.address, it.size) }
        .filter { it != compilerSpec.stackPointer }
    var found: Set<Register>? = null
    function.propagate(monitor) { insn ->
        if (found == null && insn.flowType.isCall) {
            found = kept.filterToSet { inFrame(getRegisterVarnodeValue(it)) }
        }
    }
    return found.orEmpty()
}

/**
 * Each call in [body], and each unconditional jump out of it, read from [start] by propagating p-code
 * ([propagate]): so the code needs no particular instructions, and may move its frame pointer itself, as
 * clang-cl's funclets do and gcc's SJLJ receivers. A first argument ([arguments]) is local where it is what the
 * stack pointer or one of [bases] held at [start], plus a constant. [slot] asks too for the constant at an offset
 * from [slotBase] where each call runs.
 */
internal fun Program.frameCalls(
    start: Address,
    body: AddressSetView,
    bases: Set<Register>,
    arguments: List<FirstArgument> = firstArguments(),
    slotBase: Register? = null,
    slot: Long? = null,
    monitor: TaskMonitor = TaskMonitor.DUMMY,
): List<FrameCall> {
    if (listing.getInstructionAt(start) == null) return emptyList()
    val names = bases.mapTo(mutableSetOf()) { it.name }
    val calls = linkedMapOf<Address, FrameCall>()
    propagate(start, body, bases, monitor) { insn ->
        if (!insn.leaves(body) || insn.flowType.isConditional) return@propagate
        fun isLocal(v: Varnode?) = inFrame(v) || (v != null && isSymbol(v) && v.address.addressSpace.name in names)
        val local = arguments.any { isLocal(argument(it)) }
        val held = slotBase?.let(::getRegisterVarnodeValue)?.takeIf { slot != null && isSymbol(it) }
            ?.let { constantAt(it, slot!!) }
        calls.putIfAbsent(insn.address, FrameCall(insn, local, held))
    }
    return calls.values.sortedBy { it.insn.address }
}

/**
 * The constant each instruction of [this] stores at [slot] bytes from what [base] holds when it runs, read by
 * propagating p-code from its entry ([propagate]). The store may go through any register that points there, and
 * the constant may come from a register ([inputValues]).
 */
internal fun Function.frameStores(
    base: Register,
    slot: Long,
    monitor: TaskMonitor = TaskMonitor.DUMMY,
): Map<Instruction, Long> = buildMap {
    propagate(monitor) { insn ->
        val frame = getRegisterVarnodeValue(base)?.takeIf(::isSymbol) ?: return@propagate
        for ((op, value) in inputValues(insn)) {
            val store = op as? Op.Store ?: continue
            if (value(store.pointer)?.address != frame.address.addWrap(slot)) continue
            value(store.value)?.asSignedConstant()?.let { put(insn.address, insn to it) }
        }
    }
}.values.toMap()

/** What a call is passed as its first argument where [at] says: a register's value, or a word on the stack. */
private fun VarnodeContext.argument(at: FirstArgument): Varnode? = when {
    at.register != null -> getRegisterVarnodeValue(at.register)

    at.stack != null -> getRegisterVarnodeValue(stackRegister)?.takeIf { isSymbol(it) }?.let { top ->
        read(top, at.stack, stackRegister.minimumByteSize)
    }

    else -> null
}

/** The constant word the memory at [base] plus [offset] holds. */
private fun VarnodeContext.constantAt(base: Varnode, offset: Long): Long? = read(base, offset, 4)?.asSignedConstant()

/** What the [size] bytes at [base] plus [offset] hold, where it is known ([load]). */
private fun VarnodeContext.read(base: Varnode, offset: Long, size: Int) =
    load(Varnode(base.address.addWrap(offset), size), size)
