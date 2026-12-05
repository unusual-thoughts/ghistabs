package ghicpp.eh

import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressSetView
import ghidra.program.model.data.DataType
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.data.VoidDataType
import ghidra.program.model.lang.CompilerSpec
import ghidra.program.model.lang.PrototypeModel
import ghidra.program.model.lang.Register
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Instruction
import ghidra.program.model.listing.Program
import ghidra.program.model.pcode.Varnode
import ghidra.program.util.ContextEvaluator
import ghidra.program.util.ContextEvaluatorAdapter
import ghidra.program.util.SymbolicPropogator
import ghidra.program.util.VarnodeContext
import ghidra.util.task.TaskMonitor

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

private const val THISCALL = CompilerSpec.CALLING_CONVENTION_thiscall

private fun Program.firstArgument(model: PrototypeModel): FirstArgument? {
    val types = arrayOf<DataType>(VoidDataType.dataType, PointerDataType(VoidDataType.dataType, dataTypeManager))
    val storage = runCatching { model.getStorageLocations(this, types, false, false) }.getOrNull()?.getOrNull(1)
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
 * calls leave alone that hold an address on the stack at its first call, read by propagating p-code from its
 * entry ([SymbolicPropogator]). A frame pointer, whichever register the architecture or the compiler picks.
 */
internal fun Program.framePointers(function: Function, monitor: TaskMonitor = TaskMonitor.DUMMY): Set<Register> {
    val kept = compilerSpec.defaultCallingConvention.unaffectedList.filter { it.isRegister }
        .mapNotNull { getRegister(it.address, it.size) }
        .filter { it != compilerSpec.stackPointer }
    var found = emptySet<Register>()
    val evaluator = object : ContextEvaluatorAdapter() {
        override fun evaluateContextBefore(context: VarnodeContext, instr: Instruction): Boolean {
            if (!instr.flowType.isCall) return false
            found = kept.filterTo(mutableSetOf()) { r ->
                context.getRegisterVarnodeValue(r)?.let { context.isSymbol(it) && context.isStackSymbolicSpace(it) } ==
                    true
            }
            return true
        }
    }
    SymbolicPropogator(this).flowConstants(function.entryPoint, function.body, evaluator, false, monitor)
    return found
}

/**
 * Each call in [body], and each jump out of it, read from [start] by propagating p-code ([SymbolicPropogator]): so
 * the code needs no particular instructions, and may move its frame pointer itself, as clang-cl's funclets do and
 * gcc's SJLJ receivers. A first argument ([arguments]) is local where it is what the stack pointer or one of
 * [bases] held at [start], plus a constant. [slot] asks too for the constant at an offset from [slotBase] where
 * each call runs.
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
    val evaluator = object : ContextEvaluatorAdapter() {
        override fun evaluateContextBefore(context: VarnodeContext, instr: Instruction): Boolean {
            if (instr.address == start) context.seed(bases + context.stackRegister)
            val flow = instr.flowType
            if (!flow.isCall && !(flow.isJump && !flow.isConditional && instr.flows.none { it in body })) return false
            fun isLocal(v: Varnode?) = v != null && context.isSymbol(v) &&
                (context.isStackSymbolicSpace(v) || v.address.addressSpace.name in names)
            val local = arguments.any { isLocal(context.argument(it, this)) }
            val held = slotBase?.let(context::getRegisterVarnodeValue)?.takeIf { slot != null && context.isSymbol(it) }
                ?.let { context.constantAt(it, slot!!, this) }
            calls.putIfAbsent(instr.address, FrameCall(instr, local, held))
            return false
        }
    }
    SymbolicPropogator(this).flowConstants(start, body, evaluator, false, monitor)
    return calls.values.sortedBy { it.insn.address }
}

/**
 * Each of [registers] that holds no value yet as its own symbol, what it held at the start plus 0: code reached by
 * no flow from its function's entry, as an unwinder enters, starts with none, and a store through one is kept only
 * once it has one.
 */
private fun VarnodeContext.seed(registers: Set<Register>) {
    for (r in registers) {
        if (getRegisterVarnodeValue(r)?.let(::isSymbol) == true) continue
        val symbol = createVarnode(0, getAddressSpace(r.name, r.bitLength), r.minimumByteSize)
        putValue(getRegisterVarnode(r), symbol, false)
    }
}

/** What a call is passed as its first argument where [at] says: a register's value, or a word on the stack. */
private fun VarnodeContext.argument(at: FirstArgument, evaluator: ContextEvaluator): Varnode? {
    at.register?.let { return getRegisterVarnodeValue(it) }
    val top = getRegisterVarnodeValue(stackRegister)?.takeIf { isSymbol(it) } ?: return null
    return read(top, at.stack ?: return null, stackRegister.minimumByteSize, evaluator)
}

/** The constant word the memory at [base] plus [offset] holds. */
private fun VarnodeContext.constantAt(base: Varnode, offset: Long, evaluator: ContextEvaluator): Long? =
    read(base, offset, 4, evaluator)?.takeIf { it.isConstant }?.offset?.let { (it shl 32) shr 32 }

/**
 * What the [size] bytes at [base] plus [offset] hold, where it is known: an unknown location reads back as
 * itself.
 */
private fun VarnodeContext.read(base: Varnode, offset: Long, size: Int, evaluator: ContextEvaluator): Varnode? {
    val mask = if (base.size >= 8) -1L else (1L shl (base.size * 8)) - 1
    val location = Varnode(base.address.addressSpace.getAddress((base.offset + offset) and mask), size)
    return runCatching { getValue(location, evaluator) }.getOrNull()?.takeIf { it != location }
}
