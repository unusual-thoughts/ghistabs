@file:UsesShims

package ghidrakt

import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressSetView
import ghidra.program.model.lang.Register
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Instruction
import ghidra.program.model.listing.Program
import ghidra.program.model.pcode.PcodeOp
import ghidra.program.model.pcode.Varnode
import ghidra.program.model.scalar.Scalar
import ghidra.program.util.ContextEvaluatorAdapter
import ghidra.program.util.SymbolicPropogator
import ghidra.program.util.VarnodeContext
import ghidra.util.task.TaskMonitor
import ghidrakt.compat.*

/** Input [i], or null past the last input. */
operator fun PcodeOp.get(i: Int): Varnode? = getInput(i)

/** The function this calls directly, through a thunk to what it thunks, or null for no direct call. */
fun Op.Call.directCallee(program: Program): Function? = address?.let(program.functionManager::getFunctionAt)?.orThunked

fun Varnode.asConstant() = takeIf { isConstant }?.offset

/** The constant this is, sign-extended from its size. */
fun Varnode.asSignedConstant() = asConstant()?.let { Scalar(size * Byte.SIZE_BITS, it).signedValue }

/**
 * Runs [visit] on each instruction of [this] that [SymbolicPropogator] reaches from its entry, before the
 * instruction runs, with the context holding what each register held then. The stack pointer starts as a symbol
 * in the stack's symbolic space ([VarnodeContext.isStackSymbolicSpace]), and so does every address derived from it.
 * An instruction where paths merge may be visited more than once.
 */
fun Function.propagate(monitor: TaskMonitor = TaskMonitor.DUMMY, visit: VarnodeContext.(Instruction) -> Unit) =
    program.propagate(entryPoint, body, emptySet(), monitor, visit)

/**
 * Runs [visit] on each instruction of [body] that [SymbolicPropogator] reaches from [start], as [Function.propagate]
 * does from a function's entry. The stack pointer and each of [seeds] start as a symbol of their own, which code no
 * flow reaches from its function's entry needs, as where an unwinder enters it: the propagator gives a register its
 * symbol only once an instruction moves it.
 */
fun Program.propagate(
    start: Address,
    body: AddressSetView,
    seeds: Set<Register>,
    monitor: TaskMonitor = TaskMonitor.DUMMY,
    visit: VarnodeContext.(Instruction) -> Unit,
) {
    val evaluator = object : ContextEvaluatorAdapter() {
        override fun evaluateContextBefore(context: VarnodeContext, instr: Instruction): Boolean {
            if (instr.address == start) context.seed(seeds + context.stackRegister)
            context.visit(instr)
            return false
        }
    }
    SymbolicPropogator(this).flowConstants(start, body, evaluator, false, monitor)
}

private fun VarnodeContext.seed(registers: Set<Register>) = registers
    .filterNot { getRegisterVarnodeValue(it)?.let(::isSymbol) == true }
    .forEach { r ->
        val symbol = createVarnode(0, getAddressSpace(r.name, r.bitLength), r.minimumByteSize)
        putValue(getRegisterVarnode(r), symbol, false)
    }

/** What the [size] bytes at [at] hold, where the context knows it: memory it doesn't track reads back as itself. */
fun VarnodeContext.load(at: Varnode, size: Int): Varnode? {
    val location = Varnode(at.address, size)
    return runCatching { getValue(location, null) }.getOrNull()?.takeIf { it != location }
}

/**
 * Each p-code op of [insn], with the value of each of its inputs before it runs, where the context knows it. The
 * propagator keeps no value for an instruction's own temporaries, so they are evaluated here from what the registers
 * held before it: copies, additions and subtractions, and loads from memory the context tracks.
 */
fun VarnodeContext.inputValues(insn: Instruction): List<Pair<Op, (Varnode) -> Varnode?>> {
    val written = mutableMapOf<Varnode, Varnode?>()
    fun value(v: Varnode): Varnode? = when {
        v.isConstant -> v
        v in written -> written[v]
        v.isRegister -> insn.program.getRegister(v.address, v.size)?.let(::getRegisterVarnodeValue)
        else -> null
    }
    return insn.pcode.map { raw ->
        val op = raw.typed
        val values = op.inputs.associateWith(::value)
        fun Op.Binary.both(f: (Varnode, Varnode) -> Varnode?) =
            values[left]?.let { a -> values[right]?.let { b -> runCatching { f(a, b) }.getOrNull() } }
        op.output?.let { out ->
            written[out] = when (op) {
                is Op.Copy -> values[op.source]
                is Op.IntAdd -> op.both { a, b -> add(a, b, null) }
                is Op.IntSub -> op.both { a, b -> subtract(a, b, null) }
                is Op.Load -> values[op.pointer]?.takeIf { isSymbol(it) }?.let { load(it, out.size) }
                else -> null
            }
        }
        op to values::get
    }
}

/** Whether [value] is an address in the stack frame: the stack pointer's symbol plus a constant. */
fun VarnodeContext.inFrame(value: Varnode?) = value != null && isSymbol(value) && isStackSymbolicSpace(value)
