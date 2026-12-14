package ghidrakt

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

/** Input [i], or null past the last input. */
operator fun PcodeOp.get(i: Int): Varnode? = getInput(i)
fun PcodeOp.asAdd(): Pair<Varnode, Varnode>? = takeIf { opcode == PcodeOp.INT_ADD }?.inputs?.let { it[0] to it[1] }
fun PcodeOp.asCopy() = takeIf { opcode == PcodeOp.COPY }?.get(0)
fun PcodeOp.asCast() = takeIf { it.opcode == PcodeOp.CAST }?.get(0)
fun PcodeOp.asCallAddr() = takeIf { opcode == PcodeOp.CALL }?.get(0)?.address

/** The function this calls directly, through a thunk to what it thunks, or null for no direct call. */
fun PcodeOp.directCallee(program: Program): Function? =
    asCallAddr()?.let(program.functionManager::getFunctionAt)?.orThunked

fun Varnode.asConstant() = takeIf { isConstant }?.offset

/** The constant this is, sign-extended from its size. */
val Varnode.signedConstant get() = asConstant()?.let { Scalar(size * Byte.SIZE_BITS, it).signedValue }

/**
 * Runs [visit] on each instruction of [this] that [SymbolicPropogator] reaches from its entry, before the
 * instruction runs, with the context holding what each register held then. The stack pointer starts as a symbol
 * in the stack's symbolic space ([VarnodeContext.isStackSymbolicSpace]), and so does every address derived from it.
 * An instruction where paths merge may be visited more than once.
 */
fun Function.propagate(monitor: TaskMonitor = TaskMonitor.DUMMY, visit: VarnodeContext.(Instruction) -> Unit) {
    val evaluator = object : ContextEvaluatorAdapter() {
        override fun evaluateContextBefore(context: VarnodeContext, instr: Instruction): Boolean {
            // The propagator gives the stack pointer its symbol only once an instruction moves it.
            if (instr.address == entryPoint) context.seedStackPointer()
            context.visit(instr)
            return false
        }
    }
    SymbolicPropogator(program).flowConstants(entryPoint, body, evaluator, false, monitor)
}

private fun VarnodeContext.seedStackPointer() {
    val sp = stackRegister
    if (getRegisterVarnodeValue(sp)?.let(::isSymbol) == true) return
    putValue(
        getRegisterVarnode(sp),
        createVarnode(0, getAddressSpace(sp.name, sp.bitLength), sp.minimumByteSize),
        false,
    )
}

/**
 * The value of each input of each p-code op of [insn], where the context knows it. The propagator keeps no value
 * for an instruction's own temporaries, so they are evaluated here from what the registers held before it: copies,
 * additions and subtractions, and loads from memory the context tracks.
 */
fun VarnodeContext.inputValues(insn: Instruction): List<Pair<PcodeOp, List<Varnode?>>> {
    val written = mutableMapOf<Varnode, Varnode?>()
    fun value(v: Varnode): Varnode? = when {
        v.isConstant -> v
        v in written -> written[v]
        v.isRegister -> insn.program.getRegister(v.address, v.size)?.let(::getRegisterVarnodeValue)
        else -> null
    }
    return insn.pcode.map { op ->
        val inputs = op.inputs.map(::value)
        fun both(f: (Varnode, Varnode) -> Varnode?) =
            inputs[0]?.let { a -> inputs[1]?.let { b -> runCatching { f(a, b) }.getOrNull() } }
        op.output?.let { out ->
            written[out] = when (op.opcode) {
                PcodeOp.COPY -> inputs[0]

                PcodeOp.INT_ADD -> both { a, b -> add(a, b, null) }

                PcodeOp.INT_SUB -> both { a, b -> subtract(a, b, null) }

                PcodeOp.LOAD -> inputs[1]?.takeIf { isSymbol(it) }?.let { at ->
                    val location = Varnode(at.address, out.size)
                    runCatching { getValue(location, null) }.getOrNull()?.takeIf { it != location }
                }

                else -> null
            }
        }
        op to inputs
    }
}

/** Whether [value] is an address in the stack frame: the stack pointer's symbol plus a constant. */
fun VarnodeContext.inFrame(value: Varnode?) = value != null && isSymbol(value) && isStackSymbolicSpace(value)
