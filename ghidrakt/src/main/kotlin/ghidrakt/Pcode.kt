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
fun PcodeOp.asAdd(): Pair<Varnode, Varnode>? = takeIf { opcode == PcodeOp.INT_ADD }?.inputs?.let { it[0] to it[1] }
fun PcodeOp.asStore(): Pair<Varnode, Varnode>? = takeIf { opcode == PcodeOp.STORE }?.inputs?.let { it[1] to it[2] }
fun PcodeOp.asLoad() = takeIf { opcode == PcodeOp.LOAD }?.get(1)
fun PcodeOp.asPtrSub(): Pair<Varnode, Varnode>? = takeIf { opcode == PcodeOp.PTRSUB }?.inputs?.let { it[0] to it[1] }

/** A PTRADD's base, index and element size. */
fun PcodeOp.asPtrAdd(): Triple<Varnode, Varnode, Varnode>? =
    takeIf { opcode == PcodeOp.PTRADD }?.inputs?.let { Triple(it[0], it[1], it[2]) }

/** The two terms this adds: an INT_ADD, or a PTRADD of one-byte elements. */
fun PcodeOp.asSum(): Pair<Varnode, Varnode>? =
    asAdd() ?: asPtrAdd()?.takeIf { (_, _, size) -> size.asConstant() == 1L }?.let { (base, index) -> base to index }

/**
 * What this offsets by a constant, and by how much: an INT_ADD, INT_SUB or PTRSUB of a constant, or a PTRADD of a
 * constant index by a constant element size.
 */
fun PcodeOp.asConstantOffset(): Pair<Varnode, Long>? = this[1]?.asConstant()?.let { k ->
    when (opcode) {
        PcodeOp.INT_ADD, PcodeOp.PTRSUB -> k
        PcodeOp.INT_SUB -> -k
        PcodeOp.PTRADD -> this[2]?.asConstant()?.times(k)
        else -> null
    }
}?.let { offset -> this[0]?.let { it to offset } }

fun PcodeOp.asCopy() = takeIf { opcode == PcodeOp.COPY }?.get(0)
fun PcodeOp.asCast() = takeIf { opcode == PcodeOp.CAST }?.get(0)
fun PcodeOp.asCopyOrCast() = asCopy() ?: asCast()
fun PcodeOp.asPhi() = takeIf { opcode == PcodeOp.MULTIEQUAL }?.inputs?.toList()

/** The condition a CBRANCH branches on. */
fun PcodeOp.asCBranch() = takeIf { opcode == PcodeOp.CBRANCH }?.get(1)

/** The two sides an INT_EQUAL or INT_NOTEQUAL compares. */
fun PcodeOp.asEqualityTest(): Pair<Varnode, Varnode>? =
    takeIf { opcode == PcodeOp.INT_EQUAL || opcode == PcodeOp.INT_NOTEQUAL }?.inputs?.let { it[0] to it[1] }

val PcodeOp.isCall get() = opcode == PcodeOp.CALL
fun PcodeOp.asCallAddr() = takeIf { opcode == PcodeOp.CALL }?.get(0)?.address
fun PcodeOp.asCallArgs() = takeIf { opcode == PcodeOp.CALL }?.inputs?.drop(1)

/** The function this calls directly, through a thunk to what it thunks, or null for no direct call. */
fun PcodeOp.directCallee(program: Program): Function? =
    asCallAddr()?.let(program.functionManager::getFunctionAt)?.orThunked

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
                PcodeOp.LOAD -> inputs[1]?.takeIf { isSymbol(it) }?.let { load(it, out.size) }
                else -> null
            }
        }
        op to inputs
    }
}

/** Whether [value] is an address in the stack frame: the stack pointer's symbol plus a constant. */
fun VarnodeContext.inFrame(value: Varnode?) = value != null && isSymbol(value) && isStackSymbolicSpace(value)
