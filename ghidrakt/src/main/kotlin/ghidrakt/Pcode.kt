package ghidrakt

import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Program
import ghidra.program.model.pcode.PcodeOp
import ghidra.program.model.pcode.Varnode
import ghidra.program.model.scalar.Scalar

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
