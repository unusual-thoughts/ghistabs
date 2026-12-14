package ghidrakt

import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressSetView
import ghidra.program.model.data.DoubleDataType
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.lang.PrototypeModel
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Instruction
import ghidra.program.model.listing.Program
import ghidra.program.model.pcode.PcodeOp
import ghidra.program.model.pcode.Varnode
import ghidra.program.util.VarnodeContext
import ghidra.util.task.TaskMonitor

/**
 * What a function does beyond keeping its own frame, read by propagating its p-code ([propagate]): whether it
 * [calls] anything, whether it [storesOutside] its frame, whether it [storesInside] it, whether it [setsReturn]
 * (writes where it would return a value, even as scratch), how many of its instructions [work], and whether it
 * [exits]: returns, or jumps out of its body. A function that never exits ends in a call that doesn't return.
 *
 * An instruction works where it reads or writes memory outside the frame, branches on a condition, calls, or sets
 * the return value. Setting up the frame, spilling an argument into it and reading the argument back do no work.
 * So a getter is one instruction of work at any optimisation level, as is a function returning a constant.
 */
data class Footprint(
    val calls: Boolean,
    val storesOutside: Boolean,
    val storesInside: Boolean,
    val setsReturn: Boolean,
    val work: Int,
    val exits: Boolean,
) {
    operator fun plus(other: Footprint) = Footprint(
        calls || other.calls,
        storesOutside || other.storesOutside,
        storesInside || other.storesInside,
        setsReturn || other.setsReturn,
        work + other.work,
        exits || other.exits,
    )
}

/**
 * The footprint of [this], or of the function it thunks; null where propagation reaches no instruction. A jump out
 * of its body counts as a call, and so does one whose target is unknown.
 */
fun Function.footprint(monitor: TaskMonitor = TaskMonitor.DUMMY): Footprint? = orThunked.run {
    val returns = program.returnStorage(callingConvention ?: program.compilerSpec.defaultCallingConvention)
    val each = mutableMapOf<Address, Footprint>()
    propagate(monitor) { insn -> each[insn.address] = footprint(insn, body, returns) }
    each.values.reduceOrNull(Footprint::plus)
}

/** Where a function under [model] returns a pointer, or a floating-point value. */
private fun Program.returnStorage(model: PrototypeModel): List<Varnode> =
    listOf(PointerDataType(dataTypeManager), DoubleDataType.dataType).flatMap { type ->
        storageFor(model, returned = type).ret?.varnodes?.toList().orEmpty()
    }

/** The footprint of [insn], one instruction of a function with [body], from what the registers hold before it. */
private fun VarnodeContext.footprint(insn: Instruction, body: AddressSetView, returns: List<Varnode>): Footprint {
    val readBack = mutableSetOf<Varnode>()
    val ops = inputValues(insn).map { (op, inputs) ->
        val sets = op.output?.let { out -> returns.any(out::intersects) } == true
        val works = works(op, inputs, sets, readBack)
        val reads = (op.opcode == PcodeOp.LOAD && !works) || (op.opcode == PcodeOp.COPY && op.inputs[0] in readBack)
        op.output?.let { if (reads) readBack += it }
        Triple(op, sets, works)
    }
    fun stores(outside: Boolean) = ops.any { (op, _, works) -> op.opcode == PcodeOp.STORE && works == outside }
    return Footprint(
        calls = insn.leaves(body),
        storesOutside = stores(outside = true),
        storesInside = stores(outside = false),
        setsReturn = ops.any { it.second },
        work = if (ops.any { it.third }) 1 else 0,
        exits = insn.pcode.any { it.opcode == PcodeOp.RETURN } || insn.jumpsOut(body),
    )
}

/** Whether this calls, or jumps out of [body] or to a target unknown ([jumpsOut]). */
fun Instruction.leaves(body: AddressSetView) = flowType.isCall || jumpsOut(body)

private fun Instruction.jumpsOut(body: AddressSetView) =
    flowType.isJump && (flows.isEmpty() || flows.any { it !in body })

/**
 * Whether [op] works, as [Footprint] defines it, given the values of its [inputs], whether it [sets] the return
 * value, and the varnodes this instruction has [readBack] from the frame so far.
 */
private fun VarnodeContext.works(op: PcodeOp, inputs: List<Varnode?>, sets: Boolean, readBack: Set<Varnode>) =
    when (op.opcode) {
        PcodeOp.STORE, PcodeOp.LOAD -> !inFrame(inputs[1])

        PcodeOp.CBRANCH, PcodeOp.BRANCHIND, PcodeOp.CALL, PcodeOp.CALLIND -> true

        else -> sets && op.inputs.zip(inputs).filterNot { it.first.isConstant }
            .let { vars -> vars.isEmpty() || vars.any { (v, value) -> !inFrame(value) && v !in readBack } }
    }
