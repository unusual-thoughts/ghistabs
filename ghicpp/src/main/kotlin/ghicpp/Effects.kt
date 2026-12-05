package ghicpp

import ghidra.program.model.address.AddressSetView
import ghidra.program.model.data.DoubleDataType
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.lang.PrototypeModel
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Instruction
import ghidra.program.model.listing.Program
import ghidra.program.model.pcode.PcodeOp
import ghidra.program.model.pcode.Varnode
import ghidrakt.get
import ghidrakt.orThunked

/**
 * What a function does, read from the p-code of its instructions: whether it [calls] anything, whether it
 * [storesOutside] its own frame, whether it [storesInside] it, whether it [setsReturn] (writes where it would return a
 * value, even as scratch), and how many of its instructions [work].
 *
 * An instruction works where it reads or writes memory outside the frame, branches on a condition, calls, or sets
 * the return value. Setting up the frame, spilling an argument into it and reading the argument back do no work.
 * So a getter is one instruction of work at any optimisation level, as is a function returning a constant.
 */
data class Effects(
    val calls: Boolean,
    val storesOutside: Boolean,
    val storesInside: Boolean,
    val setsReturn: Boolean,
    val work: Int,
) {
    operator fun plus(other: Effects) = Effects(
        calls || other.calls,
        storesOutside || other.storesOutside,
        storesInside || other.storesInside,
        setsReturn || other.setsReturn,
        work + other.work,
    )
}

/**
 * What [this] does, or what the function it thunks does; null where it has no instructions to read. A jump out of
 * its body counts as a call, and so does one whose target is unknown.
 */
val Function.effects: Effects? get() = orThunked.run {
    val frame = Frame(program.compilerSpec.stackPointer.let { Varnode(it.address, it.minimumByteSize) })
    val returns = program.returnStorage(callingConvention ?: program.compilerSpec.defaultCallingConvention)
    program.listing.getInstructions(body, true).map { it.effects(body, frame, returns) }.reduceOrNull(Effects::plus)
}

/**
 * Whether [this] does nothing: it calls nothing, stores nothing outside its frame, and returns no value. Such are
 * the constructors of an empty class, as gcc emits them out of line.
 */
fun Function.hasEmptyBody() = effects?.run { !calls && !storesOutside && !setsReturn } == true

/**
 * Whether [this] is a stub the linker may fold alike across classes: it calls nothing, stores nothing, and does one
 * thing at most, as `ret`, `xor eax, eax; ret 4` or `mov eax, [ecx+0x10]; ret`.
 *
 * Identical code folding is a linker option for optimised builds. A function compiled without optimisation pushes
 * its frame pointer, so it stores into its frame and is never taken for a stub. gcc does not fold, and the same
 * small function in several gcc vtables is one a base introduced.
 */
fun Function.isTrivialStub() = effects?.run { !calls && !storesOutside && !storesInside && work <= 1 } == true

/** Where a function under [model] returns a pointer, or a floating-point value. */
private fun Program.returnStorage(model: PrototypeModel): List<Varnode> =
    listOf(PointerDataType(dataTypeManager), DoubleDataType.dataType).flatMap { type ->
        runCatching { model.getStorageLocations(this, arrayOf(type), false)[0].varnodes.toList() }
            .getOrDefault(emptyList())
    }

/**
 * What the frame holds as a function runs: the varnodes that [point] into it, and those holding a value [read] back
 * from it.
 */
private class Frame(stackPointer: Varnode) {
    val point = mutableSetOf(stackPointer)
    val read = mutableSetOf<Varnode>()
}

/** What this instruction of a function with [body] does. Its p-code updates [frame]. */
private fun Instruction.effects(body: AddressSetView, frame: Frame, returns: List<Varnode>): Effects {
    frame.point.removeIf { it.isUnique }
    frame.read.removeIf { it.isUnique }
    val ops = pcode
    fun PcodeOp.sets() = output?.let { out -> returns.any(out::intersects) } == true
    val works = ops.map { op -> frame.works(op, op.sets()) }
    val flow = flowType
    return Effects(
        calls = flow.isCall || (flow.isJump && (flows.isEmpty() || flows.any { it !in body })),
        storesOutside = ops.zip(works).any { (op, worked) -> op.opcode == PcodeOp.STORE && worked },
        storesInside = ops.zip(works).any { (op, worked) -> op.opcode == PcodeOp.STORE && !worked },
        setsReturn = ops.any { it.sets() },
        work = if (works.any { it }) 1 else 0,
    )
}

/**
 * Whether [op] works, as [Effects] defines it, given whether it [setsReturn]. Its output points into the frame
 * after it where it moves a pointer into the frame by a constant. Its output holds a value read back from the frame
 * where it loads from the frame or copies such a value.
 */
private fun Frame.works(op: PcodeOp, setsReturn: Boolean): Boolean {
    val inputs = op.inputs.filterNot { it.isConstant }
    val single = inputs.singleOrNull()
    val works = when (op.opcode) {
        PcodeOp.STORE, PcodeOp.LOAD -> op[1] !in point
        PcodeOp.CBRANCH, PcodeOp.BRANCHIND, PcodeOp.CALL, PcodeOp.CALLIND -> true
        else -> setsReturn && (inputs.isEmpty() || inputs.any { it !in point && it !in read })
    }
    val moves = op.opcode in FRAME_MOVES && single in point
    val reads = (op.opcode == PcodeOp.LOAD && op[1] in point) || (op.opcode == PcodeOp.COPY && single in read)
    op.output?.let { out ->
        if (moves) point += out else point -= out
        if (reads) read += out else read -= out
    }
    return works
}

/** The ops that keep a pointer into the frame pointing into it, given one pointer and constants. */
private val FRAME_MOVES = setOf(PcodeOp.COPY, PcodeOp.INT_ADD, PcodeOp.INT_SUB, PcodeOp.INT_AND)
