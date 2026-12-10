package ghidrakt

import ghidra.app.cmd.function.CallDepthChangeInfo
import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressSet
import ghidra.program.model.address.AddressSetView
import ghidra.program.model.data.DoubleDataType
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.lang.PrototypeModel
import ghidra.program.model.lang.Register
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Instruction
import ghidra.program.model.listing.Program
import ghidra.program.model.pcode.PcodeOp
import ghidra.program.model.pcode.Varnode
import ghidra.program.util.VarnodeContext
import ghidra.util.task.TaskMonitor

/**
 * Where the program's default calling convention starts its stack parameters. This is the bias between a
 * gcc frame offset and a Ghidra one.
 *
 * The *default* convention, not [ghidra.program.model.listing.VariableUtilities.getBaseStackParamOffset]'s
 * per-function answer: x86gcc gives `processEntry` `stackshift="0"` against `__cdecl`'s 4,
 * so asking whichever function a caller had first could shift every stack slot in the program by a pointer.
 * Fallback as Ghidra's, for a convention with no stack ParamEntry to derive an offset from.
 */
val Program.baseStackParamOffset get() = compilerSpec.defaultCallingConvention.run {
    stackParameterOffset?.toInt() ?: stackshift
}

/**
 * This processor's frame pointer, in Ghidra's spelling: %ebp, %rbp, and SPARC's %i6, which Ghidra names
 * `fp`. Null on a processor not listed here.
 */
private val Program.framePointer get() = when (language.processor.toString()) {
    "x86" -> if (defaultPointerSize == 8) "RBP" else "EBP"
    "Sparc" -> "fp"
    else -> null
}?.let(::getRegister)

/**
 * How far below the entry SP this function's prologue set the frame pointer that gcc's stab offsets
 * count from. On x86 that is usually the one saved-FP push [Program.baseStackParamOffset] implies, but a
 * realigning `main` (gcc >= 4.1: `lea 4(%esp),%ecx; and $-16,%esp; push -4(%ecx); push %ebp`) sits a copied
 * return address deeper (Ghidra tracks the `and` at depth 0 as no change). On SPARC, `save`'s p-code copies
 * `fp = sp` before it moves `sp`, so the depth at the `save` is 0: the frame pointer is the entry SP itself,
 * nowhere near the convention's stack-parameter offset.
 *
 * Only a copy of SP into the architecture's frame register ([framePointer]) counts; a
 * processor without one keeps the convention-derived bias.
 */
fun Function.frameBias(monitor: TaskMonitor = TaskMonitor.DUMMY): Int = program.framePointer?.let { fp ->
    setsFramePointer(fp)?.let { setsFp ->
        CallDepthChangeInfo(this, AddressSet(entryPoint..setsFp.address), null, monitor)
            .getSPDepth(setsFp.address).takeIf {
                it != Function.INVALID_STACK_DEPTH_CHANGE &&
                    it != Function.UNKNOWN_STACK_DEPTH_CHANGE
            }?.let { -it }
    }
} ?: program.baseStackParamOffset

/**
 * How many instructions from the entry a prologue may take to set up its frame pointer. The scan also
 * stops at the first instruction that does not simply fall through, so this only bounds a straight run.
 */
private const val PROLOGUE_SCAN = 32

private val Program.sp get() = compilerSpec.stackPointer

/** The prologue instruction that copies SP into [fp], within its straight run from the entry. */
private fun Function.setsFramePointer(fp: Register) = program.run {
    listing
        .getInstructions(entryPoint, true).iterator().asSequence()
        .take(PROLOGUE_SCAN)
        .takeWhile { it.flowType.isFallthrough }
        .firstOrNull { ins ->
            ins.pcode.any { op ->
                op.asCopy()?.let { getRegister(it) } == sp && getRegister(op.output) == fp
            }
        }
}

/** The stack alignments an x86 frame's local area can be laid to: STACK_BOUNDARY up to a 32-byte local. */
private val FRAME_ALIGNMENTS = listOf(8, 16, 32)

/**
 * How far above their slots gcc >= 4.8 wrote this function's stab frame [offsets], read off the code in [span].
 *
 * Under LRA, dbxout's `eliminate_regs` reads reload's elimination table, last filled by `ira_costs` before
 * any hard register was allocated. `ix86_compute_frame_layout` then saw no callee-saved register, so the
 * soft frame pointer locals count from sat at `align(hfp, A)` below the CFA rather than at
 * `align(hfp + saves, A)`, where `hfp` is the return address and saved frame pointer and `A` the frame's
 * `stack_alignment_needed`. The shift is the difference of the two. The registers pushed after the frame
 * pointer give `saves`, but `A` is in no stab, and a register already live before allocation (4.8/4.9's PIC
 * `%ebx`) was in the stale layout too; so of the shifts those allow, this takes the one that puts most of
 * [offsets] on a frame-pointer displacement the code uses. 0 on a tie, and when nothing is pushed after
 * the frame pointer: then both layouts agree, as they do for every gcc before 4.8.
 */
fun Function.staleFrameShift(offsets: Collection<Int>, span: AddressSetView): Int {
    val fp = program.framePointer ?: return 0
    val setsFp = setsFramePointer(fp) ?: return 0
    val word = program.defaultPointerSize
    val saves = program.listing.getInstructions(setsFp.address, true).iterator().asSequence()
        .drop(1)
        .takeWhile { it.mnemonicString == "PUSH" }
        .count() * word
    if (saves == 0 || offsets.isEmpty()) return 0
    val used = program.listing.getInstructions(span, true).iterator().asSequence()
        .flatMap { it.pcode.asSequence() }
        .mapNotNull { it.asAdd()?.takeIf { (first, _) -> program.getRegister(first) == fp }?.second }
        .mapNotNull { it.signedConstant?.toInt() }
        // Above that, the saves themselves and the epilogue's `lea -saves(%ebp),%esp`.
        .filterTo(mutableSetOf()) { it < -saves }
    val hfp = 2 * word
    fun align(n: Int, a: Int) = (n + a - 1) / a * a
    val shifts = (listOf(word) + FRAME_ALIGNMENTS).flatMap { a ->
        (0..saves step word).map { stale -> align(hfp + saves, a) - align(hfp + stale, a) }
    }.toSortedSet()
    return shifts.maxBy { shift -> offsets.count { it - shift in used } }
}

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
        runCatching { model.getStorageLocations(this, arrayOf(type), false, false)[0].varnodes.toList() }
            .getOrDefault(emptyList())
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
private fun Instruction.leaves(body: AddressSetView) = flowType.isCall || jumpsOut(body)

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

private fun VarnodeContext.inFrame(value: Varnode?) = value != null && isSymbol(value) && isStackSymbolicSpace(value)
