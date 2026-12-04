package ghicpp.eh

import ghidra.app.cmd.data.exceptionhandling.EHFunctionInfoModel
import ghidra.app.util.PseudoDisassembler
import ghidra.app.util.datatype.microsoft.DataValidationOptions
import ghidra.program.model.address.Address
import ghidra.program.model.lang.Register
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Instruction
import ghidra.program.model.listing.Program
import ghidra.program.model.mem.MemoryBlock
import ghidra.util.task.TaskMonitor
import ghidrakt.*

/** The magic numbers an MSVC `FuncInfo` starts with, one per version of the format. */
private val MAGICS = listOf(
    EHFunctionInfoModel.EH_MAGIC_NUMBER_V1,
    EHFunctionInfoModel.EH_MAGIC_NUMBER_V2,
    EHFunctionInfoModel.EH_MAGIC_NUMBER_V3,
)

/**
 * The destructors MSVC's x86 C++ exception handling calls to unwind the objects a function builds on its stack.
 * A function with such objects has a `FuncInfo`, found by its magic number, whose unwind map holds an action for
 * each state. The state that an object with a destructor opens once built is undone by a funclet that loads the
 * object's address in the frame and jumps to its destructor, `lea ecx, [ebp + d]; jmp ~T`. Nothing else is called
 * that way on an object in the frame, so each target is a destructor. Empty but for 32-bit x86.
 */
fun Program.msvcLocalDestructors(monitor: TaskMonitor = TaskMonitor.DUMMY): Set<Function> {
    if (language.processor.toString() != "x86" || defaultPointerSize != 4) return emptySet()
    val disassembler = PseudoDisassembler(this)
    return funcInfos(monitor).flatMap(::unwindActions).distinct()
        .mapNotNullTo(linkedSetOf()) { destructorAt(disassembler, it) }
}

/** The most instructions [destructorAt] reads into a funclet, up to its jump or call. */
private const val FUNCLET_PROLOGUE = 6

/** Where initialized data holds a `FuncInfo` magic number, at a 4-byte boundary. */
private fun Program.funcInfos(monitor: TaskMonitor): List<Address> = memory.blocks
    .filter { it.isInitialized && !it.isExecute }
    .flatMap { block -> MAGICS.flatMap { find(block, it, monitor) } }
    .filter { it.offset % 4 == 0L }

/** Each place [block] holds [value], little-endian. */
private fun Program.find(block: MemoryBlock, value: Int, monitor: TaskMonitor): List<Address> {
    val bytes = ByteArray(4) { (value shr (8 * it)).toByte() }
    fun from(at: Address?) = at?.takeIf { it <= block.end && !monitor.isCancelled }
        ?.let { memory.findBytes(it, block.end, bytes, null, true, monitor) }
    return generateSequence(from(block.start)) { from(it.next()) }.toList()
}

/** The actions of the unwind map of the `FuncInfo` at [at]; none where it is no valid one. */
private fun Program.unwindActions(at: Address): List<Address> = runCatching {
    val info = EHFunctionInfoModel(this, at, DataValidationOptions()).apply { validate() }
    info.unwindModel?.let { map -> (0 until info.unwindCount).mapNotNull { map.getActionAddress(it) } }
}.getOrNull().orEmpty()

/**
 * The function the funclet at [at] destroys a local with: the first jump or call in it, right after
 * `lea ecx, [ebp + d]`. MSVC's funclet starts with that `lea`; clang-cl's first sets `ebp` to the parent's frame.
 */
private fun Program.destructorAt(disassembler: PseudoDisassembler, at: Address): Function? {
    val insns = generateSequence(runCatching { disassembler.disassemble(at) }.getOrNull()) { insn ->
        insn.takeIf { it.flowType.isFallthrough }?.let { runCatching { disassembler.disassemble(it.address + it.length) } }
            ?.getOrNull()
    }.take(FUNCLET_PROLOGUE).toList()
    val transfer = insns.indexOfFirst { it.mnemonicString == "JMP" || it.mnemonicString == "CALL" }
    if (transfer < 1 || !insns[transfer - 1].loadsFrameAddress()) return null
    return insns[transfer].flows.singleOrNull()?.let(functionManager::getFunctionAt)?.orThunked
}

/** Whether this is `lea ecx, [ebp + d]`. */
private fun Instruction.loadsFrameAddress(): Boolean {
    if (mnemonicString != "LEA" || (getOpObjects(0).singleOrNull() as? Register)?.name != "ECX") return false
    return getOpObjects(1).filterIsInstance<Register>().map { it.name } == listOf("EBP")
}
