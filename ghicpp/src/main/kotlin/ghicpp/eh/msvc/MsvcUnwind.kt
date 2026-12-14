package ghicpp.eh.msvc

import ghicpp.eh.frameCalls
import ghidra.app.cmd.data.exceptionhandling.EHFunctionInfoModel
import ghidra.app.util.datatype.microsoft.DataValidationOptions
import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressSet
import ghidra.program.model.listing.Function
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
    return funcInfos(monitor).flatMap(::unwindActions).distinct()
        .mapNotNullTo(linkedSetOf()) { destructorAt(it, monitor) }
}

/** How many bytes of a funclet no function holds [destructorAt] reads, up to its jump or call. */
private const val FUNCLET_SPAN = 0x20L

/** Where initialized data holds a `FuncInfo` magic number, at a 4-byte boundary. */
private fun Program.funcInfos(monitor: TaskMonitor): List<Address> = memory.blocks
    .filter { isData(it.start) }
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
 * The function the funclet at [at] destroys a local with: the first call or jump out of it, passed an address in
 * the frame `ebp` points into, read through p-code ([frameCalls]). MSVC's funclet is `lea ecx, [ebp + d]` then
 * a jump; clang-cl's first moves `ebp`, then calls.
 */
private fun Program.destructorAt(at: Address, monitor: TaskMonitor): Function? {
    val body = functionManager.getFunctionAt(at)?.body ?: AddressSet(at, at + FUNCLET_SPAN)
    val first = frameCalls(at, body, setOfNotNull(framePointer), monitor = monitor).firstOrNull() ?: return null
    return first.takeIf { it.local }?.insn?.flows?.singleOrNull()?.let(functionManager::getFunctionAt)?.orThunked
}
