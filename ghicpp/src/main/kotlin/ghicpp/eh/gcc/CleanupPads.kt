package ghicpp.eh.gcc

import ghicpp.eh.FirstArgument
import ghicpp.eh.firstArguments
import ghicpp.eh.frameCalls
import ghicpp.eh.framePointers
import ghicpp.eh.gcc.sjlj.SjljRegistration
import ghicpp.eh.gcc.sjlj.SjljRegistrationFinder
import ghicpp.eh.gcc.sjlj.SjljTypes
import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressSet
import ghidra.program.model.lang.Register
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Instruction
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import ghidrakt.*

/** The most instructions before a resume call that [cleanupLocalDestructors] reads back. */
private const val MAX_PAD = 64

/**
 * What a cleanup pad calls last to go on unwinding: SJLJ's, the table-driven unwinder's (DWARF and SEH), and ARM
 * EHABI's.
 */
private val RESUMES = setOf("Unwind_SjLj_Resume", "Unwind_Resume", "cxa_end_cleanup")

/**
 * The destructors gcc's cleanup landing pads call on the objects a function builds on its stack, with SJLJ,
 * table-driven or ARM EHABI unwinding alike. A pad destroys what was live at the call that threw, then calls
 * `_Unwind_SjLj_Resume`, `_Unwind_Resume` or `__cxa_end_cleanup` to go on unwinding, so each function a pad passes
 * the address of a local as its first argument is a destructor: read in the straight-line code ending in that call
 * ([padDestroying]). With SJLJ the resume needs no name ([sjljResumeAfter]). ARM EHABI's pads need
 * disassembling first ([disassembleArmLandingPads]).
 */
fun Program.cleanupLocalDestructors(monitor: TaskMonitor = TaskMonitor.DUMMY): Set<Function> {
    val registrations = when {
        SjljRegistrationFinder.canFind(this) -> SjljRegistrationFinder(this).find(memory.executeSet, monitor)
        else -> emptyList()
    }
    val receivers = registrations.mapNotNullTo(mutableSetOf()) { it.resume }
    val resumes = functions
        .filter { it.orThunked.name.trimStart('_') in RESUMES }
        .mapTo(mutableSetOf()) { it.entryPoint } + registrations.mapNotNull { sjljResumeAfter(it, monitor) }
    if (resumes.isEmpty()) return emptySet()
    val arguments = firstArguments()
    val bases = Memo { f: Function -> framePointers(f, monitor) }
    return resumes.flatMap { f -> referenceManager.getReferencesTo(f).filter { it.referenceType.isCall } }
        .takeWhile { !monitor.isCancelled }
        .flatMap { padDestroying(it.fromAddress, receivers, arguments, bases, monitor) }
        .mapNotNullTo(linkedSetOf()) { functionManager.getFunctionAt(it)?.orThunked }
}

/**
 * The functions the code before the call at [resume] calls with a local's address first: the instructions that run
 * before it ([runsBefore]) back to a jump or return, or to one of [receivers], where an SJLJ registration resumes
 * after a throw, read forward ([frameCalls]) with the frame pointers of the function they are in ([bases]).
 */
private fun Program.padDestroying(
    resume: Address,
    receivers: Set<Address>,
    arguments: List<FirstArgument>,
    bases: (Function) -> Set<Register>,
    monitor: TaskMonitor,
): List<Address> {
    val back = generateSequence(listing.getInstructionAt(resume)?.let(::runsBefore), ::runsBefore)
        .take(MAX_PAD)
        .toList()
    // Where the registration resumes, if not after a jump or return: the pads for each state fall through to the next.
    val start = back.indexOfFirst { it.address in receivers }
    val pad = (if (start < 0) back else back.take(start + 1)).asReversed().ifEmpty { return emptyList() }
    val function = functionManager.getFunctionContaining(resume)
        ?: functionManager.getFunctions(resume, false).firstOrNull()
        ?: return emptyList()
    val body = pad.span
    return frameCalls(pad.first().address, body, bases(function), arguments, monitor = monitor)
        .filter { it.local && it.insn.flowType.isCall }
        .mapNotNull { it.insn.flows.singleOrNull() }
}

/**
 * What runs right before [insn] in straight-line code: the instruction before it where that falls through, else the
 * one conditional jump to it from before it, as the stack protector's check jumps over its failure call; null where
 * neither, as after a jump or a return.
 */
private fun Program.runsBefore(insn: Instruction): Instruction? = (
    insn.fallFrom ?: referenceManager.getReferencesTo(insn.address)
        .singleOrNull { it.referenceType.isConditional && it.referenceType.isJump && it.fromAddress < insn.address }
        ?.fromAddress
    )?.let(listing::getInstructionAt)

/**
 * What the pad at [registration]'s receiver calls to go on unwinding, named or not, as in a stripped static build:
 * the first call in the straight-line code from the receiver that gcc puts outside every call site, having stored
 * -1 as the context's call-site index in the frame by then ([frameCalls]).
 */
private fun Program.sjljResumeAfter(registration: SjljRegistration, monitor: TaskMonitor): Address? {
    val callSite = registration.lsdaDisplacement - SjljTypes.LSDA_OFFSET + SjljTypes.CALL_SITE_OFFSET
    val pad = generateSequence(registration.resume?.let(listing::getInstructionAt)) { insn ->
        insn.takeIf { it.hasFallthrough() && !it.flowType.isJump }?.let { listing.getInstructionAt(it.fallThrough) }
    }.take(MAX_PAD).toList().ifEmpty { return null }
    val body = pad.span
    val frame = framePointer ?: return null
    return frameCalls(pad.first().address, body, setOf(frame), slotBase = frame, slot = callSite, monitor = monitor)
        .firstOrNull { it.insn.flowType.isCall && it.slot == -1L }
        ?.insn?.flows?.singleOrNull()
}

/** The addresses [this] instructions take up. */
private val List<Instruction>.span
    get() = AddressSet().apply { for (insn in this@span) add(insn.minAddress, insn.maxAddress) }
