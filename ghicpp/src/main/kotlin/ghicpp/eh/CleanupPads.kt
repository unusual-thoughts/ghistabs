package ghicpp.eh

import ghidra.app.util.opinion.PeLoader
import ghidra.program.model.address.Address
import ghidra.program.model.lang.OperandType
import ghidra.program.model.lang.Register
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Instruction
import ghidra.program.model.listing.Program
import ghidra.program.model.scalar.Scalar
import ghidra.util.task.TaskMonitor
import ghidrakt.*

/** The most instructions before a resume call that [cleanupLocalDestructors] reads back. */
private const val MAX_PAD = 64

/** How many instructions before the resume call gcc stores its call-site index: the argument's push comes between. */
private const val CALL_SITE_STORE = 3

/** What a cleanup pad calls last to go on unwinding: SJLJ's, and the table-driven unwinder's (DWARF and SEH). */
private val RESUMES = setOf("Unwind_SjLj_Resume", "Unwind_Resume")

/**
 * The destructors gcc's cleanup landing pads call on the objects a function builds on its stack, with SJLJ or
 * table-driven unwinding alike. A pad destroys what was live at the call that threw, then calls
 * `_Unwind_SjLj_Resume` or `_Unwind_Resume` to go on unwinding, so each function a pad passes the address of a
 * local, `lea r, d(%ebp)` with d negative, as its first argument is a destructor: read in the straight-line code
 * ending in that call. The first argument is the stack's top on 32-bit x86, RDI on x86-64 and RCX on 64-bit
 * Windows, where gcc unwinds through SEH. With SJLJ the resume needs no name ([sjljResumeAfter]). Empty on other
 * processors.
 */
fun Program.cleanupLocalDestructors(monitor: TaskMonitor = TaskMonitor.DUMMY): Set<Function> {
    if (language.processor.toString() != "x86") return emptySet()
    val registrations = when {
        SjljRegistrationFinder.canFind(this) -> SjljRegistrationFinder(this).find(memory.executeSet, monitor)
        else -> emptyList()
    }
    val receivers = registrations.mapNotNullTo(mutableSetOf()) { it.resume }
    val resumes = functionManager.getFunctions(true)
        .filter { it.orThunked.name.trimStart('_') in RESUMES }
        .mapTo(mutableSetOf()) { it.entryPoint } + registrations.mapNotNull { sjljResumeAfter(it) }
    if (resumes.isEmpty()) return emptySet()
    val abi = when {
        defaultPointerSize != 8 -> Frame.X86
        executableFormat == PeLoader.PE_NAME -> Frame.WIN64
        else -> Frame.X64
    }
    return resumes.flatMap { f -> referenceManager.getReferencesTo(f).filter { it.referenceType.isCall } }
        .takeWhile { !monitor.isCancelled }
        .flatMap { padDestroying(it.fromAddress, receivers, abi) }
        .mapNotNullTo(linkedSetOf()) { functionManager.getFunctionAt(it)?.orThunked }
}

/**
 * Where [base] points into the frame, where a call's first argument goes, in [argument] or at the stack's top
 * where it is null, and the registers a call may leave anything in ([clobbered]).
 */
private enum class Frame(val base: String, val argument: String?, val clobbered: Set<String>) {
    X86("EBP", null, setOf("EAX", "ECX", "EDX")),
    X64("RBP", "RDI", setOf("RAX", "RCX", "RDX", "RSI", "RDI", "R8", "R9", "R10", "R11")),
    WIN64("RBP", "RCX", setOf("RAX", "RCX", "RDX", "R8", "R9", "R10", "R11")),
}

/**
 * The functions the code before the call at [resume] calls with a local's address first: the instructions that run
 * before it ([runsBefore]) back to a jump or return, or to one of [receivers], where an SJLJ registration resumes
 * after a throw, read forward, following which register holds which displacement from [abi]'s frame base and what
 * goes on the stack's top.
 */
private fun Program.padDestroying(resume: Address, receivers: Set<Address>, abi: Frame): List<Address> {
    val back = generateSequence(listing.getInstructionAt(resume)?.let(::runsBefore), ::runsBefore)
        .take(MAX_PAD)
        .toList()
    // Where the registration resumes, if not after a jump or return: the pads for each state fall through to the next.
    val start = back.indexOfFirst { it.address in receivers }
    val pad = (if (start < 0) back else back.take(start + 1)).asReversed()
    val frame = mutableMapOf<String, Long>()
    var top: Long? = null
    return pad.mapNotNull { insn ->
        val dest = insn.register(0)
        var called: Address? = null
        when (insn.mnemonicString) {
            "LEA" -> dest?.let { r ->
                insn.displacement(1, abi.base)?.let { frame[r.name] = it } ?: frame.remove(r.name)
            }

            "PUSH" -> top = insn.register(0)?.let { frame[it.name] }

            "MOV" if dest == null && insn.isStackTop(0) -> top = insn.register(1)?.let { frame[it.name] }

            "MOV" if dest != null -> insn.register(1)?.let { frame[it.name] }?.let { frame[dest.name] = it }
                ?: frame.remove(dest.name)

            "CALL" -> {
                val argument = abi.argument?.let { frame[it] } ?: top
                called = insn.flows.singleOrNull()?.takeIf { (argument ?: 0) < 0 }
                abi.clobbered.forEach(frame::remove)
                top = null
            }

            else -> dest?.let { frame.remove(it.name) }
        }
        called
    }
}

/**
 * What runs right before [insn] in straight-line code: the instruction before it where that falls through, else the
 * one conditional jump to it from before it, as the stack protector's check jumps over its failure call; null where
 * neither, as after a jump or a return.
 */
private fun Program.runsBefore(insn: Instruction): Instruction? {
    val before = listing.getInstructionBefore(insn.address) ?: return null
    if (before.hasFallthrough()) return before
    return referenceManager.getReferencesTo(insn.address)
        .filter { it.referenceType.isConditional && it.referenceType.isJump && it.fromAddress < insn.address }
        .singleOrNull()?.let { listing.getInstructionAt(it.fromAddress) }
}

/**
 * What the pad at [registration]'s receiver calls to go on unwinding, named or not, as in a stripped static build:
 * the first call in the straight-line code from the receiver that gcc puts outside every call site, by storing -1
 * as the context's call-site index within the few instructions before it.
 */
private fun Program.sjljResumeAfter(registration: SjljRegistration): Address? {
    val callSite = registration.lsdaDisplacement - SjljTypes.LSDA_OFFSET + SjljTypes.CALL_SITE_OFFSET
    val pad = generateSequence(registration.resume?.let(listing::getInstructionAt)) { insn ->
        insn.takeIf { it.hasFallthrough() && !it.flowType.isJump }?.let { listing.getInstructionAt(it.fallThrough) }
    }.take(MAX_PAD).toList()
    return pad.withIndex()
        .firstOrNull { (k, insn) ->
            insn.flowType.isCall && pad.subList(maxOf(0, k - CALL_SITE_STORE), k).any { it.storesNoCallSite(callSite) }
        }
        ?.value?.flows?.singleOrNull()
}

/** Whether this is `movl $-1, d(%ebp)` with d [callSite]: no call site, so no landing pad, for the next call. */
private fun Instruction.storesNoCallSite(callSite: Long) = mnemonicString == "MOV" &&
    displacement(0, "EBP") == callSite && getScalar(1)?.unsignedValue?.toInt() == -1

/** The register operand [i] is, not one it addresses memory through. */
private fun Instruction.register(i: Int) =
    getOpObjects(i).singleOrNull()?.takeIf { OperandType.isRegister(getOperandType(i)) } as? Register

/** The displacement from [base] operand [i] addresses, `d(base)` alone. */
private fun Instruction.displacement(i: Int, base: String): Long? {
    val objs = getOpObjects(i)
    if (objs.filterIsInstance<Register>().map { it.name } != listOf(base)) return null
    return objs.filterIsInstance<Scalar>().singleOrNull()?.signedValue ?: 0L
}

/** Whether operand [i] is `(%esp)`, the stack's top, where 32-bit gcc puts a call's first argument. */
private fun Instruction.isStackTop(i: Int) = OperandType.isDynamic(getOperandType(i)) &&
    getOpObjects(i).let { objs -> objs.size == 1 && (objs[0] as? Register)?.name == "ESP" }
