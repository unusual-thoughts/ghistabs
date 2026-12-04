package ghicpp.eh

import ghidra.program.model.address.Address
import ghidra.program.model.lang.OperandType
import ghidra.program.model.lang.Register
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Instruction
import ghidra.program.model.listing.Program
import ghidra.program.model.scalar.Scalar
import ghidra.util.task.TaskMonitor
import ghidrakt.*

/** The most instructions before an `_Unwind_SjLj_Resume` call that [sjljLocalDestructors] reads back. */
private const val MAX_PAD = 64

/** The registers a cdecl call may leave anything in. */
private val CALLER_SAVED = setOf("EAX", "ECX", "EDX")

/**
 * The destructors gcc's SJLJ cleanup landing pads call on the objects a function builds on its stack. A pad
 * destroys what was live at the call that threw, then calls `_Unwind_SjLj_Resume` to go on unwinding, so each
 * function a pad passes the address of a local, `lea r, d(%ebp)` with d negative, as its first argument is a
 * destructor: read in the straight-line code ending in that call. Empty where no function is named
 * `_Unwind_SjLj_Resume`, and but for 32-bit x86.
 */
fun Program.sjljLocalDestructors(monitor: TaskMonitor = TaskMonitor.DUMMY): Set<Function> {
    if (language.processor.toString() != "x86" || defaultPointerSize != 4) return emptySet()
    val resumes = functionManager.getFunctions(true).filter { it.orThunked.name.trimStart('_') == RESUME }
    if (resumes.isEmpty()) return emptySet()
    val receivers = SjljRegistrationFinder(this).find(memory.executeSet, monitor).mapNotNullTo(mutableSetOf()) {
        it.resume
    }
    return resumes.flatMap { f -> referenceManager.getReferencesTo(f.entryPoint).filter { it.referenceType.isCall } }
        .takeWhile { !monitor.isCancelled }
        .flatMap { padDestroying(it.fromAddress, receivers) }
        .mapNotNullTo(linkedSetOf()) { functionManager.getFunctionAt(it)?.orThunked }
}

/**
 * The functions the straight-line code before the call at [resume] calls with a local's address first: the
 * instructions back to the last jump or return, or to one of [receivers], where a registration resumes after
 * a throw, read forward, following which register holds which `%ebp` displacement and what goes on the stack's
 * top.
 */
private fun Program.padDestroying(resume: Address, receivers: Set<Address>): List<Address> {
    val back = generateSequence(listing.getInstructionBefore(resume)) { listing.getInstructionBefore(it.address) }
        .take(MAX_PAD)
        .takeWhile { !it.flowType.isJump && !it.flowType.isTerminal }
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
            "LEA" -> dest?.let { r -> insn.ebpDisplacement(1)?.let { frame[r.name] = it } ?: frame.remove(r.name) }

            "PUSH" -> top = insn.register(0)?.let { frame[it.name] }

            "MOV" if dest == null && insn.isStackTop(0) -> top = insn.register(1)?.let { frame[it.name] }

            "CALL" -> {
                called = insn.flows.singleOrNull()?.takeIf { (top ?: 0) < 0 }
                CALLER_SAVED.forEach(frame::remove)
                top = null
            }

            else -> dest?.let { frame.remove(it.name) }
        }
        called
    }
}

/** The register operand [i] is, not one it addresses memory through. */
private fun Instruction.register(i: Int) =
    getOpObjects(i).singleOrNull()?.takeIf { OperandType.isRegister(getOperandType(i)) } as? Register

/** The displacement from `%ebp` operand [i] addresses, `d(%ebp)` alone. */
private fun Instruction.ebpDisplacement(i: Int): Long? {
    val objs = getOpObjects(i)
    if (objs.filterIsInstance<Register>().map { it.name } != listOf("EBP")) return null
    return objs.filterIsInstance<Scalar>().singleOrNull()?.signedValue ?: 0L
}

/** Whether operand [i] is `(%esp)`, the stack's top, where gcc puts a call's first argument. */
private fun Instruction.isStackTop(i: Int) = OperandType.isDynamic(getOperandType(i)) &&
    getOpObjects(i).let { objs -> objs.size == 1 && (objs[0] as? Register)?.name == "ESP" }

private const val RESUME = "Unwind_SjLj_Resume"
