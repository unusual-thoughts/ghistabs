package ghicpp.analyzers

import ghicpp.eh.gcc.ARM_EXIDX
import ghicpp.eh.gcc.disassembleArmLandingPads
import ghidra.app.services.AbstractAnalyzer
import ghidra.app.services.AnalysisPriority
import ghidra.app.services.AnalyzerType
import ghidra.app.util.importer.MessageLog
import ghidra.program.model.address.AddressSetView
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor

/**
 * Disassembles the landing pads ARM EHABI's exception tables name ([disassembleArmLandingPads]): Ghidra reads its
 * `.ARM.exidx` and `.ARM.extab` for no code, so a pad only the unwinder enters stays bytes, and the cleanup pads
 * that destroy a function's locals ([ghicpp.eh.gcc.cleanupLocalDestructors]) with it. Run on the code as it is
 * disassembled, so that the analyzers after it see the pads as any other code.
 */
class ArmLandingPadAnalyzer :
    AbstractAnalyzer(
        NAME,
        "Disassemble the landing pads ARM EHABI's .ARM.exidx and .ARM.extab tables name, which only the unwinder " +
            "enters.",
        AnalyzerType.INSTRUCTION_ANALYZER,
    ) {
    init {
        // As each function's code comes, which says whether it is Thumb code, before the analyzers reading it.
        priority = AnalysisPriority.DISASSEMBLY.after()
        setDefaultEnablement(true)
    }

    override fun canAnalyze(program: Program) =
        program.language.processor.toString() == "ARM" && program.memory.getBlock(ARM_EXIDX) != null

    override fun added(program: Program, set: AddressSetView, monitor: TaskMonitor, log: MessageLog): Boolean {
        program.disassembleArmLandingPads(set, monitor)
        return true
    }

    companion object {
        const val NAME = "ARM EHABI landing pads"
    }
}
