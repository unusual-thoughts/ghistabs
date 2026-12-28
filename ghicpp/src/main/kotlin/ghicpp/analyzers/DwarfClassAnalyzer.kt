package ghicpp.analyzers

import ghicpp.dwarf.DwarfClassRecordSource
import ghicpp.dwarf.DwarfClassRecordSource.Companion.dwarfClassesRecorded
import ghicpp.dwarf.DwarfClassRecordSource.Companion.recordDwarfClasses
import ghidra.app.services.AbstractAnalyzer
import ghidra.app.services.AnalysisPriority
import ghidra.app.services.AnalyzerType
import ghidra.app.util.bin.format.dwarf.DWARFProgram
import ghidra.app.util.importer.MessageLog
import ghidra.program.model.address.AddressSetView
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import ghidrakt.diagnose.report

/**
 * Records the classes the DWARF describes, their bases and their member functions' attributes, for the class
 * hierarchy and the class passes. After Ghidra's DWARF analyzer, whose class structs and namespaces it reuses, and
 * after the stabs import, whose record wins where both describe a class.
 */
class DwarfClassAnalyzer :
    AbstractAnalyzer(
        NAME,
        "Record the bases and member attributes of the classes the DWARF describes",
        AnalyzerType.BYTE_ANALYZER,
    ) {
    init {
        priority = AnalysisPriority.LOW_PRIORITY.after()
        setDefaultEnablement(true)
    }

    override fun canAnalyze(program: Program) = DWARFProgram.isDWARF(program) && program.dwarfClassesRecorded == null

    override fun added(program: Program, set: AddressSetView, monitor: TaskMonitor, log: MessageLog): Boolean {
        if (program.dwarfClassesRecorded != null) return false
        val (classes, members, _, namespaces, stubs, structors) = program.recordDwarfClasses(monitor)
        report(
            "recorded $classes class(es) and $members member function(s), restored $namespaces namespace(s), " +
                "replaced $stubs demangler placeholder(s), dropped unpassed parameters from $structors structor(s)",
        )
        return true
    }

    companion object {
        const val NAME = DwarfClassRecordSource.ANALYZER
    }
}
