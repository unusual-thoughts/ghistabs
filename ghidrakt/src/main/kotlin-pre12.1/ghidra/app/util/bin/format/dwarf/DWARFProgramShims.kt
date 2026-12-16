package ghidra.app.util.bin.format.dwarf

import ghidra.app.util.bin.format.dwarf.sectionprovider.DWARFSectionProvider
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor

// Before 12.1: the DWARF API under 12.1's names, for the DWARF class import.

/** 12.1's constructor, which reads the sections without a monitor. */
@Suppress("FunctionNaming", "FunctionName")
fun DWARFProgram(program: Program, options: DWARFImportOptions, sections: DWARFSectionProvider) =
    DWARFProgram(program, options, TaskMonitor.DUMMY, sections)

/** What makes a DIE's aggregate from 12.1; the program itself before. */
class DIEContainer(private val prog: DWARFProgram) {
    fun getAggregate(die: DebugInfoEntry): DIEAggregate = prog.getAggregate(die)
}

val DWARFProgram.dieContainer get() = DIEContainer(this)
