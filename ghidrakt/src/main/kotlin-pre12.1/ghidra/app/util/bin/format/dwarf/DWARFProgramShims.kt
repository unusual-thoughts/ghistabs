package ghidra.app.util.bin.format.dwarf

import ghidra.app.util.bin.format.dwarf.attribs.DWARFAttributeId
import ghidra.app.util.bin.format.dwarf.sectionprovider.DWARFSectionProvider
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor

// Before 12.1: the DWARF API under 12.1's names, for the DWARF class import.

/** 12.1's constructor, which reads the sections without a monitor. */
@Suppress("FunctionNaming", "FunctionName")
fun DWARFProgram(program: Program, options: DWARFImportOptions, sections: DWARFSectionProvider) =
    DWARFProgram(program, options.forBulkRead(), TaskMonitor.DUMMY, sections)

/** What makes a DIE's aggregate from 12.1; the program itself before. */
class DIEContainer(private val prog: DWARFProgram) {
    fun getAggregate(die: DebugInfoEntry): DIEAggregate = prog.getAggregate(die)
}

val DWARFProgram.dieContainer get() = DIEContainer(this)

fun DIEAggregate.hasAttribute(id: DWARFAttributeId) = hasAttribute(id.attribute)

fun DIEAggregate.getUnsignedLong(id: DWARFAttributeId, defaultValue: Long) = getUnsignedLong(id.attribute, defaultValue)

fun DIEAggregate.parseDataMemberOffset(id: DWARFAttributeId, defaultValue: Int) =
    parseDataMemberOffset(id.attribute, defaultValue)
