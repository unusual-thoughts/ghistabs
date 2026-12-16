package ghicpp.dwarf

import ghidra.app.util.bin.format.dwarf.DIEAggregate
import ghidra.app.util.bin.format.dwarf.DWARFImportOptions
import ghidra.app.util.bin.format.dwarf.DWARFProgram
import ghidra.app.util.bin.format.dwarf.DebugInfoEntry
import ghidra.app.util.bin.format.dwarf.attribs.DWARFAttribute
import ghidra.app.util.bin.format.dwarf.sectionprovider.DWARFSectionNames
import ghidra.app.util.bin.format.dwarf.sectionprovider.DWARFSectionProvider
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor

// 11.1 to 12.0: the attributes are the DWARFAttribute enum, and the program makes the aggregates itself.

internal val DW_AT_accessibility = DWARFAttribute.DW_AT_accessibility
internal val DW_AT_data_member_location = DWARFAttribute.DW_AT_data_member_location
internal val DW_AT_declaration = DWARFAttribute.DW_AT_declaration
internal val DW_AT_virtuality = DWARFAttribute.DW_AT_virtuality

/** The sections without which a program has no DWARF. */
internal val MINIMAL_DWARF_SECTIONS: Array<String> = DWARFSectionNames.MINIMAL_DWARF_SECTIONS

internal fun DWARFProgram.aggregateOf(die: DebugInfoEntry): DIEAggregate = getAggregate(die)

internal fun Program.dwarfProgram(sections: DWARFSectionProvider, monitor: TaskMonitor) =
    DWARFProgram(this, DWARFImportOptions(), monitor, sections)
