package ghicpp.dwarf

import ghidra.app.util.bin.format.dwarf.DIEAggregate
import ghidra.app.util.bin.format.dwarf.DWARFImportOptions
import ghidra.app.util.bin.format.dwarf.DWARFProgram
import ghidra.app.util.bin.format.dwarf.DebugInfoEntry
import ghidra.app.util.bin.format.dwarf.attribs.DWARFAttributeId
import ghidra.app.util.bin.format.dwarf.sectionprovider.DWARFSectionId
import ghidra.app.util.bin.format.dwarf.sectionprovider.DWARFSectionProvider
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor

// 12.1+: the attributes are DWARFAttributeId, and a DIEContainer makes the aggregates.

internal val DW_AT_accessibility = DWARFAttributeId.DW_AT_accessibility
internal val DW_AT_data_member_location = DWARFAttributeId.DW_AT_data_member_location
internal val DW_AT_declaration = DWARFAttributeId.DW_AT_declaration
internal val DW_AT_virtuality = DWARFAttributeId.DW_AT_virtuality

/** The sections without which a program has no DWARF. */
internal val MINIMAL_DWARF_SECTIONS: Array<String> = DWARFSectionId.MINIMAL_DWARF_SECTIONS

internal fun DWARFProgram.aggregateOf(die: DebugInfoEntry): DIEAggregate = dieContainer.getAggregate(die)

@Suppress("UNUSED_PARAMETER", "UnusedParameter")
internal fun Program.dwarfProgram(sections: DWARFSectionProvider, monitor: TaskMonitor) =
    DWARFProgram(this, DWARFImportOptions(), sections)
