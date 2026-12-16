package ghidra.app.util.bin.format.dwarf.sectionprovider

import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import ghidra.app.util.bin.format.dwarf4.next.sectionprovider.DWARFSectionNames as Dwarf4SectionNames
import ghidra.app.util.bin.format.dwarf4.next.sectionprovider.DWARFSectionProviderFactory as Dwarf4ProviderFactory

// Before 11.1 the section providers are in dwarf4.next.

typealias DWARFSectionProvider = ghidra.app.util.bin.format.dwarf4.next.sectionprovider.DWARFSectionProvider
typealias BaseSectionProvider = ghidra.app.util.bin.format.dwarf4.next.sectionprovider.BaseSectionProvider
typealias CompressedSectionProvider = ghidra.app.util.bin.format.dwarf4.next.sectionprovider.CompressedSectionProvider

object DWARFSectionNames {
    @JvmField
    val MINIMAL_DWARF_SECTIONS: Array<String> = Dwarf4SectionNames.MINIMAL_DWARF_SECTIONS
}

object DWARFSectionProviderFactory {
    @JvmStatic
    fun createSectionProviderFor(program: Program, monitor: TaskMonitor): DWARFSectionProvider? =
        Dwarf4ProviderFactory.createSectionProviderFor(program, monitor)
}
