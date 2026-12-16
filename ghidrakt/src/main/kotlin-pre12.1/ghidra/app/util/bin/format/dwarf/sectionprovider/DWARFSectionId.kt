package ghidra.app.util.bin.format.dwarf.sectionprovider

/** Where 12.1 keeps the sections a program needs to have DWARF; [DWARFSectionNames] before. */
object DWARFSectionId {
    @JvmField
    val MINIMAL_DWARF_SECTIONS: Array<String> = DWARFSectionNames.MINIMAL_DWARF_SECTIONS
}
