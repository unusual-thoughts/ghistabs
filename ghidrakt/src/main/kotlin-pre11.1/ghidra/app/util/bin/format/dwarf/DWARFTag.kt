package ghidra.app.util.bin.format.dwarf

/** Before 11.1 a DWARF tag is an int. The build rewrites the star import of the tags ([ghistabs.build.ApiRename]). */
typealias DWARFTag = Int
