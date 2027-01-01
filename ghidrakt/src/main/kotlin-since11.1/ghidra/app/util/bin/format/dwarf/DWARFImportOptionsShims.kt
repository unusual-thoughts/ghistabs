package ghidra.app.util.bin.format.dwarf

/** From 11.1 the program reads every compilation unit's DIEs, so the options need nothing more. */
fun DWARFImportOptions.forBulkRead() = this
