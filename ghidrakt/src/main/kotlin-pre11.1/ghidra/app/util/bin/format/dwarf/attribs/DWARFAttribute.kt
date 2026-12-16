package ghidra.app.util.bin.format.dwarf.attribs

import ghidra.app.util.bin.format.dwarf4.encoding.DWARFAttribute as Dwarf4Attribute

/** The attributes the DWARF class import reads, as 11.1's enum over 10.4's int codes. */
@Suppress("EnumNaming", "EnumEntryName")
enum class DWARFAttribute(val code: Int) {
    DW_AT_accessibility(Dwarf4Attribute.DW_AT_accessibility),
    DW_AT_data_member_location(Dwarf4Attribute.DW_AT_data_member_location),
    DW_AT_declaration(Dwarf4Attribute.DW_AT_declaration),
    DW_AT_virtuality(Dwarf4Attribute.DW_AT_virtuality),
}
