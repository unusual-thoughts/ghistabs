package ghidra.app.util.bin.format.dwarf.attribs

import ghidra.app.util.bin.format.dwarf4.encoding.DWARFAttribute as Dwarf4Attribute

/** 11.1's attributes as 10.4's int codes, which its DIEs take as they are. Only those ghidrakt's users read. */
object DWARFAttribute {
    const val DW_AT_accessibility = Dwarf4Attribute.DW_AT_accessibility
    const val DW_AT_data_member_location = Dwarf4Attribute.DW_AT_data_member_location
    const val DW_AT_declaration = Dwarf4Attribute.DW_AT_declaration
    const val DW_AT_virtuality = Dwarf4Attribute.DW_AT_virtuality
}
