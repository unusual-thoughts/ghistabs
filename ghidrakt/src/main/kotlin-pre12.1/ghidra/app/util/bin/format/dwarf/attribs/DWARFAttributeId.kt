package ghidra.app.util.bin.format.dwarf.attribs

/** 12.1's names for the attributes ghidrakt's users read, before they replaced the [DWARFAttribute] enum. */
@Suppress("ObjectPropertyNaming", "ObjectPropertyName")
object DWARFAttributeId {
    val DW_AT_accessibility = DWARFAttribute.DW_AT_accessibility
    val DW_AT_data_member_location = DWARFAttribute.DW_AT_data_member_location
    val DW_AT_declaration = DWARFAttribute.DW_AT_declaration
    val DW_AT_virtuality = DWARFAttribute.DW_AT_virtuality
}
