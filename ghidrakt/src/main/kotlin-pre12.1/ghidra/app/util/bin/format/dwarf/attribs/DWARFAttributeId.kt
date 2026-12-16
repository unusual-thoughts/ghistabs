package ghidra.app.util.bin.format.dwarf.attribs

/** 12.1's name for an attribute, before it replaced the [DWARFAttribute] enum. Only those ghidrakt's users read. */
@Suppress("EnumNaming", "EnumEntryName")
enum class DWARFAttributeId(val attribute: DWARFAttribute) {
    DW_AT_accessibility(DWARFAttribute.DW_AT_accessibility),
    DW_AT_data_member_location(DWARFAttribute.DW_AT_data_member_location),
    DW_AT_declaration(DWARFAttribute.DW_AT_declaration),
    DW_AT_virtuality(DWARFAttribute.DW_AT_virtuality),
}
