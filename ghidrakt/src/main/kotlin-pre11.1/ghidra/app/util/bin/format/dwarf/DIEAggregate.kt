package ghidra.app.util.bin.format.dwarf

import ghidra.app.util.bin.format.dwarf.attribs.DWARFAttribute
import ghidra.app.util.bin.format.dwarf4.DIEAggregate as Dwarf4Aggregate
import ghidra.app.util.bin.format.dwarf4.DWARFCompilationUnit as Dwarf4Unit
import ghidra.app.util.bin.format.dwarf4.DebugInfoEntry as Dwarf4Entry
import ghidra.app.util.bin.format.dwarf4.encoding.DWARFAttribute as Dwarf4Attribute
import ghidra.app.util.bin.format.dwarf4.encoding.DWARFTag as Dwarf4Tag

// Before 11.1 the DWARF reader is the dwarf4 package, its tags and attributes ints. These wrap it in 11.1's
// names and enums, for what the DWARF class import reads.

/** A DIE with its abstract origin and specification, as 11.1's `DIEAggregate`. */
class DIEAggregate(val raw: Dwarf4Aggregate, val program: DWARFProgram) {
    val tag get() = DWARFTag.of(raw.tag)
    val name: String? get() = raw.name
    val headFragment get() = DebugInfoEntry(raw.headFragment)
    val typeRef get() = raw.typeRef?.let(::wrap)
    val declParent get() = raw.declParent?.let(::wrap)
    val functionParamList get() = raw.functionParamList.map(::wrap)
    val compilationUnit get() = DWARFCompilationUnit(raw.compilationUnit)

    /** Where the code starts; 11.1's range also has an end, which nothing here reads. */
    val pcRange get() = DWARFRange(raw.getLowPC(0), raw.hasAttribute(Dwarf4Attribute.DW_AT_low_pc))

    fun getChildren(tag: DWARFTag) = raw.getChildren(tag.code).map(::DebugInfoEntry)
    fun hasAttribute(attribute: DWARFAttribute) = raw.hasAttribute(attribute.code)
    fun getUnsignedLong(attribute: DWARFAttribute, defaultValue: Long) =
        raw.getUnsignedLong(attribute.code, defaultValue)
    fun parseDataMemberOffset(attribute: DWARFAttribute, defaultValue: Int) =
        raw.parseDataMemberOffset(attribute.code, defaultValue)

    private fun wrap(diea: Dwarf4Aggregate) = DIEAggregate(diea, program)

    override fun equals(other: Any?) = other is DIEAggregate && other.raw == raw
    override fun hashCode() = raw.hashCode()
}

class DebugInfoEntry(val raw: Dwarf4Entry) {
    val children get() = raw.children.map(::DebugInfoEntry)
}

class DWARFRange(val from: Long, hasStart: Boolean) {
    val isEmpty = !hasStart
}

class DWARFCompilationUnit(private val raw: Dwarf4Unit) {
    val producer: String? get() = raw.compileUnit?.producer

    /** The unit header's version, which 10.4 reads but keeps private. */
    val dwarfVersion: Short get() = VERSION.getShort(raw)

    private companion object {
        val VERSION = Dwarf4Unit::class.java.getDeclaredField("version").apply { isAccessible = true }
    }
}

/** The tags the DWARF class import reads, as 11.1's enum over 10.4's int codes. */
@Suppress("EnumNaming", "EnumEntryName")
enum class DWARFTag(val code: Int) {
    DW_TAG_class_type(Dwarf4Tag.DW_TAG_class_type),
    DW_TAG_pointer_type(Dwarf4Tag.DW_TAG_pointer_type),
    DW_TAG_structure_type(Dwarf4Tag.DW_TAG_structure_type),
    DW_TAG_typedef(Dwarf4Tag.DW_TAG_typedef),
    DW_TAG_union_type(Dwarf4Tag.DW_TAG_union_type),
    DW_TAG_inheritance(Dwarf4Tag.DW_TAG_inheritance),
    DW_TAG_const_type(Dwarf4Tag.DW_TAG_const_type),
    DW_TAG_subprogram(Dwarf4Tag.DW_TAG_subprogram),
    DW_TAG_volatile_type(Dwarf4Tag.DW_TAG_volatile_type),
    DW_TAG_namespace(Dwarf4Tag.DW_TAG_namespace),
    DW_TAG_variable(Dwarf4Tag.DW_TAG_variable),
    ;

    companion object {
        private val byCode = entries.associateBy { it.code }

        /** The tag with DWARF code [code], null for one the import doesn't read. */
        fun of(code: Int) = byCode[code]
    }
}
