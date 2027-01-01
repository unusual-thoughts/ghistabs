package ghidra.app.util.bin.format.dwarf

import ghidra.app.util.bin.format.dwarf.attribs.DWARFAttribute
import ghidra.app.util.bin.format.dwarf4.encoding.DWARFAttribute.DW_AT_low_pc
import ghidra.util.task.TaskMonitor

// Before 11.1 the DWARF reader is the dwarf4 package. Its classes go by 11.1's names here, with 11.1's members
// that 10.4 spells otherwise. Its tags and attributes are ints.

typealias DWARFProgram = ghidra.app.util.bin.format.dwarf4.next.DWARFProgram
typealias DWARFImportOptions = ghidra.app.util.bin.format.dwarf4.next.DWARFImportOptions
typealias DWARFName = ghidra.app.util.bin.format.dwarf4.next.DWARFNameInfo
typealias DWARFSourceInfo = ghidra.app.util.bin.format.dwarf4.next.DWARFSourceInfo
typealias DIEAggregate = ghidra.app.util.bin.format.dwarf4.DIEAggregate
typealias DebugInfoEntry = ghidra.app.util.bin.format.dwarf4.DebugInfoEntry
typealias DWARFCompilationUnit = ghidra.app.util.bin.format.dwarf4.DWARFCompilationUnit
typealias DWARFRange = ghidra.app.util.bin.format.dwarf4.DWARFRange
typealias DWARFUtil = ghidra.app.util.bin.format.dwarf4.DWARFUtil
typealias DWARFVariable = ghidra.app.util.bin.format.dwarf4.next.DWARFVariable

/** 10.4 reads one compilation unit's DIEs at a time, unless told to read them all when the program is made. */
fun DWARFImportOptions.forBulkRead() = apply { isPreloadAllDIEs = true }

/** 10.4 has read the DIEs once the program is made. */
@Suppress("UNUSED_PARAMETER", "UnusedParameter")
fun DWARFProgram.init(monitor: TaskMonitor) = Unit

fun DWARFProgram.allAggregates(): Iterable<DIEAggregate> = aggregates

/** Where the code starts. 11.1's range also has an end, which nothing here reads. */
val DIEAggregate.pcRange: DWARFRange
    get() = if (hasAttribute(DW_AT_low_pc)) getLowPC(0).let { DWARFRange(it, it) } else DWARFRange.EMPTY

val DWARFRange.isEmpty get() = this === DWARFRange.EMPTY

val DWARFCompilationUnit.producer: String? get() = compileUnit?.producer

/** The unit header's version, which 10.4 reads but keeps private. */
val DWARFCompilationUnit.dwarfVersion: Short get() = VERSION.getShort(this)

private val VERSION = DWARFCompilationUnit::class.java.getDeclaredField("version").apply { isAccessible = true }

fun DWARFSourceInfo.filename(): String? = filename

fun DIEAggregate.hasAttribute(attribute: DWARFAttribute) = hasAttribute(attribute.code)

fun DIEAggregate.getUnsignedLong(attribute: DWARFAttribute, defaultValue: Long) =
    getUnsignedLong(attribute.code, defaultValue)

fun DIEAggregate.parseDataMemberOffset(attribute: DWARFAttribute, defaultValue: Int) =
    parseDataMemberOffset(attribute.code, defaultValue)
