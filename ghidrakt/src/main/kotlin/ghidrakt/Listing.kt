package ghidrakt

import ghidra.app.util.PseudoDisassembler
import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressRange
import ghidra.program.model.address.AddressSet
import ghidra.program.model.address.AddressSetView
import ghidra.program.model.data.Composite
import ghidra.program.model.data.DataType
import ghidra.program.model.data.DataUtilities
import ghidra.program.model.listing.*
import ghidra.program.model.scalar.Scalar
import ghidra.util.task.TaskMonitor

val Data.components get() = (0 until numComponents).mapNotNull { i -> getComponent(i) }
operator fun Data.get(i: Int): Data? = getComponent(i)
operator fun Data.get(name: String): Data? =
    (dataType as? Composite)?.components?.firstOrNull { it.fieldName == name }?.ordinal?.let(::get)
inline fun <reified T> Data.valueOf(i: Int): T? = getComponent(i)?.value as? T
inline fun <reified T> Data.valueOf(name: String): T? = get(name)?.value as? T
fun Data.getScalar(name: String): Scalar? = valueOf(name)

/** Whether the one-bit field [name] is set. */
fun Data.flag(name: String) = getScalar(name)?.unsignedValue == 1L

/**
 * Undefined runs in [set] - the gaps between instructions and defined data, as `getUndefinedRanges` walks
 * them - one range of [set] at a time, so no run spans a hole in [set] or crosses an address space.
 * [monitor] is checked for cancellation and stepped by how far through [set] the walk is, out of
 * `set.numAddresses`.
 */
fun Listing.undefinedRangesIn(set: AddressSetView, monitor: TaskMonitor? = null) = sequence {
    var before = 0L
    for (range in set.addressRanges) {
        val defined = getCodeUnits(AddressSet(range), true).iterator().asSequence()
            .filter { (it as? Data)?.isDefined != false } // instructions + defined data
            .map { it.range }
            .asIterable()
        yieldAll(
            defined.gapsIn(range) {
                monitor?.checkCancelled()
                monitor?.progress = before + (it.minAddress - range.minAddress).coerceAtLeast(0)
            },
        )
        before += range.length
    }
}

val CodeUnit.range get() = minAddress..maxAddress

/** Instructions decoded from the bytes, whatever the listing has made of them. */
fun PseudoDisassembler.instructionAt(addr: Address): Instruction? =
    runCatching { disassemble(addr) }.getOrNull()?.takeIf { it.length > 0 }

/** Whether any instruction covers a byte of [range]; an empty [range] overlaps none. */
fun Listing.overlapsInstructions(range: AddressRange): Boolean = range.length != 0L &&
    (getInstructionContaining(range.minAddress) != null || getInstructions(AddressSet(range), true).any())

/**
 * Clear any instructions covering [range]; true if there were any. An empty [range]
 * (a `Dynamic` type that would not resolve) clears nothing rather than guess a span.
 *
 * *Anywhere* in the range, not just at its first byte: `createData` refuses the whole span if one
 * instruction sits anywhere in it.
 */
fun Listing.clearAnyDisassembly(range: AddressRange): Boolean = overlapsInstructions(range).also { covered ->
    if (covered) clearCodeUnits(range.minAddress, range.maxAddress, false)
}

/**
 * Lay [dt] at [addr] over whatever is there, conflicting data *and* disassembly. Every
 * [DataUtilities.ClearDataMode] clears data only, and createData refuses an instruction address
 * outright, so a caller that knows the address holds data has to clear the code itself.
 *
 * [length] is both what gets cleared and what createData is given; a `Dynamic` type passing -1 sizes
 * itself and so clears nothing. [onClearedCode] fires only when there was disassembly to remove, for
 * a caller that wants to count or report it. [mode] says which conflicting data may go. Throws like
 * the API it wraps.
 */
fun Program.forceCreateData(
    addr: Address,
    dt: DataType,
    length: Int = dt.length,
    mode: DataUtilities.ClearDataMode = DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA,
    onClearedCode: () -> Unit = {},
): Data {
    if (listing.clearAnyDisassembly(addr..<addr + length)) onClearedCode()
    return DataUtilities.createData(this, addr, dt, length, mode)
}
