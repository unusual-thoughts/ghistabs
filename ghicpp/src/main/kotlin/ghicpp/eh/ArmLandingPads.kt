package ghicpp.eh

import ghidra.app.cmd.disassemble.DisassembleCommand
import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressSetView
import ghidra.program.model.lang.RegisterValue
import ghidra.program.model.listing.Program
import ghidra.program.model.mem.MemoryAccessException
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import java.math.BigInteger

/** The section of ARM EHABI's index of functions and how each unwinds. */
const val ARM_EXIDX = ".ARM.exidx"

/** The `.ARM.exidx` word of a function that cannot unwind. */
private const val CANT_UNWIND = 1

/** `DW_EH_PE_omit`, `DW_EH_PE_uleb128` and `DW_EH_PE_udata4`, the encodings gcc's LSDA headers use. */
private const val OMIT = 0xff
private const val ULEB128 = 0x01
private const val UDATA4 = 0x03

/**
 * Disassembles the landing pads ARM EHABI's exception tables name for the functions that start in [functions],
 * which Ghidra follows none of, so that the cleanup pads among them can be read ([cleanupLocalDestructors]), each
 * in its function's instruction set.
 */
fun Program.disassembleArmLandingPads(functions: AddressSetView, monitor: TaskMonitor) {
    val tmode = getRegister("TMode")
    for ((pad, thumb) in armLandingPads(functions)) {
        if (monitor.isCancelled) return
        if (listing.getInstructionAt(pad) != null || listing.getDefinedDataContaining(pad) != null) continue
        DisassembleCommand(pad, null, true).apply {
            if (tmode != null) setInitialContext(RegisterValue(tmode, if (thumb) BigInteger.ONE else BigInteger.ZERO))
        }.applyTo(this, monitor)
    }
}

/**
 * Each landing pad gcc's ARM EHABI tables name in those of [functions] already disassembled, and whether it is
 * Thumb code. Each `.ARM.exidx` entry points at its
 * function and, unless the function cannot unwind or its unwinding fits in the entry, at its `.ARM.extab` entry:
 * the generic model's personality routine, a count of further words of unwind opcodes, then gcc's LSDA, whose
 * call-site table holds each landing pad as an offset from the function.
 */
internal fun Program.armLandingPads(functions: AddressSetView): List<Pair<Address, Boolean>> {
    val exidx = memory.getBlock(ARM_EXIDX) ?: return emptyList()
    val tmode = getRegister("TMode")
    return (0 until exidx.size / 8).flatMap { k ->
        val entry = exidx.start + k * 8
        runCatching {
            val function = prel31(entry)
            val second = memory.getInt(entry + 4)
            if (second == CANT_UNWIND || second < 0) return@runCatching emptyList()
            val table = prel31(entry + 4)
            // A word with its top bit set opens a compact model, with no LSDA.
            if (memory.getInt(table) < 0) return@runCatching emptyList()
            val words = memory.getInt(table + 4) ushr 24
            val start = function.getNewAddress(function.offset and 1L.inv())
            // The entry points at the function itself, not at it with Thumb's bit set: its code says which it is,
            // once disassembled.
            if (start !in functions) return@runCatching emptyList()
            val entry = listing.getInstructionAt(start) ?: return@runCatching emptyList()
            val thumb = tmode?.let { entry.getValue(it, false) } == BigInteger.ONE
            landingPads(table + 8 + 4L * words).map { start + it to thumb }
        }.getOrDefault(emptyList())
    }
}

/** The address the 31-bit offset at [at] points to, relative to [at]. */
private fun Program.prel31(at: Address): Address = at + ((memory.getInt(at) shl 1) shr 1).toLong()

/** The landing pads, as offsets from the function, of the LSDA at [at]; none where its header is not gcc's. */
private fun Program.landingPads(at: Address): List<Long> {
    var here = at
    fun u8() = (memory.getByte(here).toInt() and 0xff).also { here += 1 }
    fun uleb(): Long {
        var value = 0L
        var shift = 0
        while (true) {
            val b = u8()
            value = value or ((b and 0x7f).toLong() shl shift)
            if (b and 0x80 == 0) return value
            shift += 7
        }
    }
    fun read(encoding: Int): Long = when (encoding) {
        ULEB128 -> uleb()
        UDATA4 -> (memory.getInt(here).toLong() and 0xffffffffL).also { here += 4 }
        else -> throw MemoryAccessException("encoding $encoding")
    }
    if (u8() != OMIT) return emptyList()
    if (u8() != OMIT) uleb()
    val encoding = u8()
    val end = uleb().let { here + it }
    return buildList {
        while (here < end) {
            read(encoding)
            read(encoding)
            val pad = read(encoding)
            uleb()
            if (pad != 0L) add(pad)
        }
    }
}
