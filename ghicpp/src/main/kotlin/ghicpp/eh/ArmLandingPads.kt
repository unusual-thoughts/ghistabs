package ghicpp.eh

import ghidra.app.cmd.disassemble.DisassembleCommand
import ghidra.app.plugin.exceptionhandlers.gcc.DwarfDecodeContext
import ghidra.app.plugin.exceptionhandlers.gcc.DwarfDecoderFactory
import ghidra.app.plugin.exceptionhandlers.gcc.DwarfEHDataDecodeFormat.DW_EH_PE_omit
import ghidra.app.plugin.exceptionhandlers.gcc.DwarfEHDataDecodeFormat.DW_EH_PE_uleb128
import ghidra.app.plugin.exceptionhandlers.gcc.DwarfEHDecoder
import ghidra.app.plugin.exceptionhandlers.gcc.GccAnalysisUtils
import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressSetView
import ghidra.program.model.lang.RegisterValue
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import java.math.BigInteger

/** The section of ARM EHABI's index of functions and how each unwinds. */
const val ARM_EXIDX = ".ARM.exidx"

/** The decoder of the LSDA fields that are always unsigned LEB128, with no encoding byte of their own. */
private val ULEB128 = DwarfDecoderFactory.getDecoder(DW_EH_PE_uleb128.code)

/** The `.ARM.exidx` word of a function that cannot unwind. */
private const val CANT_UNWIND = 1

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
            landingPads(table + 8 + 4L * words, start).map { it to thumb }
        }.getOrDefault(emptyList())
    }
}

/** The address the 31-bit offset at [at] points to, relative to [at]. */
private fun Program.prel31(at: Address): Address = at + ((memory.getInt(at) shl 1) shr 1).toLong()

/**
 * The landing pads of the LSDA at [at], read with Ghidra's DWARF EH decoders ([DwarfDecoderFactory]): each an
 * offset from the landing-pad base the header names, else from the function at [function].
 */
private fun Program.landingPads(at: Address, function: Address): List<Address> {
    var here = at
    fun decode(decoder: DwarfEHDecoder): Long {
        val context = DwarfDecodeContext(this, here)
        return decoder.decode(context).also { here += context.encodedLength }
    }
    fun encoding() = DwarfDecoderFactory.getDecoder(GccAnalysisUtils.readByte(this, here).toInt() and 0xff)
        .also { here += 1 }
    fun DwarfEHDecoder.omitted() = dataFormat == DW_EH_PE_omit
    fun uleb() = decode(ULEB128)
    val base = encoding().let { if (it.omitted()) function else function.getNewAddress(decode(it)) }
    if (!encoding().omitted()) uleb()
    val sites = encoding()
    val end = here + uleb()
    return buildList {
        while (here < end) {
            decode(sites)
            decode(sites)
            val pad = decode(sites)
            uleb()
            if (pad != 0L) add(base + pad)
        }
    }
}
