package ghidrakt

import ghidra.app.util.PseudoData
import ghidra.app.util.bin.InputStreamByteProvider
import ghidra.program.model.address.Address
import ghidra.program.model.data.DataType
import ghidra.program.model.data.Dynamic
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.listing.Data
import ghidra.program.model.listing.Program
import ghidra.program.model.mem.*
import ghidra.program.model.scalar.Scalar
import ghidra.program.model.symbol.Reference
import ghidra.util.ascii.AsciiCharSetRecognizer
import ghidra.util.ascii.CharSetRecognizer
import java.nio.charset.Charset

/** How many bytes [dt] spans where the buffer stands: a [Dynamic] type's own decoded length, or null if unreadable. */
fun MemBuffer.lengthHere(dt: DataType): Int? =
    runCatching { if (dt is Dynamic) dt.getLength(this, -1) else dt.length }.getOrNull()?.takeIf { it > 0 }

/**
 * [dt] decoded where the buffer stands, as a [T]: a [Scalar] for an integer type, an [Address] for a pointer,
 * a [String] for a string type. A [Dynamic] type is read at the length it sizes itself to: a LEB128 would
 * otherwise be cut to a byte, and a string type decodes nothing at length -1.
 */
inline fun <reified T> MemBuffer.valueHere(dt: DataType): T? =
    runCatching { dt.getValue(this, dt.defaultSettings, lengthHere(dt) ?: -1) as? T }.getOrNull()

/** [dt] over the bytes where the buffer stands, laid nowhere, or null unless every byte is initialized memory. */
fun MemBuffer.dataHere(dt: DataType): Data? = runCatching { PseudoData(memory.program, address, dt, this) }.getOrNull()
    // PseudoData zero-fills bytes it can't read, so check they are all there
    ?.takeIf { memory.allInitializedAddressSet.contains(it.minAddress, it.maxAddress) }

/**
 * The bytes of the NUL-terminated string where the buffer stands, NUL left off, if [lengths] holds how many.
 * Its chars are [width] bytes wide, so its NUL is [width] zero bytes at a multiple of [width].
 */
fun MemBuffer.cBytesHere(lengths: IntRange, width: Int = 1): ByteArray? = ByteArray(lengths.last + width).run {
    // getBytes stops short at unreadable memory, so a NUL past what it read is never found
    (0..getBytes(this, 0) - width step width).firstOrNull { at -> (at..<at + width).all { this[it] == 0.toByte() } }
        ?.takeIf { it in lengths }?.let(::copyOf)
}

/**
 * [cBytesHere] decoded as [charset], if [charSet] has every character. A byte [charset] can't decode
 * becomes U+FFFD, which [charSet] can turn down.
 */
fun MemBuffer.cStringHere(
    lengths: IntRange,
    charSet: CharSetRecognizer = AsciiCharSetRecognizer(),
    charset: Charset = Charsets.US_ASCII,
): String? = cBytesHere(lengths)?.toString(charset)?.takeIf { it.all { c -> charSet.contains(c.code) } }

private val MemBuffer.pointerType get() = PointerDataType(memory.program.dataTypeManager)

/** Moves the buffer to [addr], so the next `next…` call reads there. */
fun MutableMemBuffer.seek(addr: Address) = apply { setPosition(addr) }

/** Moves the buffer past [length] bytes; false, leaving it where it is, if that would leave the address space. */
fun MutableMemBuffer.skip(length: Int) = runCatching { advance(length) }.isSuccess

/** [valueHere], then past it; null if the buffer can't move past it, so a read loop always moves on or stops. */
inline fun <reified T> MutableMemBuffer.nextValue(dt: DataType): T? =
    valueHere<T>(dt)?.takeIf { lengthHere(dt)?.let(::skip) == true }

/** [dataHere], then past it; null if the buffer can't move past it. */
fun MutableMemBuffer.nextData(dt: DataType): Data? = dataHere(dt)?.takeIf { skip(it.length) }

fun MutableMemBuffer.nextPointerData(): Data? = nextData(pointerType)

fun MutableMemBuffer.nextPointer(): Address? = nextValue(pointerType)

/** A buffer for reading forward from [start]: it caches a window of memory, so reads near the last are cheap. */
fun Program.cursorAt(start: Address = memory.minAddress): MutableMemBuffer = MemoryBufferImpl(memory, start)

/** Every aligned word in the initialized data blocks of the default space, with the address it holds. */
fun Program.findPointers() = cursorAt().run {
    val dataBlocks = memory.blocks.filter {
        it.isInitialized && !it.isExecute && it.start.addressSpace == addressFactory.defaultAddressSpace
    }
    sequence {
        for (b in dataBlocks) {
            seek(b.start.alignTo(defaultPointerSize.toLong()))
            while (address in b) {
                yield(address to (nextPointer() ?: break))
            }
        }
    }
}

/** A buffer that reads straight from memory at [addr], for a one-off read where a cached window would be wasted. */
fun Program.bytesAt(addr: Address): MemBuffer = DumbMemBufferImpl(memory, addr)

/**
 * [dt] read over the bytes at [addr] without laying anything in the listing, or null if they are not
 * all readable. The data type does the decoding: width, endianness, sign, and which address space a
 * pointer lands in. A caller never reassembles bytes by hand.
 */
fun Program.dataAt(addr: Address, dt: DataType): Data? = bytesAt(addr).dataHere(dt)

/** [dt]'s value at [addr] ([valueHere]). */
inline fun <reified T> Program.valueAt(addr: Address, dt: DataType): T? = bytesAt(addr).valueHere(dt)

/** How many bytes [dt] spans at [addr] ([lengthHere]). */
fun Program.lengthAt(addr: Address, dt: DataType): Int? = bytesAt(addr).lengthHere(dt)

/**
 * The pointer stored at [addr], taken as it stands. The loader has already relocated what memory
 * holds, so this is the address it points at in the program as loaded.
 */
fun Program.pointerAt(addr: Address): Address? = valueAt(addr, PointerDataType(dataTypeManager))

/** Whether [addr] is in an executable block. */
fun Program.isCode(addr: Address) = memory.getBlock(addr)?.isExecute == true

/** The references to [addr] that take its address rather than call or jump there, from code or data. */
fun Program.addressTakers(addr: Address): Sequence<Reference> = referenceManager.getReferencesTo(addr).iterator()
    .asSequence().filterNot { it.referenceType.isCall || it.referenceType.isJump }

/** Whether an instruction takes [addr]'s address, as a constructor takes its vtable's address point. */
fun Program.isTakenByCode(addr: Address) = addressTakers(addr).any { listing.getInstructionAt(it.fromAddress) != null }

/** Whether [addr] is in a block that holds bytes, which an EXTERNAL placeholder doesn't. */
fun Program.isInitialized(addr: Address) = memory.getBlock(addr)?.isInitialized == true

/** Whether [addr] is in an initialized block that isn't executable. */
fun Program.isData(addr: Address) = memory.getBlock(addr)?.let { it.isInitialized && !it.isExecute } == true

/** The bytes of the NUL-terminated string at [addr] ([cBytesHere]). */
fun Program.cBytesAt(addr: Address, lengths: IntRange) = bytesAt(addr).cBytesHere(lengths)

/** The NUL-terminated string at [addr] ([cStringHere]). */
fun Program.cStringAt(
    addr: Address,
    lengths: IntRange,
    charSet: CharSetRecognizer = AsciiCharSetRecognizer(),
    charset: Charset = Charsets.US_ASCII,
) = bytesAt(addr).cStringHere(lengths, charSet, charset)

val MemoryBlock.byteProvider get() = InputStreamByteProvider(data, size)
