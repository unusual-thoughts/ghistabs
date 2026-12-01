package ghidrakt

import ghidra.program.model.address.*
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import kotlinx.serialization.KSerializer
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

operator fun Address.plus(rhs: Long): Address = addNoWrap(rhs)
operator fun Address.plus(rhs: Int): Address = addNoWrap(rhs.toLong())
fun Address.alignTo(size: Long): Address = add((size - offset % size) % size)

/** [this] rounded up to a multiple of [n]; itself where [n] isn't positive. */
fun Long.alignedTo(n: Long) = if (n <= 0) this else (this + n - 1) / n * n

/** The signed pointer-sized word [words] words before [this], in [program]'s memory; null where unreadable. */
fun Address.signedWordBefore(program: Program, words: Int): Long? = runCatching {
    val ptr = program.defaultPointerSize
    val at = subtractNoWrap(words.toLong() * ptr)
    if (ptr == 8) program.memory.getLong(at) else program.memory.getInt(at).toLong()
}.getOrNull()

operator fun Address.minus(rhs: Long): Address = subtractNoWrap(rhs)
operator fun Address.minus(rhs: Int): Address = subtractNoWrap(rhs.toLong())
operator fun Address.minus(rhs: Address): Long = subtract(rhs)

/** The empty range at this address. Ghidra spells emptiness `max == min - 1`, which the first address
 *  of a space cannot express — there it is spelled `min == max + 1`, one above. Both are zero-length
 *  and contain nothing. */
private fun Address.emptyRange(): AddressRange = AddressRangeImpl(if (previous() == null) next() else this, 0)

/** `a..b`. Built by length for the same reason as [rangeUntil]: bounds that arrive out of order would
 *  otherwise be swapped into a range that looks valid, so `b..a` would come back as `[a, b]`. */
operator fun Address.rangeTo(rhs: Address): AddressRange = if (rhs < this) emptyRange() else AddressRangeImpl(this, rhs)

/** `a..<b`. Built by length rather than by bounds: the two-address constructor swaps what arrives out
 *  of order, so `a..<a` would come back as `[a-1, a]`, while an empty range contains nothing — the
 *  honest answer for an exclusive end at or below the start. */
operator fun Address.rangeUntil(rhs: Address): AddressRange =
    if (rhs <= this) emptyRange() else AddressRangeImpl(this, rhs - 1)

operator fun AddressSetView.minus(addrs: AddressSetView): AddressSet = subtract(addrs)
operator fun AddressSetView.minus(range: AddressRange): AddressSet = subtract(AddressSet(range))
operator fun AddressSetView.minus(addr: Address): AddressSet = subtract(AddressSet(addr))
operator fun AddressSetView.plus(addrs: AddressSetView): AddressSet = union(addrs)
operator fun AddressSetView.plus(range: AddressRange): AddressSet = union(AddressSet(range))
operator fun AddressSetView.plus(addr: Address): AddressSet = union(AddressSet(addr))

fun Iterable<AddressRange>.gapsIn(range: AddressRange, action: (AddressRange) -> Unit = { }) = sequence {
    var start = range.minAddress
    for (r in this@gapsIn) {
        action(r)
        (start..<r.minAddress).takeIf { it.length > 0 }?.let { yield((it)) }
        if (r.maxAddress >= range.maxAddress) return@sequence
        start = r.maxAddress.next()
    }
    (start..range.maxAddress).takeIf { it.length > 0 }?.let { yield((it)) }
}

fun Iterable<AddressRange>.monitoredGapsIn(range: AddressRange, monitor: TaskMonitor? = null) = gapsIn(range) {
    monitor?.progress = it.minAddress - range.minAddress
}

/** The addresses of [this] below [at]: how far through [this] a walk in address order is at [at]. */
fun AddressSetView.addressesBefore(at: Address): Long =
    if (at <= minAddress) 0 else intersectRange(minAddress, at.previous()).numAddresses

/**
 * Addresses with no program behind them: each space by its name, 64 bits wide, the unnamed one [DEFAULT].
 * Two of them are equal when their spaces' names and their offsets are, but never equal a program's own
 * address, whose space is as wide as its language makes it: compare those by [Address.offset].
 */
object DetachedAddresses {
    /** The space an address printed without one is in, named as a program's default space usually is. */
    const val DEFAULT = "ram"

    private val spaces = ConcurrentHashMap<String, AddressSpace>()
    private val ids = AtomicInteger()

    fun space(name: String): AddressSpace = spaces.computeIfAbsent(name) {
        GenericAddressSpace(it, 64, AddressSpace.TYPE_RAM, ids.getAndIncrement(), it != DEFAULT)
    }

    fun at(offset: Long, space: String = DEFAULT): Address = space(space).getAddress(offset)

    /** [text] as [AddressSerializer] writes it: hex digits, after a space's name and a colon unless [DEFAULT]. */
    fun parse(text: String): Address = at(
        java.lang.Long.parseUnsignedLong(text.substringAfterLast(':'), 16),
        text.substringBefore(':', DEFAULT),
    )
}

/**
 * An [Address] as Ghidra prints it (`00401000`, `EXTERNAL:00000001`), read back as a [DetachedAddresses] one:
 * a model written out with a program open reads back with none.
 */
object AddressSerializer : KSerializer<Address> {
    override val descriptor = PrimitiveSerialDescriptor("ghidra.program.model.address.Address", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: Address) = encoder.encodeString(value.toString())

    override fun deserialize(decoder: Decoder): Address = DetachedAddresses.parse(decoder.decodeString())
}
