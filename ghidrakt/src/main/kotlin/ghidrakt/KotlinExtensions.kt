package ghidrakt
import kotlin.experimental.ExperimentalTypeInference
import kotlin.math.abs

fun String.nullIfEmpty() = ifEmpty { null }
fun String.removePrefixOrNull(prefix: String): String? = when {
    startsWith(prefix) -> substring(prefix.length)
    else -> null
}

/**
 * This iterator as a lazy [Sequence], copying nothing. Many Ghidra iterators are also [Iterable], so a bare
 * [asSequence] call is ambiguous between the two overloads; [seq] picks the [Iterator] one.
 */
val <T, I : Iterator<T>> I.seq get() = asSequence()

fun <T> List<T>.startsWith(head: List<T>) = size >= head.size && subList(0, head.size) == head
fun <T> List<T>.endsWith(tail: List<T>) = size >= tail.size && subList(size - tail.size, size) == tail

inline fun <K, V> MutableMap<K, V>.getOrMaybePut(k: K, build: () -> V?): V? = get(k) ?: build()?.also { put(k, it) }

inline fun <K, V, T> Map<K, V>.mapValuesNotNull(f: (V) -> T?): Map<K, T> = mapNotNull { (k, v) ->
    f(v)?.let { k to it }
}.toMap()

/** Adds [value] to the list kept under [key], and starts that list when the key has none. */
fun <K, V> MutableMap<K, MutableList<V>>.push(key: K, value: V) = getOrPut(key) { mutableListOf() }.add(value)

/**
 * A map from each key to a list of values, built the way [buildMap] builds a map. The [action] adds each value with
 * [push], and the key and value types are inferred from those calls.
 */
@OptIn(ExperimentalTypeInference::class)
fun <K, V> buildGroup(@BuilderInference action: MutableMap<K, MutableList<V>>.() -> Unit): Map<K, List<V>> =
    buildMap<K, MutableList<V>>(action)

/** Each key of these maps, with its values in map order. */
fun <K, V> Iterable<Map<K, V>>.collate(): Map<K, List<V>> = flatMap { it.entries }.groupBy({ it.key }, { it.value })

/** Each key of this map and [other], with its values in map order. */
fun <K, V> Map<K, V>.collateWith(vararg other: Map<K, V>?): Map<K, List<V>> = listOfNotNull(this, *other).collate()

inline fun <T> Iterable<T>.filterToSet(pred: (T) -> Boolean): Set<T> = filterTo(mutableSetOf(), pred)

inline fun <T> Iterable<T>.chunkNotNull(f: (List<T>?, T) -> Boolean?) =
    fold(mutableListOf<MutableList<T>>()) { acc, item ->
        acc.apply {
            val prev = lastOrNull()
            when (f(prev, item)) {
                null -> {}
                true -> prev?.add(item)
                false -> acc.add(mutableListOf(item))
            }
        }
    } as List<List<T>>

inline fun <T> Iterable<T>.chunkOf(f: (List<T>, T) -> Boolean) = chunkNotNull { prev, item ->
    prev != null && f(prev, item)
}

inline fun <T> Iterable<T>.chunkWith(eq: (T, T) -> Boolean) = chunkOf { acc, item -> eq(acc.last(), item) }

/** Consecutive runs sharing a [key] — `groupBy` would merge runs that aren't adjacent. */
inline fun <T, K> Iterable<T>.chunkedBy(key: (T) -> K) = chunkWith { a, b -> key(a) == key(b) }

class Once<T, R>(private val f: (T) -> R) : (T) -> R {
    private var value: R? = null
    override fun invoke(arg: T): R = value ?: f(arg).also { value = it }
}

/**
 * [f] of each argument, computed once. [f] can call the memo itself, as `this(arg)`, to recurse, but not around a
 * cycle: an argument that depends on itself recurses forever. Use [MemoNull] there.
 */
class Memo<T, R>(private val f: Memo<T, R>.(T) -> R) : (T) -> R {
    private val cache = mutableMapOf<T, R>()
    override fun invoke(arg: T): R = cache.getOrPut(arg) { f(arg) }
}

/**
 * A [Memo] that also keeps a null result, which `getOrPut` would compute again on every call.
 *
 * [f] can call the memo itself, as `this(arg)`, to recurse. An argument still being computed answers null when
 * that recursion comes back to it, so a cycle ends there instead of looping forever.
 */
class MemoNull<T, R>(private val f: MemoNull<T, R>.(T) -> R?) : (T) -> R? {
    private val cache = mutableMapOf<T, R?>()
    override fun invoke(arg: T): R? = if (arg in cache) {
        cache[arg]
    } else {
        cache[arg] = null
        f(arg).also { cache[arg] = it }
    }
}

/** [this] rounded up to a multiple of [n]; itself where [n] isn't positive. */
fun Long.alignedTo(n: Long) = if (n <= 0) this else (this + n - 1) / n * n

/** [this] rounded up to a multiple of [n]; itself where [n] isn't positive. */
fun Int.alignedTo(n: Int) = if (n <= 0) this else (this + n - 1) / n * n

fun Int.withLength(len: Int) = this..<this + len

/** Whether these share an element with [other]; an empty range shares none. */
fun IntRange.overlaps(other: IntRange) = !isEmpty() && !other.isEmpty() && (other.first in this || first in other)

/** Whether [other] lies within these, an empty [other] included at either end. */
fun IntRange.includes(other: IntRange) = other.first >= first && other.last <= last
val IntRange.length get() = endInclusive - start + 1
val LongRange.length get() = endInclusive - start + 1

/**
 * Runs past `E` for [Double]'s sake: a `Long` tops out at 9.22E
 * but zetta and yotta are ordinary magnitudes for a double
 */
private const val SI_PREFIXES = "KMGTPEZY"

/**
 * [this] in at most [maxWidth] columns, spending whatever they allow on decimals and taking an SI
 * prefix once the integer part alone won't fit: `12.50`, `148K`, `1.23M`, `-9.2E`. Null [maxWidth]
 * gives the plain [toString].
 *
 * Truncates rather than rounds — rounding `999.95K` up would carry into `1000.0K` and spend a column
 * the caller said it didn't have.
 */
fun Double.formatSi(maxWidth: Int? = null): String {
    if (maxWidth == null) return toString()

    val sign = if (this < 0) "-" else ""
    var value = abs(this)
    var prefix = ""
    for (p in SI_PREFIXES) {
        if (value < 1000) break
        value /= 1000
        prefix = p.toString()
    }

    val whole = value.toLong()
    // Whatever [maxWidth] has left once the sign, the prefix, the integer part and the `.` are spent.
    val decimals = (maxWidth - sign.length - prefix.length - whole.toString().length - 1).coerceAtLeast(0)
    val fraction = when (decimals) {
        0 -> ""

        else -> {
            val scale = generateSequence(1L) { it * 10 }.elementAt(decimals)
            ".${((value - whole) * scale).toLong().toString().padStart(decimals, '0')}"
        }
    }
    return "$sign$whole$fraction$prefix"
}

/**
 * The exact digits while they fit in [maxWidth], and [Double.formatSi]'s approximation once they
 * don't. Handing the whole job to [Double] would print `12345` as `12345.0`, and past 2^53 print
 * digits the value doesn't have — below that threshold nothing survives the abbreviation anyway.
 *
 * Scaling in [Double] is also what makes `Long.MIN_VALUE` work at all: its `absoluteValue` is still
 * negative, so every magnitude comparison on it inverts.
 */
fun Long.formatSi(maxWidth: Int? = null): String =
    toString().takeIf { maxWidth == null || it.length <= maxWidth } ?: toDouble().formatSi(maxWidth)

private val kebabRegex = "-[a-zA-Z]".toRegex()
fun String.kebabToCamelCase(): String = kebabRegex.replace(this) {
    it.value.replace("-", "").uppercase()
}
