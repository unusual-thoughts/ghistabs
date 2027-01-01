package ghidrakt

import ghidra.program.database.data.DataTypeManagerDB
import ghidra.program.database.data.DataTypeUtilities
import ghidra.program.model.data.*

val DataType.nameWithoutConflict: String get() = DataTypeUtilities.getNameWithoutConflict(this, false)
fun DataType.isConflict() = nameWithoutConflict != name
fun DataTypeManager.conflictBase(dt: DataType): DataType? = getDataType(dt.categoryPath, dt.nameWithoutConflict)
fun CategoryPath.at(name: String) = DataTypePath(this, name)

/**
 * Renames each data type of [renames], in order, and returns the ones that kept their old name, each with the
 * name it couldn't take and why.
 *
 * Ghidra 12.3 sorts its list of every type by name on each rename, once anything has asked for that list.
 * Looking a class struct up by name, reading a signature, replacing a type or deleting one asks for it. On a
 * program with thousands of types, each rename then costs a full sort. Dropping the caches first, once, lets
 * the renames together sort nothing. Dropping them also reloads the Data Type Manager window.
 */
fun DataTypeManager.renameAll(renames: Map<out DataType, String>): Map<DataType, Pair<String, Throwable>> {
    if (renames.size > 1) (this as? DataTypeManagerDB)?.invalidateCache()
    return renames.mapNotNull { (dt, name) ->
        runCatching { dt.name = name }.exceptionOrNull()?.let { dt to (name to it) }
    }.toMap()
}

/**
 * Renames data types at once, or, inside [naming], together once its block is done. A pass that reads function
 * signatures between its renames makes Ghidra sort its list of every type on each one; [renameAll] on the whole
 * batch sorts nothing. Thread-safe: a rename from another thread during a [naming] block joins its batch.
 */
class PendingRenames(private val doRename: (Map<DataType, String>) -> Unit) {
    /** Renames through [dtm]'s [renameAll]; [onError] gets each type that kept its old name, its new name and why. */
    constructor(
        dtm: DataTypeManager,
        onError: (DataType, Pair<String, Throwable>) -> Unit = { _, _ -> },
    ) : this({ dtm.renameAll(it).forEach(onError) })

    private var pending: MutableMap<DataType, String>? = null

    // The path each queued rename takes, to the type taking it.
    private val claims = mutableMapOf<DataTypePath, DataType>()

    /** Renames [dt] to [name]: now, or when the enclosing [naming] block is done. The last name given wins. */
    fun rename(dt: DataType, name: String) {
        val queued = synchronized(claims) {
            pending?.let { queue ->
                queue.put(dt, name)?.let { claims.remove(dt.categoryPath.at(it), dt) }
                claims[dt.categoryPath.at(name)] = dt
            } != null
        }
        if (!queued) doRename(mapOf(dt to name))
    }

    /** Whether a rename queued in the enclosing [naming] block takes [path]. */
    fun isClaimed(path: DataTypePath) = synchronized(claims) { path in claims }

    /**
     * Runs [block], then makes the renames it asked for together, even if it threw. A nested call leaves that to
     * the outer one.
     */
    fun <T> naming(block: PendingRenames.() -> T): T {
        val queue = synchronized(claims) {
            if (pending != null) null else mutableMapOf<DataType, String>().also { pending = it }
        } ?: return block()
        return try {
            block()
        } finally {
            synchronized(claims) {
                pending = null
                claims.clear()
            }
            if (queue.isNotEmpty()) doRename(queue)
        }
    }

    companion object {
        fun <T> of(
            dtm: DataTypeManager,
            onError: (DataType, Pair<String, Throwable>) -> Unit = { _, _ -> },
            block: PendingRenames.() -> T,
        ): T = PendingRenames(dtm, onError).naming(block)
    }
}

/** These segments, outermost first, as a category under [root]; [root] itself when there are none. */
fun List<String>.toCategoryPath(root: CategoryPath = CategoryPath.ROOT): CategoryPath =
    fold(root) { path, seg -> CategoryPath(path, seg) }

/** Every category under this one, at any depth. */
fun Category.descendants(): Sequence<Category> = categories.asSequence().flatMap { sequenceOf(it) + it.descendants() }

val DataTypeComponent.range get() = offset.withLength(length)

/** Whether [c] lies wholly within these bytes. */
fun IntRange.holds(c: DataTypeComponent) = includes(c.range)

/** Whether [c] shares a byte with these. */
fun IntRange.overlaps(c: DataTypeComponent) = overlaps(c.range)

/** The defined components sharing a byte with the bytes in [range] */
fun Structure.componentsOverlapping(range: IntRange) = definedComponents.filter { range.overlaps(it) }

/** The defined components sharing a byte with the [length] bytes at [offset]. */
fun Structure.componentsOverlapping(offset: Int, length: Int) = componentsOverlapping(offset.withLength(length))

/**
 * Lays [dt] at [at] over whatever fields are there, growing this to hold it. The fields go first, as
 * [Structure.replaceAtOffset] takes only the one at [at] and the undefined bytes after it, and so do the zero-length
 * ones inside it, which it can't hold: those at [at] and right past its end stay.
 */
fun Structure.lay(at: Int, dt: DataType, name: String?, comment: String?): DataTypeComponent {
    val range = at.withLength(dt.length)
    if (range.last >= length) growStructure(range.last + 1 - length)
    val inside = definedComponents.filter { it.length == 0 && it.offset > at && it.offset <= range.last }
    // By ordinal: clearing by offset would take a zero-length component there too.
    (componentsOverlapping(range) + inside).sortedByDescending { it.ordinal }.forEach { clearComponent(it.ordinal) }
    return replaceAtOffset(at, dt, dt.length, name, comment)
}

/**
 * Stretches the struct [part] holds back and on to cover [range] too, over the undefined bytes around it, and
 * lays it again there, keeping its name and comment; returns that struct. Its fields keep their bytes.
 */
fun Structure.stretch(part: DataTypeComponent, range: IntRange): Structure {
    val inner = part.dataType as Structure
    if (part.range.includes(range)) return inner
    val (offset, name, comment) = Triple(part.offset, part.fieldName, part.comment)
    // An empty struct is packed to be held zero-length, and reports a length of 1 all the same.
    if (inner.isZeroLength) inner.isPackingEnabled = false
    val length = if (inner.isZeroLength) 0 else inner.length
    val start = minOf(offset, range.first)
    val end = maxOf(offset + length, range.last + 1)
    // This part alone: other zero-length ones at its offset, an empty base's, stay.
    clearComponent(part.ordinal)
    repeat(offset - start) { inner.insertAtOffset(0, DataType.DEFAULT, 1) }
    val grown = if (inner.isZeroLength) 0 else inner.length
    if (end - start > grown) inner.growStructure(end - start - grown)
    lay(start, inner, name, comment)
    return inner
}

/** Whether [this] has a parameter's size: neither a stand-in nor a 1-byte `undefined` in disguise. */
val DataType.isParameterSized get() = !isNotYetDefined && !isZeroLength && withoutTypedefs() != DataType.DEFAULT

/**
 * Whether this stands for a type not known yet: [DataType.DEFAULT], an `undefinedN`, or an array of them. A bare
 * `is Undefined` misses [DataType.DEFAULT], Ghidra's gap-fill byte, which doesn't implement [Undefined].
 */
val DataType.isUndefined get() = Undefined.isUndefined(this)

/** What this points to, if it is a pointer. A pointer to no type in particular points to [DataType.DEFAULT]. */
val DataType.pointee get() = (this as? Pointer)?.let { it.dataType ?: DataType.DEFAULT }

/** [this] with the typedefs at its top peeled off. */
fun DataType.withoutTypedefs(): DataType = generateSequence(this) { (it as? TypeDef)?.dataType }.last()
