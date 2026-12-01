package ghidrakt

import ghidra.program.database.data.DataTypeUtilities
import ghidra.program.model.data.*

val DataType.nameWithoutConflict: String get() = DataTypeUtilities.getNameWithoutConflict(this, false)
fun DataType.isConflict() = nameWithoutConflict != name
fun DataTypeManager.conflictBase(dt: DataType): DataType? = getDataType(dt.categoryPath, dt.nameWithoutConflict)
fun CategoryPath.at(name: String) = DataTypePath(this, name)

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

/** [this] with the typedefs at its top peeled off. */
fun DataType.withoutTypedefs(): DataType = generateSequence(this) { (it as? TypeDef)?.dataType }.last()
