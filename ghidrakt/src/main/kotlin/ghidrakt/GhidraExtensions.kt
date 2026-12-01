@file:Suppress("TooManyFunctions")

package ghidrakt
import ghidra.app.cmd.disassemble.DisassembleCommand
import ghidra.app.cmd.function.CreateFunctionCmd
import ghidra.app.decompiler.DecompInterface
import ghidra.app.util.NamespaceUtils
import ghidra.app.util.PseudoDisassembler
import ghidra.app.util.SymbolPath
import ghidra.app.util.bin.FileByteProvider
import ghidra.app.util.opinion.LoaderTier
import ghidra.program.database.data.DataTypeUtilities
import ghidra.program.model.address.*
import ghidra.program.model.data.*
import ghidra.program.model.listing.*
import ghidra.program.model.listing.Function
import ghidra.program.model.scalar.Scalar
import ghidra.program.model.symbol.Namespace
import ghidra.program.model.symbol.SourceType
import ghidra.program.model.symbol.Symbol
import ghidra.program.model.symbol.SymbolTable
import ghidra.util.task.CancelOnlyWrappingTaskMonitor
import ghidra.util.task.TaskMonitor
import java.io.File
import java.nio.file.AccessMode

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

val Data.components get() = (0 until numComponents).mapNotNull { i -> getComponent(i) }
operator fun Data.get(i: Int): Data? = getComponent(i)
operator fun Data.get(name: String): Data? =
    (dataType as? Composite)?.components?.firstOrNull { it.fieldName == name }?.ordinal?.let(::get)
inline fun <reified T> Data.valueOf(i: Int): T? = getComponent(i)?.value as? T
inline fun <reified T> Data.valueOf(name: String): T? = get(name)?.value as? T
fun Data.getScalar(name: String): Scalar? = valueOf(name)

/** Whether the one-bit field [name] is set. */
fun Data.flag(name: String) = getScalar(name)?.unsignedValue == 1L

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

/**
 * [this] passing on cancellation alone, for a Ghidra command run once per item of a loop [this] shows the
 * progress of: `DisassembleCommand` and `CreateFunctionCmd` set a monitor's maximum, progress and message.
 */
val TaskMonitor.cancelOnly: TaskMonitor get() = CancelOnlyWrappingTaskMonitor(this)

/** The addresses of [this] below [at]: how far through [this] a walk in address order is at [at]. */
fun AddressSetView.addressesBefore(at: Address): Long =
    if (at <= minAddress) 0 else intersectRange(minAddress, at.previous()).numAddresses

/** Undefined runs in [range] — the gaps between instructions and defined data, as `getUndefinedRanges` walks them. */
fun Listing.undefinedRangesIn(range: AddressRange, monitor: TaskMonitor? = null) = getCodeUnits(AddressSet(range), true)
    .filter { (it as? Data)?.isDefined != false } // instructions + defined data
    .map { it.range }
    .monitoredGapsIn(range, monitor)

/** The two [ghidra.program.model.listing.AutoParameterType] display names. */
private val INJECTED_PARAM_NAMES = setOf(Function.THIS_PARAM_NAME, Function.RETURN_PTR_PARAM_NAME)

/** The convention's parameter, not the source's: an auto-param, or the stored copy of one left by an
 *  analyzer that committed in custom storage. */
val Parameter.isInjected get() = isAutoParameter || name in INJECTED_PARAM_NAMES

/** A local wearing an injected parameter's name — it blocks the auto-param a convention change reinstates. */
val Variable.collidesWithInjectedParameter get() = name in INJECTED_PARAM_NAMES

inline val FunctionManager.functionsIterable get() = this.getFunctions(true) as Iterable<Function>
inline val FunctionManager.functions get() = functionsIterable.asSequence()
inline val Program.functions get() = functionManager.functions

/** find a function, if any, such that [addr] falls within its convex hull [entry, body.maxAddress]  */
fun FunctionManager.getFunctionWrapping(addr: Address) = getFunctionContaining(addr)
    ?: getFunctions(addr, false).asIterable().firstOrNull()?.takeIf { addr <= it.body.maxAddress }

/** [addr] falls within the convex hull [entry, body.maxAddress] of a function. */
fun FunctionManager.inHull(addr: Address) = getFunctionWrapping(addr) != null

val Function.isMethod get() = parentNamespace is GhidraClass

/**
 * The function this thunk ends at, following a chain of thunks to the last ([Function.getThunkedFunction] with
 * `recursive`): often an import's external function. Null when this isn't a thunk.
 */
val Function.thunked get(): Function? = getThunkedFunction(true)

/** The function a call of this one runs: the one it ends at if a thunk ([thunked]), else itself. */
val Function.orThunked get() = thunked ?: this

val Symbol.qualifiedName: String get() = getName(true)
val Namespace.qualifiedName: String get() = getName(true)
fun Namespace.toClass(): GhidraClass? = this as? GhidraClass
    ?: runCatching { NamespaceUtils.convertNamespaceToClass(this) }.getOrNull()

/** Creates a hierarchy of namespaces, named [parts], in [parent] or Global namespace, with [sourceType],
 *  the final of which will be a [GhidraClass].
 *
 *  [rename] gives a part the name it should carry instead (typedef shortening's `vector<string>` for
 *  `vector<std::basic_string<…>,…>`). A namespace already under the long name is renamed rather than
 *  duplicated, so the labels the demangler put in it move along; if the short name is taken, that one
 *  is used and the long one left as it is.
 */
fun SymbolTable.buildClassNamespaces(
    parts: List<String>,
    sourceType: SourceType = SourceType.IMPORTED,
    parent: Namespace? = null,
    rename: (String) -> String? = { null },
): GhidraClass {
    var ns = parent
    for ((i, long) in parts.withIndex()) {
        val isLast = i == parts.lastIndex
        val part = rename(long) ?: long
        val existing = getNamespace(part, ns)
            ?: getNamespace(long, ns)?.also { if (part != long) runCatching { it.symbol.setName(part, sourceType) } }
        ns = when (existing) {
            null if isLast -> createClass(ns, part, sourceType)
            null -> createNameSpace(ns, part, sourceType)
            else if (isLast && existing !is GhidraClass) -> NamespaceUtils.convertNamespaceToClass(existing)
            else -> existing
        }
    }
    return ns as GhidraClass
}

/**
 * [Program] rather than `DomainObject`: 11.1 folded `UndoableDomainObject`'s transaction API into
 * `DomainObject`, but a Program reaches it either way — so this needs no version-variant source.
 */
fun <T> Program.runTransaction(description: String = "Kotlin Lambda Transaction", transaction: () -> T): T =
    startTransaction(description).let { txID ->
        return try {
            transaction().also { endTransaction(txID, true) }
        } catch (e: Throwable) {
            endTransaction(txID, false)
            throw e
        }
    }

fun <T> DataTypeManager.runTransaction(description: String = "Kotlin Lambda Transaction", transaction: () -> T): T =
    startTransaction(description).let { txID ->
        return try {
            transaction().also { endTransaction(txID, true) }
        } catch (e: Throwable) {
            endTransaction(txID, false)
            throw e
        }
    }

val DataType.nameWithoutConflict: String get() = DataTypeUtilities.getNameWithoutConflict(this, false)
fun DataType.isConflict() = nameWithoutConflict != name
fun DataTypeManager.conflictBase(dt: DataType): DataType? = getDataType(dt.categoryPath, dt.nameWithoutConflict)
fun CategoryPath.at(name: String) = DataTypePath(this, name)

/** These segments, outermost first, as a category under [root]; [root] itself when there are none. */
fun List<String>.toCategoryPath(root: CategoryPath = CategoryPath.ROOT): CategoryPath =
    fold(root) { path, seg -> CategoryPath(path, seg) }

/** Its path, outermost first, its library left out: empty for the global namespace. */
val Namespace.path: List<String> get() = getPathList(true).toList()

/** The namespace at [path] (outermost first), the global one for an empty path; null if there is none. */
fun Program.namespaceAt(path: List<String>): Namespace? =
    NamespaceUtils.getNonFunctionNamespace(this, path.takeIf { it.isNotEmpty() }?.let { SymbolPath(it.toTypedArray()) })

/** Every category under this one, at any depth. */
fun Category.descendants(): Sequence<Category> = categories.asSequence().flatMap { sequenceOf(it) + it.descendants() }

val CodeUnit.range get() = minAddress..maxAddress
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

/** Instructions decoded from the bytes, whatever the listing has made of them. */
fun PseudoDisassembler.instructionAt(addr: Address): Instruction? =
    runCatching { disassemble(addr) }.getOrNull()?.takeIf { it.length > 0 }

/**
 * Clear any instructions covering [range]; true if there were any. An empty [range]
 * (a `Dynamic` type that would not resolve) clears nothing rather than guess a span.
 *
 * *Anywhere* in the range, not just at its first byte: `createData` refuses the whole span if one
 * instruction sits in it, wherever that is, so testing only the start left the caller's create to
 * throw — which is how a single stray NOP at the end of an alignment run cost the run its Alignment.
 */
fun Listing.clearAnyDisassembly(range: AddressRange): Boolean {
    val covered = range.length != 0L && (
        getInstructionContaining(range.minAddress) != null ||
            getInstructions(AddressSet(range.minAddress, range.maxAddress), true).hasNext()
        )
    if (!covered) return false
    clearCodeUnits(range.minAddress, range.maxAddress, false)
    return true
}

/**
 * Lay [dt] at [addr] over whatever is there — conflicting data *and* disassembly. Every
 * [DataUtilities.ClearDataMode] clears data only, and createData refuses an instruction address
 * outright, so a caller that knows the address holds data has to clear the code itself.
 *
 * [length] is both what gets cleared and what createData is given; a `Dynamic` type passing -1 sizes
 * itself and so clears nothing. [onClearedCode] fires only when there was disassembly to remove, for
 * a caller that wants to count or report it. Throws like the API it wraps.
 */
fun Program.forceCreateData(
    addr: Address,
    dt: DataType,
    length: Int = dt.length,
    onClearedCode: () -> Unit = {},
): Data {
    if (listing.clearAnyDisassembly(addr..<addr + length)) onClearedCode()
    return DataUtilities.createData(this, addr, dt, length, DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA)
}

/**
 * The function at [addr], made there if code with none sits there: disassembled first, as nothing may have
 * reached code only a pointer leads to (a function called only through its vtable). Null outside initialized
 * code, inside another function's body, or where Ghidra can't make one.
 */
fun Program.functionAtOrCreate(addr: Address): Function? {
    functionManager.getFunctionAt(addr)?.let { return it }
    if (!isCode(addr) || !isInitialized(addr) || functionManager.getFunctionContaining(addr) != null) return null
    if (listing.getInstructionAt(addr) == null && !DisassembleCommand(addr, null, true).applyTo(this)) return null
    if (!CreateFunctionCmd(null, addr, null, SourceType.ANALYSIS).applyTo(this)) return null
    return functionManager.getFunctionAt(addr)
}

/** Whether some loader that actually targets this file offers a spec carrying [compiler].  */
internal fun File.offersCompilerSpec(compiler: String) = FileByteProvider(this, null, AccessMode.READ).use { provider ->
    provider.allSupportedLoadSpecs().any { (loader, specs) ->
        loader.tier != LoaderTier.UNTARGETED_LOADER &&
            specs.any { it.languageCompilerSpec?.compilerSpecID?.idAsString == compiler }
    }
}

/** [f] over this decompiler open on [program], null if it would not open; disposed of either way. */
fun <T> DecompInterface.useWith(program: Program, f: (DecompInterface) -> T): T? = try {
    if (openProgram(program)) f(this) else null
} finally {
    dispose()
}
