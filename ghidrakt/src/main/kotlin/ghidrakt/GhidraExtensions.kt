@file:Suppress("TooManyFunctions")

package ghidrakt
import ghidra.app.cmd.disassemble.DisassembleCommand
import ghidra.app.cmd.function.CreateFunctionCmd
import ghidra.app.decompiler.DecompInterface
import ghidra.app.util.NamespaceUtils
import ghidra.app.util.PseudoDisassembler
import ghidra.app.util.SymbolPath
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
 * [this] passing on cancellation alone, for a Ghidra command run once per item of a loop [this] shows the
 * progress of: `DisassembleCommand` and `CreateFunctionCmd` set a monitor's maximum, progress and message.
 */
val TaskMonitor.cancelOnly: TaskMonitor get() = CancelOnlyWrappingTaskMonitor(this)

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

/** Its path, outermost first, its library left out: empty for the global namespace. */
val Namespace.path: List<String> get() = getPathList(true).toList()

/** The namespace at [path] (outermost first), the global one for an empty path; null if there is none. */
fun Program.namespaceAt(path: List<String>): Namespace? =
    NamespaceUtils.getNonFunctionNamespace(this, path.takeIf { it.isNotEmpty() }?.let { SymbolPath(it.toTypedArray()) })

val CodeUnit.range get() = minAddress..maxAddress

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

/** [f] over this decompiler open on [program], null if it would not open; disposed of either way. */
fun <T> DecompInterface.useWith(program: Program, f: (DecompInterface) -> T): T? = try {
    if (openProgram(program)) f(this) else null
} finally {
    dispose()
}
