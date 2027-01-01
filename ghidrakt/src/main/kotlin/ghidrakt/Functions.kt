@file:UsesShims

package ghidrakt

import ghidra.app.cmd.disassemble.DisassembleCommand
import ghidra.app.cmd.function.CreateFunctionCmd
import ghidra.program.model.address.Address
import ghidra.program.model.data.DataType
import ghidra.program.model.data.VoidDataType
import ghidra.program.model.lang.PrototypeModel
import ghidra.program.model.listing.*
import ghidra.program.model.listing.Function
import ghidra.program.model.symbol.SourceType
import ghidrakt.compat.*

/** The two [ghidra.program.model.listing.AutoParameterType] display names. */
private val INJECTED_PARAM_NAMES = setOf(Function.THIS_PARAM_NAME, Function.RETURN_PTR_PARAM_NAME)

/** The convention's parameter, not the source's: an auto-param, or the stored copy of one left by an
 *  analyzer that committed in custom storage. */
val Parameter.isInjected get() = isAutoParameter || name in INJECTED_PARAM_NAMES

/** A local wearing an injected parameter's name. It blocks the auto-param that a convention change reinstates. */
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

/**
 * The functions [this] calls, or jumps to as a tail call, by the flow references Ghidra made from its body, each
 * through its thunks ([orThunked]). [Function.getCalledFunctions] leaves out the jumps, which the decompiler reads
 * as calls too.
 */
fun Function.callees(): Sequence<Function> = with(program.referenceManager) {
    Sequence { getReferenceSourceIterator(body, true) }.flatMap { getFlowReferencesFrom(it).asSequence() }
        .filter { it.referenceType.run { isCall || isJump } }
        .mapNotNull { program.functionManager.getFunctionAt(it.toAddress)?.orThunked }
}

/**
 * The functions that call [this] or jump to it as a tail call, at its entry or at one of its thunks', by Ghidra's
 * flow references; its thunks themselves left out. [Function.getCallingFunctions] leaves out the jumps and the
 * thunks' callers.
 */
fun Function.callers(): Sequence<Function> {
    val thunks = getFunctionThunkAddresses(true).orEmpty().toSet()
    return (sequenceOf(entryPoint) + thunks).flatMap { Sequence { program.referenceManager.getReferencesTo(it) } }
        .filter { it.referenceType.run { isCall || isJump } && it.fromAddress !in body }
        .mapNotNull { program.functionManager.getFunctionContaining(it.fromAddress) }
        .filter { it.entryPoint !in thunks }.distinct()
}

/** The functions that call any of these ([Function.callers]). */
fun Iterable<Function>.callers(): Set<Function> = flatMapTo(mutableSetOf()) { it.callers() }

/** The functions any of these calls ([Function.callees]). */
fun Iterable<Function>.callees(): Set<Function> = flatMapTo(mutableSetOf()) { it.callees() }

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

data class Storages(val ret: VariableStorage? = null, val args: List<VariableStorage> = emptyList())

/**
 * Where a function under [model] returns [returned], void unless given, and where it takes [params], in order;
 * no return and no parameters where the model can't place them.
 */
fun Program.storageFor(
    model: PrototypeModel,
    vararg params: DataType,
    returned: DataType = VoidDataType.dataType,
): Storages = runCatching { model.getStorageLocations(this, arrayOf(returned, *params), false, false) }
    .getOrNull().orEmpty()
    .let { Storages(it.firstOrNull(), it.drop(1)) }
