package ghicpp.fixup

import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressRange
import ghidra.program.model.address.AddressSetView
import ghidra.program.model.data.ArrayDataType
import ghidra.program.model.data.DataUtilities.ClearDataMode
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Instruction
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.SourceType
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink
import ghidrakt.diagnose.DummySink

/** Whether the C runtime calls the functions of a [StartupArray] before `main` or at exit. */
enum class StartupKind { INIT, TERM }

/** [count] words at [start], each null, a list's `-1` header, or a pointer to a function the runtime calls. */
data class StartupArray(val start: Address, val count: Int, val kind: StartupKind)

/**
 * Finds the arrays of functions a C or C++ runtime calls at startup and at exit, and lays each as an array of
 * pointers. The functions they point at are made functions, and those Ghidra only gave a default name are
 * named `INIT_<address>` or `TERM_<address>`. A table laid as an array is no vtable to
 * [ghicpp.recover.GenericVftableFinder].
 *
 * The runtimes keep them in four shapes:
 * - ELF puts them in sections of their own: `.init_array`, `.preinit_array` and `.ctors` run at startup,
 *   `.fini_array` and `.dtors` at exit.
 * - MinGW's linker script puts `__CTOR_LIST__` and then `__DTOR_LIST__` in `.text`. Each is a `-1` word,
 *   then the pointers, then a null word.
 * - MSVC's CRT brackets each array with a null word, from `__xi_a`, `__xc_a`, `__xp_a` and `__xt_a` up to the
 *   matching `__x?_z`. The linker sorts the `.CRT$X??` sections by name, so the arrays lie in that order.
 * - A stripped MSVC binary keeps none of those names. Its CRT still calls `_initterm(begin, end)` or
 *   `_initterm_e` on each, so the arrays are found by the two addresses a call to them passes ([ofInitterm]).
 *   That needs `_initterm` named: imported from the CRT DLL, or named by Function ID in a static CRT.
 */
class StartupArrays(private val program: Program, sink: DiagnosticSink = DummySink) : DiagnosticSink by sink {
    private val ptr = program.defaultPointerSize
    private val listing = program.listing
    private val allOnes = -1L ushr (64 - 8 * ptr)

    val arrays: List<StartupArray> by lazy {
        (ofSections() + ofLabels() + ofCtorLists() + ofInitterm()).distinctBy { it.start }
    }

    /**
     * Lays each of [arrays] that overlaps [within], and defines and names the functions it points at. Returns how
     * many it laid.
     */
    fun lay(within: AddressSetView = program.memory, monitor: TaskMonitor = TaskMonitor.DUMMY): Int {
        val touched = arrays.filter { within.intersects(it.start, it.start + (it.count * ptr - 1)) }
        monitor.initialize(touched.size.toLong(), "Laying init and term arrays")
        val pointer = PointerDataType(program.dataTypeManager)
        for (array in touched) {
            monitor.increment()
            // Default data is Ghidra's own guess: undefined bytes or an untyped pointer. Any other type at a list
            // was declared there, by debug info or by hand, and stays.
            runCatching {
                program.forceCreateData(
                    array.start,
                    ArrayDataType(pointer, array.count, ptr),
                    mode = ClearDataMode.CLEAR_ALL_DEFAULT_CONFLICT_DATA,
                )
            }.onFailure { debug("startup-array-declared", "${array.kind}: ${it.message}", array.start) }
            for (target in slotsAt(array.start, array.count).filter(::isCodePointer)) define(target, array.kind)
            debug("startup-array", "${array.kind}, ${array.count} word(s)", array.start)
        }
        return touched.size
    }

    private fun define(target: Address, kind: StartupKind) {
        val f = program.functionAtOrCreate(target) ?: return warn("startup-function-undefined", kind.name, target)
        if (f.symbol.source == SourceType.DEFAULT) f.setName("${kind}_$target", SourceType.ANALYSIS)
    }

    private fun slotsAt(start: Address, count: Int) = program.cursorAt(start).run {
        generateSequence { nextPointer() }.take(count)
    }

    private fun isCodePointer(target: Address) = target.offset != 0L && target.offset != allOnes &&
        program.isCode(target) && program.isInitialized(target) && listing.getDefinedDataContaining(target) == null

    private fun isSlot(target: Address) = target.offset == 0L || isCodePointer(target)

    private fun ofSections() = program.memory.blocks.mapNotNull { block ->
        val kind = SECTION_KINDS[block.name]
        val count = (block.size / ptr).toInt()
        kind?.takeIf { block.isInitialized && count > 0 }?.let { StartupArray(block.start, count, it) }
    }

    private fun global(name: String) =
        sequenceOf(name, "_$name").flatMap { program.symbolTable.getGlobalSymbols(it) }.firstOrNull()?.address

    private fun ofLabels(): List<StartupArray> {
        val msvc = MSVC_ARRAYS.mapNotNull { (prefix, kind) ->
            val start = global("${prefix}a") ?: return@mapNotNull null
            val end = global("${prefix}z")?.takeIf { it > start } ?: return@mapNotNull null
            StartupArray(start, ((end - start) / ptr).toInt(), kind)
        }
        val gcc = GCC_LISTS.mapNotNull { (name, kind) -> global(name)?.let { listAt(it, kind) } }
        return msvc + gcc
    }

    /** The `-1`-headed, null-terminated list of function pointers at [start], header and terminator included. */
    private fun listAt(start: Address, kind: StartupKind): StartupArray? {
        if (program.pointerAt(start)?.offset != allOnes) return null
        val slots = generateSequence(start + ptr) { it + ptr }.take(MAX_SLOTS)
            .map { program.pointerAt(it) }
            .takeWhile { it != null && isCodePointer(it) }
            .count()
        val end = start + (slots + 1) * ptr
        return StartupArray(start, slots + 2, kind).takeIf { program.pointerAt(end)?.offset == 0L }
    }

    /**
     * MinGW's `__CTOR_LIST__` and the `__DTOR_LIST__` right after it, when no symbol names them. Code reads the
     * first word of `__CTOR_LIST__` to count its entries. MinGW's linker script puts both lists in `.text`, and
     * the constructor list must hold a function. MSVC's unwind maps and SEH scope tables also have runs of `-1`,
     * then functions or nulls, then `0`, but in data blocks.
     */
    private fun ofCtorLists(): List<StartupArray> = program.referenceManager
        .getReferenceDestinationIterator(program.memory, true).iterator().asSequence()
        .filter { it.offset % ptr == 0L && program.isCode(it) && program.isInitialized(it) }
        .mapNotNull { at -> listAt(at, StartupKind.INIT)?.takeIf { it.count > 2 } }
        .mapNotNull { ctors ->
            listAt(ctors.start + ctors.count * ptr, StartupKind.TERM)?.let { dtors -> listOf(ctors, dtors) }
        }
        .flatten()
        .toList()

    /**
     * The arrays passed to `_initterm` or `_initterm_e`. The CRT runs the initializer arrays from one function and
     * the terminator arrays from another, and the initializers lie first. So the arrays passed from the caller of
     * the lowest one are initializers, and the rest terminators.
     */
    private fun ofInitterm(): List<StartupArray> {
        val calls = inittermCalls().mapNotNull { call -> call.bounds()?.let { call to it } }.toList()
        fun callerOf(call: Instruction) = program.functionManager.getFunctionContaining(call.address)
        val initCaller = calls.minByOrNull { it.second.minAddress }?.let { callerOf(it.first) }
        return calls.distinctBy { it.second.minAddress }.map { (call, bounds) ->
            val kind = if (callerOf(call) == initCaller) StartupKind.INIT else StartupKind.TERM
            StartupArray(bounds.minAddress, (bounds.length / ptr).toInt(), kind)
        }
    }

    /**
     * The calls to each function named `_initterm` or `_initterm_e`: to the function itself, to a thunk of it, or
     * through a pointer to either, as an import table's.
     */
    private fun inittermCalls() = program.functionManager.run { sequenceOf(getFunctions(true), externalFunctions) }
        .flatMap { it.iterator().asSequence() }
        .filter { it.name.trimStart('_') in INITTERM }
        .flatMap { f -> sequenceOf(f.entryPoint) + f.getFunctionThunkAddresses(true).orEmpty() }
        .flatMap(::referrers)
        .flatMap { from -> if (listing.getDataAt(from)?.isPointer == true) referrers(from) else sequenceOf(from) }
        .mapNotNull { listing.getInstructionAt(it)?.takeIf { insn -> insn.flowType.isCall } }
        .distinct()

    private fun referrers(to: Address) =
        program.referenceManager.getReferencesTo(to).iterator().asSequence().map { it.fromAddress }

    /**
     * The two addresses the instructions just before the call [this] take, as the bounds of an array that starts
     * with a null word and holds only functions and nulls, all of it in one data block.
     */
    private fun Instruction.bounds(): AddressRange? {
        val (a, b) = argumentAddresses().takeIf { it.size == 2 } ?: return null
        val range = minOf(a, b)..<maxOf(a, b)
        val words = (range.length / ptr).toInt()
        val slots = when {
            range.length % ptr != 0L || words !in 1..MAX_SLOTS -> return null
            program.isCode(range.minAddress) -> return null
            program.memory.getBlock(range.minAddress) != program.memory.getBlock(range.maxAddress) -> return null
            else -> slotsAt(range.minAddress, words).toList()
        }
        return range.takeIf { slots.size == words && slots.first().offset == 0L && slots.all(::isSlot) }
    }

    private fun Instruction.argumentAddresses() =
        generateSequence(fallFrom?.let(listing::getInstructionAt)) { it.fallFrom?.let(listing::getInstructionAt) }
            .take(ARGUMENT_INSTRUCTIONS)
            .takeWhile { !it.flowType.isCall }
            .flatMap { it.referencesFrom.asSequence() }
            .filter { !it.referenceType.isFlow && it.toAddress.isMemoryAddress }
            .map { it.toAddress }
            .distinct()
            .take(2)
            .toList()

    companion object {
        private val SECTION_KINDS = mapOf(
            ".preinit_array" to StartupKind.INIT,
            ".init_array" to StartupKind.INIT,
            ".ctors" to StartupKind.INIT,
            ".fini_array" to StartupKind.TERM,
            ".dtors" to StartupKind.TERM,
        )

        private val MSVC_ARRAYS = mapOf(
            "__xi_" to StartupKind.INIT,
            "__xc_" to StartupKind.INIT,
            "__xp_" to StartupKind.TERM,
            "__xt_" to StartupKind.TERM,
        )

        private val GCC_LISTS = mapOf("__CTOR_LIST__" to StartupKind.INIT, "__DTOR_LIST__" to StartupKind.TERM)

        /** `_initterm` and `_initterm_e` without their leading underscores, which Ghidra drops from a PE import. */
        private val INITTERM = setOf("initterm", "initterm_e")

        /** How many instructions before a call may set up its arguments. */
        private const val ARGUMENT_INSTRUCTIONS = 4

        private const val MAX_SLOTS = 4096
    }
}
