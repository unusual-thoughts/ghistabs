package ghicpp.fixup

import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressRange
import ghidra.program.model.address.AddressRangeImpl
import ghidra.program.model.data.ArrayDataType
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
 *   `_initterm_e` on each, so the arrays are found by the two addresses a call passes ([ofInitterm]).
 */
class StartupArrays(private val program: Program, sink: DiagnosticSink = DummySink) : DiagnosticSink by sink {
    private val ptr = program.defaultPointerSize
    private val listing = program.listing
    private val allOnes = -1L ushr (64 - 8 * ptr)

    val arrays: List<StartupArray> by lazy {
        (ofSections() + ofLabels() + ofCtorLists() + ofInitterm()).distinctBy { it.start }
    }

    /** Lays each of [arrays] and defines and names the functions it points at. Returns how many it laid. */
    fun lay(monitor: TaskMonitor = TaskMonitor.DUMMY): Int {
        monitor.initialize(arrays.size.toLong(), "Laying init and term arrays")
        val pointer = PointerDataType(program.dataTypeManager)
        for (array in arrays) {
            monitor.increment()
            val laid = listing.getDataAt(array.start)
            if (laid?.isArray != true || laid.length != array.count * ptr) {
                program.forceCreateData(array.start, ArrayDataType(pointer, array.count, ptr))
            }
            for (it in slotsAt(array.start, array.count).filter(::isCodePointer)) {
                define(it, array.kind)
            }
            debug("startup-array", "${array.kind}, ${array.count} word(s)", array.start)
        }
        return arrays.size
    }

    private fun define(target: Address, kind: StartupKind) {
        val f = program.functionAtOrCreate(target) ?: return warn("startup-function-undefined", kind.name, target)
        if (f.symbol.source == SourceType.DEFAULT) f.setName("${kind}_$target", SourceType.ANALYSIS)
    }

    private fun slotsAt(start: Address, count: Int) = program.cursorAt(start).run {
        generateSequence { nextPointer() }.take(count)
    }
    private fun slotsAt(range: AddressRange) = program.cursorAt(range.minAddress).run {
        generateSequence { nextPointer() }.takeWhile { address in range }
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
     * first word of `__CTOR_LIST__` to count its entries. The constructor list must hold a function, since an MSVC
     * unwind map also has `-1, 0, -1, 0` runs that code refers to.
     */
    private fun ofCtorLists(): List<StartupArray> = program.referenceManager
        .getReferenceDestinationIterator(program.memory, true).iterator().asSequence()
        .filter { it.offset % ptr == 0L && program.isInitialized(it) }
        .mapNotNull { at -> listAt(at, StartupKind.INIT)?.takeIf { it.count > 2 } }
        .mapNotNull { ctors ->
            listAt(ctors.start + ctors.count * ptr, StartupKind.TERM)?.let { dtors -> listOf(ctors, dtors) }
        }
        .flatten()
        .toList()

    /**
     * The arrays passed to `_initterm` or `_initterm_e`. An unnamed callee counts when it is passed two or more
     * such arrays and one of them holds a function. The CRT runs the initializer arrays from one function and the
     * terminator arrays from another, and the initializers lie first. So the arrays passed from the caller of the
     * lowest one are initializers, and the rest terminators.
     */
    private fun ofInitterm(): List<StartupArray> {
        val calls = listing.getInstructions(true).iterator().asSequence()
            .filter { it.flowType.isCall }
            .mapNotNull { call -> call.bounds()?.let { bounds -> call.callee()?.let { Triple(it, call, bounds) } } }
            .groupBy({ it.first }, { (_, call, bounds) -> call to bounds })
            .filter { (callee, sites) ->
                callee.name.trimStart('_') in INITTERM || (
                    sites.map { it.second }.distinct().size >= 2 &&
                        sites.any { (_, bounds) -> slotsAt(bounds).any(::isCodePointer) }
                    )
            }
            .values.flatten()
        fun callerOf(call: Instruction) = program.functionManager.getFunctionContaining(call.address)
        val initCaller = calls.minByOrNull { it.second.minAddress }?.let { callerOf(it.first) }
        return calls.distinctBy { it.second.minAddress }.map { (call, bounds) ->
            val kind = if (callerOf(call) == initCaller) StartupKind.INIT else StartupKind.TERM
            StartupArray(bounds.minAddress, (bounds.length / ptr).toInt(), kind)
        }
    }

    /** The function [this] calls, past its thunk, also when it calls through an import table's pointer. */
    private fun Instruction.callee(): Function? =
        (flows.asSequence() + referencesFrom.asSequence().map { it.toAddress })
            .flatMap { sequenceOf(it, listing.getDataAt(it)?.value as? Address) }
            .filterNotNull()
            .firstNotNullOfOrNull { program.functionManager.getFunctionAt(it) }
            ?.orThunked

    /**
     * The two addresses the instructions just before the call [this] take, as an array's bounds: null words at
     * both ends, functions or nulls between them, and all of it in one data block.
     */
    private fun Instruction.bounds(): AddressRange? {
        val (a, b) = argumentAddresses().takeIf { it.size == 2 } ?: return null
        val range = AddressRangeImpl(a, b)
        val words = (range.length / ptr).toInt()
        return program.run {
            when {
                range.length % ptr != 0L -> null

                words !in 1..MAX_SLOTS -> null

                isCode(range.minAddress) -> null

                memory.getBlock(range.minAddress) != memory.getBlock(range.maxAddress) -> null

                else -> slotsAt(range.minAddress, words).toList().let { slots ->
                    when {
                        slots.size == words -> null
                        slots.first().offset != 0L -> null
                        slots.any { !isSlot(it) } -> null
                        else -> range
                    }
                }
            }
        }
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

        private val INITTERM = setOf("initterm", "initterm_e")

        /** How many instructions before a call may set up its arguments. */
        private const val ARGUMENT_INSTRUCTIONS = 4

        private const val MAX_SLOTS = 4096
    }
}
