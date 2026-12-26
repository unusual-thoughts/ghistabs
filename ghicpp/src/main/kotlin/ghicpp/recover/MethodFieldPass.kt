package ghicpp.recover

import ghicpp.ClassHierarchyRecords.Companion.readClassRecord
import ghicpp.abi.SlotTable
import ghicpp.abi.slotTables
import ghicpp.classStruct
import ghicpp.dissect.FieldTyped
import ghicpp.dissect.ThisFunctionDissector
import ghicpp.dissect.fillData
import ghicpp.dissect.mergedStores
import ghicpp.hierarchy.methodsOf
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink

/**
 * Types the fields of each class [ClassHierarchyRecords][readClassRecord] holds from what all of its methods load
 * and store through `this`. The Type Fields action does the same for the classes picked. The class pass reads its
 * constructors' stores alone, before the methods are placed. Only the `<Class>_data` structs its struct holds
 * change, each field taking the more specific type. A function that only a table for a base holds may take `this`
 * at that base's vptr, so its offsets go by the base, and it is left out.
 */
class MethodFieldPass(private val program: Program, sink: DiagnosticSink) : DiagnosticSink by sink {
    /** How many fields it typed. */
    fun run(monitor: TaskMonitor): Int {
        val symbols = program.symbolTable
        val classes = program.readClassRecord().orEmpty().keys.mapNotNull { symbols.getSymbol(it)?.asClass() }
        return typeFields(classes.associateWith { program.methodsOf(it) - it.adjustedThis() }, monitor).size
    }

    /**
     * Types the fields of each class in [methods] from what the functions paired with it load and store through
     * `this`, and returns the fields it typed. With [keepTyped], only fields that are still undefined change
     * ([ghicpp.dissect.isOpen]).
     */
    fun typeFields(
        methods: Map<GhidraClass, Collection<Function>>,
        monitor: TaskMonitor,
        keepTyped: Boolean = false,
    ): List<FieldTyped> {
        val fields = ThisFunctionDissector(program, emptyList(), this)
            .thisFields(methods.values.flatten().toSet(), monitor)
        return methods.entries.flatMap { (ns, fs) ->
            val struct = program.classStruct(ns) ?: return@flatMap emptyList()
            runCatching { struct.fillData(fs.mapNotNull(fields::get).mergedStores(), keepTyped) }.onFailure {
                warn("class-fields-untyped", "${ns.getName(true)}: $it")
            }.getOrDefault(emptyList())
        }
    }

    /** The functions only [this]'s tables for a base hold. */
    internal fun GhidraClass.adjustedThis(): Set<Function> {
        val (own, forBases) = slotTables().partition { it.base == null }
        fun held(tables: List<SlotTable>) = tables.flatMap { it.pfns }.mapNotNullTo(mutableSetOf()) {
            runCatching { program.pointerAt(it) }.getOrNull()?.let(program.functionManager::getFunctionAt)?.orThunked
        }
        return held(forBases) - held(own)
    }
}
