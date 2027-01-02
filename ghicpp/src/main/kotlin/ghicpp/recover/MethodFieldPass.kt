package ghicpp.recover

import ghicpp.ClassHierarchyRecords.Companion.readClassRecord
import ghicpp.classStruct
import ghicpp.dissect.ThisFunctionDissector
import ghicpp.dissect.fillData
import ghicpp.dissect.mergedStores
import ghicpp.hierarchy.ownMethods
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink

/**
 * Types the fields of each class [ClassHierarchyRecords][readClassRecord] holds from what all of its methods load
 * and store through `this`. The Type Fields action does the same for the classes picked. The class pass reads its
 * constructors' stores alone, before the methods are placed. Only the `<Class>_data` structs its struct holds
 * change, each field taking the more specific type. A function that only a table for a base holds may take `this`
 * at that base's vptr, so its offsets go by the base, and it is left out ([ownMethods]).
 */
class MethodFieldPass(private val program: Program, sink: DiagnosticSink) : DiagnosticSink by sink {
    /**
     * How many fields it typed in each class it typed any in, by class id. It types the classes [ids] names, by
     * default all that [ClassHierarchyRecords][readClassRecord] holds.
     */
    fun run(monitor: TaskMonitor, ids: Collection<Long> = program.readClassRecord().orEmpty().keys) =
        typeFields(ids.mapNotNull(program::classWithId).flatMap { it.ownMethods() }, monitor)

    /**
     * Types the fields of the class each of [methods] is in from what its methods among them load and store through
     * `this`. It returns how many fields it typed in each class it typed any in, by class id, and logs each field as
     * `field-typed`. With [keepTyped], only fields that are still undefined change ([ghicpp.dissect.isOpen]).
     */
    fun typeFields(methods: Collection<Function>, monitor: TaskMonitor, keepTyped: Boolean = false): Map<Long, Int> {
        val fields = ThisFunctionDissector(program, emptyList(), this)
            .thisFields(methods.toSet(), monitor)
        return methods.groupBy { it.parentNamespace.id }.mapValues { (id, fs) ->
            val ns = program.classWithId(id) ?: return@mapValues 0
            val struct = program.classStruct(ns) ?: return@mapValues 0
            runCatching { struct.fillData(fs.mapNotNull(fields::get).mergedStores(), keepTyped, this) }.onFailure {
                warn("class-fields-untyped", "${ns.getName(true)}: $it")
            }.getOrDefault(0)
        }.filterValues { it > 0 }
    }
}
