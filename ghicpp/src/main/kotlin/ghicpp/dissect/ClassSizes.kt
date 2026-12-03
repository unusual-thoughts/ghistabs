package ghicpp.dissect

import ghicpp.ClassDecl
import ghicpp.CxxAbi
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink

/**
 * Each class's possible size range ([Long.MAX_VALUE] when unbounded above), from its non-virtual bases'
 * offsets, its furthest vptr ([vptrs]), the end of the furthest store its constructors make ([stored]), the
 * member objects its constructors build ([members]) and its allocation sizes ([allocated]).
 *
 * A class is at least as large as its last vptr, each member object's minimum past its offset, and each base's
 * minimum, its virtual bases' included: each
 * virtual base takes a byte at least, past its offset ([ClassDecl.vbaseOffsets]), even one no class is known
 * for. A class whose virtual bases' offsets no record states lays them out past its non-virtual part, which
 * fills the gap the classes holding it leave it. A class with a vptr or virtual bases is pointer-aligned, so
 * its size is a whole number of pointers. A base is at most as large as the gap to the next base, or to the
 * end of the class holding it; but for a base with virtual bases, which that gap holds the non-virtual part
 * of alone.
 */
fun sizeBounds(
    classes: Collection<ClassDecl>,
    vptrs: Map<ClassDecl, Long>,
    allocated: Map<ClassDecl, Long>,
    ptrSize: Long,
    stored: Map<ClassDecl, Long> = emptyMap(),
    members: Map<ClassDecl, Collection<Pair<ClassDecl, Long>>> = emptyMap(),
): Map<ClassDecl, LongRange> {
    val placed = classes.associateWith { cls ->
        cls.bases.filterNot { it.isVirtual }.mapNotNull { b -> b.offset?.let { b.cls to it } }
    }
    // Each base, as the classes holding it place it: from its offset to the next base's, or the holder's end.
    val holders = buildMap {
        for ((holder, held) in placed) {
            val sorted = held.sortedBy { it.second }
            for ((b, at) in sorted) {
                val next = sorted.firstOrNull { it.second > at }?.second
                getOrPut(b) { mutableListOf() } += holder to next?.minus(at)
            }
        }
    }

    val dynamic = mutableMapOf<ClassDecl, Boolean>()
    fun ClassDecl.isDynamic(depth: Int = 0): Boolean = dynamic.getOrPut(this) {
        depth <= MAX_DEPTH && (
            this in vptrs || hasVirtualBases || placed[this].orEmpty().any { (b, _) -> b.isDynamic(depth + 1) }
            )
    }

    val least = mutableMapOf<ClassDecl, Long>()
    fun ClassDecl.atLeast(depth: Int = 0): Long = least.getOrPut(this) {
        if (depth > MAX_DEPTH) return 0
        fun ClassDecl.vbaseLeast() = maxOf(1, atLeast(depth + 1))
        val nonVirtual = listOfNotNull(
            vptrs[this]?.plus(ptrSize),
            stored[this],
            placed[this].orEmpty().maxOfOrNull { (b, at) -> at + b.atLeast(depth + 1) },
            members[this].orEmpty().maxOfOrNull { (m, at) -> at + m.atLeast(depth + 1) },
        ).maxOrNull() ?: 0
        val vbases = allVirtualBases
        val pastVbases = if (vbaseOffsets.isEmpty() && vbases.isNotEmpty()) {
            // Laid out past the non-virtual part, which fills what its holders leave it.
            val room = holders[this].orEmpty().mapNotNull { it.second }.minOrNull() ?: 0
            vbases.fold(maxOf(nonVirtual, room)) { at, v -> at.alignedTo(ptrSize) + v.cls.vbaseLeast() }
        } else {
            val named = vbases.mapNotNull { v -> v.offset?.plus(v.cls.vbaseLeast()) }
            (named + vbaseOffsets.map { it + 1 }).maxOrNull()
        }
        val size = listOfNotNull(allocated[this], nonVirtual, pastVbases).max()
        if (isDynamic()) size.alignedTo(ptrSize) else size
    }

    val most = mutableMapOf<ClassDecl, Long?>()
    fun ClassDecl.atMost(depth: Int = 0): Long? = if (this in most) {
        most[this]
    } else {
        val bounds = holders[this].orEmpty().takeUnless { hasVirtualBases }.orEmpty().mapNotNull { (holder, room) ->
            room ?: run {
                val end = allocated[holder] ?: holder.takeIf { depth < MAX_DEPTH }?.atMost(depth + 1)
                val at = placed.getValue(holder).first { it.first == this }.second
                end?.minus(at)
            }
        }
        (listOfNotNull(allocated[this]) + bounds).minOrNull().also { most[this] = it }
    }

    return (classes + vptrs.keys + allocated.keys).associateWith { k ->
        allocated[k]?.let { it..it } ?: k.atLeast()..(k.atMost() ?: Long.MAX_VALUE)
    }
}

/** Each class's furthest vptr, off its [ClassDecl.vftables]; none for a class whose vftables don't say. */
fun vptrOffsets(classes: Collection<ClassDecl>, program: Program): Map<ClassDecl, Long> =
    classes.mapNotNull { cls -> cls.vftables.mapNotNull { it.vfptrOffset(program) }.maxOrNull()?.let { cls to it } }
        .toMap()

private const val MAX_DEPTH = 64

/**
 * Reads the sizes each class is allocated with: the `operator new(size)` result a constructor runs on,
 * found in the callers of [ctors] as [dissector] reads them. Not where a constructor is inlined after that
 * `operator new` ([InlinedConstruction.at]): there the constructor called first builds a base of the class the
 * inlined one builds, which the allocation is the size of.
 */
class AllocationSizeFinder(
    private val program: Program,
    private val abi: CxxAbi,
    sink: DiagnosticSink,
    private val dissector: ThisFunctionDissector = ThisFunctionDissector(program, emptyList(), sink),
) : DiagnosticSink by sink {
    fun read(
        ctors: Map<Function, ClassDecl>,
        monitor: TaskMonitor,
        inlined: Collection<InlinedConstruction> = emptyList(),
    ): Map<ClassDecl, Long> {
        val inlinedAt = inlined.mapTo(mutableSetOf()) { it.at }
        monitor.message = "Finding constructors' callers"
        val callers = ctors.keys.flatMapTo(mutableSetOf()) { it.getCallingFunctions(monitor) }
        val calls = dissector.readCalls(callers, monitor, "Decompiling constructors' callers for allocation sizes")
        val sizes = mutableMapOf<ClassDecl, MutableSet<Long>>()
        for (call in calls.objectCalls.values.flatten()) {
            val cls = ctors[call.callee]?.takeUnless { call.slot } ?: continue
            val obj = call.obj as? CalledObject.Returned ?: continue
            val new = with(dissector) { obj.madeBy?.isOperatorNew(abi) == true }
            if (call.offset != 0L || !new || obj.madeAt in inlinedAt) continue
            obj.arg?.let { sizes.getOrPut(cls) { mutableSetOf() } += it }
        }
        return sizes.mapValues { (cls, all) ->
            if (all.size > 1) debug("msvc-new-sizes", "${cls.name} allocated with sizes $all")
            all.max()
        }
    }
}
