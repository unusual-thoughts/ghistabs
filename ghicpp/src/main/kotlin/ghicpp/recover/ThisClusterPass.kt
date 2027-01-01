package ghicpp.recover

import ghicpp.*
import ghicpp.ClassHierarchyRecords.Companion.readClassRecord
import ghicpp.ClassHierarchyRecords.Companion.writeClassRecord
import ghicpp.MemberAttrs.Companion.isGuessedClass
import ghicpp.MemberAttrs.Companion.isPlacedByClassPass
import ghicpp.MemberAttrs.Companion.recordGuessed
import ghicpp.abi.generic.PlainClass
import ghicpp.dissect.CalledObject
import ghicpp.dissect.ThisFunctionDissector
import ghicpp.dissect.ThisStores
import ghicpp.dissect.fillRun
import ghicpp.dissect.mergedStores
import ghicpp.recover.MemberObjectPass.Companion.NON_POLYMORPHIC_PREFIX
import ghidra.program.model.listing.BookmarkType
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink

/**
 * What a [ThisClusterPass] run moved: the functions it put in the class of the methods they call on `this` or are
 * called on by ([joined]), and those it put in [classes] new classes ([made]).
 */
data class ThisClusterResult(
    val joined: Set<Function> = emptySet(),
    val made: Set<Function> = emptySet(),
    val classes: Int = 0,
) {
    /** Every function it moved. */
    val placed get() = joined + made

    override fun toString() = "${joined.size} function(s) joined a class off calls on `this`, " +
        "${made.size} went into $classes new class(es)"
}

/**
 * Groups the unnamed functions that take a `this` ([isMethodCandidate]) by the calls they make on it. A function that
 * passes its own `this` to another as that one's `this` is a method of the same class, or of a class deriving from it,
 * so such calls link the functions into groups. A call to a constructor or destructor links nothing: a class's own
 * methods don't make one on `this`, where a deriving class's do, and so do those of a class holding a member at its
 * start. A group goes into the one recorded class whose methods its functions call on `this` or are called on by, where
 * that leaves no other class: where they call its methods, no class may derive from it. A group of two functions or
 * more that no such method is linked to becomes a class of its own, `NPKlass_<address>` after its first function
 * ([NON_POLYMORPHIC_PREFIX]), with a struct as large as the fields they load and store through `this`. A group linked
 * to methods of several classes stays where it is. A method counts where its class is known ([hasKnownClass]), a class
 * pass placed it ([isPlacedByClassPass]) or [MethodClassPass] guessed it ([isGuessedClass]). Each function moved is a
 * guess too ([recordGuessed]), and gets an Analysis bookmark.
 *
 * Only where `this` comes in a register of its own ([hasOwnThisRegister]), as x86 `__thiscall`'s ECX: where the
 * default convention's first argument comes there too, a function passing its first argument on looks the same as
 * a method.
 */
class ThisClusterPass(private val program: Program, sink: DiagnosticSink) : DiagnosticSink by sink {
    private val thisStorage = program.thisStorage()

    /** Moves the groups into their classes, old or new. */
    fun run(monitor: TaskMonitor): ThisClusterResult {
        if (!program.hasOwnThisRegister()) return ThisClusterResult()
        val records = program.readClassRecord().orEmpty()
        val derivedFrom = records.values.flatMapTo(mutableSetOf()) { e -> e.bases.mapNotNull { it.namespaceId } }
        val functions = program.functionManager.getFunctions(true).toList()
        val candidates = functions.filterToSet { it.isMethodCandidate(thisStorage) }
        val methods = functions.filter { it.hasKnownClass() || it.isPlacedByClassPass() || it.isGuessedClass() }
            .mapNotNull { f -> (f.parentNamespace as? GhidraClass)?.takeIf { it.id in records }?.let { f to it } }
            .toMap()
        val dissector = ThisFunctionDissector(program, emptyList(), this)
        val links = dissector.linksOnThis(candidates, methods, monitor)
        val both = links + links.map { (a, b) -> b to a }
        val sites = both.groupingBy { it.first }.eachCount()
        val calling = links.mapNotNull { (a, b) -> methods[b]?.takeIf { a in candidates }?.let { a to it } }
            .groupBy({ it.first }, { it.second })
        val calledBy = links.mapNotNull { (a, b) -> methods[a]?.takeIf { b in candidates }?.let { b to it } }
            .groupBy({ it.first }, { it.second })
        val joined = mutableSetOf<Function>()
        val made = mutableSetOf<Function>()
        val entries = mutableListOf<Pair<Long, ClassHierarchyRecords.Entry>>()
        val groups = groups(both, candidates, calling.keys + calledBy.keys)
        for (g in groups.monitored(monitor, "Moving functions into the classes their calls on `this` show")) {
            val up = g.flatMap { calling[it].orEmpty() }
            val down = g.flatMap { calledBy[it].orEmpty() }
            val classes = (up + down).distinctBy { it.id }
            val cls = classes.singleOrNull()
            when {
                cls != null && up.none { it.id in derivedFrom } ->
                    joined += g.filter { f -> f.place(cls, "${sites[f]} call(s) on `this`") }

                classes.isEmpty() && g.size >= 2 -> {
                    val ns = g.newClass(dissector.thisFields(g, monitor)) ?: continue
                    val struct = program.classStruct(ns)?.let(program.dataTypeManager::getID)
                    ClassHierarchyRecords.entryOf(PlainClass(ns, emptyList()), struct)?.let(entries::add)
                    made += g.filter { f -> f.place(ns, "the ${g.size} functions that call each other on `this`") }
                }

                else -> debug(
                    "this-cluster-left",
                    "${g.size} function(s) linked to ${classes.joinToString { it.name }}",
                    g.first().entryPoint,
                )
            }
        }
        if (entries.isNotEmpty()) program.writeClassRecord(program.readClassRecord().orEmpty() + entries)
        return ThisClusterResult(joined, made, entries.size)
    }

    /** The calls on `this` that [candidates] make on each other and on [methods], and [methods] make on them. */
    private fun ThisFunctionDissector.linksOnThis(
        candidates: Set<Function>,
        methods: Map<Function, GhidraClass>,
        monitor: TaskMonitor,
    ): List<Pair<Function, Function>> {
        val nodes = candidates + methods.keys
        val readers = nodes.filter { f -> f.callees().any { it in candidates || (f in candidates && it in methods) } }
        val read = readCalls(readers, monitor, "Decompiling calls on `this`", storedOnly = false)
        return read.objectCalls.flatMap { (f, calls) ->
            calls.filter { it.obj == CalledObject.This && it.offset == 0L && !it.slot && it.callee != f }
                .filterNot { it.callee.isStructor() }
                .map { f to it.callee }
                .filter { (a, b) -> a in nodes && b in nodes && (a in candidates || b in candidates) }
        }
    }

    /**
     * The groups [links] join [candidates] into, from each of them linked to another or to a method ([linked]), in
     * the order of their first functions.
     */
    private fun groups(
        links: List<Pair<Function, Function>>,
        candidates: Set<Function>,
        linked: Set<Function>,
    ): List<Set<Function>> {
        val next = links.filter { (a, b) -> a in candidates && b in candidates }.groupBy({ it.first }, { it.second })

        fun group(start: Function): Set<Function> = buildSet {
            val todo = ArrayDeque(listOf(start))
            while (todo.isNotEmpty()) todo.removeFirst().let { if (add(it)) todo += next[it].orEmpty() }
        }

        val seen = mutableSetOf<Function>()
        return (next.keys + linked).sortedBy { it.entryPoint }.mapNotNull { f ->
            f.takeIf { it !in seen }?.let(::group)?.also(seen::addAll)
        }
    }

    /**
     * A new class for [this] group, named after its first function, with a struct as large as the fields [fields]
     * shows them loading and storing through `this`, and those fields typed in it.
     */
    private fun Set<Function>.newClass(fields: ThisStores) = runCatching {
        val first = minBy { it.entryPoint }
        val ns = program.symbolTable.buildClassNamespaces(
            listOf("$NON_POLYMORPHIC_PREFIX${first.entryPoint}"),
            GenericVftableFinder.SEEDED,
        )
        program.stubClassStruct(ns)
        val stores = mapNotNull(fields::get).mergedStores()
        program.sizeClassStruct(ns, stores.maxOfOrNull { (at, dt) -> at + dt.length } ?: 0)
        program.classStruct(ns)?.run {
            description = "No vtable: named after its first method, at ${first.entryPoint}"
            fillRun(0, stores, sink = this@ThisClusterPass)
        }
        ns
    }.onFailure { warn("this-cluster-unmade", "$size function(s): $it", first().entryPoint) }.getOrNull()

    /** Moves [this] into [cls], recorded as guessed and bookmarked as guessed off [evidence]. */
    private fun Function.place(cls: GhidraClass, evidence: String): Boolean = runCatching {
        parentNamespace = cls
        fixMethodConvention(takesThis = true)
        recordGuessed()
        program.bookmarkManager.setBookmark(
            entryPoint,
            BookmarkType.ANALYSIS,
            MethodClassPass.BOOKMARK,
            "Class guessed from $evidence",
        )
    }.onFailure { warn("this-cluster-unplaced", "$name -> ${cls.qualifiedName}: $it", entryPoint) }.isSuccess
}

/** Whether [this] is its class's constructor or destructor, as the class passes name them. */
private fun Function.isStructor() =
    (parentNamespace as? GhidraClass)?.let { name == it.name || name == "~${it.name}" } == true
