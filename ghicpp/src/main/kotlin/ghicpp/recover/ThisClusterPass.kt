package ghicpp.recover

import ghicpp.*
import ghicpp.ClassHierarchyRecords.Companion.readClassRecord
import ghicpp.ClassHierarchyRecords.Companion.writeClassRecord
import ghicpp.MemberAttrs.Companion.isGuessedClass
import ghicpp.MemberAttrs.Companion.isPlacedByClassPass
import ghicpp.MemberAttrs.Companion.recordGuessed
import ghicpp.abi.generic.PlainClass
import ghicpp.dissect.CalledObject
import ghicpp.dissect.ObjectCall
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
 * Places the unnamed functions that take a `this` ([isMethodCandidate]) by the objects they are called on. Those calls,
 * followed along the chains they make, bound each one's class ([Bounds]), and it goes in the one class they leave. A
 * call to a constructor bounds nothing: a class's own methods don't make one on `this`, where a deriving class's do,
 * and so do those of a class holding a member at its start. Functions linked only to each other become a class of their
 * own where they are two or more, `NPKlass_<address>` after the first ([NON_POLYMORPHIC_PREFIX]), with a struct as
 * large as the fields they load and store through `this`. Those that no one class fits stay where they are. A method
 * counts where its class is known ([hasKnownClass]), a class pass placed it ([isPlacedByClassPass]) or
 * [MethodClassPass] guessed it ([isGuessedClass]). Each function moved is a guess too ([recordGuessed]), and gets an
 * Analysis bookmark.
 *
 * Only where `this` comes in a register of its own ([hasOwnThisRegister]), as x86 `__thiscall`'s ECX: where the
 * default convention's first argument comes there too, a function passing its first argument on looks the same as
 * a method.
 */
class ThisClusterPass(private val program: Program, sink: DiagnosticSink) : DiagnosticSink by sink {
    private val thisStorage = program.thisStorage()

    /** Moves the candidates into their classes, old or new. */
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
        val bounds = Bounds(candidates, methods).apply { read(dissector.objectCalls(candidates, methods, monitor)) }
        val solved = bounds.solve(MethodClassGuesser(program.primaryBases()), derivedFrom)
        val joined = solved.filter { (f, cls) -> f.place(cls, "the calls on objects that bound it to its class") }.keys
        val made = mutableSetOf<Function>()
        val entries = mutableListOf<Pair<Long, ClassHierarchyRecords.Entry>>()
        for ((g, bound) in bounds.groups(solved.keys).monitored(monitor, "Making classes of linked functions")) {
            if (bound) {
                debug("this-cluster-left", "${g.size} function(s) no one class fits", g.first().entryPoint)
                continue
            }
            if (g.size < 2) continue
            val ns = g.newClass(dissector.thisFields(g, monitor)) ?: continue
            val struct = program.classStruct(ns)?.let(program.dataTypeManager::getID)
            ClassHierarchyRecords.entryOf(PlainClass(ns, emptyList()), struct)?.let(entries::add)
            val evidence = "the calls on objects that link the ${g.size} functions in it"
            made += g.filter { f -> f.place(ns, evidence) }
        }
        if (entries.isNotEmpty()) program.writeClassRecord(program.readClassRecord().orEmpty() + entries)
        return ThisClusterResult(joined, made, entries.size)
    }

    /**
     * The calls on objects, each with its caller, that link [candidates] to each other or to [methods]: those that
     * call one of [candidates], those that [candidates] make, and those that the other methods of a class whose
     * methods call one of [candidates] make on [methods].
     */
    private fun ThisFunctionDissector.objectCalls(
        candidates: Set<Function>,
        methods: Map<Function, GhidraClass>,
        monitor: TaskMonitor,
    ): List<Pair<Function, ObjectCall>> {
        val nodes = candidates + methods.keys
        val linking = nodes.filter { f -> f.callees().any { it in candidates || (f in candidates && it in methods) } }
        val holders = linking.mapNotNullTo(mutableSetOf()) { methods[it]?.id }
        val siblings = methods.filter { (f, cls) -> cls.id in holders && f.callees().any(methods::containsKey) }.keys
        val read = readCalls(linking + siblings, monitor, "Decompiling calls on objects", storedOnly = false)
        return read.objectCalls.flatMap { (f, calls) ->
            calls.filter { !it.slot && it.callee != f && it.callee in nodes }.map { f to it }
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

/**
 * The bounds that the calls on objects between [candidates] and [methods] put on each candidate's class. A function
 * that passes its own `this` to another as that one's `this` is of that one's class or of one deriving from it. So a
 * candidate is of a class that the classes of its callers so are or derive from, and that is or derives from the
 * classes of its callees so. A candidate that the methods of one class call on one object they share ([Shared]) is of
 * the class of each method called there, or of one of its bases.
 */
private class Bounds(private val candidates: Set<Function>, private val methods: Map<Function, GhidraClass>) {
    private val callers = mutableMapOf<Function, MutableSet<Function>>()
    private val callees = mutableMapOf<Function, MutableSet<Function>>()
    private val sharing = mutableMapOf<Function, MutableSet<Function>>()

    /**
     * The object that the calls from the methods of the class with id [cls] all make on: the member at [at] bytes
     * into `this`, or the object the pointer field there points to ([throughField]).
     */
    private data class Shared(val cls: Long, val throughField: Boolean, val at: Long)

    /**
     * Reads the calls [calls] show passing their own `this` on, but those to a constructor, and the functions that
     * the methods of one class call on one object they share.
     */
    fun read(calls: List<Pair<Function, ObjectCall>>) {
        calls.filter { (_, call) -> call.obj == CalledObject.This && call.offset == 0L && !call.callee.isConstructor() }
            .forEach { (f, call) ->
                callees.getOrPut(f, ::mutableSetOf) += call.callee
                callers.getOrPut(call.callee, ::mutableSetOf) += f
            }
        calls.mapNotNull { (f, call) -> sharedBy(f, call)?.let { it to call.callee } }
            .groupBy({ it.first }, { it.second }).values
            .forEach { fs -> fs.forEach { f -> sharing.getOrPut(f, ::mutableSetOf) += fs - f } }
    }

    /** The object [call] is made on, where [caller] is a method and shares it with the others of its class. */
    private fun sharedBy(caller: Function, call: ObjectCall): Shared? {
        val cls = methods[caller]?.id ?: return null
        val obj = call.obj
        return when {
            obj is CalledObject.FieldPointee && call.offset == 0L -> Shared(cls, throughField = true, obj.at)
            obj == CalledObject.This && call.offset > 0L -> Shared(cls, throughField = false, call.offset)
            else -> null
        }
    }

    /**
     * The class of each candidate that its bounds leave one class for. From below, that is the class all the classes
     * its chains of calls reach it from derive from, where it is one of them ([chains]) and derives from all those
     * they reach from it. With nothing below, it is the most derived of those above, where nothing derives from it
     * ([derivedFrom]) and the candidates linked to it agree on one class ([contested]). Those placed so bound the
     * candidates their calls reach from below in turn.
     */
    fun solve(chains: MethodClassGuesser, derivedFrom: Set<Long>): Map<Function, GhidraClass> {
        fun GhidraClass.derivesFromAll(classes: List<GhidraClass>) = classes.all { it in chains.primaryChain(this) }
        fun below(f: Function) = callers[f].orEmpty() + sharing[f].orEmpty()
        val above = reach({ callees[it].orEmpty() }, methods::get)
        val upOnly = reach(::below, methods::get).filter { (f, low) -> low.isEmpty() && f !in contested }.keys
            .mapNotNull { f ->
                val high = above.getValue(f)
                high.singleOrNull { it.derivesFromAll(high) }?.takeIf { it.id !in derivedFrom }?.let { f to it }
            }.toMap()
        return upOnly + reach(::below) { methods[it] ?: upOnly[it] }.mapNotNull { (f, low) ->
            chains.commonBase(low)?.takeIf { it in low && it.derivesFromAll(above.getValue(f)) }?.let { f to it }
        }
    }

    /** The classes that [links] reach from each candidate through candidates, where [classOf] gives one. */
    private fun reach(
        links: (Function) -> Set<Function>,
        classOf: (Function) -> GhidraClass?,
    ): Map<Function, List<GhidraClass>> {
        val found = candidates.associateWith { mutableMapOf<Long, GhidraClass>() }
        do {
            val grown = candidates.filter { f ->
                val into = found.getValue(f)
                val before = into.size
                for (g in links(f)) {
                    classOf(g)?.let { into[it.id] = it }
                    found[g]?.let(into::putAll)
                }
                into.size > before
            }
        } while (grown.isNotEmpty())
        return found.mapValues { it.value.values.toList() }
    }

    /**
     * The groups that the links join the candidates not [placed] into, in the order of their first functions, each
     * with whether any of it is linked to a method or to a placed candidate.
     */
    fun groups(placed: Set<Function>): List<Pair<Set<Function>, Boolean>> {
        val open = candidates - placed
        val seen = mutableSetOf<Function>()

        fun group(start: Function): Set<Function> = buildSet {
            val todo = ArrayDeque(listOf(start))
            while (todo.isNotEmpty()) todo.removeFirst().let { if (add(it)) todo += linked(it).filter(open::contains) }
        }

        return open.filter { linked(it).isNotEmpty() }.sortedBy { it.entryPoint }.mapNotNull { f ->
            f.takeIf { it !in seen }?.let(::group)?.also(seen::addAll)
        }.map { g -> g to g.any { f -> linked(f).any { it in methods || it in placed } } }
    }

    private fun linked(f: Function) = callers[f].orEmpty() + callees[f].orEmpty() + sharing[f].orEmpty()

    /** The candidates in a group linked to the methods of several classes, where calling one decides nothing. */
    private val contested by lazy {
        groups(emptySet()).map { it.first }.filter { g ->
            g.flatMap { f -> linked(f).mapNotNull { methods[it]?.id } }.distinct().size > 1
        }.flatten().toSet()
    }
}

/** Whether [this] is its class's constructor, as the class passes name it. */
private fun Function.isConstructor() = (parentNamespace as? GhidraClass)?.name == name
