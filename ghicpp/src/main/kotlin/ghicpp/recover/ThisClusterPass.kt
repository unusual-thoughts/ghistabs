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
 * Groups the unnamed functions that take a `this` ([isMethodCandidate]) by the objects they are called on. A function
 * that passes its own `this` to another as that one's `this` is a method of the same class, or of a class deriving from
 * it. So are the functions that a class's methods call on the member object at one offset into `this`, or on the object
 * one pointer field of `this` points to: each of those is the same object in every method of the class. Such calls link
 * the functions into groups. A call to a constructor links nothing: a class's own methods don't make one on `this`,
 * where a deriving class's do, and so do those of a class holding a member at its start. A group goes into the one
 * recorded class whose methods its functions are linked to, where that leaves no other class: where they call its
 * methods on `this`, no class may derive from it. A group of two functions or more that no such method is linked to
 * becomes a class of its own, `NPKlass_<address>` after its first function ([NON_POLYMORPHIC_PREFIX]), with a struct as
 * large as the fields they load and store through `this`. A group linked to methods of several classes stays where it
 * is. A method counts where its class is known ([hasKnownClass]), a class pass placed it ([isPlacedByClassPass]) or
 * [MethodClassPass] guessed it ([isGuessedClass]). Each function moved is a guess too ([recordGuessed]), and gets an
 * Analysis bookmark.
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
        val groups = Groups(candidates, methods).apply { settle(dissector.objectCalls(candidates, methods, monitor)) }
        val joined = mutableSetOf<Function>()
        val made = mutableSetOf<Function>()
        val entries = mutableListOf<Pair<Long, ClassHierarchyRecords.Entry>>()
        for ((g, links) in groups.all().monitored(monitor, "Moving functions into the classes their calls show")) {
            val classes = links.map { it.cls }.distinctBy { it.id }
            val cls = classes.singleOrNull()
            when {
                cls != null && links.none { it.calledInto && it.cls.id in derivedFrom } ->
                    joined += g.filter { f -> f.place(cls, "the calls on objects that link it to its class's methods") }

                classes.isEmpty() && g.size >= 2 -> {
                    val ns = g.newClass(dissector.thisFields(g, monitor)) ?: continue
                    val struct = program.classStruct(ns)?.let(program.dataTypeManager::getID)
                    ClassHierarchyRecords.entryOf(PlainClass(ns, emptyList()), struct)?.let(entries::add)
                    val evidence = "the calls on objects that link the ${g.size} functions in it"
                    made += g.filter { f -> f.place(ns, evidence) }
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
 * [candidates] joined into groups by the calls that link them, each group with the classes of the [methods] linked
 * to it.
 */
private class Groups(private val candidates: Set<Function>, private val methods: Map<Function, GhidraClass>) {
    private val parent = mutableMapOf<Function, Function>()
    private val linked = mutableMapOf<Function, MutableSet<Link>>()

    /** A class whose methods a group is linked to, and whether its functions call them on `this` ([calledInto]). */
    data class Link(val cls: GhidraClass, val calledInto: Boolean)

    /**
     * The object that the calls from the methods of the class with id [cls] all make on: the member at [at] bytes
     * into `this`, or the object the pointer field there points to ([throughField]).
     */
    private data class Shared(val cls: Long, val throughField: Boolean, val at: Long)

    private fun find(f: Function): Function = parent[f]?.let(::find)?.also { parent[f] = it } ?: f

    /**
     * Puts [fs] in one group, its candidates joined and the classes of its methods linked to it, that of [into] as
     * called into.
     */
    private fun share(fs: Collection<Function>, into: Function? = null) {
        val joining = fs.filter { it in candidates }.map(::find).distinct()
        val root = joining.firstOrNull() ?: return
        for (other in joining.drop(1)) {
            parent[other] = root
            linked.remove(other)?.let { linked.getOrPut(root, ::mutableSetOf) += it }
        }
        linked.getOrPut(root, ::mutableSetOf) += fs.mapNotNull { f -> methods[f]?.let { Link(it, f == into) } }
    }

    /**
     * Links the functions [calls] show passing their own `this` on, and the functions that the methods of one class
     * call on one object they share ([Shared]).
     */
    fun settle(calls: List<Pair<Function, ObjectCall>>) {
        calls.filter { (_, call) -> call.obj == CalledObject.This && call.offset == 0L && !call.callee.isConstructor() }
            .forEach { (f, call) -> share(listOf(f, call.callee), into = call.callee) }
        calls.mapNotNull { (f, call) -> sharedBy(f, call)?.let { it to call.callee } }
            .groupBy({ it.first }, { it.second }).values.forEach(::share)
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

    /** Each group, in the order of its first function, with the classes linked to it. */
    fun all(): List<Pair<Set<Function>, List<Link>>> = (parent.keys + linked.keys).groupBy(::find).values
        .map { it.toSet() }.sortedBy { g -> g.minOf { it.entryPoint } }
        .map { g -> g to linked[find(g.first())].orEmpty().distinctBy { it.cls.id to it.calledInto } }
}

/** Whether [this] is its class's constructor, as the class passes name it. */
private fun Function.isConstructor() = (parentNamespace as? GhidraClass)?.name == name
