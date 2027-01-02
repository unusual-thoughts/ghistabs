package ghicpp.recover

import ghicpp.*
import ghicpp.ClassHierarchyRecords.Companion.readClassRecord
import ghicpp.ClassHierarchyRecords.Companion.writeClassRecord
import ghicpp.MemberAttrs.Companion.isPlacedByClassPass
import ghicpp.MemberAttrs.Companion.isPlacedByHand
import ghicpp.MemberAttrs.Companion.recordPlaced
import ghicpp.abi.slots
import ghicpp.dissect.*
import ghicpp.hierarchy.syncLaidSlots
import ghicpp.hierarchy.typeAndCommentSlots
import ghidra.framework.options.Options
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.listing.BookmarkType
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidra.program.model.pcode.HighFunctionDBUtil
import ghidra.program.model.pcode.HighVariable
import ghidra.program.model.pcode.PcodeOp
import ghidra.program.model.pcode.Varnode
import ghidra.program.model.symbol.SourceType
import ghidra.util.task.TaskMonitor
import ghidra.util.task.TaskMonitor.DUMMY
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink
import ghidrakt.options.BoolOption
import ghidrakt.options.OptionContainer

/**
 * What a class pass does once an ABI's records have given it the classes ([RttiParser], [ClassPassInput]): each virtual
 * function moved into the class that introduced it ([introducingClass]) and marked virtual, each constructor
 * and destructor ([ThisFunctionDissector]) moved there and named, each class sized off its allocations and layout
 * ([sizeBounds]), what a constructor inlined after `operator new` builds typed as its class ([typeAllocations]), and
 * the classes written to [ClassHierarchyRecords]. [vfptrModel] says whether a class
 * struct splits a base around the vptr it takes over ([ClassStructFiller]).
 */
class ClassPass(
    private val program: Program,
    private val parser: RttiParser,
    sink: DiagnosticSink,
    options: Options? = null,
) : OptionContainer(),
    DiagnosticSink by sink {
    val vfptrModel: VfptrModel by VfptrModel.OPTION

    /** Whether a field a constructor fills in a counted loop or with `memset` is an array ([ThisFunctionDissector]). */
    var fillArrays: Boolean by FILL_ARRAYS

    /** Whether a constructor inlined after `operator new` is read for its class's size, bases and fields. */
    var inlinedConstructors: Boolean by INLINED_CONSTRUCTORS

    /** Whether an unnamed `operator new` and `operator delete` are found by how they are called, and named. */
    var discoverOperators: Boolean by DISCOVER_OPERATORS

    /** Whether the member objects [run]'s constructors build get classes, laid in their holders ([layMembers]). */
    var memberObjects: Boolean by MEMBER_OBJECTS

    /** Whether the objects built on the stack get classes, where exception handling destroys them. */
    var localObjects: Boolean by LOCAL_OBJECTS

    /** Whether a class is as large as its own virtual functions and destructors reach at least ([methodsReach]). */
    var methodSizes: Boolean by METHOD_SIZES

    init {
        options?.let { import(it) }
    }

    data class Result(
        val classes: Int,
        val owned: Int,
        val moved: Int,
        val shared: Int,
        val structors: Int,
        val sized: Int,
        val filled: Int,
    ) {
        /** The constructors and destructors the pass found, and what they call, for a later pass to read. */
        var found: FoundStructors? = null
            internal set
    }

    private val abi = parser.abi
    private val dissecting = parser as? DissectingParser

    /** The functions a user put in a class ([isPlacedByHand]), read before this pass moves any. */
    private val placedByHand by lazy { program.functionManager.getFunctions(true).filterToSet { it.isPlacedByHand() } }

    /** Runs the pass over the classes [parser] reads. */
    fun run(monitor: TaskMonitor = DUMMY): Result = dissect(monitor) { read, inspector, found ->
        val owners = read.holders.mapValues { (_, hs) -> introducingClass(hs) }
        stubStructs(read.classes)
        val structors = found.roles
        var moved = 0
        for ((func, owner) in owners.entries.monitored(monitor, "Moving virtual functions into their classes")) {
            val holders = read.holders.getValue(func)
            val name = if (func in structors) null else owner?.let { slotName(func, it, holders) }
            if (owner != null && attach(func, owner, name)) moved++
        }
        val shared = owners.values.count { it == null }
        if (shared > 0) {
            debug("class-vfunction-shared", "$shared held by no one class", count = shared.toLong())
        }
        val named = structors.entries.monitored(
            monitor,
            "Naming constructors and destructors",
        ).count { (func, structor) ->
            val cls = structor.first.ns?.toClass() ?: return@count false
            nameStructor(func, cls, structor.second)
        }
        nameOperator(found.deleters, OPERATOR_DELETE)
        nameOperator(found.news, OPERATOR_NEW)
        val ctors = found.constructors
        val stores = found.constructorStores
        val methodStores = if (methodSizes) methodsReach(read.classes, owners, structors, inspector, monitor) else null
        val reached = stores.collateWith(methodStores).mapValues { (cls, stores) ->
            val end = stores.flatMap { it.entries }.maxOfOrNull { (offset, dt) -> offset + dt.length }?.toLong() ?: 0L
            // A class with a vptr is aligned at least as a pointer, which a trailing `bool` leaves it short of.
            val align = if (cls.vftables.isEmpty()) 1L else program.defaultPointerSize.toLong()
            end.alignedTo(align)
        }
        val called = AllocationSizeFinder(program, abi, this, inspector).read(ctors, monitor, found.inlined)
        val allocated = called.collateWith(found.inlinedSizes).mapValues { it.value.max() }
        val sizes = sizeClasses(read.classes, allocated, reached, found.memberObjects)
        monitor.message = "Filling class structs"
        val filled = ClassStructFiller(program, abi, this, vfptrModel).fillAll(read.recorded, stores)
        program.typeAllocations(found, this, monitor)
        val placed = owners.entries.mapNotNull { (f, owner) -> owner?.let { f to it } } +
            structors.map { (f, structor) -> f to structor.first }
        monitor.message = "Recording classes"
        for ((func, cls) in placed) {
            // A record would make a function a user put in another class this pass's to move on the next run.
            if (func in placedByHand && func.parentNamespace.id != cls.ns?.toClass()?.id) continue
            func.recordPlaced(structors[func]?.second, virtual = func in owners)
        }
        monitor.message = "Naming and typing slots after their functions"
        program.syncLaidSlots(placed.map { it.first })
        writeRecords(read.recorded)
        program.typeAndCommentSlots(this, monitor)
        Result(read.recorded.size, owners.size - shared, moved, shared, named, sizes.size, filled)
            .also { it.found = found }
    }

    /**
     * Parses the classes and finds their structors, and hands them to [use]. [news] are taken for `operator new` as
     * well as the ones named so. A parser that takes bases off the constructors ([DissectingParser.infersBases])
     * did so before the `operator new` they are inlined after was found, so it parses once more knowing it.
     * The structors are found before [run] stubs the structs: stubbing changes the program, and the parser's
     * reads of the storers, which finding them reuses, would then be out of date.
     */
    private fun <R> dissect(
        monitor: TaskMonitor,
        news: Set<Function> = emptySet(),
        use: (ClassPassInput, ThisFunctionDissector, FoundStructors) -> R,
    ): R {
        val names = abi.operatorNewNames.takeIf { inlinedConstructors }.orEmpty()
        val cache = DissectionCache(fillArrays, names, discoverOperators, news)
        // The parser dissecting the storers as it parses reads them so, and this reads them off it.
        dissecting?.cache = cache
        val read = parser.parse(monitor)
        val inspector = ThisFunctionDissector(program, read.classes, this, cache)
        val found = inspector.find(read.holders, abi, monitor, read.vttStructors)
        val reparse = news.isEmpty() && found.news.isNotEmpty() && dissecting?.infersBases == true
        return if (reparse) dissect(monitor, found.news, use) else use(read, inspector, found)
    }

    /**
     * Moves the virtual function [func] into [cls]'s namespace, renamed to [name] if one is given. Once it is in
     * the class, its calling convention is fixed to take `this` ([fixMethodConvention]); [run] records it virtual
     * ([recordPlaced]). Returns whether it was moved.
     */
    private fun attach(func: Function, cls: ClassDecl, name: String?): Boolean {
        val entry = func.entryPoint
        val ns = cls.ns?.toClass() ?: return false
        val moved = runCatching { claim(func, ns, name).first }.onFailure {
            warn("class-vfunction-unmoved", "${func.name} -> ${ns.qualifiedName}: $it", entry)
        }.getOrDefault(false)
        if (func.parentNamespace.id == ns.id) {
            runCatching { func.fixMethodConvention(takesThis = true) }.onFailure {
                warn("class-vfunction-convention", "${func.name} -> ${ns.qualifiedName}: $it", entry)
            }
        }
        return moved
    }

    /**
     * `vfunN_<address>`: [func]'s slot, from 0, in [owner]'s vftables, or where it has none, in those of the
     * classes holding it ([holders]), then [func]'s address. Where that class has several tables,
     * `vfunN_<address>_for_Base` after the base the table serves, as `RecoverClassesFromRTTIScript` names one.
     */
    private fun slotName(func: Function, owner: ClassDecl, holders: Set<ClassDecl>): String? {
        for (cls in listOf(owner) + holders) {
            for (record in cls.vftables) {
                val slot = record.slots(program).indexOfFirst { at ->
                    program.functionManager.getFunctionAt(at)?.orThunked == func
                }
                if (slot < 0) continue
                val base = if (cls.vftables.size > 1) cls.servedBase(record, program) else null
                return ClassNaming.slotName(slot, func.entryPoint) + base?.let { "_for_${it.name}" }.orEmpty()
            }
        }
        return null
    }

    /**
     * Moves [func] into [ns] where it's global or [guessed], and names it [name] where it's [guessed], as an
     * analysis: what this pass concludes is inferred, though the later analysis's. A function a user put in another
     * class ([placedByHand]) stays as it is. The labels an analysis left at its entry in [ns] under either name go
     * first, as `RecoverClassesFromRTTIScript` labels a function in each class it holds it in, or they collide.
     * Whether it moved, and whether it was renamed.
     */
    private fun claim(func: Function, ns: GhidraClass, name: String?): Pair<Boolean, Boolean> {
        if (func in placedByHand && func.parentNamespace.id != ns.id) return false to false
        val guessed = func.guessed()
        val moves = (func.parentNamespace.isGlobal || guessed) && func.parentNamespace.id != ns.id
        val renames = guessed && name != null && func.name != name
        if (moves || renames) {
            program.symbolTable.getSymbols(func.entryPoint)
                .filter { it != func.symbol && it.parentNamespace.id == ns.id && it.source == SourceType.ANALYSIS }
                .filter { it.name == func.name || it.name == name }
                .forEach { it.delete() }
        }
        if (moves) func.parentNamespace = ns
        if (renames) func.setName(name, SourceType.ANALYSIS)
        return moves to renames
    }

    /**
     * Whether [this]'s name and class are a guess this pass may replace with its own, being the later analysis:
     * it has no name, or one an analysis gave it in a class, as `RecoverClassesFromRTTIScript` names what it
     * places. A name a user or the debug info gave stays, and one an analysis gave a global function, such as
     * Function ID's. That one stays once a class pass moved the function into its class too, so a rerun
     * names it as the first run did, unless it is a slot name, which the pass gives again.
     */
    private fun Function.guessed() = when (symbol.source) {
        SourceType.DEFAULT -> true
        SourceType.ANALYSIS if parentNamespace is GhidraClass -> !isPlacedByClassPass() || ClassNaming.isSlotName(name)
        else -> false
    }

    /** An empty struct for each class with none, before any function moves in ([stubClassStruct]). */
    private fun stubStructs(classes: Collection<ClassDecl>) {
        for (ns in classes.mapNotNull { it.ns?.toClass() }) {
            runCatching { program.stubClassStruct(ns) }.onFailure {
                warn("class-struct-unstubbed", "${ns.qualifiedName}: $it")
            }
        }
    }

    /**
     * Each class's size range, off what it is [allocated] with, its bases' and vptrs' offsets, how far its
     * constructors store ([reached]) and how far the [members] they build reach. Each class gets a struct of its
     * exact size, or else its least, where `RecoverClassesFromRTTIScript` files one: a stub of undefined bytes
     * when it has none, and its own grown when shorter.
     */
    private fun sizeClasses(
        classes: Collection<ClassDecl>,
        allocated: Map<ClassDecl, Long>,
        reached: Map<ClassDecl, Long>,
        members: Map<ClassDecl, List<Pair<ClassDecl, Long>>>,
    ): Map<ClassDecl, LongRange> {
        val all = classes.toList()
        val ptr = program.defaultPointerSize.toLong()
        val bounds = sizeBounds(all, vptrOffsets(all, program), allocated, ptr, reached, members)
        val sized = bounds.filterValues { it.first > 0 }
        for ((cls, size) in sized) {
            val ns = cls.ns?.toClass() ?: continue
            val length = size.first.toInt()
            runCatching { program.sizeClassStruct(ns, length) }.onFailure {
                warn("class-struct-unsized", "${ns.qualifiedName} -> $length: $it")
            }
        }
        return sized
    }

    /**
     * What each class's own methods load and store through `this`: the virtual functions it introduces ([owners]) and
     * its destructors. A virtual function in a table that is not at the start of its class takes `this` at that
     * table's vptr, which its offsets go by, so only those of tables at the start count.
     */
    private fun methodsReach(
        classes: Collection<ClassDecl>,
        owners: Map<Function, ClassDecl?>,
        structors: Map<Function, Pair<ClassDecl, StructorRole>>,
        inspector: ThisFunctionDissector,
        monitor: TaskMonitor,
    ): Map<ClassDecl, Stores> {
        val functions = program.functionManager
        val adjusted = classes.flatMap { it.vftables }.filter { (it.vfptrOffset(program) ?: 0L) != 0L }
            .flatMapTo(mutableSetOf()) { t -> t.slots(program).mapNotNull { functions.getFunctionAt(it)?.orThunked } }
        val virtuals = owners.filterKeys { it !in adjusted && it !in structors }
            .mapNotNull { (f, c) -> c?.let { f to it } }
        val dtors = structors.filterValues { it.second == StructorRole.DESTRUCTOR }.map { (f, s) -> f to s.first }
        val methods = (virtuals + dtors).toMap()
        val fields = inspector.thisFields(methods.keys, monitor)
        return methods.entries.groupBy({ it.value }, { fields[it.key].orEmpty() }).mapValues { it.value.mergedStores() }
    }

    /** Names a structor the ABI's way, or `Foo` and `~Foo` where the ABI can't tell the variant. */
    private fun nameStructor(func: Function, cls: GhidraClass, role: StructorRole): Boolean {
        val name = abi.structorFor(role, func)?.displayName(cls.name)
            ?: if (role == StructorRole.CONSTRUCTOR) cls.name else "~${cls.name}"
        return runCatching {
            val (moves, renames) = claim(func, cls, name)
            val retyped = func.parentNamespace.id == cls.id &&
                (func.fixMethodConvention(takesThis = true) or (abi.returnsThis(role, program) && func.returnThis()))
            moves || renames || retyped
        }.onFailure {
            warn("class-structor-unnamed", "${func.name} -> ${cls.qualifiedName}::$name: $it", func.entryPoint)
        }.getOrDefault(false)
    }

    /**
     * Labels a lone function of [funcs] [name]. Several are bookmarked instead, as at most one of them is it: gcc's
     * `__cxa_allocate_exception` passes for `operator new` too.
     */
    private fun nameOperator(funcs: Set<Function>, name: String) {
        if (funcs.size == 1) {
            label(funcs.single(), name)
            return
        }
        for (func in funcs) {
            val why = "one of ${funcs.size} functions used as $name"
            program.bookmarkManager.setBookmark(func.entryPoint, BookmarkType.ANALYSIS, OPERATOR_BOOKMARK, why)
        }
    }

    /**
     * Names [func], an `operator new` or `operator delete` found by how it is called, [name]. A name Ghidra gave by
     * default is replaced. Any other name stays primary, with [name] added as a label.
     */
    private fun label(func: Function, name: String) = runCatching {
        if (func.symbol.source == SourceType.DEFAULT) {
            func.setName(name, SourceType.ANALYSIS)
        } else {
            program.symbolTable.createLabel(func.entryPoint, name, SourceType.ANALYSIS)
        }
    }.onFailure { warn("class-operator-unnamed", "${func.name} -> $name: $it", func.entryPoint) }

    /** Writes each class's record over an earlier run's, so a rerun finds `RecoverClassesFromRTTIScript`'s struct. */
    private fun writeRecords(classes: Collection<ClassDecl>) {
        val entries = classes.mapNotNull { cls ->
            ClassHierarchyRecords.entryOf(cls, cls.ns?.toClass()?.let(::classStructId))
        }
        program.writeClassRecord(program.readClassRecord().orEmpty() + entries)
    }

    /**
     * Gives a class to each member object the structors [run] found build, and lays it in its holder
     * ([MemberObjectPass]), where [memberObjects] says to; returns how many classes it gave.
     */
    fun layMembers(result: Result, monitor: TaskMonitor = DUMMY): Int = result.found?.takeIf { memberObjects }
        ?.let { MemberObjectPass(program, this, fillArrays, abi = abi, locals = localObjects).run(it, monitor) } ?: 0

    private fun classStructId(ns: GhidraClass): Long? {
        val struct = program.classStruct(ns) ?: return null
        return program.dataTypeManager.getID(struct).takeIf { it >= 0 }
    }

    companion object {
        /** The bookmark category of the functions found to be `operator new` or `delete`, several of a kind. */
        const val OPERATOR_BOOKMARK = "Operator by use"
        val FILL_ARRAYS = BoolOption(
            "Arrays from fill loops",
            "Type a field a constructor fills in a loop counted down from a constant, as x86's rep stos does, " +
                "or with memset of a constant size, as an array",
            true,
        )
        val INLINED_CONSTRUCTORS = BoolOption(
            "Constructors inlined after new",
            "Read the vtables, fields and member constructors that code stores into or calls on what " +
                "operator new(size) returns as a constructor inlined there: the last vtable stored is the class " +
                "built, of that size, each one before it a base of the next",
            true,
        )
        val METHOD_SIZES = BoolOption(
            "Class sizes from methods",
            "Make a class at least as large as the fields its own virtual functions and destructors load and " +
                "store through this reach, as well as its constructors'",
            true,
        )
        val DISCOVER_OPERATORS = BoolOption(
            "Operators new and delete by use",
            "Where no function is named operator new, take the one that constructors of several classes run on " +
                "the result of, called with a constant size. Where none is named operator delete, take the one " +
                "that deleting destructors of several classes call last. Name each one so",
            true,
        )
        val MEMBER_OBJECTS = BoolOption(
            "Classes of member objects",
            "Give a class to each member a constructor builds at an offset into this with a function that " +
                "stores no vtable, and lay it in the class holding it",
            true,
        )
        val LOCAL_OBJECTS = BoolOption(
            "Classes of stack objects",
            "Give a class to each object a function builds on its stack with a constructor that stores no " +
                "vtable, where the exception handling code destroys it",
            true,
        )
    }
}

/**
 * Types the variable each [InlinedConstruction] builds its object in as a pointer to the class it builds: what
 * `operator new` returns, in the function that inlines the constructor, as `RecoverClassesFromRTTIScript` types
 * `this`. A variable whose type a user or the debug info locked stays as it is.
 */
fun Program.typeAllocations(found: FoundStructors, sink: DiagnosticSink, monitor: TaskMonitor = DUMMY): Int {
    var typed = 0
    val inlined = found.inlinedByFunction
    decompileEach(inlined.keys, monitor, "Typing the objects constructors inlined after new build") { func, high ->
        val calls = high.pcodeOps.asSequence().filter { it.opcode == PcodeOp.CALL }.associateBy { it.seqnum.target }
        for (construction in inlined.getValue(func)) {
            val struct = construction.built.ns?.toClass()?.let(::classStruct) ?: continue
            val symbol = calls[construction.at]?.output?.namedVariable()?.symbol ?: continue
            if (symbol.isTypeLocked) continue
            val type = PointerDataType(struct, dataTypeManager)
            if (symbol.dataType.isEquivalent(type)) continue
            runCatching {
                HighFunctionDBUtil.updateDBVariable(symbol, null, type, SourceType.ANALYSIS)
                typed++
            }.onFailure {
                sink.warn("allocation-untyped", "${func.name} -> ${struct.name} *: $it", construction.at)
            }
        }
    }
    return typed
}

/** How many casts or copies [namedVariable] follows. */
private const val MAX_COPIES = 4

/** The variable [this] lands in: its own, or where the decompiler casts or copies it into a named one. */
private fun Varnode.namedVariable(depth: Int = 0): HighVariable? {
    high?.takeIf { it.symbol != null }?.let { return it }
    if (depth >= MAX_COPIES) return null
    return descendants.asSequence()
        .filter { it.opcode == PcodeOp.CAST || it.opcode == PcodeOp.COPY }
        .firstNotNullOfOrNull { it.output?.namedVariable(depth + 1) }
}
