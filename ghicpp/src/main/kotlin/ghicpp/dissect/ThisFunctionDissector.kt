package ghicpp.dissect

import ghicpp.*
import ghicpp.StructorRole.*
import ghidra.app.decompiler.util.FillOutStructureHelper
import ghidra.program.model.address.Address
import ghidra.program.model.data.*
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Program
import ghidra.program.model.pcode.*
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink

/**
 * Decompiles functions for what they do with `this` ([Dissections]): the vptrs they store, the fields they store and
 * so the layout of the struct, and what they call on `this` + k. Off that, it tells [classes]' constructors and
 * destructors apart ([find]). With [fillArrays], a field one fills in a counted loop or with `memset` is read as
 * an array ([fills]).
 */
class ThisFunctionDissector(
    private val program: Program,
    classes: Collection<ClassDecl>,
    sink: DiagnosticSink,
    /** How it reads functions, and what the dissectors sharing it read already, which it doesn't decompile again. */
    private val cache: DissectionCache = DissectionCache(),
) : DiagnosticSink by sink {
    private val fillArrays get() = cache.fillArrays
    private val operatorNewNames get() = cache.operatorNewNames
    private val foundNews get() = cache.foundNews

    private val thisStorage = program.thisStorage()

    private val tables = classes.vptrTables(program)

    /**
     * Each structor's class and role, given [slots]: each vtable slot's function, and the classes holding it.
     * A base with no vtable to store is built by the one function each of its deriving class's constructors
     * calls on its subobject ([baseConstructors]).
     */
    fun find(
        slots: Map<Function, Set<ClassDecl>>,
        convention: StructorConvention,
        monitor: TaskMonitor,
        vttStructors: Map<Function, ClassDecl> = emptyMap(),
    ): FoundStructors {
        val uses = readStorers(monitor, slots.keys)
        val roles = uses.roles(slots, convention, cache.discoverOperators).toMutableMap()
        val subobjectCalls = uses.subobjectCalls.toMutableMap()
        val thisStores = uses.thisStores.toMutableMap()
        fun Collection<Function>.gather(message: String) = decompile(this, emptyMap(), monitor, message).also {
            subobjectCalls += it.subobjectCalls
            thisStores += it.thisStores
        }

        // A base-object structor called with a VTT pointer has its caller's role, constructor or destructor.
        val vtt = buildSet {
            for ((f, role) in roles.toList()) {
                for (call in uses.vttCalls[f] ?: continue) {
                    val cls = vttStructors[call.callee] ?: continue
                    val own = if (role.second == DELETING_DESTRUCTOR) DESTRUCTOR else role.second
                    if (roles.putIfAbsent(call.callee, cls to own) == null) add(call.callee)
                }
            }
        }
        vtt.gather("Decompiling base-object constructors and destructors")

        val folded = mutableMapOf<Function, MutableSet<ClassDecl>>()
        var built = roles.filterValues { (_, role) -> role == CONSTRUCTOR }
        while (built.isNotEmpty() && !monitor.isCancelled) {
            val found = mutableMapOf<Function, ClassDecl>()
            for ((cls, ctor) in baseConstructors(built, subobjectCalls)) {
                val taken = roles[ctor]?.first ?: found[ctor]
                when {
                    taken == null -> found[ctor] = cls
                    taken != cls -> folded.getOrPut(ctor) { mutableSetOf() } += cls
                }
            }
            roles += found.mapValues { (_, cls) -> cls to CONSTRUCTOR }
            found.keys.gather("Decompiling base constructors")
            built = found.mapValues { (_, cls) -> cls to CONSTRUCTOR }
        }

        val helpers = setupHelpers(roles, subobjectCalls, slots.keys)
        val unread = helpers.values.flatten().filterTo(mutableSetOf()) { it !in thisStores }
        unread.gather("Decompiling what constructors call on this")

        val inlined = if (!findNews(roles, monitor)) uses.inlined else inlinedAfter(uses.inlined, monitor)
        val destroyed = roles.entries.filter { it.value.second == DESTRUCTOR || it.value.second == DELETING_DESTRUCTOR }
            .groupBy({ it.value.first }, { subobjectCalls[it.key].orEmpty().keys - 0L })
            .mapValues { (_, offsets) -> offsets.flatten().toSet() }
        val owned = inlined.map { it.ownedBy(destroyed) }

        val deleters = uses.unnamedDeleters(slots, convention, cache.discoverOperators)
        return FoundStructors(roles, folded, thisStores, subobjectCalls, owned, helpers, deleters, foundNews.toSet())
    }

    /**
     * The functions that allocate the objects the constructors in [roles] build, where no function is named
     * `operator new`. Such a function is called with a constant size and nothing else, and the constructors of two
     * or more classes run on what it returns. A factory that returns a built object fails that test, because nothing
     * constructs what it returns. So does a placement `operator new`, which also takes the pointer it returns.
     */
    private fun findNews(roles: Map<Function, Pair<ClassDecl, StructorRole>>, monitor: TaskMonitor): Boolean {
        if (!cache.discoverOperators || operatorNewNames.isEmpty() ||
            program.functionManager.getFunctions(true).any { it.isOperatorNew() }
        ) {
            return false
        }
        val ctors = roles.filterValues { it.second == CONSTRUCTOR }.mapValues { it.value.first }
        val callers = ctors.keys.flatMapTo(mutableSetOf()) { it.getCallingFunctions(monitor) }
        val calls = readCalls(callers, monitor, "Decompiling constructors' callers for operator new").objectCalls
        val news = calls.values.flatten().mapNotNull { call ->
            val obj = call.obj as? CalledObject.Returned ?: return@mapNotNull null
            val new = obj.madeBy?.orThunked?.takeIf { it !in roles && (obj.arg ?: 0L) > 0L && obj.args == 1 }
            val cls = ctors[call.callee]?.takeIf { call.offset == 0L && call.at > obj.madeAt && !call.slot }
            cls?.let { new?.to(it) }
        }.groupBy({ it.first }, { it.second }).filterValues { it.toSet().size > 1 }.keys
        for (new in news) {
            debug(
                "structor-operator-new",
                "${new.name} allocates what constructors build",
                new.entryPoint,
            )
        }
        foundNews += news
        return news.isNotEmpty()
    }

    /** [inlined], with the vptr storers that call [foundNews] read again for the constructors they inline after it. */
    private fun inlinedAfter(inlined: List<InlinedConstruction>, monitor: TaskMonitor): List<InlinedConstruction> {
        val writes = program.vptrWriters(tables)
        val callers = writes.keys.filter { f ->
            f.getCalledFunctions(monitor).any { it.orThunked in foundNews }
        }.toSet()
        cache.reads.keys.removeAll { it.func in callers }
        val again = decompile(callers, writes, monitor, "Decompiling constructors inlined after operator new")
        return inlined.filter { it.function !in callers } + again.inlined
    }

    /**
     * The functions each constructor calls on `this` + 0 that set up its class's fields: any taking `this` there but
     * a structor ([roles]) or a virtual function ([virtuals]), which a deriving class's constructor calls on its
     * base's behalf. Such a method, which its destructor may call too, stores fields of the class.
     */
    private fun setupHelpers(
        roles: Map<Function, Pair<ClassDecl, StructorRole>>,
        subobjectCalls: Map<Function, Map<Long, Set<Function>>>,
        virtuals: Set<Function>,
    ): Map<Function, List<Function>> = roles.filterValues { it.second == CONSTRUCTOR }.keys.associateWith { ctor ->
        subobjectCalls[ctor].orEmpty()[0L].orEmpty().filter { f ->
            f !in roles && f !in virtuals && f != ctor && f.takesThisAt(thisStorage)
        }
    }.filterValues { it.isNotEmpty() }

    /** What [funcs] store and call through `this`, decompiled, whatever vptrs they store. */
    fun readCalls(
        funcs: Collection<Function>,
        monitor: TaskMonitor,
        message: String = "Decompiling constructors and destructors",
    ): Dissections = decompile(funcs, emptyMap(), monitor, message)

    /** The fields each of [funcs] loads or stores through `this`, decompiled, by offset into it, typed off how. */
    fun thisFields(funcs: Collection<Function>, monitor: TaskMonitor) =
        decompile(funcs, emptyMap(), monitor, "Decompiling methods for their fields", storedOnly = false).thisStores

    /**
     * The constructor of each base of [ctors]' classes that has no vtable, so stores none: the one function
     * a constructor calls on that base's subobject, which [subobjectCalls] holds by offset into `this`.
     */
    private fun baseConstructors(
        ctors: Map<Function, Pair<ClassDecl, StructorRole>>,
        subobjectCalls: Map<Function, Map<Long, Set<Function>>>,
    ): Map<ClassDecl, Function> = buildMap {
        for ((ctor, built) in ctors) {
            val calls = subobjectCalls[ctor].orEmpty()
            for (base in built.first.bases) {
                if (base.isVirtual || base.cls.vftables.isNotEmpty()) continue
                val callee = base.offset?.let(calls::get)?.singleOrNull() ?: continue
                putIfAbsent(base.cls, callee)
            }
        }
    }

    /**
     * Decompiles the functions that store the classes' vptrs, and [others]. For each one, reads what it stores
     * and calls through `this`, and the objects it builds.
     *
     * A vptr store counts only when it goes through `this` at the table's own offset, so locals built inline and
     * member objects are left out. A call counts only when `this` is its first argument, so a local built and
     * destroyed is left out. A store into what `operator new` just returned is a constructor inlined after the
     * call ([inlined]).
     */
    fun readStorers(monitor: TaskMonitor, others: Collection<Function> = emptyList()): Dissections {
        monitor.message = "Finding vptr stores"
        val writes = program.vptrWriters(tables)
        if (writes.isEmpty()) return Dissections()
        return decompile(writes.keys + others, writes, monitor)
    }

    /**
     * What [funcs] store and call through `this`, decompiled, and which of [writes]' vptrs each stores; what
     * [cache] already holds a read of, made the same way, is not decompiled again, unless the program has
     * changed since that read.
     */
    private fun decompile(
        funcs: Collection<Function>,
        writes: Map<Function, Map<Address, List<Pair<ClassDecl, Long>>>>,
        monitor: TaskMonitor,
        message: String = "Decompiling constructors and destructors",
        storedOnly: Boolean = true,
    ): Dissections {
        if (thisStorage == null || funcs.isEmpty()) return Dissections()
        fun key(func: Function) = DissectionCache.Key(func, writes[func], storedOnly)
        val fill = FillOutStructureHelper(program, monitor)
        // Any change to the program since a read may change what the decompiler makes of the function now.
        val version = program.modificationNumber
        val (fresh, stale) = funcs.filter { cache.reads[key(it)]?.version != version }
            .partition { key(it) !in cache.reads }
        if (stale.isNotEmpty()) {
            debug("dissection-stale", "${stale.size} read before the program changed", count = stale.size.toLong())
        }
        program.decompileEach(fresh + stale, monitor, message, {
            debug("structor-undecompiled", it.name, it.entryPoint)
        }) { func, high ->
            // Where this one's `this` comes in, past a hidden return pointer where it takes one.
            val thisAt = func.thisAt(thisStorage)
            val intoThis: (PointerInto) -> Boolean = { it.isThis(thisAt) }
            val objectCalls = high.objectCalls(thisAt)
            val inlined = writes[func]?.let { fill.inlined(high, it, objectCalls) }.orEmpty()
            val calls = objectCalls.filter { it.obj == CalledObject.This && !it.slot }
            val filled = fill.fillThis(high, thisAt)
            val self = high.thisVariable(thisAt)
            val virtual = self?.takeIf { writes[func] != null }?.let { high.storesThroughVbtables(it) }.orEmpty()
            val stores = writes[func]?.let { filled.vptrStores(it, virtual) }
            val fills = if (fillArrays) high.fills(intoThis).associate { it.second } else emptyMap()
            cache.reads[key(func)] = DissectionCache.Dissection(
                stores,
                calls.groupBy({ it.offset }, { it.callee }).mapValues { (_, fs) -> fs.toSet() },
                filled.thisStores(storedOnly).withFills(fills),
                inlined,
                objectCalls,
                writes[func]?.let { high.objectsBuilt(tables) }.orEmpty(),
                self?.let { high.constantStores(castless = true)[it] }.orEmpty().filterValues(program::mayBeVbtable),
                version,
                high.returnedStores(thisAt),
                high.virtualCalls(thisAt),
                high.vptrsStored(thisAt),
                high.returnedObject(thisAt),
            )
        }
        return Dissections(funcs.mapNotNull { f -> cache.reads[key(f)]?.let { f to it } }.toMap())
    }

    /**
     * The constructors [high] inlines after a call of `operator new` with a constant size: what the call returns
     * followed as `this` is, through copies, casts and offsets, and which of [at]'s vptrs go at its start. Each
     * class's part runs from its first store to the next class's, the first's from the call, and the last's to
     * the end of the function, with the [objectCalls] made on that object. None where the allocation takes no
     * vptr of these classes.
     */
    private fun FillOutStructureHelper.inlined(
        high: HighFunction,
        at: Map<Address, List<Pair<ClassDecl, Long>>>,
        objectCalls: List<ObjectCall>,
    ): List<InlinedConstruction> = high.pcodeOps.asSequence().filter { it.isOperatorNew() }.mapNotNull { newCall ->
        val size = newCall[1]?.asConstant()?.takeIf { it > 0 } ?: return@mapNotNull null
        val allocated = newCall.output?.high ?: return@mapNotNull null
        processStructure(allocated, high.function, true, false, null)
        val stores = storesThrough(newCall, allocated)
        val firsts = linkedMapOf<ClassDecl, Address>()
        for (store in stores.sortedBy { it.pcodeOp.seqnum.target }) {
            val where = store.pcodeOp.seqnum.target
            for ((cls, offset) in at[where].orEmpty()) {
                if (offset == store.offset && offset == 0L) firsts.putIfAbsent(cls, where)
            }
        }
        if (firsts.isEmpty()) return@mapNotNull null
        val starts = firsts.values.drop(1)
        fun part(where: Address) = starts.count { it <= where }
        val into: (PointerInto) -> Boolean = { it.root == allocated }
        val made = newCall.seqnum.target
        val calls = objectCalls.filter {
            (it.obj as? CalledObject.Returned)?.madeAt == made && it.at > made && !it.slot
        }
        val types = componentMap.iterator().asSequence().associate { (offset, dt) -> offset.toInt() to dt }
        val fields = stores.mapNotNull { store ->
            val dt = types[store.offset.toInt()]?.takeIf { it.length > 0 } ?: return@mapNotNull null
            store.pcodeOp.seqnum.target to (store.offset.toInt() to dt)
        }
        val fills = if (fillArrays) high.fills(into) else emptyList()
        val parts = firsts.keys.mapIndexed { i, cls ->
            fun <T> List<Pair<Address, T>>.own() = filter { part(it.first) == i }.map { it.second }
            InlinedPart(
                cls,
                calls.filter { part(it.at) == i }
                    .groupBy({ it.offset }, { it.callee }).mapValues { (_, fs) -> fs.toCollection(linkedSetOf()) },
                fields.own().toMap().withFills(fills.own().toMap()),
            )
        }
        InlinedConstruction(high.function, made, size, parts).also {
            debug("structor-inlined", "${it.built.name} after operator new($size)", it.at)
        }
    }.toList()

    /**
     * The stores [processStructure] found through [allocated], which [newCall] returns. The decompiler may merge what
     * two `operator new`s return into one variable, as a factory building one class or another does. Each allocation
     * then keeps only the stores through the pointer it returned.
     */
    private fun FillOutStructureHelper.storesThrough(newCall: PcodeOp, allocated: HighVariable) =
        if (allocated.instances.mapNotNull { it.def }.any { it != newCall && it.isOperatorNew() }) {
            storePcodeOps.filter { it.pcodeOp[1]?.returnedBy()?.def == newCall }
        } else {
            storePcodeOps
        }

    private fun PcodeOp.isOperatorNew() = directCallee(program)?.isOperatorNew() == true

    fun Function.isOperatorNew(abi: CxxAbi? = null) = name in (abi?.operatorNewNames ?: operatorNewNames) ||
        orThunked in foundNews

    /**
     * The objects the callers of `operator new` build: for each call of it with a constant size, the first function
     * called after it with what it returns first, through copies, casts and offsets, at its start. That is the
     * constructor of a class with no vptr to store; or, where its constructor is inlined, a method, or another
     * function entirely, which the caller tells apart.
     */
    fun allocations(monitor: TaskMonitor): List<Allocation> {
        if (operatorNewNames.isEmpty()) return emptyList()
        val news = program.functionManager.getFunctions(true).filter { it.isOperatorNew() }
        val callers = news.flatMapTo(sortedSetOf(compareBy { it.entryPoint })) { it.getCallingFunctions(monitor) }
        val read = readCalls(callers, monitor, "Decompiling operator new's callers for what they build")
        return read.objectCalls.flatMap { (func, calls) ->
            calls.mapNotNull { call ->
                val obj = call.obj as? CalledObject.Returned ?: return@mapNotNull null
                val sized = obj.madeBy?.isOperatorNew() == true && (obj.arg ?: 0L) > 0L
                (obj to call).takeIf { sized && call.offset == 0L && call.at > obj.madeAt }
            }.groupBy({ it.first }, { it.second })
                .map { (obj, on) -> Allocation(func, obj.madeAt, obj.arg!!, on.minBy { it.at }.callee) }
                .sortedBy { it.at }
        }
    }

    /**
     * Follows `this` through [high] as Ghidra's Auto Fill in Structure does, through copies, casts and offsets,
     * for [thisStores] and [vptrStores] to read; null where `this` goes unread.
     */
    private fun FillOutStructureHelper.fillThis(high: HighFunction, thisAt: Address?): FillOutStructureHelper? {
        val thisVar = high.thisVariable(thisAt) ?: return null
        processStructure(thisVar, high.function, true, false, null)
        return this
    }

    /**
     * The fields the function filled stores through `this`, by offset into it, typed off what it stores. With
     * [storedOnly] false, what it loads counts too, and so does a pointer into `this` that it passes to a call,
     * typed by what that pointer points to. A pointer to characters or to bytes of no type is how C passes a buffer
     * of any length, so such a pointer types no field ([isBufferElement]).
     */
    private fun FillOutStructureHelper?.thisStores(storedOnly: Boolean): Stores {
        if (this == null) return emptyMap()
        val stored = storePcodeOps.mapTo(mutableSetOf()) { it.offset }
        val loaded = loadPcodeOps.mapTo(mutableSetOf()) { it.offset }
        fun counts(at: Long, dt: DataType) = at in stored || (!storedOnly && (at in loaded || !dt.isBufferElement))
        return componentMap.iterator().asSequence()
            .filter { (at, dt) -> dt.length > 0 && counts(at, dt) }
            .associate { (at, dt) -> at.toInt() to dt }
    }

    /** Whether a pointer to this is a buffer's: a pointer to characters, or to bytes of no type. */
    private val DataType.isBufferElement
        get() = this is DataTypeWithCharset || (length == 1 && (Undefined.isUndefined(this) || this is ByteDataType))

    /**
     * The arrays [this] fills through `this`, by offset into it: a pointer from `this` + k stepping by one element
     * each turn of a loop that a counter counts down from a constant, as x86's `rep stos` does, or a call of
     * `memset` with a constant size. Each turn of the loop stores an element, or passes the element to a call as
     * its first argument. A loop of constructor calls builds an array that way.
     */
    private fun HighFunction.fills(into: (PointerInto) -> Boolean): List<Pair<Address, Pair<Int, DataType>>> =
        pcodeOps.asSequence().mapNotNull { op -> op.fill(into)?.let { op.seqnum.target to it } }.toList()

    private fun PcodeOp.fill(into: (PointerInto) -> Boolean): Pair<Int, DataType>? = asStore()?.let { (dst, src) ->
        dst.loopArray(into) { step -> Undefined.getUndefinedDataType(src.size).takeIf { step == src.size } }
    } ?: memsetFill(into) ?: asCallArgs()?.firstOrNull()?.let { arg ->
        val pointee = (arg.high?.dataType as? Pointer)?.dataType
        arg.loopArray(into) { step ->
            pointee?.takeIf { it.length == step } ?: Undefined.getUndefinedDataType(step)
        }
    }

    /**
     * The array from `this` + k that the loop pointer [this] steps through, by offset into `this`. [elem] gives the
     * element for the step, or null where the step doesn't fit.
     */
    private fun Varnode.loopArray(into: (PointerInto) -> Boolean, elem: (Int) -> DataType?): Pair<Int, DataType>? {
        val phi = uncopied().def?.takeIf { it.opcode == PcodeOp.MULTIEQUAL } ?: return null
        val inputs = phi.inputs.map { it.uncopied() }
        val start = inputs.firstNotNullOfOrNull { it.offsetInto(into) } ?: return null
        val step = inputs.firstNotNullOfOrNull { it.stepFrom(phi.output) }?.takeIf { it in 1..MAX_FILL } ?: return null
        val type = elem(step.toInt()) ?: return null
        val count = phi.parent.countdown() ?: return null
        return start.toInt() to ArrayDataType(type, count, type.length, program.dataTypeManager)
    }

    /** `memset(this + k, c, n)`'s n bytes at k, where `memset` is named so and n is a constant. */
    private fun PcodeOp.memsetFill(into: (PointerInto) -> Boolean): Pair<Int, DataType>? {
        if (directCallee(program)?.name !in MEMSET_NAMES) return null
        val (dest, _, size) = asCallArgs()?.takeIf { it.size >= 3 } ?: return null
        val at = dest.uncopied().offsetInto(into) ?: return null
        val n = size.uncopied().asConstant()?.toInt()?.takeIf { it in 1..MAX_FILL } ?: return null
        return at.toInt() to ArrayDataType(Undefined1DataType.dataType, n, 1, program.dataTypeManager)
    }

    /** How many bytes [this] steps [from] by, as `from + n` or as `from[1]` of n-byte elements. */
    private fun Varnode.stepFrom(from: Varnode): Long? = def?.let { op ->
        op.asAdd()?.let { (base, n) -> n.signedConstant.takeIf { base == from } }
            ?: op.asPtrAdd()?.let { (base, index, size) ->
                size.asConstant().takeIf { base == from && index.asConstant() == 1L }
            }
    }

    /**
     * How many turns the loop heading at [this] takes. One counter there counts down by 1 from a constant. The loop
     * ends when the counter equals the constant of its exit test, or 0 when the test holds no constant. The test
     * may read the counter before or after the step.
     */
    private fun PcodeBlockBasic.countdown(): Int? = iterator.asSequence()
        .filter { it.opcode == PcodeOp.MULTIEQUAL }
        .mapNotNull { phi ->
            val inputs = phi.inputs.map { it.uncopied() }
            val next = inputs.firstOrNull { input ->
                input.def?.asAdd()?.let { (left, right) -> left == phi.output && right.signedConstant == -1L } == true
            } ?: return@mapNotNull null
            val start = inputs.mapNotNull { it.signedConstant }.singleOrNull() ?: return@mapNotNull null
            (start - (phi.output.exitValue ?: next.exitValue ?: 0L)).takeIf { it in 1..MAX_FILL }?.toInt()
        }
        .singleOrNull()

    /** The constant that a loop's exit test compares [this] with for equality. */
    private val Varnode.exitValue: Long? get() = descendants.asSequence()
        .filter { it.opcode == PcodeOp.INT_NOTEQUAL || it.opcode == PcodeOp.INT_EQUAL }
        .filter { cmp -> cmp.output?.descendants?.asSequence()?.any { it.opcode == PcodeOp.CBRANCH } == true }
        .firstNotNullOfOrNull { cmp -> cmp.inputs.firstNotNullOfOrNull { it.signedConstant } }

    /** [this] through the copies the decompiler leaves where it merges a loop's variables. */
    private fun Varnode.uncopied(): Varnode {
        var v = this
        repeat(MAX_COPIES) { v = v.def?.asCopy() ?: return v }
        return v
    }

    /** The variable `this` comes in as, at [thisAt]; null where nothing reads it. */
    private fun HighFunction.thisVariable(thisAt: Address?): HighVariable? = pcodeOps.asSequence()
        .flatMap { it.inputs.asSequence() }
        .firstOrNull { it.isInput && it.address == thisAt }?.high

    /**
     * The stores of the vptrs [at] holds that the function filled makes through `this`, in address order.
     * [virtual] maps the address of each store it makes through a vbtable to the store's offset. The structure
     * fill can't follow those stores, so they are passed in separately.
     */
    private fun FillOutStructureHelper?.vptrStores(
        at: Map<Address, List<Pair<ClassDecl, Long>>>,
        virtual: Map<Address, Long>,
    ): List<VptrStore> {
        val stores = this?.storePcodeOps.orEmpty().map { it.pcodeOp.seqnum.target to it.offset } + virtual.toList()
        return stores.sortedBy { it.first }.flatMap { (where, offset) ->
            at[where].orEmpty().map { (cls, home) -> VptrStore(where, offset, cls, home, where in virtual) }
        }
    }

    /** How far past what [into] says, `this` say, [this] points; null if it points into something else. */
    private fun Varnode.offsetInto(into: (PointerInto) -> Boolean) = pointerInto()?.takeIf(into)?.offset

    private companion object {
        val MEMSET_NAMES = setOf("memset", "_memset")

        /** The most elements a fill may count, past which its count is likely no constant at all. */
        const val MAX_FILL = 0x10000

        const val MAX_COPIES = 8
    }
}

/** A call of `operator new([size])` at [at] in [caller], and the first function [caller] calls on what it returns. */
class Allocation(val caller: Function, val at: Address, val size: Long, val firstCalled: Function)

/**
 * How [ThisFunctionDissector]s read functions: with [fillArrays], a field one fills in a counted loop or with
 * `memset` is an array; after a call of one of [operatorNewNames], `operator new(size)`, a constructor inlined
 * builds its object. And what the dissectors sharing it read of each function already, so that a parser that
 * dissects as it parses ([DissectingParser]) and the class pass after it decompile each function once. That holds
 * only while nothing changes the program: a function read before a change is decompiled again.
 */
class DissectionCache(
    val fillArrays: Boolean = true,
    /** None by default: only a dissector given vptrs to look for reads a constructor inlined after one. */
    val operatorNewNames: Set<String> = emptySet(),
    /** Whether an unnamed `operator new` and `operator delete` are found by how they are called. */
    val discoverOperators: Boolean = true,
    /** The functions already known to be `operator new` though none is named so, as an earlier read found them. */
    knownNews: Set<Function> = emptySet(),
) {
    /** A function, read for these vptrs, for what it stores only or loads too. */
    internal data class Key(
        val func: Function,
        val writes: Map<Address, List<Pair<ClassDecl, Long>>>?,
        val storedOnly: Boolean,
    )

    /** One function's share of [Dissections]. */
    internal class Dissection(
        val vptrStores: List<VptrStore>? = null,
        val subobjectCalls: Map<Long, Set<Function>> = emptyMap(),
        val thisStores: Stores = emptyMap(),
        val inlined: List<InlinedConstruction> = emptyList(),
        val objectCalls: List<ObjectCall> = emptyList(),
        val objectsBuilt: Map<ClassDecl, Map<Long, Address>> = emptyMap(),
        /** The constants it stores into `this` that may be vbtables ([mayBeVbtable]), by offset. */
        val vbtables: Map<Long, Address> = emptyMap(),
        /** The program's [Program.getModificationNumber] when the function was read. */
        val version: Long = 0,
        /** The objects that calls returned and it stores a pointer to into `this`, by field offset. */
        val returnedStores: Map<Long, List<CalledObject.Returned>> = emptyMap(),
        val virtualCalls: List<VirtualCall> = emptyList(),
        /** The vptr each stores last into an object a call returned ([vptrsStored]). */
        val vptrsStored: Map<CalledObject.Returned, Address> = emptyMap(),
        /** The object a call returned that it returns ([returnedObject]). */
        val returnedObject: CalledObject.Returned? = null,
    )

    internal val reads = mutableMapOf<Key, Dissection>()

    /** The functions found to be `operator new` by how they are called, where none is named so. */
    internal val foundNews = knownNews.toMutableSet()
}

internal fun DissectionCache.Dissection?.orEmpty() = this ?: DissectionCache.Dissection()

/**
 * A parser that dissects the vptr storers as it parses: in the [cache] the class pass gives it before it
 * parses, which reads them as the class pass does and so spares it decompiling them again.
 */
interface DissectingParser {
    var cache: DissectionCache

    /** Whether it takes bases off constructors as it parses, and so reads more once `operator new` is known. */
    val infersBases: Boolean get() = false
}
