package ghicpp.recover

import ghicpp.*
import ghicpp.ClassHierarchyRecords.Companion.readClassRecord
import ghicpp.MemberAttrs.Companion.isGuessedClass
import ghicpp.MemberAttrs.Companion.isPlacedByClassPass
import ghicpp.MemberAttrs.Companion.memberAttrs
import ghicpp.MemberAttrs.Companion.recordGuessed
import ghicpp.dissect.CalledObject
import ghicpp.dissect.CalledObject.FieldPointee
import ghicpp.dissect.CalledObject.Returned
import ghicpp.dissect.Dissections
import ghicpp.dissect.ObjectCall
import ghicpp.dissect.ThisFunctionDissector
import ghicpp.dissect.VirtualCall
import ghicpp.dissect.isOpen
import ghidra.program.model.address.Address
import ghidra.program.model.data.AbstractIntegerDataType
import ghidra.program.model.data.DataType
import ghidra.program.model.data.Pointer
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.data.Structure
import ghidra.program.model.data.VoidDataType
import ghidra.program.model.listing.BookmarkType
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.SourceType
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink

/**
 * A call passing an object as [callee]'s `this`: [caller]'s own, or one of class [built], which [caller] built
 * with a constructor or holds at an offset into its own `this`.
 */
data class ThisCall(val caller: Function, val callee: Function, val built: GhidraClass? = null)

/**
 * What a [MethodClassPass] run moved: [perRound], how many each round that moved any did, the first off the known
 * classes alone, each later one off guesses too. [fieldsTyped] is how many pointer fields it typed as pointers to a
 * class.
 */
data class MethodClassResult(
    val perRound: List<Int> = emptyList(),
    val fieldsTyped: Int = 0,
    val vfptrsLaid: Int = 0,
    val factoriesTyped: Int = 0,
) {
    /** How many it moved in all. */
    val moved get() = perRound.sum()

    /** How many rounds moved something; the one after them, which moved nothing, ended the run. */
    val rounds get() = perRound.size

    /** How many the rounds after the first moved: what trusting its own guesses added. */
    val offGuesses get() = perRound.drop(1).sum()

    /** "N method class(es) guessed", then, past one round, the rounds and what they added. */
    override fun toString() = "$moved method class(es) guessed" +
        (if (rounds > 1) " in $rounds round(s), $offGuesses of them off earlier guesses" else "") +
        (if (fieldsTyped > 0) ", $fieldsTyped field(s) typed as class pointers" else "") +
        (if (vfptrsLaid > 0) ", $vfptrsLaid generic vfptr(s) laid or grown" else "") +
        if (factoriesTyped > 0) ", $factoriesTyped factory return(s) typed" else ""
}

/** A function's class, as [MethodClassGuesser] guessed it, off [sites] calls. */
data class MethodClassGuess(val cls: GhidraClass, val sites: Int)

/**
 * What a method does with a pointer field of its class to an object of class [cls]: it calls a method of [cls] on
 * the object ([called]), or it stores there an object that a constructor of [cls] built.
 */
data class MemberUse(val cls: GhidraClass, val called: Boolean)

/**
 * Guesses the classes of the functions called on objects of the classes in [bases], each by its namespace id with
 * its primary base ([primaryBases]). A [GhidraClass] that `createClass` returns equals the one its symbol holds but
 * hashes apart, so classes are keyed and told apart by id. With [siblingsShareBase], a function called on sibling
 * classes belongs to their common base.
 */
class MethodClassGuesser(
    private val bases: Map<Long, GhidraClass?>,
    private val recorded: Set<Function> = emptySet(),
    private val siblingsShareBase: Boolean = false,
) {
    /** The class [f] is a method of, if one of [bases]. */
    private fun classOf(f: Function) = (f.parentNamespace as? GhidraClass)?.takeIf { it.id in bases }

    /** [classOf] [f], where that is known ([hasKnownClass]) or a class pass placed [f] there ([recorded]). */
    private fun knownClassOf(f: Function) = classOf(f)?.takeIf { f.hasKnownClass() || f in recorded }

    /** [cls], then its primary base, and so on up. */
    fun primaryChain(cls: GhidraClass): List<GhidraClass> =
        generateSequence(cls) { bases[it.id] }.take(MAX_DEPTH).toList()

    /** The most derived class that every one of [classes] is or derives from, through their primary bases. */
    fun commonBase(classes: Collection<GhidraClass>): GhidraClass? {
        val chains = classes.distinctBy { it.id }.map(::primaryChain)
        return chains.firstOrNull()?.firstOrNull { c -> chains.all { c in it } }
    }

    /**
     * The class of each function [calls] pass an object whose class is known: the caller's own `this`, when
     * the caller is known to be a method of one of [bases], or an object the caller built with a constructor.
     * A method of a class is also called on its derived classes' objects, so where those are of several classes it
     * belongs to the one all the others derive from, through their primary bases. Where none
     * of them is, it belongs to the most derived class they all derive from with [siblingsShareBase], and to none
     * without.
     */
    fun guess(calls: Collection<ThisCall>): Map<Function, MethodClassGuess> = calls.filter {
        classOf(it.callee) == null
    }.groupBy { it.callee }.mapNotNull { (f, sites) ->
        val classes = sites.mapNotNull { it.built ?: knownClassOf(it.caller) }
        val cls = commonBase(classes)?.takeIf { siblingsShareBase || it in classes }
        cls?.let { f to MethodClassGuess(it, classes.size) }
    }.toMap()

    /**
     * The class a pointer field points to, off its [uses]. A call of a method of a class needs a pointer to that
     * class or to one derived from it, so the field points to the class all the called methods' classes are bases
     * of. Without a call, the stores decide: an object built as a class may sit behind a pointer to any of its
     * bases, so the field points to the class all the built ones derive from. Null where no one class fits.
     */
    fun memberClass(uses: Collection<MemberUse>): GhidraClass? {
        val called = uses.filter { it.called }.map { it.cls }.distinctBy { it.id }
        if (called.isNotEmpty()) return called.singleOrNull { c -> called.all { it in primaryChain(c) } }
        val stored = uses.map { it.cls }.distinctBy { it.id }
        return stored.singleOrNull { c -> stored.all { c in primaryChain(it) } }
    }
}

private const val MAX_DEPTH = 64

/**
 * Each class [ClassHierarchyRecords][readClassRecord] holds, by namespace id, with its primary base: the non-virtual
 * base at offset 0, which a pointer to the class also points to.
 */
fun Program.primaryBases(): Map<Long, GhidraClass?> {
    val records = readClassRecord().orEmpty()
    val classes = records.keys.mapNotNull { id -> classWithId(id)?.let { id to it } }.toMap()
    return classes.mapValues { (id, _) ->
        val base = records.getValue(id).bases.firstOrNull { !it.isVirtual && (it.offset ?: 0L) == 0L }
        base?.namespaceId?.let(classes::get)
    }
}

/**
 * Whether [this]'s class is known, not guessed: its name came with the program or its debug info, or from a user,
 * and not from an analysis such as a class pass or `RecoverClassesFromRTTIScript`.
 */
fun Function.hasKnownClass() = symbol.source == SourceType.IMPORTED || symbol.source == SourceType.USER_DEFINED

/**
 * [MethodClassGuesser] over a program, for any ABI: every unnamed function in the global namespace whose
 * convention takes `this` (`__thiscall`, or `__fastcall`, whose first argument comes in the same register),
 * off its callers' decompiled calls, against the classes [ClassHierarchyRecords] holds, their methods, the
 * objects their constructors build, and the member objects and bases their structs lay at an offset. Only a
 * method whose class is known counts ([hasKnownClass]), or one a class pass placed ([isPlacedByClassPass]), so
 * neither another guess (unless [trustGuesses]) nor `RecoverClassesFromRTTIScript`'s placements are evidence.
 * Each guess moves the function into its class, its convention then a method's ([fixMethodConvention]: a
 * `__fastcall` that takes nothing in EDX becomes a `__thiscall`), and leaves an Analysis bookmark saying where
 * it came from.
 *
 * Where `this` comes in a register, a function called on sibling classes goes to their common base. Where it comes on
 * the stack, a free function taking an object first looks just like a method of each class it is passed, so there
 * such a function goes nowhere.
 *
 * With [typePointerFields], the evidence also types the pointer fields of its classes. A method that calls a method
 * of a class on the object a field of `this` points to, or stores there an object a constructor built, shows the
 * class the field points to ([MethodClassGuesser.memberClass]). A field still undefined becomes a pointer to that
 * class's struct, and the next round counts the calls made through it as calls on an object of that class.
 *
 * With [trustGuesses], a guess is evidence too: the methods it guessed, in this run or an earlier one
 * ([isGuessedClass]), are decompiled as a known class's are, and it guesses again off their calls. Rounds go on
 * until a round moves nothing and types no field, or [MAX_ROUNDS].
 */
class MethodClassPass(
    private val program: Program,
    sink: DiagnosticSink,
    private val trustGuesses: Boolean = false,
    private val typePointerFields: Boolean = true,
    private val placeholderVtables: Boolean = false,
) : DiagnosticSink by sink {
    private val thisStorage = program.thisStorage()

    /** Each recorded class by its namespace id, with its primary base ([primaryBases]). */
    val bases by lazy { program.primaryBases() }

    /**
     * How many it moved, round by round. Only the evidence is decompiled: the recorded classes' methods and
     * constructors' callers, then, with [trustGuesses], the methods each round moved.
     */
    fun run(monitor: TaskMonitor): MethodClassResult {
        if (bases.isEmpty() || thisStorage == null) return MethodClassResult()
        val functions = program.functionManager.getFunctions(true).toList()
        val candidates = functions.filterTo(mutableSetOf()) { it.isCandidate() }
        if (candidates.isEmpty()) return MethodClassResult()
        val recorded = functions.filterToSet { it.isPlacedByClassPass() }
        val recordedCtors = recorded.filterToSet {
            program.memberAttrs(it.entryPoint)?.structor == StructorRole.CONSTRUCTOR
        }
        // What counts as placed in its class: what a class pass placed, and, trusted, what an earlier run guessed.
        val trusted = recorded + functions.filter { trustGuesses && it.isGuessedClass() }
        val methods = functions.filter { it.hasKnownClass() || it in trusted }
            .mapNotNull { f -> f.recordedClass?.let { f to it } }.toMap(mutableMapOf())
        // A constructor the debug info names goes by its class's name.
        val ctors = methods.filter { (f, cls) -> f in recordedCtors || (f.hasKnownClass() && f.name == cls.name) }
        monitor.message = "Finding constructors' callers"
        val evidence = methods.keys + ctors.keys.callers()
        return guessRounds(evidence, candidates, methods, ctors, trusted, monitor).also { result ->
            if (trustGuesses) log("method-class-rounds", "$result: ${result.perRound.joinToString(", ")} per round")
        }
    }

    /**
     * Guesses off the calls [firstEvidence] makes, and with [trustGuesses] again off those the methods each round
     * moved, until a round moves none of [candidates] and types no field: how many each round moved, and how many
     * fields it typed. [methods] and [known] grow by them. A field typed as a pointer to a class is evidence in the
     * next round: what the evidence calls on the object it points to is a method of that class. Then lays the
     * generic vfptrs the virtual calls of [methods] show ([placeVfptrs]).
     */
    private fun guessRounds(
        firstEvidence: Collection<Function>,
        candidates: MutableSet<Function>,
        methods: MutableMap<Function, GhidraClass>,
        ctors: Map<Function, GhidraClass>,
        trusted: Collection<Function>,
        monitor: TaskMonitor,
    ): MethodClassResult {
        var evidence = firstEvidence
        val dissector = ThisFunctionDissector(program, emptyList(), this)
        val known = trusted.toMutableSet()
        val reads = mutableMapOf<Function, Pair<List<ObjectCall>, Map<Long, List<Returned>>>>()
        val virtualCalls = mutableMapOf<Function, List<VirtualCall>>()
        val inlined = mutableMapOf<Function, Map<Returned, GhidraClass>>()
        val returned = mutableMapOf<Function, Returned>()
        fun absorb(read: Dissections) {
            returned += read.returnedObjects
            read.objectCalls.forEach { (f, calls) -> reads[f] = calls to read.returnedStores[f].orEmpty() }
            virtualCalls += read.virtualCalls
            read.vptrsStored.forEach { (f, vptrs) ->
                inlined[f] = vptrs.mapNotNull { (obj, at) -> vftableClass(at)?.let { obj to it } }.toMap()
            }
        }
        val perRound = mutableListOf<Int>()
        var typed = 0
        for (round in 1..MAX_ROUNDS) {
            val what = if (round == 1) "methods and constructors' callers" else "guessed methods, round $round"
            // A function is evidence only of the candidates it calls, and of the fields it calls known methods on.
            val callers = evidence.filter { f ->
                f.callees().any { it in candidates || (typePointerFields && it in methods) }
            }
            absorb(dissector.readCalls(callers, monitor, "Decompiling $what"))
            val fields = if (typePointerFields) typeMembers(reads, methods, ctors, inlined) else 0
            val calls = reads.flatMap { (f, r) -> thisCalls(f, r.first, ctors, methods[f], inlined[f].orEmpty()) }
                .filter { it.callee in candidates }
            val guesses = MethodClassGuesser(bases, known, siblingsShareBase = thisStorage?.isRegisterAddress == true)
                .guess(calls)
            val placed = guesses.entries.monitored(
                monitor,
                "Moving methods into their guessed classes",
            ).filter { (f, guess) -> place(f, guess, round) }.associateBy({ it.key }) { it.value }
            if (placed.isEmpty() && fields == 0) break
            perRound += placed.size
            typed += fields
            candidates -= placed.keys
            known += placed.keys
            placed.forEach { (f, guess) -> methods[f] = guess.cls }
            evidence = if (trustGuesses) placed.keys else emptyList()
        }
        val vfptrs = GenericVfptrs(program, this)
        // The methods no round read, for their virtual calls and the fields they store what they build in.
        absorb(dissector.readCalls(methods.keys.filter { it !in reads }, monitor, "Decompiling the other methods"))
        // The functions whose results go into fields, to see which return what they build.
        val makers = reads.values.flatMap { (_, stores) -> stores.values.flatten().mapNotNull { it.madeBy } }.toSet()
        absorb(dissector.readCalls(makers.filter { it !in reads }, monitor, "Decompiling what fields are stored from"))
        val factories = typeFactories(returned, reads, ctors, inlined)
        if (typePointerFields) typed += typeMembers(reads, methods, ctors, inlined)
        val vfptrsLaid = placeVfptrs(virtualCalls, methods, vfptrs)
        return MethodClassResult(perRound.dropLastWhile { it == 0 }, typed, vfptrsLaid, factories)
    }

    /**
     * Types the return of each function in [returned] that returns an object a constructor built there, or one a
     * factory returned: how many it typed. A function returning what a factory returns is one too, so this goes round
     * until none is typed.
     */
    private fun typeFactories(
        returned: Map<Function, Returned>,
        reads: Map<Function, Pair<List<ObjectCall>, Map<Long, List<Returned>>>>,
        ctors: Map<Function, GhidraClass>,
        inlined: Map<Function, Map<Returned, GhidraClass>>,
    ): Int {
        var factories = 0
        do {
            val more = returned.count { (f, obj) ->
                val built = reads[f]?.let { builtBy(it.first, ctors, inlined[f].orEmpty()) }
                (built?.get(obj to 0L) ?: factoryClass(obj))?.let { typeReturn(f, it) } == true
            }
            factories += more
        } while (more > 0 && factories < returned.size)
        return factories
    }

    /**
     * Types [f]'s return as a pointer to [cls]'s struct, where an analysis left it open ([isOpenReturn]). True when
     * it changed it.
     */
    private fun typeReturn(f: Function, cls: GhidraClass): Boolean {
        val struct = program.classStruct(cls) ?: return false
        if (!isOpenReturn(f.returnType) || f.signatureSource == SourceType.USER_DEFINED) return false
        return runCatching {
            f.setReturnType(PointerDataType(struct, program.dataTypeManager), SourceType.ANALYSIS)
            debug("factory-return-typed", "${f.getName(true)} -> ${cls.qualifiedName} *", f.entryPoint)
        }.isSuccess
    }

    /**
     * Lays a generic vfptr ([GenericVfptrs]) at the front of each class struct [calls] read an untyped vtable pointer
     * from, the struct of a method's own class, or of a base at the front of it, or of the class a field
     * points to ([memberClassAt]), or of its own for a field pointing to an object no class is known for
     * ([GenericVfptrs.pointeeAt]): how many it laid or grew.
     */
    private fun placeVfptrs(
        calls: Map<Function, List<VirtualCall>>,
        methods: Map<Function, GhidraClass>,
        vfptrs: GenericVfptrs,
    ): Int {
        val untyped = mutableMapOf<Pair<Structure, Int>, MutableList<VirtualCall>>()
        val sites = calls.flatMap { (f, fCalls) ->
            val own = methods[f] ?: return@flatMap emptyList()
            fCalls.mapNotNull { call ->
                val obj = call.obj
                val cls = when (obj) {
                    CalledObject.This -> own
                    is FieldPointee -> own.memberClassAt(obj.at)
                    else -> null
                }
                // A field no class is known for that's called through at its front points to an object of its own.
                if (placeholderVtables && cls == null && obj is FieldPointee && call.offset == 0L) {
                    own.innermost(obj.at)?.let { untyped.push(it, call) }
                }
                cls?.let { frontStructAt(it, call.offset) }?.let { it to call }
            }
        }.groupBy({ it.first }, { it.second })
        val ofClasses = sites.count { (site, siteCalls) ->
            val (cls, struct, holder) = site
            vfptrs.place(cls, struct, holder, siteCalls)
        }
        return ofClasses + untyped.count { (field, fieldCalls) ->
            val pointee = vfptrs.pointeeAt(field.first, field.second) ?: return@count false
            vfptrs.place(pointee.name, vfptrs.vftablePathOf(pointee), pointee, pointee, fieldCalls)
        }
    }

    /**
     * The innermost class whose struct starts [offset] bytes into [cls]'s, with its struct and the innermost struct
     * there, maybe its `<Class>_data`, that the vptr goes in; null where no class struct starts there.
     */
    private fun frontStructAt(cls: GhidraClass, offset: Long): Triple<GhidraClass, Structure, Structure>? {
        var struct: Structure = program.classStruct(cls) ?: return null
        var at = offset.toInt()
        var front = cls.takeIf { at == 0 }?.let { it to struct }
        repeat(MAX_NESTING) {
            val part = struct.getComponentContaining(at)?.takeIf { it.dataType is Structure }
                ?: return front?.let { (c, s) -> Triple(c, s, struct) }
            struct = part.dataType as Structure
            at -= part.offset
            if (at == 0) byStruct[program.dataTypeManager.getID(struct)]?.let { front = it to struct }
        }
        return null
    }

    /**
     * Types the pointer fields that [methods] use, with the rules [run] uses, and returns how many fields it typed,
     * each logged as `member-pointer-typed`. It moves no method. Every function in a recorded class counts as a
     * method of that class, and one in no recorded class is left out.
     */
    fun typeFields(methods: Collection<Function>, monitor: TaskMonitor): Int {
        val inClass = program.functionManager.getFunctions(true)
            .mapNotNull { f -> f.recordedClass?.let { f to it } }.toMap()
        val ctors = inClass.filter { (f, cls) ->
            program.memberAttrs(f.entryPoint)?.structor == StructorRole.CONSTRUCTOR || f.name == cls.name
        }
        val evidence = methods.filter { it in inClass }.toSet()
        val read = ThisFunctionDissector(program, emptyList(), this)
            .readCalls(evidence, monitor, "Decompiling the classes' methods")
        val reads = read.objectCalls.mapValues { (f, calls) -> calls to read.returnedStores[f].orEmpty() }
        val inlined = read.vptrsStored.mapValues { (_, vptrs) ->
            vptrs.mapNotNull { (obj, at) -> vftableClass(at)?.let { obj to it } }.toMap()
        }
        return typeMembers(reads, inClass, ctors, inlined)
    }

    /**
     * Types the pointer fields of [methods]' classes that their [reads] show pointing to an object of a class
     * ([MethodClassGuesser.memberClass]), where the field is still undefined: how many it typed.
     */
    private fun typeMembers(
        reads: Map<Function, Pair<List<ObjectCall>, Map<Long, List<Returned>>>>,
        methods: Map<Function, GhidraClass>,
        ctors: Map<Function, GhidraClass>,
        inlined: Map<Function, Map<Returned, GhidraClass>>,
    ): Int {
        val uses = buildGroup {
            for ((f, read) in reads) {
                val own = methods[f] ?: continue
                val (calls, stores) = read
                for ((_, callee, obj, offset, _, slot) in calls) {
                    if (obj is FieldPointee && offset == 0L && !slot) {
                        methods[callee]?.let { push(own to obj.at, MemberUse(it, true)) }
                    }
                }
                val built = builtBy(calls, ctors, inlined[f].orEmpty())
                for ((at, objs) in stores) {
                    for (obj in objs) {
                        (built[obj to 0L] ?: factoryClass(obj))?.let { push(own to at, MemberUse(it, false)) }
                    }
                }
            }
        }
        val guesser = MethodClassGuesser(bases)
        return uses.count { (field, used) ->
            val (own, at) = field
            guesser.memberClass(used)?.let { own.typeMember(at, it, used.size) } == true
        }
    }

    /**
     * Types the field [at] bytes into [this]'s struct, inside its bases and `<Class>_data` structs, as a pointer to
     * [cls]'s struct, where its bytes are undefined ([isOpen]) or point to a struct laid off virtual calls alone
     * ([GenericVfptrs.pointeeAt]). True when it changed the field.
     */
    private fun GhidraClass.typeMember(at: Long, cls: GhidraClass, uses: Int): Boolean {
        val target = PointerDataType(program.classStruct(cls) ?: return false, program.dataTypeManager)
        val (struct, offset) = innermost(at) ?: return false
        if (offset < 0 || offset + target.length > struct.length) return false
        // A pointer to a struct laid off virtual calls alone gives way to one to the class the field points to.
        val generic = struct.getComponentAt(offset)?.takeIf { it.offset == offset }?.isGenericPointer() == true
        if (!generic && !struct.isOpen(offset, target)) return false
        val name = struct.getComponentAt(offset)?.fieldName ?: "field_0x${at.toString(16)}"
        return runCatching {
            struct.replaceAtOffset(offset, target, target.length, name, "points to a ${cls.name}, as $uses use(s) show")
            debug("member-pointer-typed", "$qualifiedName+0x${at.toString(16)} -> ${cls.qualifiedName} *")
        }.isSuccess
    }

    /**
     * The innermost struct holding the byte [offset] into [this]'s struct, entering its bases, member objects and
     * `<Class>_data` structs, with the offset into that struct.
     */
    private fun GhidraClass.innermost(offset: Long): Pair<Structure, Int>? {
        var struct: Structure = program.classStruct(this) ?: return null
        var at = offset.toInt()
        repeat(MAX_NESTING) {
            val part = struct.getComponentContaining(at)?.takeIf { it.dataType is Structure } ?: return struct to at
            struct = part.dataType as Structure
            at -= part.offset
        }
        return null
    }

    /** The class whose struct the pointer field [offset] bytes into [this]'s struct points to. */
    private fun GhidraClass.memberClassAt(offset: Long): GhidraClass? {
        val (struct, at) = innermost(offset) ?: return null
        val part = struct.getComponentAt(at)?.takeIf { it.offset == at } ?: return null
        val pointee = part.dataType.pointee ?: return null
        return byStruct[program.dataTypeManager.getID(pointee)]
    }

    /** An unnamed global function whose first argument comes in where `this` does ([takesThisAt]). */
    private fun Function.isCandidate() = parentNamespace.isGlobal && symbol.source == SourceType.DEFAULT &&
        !isThunk && takesThisAt(thisStorage)

    /**
     * Of [calls], what [f] calls on objects, those on its own `this`, on objects it built with one of [ctors], and,
     * where it's a method of [own], on the object of a class [own]'s struct lays at an offset into `this`
     * ([classAt]).
     */
    private fun thisCalls(
        f: Function,
        calls: List<ObjectCall>,
        ctors: Map<Function, GhidraClass>,
        own: GhidraClass?,
        inlined: Map<Returned, GhidraClass>,
    ): List<ThisCall> {
        // A return slot is what a call builds, not its `this`.
        val calls = calls.filterNot { it.slot }
        val built = builtBy(calls, ctors, inlined)
        return calls.mapNotNull { it.thisCall(f, own, built) }
    }

    private fun ObjectCall.thisCall(
        f: Function,
        own: GhidraClass?,
        built: Map<Pair<CalledObject, Long>, GhidraClass>,
    ): ThisCall? = when {
        obj is FieldPointee -> own?.takeIf { offset == 0L }?.memberClassAt(obj.at)?.let { ThisCall(f, callee, it) }
        obj != CalledObject.This -> (built[obj to offset] ?: factoryBuilt())?.let { ThisCall(f, callee, it) }
        offset == 0L -> ThisCall(f, callee)
        else -> own?.let { classAt(it, offset) }?.let { ThisCall(f, callee, it) }
    }

    /** The class of the object a factory returned and this call is on, at its start ([factoryClass]). */
    private fun ObjectCall.factoryBuilt() = (obj as? Returned)?.takeIf { offset == 0L }?.let(::factoryClass)

    /**
     * The objects [calls] built with one of [ctors], by where they point, and those a constructor inlined after
     * `operator new` built, which [inlined] holds by the class whose vptr it stored.
     */
    private fun builtBy(
        calls: List<ObjectCall>,
        ctors: Map<Function, GhidraClass>,
        inlined: Map<Returned, GhidraClass>,
    ): Map<Pair<CalledObject, Long>, GhidraClass> = buildMap {
        for ((_, callee, obj, offset, returns) in calls.filterNot { it.slot }) {
            val cls = ctors[callee] ?: continue
            put(obj to offset, cls)
            returns?.let { put(it to 0L, cls) }
        }
        inlined.forEach { (obj, cls) -> putIfAbsent(obj to 0L, cls) }
    }

    /**
     * Whether [dt] says nothing of what a function returns but its size: undefined, a pointer-sized integer, or a
     * pointer to undefined, `void` or an integer, as Decompiler Parameter ID leaves a returned object.
     */
    private fun isOpenReturn(dt: DataType): Boolean {
        fun open(t: DataType?) = t == null || t.isUndefined || t is AbstractIntegerDataType || t is VoidDataType
        return dt.isUndefined || (dt is AbstractIntegerDataType && dt.length == program.defaultPointerSize) ||
            (dt is Pointer && open(dt.dataType))
    }

    /** The class [obj]'s maker, a factory, returns a pointer to, by its return type ([typeReturn]). */
    private fun factoryClass(obj: Returned): GhidraClass? {
        val pointee = obj.madeBy?.returnType?.pointee ?: return null
        return byStruct[program.dataTypeManager.getID(pointee)]
    }

    /** The recorded class whose own vftable is at [at], by its label there. */
    private fun vftableClass(at: Address): GhidraClass? = program.symbolTable.getSymbols(at)
        .firstOrNull { ClassNaming.isClassVftableLabel(it.name) }?.parentNamespace?.let { it as? GhidraClass }
        ?.takeIf { it.id in bases }

    /** Each recorded class, by the id of its struct. */
    private val byStruct by lazy {
        bases.keys.mapNotNull(program::classWithId).mapNotNull { cls ->
            program.classStruct(cls)?.let { program.dataTypeManager.getID(it) to cls }
        }.toMap()
    }

    /** The recorded class [this] is a method of, if any. */
    private val Function.recordedClass get() = (parentNamespace as? GhidraClass)?.takeIf { it.id in bases }

    /**
     * The class whose struct [cls]'s lays at [offset], a member object or a base there, inside its `<Class>_data`
     * structs and its bases' too; null where none starts there.
     */
    private fun classAt(cls: GhidraClass, offset: Long): GhidraClass? {
        var struct: Structure = program.classStruct(cls) ?: return null
        var at = offset.toInt()
        repeat(MAX_NESTING) {
            val part = struct.getComponentContaining(at)?.takeIf { it.dataType is Structure } ?: return null
            val inner = part.dataType as Structure
            if (part.offset == at) byStruct[program.dataTypeManager.getID(inner)]?.let { return it }
            struct = inner
            at -= part.offset
        }
        return null
    }

    /**
     * Moves [f] into its [guess]ed class, recorded as guessed ([recordGuessed]) and bookmarked as guessed in
     * [round], off guesses of its own after the first.
     */
    private fun place(f: Function, guess: MethodClassGuess, round: Int): Boolean = runCatching {
        f.parentNamespace = guess.cls
        f.fixMethodConvention(takesThis = true)
        f.recordGuessed()
        val off = if (round == 1) "objects of known class" else "objects of known or guessed class, round $round"
        program.bookmarkManager.setBookmark(
            f.entryPoint,
            BookmarkType.ANALYSIS,
            BOOKMARK,
            "Class guessed from ${guess.sites} call(s) on $off",
        )
    }.onFailure {
        warn("this-class-unplaced", "${f.name} -> ${guess.cls.qualifiedName}: $it", f.entryPoint)
    }.isSuccess

    companion object {
        const val BOOKMARK = "Method class guess"

        /** How many rounds a run guesses at most. */
        const val MAX_ROUNDS = 16

        /** How deep [classAt] looks into structs within structs. */
        private const val MAX_NESTING = 8
    }
}
