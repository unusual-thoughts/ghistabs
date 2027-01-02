package ghicpp.dissect

import ghicpp.*
import ghicpp.StructorRole.*
import ghidra.program.database.data.DataTypeUtilities
import ghidra.program.model.address.Address
import ghidra.program.model.data.DataType
import ghidra.program.model.data.NoisyStructureBuilder
import ghidra.program.model.data.Pointer
import ghidra.program.model.data.Structure
import ghidra.program.model.listing.Function
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink
import ghidrakt.diagnose.DummySink

/** Stores to a `this` variable within one method */
typealias Stores = Map<Int, DataType>

/** Stores to a `this` variable across multiple methods */
typealias ThisStores = Map<Function, Stores>

/** [this] by offset, merged in a [NoisyStructureBuilder], which keeps the more specific type where two disagree. */
internal fun Iterable<Stores>.mergedStores(): Stores {
    val fields = NoisyStructureBuilder()
    for (store in this) store.forEach { (at, dt) -> fields.addDataType(at.toLong(), dt) }
    return fields.iterator().asSequence().associate { (at, dt) -> at.toInt() to dt }
}

/** [this] with the arrays [fills] in place of what it stores where they lie, but at each one's start. */
internal fun Stores.withFills(fills: Stores): Stores {
    if (fills.isEmpty()) return this
    val covered = filterKeys { at -> fills.none { (start, dt) -> at in start.withLength(dt.length) } }
    return covered + fills
}

/**
 * A store, at [at], of a table of [cls] into `this` + [offset]. [cls]'s vptr belongs at `this` + [home], and
 * [throughVbtable] says the function read [offset] from a vbtable, so that it is a virtual base's.
 */
data class VptrStore(
    /** Address of the store instruction */
    val at: Address,
    /** Offset into `this` of the store *(this+offset) */
    val offset: Long,
    /** Class the stored vptr refers to */
    val cls: ClassDecl,
    /** Offset that [cls]'s vptr is intended to be stored at within `this` */
    val home: Long,
    /** Whether the [offset] was determined through a vbtable (MSVC), which implies it's a virtual base */
    val throughVbtable: Boolean = false,
) {
    val isPrimaryAtVbase get() = throughVbtable && home == 0L && offset > 0L
    val storedAtZero get() = offset == 0L && !throughVbtable
}

/** The stores of a vptr where it belongs. */
val List<VptrStore>.own: List<VptrStore> get() = filter { it.offset == it.home }

/** The classes whose vptrs these store where they belong. */
val List<VptrStore>.classes: Set<ClassDecl> get() = own.mapTo(mutableSetOf()) { it.cls }

/** The functions these calls call. */
val List<ObjectCall>.callees: Set<Function> get() = mapTo(mutableSetOf()) { it.callee }

private typealias AllDissections = Map<Function, DissectionCache.Dissection>

private fun AllDissections.storesTable(f: Function, cls: ClassDecl) = this[f]?.vptrStores?.any { it.cls == cls } == true

/**
 * Each function's vptr stores, with the home of some stores corrected so that the function is recognised as a
 * structor of the class whose table it stores.
 *
 * In MSVC, a class that only overrides the virtual functions of its virtual base gets no vfptr of its own. Its only
 * table is the one for that virtual base, so its structors store it through the vbtable, at the virtual base's
 * offset. Without RTTI, that table is labelled as if it were the class's primary table, at offset 0. The stores
 * would then never land where the table belongs, and the structors would not be counted as the class's.
 *
 * We move the home only when the function stores no table at offset 0, which confirms the class has no vfptr there.
 * We also leave it alone when a function the structor calls at that offset stores the same table: that callee is
 * the virtual base's own constructor, and the table is the virtual base's.
 */
private fun AllDissections.vptrStores(): Map<Function, List<VptrStore>> = mapValuesNotNull { diss ->
    diss.vptrStores?.takeUnless { stored -> stored.any { it.storedAtZero } }?.map { s ->
        when {
            !s.isPrimaryAtVbase -> s
            diss.subobjectCalls[s.offset].orEmpty().any { callee -> storesTable(callee, s.cls) } -> s
            else -> s.copy(home = s.offset)
        }
    } ?: diss.vptrStores
}

/**
 * A call of [callee] on `this` + [offset] that passes the address [vtt] after `this`. An Itanium structor calls
 * the base-object structor of a base that has virtual bases this way, with [vtt] pointing at the base's sub-VTT.
 */
data class VttCall(val offset: Long, val callee: Function, val vtt: Address)

/**
 * One class's share of an [InlinedConstruction]: what the code from its vptr store up to the next class's calls on
 * the allocation, by offset into it ([calls]), and the fields it stores there ([fields]).
 */
class InlinedPart(val cls: ClassDecl, val calls: Map<Long, Set<Function>>, val fields: Stores)

/**
 * A constructor the compiler inlined into [function] after the `operator new(size)` call at [at]: the vptrs it
 * stores at the start of the fresh allocation, each class's [parts] in the order it stores them. A constructor
 * stores a base's vptr before the vptr of the class deriving from it, so the last is the class it builds
 * ([built]), and [size] is how large that is.
 */
class InlinedConstruction(val function: Function, val at: Address, val size: Long, val parts: List<InlinedPart>) {
    /** The classes whose vptrs it stores, bases first. */
    val order get() = parts.map { it.cls }

    /** The class it builds: the one the others are bases of, else the last stored. */
    val built: ClassDecl get() = storedClass(order.toSet()) ?: parts.last().cls

    /**
     * The construction with each call on a member, at an offset past the start, moved from the part it comes in to
     * the first later part whose class's destructors call on that offset ([destroyed]), where its own class's
     * don't. A compiler may build a class's members before or after it stores its vptr, so the code between two
     * classes' vptr stores may build either one's; the class whose destructor destroys a member is the one that has it.
     */
    fun ownedBy(destroyed: Map<ClassDecl, Set<Long>>): InlinedConstruction {
        val calls = parts.map { it.calls.toMutableMap() }
        for ((i, part) in parts.withIndex()) {
            for (offset in part.calls.keys - 0L - destroyed[part.cls].orEmpty()) {
                val owner = (i + 1..<parts.size).firstOrNull { offset in destroyed[parts[it].cls].orEmpty() }
                    ?: continue
                val moved = calls[i].remove(offset) ?: continue
                calls[owner].merge(offset, moved) { a, b -> a + b }
            }
        }
        return InlinedConstruction(
            function,
            at,
            size,
            parts.mapIndexed { i, p -> InlinedPart(p.cls, calls[i], p.fields) },
        )
    }
}

/**
 * What each decompiled function does with `this`: the vptrs it stores, in address order ([vptrStores]), the
 * functions it calls on `this` or a subobject of it, by offset into it ([subobjectCalls]), and the fields it
 * stores through `this`, by offset ([thisStores]), and the constructors inlined after an `operator new`
 * ([inlined]).
 */
class Dissections internal constructor(from: AllDissections = emptyMap()) {
    val vptrStores = from.vptrStores()
    val subobjectCalls: Map<Function, Map<Long, Set<Function>>> = from.mapValues { (_, r) -> r.subobjectCalls }
    val thisStores: ThisStores = from.mapValues { (_, r) -> r.thisStores }
    val inlined: List<InlinedConstruction> = from.flatMap { (_, r) -> r.inlined }

    /** The calls each makes on an object, its own `this` or another, by the object's `this` argument. */
    val objectCalls: Map<Function, List<ObjectCall>> = from.mapValues { (_, r) -> r.objectCalls }

    /** The objects that calls returned and each stores a pointer to into `this`, by the offset of the field. */
    val returnedStores: Map<Function, Map<Long, List<CalledObject.Returned>>> =
        from.mapValues { (_, r) -> r.returnedStores }

    /** The vptr each stores last into each object a call returned ([vptrsStored]). */
    val vptrsStored: Map<Function, Map<CalledObject.Returned, Address>> = from.mapValues { (_, r) -> r.vptrsStored }

    /** The object a call returned that each returns, where it returns one ([returnedObject]). */
    val returnedObjects: Map<Function, CalledObject.Returned> =
        from.mapNotNull { (f, r) -> r.returnedObject?.let { f to it } }.toMap()

    /** The calls each makes through a vtable ([virtualCalls]). */
    val virtualCalls: Map<Function, List<VirtualCall>> = from.mapValues { (_, r) -> r.virtualCalls }

    private fun Function.callsOnThis() = objectCalls[this]?.filter { it.obj == CalledObject.This && !it.slot }.orEmpty()

    /** The constants each function stores into `this` that may be vbtables, by offset. */
    val vbtables: Map<Function, Map<Long, Address>> =
        from.mapValues { (_, r) -> r.vbtables }.filterValues { it.isNotEmpty() }

    /**
     * The objects each vptr storer builds ([objectsBuilt]). For each object, maps its class to the constant
     * addresses the function stores into it, by offset.
     */
    val objectsBuilt: Map<Function, Map<ClassDecl, Map<Long, Address>>> =
        from.filterValues { it.objectsBuilt.isNotEmpty() }.mapValues { (_, r) -> r.objectsBuilt }

    /** The calls each function makes on `this` that pass a constant address after `this` ([VttCall]). */
    val vttCalls: Map<Function, List<VttCall>> = objectCalls.mapValues { (_, calls) ->
        calls.mapNotNull { c -> c.next?.takeIf { c.obj == CalledObject.This }?.let { VttCall(c.offset, c.callee, it) } }
    }.filterValues { it.isNotEmpty() }

    /** The calls [this] makes on `this` or a subobject of it before the first store of a vptr where it belongs. */
    fun Function.pre(): List<ObjectCall> = vptrStores[this]?.own?.firstOrNull()?.at?.let { first ->
        callsOnThis().filter { it.at < first }
    }.orEmpty()

    /** The calls [this] makes on `this` or a subobject of it after the last store of a vptr where it belongs. */
    fun Function.post(): List<ObjectCall> = vptrStores[this]?.own?.lastOrNull()?.at?.let { last ->
        callsOnThis().filter { it.at > last }
    }.orEmpty()

    /** The functions each calls on `this` itself. */
    private val thisCalls = subobjectCalls.mapValues { (_, calls) -> calls[0L].orEmpty() }

    /** The class whose vptr each function stores, where it stores one class's. */
    private val owners by lazy { vptrStores.mapNotNull { (f, s) -> storedClass(s.classes)?.let { f to it } }.toMap() }

    /** The class a slot held by [held] deletes when it destroys a [cls]: [cls], or the one most derived. */
    private fun deleting(held: Set<ClassDecl>, cls: ClassDecl): ClassDecl? {
        val derived = held.filter { it == cls || it.derivesFrom(cls) }
        return derived.singleOrNull { c -> derived.all { it == c || it.derivesFrom(c) } }
    }

    /**
     * A constructor is never virtual, so a slot that stores vptrs, or calls a function that does,
     * destroys: a deleting destructor if it frees `this`, and the function it calls the destructor. The
     * other storers go by their calls ([sortByCalls]), as `RecoverClassesFromRTTIScript` sorts them. With
     * [discover], an unnamed `operator delete` is found by how it is called ([deleters]).
     */
    fun roles(slots: Map<Function, Set<ClassDecl>>, convention: StructorConvention, discover: Boolean = true) =
        buildMap {
            val deletes = slots.deleters(convention, discover)

            for ((slot, held) in slots) {
                val own = owners[slot]
                when {
                    // Itanium's vtable holds the complete object destructor too, which frees nothing.
                    !frees(slot, deletes) -> own?.let { this[slot] = it to DESTRUCTOR }

                    own != null -> deleting(held, own)?.let { this[slot] = it to DELETING_DESTRUCTOR }

                    else -> {
                        val (dtor, cls, holder) = storingDestructor(slot, held)
                            ?: unstoredDestructor(slot, held, deletes)
                            ?: baseDestructor(slot, held) ?: continue
                        this[slot] = holder to DELETING_DESTRUCTOR

                        // The class whose destructor [dtor] is, which the deleting destructor of [holder] calls
                        // and which stores the vptr of [cls]. It is [holder]'s own where [cls]'s deleting destructor
                        // frees without calling it, having inlined [cls]'s, and nothing outside [holder]'s slots calls
                        // it on `this`: then it inlines [cls]'s destructor too, and the compiler dropped its own vptr
                        // store, which no virtual call needs.
                        val destroyer = when {
                            holder == cls -> cls
                            thisCalls.any { (f, called) -> dtor in called && holder !in slots[f].orEmpty() } -> cls
                            slots.any { (f, held) -> cls in held && holder !in held && frees(f, deletes) } -> holder
                            else -> cls
                        }
                        putIfAbsent(dtor, destroyer to DESTRUCTOR)
                    }
                }
            }
            sortByCalls()
        }

    /**
     * Sorts the storers of [owners]' vptrs left, until no more sort. A constructor builds its bases before
     * storing its vptr, and a destructor destroys them after, so a storer calling a base's storer before
     * its stores builds, and one calling it only after destroys; that base's storer, and what a destructor
     * calls on `this`, take the same role. A storer calling known constructors and no destructor builds, and
     * the reverse destroys. A storer none of that sorts destroys if it calls on its members from the last down
     * ([destroysDownwards]), and that may sort more. Every storer left builds.
     */
    private fun MutableMap<Function, Pair<ClassDecl, StructorRole>>.sortByCalls() {
        do {
            sortByBaseCalls()
            val downwards = owners.filter { (f, _) -> f !in this && destroysDownwards(f) }
            for ((f, cls) in downwards) this[f] = cls to DESTRUCTOR
        } while (downwards.isNotEmpty())
        for ((f, cls) in owners) putIfAbsent(f, cls to CONSTRUCTOR)
    }

    /**
     * Whether the calls a storer makes on its members after its stores, each offset where it first calls on one,
     * go from the highest offset down, two or more. A constructor builds its members in the order they are laid,
     * and a destructor destroys them the other way. A landing pad destroying the members built again comes later.
     * A call on `this` + 0 is a method of the class's own or a base's, which a constructor's body calls after
     * building its members, so it says nothing of the order.
     */
    private fun destroysDownwards(f: Function): Boolean {
        val firsts = f.post().map { it.offset }.filter { it > 0 }.distinct()
        return firsts.size >= 2 && firsts.zipWithNext().all { (a, b) -> a > b }
    }

    private fun MutableMap<Function, Pair<ClassDecl, StructorRole>>.sortByBaseCalls() {
        fun basesOf(cls: ClassDecl, fs: Set<Function>, not: StructorRole) = fs.filter { g ->
            owners[g]?.let { it != cls && cls.derivesFrom(it) } == true && this[g]?.second != not
        }
        do {
            val known = size
            for ((f, cls) in owners) {
                if (f in this) continue
                val role = when {
                    basesOf(cls, f.pre().callees, DESTRUCTOR).isNotEmpty() -> CONSTRUCTOR
                    basesOf(cls, f.post().callees, CONSTRUCTOR).isNotEmpty() -> DESTRUCTOR
                    else -> byKnownCalls(f)
                }
                role?.let { this[f] = cls to it }
            }
            for ((f, entry) in toList()) {
                val (cls, role) = entry
                val bases = when (role) {
                    CONSTRUCTOR -> basesOf(cls, f.pre().callees, DESTRUCTOR)
                    DESTRUCTOR -> basesOf(cls, thisCalls[f].orEmpty() + f.post().callees, CONSTRUCTOR)
                    else -> emptyList()
                }
                for (g in bases) putIfAbsent(g, owners.getValue(g) to role)
            }
        } while (size != known)
    }

    /** [CONSTRUCTOR] if [f] calls known constructors and no destructor, [DESTRUCTOR] for the reverse. */
    private fun Map<Function, Pair<ClassDecl, StructorRole>>.byKnownCalls(f: Function): StructorRole? {
        val roles = subobjectCalls[f].orEmpty().values.flatten().mapNotNullTo(mutableSetOf()) { this[it]?.second }
        return when {
            CONSTRUCTOR in roles && DESTRUCTOR !in roles -> CONSTRUCTOR
            DESTRUCTOR in roles && CONSTRUCTOR !in roles -> DESTRUCTOR
            else -> null
        }
    }

    /**
     * The destructor a deleting destructor [slot] calls, where that destructor stores a vptr. It is the one function
     * [slot] calls on `this` that stores the vptr of a class [slot] can delete ([deleting]). It comes with that class
     * and the class [slot] deletes.
     */
    private fun storingDestructor(slot: Function, held: Set<ClassDecl>) = thisCalls[slot]
        ?.mapNotNull { f -> owners[f]?.let { cls -> deleting(held, cls)?.let { Triple(f, cls, it) } } }
        ?.singleOrNull()

    /**
     * The destructor a deleting destructor [slot] calls where that stores no vptr, as one whose vptr
     * resets the compiler dropped for the bases' destructors' own: the one other function it calls on
     * `this`, destroying the class that introduced the slot ([introducingClass]).
     */
    private fun unstoredDestructor(slot: Function, held: Set<ClassDecl>, deletes: Set<Function>) = thisCalls[slot]
        ?.singleOrNull { it !in deletes }
        ?.takeUnless { it in owners || it == slot }
        ?.let { dtor -> introducingClass(held)?.let { Triple(dtor, it, it) } }

    /**
     * The destructor a deleting destructor [slot] of a single class calls where that stores only the vptr of a class
     * that holds no such slot: a base's, which the class's own destructor inlines.
     */
    private fun baseDestructor(slot: Function, held: Set<ClassDecl>) = held.singleOrNull()?.let { holder ->
        thisCalls[slot]
            ?.mapNotNull { f -> owners[f]?.takeIf { it !in held }?.let { Triple(f, it, holder) } }
            ?.singleOrNull()
    }

    private fun frees(f: Function, deletes: Set<Function>) = thisCalls[f].orEmpty().any { it in deletes }

    /**
     * The functions that free `this`: those named `operator delete`. Where none is and [discover] is set, they are the
     * ones that slots of more than one class call on `this` last, after destroying it, by storing its vptr or calling a
     * function that does, and that neither store one nor sit in a slot themselves.
     */
    private fun Map<Function, Set<ClassDecl>>.deleters(convention: StructorConvention, discover: Boolean = true) =
        thisCalls.values.flatten().filterToSet { it.name in convention.operatorDeleteNames }.let { named ->
            when {
                named.isNotEmpty() || !discover -> named

                else -> keys.mapNotNull { slot ->
                    val calls = thisCalls[slot].orEmpty()
                    val last = calls.lastOrNull()?.takeIf { it !in owners && it !in this } ?: return@mapNotNull null
                    (owners[slot] ?: calls.firstNotNullOfOrNull { owners[it] })?.let { last to it }
                }.groupBy({ it.first }, { it.second }).filterValues { it.toSet().size > 1 }.keys
            }
        }

    /** The functions that free `this` where none is named `operator delete`, found if [discover] ([deleters]). */
    fun unnamedDeleters(
        slots: Map<Function, Set<ClassDecl>>,
        convention: StructorConvention,
        discover: Boolean = true,
    ): Set<Function> = slots.deleters(convention, discover).filterToSet { it.name !in convention.operatorDeleteNames }
}

/**
 * What [ThisFunctionDissector.find] found: each structor's class and role ([roles]), each constructor a linker folded
 * into another class's that builds [folded] classes too, the fields each function read stores through
 * `this`, and the constructors inlined after an `operator new` ([inlined]).
 */
class FoundStructors(
    val roles: Map<Function, Pair<ClassDecl, StructorRole>>,
    val folded: Map<Function, Set<ClassDecl>>,
    private val thisStores: ThisStores,
    /** What each function read calls on `this` or a subobject of it, by offset into it, in the order it calls. */
    val subobjectCalls: Map<Function, Map<Long, Set<Function>>> = emptyMap(),
    val inlined: List<InlinedConstruction> = emptyList(),
    /** The functions each constructor calls on `this` + 0 to set up its fields, which are not structors. */
    private val helpers: Map<Function, List<Function>> = emptyMap(),
    /** The functions that free `this`, where none is named `operator delete`. */
    val deleters: Set<Function> = emptySet(),
    /** The functions that allocate the objects constructors build, where none is named `operator new`. */
    val news: Set<Function> = emptySet(),
) {
    /** The size each class is allocated with where a constructor is inlined after its `operator new`, the largest. */
    val inlinedSizes: Map<ClassDecl, Long> by lazy {
        inlined.groupBy({ it.built }, { it.size }).mapValues { (_, sizes) -> sizes.max() }
    }

    val inlinedByFunction by lazy { inlined.groupBy { it.function } }

    /** Each constructor, by the class it builds. */
    val constructors = roles.filterValues { it.second == CONSTRUCTOR }.mapValues { it.value.first }

    /**
     * The member objects each class's constructors build and destructors destroy, each with its offset: the class
     * of the constructor found here that a constructor first calls on `this` + k, past `this` + 0, or of the
     * destructor that a destructor last calls there, where that class is another. A base's subobject there is one
     * too, as far as the class's size goes.
     */
    val memberObjects: Map<ClassDecl, List<Pair<ClassDecl, Long>>> by lazy {
        roles.entries.groupBy({ it.value.first }) { (f, by) ->
            val (cls, role) = by
            subobjectCalls[f].orEmpty().filterKeys { it > 0 }.mapNotNull { (at, called) ->
                val member = when (role) {
                    CONSTRUCTOR -> called.first()
                    DESTRUCTOR -> called.last()
                    else -> return@mapNotNull null
                }
                roles[member]?.takeIf { (m, r) -> r == role && m != cls }?.let { it.first to at }
            }
        }.mapValues { (_, found) -> found.flatten().distinct() }.filterValues { it.isNotEmpty() }
    }

    /**
     * The fields each class's constructors, its own and those folded into another's, store through `this`, by
     * offset into it, and the methods they call on `this` to set them up ([helpers]): its own fields where nothing
     * else is laid, and how large it is at least. Where two
     * constructors disagree, [NoisyStructureBuilder] keeps the more specific type, as it does for one.
     */
    val constructorStores: Map<ClassDecl, Stores> by lazy {
        val built = constructors.map { (f, cls) -> f to cls } + folded.flatMap { (f, cs) -> cs.map { f to it } }
        val byClass = built.groupBy({ it.second }, { (f, _) ->
            (listOf(f) + helpers[f].orEmpty()).map { thisStores[it].orEmpty() }.mergedStores()
        })
        val parts = inlined.flatMap { it.parts }.groupBy({ it.cls }, { it.fields })
        (byClass.keys + parts.keys).associateWith { cls ->
            (byClass[cls].orEmpty() + parts[cls].orEmpty()).mergedStores()
        }
    }
}

/**
 * Whether [dt] at [at] would only replace bytes of this that are undefined. For a pointer [dt], a pointer to an
 * undefined type of the same size at [at] counts as undefined too. A dereference alone gives a field that type.
 */
internal fun Structure.isOpen(at: Int, dt: DataType): Boolean {
    val parts = componentsOverlapping(at, dt.length)
    val same = parts.singleOrNull()?.takeIf { it.offset == at && it.length == dt.length }?.dataType
    return parts.all { it.dataType.isUndefined } || (dt is Pointer && same?.pointee?.isUndefined == true)
}

/**
 * Fills each of this class struct's own `<Class>_data` structs ([ownData]) with the fields of [store] it holds,
 * as Auto Fill in Structure fills one: where a field is there already, [NoisyStructureBuilder] keeps the more
 * specific type, and the field keeps its name. With [keepTyped], a field already typed stays as it is ([isOpen]).
 * Returns how many fields it typed, and logs each one to [sink] as `field-typed`.
 */
internal fun Structure.fillData(store: Stores, keepTyped: Boolean = false, sink: DiagnosticSink = DummySink): Int =
    ownData().sumOf { (offset, data) -> data.fillRun(offset, store, keepTyped = keepTyped, owner = this, sink = sink) }

/**
 * Fills this, the struct of the own fields at [offset] into the class struct [owner], with the fields of [store] it
 * holds, as [fillData], and returns how many fields it typed. [sink] gets each one by its offset into [owner]. Where
 * this is [owner] itself ([ghicpp.isFlatInferred]), a new field is marked as inferred. A field can't hold the struct
 * it is in, so a type holding this one is left out. So is a type that runs into a field laid past its offset, such
 * as a member's struct that has outgrown the room its holder leaves it. The other fields are still typed.
 */
internal fun Structure.fillRun(
    offset: Int,
    store: Stores,
    keepTyped: Boolean = false,
    owner: Structure = this,
    sink: DiagnosticSink = DummySink,
): Int {
    val inside = store.filter { (at, dt) ->
        offset.withLength(length).includes(at.withLength(dt.length)) &&
            (dt is Pointer || !DataTypeUtilities.isSecondPartOfFirst(dt, this)) &&
            (!keepTyped || isOpen(at - offset, dt))
    }
    val merged = NoisyStructureBuilder().also { it.populateOriginalStructure(this) }
    for ((at, dt) in inside) merged.addDataType(at.toLong() - offset, dt)
    val mark = ClassNaming.INFERRED.takeIf { owner === this }
    return merged.iterator().asSequence().filter { (at, dt) ->
        at + dt.length <= length && getComponentAt(at.toInt())?.dataType?.isEquivalent(dt) != true
    }.toList().count { (at, dt) ->
        val old = getComponentAt(at.toInt())
        val name = old?.fieldName ?: ClassNaming.fieldName(offset + at.toInt())
        val was = old?.dataType?.takeUnless { it == DataType.DEFAULT }?.displayName ?: "undefined"
        val field = "${owner.name}+0x${(offset + at.toInt()).toString(16)}"
        // replaceAtOffset takes the undefined bytes past the old field, and throws where a field is laid there.
        runCatching { replaceAtOffset(at.toInt(), dt, dt.length, name, old?.comment ?: mark) }
            .onSuccess { sink.debug("field-typed", "$field: $was -> ${dt.displayName}") }
            .onFailure { sink.debug("field-untyped", "$field: ${dt.displayName} overlaps the fields after it") }
            .isSuccess
    }
}
