package ghicpp

import ghidra.framework.options.CustomOption
import ghidra.framework.options.GProperties
import ghidra.program.model.address.Address
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.Namespace
import ghidra.program.model.symbol.SourceType
import ghidra.util.ObjectStorage
import ghidra.util.Saveable
import ghidrakt.*
import ghidrakt.options.GPropertiesFormat
import kotlinx.serialization.Serializable

/** A C++ member's or base's access, as debug info's visibility marker or an RTTI base flag states it. */
enum class Access { PRIVATE, PROTECTED, PUBLIC }

/**
 * A class's direct base, from debug info, Itanium typeinfo, an MSVC Base Class Array or the class record.
 * [offset] is in bytes: a non-virtual base's place in the class, for a virtual one whatever its source
 * keeps instead (Itanium's vbase offset slot, MSVC's offset into the virtual base), or null if unknown.
 */
interface BaseDecl {
    val isVirtual: Boolean

    /**
     * Whether the class inherits the base as public, protected or private. Null when the binary doesn't say, as
     * without RTTI.
     */
    val access: Access?
    val offset: Long?

    /**
     * Who stated the base. [SourceType.IMPORTED] is the debug info or RTTI, [SourceType.ANALYSIS] a class pass that
     * inferred it from the code, and [SourceType.USER_DEFINED] the user.
     */
    val source: SourceType get() = SourceType.IMPORTED
}

/** Whether the binary or the user stated something, so that analysis must not override it. */
val SourceType.isStated get() = this == SourceType.IMPORTED || this == SourceType.USER_DEFINED

/** A direct base of a class a recovery pass knows: the base's [cls], and how the class holds it. */
data class ClassBase(
    val cls: ClassDecl,
    override val isVirtual: Boolean,
    override val access: Access?,
    override val offset: Long?,
    /** Where a virtual base's [offset] is from: IMPORTED its ABI record, ANALYSIS its vtables, DEFAULT nowhere. */
    val offsetSource: SourceType = SourceType.IMPORTED,
    override val source: SourceType = SourceType.IMPORTED,
) : BaseDecl {
    companion object {
        /** A base a class pass inferred from the code, which never shows how the class inherits it. */
        fun inferred(
            cls: ClassDecl,
            offset: Long?,
            isVirtual: Boolean = false,
            offsetSource: SourceType = SourceType.IMPORTED,
        ) = ClassBase(cls, isVirtual, access = null, offset, offsetSource, SourceType.ANALYSIS)
    }
}

/**
 * A class as a recovery pass knows it: its name, the namespace built for it if any, and its direct bases.
 * Equal by identity, so each source keeps one per class.
 */
interface ClassDecl {
    val name: String
    val ns: Namespace?

    /** Its direct bases, in declaration order. */
    val bases: List<ClassBase>

    /** Every class this one derives from, directly or not. */
    val ancestors: Set<ClassDecl> get() = buildSet {
        val todo = ArrayDeque(bases)
        while (todo.isNotEmpty()) {
            val base = todo.removeFirst().cls
            if (add(base)) todo += base.bases
        }
    }

    /** Its own vtables; empty when none was emitted, as for an abstract base. */
    val vftables: List<VtableRecord>

    /**
     * The virtual bases of its complete object, direct or not, each at its offset in it where the ABI's
     * records say: Itanium's vtable, MSVC's vbtable. Null where they don't.
     */
    val virtualBases: List<ClassBase> get() = emptyList()

    /**
     * Where its complete object's virtual bases start, as its records state them: [virtualBases]' offsets, and
     * those of virtual bases no record names, such as a plain Itanium vtable's vbase offsets.
     */
    val vbaseOffsets: Set<Long> get() = virtualBases.mapNotNullTo(mutableSetOf()) { it.offset }

    /** Its virtual bases: [virtualBases], and those of [bases] that are virtual where no record lists them. */
    val allVirtualBases: List<ClassBase> get() = (virtualBases + bases.filter { it.isVirtual }).distinctBy { it.cls }

    /** Whether it has virtual bases, named ([allVirtualBases]) or only by their offsets ([vbaseOffsets]). */
    val hasVirtualBases: Boolean get() = allVirtualBases.isNotEmpty() || vbaseOffsets.isNotEmpty()

    /** Where its first virtual base starts, which its non-virtual part ends before; null where none is placed. */
    val nonVirtualSize: Long? get() = vbaseOffsets.minOrNull()

    /** Where its vbptrs sit, MSVC's, which point at its vbtables; Itanium keeps vbase offsets in the vtable. */
    val vbptrs: Set<Long> get() = emptySet()

    /** Whether this class derives from [other], directly or not. */
    fun derivesFrom(other: ClassDecl) = other in ancestors
}

/** A method's kind, as debug info states it: normal, static or virtual. */
enum class VirtKind { NORMAL, STATIC, VIRTUAL }

/** What a class member's declaration states, which is all [ghicpp.abi.CxxMemberNaming] spells its symbol from. */
interface MemberDecl {
    val name: String

    /** The stated physname, if any; not always a whole symbol (see `Gcc2Plain.physnameCandidates`). */
    val mangled: String?
    val access: Access
    val virt: VirtKind
    val isConst: Boolean
    val isVolatile: Boolean
}

/**
 * Each class's struct and direct bases ([Entry]), keyed by the namespace id of its [GhidraClass] and
 * stored in program option [CLASSES]. Needed because the struct alone loses bases (empty and virtual
 * ones take no bytes in it, and its description names bases only by leaf), and goes by id because
 * typedef shortening or per-CU categories can move a struct away from its class's name.
 */
@Serializable
data class ClassHierarchyRecords(var classes: Map<Long, Entry> = emptyMap()) : CustomOption {
    /**
     * A direct base: its class's [namespaceId], or only [name] if none was built, its [offset] if known, and who
     * stated it. A record written without a [source] is the debug info's or RTTI's.
     */
    @Serializable
    data class Base(
        val namespaceId: Long?,
        val name: String?,
        override val isVirtual: Boolean,
        override val access: Access?,
        override val offset: Long? = null,
        override val source: SourceType = SourceType.IMPORTED,
    ) : BaseDecl

    /** A class's struct by datatype id, and its direct bases in order. */
    @Serializable
    data class Entry(val structId: Long?, val bases: List<Base>)

    override fun readState(properties: GProperties) {
        classes = GPropertiesFormat.decode<ClassHierarchyRecords>(properties).classes
    }

    override fun writeState(properties: GProperties) = GPropertiesFormat.encode(this, properties)

    companion object {
        /** The program options category, so the record doesn't crowd Program Information. */
        const val CATEGORY = "Stabs"
        const val CLASSES = "Classes"

        /** Replaces every class's entry with [record]'s, by namespace id. */
        fun Program.writeClassRecord(record: Map<Long, Entry>) =
            getOptions(CATEGORY).setCustomOption(CLASSES, ClassHierarchyRecords(record))

        /** Null when no import wrote a record. */
        fun Program.readClassRecord(): Map<Long, Entry>? =
            (getOptions(CATEGORY).getCustomOption(CLASSES, null) as? ClassHierarchyRecords)?.classes

        /**
         * [cls]'s entry, by its namespace's id, with its struct's [structId]; null if it has no namespace. A
         * base with no namespace goes by name.
         */
        fun entryOf(cls: ClassDecl, structId: Long?): Pair<Long, Entry>? {
            val ns = cls.ns?.toClass() ?: return null
            val bases = cls.bases.map { b ->
                val baseNs = b.cls.ns?.toClass()
                Base(baseNs?.id, if (baseNs == null) b.cls.name else null, b.isVirtual, b.access, b.offset, b.source)
            }
            return ns.id to Entry(structId, bases)
        }

        fun Program.areClassesRecorded() = getOptions(CATEGORY).contains(CLASSES)

        /** Bases set by hand in the Class Hierarchy window, kept apart so a re-import doesn't drop them. */
        const val EDITS = "Edited classes"

        /** Each class whose bases were set by hand, by namespace id; empty when none was. */
        fun Program.readClassEdits(): Map<Long, Entry> =
            (getOptions(CATEGORY).getCustomOption(EDITS, null) as? ClassHierarchyRecords)?.classes.orEmpty()

        /** The record with the bases set by hand laid over it, as the passes read the classes. */
        fun Program.readClasses(): Map<Long, Entry> = readClassRecord().orEmpty() + readClassEdits()

        /** Sets class [id]'s bases by hand, over what the record or its typeinfo says. */
        fun Program.writeClassEdit(id: Long, entry: Entry) =
            getOptions(CATEGORY).setCustomOption(EDITS, ClassHierarchyRecords(readClassEdits() + (id to entry)))
    }
}

/**
 * A member function's or static data member's access, virtuality and cv-qualifiers, who stated them ([source]:
 * [SourceType.IMPORTED] the debug info, [SourceType.ANALYSIS] a class pass, [SourceType.USER_DEFINED] the user,
 * [SourceType.DEFAULT] no one, its class a guess off the objects it is called on), and the constructor or destructor it
 * is where a class pass found it one ([structor]). Debug info gives all of the first. Otherwise cv comes from the
 * mangled name, virtuality from the vtables, and access stays null.
 */
@Serializable
data class MemberAttrs(
    var access: Access? = null,
    var virt: VirtKind? = null,
    var isConst: Boolean = false,
    var isVolatile: Boolean = false,
    var source: SourceType? = null,
    var structor: StructorRole? = null,
) : Saveable {
    constructor(method: MemberDecl) :
        this(method.access, method.virt, method.isConst, method.isVolatile, SourceType.IMPORTED)

    override fun getObjectStorageFields(): Array<Class<*>> = arrayOf(INT, INT, BOOLEAN, BOOLEAN, STRING, INT)

    override fun save(objStorage: ObjectStorage) {
        objStorage.putInt(access?.ordinal ?: -1)
        objStorage.putInt(virt?.ordinal ?: -1)
        objStorage.putBoolean(isConst)
        objStorage.putBoolean(isVolatile)
        objStorage.putString(source?.name.orEmpty())
        objStorage.putInt(structor?.ordinal ?: -1)
    }

    override fun restore(objStorage: ObjectStorage) {
        access = Access.entries.getOrNull(objStorage.int)
        virt = VirtKind.entries.getOrNull(objStorage.int)
        isConst = objStorage.boolean
        isVolatile = objStorage.boolean
        source = objStorage.string.let { name -> SourceType.entries.firstOrNull { it.name == name } }
        structor = StructorRole.entries.getOrNull(objStorage.int)
    }

    override fun getSchemaVersion() = 2
    override fun isUpgradeable(oldSchemaVersion: Int) = oldSchemaVersion == 1

    /**
     * Version 1 had no [source] nor [structor]. Debug info gives a member its access, so one with an access came
     * from them; one without may have been a class pass's virtual function, whose class pass tags a rerun of
     * the pass turns into these.
     */
    override fun upgrade(
        oldObjStorage: ObjectStorage,
        oldSchemaVersion: Int,
        currentObjStorage: ObjectStorage,
    ): Boolean {
        if (oldSchemaVersion != 1) return false
        val access = oldObjStorage.int
        currentObjStorage.putInt(access)
        currentObjStorage.putInt(oldObjStorage.int)
        currentObjStorage.putBoolean(oldObjStorage.boolean)
        currentObjStorage.putBoolean(oldObjStorage.boolean)
        currentObjStorage.putString(if (access >= 0) SourceType.IMPORTED.name else "")
        currentObjStorage.putInt(-1)
        return true
    }

    override fun isPrivate() = false

    companion object {
        const val MEMBERS = "Stabs Member Attributes"

        /** Stores [attrs] on the code unit at [at]; dropped if no code unit starts there. */
        fun Program.writeMember(at: Address, attrs: MemberAttrs) =
            listing.getCodeUnitAt(at)?.setProperty(MEMBERS, attrs)

        /** The attributes stated for the member at an address, if any: by the debug info, a class pass or the user. */
        fun Program.memberAttrs(at: Address): MemberAttrs? =
            listing.getCodeUnitAt(at)?.getObjectProperty(MEMBERS) as? MemberAttrs

        /**
         * Records that a class pass moved [this] into its class, a [structor] where it found it one, and [virtual]
         * where a vtable holds it, unless the debug info or the user stated its attributes already.
         */
        fun Function.recordPlaced(structor: StructorRole?, virtual: Boolean) {
            val old = program.memberAttrs(entryPoint)
            if (old?.source?.isStated == true) return
            val virt = VirtKind.VIRTUAL.takeIf { virtual } ?: old?.virt
            program.writeMember(
                entryPoint,
                MemberAttrs(virt = virt, source = SourceType.ANALYSIS, structor = structor ?: old?.structor),
            )
        }

        /** Whether a class pass moved [this] into its class ([recordPlaced]). */
        fun Function.isPlacedByClassPass() = program.memberAttrs(entryPoint)?.source == SourceType.ANALYSIS

        /**
         * Records that [this]'s class is a guess off the objects it is called on, at [SourceType.DEFAULT], unless
         * something stated its attributes already.
         */
        fun Function.recordGuessed() {
            if (program.memberAttrs(entryPoint)?.source != null) return
            program.writeMember(entryPoint, MemberAttrs(source = SourceType.DEFAULT))
        }

        /** Whether [this]'s class is a guess ([recordGuessed]) nothing has confirmed since. */
        fun Function.isGuessedClass() = program.memberAttrs(entryPoint)?.source == SourceType.DEFAULT

        /**
         * Whether a user put [this] in its class. The Class Hierarchy window records a member it moves as set by
         * hand. Ghidra's Symbol Tree moves an unnamed function with its default name, and no pass records it.
         */
        fun Function.isPlacedByHand() = parentNamespace is GhidraClass &&
            when (val attrs = program.memberAttrs(entryPoint)) {
                null -> symbol.source == SourceType.DEFAULT
                else -> attrs.source == SourceType.USER_DEFINED
            }
    }
}

private val INT = Int::class.javaObjectType
private val BOOLEAN = Boolean::class.javaObjectType
private val STRING = String::class.java

/**
 * The class a virtual function belongs to: the lowest common ancestor of the classes whose vftables
 * hold it ([holders]). That class may have no vftable, as an abstract base's is often not emitted; one
 * that has one and doesn't hold it means the linker folded separate overrides into one body
 * (`/OPT:ICF`). Null for those, and where no class is common.
 */
fun introducingClass(holders: Set<ClassDecl>): ClassDecl? {
    val common = holders.map { it.ancestors + it }.reduce { a, b -> a intersect b }
    return common.singleOrNull { c -> common.none { it != c && it.derivesFrom(c) } }
        ?.takeIf { it in holders || it.vftables.isEmpty() }
}

/**
 * The classes an ABI's own records describe, as its [ghicpp.abi.RttiParser] read them for the class
 * pass. [classes] holds every class seen, and [recorded] those whose bases it knows. [holders] maps each function a
 * vftable slot holds to the classes whose tables hold it. [vttStructors] maps each base-object structor that loads
 * its vptrs from a VTT, and so stores no vtable address itself, to its class.
 */
class ClassPassInput(
    val classes: Collection<ClassDecl>,
    val recorded: Collection<ClassDecl>,
    val holders: Map<Function, Set<ClassDecl>>,
    val vttStructors: Map<Function, ClassDecl> = emptyMap(),
)

/**
 * The base of this class whose subobject [record]'s vptr sits in: the first direct non-virtual base at its
 * offset, else the virtual base there.
 */
fun ClassDecl.servedBase(record: VtableRecord, program: Program): ClassDecl? {
    val at = record.vfptrOffset(program) ?: return null
    return bases.firstOrNull { !it.isVirtual && (it.offset ?: 0L) == at }?.cls
        ?: virtualBases.firstOrNull { it.offset == at }?.cls
}

/** A class's name with its enclosing namespaces: its namespace's where it has one. */
val ClassDecl.qualifiedName: String get() = ns?.takeUnless { it.isGlobal }?.qualifiedName ?: name
