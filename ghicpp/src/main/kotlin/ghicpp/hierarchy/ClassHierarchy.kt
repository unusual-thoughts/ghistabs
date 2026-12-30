@file:UseSerializers(AddressSerializer::class)

package ghicpp.hierarchy

import ghicpp.*
import ghicpp.ClassHierarchyRecords.Companion.readClassEdits
import ghicpp.ClassHierarchyRecords.Companion.readClassRecord
import ghicpp.MemberAttrs.Companion.memberAttrs
import ghicpp.abi.*
import ghicpp.abi.gcc2.Gcc2
import ghicpp.abi.itanium.*
import ghicpp.abi.msvc.Msvc
import ghicpp.abi.msvc.MsvcRttiParser
import ghicpp.abi.msvc.MsvcStructor
import ghidra.app.util.demangler.DemangledFunction
import ghidra.program.model.address.Address
import ghidra.program.model.data.Structure
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidra.program.model.listing.VariableUtilities
import ghidra.program.model.symbol.*
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.compat.*
import kotlinx.serialization.Serializable
import kotlinx.serialization.UseSerializers

/**
 * Every class the program knows, with its direct bases, as the Class Hierarchy window shows them.
 *
 * Two sources of bases, never mixed for one class: the debug-info import's [ghicpp.ClassHierarchyRecords],
 * exact down to virtuality and access, gcc 2.x included; and, for a class the debug info never described,
 * its Itanium typeinfo, when the program has one. Bases set by hand in the window
 * ([ghicpp.ClassHierarchyRecords.EDITS]) stand over both. Every other class namespace (the
 * vftable layout pass's, the demangler's, DWARF's) is still listed, as a root.
 *
 * Plain data, so it serializes: classes name each other by namespace id ([get] resolves one), and the
 * program's objects are kept as what finds them again, an address's text and a datatype id.
 */
@Serializable
data class ClassHierarchy(val classes: List<ClassView>) {
    /**
     * Where a class comes from: what read it ([source]), and who stated its bases ([baseSource]). Each base the
     * class lists says who stated it ([BaseRef.source]), so [baseSource] matters for a class that lists none: it
     * says whether it has none.
     */
    @Serializable
    data class Origin(
        /** What read the class, as a phrase that follows "from": `MSVC RTTI`, `typeinfo`, `a vtable`. */
        val source: String,
        val baseSource: SourceType,
    ) {
        /** Described by an installed [ghicpp.ClassRecordSource], not found by ghicpp's own passes. */
        val isDescribed get() = this !in found

        companion object {
            /** Laid by Ghidra's RTTI analyzer, bases off its MSVC Class Hierarchy Descriptor ([MsvcRttiParser]). */
            val MSVC_RTTI = Origin("MSVC RTTI", SourceType.IMPORTED)

            /**
             * Recorded off its Itanium typeinfo by the class pass ([ItaniumRttiParser]), on a binary whose debug
             * info does not describe its classes.
             */
            val ITANIUM_RTTI = Origin("Itanium RTTI", SourceType.IMPORTED)

            /** Recorded off the debug info of its runtime, beside its archive ([ghicpp.stl.StlApplier]). */
            val ARCHIVE = Origin("the runtime's debug info", SourceType.IMPORTED)

            /**
             * Recorded by the class pass with no debug info nor RTTI to go by: its bases are guesses, off what its
             * constructors call and the slots its vftables share with others'.
             */
            val INFERRED = Origin("inference", SourceType.ANALYSIS)

            /** Laid by the vftable layout pass, bases read off its `_ZTI` typeinfo. */
            val SWEPT_RTTI = Origin("typeinfo", SourceType.IMPORTED)

            /** Laid by the vftable layout pass with no typeinfo to read: bases unknown. */
            val SWEPT = Origin("a vtable", SourceType.DEFAULT)

            /** A class namespace and nothing else (the demangler's, DWARF's): bases unknown. */
            val NAMESPACE_ALONE = Origin("a namespace alone", SourceType.DEFAULT)

            /** Only a library's: its namespace under an external library, which holds what the program imports. */
            val LIBRARY = Origin("an imported library", SourceType.DEFAULT)

            /** Described by the installed [ghicpp.ClassRecordSource] named [source]. */
            fun described(source: String) = Origin(source, SourceType.IMPORTED)

            private val found =
                setOf(MSVC_RTTI, ARCHIVE, ITANIUM_RTTI, INFERRED, SWEPT_RTTI, SWEPT, NAMESPACE_ALONE, LIBRARY)
        }
    }

    /**
     * A direct base: the class it names ([targetId]), if the program has one for it, else only its [name],
     * where it sits in the class ([offset]), for a non-virtual one whose place is known, and who stated it
     * ([source]).
     */
    @Serializable
    data class BaseRef(
        val name: String,
        val targetId: Long?,
        val isVirtual: Boolean,
        val access: Access?,
        val offset: Long? = null,
        val source: SourceType = SourceType.IMPORTED,
    ) {
        constructor(name: String, targetId: Long?, base: BaseDecl) :
            this(name, targetId, base.isVirtual, base.access, base.offset.takeUnless { base.isVirtual }, base.source)
    }

    /**
     * A function or label in the class's namespace, as the Symbol Tree lists it. An overloaded function
     * is spelled with its [parameters], `this` and the return type left out so overloads line up. [attrs]
     * are what the debug info said of it, else what the program shows; none for a vtable or other ABI object.
     * An imported one, from the class's namespace under the external [library] it comes from, is listed
     * with the class the program defines.
     */
    @Serializable
    data class Member(
        val name: String,
        val address: Address,
        val kind: MemberKind,
        val signature: String? = null,
        val parameters: String? = null,
        val isOverloaded: Boolean = false,
        val attrs: MemberAttrs? = null,
        /** Which of its constructor's or destructor's variants it is: several when gcc aliased them. */
        val variants: List<ItaniumStructor> = emptyList(),
        /** Which MSVC constructor or destructor it is, off its mangled name or the name the class pass gives it. */
        val msvcStructor: MsvcStructor? = null,
        /** Its symbol's id, for the symbol actions on it. */
        val symbolId: Long? = null,
        /** The library it is imported from, for an external function or label. */
        val library: String? = null,
        /** The other labels at it that name it again, left out of the tree: a mangled name, a second label. */
        val aliases: List<String> = emptyList(),
        /** For a virtual function the class's own vftables hold, its first slot there: the table and the index. */
        val slot: VirtualSlot? = null,
        /** The class that first declares [slot] ([VirtualSlots.introducedBy]). */
        val introducedBy: List<String>? = null,
        /** Where [slot]'s pointer is, in its table ([VirtualSlots.pfn]). */
        val entry: Address? = null,
        /** For a VTT, its words. */
        val vtt: List<VttWord> = emptyList(),
    ) {
        val label: String get() = (if (isOverloaded && parameters != null) name + parameters else name) +
            (variants.map { it.label } + listOfNotNull(msvcStructor?.label))
                .takeIf { it.isNotEmpty() }?.joinToString(", ", " [", "]").orEmpty()

        /** The program's own function or label: a vtable, typeinfo or import stays where its name files it. */
        val isMovable: Boolean get() =
            symbolId != null && library == null && kind >= MemberKind.FUNCTION
    }

    /**
     * A slot of the class's own vftables that still holds a base's function, the class not overriding it:
     * [name], a function of the class at [ownerPath], at [address]. Never a pure virtual slot. Or, where [folded],
     * a function no class has that the linker folds alike across classes that needn't be related. That is a trivial
     * stub ([isTrivialStub]) or a function the tables hold in different slots ([foldedAcrossSlots]). Each class
     * holding it lists it as its own.
     */
    @Serializable
    data class InheritedSlot(
        val ownerPath: List<String>,
        val name: String,
        val address: Address,
        val slot: VirtualSlot,
        val signature: String? = null,
        val folded: Boolean = false,
        /** The class that first declares [slot] ([VirtualSlots.introducedBy]). */
        val introducedBy: List<String>? = null,
        /** Where [slot]'s pointer is, in its table ([VirtualSlots.pfn]). */
        val entry: Address? = null,
    ) {
        /** `Base::f`, by the class's own name: the tooltip has the rest. */
        val label: String get() = (ownerPath.lastOrNull()?.let { "$it::" }.orEmpty()) + name
    }

    /**
     * A slot of one of a class's vftables that holds no function: a pure or a deleted virtual's stub, or null.
     * [name] is its field's, [note] what its comment says past the class first declaring it.
     */
    @Serializable
    data class UnfilledSlot(
        val name: String,
        val slot: VirtualSlot,
        val note: String? = null,
        /** The class that first declares [slot] ([VirtualSlots.introducedBy]). */
        val introducedBy: List<String>? = null,
        /** Where [slot]'s pointer is, in its table ([VirtualSlots.pfn]). */
        val entry: Address? = null,
    )

    enum class MemberKind {
        /**
         * A table of virtual function pointers: our `vftable` / `internal_vftable` / `vftable_for_<Base>`, and their
         * `construction-` spellings.
         */
        VFTABLE,

        /**
         * A whole Itanium vtable, header first, its vftables labelled apart: the demangler's `vtable` (`_ZTV`)
         * and `construction-vtable` (`_ZTC`), and our `internal_` spellings.
         */
        VTABLE,

        /** An Itanium VTT (`_ZTT`), the vtable pointers a class's structors hand its bases. */
        VTT,

        /**
         * A construction vtable (`_ZTC`) that a base's structors use inside the class: the group's
         * `construction-vtable` label, in a `<Base>-in-<Class>` namespace beside the class.
         */
        CONSTRUCTION_VTABLE,

        /**
         * A vftable of a [CONSTRUCTION_VTABLE]: `construction-vftable`, or `construction-vftable_for_<Base>` once the
         * group has several.
         */
        CONSTRUCTION_VFTABLE,

        /**
         * A run-time type information object: an Itanium `typeinfo` (`_ZTI`) or `typeinfo-name` (`_ZTS`), an MSVC
         * `RTTI_` record or the meta pointer before a vftable. Any other Itanium special name too, such as a guard
         * variable (`_ZG`).
         */
        RTTI,
        FUNCTION,
        THUNK,

        /** Any other label: a static data member, by the debug info's word or not. */
        LABEL,
    }

    /** A class deriving from another, by the base clause naming that other. */
    data class Derived(val cls: ClassView, val clause: BaseRef)

    @Serializable
    data class ClassView(
        /** Its [GhidraClass] namespace's id. */
        val id: Long,
        /** That namespace's path, outermost first. */
        val path: List<String>,
        val origin: Origin,
        /** Where its primary `vftable` label sits, for a polymorphic class. */
        val vftable: Address?,
        val vftableStructId: Long?,
        /** Its `_ZTI` typeinfo object or MSVC type descriptor, when the binary has one. */
        val typeinfo: Address?,
        /** The struct laid for it, by datatype id, and its name (shorter, once typedef shortening ran). */
        val structId: Long?,
        val structName: String?,
        /**
         * A slot of any of its vftables holds `__cxa_pure_virtual` (gcc 2.x: `__pure_virtual`, MSVC: `_purecall`).
         * A slot holding `__cxa_deleted_virtual` doesn't count.
         */
        val isAbstract: Boolean,
        /**
         * Its functions and labels: vftables first, then the whole vtables, VTTs and RTTI, then the virtual functions,
         * then the constructors and destructors, then the rest by name.
         */
        val members: List<Member>,
        /** Its direct bases, in declaration order. */
        val bases: List<BaseRef>,
        /** Its size, as its struct has it, while that struct is not an empty stub. */
        val size: Long? = null,
        /** The slots of its vftables a base's function fills, in slot order, each function once. */
        val inherited: List<InheritedSlot> = emptyList(),
        /** The slots of its vftables that hold no function, in slot order ([UnfilledSlot]). */
        val unfilled: List<UnfilledSlot> = emptyList(),
        /** Its bases are set by hand ([ghicpp.ClassHierarchyRecords.EDITS]), over whatever its origin says. */
        val basesEdited: Boolean = false,
    ) {
        val name: String get() = path.last()
        val qualifiedName: String get() = path.joinToString("::")

        /** Where a double-click goes: the vtable, else the typeinfo. */
        val address: Address? get() = vftable ?: typeinfo

        override fun toString() = qualifiedName
    }

    private val byId by lazy { classes.associateBy { it.id } }

    operator fun get(id: Long): ClassView? = byId[id]

    /** The class [base] names, when the program has one. */
    operator fun get(base: BaseRef): ClassView? = base.targetId?.let(byId::get)

    private val derived by lazy {
        classes.flatMap { cls -> cls.bases.mapNotNull { b -> this[b]?.let { it.id to Derived(cls, b) } } }
            .groupBy({ it.first }, { it.second })
            .mapValues { (_, list) -> list.sortedBy { it.cls.qualifiedName } }
    }

    /** The classes that name [cls] as a direct base, each with that base clause. */
    fun derivedOf(cls: ClassView): List<Derived> = derived[cls.id].orEmpty()

    /** [cls]'s bases, theirs after them, each once. */
    fun ancestorsOf(cls: ClassView): Sequence<ClassView> = sequence {
        val seen = mutableSetOf(cls.id)
        var level = cls.bases.mapNotNull(::get).filter { seen.add(it.id) }
        while (level.isNotEmpty()) {
            yieldAll(level)
            level = level.flatMap { it.bases.mapNotNull(::get) }.filter { seen.add(it.id) }
        }
    }

    /** The classes deriving from [cls], directly or through others, each once. */
    fun descendantsOf(cls: ClassView): Sequence<ClassView> = sequence {
        val seen = mutableSetOf(cls.id)
        var level = derivedOf(cls).map { it.cls }.filter { seen.add(it.id) }
        while (level.isNotEmpty()) {
            yieldAll(level)
            level = level.flatMap { c -> derivedOf(c).map { it.cls } }.filter { seen.add(it.id) }
        }
    }

    /**
     * The virtual function [member] of [cls] overrides: the nearest base's (bases in declaration order,
     * level by level) that is virtual and shares its name, parameters and cv-qualifiers, or for a
     * destructor that base's destructor. Of a ctor or dtor's variants, the same variant. Null for
     * anything but a function, and for one that overrides nothing.
     */
    fun overridden(cls: ClassView, member: Member): Member? {
        if (member.kind != MemberKind.FUNCTION) return null
        val isDestructor = member.name == "~${cls.name}"
        val seen = mutableSetOf(cls.id)
        var level = cls.bases.mapNotNull(::get).filter { seen.add(it.id) }
        while (level.isNotEmpty()) {
            for (base in level) {
                val name = if (isDestructor) "~${base.name}" else member.name
                val matches = base.members.filter {
                    it.kind == MemberKind.FUNCTION && it.name == name && it.attrs?.virt == VirtKind.VIRTUAL &&
                        it.parameters == member.parameters && it.attrs.isConst == member.attrs?.isConst &&
                        it.attrs.isVolatile == member.attrs.isVolatile
                }
                (matches.firstOrNull { it.variants.any(member.variants::contains) } ?: matches.firstOrNull())
                    ?.let { return it }
            }
            level = level.flatMap { it.bases.mapNotNull(::get) }.filter { seen.add(it.id) }
        }
        return null
    }

    /** No base the program has a class for: a root of the inverted tree. */
    fun isBasal(cls: ClassView) = cls.bases.none { this[it] != null }

    /**
     * Nothing to show but the name: no member, vtable, typeinfo, base or derived class. Mostly what g++
     * makes of a C struct or an SGI STL tag (`tm`, `__type_traits<bool>`): a class whose implicit
     * members it never emitted.
     */
    fun isEmpty(cls: ClassView) = cls.members.isEmpty() && cls.vftable == null && cls.typeinfo == null &&
        cls.bases.isEmpty() && derivedOf(cls).isEmpty()

    companion object {
        /**
         * [program]'s classes. Throws [ghidra.util.exception.CancelledException] once [monitor] is cancelled.
         * Without [members], each class has no members, inherited or unfilled slots: only its bases, vftables
         * and struct. Reading every method's prototype is most of the cost on a program with thousands.
         */
        fun of(program: Program, monitor: TaskMonitor = TaskMonitor.DUMMY, members: Boolean = true): ClassHierarchy =
            Builder(program, monitor, members).build()
    }

    private class Builder(val program: Program, val monitor: TaskMonitor, val withMembers: Boolean) {
        val symtab: SymbolTable = program.symbolTable
        val record = program.readClassRecord().orEmpty()
        val rtti = TypeinfoReader(program)
        val edits = program.readClassEdits()

        // The installed source other than the RTTI, such as a debug-info import, that wrote the class record.
        val describer = ClassRecordSource.describing(program)

        // `_ZTI` objects by the class they describe, off the mangled label or, once Ghidra's demangler
        // ran, its `typeinfo` label in the class's namespace.
        val typeinfoByClass: Map<List<String>, Address> by lazy {
            buildMap {
                for (sym in symtab.symbolIterator) {
                    if (!sym.isTypeinfo) continue
                    val cls = sym.typeinfoClass ?: continue
                    putIfAbsent(cls.nameSegments, sym.address)
                }
            }
        }

        // MSVC type descriptors, which the RTTI analyzer labels in the class's namespace. Never read as an
        // Itanium typeinfo: their bases are the class record's.
        val typeDescriptorByClass: Map<List<String>, Address> by lazy {
            symtab.getSymbols(Msvc.TYPE_DESCRIPTOR).seq
                .filterNot { it.parentNamespace.isGlobal || it.isExternal }
                .associate { it.parentNamespace.path to it.address }
        }

        fun build(): ClassHierarchy {
            // A class the program imports from has its namespace under the library too, by the same path
            // less the library's name: one class, its imports folded into the one the program defines.
            val twins = classNamespaces().groupBy { it.path }
            val canonical = twins.values.associateBy { group -> group.firstOrNull { !it.isExternal } ?: group.first() }
            val idOf = canonical.flatMap { (ns, group) -> group.map { it.id to ns.id } }.toMap()
            val byPath = canonical.keys.associateBy { it.path }
            val classes = canonical.entries.monitored(monitor, "Building class hierarchy").map { (ns, group) ->
                val vftableLabel = primaryVftableLabel(ns)
                val vftable = vftableLabel?.address
                val path = ns.path
                val typeinfo = typeinfoByClass[path]
                val typeDescriptor = typeDescriptorByClass[path]
                val struct = structOf(ns)
                val vftableStruct = vftableStructOf(ns, vftableLabel)
                val rttiAbi = Msvc.takeIf { typeDescriptor != null } ?: Itanium.takeIf { typeinfo != null }
                val origin = when {
                    typeDescriptor != null && ns.id in record -> Origin.MSVC_RTTI
                    record[ns.id]?.archive != null -> Origin.ARCHIVE
                    ns.id in record && describer != null -> Origin.described(describer.name)
                    typeinfo != null && ns.id in record -> Origin.ITANIUM_RTTI
                    ns.id in record -> Origin.INFERRED
                    typeinfo != null -> Origin.SWEPT_RTTI
                    vftable != null -> Origin.SWEPT
                    ns.isExternal -> Origin.LIBRARY
                    else -> Origin.NAMESPACE_ALONE
                }
                ClassView(
                    id = ns.id,
                    path = path,
                    origin = origin,
                    vftable = vftable,
                    vftableStructId = vftableStruct?.let(program.dataTypeManager::getID)?.takeIf { it >= 0 },
                    typeinfo = typeinfo ?: typeDescriptor,
                    structId = struct?.let(program.dataTypeManager::getID)?.takeIf { it >= 0 },
                    structName = struct?.name,
                    isAbstract = ns.vftables.any { (addr, _) -> hasPureVirtualSlot(addr, rttiAbi) },
                    members = if (withMembers) membersOf(ns, group - ns) else emptyList(),
                    bases = basesOf(ns, typeinfo, idOf) { path -> byPath[path]?.id },
                    size = struct?.takeUnless { it.isZeroLength }?.length?.toLong(),
                    basesEdited = ns.id in edits,
                )
            }
            val built = ClassHierarchy(classes.sortedBy { it.qualifiedName }.toList())
            return when {
                withMembers -> ClassHierarchy(
                    VirtualSlots(program, built).run {
                        built.classes.monitored(monitor, "Building class hierarchy slots").map {
                            it.withSlots()
                        }.toList()
                    },
                )

                else -> built
            }
        }

        fun basesOf(ns: GhidraClass, typeinfo: Address?, classIds: Map<Long, Long>, idOf: (List<String>) -> Long?) =
            (edits[ns.id] ?: record[ns.id])?.bases?.map { base ->
                val name = base.namespaceId?.let { symtab.getSymbol(it)?.asNamespace()?.qualifiedName }
                    ?: base.name ?: "?"
                BaseRef(name, base.namespaceId?.let(classIds::get), base)
            } ?: typeinfo?.let(rtti::basesOf).orEmpty().map {
                BaseRef(it.className, idOf(it.className.nameSegments), it)
            }

        fun classNamespaces(): Sequence<GhidraClass> = symtab.classNamespaces.asSequence()

        // The primary: `vftable` while the class has one table, else whichever `vftable_for_<Base>` it is.
        fun primaryVftableLabel(ns: Namespace): Symbol? = ns.children
            .filter { ClassNaming.isClassVftableLabel(it.name) }
            .firstOrNull { it.isPrimaryVftable() }

        // By the id the import recorded: typedef shortening may have renamed it, or it sits under a CU's
        // category (crypto_mi's `/dll.cpp/multi/ECP`), and Ghidra's lookup goes by name and scope.
        fun structOf(ns: GhidraClass): Structure? =
            (record[ns.id] ?: edits[ns.id])?.structId?.let(program.dataTypeManager::getDataType) as? Structure
                ?: VariableUtilities.findExistingClassStruct(ns, program.dataTypeManager)

        // Renamed once the class has several, so found off its label rather than by `<Class>_vftable`.
        fun vftableStructOf(ns: GhidraClass, label: Symbol?): Structure? = label?.vftableStruct()
            ?: program.dataTypeManager.getDataType(ClassNaming.vftablePath(ns)) as? Structure

        val construction by lazy { program.constructionNamespaces() }

        val vtts by lazy { program.vttReader() }

        // A program with MSVC RTTI, whose class pass names its structors `Foo`, `~Foo` and the deleting ones.
        val isMsvc by lazy { typeDescriptorByClass.isNotEmpty() }

        /** [ns]'s members, and its [imports]: the same class's namespaces under the libraries it's imported from. */
        fun membersOf(ns: Namespace, imports: List<Namespace> = emptyList()): List<Member> {
            val slots by lazy { ns.slots() }
            val virtuals by lazy { slots.keys + ns.constructionSlotTargets(construction) }
            val (symbols, aliases) = (listOf(ns) + imports).flatMap { it.children }
                .withoutRepeats { it.labelKind() == MemberKind.LABEL }
            val members = symbols.mapNotNull { sym ->
                when (sym.symbolType) {
                    SymbolType.FUNCTION -> (sym.`object` as? Function)?.let { fn ->
                        val kind = if (fn.isThunk || fn.isThunkLinkage()) MemberKind.THUNK else MemberKind.FUNCTION
                        Member(
                            sym.name,
                            sym.address,
                            kind,
                            fn.getPrototypeString(false, false),
                            fn.params,
                            // A class pass's placement and a guess state no attributes of their own.
                            attrs = program.memberAttrs(sym.address)
                                ?.takeIf { it.source != SourceType.ANALYSIS && it.source != SourceType.DEFAULT }
                                ?: fn.derivedAttrs(virtuals),
                            variants = symtab.getSymbols(sym.address).mapNotNull { ItaniumStructor.of(it.name) }
                                .distinct().sorted(),
                            msvcStructor = symtab.msvcStructorOf(sym, ns, isMsvc),
                            symbolId = sym.id,
                            library = sym.library,
                            aliases = aliases[sym.address].orEmpty(),
                            slot = slots[sym.address],
                        )
                    }

                    SymbolType.LABEL -> sym.labelKind().let { kind ->
                        val attrs = program.memberAttrs(sym.address)
                            ?: MemberAttrs(virt = VirtKind.STATIC).takeIf { kind == MemberKind.LABEL }
                        Member(
                            sym.name,
                            sym.address,
                            kind,
                            attrs = attrs,
                            symbolId = sym.id,
                            library = sym.library,
                            aliases = aliases[sym.address].orEmpty().takeIf { kind == MemberKind.LABEL }.orEmpty(),
                            vtt = if (kind == MemberKind.VTT) vtts.vttAt(sym.address)?.words.orEmpty() else emptyList(),
                        )
                    }

                    else -> null
                }
            }
            // gcc >= 3 emits a ctor or dtor once per variant (complete, base, deleting), and the debug info names
            // one; the others are the same member. Only these: `f()` and `f() const` share parameters.
            val structors = setOf(ns.name, "~${ns.name}")
            val stated = members.filter { it.name in structors && it.attrs?.access != null }
                .associateBy { it.name to it.parameters }
            val filled = members.map { m ->
                stated[m.name to m.parameters]?.takeIf { m.attrs?.access == null }?.let { m.copy(attrs = it.attrs) }
                    ?: m
            }
            val constructionTables = ns.constructionVtableLabels(construction).map { (table, sym) ->
                Member("$table::${sym.name}", sym.address, sym.constructionKind, symbolId = sym.id)
            }
            val overloaded = filled.filter { it.parameters != null }.groupingBy { it.name }.eachCount()
                .filterValues { it > 1 }.keys
            // A label that shares a function's name, as a virtual thunk's demangled name does, overloads nothing.
            val marked = filled.map { it.copy(isOverloaded = it.name in overloaded && it.parameters != null) }
            return (marked + constructionTables).sortedWith(memberOrder(ns.name))
        }

        /**
         * With no signature yet (a laid class's functions, before the demangler analyzer applied one),
         * the parameters its mangled name declares, off the linkage label beside it.
         */
        val Function.params: String get() = (
            symtab.takeIf { signatureSource == SourceType.DEFAULT && parameterCount == 0 }
                ?.getSymbols(entryPoint)?.firstNotNullOfOrNull { Demangler.of(it.name) as? DemangledFunction }
                ?.paramTypes
                ?.filterNot { it.isVoid && it.pointerLevels == 0 && !it.isReference }
                ?.map { it.signature }
                ?: parameters.filterNot { it.isInjected || it.name in IMPLICIT_PARAMS }.map { it.dataType.displayName }
            ).let { types -> (if (hasVarArgs()) types + "..." else types).joinToString(", ", "(", ")") }

        /** The external library an imported symbol comes from. */
        val Symbol.library: String? get() = takeIf { it.isExternal }?.let {
            program.externalManager.getExternalLocation(it)?.libraryName
        }

        /** A this-adjusting thunk by its linkage name, gcc 2.x or Itanium. */
        fun Function.isThunkLinkage() = symtab.getSymbols(entryPoint).any { CxxAbi.looksLikeThunk(it.name) }

        /**
         * What the program shows of a member function the debug info doesn't describe: its cv-qualifiers off its
         * mangled name (Itanium `_ZNK…`/`_ZNV…`, gcc 2.x `__C…`, MSVC `?…`), virtual when one of its class's
         * vtables holds it ([virtuals]). An MSVC name also says its access, and virtual or static: an
         * imported one's is the name it was imported by.
         */
        fun Function.derivedAttrs(virtuals: Set<Address>): MemberAttrs {
            val names = symtab.getSymbols(entryPoint).map { it.name } +
                listOfNotNull(externalLocation?.originalImportedName)
            val msvc = names.firstNotNullOfOrNull { Demangler.ofMsvc(it) as? DemangledFunction }
            val demangled = msvc ?: names.firstNotNullOfOrNull { Demangler.of(it) as? DemangledFunction }
            // Ghidra's GNU parser flags a trailing const but not volatile, so read both off the text.
            val qualifiers = demangled?.originalDemangled?.substringAfterLast(')').orEmpty().split(' ')
            val virt = when {
                entryPoint in virtuals || msvc?.isVirtual == true -> VirtKind.VIRTUAL
                msvc?.isStatic == true -> VirtKind.STATIC
                msvc != null -> VirtKind.NORMAL
                else -> null
            }
            return MemberAttrs(
                access = msvc?.visibility?.let { v -> Access.entries.firstOrNull { it.name.equals(v, true) } },
                virt = virt,
                isConst = "const" in qualifiers,
                isVolatile = "volatile" in qualifiers,
            )
        }

        /** A label's kind by its demangled name, else by the first mangled name at its address. */
        fun Symbol.labelKind(): MemberKind {
            val (abi, mangled) = (sequenceOf(this) + symtab.getSymbols(address).asSequence())
                .firstNotNullOfOrNull { CxxAbi.mangledBy(it.name)?.to(it.name) } ?: (null to name)
            val special = (abi as? Itanium)?.specialName(mangled)
            return when {
                name.startsWith(MSVC_RTTI_PREFIX) || name == Msvc.VFTABLE_META_PTR -> MemberKind.RTTI
                ClassNaming.isVftableLabel(name) -> MemberKind.VFTABLE
                name == VTT || mangled.startsWith(VTT_PREFIX) -> MemberKind.VTT
                name in VTABLE_LABELS || special == SpecialName.VTABLE -> MemberKind.VTABLE
                name in RTTI_LABELS || special != null -> MemberKind.RTTI
                else -> MemberKind.LABEL
            }
        }

        // A class's RTTI names its tables' ABI before their labels do: an MSVC type descriptor, an Itanium typeinfo.
        // A deleted virtual's stub doesn't make its class abstract: the class can still be instantiated.
        fun hasPureVirtualSlot(vftable: Address, known: CxxAbi? = null): Boolean {
            val abi = known ?: CxxAbi.ofVftable(program, vftable)
            return program.slotTargets(vftable).any {
                program.holdsPureVirtualStub(it) { n -> abi.isPureVirtualStub(n) && !abi.isDeletedVirtualStub(n) }
            }
        }
    }
}

// What Ghidra's RTTI analyzer labels each MSVC RTTI record: `RTTI_Type_Descriptor`, `RTTI_Base_Class_Array`…
private const val MSVC_RTTI_PREFIX = "RTTI_"

/** Which MSVC structor [sym] is in [ns]: off a mangled name at it, else, in an MSVC program, its own name. */
private fun SymbolTable.msvcStructorOf(sym: Symbol, ns: Namespace, isMsvc: Boolean): MsvcStructor? =
    getSymbols(sym.address).firstNotNullOfOrNull { MsvcStructor.ofMangled(it.name) }
        ?: MsvcStructor.ofName(sym.name, ns.name).takeIf { isMsvc }

// Vftables, then the whole vtables, VTTs and RTTI, then the virtual functions by slot, then the constructors and the
// destructors of the class [className], then the rest, functions and labels mixed, by name, as the Symbol Tree.
private fun memberOrder(className: String): Comparator<ClassHierarchy.Member> {
    fun ClassHierarchy.Member.isVirtual() = slot != null || attrs?.virt == VirtKind.VIRTUAL
    fun ClassHierarchy.Member.structorRank() = when (name) {
        className -> 0
        "~$className" -> 1
        else -> (variants.firstOrNull() ?: msvcStructor)?.let { if (it.isDestructor) 1 else 0 } ?: 2
    }
    return compareBy<ClassHierarchy.Member>(
        { minOf(it.kind, ClassHierarchy.MemberKind.FUNCTION) },
        { !it.isVirtual() },
        // A virtual destructor keeps its slot's place.
        { if (it.isVirtual()) 0 else it.structorRank() },
    )
        // Virtual by the debug info with no slot found: after those with one.
        .thenBy(nullsLast()) { it.slot }
        .thenBy { it.name }
        .thenBy { it.parameters }
        .thenBy { it.variants.firstOrNull() }
        .thenBy { it.label }
        .thenBy { it.address }
}

/** The kind of a label in a `<Base>-in-<Class>` namespace: one of its vftables, or the group itself. */
private val Symbol.constructionKind get() = when {
    ClassNaming.isVftableLabel(name) -> ClassHierarchy.MemberKind.CONSTRUCTION_VFTABLE
    else -> ClassHierarchy.MemberKind.CONSTRUCTION_VTABLE
}

// The demangler's labels for Itanium special names, for when only those are left (the mangled names go
// through [Itanium.specialName]). A static data member (`_ZN…E`)
// stays a plain label.
private val VTABLE_LABELS = setOf(
    ClassNaming.vtableLabel(internal = false),
    ClassNaming.vtableLabel(internal = true),
    ClassNaming.vtableLabel(internal = true, construction = true),
    "construction-vtable",
)
private const val VTT = "VTT"
private const val VTT_PREFIX = "_ZTT"

internal val RTTI_LABELS = setOf(ClassNaming.TYPEINFO, "typeinfo-name")

/** The parameters gcc adds to a constructor or destructor, which its debug info lists as `this` is listed. */
private val IMPLICIT_PARAMS = Itanium.VTT_PARAMS + Gcc2.IN_CHARGE

/**
 * These symbols less the labels that only spell again a member they sit on: a function's mangled
 * linkage name beside it, or a static member's second label, where its primary label, else its
 * unmangled one, stands for it. [isMember] picks the labels that are members: vtables and other ABI
 * objects stay, each its own member. With the names left out, by the address they sit at.
 */
private fun List<Symbol>.withoutRepeats(isMember: (Symbol) -> Boolean): Pair<List<Symbol>, Map<Address, List<String>>> {
    val functions = filter { it.symbolType == SymbolType.FUNCTION }.mapTo(HashSet()) { it.address }
    val labels = filter { it.symbolType == SymbolType.LABEL && isMember(it) }
    val repeats = labels.groupBy { it.address }.flatMap { (at, group) ->
        if (at in functions) return@flatMap group
        val kept = group.firstOrNull { it.isPrimary }
            ?: group.firstOrNull { CxxAbi.mangledBy(it.name) == null } ?: group.first()
        group - kept
    }.toSet()
    return filterNot { it in repeats } to repeats.groupBy({ it.address }, { it.name })
}

/**
 * The functions a vftable slot holds that no class has, where they are: each class holding one shows it
 * inherited from nowhere ([ClassHierarchy.InheritedSlot.ownerPath] empty). A folded stub
 * ([ClassHierarchy.InheritedSlot.folded]) is left out: no one class has it. What remains is how far the bases
 * recovered fall short of telling which class introduced each virtual function.
 */
fun ClassHierarchy.unattachedVirtuals(): Set<Address> =
    classes.flatMap { it.inherited }.filter { it.ownerPath.isEmpty() && !it.folded }.mapTo(sortedSetOf()) { it.address }

/**
 * Names each folded stub ([ClassHierarchy.InheritedSlot.folded]) that Ghidra named by default
 * `STUB_<address>`, so it reads as one in every class holding it. Returns how many it named.
 */
fun ClassHierarchy.nameFoldedStubs(program: Program): Int =
    classes.flatMap { it.inherited }.filter { it.folded }.mapTo(sortedSetOf()) { it.address }.count { at ->
        val func = program.functionManager.getFunctionAt(at)
        func?.symbol?.source == SourceType.DEFAULT &&
            runCatching { func.setName("${ClassNaming.STUB_PREFIX}$at", SourceType.ANALYSIS) }.isSuccess
    }
