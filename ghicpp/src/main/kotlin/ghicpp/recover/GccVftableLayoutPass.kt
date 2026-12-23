package ghicpp.recover

import ghicpp.*
import ghicpp.ClassNaming.CONSTRUCTION_INFIX
import ghicpp.abi.VftableBuilder
import ghicpp.abi.definedVtableRecord
import ghicpp.abi.isVtableClaimed
import ghicpp.abi.itanium.*
import ghicpp.abi.slots
import ghicpp.hierarchy.typeAndCommentSlots
import ghidra.program.model.address.Address
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.data.Structure
import ghidra.program.model.data.StructureDataType
import ghidra.program.model.listing.CommentType
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.Namespace
import ghidra.program.model.symbol.SourceType
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink
import ghidrakt.diagnose.DummySink
import ghidrakt.options.BoolOption
import ghidrakt.options.get
import ghidrakt.options.set

/**
 * Lays the vtables no class claimed ([isVtableClaimed]), Itanium's and gcc 2.x's, typed off the functions
 * their slots point at, through a [VftableBuilder]. Needs only symbols and memory, so
 * [ghicpp.analyzers.GccVftableLayoutAnalyzer] lays vftables with or without debug info.
 */
class GccVftableLayoutPass(
    private val registry: DtmRegistry,
    private val program: Program,
    sink: DiagnosticSink = DummySink,
) : DiagnosticSink by sink {
    private val builder = VftableBuilder(registry, program, sink)
    private val symtab = program.symbolTable
    private val dtm = program.dataTypeManager

    companion object {
        /** A laid table's label source, below the import's, so a class can still claim it ([isVtableClaimed]). */
        private val LAYOUT_SOURCE = SourceType.ANALYSIS

        val VFTABLES_LAID = BoolOption("Vtables Swept", "Vtables no class claimed already laid.", false)

        /** Whether the layout pass ran since a class pass last claimed tables. */
        val Program.areVftablesLaid get() = this[VFTABLES_LAID]

        /** Set [value] false once a class pass claims tables, so the next run looks again. */
        fun Program.markVftablesLaid(value: Boolean = true) {
            this[VFTABLES_LAID] = value
        }
    }

    /**
     * Lays every vtable no class claimed, mostly those of libraries linked without debug info, then the gcc 2.x
     * secondaries, construction vtables and VTTs. The slots are named and typed after their targets alone,
     * and no class struct is made. Returns how many primary vtables it laid, and marks the program laid.
     */
    fun run(monitor: TaskMonitor): Int = builder.namingTables {
        // Laid in one batch of table renames; the slot pass then finds every table under its final name.
        layPrimaries(monitor).also {
            layUntaggedGcc2Secondaries(monitor)
            layConstructionVtables(monitor)
            layVtts(monitor)
        }
    }.also {
        program.typeAndCommentSlots(this, monitor)
        program.markVftablesLaid()
    }

    private fun unclaimedVtables(monitor: TaskMonitor) = symtab.allSymbols(monitor, "Finding vtables no class claimed")
        .mapNotNull { it.definedVtableRecord() }
        .distinctBy { (_, record) -> record.address }
        .filterNot { (_, record) -> program.isVtableClaimed(record) }

    /** Lays the primary vtables no class claimed, and the secondaries that follow each. Returns how many. */
    private fun layPrimaries(monitor: TaskMonitor): Int = unclaimedVtables(monitor).toList()
        .monitored(monitor, "Laying vtables no class claimed")
        .count { (qualified, record) ->
            val targets = record.slots(program)
            if (targets.isEmpty()) {
                degradation("vftable-laid-empty", qualified, "no function pointers", record.addressPoint)
                return@count false
            }
            // The class of its demangled `vtable` label, which an import may have given a shortened name.
            val labelled = labelledClass(record.address)
            val leaf = labelled?.name ?: canonTemplateName(qualified.leafName)
            val ns = labelled ?: symtab.buildClassNamespaces(qualified.nameSegments)
            val path = ClassNaming.vftablePath(ns, leaf)
            val vftable = registry.getOrRegister<Structure>(path) {
                StructureDataType(path.categoryPath, path.dataTypeName, 0, dtm)
            }
            // Slots the debug info typed, for a class whose vtable they couldn't place, beat any read off targets.
            if (vftable.numComponents == 0) {
                builder.addSlots(vftable, path.categoryPath, targets, record.abi)
                vftable.describeVxTable(leaf, ClassNaming.VFTABLE, record.abi.primaryVptrOffset)
            }

            val addressPoint = builder.lay(record, vftable, ns, source = LAYOUT_SOURCE)
            debug("vtable-reconstructed", "${targets.size} slot(s) typed from targets", addressPoint, qualified)
            // gcc 2.x's secondaries have symbols of their own, laid by [layUntaggedGcc2Secondaries].
            if (record.abi.secondariesFollowPrimary) builder.laySecondaries(record, vftable, leaf, ns, LAYOUT_SOURCE)
            true
        }

    /** Lays the gcc 2.x secondaries of classes without debug info, which have symbols of their own. */
    private fun layUntaggedGcc2Secondaries(monitor: TaskMonitor) {
        monitor.message = "Laying secondary and construction vtables, and VTTs"
        // gcc 2.x secondaries of classes without debug info, untagged: there is no class struct to find a vptr in.
        for (cls in builder.gcc2SecondaryVtables.keys) {
            builder.layGcc2Secondaries(
                cls,
                canonTemplateName(cls.leafName),
                symtab.buildClassNamespaces(cls.nameSegments),
                null,
                LAYOUT_SOURCE,
            )
        }
    }

    /** The class namespace the demangled `vtable` label at [addr] sits in, if any. */
    private fun labelledClass(addr: Address): Namespace? = symtab.getSymbols(addr)
        .firstOrNull { it.name == ClassNaming.VTABLE && it.parentNamespace is GhidraClass }?.parentNamespace

    /**
     * Lays every construction vtable group (`_ZTC`, ABI §2.6.4), the vtables a base's constructor uses inside
     * a class with virtual bases: `_ZTC7Diamond0_4Left` is Left's in a Diamond. It is laid like a primary
     * `_ZTV` group, its labels in a `Left-in-Diamond` namespace beside Diamond, which is no class.
     */
    private fun layConstructionVtables(monitor: TaskMonitor = TaskMonitor.DUMMY) {
        val groups = symtab.symbolIterator.filter { looksLikeZtc(it.name) }.distinctBy { it.address }
        for (sym in groups.monitored(monitor, "Laying construction vtables")) {
            val (base, derived) = constructionOwner(sym.name) ?: continue
            val ns = constructionNamespace(base, derived)
            val plate = "Construction vtable for $base in $derived"
            dropMisfiledLabels(sym.address, ns)
            val record = Itanium.recordAt(program, sym.address).copy(construction = true)
            val targets = record.slots(program)
            val path = ClassNaming.vftablePath(ns)
            // A base with no virtuals of its own (`Left`) has a header and no slots: nothing to type.
            val vftable = targets.takeIf { it.isNotEmpty() }?.let {
                registry.getOrRegister<Structure>(path) {
                    StructureDataType(path.categoryPath, path.dataTypeName, 0, dtm)
                }.also { vftable ->
                    if (vftable.numComponents == 0) {
                        builder.addSlots(vftable, path.categoryPath, targets, Itanium)
                        vftable.describeVxTable(ns.name, ClassNaming.vftableLabel(false, construction = true), 0L)
                    }
                }
            }
            val at = builder.lay(record, vftable, ns, source = LAYOUT_SOURCE, plate = plate)
            debug("vtable-construction", "${ns.qualifiedName}: ${targets.size} slot(s)", at)
            builder.laySecondaries(record, vftable, ns.name, ns, LAYOUT_SOURCE, plate)
        }
    }

    /**
     * Deletes the labels at [at] that the demangler filed under a namespace it split from `A::B-in-A::C`, and the
     * namespaces they leave empty. [ns] gets the same labels, in the namespace beside the derived class.
     */
    private fun dropMisfiledLabels(at: Address, ns: Namespace) {
        fun isMisfiled(scope: Namespace) = scope != ns && scope.path.any { CONSTRUCTION_INFIX in it }
        for (sym in symtab.getSymbols(at).filter { isMisfiled(it.parentNamespace) }) {
            val scopes = generateSequence(sym.parentNamespace) { it.parentNamespace }.takeWhile(::isMisfiled).toList()
            debug("vtable-construction-misfiled", sym.getName(true), at)
            sym.delete()
            scopes.asSequence().takeWhile { it.children.none() }.forEach { it.symbol.delete() }
        }
    }

    /**
     * Deletes the labels at [at] that the demangler filed under a namespace it split from `A::B-in-A::C`, and the
     * namespaces they leave empty. [ns] gets the same labels, in the namespace beside the derived class.
     */
    private fun dropMisfiledLabels(at: Address, ns: Namespace) {
        fun isMisfiled(scope: Namespace) = scope != ns && scope.path.any { CONSTRUCTION_INFIX in it }
        for (sym in symtab.getSymbols(at).filter { isMisfiled(it.parentNamespace) }) {
            val scopes = generateSequence(sym.parentNamespace) { it.parentNamespace }.takeWhile(::isMisfiled).toList()
            debug("vtable-construction-misfiled", sym.getName(true), at)
            sym.delete()
            scopes.asSequence().takeWhile { it.children.none() }.forEach { it.symbol.delete() }
        }
    }

    /**
     * Lays every VTT (`_ZTT`, ABI §2.6.2) as pointers, each commented with the vtable it points into
     * ([VttReader]): `construction vtable for Left-in-Diamond`. One that doesn't match its typeinfo is left
     * alone, and so is a word already covered, which a vftable the debug info typed running long can do.
     */
    private fun layVtts(monitor: TaskMonitor = TaskMonitor.DUMMY) {
        val names = symtab.symbolIterator.mapNotNull { sym ->
            typeinfoTypeOf(sym.name)?.let { sym.address to it }
        }.toMap()
        val dynamic = symtab.symbolIterator.filter { Itanium.looksLikeVtable(it.name) || looksLikeZtc(it.name) }
            .mapNotNullTo(HashSet()) { Itanium.recordAt(program, it.address).rttiOf(program) }
        val reader = VttReader(program, TypeinfoReader(program), names, dynamic)
        for (sym in symtab.symbolIterator.filter { looksLikeZtt(it.name) }.distinctBy { it.address }
            .monitored(monitor, "Laying VTTs")) {
            val vtt = reader.vttAt(sym.address) ?: run {
                debug("vtt-unread", sym.name, sym.address)
                continue
            }
            for (word in vtt.words) {
                val laid = program.listing.getDefinedDataContaining(word.address)
                if (laid == null || (laid.isPointer && laid.address == word.address)) {
                    program.forceCreateData(word.address, PointerDataType(dtm))
                } else {
                    degradation("vtt-overlapped", sym.name, "${laid.dataType.name} at ${laid.address}", word.address)
                }
                program.listing.setComment(word.address, CommentType.EOL, word.comment)
            }
            debug("vtt-laid", "${sym.name}: ${vtt.words.size} word(s)", sym.address)
        }
    }

    /** The base and the derived class of the construction vtable [ztc], as its demangled owner spells them. */
    private fun constructionOwner(ztc: String): Pair<String, String>? =
        Demangler.of(ztc)?.namespace?.namespaceString?.split(CONSTRUCTION_INFIX, limit = 2)
            ?.takeIf { it.size == 2 }?.let { it[0] to it[1] }

    /**
     * The `<Base>-in-<Derived>` namespace beside the [derived] class that a construction vtable's labels go in. Not
     * the demangler's, which splits `A::B-in-A::C` at every `::`.
     */
    private fun constructionNamespace(base: String, derived: String): Namespace {
        val cls = symtab.buildClassNamespaces(derived.nameSegments, LAYOUT_SOURCE)
        val name = "${canonTemplateName(base.leafName)}$CONSTRUCTION_INFIX${cls.name}"
        return symtab.getNamespace(name, cls.parentNamespace)
            ?: symtab.createNameSpace(cls.parentNamespace, name, LAYOUT_SOURCE)
    }
}
