package ghicpp.abi

import ghicpp.ClassNaming
import ghicpp.ClassNaming.CONSTRUCTION_INFIX
import ghicpp.CxxAbi
import ghicpp.VtableRecord
import ghicpp.abi.msvc.msvcSubobjectOffset
import ghicpp.neverReturns
import ghidra.program.model.address.Address
import ghidra.program.model.data.Structure
import ghidra.program.model.listing.Data
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.Namespace
import ghidra.program.model.symbol.SourceType
import ghidra.program.model.symbol.Symbol
import ghidra.program.model.symbol.SymbolType
import ghidrakt.*

// A class's vftables as laid and labelled, read back: which label is the primary, the struct over each, where
// each one's slots are, and which functions the linker folded across them. [VftableBuilder] lays and labels them.

/**
 * Whether [this], one of a class's vftable labels, marks its primary table. Once there are several, the
 * record says: an Itanium primary's header is `vtable`, not `internal_vtable`; a gcc 2.x primary has its
 * class's own `_vt` symbol; an MSVC one's complete object locator gives offset 0.
 */
fun Symbol.isPrimaryVftable(): Boolean = program.msvcSubobjectOffset(address)?.let { it == 0 }
    ?: when (name) {
        ClassNaming.VFTABLE -> true

        ClassNaming.vftableLabel(internal = true) -> false

        else -> program.listing.getDataBefore(address)?.takeIf { it.maxAddress.next() == address }
            ?.let { program.symbolTable.getSymbols(it.address) }.orEmpty()
            .any { it.name == ClassNaming.VTABLE && it.parentNamespace == parentNamespace } ||
            program.symbolTable.getSymbols(address).any {
                CxxAbi.ofVtableSymbol(it.name)?.isPrimaryTableSymbol(it) == true
            }
    }

/**
 * The struct of the table [this] marks: the one laid there, or for gcc 2.x, which lays none, the one
 * [ClassNaming.vftableName] names for a primary among as many tables as its class has labels:
 * `<leaf>_vftable_for_<Base>` for `vftable_for_<Base>`, and for `vftable`, `<leaf>_vftable` when it is the
 * class's only table, else Ghidra's numbered fallback.
 */
fun Symbol.vftableStruct(): Structure? {
    (program.listing.getDataAt(address)?.dataType as? Structure)?.takeIf { "_${ClassNaming.VFTABLE}" in it.name }
        ?.let { return it }
    val base = when {
        name.startsWith(ClassNaming.VFTABLE_FOR) -> name.removePrefix(ClassNaming.VFTABLE_FOR)
        name == ClassNaming.VFTABLE -> null
        else -> return null
    }
    val count = parentNamespace.children.count { ClassNaming.isClassVftableLabel(it.name) }
    val category = ClassNaming.vftableCategory(parentNamespace)
    // The leaf may spell the class otherwise than the namespace does, so the name is matched as a suffix.
    val suffix = ClassNaming.vftableName(category.at("_${ClassNaming.VFTABLE}"), 0, count, base)
    return program.dataTypeManager.getCategory(category)?.dataTypes.orEmpty().filterIsInstance<Structure>()
        .firstOrNull { it.name.endsWith(suffix) }
}

/**
 * Whether an import already laid [record]: an [SourceType.IMPORTED] vftable label at its address
 * point. The layout pass's labels are [SourceType.ANALYSIS], so a later run lays the table again.
 */
fun Program.isVtableClaimed(record: VtableRecord): Boolean = symbolTable.getSymbols(record.addressPoint)
    .any { it.source == SourceType.IMPORTED && ClassNaming.isClassVftableLabel(it.name) }

/**
 * A class's vftable: where it is, its [label], and where each of its slots' pointers is ([pfns]), by its
 * ABI's geometry. A gcc 2.x slot is `{delta, index, pfn}`, which gcc 2.7's own debug info types as a union a
 * short shows through; only a gcc 2.x table carries its ABI's symbol at the label, and an Itanium
 * `vftable` sits at the address point, past `_ZTV`. [base] is the base it is for, if not its class's primary.
 */
internal class SlotTable(val address: Address, val label: String, val pfns: List<Address>, val base: String?)

/**
 * Each of [this]'s vftables, at its vftable labels ([vftables]). Its slots run as far as what is laid at
 * its label, which the debug info, the class pass or the user sized, else as far as its ABI reads them off
 * memory ([functionSlots]).
 */
internal fun Namespace.slotTables(): List<SlotTable> = vftables.distinctBy { it.first }.map { (at, label) ->
    SlotTable(at, label, symbol.program.slotPointers(at), symbol.program.baseOfTable(at, label))
}.toList()

/**
 * The base the vftable at [at], labelled [label], is for: by the name of the struct laid there
 * (`D_vftable_for_B`), else by its label (`vftable_for_B`). The no-RTTI pass names both for the base's
 * subobject offset alone (`base_at_16`). Null for a class's own primary.
 */
private fun Program.baseOfTable(at: Address, label: String): String? =
    laidAt(at)?.dataType?.name?.substringAfter("_" + ClassNaming.VFTABLE_FOR, "")?.takeIf { it.isNotEmpty() }
        ?: label.removePrefix(ClassNaming.VFTABLE_FOR).takeIf { it != label && it.isNotEmpty() }

/** Where the pointers of the vftable at [vftable] are ([slotTables]). */
internal fun Program.slotPointers(vftable: Address): List<Address> {
    val abi = CxxAbi.ofVftable(this, vftable)
    val offsets = abi.slotOffsets(defaultPointerSize).map(vftable::add)
    val laid = laidAt(vftable) ?: return offsets.take(functionSlots(vftable, abi).count()).toList()
    return offsets.takeWhile { it.add(defaultPointerSize - 1L) <= laid.maxAddress }.toList()
}

/** The namespaces of the program's construction vtables ([constructionSlotTargets]), by their parent's id. */
internal fun Program.constructionNamespaces(): Map<Long, List<Namespace>> = symbolTable.definedSymbols.seq
    .filter { CONSTRUCTION_INFIX in it.name }
    .mapNotNull { it.asPlainNamespace() }
    .groupBy { it.parentNamespace.id }

/**
 * What the slots of [this]'s construction vtables point at, of the [construction] namespaces. The layout pass lays
 * `_ZTC4Both0_2Up` in an `Up-in-Both` namespace beside Both. It holds Up's virtual functions even where the
 * binary has no vtable of Up's own, as when Up is only ever built as a base.
 */
internal fun Namespace.constructionSlotTargets(construction: Map<Long, List<Namespace>>): Set<Address> =
    construction[parentNamespace.id].orEmpty().asSequence()
        .filter { it.name.startsWith("$name$CONSTRUCTION_INFIX") }
        .flatMap { it.children }
        .filter { ClassNaming.isVftableLabel(it.name) }
        .flatMapTo(HashSet()) { symbol.program.slotTargets(it.address) }

/**
 * The labels of the construction vtables [this] is built with, each with its namespace's name, of the [construction]
 * namespaces. The layout pass lays `_ZTC4Both0_2Up` in an `Up-in-Both` namespace beside Both, which is no class.
 */
internal fun Namespace.constructionVtableLabels(construction: Map<Long, List<Namespace>>): List<Pair<String, Symbol>> =
    construction[parentNamespace.id].orEmpty().filter { it.name.endsWith("$CONSTRUCTION_INFIX$name") }
        .flatMap { table -> table.children.filter { it.symbolType == SymbolType.LABEL }.map { table.name to it } }

/** What [vftable]'s slots point at, empty and pure virtual ones among them ([slotPointers]). */
internal fun Program.slotTargets(vftable: Address): Sequence<Address> =
    slotPointers(vftable).asSequence().mapNotNull { runCatching { pointerAt(it) }.getOrNull() }

/** Where each of [this]'s vftables sits: the primary and every `internal_vftable`, or each `vftable_for_<Base>`. */
internal val Namespace.vftables: Sequence<Pair<Address, String>> get() = children
    .filter { ClassNaming.isClassVftableLabel(it.name) }
    .map { it.address to it.name }

/** The composite laid at [at], within another (an Itanium `_ZTV`) or not. */
private fun Program.laidAt(at: Address): Data? {
    var d = listing.getDataContaining(at)
    while (d != null && d.numComponents > 0) {
        if (d.address == at) return d
        d = d.getComponentContaining(at.subtract(d.address).toInt())
    }
    return null
}

/**
 * Of the functions these tables hold, the unnamed pure virtual stubs. Such a stub never returns, as it aborts, and
 * it fills more than one slot. A function the analysis wrongly thinks never returns fills one. The tables are
 * primary ones.
 */
fun Collection<List<Function?>>.unnamedPureStubs(): Set<Function> =
    slotsHeld().filter { (f, held) -> held.flatten().toSet().size > 1 && f.neverReturns() }.keys

/**
 * Of the functions these tables hold, those the linker folded alike. A class's table keeps its base's functions in
 * the slots the base's table has them in, so a function was folded when two tables hold it in slots that don't
 * overlap. It was also folded when two tables each hold it in more than one slot, as two virtuals of one class can
 * be folded into each other. A function only one table repeats doesn't count, as a table misread from an array of
 * function pointers may repeat a function anywhere. An unnamed pure virtual stub doesn't count either
 * ([unnamedPureStubs]). The tables are primary ones.
 */
fun Collection<List<Function?>>.foldedAcrossSlots(): Set<Function> = slotsHeld().filter { (f, held) ->
    (held.any { a -> held.any { b -> a.none(b::contains) } } || held.count { it.size > 1 } > 1) && !f.neverReturns()
}.keys

/** Each function these tables hold, with the slots each table holds it in. */
private fun Collection<List<Function?>>.slotsHeld(): Map<Function, List<Set<Int>>> = flatMap { fs ->
    fs.mapIndexedNotNull { i, f -> f?.let { it to i } }.groupBy({ it.first }, { it.second }).toList()
}.groupBy({ it.first }, { it.second.toSet() })
