package ghicpp.abi

import ghicpp.ClassNaming
import ghicpp.ClassNaming.CONSTRUCTION_INFIX
import ghicpp.CxxAbi
import ghicpp.VtableRecord
import ghicpp.abi.msvc.msvcSubobjectOffset
import ghidra.program.model.address.Address
import ghidra.program.model.data.Structure
import ghidra.program.model.listing.Data
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.Namespace
import ghidra.program.model.symbol.SourceType
import ghidra.program.model.symbol.Symbol
import ghidra.program.model.symbol.SymbolType
import ghidrakt.*

// A class's vftables as laid and labelled: their labels, the struct over each, and where each one's slots are.

/** Labels [at], raising an existing label to [SourceType.IMPORTED], which is what [isVtableClaimed] reads. */
internal fun Program.labelVtable(at: Address, label: String, ns: Namespace, source: SourceType) {
    val sym = symbolTable.createLabel(at, label, ns, source)
    if (source == SourceType.IMPORTED && sym.source != source) sym.source = source
}

/** Renames [ns]'s [from] label at [at] to [to], or drops it for a [to] already there. */
fun Program.renameVtableLabel(at: Address, from: String, to: String, ns: Namespace) {
    if (from == to) return
    val here = symbolTable.getSymbols(at).filter { it.parentNamespace == ns }
    val old = here.firstOrNull { it.name == from } ?: return
    when (val existing = here.firstOrNull { it.name == to }) {
        null -> old.setName(to, old.source)

        else -> {
            if (old.source == SourceType.IMPORTED) existing.source = SourceType.IMPORTED
            old.delete()
        }
    }
}

/**
 * Whether [label], one of a class's vftable labels, marks its primary table. Once there are several, the
 * record says: an Itanium primary's header is `vtable`, not `internal_vtable`; a gcc 2.x primary has its
 * class's own `_vt` symbol; an MSVC one's complete object locator gives offset 0.
 */
fun Program.isPrimaryVftable(label: Symbol): Boolean =
    msvcSubobjectOffset(label.address)?.let { it == 0 } ?: when (label.name) {
        ClassNaming.VFTABLE -> true

        ClassNaming.vftableLabel(internal = true) -> false

        else -> listing.getDataBefore(label.address)?.takeIf { it.maxAddress.next() == label.address }
            ?.let { symbolTable.getSymbols(it.address) }.orEmpty()
            .any { it.name == ClassNaming.VTABLE && it.parentNamespace == label.parentNamespace } ||
            symbolTable.getSymbols(label.address).any {
                CxxAbi.ofVtableSymbol(it.name)?.isPrimaryTableSymbol(it) == true
            }
    }

/**
 * The struct of the table [label] marks: the one laid there, or for gcc 2.x, which lays none, the one
 * [ClassNaming.vftableName] names for a primary among as many tables as its class has labels:
 * `<leaf>_vftable_for_<Base>` for `vftable_for_<Base>`, and for `vftable`, `<leaf>_vftable` when it is the
 * class's only table, else Ghidra's numbered fallback.
 */
fun Program.vftableStructAt(label: Symbol): Structure? {
    (listing.getDataAt(label.address)?.dataType as? Structure)?.takeIf { "_${ClassNaming.VFTABLE}" in it.name }
        ?.let { return it }
    val base = when {
        label.name.startsWith(ClassNaming.VFTABLE_FOR) -> label.name.removePrefix(ClassNaming.VFTABLE_FOR)
        label.name == ClassNaming.VFTABLE -> null
        else -> return null
    }
    val ns = label.parentNamespace
    val count = symbolTable.getSymbols(ns).iterator().asSequence().count { ClassNaming.isClassVftableLabel(it.name) }
    val category = ClassNaming.vftableCategory(ns)
    // The leaf may spell the class otherwise than the namespace does, so the name is matched as a suffix.
    val suffix = ClassNaming.vftableName(category.at("_${ClassNaming.VFTABLE}"), 0, count, base)
    return dataTypeManager.getCategory(category)?.dataTypes.orEmpty().filterIsInstance<Structure>()
        .firstOrNull { it.name.endsWith(suffix) }
}

/**
 * Whether the stabs import already laid [record]: an [SourceType.IMPORTED] vftable label at its address
 * point. A sweep's labels are [SourceType.ANALYSIS], so a later sweep lays the table again.
 */
fun Program.isVtableClaimed(record: VtableRecord): Boolean = symbolTable.getSymbols(record.addressPoint)
    .any { it.source == SourceType.IMPORTED && ClassNaming.isClassVftableLabel(it.name) }

/**
 * A class's vftable: where it is, its [label], and where each of its slots' pointers is ([pfns]), by its
 * ABI's geometry. A gcc 2.x slot is `{delta, index, pfn}`, which gcc 2.7's own stab types as a union a
 * short shows through; only a gcc 2.x table carries its ABI's symbol at the label, and an Itanium
 * `vftable` sits at the address point, past `_ZTV`. [base] is the base it is for, if not its class's primary.
 */
internal class SlotTable(val address: Address, val label: String, val pfns: List<Address>, val base: String?)

/**
 * Each of [ns]'s vftables, at its vftable labels ([vftablesOf]). Its slots run as far as what is laid at
 * its label, which the stabs, the class pass or the user sized, else as far as its ABI reads them off
 * memory ([functionSlots]).
 */
internal fun Program.slotTablesOf(ns: Namespace): List<SlotTable> =
    vftablesOf(ns).distinctBy { it.first }.map { (at, label) ->
        SlotTable(at, label, slotPointers(at), baseOfTable(at, label))
    }.toList()

/**
 * The base the vftable at [at], labelled [label], is for: by the name of the struct laid there
 * (`D_vftable_for_B`), else by its label (`vftable_for_B`). The no-RTTI pass names both for the base's
 * subobject offset alone (`base_at_16`). Null for a class's own primary.
 */
private fun Program.baseOfTable(at: Address, label: String): String? =
    laidAt(at)?.dataType?.name?.substringAfter("_" + ClassNaming.VFTABLE_FOR, "")?.takeIf { it.isNotEmpty() }
        ?: label.removePrefix(ClassNaming.VFTABLE_FOR).takeIf { it != label && it.isNotEmpty() }

/** Where the pointers of the vftable at [vftable] are ([slotTablesOf]). */
internal fun Program.slotPointers(vftable: Address): List<Address> {
    val abi = CxxAbi.ofVftable(this, vftable)
    val offsets = abi.slotOffsets(defaultPointerSize).map(vftable::add)
    val laid = laidAt(vftable) ?: return offsets.take(functionSlots(vftable, abi).count()).toList()
    return offsets.takeWhile { it.add(defaultPointerSize - 1L) <= laid.maxAddress }.toList()
}

/**
 * What the slots of [ns]'s construction vtables point at. The sweep lays `_ZTC4Both0_2Up` in an `Up-in-Both`
 * namespace beside Both. It holds Up's virtual functions even where the binary has no vtable of Up's own,
 * as when Up is only ever built as a base.
 */
internal fun Program.constructionSlotTargets(ns: Namespace): Set<Address> =
    symbolTable.getChildren(ns.parentNamespace.symbol).iterator().asSequence()
        .filter { it.symbolType == SymbolType.NAMESPACE && it.name.startsWith("${ns.name}$CONSTRUCTION_INFIX") }
        .mapNotNull { it.`object` as? Namespace }
        .flatMap { symbolTable.getSymbols(it).iterator().asSequence() }
        .filter { ClassNaming.isVftableLabel(it.name) }
        .flatMapTo(HashSet()) { slotTargets(it.address) }

/** What [vftable]'s slots point at, empty and pure virtual ones among them ([slotPointers]). */
internal fun Program.slotTargets(vftable: Address): Sequence<Address> =
    slotPointers(vftable).asSequence().mapNotNull { runCatching { pointerAt(it) }.getOrNull() }

/** Where each of [ns]'s vftables sits: the primary and every `internal_vftable`, or each `vftable_for_<Base>`. */
internal fun Program.vftablesOf(ns: Namespace): Sequence<Pair<Address, String>> =
    symbolTable.getSymbols(ns).iterator().asSequence()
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
