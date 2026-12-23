package ghicpp.abi.itanium

import ghicpp.ClassNaming
import ghicpp.VtableRecord
import ghicpp.abi.VftableBuilder
import ghicpp.abi.renameVtableLabel
import ghicpp.abi.slots
import ghicpp.describeVxTable
import ghidra.program.model.address.Address
import ghidra.program.model.data.Structure
import ghidra.program.model.symbol.Namespace
import ghidra.program.model.symbol.SourceType
import ghidrakt.*

/**
 * Lays the secondary vtables behind [primary], found off memory, as the debug info may declare fewer
 * virtuals than the table holds. Once there are several, each table, [primaryVftable] included, is
 * named after the base whose vptr points into it, as Ghidra's `RTTIGccClassRecoverer` does
 * ([ClassNaming.vftableName]). Each secondary's plate is [plate] followed by the subobject it serves.
 */
fun VftableBuilder.laySecondaries(
    primary: VtableRecord,
    primaryVftable: Structure?,
    leaf: String,
    ns: Namespace,
    source: SourceType = SourceType.IMPORTED,
    plate: String = "Vtable for ${ns.qualifiedName}",
) {
    val abi = primary.abi
    val construction = primary.construction
    val rtti = primary.rttiOf(program) ?: return
    val ptr = program.defaultPointerSize.toLong()
    val slots = primary.slots(program).size
    // A record without slots has nothing to lay a struct over.
    val subs = program.secondaryVtables(primary.addressPoint.add(slots * ptr), rtti, construction)
        .filter { it.targets.isNotEmpty() }
    val offsets = listOfNotNull(primaryVftable?.let { 0L }) +
        subs.map { it.record.vfptrOffset(program) }
    val bases = if (offsets.size < 2) emptyList() else baseNames(offsets, baseSubobjects(primary, rtti))
    val path = ClassNaming.vftablePath(ns, leaf)
    primaryVftable?.let {
        val label = ClassNaming.vftableLabel(internal = false, construction, bases.firstOrNull())
        nameTable(it, ClassNaming.vftableName(path, 0, offsets.size, bases.firstOrNull()), label, leaf, 0L)
        program.renameVtableLabel(primary.addressPoint, ClassNaming.vftableLabel(false, construction), label, ns)
    }
    val first = offsets.size - subs.size
    subs.forEachIndexed { i, sub ->
        val index = first + i
        val base = bases.getOrNull(index)
        val at = path.categoryPath.at(ClassNaming.vftableName(path, index, offsets.size, base))
        val vftable = internalVftable(at, ClassNaming.internalSlotCategory(path, i), sub.targets, abi)
        vftable.describeVxTable(leaf, ClassNaming.vftableLabel(internal = true, construction, base), offsets[index])
        val subobject = base?.let { "its $it subobject" } ?: offsets[index]?.let { "its subobject at $it" }
        val subPlate = "$plate, for ${subobject ?: "a base"}"
        val laidAt = lay(sub.record, vftable, ns, base, source = source, plate = subPlate)
        debug("vtable-secondary", "class=$leaf index=$index base=$base slots=${sub.targets.size}", address = laidAt)
    }
}

/** The bases of [primary]'s class by subobject offset, direct and virtual, as its typeinfo [rtti] says. */
private fun VftableBuilder.baseSubobjects(primary: VtableRecord, rtti: Address): Map<Long, String> =
    TypeinfoReader(program).run {
        basesOf(rtti).orEmpty() + virtualBasesOf(rtti)
    }.mapNotNull { base ->
        // A virtual base's typeinfo offset locates its vbase offset in the vtable.
        when {
            base.isVirtual -> primary.vbaseOffset(program, base)
            else -> base.offset
        }?.let { it to base.className }
    }.distinctBy { it.first }.toMap()
