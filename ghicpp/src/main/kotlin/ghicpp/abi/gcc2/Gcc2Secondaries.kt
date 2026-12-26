package ghicpp.abi.gcc2

import ghicpp.*
import ghicpp.abi.VftableBuilder
import ghicpp.abi.isVtableClaimed
import ghicpp.abi.renameVtableLabel
import ghicpp.abi.slots
import ghidra.program.model.data.Structure
import ghidra.program.model.symbol.Namespace
import ghidra.program.model.symbol.SourceType
import ghidrakt.*

/**
 * Lays [className]'s gcc 2.x secondaries, each a record with its own symbol (`_vt$9TeeStream$3ios`),
 * named as [ghicpp.abi.itanium.laySecondaries] names an Itanium group, and tagged with its base's vptr offset in
 * [classStruct] where there is one. Records already laid are skipped, but still count towards the
 * names: a re-import lays the primary afresh, and naming it again, as [ghicpp.abi.itanium.laySecondaries] does an
 * Itanium group's, puts it in place of the table the earlier import laid.
 */
fun VftableBuilder.layGcc2Secondaries(
    className: String,
    leaf: String,
    ns: Namespace,
    classStruct: Structure?,
    source: SourceType = SourceType.IMPORTED,
) {
    val records = gcc2Secondaries(className)
    if (records.isEmpty()) return
    val path = ClassNaming.vftablePath(ns, leaf)
    val primaryAt = symtab.getSymbols(ClassNaming.VFTABLE, ns).firstOrNull()?.address
    // A struct the debug info filled stays `<leaf>_vftable` even with no primary record.
    val primaryVftable = dtm.getDataType(path) as? Structure
    val count = records.size + if (primaryVftable != null) 1 else 0
    val names = when {
        count >= 2 -> baseNames(
            listOfNotNull(primaryVftable?.let { 0L }) + records.indices.map { it + 1L },
            // A primary with no table in memory names no base: gcc 2.x `iostream`'s only vptr is its virtual
            // `ios`'s, which its one secondary, `_vt$8iostream$3ios`, is named for.
            records.mapIndexed { i, (r, _) -> i + 1L to r.first }.plus(
                listOfNotNull(classStruct?.primaryBase()?.takeIf { primaryAt != null }?.let { 0L to it }),
            ).toMap(),
        )

        else -> emptyList()
    }
    if (primaryVftable != null && primaryAt != null) {
        val label = ClassNaming.vftableLabel(internal = false, base = names.first())
        val vfptrAt = classStruct?.vfptrOffset()?.toLong()
        nameTable(primaryVftable, ClassNaming.vftableName(path, 0, count, names.first()), label, leaf, vfptrAt)
        program.renameVtableLabel(primaryAt, ClassNaming.VFTABLE, label, ns)
    }
    val first = count - records.size
    records.forEachIndexed { i, (key, targets) ->
        val (base, record) = key
        if (targets == null) return@forEachIndexed
        val index = first + i
        val name = names.getOrNull(index)
        val at = path.categoryPath.at(ClassNaming.vftableName(path, index, count, name))
        val vftable = internalVftable(at, ClassNaming.internalSlotCategory(path, i), targets, record.abi)
        val vfptrAt = classStruct?.vfptrOffsetOfBase(base)?.toLong()
        vftable.describeVxTable(leaf, ClassNaming.vftableLabel(internal = true, base = name), vfptrAt)
        lay(record, vftable, ns, name, source = source)
        debug(
            "vtable-secondary",
            "class=$className index=$index base=$base slots=${targets.size}",
            address = record.address,
        )
    }
}

/**
 * [className]'s gcc 2.x secondaries, less any without slots, each with the slots to lay, or none when
 * a class already laid it.
 */
private fun VftableBuilder.gcc2Secondaries(className: String) =
    gcc2SecondaryVtables[className].orEmpty().mapNotNull { (base, record) ->
        if (program.isVtableClaimed(record)) return@mapNotNull (base to record) to null
        record.slots(program).ifEmpty {
            degradation("vtable-secondary-empty", className, "no slots read for base $base", record.address)
            null
        }?.let { (base to record) to it }
    }
