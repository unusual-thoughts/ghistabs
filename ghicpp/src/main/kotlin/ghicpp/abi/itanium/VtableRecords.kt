package ghicpp.abi.itanium

import ghicpp.ClassNaming
import ghicpp.VtableRecord
import ghicpp.abi.functionSlots
import ghicpp.abi.labelVtable
import ghicpp.abi.slots
import ghidra.program.model.address.Address
import ghidra.program.model.data.*
import ghidra.program.model.listing.CommentType
import ghidra.program.model.listing.Data
import ghidra.program.model.listing.Program
import ghidra.program.model.scalar.Scalar
import ghidra.program.model.symbol.Namespace
import ghidra.program.model.symbol.SourceType
import ghidrakt.*
import kotlin.math.abs

// Itanium vtable records in memory (ABI §2.5.2): their headers, how to read and lay them, their starts,
// a group's secondaries, and a primary with no symbol left on it.

/** How many words to look through for an rtti word before giving up. */
private const val MAX_VTABLE_PREFIX_WORDS = 64

/** The largest vbase offset believed; a larger word in front of `offset_to_top` is something else. */
private const val MAX_VBASE_OFFSET = 0x10000L

/** The name of a header's vbase/vcall offset word [i], counted from the record start. */
fun vtableOffsetField(i: Int) = "vcall_vbase_offset_$i"

/**
 * A vtable header: [prefixWords] vbase/vcall offsets, `offset_to_top` and the rtti pointer. Unresolved, so
 * reading a record leaves the DTM alone; [ghicpp.abi.VftableBuilder.lay] resolves it.
 */
fun DataTypeManager.vtableHeaderLayout(prefixWords: Int): StructureDataType {
    val word = Itanium.offsetToTopType(dataOrganization.pointerSize)
    val name = "VtableHeaderStructure${if (prefixWords > 0) prefixWords else ""}"
    return StructureDataType(ClassNaming.classDataTypesRoot, name, 0, this).apply {
        // A field per word rather than an array, as Ghidra shows no comment on an array element.
        repeat(prefixWords) { add(word, vtableOffsetField(it), null).showDecimal() }
        add(word, Itanium.OFFSET_TO_TOP, "to top of complete object").showDecimal()
        add(PointerDataType(this), Itanium.RTTI, null)
        isPackingEnabled = true
    }
}

/**
 * The two words in front of a vtable's address point: its [offsetToTop], at [at], then its [rtti] word,
 * a typeinfo's address, or address 0 with no RTTI.
 */
data class VtableHeader(val at: Address, val offsetToTop: Long, val rtti: Address)

/** The header in front of [addressPoint] ([VtableHeader]), or null where the words can't be read. */
fun Program.vtableHeader(addressPoint: Address): VtableHeader? {
    val ptr = defaultPointerSize.toLong()
    val at = runCatching { addressPoint.subtractNoWrap(2 * ptr) }.getOrNull() ?: return null
    val top = addressPoint.signedWordBefore(this, 2) ?: return null
    val rtti = pointerAt(at.add(ptr)) ?: return null
    return VtableHeader(at, top, rtti)
}

/** The address point a VTT word at [vttWord] points at, with the header in front of it ([vtableHeader]). */
fun Program.vtableAt(vttWord: Address): Pair<Address, VtableHeader>? =
    pointerAt(vttWord)?.let { table -> vtableHeader(table)?.let { table to it } }

/** The vbase/vcall-offset words in front of `offset_to_top` and the rtti pointer; null with no header. */
val VtableRecord.prefixWords: Int? get() = header?.prefixWords

private val StructureDataType.prefixWords get() = numComponents - 2

/** Where [VtableRecord.header]'s field [name] sits in memory. */
internal fun VtableRecord.fieldAddress(name: String): Address? =
    header?.components?.firstOrNull { it.fieldName == name }?.let { address.add(it.offset.toLong()) }

/** [VtableRecord.header] as memory holds it, read through its layout. */
internal fun VtableRecord.readHeader(program: Program): Data? = header?.let { program.dataAt(address, it) }

/** The typeinfo the rtti word points at. */
fun VtableRecord.rttiOf(program: Program): Address? = readHeader(program)?.valueOf<Address>(Itanium.RTTI)

/**
 * The vbase offset this record keeps for virtual [base], at the header word [base]'s typeinfo offset
 * names, which is commented with [base]'s name. Null if that word is not in the header.
 */
fun VtableRecord.vbaseOffset(program: Program, base: TypeinfoReader.Base) = vtableOffsetField(
    ((addressPoint + base.offset - address) / program.defaultPointerSize).toInt(),
).let { field ->
    fieldAddress(field)?.let { program.listing.setComment(it, CommentType.EOL, "${base.className} vbase offset") }
    readHeader(program)?.getScalar(field)?.signedValue
}

/**
 * Lays [record]'s header and labels it `vtable`. Each word is commented with what it holds for [ns], whose
 * [virtualBases] name its vbase offsets.
 */
internal fun Program.layVtableHeader(
    record: VtableRecord,
    registry: DtmRegistry,
    ns: Namespace,
    virtualBases: List<String>,
    source: SourceType,
) {
    val header = record.header ?: return
    labelVtable(record.address, ClassNaming.vtableLabel(record.internal, record.construction), ns, source)
    forceCreateData(record.address, registry.resolveLayout(header))
    for (i in 0 until header.prefixWords) {
        record.fieldAddress(vtableOffsetField(i))?.let {
            listing.setComment(it, CommentType.EOL, prefixKind(i, header.prefixWords, virtualBases))
        }
    }
    record.fieldAddress(Itanium.RTTI)?.let {
        listing.setComment(it, CommentType.EOL, rttiComment(record, ns.qualifiedName))
    }
}

/**
 * What header word [i] of [total] holds: vcall offsets, then one vbase offset per virtual base
 * (§2.5.2). Unsplit when the class states no virtual bases, or more than the words.
 */
private fun prefixKind(i: Int, total: Int, virtualBases: List<String>): String {
    val vcalls = total - virtualBases.size
    if (virtualBases.isEmpty() || vcalls < 0) return "vbase/vcall offset"
    // Naming the word only when there is one virtual base to name. The ABI fixes the order of the
    // vbase offsets, but nothing here has verified it against a class with several, and a confidently
    // wrong base name in a comment is worse than none.
    return when {
        i < vcalls -> "vcall offset"
        virtualBases.size == 1 -> "vbase offset: ${virtualBases.single()}"
        else -> "vbase offset"
    }
}

/**
 * The rtti word's comment: the typeinfo symbol actually there, its linkage name over Ghidra's `typeinfo`
 * label, and only then [Itanium.zti]'s guess, which misses abbreviations such as `_ZTISi`.
 */
private fun Program.rttiComment(record: VtableRecord, className: String): String {
    val name = record.rttiOf(this)
        ?.let { symbolTable.getSymbols(it).map { s -> s.name } }
        ?.let { names -> names.firstOrNull(Itanium::looksLikeZti) ?: names.firstOrNull() }
        ?: Itanium.zti(className)
    return "$name typeinfo"
}

/**
 * Whether a primary vtable's `offset_to_top` is at [addr], read through [header] (`vtableHeaderLayout(0)`):
 * data, then 0, the typeinfo pointer (the caller found it there), and slots starting with a function
 * ([startsSlots]).
 *
 *     [vbase/vcall offsets…]  offset_to_top  rtti       slot 0  slot 1 …
 *                             0              &typeinfo  &code
 *
 * A function slot is needed, as an exception table's catch entry is `{0, typeinfo}` too; so a class whose
 * only virtuals are its bases' is missed. A construction vtable has the same shape, so the caller chooses.
 */
fun Program.isPrimaryRecordAt(addr: Address, header: Structure): Boolean {
    val record = addr.takeIf(::isData)?.let { dataAt(it, header) } ?: return false
    return record.valueOf<Scalar>(Itanium.OFFSET_TO_TOP)?.value == 0L &&
        runCatching { addr.addNoWrap(record.length.toLong()) }.getOrNull()?.let(::startsSlots) == true
}

/**
 * Whether the slots at [slot0] start with a function ([functionSlots]): in code, or the imported
 * `__cxa_pure_virtual` an abstract class's pure virtuals point at ([Itanium.isPureVirtualStub]). No other
 * import: `.data`'s `DW.ref` words, `{…, &typeinfo, &__gxx_personality_v0}`, would pass for a vtable.
 */
private fun Program.startsSlots(slot0: Address): Boolean =
    functionSlots(slot0, Itanium) { Itanium.isPureVirtualStub(it.name) }.any()

/**
 * Where the record whose `offset_to_top` is at [top] starts: back past each word in front that reads as a
 * vbase or vcall offset (non-zero, under [MAX_VBASE_OFFSET], not into code). A 0 offset can't be told from
 * padding, so [RttiSymbolPass] corrects for it once the typeinfo says where the vbases are.
 */
fun Program.recordStart(top: Address): Address {
    val word = IntegerDataType.getSignedDataType(defaultPointerSize, null)
    fun isVbaseOffset(v: Long) = v != 0L && abs(v) < MAX_VBASE_OFFSET &&
        runCatching { addressFactory.defaultAddressSpace.getAddress(v) }.getOrNull()?.let(::isCode) != true
    return generateSequence(top) { runCatching { it - defaultPointerSize }.getOrNull() }
        .drop(1)
        .takeWhile { at -> valueAt<Scalar>(at, word)?.signedValue?.let(::isVbaseOffset) == true }
        .lastOrNull() ?: top
}

/** The header datatype at [start] whose rtti word is at [rttiSlot], or with the bare two-word header if null. */
private fun Program.headerAt(start: Address, rttiSlot: Address?): StructureDataType {
    val ptr = defaultPointerSize.toLong()
    val prefixWords = rttiSlot?.let { ((it - start) / ptr - 1).toInt() } ?: 0
    return dataTypeManager.vtableHeaderLayout(prefixWords)
}

/**
 * The record at [ztv], its header ending at the first word pointing at a typeinfo: a class with virtual
 * bases has vbase/vcall offsets before `offset_to_top`. Without one before the first slot, as under
 * `-fno-rtti`, where the rtti word is 0, the header ends where the slots start ([rttiWordBeforeSlots]); a
 * table with no slots of its own keeps the bare two words, so the search never reaches the next record's.
 */
internal fun Program.itaniumVtableRecord(ztv: Address): VtableRecord {
    val ptr = defaultPointerSize.toLong()
    fun holdsTypeinfo(slot: Address) =
        pointerAt(slot)?.let { pointee -> symbolTable.getSymbols(pointee).any { it.isTypeinfo } } == true

    val rttiSlot = generateSequence(ztv) { it.add(ptr) }
        .take(MAX_VTABLE_PREFIX_WORDS)
        .takeWhile { holdsTypeinfo(it) || pointerAt(it)?.let(::isCode) != true }
        .firstOrNull(::holdsTypeinfo)
        ?: rttiWordBeforeSlots(ztv)
    return VtableRecord(ztv, headerAt(ztv, rttiSlot), Itanium)
}

/**
 * The rtti word of the primary record at [ztv] that has no typeinfo to point at: the word before its first
 * slot ([startsSlots]), which is 0, after an `offset_to_top` of 0. Walking forward from the record's start
 * rather than back from `offset_to_top`, a vcall or vbase offset of 0 can't end the header early. Null where
 * the first slots are a secondary's, whose `offset_to_top` is not 0, or past the next symbol: the primary
 * has no slots of its own.
 */
private fun Program.rttiWordBeforeSlots(ztv: Address): Address? {
    val ptr = defaultPointerSize.toLong()
    val word = IntegerDataType.getSignedDataType(defaultPointerSize, null)
    fun signedAt(at: Address) = valueAt<Scalar>(at, word)?.signedValue
    val slot0 = generateSequence(ztv.addNoWrap(2 * ptr)) { runCatching { it.addNoWrap(ptr) }.getOrNull() }
        .take(MAX_VTABLE_PREFIX_WORDS)
        // Nor into the next symbol's: a record with no slots would take the next one's for its own.
        .takeWhile { at -> symbolTable.getSymbols(at).none { it.source != SourceType.DEFAULT } }
        .firstOrNull { pointerAt(it)?.let(::isCode) == true } ?: return null
    if (!startsSlots(slot0)) return null
    val rtti = slot0.subtract(ptr)
    return rtti.takeIf { signedAt(it) == 0L && signedAt(rtti.subtract(ptr)) == 0L }
}

/** A record in a vtable group, and the functions its slots point at. */
data class SubVtable(val record: VtableRecord, val targets: List<Address>) {
    fun endOfSlots(ptrSize: Int): Address = record.addressPoint.add(targets.size.toLong() * ptrSize)
}

/**
 * The record at [start], or null if it isn't in [rtti]'s group. One without slots still counts: a base
 * with no virtuals of its own still has a header, and the records after it would be lost.
 */
private fun Program.subVtableAt(start: Address, rtti: Address, construction: Boolean): SubVtable? =
    generateSequence(start) { it.add(defaultPointerSize.toLong()) }
        .take(MAX_VTABLE_PREFIX_WORDS)
        .takeWhile { pointerAt(it) == rtti || pointerAt(it)?.let(::isCode) != true }
        // The rtti word follows offset_to_top, so it is never the first.
        .firstOrNull { it > start && pointerAt(it) == rtti }
        ?.let { VtableRecord(start, headerAt(start, it), Itanium, internal = true, construction = construction) }
        ?.let { record -> SubVtable(record, record.slots(this)) }

/**
 * The secondary records after a primary whose slots end at [afterPrimary]. Nothing marks where a group ends,
 * so the walk goes on while the records share [rtti], and stops at one whose header holds the next
 * group's symbol, which can share it.
 */
fun Program.secondaryVtables(afterPrimary: Address, rtti: Address, construction: Boolean = false): List<SubVtable> =
    generateSequence(subVtableAt(afterPrimary, rtti, construction)) {
        subVtableAt(it.endOfSlots(defaultPointerSize), rtti, construction)
    }.takeWhile { sub -> !sub.record.opensGroup(this) }.toList()

/** Whether a vtable group's symbol sits on a header word: a walk through secondaries has left its group. */
private fun VtableRecord.opensGroup(program: Program): Boolean =
    generateSequence(address) { it.add(program.defaultPointerSize.toLong()) }
        .takeWhile { it < addressPoint }
        .any { at -> program.symbolTable.getSymbols(at).any { startsVtableGroup(it.name) } }
