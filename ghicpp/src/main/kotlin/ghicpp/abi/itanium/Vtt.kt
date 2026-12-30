@file:UseSerializers(AddressSerializer::class)

package ghicpp.abi.itanium

import ghicpp.leafName
import ghidra.program.model.address.Address
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.Symbol
import ghidrakt.*
import kotlinx.serialization.Serializable
import kotlinx.serialization.UseSerializers

/**
 * A VTT word at [address], holding the address point [target]: a [comment] saying which vtable it points into,
 * and for a sub-VTT's first, that construction vtable's `_ZTC` name and its primary record's `offset_to_top` word.
 * [within] names the sub-VTTs holding it, outermost first (`sub-VTT for Left`), and [role] what it is there:
 * `vtable`, `construction vtable` or `vptr for Base`.
 */
@Serializable
data class VttWord(
    val address: Address,
    val comment: String,
    val construction: Pair<String, Address>?,
    val within: List<String> = emptyList(),
    val role: String = comment,
    val target: Address? = null,
)

/** A class's VTT, as its typeinfo lays it out. */
internal data class Vtt(val address: Address, val words: List<VttWord>) {
    val constructionVtables get() = words.mapNotNull { it.construction }
}

/**
 * Reads VTTs (ABI §2.6.2) off typeinfo alone, which fixes them once it is known which classes have a vptr.
 * For a class D with virtual bases a VTT holds, in order:
 *
 * 1. the address point of D's primary vtable;
 * 2. a sub-VTT for each direct non-virtual base with virtual bases, by these rules less step 4, starting
 *    with its construction vtable (`_ZTC<D><offset>_<B>`);
 * 3. the address point for each subobject, in inheritance graph order and each virtual base once, that has
 *    a vptr, has virtual bases or is reached through one, and isn't a non-virtual primary base;
 * 4. at the top only, a sub-VTT for each virtual base with virtual bases.
 *
 * A class has a vptr if it has virtual bases or a base with one, or if a primary vtable points at its
 * typeinfo ([dynamic]). Each word is checked against what it should point at, by the rtti word there.
 */
internal class VttReader(
    private val program: Program,
    private val rtti: TypeinfoReader,
    /** Each class typeinfo's mangled name (`N8CryptoPP9PublicKeyE`), by its address. */
    private val names: Map<Address, String>,
    /** The typeinfos a primary vtable points at, its own or a construction one. */
    private val dynamic: Set<Address>,
) {
    private val ptr = program.defaultPointerSize.toLong()

    /** A subobject of the VTT's class, at [delta] from the nearest virtual base above it ([anchor]) or the class. */
    private inner class Subobject(val typeinfo: Address, val isVirtual: Boolean, val parent: Subobject?, delta: Long) {
        val name = names[typeinfo]
        val shown by lazy {
            Demangler.of(Itanium.TYPEINFO_NAME_PREFIX + name)?.originalDemangled?.substringAfter(" for ")?.leafName
        }
        val anchor: Subobject = if (isVirtual || parent == null) this else parent.anchor
        val delta: Long = if (isVirtual) 0 else delta
        val bases = mutableListOf<Subobject>()
        val hasVirtualBases: Boolean by lazy { bases.any { it.isVirtual || it.hasVirtualBases } }
        val isDynamic: Boolean by lazy { hasVirtualBases || typeinfo in dynamic || bases.any { it.isDynamic } }
        val isNonVirtualPrimary
            get() = !isVirtual && parent?.bases?.firstOrNull { !it.isVirtual && it.isDynamic } === this

        fun reachedVirtually(from: Subobject): Boolean =
            generateSequence(this) { it.parent }.takeWhile { it !== from }.any { it.isVirtual }
    }

    /**
     * What the typeinfo says a VTT word holds: [subobject]'s address point in the vtable group of [owner], the
     * innermost of [path]. [path] is the classes whose (sub-)VTTs hold the word, from the VTT's class in. A sub-VTT
     * starts with its owner's own vtable ([isHead]).
     */
    private data class Expected(val path: List<Subobject>, val subobject: Subobject) {
        val owner get() = path.last()
        val isHead get() = subobject === owner
    }

    /** [typeinfo]'s class and its bases, each virtual base once; null if a typeinfo on the way can't be read. */
    private fun hierarchy(typeinfo: Address): Subobject? {
        val virtuals = HashMap<Address, Subobject>()
        fun build(at: Address, isVirtual: Boolean, parent: Subobject?, delta: Long, depth: Int): Subobject? {
            val sub = Subobject(at, isVirtual, parent, delta)
            if (sub.name == null || depth > Typeinfo.MAX_BASE_DEPTH) return null
            for ((_, typeinfo, isVirtual, _, offset) in rtti.basesOf(at) ?: return null) {
                sub.bases += when {
                    !isVirtual -> build(typeinfo, false, sub, sub.delta + offset, depth + 1)
                    else -> virtuals.getOrMaybePut(typeinfo) { build(typeinfo, true, sub, 0, depth + 1) }
                } ?: return null
            }
            return sub
        }
        return build(typeinfo, false, null, 0, 0)
    }

    /** Each subobject under [root] in inheritance graph order, a virtual base where first reached. */
    private fun preorder(root: Subobject, descend: (Subobject) -> Boolean = { true }): List<Subobject> {
        val seen = HashSet<Subobject>()
        return buildList {
            fun walk(sub: Subobject) {
                if (!seen.add(sub)) return
                add(sub)
                if (descend(sub)) sub.bases.forEach(::walk)
            }
            walk(root)
        }
    }

    /** The words of the (sub-)VTT of [path]'s last, the VTT itself if [path] is only its class. */
    private fun MutableList<Expected>.addVtt(path: List<Subobject>) {
        val sub = path.last()
        if (!sub.hasVirtualBases) return
        add(Expected(path, sub))
        sub.bases.filterNot { it.isVirtual }.forEach { addVtt(path + it) }
        fun wanted(x: Subobject) = x.isDynamic && (x === sub || x.hasVirtualBases || x.reachedVirtually(sub))
        preorder(sub, ::wanted).filter { it !== sub && wanted(it) && !it.isNonVirtualPrimary }
            .forEach { add(Expected(path, it)) }
        if (path.size == 1) preorder(sub).filter { it.isVirtual }.forEach { addVtt(path + it) }
    }

    /** What [this] is in its sub-VTT, or in the VTT. */
    private val Expected.role get() = when {
        isHead && path.size == 1 -> "vtable"
        isHead -> "construction vtable"
        else -> "vptr for ${subobject.shown}"
    }

    /** What [this] points into: `construction vtable for B in D, for its X subobject`, as a plate says it. */
    private val Expected.comment: String get() {
        val root = path.first()
        val table = when (path.size) {
            1 -> "vtable for ${root.shown}"
            else -> "construction vtable for ${owner.shown} in ${root.shown}"
        }
        return if (isHead) table else "$table, for its ${subobject.shown} subobject"
    }

    /** The VTT at [at], or null if it isn't the one the typeinfo of the class its first word names describes. */
    fun vttAt(at: Address): Vtt? {
        val typeinfo = program.vtableAt(at)?.second?.rtti ?: return null
        val root = hierarchy(typeinfo)?.takeIf { it.hasVirtualBases } ?: return null
        val expected = buildList { addVtt(listOf(root)) }

        val anchorOffset = hashMapOf(root to 0L)
        val records = expected.mapIndexed { i, word ->
            val header = program.vtableAt(at.add(i * ptr))?.second ?: return null
            if (header.rtti != word.owner.typeinfo || (word.isHead && header.offsetToTop != 0L)) return null
            if (word.owner === root && word.subobject.isVirtual) anchorOffset[word.subobject] = -header.offsetToTop
            header.at
        }
        val words = expected.zip(records).mapIndexed { i, (word, record) ->
            val sub = word.subobject
            val construction = if (word.isHead && word.owner !== root) {
                val offset = (anchorOffset[sub.anchor] ?: return null) + sub.delta
                constructionVtableName(root.name ?: return null, offset, sub.name ?: return null)?.let { it to record }
            } else {
                null
            }
            val within = word.path.drop(1).map { "sub-VTT for ${it.shown}" }
            val address = at.add(i * ptr)
            VttWord(address, word.comment, construction, within, word.role, program.pointerAt(address))
        }
        return Vtt(at, words)
    }
}

/**
 * A reader for the VTTs of [symbols]' classes, off their `_ZTI` labels, and the typeinfos their vtables and
 * construction vtables point at.
 */
internal fun Program.vttReader(symbols: List<Symbol> = symbolTable.symbolIterator.toList()): VttReader {
    val names = symbols.mapNotNull { sym -> typeinfoTypeOf(sym.name)?.let { sym.address to it } }.toMap()
    val dynamic = symbols.filter { Itanium.looksLikeVtable(it.name) || looksLikeZtc(it.name) }
        .mapNotNullTo(HashSet()) { Itanium.recordAt(this, it.address).rttiOf(this) }
    return VttReader(this, TypeinfoReader(this), names, dynamic)
}

/** `S_`, `S0_`, `S1_`…: a back-reference to an earlier component of the same mangled name. */
private val SUBSTITUTION = Regex("S([0-9A-Z]*)_")

/**
 * The `_ZTC` name of the construction vtable for [base] at [offset] in [derived], given as their typeinfo
 * names, or null if none demangles to both. [base] follows [derived] in one name, so its substitutions
 * (`S5_`) are renumbered until it does. Where gcc would substitute what [derived] said, it is spelled out,
 * which demangles the same.
 */
internal fun constructionVtableName(derived: String, offset: Long, base: String): String? {
    fun demangled(type: String) =
        Demangler.of(Itanium.TYPEINFO_NAME_PREFIX + type)?.originalDemangled?.substringAfter(" for ")

    val want = "construction vtable for ${demangled(base) ?: return null}-in-${demangled(derived) ?: return null}"
    fun renumbered(by: Int) = SUBSTITUTION.replace(base) { ref ->
        val index = ref.groupValues[1].let { if (it.isEmpty()) 0 else it.toInt(36) + 1 } + by
        if (index == 0) "S_" else "S${(index - 1).toString(36).uppercase()}_"
    }

    val shifts = if (SUBSTITUTION.containsMatchIn(base)) 0..derived.length else 0..0
    return shifts.asSequence()
        .map { "${Itanium.CONSTRUCTION_VTABLE_PREFIX}$derived${offset}_${renumbered(it)}" }
        .firstOrNull { Demangler.of(it)?.originalDemangled == want }
}
