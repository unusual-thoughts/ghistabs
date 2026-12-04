@file:Suppress("SERIALIZER_TYPE_INCOMPATIBLE")

package ghistabs.parse

import ghistabs.parse.TypeDecl.Aggregate.*
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonEncoder
import kotlinx.serialization.json.JsonUnquotedLiteral
import kotlinx.serialization.json.jsonPrimitive
import java.math.BigInteger

/**
 * A stabs type number in either of its two spellings: [LocalTypeId] as the stab writes it, and
 * [GlobalTypeId] after the [Globalizer] resolves its file-number, which indexes the emitting CU's
 * own include sequence and so identifies nothing on its own.
 */
@Serializable(with = ToStringSerializer::class)
sealed interface IdInterface {
    val n: Int
}

/**
 * Identifies a type within a CU: (file-number, type-number). The older bare `n` form, which names no
 * file because the CU is the only one there is, parses to file 0, which is the same number the
 * `(cu,n)` form gives the CU's own file.
 */
@Serializable(with = ToStringSerializer::class)
data class LocalTypeId(val file: Int, override val n: Int) : IdInterface {
    override fun toString() = "($file,$n)"
}

/** Identifies a type program-wide: the [SourceFile] the file-number resolved to, and the number in it. */
@Serializable(with = ToStringSerializer::class)
data class GlobalTypeId(val source: SourceFile, override val n: Int) : IdInterface {
    override fun toString() = "[$source,$n]"
}

/** BINCL-or-source-file entity. CUs that BINCL/EXCL the same (filename, checksum) share one instance. */
@Serializable(with = ToStringSerializer::class)
data class HeaderFile(val filename: String, val checksum: Long, val originatingCu: SourceFile.CUSource?) {
    override fun toString(): String = "$filename#$checksum#$originatingCu"
}

@Serializable(with = ToStringSerializer::class)
sealed class SourceFile : Comparable<SourceFile> {
    abstract val filename: String

    override fun compareTo(other: SourceFile): Int = filename.compareTo(other.filename)

    @Serializable(with = ToStringSerializer::class)
    data class HeaderSource(val header: HeaderFile) : SourceFile() {
        override val filename get() = header.filename
        override fun toString() = header.toString()
    }

    /**
     * CU source. [directory] is set from the leading directory-`N_SO` (one ending in `/`).
     *
     * [copy] counts the earlier CUs opened with the same pair of `N_SO`s. libgcc2.c is compiled once per
     * `L_` object, and each copy numbers its own types, so one copy's (0,24) is `const DWunion` and another's
     * is `func_ptr[2]`.
     */
    @Serializable(with = ToStringSerializer::class)
    data class CUSource(override val filename: String, val directory: String? = null, val copy: Int = 0) :
        SourceFile() {
        /**
         * Where the CU is, directory and all.
         *
         * [directory] is where gcc *compiled*, not where the file is, and the two only compose while
         * the spelling is relative to it. mingw's own build pairs `…/build_dir/objs/gcc/` with the
         * rooted `…/build_dir/src/gcc-3.4.5…/libgcc2.c` it was handed — a different tree, `objs/`
         * against `src/` — and concatenating them yields two paths glued end to end, naming a file
         * that is nowhere. A rooted spelling already says where it is.
         */
        val spelling get() = directory?.takeUnless { filename.isRootedPath }?.plus(filename) ?: filename

        override fun toString() = if (copy == 0) spelling else "$spelling#$copy"
    }
}

/**
 * A [BigInteger] as a JSON *number*, not a string — it is one, and a dump reader shouldn't have to
 * unquote it. Written as an unquoted literal because the values that need BigInteger at all are the
 * ones `encodeLong` would wrap (a `0;01777777777777777777777;` range bound is 2^64-1).
 */
object BigIntegerSerializer : KSerializer<BigInteger> {
    override val descriptor = PrimitiveSerialDescriptor("BigInteger", PrimitiveKind.LONG)

    override fun serialize(encoder: Encoder, value: BigInteger) = when (encoder) {
        is JsonEncoder -> encoder.encodeJsonElement(JsonUnquotedLiteral(value.toString()))
        else -> encoder.encodeLong(value.toLong())
    }

    override fun deserialize(decoder: Decoder): BigInteger = when (decoder) {
        is JsonDecoder -> BigInteger(decoder.decodeJsonElement().jsonPrimitive.content)
        else -> BigInteger.valueOf(decoder.decodeLong())
    }
}

class ToStringSerializer<T> : KSerializer<T> {
    override val descriptor = PrimitiveSerialDescriptor("ToString", PrimitiveKind.STRING)
    override fun serialize(encoder: Encoder, value: T) = encoder.encodeString(value.toString())
    override fun deserialize(decoder: Decoder) =
        throw UnsupportedOperationException("ToStringSerializer is serialize-only")
}

/**
 * Resolves a [LocalTypeId]'s file-number, which indexes the emitting CU's own N_SOL/BINCL sequence
 * and means nothing outside it, so two CUs including one header agree on its types only once both
 * ids have been through here. Implemented by [ghistabs.harvest.StabCursor], which is what holds that
 * sequence; [globalize] applies it to a whole descriptor tree.
 */
interface Globalizer {
    fun globalIdFor(id: LocalTypeId): GlobalTypeId
}

/**
 * Replace every [LocalTypeId] in this tree with a [GlobalTypeId] via [g].
 * Hoisting of inline definitions into the top-level `typeAsts` collection is done by the
 * sibling walker (`walkDefinitions` / `appendAsts`), not here.
 */
@Suppress("UNCHECKED_CAST")
fun LocalTypeDecl.globalize(g: Globalizer): GlobalTypeDecl = when (this) {
    is TypeDecl.Complex, is TypeDecl.Float, is TypeDecl.Enum, is TypeDecl.XRef, is TypeDecl.Builtin, TypeDecl.Void ->
        this as GlobalTypeDecl

    is TypeDecl.Range -> TypeDecl.Range(inner.globalize(g), lower, upper, sizeAttr)

    // Negative-id Refs never reach here — parser emits [TypeDecl.Builtin] for those.
    is TypeDecl.Ref -> TypeDecl.Ref(g.globalIdFor(id))

    is TypeDecl.Const -> TypeDecl.Const(inner.globalize(g))

    is TypeDecl.Volatile -> TypeDecl.Volatile(inner.globalize(g))

    is TypeDecl.Pointer -> TypeDecl.Pointer(inner.globalize(g))

    is TypeDecl.Reference -> TypeDecl.Reference(inner.globalize(g))

    is TypeDecl.Array -> TypeDecl.Array(element.globalize(g), length, indexType?.globalize(g))

    is TypeDecl.FreeFunction -> TypeDecl.FreeFunction(ret.globalize(g), params.map { it.globalize(g) })

    is TypeDecl.Member -> TypeDecl.Member(cls.globalize(g), inner.globalize(g))

    is TypeDecl.Method -> TypeDecl.Method(cls?.globalize(g), ret.globalize(g), params.map { it.globalize(g) })

    is TypeDecl.Aggregate -> TypeDecl.Aggregate(
        kind,
        sizeBytes,
        bases.map { Base(it.type.globalize(g), it.isVirtual, it.access, it.offsetBits) },
        fields.map {
            Field(it.name, it.type.globalize(g), it.offsetBits, it.sizeBits, it.isStatic, it.access, it.mangled)
        },
        methods.map {
            Method(
                it.name,
                it.mangled,
                it.signature.globalize(g),
                it.access,
                it.virt,
                it.isConst,
                it.isVolatile,
                it.vtableOffsetBits,
            )
        },
        vptrBasetype?.globalize(g),
    )

    is TypeDecl.InlineDef -> TypeDecl.InlineDef(g.globalIdFor(id), inner.globalize(g))
}

fun SymbolDecl<LocalTypeId>.globalize(g: Globalizer) = when (this) {
    is SymbolDecl.Function -> SymbolDecl.Function(name, scope, type.globalize(g))
    is SymbolDecl.Local -> SymbolDecl.Local(name, type.globalize(g), location)
    is SymbolDecl.Param -> SymbolDecl.Param(name, type.globalize(g), location)
    is SymbolDecl.Static -> SymbolDecl.Static(name, type.globalize(g), scope)
    is SymbolDecl.NamedType -> SymbolDecl.NamedType(name, kind, g.globalIdFor(id), type.globalize(g))
    is SymbolDecl.Constant -> SymbolDecl.Constant(name, type.globalize(g), value)
}
