package ghidrakt
import ghidra.app.cmd.label.DemanglerCmd
import ghidra.app.util.demangler.*
import ghidra.app.util.demangler.gnu.GnuDemangler
import ghidra.app.util.demangler.gnu.GnuDemanglerFormat
import ghidra.app.util.demangler.gnu.GnuDemanglerOptions
import ghidra.app.util.demangler.gnu.GnuDemanglerParser
import ghidra.app.util.demangler.microsoft.MicrosoftDemangler
import ghidra.program.model.address.Address
import ghidra.program.model.data.CategoryPath
import ghidra.program.model.data.DataType
import ghidra.program.model.data.DataTypeManager
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import ghidrakt.compat.*
import ghidrakt.options.analyzerOptions
import java.util.concurrent.ConcurrentHashMap

/**
 * Ghidra's C++ demangler — the only module that touches [GnuDemangler] / [DemanglerCmd] /
 * `DemanglerOptions`. Splitting a demangled name into its namespaces and template arguments needs no
 * Ghidra, and lives in ghicpp's QualifiedNames.kt.
 *
 * Memoized: the passes walk overlapping name sets — `SymbolApplier`, `DataTypeRegistry.byDemangledClass`,
 * `DemanglerReplacer.dropDisplacedMangledLabels` and its instantiation census each meet names the others
 * have already seen, and [name] / [namespaces] re-enter [of] on a name their caller
 * just demangled. 65% hit rate on crypto_mi_test_gcc421 (23023 of 35322 calls), turning ~6.5s of
 * demangling into ~2.3s.
 *
 * **Results are shared — treat a [DemangledObject] as immutable.** `setName`/`setNamespace` exist, and
 * Ghidra itself sets the mangled context on the instance; mutating one corrupts it for every later caller,
 * with no symptom at the mutation site.
 */
object Demangler {
    private val demangler by lazy { GnuDemangler() }

    /**
     * What `GnuDemanglerAnalyzer` uses, which is *not* the class default. `DemanglerOptions` defaults
     * `demangleOnlyKnownPatterns` to true, and that gates `GnuDemangler.isKnownMangledString`, whose
     * `isInvalidDoubleUnderscoreString` check is wrong for a name that *starts* with `__`: the leading text
     * is `substring(0, 0)`, and `demangled.contains("")` is always true, so a correct result is discarded.
     * The Cygwin PE loader prefixes every symbol with `_`, making that every `__Z…` name — 12208 of 27355
     * on crypto_mi_test_gcc421. Ghidra's own analyzer never trips it because it sets the flag false; we
     * take the same setting rather than work around a check we shouldn't be running.
     *
     * Standard replacements are off, so a name keeps the spelling it was compiled with. With them on, Ghidra's
     * parser writes some fifty standard library typedefs in place of their templates, `std::__cxx11::string`
     * for `std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >`. The stabs and the
     * DWARF spell those templates out.
     */
    val options get() = GnuDemanglerOptions().apply {
        setDemangleOnlyKnownPatterns(false)
        setUseStandardReplacements(false)
    }

    /**
     * gcc 2.x names, which [options]' back end cannot read at all: it answers `unknown demangling
     * style 'gnu'`. The two back ends are disjoint, neither decoding anything the other does, so
     * this is a fallback for what [options] declines and never a replacement.
     */
    internal val v2Options get() =
        GnuDemanglerOptions(GnuDemanglerFormat.GNU).apply {
            setDemangleOnlyKnownPatterns(false)
            setUseStandardReplacements(false)
        }

    /**
     * Capped rather than tied to an import: memoizing a pure function has no correctness lifetime, so the
     * only thing to bound is memory in a long-lived Ghidra session. Dropping the lot costs a re-demangle.
     */
    private const val MAX_ENTRIES = 1 shl 16
    private val cache = ConcurrentHashMap<String, Result<DemangledObject?>>()

    /** Demangle [mangled] to a [DemangledObject], or null if it isn't a mangled name / demangling fails.
     * [ghidra.app.util.demangler.gnu.GnuDemanglerNativeProcess.demangle] is itself synchronized,
     * so only the map needs guarding.
     */
    fun of(mangled: String): DemangledObject? {
        if (cache.size > MAX_ENTRIES) cache.clear()
        return cache.computeIfAbsent(mangled) { name ->
            runCatching { attempt(options, name) ?: gnu2(name) }
        }.getOrNull()
    }

    /**
     * [v2Options] applied, but only where it actually decoded something. That back end accepts names
     * that were never mangled and hands back the input less its punctuation (`.bss` to `bss`). A
     * `::` or a `(` is the difference: every genuine gcc 2.x form has one (`TiXmlFOpen__FPCcT0` to
     * `TiXmlFOpen(char const *,char const *)`, `_9TiXmlBase.entity` to `TiXmlBase::entity`).
     */
    private fun gnu2(mangled: String): DemangledObject? = attempt(v2Options, mangled)
        ?.takeIf { it.signature?.let { sig -> "::" in sig || "(" in sig } == true }

    /** One back end's answer. It *throws* on a name it cannot read as often as it returns null. */
    private fun attempt(o: GnuDemanglerOptions, mangled: String): DemangledObject? =
        runCatching { demangler.demangle(MangledContext(null, o, mangled, null)) }.getOrNull()

    private val microsoft by lazy { MicrosoftDemangler() }
    private val msvcCache = ConcurrentHashMap<String, Result<DemangledObject?>>()

    /**
     * An MSVC name (`?eback@?$basic_streambuf@…@std@@IEBAPEADXZ`) demangled, or null if it isn't one. Its
     * [DemangledObject.getVisibility], `isStatic` and `isVirtual` are the member's, which MSVC spells into
     * every member's name; the same sharing rule as [of] holds.
     */
    fun ofMsvc(mangled: String): DemangledObject? {
        if (!mangled.startsWith("?")) return null
        if (msvcCache.size > MAX_ENTRIES) msvcCache.clear()
        return msvcCache.computeIfAbsent(mangled) { name ->
            runCatching { microsoft.demangle(MangledContext(null, microsoft.createDefaultOptions(), name, null)) }
        }.getOrNull()
    }

    /** Human-readable name for [mangled], falling back to [mangled] */
    fun name(mangled: String): String = of(mangled)?.demangledName ?: mangled

    /**
     * The scopes a member named [mangled] is declared in, root-first, so a method's class comes last.
     * Empty for a name that does not demangle and for one with no enclosing namespace.
     *
     * Ghidra's `ConversionOperatorHandler` strips the template arguments off the namespace it builds, so
     * `GetValueHelperClass<A,B>::operator bool()` lands in plain `GetValueHelperClass`. Its scope is read
     * again from the demangled text, as an ordinary member of that scope, by Ghidra's own parser, without the
     * standard replacements that its two-argument `parse` applies.
     */
    fun namespaces(mangled: String): List<String> {
        val obj = of(mangled) ?: return emptyList()
        val scope = obj.originalDemangled.orEmpty().substringBeforeLast("::operator ", "")
        if (!obj.name.startsWith(CONVERSION_OPERATOR) || '<' !in scope) return obj.namespaces
        return runCatching { GnuDemanglerParser().parse(mangled, "$scope::member()", false) }
            .getOrNull()?.namespaces.orEmpty()
    }

    /** The name Ghidra gives a conversion operator: `operator.cast.to.bool`. */
    const val CONVERSION_OPERATOR = "operator.cast.to."
}

/**
 * Turns off the GNU demangler analyzer's standard replacements for [this], as [Demangler]'s own options do, so
 * the names it gives the program's symbols spell their templates as compiled (`std::basic_ostream<char,…>`,
 * not `std::ostream`). The demangler reads the option when it runs, so call it before analysis.
 */
fun Program.demangleAsCompiled() = runTransaction("Demangle without standard replacements") {
    analyzerOptions(GNU_DEMANGLER_ANALYZER).setBoolean(STANDARD_REPLACEMENTS_OPTION, false)
}

private const val GNU_DEMANGLER_ANALYZER = "Demangler GNU"
private const val STANDARD_REPLACEMENTS_OPTION = "Use Standard Text Replacements"

/**
 * Apply Ghidra's demangler to the symbol at [addr] (rename + namespace).
 * Signature / calling-convention / disassembly application are off by default -
 * the stab carries richer types than the mangled name. Returns whether the command applied.
 */
fun Program.applyDemangling(
    addr: Address,
    mangled: String,
    applySignature: Boolean = false,
    applyCallingConvention: Boolean = false,
    doDisassembly: Boolean = false,
    monitor: TaskMonitor = TaskMonitor.DUMMY,
): Boolean {
    fun run(options: GnuDemanglerOptions) = DemanglerCmd(
        addr,
        mangled,
        options.apply {
            setApplySignature(applySignature)
            setApplyCallingConvention(applyCallingConvention)
            setDoDisassembly(doDisassembly)
        },
    ).run { applyTo(this@applyDemangling, monitor) && result != null }

    // The gcc 2.x back end only after the modern one declines, and only for a name [Demangler.of]
    // already decoded — the command applies whatever it gets, and that back end will happily rename
    // a symbol to its own punctuation-stripped input.
    return run(Demangler.options) ||
        (Demangler.of(mangled) != null && run(Demangler.v2Options))
}

/** Category created by the demangler analyzer */
val DEMANGLER_CATEGORY: CategoryPath = CategoryPath.ROOT.extend("Demangler")

/** Replicates the (protected) `DemangledDataType.getDemanglerCategoryPath` + leaf: `/Demangler/<ns…>/<name>`. */
val Demangled.demanglerPath get(): CategoryPath = (namespace?.demanglerPath ?: DEMANGLER_CATEGORY).extend(name)

/** [this]'s namespaces followed by name */
val Demangled.fullName get() = generateSequence(this) { it.namespace }.map { it.name }.toList().asReversed()

/** [this]'s enclosing scopes, outermost first. Doesn't include name */
val DemangledObject.namespaces get() = namespace?.fullName.orEmpty()

/**
 * The parameter types [this] declares, `this` never among them. Ghidra reports `f()` as one bare
 * `void` parameter, which is none, and a trailing `...` as one more, which [isVarArgs] answers for.
 */
val DemangledFunction.formals: List<DemangledDataType> get() = paramTypes
    .takeUnless { it.singleOrNull()?.run { isVoid && !isPointer } == true }.orEmpty()
    .filterNot { it.isVarArgs }

/** Whether [this] ends in `...`. */
val DemangledFunction.isVarArgs get() = paramTypes.lastOrNull()?.isVarArgs == true

/**
 * [this] as the type of a parameter the stabs don't type, or null when the demangler has none to give.
 * A class it can't find by name comes back as an empty `/Demangler` stand-in, and anything else it
 * can't find, an enum included, as a typedef of the 1-byte `undefined`. Neither is the parameter's
 * size, and applying either loses the parameter's name and moves every slot after it: typing gcc 12
 * `xmltest`'s `XMLDocument::SetError(XMLError error, int, const char* format, ...)`'s `error` so
 * cost `format` its `char*`.
 */
fun DemangledDataType.parameterType(dtm: DataTypeManager): DataType? =
    runCatching { getDataType(dtm) }.getOrNull()?.takeIf { it.isParameterSized }
