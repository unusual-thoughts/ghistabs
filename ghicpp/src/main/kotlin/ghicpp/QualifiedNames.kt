package ghicpp

// C++ qualified names as plain strings, as gcc writes them demangled in its debug info. These split a name into its
// namespace and class segments, take a template's name and arguments apart, and give template arguments one
// spelling. None of it needs Ghidra.

/**
 * A source-form qualified name split on `::`, except inside `<>` or `()`:
 * `std::map<int, A::B>::iterator` → `[std, map<int, A::B>, iterator]`. Empty segments drop.
 */
val String.nameSegments: List<String> get() = runningFold(0) { d, c ->
    d + when (c) {
        '<', '(' -> 1
        '>', ')' -> -1
        else -> 0
    }
}.withIndex().filter { (i, d) -> d == 0 && startsWith("::", i) }.map { it.index }.let { cuts ->
    (listOf(-2) + cuts).zip(cuts + length) { from, to -> substring(from + 2, to) }.filter { it.isNotEmpty() }
}

/** [nameSegments]' inverse: `[std, vector<int>]` → `std::vector<int>`. */
val List<String>.qualifiedName get() = joinToString("::")

/** A member of this scope: `A<int>` and `f` → `A<int>::f`. */
fun String.member(name: String) = "$this::$name"

/** Everything but the leaf, or null for an unqualified name: `A<int>::Inner` → `A<int>`. */
val String.enclosingName get() = nameSegments.dropLast(1).ifEmpty { null }?.qualifiedName

/** The last segment, template arguments kept: `Foo<ns::Bar>`, where a plain `::` cut gives `Bar>`. */
val String.leafName get() = nameSegments.lastOrNull() ?: this

/** Where a segment's template argument list opens; an `operator<` has none. */
private val String.argsStart get() = takeUnless { it.startsWith("operator") }?.indexOf('<')?.takeIf { it >= 0 }

/** Template arguments on any segment: `vector<int>`, `A<int>::Inner`, but not `operator<`. */
val String.isTemplated get() = nameSegments.any { it.argsStart != null }

/** A leaf that is an instantiation, `vector<int>`, not `operator>` nor a decorated `A<int>_vftable`. */
val String.isInstantiation get() = isTemplated && endsWith('>')

/** Every segment's arguments dropped: `A<int>::Inner` → `A::Inner`. The template an instantiation spells. */
val String.templateName get() =
    nameSegments.map { seg -> seg.argsStart?.let { seg.take(it).trim() } ?: seg }.qualifiedName

/** [templateName]'s leaf: `std::vector<int>::iterator` → `iterator`, `std::vector<int>` → `vector`. */
val String.templateLeaf get() = leafName.templateName

/**
 * The outermost template a name sits in: `std::vector<int>::iterator` → `std::vector`. A nested class
 * is declared inside its template, so this is what shares a header; [templateName] is not.
 */
val String.outermostTemplate: String get() = nameSegments.let { segments ->
    val first = segments.indexOfFirst { it.argsStart != null }.takeIf { it >= 0 } ?: segments.lastIndex
    segments.take(first + 1).qualifiedName.templateName
}

/** Whitespace around template punctuation, which gcc spells inconsistently (`< `, ` >`, `> >`). */
private val TEMPLATE_PUNCT = Regex("""\s*([<>,])\s*""")

/**
 * Canonical spelling of a templated name: no whitespace around `<`, `>`, `,` (multi-word types
 * like `short unsigned int` keep their spaces).
 */
fun canonTemplateName(name: String): String = TEMPLATE_PUNCT.replace(name.trim()) { it.groupValues[1] }

/**
 * This qualified name as the demangler spells it, whatever spelled it: no space nor underscore around a template's
 * `<`, `>` and `,`, no suffix on an integer argument, and a string by its typedef. DWARF names a template `A<B, 24>`,
 * `A<B,_24>` once a Ghidra name, and a string `basic_string<char, std::char_traits<char>, …>`, where the demangler
 * writes `A<B,24u>` and `string`. Ghidra names an anonymous namespace from DWARF by its offset,
 * `anon_unknown.dwarf_1c6448`, which the demangler calls `(anonymous_namespace)`. A key to compare names by: it
 * loses what tells `24` from `24u`, and one anonymous namespace from another.
 */
val String.spelled: String get() =
    replace(SPACING, "$1").replace(INTEGER_SUFFIX, "$1").replace(STD_STRING, "std::__cxx11::string")
        .replace(DWARF_ANONYMOUS, "(anonymous_namespace)")

private val SPACING = Regex("([,<>])[ _]+|[ _]+(?=[,>])")
private val INTEGER_SUFFIX = Regex("""\b(\d+)(?:[uU][lL]{0,2}|[lL]{1,2})\b""")
private val DWARF_ANONYMOUS = Regex("""\banon_unknown\.dwarf_\p{XDigit}+\b""")
private val STD_STRING = Regex.fromLiteral(
    "std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>",
)
