package ghidrakt

import ghidra.app.util.NamespaceUtils
import ghidra.app.util.SymbolPath
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.*

val Symbol.qualifiedName: String get() = getName(true)
val Namespace.qualifiedName: String get() = getName(true)
fun Namespace.toClass(): GhidraClass? = this as? GhidraClass
    ?: runCatching { NamespaceUtils.convertNamespaceToClass(this) }.getOrNull()

/**
 * The symbols directly in [this] namespace, nested namespaces and classes included, read lazily ([seq]). Each read
 * queries the program's symbol table again. Take [Sequence.toList] first to move or delete the symbols it yields.
 */
val Namespace.children get() = symbol.program.symbolTable.getSymbols(this).seq
val Symbol.isPlainNamespace get() = symbolType == SymbolType.NAMESPACE
val Symbol.isClass get() = symbolType == SymbolType.CLASS
val Symbol.isNamespace get() = isPlainNamespace || isClass
fun Symbol.asPlainNamespace() = takeIf { it.isPlainNamespace }?.`object` as? Namespace
fun Symbol.asClass() = takeIf { it.isClass }?.`object` as? GhidraClass
fun Symbol.asNamespace() = takeIf { it.isNamespace }?.`object` as? Namespace

/** The class whose namespace has the id [id], if any. */
fun Program.classWithId(id: Long) = symbolTable.getSymbol(id)?.asClass()

/** [this] namespace, then every namespace and class nested in it, level by level. */
fun Namespace.nestedNamespaces(): Sequence<Namespace> = generateSequence(listOf(this)) { level ->
    level.flatMap { ns -> ns.children.mapNotNull { it.asNamespace() } }.ifEmpty { null }
}.flatten()

/**
 * [this] class as a plain namespace again, with its name, parent, symbols and nested namespaces. Ghidra converts a
 * namespace to a class, but has no conversion back.
 */
fun GhidraClass.toNamespace(): Namespace {
    val (name, parent, source) = Triple(name, parentNamespace, symbol.source)
    symbol.setName("$name@${symbol.id}", source)
    val ns = symbol.program.symbolTable.createNameSpace(parent, name, source)
    children.toList().forEach { it.setNamespace(ns) }
    symbol.delete()
    return ns
}

/** Creates a hierarchy of namespaces, named [parts], in [parent] or Global namespace, with [sourceType],
 *  the final of which will be a [GhidraClass].
 *
 *  [rename] gives a part the name it should carry instead (typedef shortening's `vector<string>` for
 *  `vector<std::basic_string<…>,…>`). A namespace already under the long name is renamed rather than
 *  duplicated, so the labels the demangler put in it move along; if the short name is taken, that one
 *  is used and the long one left as it is.
 */
fun SymbolTable.buildClassNamespaces(
    parts: List<String>,
    sourceType: SourceType = SourceType.IMPORTED,
    parent: Namespace? = null,
    rename: (String) -> String? = { null },
): GhidraClass {
    var ns = parent
    for ((i, long) in parts.withIndex()) {
        val isLast = i == parts.lastIndex
        val part = rename(long) ?: long
        val existing = getNamespace(part, ns)
            ?: getNamespace(long, ns)?.also { if (part != long) runCatching { it.symbol.setName(part, sourceType) } }
        ns = when (existing) {
            null if isLast -> createClass(ns, part, sourceType)
            null -> createNameSpace(ns, part, sourceType)
            else if (isLast && existing !is GhidraClass) -> NamespaceUtils.convertNamespaceToClass(existing)
            else -> existing
        }
    }
    return ns as GhidraClass
}

/** Its path, outermost first, its library left out: empty for the global namespace. */
val Namespace.path: List<String> get() = getPathList(true).toList()

/** The namespace at [path] (outermost first), the global one for an empty path; null if there is none. */
fun Program.namespaceAt(path: List<String>): Namespace? =
    NamespaceUtils.getNonFunctionNamespace(this, path.takeIf { it.isNotEmpty() }?.let { SymbolPath(it.toTypedArray()) })
