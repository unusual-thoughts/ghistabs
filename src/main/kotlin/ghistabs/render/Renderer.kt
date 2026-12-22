@file:UsesShims

package ghistabs.render

import ghicpp.isTemplated
import ghicpp.member
import ghidra.app.decompiler.ClangToken
import ghidra.app.decompiler.DecompInterface
import ghidra.app.decompiler.DecompileResults
import ghidra.app.decompiler.parallel.DecompilerCallback
import ghidra.app.decompiler.parallel.ParallelDecompiler
import ghidra.program.model.address.Address
import ghidra.program.model.sourcemap.SourceMapEntry
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.compat.*
import ghidrakt.diagnose.DiagnosticSink
import ghistabs.harvest.Func
import ghistabs.harvest.GhidraSourceFile
import ghistabs.harvest.Type
import ghistabs.harvest.identity
import ghistabs.importer.ImportContext
import ghistabs.importer.ImportOptions.Companion.stabsTypedefsShortened
import ghistabs.importer.LocalSources
import ghistabs.index.EffectiveSource
import ghistabs.index.SourceHints
import ghistabs.materialize.TemplateNameShortener
import ghistabs.parse.SourceFile
import ghistabs.parse.TypeDecl
import ghistabs.render.Renderer.Companion.DECOMPILE_SECONDS
import ghistabs.scan.Definition
import ghistabs.scan.Preprocessed
import ghistabs.scan.SourceIndexes
import java.io.Closeable
import java.io.File

/**
 * The decompilation and render state shared by every file of one render, and the owner of the
 * [DecompInterface], hence [Closeable]. A [FileRenderer] per source does the drawing.
 *
 * A function is decompiled once for the whole render and memoised here, however many files inline
 * it. Decompilation is ~all of the runtime.
 */
class Renderer(
    val mode: Mode,
    val ctx: ImportContext<*>,
    val hints: SourceHints,
    // Off for a render meant to be compiled or diffed against real source, where a trailing block of
    // declarations that have no line is noise.
    val showDisplaced: Boolean = true,
    // Annotate each local with the storage gcc gave it. Off by default: it is a property of the
    // compiled code, not of the source being reconstructed.
    val showStorage: Boolean = false,
    // Render source line n at output line n, blank rows and all. Off by default — see [Canvas.render]
    // — but it is what a diff against the real source needs, so it stays one flag away.
    val lineAligned: Boolean = false,
    // Put a `/* ⇐ L n */` in front of each decompiled statement naming the line its code came from.
    // On by default; off reads closer to plain source. Declaration tags stay either way.
    val provenance: Boolean = true,
) : Closeable,
    DiagnosticSink by ctx {
    enum class Mode {
        SKELETON,
        DECOMPILE,

        // Elide gcc SjLj exception scaffolding (the __Unwind_SjLj_* calls, personality store, and the
        // per-call-site index writes) from decompilation output. No-op on DWARF-EH (ELF) binaries.
        ELIDE_SJLJ,
    }

    private val program = ctx.program
    private val harvest = hints.harvest
    val types = hints.types
    val sourceIndex = hints.sources

    /** Each CU's functions in stream order, for [nextFunctionIn]. */
    private val functionsInStreamOrder by lazy {
        sourceIndex.functions.groupBy { it.cu }.mapValues { (_, fs) -> fs.sortedBy { it.origin.recordIndex } }
    }

    /** The first function [cu] opens after record [recordIndex], if any. */
    fun nextFunctionIn(cu: SourceFile.CUSource, recordIndex: Int) =
        functionsInStreamOrder[cu]?.firstOrNull { it.origin.recordIndex > recordIndex }

    /** CUs that open N_BINCL scopes for their headers: their header types carry the header's file number, so
     *  what is left at the CU's own file number is the CU's own. An N_BINCL naming the CU's own file is the
     *  CU, not a header, so it doesn't count. gcc 3.1 to 3.3 spell that one by bare filename (`hello.cc` for
     *  `/out/hello.cc`), where the double-N_SO idiom gives the CU its directory. */
    val binclCus by lazy {
        types.allTypes.filterNot { it.id.source.namesCu(it.cu) }.mapTo(HashSet()) { it.cu }
    }

    private fun SourceFile.namesCu(cu: SourceFile.CUSource) = identity == cu.identity ||
        ('/' !in filename && filename == cu.identity.path.substringAfterLast('/'))

    /** A static data member's linkage name → `Class::member`: its definition is a global carrying only the former. */
    val staticMemberNames by lazy {
        types.allTypes.flatMap { t ->
            (t.body as? TypeDecl.Aggregate)?.fields.orEmpty().filter { it.isStatic }
                .mapNotNull { f -> f.mangled?.let { m -> t.name?.let { m to it.member(f.name) } } }
        }.toMap()
    }

    /**
     * Collapses long template spellings (`basic_string<char,…>` → `string`) across *everything* the
     * render emits, declarations and decompiled code alike. Shortening only the AST half is what left
     * `ofstream os;` next to `basic_ofstream<char,std::char_traits<char>> os;` in one merged head.
     *
     * Not a render setting: it follows the import's, because the two halves come from different places
     * and only agree when they agree with each other. Shortened at import means the datatypes were
     * renamed, so the decompiler already hands us short names and substituting is a no-op the AST side
     * needs; not shortened means long names in the decompiler, which the AST side must then match.
     */
    val shortener by lazy {
        if (program.stabsTypedefsShortened) harvestTemplateShortener() else TemplateNameShortener(emptyMap())
    }

    // `also`, not `apply`: inside `apply` the receiver's own (null) `program` property would shadow
    // the constructor param, so openProgram(program) would be handed null.
    val decomp = if (mode != Mode.SKELETON) DecompInterface().also { it.openProgram(program) } else null

    /**
     * The N_SLINE map per file, read back from the program — the one place that owns address↔line data
     * ([ghistabs.importer.SourceMapApplier] published it there) rather than a second index built from
     * the stab stream alongside it. Entries come back in (line, address) order within a file, which is
     * the order the SLINE annotations want, and only files with entries are listed, so a spelling the
     * §15 fold emptied stays out of [sources] exactly as it did before.
     *
     * Read once per render: a per-query walk of the DB would run once per rendered row.
     */
    val linesBySource: Map<GhidraSourceFile, List<SourceMapEntry>> by lazy {
        program.sourceFileManager.let { m -> m.mappedSourceFiles.associateWith { m.getSourceMapEntries(it) } }
            // Reading the program means an import that never published leaves the render with no line
            // map at all, and every SLINE annotation would just quietly be missing.
            .also { mapped ->
                val withLines = harvest.sources.count { it.value.lineEntries.isNotEmpty() }
                if (mapped.isEmpty() && withLines > 0) {
                    warn(
                        "render-line-map-empty",
                        "$withLines sources have N_SLINEs but the program's line map is empty",
                    )
                }
            }
    }

    val effectiveSource = EffectiveSource(hints, ctx, ::declarerOf)

    /**
     * Every file the render emits: those with line entries, function bodies, or type declarations.
     *
     * Types come from the *base* attribution, which is the same set: a source-root re-attribution
     * can only move a declaration to a file the root resolved, and a file it resolved is one the
     * program already lists. Asking for the final attribution here would instead make this the first
     * read of it, before the root that decides it has been installed.
     */
    val sources: Set<GhidraSourceFile> by lazy {
        linesBySource.keys + effectiveSource.functionsBySource.keys + effectiveSource.baseTypesBySource.keys
    }

    /**
     * The real source files, where `--source-root` mapped them — what phases 4–8 read.
     *
     * The claims that decide whether a mapped file is the right one are the render's *own*
     * attribution: what this render would draw in that file at that line. Raw `declSourceFile` would
     * be the wrong question — gcc drops the file of a deferred declaration often enough (§38) that a
     * correct root scores 7% against it and 63% against the effective attribution (§44).
     *
     * The *base* attribution, though: what the render would draw before this same root has moved
     * anything. Judging a local file by an attribution the file itself decided is circular, and in
     * Kotlin terms it is a lazy that forces itself.
     */
    val localSources: LocalSources by lazy {
        LocalSources(program, ctx) { source ->
            effectiveSource.baseTypesBySource[source].orEmpty()
                .mapNotNull { t -> t.declKey() }
                // Declarations several files claim at one line are excluded: at most one of those
                // files is right and nothing here says which (§43), so holding a local file to them
                // judges it on our own known-bad attribution. basic_string.h scored 0 of 17 against
                // its *correct* source that way — all seventeen belong to stl_uninitialized.h.
                .filterNot { it in effectiveSource.baseConflictedDecls }
        }
    }

    /**
     * The mapped translation units, and the directories an `#include` in one of them can name —
     * every directory between a mapped file and the root it was found under. Both are empty without
     * a source root, which is what makes the preprocessing below a no-op there.
     */
    private val units by lazy { mapped.map { it.second }.filter { it.extension in UNIT_EXTENSIONS } }

    private val includePaths: List<File> by lazy {
        val roots = ctx.options.sourceRoots.map { File(it).canonicalFile.path }
        mapped.asSequence().map { it.second.canonicalFile }
            .flatMap { generateSequence(it.parentFile, File::getParentFile) }
            .filter { dir -> roots.any(dir.path::startsWith) }
            .distinct()
            // Shallowest first: `#include <bits/stl_vector.h>` names the directory above `bits/`.
            .sortedBy { it.path.count(File.separatorChar::equals) }
            .toList()
    }

    /**
     * Blanks the lines a conditional dropped, so a `{` in the arm the compiler skipped cannot close
     * a body that never opened — the one thing a header's raw text cannot say. Reads raw text where
     * the environment is too incomplete to be believed, saying so once per unit ([Preprocessed]).
     */
    private val sourceIndexes by lazy { SourceIndexes(Preprocessed.lines(units, includePaths, ctx)) }

    /**
     * The definition [line] of [source] sits in, read off the real file — null without a root, and
     * null for a file the root did not map or the agreement guard dropped.
     */
    fun enclosing(source: GhidraSourceFile, line: Int) = enclosings.getOrPut(source to line) {
        localSources[source]?.let { sourceIndexes[it].enclosing(line) }
    }

    /**
     * Every stretch the render asked the source to name, and the answer — memoised because each is
     * asked several times over (the call, the head, the run grouping), and kept because it *is* the
     * inline half of the [Scorecard]: the question was put by the render, so what it graded is what
     * the render draws rather than a second traversal's idea of it.
     */
    val enclosings = mutableMapOf<Pair<GhidraSourceFile, Int>, Definition?>()

    /** The lines the real source declares [name] on in [source] — null where there is no file to ask. */
    fun declaredAt(source: GhidraSourceFile, name: String) =
        localSources[source]?.let { sourceIndexes[it].declarations[name].orEmpty() }

    /** How long [source] really is, on the same terms as [enclosing] — null without a usable local file. */
    fun lengthOf(source: GhidraSourceFile) = localSources[source]?.let { sourceIndexes[it].lineCount }

    /** The local files a declaration can be re-attributed to, with the source each one stands for. */
    private val mapped by lazy { sources.mapNotNull { s -> localSources[s]?.let { s to it } } }

    /**
     * The one file whose real text declares [name] at [line], or null where none does or several do.
     *
     * Unique answers only: the root is here to add facts, and "one of these files declares it" is
     * not one. Where it cannot tell, the existing hints keep the declaration they had.
     */
    private val declarers = MemoNull { decl: Type.Decl ->
        val window = decl.line - DECL_SLACK..decl.line + DECL_SLACK
        mapped.singleOrNull { (_, file) ->
            sourceIndexes[file].declarations[decl.name].orEmpty().any { it in window }
        }?.first
    }

    private fun declarerOf(decl: Type.Decl) = declarers(decl)

    // A function is decompiled once for the whole run, not once per file that renders part of it: with
    // inlined code now placed in the header it came from, one std::string method is wanted by every
    // file that inlines it, and decompilation is ~all of the runtime.
    private val decompiled = mutableMapOf<Address, Decompiled>()

    /** One function's decompilation: the rows the render places, and the dataflow behind them. */
    class Decompiled(val lines: List<DecompLine>, val flow: VarFlow)

    /**
     * Functions Ghidra did not decompile, with its reason: out of [DECOMPILE_SECONDS], or an error
     * (`Overlapping input varnodes` on box2d's `b2CollideCircles`, §62). The render keeps going and
     * falls back to the skeleton's `sig {`, which without this is indistinguishable from a function
     * with nothing in it. A timeout moves with machine load, so two renders of one commit can differ:
     * `xmltest.cpp`'s `main` sits on the boundary and flips run to run (§40).
     */
    val undecompiled = mutableMapOf<Address, String>()

    // Decompiled by [decompileAhead], not yet taken by [decompile].
    private val ahead = mutableMapOf<Address, DecompileResults>()

    private val parallel = lazy {
        object : DecompilerCallback<DecompileResults>(program, {}) {
            override fun process(results: DecompileResults, monitor: TaskMonitor) = results
        }.apply { setTimeout(DECOMPILE_SECONDS) }
    }

    /**
     * Decompiles those of [funcs] not decompiled yet, on every CPU, for [decompile] to take. Run before a file
     * renders anything: rendering it can define data the decompiler would show.
     */
    fun decompileAhead(funcs: Collection<Func>) {
        if (decomp == null) return
        val todo = funcs.filter { it.addr !in decompiled && it.addr !in ahead }
            .mapNotNull { program.functionManager.getFunctionAt(it.addr) }.distinct()
        if (todo.size < 2) return
        ParallelDecompiler.decompileFunctions(parallel.value, todo, TaskMonitor.DUMMY)
            .filterNotNull().forEach { ahead[it.function.entryPoint] = it }
    }

    fun decompile(func: Func) = decompiled.getOrPut(func.addr) {
        val results = program.functionManager.getFunctionAt(func.addr)?.let { ghFunc ->
            // Run alone what timed out sharing the CPUs.
            ahead.remove(func.addr)?.takeIf { it.decompileCompleted() }
                ?: runCatching { decomp?.decompileFunction(ghFunc, DECOMPILE_SECONDS, TaskMonitor.DUMMY) }.getOrNull()
        }
        if (decomp != null && results?.decompileCompleted() != true) {
            val reason = results?.errorMessage?.trim()?.ifEmpty { null } ?: "no decompilation"
            undecompiled[func.addr] = reason
            warn("render-undecompiled", "${func.demangledName}: $reason")
            return@getOrPut Decompiled(emptyList(), VarFlow(emptyMap(), emptyMap()))
        }
        // Folded onto the function's *own* source, not the file asking: that only governs which locals
        // drop out of the head fold, and the head is used only where the function is defined.
        val lines = with(effectiveSource) { func.source() }?.let { own ->
            // Same address→line lookup [Region] membership uses, narrowed to the function's own
            // source: two branches are only in source order against one file's line numbering.
            val slines = func.lineEntries.filter { it.source == own }.sortedBy { it.addr }
            results?.compressedDecompLines(own, func, spell, mode == Mode.ELIDE_SJLJ)
                // Before the render splits it into regions: swapping branches moves their anchors,
                // and the anchors are what every later pass places by.
                ?.uninvertConditions { line -> line.address?.let { a -> slines.lastOrNull { it.addr <= a }?.line } }
        }
        Decompiled(lines.orEmpty(), results?.varFlow() ?: VarFlow(emptyMap(), emptyMap()))
    }

    // Each row asks for its tokens' spellings several times over (once to size the row, once per
    // offset, once for the text) and the substitution is a regex sweep.

    /**
     * How a decompiler token is spelled in the render: its type name shortened to whatever typedef
     * the import installed, and the `~` Ghidra puts inside a vtable-pointer's name — `PTR_~runtime
     * _error_0043ecfc` — respelled, `~` not being an identifier character (12 of one fixture's 39
     * remaining structural errors).
     *
     * Per token rather than over the assembled row. A row's offsets then index its final text, and
     * the `~` rule sees one name at a time: a destructor call (`p->~string()`) puts its `~` at the
     * start of its own token and a bitwise not is an operator token, so neither can be caught by a
     * rule about what precedes the `~` in the row.
     */
    val spell = Memo { token: ClangToken ->
        shortener.substitute(token.text).let { if ('~' in it) it.respellTilde() else it }
    }

    fun renderSkeleton(source: GhidraSourceFile) = FileRenderer(this, source).render()

    /**
     * Render every source into [dir], one file per source (named from the source path). Wraps the
     * render in a transaction — it defines terminated strings at undefined pointer targets it meets
     * while rendering constant values. Returns the number of files written; stops early if [monitor]
     * is canceled.
     */
    fun renderAll(dir: File, monitor: TaskMonitor = TaskMonitor.DUMMY): Int {
        monitor.initialize(sources.size.toLong(), "Stabs: rendering sources")
        dir.mkdirs()
        // Said once, up front: with a source root given, how much of it the render can actually read.
        // Free without one — no transform means no file to check.
        sources.count { localSources[it] != null }
            .let { if (it > 0) log("render-sources-resolved", "$it of ${sources.size} resolved to a local file") }
        return program.runTransaction("stabs-render-all") {
            sources.asSequence()
                // Named before it is rendered: one source is a whole file's decompilation, seconds of
                // it, and the count alone doesn't say which file is taking them.
                .onEach { monitor.message = "Stabs: rendering ${it.filename}" }
                .map { it to renderSkeleton(it) }
                .takeWhile { runCatching { monitor.incrementProgress() }.isSuccess }
                // A source with nothing to show writes no file. Said out loud rather than skipped in
                // silence: an empty render is either a file gcc mentioned and never described, or a
                // bug in attribution, and the difference is only visible if the name is named.
                .onEach { (source, text) -> if (text.isBlank()) warn("render-empty", "$source: no file written") }
                .filter { (_, text) -> text.isNotBlank() }
                .onEach { (source, text) ->
                    dir.resolve(source.outputPath.toFile()).apply { parentFile?.mkdirs() }.writeText(text)
                }
                .count()
        }
    }

    /**
     * Shortener seeded from the stabs typedefs themselves (typedef name → aliased type's name), for the
     * skeleton renderer, which spells types from the harvest AST rather than the DTM (so the DTM
     * shortening pass doesn't reach it). Only typedefs whose target is a template instantiation (has a
     * `<`) are used — that excludes base-type aliases (`fpos_t`→`longlong`) without DataType lookups.
     */
    fun harvestTemplateShortener(): TemplateNameShortener = TemplateNameShortener(
        types.allTypes.mapNotNull { ast ->
            ast.name?.let { name ->
                types.targetSpelling(ast.body)?.takeIf { it.isTemplated && it.length > name.length }?.let { name to it }
            }
        }.toMap(),
    )

    // We own the DecompInterface, so terminate its process rather than just detaching the program.
    override fun close() {
        decomp?.dispose()
        if (parallel.isInitialized()) parallel.value.dispose()
    }

    companion object {
        // Ghidra's own default is 30s; a function that needs longer is rare enough to be worth naming
        // rather than waiting for (§40).
        private const val DECOMPILE_SECONDS = 30

        /** How far off gcc's declaration line the source's own may be — see [Renderer.declarerOf]. */
        private const val DECL_SLACK = 1

        /** What a compiler is handed on the command line; everything else a unit reaches by #include. */
        private val UNIT_EXTENSIONS = setOf("c", "cc", "cpp", "cxx", "c++", "C", "ii")
    }
}
