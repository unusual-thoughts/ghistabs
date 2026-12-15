package ghistabs.entrypoints

import ghidra.app.services.AbstractAnalyzer
import ghidra.app.services.AnalysisPriority
import ghidra.app.services.AnalyzerType
import ghidra.app.util.importer.MessageLog
import ghidra.framework.options.Options
import ghidra.program.model.address.AddressSetView
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import ghidrakt.diagnose.BookmarkSink
import ghidrakt.diagnose.MessageLogSink
import ghidrakt.diagnose.TeeSink
import ghidrakt.options.analyzerOptions
import ghidrakt.runTransaction
import ghistabs.importer.ImportContext
import ghistabs.importer.ImportOptions
import ghistabs.importer.ImportOptions.Companion.isStabsDone
import ghistabs.importer.ImportOptions.Companion.registerStabs
import ghistabs.importer.ImportOptions.Companion.stabsOptions
import ghistabs.importer.ImportProbe
import ghistabs.importer.import
import ghistabs.index.StabsDiagnostics
import ghistabs.parse.StabReader

/**
 * Imports STABS debug info (.stab/.stabstr) into Ghidra: types, function signatures,
 * locals, C++ classes, vtables. Covers gcc 3.2 through 12 — 13 dropped stabs emission — on both
 * Unix and Cygwin targets, across ELF, PE/COFF and a.out (where the records live in the linker
 * symbol table rather than in debug sections).
 *
 * Auto-runs once per program (gated by [ImportOptions.Companion.STABS_DONE]); re-runnable via the
 * `Tools > Stabs > Re-import` menu action.
 */
class StabsAnalyzer :
    AbstractAnalyzer(
        NAME,
        "Imports STABS debug info (.stab/.stabstr) — types, function signatures, locals, C++ classes, vtables.",
        AnalyzerType.BYTE_ANALYZER,
    ) {
    init {
        // Must run AFTER Ghidra's demangler (~897). Earlier and we promote function symbols to
        // IMPORTED before the demangler runs — it then skips them, leaving names mangled.
        priority = AnalysisPriority.LOW_PRIORITY
        setDefaultEnablement(true)
        setSupportsOneTimeAnalysis()
    }

    override fun getDefaultEnablement(program: Program): Boolean = true

    override fun canAnalyze(program: Program): Boolean = !program.isStabsDone && StabReader.hasStabs(program)

    /**
     * Also turns off the GNU demangler's standard replacements before the first import, so the names it gives
     * the loader's symbols spell their templates as the stabs do. The demangler runs before this analyzer.
     */
    override fun registerOptions(options: Options, program: Program) {
        options.registerStabs()
        if (canAnalyze(program)) {
            program.runTransaction("Stabs: demangle without standard replacements") {
                program.analyzerOptions(GNU_DEMANGLER).setBoolean(STANDARD_REPLACEMENTS, false)
            }
        }
    }

    override fun added(program: Program, set: AddressSetView, monitor: TaskMonitor, msg: MessageLog): Boolean {
        val options = program.stabsOptions()
        val probe = ImportProbe.get(program)

        val ctx = ImportContext(
            program,
            monitor,
            // Bookmark every addressed diagnostic (unconditional); MessageLog gets output at/above minLevel.
            // Tee the emitting terminal onto the probe's raw CapturingSink so tests can inspect output;
            // counting is the shared probe.diagnostics accumulator, tee'd in ImportContext.
            terminal = TeeSink(BookmarkSink(program), MessageLogSink(msg, options.minLogLevel, NAME), probe?.terminal),
            options,
            diagnostics = probe?.diagnostics ?: StabsDiagnostics(),
        )
        // A test installed `probe` to read what the analyzer built (registry dump, DemanglerReplacer);
        // hand back the materialized artifacts. Null on a re-fired pass (import short-circuits on
        // isStabsDone) — don't clobber. No-op in production (probe == null).
        ctx.import().artifacts?.let { probe?.artifacts = it }

        return true
    }

    companion object {
        const val NAME = ImportOptions.ANALYZER
        private const val GNU_DEMANGLER = "Demangler GNU"
        private const val STANDARD_REPLACEMENTS = "Use Standard Text Replacements"
    }
}
