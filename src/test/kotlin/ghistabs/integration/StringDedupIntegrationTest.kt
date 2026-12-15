package ghistabs.integration

import ghidra.app.plugin.core.analysis.AutoAnalysisManager
import ghidra.app.util.importer.MessageLog
import ghidra.program.model.data.Structure
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.CapturingSink
import ghidrakt.diagnose.Level
import ghidrakt.test.*
import ghistabs.entrypoints.StabsAnalyzer
import ghistabs.importer.ImportContext
import ghistabs.importer.ImportOptions
import ghistabs.importer.ImportOptions.Companion.enableStabsAnalyzer
import ghistabs.importer.ImportProbe
import ghistabs.test.disableWindowsResourceAnalyzer
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/**
 * Guards TODO issue 1: `std::string` must materialize as a single filled struct under `/std`, with no
 * empty shadow beside it. With standard replacements off, Ghidra's GNU demangler expands `Ss` to
 * `std::basic_string<char,…>` and files the `this` type of its methods under the bare template name in
 * `/Demangler`, which the stub replacement retypes; our filled type sits at `/std/basic_string<char,…>`,
 * or at `/std/string` once typedef shortening renames it.
 *
 * Runs the analyzer in CONCURRENT mode (scheduled alongside full auto-analysis, incl. the demangler) so
 * the demangler's class-struct creation is exercised the same way the GUI triggers it — an AFTER-mode
 * import never sees those symbols demangled. Both shortening modes are checked.
 */
@Tag("integration")
class StringDedupIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    @Test
    fun singleStringTypeShorteningOff() = assertSingleStringType(shorten = false)

    @Test
    fun singleStringTypeShorteningOn() = assertSingleStringType(shorten = true)

    private fun assertSingleStringType(shorten: Boolean) {
        val fixture = Fixtures.orDefault(DEFAULT_FIXTURE)

        val log = MessageLog()
        val monitor = TaskMonitor.DUMMY
        withProgram(fixture, log = log, monitor = monitor) { program ->
            val mgr = AutoAnalysisManager.getAnalysisManager(program)
            val ctx = ImportContext(
                program,
                TaskMonitor.DUMMY,
                CapturingSink(),
                ImportOptions {
                    shortenTypedefs = shorten
                    minLogLevel = Level.DEBUG
                },
            )
            ImportProbe.install(ctx)

            // CONCURRENT: schedule our analyzer for the next pass so it runs at LOW_PRIORITY
            // alongside Ghidra's demangler (which creates the `/std/string` class struct).
            val discovered = mgr.getAnalyzer(StabsAnalyzer.NAME)
            discovered.mustNotBeNull("StabsAnalyzer not discovered by ClassSearcher")
            program.enableStabsAnalyzer { shortenTypedefs = shorten }
            mgr.initializeOptions()
            program.disableWindowsResourceAnalyzer()
            mgr.scheduleOneTimeAnalysis(discovered, program.memory)
            mgr.reAnalyzeAll(null)
            program.runTransaction("auto-analyze") {
                mgr.startAnalysis(monitor)
                mgr.waitForAnalysis(null, monitor)
            }

            val dtm = program.dataTypeManager
            // Shortening ON renames the body `basic_string<char,…>` → `string` in place.
            val filledName = "basic_string<char,std::char_traits<char>,std::allocator<char>>"
            val structs = dtm.allDataTypes.asSequence().filterIsInstance<Structure>().toList()

            // (1) Exactly one filled (non-empty) `string`/`basic_string` struct, outside `/Demangler`.
            val bodies = structs
                .filter { !it.categoryPath.path.startsWith("/Demangler") }
                .filter { it.name == filledName || it.name == "string" }
            val filled = bodies.filter { it.numComponents > 0 }
            filled.size.mustBe(
                1,
                "expected exactly one filled string struct (shorten=$shorten); got " +
                    bodies.joinToString { "${it.pathName}(nc=${it.numComponents})" },
            )

            // (2) No empty `string`-named stub survives. Empty structs report length 1 / 0 components.
            val emptyStubs = structs
                .filter { it.name == "string" && (it.numComponents == 0 || it.isZeroLength) }
                .map { it.pathName }
            emptyStubs.mustBeEmpty("empty `string` stub(s) survived the fold (shorten=$shorten): $emptyStubs")

            // (3) The filled type is filed under its namespace, by the name the mode gives it.
            val path = "/std/" + if (shorten) "string" else filledName
            val stdString = dtm.getDataType(path)
            stdString.mustBeA<Structure>("`$path` is not a Structure (shorten=$shorten): ${stdString?.pathName}")
            (stdString as Structure).must("`$path` is an empty shadow (shorten=$shorten)") {
                numComponents > 0
            }
        }
    }

    private companion object {
        /** Any libstdc++-linked C++ fixture will do; this one is committed and std::string-heavy. */
        const val DEFAULT_FIXTURE = "locale_test_gcc345_fullstabs.exe"
    }
}
