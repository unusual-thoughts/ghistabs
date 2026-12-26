package ghicpp

import ghicpp.analyzers.DwarfClassAnalyzer
import ghicpp.analyzers.GccVftableLayoutAnalyzer
import ghicpp.analyzers.ItaniumLabelAnalyzer
import ghicpp.analyzers.ItaniumLayoutAnalyzer
import ghicpp.analyzers.ItaniumRttiAnalyzer
import ghicpp.analyzers.ItaniumVirtualBaseAnalyzer
import ghicpp.analyzers.MethodClassAnalyzer
import ghicpp.analyzers.MethodConventionAnalyzer
import ghicpp.analyzers.SjljContextAnalyzer
import ghidra.app.plugin.core.analysis.DWARFAnalyzer
import ghidra.app.plugin.core.analysis.GnuDemanglerAnalyzer
import ghidra.app.util.importer.MessageLog
import ghidra.program.model.listing.Program
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.options.isAnalyzerEnabled
import ghidrakt.test.Fixtures
import ghidrakt.test.TestBinaries
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assumptions.assumeTrue

/**
 * A build of `features/hello.cc` with its symbols, through Ghidra's GNU demangler and DWARF importer and ghicpp's
 * class analyzers alone, in their analysis order: the demangled names, the RTTI labels, the DWARF classes, the
 * vtable layouts, the class pass off the RTTI, then the methods' classes. The rest of Ghidra's auto-analysis does
 * not run, so a test takes seconds.
 */
abstract class HelloFixtureTest : AbstractGhidraHeadlessIntegrationTest() {
    // Cleared once closed: a test instance kept across fixtures would otherwise close one twice.
    private var loaded: LoadedProgram? = null
    protected val program: Program get() = checkNotNull(loaded) { "no fixture loaded" }.program

    protected fun load(fixture: String) {
        assumeTrue(Fixtures.accepts(fixture), "excluded by -Pfixture")
        loaded = open(this, fixture)
    }

    @AfterEach
    fun tearDown() {
        loaded?.close()
        loaded = null
    }

    companion object {
        /** [fixture] loaded for [consumer] and run through the analyzers. */
        fun open(consumer: Any, fixture: String) = consumer.loadProgram(TestBinaries.file("features/$fixture"), "gcc")
            .also { loaded ->
                val program = loaded.program
                program.runTransaction("ghicpp analyzers") {
                    for (analyzer in analyzers()) {
                        if (program.isAnalyzerEnabled(analyzer.name) && analyzer.canAnalyze(program)) {
                            analyzer.added(program, program.memory, TaskMonitor.DUMMY, MessageLog())
                        }
                    }
                }
            }

        /** The gcc and clang builds of `features/hello.cc` with DWARF, whose classes come off it. */
        fun dwarfHellos() = TestBinaries.HELLOS.list().orEmpty().filter {
            it.startsWith("hello_") && "_dwarf" in it && listOf("_msvc", "_stripped").none(it::contains)
        }.sorted()

        /**
         * Every ghicpp analyzer that reads or makes a GNU build's classes, in auto-analysis's order. Left out: the
         * MSVC RTTI and ARM landing pad analyzers, which take no x86 ELF build; the pointer table one, off by default;
         * and those that fix up code or data the class passes don't read: the gcc fix-ups, startup arrays and SJLJ
         * LSDAs.
         */
        private fun analyzers() = listOf(
            GnuDemanglerAnalyzer(),
            DWARFAnalyzer(),
            ItaniumLabelAnalyzer(),
            SjljContextAnalyzer(),
            DwarfClassAnalyzer(),
            MethodConventionAnalyzer(),
            ItaniumLayoutAnalyzer(),
            GccVftableLayoutAnalyzer(),
            ItaniumVirtualBaseAnalyzer(),
            ItaniumRttiAnalyzer(),
            MethodClassAnalyzer(),
        ).sortedBy { it.priority.priority() }

        /**
         * The builds of `features/hello.cc` whose classes come off their Itanium RTTI and symbols: all but the MSVC,
         * gcc 2.x, stripped, no-RTTI and DWARF ones.
         */
        fun rttiHellos() = TestBinaries.HELLOS.list().orEmpty().filter {
            it.startsWith("hello_") && listOf("_msvc", "_gcc2", "_stripped", "_nortti", "_dwarf").none(it::contains)
        }
            .sorted()
    }
}
