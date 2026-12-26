package ghistabs.integration

import ghidra.app.plugin.core.analysis.AutoAnalysisManager
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.diagnose.AnalysisProbe
import ghidrakt.diagnose.CapturingSink
import ghidrakt.diagnose.Level
import ghidrakt.loadProgram
import ghidrakt.runTransaction
import ghidrakt.test.TestBinaries
import ghidrakt.test.mustBe
import org.junit.jupiter.api.Tag
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.io.File

/**
 * Every build of `features/hello.cc` through the whole analysis warns only as [EXPECTED] lists: one line per warning,
 * `<fixture>: <warning>`. A fixture it doesn't list warns of nothing.
 */
@Tag("integration")
class HelloWarningsIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    @ParameterizedTest
    @MethodSource("hellos")
    fun `a hello warns only of what the expected list says`(fixture: String) {
        val warnings = analyze(fixture).map { "$fixture: $it" }
        File(OUTPUT, fixture).apply { parentFile.mkdirs() }.writeText(warnings.joinToString("") { "$it\n" })
        warnings mustBe expected.filter { it.startsWith("$fixture: ") }
    }

    private fun analyze(fixture: String): List<String> =
        loadProgram(File(TestBinaries.HELLOS, fixture), compilerOf(fixture)).use {
            val program = it.program
            val sink = CapturingSink()
            AnalysisProbe.install(program, AnalysisProbe(sink))
            val mgr = AutoAnalysisManager.getAnalysisManager(program)
            mgr.initializeOptions()
            mgr.reAnalyzeAll(null)
            program.runTransaction("auto-analyze") {
                mgr.startAnalysis(TaskMonitor.DUMMY)
                mgr.waitForAnalysis(null, TaskMonitor.DUMMY)
            }
            AnalysisProbe.clear(program)
            sink.lines.filter { line -> line.level >= Level.WARN }.map { line -> line.toString() }.sorted()
        }

    private val expected by lazy { EXPECTED.readLines().filter { it.isNotBlank() && !it.startsWith("#") } }

    companion object {
        private val EXPECTED = File("src/test/resources/baselines/hello-warnings.txt")

        /** Where each fixture's warnings are written, to copy into [EXPECTED] where a change is meant. */
        private val OUTPUT = File("build/test-output/hello-warnings")

        private fun compilerOf(fixture: String) = if ("_msvc" in fixture) "windows" else "gcc"

        @JvmStatic
        fun hellos() = TestBinaries.HELLOS.list().orEmpty()
            .filter {
                it.startsWith("hello_") && File(TestBinaries.HELLOS, it).isFile && '.' !in it.removeSuffix(".exe")
            }
            .sorted()
    }
}
