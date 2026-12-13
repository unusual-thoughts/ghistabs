package ghicpp

import ghidra.app.plugin.core.analysis.AutoAnalysisManager
import ghidra.program.model.listing.Function
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.test.TestBinaries
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import java.io.File

/**
 * Each fixture through the whole analysis: how [Footprint.work] is spread over the functions that call nothing and
 * store nothing outside their frame. Each count is split by whether the function keeps a frame, and by how many
 * data references point at it, as a vtable slot does.
 */
@Tag("probe")
class FootprintProbe : AbstractGhidraHeadlessIntegrationTest() {
    @ParameterizedTest
    @CsvSource(
        "features/hello_msvc.exe, windows",
        "features/hello_msvc_clang.exe, windows",
        "features/hello_elf_gcc12, gcc",
        "features/hello_elf64_gcc13_nortti, gcc",
        "features/hello_gcc421.exe, gcc",
        "xmltest, gcc",
        "box2d_tests, gcc",
        "xmltest_gcc421.exe, gcc",
        "crypto_mi_test_gcc421.exe, gcc",
        "locale_test_customlibstdcxx.exe, gcc",
    )
    fun dump(name: String, compiler: String) {
        val only = System.getenv("PROBE_FIXTURE")
        assumeTrue(only == null || name.contains(only))
        val file = TestBinaries.file(name)
        loadProgram(file, compiler).use { loaded ->
            val program = loaded.program
            val mgr = AutoAnalysisManager.getAnalysisManager(program)
            mgr.initializeOptions()
            mgr.reAnalyzeAll(null)
            program.runTransaction("auto-analyze") {
                mgr.startAnalysis(TaskMonitor.DUMMY)
                mgr.waitForAnalysis(null, TaskMonitor.DUMMY)
            }
            fun Function.dataRefs() = program.referenceManager.getReferencesTo(entryPoint).iterator().asSequence()
                .filter { program.listing.getInstructionAt(it.fromAddress) == null }
                .map { it.fromAddress }.distinct().count()
            val rows = program.functionManager.getFunctions(true).iterator().asSequence()
                .filterNot { it.isExternal || it.isThunk }
                .mapNotNull { f -> f.footprint()?.let { Triple(f, it, f.dataRefs()) } }
                .filter { (_, fp, _) -> !fp.calls && !fp.storesOutside }
                .toList()
            val out = File("build/test-output/footprint/${file.name}.txt")
            out.parentFile.mkdirs()
            out.bufferedWriter().use { w ->
                w.write("work frame: all, data-referenced, referenced 2+ times\n")
                rows.groupBy {
                    it.second.work to it.second.storesInside
                }.toSortedMap(compareBy({ it.first }, { it.second }))
                    .forEach { (key, fs) ->
                        val (work, frame) = key
                        w.write(
                            "$work ${if (frame) "frame" else "-"}: ${fs.size} ${fs.count {
                                it.third > 0
                            }} ${fs.count { it.third > 1 }}\n",
                        )
                    }
                w.write("\n")
                for ((f, fp, refs) in rows.sortedWith(compareBy({ -it.second.work }, { it.first.entryPoint }))) {
                    val frame = if (fp.storesInside) "frame" else "-"
                    w.write(
                        "${fp.work} $frame refs=$refs ${f.body.numAddresses} bytes ${f.entryPoint} ${f.getName(
                            true,
                        )}\n",
                    )
                }
            }
        }
    }
}
