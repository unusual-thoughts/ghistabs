package ghicpp.fixup

import ghidra.app.plugin.core.analysis.AutoAnalysisManager
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.test.TestBinaries
import ghidrakt.test.mustBe
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/**
 * `features/hello.cc` built for i386 with DWARF, through the whole analysis. gcc returns a `Point` there through a
 * hidden pointer that the callee pops, whether the function is a method or not.
 */
@Tag("integration")
class DwarfStructReturnIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    @Test
    fun `a struct returned by value keeps its hidden pointer`() =
        loadProgram(TestBinaries.file("features/hello_elf_gcc12_dwarf5")).use { loaded ->
            val program = loaded.program
            val mgr = AutoAnalysisManager.getAnalysisManager(program)
            mgr.initializeOptions()
            mgr.reAnalyzeAll(null)
            program.runTransaction("auto-analyze") {
                mgr.startAnalysis(TaskMonitor.DUMMY)
                mgr.waitForAnalysis(null, TaskMonitor.DUMMY)
            }
            fun proto(name: String) = program.functionManager.getFunctions(true).seq
                .single { it.name == name }.getPrototypeString(false, false)
            proto("mid") mustBe "Point * mid(Point * __return_storage_ptr__, Point a, Point b)"
            proto("pop") mustBe "Point * pop(Point * __return_storage_ptr__, Stack<Point,_2> * this)"
        }
}
