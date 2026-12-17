package ghicpp.dwarf

import ghicpp.ClassHierarchyRecords.Companion.readClassRecord
import ghidra.app.plugin.core.analysis.AutoAnalysisManager
import ghidra.program.model.data.Structure
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.Namespace
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.test.TestBinaries
import ghidrakt.test.mustBe
import org.junit.jupiter.api.*
import java.io.File

/**
 * `features/crypto.cc` built by gcc 13 with DWARF 5, whose classes sit in namespaces. Ghidra's DWARF import files a
 * namespaced class's struct under `/DWARF/<its header>/<its namespaces>`, as in `/DWARF/std_mutex.h/std/mutex`.
 */
@Tag("integration")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class DwarfNamespacedStructsIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private lateinit var loaded: LoadedProgram
    private val program: Program get() = loaded.program

    @BeforeAll
    fun analyze() {
        loaded = loadProgram(File(TestBinaries.HELLOS, "crypto_elf64_gcc13_dwarf5"), "gcc")
        val mgr = AutoAnalysisManager.getAnalysisManager(program)
        mgr.initializeOptions()
        mgr.reAnalyzeAll(null)
        program.runTransaction("auto-analyze") {
            mgr.startAnalysis(TaskMonitor.DUMMY)
            mgr.waitForAnalysis(null, TaskMonitor.DUMMY)
        }
    }

    @AfterAll
    fun close() {
        if (::loaded.isInitialized) loaded.close()
    }

    private val structs: Map<String, Structure?> by lazy {
        program.readClassRecord().orEmpty().entries.associate { (id, entry) ->
            (program.symbolTable.getSymbol(id)?.`object` as Namespace).getName(true) to
                entry.structId?.let(program.dataTypeManager::getDataType) as? Structure
        }
    }

    @Test
    fun `a namespaced class's struct is recorded and its base field takes the class passes' name`() {
        structs.getValue("std::mutex")?.getComponentAt(0)?.fieldName mustBe "_base_"
    }

    @Test
    fun `no recorded struct keeps a base field named by Ghidra's DWARF import`() {
        structs.values.filterNotNull().filter { s ->
            s.definedComponents.any { it.fieldName.orEmpty().startsWith("super_") }
        }
            .map { it.pathName } mustBe emptyList()
    }
}
