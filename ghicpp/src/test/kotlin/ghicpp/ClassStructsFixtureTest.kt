package ghicpp

import ghicpp.analyzers.ItaniumRttiAnalyzer
import ghicpp.analyzers.MsvcRttiAnalyzer
import ghidra.app.plugin.core.analysis.AutoAnalysisManager
import ghidra.program.model.data.Pointer
import ghidra.program.model.data.Structure
import ghidra.program.model.listing.Program
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.AnalysisProbe
import ghidrakt.diagnose.CapturingSink
import ghidrakt.options.analyzerOptions
import ghidrakt.options.set
import ghidrakt.options.setAnalyzerEnabled
import ghidrakt.test.TestBinaries
import ghidrakt.test.mustBe
import org.junit.jupiter.api.*
import java.io.File

/**
 * A stripped [fixture] under `features/` through the whole analysis, once for all its tests: the class pass
 * lays each class struct off the RTTI and the constructors, under [vfptrModel] for every class analyzer.
 */
@Tag("integration")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
abstract class ClassStructsFixtureTest(
    private val fixture: String,
    private val compiler: String,
    private val vfptrModel: VfptrModel = VfptrModel.OPTION.default,
    /** Analyzers turned off, by name. */
    private val disabled: List<String> = emptyList(),
) : AbstractGhidraHeadlessIntegrationTest() {
    private lateinit var loaded: LoadedProgram
    protected val program: Program get() = loaded.program

    /** What the analyzers reported on the first analysis. */
    protected val reported = CapturingSink()

    @BeforeAll
    fun analyze() {
        loaded = loadProgram(File(TestBinaries.HELLOS, fixture), compiler)
        AnalysisProbe.install(program, AnalysisProbe(reported))
        program.runTransaction("vfptr model") {
            for (analyzer in listOf(ItaniumRttiAnalyzer.NAME, MsvcRttiAnalyzer.NAME)) {
                program.analyzerOptions(analyzer)[VfptrModel.OPTION] = vfptrModel
            }
            disabled.forEach { program.setAnalyzerEnabled(it, false) }
        }
        analyzeAll()
        AnalysisProbe.clear(program)
    }

    @AfterAll
    fun close() {
        if (::loaded.isInitialized) loaded.close()
    }

    // The other tests see the program analysed twice, as they would once the analysis is idempotent.
    @Test
    fun `analysing again lays every class struct as before, and adds no type but pointers`() {
        val layouts = classLayouts()
        val types = typePaths()
        analyzeAll()
        classLayouts() mustBe layouts
        typePaths() mustBe types
    }

    /** [cls]'s struct, a field per line: its offset, then its name and its type's. */
    protected fun Program.layout(cls: String) =
        (dataTypeManager.getDataType("/ClassDataTypes/$cls/$cls") as Structure).layout()

    private fun Structure.layout() = definedComponents.map { it.offset to "${it.fieldName}: ${it.dataType.name}" }

    private fun classLayouts() = program.dataTypeManager.allStructures.asSequence()
        .filter { it.categoryPath.path.startsWith("/ClassDataTypes/") }
        .associate { it.pathName to it.layout() }

    // A pointer to a type is made on use, which a second analysis may find more of.
    private fun typePaths() = program.dataTypeManager.allDataTypes.asSequence()
        .filterNot { it is Pointer }
        .map { it.pathName }
        .toSortedSet()

    private fun analyzeAll() {
        val mgr = AutoAnalysisManager.getAnalysisManager(program)
        mgr.initializeOptions()
        mgr.reAnalyzeAll(null)
        program.runTransaction("auto-analyze") {
            mgr.startAnalysis(TaskMonitor.DUMMY)
            mgr.waitForAnalysis(null, TaskMonitor.DUMMY)
        }
    }
}
