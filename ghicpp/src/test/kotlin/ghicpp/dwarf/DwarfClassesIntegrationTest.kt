package ghicpp.dwarf

import ghicpp.Access
import ghicpp.Access.*
import ghicpp.ClassHierarchyRecords.Companion.readClassRecord
import ghicpp.ClassRecordSource
import ghicpp.MemberAttrs.Companion.memberAttrs
import ghicpp.VirtKind
import ghicpp.hierarchy.ClassHierarchy
import ghidra.app.plugin.core.analysis.AutoAnalysisManager
import ghidra.program.model.data.Pointer
import ghidra.program.model.data.Structure
import ghidra.program.model.gclass.ClassUtils
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.Namespace
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.test.TestBinaries
import ghidrakt.test.mustBe
import ghidrakt.test.mustBeTrue
import org.junit.jupiter.api.*
import java.io.File

/**
 * `features/hello.cc` built with DWARF 5 instead of stabs, through the whole analysis: the class record and member
 * attributes the DWARF gives, which Ghidra's DWARF import drops. Both builds are x86-64, so the offsets agree.
 */
@Tag("integration")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
abstract class DwarfClassesIntegrationTest(private val fixture: String) : AbstractGhidraHeadlessIntegrationTest() {
    class Gcc13 : DwarfClassesIntegrationTest("hello_elf64_gcc13_dwarf5")

    class Clang18 : DwarfClassesIntegrationTest("hello_elf64_clang18_dwarf5")

    private lateinit var loaded: LoadedProgram
    private val program: Program get() = loaded.program

    @BeforeAll
    fun analyze() {
        loaded = loadProgram(File(TestBinaries.HELLOS, fixture), "gcc")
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

    private data class Base(val name: String, val isVirtual: Boolean, val access: Access?, val offset: Long?)

    private fun nameOf(id: Long) = (program.symbolTable.getSymbol(id)?.`object` as? Namespace)?.getName(true)

    private val bases: Map<String, List<Base>> by lazy {
        program.readClassRecord().orEmpty().entries.associate { (id, entry) ->
            nameOf(id).orEmpty() to entry.bases.map {
                Base(it.namespaceId?.let(::nameOf) ?: it.name.orEmpty(), it.isVirtual, it.access, it.offset)
            }
        }
    }

    @Test
    fun `every base keeps its virtuality, access and offset`() {
        bases.filterKeys { it in EXPECTED } mustBe EXPECTED
    }

    @Test
    fun `a class with no base and no member function is recorded once a class derives from it`() {
        listOf("Base", "Empty", "Point").forEach { (it in bases).mustBeTrue() }
    }

    @Test
    fun `each member function has the access, virtuality and cv-qualifiers it was declared with`() {
        fun attrs(cls: String, name: String) = program.functionManager.getFunctions(true).seq
            .filter { it.name == name && it.parentNamespace.getName(true) == cls }
            .mapNotNull { program.memberAttrs(it.entryPoint) }
            .map { listOf(it.access, it.virt, it.isConst, it.isVolatile) }.toSet()
        attrs("Quals", "get") mustBe setOf(
            listOf(PUBLIC, VirtKind.NORMAL, false, false),
            listOf(PUBLIC, VirtKind.NORMAL, true, false),
            listOf(PUBLIC, VirtKind.NORMAL, false, true),
            listOf(PUBLIC, VirtKind.NORMAL, true, true),
        )
        attrs("Quals", "count") mustBe setOf(listOf(PUBLIC, VirtKind.STATIC, false, false))
        attrs("Circle", "area") mustBe setOf(listOf(PUBLIC, VirtKind.VIRTUAL, true, false))
        attrs("Secret", "sum") mustBe setOf(listOf(PUBLIC, VirtKind.NORMAL, true, false))
    }

    @Test
    fun `the hierarchy takes the classes as described by debug info`() {
        ClassRecordSource.describedElsewhere(program).mustBeTrue()
        val diamond = ClassHierarchy.of(program).classes.single { it.qualifiedName == "Diamond" }
        diamond.origin mustBe ClassHierarchy.Origin.described("DWARF")
        diamond.bases.map { it.name } mustBe listOf("Left", "Right", "Named")
    }

    @Test
    fun `a class struct's base and vptr fields take the class passes' names`() {
        fun fields(cls: String): Map<Int, String> {
            val id = program.readClassRecord().orEmpty().entries.single { nameOf(it.key) == cls }.value.structId
            val struct = id?.let(program.dataTypeManager::getDataType) as Structure
            return struct.definedComponents.associate { it.offset to it.fieldName.orEmpty() }
        }
        // Each vptr is split out of the base holding it, so a split base's fields follow the vptr.
        fields("Diamond").filterKeys { it in setOf(8, 16, 40) } mustBe
            mapOf(8 to "_base_Left", 16 to "_base_Right", 40 to "_base_Named")
        fields("Shape")[0] mustBe ClassUtils.VFPTR
        fields("Circle")[8] mustBe "_base_"
    }

    @Test
    fun `each vtable pointer points at the vftable laid where it points`() {
        fun vfptrs(cls: String): Map<Int, String> {
            val id = program.readClassRecord().orEmpty().entries.single { nameOf(it.key) == cls }.value.structId
            val struct = id?.let(program.dataTypeManager::getDataType) as Structure
            return struct.definedComponents.filter { it.fieldName == ClassUtils.VFPTR }
                .associate { it.offset to ((it.dataType as Pointer).dataType?.name ?: "?") }
        }
        vfptrs("Shape") mustBe mapOf(0 to "Shape_vftable")
        vfptrs("Circle") mustBe mapOf(0 to "Circle_vftable")
        vfptrs("Label") mustBe mapOf(0 to "Label_vftable_for_Rect", 32 to "Label_vftable_for_Named")
        vfptrs("Diamond") mustBe mapOf(0 to "Diamond_vftable_for_Left", 32 to "Diamond_vftable_for_Named")
    }

    companion object {
        private val EXPECTED = mapOf(
            "Circle" to listOf(Base("Shape", false, PUBLIC, 0)),
            "Left" to listOf(Base("Base", true, PUBLIC, null)),
            "Right" to listOf(Base("Base", true, PUBLIC, null)),
            "Diamond" to listOf(
                Base("Left", false, PUBLIC, 0),
                Base("Right", false, PUBLIC, 16),
                Base("Named", false, PUBLIC, 32),
            ),
            "Label" to listOf(Base("Rect", false, PUBLIC, 0), Base("Named", false, PUBLIC, 32)),
            "Up" to listOf(Base("Core", true, PUBLIC, null)),
            "Both" to listOf(Base("Up", false, PUBLIC, 0), Base("Down", false, PUBLIC, 16)),
            "Quals" to listOf(Base("Empty", false, PUBLIC, 0)),
            "Secret" to listOf(Base("Logger", false, PRIVATE, 0), Base("Point", false, PROTECTED, 8)),
        )
    }
}
