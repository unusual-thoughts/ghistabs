package ghicpp.fixup

import ghicpp.fixup.StartupKind.INIT
import ghicpp.fixup.StartupKind.TERM
import ghicpp.recover.GenericVftableFinder
import ghidra.app.plugin.core.analysis.AutoAnalysisManager
import ghidra.program.database.ProgramBuilder
import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressSet
import ghidra.program.model.data.Array
import ghidra.program.model.data.ArrayDataType
import ghidra.program.model.data.DataType
import ghidra.program.model.data.FunctionDefinitionDataType
import ghidra.program.model.data.Pointer
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.data.TypedefDataType
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.SourceType.DEFAULT
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.CapturingSink
import ghidrakt.test.TestBinaries
import ghidrakt.test.mustBe
import ghidrakt.test.mustBeEmpty
import org.junit.jupiter.api.*
import java.io.File

/**
 * A `features/hello` build through the whole analysis, once for all its tests: its init and term arrays are laid
 * as arrays of pointers, where [expected] says (address, words, kind), and the functions in them are defined
 * and named.
 */
@Tag("integration")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
abstract class StartupArraysIntegrationTest(private val fixture: String, private val compiler: String) :
    AbstractGhidraHeadlessIntegrationTest() {
    private lateinit var loaded: LoadedProgram
    private val program: Program get() = loaded.program
    private val ptr get() = program.defaultPointerSize

    abstract fun Program.expected(): List<Triple<Address, Int, StartupKind>>

    protected fun Program.at(offset: Long): Address = addressFactory.defaultAddressSpace.getAddress(offset)

    @BeforeAll
    fun analyze() {
        loaded = loadProgram(File(TestBinaries.HELLOS, fixture), compiler)
        val mgr = AutoAnalysisManager.getAnalysisManager(program)
        mgr.initializeOptions()
        mgr.reAnalyzeAll(null)
        program.runTransaction("auto-analyze") { mgr.startAnalysis(TaskMonitor.DUMMY) }
    }

    @AfterAll
    fun close() {
        if (::loaded.isInitialized) loaded.close()
    }

    @Test
    fun `each array is found and laid as an array of pointers`() {
        val expected = program.expected()
        StartupArrays(program).arrays.map { Triple(it.start, it.count, it.kind) }.sortedBy { it.first } mustBe expected
        for ((at, count, _) in expected) {
            val array = program.listing.getDataAt(at)?.dataType as? Array
            (array?.numElements to (array?.dataType is Pointer)) mustBe (count to true)
        }
    }

    @Test
    fun `each function an array points at is defined and named`() {
        val unnamed = StartupArrays(program).arrays.flatMap { array ->
            (0 until array.count).mapNotNull { program.pointerAt(array.start + it * ptr) }
                .filter { it.offset != 0L && program.isCode(it) }
                .filter { (program.functionManager.getFunctionAt(it)?.symbol?.source ?: DEFAULT) == DEFAULT }
        }
        unnamed.mustBeEmpty()
    }

    @Test
    fun `no array is taken for a vtable`() {
        val arrays = StartupArrays(program).arrays.map { it.start..(it.start + (it.count * ptr - 1)) }
        GenericVftableFinder(program).potentialVtables.filter { table -> arrays.any { table.addr in it } }.mustBeEmpty()
    }
}

/** `_initterm_e(__xi_a, __xi_z)` and `_initterm(__xc_a, __xc_z)`, both called through the UCRT's imports. */
class MsvcStartupArraysIntegrationTest : StartupArraysIntegrationTest("hello_msvc.exe", "windows") {
    override fun Program.expected() = listOf(Triple(at(0x4040dc), 3, INIT), Triple(at(0x4040ec), 3, INIT))
}

/** `__CTOR_LIST__` with three constructors and an empty `__DTOR_LIST__`, in `.text`, with no symbol naming them. */
class MingwStartupArraysIntegrationTest : StartupArraysIntegrationTest("hello_gcc421_stripped.exe", "gcc") {
    override fun Program.expected() = listOf(Triple(at(0x40a840), 5, INIT), Triple(at(0x40a854), 2, TERM))
}

/** `.ctors` and `.dtors`, each a `-1` word, the pointers and a null word. */
class ElfCtorsStartupArraysIntegrationTest : StartupArraysIntegrationTest("hello_elf_gcc34", "gcc") {
    override fun Program.expected() = listOf(Triple(at(0x804b9c4), 3, INIT), Triple(at(0x804b9d0), 2, TERM))
}

/** `.init_array` and `.fini_array` of a PIE, which Ghidra loads at an image base. */
class ElfInitArrayStartupArraysIntegrationTest : StartupArraysIntegrationTest("hello_elf_gcc12_stripped", "gcc") {
    override fun Program.expected() = listOf(Triple(imageBase + 0x5b74, 2, INIT), Triple(imageBase + 0x5b7c, 1, TERM))
}

/**
 * gbl-ctors.h declares `func_ptr __CTOR_LIST__[2]`, and stabs lay that array before or after this analyzer runs,
 * depending on the import mode. A declared type at the list stays, and a pointer Ghidra discovered there does not.
 */
@Tag("integration")
class DeclaredStartupArrayIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private val builder = ProgramBuilder("ctors", ProgramBuilder._X86, "windows", this).apply {
        setExecute(createMemory(".text", "0x401000", 0x100), true)
        setBytes("0x401080", "ff ff ff ff 00 10 40 00 10 10 40 00 00 00 00 00")
        createLabel("0x401080", "__CTOR_LIST__")
    }
    private val program get() = builder.program
    private val start get() = program.addressFactory.defaultAddressSpace.getAddress(0x401080)

    @AfterEach
    fun tearDown() = builder.dispose()

    private fun layOver(found: DataType): Int = program.runTransaction("lay") {
        program.listing.createData(start, found)
        StartupArrays(program).lay()
        (program.listing.getDataAt(start).dataType as Array).numElements
    }

    @Test
    fun `a declared array at the list start keeps its length`() {
        val funcPtr = TypedefDataType("func_ptr", PointerDataType(FunctionDefinitionDataType("ctor")))
        layOver(ArrayDataType(funcPtr, 2)) mustBe 2
    }

    @Test
    fun `a discovered pointer at the list start is replaced by the whole list`() {
        layOver(PointerDataType()) mustBe 4
    }

    @Test
    fun `a pass over addresses away from the list leaves it alone`() {
        val sink = CapturingSink()
        val elsewhere = program.addressFactory.defaultAddressSpace.getAddress(0x401000)
        program.runTransaction("lay twice") {
            StartupArrays(program, sink).lay()
            StartupArrays(program, sink).lay(within = AddressSet(elsewhere))
        }
        sink.lines.filter { it.tag.startsWith("startup-array") }.size mustBe 1
    }
}
