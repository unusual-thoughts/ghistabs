package ghicpp.hierarchy

import ghicpp.ClassHierarchyRecords.Companion.readClassRecord
import ghicpp.abi.generic.PlainVtableParser
import ghicpp.recover.ClassPass
import ghicpp.recover.GenericVftableFinder
import ghidra.program.database.ProgramBuilder
import ghidra.program.model.address.AddressSet
import ghidra.program.model.data.Array
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.RefType
import ghidra.program.model.symbol.SourceType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.DummySink
import ghidrakt.test.mustBe
import ghidrakt.test.mustBeNull
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/**
 * An x86 program with no RTTI where a function stores the address of a table of two function pointers, which the
 * class pass takes for a class's vftable, the function for its constructor.
 */
@Tag("integration")
class NotVftableIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private lateinit var builder: ProgramBuilder
    private val program: Program get() = builder.program

    @BeforeEach
    fun setUp() {
        builder = ProgramBuilder("not-a-vftable", ProgramBuilder._X86)
        builder.setExecute(builder.createMemory(".text", "0x401000", 0x200), true)
        builder.createMemory(".data", "0x402000", 0x100)
        // mov dword ptr [ecx], TABLE; mov eax, ecx; ret
        builder.setBytes(STORER, "c7 01 10 20 40 00 8b c1 c3")
        builder.setBytes(F1, "c3")
        builder.setBytes(F2, "c3")
        builder.setBytes(TABLE, "00 11 40 00 10 11 40 00")
        val bodies = listOf(STORER to 9, F1 to 1, F2 to 1)
        for ((at, length) in bodies) builder.disassemble(at, length)
        builder.createMemoryReference(STORER, TABLE, RefType.DATA, SourceType.ANALYSIS, 0)
        builder.withTransaction {
            for ((at, length) in bodies) {
                val start = builder.addr(at)
                program.functionManager.createFunction(
                    null,
                    start,
                    AddressSet(start, start.add(length - 1L)),
                    SourceType.DEFAULT,
                )
            }
            GenericVftableFinder(program).seed() mustBe 1
            ClassPass(program, PlainVtableParser(program), DummySink).run(TaskMonitor.DUMMY)
        }
    }

    @AfterEach
    fun tearDown() = builder.dispose()

    private fun seeded() = ClassHierarchy.of(program, hasStabs = false).classes.single {
        it.vftable ==
            builder.addr(TABLE)
    }

    @Test
    fun `a dismissed table is laid as pointers, its class gone and its functions global again`() {
        val cls = seeded()
        program.functionManager.getFunctionAt(builder.addr(F1)).parentNamespace.name mustBe cls.name
        program.runTransaction("dismiss") {
            program.dismissVftable(ClassHierarchy.of(program, hasStabs = false), cls)
        }.mustBeNull()

        ClassHierarchy.of(program, hasStabs = false).classes.none { it.id == cls.id } mustBe true
        program.readClassRecord().orEmpty().containsKey(cls.id) mustBe false
        for (at in listOf(STORER, F1, F2)) {
            val func = program.functionManager.getFunctionAt(builder.addr(at))
            func.parentNamespace.isGlobal mustBe true
            func.symbol.source mustBe SourceType.DEFAULT
        }
        val laid = program.listing.getDefinedDataAt(builder.addr(TABLE))
        (laid.dataType is Array) mustBe true
        laid.length mustBe 8
        program.bookmarkManager.getBookmarks(builder.addr(TABLE)).single().category mustBe NOT_A_VFTABLE
    }

    @Test
    fun `the vftable finder passes over a dismissed table`() {
        program.runTransaction("dismiss") {
            program.dismissVftable(ClassHierarchy.of(program, hasStabs = false), seeded())
        }
        program.runTransaction("seed again") { GenericVftableFinder(program).seed() } mustBe 0
    }

    private companion object {
        const val STORER = "0x401000"
        const val F1 = "0x401100"
        const val F2 = "0x401110"
        const val TABLE = "0x402010"
    }
}
