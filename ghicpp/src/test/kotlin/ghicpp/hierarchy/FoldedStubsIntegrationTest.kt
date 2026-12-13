package ghicpp.hierarchy

import ghicpp.abi.generic.PlainVtableParser
import ghicpp.recover.ClassPass
import ghicpp.recover.GenericVftableFinder
import ghidra.program.database.ProgramBuilder
import ghidra.program.model.address.AddressSet
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.RefType
import ghidra.program.model.symbol.SourceType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.DummySink
import ghidrakt.test.mustBe
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/**
 * An x86 program with no RTTI and two unrelated classes, each with a constructor storing its table. Both tables
 * hold a `ret` stub, as the linker folds one alike across classes, and a function that stores. By default both are
 * in the same slots.
 */
@Tag("integration")
class FoldedStubsIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private lateinit var builder: ProgramBuilder
    private val program: Program get() = builder.program

    @BeforeEach
    fun setUp() = build(
        tableA = "00 11 40 00 40 11 40 00 50 11 40 00",
        tableB = "10 11 40 00 40 11 40 00 50 11 40 00",
    )

    private fun build(tableA: String, tableB: String) {
        if (::builder.isInitialized) builder.dispose()
        builder = ProgramBuilder("folded-stubs", ProgramBuilder._X86)
        builder.setExecute(builder.createMemory(".text", "0x401000", 0x200), true)
        builder.createMemory(".data", "0x402000", 0x100)
        // mov dword ptr [ecx], table; mov eax, ecx; ret
        builder.setBytes(CTOR_A, "c7 01 10 20 40 00 8b c1 c3")
        builder.setBytes(CTOR_B, "c7 01 20 20 40 00 8b c1 c3")
        // mov eax, dword ptr [ecx+4]; inc eax; inc eax; ret
        for (at in listOf(OWN_A, OWN_B)) builder.setBytes(at, "8b 41 04 40 40 c3")
        // mov dword ptr [ecx+4], 0; ret
        builder.setBytes(SHARED, "c7 41 04 00 00 00 00 c3")
        // mov dword ptr [ecx+8], 0; ret
        builder.setBytes(KEPT, "c7 41 08 00 00 00 00 c3")
        // push 0x19; call OWN_A, which the body ends with: an unnamed pure virtual stub calling what aborts
        builder.setBytes(PURE, "6a 19 e8 89 ff ff ff")
        builder.setBytes(STUB, "c3")
        builder.setBytes(TABLE_A, tableA)
        builder.setBytes(TABLE_B, tableB)
        val bodies = listOf(CTOR_A to 9, CTOR_B to 9, OWN_A to 6, OWN_B to 6) +
            listOf(STUB to 1, SHARED to 8, KEPT to 8, PURE to 7)
        for ((at, length) in bodies) builder.disassemble(at, length)
        builder.createMemoryReference(CTOR_A, TABLE_A, RefType.DATA, SourceType.ANALYSIS, 0)
        builder.createMemoryReference(CTOR_B, TABLE_B, RefType.DATA, SourceType.ANALYSIS, 0)
        builder.withTransaction {
            for ((at, length) in bodies) {
                val start = builder.addr(at)
                // Disassembling a call makes a function of its target.
                val function = program.functionManager.getFunctionAt(start)
                    ?: program.functionManager.createFunction(
                        null,
                        start,
                        AddressSet(start, start.add(length - 1L)),
                        SourceType.DEFAULT,
                    )
                function.setCallingConvention("__thiscall")
            }
            GenericVftableFinder(program).seed() mustBe 2
            ClassPass(program, PlainVtableParser(program), DummySink).run(TaskMonitor.DUMMY)
        }
    }

    @AfterEach
    fun tearDown() = builder.dispose()

    @Test
    fun `a stub no class has is folded in each class holding it, and no unattached virtual`() {
        val hierarchy = ClassHierarchy.of(program, hasStabs = false)
        for (table in listOf(TABLE_A, TABLE_B)) {
            val cls = hierarchy.classes.single { it.vftable == builder.addr(table) }
            cls.inherited.associate { it.address to it.folded } mustBe
                mapOf(builder.addr(STUB) to true, builder.addr(SHARED) to false)
        }
        hierarchy.unattachedVirtuals() mustBe setOf(builder.addr(SHARED))
    }

    @Test
    fun `a function in different slots is folded, and there one shared slot is no evidence of a base`() {
        // A: own, shared, kept. B: own, stub, kept, shared. B's longer table holds A's kept function in its slot.
        build(
            tableA = "00 11 40 00 50 11 40 00 60 11 40 00",
            tableB = "10 11 40 00 40 11 40 00 60 11 40 00 50 11 40 00",
        )
        val hierarchy = ClassHierarchy.of(program, hasStabs = false)
        for (table in listOf(TABLE_A, TABLE_B)) {
            val cls = hierarchy.classes.single { it.vftable == builder.addr(table) }
            cls.bases mustBe emptyList()
            cls.inherited.single { it.address == builder.addr(SHARED) }.folded mustBe true
        }
        hierarchy.unattachedVirtuals() mustBe setOf(builder.addr(KEPT))
    }

    @Test
    fun `a function two tables each hold in two slots is folded`() {
        // A: own, kept, kept. B: own, kept, kept, shared: two virtuals folded into each other.
        build(
            tableA = "00 11 40 00 60 11 40 00 60 11 40 00",
            tableB = "10 11 40 00 60 11 40 00 60 11 40 00 50 11 40 00",
        )
        val hierarchy = ClassHierarchy.of(program, hasStabs = false)
        for (table in listOf(TABLE_A, TABLE_B)) {
            val cls = hierarchy.classes.single { it.vftable == builder.addr(table) }
            cls.inherited.single { it.address == builder.addr(KEPT) }.folded mustBe true
        }
    }

    @Test
    fun `an unnamed pure virtual stub in different slots is no folded function, nor any class's`() {
        build(tableA = "00 11 40 00 70 11 40 00", tableB = "10 11 40 00 50 11 40 00 70 11 40 00")
        val hierarchy = ClassHierarchy.of(program, hasStabs = false)
        hierarchy.classes.flatMap { it.inherited }.filter { it.address == builder.addr(PURE) } mustBe emptyList()
    }

    @Test
    fun `a folded stub named by default is named STUB_ and its address, and a name of the reverser's stays`() {
        val stub = program.functionManager.getFunctionAt(builder.addr(STUB))
        fun named() = program.runTransaction("name") {
            ClassHierarchy.of(program, hasStabs = false).nameFoldedStubs(program)
        }
        named() mustBe 1
        stub.name mustBe "STUB_00401140"
        stub.symbol.source mustBe SourceType.ANALYSIS
        program.runTransaction("rename") { stub.setName("noop", SourceType.USER_DEFINED) }
        named() mustBe 0
        stub.name mustBe "noop"
    }

    private companion object {
        const val CTOR_A = "0x401000"
        const val CTOR_B = "0x401020"
        const val OWN_A = "0x401100"
        const val OWN_B = "0x401110"
        const val STUB = "0x401140"
        const val SHARED = "0x401150"
        const val KEPT = "0x401160"
        const val PURE = "0x401170"
        const val TABLE_A = "0x402010"
        const val TABLE_B = "0x402020"
    }
}
