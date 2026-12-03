package ghicpp.recover

import ghicpp.abi.generic.PlainVtableParser
import ghicpp.classStruct
import ghidra.program.database.ProgramBuilder
import ghidra.program.model.address.AddressSet
import ghidra.program.model.data.Structure
import ghidra.program.model.listing.GhidraClass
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
 * An x86 program with no RTTI: a constructor storing its class's table and nothing else, and the one virtual
 * function the table holds reading a word at +0x30, as a class whose constructor leaves its fields to a later
 * call does.
 */
@Tag("integration")
class MethodSizesIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private lateinit var builder: ProgramBuilder
    private val program: Program get() = builder.program

    @BeforeEach
    fun setUp() {
        builder = ProgramBuilder("method-sizes", ProgramBuilder._X86)
        builder.setExecute(builder.createMemory(".text", "0x401000", 0x200), true)
        builder.createMemory(".data", "0x402000", 0x100)
        // mov dword ptr [ecx], TABLE; mov eax, ecx; ret
        builder.setBytes(CTOR, "c7 01 10 20 40 00 8b c1 c3")
        // mov eax, dword ptr [ecx+0x30]; ret
        builder.setBytes(VF1, "8b 41 30 c3")
        builder.setBytes(TABLE, "00 11 40 00")
        val bodies = listOf(CTOR to 9, VF1 to 4)
        for ((at, length) in bodies) builder.disassemble(at, length)
        builder.createMemoryReference(CTOR, TABLE, RefType.DATA, SourceType.ANALYSIS, 0)
        builder.withTransaction {
            for ((at, length) in bodies) {
                val start = builder.addr(at)
                program.functionManager.createFunction(
                    null,
                    start,
                    AddressSet(start, start.add(length - 1L)),
                    SourceType.DEFAULT,
                )
                    .setCallingConvention("__thiscall")
            }
        }
    }

    @AfterEach
    fun tearDown() = builder.dispose()

    private fun recovered(methodSizes: Boolean): Structure {
        program.runTransaction("recover") {
            GenericVftableFinder(program).seed() mustBe 1
            ClassPass(program, PlainVtableParser(program), DummySink).apply { this.methodSizes = methodSizes }
                .run(TaskMonitor.DUMMY)
        }
        val name = "${GenericVftableFinder.SEEDED_CLASS_PREFIX}00402010"
        val ns = program.symbolTable.getClassSymbol(name, program.globalNamespace).`object` as GhidraClass
        return program.classStruct(ns)!!
    }

    @Test
    fun `a class is as large as what its own virtual function reads reaches`() {
        recovered(methodSizes = true).length mustBe 0x34
    }

    @Test
    fun `without method sizes only the constructor's stores size the class`() {
        recovered(methodSizes = false).length mustBe 4
    }

    private companion object {
        const val CTOR = "0x401000"
        const val VF1 = "0x401100"
        const val TABLE = "0x402010"
    }
}
