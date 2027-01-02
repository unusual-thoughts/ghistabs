package ghicpp.dissect

import ghidra.program.database.ProgramBuilder
import ghidra.program.model.address.AddressSet
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.SourceType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.diagnose.DummySink
import ghidrakt.test.mustBe
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/**
 * An x86 program of `__thiscall` functions: `walk`, which calls `x` on each of five 0x14-byte objects from its
 * `this` on, with a pointer that starts at `this`, and `call`, which calls `x` on its `this`.
 */
@Tag("integration")
class ObjectCallsIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private lateinit var builder: ProgramBuilder
    private val program: Program get() = builder.program

    @BeforeEach
    fun setUp() {
        builder = ProgramBuilder("object-calls", ProgramBuilder._X86)
        builder.setExecute(builder.createMemory(".text", "0x401000", 0x100), true)
        // push esi; push edi; mov esi, ecx; mov edi, 5
        // loop: mov ecx, esi; call X; add esi, 0x14; dec edi; jnz loop
        // pop edi; pop esi; ret
        val bodies = mapOf(
            WALK to "56 57 8b f1 bf 05 00 00 00 8b ce e8 10 00 00 00 83 c6 14 4f 75 f3 5f 5e c3",
            X to "c3",
            // call X; ret
            CALL to "e8 eb ff ff ff c3",
        )
        for ((at, bytes) in bodies) builder.setBytes(at, bytes)
        for ((at, bytes) in bodies) builder.disassemble(at, bytes.split(" ").size)
        builder.withTransaction {
            for ((at, bytes) in bodies) {
                val start = builder.addr(at)
                val body = AddressSet(start, start.add(bytes.split(" ").size - 1L))
                val functions = program.functionManager
                val func = functions.getFunctionAt(start)?.also { it.setBody(body) }
                    ?: functions.createFunction(null, start, body, SourceType.DEFAULT)
                func.setCallingConvention("__thiscall")
                func.signatureSource = SourceType.ANALYSIS
            }
        }
    }

    @AfterEach
    fun tearDown() = builder.dispose()

    private fun fn(at: String): Function = program.functionManager.getFunctionAt(builder.addr(at))

    private fun objectsCalled(at: String) = ThisFunctionDissector(program, emptyList(), DummySink)
        .readCalls(listOf(fn(at)), TaskMonitor.DUMMY).objectCalls[fn(at)].orEmpty()
        .filter { it.callee == fn(X) }.map { it.obj == CalledObject.This }

    @Test
    fun `a pointer stepping from this through the objects there is not this`() {
        objectsCalled(WALK) mustBe listOf(false)
        objectsCalled(CALL) mustBe listOf(true)
    }

    private companion object {
        const val WALK = "0x401000"
        const val X = "0x401020"
        const val CALL = "0x401030"
    }
}
