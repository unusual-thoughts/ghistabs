package ghicpp

import ghidra.program.database.ProgramBuilder
import ghidra.program.model.address.AddressSet
import ghidra.program.model.symbol.SourceType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidrakt.Footprint
import ghidrakt.footprint
import ghidrakt.test.mustBe
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/** [footprint] of small functions as gcc and MSVC emit them, at -O0 and optimised. */
@Tag("integration")
class FootprintIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    /** The footprint of the function [bytes] make up, on [language] under [compiler]. */
    private fun footprintOf(
        bytes: String,
        language: String = ProgramBuilder._X86,
        compiler: String = "gcc",
    ): Footprint? {
        val builder = ProgramBuilder("footprint", language, compiler, this)
        try {
            builder.setExecute(builder.createMemory(".text", "0x401000", 0x100), true)
            builder.setBytes("0x401000", bytes)
            val length = bytes.split(" ").size
            builder.disassemble("0x401000", length)
            val at = builder.addr("0x401000")
            val functions = builder.program.functionManager
            val body = AddressSet(at, at.add(length - 1L))
            builder.withTransaction {
                functions.getFunctionAt(at)
                    ?: functions.createFunction(null, at, body, SourceType.DEFAULT)
            }
            return functions.getFunctionAt(at).footprint()
        } finally {
            builder.dispose()
        }
    }

    private fun footprint(
        calls: Boolean = false,
        stores: Boolean = false,
        frame: Boolean = false,
        returns: Boolean = false,
        work: Int,
        exits: Boolean = true,
    ) = Footprint(calls, stores, frame, returns, work, exits)

    @Test
    fun `gcc's out-of-line empty constructor does nothing`() {
        // push ebp; mov ebp, esp; nop; pop ebp; ret
        footprintOf("55 89 e5 90 5d c3") mustBe footprint(frame = true, work = 0)
    }

    @Test
    fun `an x86-64 empty constructor spilling this into its frame does nothing`() {
        // push rbp; mov rbp, rsp; mov [rbp-8], rdi; nop; pop rbp; ret
        footprintOf("55 48 89 e5 48 89 7d f8 90 5d c3", ProgramBuilder._X64) mustBe footprint(frame = true, work = 0)
    }

    @Test
    fun `a getter is one instruction of work at -O0 and optimised`() {
        // push ebp; mov ebp, esp; mov eax, [ebp+8]; mov eax, [eax+4]; pop ebp; ret
        footprintOf("55 89 e5 8b 45 08 8b 40 04 5d c3") mustBe footprint(frame = true, returns = true, work = 1)
        // push ebp; mov ebp, esp; push ecx; mov [ebp-4], ecx; mov eax, [ebp-4]; mov eax, [eax+0x10]; mov esp, ebp;
        // pop ebp; ret
        footprintOf("55 8b ec 51 89 4d fc 8b 45 fc 8b 40 10 8b e5 5d c3", compiler = "windows") mustBe
            footprint(frame = true, returns = true, work = 1)
        // mov eax, [ecx+0x10]; ret
        footprintOf("8b 41 10 c3", compiler = "windows") mustBe footprint(returns = true, work = 1)
        // xor eax, eax; ret 4
        footprintOf("33 c0 c2 04 00", compiler = "windows") mustBe footprint(returns = true, work = 1)
    }

    @Test
    fun `a setter stores outside its frame, and reading this into EAX counts as setting the return`() {
        // push ebp; mov ebp, esp; mov eax, [ebp+8]; mov dword [eax+4], 0; pop ebp; ret
        footprintOf("55 89 e5 8b 45 08 c7 40 04 00 00 00 00 5d c3") mustBe
            footprint(stores = true, frame = true, returns = true, work = 1)
    }

    @Test
    fun `reading through a member is two instructions of work`() {
        // mov eax, [ecx+4]; mov eax, [eax+8]; ret
        footprintOf("8b 41 04 8b 40 08 c3", compiler = "windows") mustBe footprint(returns = true, work = 2)
    }

    @Test
    fun `a jump out of the body is a call`() {
        // jmp 0x401080
        footprintOf("e9 7b 00 00 00")?.calls mustBe true
    }
}
