package ghicpp.analyzers

import ghicpp.analyzers.GenericVftableAnalyzer.Companion.carriesRtti
import ghidra.app.util.opinion.PeLoader
import ghidra.app.util.opinion.PeLoader.CompilerOpinion.CompilerEnum
import ghidra.program.database.ProgramBuilder
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidrakt.*
import ghidrakt.test.TestBinaries
import ghidrakt.test.mustBe
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import java.io.File

/** *Vftables and classes from pointer tables* is on by default for an MSVC or clang-cl PE that carries no RTTI. */
@Tag("integration")
class GenericVftableDefaultIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private fun onByDefault(fixture: String) = loadProgram(File(TestBinaries.HELLOS, fixture), "windows").use {
        GenericVftableAnalyzer().getDefaultEnablement(it.program)
    }

    @Test
    fun `off for an MSVC or clang-cl build with RTTI, and for a MinGW one`() {
        onByDefault("hello_msvc.exe") mustBe false
        onByDefault("hello_msvc_clang.exe") mustBe false
        onByDefault("hello_gcc421_stripped.exe") mustBe false
    }

    @Test
    fun `on for an MSVC PE with no RTTI, until a type descriptor's name turns up`() {
        val builder = ProgramBuilder("msvc", ProgramBuilder._X86, "windows", this)
        try {
            val program = builder.program
            builder.createMemory(".rdata", "0x402000", 0x40)
            program.runTransaction("pe") {
                program.executableFormat = PeLoader.PE_NAME
                program.compiler = CompilerEnum.VisualStudio.toString()
            }
            program.carriesRtti() mustBe false
            GenericVftableAnalyzer().getDefaultEnablement(program) mustBe true
            builder.setBytes("0x402010", ".?AVThrown@@".toByteArray())
            GenericVftableAnalyzer().getDefaultEnablement(program) mustBe false
        } finally {
            builder.dispose()
        }
    }
}
