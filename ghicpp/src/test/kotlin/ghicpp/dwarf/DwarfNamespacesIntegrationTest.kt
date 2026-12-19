package ghicpp.dwarf

import ghicpp.spelled
import ghidra.app.plugin.core.analysis.AutoAnalysisManager
import ghidra.program.model.data.Pointer
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.SourceType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.test.TestBinaries
import ghidrakt.test.mustBe
import org.junit.jupiter.api.*
import java.io.File

/**
 * `features/crypto.cc` built by gcc 13 with DWARF 5. Ghidra's demangler takes `CryptoPP::SHA512_AlgorithmProvider()`,
 * which returns a `std::string` through a hidden pointer, for a `__thiscall`, and makes a class of `CryptoPP`. It
 * also finds no struct for a template the DWARF spells `A<B,_C>_>`, and types its methods' `this` with an empty one.
 */
@Tag("integration")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class DwarfNamespacesIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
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

    @Test
    fun `a DWARF namespace stays a namespace, and its free functions lose the this the demangler gave them`() {
        val ns = checkNotNull(program.namespaceAt(listOf("CryptoPP")))
        (ns is GhidraClass) mustBe false
        ns.children.mapNotNull { it.`object` as? ghidra.program.model.listing.Function }
            .filter { it.callingConventionName == "__thiscall" }.map { it.name }.toList() mustBe emptyList()
        (program.namespaceAt(listOf("CryptoPP", "Integer")) is GhidraClass) mustBe true
    }

    @Test
    fun `a template method's this points at the DWARF struct of its class, not an empty demangler placeholder`() {
        val cls = "CryptoPP::AdditiveCipherTemplate<CryptoPP::AbstractPolicyHolder<" +
            "CryptoPP::AdditiveCipherAbstractPolicy,CryptoPP::OFB_ModePolicy>>"
        program.functions
            .filter { it.parentNamespace.getName(true).spelled == cls }
            .mapNotNull { f -> (f.parameters.firstOrNull { it.isAutoParameter }?.dataType as? Pointer)?.dataType }
            .map { it.categoryPath.pathElements.first() }.toSet() mustBe setOf("DWARF")
    }

    // A vtable can follow a vmi typeinfo, whose last word is a base's small offset_flags, such as 0x802.
    @Test
    fun `no vtable is labelled again in front of the symbol the binary gives it`() {
        program.symbolTable.getAllSymbols(true)
            .filter { it.source == SourceType.ANALYSIS && it.name.startsWith("_ZTV") }
            .map { "${it.name} at ${it.address}" } mustBe emptyList()
    }
}
