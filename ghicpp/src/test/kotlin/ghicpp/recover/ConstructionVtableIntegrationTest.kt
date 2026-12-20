package ghicpp.recover

import ghicpp.ClassNaming.CONSTRUCTION_INFIX
import ghicpp.hierarchy.ClassHierarchy
import ghidra.app.cmd.label.DemanglerCmd
import ghidra.program.database.ProgramBuilder
import ghidra.program.model.data.VoidDataType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.test.mustBe
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/**
 * `ns::B`'s construction vtable in an `ns::D`, `_ZTCN2ns1DE0_NS_1BE`, which demangles to the owner
 * `ns::B-in-ns::D`. Ghidra's demangler splits that owner at each `::` and files its label under `ns::B-in-ns::D`.
 */
@Tag("integration")
class ConstructionVtableIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private val builder = ProgramBuilder("construction-vtable", ProgramBuilder._X86, "gcc", this)

    @AfterEach
    fun tearDown() = builder.dispose()

    private fun le(v: Int) = byteArrayOf(v.toByte(), (v shr 8).toByte(), (v shr 16).toByte(), (v shr 24).toByte())

    @Test
    fun `a scoped construction vtable is labelled once, beside its class, and the class lists it`() {
        builder.setExecute(builder.createMemory(".text", "0x402000", 0x100), true)
        builder.createEmptyFunction("_ZN2ns1B1fEv", "0x402000", 1, VoidDataType.dataType)
        builder.createMemory(".rodata", "0x401000", 0x200)
        builder.setBytes("0x401000", le(0) + le(0x401100) + le(0x402000) + le(0))
        builder.createLabel("0x401000", ZTC)
        builder.createLabel("0x401100", "_ZTIN2ns1BE")
        val program = builder.program
        val ztc = builder.addr("0x401000")
        program.runTransaction {
            DemanglerCmd(ztc, ZTC).applyTo(program, TaskMonitor.DUMMY)
            GccVftableLayoutPass(DtmRegistry(program.dataTypeManager), program).run(TaskMonitor.DUMMY)
        }

        program.symbolTable.getSymbols(ztc).map { it.getName(true) }.filter { CONSTRUCTION_INFIX in it } mustBe
            listOf("ns::B-in-D::construction-vtable")
        program.symbolTable.symbolIterator.map { it.getName(true) }.filter { "B-in-ns" in it }.toList() mustBe
            emptyList()
        ClassHierarchy.of(program).classes.single { it.qualifiedName == "ns::D" }.members.map { it.name } mustBe
            listOf("B-in-D::construction-vftable", "B-in-D::construction-vtable")
    }

    companion object {
        const val ZTC = "_ZTCN2ns1DE0_NS_1BE"
    }
}
