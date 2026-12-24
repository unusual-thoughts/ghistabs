package ghicpp.recover

import ghicpp.ClassNaming.CONSTRUCTION_INFIX
import ghicpp.hierarchy.ClassHierarchy
import ghicpp.hierarchy.ClassHierarchy.MemberKind.CONSTRUCTION_VTABLE
import ghicpp.leafName
import ghidra.app.cmd.label.DemanglerCmd
import ghidra.program.database.ProgramBuilder
import ghidra.program.model.data.VoidDataType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.DummySink
import ghidrakt.test.mustBe
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource

/**
 * A base `B`'s construction vtable in a class `D`, `_ZTC<D><offset>_<B>`, which demangles to the owner
 * `<B>-in-<D>`. Ghidra's demangler splits that owner at each `::` outside a template's arguments, so a
 * namespace on either side of the infix files its label under a namespace that is neither class's.
 */
@Tag("integration")
class ConstructionVtableIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private val builder = ProgramBuilder("construction-vtable", ProgramBuilder._X86, "gcc", this)

    @AfterEach
    fun tearDown() = builder.dispose()

    private fun le(v: Int) = byteArrayOf(v.toByte(), (v shr 8).toByte(), (v shr 16).toByte(), (v shr 24).toByte())

    @ParameterizedTest(name = "{0}")
    @CsvSource(
        delimiter = '|',
        textBlock = """
        _ZTC1D0_1B                               | D             | B-in-D
        _ZTC1D0_N2ns1BE                          | D             | B-in-D
        _ZTCN2ns1DE0_1B                          | ns::D         | ns::B-in-D
        _ZTCN2ns1DE0_NS_1BE                      | ns::D         | ns::B-in-D
        _ZTCN1a1DE0_N1b1BE                       | a::D          | a::B-in-D
        _ZTCN1a1b1DE0_N1c1d1BE                   | a::b::D       | a::b::B-in-D
        _ZTCN1a1b1DE0_NS_1BE                     | a::b::D       | a::b::B-in-D
        _ZTC1DIiE0_1B                            | D<int>        | B-in-D<int>
        _ZTC1D0_1BIiE                            | D             | B<int>-in-D
        _ZTCN1a1DIiEE0_N1b1BIcEE                 | a::D<int>     | a::B<char>-in-D<int>
        _ZTC1DIN1b1XEE0_1BIN1d1YEE               | D<b::X>       | B<d::Y>-in-D<b::X>
        _ZTCN1a1DIN1b1XEEE0_N1c1BIN1d1YEEE       | a::D<b::X>    | a::B<d::Y>-in-D<b::X>
        _ZTCN1a1b1DINS_1XEEE0_N1c1d1BIN1e1f1YEEE | a::b::D<a::X> | a::b::B<e::f::Y>-in-D<a::X>""",
    )
    fun `a construction vtable is labelled once, beside its class, and the class lists it`(
        ztc: String,
        derived: String,
        table: String,
    ) {
        builder.setExecute(builder.createMemory(".text", "0x402000", 0x100), true)
        builder.createEmptyFunction("_Z1fv", "0x402000", 1, VoidDataType.dataType)
        builder.createMemory(".rodata", "0x401000", 0x200)
        builder.setBytes("0x401000", le(0) + le(0x401100) + le(0x402000) + le(0))
        builder.createLabel("0x401000", ztc)
        builder.createLabel("0x401100", "_ZTI1B")
        val program = builder.program
        val at = builder.addr("0x401000")
        program.runTransaction {
            DemanglerCmd(at, ztc).applyTo(program, TaskMonitor.DUMMY)
            GccVftableLayoutPass(DtmRegistry(program.dataTypeManager, DummySink), program).run(TaskMonitor.DUMMY)
        }

        val label = "$table::construction-vtable"
        program.symbolTable.getSymbols(at).map { it.getName(true) }.filter { CONSTRUCTION_INFIX in it } mustBe
            listOf(label)
        program.symbolTable.symbolIterator.map { it.getName(true) }
            .filter { CONSTRUCTION_INFIX in it && !it.startsWith(table) }.toList() mustBe emptyList()
        val members = ClassHierarchy.of(program).classes.single { it.qualifiedName == derived }.members
        members.map { it.name to it.kind } mustBe
            listOf("construction-vftable", "construction-vtable").map {
                "${table.leafName}::$it" to CONSTRUCTION_VTABLE
            }
    }
}
