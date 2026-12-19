package ghicpp.hierarchy

import ghicpp.MemberAttrs
import ghicpp.MemberAttrs.Companion.writeMember
import ghicpp.VirtKind
import ghidra.program.database.ProgramBuilder
import ghidra.program.model.data.VoidDataType
import ghidra.program.model.symbol.SourceType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidrakt.*
import ghidrakt.test.mustBe
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/** The order a class lists its functions in, in a program with a class `Foo` laid by hand. */
@Tag("integration")
class MemberOrderIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private val builder = ProgramBuilder("member-order", ProgramBuilder._X86, "gcc", this)

    @AfterEach
    fun tearDown() = builder.dispose()

    @Test
    fun `a class lists its virtual functions, then its constructors, then its destructor, then the rest by name`() {
        builder.setExecute(builder.createMemory(".text", "0x401000", 0x100), true)
        val names = listOf("_init", "~Foo", "Apply", "draw", "Foo")
        names.forEachIndexed { i, name -> builder.createEmptyFunction(name, "0x4010${i}0", 1, VoidDataType.dataType) }
        val program = builder.program
        program.runTransaction {
            val foo = program.symbolTable.createClass(program.globalNamespace, "Foo", SourceType.IMPORTED)
            program.functionManager.getFunctions(true).forEach { it.parentNamespace = foo }
            val draw = builder.addr("0x401030")
            program.writeMember(draw, MemberAttrs(virt = VirtKind.VIRTUAL, source = SourceType.IMPORTED))
        }
        ClassHierarchy.of(program).classes.single().members.map { it.name } mustBe
            listOf("draw", "Foo", "~Foo", "Apply", "_init")
    }
}
