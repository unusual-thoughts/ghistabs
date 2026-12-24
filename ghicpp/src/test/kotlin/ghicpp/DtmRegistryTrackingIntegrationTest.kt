package ghicpp

import ghidra.program.database.ProgramBuilder
import ghidra.program.model.data.CategoryPath
import ghidra.program.model.data.DataTypeConflictHandler
import ghidra.program.model.data.IntegerDataType
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.data.StructureDataType
import ghidra.program.model.data.TypedefDataType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.compat.*
import ghidrakt.diagnose.DummySink
import ghidrakt.test.mustBe
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/** A [DtmRegistry] handed out as a DTM records what is written through it, and lets go of what the DTM drops. */
@Tag("integration")
class DtmRegistryTrackingIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private val cat = CategoryPath("/t")

    private fun withRegistry(body: (DtmRegistry) -> Unit) {
        val builder = ProgramBuilder("test", ProgramBuilder._X86)
        val program = builder.program
        try {
            program.runTransaction("registry") { body(DtmRegistry(program.dataTypeManager, DummySink)) }
        } finally {
            builder.dispose()
        }
    }

    @Test
    fun `its own DataTypeManager calls register what they add, under the caller's handler`() = withRegistry { r ->
        val a = r.addDataType(StructureDataType(cat, "A", 4, r), DataTypeConflictHandler.KEEP_HANDLER)
        val b = r.resolve(StructureDataType(cat, "B", 4, r), null)
        r.addDataTypes(listOf(TypedefDataType(cat, "C", IntegerDataType.dataType, r)), null, TaskMonitor.DUMMY)
        val c = r.getDataType(cat, "C")
        r.registeredTypes mustBe setOf(a, b, c)
        // RENAME_AND_ADD is heeded: a different B goes in beside the first, not in its place.
        val b2 = r.resolve(StructureDataType(cat, "B", 8, r), DataTypeConflictHandler.DEFAULT_HANDLER)
        (b2 != b) mustBe true
        r.registeredTypes mustBe setOf(a, b, c, b2)
    }

    @Test
    fun `a type removed or replaced, or gone with one it points at, is no longer registered`() = withRegistry { r ->
        val a = r.register(StructureDataType(cat, "A", 4, r))
        val ptr = r.register(PointerDataType(a, r))
        val old = r.register(StructureDataType(cat, "Old", 4, r))
        val new = r.register(StructureDataType(cat, "New", 8, r))
        r.replaceDataType(old, new, false)
        r.registeredTypes mustBe setOf(a, ptr, new)
        r.remove(a)
        r.registeredTypes mustBe setOf(new)
    }
}
