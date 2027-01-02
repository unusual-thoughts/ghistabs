package ghicpp.dissect

import ghidra.program.model.data.FloatDataType
import ghidra.program.model.data.IntegerDataType
import ghidra.program.model.data.StructureDataType
import ghidrakt.test.mustBe
import org.junit.jupiter.api.Test

class FillRunTest {
    @Test
    fun `a member's struct that runs into a field after it is left out, and the other fields are typed`() {
        // A 16-byte class with an int at 4, and stores of an 8-byte member at 0 and a float at 12.
        val struct = StructureDataType("C", 16).apply {
            replaceAtOffset(4, IntegerDataType.dataType, 4, "field_0x4", null)
        }
        struct.fillRun(0, mapOf(0 to StructureDataType("M", 8), 12 to FloatDataType.dataType)) mustBe 1
        struct.definedComponents.map { it.offset to it.dataType.name } mustBe listOf(4 to "int", 12 to "float")
    }
}
