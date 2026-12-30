package ghicpp

import ghidra.program.model.data.Structure
import ghidra.program.model.gclass.ClassUtils
import ghidrakt.test.mustBe
import ghidrakt.test.mustBeEmpty
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource

/**
 * Every `<Class>_vftable` the analyzers fill carries the offset tag `ClassUtils.isVTable` (12.1+) recognises a
 * table by, at the offset of the `{vfptr}` that points at it.
 */
@Tag("integration")
class VxTableTagIntegrationTest : HelloFixtureTest() {
    @ParameterizedTest
    @MethodSource("hellos")
    fun `every filled vftable is one ClassUtils recognises`(fixture: String) {
        load(fixture)
        val untagged = filledVftables().filterNot(ClassUtils::isVTable).map { "${it.pathName}: ${it.description}" }
        untagged.mustBeEmpty("vftables isVTable does not recognise")
    }

    /**
     * `Diamond : Left, Right, Named` has two secondaries under Itanium: `Right`'s at +8, which has no
     * virtuals and so no slots, then `Named`'s at +16 with its destructor thunks. The walk has to step
     * over the first to reach the second, and the table laid there, `Diamond_vftable_for_Named`, is tagged
     * at +16, its own vptr.
     */
    @ParameterizedTest
    @MethodSource("hellos")
    fun `a secondary behind a slotless one is laid, tagged at its own vptr`(fixture: String) {
        load(fixture)
        assumeTrue(filledVftables().any { it.name.startsWith("Diamond_vftable") }, "$fixture laid no Diamond vftable")

        val secondaries = filledVftables()
            .filter { it.name == "Diamond_vftable_for_Named" }
            .map { ClassUtils.validateVtableDescriptionOffsetTag(it.description) }
        secondaries mustBe listOf(16L)
    }

    private fun filledVftables() = program.dataTypeManager.allDataTypes.asSequence()
        .filterIsInstance<Structure>()
        .filter { "ClassDataTypes" in it.categoryPath.path && "_vftable" in it.name && it.numComponents > 0 }
        .toList()

    companion object {
        @JvmStatic
        fun hellos() = rttiHellos()
    }
}
