package ghicpp

import ghidra.program.model.data.Structure
import ghidra.program.model.gclass.ClassUtils
import ghidrakt.*
import ghidrakt.test.Fixtures
import ghidrakt.test.mustBe
import ghidrakt.test.mustBeEmpty
import ghidrakt.test.mustNotBeEmpty
import ghistabs.index.vptrOffsetBytesOf
import ghistabs.integration.FeatureFixtureTest
import ghistabs.parse.TypeDecl
import ghistabs.test.defaultContext
import ghistabs.test.importAndAnalyze
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.io.File

/**
 * Every `<Class>_vftable` the import fills carries the offset tag `ClassUtils.isVTable` (12.1+)
 * recognises a table by, at the offset of the `{vfptr}` that points at it, which the stab states:
 * 0 under Itanium, after the class's own fields under gcc 2.x (`Shape`'s at +12, `Named`'s at +8).
 * ghicpp's `VxTableTagIntegrationTest` checks the tags its own analyzers leave.
 */
@Tag("integration")
class VxTableTagStabsIntegrationTest : FeatureFixtureTest() {

    @ParameterizedTest
    @MethodSource("hellos")
    fun `a vftable's tag is where the stab puts the vptr that points at it`(fixture: String) {
        load(fixture)
        val tables = filledVftables().filter {
            it.name.endsWith("_vftable")
        }.associateBy { it.name.removeSuffix("_vftable") }
        // Circle inherits Shape's vptr, at the same offset since Shape is its base at 0.
        for ((cls, declaring) in listOf("Shape" to "Shape", "Circle" to "Shape", "Named" to "Named")) {
            val vft = tables[cls] ?: continue
            val expected = body(declaring).vptrOffsetBytesOf()?.toLong() ?: 0L
            ClassUtils.validateVtableDescriptionOffsetTag(vft.description).mustBe(expected, "${vft.name}'s tag")
        }
    }

    /**
     * A gcc 2.x secondary (`_vt$<class>$<base>`) is tagged at its base's vptr inside the class, which
     * for libg++'s streams is `ios`'s, wherever each class lays its virtual `ios` subobject.
     */
    @Test
    fun `a gcc 2 secondary is tagged at its base's vptr in the class`() {
        val fixture = "iostream_test_aout_gcc263_fullstabs"
        assumeTrue(Fixtures.accepts(fixture), "excluded by -Pfixture")
        loadProgram(File("src/test/resources/binaries/$fixture")).use { loaded ->
            val program = loaded.program
            val artifacts = checkNotNull(program.defaultContext().importAndAnalyze().artifacts)
            val classes = artifacts.harvest.types.values
                .filter { it.body is TypeDecl.Aggregate }
                .mapNotNull { t -> (artifacts.registry.dataTypeFor(t.id) as? Structure)?.let { t.name to it } }
                .toMap()
            val tagged = program.dataTypeManager.allDataTypes.asSequence().filterIsInstance<Structure>()
                .filter { "_vftable_for_" in it.name }
                .mapNotNull { vft -> ClassUtils.validateVtableDescriptionOffsetTag(vft.description)?.let { vft to it } }
                .toList()
            tagged.mustNotBeEmpty("expected tagged gcc 2.x secondaries in $fixture")
            val misplaced = tagged.filterNot { (vft, at) ->
                classes[vft.name.substringBefore("_vftable_for_")]?.vfptrAt(at.toInt()) == true
            }.map { (vft, at) -> "${vft.name} tagged +$at" }
            misplaced.mustBeEmpty("tags that do not land on a {vfptr} in their class")
        }
    }

    /** Whether a `{vfptr}` sits at [offset], looking into the base subobject that covers it. */
    private fun Structure.vfptrAt(offset: Int): Boolean {
        val c = runCatching { getComponentContaining(offset) }.getOrNull() ?: return false
        return (c.offset == offset && c.fieldName == ClassUtils.VFPTR) ||
            (c.dataType as? Structure)?.vfptrAt(offset - c.offset) == true
    }

    private fun filledVftables() = program.dataTypeManager.allDataTypes.asSequence()
        .filterIsInstance<Structure>()
        .filter { "ClassDataTypes" in it.categoryPath.path && "_vftable" in it.name && it.numComponents > 0 }
        .toList()

    private fun body(name: String) = artifacts.harvest.types.values.firstNotNullOf {
        (it.body as? TypeDecl.Aggregate)?.takeIf { _ -> it.name == name }
    }

    companion object {
        @JvmStatic
        fun hellos() = stabsHellos()
    }
}
