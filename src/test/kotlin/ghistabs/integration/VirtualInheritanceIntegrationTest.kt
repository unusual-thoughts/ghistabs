package ghistabs.integration

import ghicpp.vfptrOffset
import ghidra.program.model.data.DataTypeComponent
import ghidra.program.model.data.Pointer
import ghidra.program.model.data.Structure
import ghidra.program.model.gclass.ClassUtils
import ghidrakt.*
import ghidrakt.test.*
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
 * `features/hello.cc`'s diamond, on every compiler that built it:
 *
 * ```
 * struct Base { int id; };
 * struct Left : virtual Base { int l; };
 * struct Right : virtual Base { int r; };
 * struct Diamond : Left, Right, Named { int d; };
 * ```
 *
 * No inheritance line says where a virtual base is: gcc ≥ 3.0 writes a vtable offset (`!1,12-96,`),
 * gcc 2.x writes 0 and reaches the base through a `_vb$` pointer. `Base` belongs after the non-virtual
 * data, once, in the complete object, and a class embedded as a base brings only its non-virtual part:
 * `Left` and `Right` are 8 bytes inside `Diamond`, not the 12 they are on their own.
 */
@Tag("integration")
class VirtualInheritanceIntegrationTest : FeatureFixtureTest() {
    @ParameterizedTest
    @MethodSource("hellos")
    fun `a virtual base is laid once, after the non-virtual data`(fixture: String) {
        load(fixture)

        for (name in listOf("Left", "Right")) {
            val cls = struct(name)
            cls.vbaseAt() mustBe 8
            cls.length mustBe 12
            if ("gcc2" in fixture) {
                cls.definedComponents.any { it.fieldName.orEmpty().startsWith("_vb$") }
                    .mustBeTrue("$name should keep the `_vb$` pointer gcc 2.x reaches Base through")
            }
        }

        val diamond = struct("Diamond")
        diamond.vbaseAt() mustBe 32
        diamond.length mustBe 36
        diamond.undefinedBytes().mustBeEmpty("Diamond bytes no component covers")
    }

    @ParameterizedTest
    @MethodSource("hellos")
    fun `a class embedded as a base is its self-base, filed where Ghidra's PDB importer files one`(fixture: String) {
        load(fixture)
        val diamond = struct("Diamond")

        for ((name, at) in listOf("Left" to 0, "Right" to 8)) {
            val cls = struct(name)
            val path = ClassUtils.getBaseClassDataTypePath(cls)
            val selfBase = program.dataTypeManager.getDataType(path).mustBeA<Structure>("$name's self-base at $path")
            selfBase.length mustBe 8
            selfBase.vbaseAt() mustBe null

            // The self-base whole, or under SPLIT_BASE its fields around Diamond's own {vfptr}.
            diamond.definedComponents
                .filter { it.offset in at..<at + selfBase.length }
                .any { it.dataType === selfBase || it.dataType.categoryPath == selfBase.categoryPath }
                .mustBeTrue("Diamond +$at should hold $name's non-virtual part")
        }
    }

    /**
     * `Diamond`'s own `{vfptr}`, typed to its own vftable, is the one it inherits from its primary
     * polymorphic base. Under Itanium that is `Left`, dynamic through its virtual base, at +0. Under
     * gcc 2.x `Left` and `Right` reach `Base` through `_vb$` pointers and have no vtable at all, so it
     * is `Named`'s, at +16 plus the +8 its fields put it at — and `Left`'s `_vb$` at +0 stays put.
     */
    @ParameterizedTest
    @MethodSource("hellos")
    fun `a class's own vfptr replaces its primary polymorphic base's, wherever that base sits`(fixture: String) {
        load(fixture)
        val diamond = struct("Diamond")
        val gcc2 = "gcc2" in fixture

        val vfptr = diamond.definedComponents.firstOrNull { it.fieldName == ClassUtils.VFPTR }
            .mustBeA<DataTypeComponent>("Diamond should own a {vfptr}")
        vfptr.offset mustBe if (gcc2) 24 else 0
        // `Diamond_vftable`, or `Diamond_vftable_for_<Base>` where it has more than one table.
        (vfptr.dataType as? Pointer)?.dataType?.name?.startsWith("Diamond_vftable").mustBe(true)
        if (gcc2) {
            val left = diamond.getComponentAt(0).dataType.mustBeA<Structure>("Diamond +0 should be Left")
            left.definedComponents.any { it.fieldName.orEmpty().startsWith("_vb$") }
                .mustBeTrue("Left's `_vb$` should survive in Diamond, not be overwritten by a vptr")
        }
    }

    /**
     * The base `Diamond` splits for its own `{vfptr}` holds its fields as the same `_fields_` struct
     * `Diamond` embeds, and so does the class a split self-base copies, or the two copies drift apart
     * on the first edit. Itanium splits `Left`'s self-base, so `Left` and the self-base both hold
     * it; gcc 2.x splits `Named`, which has no virtual base and is its own base part.
     */
    @ParameterizedTest
    @MethodSource("hellos")
    fun `a split base holds the fields struct its deriving class embeds`(fixture: String) {
        load(fixture)
        val runs = struct("Diamond").definedComponents.map { it.dataType }.filter { "_fields_" in it.name }
        runs.mustNotBeEmpty("Diamond should embed a split base's fields")

        for (run in runs) {
            val cls = struct(run.name.substringBefore("_fields_"))
            val selfBase = program.dataTypeManager.getDataType(ClassUtils.getBaseClassDataTypePath(cls)) as? Structure
            for (holder in listOfNotNull(cls, selfBase)) {
                holder.definedComponents.any { it.dataType.dataTypePath == run.dataTypePath }
                    .mustBeTrue("${holder.pathName} should hold ${run.pathName}, not its own copy of the fields")
            }
        }
    }

    /**
     * libg++'s `iostream : istream, ostream` has no vptr of its own under gcc 2.x: its one polymorphic base, `ios`,
     * is virtual, so its vptr is `ios`'s, and the binary has `_vt$8iostream$3ios` but no `_vt$8iostream`. Nothing
     * may be split at +0, where `istream`'s `_vb$` sits.
     */
    @Test
    fun `a gcc 2 class whose only polymorphic base is virtual keeps its first base's _vb$`() {
        val fixture = "iostream_test_aout_gcc263_fullstabs"
        assumeTrue(Fixtures.accepts(fixture), "excluded by -Pfixture")
        loadProgram(File("src/test/resources/binaries/$fixture")).use { loaded ->
            val imported = checkNotNull(loaded.program.defaultContext().importAndAnalyze().artifacts)
            val iostream = imported.harvest.types.values
                .filter { it.name == "iostream" && it.body is TypeDecl.Aggregate }
                .firstNotNullOf { imported.registry.dataTypeFor(it.id) as? Structure }
            val first = iostream.getComponentAt(0)
            first.fieldName mustBe "_base_istream"
            (first.dataType as Structure).definedComponents.first().fieldName.orEmpty().startsWith("_vb$")
                .mustBeTrue("iostream +0 should keep istream's `_vb$`, not a vptr")
            iostream.vfptrOffset() mustBe iostream.definedComponents.single { it.fieldName == "_vbase_ios" }.offset + 28
        }
    }

    /** The one struct the harvest's definition of [name] materialized. */
    private fun struct(name: String): Structure = artifacts.harvest.types.values
        .filter { it.name == name && it.body is TypeDecl.Aggregate }
        .mapNotNull { artifacts.registry.dataTypeFor(it.id) as? Structure }
        .distinctBy { it.pathName }
        .single()

    private fun Structure.vbaseAt() = definedComponents.singleOrNull { it.dataType.name == "Base" }?.offset

    private fun Structure.undefinedBytes() = (0 until length).filter { b ->
        definedComponents.none { b in it.offset until it.offset + it.length }
    }

    companion object {
        @JvmStatic
        fun hellos() = stabsHellos()
    }
}
