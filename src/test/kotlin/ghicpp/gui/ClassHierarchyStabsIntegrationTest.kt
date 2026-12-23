package ghicpp.gui

import ghicpp.Access
import ghicpp.MemberAttrs
import ghicpp.MemberAttrs.Companion.memberAttrs
import ghicpp.VirtKind
import ghicpp.hierarchy.*
import ghicpp.hierarchy.ClassHierarchy.Origin
import ghidra.program.model.data.Structure
import ghidra.program.model.symbol.SourceType
import ghidrakt.*
import ghidrakt.test.mustBe
import ghidrakt.test.mustBeTrue
import ghistabs.importer.ImportOptions
import ghistabs.integration.FeatureFixtureTest.Companion.feature
import ghistabs.integration.FeatureFixtureTest.Companion.stabsHellos
import ghistabs.test.defaultContext
import ghistabs.test.importAndAnalyze
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource

/**
 * [ClassHierarchyChecks] on every build of `features/hello.cc` with stabs, gcc 2.x included, whose classes,
 * bases and members come off the stabs import, and the checks only the stabs pass: the class-pass option and
 * the empty class, whose case only some stabs builds have. Four
 * checks the DWARF builds don't pass yet also stay here: a static data member's attributes, a destructor's
 * override, a base placed by hand in a struct the DWARF import packs, and a class struct found again after a
 * namespace move.
 */
@Tag("integration")
class ClassHierarchyStabsIntegrationTest : ClassHierarchyChecks() {
    override val debugInfo = "stabs"

    override fun open(fixture: String) = open(fixture) {}

    private fun open(fixture: String, options: ImportOptions.() -> Unit) = loadProgram(feature(fixture)).also {
        val ctx = it.program.defaultContext().apply { this.options.options() }
        checkNotNull(ctx.importAndAnalyze().artifacts) { "$fixture carries no stabs" }
    }

    @ParameterizedTest
    @MethodSource("hellos")
    fun `bases set by hand stand over the stabs', placed in the struct at their offset`(fixture: String) {
        load(fixture)
        val h = ClassHierarchy.of(program)
        val (circle, named) = listOf("Circle", "Named").map { h.cls(it) }
        val edit = h.planDrop(owner = circle, base = named, removedFrom = null, edge = null).edits.single()
        val clause = ClassHierarchy.BaseRef("Named", named.id, false, Access.PROTECTED, null)
        val struct = { program.dataTypeManager.getDataType(circle.structId!!) as Structure }
        val end = struct().length

        program.overwrittenBy(circle, named, 0).isNotEmpty().mustBeTrue("Circle's own fields start at 0")
        program.overwrittenBy(circle, named, end) mustBe emptyList()
        program.runTransaction("edit") {
            program.setBases(circle, edit.bases(clause))
            program.placeBase(circle, named, end, isVirtual = false, baseCount = 2) mustBe null
        }

        val after = ClassHierarchy.of(program).cls("Circle")
        after.origin mustBe Origin.described("stabs")
        after.basesEdited.mustBeTrue()
        after.baseSpelling() mustBe listOf("public Shape", "protected Named")
        val field = struct().getComponentContaining(end)
        field.offset mustBe end
        field.fieldName mustBe "_base_Named"
        field.dataType.isEquivalent(program.embeddingOf(named)).mustBeTrue("${field.dataType}")
        // The lone base field it had takes its base's name, now there are two.
        struct().definedComponents.none { it.fieldName == "_base_" }.mustBeTrue()
    }

    /** `Builtins` is a plain struct whose implicit members g++ never emitted: hidden until asked for. */
    @ParameterizedTest
    @MethodSource("hellos")
    fun `an empty class is hidden unless shown`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)
        val plain = hierarchy.classes.singleOrNull { it.path == listOf("Builtins") }
        assumeTrue(plain != null, "$fixture builds no class for Builtins")
        hierarchy.isEmpty(plain!!).mustBeTrue("Builtins should be empty: $plain")
        hierarchy.isEmpty(hierarchy.classes.single { it.path == listOf("Diamond") }) mustBe false

        ClassTreeRoot(program.name, hierarchy).children.none { it.name == "Builtins" }.mustBeTrue()
        ClassTreeRoot(program.name, hierarchy, showEmpty = true).children.any { it.name == "Builtins" }
            .mustBeTrue()
    }

    @ParameterizedTest
    @MethodSource("hellos")
    fun `member attributes are recorded with the class pass off`(fixture: String) {
        load(fixture) { open(it) { buildClasses = false } }
        // Circle::name, by whichever symbol spells it: `_ZNK6Circle4nameEv`, `name__C6Circle`, demangled.
        val name = program.symbolTable.getAllSymbols(true).seq
            .filter { it.getName(true).let { n -> "Circle" in n && "name" in n } }
            .firstNotNullOfOrNull { program.memberAttrs(it.address) }
        name mustBe MemberAttrs(Access.PUBLIC, VirtKind.VIRTUAL, isConst = true, source = SourceType.IMPORTED)
    }

    companion object {
        @JvmStatic
        fun hellos() = stabsHellos()

        @JvmStatic
        fun describedHellos() = stabsHellos()
    }
}
