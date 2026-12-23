package ghicpp.abi

import ghicpp.ClassNaming
import ghicpp.HelloFixtureTest
import ghicpp.abi.itanium.*
import ghidra.program.model.address.Address
import ghidra.program.model.listing.CommentType
import ghidrakt.*
import ghidrakt.test.TestBinaries
import ghidrakt.test.mustBe
import ghidrakt.test.mustBeTrue
import org.junit.jupiter.api.Assumptions.abort
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.io.File

/**
 * `features/hello.cc`'s `Diamond` inherits `Base` virtually, so its primary record opens with one
 * vbase offset (0x20, where `Base` sits) before `offset_to_top` (0) and the rtti word. Two ways the
 * scan for that rtti word used to stop short, fall back to the two-word shape, and read the vbase
 * offset as `offset_to_top` with the address point a word early:
 *
 *  - gcc 3.3–4.9 link `.rodata` into the R-X text segment, so the rtti word points into executable
 *    memory the way a slot does, and ended the scan before it was looked at.
 *  - gcc ≥ 6 build PIE, which Ghidra loads at 0x10000. The loader has already relocated the words in
 *    memory, so moving them again sends every one of them past its target.
 */
@Tag("integration")
class VtableRecordIntegrationTest : HelloFixtureTest() {
    @ParameterizedTest
    @MethodSource("itaniumElfHellos")
    fun `a primary record's vbase offset is not taken for its offset_to_top`(fixture: String) {
        load(fixture)
        val ztv = program.symbolTable.getSymbols("_ZTV7Diamond").firstOrNull()?.address
        assumeTrue(ztv != null, "$fixture has no _ZTV7Diamond")
        val record = Itanium.recordAt(program, ztv!!)

        record.prefixWords mustBe 1
        record.header?.name mustBe "VtableHeaderStructure1"
        with(Itanium) { record.vfptrOffset(program) } mustBe 0L
        record.rttiOf(program)
            ?.let { program.symbolTable.getSymbols(it) }
            .orEmpty().any { it.name == "_ZTI7Diamond" }
            .mustBeTrue("rtti word should point at _ZTI7Diamond")
        program.listing.getDataAt(ztv)?.get(vtableOffsetField(0))?.defaultValueRepresentation
            ?.endsWith("h").mustBe(false, "a laid vbase offset should render in decimal")
    }

    /**
     * Under `-fno-rtti` the rtti word is 0, so no typeinfo ends the header: it ends where the slots start.
     * `Diamond`, `Down` and `Both` each have one virtual base, so a vbase offset in front of `offset_to_top`.
     */
    @Test
    fun `a primary record with no typeinfo ends its header where its slots start`() {
        loadProgram(File(TestBinaries.HELLOS, "hello_elf64_gcc13_nortti"), "gcc").use { loaded ->
            val program = loaded.program
            for (name in listOf("_ZTV7Diamond", "_ZTV4Down", "_ZTV4Both")) {
                val ztv = program.symbolTable.getSymbols(name).single().address
                val record = Itanium.recordAt(program, ztv)
                record.prefixWords.mustBe(1, name)
                record.addressPoint.mustBe(ztv.add(3L * program.defaultPointerSize), name)
            }
            // No virtual base: the bare two words.
            val core = program.symbolTable.getSymbols("_ZTV4Core").single().address
            Itanium.recordAt(program, core).prefixWords mustBe 0
        }
    }

    /**
     * `Diamond : Left, Right, Named` has two secondaries under Itanium: `Right`'s at +8, which has no
     * virtuals and so no slots, then `Named`'s at +16 with its destructor thunks. The walk has to step
     * over the first to reach the second: one secondary is laid in Diamond, and the record in front of
     * it says `offset_to_top` -16. With the primary that makes two tables, so Ghidra's naming applies:
     * each is named for the base whose subobject it serves, `Left` at +0 and `Named` at +16.
     */
    @ParameterizedTest
    @MethodSource("itaniumHellos")
    fun `a secondary behind a slotless one is still laid`(fixture: String) {
        load(fixture)
        // Cygwin's PE spells it with the leading underscore.
        val ztv = listOf("_ZTV7Diamond", "__ZTV7Diamond").firstNotNullOfOrNull {
            program.symbolTable.getSymbols(it).firstOrNull()
        }
        assumeTrue(ztv != null, "$fixture has no _ZTV7Diamond")
        val laid = program.symbolTable.symbolIterator.seq
            .filter { ClassNaming.isClassVftableLabel(it.name) && it.parentNamespace.name == "Diamond" }
            .associate { it.name to it.address }
        laid.keys.sorted().mustBe(listOf("vftable_for_Left", "vftable_for_Named"))
        program.listing.getDataAt(laid.getValue("vftable_for_Left"))?.dataType?.name mustBe "Diamond_vftable_for_Left"
        program.listing.getDataAt(laid.getValue("vftable_for_Named"))?.dataType?.name mustBe
            "Diamond_vftable_for_Named"

        val at = laid.getValue("vftable_for_Named")
        val header = program.listing.getDataContaining(at.subtract(program.defaultPointerSize.toLong()))
        header?.dataType?.name mustBe "VtableHeaderStructure"
        header?.getScalar(Itanium.OFFSET_TO_TOP)?.signedValue mustBe -16L
        header?.get(Itanium.OFFSET_TO_TOP)?.defaultValueRepresentation mustBe "-16"
    }

    /**
     * `Right` virtually inherits `Base`, so building a `Diamond` runs Right's constructor under a
     * construction vtable, `_ZTC7Diamond8_5Right`: Base's vbase offset as it stands from Right's subobject,
     * `offset_to_top` 0, and Right's own typeinfo. The layout pass lays its header in `Right-in-Diamond`, under
     * Ghidra's `construction-vtable` label.
     */
    @ParameterizedTest
    @MethodSource("itaniumHellos")
    fun `a construction vtable's header is laid`(fixture: String) {
        load(fixture)
        val ztc = listOf("_ZTC7Diamond8_5Right", "__ZTC7Diamond8_5Right").firstNotNullOfOrNull {
            program.symbolTable.getSymbols(it).firstOrNull()
        }
        assumeTrue(ztc != null, "$fixture has no _ZTC7Diamond8_5Right")
        val header = program.listing.getDataAt(ztc!!.address)
        header?.dataType?.name mustBe "VtableHeaderStructure1"
        header?.getScalar(Itanium.OFFSET_TO_TOP)?.signedValue mustBe 0L
        header?.get(Itanium.RTTI)?.value
            ?.let { program.symbolTable.getSymbols(it as Address) }
            .orEmpty().any { Itanium.looksLikeZti(it.name) && "5Right" in it.name }
            .mustBeTrue("rtti word should point at Right's typeinfo")
        program.symbolTable.getSymbols(ztc.address).any {
            it.name == ClassNaming.vtableLabel(internal = false, construction = true) &&
                it.parentNamespace.name == "Right-in-Diamond"
        }.mustBeTrue("expected a construction-vtable label in Right-in-Diamond")
    }

    /**
     * `Right` has no virtuals of its own, so `Right-in-Diamond` is a header and no slots: it ends at its address
     * point, where the linker put `Named`'s vtable. No `construction-vftable` is labelled there, nor anywhere in
     * the group. The stripped build has the same tables, and labels them off its typeinfo.
     */
    @ParameterizedTest
    @MethodSource("itaniumHellosAndStripped")
    fun `a construction vtable with no slots labels no vftable`(fixture: String) {
        load(fixture)
        val ns = program.symbolTable.getNamespace("Right-in-Diamond", program.globalNamespace)
            ?: abort("$fixture has no Right-in-Diamond")
        ns.children.map { it.name }.filter(ClassNaming::isVftableLabel).toList() mustBe emptyList()
    }

    /**
     * `Up` virtually inherits `Core`, so `Up-in-Both`, the construction vtable `_ZTC4Both0_2Up`, holds two vftables:
     * Up's own and the one Up's view of `Core` uses. As with a class's own tables, the secondary is named after the
     * base it serves, and the primary keeps its plain name because Up has no base at offset 0.
     */
    @ParameterizedTest
    @MethodSource("itaniumElfHellos")
    fun `a construction vtable's vftables are named after their bases`(fixture: String) {
        load(fixture)
        val ns = program.symbolTable.getNamespace("Up-in-Both", program.globalNamespace)
        assumeTrue(ns != null, "$fixture has no Up-in-Both")
        val vftables = ns!!.children.filter { ClassNaming.isVftableLabel(it.name) }.sortedBy { it.name }.toList()
        vftables.map { it.name } mustBe
            listOf(null, "Core").map { ClassNaming.vftableLabel(internal = false, construction = true, base = it) }
        // The group's two records are plated apart, the secondary by the base it serves.
        val start = ns.children.single { it.name == ClassNaming.vtableLabel(internal = false, construction = true) }
        val group = program.addressFactory.getAddressSet(start.address, vftables.maxOf { it.address })
        val plated: Iterable<Address> = program.listing.getCommentAddressIterator(CommentType.PLATE, group, true)
        plated.map { program.listing.getComment(CommentType.PLATE, it) } mustBe
            listOf("", ", for its Core subobject").map { "Construction vtable for Up in Both$it" }
    }

    /** `Both` has a vptr of its own at 0 and one in its `Down` and `Core` subobjects, each record plated apart. */
    @ParameterizedTest
    @MethodSource("itaniumElfHellos")
    fun `a class's secondary vtables are plated by the subobject they serve`(fixture: String) {
        load(fixture)
        val ztv = program.symbolTable.getSymbols("_ZTV4Both").firstOrNull()?.address
        assumeTrue(ztv != null, "$fixture has no _ZTV4Both")
        val both = program.symbolTable.getSymbols(ztv!!).first { it.parentNamespace.name == "Both" }.parentNamespace
        val last = both.children.filter { ClassNaming.isClassVftableLabel(it.name) }.maxOf { it.address }
        val group = program.addressFactory.getAddressSet(ztv, last)
        val plated: Iterable<Address> = program.listing.getCommentAddressIterator(CommentType.PLATE, group, true)
        plated.map { program.listing.getComment(CommentType.PLATE, it) } mustBe
            listOf("", ", for its Down subobject", ", for its Core subobject").map { "Vtable for Both$it" }
    }

    /**
     * `Diamond`'s typeinfo is a `__vmi_class_type_info` with one entry per direct base, whose offsets
     * read in decimal.
     */
    @ParameterizedTest
    @MethodSource("itaniumElfHellos")
    fun `vmi base offsets render in decimal`(fixture: String) {
        load(fixture)
        val zti = program.symbolTable.getSymbols("_ZTI7Diamond").firstOrNull()?.address
        assumeTrue(zti != null, "$fixture has no _ZTI7Diamond")
        val vmi = program.listing.getDataAt(zti!!)
        assumeTrue(vmi?.dataType?.name?.startsWith("VmiClassTypeInfoStructure") == true, "typeinfo not laid")

        val bases = vmi!![Typeinfo.BASES]
        val offsets = (0 until (bases?.numComponents ?: 0)).mapNotNull {
            bases?.get(it)?.get(Typeinfo.BASE_OFFSET)
        }
        offsets.isNotEmpty().mustBeTrue("expected base entries in $vmi")
        offsets.map { it.defaultValueRepresentation }.filter { it.endsWith("h") }
            .mustBe(emptyList(), "base offsets should render in decimal")
    }

    companion object {
        @JvmStatic
        fun itaniumHellos() = rttiHellos()

        @JvmStatic
        fun itaniumHellosAndStripped() = itaniumHellos() + "hello_elf_gcc12_stripped"

        @JvmStatic
        fun itaniumElfHellos() = itaniumHellos().filter { it.startsWith("hello_elf_") }
    }
}
