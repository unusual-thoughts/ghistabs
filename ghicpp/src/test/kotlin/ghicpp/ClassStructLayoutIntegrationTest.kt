@file:UsesShims

package ghicpp

import ghidra.program.database.ProgramBuilder
import ghidra.program.model.data.*
import ghidra.program.model.gclass.ClassUtils
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.SourceType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidrakt.*
import ghidrakt.compat.*
import ghidrakt.diagnose.CapturingSink
import ghidrakt.test.mustBe
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/**
 * [placeMember], [ownData] and [sizeClassStruct] on hand-built class structs: `Owner`, 0x20 bytes, a `{vfptr}`
 * at 0 and its own fields at 4 in an `Owner_data` struct, laid whole ([VfptrModel.INHERITED]) or, split around a
 * deriving class's vptr ([VfptrModel.SPLIT_BASE]), inside an `Owner_fields` run; and an 8-byte `Member` to lay.
 */
@Tag("integration")
class ClassStructLayoutIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private lateinit var builder: ProgramBuilder
    private val program: Program get() = builder.program
    private val sink = CapturingSink()
    private val category = ClassNaming.vftableCategory(listOf("Owner"))

    @BeforeEach
    fun setUp() {
        builder = ProgramBuilder("member-placement", ProgramBuilder._X86)
    }

    @AfterEach
    fun tearDown() = builder.dispose()

    private fun <T> edit(block: () -> T): T {
        var result: T? = null
        program.runTransaction("place") { result = block() }
        @Suppress("UNCHECKED_CAST")
        return result as T
    }

    private fun add(struct: Structure) =
        program.dataTypeManager.addDataType(struct, DataTypeConflictHandler.DEFAULT_HANDLER) as Structure

    private fun member() = add(
        StructureDataType(CategoryPath("/ClassDataTypes/Member"), "Member", 8).apply {
            replaceAtOffset(0, DWordDataType.dataType, 4, "a", null)
        },
    )

    /** `Owner_data`, from +[start] to +0x20, with a dword at each of [fields], by offset into the class. */
    private fun data(start: Int, vararg fields: Int) = add(
        StructureDataType(category, "Owner_data", 0x20 - start).apply {
            for (at in fields) {
                replaceAtOffset(
                    at - start,
                    DWordDataType.dataType,
                    4,
                    "field_0x${at.toString(16)}",
                    null,
                )
            }
        },
    )

    /** `Owner`, its `{vfptr}` at 0, then [own] at +[start]. */
    private fun owner(own: Structure, start: Int) = add(
        StructureDataType(category, "Owner", 0x20).apply {
            replaceAtOffset(0, PointerDataType.dataType, 4, "{vfptr}", null)
            replaceAtOffset(start, own, own.length, ClassNaming.DATA, "own fields")
        },
    )

    /** `Owner` split around a deriving class's vptr: its `{vfptr}`, then its own fields in an `Owner_fields` run. */
    private fun splitOwner(vararg fields: Int) = owner(
        add(
            StructureDataType(category, "Owner_fields_4_32", 0x1c).apply {
                val own = data(4, *fields)
                replaceAtOffset(0, own, own.length, ClassNaming.DATA, "own fields")
            },
        ),
        4,
    )

    private fun unplaced() = sink.lines.filter { it.tag == "member-unplaced" }

    @Test
    fun `a member goes over the plain fields of its holder's own fields`() {
        val (owner, member) = edit { owner(data(4, 4, 0xc), 4) to member() }
        edit { sink.placeMember(owner, 8, member) }
        val own = owner.getComponentAt(4).dataType as Structure
        own.getComponentAt(4).dataType mustBe member
        own.getComponentContaining(8).offset mustBe 4
        own.getComponentAt(0).fieldName mustBe "field_0x4"
        unplaced() mustBe emptyList()
    }

    @Test
    fun `a member running into its holder's own fields stretches them back to hold it`() {
        val (owner, member) = edit { owner(data(0xc, 0xc), 0xc) to member() }
        edit { sink.placeMember(owner, 8, member) }
        val own = owner.getComponentAt(8).dataType as Structure
        own.name mustBe "Owner_data"
        own.length mustBe 0x18
        own.getComponentAt(0).dataType mustBe member
        owner.length mustBe 0x20
        unplaced() mustBe emptyList()
    }

    @Test
    fun `a member stretching its holder's own fields back takes over an empty base's field inside them`() {
        val (owner, member) = edit {
            owner(data(0xc, 0xc), 0xc).also {
                val empty = add(StructureDataType(CategoryPath("/ClassDataTypes/Empty"), "Empty", 0))
                    .apply { isPackingEnabled = true }
                it.insertAtOffset(0xc, empty, 0, "_base_", null)
            } to member()
        }
        edit { sink.placeMember(owner, 8, member) }
        val own = owner.getComponentAt(8).dataType as Structure
        own.name mustBe "Owner_data"
        own.getComponentAt(0).dataType mustBe member
        owner.definedComponents.none { it.length == 0 } mustBe true
        unplaced() mustBe emptyList()
    }

    @Test
    fun `split around a vptr, a member goes in the own fields inside the class's fields run`() {
        val (owner, member) = edit { splitOwner(4, 0xc) to member() }
        edit { sink.placeMember(owner, 8, member) }
        val run = owner.getComponentAt(4).dataType as Structure
        val own = run.getComponentAt(0).dataType as Structure
        own.name mustBe "Owner_data"
        own.getComponentAt(4).dataType mustBe member
        unplaced() mustBe emptyList()
    }

    @Test
    fun `a member starting in its holder's short fields run and running past it stretches the run to hold it`() {
        // Split around a vptr, the run holds only the class's own field at +4, and the struct is sized ahead of it.
        val (owner, member) = edit {
            val own = add(
                StructureDataType(category, "Owner_data", 4).apply {
                    replaceAtOffset(0, DWordDataType.dataType, 4, "field_0x4", null)
                },
            )
            val run = add(
                StructureDataType(category, "Owner_fields_4_8", 4).apply {
                    replaceAtOffset(0, own, own.length, ClassNaming.DATA, "own fields")
                },
            )
            owner(run, 4) to member()
        }
        edit { sink.placeMember(owner, 4, member) }
        val run = owner.getComponentAt(4)
        run.length mustBe 8
        val own = (run.dataType as Structure).getComponentAt(0).dataType as Structure
        own.name mustBe "Owner_data"
        own.getComponentAt(0).dataType mustBe member
        owner.length mustBe 0x20
        unplaced() mustBe emptyList()
    }

    @Test
    fun `a member over the vptr is left unplaced with a warning`() {
        val (owner, member) = edit { owner(data(4, 4), 4) to member() }
        edit { sink.placeMember(owner, 2, member) }
        unplaced().single().msg!!.contains("{vfptr} at +0x0") mustBe true
        (owner.getComponentAt(4).dataType as Structure).getComponentAt(0).fieldName mustBe "field_0x4"
    }

    @Test
    fun `a member laid in a base sized ahead of its fields reaches the class split around its vptr`() {
        val (base, member) = edit {
            add(
                StructureDataType(category, "Owner", 0x20).apply {
                    replaceAtOffset(0, PointerDataType.dataType, 4, ClassUtils.VFPTR, null)
                },
            ) to member()
        }
        val derived = edit {
            add(StructureDataType(CategoryPath("/ClassDataTypes/Derived"), "Derived", 0x28)).also {
                val laid = it.replaceAtOffset(0, base, base.length, ClassNaming.baseFieldName(false, "Owner", 1), null)
                BaseSplitter(DtmRegistry(program.dataTypeManager), sink)
                    .splitBase(it, listOf("Derived"), 0, laid, PointerDataType.dataType) mustBe true
            }
        }
        edit { sink.placeMember(base, 8, member) }
        fun Structure.leafAt(at: Int): DataType? = getComponentContaining(at)?.let { c ->
            (c.dataType as? Structure)?.takeIf { c.offset != at || it != member }?.leafAt(at - c.offset) ?: c.dataType
        }
        base.leafAt(8) mustBe member
        derived.leafAt(8) mustBe member
        unplaced() mustBe emptyList()
    }

    /**
     * A base with no vftable of its own in the binary, as a template only built into deriving classes, keeps the vptr
     * its own base holds: a class split around it reaches two bases down, and the middle base's fields past the vptr
     * stay.
     */
    @Test
    fun `a split around a vptr two bases down keeps the fields of both bases`() {
        val middle = edit {
            val inner = add(
                StructureDataType(CategoryPath("/ClassDataTypes/Inner"), "Inner", 8).apply {
                    replaceAtOffset(0, PointerDataType.dataType, 4, ClassUtils.VFPTR, null)
                    replaceAtOffset(4, DWordDataType.dataType, 4, "a", null)
                },
            )
            add(
                StructureDataType(CategoryPath("/ClassDataTypes/Middle"), "Middle", 12).apply {
                    replaceAtOffset(0, inner, 8, ClassNaming.baseFieldName(false, "Inner", 1), null)
                    replaceAtOffset(8, DWordDataType.dataType, 4, "b", null)
                },
            )
        }
        val derived = edit {
            add(StructureDataType(CategoryPath("/ClassDataTypes/Derived"), "Derived", 12)).also {
                val laid = it.replaceAtOffset(0, middle, 12, ClassNaming.baseFieldName(false, "Middle", 1), null)
                BaseSplitter(DtmRegistry(program.dataTypeManager), sink)
                    .splitBase(it, listOf("Derived"), 0, laid, PointerDataType.dataType) mustBe true
            }
        }
        fun Structure.leaves(base: Int = 0): List<Pair<Int, String>> = definedComponents.flatMap { c ->
            (c.dataType as? Structure)?.leaves(base + c.offset) ?: listOf(base + c.offset to c.fieldName.orEmpty())
        }
        derived.leaves() mustBe listOf(0 to ClassUtils.VFPTR, 4 to "a", 8 to "b")
        sink.lines.filter { it.tag == "fields-run-unshared" } mustBe emptyList()
    }

    @Test
    fun `a member laid past a base's first own field reaches the class split around its vptr`() {
        // The base's constructor stores one field at +4, after the empty run of a base of its own, before the member
        // pass lays the member past it.
        val (base, member) = edit {
            val grand = add(StructureDataType(category, "Grand_fields_4_4", 0).apply { isPackingEnabled = true })
            add(
                StructureDataType(category, "Owner", 0x20).apply {
                    replaceAtOffset(0, PointerDataType.dataType, 4, ClassUtils.VFPTR, null)
                    replaceAtOffset(4, DWordDataType.dataType, 4, "field_0x4", null)
                    insertAtOffset(4, grand, 0, ClassNaming.baseFieldName(false, "Grand", 1), null)
                },
            ) to member()
        }
        val derived = edit {
            add(StructureDataType(CategoryPath("/ClassDataTypes/Derived"), "Derived", 0x28)).also {
                val laid = it.replaceAtOffset(0, base, base.length, ClassNaming.baseFieldName(false, "Owner", 1), null)
                BaseSplitter(DtmRegistry(program.dataTypeManager), sink)
                    .splitBase(it, listOf("Derived"), 0, laid, PointerDataType.dataType) mustBe true
            }
        }
        edit { sink.placeMember(base, 8, member) }
        fun Structure.leafAt(at: Int): DataType? = getComponentContaining(at)?.let { c ->
            (c.dataType as? Structure)?.takeIf { c.offset != at || it != member }?.leafAt(at - c.offset) ?: c.dataType
        }
        base.leafAt(8) mustBe member
        derived.leafAt(8) mustBe member
        derived.leafAt(4)?.name mustBe "dword"
        unplaced() mustBe emptyList()
    }

    @Test
    fun `a member laid in a base sized ahead of its fields reaches the class split around both its vptrs`() {
        val (base, member) = edit {
            add(
                StructureDataType(category, "Owner", 0x20).apply {
                    replaceAtOffset(0, PointerDataType.dataType, 4, ClassUtils.VFPTR, null)
                    replaceAtOffset(4, PointerDataType.dataType, 4, ClassUtils.VFPTR, null)
                },
            ) to member()
        }
        val derived = edit {
            add(StructureDataType(CategoryPath("/ClassDataTypes/Derived"), "Derived", 0x28)).also {
                val laid = it.replaceAtOffset(4, base, base.length, ClassNaming.baseFieldName(false, "Owner", 1), null)
                val splitter = BaseSplitter(DtmRegistry(program.dataTypeManager), sink)
                splitter.splitBase(it, listOf("Derived"), 4, laid, PointerDataType.dataType) mustBe true
                splitter.splitBase(it, listOf("Derived"), 8, it.getComponentAt(8), PointerDataType.dataType) mustBe true
            }
        }
        edit { sink.placeMember(base, 8, member) }
        fun Structure.leafAt(at: Int): DataType? = getComponentContaining(at)?.let { c ->
            (c.dataType as? Structure)?.takeIf { c.offset != at || it != member }?.leafAt(at - c.offset) ?: c.dataType
        }
        base.leafAt(8) mustBe member
        derived.leafAt(12) mustBe member
        unplaced() mustBe emptyList()
    }

    /** `Owner` with a secondary `{vfptr}` at 0x10 too, typed [secondary], over undefined bytes. */
    private fun twoVptrOwner(secondary: PointerDataType) = add(
        StructureDataType(category, "Owner", 0x20).apply {
            replaceAtOffset(0, PointerDataType.dataType, 4, ClassUtils.VFPTR, null)
            replaceAtOffset(0x10, secondary, 4, ClassUtils.VFPTR, null)
        },
    )

    @Test
    fun `a member over a secondary vptr of its holder's is its base subobject, laid over it`() {
        val (owner, member) = edit { twoVptrOwner(PointerDataType(DWordDataType.dataType)) to member() }
        edit { sink.placeMember(owner, 0x10, member) }
        owner.getComponentAt(0x10).dataType mustBe member
        unplaced() mustBe emptyList()
    }

    @Test
    fun `a polymorphic base subobject over a secondary vptr hands the vptr back, split around it`() {
        val secondary = PointerDataType(DWordDataType.dataType)
        val (owner, member) = edit {
            twoVptrOwner(secondary) to add(
                StructureDataType(CategoryPath("/ClassDataTypes/Poly"), "Poly", 8).apply {
                    replaceAtOffset(0, PointerDataType.dataType, 4, ClassUtils.VFPTR, null)
                    replaceAtOffset(4, DWordDataType.dataType, 4, "p", null)
                },
            )
        }
        edit { sink.placeMember(owner, 0x10, member) }
        owner.getComponentAt(0x10).let {
            it.fieldName mustBe ClassUtils.VFPTR
            it.dataType.isEquivalent(secondary) mustBe true
        }
        (owner.getComponentAt(0x14).dataType as Structure).getComponentAt(0).fieldName mustBe "p"
        unplaced() mustBe emptyList()
    }

    @Test
    fun `in a base's struct a member goes over undefined bytes only`() {
        val (holder, member) = edit {
            val base = add(
                StructureDataType(CategoryPath("/ClassDataTypes/Base"), "Base", 0x10).apply {
                    replaceAtOffset(0xc, DWordDataType.dataType, 4, "field_0xc", null)
                },
            )
            add(
                StructureDataType(category, "Owner", 0x20).apply {
                    replaceAtOffset(0, base, base.length, "_base_", "public Base")
                },
            ) to member()
        }
        val base = holder.getComponentAt(0).dataType as Structure
        edit { sink.placeMember(holder, 0, member) }
        base.getComponentAt(0).dataType mustBe member
        edit { sink.placeMember(holder, 8, member) }
        base.definedComponents.map { it.offset } mustBe listOf(0, 0xc)
        unplaced().single().msg!!.contains("field_0xc at +0xc in Base") mustBe true
    }

    @Test
    fun `a class's own fields are found whole and inside its fields run`() {
        val whole = edit { owner(data(4, 4), 4) }
        whole.ownData().map { (at, dt) -> at to dt.name } mustBe listOf(4 to "Owner_data")
        edit { program.dataTypeManager.remove(whole) }
        val split = edit { splitOwner(4) }
        split.ownData().map { (at, dt) -> at to dt.name } mustBe listOf(4 to "Owner_data")
    }

    @Test
    fun `split, a class grows its own fields inside its fields run`() {
        val owner = edit {
            program.symbolTable.createClass(program.globalNamespace, "Owner", SourceType.USER_DEFINED)
            splitOwner(4)
        }
        val ns = program.symbolTable.getClassSymbol("Owner", program.globalNamespace).`object` as GhidraClass
        edit { program.sizeClassStruct(ns, 0x28) }
        owner.length mustBe 0x28
        val run = owner.getComponentAt(4)
        run.length mustBe 0x24
        val own = (run.dataType as Structure).getComponentAt(0)
        own.dataType.name mustBe "Owner_data"
        own.length mustBe 0x24
    }
}
