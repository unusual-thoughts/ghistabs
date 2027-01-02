package ghicpp.recover

import ghicpp.ClassHierarchyRecords.Companion.writeClassRecord
import ghicpp.ClassHierarchyRecords.Entry
import ghicpp.ClassNaming
import ghicpp.MemberAttrs.Companion.recordPlaced
import ghicpp.classStruct
import ghicpp.sizeClassStruct
import ghidra.program.database.ProgramBuilder
import ghidra.program.model.data.*
import ghidra.program.model.data.Pointer
import ghidra.program.model.gclass.ClassUtils
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.SourceType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.DummySink
import ghidrakt.test.mustBe
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/**
 * An x86 program whose vtables nothing found: class `A`, whose method `call` calls slot 2 of `this`'s vtable and
 * `callMember` slot 1 of the vtable of the `B` its field at +4 points to, `callUntyped` slot 3 of the vtable of
 * what its untyped field at +8 points to.
 */
@Tag("integration")
class GenericVfptrIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private lateinit var builder: ProgramBuilder
    private val program: Program get() = builder.program
    private lateinit var a: GhidraClass
    private lateinit var b: GhidraClass

    @BeforeEach
    fun setUp() {
        builder = ProgramBuilder("generic-vfptrs", ProgramBuilder._X86)
        builder.setExecute(builder.createMemory(".text", "0x401000", 0x100), true)
        // mov eax, [ecx]; push 5; call [eax + 8]; ret
        builder.setBytes(CALL, "8b 01 6a 05 ff 50 08 c3", true)
        // mov ecx, [ecx + 4]; mov eax, [ecx]; call [eax + 4]; ret
        builder.setBytes(CALL_MEMBER, "8b 49 04 8b 01 ff 50 04 c3", true)
        // mov ecx, [ecx + 8]; mov eax, [ecx]; call [eax + 0xc]; ret
        builder.setBytes(CALL_UNTYPED, "8b 49 08 8b 01 ff 50 0c c3", true)
        // ret: a function taking `this` nothing placed yet, for the pass to guess the class of
        builder.setBytes(UNPLACED, "c3", true)
        builder.withTransaction {
            val symbols = program.symbolTable
            a = symbols.createClass(null, "A", SourceType.USER_DEFINED)
            b = symbols.createClass(null, "B", SourceType.USER_DEFINED)
            program.sizeClassStruct(a, 12)
            program.sizeClassStruct(b, 8)
            val dtm = program.dataTypeManager
            program.classStruct(a)!!.replaceAtOffset(4, PointerDataType(program.classStruct(b), dtm), 4, "b", null)
            program.writeClassRecord(listOf(a, b).associate { it.id to Entry(null, emptyList()) })
            for ((at, name) in listOf(
                CALL to "call",
                CALL_MEMBER to "callMember",
                CALL_UNTYPED to "callUntyped",
                UNPLACED to null,
            )) {
                val f = builder.createFunction(at)
                f.setCallingConvention("__thiscall")
                if (name != null) {
                    f.setName(name, SourceType.USER_DEFINED)
                    f.parentNamespace = a
                    f.recordPlaced(structor = null, virtual = false)
                }
            }
        }
    }

    @AfterEach
    fun tearDown() = builder.dispose()

    private fun run(placeholderVtables: Boolean = true, typePointerFields: Boolean = true) =
        program.runTransaction("method classes") {
            MethodClassPass(
                program,
                DummySink,
                typePointerFields = typePointerFields,
                placeholderVtables = placeholderVtables,
            ).run(TaskMonitor.DUMMY)
        }

    /** The vftable [cls]'s `{vfptr}` points to, and its slots' prototypes. */
    private fun vftable(cls: GhidraClass) = vftable(program.classStruct(cls)!!)

    private fun vftable(struct: Structure): Pair<Structure, List<String>> {
        val vfptr = struct.getComponentAt(0)
        vfptr.fieldName mustBe ClassUtils.VFPTR
        val table = (vfptr.dataType as Pointer).dataType as Structure
        return table to table.definedComponents.map {
            ((it.dataType as Pointer).dataType as FunctionDefinition).getPrototypeString(true)
        }
    }

    @Test
    fun `calls through an untyped vptr lay a generic vftable of the slots up to the highest called`() {
        run().vfptrsLaid mustBe 3
        val (table, slots) = vftable(a)
        table.dataTypePath mustBe ClassNaming.vftablePath(a)
        table.isGenericVftable() mustBe true
        slots mustBe listOf(
            "undefined __thiscall vfun0(A * this)",
            "undefined __thiscall vfun1(A * this)",
            "undefined __thiscall vfun2(A * this, undefined4 param_2)",
        )
        vftable(b).second mustBe listOf("undefined __thiscall vfun0(B * this)", "undefined __thiscall vfun1(B * this)")
    }

    @Test
    fun `an untyped field called through points to a struct of its own holding a generic vfptr`() {
        run()
        val field = program.classStruct(a)!!.getComponentAt(8)
        val pointee = (field.dataType as Pointer).dataType as Structure
        pointee.name mustBe "A_field_0x8"
        // Filed as a class's struct is: in a category of its own, its vftable beside it.
        val category = CategoryPath(program.classStruct(a)!!.categoryPath, "A_field_0x8")
        pointee.categoryPath mustBe category
        val (table, slots) = vftable(pointee)
        table.dataTypePath mustBe category.at(ClassNaming.vftableName("A_field_0x8"))
        slots.last() mustBe "undefined __thiscall vfun3(A_field_0x8 * this)"
        run().vfptrsLaid mustBe 0
    }

    @Test
    fun `nothing is laid where the option is off`() {
        run(placeholderVtables = false).vfptrsLaid mustBe 0
        val struct = program.classStruct(a)!!
        Undefined.isUndefined(struct.getComponentAt(0).dataType) mustBe true
        Undefined.isUndefined(struct.getComponentAt(8).dataType) mustBe true
    }

    @Test
    fun `typing no pointer field still lays the vftables the calls show, through a field typed already`() {
        run(typePointerFields = false).vfptrsLaid mustBe 3
        vftable(a).second.size mustBe 3
        vftable(b).second.size mustBe 2
    }

    @Test
    fun `a vftable found keeps its place, and a run again changes nothing`() {
        program.runTransaction("found") {
            val found = StructureDataType(ClassNaming.vftablePath(b).categoryPath, ClassNaming.vftableName("B"), 0)
            program.dataTypeManager.addDataType(found, DataTypeConflictHandler.KEEP_HANDLER)
        }
        run().vfptrsLaid mustBe 2
        Undefined.isUndefined(program.classStruct(b)!!.getComponentAt(0).dataType) mustBe true
        run().vfptrsLaid mustBe 0
    }

    @Test
    fun `with the option, a field stored from new with its constructor inlined points to the class of its vptr`() {
        builder.createMemory(".data", "0x402000", 0x100)
        // push esi; mov esi, ecx; push 8; call NEW; add esp, 4; mov dword ptr [eax], 0x402010;
        // mov [esi + 8], eax; pop esi; ret
        builder.setBytes(MAKE, "56 8b f1 6a 08 e8 36 00 00 00 83 c4 04 c7 00 10 20 40 00 89 46 08 5e c3", true)
        // mov eax, 0x402080; ret: an allocator
        builder.setBytes(NEW, "b8 80 20 40 00 c3", true)
        builder.withTransaction {
            program.symbolTable.createLabel(builder.addr("0x402010"), ClassNaming.VFTABLE, b, SourceType.ANALYSIS)
            fun fn(at: String) = program.functionManager.getFunctionAt(builder.addr(at)) ?: builder.createFunction(at)
            fn(NEW).setReturnType(PointerDataType(), SourceType.USER_DEFINED)
            fn(MAKE).apply {
                setCallingConvention("__thiscall")
                setName("make", SourceType.USER_DEFINED)
                parentNamespace = a
                recordPlaced(structor = null, virtual = false)
            }
        }
        run(placeholderVtables = false, typePointerFields = false)
        Undefined.isUndefined(program.classStruct(a)!!.getComponentAt(8).dataType) mustBe true
        run(placeholderVtables = false)
        val field = program.classStruct(a)!!.getComponentAt(8)
        (field.dataType as Pointer).dataType mustBe program.classStruct(b)
    }

    @Test
    fun `a factory returning what it builds is typed so, and with the option a field stored from it follows`() {
        builder.createMemory(".data", "0x402000", 0x100)
        // push 8; call NEW; add esp, 4; mov dword ptr [eax], 0x402010; ret: builds a B and returns it
        builder.setBytes(FACTORY, "6a 08 e8 19 00 00 00 83 c4 04 c7 00 10 20 40 00 c3", true)
        // push esi; mov esi, ecx; call FACTORY; mov [esi + 8], eax; pop esi; ret
        builder.setBytes(MAKE, "56 8b f1 e8 18 00 00 00 89 46 08 5e c3", true)
        builder.setBytes(NEW, "b8 80 20 40 00 c3", true)
        builder.withTransaction {
            program.symbolTable.createLabel(builder.addr("0x402010"), ClassNaming.VFTABLE, b, SourceType.ANALYSIS)
            fun fn(at: String) = program.functionManager.getFunctionAt(builder.addr(at)) ?: builder.createFunction(at)
            fn(NEW).setReturnType(PointerDataType(), SourceType.USER_DEFINED)
            // Returning EAX, as Decompiler Parameter ID finds.
            fn(FACTORY).apply {
                setReturnType(Undefined4DataType.dataType, SourceType.ANALYSIS)
                signatureSource = SourceType.ANALYSIS
            }
            fn(MAKE).apply {
                setCallingConvention("__thiscall")
                setName("make", SourceType.USER_DEFINED)
                parentNamespace = a
                recordPlaced(structor = null, virtual = false)
            }
        }
        run(placeholderVtables = false, typePointerFields = false).factoriesTyped mustBe 1
        Undefined.isUndefined(program.classStruct(a)!!.getComponentAt(8).dataType) mustBe true
        run(placeholderVtables = false)
        val bPtr = PointerDataType(program.classStruct(b), program.dataTypeManager)
        program.functionManager.getFunctionAt(builder.addr(FACTORY)).returnType.isEquivalent(bPtr) mustBe true
        val field = program.classStruct(a)!!.getComponentAt(8)
        (field.dataType as Pointer).dataType mustBe program.classStruct(b)
    }

    private companion object {
        const val CALL = "0x401000"
        const val CALL_MEMBER = "0x401010"
        const val CALL_UNTYPED = "0x401020"
        const val UNPLACED = "0x401030"
        const val MAKE = "0x401040"
        const val NEW = "0x401080"
        const val FACTORY = "0x401060"
    }
}
