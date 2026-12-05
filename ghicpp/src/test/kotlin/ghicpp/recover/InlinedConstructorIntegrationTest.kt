package ghicpp.recover

import ghicpp.OPERATOR_NEW
import ghicpp.abi.generic.PlainVtableParser
import ghicpp.classStruct
import ghicpp.isOwnFields
import ghidra.app.decompiler.DecompInterface
import ghidra.program.database.ProgramBuilder
import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressSet
import ghidra.program.model.data.DataTypeComponent
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.data.Structure
import ghidra.program.model.data.UnsignedIntegerDataType
import ghidra.program.model.listing.*
import ghidra.program.model.listing.Function
import ghidra.program.model.symbol.RefType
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
 * An x86 program with no RTTI and no constructor of its own: a factory that calls `operator new(0x20)` and, where
 * that returns an object, builds it inline. It stores the base's table, a base field at +8, builds a member with no
 * vtable at +0x10 with that member's constructor, then stores the derived class's table and a field at +0x18.
 */
@Tag("integration")
class InlinedConstructorIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private lateinit var builder: ProgramBuilder
    private val program: Program get() = builder.program

    @BeforeEach
    fun setUp() {
        builder = ProgramBuilder("inlined-constructor", ProgramBuilder._X86)
        builder.setExecute(builder.createMemory(".text", "0x401000", 0x200), true)
        builder.createMemory(".data", "0x402000", 0x100)

        builder.setBytes(
            FACTORY,
            "56 6a 20 e8 f8 00 00 00" + // push esi; push 0x20; call NEW
                " 83 c4 04 8b f0 85 f6 74 26" + // add esp, 4; mov esi, eax; test esi, esi; je null
                " c7 06 10 20 40 00" + // mov dword ptr [esi], BASE_TABLE
                " c7 46 08 05 00 00 00" + // mov dword ptr [esi+8], 5
                " 8d 4e 10 e8 5a 00 00 00" + // lea ecx, [esi+0x10]; call MEMBER_CTOR
                " c7 06 20 20 40 00" + // mov dword ptr [esi], DERIVED_TABLE
                " c7 46 18 07 00 00 00" + // mov dword ptr [esi+0x18], 7
                " 8b c6 5e c3" + // mov eax, esi; pop esi; ret
                " 33 c0 5e c3", // null: xor eax, eax; pop esi; ret
        )
        // mov eax, ecx; mov dword ptr [eax], 0; mov dword ptr [eax+4], 0; ret
        builder.setBytes(MEMBER_CTOR, "8b c1 c7 00 00 00 00 00 c7 40 04 00 00 00 00 c3")
        builder.setBytes(NEW, "33 c0 c3")
        for (vf in listOf(BASE_VF, DERIVED_VF1, DERIVED_VF2)) builder.setBytes(vf, "c3")
        builder.setBytes(BASE_TABLE, "80 11 40 00")
        builder.setBytes(DERIVED_TABLE, "90 11 40 00 a0 11 40 00")

        val bodies = listOf(FACTORY to 0x3b, MEMBER_CTOR to 0x10, NEW to 0x03)
        for ((at, length) in bodies) builder.disassemble(at, length)
        builder.createMemoryReference(BASE_STORE, BASE_TABLE, RefType.DATA, SourceType.ANALYSIS, 0)
        builder.createMemoryReference(DERIVED_STORE, DERIVED_TABLE, RefType.DATA, SourceType.ANALYSIS, 0)
        builder.withTransaction {
            val functions = program.functionManager
            for ((at, length) in bodies) {
                val body = AddressSet(addr(at), addr(at).add(length - 1L))
                functions.getFunctionAt(addr(at)) ?: functions.createFunction(null, addr(at), body, SourceType.DEFAULT)
            }
            functions.getFunctionAt(addr(MEMBER_CTOR)).setCallingConvention("__thiscall")
            functions.getFunctionAt(addr(NEW)).apply {
                setName("operator_new", SourceType.IMPORTED)
                setCallingConvention("__cdecl")
                val dtm = program.dataTypeManager
                updateFunction(
                    "__cdecl",
                    ReturnParameterImpl(PointerDataType(dtm), program),
                    listOf(ParameterImpl("size", UnsignedIntegerDataType.dataType, program)),
                    Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                    true,
                    SourceType.IMPORTED,
                )
            }
            functions.getFunctionAt(addr(FACTORY)).setCallingConvention("__cdecl")
        }
    }

    @AfterEach
    fun tearDown() = builder.dispose()

    private fun addr(at: String): Address = builder.addr(at)

    /** The field at [at] in this class struct, through the run of its own fields ([isOwnFields]) holding it. */
    private fun Structure.ownFieldAt(at: Int): DataTypeComponent {
        val part = getComponentContaining(at)
        val run = part.dataType as? Structure ?: return part
        return if (isOwnFields(part)) run.getComponentContaining(at - part.offset) else part
    }

    private fun structOf(name: String): Structure {
        val ns = program.symbolTable.getClassSymbol(name, program.globalNamespace).`object` as GhidraClass
        return program.classStruct(ns)!!
    }

    @Test
    fun `a constructor inlined after operator new sizes its class and gives it its base, fields and members`() {
        program.runTransaction("recover") {
            GenericVftableFinder(program).seed() mustBe 2
            val found = ClassPass(program, PlainVtableParser(program), DummySink).run(TaskMonitor.DUMMY).found!!
            found.inlined.single().order.map { it.name } mustBe listOf(BASE, DERIVED)
            MemberObjectPass(program, DummySink).run(found) mustBe 1
        }
        val derived = structOf(DERIVED)
        derived.length mustBe 0x20
        // The base's fields past the vptr the derived class takes over, then the derived class's own.
        derived.getComponentAt(4).comment mustBe BASE
        derived.getComponentAt(0x18).dataType.length mustBe 4

        // The base's fields, its member past their end too, are in the one run of them the derived class holds.
        val base = structOf(BASE)
        base.getComponentContaining(8).dataType mustBe derived.getComponentAt(4).dataType
        base.ownFieldAt(8).dataType.length mustBe 4

        val member = "${MemberObjectPass.NON_POLYMORPHIC_PREFIX}00401080"
        program.functionManager.getFunctionAt(addr(MEMBER_CTOR)).getName(true) mustBe "$member::$member"
        base.ownFieldAt(0x10).dataType.name mustBe member

        // What operator new returns is typed as the class it builds, in the factory that inlines its constructor.
        DecompInterface().useWith(program) { decomp ->
            val factory = program.functionManager.getFunctionAt(addr(FACTORY))
            val c = decomp.decompileFunction(factory, 30, TaskMonitor.DUMMY).decompiledFunction.c
            c.contains("$DERIVED *") mustBe true
        }
    }

    /**
     * Two constructors and a caller building their classes with [NEW], which is left unnamed. Unless [callsBase],
     * the derived constructor only stores its table, and only the factory's inlined construction tells its base.
     */
    private fun unnamedNew(callsBase: Boolean = true) {
        builder.setBytes(BASE_CTOR, "8b c1 c7 00 10 20 40 00 c3") // mov eax, ecx; mov [eax], BASE_TABLE; ret
        val derived = if (callsBase) {
            "56 8b f1 e8 e8 ff ff ff" + // push esi; mov esi, ecx; call BASE_CTOR
                " c7 06 20 20 40 00 8b c6 5e c3" // mov [esi], DERIVED_TABLE; mov eax, esi; pop esi; ret
        } else {
            "8b c1 c7 00 20 20 40 00 c3" // mov eax, ecx; mov [eax], DERIVED_TABLE; ret
        }
        builder.setBytes(DERIVED_CTOR, derived)
        builder.setBytes(
            CALLER,
            "6a 10 e8 b9 00 00 00 83 c4 04 8b c8 e8 4f 00 00 00" + // push 0x10; call NEW; ...; call BASE_CTOR
                " 6a 20 e8 a8 00 00 00 83 c4 04 8b c8 e8 4e 00 00 00 c3", // push 0x20; call NEW; ...; call DERIVED_CTOR
        )
        val bodies = listOf(BASE_CTOR to 0x09, DERIVED_CTOR to derived.split(' ').size, CALLER to 0x23)
        for ((at, length) in bodies) builder.disassemble(at, length)
        builder.createMemoryReference("0x4010a2", BASE_TABLE, RefType.DATA, SourceType.ANALYSIS, 0)
        val derivedStore = if (callsBase) "0x4010b8" else "0x4010b2"
        builder.createMemoryReference(derivedStore, DERIVED_TABLE, RefType.DATA, SourceType.ANALYSIS, 0)
        builder.withTransaction {
            val functions = program.functionManager
            for ((at, length) in bodies) {
                val body = AddressSet(addr(at), addr(at).add(length - 1L))
                functions.getFunctionAt(addr(at)) ?: functions.createFunction(null, addr(at), body, SourceType.DEFAULT)
            }
            functions.getFunctionAt(addr(BASE_CTOR)).setCallingConvention("__thiscall")
            functions.getFunctionAt(addr(DERIVED_CTOR)).setCallingConvention("__thiscall")
            functions.getFunctionAt(addr(CALLER)).setCallingConvention("__cdecl")
            functions.getFunctionAt(addr(NEW)).setName(null, SourceType.DEFAULT)
        }
    }

    @Test
    fun `an unnamed operator new is what two classes are built in, and constructors inlined after it are found`() {
        unnamedNew()
        program.runTransaction("recover") {
            GenericVftableFinder(program).seed() mustBe 2
            val found = ClassPass(program, PlainVtableParser(program), DummySink).run(TaskMonitor.DUMMY).found!!
            found.news.map { it.entryPoint } mustBe listOf(addr(NEW))
            found.inlined.single().order.map { it.name } mustBe listOf(BASE, DERIVED)
        }
        program.functionManager.getFunctionAt(addr(NEW)).name mustBe OPERATOR_NEW
        structOf(DERIVED).length mustBe 0x20
    }

    @Test
    fun `two functions that pass for operator new are bookmarked, and neither is named`() {
        unnamedNew()
        builder.setBytes(NEW2, "33 c0 c3")
        builder.setBytes(
            CALLER2,
            // push 0x10; call NEW2; ...; call BASE_CTOR, then push 0x20; call NEW2; ...; call DERIVED_CTOR; ret
            "6a 10 e8 39 00 00 00 83 c4 04 8b c8 e8 bf ff ff ff 6a 20 e8 28 00 00 00 83 c4 04 8b c8 e8 be ff ff ff c3",
        )
        builder.disassemble(NEW2, 0x03)
        builder.disassemble(CALLER2, 0x23)
        builder.withTransaction {
            val functions = program.functionManager
            val new = functions.getFunctionAt(addr(NEW))
            for ((at, length) in listOf(NEW2 to 0x03, CALLER2 to 0x23)) {
                val body = AddressSet(addr(at), addr(at).add(length - 1L))
                functions.getFunctionAt(addr(at)) ?: functions.createFunction(null, addr(at), body, SourceType.DEFAULT)
            }
            functions.getFunctionAt(addr(CALLER2)).setCallingConvention("__cdecl")
            functions.getFunctionAt(addr(NEW2)).updateFunction(
                "__cdecl",
                ReturnParameterImpl(new.returnType, program),
                new.parameters.map { ParameterImpl(it.name, it.dataType, program) },
                Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                true,
                SourceType.IMPORTED,
            )
        }
        program.runTransaction("recover") {
            GenericVftableFinder(program).seed() mustBe 2
            val found = ClassPass(program, PlainVtableParser(program), DummySink).run(TaskMonitor.DUMMY).found!!
            found.news.map { it.entryPoint }.toSet() mustBe setOf(addr(NEW), addr(NEW2))
        }
        for (at in listOf(NEW, NEW2)) {
            program.functionManager.getFunctionAt(addr(at)).symbol.source mustBe SourceType.DEFAULT
            program.bookmarkManager.getBookmark(addr(at), BookmarkType.ANALYSIS, ClassPass.OPERATOR_BOOKMARK)
                .comment mustBe "one of 2 functions used as $OPERATOR_NEW"
        }
    }

    @Test
    fun `a base only an inlined construction tells is found once the classes are read again knowing operator new`() {
        unnamedNew(callsBase = false)
        program.runTransaction("recover") {
            GenericVftableFinder(program).seed() mustBe 2
            val found = ClassPass(program, PlainVtableParser(program), DummySink).run(TaskMonitor.DUMMY).found!!
            found.news.map { it.entryPoint } mustBe listOf(addr(NEW))
            found.inlined.single().order.map { it.name } mustBe listOf(BASE, DERIVED)
        }
        structOf(DERIVED).getComponentAt(4).comment mustBe BASE
    }

    @Test
    fun `an unnamed function taking more than the size, as placement new does, is not taken for operator new`() {
        unnamedNew()
        builder.withTransaction {
            val dtm = program.dataTypeManager
            program.functionManager.getFunctionAt(addr(NEW)).updateFunction(
                "__cdecl",
                ReturnParameterImpl(PointerDataType(dtm), program),
                listOf(
                    ParameterImpl("size", UnsignedIntegerDataType.dataType, program),
                    ParameterImpl("place", PointerDataType(dtm), program),
                ),
                Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                true,
                SourceType.IMPORTED,
            )
        }
        program.runTransaction("recover") {
            GenericVftableFinder(program).seed() mustBe 2
            ClassPass(program, PlainVtableParser(program), DummySink).run(TaskMonitor.DUMMY).found!!.news mustBe
                emptySet()
        }
    }

    @Test
    fun `with discovery off, an unnamed operator new stays unnamed`() {
        unnamedNew()
        program.runTransaction("recover") {
            GenericVftableFinder(program).seed() mustBe 2
            val pass = ClassPass(program, PlainVtableParser(program), DummySink)
            pass.discoverOperators = false
            pass.run(TaskMonitor.DUMMY).found!!.news mustBe emptySet()
        }
        program.functionManager.getFunctionAt(addr(NEW)).symbol.source mustBe SourceType.DEFAULT
    }

    @Test
    fun `with the option off, a constructor inlined after operator new is left alone`() {
        program.runTransaction("recover") {
            GenericVftableFinder(program).seed() mustBe 2
            val pass = ClassPass(program, PlainVtableParser(program), DummySink)
            pass.inlinedConstructors = false
            pass.run(TaskMonitor.DUMMY).found!!.inlined mustBe emptyList()
        }
        (structOf(DERIVED).length < 0x20) mustBe true
    }

    private companion object {
        const val FACTORY = "0x401000"
        const val BASE_STORE = "0x401011"
        const val DERIVED_STORE = "0x401026"
        const val CALLER = "0x401040"
        const val MEMBER_CTOR = "0x401080"
        const val BASE_CTOR = "0x4010a0"
        const val DERIVED_CTOR = "0x4010b0"
        const val NEW = "0x401100"
        const val CALLER2 = "0x4010d0"
        const val NEW2 = "0x401110"
        const val BASE_VF = "0x401180"
        const val DERIVED_VF1 = "0x401190"
        const val DERIVED_VF2 = "0x4011a0"
        const val BASE_TABLE = "0x402010"
        const val DERIVED_TABLE = "0x402020"
        val BASE = "${GenericVftableFinder.SEEDED_CLASS_PREFIX}00402010"
        val DERIVED = "${GenericVftableFinder.SEEDED_CLASS_PREFIX}00402020"
    }
}
