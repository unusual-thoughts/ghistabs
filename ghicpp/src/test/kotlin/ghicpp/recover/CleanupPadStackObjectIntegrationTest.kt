package ghicpp.recover

import ghicpp.abi.generic.PlainVtableParser
import ghicpp.classStruct
import ghicpp.eh.cleanupLocalDestructors
import ghidra.program.database.ProgramBuilder
import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressSet
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.data.VoidDataType
import ghidra.program.model.listing.Function.FunctionUpdateType
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.ParameterImpl
import ghidra.program.model.listing.Program
import ghidra.program.model.listing.ReturnParameterImpl
import ghidra.program.model.symbol.SourceType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.CapturingSink
import ghidrakt.test.mustBe
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/**
 * An x86 program with no vtable at all, as gcc builds an object on the stack with SJLJ exceptions: `main` calls a
 * `__cdecl` function on a local, which stores two words through it, then another on the same local, which the
 * cleanup pad after `main` calls too, before `_Unwind_SjLj_Resume`.
 */
@Tag("integration")
class CleanupPadStackObjectIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private lateinit var builder: ProgramBuilder
    private val program: Program get() = builder.program

    /** [resume]: the name of what the pad calls last, which unwinds on only as `_Unwind_SjLj_Resume`. */
    private fun build(resume: String = "_Unwind_SjLj_Resume") {
        builder = ProgramBuilder("sjlj-stack-objects", ProgramBuilder._X86, "gcc", this)
        builder.setExecute(builder.createMemory(".text", "0x401000", 0x200), true)
        builder.setBytes(
            MAIN,
            "55 8b ec 83 ec 18" + // push ebp; mov ebp, esp; sub esp, 0x18
                " 8d 45 f8 89 04 24 e8 6f 00 00 00" + // lea eax, [ebp-8]; mov [esp], eax; call CTOR
                " 8d 45 f8 89 04 24 e8 84 00 00 00" + // lea eax, [ebp-8]; mov [esp], eax; call DTOR
                " c9 c3", // leave; ret
        )
        builder.setBytes(
            PAD,
            "8d 45 f8 89 04 24 e8 77 00 00 00" + // lea eax, [ebp-8]; mov [esp], eax; call DTOR
                " c7 04 24 00 00 00 00 e8 ab 00 00 00", // mov dword ptr [esp], 0; call RESUME
        )
        // mov eax, [esp+4]; mov dword ptr [eax], 0; mov dword ptr [eax+4], 0; ret
        builder.setBytes(CTOR, "8b 44 24 04 c7 00 00 00 00 00 c7 40 04 00 00 00 00 c3")
        // mov eax, [esp+4]; mov dword ptr [eax], 0; ret
        builder.setBytes(DTOR, "8b 44 24 04 c7 00 00 00 00 00 c3")
        builder.setBytes(RESUME, "c3")
        val bodies = listOf(MAIN to 0x1e, CTOR to 0x12, DTOR to 0x0b, RESUME to 0x01)
        for ((at, length) in bodies + (PAD to 0x17)) builder.disassemble(at, length)
        builder.withTransaction {
            val functions = program.functionManager
            for ((at, length) in bodies) {
                val body = AddressSet(addr(at), addr(at).add(length - 1L))
                functions.getFunctionAt(addr(at)) ?: functions.createFunction(null, addr(at), body, SourceType.DEFAULT)
            }
            for (at in listOf(CTOR, DTOR)) {
                functions.getFunctionAt(addr(at)).updateFunction(
                    "__cdecl",
                    ReturnParameterImpl(VoidDataType.dataType, program),
                    listOf(ParameterImpl("p", PointerDataType(), program)),
                    FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                    true,
                    SourceType.DEFAULT,
                )
            }
            functions.getFunctionAt(addr(RESUME)).setName(resume, SourceType.IMPORTED)
        }
    }

    @AfterEach
    fun tearDown() {
        if (::builder.isInitialized) builder.dispose()
    }

    private fun addr(at: String): Address = builder.addr(at)

    private fun recover(): Int {
        var made = 0
        program.runTransaction("recover") {
            val sink = CapturingSink()
            val found = ClassPass(program, PlainVtableParser(program), sink).run(TaskMonitor.DUMMY).found!!
            made = MemberObjectPass(program, sink).run(found)
        }
        return made
    }

    private fun classNamed(name: String) =
        program.symbolTable.getClassSymbol(name, program.globalNamespace)?.`object` as? GhidraClass

    @Test
    fun `what a cleanup pad calls on a local before resuming is a destructor`() {
        build()
        program.cleanupLocalDestructors().map { it.entryPoint } mustBe listOf(addr(DTOR))
    }

    @Test
    fun `an object a cleanup pad destroys gets a class off its destructor and the first function called on it`() {
        build()
        recover() mustBe 1
        val cls = "${MemberObjectPass.NON_POLYMORPHIC_PREFIX}00401080"
        program.functionManager.getFunctionAt(addr(CTOR)).getName(true) mustBe "$cls::$cls"
        program.functionManager.getFunctionAt(addr(DTOR)).getName(true) mustBe "$cls::~$cls"
        program.classStruct(classNamed(cls)!!)!!.length mustBe 8
    }

    @Test
    fun `a pad resuming table-driven unwinding destroys too`() {
        build(resume = "_Unwind_Resume")
        program.cleanupLocalDestructors().map { it.entryPoint } mustBe listOf(addr(DTOR))
    }

    @Test
    fun `a pad that resumes no unwinding destroys nothing`() {
        build(resume = "finish")
        program.cleanupLocalDestructors() mustBe emptySet()
        recover() mustBe 0
    }

    private companion object {
        const val MAIN = "0x401000"
        const val PAD = "0x40101e"
        const val CTOR = "0x401080"
        const val DTOR = "0x4010a0"
        const val RESUME = "0x4010e0"
    }
}
