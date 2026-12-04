package ghicpp.recover

import ghicpp.abi.generic.PlainVtableParser
import ghicpp.classStruct
import ghicpp.eh.localDestructors
import ghidra.app.cmd.data.exceptionhandling.EHFunctionInfoModel
import ghidra.app.util.datatype.microsoft.DataValidationOptions
import ghidra.app.util.opinion.PeLoader
import ghidra.program.database.ProgramBuilder
import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressSet
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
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
 * An x86 program with no vtable at all, as MSVC builds an object on the stack: `main` calls a `__thiscall` function
 * on a local, which stores two words through `this`, then another on the same local, which MSVC's unwinding calls
 * too: the `FuncInfo` in data holds one unwind action, a funclet loading the local's address and jumping to it.
 */
@Tag("integration")
class StackObjectIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private lateinit var builder: ProgramBuilder
    private val program: Program get() = builder.program

    /**
     * [magic]: what `FuncInfo` starts with, which is no `FuncInfo` but for one of its magic numbers. [thunk]: `main`
     * and the funclet reach the destructor through a thunk to it, as MSVC's identical code folding leaves one.
     */
    private fun build(magic: Int = EHFunctionInfoModel.EH_MAGIC_NUMBER_V1, thunk: Boolean = false) {
        builder = ProgramBuilder("stack-objects", ProgramBuilder._X86, "windows", this)
        builder.setExecute(builder.createMemory(".text", "0x401000", 0x200), true)
        builder.createMemory(".rdata", "0x402000", 0x100)
        builder.setBytes(
            MAIN,
            "55 8b ec 83 ec 08" + // push ebp; mov ebp, esp; sub esp, 8
                " 8d 4d f8 e8 72 00 00 00" + // lea ecx, [ebp-8]; call CTOR
                " 8d 4d f8 e8 ${if (thunk) "ca" else "8a"} 00 00 00" + // lea ecx, [ebp-8]; call DTOR or THUNK
                " 8b e5 5d c3", // mov esp, ebp; pop ebp; ret
        )
        // mov eax, ecx; mov dword ptr [eax], 0; mov dword ptr [eax+4], 0; ret
        builder.setBytes(CTOR, "8b c1 c7 00 00 00 00 00 c7 40 04 00 00 00 00 c3")
        // mov dword ptr [ecx], 0; ret
        builder.setBytes(DTOR, "c7 01 00 00 00 00 c3")
        // lea ecx, [ebp-8]; jmp DTOR or THUNK
        builder.setBytes(FUNCLET, "8d 4d f8 e9 ${if (thunk) "18 00 00 00" else "d8 ff ff ff"}")
        // jmp DTOR
        builder.setBytes(THUNK, "e9 bb ff ff ff")
        // magic, maxState 1, the unwind map, no try blocks, no IP-to-state map
        builder.setBytes(FUNC_INFO, "${le(magic)} 01 00 00 00 ${le(0x402020)}" + " 00 00 00 00".repeat(4))
        // toState -1, action FUNCLET
        builder.setBytes(UNWIND_MAP, "ff ff ff ff ${le(0x4010c0)}")
        val bodies = listOf(MAIN to 0x1a, CTOR to 0x10, DTOR to 0x07)
        for ((at, length) in bodies + listOf(FUNCLET to 0x08, THUNK to 0x05)) builder.disassemble(at, length)
        builder.withTransaction {
            // Ghidra reads a `FuncInfo` only in a PE that Visual Studio built.
            program.executableFormat = PeLoader.PE_NAME
            program.compiler = PeLoader.CompilerOpinion.CompilerEnum.VisualStudio.toString()
            val functions = program.functionManager
            for ((at, length) in bodies) {
                val body = AddressSet(addr(at), addr(at).add(length - 1L))
                functions.getFunctionAt(addr(at)) ?: functions.createFunction(null, addr(at), body, SourceType.DEFAULT)
            }
            for (at in listOf(CTOR, DTOR)) functions.getFunctionAt(addr(at)).setCallingConvention("__thiscall")
            if (thunk) {
                val body = AddressSet(addr(THUNK), addr(THUNK).add(4))
                val jump = functions.getFunctionAt(addr(THUNK))
                    ?: functions.createFunction(null, addr(THUNK), body, SourceType.DEFAULT)
                jump.setThunkedFunction(functions.getFunctionAt(addr(DTOR)))
            }
        }
    }

    @AfterEach
    fun tearDown() {
        if (::builder.isInitialized) builder.dispose()
    }

    private fun addr(at: String): Address = builder.addr(at)

    /** [value]'s 4 bytes, little-endian. */
    private fun le(value: Int) = (0 until 4).joinToString(" ") { "%02x".format((value shr (8 * it)) and 0xff) }

    private fun recover(sink: CapturingSink = CapturingSink()): Int {
        var made = 0
        program.runTransaction("recover") {
            val found = ClassPass(program, PlainVtableParser(program), sink).run(TaskMonitor.DUMMY).found!!
            made = MemberObjectPass(program, sink).run(found)
        }
        return made
    }

    private fun classNamed(name: String) =
        program.symbolTable.getClassSymbol(name, program.globalNamespace)?.`object` as? GhidraClass

    @Test
    fun `the funclet of the FuncInfo's unwind map names the destructor`() {
        build()
        runCatching { EHFunctionInfoModel(program, addr(FUNC_INFO), DataValidationOptions()).validate() }
            .exceptionOrNull()?.message mustBe null
        program.localDestructors().map { it.entryPoint } mustBe listOf(addr(DTOR))
    }

    @Test
    fun `an object MSVC unwinds on the stack gets a class off its destructor and the first function called on it`() {
        build()
        recover() mustBe 1
        val cls = "${MemberObjectPass.NON_POLYMORPHIC_PREFIX}00401080"
        program.functionManager.getFunctionAt(addr(CTOR)).getName(true) mustBe "$cls::$cls"
        program.functionManager.getFunctionAt(addr(DTOR)).getName(true) mustBe "$cls::~$cls"
        program.classStruct(classNamed(cls)!!)!!.length mustBe 8
    }

    @Test
    fun `a destructor reached through a thunk finds the constructor called before the thunk`() {
        build(thunk = true)
        recover() mustBe 1
        val cls = "${MemberObjectPass.NON_POLYMORPHIC_PREFIX}00401080"
        program.functionManager.getFunctionAt(addr(CTOR)).getName(true) mustBe "$cls::$cls"
        program.functionManager.getFunctionAt(addr(DTOR)).getName(true) mustBe "$cls::~$cls"
    }

    @Test
    fun `an object on the stack no unwinding destroys gets no class`() {
        build(magic = 0x12345678)
        recover() mustBe 0
        classNamed("${MemberObjectPass.NON_POLYMORPHIC_PREFIX}00401080") mustBe null
    }

    private companion object {
        const val MAIN = "0x401000"
        const val CTOR = "0x401080"
        const val DTOR = "0x4010a0"
        const val FUNCLET = "0x4010c0"
        const val THUNK = "0x4010e0"
        const val FUNC_INFO = "0x402000"
        const val UNWIND_MAP = "0x402020"
    }
}
