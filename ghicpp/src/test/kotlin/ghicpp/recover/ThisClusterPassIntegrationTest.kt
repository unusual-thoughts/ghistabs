package ghicpp.recover

import ghicpp.ClassHierarchyRecords
import ghicpp.ClassHierarchyRecords.Companion.readClassRecord
import ghicpp.ClassHierarchyRecords.Companion.writeClassRecord
import ghicpp.MemberAttrs.Companion.isGuessedClass
import ghicpp.classStruct
import ghidra.program.database.ProgramBuilder
import ghidra.program.model.address.AddressSet
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.SourceType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.DummySink
import ghidrakt.test.mustBe
import ghidrakt.test.mustBeTrue
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/**
 * An x86 program of `__thiscall` functions: `K::m` and `L::n`, methods of two recorded classes; `f`, which calls
 * `K::m` on its own `this`, and `g`, which calls `f` so; `p` and `q`, which call no method, `p` storing at `this` + 8
 * and calling `q` on its `this`, which stores at `this` + 12; `r`, which calls both `K::m` and `L::n` on its own;
 * `v`, which `K::caller` calls on its `this`, and `D::dm` too; `w`, which calls `K`'s constructor on its own; `x`,
 * which calls `K::m` and `y` on its own, `y` calling `L::n` on its; and `h`, which `K::z` calls on its `this` and which
 * calls `r` on its own.
 * `K::member` calls `s` and `t` on the member at `this` + 8, and `K::pointer` calls `u` and `L::n` on what the field
 * at `this` + 12 points to.
 */
@Tag("integration")
class ThisClusterPassIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private lateinit var builder: ProgramBuilder
    private val program: Program get() = builder.program
    private lateinit var k: GhidraClass
    private lateinit var l: GhidraClass

    /** Builds the program, with a class `D` recorded as deriving from `K` where [derived]. */
    private fun build(derived: Boolean = false) {
        builder = ProgramBuilder("this-clusters", ProgramBuilder._X86)
        builder.setExecute(builder.createMemory(".text", "0x401000", 0x200), true)
        val bodies = listOf(
            // mov dword ptr [ecx+4], 1; ret
            Body(M, "c7 41 04 01 00 00 00 c3", "m"),
            // call M; ret
            Body(F, "e8 eb ff ff ff c3"),
            // call F; ret
            Body(G, "e8 eb ff ff ff c3"),
            // mov dword ptr [ecx+8], 1; call Q; ret
            Body(P, "c7 41 08 01 00 00 00 e8 14 00 00 00 c3"),
            // mov dword ptr [ecx+0xc], 2; ret
            Body(Q, "c7 41 0c 02 00 00 00 c3"),
            // ret
            Body(N, "c3", "n"),
            // push esi; mov esi, ecx; call M; mov ecx, esi; call N; pop esi; ret
            Body(R, "56 8b f1 e8 68 ff ff ff 8b ce e8 e1 ff ff ff 5e c3"),
            // push esi; mov esi, ecx; lea ecx, [esi+8]; call S; lea ecx, [esi+8]; call T; pop esi; ret
            Body(MEMBER, "56 8b f1 8d 4e 08 e8 45 00 00 00 8d 4e 08 e8 4d 00 00 00 5e c3", "member"),
            // push esi; mov esi, ecx; mov ecx, [esi+0xc]; call U; mov ecx, [esi+0xc]; call N; pop esi; ret
            Body(POINTER, "56 8b f1 8b 4e 0c e8 45 00 00 00 8b 4e 0c e8 9d ff ff ff 5e c3", "pointer"),
            // mov dword ptr [ecx+4], 1; ret
            Body(S, "c7 41 04 01 00 00 00 c3"),
            Body(T, "c3"),
            Body(U, "c3"),
            // call V; ret
            Body(CALLER, "e8 0b 00 00 00 c3", "caller"),
            Body(V, "c3"),
            // call K; ret
            Body(W, "e8 0b 00 00 00 c3"),
            Body(CTOR, "c3", "K"),
            // call V; ret
            Body(DM, "e8 bb ff ff ff c3", "dm"),
            // push esi; mov esi, ecx; call M; mov ecx, esi; call Y; pop esi; ret
            Body(X, "56 8b f1 e8 58 fe ff ff 8b ce e8 11 00 00 00 5e c3"),
            // call N; ret
            Body(Y, "e8 bb fe ff ff c3"),
            // call H; ret
            Body(Z, "e8 0b 00 00 00 c3", "z"),
            // call R; ret
            Body(H, "e8 ab fe ff ff c3"),
        )
        for (b in bodies) builder.setBytes(b.at, b.bytes)
        for (b in bodies) builder.disassemble(b.at, b.length)
        builder.withTransaction {
            val symbols = program.symbolTable
            k = symbols.createClass(null, "K", SourceType.USER_DEFINED)
            l = symbols.createClass(null, "L", SourceType.USER_DEFINED)
            val d = symbols.createClass(null, "D", SourceType.USER_DEFINED)
            for (b in bodies) {
                val body = AddressSet(builder.addr(b.at), builder.addr(b.at).add(b.length - 1L))
                val functions = program.functionManager
                val func = functions.getFunctionAt(builder.addr(b.at))?.also { it.setBody(body) }
                    ?: functions.createFunction(null, builder.addr(b.at), body, SourceType.DEFAULT)
                b.name?.let { func.setName(it, SourceType.USER_DEFINED) }
                when (b.at) {
                    M, MEMBER, POINTER, CALLER, CTOR, Z -> func.parentNamespace = k
                    N -> func.parentNamespace = l
                    DM -> func.parentNamespace = d
                }
                func.setCallingConvention("__thiscall")
                // As parameter analysis leaves it, so a call passes `this` though the caller never writes ECX.
                func.signatureSource = SourceType.ANALYSIS
            }
            val base = ClassHierarchyRecords.Base(k.id, null, isVirtual = false, access = null, offset = 0L)
            program.writeClassRecord(
                mapOf(k.id to ClassHierarchyRecords.Entry(null, emptyList())) +
                    mapOf(l.id to ClassHierarchyRecords.Entry(null, emptyList())) +
                    (if (derived) mapOf(d.id to ClassHierarchyRecords.Entry(null, listOf(base))) else emptyMap()),
            )
        }
    }

    private data class Body(val at: String, val bytes: String, val name: String? = null) {
        val length get() = bytes.split(" ").size
    }

    @AfterEach
    fun tearDown() {
        if (::builder.isInitialized) builder.dispose()
    }

    private fun fn(at: String): Function = program.functionManager.getFunctionAt(builder.addr(at))

    private fun run() = program.runTransaction("group") { ThisClusterPass(program, DummySink).run(TaskMonitor.DUMMY) }

    @Test
    fun `functions that call a class's method on this, directly or through each other, join that class`() {
        build()
        run()
        fn(F).parentNamespace mustBe k
        fn(G).parentNamespace mustBe k
        fn(G).isGuessedClass().mustBeTrue()
        fn(V).parentNamespace mustBe k
    }

    @Test
    fun `a function calling a class's constructor on this stays`() {
        build()
        run()
        fn(W).parentNamespace.isGlobal.mustBeTrue()
    }

    @Test
    fun `functions that only call each other on this become a class, with the fields they touch`() {
        build()
        run()
        val cls = fn(P).parentNamespace as GhidraClass
        cls.name mustBe "${MemberObjectPass.NON_POLYMORPHIC_PREFIX}00401040"
        fn(Q).parentNamespace mustBe cls
        program.classStruct(cls)?.length mustBe 16
        program.classStruct(cls)?.definedComponents?.map { it.offset to it.length } mustBe listOf(8 to 4, 12 to 4)
        program.classStruct(cls)?.description mustBe "No vtable: named after its first method, at 00401040"
        (cls.id in program.readClassRecord().orEmpty()).mustBeTrue()
    }

    @Test
    fun `functions a class's methods call on one member, or through one pointer field, share a class`() {
        build()
        run().classes mustBe 2
        val member = fn(S).parentNamespace as GhidraClass
        member.name mustBe "${MemberObjectPass.NON_POLYMORPHIC_PREFIX}00401100"
        fn(T).parentNamespace mustBe member
        program.classStruct(member)?.length mustBe 8
        fn(U).parentNamespace mustBe l
    }

    @Test
    fun `functions that call methods of two classes on this between them stay`() {
        build()
        run()
        fn(X).parentNamespace.isGlobal.mustBeTrue()
        fn(Y).parentNamespace.isGlobal.mustBeTrue()
    }

    @Test
    fun `a function whose calls on this contradict each other passes no bounds on`() {
        build()
        run()
        fn(H).parentNamespace mustBe k
        fn(R).parentNamespace.isGlobal.mustBeTrue()
    }

    @Test
    fun `a function that methods of a class and of one deriving from it call on this goes in the base`() {
        build(derived = true)
        run()
        fn(V).parentNamespace mustBe k
    }

    @Test
    fun `functions linked to methods of two classes, or calling those of a class another derives from, stay`() {
        build(derived = true)
        run()
        fn(R).parentNamespace.isGlobal.mustBeTrue()
        fn(F).parentNamespace.isGlobal.mustBeTrue()
        fn(G).parentNamespace.isGlobal.mustBeTrue()
        fn(V).parentNamespace mustBe k
    }

    private companion object {
        const val M = "0x401000"
        const val F = "0x401010"
        const val G = "0x401020"
        const val P = "0x401040"
        const val Q = "0x401060"
        const val N = "0x401080"
        const val R = "0x401090"
        const val MEMBER = "0x4010b0"
        const val POINTER = "0x4010d0"
        const val S = "0x401100"
        const val T = "0x401110"
        const val U = "0x401120"
        const val CALLER = "0x401140"
        const val V = "0x401150"
        const val W = "0x401160"
        const val CTOR = "0x401170"
        const val DM = "0x401190"
        const val X = "0x4011a0"
        const val Y = "0x4011c0"
        const val Z = "0x4011d0"
        const val H = "0x4011e0"
    }
}
