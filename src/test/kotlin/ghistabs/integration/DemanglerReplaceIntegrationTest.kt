package ghistabs.integration

import ghidra.app.util.demangler.DemangledFunction
import ghidra.program.database.ProgramBuilder
import ghidra.program.model.data.*
import ghidra.program.model.lang.CompilerSpec
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.ParameterImpl
import ghidra.program.model.symbol.SourceType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidrakt.*
import ghidrakt.test.mustBe
import ghidrakt.test.mustBeA
import ghidrakt.test.mustBeNull
import ghidrakt.test.mustNotBeNull
import ghistabs.test.defaultContext
import ghistabs.test.defaultTypeRegistry
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/**
 * Real Ghidra headless integration tests for DemanglerReplacer.
 *
 * AC7.1: Demangler stub replacement removes stub and replaces references.
 * AC7.2: Stub replacement is idempotent when stub already missing.
 * AC7.3: Parameter type references are updated after replacement.
 *
 * These tests use real Ghidra Program/DTM objects via AbstractGhidraHeadlessIntegrationTest,
 * verifying actual demangler stub replacement against the program database.
 */
@Tag("integration")
class DemanglerReplaceIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private lateinit var builder: ProgramBuilder

    @BeforeEach
    fun setUp() {
        // Create a minimal test program with x86 architecture
        builder = ProgramBuilder("test", ProgramBuilder._X86)
        // Add memory blocks
        builder.createMemory(".text", "0x400000", 512)
        builder.createMemory(".data", "0x401000", 256)
        // Add stab sections with initialized (zero-filled) memory
        builder.createMemory(".stab", "0x402000", 4)
        builder.createMemory(".stabstr", "0x403000", 4)
    }

    @AfterEach
    fun tearDown() {
        builder.dispose()
    }

    /**
     * AC7.1: Demangler stub replacement removes stub and replaces references.
     *
     * - Build a program with real DTM
     * - Seed a /Demangler/Foo empty Structure (stub)
     * - Seed a /proj/Foo non-empty Structure with one int32 field (replacement)
     * - Construct ImportContext + TypeRegistry
     * - Call DemanglerReplacer(ctx, typeRegistry).run()
     * - Assert /Demangler/Foo is now null (removed)
     * - Assert /proj/Foo still exists and has the same int32 field
     */
    @Test
    fun demanglerStubReplacedByDerivedType() {
        val program = builder.program
        val dtm = program.dataTypeManager

        val ctx = program.defaultContext()
        val registry = ctx.defaultTypeRegistry()

        // Seed /Demangler/Foo as empty structure (stub) within a transaction
        program.runTransaction("setup-test") {
            val stubPath = CategoryPath("/Demangler")
            val stubDt = StructureDataType(stubPath, "Foo", 0)
            dtm.addDataType(stubDt, DataTypeConflictHandler.KEEP_HANDLER)

            // Seed /proj/Foo as non-empty structure with one int32 field (replacement).
            // Route through registry.register so it counts as ours (allRegistered),
            // which is what DemanglerReplacer's authoritative findByExactName consults.
            val projPath = CategoryPath("/proj")
            val projDt = StructureDataType(projPath, "Foo", 4)
            val intType = dtm.getDataType(CategoryPath("/"), "int")
            if (intType != null) {
                projDt.add(intType, 4, "fieldA", "first int")
            }
            registry.register(projDt)
        }

        // Run DemanglerReplacer inside a transaction — `dtm.replaceDataType`
        // (used when a real replacement is found) requires one.
        program.runTransaction("demangler-replace") {
            ctx.demanglerReplacer(registry).replace()
        }

        // Verify that the stub is gone and the replacement remains.
        val stubPath = CategoryPath("/Demangler")
        val stubAfter = dtm.getDataType(stubPath, "Foo")
        stubAfter.mustBeNull("/Demangler/Foo stub should have been replaced; still present: $stubAfter")
        val projPath = CategoryPath("/proj")
        val projAfter = dtm.getDataType(projPath, "Foo")
        projAfter.mustNotBeNull("/proj/Foo (replacement) should still exist after DemanglerReplacer runs")
        projAfter.mustBeA<Structure>("/proj/Foo should remain a Structure")
    }

    /**
     * AC7.2: Stub replacement is idempotent when stub already missing.
     *
     * - Build a program without seeding a stub (stub already missing)
     * - Seed only the replacement /proj/Foo
     * - Call DemanglerReplacer(ctx, typeRegistry).run()
     * - Assert no exceptions are thrown
     * - Assert /proj/Foo still exists (unchanged)
     */
    @Test
    fun demanglerReplacementIdempotentWhenStubMissing() {
        val program = builder.program
        val dtm = program.dataTypeManager

        // Seed only /proj/Foo (no stub) within a transaction
        program.runTransaction("setup-test") {
            val projPath = CategoryPath("/proj")
            val projDt = StructureDataType(projPath, "Foo", 4)
            // Resolve the int type first to avoid null when adding
            val intType = dtm.getDataType(CategoryPath("/"), "int")
            if (intType != null) {
                projDt.add(intType, 4, "fieldA", null)
            }
            dtm.addDataType(projDt, DataTypeConflictHandler.KEEP_HANDLER)
        }

        // Create ImportContext
        val ctx = program.defaultContext()

        // Run DemanglerReplPacer (should skip gracefully since stub is absent)
        val registry = ctx.defaultTypeRegistry()
        // Should not throw
        ctx.demanglerReplacer(registry).replace()

        // Assert /proj/Foo still exists
        val projPath = CategoryPath("/proj")
        val projAfter = dtm.getDataType(projPath, "Foo")
        projAfter.mustNotBeNull("/proj/Foo should still exist after idempotent run")
    }

    /**
     * render-backlog §14: with typedef shortening on, `basic_string<…>` is renamed onto its
     * `string` typedef's name, so both a `string` typedef and the renamed `string` struct — the
     * same type in two guises — end up registered under the name "string". findByName then saw
     * two matches, the `/Demangler` preferred-category matched neither, and it returned null
     * ("ambiguous") — so the `/Demangler/string` stub stopped being replaced.
     *
     * This pins the fix: a typedef and its own resolved target are collapsed, the typedef wins,
     * and the stub is replaced. Reproduces the post-shortening registry state directly (no full
     * analysis / OPT_SHORTEN_TYPEDEFS run needed) — both types are simply registered as "string".
     */
    @Test
    fun demanglerStubReplacedWhenTypedefAndRenamedTargetCollide() {
        val program = builder.program
        val dtm = program.dataTypeManager

        val ctx = program.defaultContext()
        val registry = ctx.defaultTypeRegistry()

        program.runTransaction("setup-test") {
            // The renamed `basic_string<…>` struct: now named "string", non-empty.
            val structDt = StructureDataType(CategoryPath("/std/stringfwd"), "string", 0)
            val intType = dtm.getDataType(CategoryPath("/"), "int")
            if (intType != null) structDt.add(intType, 4, "_M_p", null)
            val registeredStruct = registry.register(structDt)

            // The surviving `string` typedef pointing at that struct — same name, other category.
            val typedef = TypedefDataType(CategoryPath("/stabs"), "string", registeredStruct)
            registry.register(typedef)

            // Ghidra's on-demand demangler stub.
            val stub = StructureDataType(CategoryPath("/Demangler/std"), "string", 0, dtm)
            dtm.createCategory(CategoryPath("/Demangler/std")).addDataType(stub, DataTypeConflictHandler.KEEP_HANDLER)
        }

        dtm.getDataType(CategoryPath("/Demangler/std"), "string").mustNotBeNull(
            "precondition: injected /Demangler/std/string stub should exist",
        )

        program.runTransaction("demangler-replace") {
            ctx.demanglerReplacer(registry).replace()
        }

        dtm.getDataType(CategoryPath("/Demangler/std"), "string").mustBeNull(
            "/Demangler/std/string should be replaced despite the typedef/renamed-struct name collision",
        )
    }

    /**
     * A type materialized in both its CU/include category (resolved) and `/stabs` (a ref-stub
     * placeholder) registers twice under one name. The `/Demangler/std` stub's preferred category
     * matches neither, so findByName saw two matches and returned null — leaving every locale facet
     * stub empty. This pins the tiebreaker: the `/stabs` placeholder loses to the real candidate.
     */
    @Test
    fun demanglerStubReplacedWhenStabsPlaceholderShadowsRealType() {
        val program = builder.program
        val dtm = program.dataTypeManager

        val ctx = program.defaultContext()
        val registry = ctx.defaultTypeRegistry()

        program.runTransaction("setup-test") {
            val real = StructureDataType(CategoryPath("/src/codecvt.cc/multi"), "codecvt<char,char,int>", 0)
            dtm.getDataType(CategoryPath("/"), "int")?.let { real.add(it, 4, "_M_c", null) }
            registry.register(real)
            registry.register(StructureDataType(CategoryPath("/stabs"), "codecvt<char,char,int>", 0))

            val stub = StructureDataType(CategoryPath("/Demangler/std"), "codecvt<char,char,int>", 0, dtm)
            dtm.createCategory(CategoryPath("/Demangler/std")).addDataType(stub, DataTypeConflictHandler.KEEP_HANDLER)
        }

        program.runTransaction("demangler-replace") {
            ctx.demanglerReplacer(registry).replace()
        }

        dtm.getDataType(CategoryPath("/Demangler/std"), "codecvt<char,char,int>").mustBeNull(
            "/Demangler/std stub should be replaced by the real candidate, " +
                "not left ambiguous with the /stabs placeholder",
        )
    }

    /**
     * crypto_mi_test_gcc421: gcc writes no N_PSYM for the unnamed `allocator` of `deque<unsigned>::_M_destroy_data`
     * or the unnamed `__true_type` of `__destroy_aux`, so those slots take the mangled name's type. Ghidra's
     * lookup looked for `allocator`, and for `__true_type` only under `/std`, and typed both `undefined4`.
     */
    @Test
    fun `an unnamed parameter takes our type for its demangled spelling`() {
        val program = builder.program
        val registry = program.defaultContext().defaultTypeRegistry()
        lateinit var allocator: DataType
        lateinit var trueType: DataType
        program.runTransaction("setup-test") {
            allocator = registry.register(StructureDataType(CategoryPath("/std"), "allocator<unsigned_int>", 1))
            trueType = registry.register(StructureDataType(CategoryPath("/algparam.cpp/multi"), "__true_type", 1))
        }
        val replacer = program.defaultContext().demanglerReplacer(registry)
        fun third(mangled: String) = replacer.parameterType((Demangler.of(mangled) as DemangledFunction).formals[2])
            .let { (it as? Pointer)?.dataType ?: it }

        third("_ZNSt5dequeIjSaIjEE15_M_destroy_dataESt15_Deque_iteratorIjRjPjES5_RKS0_") mustBe allocator
        third("_ZSt13__destroy_auxISt15_Deque_iteratorIjRjPjEEvT_S4_11__true_type") mustBe trueType
    }

    /**
     * xmltest_gcc421: Decompiler Parameter ID typed the `char` and `char*` of
     * `ctype<wchar_t>::do_narrow(const wchar_t*, const wchar_t*, char, char*)` as the empty `/Demangler` stub, by
     * value and by pointer. Swapping the stub for the 720-byte struct made that `char` a struct too large for any
     * stack slot, and every function whose vftable holds do_narrow failed to decompile.
     */
    @Test
    fun `a parameter typed by the stub it does not declare takes its declared type before the swap`() {
        val program = builder.program
        val dtm = program.dataTypeManager
        val ctx = program.defaultContext()
        val registry = ctx.defaultTypeRegistry()
        lateinit var narrow: Function
        program.runTransaction("setup-test") {
            registry.register(StructureDataType(CategoryPath("/tinyxml.cpp/multi"), "ctype<wchar_t>", 720))
            val stub = dtm.createCategory(CategoryPath("/Demangler/std"))
                .addDataType(StructureDataType("ctype<wchar_t>", 0), DataTypeConflictHandler.KEEP_HANDLER)
            val wide = PointerDataType(UnsignedShortDataType.dataType)
            narrow = builder.createEmptyFunction("_ZNKSt5ctypeIwE9do_narrowEPKwS2_cPc", "0x400000", 1, wide)
            narrow.setCallingConvention(CompilerSpec.CALLING_CONVENTION_thiscall)
            narrow.replaceParameters(
                listOf(PointerDataType(stub), wide, wide, stub, PointerDataType(stub)).mapIndexed { i, dt ->
                    ParameterImpl(if (i == 0) Function.THIS_PARAM_NAME else "param_$i", dt, program, SourceType.DEFAULT)
                },
                Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                true,
                SourceType.ANALYSIS,
            )
            // Parameter ID commits under custom storage, which makes the auto `this` a parameter of its own.
            narrow.setCustomVariableStorage(true)
        }

        program.runTransaction("demangler-replace") { ctx.demanglerReplacer(registry).replace() }

        narrow.parameters.drop(1).map { it.dataType.name } mustBe listOf("ushort *", "ushort *", "char", "char *")
    }

    /** A function with no mangled name to retype from still must not take the swapped class by value. */
    @Test
    fun `a stub held by value with no declaration becomes undefined before the swap`() {
        val program = builder.program
        val dtm = program.dataTypeManager
        val ctx = program.defaultContext()
        val registry = ctx.defaultTypeRegistry()
        lateinit var narrow: Function
        program.runTransaction("setup-test") {
            registry.register(StructureDataType(CategoryPath("/tinyxml.cpp/multi"), "ctype<wchar_t>", 720))
            val stub = dtm.createCategory(CategoryPath("/Demangler/std"))
                .addDataType(StructureDataType("ctype<wchar_t>", 0), DataTypeConflictHandler.KEEP_HANDLER)
            narrow = builder.createEmptyFunction("narrow", "0x400000", 1, DataType.DEFAULT)
            narrow.replaceParameters(
                listOf(ParameterImpl("param_1", stub, program, SourceType.DEFAULT)),
                Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                true,
                SourceType.ANALYSIS,
            )
        }

        program.runTransaction("demangler-replace") { ctx.demanglerReplacer(registry).replace() }

        narrow.parameters.single().dataType.name mustBe "undefined1"
    }
}
