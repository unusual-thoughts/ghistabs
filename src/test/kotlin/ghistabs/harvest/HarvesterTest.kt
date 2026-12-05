package ghistabs.harvest

import ghidrakt.test.must
import ghidrakt.test.mustBe
import ghidrakt.test.mustBeA
import ghistabs.parse.SourceFile
import ghistabs.parse.StabRecord
import ghistabs.parse.StabType
import ghistabs.parse.TypeDecl
import ghistabs.test.dummyHarvester
import org.junit.jupiter.api.Test

/**
 * Unit tests for Harvester.harvest() and preSeedHeaders() state machine.
 *
 * Verifies stabs-algo-audit.AC3.3: N_SO/N_FUN/N_GSYM/N_LSYM state machine,
 * N_SOL non-allocation, and BINCL/EXCL/EINCL in both passes.
 *
 * Note: These tests focus on state machine behavior (CU tracking, function contexts,
 * include stack) rather than symbol parsing. Symbol parsing is tested separately
 * in HarvesterGlobalizeTest and HarvesterAppendAstsTest.
 */
class HarvesterTest {
    /**
     * Test: N_SO opens CU context.
     *
     * Construct a minimal record stream with N_SO to establish CU context.
     * The state machine should transition to the established CU without errors.
     *
     * Source: stabs-canonicalization.md §2 — N_SO establishes CU namespace.
     */
    @Test
    fun testNSOOpensCUContext() {
        val (sink, harvester) = dummyHarvester()
        val records = listOf(
            StabRecord(
                index = 0,
                type = StabType.N_SO,
                other = 0,
                desc = 0,
                value = 0L,
                name = "foo.c",
            ),
        )

        harvester.harvest(records)

        // harvest() should process the N_SO record without errors.
        // We verify the record was processed by checking parse errors is 0.
        sink.parseErrors.mustBe(0, "N_SO alone should not cause parse errors")
    }

    /**
     * Test: N_GSYM harvests a global symbol.
     *
     * Records: [N_SO("foo.c"), N_GSYM("g:G(0,5)=i")]
     * Expected: harvest.allHarvestedSymbols contains a HarvestedSymbol
     *           whose decl.name == "g" and recordType == StabType.N_GSYM
     *
     * Source: stabs-canonicalization.md §2 — N_GSYM harvests global symbols.
     */
    @Test
    fun testNGSYMHarvestsGlobalSymbol() {
        val (_, harvester) = dummyHarvester()
        val records = listOf(
            StabRecord(
                index = 0,
                type = StabType.N_SO,
                other = 0,
                desc = 0,
                value = 0L,
                name = "foo.c",
            ),
            StabRecord(
                index = 1,
                type = StabType.N_GSYM,
                other = 0,
                desc = 0,
                value = 0L,
                name = "g:G(0,5)", // Reference to type (0,5) — no inline def
            ),
        )

        val harvest = harvester.harvest(records)

        val harvestedSymbols = harvest.statics
        harvestedSymbols.size.mustBe(1, "One global symbol should be harvested")
        val gsymRecord = harvestedSymbols[0]
        gsymRecord.body.name.mustBe("g", "Symbol name should be 'g'")
        gsymRecord.recordType.mustBe(StabType.N_GSYM, "Record type should be N_GSYM")
    }

    /**
     * Test: N_FUN opens and closes a function with locals.
     *
     * Records: [N_SO("foo.c"), N_FUN("f:F(0,2)", value=0),
     *           N_LSYM("x:(0,3)=i", value=4),
     *           N_FUN("", value=100)]
     * Expected: harvest.openFunctions contains one OpenFunction with name "f"
     *           and one local (x)
     *
     * Source: stabs-canonicalization.md §2 — N_FUN opens/closes functions.
     */
    @Test
    fun testNFUNWithLocals() {
        val (sink, harvester) = dummyHarvester()
        val records = listOf(
            StabRecord(
                index = 0,
                type = StabType.N_SO,
                other = 0,
                desc = 0,
                value = 0L,
                name = "foo.c",
            ),
            StabRecord(
                index = 1,
                type = StabType.N_FUN,
                other = 0,
                desc = 0,
                value = 0L, // Avoid address resolution issues; use 0 for simplicity
                name = "f:F(0,2)=f(0,1)",
            ),
            StabRecord(
                index = 2,
                type = StabType.N_LSYM,
                other = 0,
                desc = 0,
                value = 4L,
                name = "x:(0,3)", // Simple type reference — no inline def (avoids StabsParseException)
            ),
            StabRecord(
                index = 3,
                type = StabType.N_FUN,
                other = 0,
                desc = 0,
                value = 100L, // Relative size (N_FUN close uses value as size)
                name = "",
            ),
        )

        val harvest = harvester.harvest(records)

        sink.parseErrors mustBe 0
        harvest.functions.size.mustBe(1, "Exactly one function should be opened")
        val func = harvest.functions[0]
        func.name.mustBe("f", "Function name should be 'f'")
        func.locals.size.mustBe(1, "Function should have exactly one local")
        val xLocal = func.locals[0]
        xLocal.body.name.mustBe("x", "Local variable name should be 'x'")
        xLocal.rawValue.mustBe(4L, "Local stack offset should be 4")
        func.sizeBytes.mustBe(100UL, "Function size should be 100")
    }

    /** gcc 12 and modern ELF emitters write no end-marker N_FUN: the outermost N_RBRAC sizes the function. */
    @Test
    fun `a function without an end marker is sized by its last N_RBRAC`() {
        val (sink, harvester) = dummyHarvester()
        val records = listOf(
            StabRecord(index = 0, type = StabType.N_SO, other = 0, desc = 0, value = 0L, name = "foo.c"),
            StabRecord(index = 1, type = StabType.N_FUN, other = 0, desc = 0, value = 0L, name = "f:F(0,1)"),
            StabRecord(index = 2, type = StabType.N_LBRAC, other = 0, desc = 0, value = 0L, name = ""),
            StabRecord(index = 3, type = StabType.N_RBRAC, other = 0, desc = 0, value = 0x40L, name = ""),
        )

        val harvest = harvester.harvest(records)

        sink.parseErrors mustBe 0
        harvest.functions.single().sizeBytes mustBe 0x40UL
    }

    /**
     * Test: N_LSYM tagged type (T prefix) goes to typeAsts, not to symbolsByCu.
     *
     * Records: [N_SO("foo.c"),
     *           N_LSYM("MyStruct:T(0,7)=s8 x:(0,8)=i;0,32;;")]
     * Expected: harvest.typeAsts contains an entry for MyStruct;
     *           harvest.allHarvestedSymbols does NOT contain MyStruct
     *
     * Source: stabs PDF §6.1 "Typedefs and Tag Names in C".
     */
    @Test
    fun testNLSYMTaggedTypeGoesToTypeAsts() {
        val (sink, harvester) = dummyHarvester()
        val records = listOf(
            StabRecord(
                index = 0,
                type = StabType.N_SO,
                other = 0,
                desc = 0,
                value = 0L,
                name = "foo.c",
            ),
            StabRecord(
                index = 1,
                type = StabType.N_LSYM,
                other = 0,
                desc = 0,
                value = 0L,
                // Struct with one int-sized field; (0,1) is an unresolved forward ref
                // (the parser accepts it as TypeDecl.Ref without error).
                // Avoid "=i" inline bodies — the parser does not handle primitive type chars.
                name = "MyStruct:T(0,7)=s4x:(0,1),0,32;;",
            ),
        )

        val harvest = harvester.harvest(records)

        sink.parseErrors mustBe 0
        harvest.types.size.mustBe(1, "Tagged type should populate typeAsts")
        val typeAst = harvest.types.values.first()
        typeAst.ghidraName.mustBe("MyStruct", "Tagged type name should be 'MyStruct'")
        // Tagged types should NOT be in symbolsByCu
        harvest.statics.size.mustBe(0, "Tagged type should NOT be in harvested symbols")
    }

    /**
     * Test: N_LSYM non-tagged local variable becomes a LocalRecord inside function.
     *
     * Records: [N_SO("foo.c"), N_FUN("fn:F(...)", value=0),
     *           N_LSYM("var:(0,3)=i", value=8),
     *           N_FUN("", value=50)]
     * Expected: harvest.openFunctions[0].locals contains LocalRecord for "var"
     *
     * Source: stabs-canonicalization.md §2 — N_LSYM local record.
     */
    @Test
    fun testNLSYMLocalRecord() {
        val (sink, harvester) = dummyHarvester()
        val records = listOf(
            StabRecord(
                index = 0,
                type = StabType.N_SO,
                other = 0,
                desc = 0,
                value = 0L,
                name = "foo.c",
            ),
            StabRecord(
                index = 1,
                type = StabType.N_FUN,
                other = 0,
                desc = 0,
                value = 0L, // Use 0 to avoid address resolution
                name = "fn:F(0,2)=f(0,1)",
            ),
            StabRecord(
                index = 2,
                type = StabType.N_LSYM,
                other = 0,
                desc = 0,
                value = 8L,
                name = "var:(0,3)", // Simple type reference — no inline def
            ),
            StabRecord(
                index = 3,
                type = StabType.N_FUN,
                other = 0,
                desc = 0,
                value = 50L, // Function size
                name = "",
            ),
        )

        val harvest = harvester.harvest(records)

        sink.parseErrors mustBe 0
        harvest.functions.size.mustBe(1, "Exactly one function should be recorded")
        val func = harvest.functions[0]
        func.locals.size.mustBe(1, "Function should have exactly one local record")
        val varLocal = func.locals[0]
        varLocal.body.name.mustBe("var", "Local name should be 'var'")
        varLocal.rawValue.mustBe(8L, "Local stack offset should be 8")
    }

    /**
     * Test: N_SOL does NOT allocate a fileNum.
     *
     * Records: [N_SO("foo.c"), N_BINCL("hdr.h", checksum=42),
     *           N_SOL("other.h", value=0),
     *           N_LSYM("x:(1,3)=i"),  // Type reference to fileNum 1 (hdr.h, not other.h)
     *           N_EINCL]
     * Expected: The type (1,3) produces a SourceFile.HeaderSource for hdr.h, not other.h,
     *           proving N_SOL did not allocate a new fileNum.
     *
     * Source: stabs-canonicalization.md §2 — N_SOL changes line-tracking only, no fileNum allocation.
     */
    @Test
    fun testNSOLDoesNotAllocateFileNum() {
        val (sink, harvester) = dummyHarvester()
        val records = listOf(
            StabRecord(
                index = 0,
                type = StabType.N_SO,
                other = 0,
                desc = 0,
                value = 0L,
                name = "foo.c",
            ),
            StabRecord(
                index = 1,
                type = StabType.N_BINCL,
                other = 0,
                desc = 0,
                value = 42L,
                name = "hdr.h",
            ),
            StabRecord(
                index = 2,
                type = StabType.N_SOL,
                other = 0,
                desc = 0,
                value = 0L,
                name = "other.h",
            ),
            StabRecord(
                index = 3,
                type = StabType.N_LSYM,
                other = 0,
                desc = 0,
                value = 0L,
                // Tagged type using fileNum 1 (hdr.h). N_SOL does not allocate a new
                // fileNum, so (1,3) still maps to hdr.h — not to other.h from N_SOL.
                // Using a TaggedType (T-prefix) so it goes into typeAsts for source verification.
                name = "AfterSOL:T(1,3)=s0;;",
            ),
            StabRecord(
                index = 4,
                type = StabType.N_EINCL,
                other = 0,
                desc = 0,
                value = 0L,
                name = "",
            ),
        )

        val harvest = harvester.harvest(records)

        sink.parseErrors mustBe 0
        // Verify: the type reference (1,3) maps to hdr.h (fileNum 1 from BINCL), not other.h.
        // N_SOL does NOT allocate a new fileNum — it only changes line-tracking context.
        harvest.types.size.mustBe(1, "One type should be harvested")
        val typeAst = harvest.types.values.first()
        typeAst.ghidraName.mustBe("AfterSOL", "Type name should be AfterSOL")
        val source = typeAst.source
        source.mustBeA<SourceFile.HeaderSource>(
            "Type source should be HeaderSource — fileNum 1 maps to hdr.h (BINCL), not other.h (N_SOL)",
        )
        (source as SourceFile.HeaderSource).header.filename.mustBe(
            "hdr.h",
            "Type attributed to hdr.h (fileNum 1 from BINCL); N_SOL did not allocate a new fileNum",
        )
        source.header.checksum.mustBe(42L, "Header checksum should match BINCL value")
    }

    /**
     * Test: BINCL/EINCL processed in both passes with type stab inside.
     *
     * Records: [N_SO("main.c"),
     *           N_BINCL("types.h", checksum=0xABCD),
     *           N_LSYM("HeaderType:T(1,7)=i"),
     *           N_EINCL]
     * Expected: The type stab produces a TypeAst with `id.source` being
     *           HeaderSource(types.h, 0xABCD), not CUSource(main.c).
     *           The CuContext for main.c has types.h in fileNumToHeader.
     *
     * Source: stabs-canonicalization.md §3, §4 — both passes process include directives.
     */
    @Test
    fun testBINCLEINCLProcessedInBothPasses() {
        val (sink, harvester) = dummyHarvester()
        val records = listOf(
            StabRecord(
                index = 0,
                type = StabType.N_SO,
                other = 0,
                desc = 0,
                value = 0L,
                name = "main.c",
            ),
            StabRecord(
                index = 1,
                type = StabType.N_BINCL,
                other = 0,
                desc = 0,
                value = 0xABCDL,
                name = "types.h",
            ),
            StabRecord(
                index = 2,
                type = StabType.N_LSYM,
                other = 0,
                desc = 0,
                value = 0L,
                // Empty struct tagged type — avoids "=i" which causes StabsParseException.
                // The parser does not handle single-letter primitive type chars like 'i'.
                name = "HeaderType:T(1,7)=s0;;",
            ),
            StabRecord(
                index = 3,
                type = StabType.N_EINCL,
                other = 0,
                desc = 0,
                value = 0L,
                name = "",
            ),
        )

        val harvest = harvester.harvest(records)

        sink.parseErrors mustBe 0
        // The type inside the BINCL should be attributed to the header, not the CU
        harvest.types.size.mustBe(1, "Type inside BINCL should be recorded in typeAsts")
        val typeAst = harvest.types.values.first()
        typeAst.ghidraName.mustBe("HeaderType", "Type name should be HeaderType")
        val source = typeAst.source
        source.mustBeA<SourceFile.HeaderSource>("Type inside BINCL should be attributed to HeaderSource, not CUSource")
        val headerSource = source as SourceFile.HeaderSource
        headerSource.header.filename.mustBe("types.h", "Header source should be types.h")
        headerSource.header.checksum.mustBe(0xABCDL, "Header checksum should match BINCL value")
    }

    /**
     * Test: EXCL remount produces cross-CU dedup with same GlobalTypeId.
     *
     * Two CUs share a HeaderRegistry. CU1 sees BINCL with type stab; CU2 sees EXCL
     * for the same (filename, checksum). Both should produce TypeAsts with the SAME
     * GlobalTypeId because they reference the same HeaderFile instance.
     *
     * Records:
     *   CU1: [N_SO("cu1.c"), N_BINCL("header.h", 0x1234), N_LSYM("SharedType:T(1,5)=i"), N_EINCL]
     *   CU2: [N_SO("cu2.c"), N_EXCL("header.h", 0x1234), N_LSYM("SharedType:T(1,5)=i")]
     *
     * Expected: Both type stabs produce TypeAsts with equal GlobalTypeId
     *           (same HeaderFile source, same type number 5).
     *
     * Source: stabs-canonicalization.md §3, §4 — EXCL remount for cross-CU dedup.
     */
    @Test
    fun testEXCLRemountCrossVuDedup() {
        val (sink, harvester) = dummyHarvester()
        // Construct all records for both CUs in one list
        val records = listOf(
            // CU1
            StabRecord(
                index = 0,
                type = StabType.N_SO,
                other = 0,
                desc = 0,
                value = 0L,
                name = "cu1.c",
            ),
            StabRecord(
                index = 1,
                type = StabType.N_BINCL,
                other = 0,
                desc = 0,
                value = 0x1234L,
                name = "header.h",
            ),
            StabRecord(
                index = 2,
                type = StabType.N_LSYM,
                other = 0,
                desc = 0,
                value = 0L,
                // Empty struct tagged type — avoids "=i" which causes StabsParseException
                name = "SharedType:T(1,5)=s0;;",
            ),
            StabRecord(
                index = 3,
                type = StabType.N_EINCL,
                other = 0,
                desc = 0,
                value = 0L,
                name = "",
            ),
            // CU2
            StabRecord(
                index = 4,
                type = StabType.N_SO,
                other = 0,
                desc = 0,
                value = 0L,
                name = "cu2.c",
            ),
            StabRecord(
                index = 5,
                type = StabType.N_EXCL,
                other = 0,
                desc = 0,
                value = 0x1234L,
                name = "header.h",
            ),
            StabRecord(
                index = 6,
                type = StabType.N_LSYM,
                other = 0,
                desc = 0,
                value = 0L,
                // Empty struct tagged type — avoids "=i" which causes StabsParseException
                name = "SharedType:T(1,5)=s0;;",
            ),
        )

        val harvest = harvester.harvest(records)

        sink.parseErrors mustBe 0
        // Both type stabs should deduplicate to the same GlobalTypeId.
        // The dedup happens because both CUs reference the SAME HeaderFile instance
        // (via the shared HeaderRegistry), so (1,5) in both CUs produces the same
        // GlobalTypeId(HeaderSource(same HeaderFile), 5).
        harvest.types.size.mustBe(1, "Both types should deduplicate to one GlobalTypeId entry")
        val typeAst = harvest.types.values.first()
        typeAst.ghidraName.mustBe("SharedType", "Type name should be SharedType")
        val source = typeAst.source
        source.mustBeA<SourceFile.HeaderSource>("Shared type should be attributed to HeaderSource")
        val headerSource = source as SourceFile.HeaderSource
        headerSource.header.filename.mustBe("header.h", "Shared type should come from header.h")
        headerSource.header.checksum.mustBe(0x1234L, "Header checksum should match both BINCL and EXCL value")
    }

    /**
     * Test: Multiple CUs tracked correctly.
     *
     * Records: [N_SO("cu1.c"), N_SO("cu2.c"), N_SO("")]
     * Expected: The state machine tracks currentCu correctly.
     *           Final N_SO("") closes cu2.c context.
     */
    @Test
    fun testMultipleCUsTracked() {
        val (sink, harvester) = dummyHarvester()
        val records = listOf(
            StabRecord(
                index = 0,
                type = StabType.N_SO,
                other = 0,
                desc = 0,
                value = 0L,
                name = "cu1.c",
            ),
            // Symbol in cu1.c — required so symbolsByCu gets an entry for cu1.c
            StabRecord(
                index = 1,
                type = StabType.N_GSYM,
                other = 0,
                desc = 0,
                value = 0L,
                name = "g1:G(0,1)",
            ),
            StabRecord(
                index = 2,
                type = StabType.N_SO,
                other = 0,
                desc = 0,
                value = 0L,
                name = "cu2.c",
            ),
            // Symbol in cu2.c — required so symbolsByCu gets an entry for cu2.c
            StabRecord(
                index = 3,
                type = StabType.N_GSYM,
                other = 0,
                desc = 0,
                value = 0L,
                name = "g2:G(0,1)",
            ),
            StabRecord(
                index = 4,
                type = StabType.N_SO,
                other = 0,
                desc = 0,
                value = 0L,
                name = "",
            ),
        )

        val harvest = harvester.harvest(records)

        sink.parseErrors mustBe 0
        harvest.sources[sourceFileOf("cu1.c")]?.cu?.statics?.size.mustBe(1, "cu1.c should have exactly one symbol")
        harvest.sources[sourceFileOf("cu2.c")]?.cu?.statics?.size.mustBe(1, "cu2.c should have exactly one symbol")
    }

    /**
     * Test: preSeedHeaders() allocates CuContext per CU.
     *
     * Records: [N_SO("a.c"), N_BINCL("h1.h", 1), N_EINCL, N_SO("b.c"), N_BINCL("h2.h", 2), N_EINCL]
     * Expected: preSeedHeaders() creates separate CuContext instances for each CU,
     *           each with its own include stack. The header registry is shared globally.
     *
     * Source: stabs-canonicalization.md §3 — per-CU include contexts with shared registry.
     */
    @Test
    fun testPreSeedHeadersCreatesPerCuContexts() {
        val (sink, harvester) = dummyHarvester()
        val records = listOf(
            StabRecord(
                index = 0,
                type = StabType.N_SO,
                other = 0,
                desc = 0,
                value = 0L,
                name = "a.c",
            ),
            StabRecord(
                index = 1,
                type = StabType.N_BINCL,
                other = 0,
                desc = 0,
                value = 1L,
                name = "h1.h",
            ),
            StabRecord(
                index = 2,
                type = StabType.N_EINCL,
                other = 0,
                desc = 0,
                value = 0L,
                name = "",
            ),
            // Symbol for a.c — symbolsByCu only has entries when symbols are harvested
            StabRecord(
                index = 3,
                type = StabType.N_GSYM,
                other = 0,
                desc = 0,
                value = 0L,
                name = "ga:G(0,1)",
            ),
            StabRecord(
                index = 4,
                type = StabType.N_SO,
                other = 0,
                desc = 0,
                value = 0L,
                name = "b.c",
            ),
            StabRecord(
                index = 5,
                type = StabType.N_BINCL,
                other = 0,
                desc = 0,
                value = 2L,
                name = "h2.h",
            ),
            StabRecord(
                index = 6,
                type = StabType.N_EINCL,
                other = 0,
                desc = 0,
                value = 0L,
                name = "",
            ),
            // Symbol for b.c
            StabRecord(
                index = 7,
                type = StabType.N_GSYM,
                other = 0,
                desc = 0,
                value = 0L,
                name = "gb:G(0,1)",
            ),
        )

        val harvest = harvester.harvest(records)

        sink.parseErrors mustBe 0
        harvest.sources[sourceFileOf("a.c")].must("a.c should be harvested as a CU") { this?.cu != null }
        harvest.sources[sourceFileOf("b.c")].must("b.c should be harvested as a CU") { this?.cu != null }
    }

    /**
     * gcc 2.6.3 a.out opens each CU with `N_SO /zlib/` + `N_SO name.c` and never emits the empty
     * end marker, so the next CU's named N_SO is the only record that ends the last N_SOL
     * (`zlib_aout_gcc263.o`: `gzio.c`'s trailing `N_SOL /zlib/gzio.c`, then `N_SO infblock.c`).
     */
    @Test
    fun `a named N_SO ends the previous CU's N_SOL`() {
        val (_, harvester) = dummyHarvester()
        val records = listOf(
            StabRecord(0, StabType.N_SO, 0, 0, 0L, "/zlib/"),
            StabRecord(1, StabType.N_SO, 0, 0, 0L, "gzio.c"),
            StabRecord(2, StabType.N_SOL, 0, 0, 0L, "/usr/include/stdlib.h"),
            StabRecord(3, StabType.N_SOL, 0, 0, 0L, "/zlib/gzio.c"),
            StabRecord(4, StabType.N_GSYM, 0, 0, 0L, "z_errmsg:G(0,1)"),
            StabRecord(5, StabType.N_SO, 0, 0, 0L, "/zlib/"),
            StabRecord(6, StabType.N_SO, 0, 0, 0L, "infblock.c"),
            StabRecord(7, StabType.N_GSYM, 0, 0, 0L, "inflate_mask:G(0,1)"),
        )

        val harvest = harvester.harvest(records)

        harvest.statics.map { it.body.name to it.sourceFile } mustBe listOf(
            "z_errmsg" to sourceFileOf("/zlib/gzio.c"),
            "inflate_mask" to sourceFileOf("/zlib/infblock.c"),
        )
    }

    /**
     * gcc spells the main file in an N_SOL as it spelled the filename N_SO, without the directory
     * N_SO before it. `zlib_aout_gcc263.o`, records 1580–1629: `gzseek` inlines `stdlib.h`, then
     * `N_SOL gzio.c`.
     */
    @Test
    fun `an N_SOL spelling the CU's filename returns to the CU`() {
        val (_, harvester) = dummyHarvester()
        val records = listOf(
            StabRecord(993, StabType.N_SO, 0, 0, 0x1f78L, "/zlib/"),
            StabRecord(994, StabType.N_SO, 0, 0, 0x1f78L, "gzio.c"),
            StabRecord(1580, StabType.N_SLINE, 0, 683, 0x2b59L, ""),
            StabRecord(1581, StabType.N_SOL, 0, 0, 0x2b59L, "/usr/i486-linuxaout/include/stdlib.h"),
            StabRecord(1582, StabType.N_SLINE, 0, 220, 0x2b59L, ""),
            StabRecord(1585, StabType.N_SOL, 0, 0, 0x2b66L, "gzio.c"),
            StabRecord(1586, StabType.N_SLINE, 0, 683, 0x2b66L, ""),
            StabRecord(1629, StabType.N_FUN, 0, 661, 0x2b08L, "gzseek:F3"),
        )

        val harvest = harvester.harvest(records)

        harvest.functions.single().lineEntries.map { it.line to it.source } mustBe listOf(
            683 to sourceFileOf("/zlib/gzio.c"),
            220 to sourceFileOf("/usr/i486-linuxaout/include/stdlib.h"),
            683 to sourceFileOf("/zlib/gzio.c"),
        )
    }

    /**
     * gcc 2.6.3 a.out writes a function's N_SLINEs before its N_FUN: `final` emits the code and its
     * lines, then `dbxout_function` the N_FUN, since no a.out config defines `DBX_FUNCTION_FIRST`.
     * `zlib_aout_gcc263.o`, records 46–66 and 124–166: `adler32`'s lines, `N_FUN adler32`, then the
     * next CU's `compress2` and `compress` the same way.
     */
    @Test
    fun `N_SLINEs ahead of the first N_FUN of a CU belong to the N_FUN that follows them`() {
        val (_, harvester) = dummyHarvester()
        val records = listOf(
            StabRecord(3, StabType.N_SO, 0, 0, 0L, "/zlib/"),
            StabRecord(4, StabType.N_SO, 0, 0, 0L, "adler32.c"),
            StabRecord(46, StabType.N_SLINE, 0, 25, 0x0L, ""),
            StabRecord(65, StabType.N_SLINE, 0, 48, 0x12cL, ""),
            StabRecord(66, StabType.N_FUN, 0, 22, 0x0L, "adler32:F5"),
            StabRecord(81, StabType.N_SO, 0, 0, 0x138L, "/zlib/"),
            StabRecord(82, StabType.N_SO, 0, 0, 0x138L, "compress.c"),
            StabRecord(124, StabType.N_SLINE, 0, 27, 0x148L, ""),
            StabRecord(125, StabType.N_SLINE, 0, 28, 0x160L, ""),
            StabRecord(147, StabType.N_FUN, 0, 22, 0x148L, "compress2:F1"),
            StabRecord(163, StabType.N_SLINE, 0, 66, 0x1f8L, ""),
            StabRecord(165, StabType.N_SLINE, 0, 68, 0x213L, ""),
            StabRecord(166, StabType.N_FUN, 0, 62, 0x1f8L, "compress:F1"),
        )

        val harvest = harvester.harvest(records)

        harvest.functions.associate { f -> f.name to f.lineEntries.map { it.line to it.source } } mustBe mapOf(
            "adler32" to listOf(25 to sourceFileOf("/zlib/adler32.c"), 48 to sourceFileOf("/zlib/adler32.c")),
            "compress2" to listOf(27 to sourceFileOf("/zlib/compress.c"), 28 to sourceFileOf("/zlib/compress.c")),
            "compress" to listOf(66 to sourceFileOf("/zlib/compress.c"), 68 to sourceFileOf("/zlib/compress.c")),
        )
    }

    /**
     * Without `DBX_FUNCTION_FIRST` gcc also leaves `DBX_BLOCKS_FUNCTION_RELATIVE` off (dbxelf.h: "to make
     * this work, functions must appear prior to line info"), so a bracket is a bare `LBB` label. ld
     * relocates an a.out stab by its type's `N_TYPE` bits, which are `N_UNDF` for N_LBRAC/N_RBRAC, so
     * the label stays an offset into its object's text, where the CU's N_SO sits.
     * `zlib_aout_gcc263.o`, records 82–161: `compress.c` at 0x138, `compress2` at 0x148, brackets
     * 0x28/0xb0 — the function's lines run 0x160–0x1e8.
     */
    @Test
    fun `a bracket below its function in a lines-ahead CU counts from the CU's N_SO`() {
        val (_, harvester) = dummyHarvester()
        val records = listOf(
            StabRecord(81, StabType.N_SO, 0, 0, 0x138L, "/zlib/"),
            StabRecord(82, StabType.N_SO, 0, 0, 0x138L, "compress.c"),
            StabRecord(124, StabType.N_SLINE, 0, 27, 0x148L, ""),
            StabRecord(146, StabType.N_SLINE, 0, 57, 0x1e8L, ""),
            StabRecord(147, StabType.N_FUN, 0, 22, 0x148L, "compress2:F1"),
            StabRecord(160, StabType.N_LBRAC, 0, 0, 0x28L, ""),
            StabRecord(161, StabType.N_RBRAC, 0, 0, 0xb0L, ""),
        )

        val func = harvester.harvest(records).functions.single()

        func.blocks.map { it.start.offset to it.endExclusive.offset } mustBe listOf(0x160L to 0x1e8L)
        func.sizeBytes mustBe 0xa0uL
    }

    /**
     * Where the N_FUN comes first, the brackets are `LBB-func` (`hello_aout_gcc295.o`: `emit` at 0x30 in
     * `hello.c` at 0, N_LBRAC 0x6 / N_RBRAC 0x2f).
     */
    @Test
    fun `a bracket in a function-first CU counts from its function`() {
        val (_, harvester) = dummyHarvester()
        val records = listOf(
            StabRecord(2, StabType.N_SO, 0, 0, 0L, "hello.c"),
            StabRecord(57, StabType.N_FUN, 0, 25, 0x30L, "emit:F1"),
            StabRecord(61, StabType.N_SLINE, 0, 25, 0x0L, ""),
            StabRecord(77, StabType.N_LBRAC, 0, 0, 0x6L, ""),
            StabRecord(78, StabType.N_RBRAC, 0, 0, 0x2fL, ""),
        )

        val func = harvester.harvest(records).functions.single()

        func.blocks.map { it.start.offset to it.endExclusive.offset } mustBe listOf(0x36L to 0x5fL)
    }

    /**
     * libgcc2.c is one source compiled once per `L_` object, so `xmltest_aout_gcc263` opens the same
     * `N_SO /usr/src/aout-gcc-2.6.3/./` + `N_SO libgcc2.c` pair several times. Each opening is its own CU:
     * the second's lines ahead of its first N_FUN go to that function, not to the first copy's.
     */
    @Test
    fun `a repeated N_SO opens a CU of its own`() {
        val (_, harvester) = dummyHarvester()
        val records = listOf(
            StabRecord(0, StabType.N_SO, 0, 0, 0L, "/usr/src/aout-gcc-2.6.3/./"),
            StabRecord(1, StabType.N_SO, 0, 0, 0L, "libgcc2.c"),
            StabRecord(2, StabType.N_SLINE, 0, 10, 0x0L, ""),
            StabRecord(3, StabType.N_FUN, 0, 9, 0x0L, "__muldi3:F1"),
            StabRecord(4, StabType.N_SO, 0, 0, 0x40L, "/usr/src/aout-gcc-2.6.3/./"),
            StabRecord(5, StabType.N_SO, 0, 0, 0x40L, "libgcc2.c"),
            StabRecord(6, StabType.N_SLINE, 0, 20, 0x40L, ""),
            StabRecord(7, StabType.N_FUN, 0, 19, 0x40L, "__divdi3:F1"),
        )

        val harvest = harvester.harvest(records)

        harvest.functions.associate { f -> f.name to f.lineEntries.map { it.line } } mustBe mapOf(
            "__muldi3" to listOf(10),
            "__divdi3" to listOf(20),
        )
    }

    /**
     * Each `L_` copy of libgcc2.c numbers its own types. On `xmltest_gcc345_fullstabs` one copy gives
     * (0,24) to `const DWunion`, and the `L__main` copy gives it to `__CTOR_LIST__`'s `func_ptr[2]`.
     */
    @Test
    fun `two CUs from one source keep their own type numbers`() {
        val (_, harvester) = dummyHarvester()
        val records = listOf(
            StabRecord(0, StabType.N_SO, 0, 0, 0L, "libgcc2.c"),
            StabRecord(1, StabType.N_LSYM, 0, 0, 0L, "DWunion:t(0,24)=u8low:(0,1),0,32;high:(0,1),32,32;;"),
            StabRecord(2, StabType.N_SO, 0, 0, 0L, ""),
            StabRecord(3, StabType.N_SO, 0, 0, 0L, "libgcc2.c"),
            StabRecord(4, StabType.N_GSYM, 0, 0, 0L, "__CTOR_LIST__:G(0,24)=ar(0,3);0;1;(0,1)"),
            StabRecord(5, StabType.N_GSYM, 0, 0, 0L, "__DTOR_LIST__:G(0,24)"),
            StabRecord(6, StabType.N_SO, 0, 0, 0L, ""),
        )

        val harvest = harvester.harvest(records)

        harvest.statics.map { harvest.types.getValue(checkNotNull(it.body.type.id)).body::class } mustBe
            listOf(TypeDecl.Array::class, TypeDecl.Array::class)
    }
}
