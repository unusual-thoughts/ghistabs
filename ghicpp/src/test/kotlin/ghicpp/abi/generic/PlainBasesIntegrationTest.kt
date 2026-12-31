package ghicpp.abi.generic

import ghicpp.ClassDecl
import ghicpp.dissect.DissectionCache
import ghicpp.dissect.Dissections
import ghicpp.dissect.storer
import ghidra.program.database.ProgramBuilder
import ghidra.program.model.data.DataType
import ghidra.program.model.listing.Function
import ghidra.program.model.symbol.SourceType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidrakt.*
import ghidrakt.test.mustBe
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/** [BaseCandidates.inferBases] off what structors store and call, read by hand. */
@Tag("integration")
class PlainBasesIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private lateinit var builder: ProgramBuilder
    private val functions = mutableMapOf<String, Function>()
    private val classes = mutableMapOf<String, PlainClass>()

    @BeforeEach
    fun setUp() {
        builder = ProgramBuilder("plain-bases", ProgramBuilder._X86)
        builder.createMemory(".text", "0x401000", 0x1000)
    }

    @AfterEach
    fun tearDown() = builder.dispose()

    private fun fn(name: String) = functions.getOrPut(name) {
        val at = "0x%x".format(0x401000 + 0x10 * functions.size)
        builder.createEmptyFunction(name, at, 1, DataType.DEFAULT)
    }

    private fun cls(name: String) = classes.getOrPut(name) {
        lateinit var ns: ghidra.program.model.listing.GhidraClass
        builder.withTransaction { ns = builder.program.symbolTable.createClass(null, name, SourceType.ANALYSIS) }
        PlainClass(ns, emptyList())
    }

    /**
     * The bases [inferBases] gives each class, by name and offset, off functions storing the vptrs of the
     * classes [stores] names and calling the functions [calls] names at `this` + the offset each gives, with
     * tables holding the functions [slots] names, pure virtual where null.
     */
    private fun bases(
        stores: Map<String, Set<String>>,
        calls: Map<String, Map<Long, Set<String>>> = emptyMap(),
        slots: Map<String, List<String?>> = emptyMap(),
        pre: Map<String, Set<String>> = emptyMap(),
        post: Map<String, Set<String>> = emptyMap(),
    ): Map<String, List<Pair<String, Long?>>> {
        val uses = Dissections(
            (stores.keys + calls.keys).associate {
                val byOffset = calls[it]?.let { byOffset ->
                    byOffset.mapValues { (_, called) -> called.mapTo(mutableSetOf(), ::fn) }
                }.orEmpty()
                fn(it) to (
                    stores[it]?.let { cs ->
                        builder.program.storer(
                            cs.mapTo(mutableSetOf(), ::cls),
                            pre[it].orEmpty().map { g -> 0L to fn(g) },
                            post[it].orEmpty().map { g -> 0L to fn(g) },
                            byOffset,
                        )
                    } ?: DissectionCache.Dissection(subobjectCalls = byOffset)
                    )
            },
        )
        val tables: Map<ClassDecl, List<Function?>> =
            slots.entries.associate { (c, fs) -> cls(c) to fs.map { it?.let(::fn) } }
        val pure = tables.mapValues { (_, fs) -> fs.indices.filterToSet { fs[it] == null } }
        BaseCandidates(tables, pure).inferBases(classes.values, uses)
        return classes.values.filter { it.bases.isNotEmpty() }
            .associate { c -> c.name to c.bases.map { it.cls.name to it.offset } }
    }

    @Test
    fun `an inferred base says it is the analysis's`() {
        bases(mapOf("dCtor" to setOf("D"), "bCtor" to setOf("B")), mapOf("dCtor" to mapOf(0L to setOf("bCtor"))))
        classes.getValue("D").bases.map { it.source } mustBe listOf(SourceType.ANALYSIS)
    }

    @Test
    fun `a structor calling another class's on this makes that class its base, and on a member nothing`() {
        bases(
            mapOf("dCtor" to setOf("D"), "bCtor" to setOf("B"), "cCtor" to setOf("C")),
            mapOf("dCtor" to mapOf(0L to setOf("bCtor"), 8L to setOf("cCtor"))),
        ) mustBe mapOf("D" to listOf("B" to 0L))
    }

    @Test
    fun `of a chain of structor calls only the nearest is a direct base`() {
        // D's constructor calls B's, which calls A's; D's also inlines a call to A's.
        bases(
            mapOf("dCtor" to setOf("D"), "bCtor" to setOf("B"), "aCtor" to setOf("A")),
            mapOf("dCtor" to mapOf(0L to setOf("bCtor", "aCtor")), "bCtor" to mapOf(0L to setOf("aCtor"))),
        ) mustBe mapOf("D" to listOf("B" to 0L), "B" to listOf("A" to 0L))
    }

    @Test
    fun `vptrs stored together go base first by their tables' lengths, and a tie says nothing`() {
        bases(mapOf("ctor" to setOf("A", "B")), slots = mapOf("A" to unique("a", 2), "B" to unique("b", 3))) mustBe
            mapOf("B" to listOf("A" to 0L))
        classes.clear()
        bases(mapOf("ctor" to setOf("X", "Y")), slots = mapOf("X" to unique("x", 2), "Y" to unique("y", 2))) mustBe
            emptyMap()
    }

    /** [n] slots of functions no other table holds. */
    private fun unique(prefix: String, n: Int) = (1..n).map { "$prefix$it" }

    @Test
    fun `a function tables share in one slot was introduced by the shortest, which each other derives from`() {
        // B adds b3, which D inherits; X adds nothing but overrides x1, as each of them does.
        val slots = mapOf(
            "A" to listOf("a1", "a2"),
            "B" to listOf("b1", "a2", "b3"),
            "D" to listOf("d1", "a2", "b3", "d4"),
            "X" to listOf("x1", "a2", "x3"),
        )
        bases(emptyMap(), slots = slots) mustBe mapOf(
            "B" to listOf("A" to 0L),
            "D" to listOf("B" to 0L),
            "X" to listOf("A" to 0L),
        )
    }

    @Test
    fun `a function in different slots, folded, a tie for the shortest and a null say nothing`() {
        val slots = mapOf(
            "A" to listOf("a1", "folded"),
            "B" to listOf("folded", "b2", "b3"),
            "X" to listOf("x1", "tie", null),
            "Y" to listOf("y1", "tie", null),
        )
        bases(emptyMap(), slots = slots) mustBe emptyMap()
    }

    @Test
    fun `classes whose tables are identical are tied, each told so`() {
        val tables = mapOf(cls("X") to listOf(fn("x1"), fn("same")), cls("Y") to listOf(fn("x1"), fn("same")))
        val candidates = BaseCandidates(tables)
        candidates.inferBases(classes.values, Dissections(emptyMap()))
        classes.values.all { it.bases.isEmpty() } mustBe true
        candidates.tied.keys.map { it.name }.sorted() mustBe listOf("X", "Y")
        candidates.tied.getValue(
            cls("X"),
        ).startsWith("tied with Y for 2 shared slot(s): their tables are identical") mustBe
            true
    }

    @Test
    fun `of tables tied for the shortest, the one pure where each other holds a function introduced theirs`() {
        // M is abstract: C and D fill its pure second slot, and override its first, but add no slot of their own.
        val slots = mapOf(
            "M" to listOf("m1", null, "shared"),
            "C" to listOf("c1", "c2", "shared"),
            "D" to listOf("d1", "d2", "shared"),
        )
        bases(emptyMap(), slots = slots) mustBe mapOf("C" to listOf("M" to 0L), "D" to listOf("M" to 0L))
    }

    @Test
    fun `a deleting destructor in a table destroying another class makes that class its base`() {
        // C's and D's tables are alike, with no pure slot to tell M by: only their deleting destructor, which calls
        // M's destructor, shows M between them and B, whose destructor M's calls.
        val slots = mapOf(
            "B" to listOf("bDelete", "b2"),
            "C" to listOf("cdDelete", "c2", "shared"),
            "D" to listOf("cdDelete", "c2", "shared"),
        )
        bases(
            mapOf("mDtor" to setOf("M"), "bDtor" to setOf("B")),
            mapOf("mDtor" to mapOf(0L to setOf("bDtor")), "cdDelete" to mapOf(0L to setOf("mDtor"))),
            slots,
            post = mapOf("mDtor" to setOf("bDtor")),
        ) mustBe mapOf("M" to listOf("B" to 0L), "C" to listOf("M" to 0L), "D" to listOf("M" to 0L))
    }

    @Test
    fun `a deleting destructor folded alike across classes deriving from the one it destroys says nothing more`() {
        // A and T have empty destructors, so the linker folds their deleting destructors into one calling S's.
        val slots = mapOf(
            "S" to listOf("sDelete", "s2"),
            "A" to listOf("folded", "s2", "a3"),
            "T" to listOf("folded", "s2", "t3", "t4"),
        )
        bases(
            mapOf("sDtor" to setOf("S")),
            mapOf("sDelete" to mapOf(0L to setOf("sDtor")), "folded" to mapOf(0L to setOf("sDtor"))),
            slots,
        ) mustBe mapOf("A" to listOf("S" to 0L), "T" to listOf("S" to 0L))
    }

    @Test
    fun `a slot whose first argument is the object it returns makes no base`() {
        // gcc's i386 code passes a class returned by value in memory ahead of this, and pops it: `ret 4`.
        val slots = mapOf(
            "B" to listOf("bDelete", "b2"),
            "C" to listOf("cdMake", "c2", "shared"),
            "D" to listOf("cdMake", "c2", "shared"),
        )
        builder.withTransaction {
            fn("cdMake").setCallingConvention("__cdecl")
            fn("cdMake").stackPurgeSize = 4
        }
        bases(
            mapOf("mDtor" to setOf("M"), "bDtor" to setOf("B")),
            mapOf("mDtor" to mapOf(0L to setOf("bDtor")), "cdMake" to mapOf(0L to setOf("mDtor"))),
            slots,
            post = mapOf("mDtor" to setOf("bDtor")),
        ).filterKeys { it != "M" } mustBe emptyMap()
    }

    @Test
    fun `a slot calling a constructor on this makes no base`() {
        // As a virtual returning a class by value builds it: what cdMake calls builds M, before M's store calls B's.
        val slots = mapOf(
            "B" to listOf("bDelete", "b2"),
            "C" to listOf("cdMake", "c2", "shared"),
            "D" to listOf("cdMake", "c2", "shared"),
        )
        bases(
            mapOf("mCtor" to setOf("M"), "bCtor" to setOf("B")),
            mapOf("mCtor" to mapOf(0L to setOf("bCtor")), "cdMake" to mapOf(0L to setOf("mCtor"))),
            slots,
            pre = mapOf("mCtor" to setOf("bCtor")),
        ).filterKeys { it != "M" } mustBe emptyMap()
    }

    @Test
    fun `a slot null for a function that never returns, but no pure virtual, breaks no tie`() {
        val tables = mapOf(
            "M" to listOf("m1", null, "shared"),
            "C" to listOf("c1", "c2", "shared"),
            "D" to listOf("d1", "d2", "shared"),
        )
        val uses = Dissections()
        val fns = tables.mapKeys { cls(it.key) }.mapValues { (_, fs) -> fs.map { it?.let(::fn) } }
        BaseCandidates(fns, fns.mapValues { emptySet() }).inferBases(classes.values, uses)
        classes.values.filter { it.bases.isNotEmpty() } mustBe emptyList()
    }

    @Test
    fun `a class doesn't derive from one overriding a slot it inherits unchanged from further up`() {
        // X overrides a2; Y keeps A's, so it can't derive from X though it shares x3 with it.
        val slots = mapOf(
            "A" to listOf("a1", "a2"),
            "X" to listOf("x1", "x2", "x3"),
            "Y" to listOf("y1", "a2", "x3", "y4"),
        )
        bases(emptyMap(), slots = slots) mustBe mapOf("Y" to listOf("A" to 0L))
    }

    @Test
    fun `two classes whose structors call each other's derive from neither`() {
        bases(
            mapOf("aCtor" to setOf("A"), "bCtor" to setOf("B")),
            mapOf("aCtor" to mapOf(0L to setOf("bCtor")), "bCtor" to mapOf(0L to setOf("aCtor"))),
        ) mustBe emptyMap()
    }
}
