package ghicpp.recover

import ghicpp.ClassHierarchyRecords
import ghicpp.ClassHierarchyRecords.Companion.writeClassEdit
import ghicpp.ClassHierarchyRecords.Companion.writeClassRecord
import ghicpp.MemberAttrs
import ghicpp.MemberAttrs.Companion.writeMember
import ghidra.program.database.ProgramBuilder
import ghidra.program.model.data.DataType
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.symbol.SourceType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidrakt.classWithId
import ghidrakt.test.mustBe
import ghidrakt.test.mustBeNull
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

@Tag("integration")
class MethodClassPassIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private lateinit var builder: ProgramBuilder
    private val functions = mutableMapOf<String, Function>()

    // class B : A; class C : A; class D : B; class E
    private lateinit var a: GhidraClass
    private lateinit var b: GhidraClass
    private lateinit var c: GhidraClass
    private lateinit var d: GhidraClass
    private lateinit var e: GhidraClass

    @BeforeEach
    fun setUp() {
        builder = ProgramBuilder("this-classes", ProgramBuilder._X86)
        builder.createMemory(".text", "0x401000", 0x1000)
        builder.withTransaction {
            val symbols = builder.program.symbolTable
            fun cls(name: String) = symbols.createClass(null, name, SourceType.USER_DEFINED)
            a = cls("A")
            b = cls("B")
            c = cls("C")
            d = cls("D")
            e = cls("E")
        }
        // A method of each, named after it in lower case.
        listOf(a, b, c, d, e).forEach { fn(it.name.lowercase(), it) }
    }

    @AfterEach
    fun tearDown() = builder.dispose()

    /** A function; a method of [cls] if given. */
    private fun fn(name: String, cls: GhidraClass? = null) = functions.getOrPut(name) {
        val at = "0x%x".format(0x401000 + 0x10 * functions.size)
        builder.createEmptyFunction(name, at, 1, DataType.DEFAULT).also { f ->
            cls?.let { builder.withTransaction { f.parentNamespace = it } }
        }
    }

    private fun call(caller: String, callee: String, built: GhidraClass? = null) =
        ThisCall(fn(caller), fn(callee), built)

    private val bases get() = mapOf(a.id to null, b.id to a, c.id to a, d.id to b, e.id to null)

    private fun guess(calls: List<ThisCall>, recorded: Set<Function> = emptySet(), siblingsShareBase: Boolean = false) =
        MethodClassGuesser(bases, recorded, siblingsShareBase)
            .guess(calls).mapKeys { it.key.name }

    @Test
    fun `a function called on a method's this belongs to that method's class`() {
        guess(listOf(call("d", "f")))["f"] mustBe MethodClassGuess(d, 1)
    }

    @Test
    fun `a function called on a class and on classes derived from it belongs to that class`() {
        guess(listOf(call("d", "f"), call("b", "f"), call("d", "f")))["f"] mustBe MethodClassGuess(b, 3)
    }

    @Test
    fun `a function called on sibling classes belongs to neither, nor to their common base`() {
        guess(listOf(call("b", "f"), call("c", "f")))["f"].mustBeNull()
    }

    @Test
    fun `where siblings share a base, a function called on them belongs to their common base, if they have one`() {
        guess(listOf(call("d", "f"), call("c", "f")), siblingsShareBase = true)["f"] mustBe MethodClassGuess(a, 2)
        guess(listOf(call("d", "f"), call("b", "f")), siblingsShareBase = true)["f"] mustBe MethodClassGuess(b, 2)
        guess(listOf(call("d", "f"), call("e", "f")), siblingsShareBase = true)["f"].mustBeNull()
    }

    @Test
    fun `an object a constructor built counts as that class, and an unknown caller not at all`() {
        guess(listOf(call("x", "f", built = c), call("y", "f")))["f"] mustBe MethodClassGuess(c, 1)
        guess(listOf(call("y", "f")))["f"].mustBeNull()
    }

    @Test
    fun `a method another analysis named is no evidence`() {
        // As RecoverClassesFromRTTIScript names what it places
        val placed = fn("placed", d)
        builder.withTransaction { placed.setName("vfunction1", SourceType.ANALYSIS) }
        guess(listOf(ThisCall(placed, fn("f"))))["f"].mustBeNull()
    }

    @Test
    fun `a method a class pass recorded is evidence though an analysis named it`() {
        val ctor = fn("ctor", d)
        builder.withTransaction { ctor.setName("D", SourceType.ANALYSIS) }
        guess(listOf(ThisCall(ctor, fn("f"))), setOf(ctor))["f"] mustBe MethodClassGuess(d, 1)
    }

    @Test
    fun `a method a user put in its class is evidence though unnamed, and a guessed one is not`() {
        fun unnamed(name: String, attrs: MemberAttrs?) = fn(name, d).also { f ->
            builder.withTransaction {
                f.setName(null, SourceType.DEFAULT)
                attrs?.let { builder.program.writeMember(f.entryPoint, it) }
            }
        }
        // As Ghidra's Symbol Tree leaves one it moves, and as the Class Hierarchy window records one.
        val moved = unnamed("moved", null)
        val windowed = unnamed("windowed", MemberAttrs(source = SourceType.USER_DEFINED))
        val guessed = unnamed("guessed", MemberAttrs(source = SourceType.DEFAULT))
        val calls = listOf(ThisCall(moved, fn("f")), ThisCall(windowed, fn("g")), ThisCall(guessed, fn("h")))
        guess(calls).mapValues { it.value.cls.name } mustBe mapOf("f" to "D", "g" to "D")
    }

    @Test
    fun `a base set by hand is a primary base, and a class made a base by hand is one of the classes`() {
        val program = builder.program
        builder.withTransaction {
            val base = ClassHierarchyRecords.Base(a.id, null, isVirtual = false, access = null, offset = 0L)
            program.writeClassRecord(mapOf(b.id to ClassHierarchyRecords.Entry(null, emptyList())))
            program.writeClassEdit(b.id, ClassHierarchyRecords.Entry(null, listOf(base)))
        }
        program.primaryBases().entries.associate { (id, base) -> program.classWithId(id)?.name to base?.name } mustBe
            mapOf("B" to "A", "A" to null)
    }

    @Test
    fun `a guess is no evidence for another`() {
        guess(listOf(call("d", "f"), call("f", "g")))["g"].mustBeNull()
    }

    private fun member(vararg uses: Pair<GhidraClass, Boolean>) =
        MethodClassGuesser(bases - e.id).memberClass(uses.map { MemberUse(it.first, it.second) })

    @Test
    fun `a field that methods of a class and of its base are called through points to the derived class`() {
        member(b to true, d to true, a to true) mustBe d
        member(b to true, c to true).mustBeNull()
    }

    @Test
    fun `a field holding objects built as a class and as its base points to the base, and a call decides`() {
        member(d to false, b to false) mustBe b
        member(b to false, c to false).mustBeNull()
        member(d to false, b to true) mustBe b
    }
}
