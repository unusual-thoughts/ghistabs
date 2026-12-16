package ghistabs.index

import ghicpp.Access
import ghicpp.VirtKind
import ghidra.program.model.data.CategoryPath
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidrakt.test.must
import ghidrakt.test.mustBe
import ghidrakt.test.mustBeIn
import ghidrakt.test.mustNotBe
import ghistabs.harvest.Type
import ghistabs.harvest.binding
import ghistabs.parse.*
import ghistabs.parse.TypeDecl.Aggregate.Field
import ghistabs.parse.TypeDecl.Aggregate.Method
import ghistabs.test.harvestOf
import ghistabs.test.hintsOf
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/**
 * [TypeGraph.locateTypes] scope-recovery for **method-less** nested member types (`_Alloc_hider`,
 * `_Rep`, `sentry`). They carry no mangled method, so [demangledClassPath] can't scope them and the bare
 * leaf name collides char-vs-wchar under one header key. The resolver recovers the enclosing template two
 * ways — from the type's own `Outer::Inner` stab name, or from the struct that holds it by value — and
 * files it under that template's member category, the slot its qualified method-bearing sibling occupies.
 *
 * Headless (real GnuDemangler), like [EnclosingScopeTest]; the harvest is hand-built, no mocks.
 */
@Tag("integration")
class NestedScopeKeyTest : AbstractGhidraHeadlessIntegrationTest() {
    private val cu = SourceFile.CUSource("string-inst.cc")
    private var nextId = 1
    private fun id() = GlobalTypeId(cu, nextId++)

    private fun method(mangled: String) = Method<GlobalTypeId>(
        name = "m",
        mangled = mangled,
        signature = TypeDecl.Builtin(0),
        access = Access.PUBLIC,
        virt = VirtKind.NORMAL,
        isConst = false,
        isVolatile = false,
        vtableOffsetBits = null,
    )

    private fun field(name: String, type: GlobalTypeDecl) =
        Field(name, type, 0, 32, isStatic = false, access = Access.PUBLIC, mangled = null)

    private fun struct(
        methods: List<Method<GlobalTypeId>> = emptyList(),
        fields: List<Field<GlobalTypeId>> = emptyList(),
        sizeBytes: Long = 4L,
    ) = TypeDecl.Aggregate(
        kind = AggrKind.STRUCT,
        sizeBytes = sizeBytes,
        bases = emptyList(),
        fields = fields,
        methods = methods,
        vptrBasetype = null,
    )

    private fun ast(id: GlobalTypeId, name: String?, body: GlobalTypeDecl) =
        Type(cu = cu, id = id, named = binding(name, body), body = body)

    private val charString = "basic_string<char,std::char_traits<char>,std::allocator<char> >"
    private val wcharString = "basic_string<wchar_t,std::char_traits<wchar_t>,std::allocator<wchar_t> >"

    /** Folding off: a synthetic harvest has one spelling per file,
     *  so there is nothing to fold and running it would only obscure what the test set up. */
    fun locatedTypesOf(vararg asts: Type) = hintsOf(harvestOf(*asts), foldSources = false)
        .let { hints -> hints.types.locateTypes(hints) }

    @Test fun methodlessNestedStructScopedByContainingField() {
        // A method-bearing basic_string<char> establishes its member category under /std; the bare,
        // method-less _Alloc_hider is reachable only as basic_string's by-value `_M_dataplus` field.
        val full = ast(id(), charString, struct(methods = listOf(method("_ZNSs5clearEv"))))
        val hiderId = id()
        val hider = ast(hiderId, "_Alloc_hider", struct(fields = listOf(field("_M_p", TypeDecl.Builtin(0)))))
        val reduced = ast(id(), charString, struct(fields = listOf(field("_M_dataplus", TypeDecl.Ref(hiderId)))))

        val groups = locatedTypesOf(full, hider, reduced)
        val key = TypeLocation(
            CategoryPath("/std/basic_string<char,std::char_traits<char>,std::allocator<char>>"),
            "_Alloc_hider",
        )
        groups.must("expected $key in ${groups.keys}") { contains(key) }
        hiderId mustBeIn groups.getValue(key).members
    }

    /**
     * Owners that diverge are demoted to the header key, which a method-less copy with no stated scope
     * already holds (xmltest_gcc421_fullstabs's own-code `basic_istream` against libstdc++'s). One slot.
     */
    @Test fun demotedScopeGroupAndHeaderGroupShareTheirSlot() {
        fun sized(size: Long, vararg mangled: String) = struct(mangled.map(::method)).copy(sizeBytes = size)
        val asts = listOf(
            ast(id(), "S", sized(4, "_ZN1S1fEv")),
            ast(id(), "S", sized(8, "_ZN1S1fEv")),
            ast(id(), "S", sized(12)),
        )
        val groups = locatedTypesOf(*asts.toTypedArray()).values.filter { it.type.name == "S" }
        groups.map { it.members.toSet() } mustBe listOf(asts.map { it.id }.toSet())
    }

    /**
     * A demoted class keeps its namespace below the header category: Ghidra's class-struct lookup
     * (`VariableUtilities.findExistingClassStruct`) matches a category's tail against the namespace
     * path, so `N::S` is found under `…/N` and missed at the header category itself.
     */
    @Test fun demotedScopeGroupKeepsItsNamespaceUnderTheHeader() {
        fun sized(size: Long) = struct(listOf(method("_ZN1N1S1fEv"))).copy(sizeBytes = size)
        val groups = locatedTypesOf(ast(id(), "S", sized(4)), ast(id(), "S", sized(8))).keys
            .filter { it.name == "S" }
        groups.must("expected S demoted below its header, under N: $groups") {
            isNotEmpty() && all { it.category.name == "N" && it.category.parent != CategoryPath.ROOT }
        }
    }

    @Test fun qualifiedNameScopesMethodlessNested() {
        // gcc emits `basic_ostream<char,…>::sentry` method-less in some CUs; the qualifier alone scopes it,
        // under the same member category the method-bearing ostream files members under.
        val ostream = "basic_ostream<char, std::char_traits<char> >"
        val full = ast(id(), ostream, struct(methods = listOf(method("_ZNSo5flushEv"))))
        val sentryId = id()
        val sentry = ast(sentryId, "$ostream::sentry", struct(fields = listOf(field("_M_ok", TypeDecl.Builtin(0)))))

        val groups = locatedTypesOf(full, sentry)
        val key = TypeLocation(CategoryPath("/std/basic_ostream<char,std::char_traits<char>>"), "sentry")
        groups.must("expected $key in ${groups.keys}") { contains(key) }
        sentryId mustBeIn groups.getValue(key).members
    }

    @Test fun charAndWcharVariantsGetDistinctKeys() {
        fun hiderKeyFor(strName: String, clearMangled: String, pointee: GlobalTypeDecl): TypeLocation {
            nextId = 1
            val full = ast(id(), strName, struct(methods = listOf(method(clearMangled))))
            val hiderId = id()
            val hider = ast(hiderId, "_Alloc_hider", struct(fields = listOf(field("_M_p", TypeDecl.Pointer(pointee)))))
            val reduced = ast(id(), strName, struct(fields = listOf(field("_M_dataplus", TypeDecl.Ref(hiderId)))))
            val located = locatedTypesOf(full, hider, reduced)
            return located.entries.first { hiderId in it.value.members }.key
        }

        val charKey = hiderKeyFor(charString, "_ZNSs5clearEv", TypeDecl.Builtin(2))
        val wcharKey = hiderKeyFor(wcharString, "_ZNSbIwSt11char_traitsIwESaIwEE5clearEv", TypeDecl.Builtin(21))
        charKey.name mustBe "_Alloc_hider"
        wcharKey.category.mustNotBe(charKey.category)
    }

    @Test fun aSmallerBodyMergedIntoALargerOneIsReported() {
        // istream's and ostream's sentry, both unqualified and method-less: nothing scopes them, so they
        // share one header key and the 1-byte one is materialized as the 8-byte winner.
        val ok = field("_M_ok", TypeDecl.Builtin(0))
        val istream = ast(id(), "sentry", struct(fields = listOf(ok), sizeBytes = 1))
        val ostream =
            ast(id(), "sentry", struct(fields = listOf(ok, field("_M_os", TypeDecl.Builtin(0))), sizeBytes = 8))
        val diag = StabsDiagnostics()
        val hints = hintsOf(harvestOf(istream, ostream), foldSources = false, sink = diag)

        val slot = hints.types.locateTypes(hints).values.single { istream.id in it.members }
        slot.type mustBe ostream
        diag.degradationTargets()["struct-longer-than-stab"].orEmpty() mustBe listOf(slot.location.toString())
    }

    /**
     * The same two sentries, each in its own header, as crypto_mi_test_gcc345 has them: a header key is voted
     * only by copies of one size, so istream.tcc's 1-byte copy does not pull ostream.tcc's 8-byte one under
     * `/std/istream`.
     */
    @Test fun sameNamedClassesOfAnotherSizeDoNotVoteOnTheHeader() {
        fun header(name: String) = SourceFile.HeaderSource(
            HeaderFile("/usr/include/c++/3.4.5/bits/$name", checksum = 0, originatingCu = cu),
        )
        val ok = field("_M_ok", TypeDecl.Builtin(0))
        val istream = ast(GlobalTypeId(header("istream.tcc"), 1), "sentry", struct(fields = listOf(ok), sizeBytes = 1))
        val ostream = ast(
            GlobalTypeId(header("ostream.tcc"), 1),
            "sentry",
            struct(fields = listOf(ok, field("_M_os", TypeDecl.Builtin(0))), sizeBytes = 8),
        )

        val slots = locatedTypesOf(istream, ostream).values
        slots.single { istream.id in it.members }.type mustBe istream
        slots.single { ostream.id in it.members }.type mustBe ostream
    }

    /** A bare `sentry` (xmltest_gcc345's own CUs) shares the slot of its qualified, layout-equal twin. */
    @Test fun bareNestedClassTakesItsQualifiedTwinsScope() {
        val ostream = "basic_ostream<char, std::char_traits<char> >"
        val ok = field("_M_ok", TypeDecl.Builtin(0))
        val qualified = ast(id(), "$ostream::sentry", struct(listOf(method("_ZNSo6sentryD1Ev")), listOf(ok)))
        val bare = ast(id(), "sentry", struct(fields = listOf(ok)))

        val slot = locatedTypesOf(qualified, bare).values.single { qualified.id in it.members }
        bare.id mustBeIn slot.members
    }
}
