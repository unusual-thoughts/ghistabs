package ghicpp.gui

import ghicpp.Access
import ghicpp.ClassNaming
import ghicpp.MemberAttrs
import ghicpp.VirtKind
import ghicpp.analyzers.GccVftableLayoutAnalyzer
import ghicpp.hierarchy.ClassHierarchy
import ghicpp.hierarchy.ClassHierarchy.Origin
import ghidra.app.util.importer.MessageLog
import ghidra.program.database.ProgramBuilder
import ghidra.program.model.data.ArrayDataType
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.data.VoidDataType
import ghidra.program.model.symbol.Namespace
import ghidra.program.model.symbol.SourceType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.test.mustBe
import ghidrakt.test.mustBeEmpty
import ghidrakt.test.mustBeFalse
import ghidrakt.test.mustBeTrue
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/**
 * Classes no debug info describes, swept by [GccVftableLayoutAnalyzer], with hand-built Itanium typeinfo:
 *
 * ```
 * struct Foo { virtual void f() = 0; };                // __class_type_info
 * struct Bar : Foo { void f(); };                      // __si_class_type_info
 * struct Baz : virtual Foo, private Bar { void f(); }; // __vmi_class_type_info
 * struct Qux { virtual void f(); };                    // no typeinfo (-fno-rtti)
 * struct Plain {};                                     // only a class namespace, as DWARF leaves one
 * ```
 */
@Tag("integration")
class SweptClassHierarchyIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private lateinit var builder: ProgramBuilder
    private val program get() = builder.program

    private fun hex(v: Int) = "0x${v.toString(16)}"
    private fun le(v: Int) = byteArrayOf(v.toByte(), (v shr 8).toByte(), (v shr 16).toByte(), (v shr 24).toByte())

    @BeforeEach
    fun setUp() {
        builder = ProgramBuilder("swept-hierarchy", ProgramBuilder._X86, "gcc", this)
        builder.setExecute(builder.createMemory(".text", "0x402000", 0x100), true)
        builder.createEmptyFunction("__cxa_pure_virtual", "0x402000", 1, VoidDataType.dataType)
        builder.createEmptyFunction("_ZN3Bar1fEv", "0x402010", 1, VoidDataType.dataType)
        builder.createEmptyFunction("_ZN3Baz1fEv", "0x402020", 1, VoidDataType.dataType)
        builder.createEmptyFunction("_ZN3Qux1fEv", "0x402030", 1, VoidDataType.dataType)
        builder.createEmptyFunction("_ZNK3Qux1gEv", "0x402040", 1, VoidDataType.dataType)
        builder.createEmptyFunction("_ZNVK3Qux1hEv", "0x402050", 1, VoidDataType.dataType)
        builder.createMemory(".rodata", "0x401000", 0x400)

        // The three __cxxabiv1 vtables a typeinfo's first word points into, two words past the label.
        val (cls, si, vmi) = listOf(0x401000, 0x401010, 0x401020)
        builder.createLabel(hex(cls), "_ZTVN10__cxxabiv117__class_type_infoE")
        builder.createLabel(hex(si), "_ZTVN10__cxxabiv120__si_class_type_infoE")
        builder.createLabel(hex(vmi), "_ZTVN10__cxxabiv121__vmi_class_type_infoE")

        val (foo, bar, baz) = listOf(0x401100, 0x401110, 0x401120)
        builder.setBytes(hex(foo), le(cls + 8) + le(0))
        builder.setBytes(hex(bar), le(si + 8) + le(0) + le(foo))
        // __flags, __base_count, then {base, offset_flags}: Foo virtual public, Bar private at +4.
        builder.setBytes(
            hex(baz),
            le(vmi + 8) + le(0) + le(0) + le(2) + le(foo) + le(-12 shl 8 or 3) + le(bar) + le(4 shl 8),
        )
        builder.createLabel(hex(foo), "_ZTI3Foo")
        builder.createLabel(hex(bar), "_ZTI3Bar")
        builder.createLabel(hex(baz), "_ZTI3Baz")

        for ((i, cls) in listOf(
            Triple("Foo", foo, 0x402000),
            Triple("Bar", bar, 0x402010),
            Triple("Baz", baz, 0x402020),
            Triple("Qux", 0, 0x402030),
        ).withIndex()) {
            val ztv = 0x401200 + i * 0x20
            builder.setBytes(hex(ztv), le(0) + le(cls.second) + le(cls.third) + le(0))
            builder.createLabel(hex(ztv), "_ZTV${cls.first.length}${cls.first}")
        }
    }

    @AfterEach
    fun tearDown() = builder.dispose()

    @Test
    fun `a swept class takes its bases from its typeinfo`() {
        program.runTransaction("sweep") {
            GccVftableLayoutAnalyzer().added(program, program.memory, TaskMonitor.DUMMY, MessageLog())
            program.symbolTable.createClass(program.globalNamespace, "Plain", SourceType.IMPORTED)
        }
        val hierarchy = ClassHierarchy.of(program)
        fun cls(name: String) = hierarchy.classes.single { it.qualifiedName == name }
        fun bases(name: String) = cls(name).bases.map { Triple(hierarchy[it]?.qualifiedName, it.isVirtual, it.access) }

        for (name in listOf("Foo", "Bar", "Baz")) cls(name).origin mustBe Origin.SWEPT_RTTI
        bases("Foo") mustBe emptyList()
        bases("Bar") mustBe listOf(Triple("Foo", false, Access.PUBLIC))
        bases("Baz") mustBe listOf(Triple("Foo", true, Access.PUBLIC), Triple("Bar", false, Access.PRIVATE))
        cls("Foo").isAbstract.mustBeTrue("Foo's slot is __cxa_pure_virtual")
        cls("Bar").isAbstract.mustBeFalse()

        cls("Qux").origin mustBe Origin.SWEPT
        cls("Qux").bases.mustBeEmpty()

        cls("Plain").origin mustBe Origin.NAMESPACE_ALONE
        hierarchy.isEmpty(cls("Plain")).mustBeTrue("Plain has nothing but its name")
    }

    @Test
    fun `a plain vtable's class is abstract when a slot holds any ABI's pure virtual stub, not a deleted one's`() {
        program.runTransaction("seed") {
            // As GenericVftableFinder seeds them: a `vftable` label in the class's namespace on a table of
            // code pointers, with no vtable symbol of any ABI's, so the stub's name alone says.
            val stubs = listOf(
                "__pure_virtual" to 0x402060,
                "_purecall" to 0x402070,
                "_ZN3Bar1fEv" to 0x402010,
                "__cxa_deleted_virtual" to 0x402080,
            )
            for ((stub, at) in stubs.filter { it.first != "_ZN3Bar1fEv" }) {
                builder.createEmptyFunction(stub, hex(at), 1, VoidDataType.dataType)
            }
            for ((i, stub) in stubs.withIndex()) {
                val table = 0x401300 + i * 0x10
                builder.setBytes(hex(table), le(0x402010) + le(stub.second))
                val ns = program.symbolTable.createClass(program.globalNamespace, "P$i", SourceType.ANALYSIS)
                program.symbolTable.createLabel(builder.addr(hex(table)), ClassNaming.VFTABLE, ns, SourceType.ANALYSIS)
                builder.applyDataType(hex(table), ArrayDataType(PointerDataType.dataType, 2, 4))
            }
        }
        val hierarchy = ClassHierarchy.of(program)
        fun cls(name: String) = hierarchy.classes.single { it.qualifiedName == name }
        cls("P0").isAbstract.mustBeTrue("P0's second slot is gcc 2.x's __pure_virtual")
        cls("P1").isAbstract.mustBeTrue("P1's second slot is MSVC's _purecall")
        cls("P2").isAbstract.mustBeFalse()
        cls("P3").isAbstract.mustBeFalse("P3's second slot is a deleted virtual, which leaves P3 instantiable")
    }

    @Test
    fun `a swept member's attributes are what its mangled name and vtables show, access unknown`() {
        program.runTransaction("sweep") {
            GccVftableLayoutAnalyzer().added(program, program.memory, TaskMonitor.DUMMY, MessageLog())
            // As the demangler analyzer leaves them: filed under Qux, the mangled label beside each.
            val qux = program.symbolTable.getClassSymbol("Qux", program.globalNamespace).`object` as Namespace
            for ((at, mangled) in listOf(
                "0x402030" to "_ZN3Qux1fEv",
                "0x402040" to "_ZNK3Qux1gEv",
                "0x402050" to "_ZNVK3Qux1hEv",
            )) {
                val fn = program.functionManager.getFunctionAt(builder.addr(at))
                fn.parentNamespace = qux
                fn.setName(Demangler.name(mangled).substringAfterLast("::"), SourceType.ANALYSIS)
                program.symbolTable.createLabel(fn.entryPoint, mangled, SourceType.IMPORTED)
            }
        }
        val members = ClassHierarchy.of(program).classes.single { it.qualifiedName == "Qux" }.members
        fun attrs(address: String) = members.single { it.address.toString().endsWith(address) }.attrs
        attrs("402030") mustBe MemberAttrs(virt = VirtKind.VIRTUAL)
        attrs("402040") mustBe MemberAttrs(isConst = true)
        attrs("402050") mustBe MemberAttrs(isConst = true, isVolatile = true)
    }

    @Test
    fun `an imported class's namespace folds into the program's own, and stands alone without one`() {
        program.runTransaction("import") {
            GccVftableLayoutAnalyzer().added(program, program.memory, TaskMonitor.DUMMY, MessageLog())
            val symtab = program.symbolTable
            program.externalManager.setExternalPath("LIBQUX.SO", null, false)
            val lib = symtab.getLibrarySymbol("LIBQUX.SO").`object` as Namespace
            // The same path less the library's name, as an import of a mangled name files it.
            for (name in listOf("Qux", "Ext")) {
                val ns = symtab.createClass(lib, name, SourceType.IMPORTED)
                program.externalManager.addExtFunction(ns, "g", null, SourceType.IMPORTED)
            }
        }
        val hierarchy = ClassHierarchy.of(program)
        val qux = hierarchy.classes.single { it.qualifiedName == "Qux" }
        qux.origin mustBe Origin.SWEPT
        qux.members.filter { it.library != null }.map { it.name to it.library } mustBe listOf("g" to "LIBQUX.SO")
        val ext = hierarchy.classes.single { it.qualifiedName == "Ext" }
        ext.origin mustBe Origin.LIBRARY
        ext.members.map { it.name to it.library } mustBe listOf("g" to "LIBQUX.SO")
    }
}
