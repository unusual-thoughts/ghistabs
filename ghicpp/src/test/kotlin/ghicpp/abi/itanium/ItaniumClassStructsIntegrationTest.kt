package ghicpp.abi.itanium

import ghicpp.ClassNaming
import ghicpp.ClassStructsFixtureTest
import ghicpp.analyzers.ItaniumRttiAnalyzer
import ghicpp.dissect.updateFieldTypes
import ghicpp.hierarchy.*
import ghidra.app.util.importer.MessageLog
import ghidra.program.model.data.DoubleDataType
import ghidra.program.model.data.FunctionDefinition
import ghidra.program.model.data.Pointer
import ghidra.program.model.data.Structure
import ghidra.program.model.lang.CompilerSpec
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.ParameterImpl
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.SourceType
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.CapturingSink
import ghidrakt.diagnose.DummySink
import ghidrakt.diagnose.Level
import ghidrakt.test.mustBe
import ghidrakt.test.mustBeTrue
import org.junit.jupiter.api.Test

/**
 * `features/hello.cc` under gcc 12, stripped of its stabs and symbols, through the whole analysis: once
 * *Itanium RTTI symbols* has put back the labels, the class pass lays each class struct off the Itanium RTTI
 * and vtables. `Up` and `Down` derive virtually from `Core`, and `Both` from them.
 */
class ItaniumClassStructsIntegrationTest : ClassStructsFixtureTest("hello_elf_gcc12_stripped", compiler = "gcc") {
    @Test
    fun `every method the class passes place takes this, typed to its class, as __thiscall`() {
        val methods = program.functionManager.getFunctions(true).filter { it.parentNamespace is GhidraClass }
        methods.filter { f ->
            f.callingConventionName != CompilerSpec.CALLING_CONVENTION_thiscall ||
                f.getParameter(0)?.let { it.isAutoParameter && it.dataType.name == "${f.parentNamespace.name} *" } !=
                true
        }.map { "${it.getName(true)}: ${it.getPrototypeString(false, false)}" } mustBe emptyList()
    }

    @Test
    fun `a virtual base is laid where its vtable's vbase offset says`() {
        program.layout("Down") mustBe listOf(
            0 to "vfptr: Down_vftable0 *",
            4 to "_fields: Down_fields_4_8",
            8 to "vfptr: Down_vftable_for_Core *",
            12 to "_vbase_: Core_fields_4_8",
        )
        // `Up` and `Down` are embedded as their non-virtual parts, `Core` once, after them.
        program.layout("Both") mustBe listOf(
            0 to "vfptr: Both_vftable_for_Up *",
            4 to "_base_Up: Up_fields_4_8",
            8 to "vfptr: Both_vftable_for_Down *",
            12 to "_base_Down: Down_fields_4_8",
            16 to "_data: Both_data",
            20 to "vfptr: Both_vftable_for_Core *",
            24 to "_vbase_Core: Core_fields_4_8",
        )
    }

    /** The constructors build `Core` where the class pass split it around the deriving class's vptr. */
    @Test
    fun `a base laid split or as its self-base is not laid again`() {
        reported.lines.filter { it.tag == "member-unplaced" || it.tag == "vbase-layout-failed" }
            .map { it.toString() } mustBe emptyList()
    }

    /**
     * `Point` and `Base` have neither a vtable nor a constructor of their own, so only their typeinfo names them.
     * Each takes the bytes its deriving class leaves it, and `Point` takes the fields `Secret`'s constructor stores.
     */
    @Test
    fun `a base with no vtable or constructor takes the room its deriving class leaves`() {
        program.layout("Secret").drop(2) mustBe listOf(4 to "_base_Point: Point")
        program.layout("Point") mustBe listOf(0 to "field_0x0: undefined2", 2 to "field_0x2: undefined2")
        program.layout("Diamond").last() mustBe (32 to "_vbase_Base: Base")
    }

    /**
     * `Shape` is abstract: gcc 12 leaves its destructor slots 0 and points `area` at the imported
     * `__cxa_pure_virtual`, so its vtable has no slot 0 into code, and is still found.
     */
    @Test
    fun `an abstract class's vtable is found though its destructor slots are 0`() {
        val shape = program.symbolTable.getNamespace("Shape", program.globalNamespace)
        val labels = shape.children.map { it.name }.toList()
        (ClassNaming.VFTABLE in labels).mustBeTrue("no vftable among $labels")
    }

    /**
     * `Shape::name` is only ever called through the vtable, so nothing made a function at it. Its slot
     * names it, and the slot is typed off it.
     */
    @Test
    fun `a slot target no analysis made a function of becomes one`() {
        val name = program.addressFactory.defaultAddressSpace.getAddress(0x11be8)
        (program.functionManager.getFunctionAt(name) != null).mustBeTrue("no function at $name")
    }

    @Test
    fun `running the class pass again types a field off a constructor the reverser typed since`() {
        val ctors = program.functionManager.getFunctions(true).filter { it.getName(true) == "Circle::Circle" }
        program.runTransaction {
            for (ctor in ctors) {
                val r = ParameterImpl("r", DoubleDataType.dataType, program)
                ctor.setCallingConvention(CompilerSpec.CALLING_CONVENTION_thiscall)
                ctor.replaceParameters(DYNAMIC_STORAGE_FORMAL_PARAMS, true, SourceType.USER_DEFINED, r)
            }
            ItaniumRttiAnalyzer().added(program, program.memory, TaskMonitor.DUMMY, MessageLog())
        }
        program.data("Circle") mustBe listOf(0 to "field_0x10: double")
    }

    @Test
    fun `updating field types from a method types the fields it reads`() {
        // `Label::area` returns `color`, which `Label::Label` stores a constant in.
        val area = program.methods("Label").single { it.name.isAreaForRect() }
        program.runTransaction { program.updateFieldTypes(area.classNs, listOf(area), TaskMonitor.DUMMY) }
        program.data("Label") mustBe listOf(0 to "field_0x24: int")
    }

    @Test
    fun `updating field types from a class types the fields its methods use`() {
        // `Diamond::operator+=` adds to `d`, which `Diamond::Diamond` stores a constant in.
        val methods = program.methods("Diamond")
        program.runTransaction { program.updateFieldTypes(methods[0].classNs, methods, TaskMonitor.DUMMY) }
        program.data("Diamond") mustBe listOf(0 to "field_0x1c: int")
    }

    @Test
    fun `the window updates a class's field types from its own methods`() {
        val diamond = ClassHierarchy.of(program).classes.single { it.qualifiedName == "Diamond" }
        program.methodsOf(program.resolve(diamond)!!).map { it.entryPoint }.sorted() mustBe
            program.methods("Diamond").filterNot { it.isThunk }.map { it.entryPoint }.sorted()
        program.runTransaction { program.typeFields(listOf(diamond to null), TaskMonitor.DUMMY, DummySink) }
        program.data("Diamond") mustBe listOf(0 to "field_0x1c: int")
    }

    @Test
    fun `the window updates a class's field types from a method selected`() {
        val label = ClassHierarchy.of(program).classes.single { it.qualifiedName == "Label" }
        val area = label.members.single { it.name.isAreaForRect() }
        val methods = listOfNotNull(program.functionOf(area))
        program.runTransaction { program.typeFields(listOf(label to methods), TaskMonitor.DUMMY, DummySink) }
        program.data("Label") mustBe listOf(0 to "field_0x24: int")
    }

    @Test
    fun `renaming a virtual slot renames every override of it, through a table for a base`() {
        val tx = program.startTransaction("rolled back")
        try {
            val h = ClassHierarchy.of(program)
            val sink = CapturingSink()
            VirtualSlots(program, h, sink).apply {
                // `Rect::area`, after the two destructor slots: `Shape`'s pure one, `Circle`'s, and `Label`'s,
                // in its table for `Rect`.
                val area = h.classes.single { it.qualifiedName == "Rect" }.slots[2].target()!!
                area.rename("area")
                sink.lines.count { it.tag == "function-renamed" } mustBe 3
                for (cls in listOf("Circle", "Rect", "Label")) {
                    h.classes.single { it.qualifiedName == cls }.slots[2].target()!!.name mustBe "area"
                }
                val shape = program.dataTypeManager.getDataType("/ClassDataTypes/Shape/Shape_vftable") as Structure
                shape.getComponent(2).fieldName mustBe "area"
            }
        } finally {
            program.endTransaction(tx, false)
        }
    }

    /**
     * `Shape::area` is pure: its slot holds `__cxa_pure_virtual`, and is typed off `Circle`'s override instead,
     * `this` a `Shape`: of the nearest, `Circle`'s and `Rect`'s, the first by name.
     */
    @Test
    fun `a pure virtual slot is typed off an override, this its own class`() {
        val shape = program.dataTypeManager.getDataType("/ClassDataTypes/Shape/Shape_vftable") as Structure
        val slot = shape.getComponent(2)
        val def = (slot.dataType as Pointer).dataType as FunctionDefinition
        def.getPrototypeString(true) mustBe "undefined __thiscall vfun2_00011c48(Shape * this)"
        slot.fieldName mustBe "vfun2_00011c48"
        slot.comment mustBe "pure virtual, typed off Circle::vfun2_00011c48"
    }

    @Test
    fun `the window lists a class's virtual functions by slot, then the rest by name`() {
        val rect = ClassHierarchy.of(program).classes.single { it.qualifiedName == "Rect" }
        val functions = rect.members.filter { it.kind == ClassHierarchy.MemberKind.FUNCTION }
        // Its destructors, `area`, `name` (`Shape`'s, so not its own) and `perim`: slots 0, 1, 2 and 4.
        functions.mapNotNull { it.slot?.toString() } mustBe listOf("slot 0", "slot 1", "slot 2", "slot 4")
        functions.dropWhile { it.slot != null }.let { rest ->
            rest.none { it.slot != null }.mustBeTrue()
            rest.map { it.name } mustBe rest.map { it.name }.sorted()
        }
    }

    @Test
    fun `renaming a destructor slot names each class's pair of destructors after its class`() {
        val tx = program.startTransaction("rolled back")
        try {
            val h = ClassHierarchy.of(program)
            fun cls(name: String) = h.classes.single { it.qualifiedName == name }
            val sink = CapturingSink()
            VirtualSlots(program, h, sink).apply {
                // `Rect`'s complete destructor, slot 0: the deleting one, slot 1, goes with it, and `Circle`'s and
                // `Label`'s; `Shape`'s two are 0, so only their fields are named.
                val dtor = cls("Rect").slots[0].target()!!
                dtor.rename("~")
                sink.lines.filter { it.level >= Level.WARN } mustBe emptyList()
                for (name in listOf("Rect", "Circle", "Label")) {
                    cls(name).slots.take(2).map { it.target()!!.name } mustBe listOf("~$name", "~$name")
                }
                val shape = program.dataTypeManager.getDataType("/ClassDataTypes/Shape/Shape_vftable") as Structure
                shape.definedComponents.take(2).map { it.fieldName } mustBe listOf("~Shape", "~Shape_1")
                // Now a destructor, it takes no other name.
                runCatching { dtor.rename("dispose") }.isFailure.mustBeTrue()
            }
        } finally {
            program.endTransaction(tx, false)
        }
    }

    private fun Program.methods(cls: String) = functionManager.getFunctions(true).filter {
        it.parentNamespace.name == cls
    }

    private val Function.classNs get() = parentNamespace as GhidraClass

    /** [cls]'s `<Class>_data` struct, a field per line: its offset, then its name and its type's. */
    private fun Program.data(cls: String) =
        (dataTypeManager.getDataType("/ClassDataTypes/$cls/${cls}_data") as Structure).definedComponents
            .map { it.offset to "${it.fieldName}: ${it.dataType.name}" }
}

/** Whether this names `Label::area`, slot 2 of its table for `Rect`, wherever the fixture holds it. */
private fun String.isAreaForRect() = startsWith("vfun2_") && endsWith("_for_Rect")
