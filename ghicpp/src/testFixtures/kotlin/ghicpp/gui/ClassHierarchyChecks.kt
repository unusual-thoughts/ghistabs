package ghicpp.gui

import docking.widgets.tree.GTreeNode
import docking.widgets.tree.support.GTreeFilter
import ghicpp.Access
import ghicpp.ClassNaming
import ghicpp.MemberAttrs
import ghicpp.VirtKind
import ghicpp.hierarchy.*
import ghicpp.hierarchy.ClassHierarchy.MemberKind
import ghicpp.hierarchy.ClassHierarchy.Origin
import ghidra.program.model.data.Structure
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidra.program.model.listing.VariableUtilities
import ghidra.program.model.symbol.Namespace
import ghidra.program.model.symbol.SourceType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.warningsOf
import ghidrakt.test.*
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.fail
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.awt.dnd.DnDConstants

/**
 * The Class Hierarchy window's model over `features/hello.cc`:
 *
 * ```
 * class Shape { virtual double area() const = 0; … };
 * class Circle : public Shape { … };
 * struct Left : virtual Base { int l; };
 * struct Right : virtual Base { int r; };
 * struct Diamond : Left, Right, Named { int d; };
 * ```
 *
 * A subclass [open]s each build its classes come from, and names them in two factories: `hellos()`, the builds
 * that every check runs on, and `describedHellos()`, those whose debug info describes the member functions.
 */
@Tag("integration")
abstract class ClassHierarchyChecks : AbstractGhidraHeadlessIntegrationTest() {
    private lateinit var loaded: LoadedProgram
    protected val program: Program get() = loaded.program

    /** [fixture], a build of `features/hello.cc`, loaded with its classes analysed. */
    protected abstract fun open(fixture: String): LoadedProgram

    /** The source a described build's classes and members are recorded with. */
    protected abstract val debugInfo: String

    protected fun load(fixture: String, open: (String) -> LoadedProgram = ::open) {
        assumeTrue(Fixtures.accepts(fixture), "excluded by -Pfixture")
        loaded = open(fixture)
    }

    @AfterEach
    fun tearDown() {
        if (::loaded.isInitialized) loaded.close()
    }

    protected fun ClassHierarchy.cls(name: String) = classes.singleOrNull { it.qualifiedName == name }
        ?: fail("no class $name in ${classes.map { it.qualifiedName }}")

    protected fun ClassHierarchy.ClassView.baseSpelling() =
        bases.map { (if (it.isVirtual) "virtual " else "") + it.access?.name?.lowercase() + " " + it.name }

    /**
     * Read off the vftable's slots, so only where the pure slot's target is a function: with no
     * auto-analysis (as here), a dynamically linked `__cxa_pure_virtual` is a bare PLT entry.
     */
    @ParameterizedTest
    @MethodSource("hellos")
    fun `a class with a pure virtual slot is abstract`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)
        val pure = program.symbolTable.getSymbols("__cxa_pure_virtual").toList() +
            program.symbolTable.getSymbols("__pure_virtual").toList()
        if (pure.any { !it.isExternal && program.functionManager.getFunctionAt(it.address)?.isThunk == false }) {
            hierarchy.cls("Shape").isAbstract.mustBeTrue("Shape declares area() = 0")
        }
        hierarchy.cls("Circle").isAbstract.mustBeFalse()
    }

    @ParameterizedTest
    @MethodSource("hellos")
    fun `the tree files classes by namespace and expands each into its bases`(fixture: String) {
        load(fixture)
        val root = ClassTreeRoot(program.name, ClassHierarchy.of(program))
        val diamond = root.children.single { it.name == "Diamond" }
        diamond.children.filterIsInstance<ClassNode>().map(GTreeNode::getName) mustBe listOf("Left", "Right", "Named")
        diamond.children.first().children.map(GTreeNode::getName) mustBe listOf("virtual Base")
        val right = diamond.children.filterIsInstance<ClassNode>()[1]
        ("at offset 0x" in right.toolTip).mustBeTrue(right.toolTip)
        diamond.children.first().children.single().isLeaf.mustBeTrue()
        "virtual base class" mustBeIn diamond.children.first().children.single().toolTip
    }

    @ParameterizedTest
    @MethodSource("hellos")
    fun `a dropped class becomes the child of the class it is dropped on, never its own base`(fixture: String) {
        load(fixture)
        val h = ClassHierarchy.of(program)
        val (shape, circle, named) = listOf("Shape", "Circle", "Named").map { h.cls(it) }
        val (left, diamond) = listOf("Left", "Diamond").map { h.cls(it) }
        val shapeClause = circle.bases.single()
        fun refusal(plan: () -> Drop) = plan().error

        // Bases below: Circle dropped on Shape would make Shape derive from what derives from it.
        refusal { h.planDrop(owner = shape, base = circle, removedFrom = null, edge = null) } mustBe
            "Circle derives from Shape: drop it on the root or a common base first"
        refusal { h.planDrop(owner = circle, base = shape, removedFrom = null, edge = null) } mustBe
            "Circle already derives from Shape"
        // Left moved from under Diamond to under Circle: Diamond loses it, Circle gains it.
        val leftClause = diamond.bases.first { it.targetId == left.id }
        h.planDrop(owner = circle, base = left, removedFrom = diamond, edge = leftClause).edits mustBe listOf(
            BaseEdit(diamond, leftClause, null),
            BaseEdit(circle, null, left),
        )

        // Derived below: Circle moved from under Shape to under Named swaps its base in place; copied, adds one.
        h.planDrop(owner = circle, base = named, removedFrom = circle, edge = shapeClause).edits mustBe
            listOf(BaseEdit(circle, shapeClause, named))
        h.planDrop(owner = circle, base = named, removedFrom = null, edge = shapeClause).edits mustBe
            listOf(BaseEdit(circle, null, named))
        // On the root, it only leaves.
        h.planDrop(owner = circle, base = null, removedFrom = circle, edge = shapeClause).edits mustBe
            listOf(BaseEdit(circle, shapeClause, null))
        refusal { h.planDrop(owner = shape, base = null, removedFrom = null, edge = null) } mustBe
            "Shape has no base here to remove"
    }

    @ParameterizedTest
    @MethodSource("hellos")
    fun `editing a base's attributes respells its clause in place`(fixture: String) {
        load(fixture)
        val h = ClassHierarchy.of(program)
        val (shape, circle, named) = listOf("Shape", "Circle", "Named").map { h.cls(it) }
        val shapeClause = circle.bases.single()
        val edit = h.reclause(circle, shapeClause)!!
        edit mustBe BaseEdit(circle, shapeClause, shape)
        edit.isReclause.mustBeTrue()
        val clause = shapeClause.copy(isVirtual = true, access = Access.PROTECTED)
        edit.bases(clause) mustBe listOf(clause)
        // A clause the class doesn't hold, or one naming no class of the program's, has nothing to edit.
        h.reclause(named, shapeClause).mustBeNull()
        h.reclause(circle, shapeClause.copy(targetId = null)).mustBeNull()
    }

    @ParameterizedTest
    @MethodSource("hellos")
    fun `inverted, a basal class expands into the classes derived from it, each under every base`(fixture: String) {
        load(fixture)
        val root =
            ClassTreeRoot(program.name, ClassHierarchy.of(program), memberKinds = emptySet(), inverted = true)
        root.children.none {
            it.name == "Circle" || it.name == "Diamond"
        }.mustBeTrue("${root.children.map { it.name }}")
        root.children.single { it.name == "Shape" }.children.map { it.name } mustBe listOf("Circle", "Rect")
        // Diamond derives from Left, Right and Named, Label from Rect and Named: each shows under each.
        root.children.single { it.name == "Named" }.children.map { it.name } mustBe listOf("Diamond", "Label")
        val base = root.children.singleOrNull { it.name == "Base" }
        val left = (base?.children?.single { it.name.startsWith("Left") } ?: root.children.single { it.name == "Left" })
        if (base != null) {
            left.name mustBe "Left (virtual)"
            "derives virtually" mustBeIn left.toolTip
        }
        left.children.map { it.name } mustBe listOf("Diamond")
    }

    /** What the window's action context hands the symbol actions: a member's symbol, a class's namespace's. */
    @ParameterizedTest
    @MethodSource("hellos")
    fun `each member and class finds its symbol again`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)
        val symtab = program.symbolTable
        for (cls in hierarchy.classes) {
            symtab.getSymbol(cls.id)?.name mustBe cls.name
            for (m in cls.members) {
                val sym = symtab.getSymbol(m.symbolId ?: fail("no symbol id for ${cls.qualifiedName}::${m.name}"))
                    ?: fail("no symbol for ${cls.qualifiedName}::${m.name}")
                // A construction vtable's label, `<Base>-in-<Class>::<label>`, from that namespace beside the class.
                val table = sym.parentNamespace.name.takeIf {
                    m.kind == MemberKind.CONSTRUCTION_VTABLE || m.kind == MemberKind.CONSTRUCTION_VFTABLE
                }
                (sym.name to sym.address) mustBe ((table?.let { m.name.removePrefix("$it::") } ?: m.name) to m.address)
                // An import, from the class's namespace under its library.
                when {
                    table != null -> sym.parentNamespace.path mustBe cls.path.dropLast(1) + table
                    m.library != null -> sym.parentNamespace.path mustBe cls.path
                    else -> sym.parentNamespace.id mustBe cls.id
                }
            }
        }
    }

    @ParameterizedTest
    @MethodSource("hellos")
    fun `the hierarchy serializes`(fixture: String) {
        load(fixture)
        val json = Json.encodeToString(ClassHierarchy.of(program))
        "\"Diamond\"" mustBeIn json
    }

    /** What keeps a selection through the filter: the tree finds a filtered node again by equals. */
    @ParameterizedTest
    @MethodSource("hellos")
    fun `a node equals its filtered clone and nothing else`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)
        val root = ClassTreeRoot(program.name, hierarchy).apply { loadAll(TaskMonitor.DUMMY) }
        val all = object : GTreeFilter {
            override fun acceptsNode(node: GTreeNode) = true
            override fun showFilterMatches() = true
        }
        val filtered = root.filter(all, TaskMonitor.DUMMY)
        val left = steps(root.children.single { it.name == "Diamond" }.children.first())
        val member = steps(root.children.single { it.name == "Circle" }.children.first { it is MemberNode })
        for (path in listOf(left, member)) {
            filtered.find(path) mustBe root.find(path)
            (ClassTreeRoot(program.name, hierarchy).find(path) == root.find(path)).mustBeFalse()
        }
    }

    /** What Navigate on Incoming selects for a location: the member there, under the class that lists it. */
    @ParameterizedTest
    @MethodSource("hellos")
    fun `an address finds its member's node, inverted too`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)
        for (inverted in listOf(false, true)) {
            val root = ClassTreeRoot(program.name, hierarchy, inverted = inverted)
            for (name in listOf("Circle", "Diamond")) {
                val cls = hierarchy.cls(name)
                val member = cls.members.first { it.kind == MemberKind.FUNCTION }
                val node =
                    root.nodeAt(listOf(member.address)) as? MemberNode ?: fail("$name: no node at ${member.address}")
                node.member mustBe member
                node.listingClass?.info?.id mustBe cls.id
            }
            root.nodeAt(listOf(program.addressFactory.defaultAddressSpace.getAddress(0xffffffffL))) mustBe null
        }
    }

    @ParameterizedTest
    @MethodSource("hellos")
    fun `a class's RTTI goes in one group, its whole vtable among it`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)
        val circle = hierarchy.cls("Circle")
        val typeInfo = circle.members.filter {
            it.kind in TABLES_AND_RTTI && it.kind != MemberKind.VFTABLE
        }
        val node = ClassTreeRoot(program.name, hierarchy).children.single { it.name == "Circle" } as ClassNode
        val groups = node.children.filterIsInstance<RttiNode>()
        if (typeInfo.isEmpty()) {
            groups mustBe emptyList()
            return
        }
        groups.single().members().map { (it as MemberNode).member } mustBe typeInfo
        node.children.filterIsInstance<MemberNode>().none { it.member in typeInfo }.mustBeTrue()
        val root = ClassTreeRoot(program.name, hierarchy)
        (root.nodeAt(listOf(typeInfo.first().address)) as? MemberNode)?.member mustBe typeInfo.first()
    }

    /**
     * `Both : Up, Down`, each `: virtual Core`: its VTT holds its vtable, a sub-VTT for each of `Up` and `Down`
     * (its construction vtable, then `Core` in it), then `Core` and `Down` in `Both`.
     */
    @ParameterizedTest
    @MethodSource("hellos")
    fun `a VTT's node holds its words, each sub-VTT's under its own`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)
        val vtt = hierarchy.cls("Both").members.singleOrNull { it.kind == MemberKind.VTT }
            ?: return assumeTrue(false, "no VTT")
        fun GTreeNode.shape(): Any = if (isLeaf) name else name to children.map { it.shape() }
        val node = ClassTreeRoot(program.name, hierarchy).nodeAt(listOf(vtt.address)) as MemberNode
        node.children.map { it.shape() } mustBe listOf(
            "[0] vtable",
            "sub-VTT for Up" to listOf("[1] construction vtable", "[2] vptr for Core"),
            "sub-VTT for Down" to listOf("[3] construction vtable", "[4] vptr for Core"),
            "[5] vptr for Core",
            "[6] vptr for Down",
        )
        vtt.vtt.map { it.target } mustBe vtt.vtt.map { program.pointerAt(it.address) }
    }

    @ParameterizedTest
    @MethodSource("hellos")
    fun `a class lists its classes, nested classes, vftables, RTTI, functions, then labels`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)
        fun rank(n: GTreeNode, cls: ClassNode): Int = when {
            n is ClassNode && n.edge == null -> 1

            n is ClassNode -> 0

            n is VftableNode || (n is MemberNode && n.member.kind == MemberKind.VFTABLE) -> when {
                n.name == ClassNaming.VFTABLE -> 2
                n.name.startsWith(ClassNaming.INTERNAL_PREFIX) -> 4
                else -> 3
            }

            n is RttiNode -> 5

            n is MemberNode && n.member.kind == MemberKind.LABEL -> 7

            n is MemberNode -> 6

            else -> fail("unexpected ${n.name} under ${cls.name}")
        }
        for (inverted in listOf(false, true)) {
            val root = ClassTreeRoot(program.name, hierarchy, inverted = inverted)
            for (c in hierarchy.classes) {
                val node = root.nodeOf(c) ?: continue
                val ranks = node.children.map { rank(it, node) }
                ranks mustBe ranks.sorted()
            }
        }
    }

    @ParameterizedTest
    @MethodSource("describedHellos")
    fun `each class lists the bases its debug info gives, virtual ones marked`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)

        val diamond = hierarchy.cls("Diamond")
        diamond.origin mustBe Origin.described(debugInfo)
        diamond.baseSpelling() mustBe listOf("public Left", "public Right", "public Named")
        diamond.bases.all { hierarchy[it] != null }.mustBeTrue("Diamond's bases resolve to classes: ${diamond.bases}")
        // Laid one after another from the start; a virtual base has no fixed place.
        val offsets = diamond.bases.map { it.offset }
        offsets.first() mustBe 0L
        offsets.zipWithNext().all { (a, b) -> a != null && b != null && a < b }.mustBeTrue("increasing: $offsets")
        hierarchy.cls("Left").bases.single().offset mustBe null

        for (side in listOf("Left", "Right")) hierarchy.cls(side).baseSpelling() mustBe listOf("virtual public Base")
        hierarchy.cls("Circle").bases.map { hierarchy[it]?.qualifiedName to it.access } mustBe
            listOf("Shape" to Access.PUBLIC)
        // `Base` has no member functions, so gcc ≥ 4.1 emits no typeinfo for it, and the base may be only a name.
        hierarchy[hierarchy.cls("Left").bases.single()]?.qualifiedName mustBeIn setOf(null, "Base")
    }

    @ParameterizedTest
    @MethodSource("describedHellos")
    fun `renaming a class renames its structors, structs and what derived classes name after it`(fixture: String) {
        load(fixture)
        val before = ClassHierarchy.of(program)
        val dtm = program.dataTypeManager
        val shape = before.cls("Shape")
        val selfBases = dtm.allDataTypes.asSequence().count {
            it.name == "Shape" && "!internal" in it.categoryPath.path
        }
        val vftables = dtm.allDataTypes.asSequence().filter { it.name.startsWith("Shape_vftable") }.count()
        val runs = dtm.allDataTypes.asSequence().count { it.name.startsWith("Shape_fields_") }
        val left = before.cls("Left")
        val diamondStruct = { program.dataTypeManager.getDataType(before.cls("Diamond").structId!!) as Structure }
        val leftField = diamondStruct().definedComponents.any { it.fieldName == "_base_Left" }

        program.runTransaction("rename") {
            warningsOf { program.renameClass(before, shape, "Figure", it, TaskMonitor.DUMMY) } mustBe emptyList()
            warningsOf { program.renameClass(before, left, "Port", it, TaskMonitor.DUMMY) } mustBe emptyList()
        }

        val after = ClassHierarchy.of(program)
        val figure = after.cls("Figure")
        figure.id mustBe shape.id
        figure.origin mustBe Origin.described(debugInfo)
        figure.members.filter { it.kind == MemberKind.FUNCTION }.map { it.name }.toSet()
            .containsAll(setOf("Figure", "~Figure")).mustBeTrue("${figure.members.map { it.name }}")
        figure.members.none { it.name == "Shape" || it.name == "~Shape" }.mustBeTrue()
        dtm.getDataType(figure.structId!!).name mustBe "Figure"
        dtm.allDataTypes.asSequence().count { it.name.startsWith("Figure_vftable") } mustBe vftables
        dtm.allDataTypes.asSequence().none { it.name.startsWith("Shape_vftable") }.mustBeTrue()
        dtm.allDataTypes.asSequence().none { it.name.startsWith("Shape_fields_") }.mustBeTrue()
        dtm.allDataTypes.asSequence().count { it.name.startsWith("Figure_fields_") } mustBe runs
        dtm.allDataTypes.asSequence().none { it.name == "Shape" && "!internal" in it.categoryPath.path }.mustBeTrue()
        dtm.allDataTypes.asSequence().count { it.name == "Figure" && "!internal" in it.categoryPath.path } mustBe
            selfBases
        after.cls("Circle").baseSpelling() mustBe listOf("public Figure")
        // Diamond's base field and vftable label for Left follow it.
        val fields = diamondStruct().definedComponents.map { it.fieldName }
        ("_base_Left" in fields).mustBeFalse()
        ("_base_Port" in fields) mustBe leftField
        after.cls("Diamond").members.none { it.name == "vftable_for_Left" }.mustBeTrue()
    }

    @ParameterizedTest
    @MethodSource("describedHellos")
    fun `a member dropped on a class moves into its namespace`(fixture: String) {
        load(fixture)
        val h = ClassHierarchy.of(program)
        val (circle, named) = listOf("Circle", "Named").map { h.cls(it) }
        val area = circle.members.single { it.name == "area" && it.kind == MemberKind.FUNCTION }

        program.memberSource(area) mustBe debugInfo
        area.isMovable.mustBeTrue()
        // A vtable's or typeinfo's label names its class, so it doesn't drag.
        circle.members.filter { it.kind in TABLES_AND_RTTI }.none { it.isMovable }
            .mustBeTrue()
        program.runTransaction("move") { program.moveMember(area, named) }

        val after = ClassHierarchy.of(program)
        after.cls("Named").members.any { it.name == "area" && it.address == area.address }.mustBeTrue()
        after.cls("Circle").members.none { it.name == "area" }.mustBeTrue()
    }

    /** A function's mangled label, or a static member's second one, isn't a member of its own. */
    @ParameterizedTest
    @MethodSource("describedHellos")
    fun `a label spelling again a member it sits on is left out, and shown in its tooltip`(fixture: String) {
        load(fixture)
        val before = ClassHierarchy.of(program)
        val area = before.cls("Circle").members.single { it.name == "area" && it.kind == MemberKind.FUNCTION }
        val count = before.cls("Shape").members.singleOrNull { it.name == "count" && it.kind == MemberKind.LABEL }
        assumeTrue(count != null, "$fixture lists no Shape::count")
        val st = program.symbolTable
        fun ns(cls: String) = st.getSymbol(before.cls(cls).id).`object` as GhidraClass
        program.runTransaction("labels") {
            st.createLabel(area.address, "_ZNK6Circle4areaEv", ns("Circle"), SourceType.IMPORTED)
            st.createLabel(count!!.address, "_ZN5Shape5countE", ns("Shape"), SourceType.IMPORTED)
        }

        val after = ClassHierarchy.of(program)
        val circle = after.cls("Circle").members
        circle.none { it.name == "_ZNK6Circle4areaEv" }.mustBeTrue("${circle.map { it.label }}")
        val shown = circle.single { it.name == "area" && it.kind == MemberKind.FUNCTION }
        ("_ZNK6Circle4areaEv" in shown.aliases).mustBeTrue("${shown.aliases}")
        ("_ZNK6Circle4areaEv" in MemberNode(shown).toolTip).mustBeTrue()
        val shape = after.cls("Shape").members.filter { it.kind == MemberKind.LABEL && it.address == count!!.address }
        shape.map { it.name } mustBe listOf("count")
        ("_ZN5Shape5countE" in shape.single().aliases).mustBeTrue("${shape.single().aliases}")
    }

    /** What [replaceRoot] carries over: a path by names, found again in the rebuilt tree. */
    @ParameterizedTest
    @MethodSource("describedHellos")
    fun `a path in the tree is found again after a rebuild for a renamed member`(fixture: String) {
        load(fixture)
        val before = ClassTreeRoot(program.name, ClassHierarchy.of(program))
        val left = before.children.single { it.name == "Diamond" }.children.first()
        val circle = before.children.single { it.name == "Circle" }
        val leftSteps = steps(left)
        val circleSteps = steps(circle)
        leftSteps mustBe listOf("Diamond" to 0, "Left" to 0)

        val name = program.functionManager.getFunctions(true)
            .first { it.name == "name" && it.parentNamespace.name == "Circle" }
        program.runTransaction { name.setName("label", SourceType.USER_DEFINED) }
        val after = ClassTreeRoot(program.name, ClassHierarchy.of(program))

        steps(after.find(leftSteps) ?: fail("Diamond/Left is gone")) mustBe leftSteps
        val rebuilt = after.find(circleSteps) ?: fail("Circle is gone")
        (rebuilt as ClassNode).memberNodes().map { it.name }.let { names ->
            ("label" in names).mustBeTrue("$names")
            ("name" in names).mustBeFalse()
        }
    }

    /**
     * [VirtualSlots] finds a table's slots by its ABI, laid or not. `name` is declared by `Shape`, overridden by
     * `Circle`, inherited by `Rect` and `Label`: every one of their tables' slot for it implements it.
     */
    @ParameterizedTest
    @MethodSource("describedHellos")
    fun `every class's table slot for a virtual function implements it, laid as a struct or not`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)
        VirtualSlots(program, hierarchy).apply {
            val name = hierarchy.cls("Shape").members.first { it.name == "name" }
            val func = program.functionManager.getFunctionAt(name.address)
            val implementing = func.implementingSlots().toSet()
            val holders = hierarchy.classes.filter { c -> c.slots.any { it in implementing } }.map { it.name }
            holders.containsAll(listOf("Shape", "Circle", "Rect", "Label")).mustBeTrue("holders: $holders")
        }
    }

    /**
     * `Rect` overrides `area` but not `name`, `Label` neither `name` nor `perim`: their tables hold
     * `Shape::name` and `Rect::perim`, listed as inherited. Their own functions and `Shape`'s pure `area`
     * never are; the tree lists the inherited ones only once asked, muted among the class's own.
     */
    @ParameterizedTest
    @MethodSource("describedHellos")
    fun `the slots a class leaves to its bases are listed as inherited`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)
        fun inherited(name: String) = hierarchy.cls(name).inherited.map { it.label }

        "Shape::name" mustBeIn inherited("Rect")
        for (label in listOf("Shape::name", "Rect::perim")) label mustBeIn inherited("Label")
        inherited("Shape") mustBe emptyList()
        for (cls in hierarchy.classes) {
            for (slot in cls.inherited) {
                slot.ownerPath mustNotBe cls.path
                ("pure" !in slot.name).mustBeTrue("${cls.qualifiedName}: ${slot.label}")
            }
            cls.inherited.map { it.address }.distinct().size mustBe cls.inherited.size
        }

        // Its members, those under its vftables and their bases' groups too, in tree order.
        fun GTreeNode.flat(): List<GTreeNode> =
            children.flatMap { listOf(it) + if (it is VftableNode || it is BaseSlotsNode) it.flat() else emptyList() }
        fun labelChildren(show: Boolean) = ClassTreeRoot(program.name, hierarchy, showInherited = show)
            .children.single { it.name == "Label" }.flat()
        labelChildren(false).none { it is InheritedSlotNode }.mustBeTrue("hidden by default")
        val shown = labelChildren(true)
        shown.filterIsInstance<InheritedSlotNode>().map { it.name }.containsAll(listOf("Shape::name", "Rect::perim"))
            .mustBeTrue("shown: ${shown.map { it.name }}")
        // By slot among the class's own virtual functions.
        val names = shown.map { it.name }
        val order = listOf("area", "Shape::name", "Rect::perim").map(names::indexOf)
        (order.all { it >= 0 } && order == order.sorted()).mustBeTrue("by slot: $names")
        // Go to Base Method: the slot's function among its own class's members.
        val name = shown.filterIsInstance<InheritedSlotNode>().first { it.name == "Shape::name" }
        val base = ClassTreeRoot(program.name, hierarchy, showInherited = true).nodeAt(listOf(name.inherited.address))
        (base as? MemberNode)?.listingClass?.info?.qualifiedName mustBe "Shape"
    }

    @ParameterizedTest
    @MethodSource("describedHellos")
    fun `grouped, a class's virtual slots go under their vftable, by the base that declares each`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)
        fun names(nodes: List<GTreeNode>) = nodes.map { it.name }
        fun classNode(name: String) = ClassTreeRoot(program.name, hierarchy, showInherited = true).children.single {
            it.name == name
        } as ClassNode

        // Label : Rect : Shape. Its primary table holds Shape's slots, its override of area among them,
        // then Rect's perim, which it inherits.
        val label = classNode("Label")
        val tables = label.children.filterIsInstance<VftableNode>()
        val primary = tables.firstOrNull { t -> t.children.any { it is BaseSlotsNode && it.name == "from Rect" } }
            ?: fail("no table with Rect's slots: ${tables.map { it.name to names(it.children) }}")
        val byBase = primary.children.filterIsInstance<BaseSlotsNode>().associate { it.name to names(it.children) }
        listOf("area", "Shape::name").forEach {
            it mustBeIn byBase["from Shape"].orEmpty()
        }
        "Rect::perim" mustBeIn byBase["from Rect"].orEmpty()
        // Shape's slots first, in slot order.
        names(primary.children).let { (it.indexOf("from Shape") < it.indexOf("from Rect")).mustBeTrue("$it") }
        // Each base's group goes to where its first slot is in the table: Rect's at perim's, after Shape's.
        val groups = primary.children.filterIsInstance<BaseSlotsNode>().associateBy { it.name }
        val perim = hierarchy.cls("Label").inherited.single { it.name == "perim" }.entry ?: fail("perim has no slot")
        groups.getValue("from Rect").entry mustBe perim
        (groups.getValue("from Shape").entry ?: fail("Shape's group has no slot") < perim).mustBeTrue()
        // Nothing slotted is left directly under the class, and its other members still are.
        val loose = label.children.filter { n ->
            n is InheritedSlotNode || (n is MemberNode && n !is VftableNode && n.member.slot != null)
        }
        loose mustBe emptyList()
        label.memberNodes().map { it.member }.toSet() mustBe hierarchy.cls("Label").members.toSet()

        // Rect's own perim is new: straight under its one table, which opens with it, after Shape's slots.
        val rect = classNode("Rect").loneVftable() ?: fail("Rect has one vftable")
        names(rect.children).let { (it.indexOf("from Shape") in 0 until it.indexOf("perim")).mustBeTrue("$it") }

        // Found again under the grouping, and the class still lists it.
        val ownPerim = hierarchy.cls("Rect").members.first { it.name == "perim" }
        val root = ClassTreeRoot(program.name, hierarchy)
        (root.nodeAt(listOf(ownPerim.address)) as? MemberNode)?.member mustBe ownPerim
    }

    @ParameterizedTest
    @MethodSource("describedHellos")
    fun `a class lists its functions and labels, its vtable first`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)
        val circle = hierarchy.cls("Circle").members
        circle.first().kind mustBe MemberKind.VFTABLE
        circle.single { it.name == "name" }.kind mustBe MemberKind.FUNCTION
        // A static data member is a label, with the debug info's attributes, mangled or not.
        val count = hierarchy.cls("Shape").members.single { it.name == "count" }
        count.kind mustBe MemberKind.LABEL
        count.attrs mustBe MemberAttrs(Access.PUBLIC, VirtKind.STATIC, source = SourceType.IMPORTED)
        circle.single { it.name == "name" }.attrs mustBe
            MemberAttrs(Access.PUBLIC, VirtKind.VIRTUAL, isConst = true, source = SourceType.IMPORTED)
        // Only an overloaded function spells its parameters.
        circle.single { it.name == "name" }.label mustBe "name"
        for (m in hierarchy.classes.flatMap { it.members }.filter { it.isOverloaded }) {
            m.label.startsWith(m.name + "(").mustBeTrue("${m.label} spells its parameters")
            ("this" in m.label).mustBeFalse()
        }
        // gcc 2.x: a destructor's `int __in_chrg` is no more the source's than `this`, and 2.95's
        // `__thunk_16__._7Diamond` is a thunk.
        val diamond = hierarchy.cls("Diamond").members.filter { it.name == "~Diamond" }
        diamond.all { it.label.substringBefore(" [") in setOf("~Diamond", "~Diamond()") }
            .mustBeTrue("${diamond.map { it.label }}")
        // gcc >= 3 emits it once per variant, which its linkage name says; gcc 2.x once, with `__in_chrg`.
        val variants = diamond.flatMap { it.variants }
        if (fixture in setOf("hello_elf_gcc272", "hello_elf_gcc295")) {
            variants mustBe emptyList()
        } else {
            variants.isNotEmpty().mustBeTrue("${diamond.map { it.label }}")
            variants.all { it.code.startsWith("D") }.mustBeTrue("$variants")
        }
        if (fixture == "hello_elf_gcc295") diamond.count { it.kind == MemberKind.THUNK } mustBe 1

        // The members straight under a class, and its RTTI under its group.
        fun GTreeNode.listed() = (children + children.filterIsInstance<RttiNode>().flatMap { it.members() })
            .filterIsInstance<MemberNode>().map { it.member }.toSet()
        val node = ClassTreeRoot(program.name, hierarchy).children.single { it.name == "Circle" }
        node.children.first().name mustBe "Shape"
        // Its virtual functions under its vftable, the rest in its order.
        (node as ClassNode).memberNodes().map { it.member }.toSet() mustBe circle.toSet()
        node.listed() mustBe circle.filter { it.slot == null }.toSet()
        // Under a base, a class shows only its own bases.
        node.children.first().children.none { it is MemberNode }.mustBeTrue()
        ClassTreeRoot(program.name, hierarchy, memberKinds = emptySet()).children.single { it.name == "Circle" }
            .children.none { it is MemberNode }.mustBeTrue()
        // Only the kinds shown: here its tables and RTTI, not its functions.
        ClassTreeRoot(program.name, hierarchy, memberKinds = TABLES_AND_RTTI)
            .children.single { it.name == "Circle" }.listed() mustBe
            circle.filter { it.kind in TABLES_AND_RTTI }.toSet()
    }

    @ParameterizedTest
    @MethodSource("describedHellos")
    fun `a virtual function goes to the base function it overrides`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)
        val circle = hierarchy.cls("Circle")
        val shape = hierarchy.cls("Shape")
        fun ClassHierarchy.ClassView.function(name: String) =
            members.single { it.name == name && it.kind == MemberKind.FUNCTION }

        hierarchy.overridden(circle, circle.function("name")) mustBe shape.function("name")
        // Shape's own is the first declaration, and a pure virtual has no function to go to.
        hierarchy.overridden(shape, shape.function("name")) mustBe null
        hierarchy.overridden(circle, circle.function("area")) mustBe null
        // A destructor overrides its base's: the same variant when the base emitted it, else another.
        val named = hierarchy.cls("Named")
        val diamond = hierarchy.cls("Diamond")
        for (dtor in diamond.members.filter { it.name == "~Diamond" && it.kind == MemberKind.FUNCTION }) {
            val base = hierarchy.overridden(diamond, dtor)
            base?.name mustBe "~Named"
            (base in named.members).mustBeTrue("${base?.label} is Named's")
            val sameVariant = named.members.filter { it.name == "~Named" }
                .firstOrNull { it.variants.any(dtor.variants::contains) }
            if (sameVariant != null) base mustBe sameVariant
        }
    }

    @ParameterizedTest
    @MethodSource("describedHellos")
    fun `bases set by hand stand over the debug info's, placed in the struct at their offset`(fixture: String) {
        load(fixture)
        val h = ClassHierarchy.of(program)
        val (circle, named) = listOf("Circle", "Named").map { h.cls(it) }
        val edit = h.planDrop(owner = circle, base = named, removedFrom = null, edge = null).edits.single()
        val clause = ClassHierarchy.BaseRef("Named", named.id, false, Access.PROTECTED, null)
        val struct = { program.dataTypeManager.getDataType(circle.structId!!) as Structure }
        val end = struct().length

        program.overwrittenBy(circle, named, 0).isNotEmpty().mustBeTrue("Circle's own fields start at 0")
        program.overwrittenBy(circle, named, end) mustBe emptyList()
        program.runTransaction("edit") {
            program.setBases(circle, edit.bases(clause))
            val placed = warningsOf { program.placeBase(circle, named, end, isVirtual = false, baseCount = 2, it) }
            placed mustBe emptyList()
        }

        val after = ClassHierarchy.of(program).cls("Circle")
        after.origin mustBe circle.origin
        after.basesEdited.mustBeTrue()
        after.baseSpelling() mustBe listOf("public Shape", "protected Named")
        val field = struct().getComponentContaining(end)
        field.offset mustBe end
        field.fieldName mustBe "_base_Named"
        field.dataType.isEquivalent(program.embeddingOf(named)).mustBeTrue("${field.dataType}")
        // The lone base field it had takes its base's name, now there are two.
        struct().definedComponents.none { it.fieldName == "_base_" }.mustBeTrue()
    }

    @ParameterizedTest
    @MethodSource("describedHellos")
    fun `a class moved into a namespace takes its vftables, categories and struct along`(fixture: String) {
        load(fixture)
        val h = ClassHierarchy.of(program)
        val circle = h.cls("Circle")
        val dtm = program.dataTypeManager
        fun tablesAt(path: List<String>) =
            dtm.getCategory(ClassNaming.vftableCategory(path))?.dataTypes.orEmpty().map { it.name }.toSet()
        val vftables = tablesAt(listOf("Circle"))
        val shapeTables = dtm.getCategory(ClassNaming.vftableCategory(listOf("Shape")))?.dataTypes.orEmpty().size
        val ns = { program.symbolTable.getSymbol(circle.id).`object` as GhidraClass }
        fun foundStruct() = VariableUtilities.findExistingClassStruct(ns(), dtm)?.let(dtm::getID)

        checkNamespaceMove(listOf("Circle"), emptyList()) mustBe "Circle is already there"
        checkNamespaceMove(listOf("geo"), listOf("geo", "inner")) mustBe "a namespace can't move into itself"
        checkNamespaceMove(listOf("Circle"), listOf("geo")) mustBe null

        val geo = program.runTransaction("namespace") {
            program.symbolTable.createNameSpace(null, "geo", SourceType.USER_DEFINED)
        }
        fun relocate(moved: Namespace, parent: Namespace, name: String = moved.name) = program.runTransaction("move") {
            warningsOf { program.relocateNamespace(moved, parent, it, TaskMonitor.DUMMY, name) }
        }
        relocate(ns(), geo) mustBe emptyList()
        fun check(path: List<String>) {
            val moved = ClassHierarchy.of(program)[circle.id]!!
            moved.path mustBe path
            moved.structId mustBe circle.structId
            foundStruct() mustBe circle.structId
            tablesAt(path) mustBe vftables
            if (vftables.isNotEmpty()) tablesAt(listOf("Circle")) mustBe emptySet()
            dtm.getCategory(ClassNaming.vftableCategory(listOf("Shape")))?.dataTypes.orEmpty().size mustBe shapeTables
        }
        check(listOf("geo", "Circle"))

        // In the tree, a class filed under its namespace and the namespace itself drop on the root.
        val moved = ClassHierarchy.of(program)
        val root = ClassTreeRoot(program.name, moved)
        val geoNode = root.children.single { it is NamespaceNode && it.name == "geo" }
        val circleNode = geoNode.children.single { it is ClassNode && it.name == "Circle" }
        moved.dropRefusal(circleNode, root, DnDConstants.ACTION_MOVE) mustBe null
        moved.dropRefusal(geoNode, root, DnDConstants.ACTION_MOVE) mustBe "geo is already there"
        moved.dropRefusal(circleNode, geoNode, DnDConstants.ACTION_MOVE) mustBe "geo::Circle is already there"
        // Onto another class, it becomes its base; a namespace can't go there.
        val namedNode = root.children.single { it is ClassNode && it.name == "Named" }
        moved.dropRefusal(circleNode, namedNode, DnDConstants.ACTION_MOVE) mustBe null
        moved.dropRefusal(geoNode, namedNode, DnDConstants.ACTION_MOVE) mustBe
            "a namespace only drops on another namespace or the root"

        relocate(geo, geo.parentNamespace, "shapes") mustBe emptyList()
        check(listOf("shapes", "Circle"))

        relocate(ns(), program.globalNamespace) mustBe emptyList()
        ClassHierarchy.of(program)[circle.id]!!.path mustBe listOf("Circle")
        foundStruct() mustBe circle.structId
    }

    protected companion object {
        val TABLES_AND_RTTI = setOf(MemberKind.VFTABLE, MemberKind.VTABLE, MemberKind.VTT, MemberKind.RTTI)
    }
}
