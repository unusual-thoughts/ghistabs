package ghicpp.gui

import docking.widgets.tree.GTreeNode
import docking.widgets.tree.support.GTreeFilter
import ghicpp.Access
import ghicpp.ClassNaming
import ghicpp.HelloFixtureTest
import ghicpp.hierarchy.*
import ghicpp.hierarchy.ClassHierarchy.MemberKind
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.test.*
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.Assertions.fail
import org.junit.jupiter.api.Tag
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource

/**
 * The Class Hierarchy window's model over `features/hello.cc`, on every Itanium build with its RTTI:
 *
 * ```
 * class Shape { virtual double area() const = 0; … };
 * class Circle : public Shape { … };
 * struct Left : virtual Base { int l; };
 * struct Right : virtual Base { int r; };
 * struct Diamond : Left, Right, Named { int d; };
 * ```
 *
 * The classes and their bases come off the RTTI, through ghicpp's own analyzers.
 */
@Tag("integration")
class ClassHierarchyIntegrationTest : HelloFixtureTest() {
    private fun ClassHierarchy.cls(name: String) = classes.singleOrNull { it.qualifiedName == name }
        ?: fail("no class $name in ${classes.map { it.qualifiedName }}")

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
                val table = m.name.substringBeforeLast("::").takeIf { m.kind == MemberKind.CONSTRUCTION_VTABLE }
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
                (node.parent as ClassNode).info?.id mustBe cls.id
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
        groups.single().children.map { (it as MemberNode).member } mustBe typeInfo
        node.children.filterIsInstance<MemberNode>().none { it.member in typeInfo }.mustBeTrue()
        val root = ClassTreeRoot(program.name, hierarchy)
        (root.nodeAt(listOf(typeInfo.first().address)) as? MemberNode)?.member mustBe typeInfo.first()
    }

    @ParameterizedTest
    @MethodSource("hellos")
    fun `a class lists its classes, nested classes, vftables, RTTI, functions, then labels`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)
        fun rank(n: GTreeNode, cls: ClassNode): Int = when {
            n is ClassNode && n.edge == null -> 1

            n is ClassNode -> 0

            n is MemberNode && n.member.kind == MemberKind.VFTABLE -> when {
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

    companion object {
        private val TABLES_AND_RTTI = setOf(MemberKind.VFTABLE, MemberKind.VTABLE, MemberKind.VTT, MemberKind.RTTI)

        @JvmStatic
        fun hellos() = rttiHellos()
    }
}
