package ghicpp.gui

import docking.widgets.tree.GTreeNode
import ghicpp.Access
import ghicpp.ClassNaming
import ghicpp.MemberAttrs
import ghicpp.MemberAttrs.Companion.memberAttrs
import ghicpp.VirtKind
import ghicpp.hierarchy.*
import ghicpp.hierarchy.ClassHierarchy.MemberKind
import ghicpp.hierarchy.ClassHierarchy.Origin
import ghidra.program.model.data.Structure
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.VariableUtilities
import ghidra.program.model.symbol.SourceType
import ghidrakt.*
import ghidrakt.test.*
import ghistabs.integration.FeatureFixtureTest
import org.junit.jupiter.api.Assertions.fail
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.awt.dnd.DnDConstants

/**
 * The Class Hierarchy window's model over `features/hello.cc`, on every compiler that built it:
 *
 * ```
 * class Shape { virtual double area() const = 0; … };
 * class Circle : public Shape { … };
 * struct Left : virtual Base { int l; };
 * struct Right : virtual Base { int r; };
 * struct Diamond : Left, Right, Named { int d; };
 * ```
 *
 * The bases are the stabs' own, virtuality included, gcc 2.x as much as Itanium. ghicpp's
 * `ClassHierarchyIntegrationTest` checks the model over its own RTTI and DWARF analysis. These are the checks
 * the DWARF builds don't pass yet: a static data member's attributes, a destructor's override, a base placed
 * by hand in a struct the DWARF import packs, and a class struct found again after a namespace move. With
 * them stay the stabs import's own bases and origin, its class-pass option, and the empty-class check, whose
 * case only some stabs builds have. Four of ghicpp's checks run here on the gcc 2.x builds as well, since
 * their pure virtual stub, tables and typeinfo differ from Itanium's.
 */
@Tag("integration")
class ClassHierarchyStabsIntegrationTest : FeatureFixtureTest() {
    private fun ClassHierarchy.cls(name: String) = classes.singleOrNull { it.qualifiedName == name }
        ?: fail("no class $name in ${classes.map { it.qualifiedName }}")

    private fun ClassHierarchy.ClassView.baseSpelling() =
        bases.map { (if (it.isVirtual) "virtual " else "") + it.access?.name?.lowercase() + " " + it.name }

    @ParameterizedTest
    @MethodSource("hellos")
    fun `each class lists the bases its stab gives, virtual ones marked`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)

        val diamond = hierarchy.cls("Diamond")
        diamond.origin mustBe Origin.described("stabs")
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
        // `Base` has no member functions, so the stabs make it a plain struct, not a class: gcc ≥ 4.1
        // emits no typeinfo for it either, and the base is only a name.
        hierarchy[hierarchy.cls("Left").bases.single()]?.qualifiedName mustBeIn setOf(null, "Base")
    }

    @ParameterizedTest
    @MethodSource("hellos")
    fun `a class lists its functions and labels, its vtable first`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)
        val circle = hierarchy.cls("Circle").members
        circle.first().kind mustBe MemberKind.VFTABLE
        circle.single { it.name == "name" }.kind mustBe MemberKind.FUNCTION
        // A static data member is a label, with the stabs' attributes, mangled or not.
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
        fun GTreeNode.listed() = (children + children.filterIsInstance<RttiNode>().flatMap { it.children })
            .filterIsInstance<MemberNode>().map { it.member }.toSet()
        val node = ClassTreeRoot(program.name, hierarchy).children.single { it.name == "Circle" }
        node.children.first().name mustBe "Shape"
        // All its members, its RTTI in one group.
        (node as ClassNode).memberNodes().map { it.member }.toSet() mustBe circle.toSet()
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
    @MethodSource("hellos")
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
    @MethodSource("hellos")
    fun `bases set by hand stand over the stabs', placed in the struct at their offset`(fixture: String) {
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
            program.placeBase(circle, named, end, isVirtual = false, baseCount = 2) mustBe null
        }

        val after = ClassHierarchy.of(program).cls("Circle")
        after.origin mustBe Origin.described("stabs")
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
    @MethodSource("hellos")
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
        program.runTransaction("move") { program.relocateNamespace(ns(), geo) } mustBe emptyList()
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

        program.runTransaction("rename") { program.relocateNamespace(geo, geo.parentNamespace, "shapes") } mustBe
            emptyList()
        check(listOf("shapes", "Circle"))

        program.runTransaction("back") { program.relocateNamespace(ns(), program.globalNamespace) } mustBe emptyList()
        ClassHierarchy.of(program)[circle.id]!!.path mustBe listOf("Circle")
        foundStruct() mustBe circle.structId
    }

    /** `Builtins` is a plain struct whose implicit members g++ never emitted: hidden until asked for. */
    @ParameterizedTest
    @MethodSource("hellos")
    fun `an empty class is hidden unless shown`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)
        val plain = hierarchy.classes.singleOrNull { it.path == listOf("Builtins") }
        assumeTrue(plain != null, "$fixture builds no class for Builtins")
        hierarchy.isEmpty(plain!!).mustBeTrue("Builtins should be empty: $plain")
        hierarchy.isEmpty(hierarchy.classes.single { it.path == listOf("Diamond") }) mustBe false

        ClassTreeRoot(program.name, hierarchy).children.none { it.name == "Builtins" }.mustBeTrue()
        ClassTreeRoot(program.name, hierarchy, showEmpty = true).children.any { it.name == "Builtins" }
            .mustBeTrue()
    }

    @ParameterizedTest
    @MethodSource("hellos")
    fun `member attributes are recorded with the class pass off`(fixture: String) {
        load(fixture) { buildClasses = false }
        // Circle::name, by whichever symbol spells it: `_ZNK6Circle4nameEv`, `name__C6Circle`, demangled.
        val name = program.symbolTable.getAllSymbols(true).seq
            .filter { it.getName(true).let { n -> "Circle" in n && "name" in n } }
            .firstNotNullOfOrNull { program.memberAttrs(it.address) }
        name mustBe MemberAttrs(Access.PUBLIC, VirtKind.VIRTUAL, isConst = true, source = SourceType.IMPORTED)
    }

    /**
     * Read off the vftable's slots, so only where the pure slot's target is a function: with no
     * auto-analysis (as here), a dynamically linked `__cxa_pure_virtual` is a bare PLT entry.
     */
    @ParameterizedTest
    @MethodSource("gcc2Hellos")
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

    /** What the window's action context hands the symbol actions: a member's symbol, a class's namespace's. */
    @ParameterizedTest
    @MethodSource("gcc2Hellos")
    fun `each member and class finds its symbol again`(fixture: String) {
        load(fixture)
        val hierarchy = ClassHierarchy.of(program)
        val symtab = program.symbolTable
        for (cls in hierarchy.classes) {
            symtab.getSymbol(cls.id)?.name mustBe cls.name
            for (m in cls.members) {
                val sym = symtab.getSymbol(m.symbolId ?: fail("no symbol id for ${cls.qualifiedName}::${m.name}"))
                    ?: fail("no symbol for ${cls.qualifiedName}::${m.name}")
                (sym.name to sym.address) mustBe (m.name to m.address)
                // An import, from the class's namespace under its library.
                if (m.library == null) sym.parentNamespace.id mustBe cls.id
                if (m.library != null) sym.parentNamespace.path mustBe cls.path
            }
        }
    }

    @ParameterizedTest
    @MethodSource("gcc2Hellos")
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
    @MethodSource("gcc2Hellos")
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
        fun hellos() = stabsHellos()

        /** The gcc 2.x builds, which ghicpp's own analysis has no classes for, so its checks don't reach them. */
        @JvmStatic
        fun gcc2Hellos() = stabsHellos().filter { "_gcc2" in it }
    }
}
