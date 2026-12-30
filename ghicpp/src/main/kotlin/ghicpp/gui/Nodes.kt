package ghicpp.gui

import docking.widgets.tree.GTreeLazyNode
import docking.widgets.tree.GTreeNode
import docking.widgets.tree.support.GTreeRenderer
import ghicpp.Access
import ghicpp.ClassNaming
import ghicpp.MemberAttrs
import ghicpp.VirtKind
import ghicpp.abi.itanium.VttWord
import ghicpp.hierarchy.ClassHierarchy
import ghicpp.hierarchy.ClassHierarchy.*
import ghicpp.hierarchy.VirtualSlot
import ghicpp.hierarchy.basesStated
import ghidra.program.model.address.Address
import ghidra.program.model.symbol.SourceType
import java.awt.Component
import javax.swing.Icon
import javax.swing.JTree

/**
 * The program's classes, filed by namespace, with their members of the [memberKinds] shown, and with
 * [showInherited] the slots their vftables fill with a base's function among them, and with [showUnfilled] those
 * no function fills. A class's virtual functions go under the vftable that holds them, by the base that first
 * declares each slot ([VftableNode], [BaseSlotsNode]). [inverted],
 * files only the basal classes, each expanding into the classes derived from it: a class with several
 * bases shows under each, and a virtual derivation is marked on the derived class.
 */
class ClassTreeRoot(
    private val programName: String,
    private val hierarchy: ClassHierarchy,
    val memberKinds: Set<MemberKind> = MemberKind.entries.toSet(),
    val inverted: Boolean = false,
    val showEmpty: Boolean = false,
    val showInherited: Boolean = false,
    val showUnfilled: Boolean = false,
) : GTreeNode() {
    init {
        val filed = (if (inverted) hierarchy.classes.filter(hierarchy::isBasal) else hierarchy.classes)
            .filter { showEmpty || !hierarchy.isEmpty(it) }
        val classNodes = filed.associate {
            it.path to ClassNode(hierarchy, it, inverted).also { n ->
                n.memberKinds = memberKinds
                n.showInherited = showInherited
                n.showUnfilled = showUnfilled
            }
        }
        val folders = mutableMapOf<List<String>, NamespaceNode>()
        val children = mutableMapOf<List<String>, MutableList<GTreeNode>>()

        // A namespace that is a class files what it holds as the class's nested classes.
        fun ensure(path: List<String>) {
            if (path.isEmpty() || path in classNodes || path in folders) return
            folders[path] = NamespaceNode(path)
            ensure(path.dropLast(1))
            children.getOrPut(path.dropLast(1)) { mutableListOf() } += folders.getValue(path)
        }
        for ((path, node) in classNodes) {
            ensure(path.dropLast(1))
            children.getOrPut(path.dropLast(1)) { mutableListOf() } += node
        }
        for ((path, kids) in children) {
            val sorted = kids.sortedWith(NODE_ORDER)
            when (val container = classNodes[path]) {
                null -> (folders[path] ?: this).setChildren(sorted)

                else -> {
                    sorted.filterIsInstance<ClassNode>().forEach { it.isNested = true }
                    container.nested += sorted
                }
            }
        }
    }

    override fun getName() = programName
    override fun getIcon(expanded: Boolean) = ROOT_ICON
    override fun getToolTip(): String? = null
    override fun isLeaf() = false

    /**
     * The node for the first of [addresses] the tree has: the member at it, else the class whose vtable
     * or typeinfo is there. Null when none is a class's.
     */
    fun nodeAt(addresses: List<Address>): GTreeNode? = addresses.firstNotNullOfOrNull { a ->
        hierarchy.classes.firstNotNullOfOrNull { c ->
            c.members.firstOrNull { it.address == a }?.let { m ->
                nodeOf(c)?.memberNodes()?.firstOrNull { it.member == m }
            }
        } ?: hierarchy.classes.firstOrNull { it.address == a }?.let(::nodeOf)
    }

    /**
     * The node of [cls] that lists its members: the one filed under its namespace, by name. Inverted,
     * that's under a basal class, so down from it through each class's first base it has a class for.
     */
    fun nodeOf(cls: ClassView): ClassNode? {
        val chain = generateSequence(cls) { c -> c.bases.firstNotNullOfOrNull { hierarchy[it] }.takeIf { inverted } }
            .toList().asReversed()
        var node: GTreeNode = this
        for (name in chain.first().path) {
            node = node.children.firstOrNull { n ->
                n.name == name && (n is NamespaceNode || (n is ClassNode && n.edge == null))
            } ?: return null
        }
        for (next in chain.drop(1)) {
            node = node.children.firstOrNull { it is ClassNode && it.info?.id == next.id } ?: return null
        }
        return node as? ClassNode
    }
}

/** A namespace that is not itself a class, at [path] (outermost first). */
class NamespaceNode(val path: List<String>) : GTreeNode() {
    override fun getName() = path.last()
    override fun getIcon(expanded: Boolean) = NAMESPACE_ICON
    override fun getToolTip(): String? = null
    override fun isLeaf() = false
}

/**
 * A class: [info] filed under its namespace, or reached by an [edge] from the class above it. Normally
 * that's a base, spelled the way the base clause does (`virtual protected Foo`), and a base the program
 * has no class for is a leaf. [inverted], it's a class derived from the one above, the clause's
 * virtuality and access after its name (`Left (virtual)`).
 */
class ClassNode private constructor(
    private val hierarchy: ClassHierarchy,
    val info: ClassView?,
    val edge: BaseRef?,
    private val inverted: Boolean,
) : GTreeLazyNode() {
    constructor(hierarchy: ClassHierarchy, info: ClassView, inverted: Boolean = false) :
        this(hierarchy, info, null, inverted)

    /** Classes declared inside this one; only a class filed under its namespace has them. */
    internal val nested = mutableListOf<GTreeNode>()

    private fun linked(): List<ClassNode> = if (inverted) {
        info?.let(hierarchy::derivedOf).orEmpty().map {
            ClassNode(hierarchy, it.cls, it.clause, true).also { n ->
                n.memberKinds = memberKinds
                n.showInherited = showInherited
                n.showUnfilled = showUnfilled
            }
        }
    } else {
        info?.bases.orEmpty().map { ClassNode(hierarchy, hierarchy[it], it, false) }
    }

    /** The kinds of member it lists, as its root shows them. */
    internal var memberKinds: Set<MemberKind> = MemberKind.entries.toSet()

    /** Whether it lists the slots a base's function fills, as its root shows them. */
    internal var showInherited = false

    /** Whether it lists the slots no function fills, as its root shows them. */
    internal var showUnfilled = false

    /** Its members' nodes, under its vftables' too: its bases and nested classes left out. */
    fun memberNodes(): List<MemberNode> {
        fun under(n: GTreeNode): List<MemberNode> = when (n) {
            is VftableNode -> listOf(n) + n.children.flatMap(::under)
            is RttiNode -> n.children.flatMap(::under)
            is ConstructionGroupNode -> n.children.flatMap(::under)
            is BaseSlotsNode -> n.children.flatMap(::under)
            is MemberNode -> listOf(n)
            else -> emptyList()
        }
        return children.flatMap(::under)
    }

    /** Its vftable, when it lists exactly one. */
    fun loneVftable(): VftableNode? = children.filterIsInstance<VftableNode>().singleOrNull()

    // Normally only the class filed under its namespace lists its members: under a base, they'd repeat.
    // Inverted, only the basal classes are filed, so every class lists them.
    private fun membersOf() = info?.members?.takeIf { edge == null || inverted }.orEmpty().filter {
        it.kind in memberKinds
    }

    private fun inheritedOf() = info?.inherited?.takeIf { showInherited && (edge == null || inverted) }.orEmpty()

    // Shown with the functions: a slot with no function is listed where its function would be.
    private fun unfilledOf() = info?.unfilled
        ?.takeIf { showUnfilled && (edge == null || inverted) && MemberKind.FUNCTION in memberKinds }.orEmpty()

    override fun generateChildren(): List<GTreeNode> =
        linked() + nested + bySlotTable(info, membersOf(), inheritedOf(), unfilledOf())

    private val qualifiers get() = edge?.let { e ->
        listOfNotNull("virtual".takeIf { e.isVirtual }, e.access?.takeIf { it != Access.PUBLIC }?.name?.lowercase())
    }.orEmpty()

    override fun getName(): String = when {
        edge == null -> info!!.name
        inverted -> info!!.qualifiedName + qualifiers.takeIf { it.isNotEmpty() }?.joinToString(" ", " (", ")").orEmpty()
        else -> (qualifiers + edge.name).joinToString(" ")
    }

    /** Set on a class filed under the class it's declared in. */
    internal var isNested = false

    private val kind get() = when {
        isNested -> ClassKind.NESTED
        edge?.isVirtual == true -> if (info?.isAbstract == true) ClassKind.VIRTUAL_ABSTRACT else ClassKind.VIRTUAL
        info?.isAbstract == true -> ClassKind.ABSTRACT
        else -> ClassKind.NORMAL
    }

    // A plain class shows where it comes from instead: orange for a library's, grey when its bases are guessed or
    // unknown. A base with no class in the program stays a plain class.
    override fun getIcon(expanded: Boolean): Icon = when {
        kind != ClassKind.NORMAL -> kind.icon
        info?.origin == Origin.LIBRARY -> LIBRARY_ICON
        info != null && !info.basesStated -> UNSOURCED_ICON
        else -> kind.icon
    }

    override fun getToolTip(): String = buildString {
        append("<html>")
        append(escape(info?.qualifiedName ?: edge?.name.orEmpty()))
        // The typedef shortening pass renamed its struct; the namespace keeps the long spelling.
        info?.structName?.takeIf { it != info.name }?.let { append("<br>shortened: ").append(escape(it)) }
        val bases = when {
            info?.basesEdited == true -> "bases set by hand"
            info?.origin?.baseSource == SourceType.ANALYSIS -> "bases inferred"
            info?.origin?.baseSource == SourceType.DEFAULT -> "bases unknown"
            else -> null
        }
        val origin =
            info?.origin?.let { "from ${it.source}" } ?: "no class built for it: a plain struct, or only declared"
        append("<br>").append(listOfNotNull(origin, bases).joinToString(": "))
        if (kind != ClassKind.NORMAL) append("<br>").append(if (inverted) kind.derivedLabel else kind.label)
        // Inverted, the clause is the derived class's: where that one holds the class above.
        edge?.offset?.let {
            append(if (inverted) "<br>holds it at 0x" else "<br>at offset 0x").append(it.toString(HEX))
        }
        when (edge?.source) {
            SourceType.ANALYSIS -> "inferred from the code"
            SourceType.USER_DEFINED -> "set by hand"
            else -> null
        }?.let { append("<br>base ").append(it) }
        info?.size?.let { append("<br>size 0x").append(it.toString(HEX)) }
        info?.vftable?.let { append("<br>vftable at ").append(it) }
        if (info?.vftable == null) info?.typeinfo?.let { append("<br>typeinfo at ").append(it) }
    }

    override fun isLeaf() =
        (if (inverted) info?.let(hierarchy::derivedOf).isNullOrEmpty() else info?.bases.isNullOrEmpty()) &&
            membersOf().isEmpty() && inheritedOf().isEmpty() && unfilledOf().isEmpty() && nested.isEmpty()

    // Two bases of one class can share a name (a direct and an indirect `Base`); never merge them. But
    // a node is its filtered clone, which the tree finds again by equals to keep it selected once the
    // filter is cleared.
    private val identity = Any()
    override fun equals(other: Any?) = other is ClassNode && other.identity === identity
    override fun hashCode() = identity.hashCode()
}

/**
 * A function or label of the class above it. Its icon's colour, and its text's ([color]), say its access
 * and virtuality, or that it is imported, and a `c`/`v` badge on the icon its cv-qualifiers ([icon]).
 */
open class MemberNode(val member: Member, private val shown: String = member.label) : GTreeNode() {
    init {
        if (member.vtt.isNotEmpty()) setChildren(member.vtt.withIndex().toList().vttNodes())
    }

    override fun getName() = shown
    override fun getIcon(expanded: Boolean): Icon = member.kind.icon(member.attrs, member.library != null)
    override fun getToolTip(): String = buildString {
        append("<html>").append(escape(member.signature ?: member.name))
        member.attrs?.describe()?.takeIf { it.isNotEmpty() }?.let { append("<br>").append(it) }
        member.slot?.let { append("<br>").append(escape(it.toString())) }
        member.library?.let { append("<br>imported from ").append(escape(it)) }
        member.aliases.forEach { append("<br>also ").append(escape(it)) }
        append("<br>at ").append(member.address)
    }

    override fun isLeaf() = member.vtt.isEmpty()

    // Overloads share a name: equal only to its own filtered clone, as a [ClassNode].
    private val identity = Any()
    override fun equals(other: Any?) = other is MemberNode && other.identity === identity
    override fun hashCode() = identity.hashCode()
}

/**
 * The nodes of [this], a run of a VTT's, the sub-VTTs [depth] deep in: each word not in one, named by its
 * index and what it is there (`[2] vptr for Named`), and each such sub-VTT, holding its own.
 */
private fun List<IndexedValue<VttWord>>.vttNodes(depth: Int = 0): List<VttNode> {
    val sub = firstOrNull()?.value?.within?.getOrNull(depth)
    val run = if (sub == null) 1 else takeWhile { it.value.within.getOrNull(depth) == sub }.size
    val (index, word) = firstOrNull() ?: return emptyList()
    val node = when (sub) {
        null -> VttNode("[$index] ${word.role}", word.address, word.target)
        else -> VttNode(sub, word.address, children = take(run).vttNodes(depth + 1))
    }
    return listOf(node) + drop(run).vttNodes(depth)
}

/**
 * A sub-VTT of the VTT above it, at its first word, or one of its words: going to a word goes to the address point
 * it holds ([target]).
 */
class VttNode(
    private val shown: String,
    val at: Address,
    val target: Address? = null,
    children: List<VttNode> = emptyList(),
) : GTreeNode() {
    init {
        setChildren(children)
    }

    override fun getName() = shown
    override fun getIcon(expanded: Boolean): Icon = (if (isLeaf) MemberKind.VFTABLE else MemberKind.VTT).icon
    override fun getToolTip() = "<html>at $at" + target?.let { "<br>holds $it" }.orEmpty()
    override fun isLeaf() = childCount == 0

    private val identity = Any()
    override fun equals(other: Any?) = other is VttNode && other.identity === identity
    override fun hashCode() = identity.hashCode()
}

/**
 * A slot of the class above it that a base's function fills, [InheritedSlot.label] spelling which:
 * muted, the class's own members standing out among them. A folded stub ([InheritedSlot.folded]) no class has
 * shows as the class's own virtual function, badged "f".
 */
class InheritedSlotNode(val inherited: InheritedSlot) : GTreeNode() {
    override fun getName() = inherited.label
    override fun getIcon(expanded: Boolean): Icon = inherited.icon
    override fun getToolTip(): String = buildString {
        append("<html>").append(escape(inherited.signature ?: inherited.label))
        if (inherited.folded) {
            append("<br>a stub folded alike across classes, which no one class has")
        } else {
            append("<br>inherited from ").append(escape(inherited.ownerPath.joinToString("::").ifEmpty { "no class" }))
            append(", not overridden")
        }
        append("<br>").append(escape(inherited.slot.toString()))
        append("<br>at ").append(inherited.address)
    }

    override fun isLeaf() = true

    private val identity = Any()
    override fun equals(other: Any?) = other is InheritedSlotNode && other.identity === identity
    override fun hashCode() = identity.hashCode()
}

/**
 * A slot of the class's vftable that holds no function ([UnfilledSlot]): a pure or a deleted virtual, or a null
 * slot. It shows as a virtual function struck through, so that it can be renamed like one.
 */
class UnfilledSlotNode(val unfilled: UnfilledSlot) : GTreeNode() {
    override fun getName() = unfilled.name
    override fun getIcon(expanded: Boolean): Icon = UNFILLED_ICON
    override fun getToolTip(): String = buildString {
        append("<html>").append(escape(unfilled.note ?: "no function"))
        append("<br>").append(escape(unfilled.slot.toString()))
        unfilled.entry?.let { append("<br>at ").append(it) }
    }

    override fun isLeaf() = true

    private val identity = Any()
    override fun equals(other: Any?) = other is UnfilledSlotNode && other.identity === identity
    override fun hashCode() = identity.hashCode()
}

/**
 * A vftable of the class above it, its label's [member] (one made up from the slots when the class has no
 * label at the table), holding the class's virtual functions, and its inherited and unfilled slots, in slot
 * order. A slot that a base first declares goes under that base's [BaseSlotsNode], however far up the base
 * is. The class's own new slots stay directly under the table.
 */
class VftableNode(member: Member, slots: List<GTreeNode>) : MemberNode(member) {
    init {
        setChildren(slots)
    }

    override fun isLeaf() = false
}

/**
 * A class's RTTI: its RTTI objects (an Itanium `typeinfo` and `typeinfo-name`, MSVC's `RTTI_` records)
 * and its tables that are no vftable of its own (`vtable`, `VTT`, `construction-vtable`).
 */
class RttiNode(objects: List<GTreeNode>) : GTreeNode() {
    init {
        setChildren(objects)
    }

    override fun getName() = "RTTI"
    override fun getIcon(expanded: Boolean): Icon = MemberKind.RTTI.icon
    override fun getToolTip() = "<html>the class's RTTI, and its tables that are not vftables"
    override fun isLeaf() = false

    /** Its members' nodes, those in its construction groups too. */
    fun members(): List<GTreeNode> = children.flatMap { if (it is ConstructionGroupNode) it.children else listOf(it) }

    private val identity = Any()
    override fun equals(other: Any?) = other is RttiNode && other.identity === identity
    override fun hashCode() = identity.hashCode()
}

/**
 * The construction vtable [table] (`Base-in-Class`) of the class above it: its `construction-vtable` and its
 * `construction-vftable`s, by their bare labels.
 */
class ConstructionGroupNode(val table: String, members: List<Member>) : GTreeNode() {
    init {
        setChildren(members.map { MemberNode(it, it.label.removePrefix("$table::")) })
    }

    override fun getName() = table
    override fun getIcon(expanded: Boolean): Icon = NAMESPACE_ICON
    override fun getToolTip() =
        "<html>the construction vtable for ${escape(table.replace(ClassNaming.CONSTRUCTION_INFIX, " in "))}"
    override fun isLeaf() = false

    private val identity = Any()
    override fun equals(other: Any?) = other is ConstructionGroupNode && other.identity === identity
    override fun hashCode() = identity.hashCode()
}

/**
 * The slots of a vftable that the base at [path] first declares, the class's overrides among them, from
 * [entry], where the first of them is in the table.
 */
class BaseSlotsNode(val path: List<String>, val entry: Address?, slots: List<GTreeNode>) : GTreeNode() {
    init {
        setChildren(slots)
    }

    override fun getName() = "from " + path.joinToString("::")
    override fun getIcon(expanded: Boolean): Icon = CLASS_ICON
    override fun getToolTip() = "<html>slots first declared by " + escape(path.joinToString("::"))
    override fun isLeaf() = false

    private val identity = Any()
    override fun equals(other: Any?) = other is BaseSlotsNode && other.identity === identity
    override fun hashCode() = identity.hashCode()
}

/** A slot's node, with the slot, where its pointer is, and the class that first declares it. */
private class Slotted(val node: GTreeNode, val slot: VirtualSlot, val entry: Address?, val base: List<String>?)

/**
 * [members], with each slotted function and each of [inherited] and [unfilled] under the [VftableNode] of its table, in
 * this order: the primary vftable, the secondary ones, the internal ones, the RTTI ([RttiNode]),
 * then the functions no vftable holds and the labels.
 */
private fun bySlotTable(
    cls: ClassView?,
    members: List<Member>,
    inherited: List<InheritedSlot>,
    unfilled: List<UnfilledSlot>,
): List<GTreeNode> {
    val slotted = members.filter { it.slot != null && it.kind >= MemberKind.FUNCTION }
    val entries = slotted.mapNotNull { m -> m.slot?.let { Slotted(MemberNode(m), it, m.entry, m.introducedBy) } } +
        inherited.map { Slotted(InheritedSlotNode(it), it.slot, it.entry, it.introducedBy) } +
        unfilled.map { Slotted(UnfilledSlotNode(it), it.slot, it.entry, it.introducedBy) }
    val labels = members.filter { it.kind == MemberKind.VFTABLE }
    val tables = entries.groupBy { it.slot.table }.values.sortedBy { e -> e.minOf { it.slot } }.associate { inTable ->
        val slot = inTable.first().slot
        val label = labels.firstOrNull { it.address == slot.table } ?: labels.firstOrNull { it.name == slot.label }
        (label ?: Member(slot.label, slot.table, MemberKind.VFTABLE)) to
            byBase(cls?.path, inTable.sortedBy { it.slot.index })
    }
    val vftables = tables.map { (m, slots) -> VftableNode(m, slots) } +
        members.filter { it.kind == MemberKind.VFTABLE && it !in tables }.map(::MemberNode)
    val rtti = members.filter { it.isRtti && it !in tables }
    return buildList {
        addAll(vftables.sortedBy { vftableRank(it.member.name) })
        // A construction vtable's members go in one group, where the first of them is.
        val grouped = rtti.groupBy { m -> m.name.substringBeforeLast("::").takeIf { m.kind.isConstruction } ?: m }
            .map { (table, held) ->
                if (table is String) ConstructionGroupNode(table, held) else MemberNode(held.single())
            }
        if (grouped.isNotEmpty()) add(RttiNode(grouped))
        val rest = members.filter { it.kind >= MemberKind.FUNCTION && it !in slotted }
        rest.sortedBy { it.kind == MemberKind.LABEL }.mapTo(this, ::MemberNode)
    }
}

/** Where a vftable labelled [name] goes among a class's: the primary first, then the secondary, then the internal. */
private fun vftableRank(name: String) = when {
    name == ClassNaming.VFTABLE -> 0
    name.startsWith(ClassNaming.INTERNAL_PREFIX) -> 2
    else -> 1
}

/**
 * [entries] in slot order, those a base first declares gathered under its [BaseSlotsNode] where the
 * first of them is. The slots that the class at [own] adds, and those of an unknown base, stay as they are.
 */
private fun byBase(own: List<String>?, entries: List<Slotted>): List<GTreeNode> {
    fun Slotted.inherited() = base?.takeIf { it != own }
    val byBase = entries.filter { it.inherited() != null }.groupBy({ it.inherited() }, { it.node })
    return entries.distinctBy { it.inherited() ?: it }.map { e ->
        e.inherited()?.let { BaseSlotsNode(it, e.entry, byBase.getValue(it)) }
            ?: e.node
    }
}

/** A whole vtable, a VTT, a construction vtable or an RTTI object ([RttiNode]). */
private val Member.isRtti get() = kind < MemberKind.FUNCTION && kind != MemberKind.VFTABLE

private val MemberKind.isConstruction
    get() = this == MemberKind.CONSTRUCTION_VTABLE || this == MemberKind.CONSTRUCTION_VFTABLE

/** The class whose members [this] is among, above any vftable and base grouping it. */
val GTreeNode.listingClass: ClassNode? get() =
    generateSequence(parent) { it.parent }.firstNotNullOfOrNull { it as? ClassNode }

/** Where going to [this] goes. */
internal val GTreeNode.address: Address? get() = when (this) {
    is InheritedSlotNode -> inherited.address
    is UnfilledSlotNode -> unfilled.entry
    is MemberNode -> member.address
    is VttNode -> target ?: at
    is BaseSlotsNode -> entry
    is ClassNode -> info?.address
    else -> null
}

/** A namespace node's path, or the root's (empty); null for a class. */
internal val GTreeNode.namespacePath: List<String>? get() = when (this) {
    is ClassTreeRoot -> emptyList()
    is NamespaceNode -> path
    else -> null
}

/** `private virtual const`: what is known of it, as C++ would spell it; unknown parts are left out. */
private fun MemberAttrs.describe() = listOfNotNull(
    access?.name?.lowercase(),
    virt?.takeIf { it != VirtKind.NORMAL }?.name?.lowercase(),
    "const".takeIf { isConst },
    "volatile".takeIf { isVolatile },
).joinToString(" ")

/** The tree's renderer, with each [MemberNode] in its [Member.color] while unselected. */
internal class ClassTreeRenderer : GTreeRenderer() {
    override fun getTreeCellRendererComponent(
        tree: JTree,
        value: Any?,
        selected: Boolean,
        expanded: Boolean,
        leaf: Boolean,
        row: Int,
        hasFocus: Boolean,
    ): Component {
        super.getTreeCellRendererComponent(tree, value, selected, expanded, leaf, row, hasFocus)
        if (!selected) {
            (value as? MemberNode)?.member?.color?.let { foreground = it }
            (value as? InheritedSlotNode)?.inherited?.color?.let { foreground = it }
        }
        return this
    }
}

private fun escape(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

/** Namespaces before classes, then by name, as upstream sorts them. */
private val NODE_ORDER = compareBy<GTreeNode>({ it is ClassNode }, { it.name.lowercase() }, { it.name })

internal const val HEX = 16
