package ghicpp.gui

import docking.ActionContext
import docking.action.DockingAction
import docking.action.MenuData
import docking.action.ToggleDockingAction
import docking.action.ToolBarData
import docking.widgets.dialogs.InputDialog
import generic.theme.GIcon
import ghicpp.hierarchy.*
import ghicpp.hierarchy.ClassHierarchy.*
import ghidra.app.cmd.label.SetLabelPrimaryCmd
import ghidra.app.context.ProgramSymbolActionContext
import ghidra.app.plugin.core.navigation.locationreferences.LocationReferencesService
import ghidra.app.plugin.core.symboltree.actions.ClearPinSymbolAction
import ghidra.app.plugin.core.symboltree.actions.PinSymbolAction
import ghidra.app.services.CodeViewerService
import ghidra.app.services.DataTypeManagerService
import ghidra.app.util.AddEditDialog
import ghidra.program.model.address.Address
import ghidra.program.model.data.DataTypeConflictHandler
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.VariableUtilities
import ghidra.program.model.symbol.Symbol
import ghidra.program.model.symbol.SymbolType
import ghidra.program.util.FunctionSignatureFieldLocation
import ghidra.util.HTMLUtilities
import ghidra.util.Msg
import ghidra.util.task.TaskLauncher
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink
import ghidrakt.diagnose.Level
import ghidrakt.diagnose.diagnosticText
import resources.Icons

private val STRUCT_ICON = GIcon("icon.plugin.datatypes.structure")
private val VTABLE_ICON = GIcon("icon.plugin.navigation.bytes")
private val EDIT_ATTRIBUTES_ICON = GIcon("icon.version.tracking.action.edit.all.tags")
private val PROCESS_ICON = GIcon("icon.debugger.process")
private val PARENT_ICON = GIcon("icon.arrow.up.left")

/**
 * The popup actions on the selection: a class's struct and vtable, renames, field types, a member's
 * overridden function and attributes, and the Symbol Tree's own actions on a member's symbol. The
 * toolbar's are below ([addToolbarActions]).
 */
internal fun ClassTree.addSelectionActions() {
    addClassActions()
    addMemberActions()
    addSymbolActions()
}

/** The popup actions on the selected class or namespace: its structs, its name, its field types. */
private fun ClassTree.addClassActions() {
    addLocalAction(
        object : DockingAction("Edit Class Struct", owner) {
            override fun actionPerformed(context: ActionContext?) {
                val cls = selectedClass ?: return
                (cls.structId ?: createStruct(cls))?.let { openStruct(it) }
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Edit Class Struct"), STRUCT_ICON, "0", -1, "0")
            popupWhen { selectedClass?.let { it.structId != null || it.origin != Origin.LIBRARY } == true }
        },
    )
    addLocalAction(
        object : DockingAction("Edit Vtable Struct", owner) {
            override fun actionPerformed(context: ActionContext?) {
                selectedClass?.vftableStructId?.let { openStruct(it) }
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Edit Vtable Struct"), VTABLE_ICON, "0", -1, "1")
            popupWhen { selectedClass?.vftableStructId != null }
        },
    )
    addLocalAction(
        object : DockingAction("Edit Base Attributes", owner) {
            override fun actionPerformed(context: ActionContext?) {
                val edit = selectedClause ?: return
                program?.applyEdits(listOf(edit), tool, component)
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Edit Base Attributes"), EDIT_ATTRIBUTES_ICON, "0", -1, "2")
            popupWhen { selectedClause != null }
        },
    )
    addLocalAction(
        object : DockingAction("Rename Class", owner) {
            override fun actionPerformed(context: ActionContext?) {
                selectedClass?.let(::renameSelected)
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Rename Class"), "1")
            popupWhen { selectedClass?.let { it.origin != Origin.LIBRARY } == true }
        },
    )
    addLocalAction(
        object : DockingAction("Rename Namespace", owner) {
            override fun actionPerformed(context: ActionContext?) {
                (selectedNode as? NamespaceNode)?.let(::renameNamespace)
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Rename Namespace"), "1")
            popupWhen { selectedNode is NamespaceNode }
        },
    )

    addLocalAction(
        object : DockingAction("Apply Class Slot Names to Vftables", owner) {
            override fun actionPerformed(context: ActionContext?) {
                val cls = selectedClass ?: return
                applySlotNames { cls.slots }
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Apply Slot Names to Vftables..."), PROCESS_ICON, "2")
            popupWhen { selectedClass?.vftable != null }
        },
    )

    for (derived in listOf(false, true)) {
        addLocalAction(
            object : DockingAction(if (derived) "Type Class and Derived Fields" else "Type Class Fields", owner) {
                override fun actionPerformed(context: ActionContext?) = typeFields(typable(derived).map { it to null })
            }.apply {
                val label = if (derived) "Type Fields with Derived Classes..." else "Type Fields..."
                popupMenuData = MenuData(arrayOf(label), PROCESS_ICON, "2")
                popupWhen { if (derived) typable(true).size > typable(false).size else typable(false).isNotEmpty() }
            },
        )
    }
}

/** The selected classes that have a struct to type, and with [derived] every class deriving from one of them. */
private fun ClassTree.typable(derived: Boolean): List<ClassView> {
    val picked = selectedClasses
    val all = if (derived) picked + picked.flatMap { shown?.descendantsOf(it).orEmpty() } else picked
    return all.distinctBy { it.id }.filter { it.structId != null && it.origin != Origin.LIBRARY }
}

/** The popup actions on the selected members: their field types, the function overridden, their attributes. */
private fun ClassTree.addMemberActions() {
    addLocalAction(
        object : DockingAction("Type Fields from Methods", owner) {
            override fun actionPerformed(context: ActionContext?) {
                typeFields(selectedMethods().groupBy({ it.second }, { it.first }).toList())
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Type Fields..."), PROCESS_ICON)
            popupWhen {
                selectedMethods().let { sel -> sel.isNotEmpty() && sel.all { (_, cls) -> cls.structId != null } }
            }
        },
    )
    addLocalAction(
        object : DockingAction("Apply Signature to Vftables", owner) {
            override fun actionPerformed(context: ActionContext?) {
                val p = program ?: return
                val funcs = selectedMethods().map { it.first }
                val changed = p.runTransaction("Apply signature to vftables") {
                    funcs.sumOf { it.applySignatureToSlots() }
                }
                tool.statusInfo = "Applied ${funcs.size} signature(s) to $changed vftable slot definition(s)"
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Apply Signature to Vftables..."), PROCESS_ICON)
            popupWhen {
                selectedMethods().let { sel ->
                    sel.isNotEmpty() && sel.all { (f, _) -> f.slotDefinitions().isNotEmpty() }
                }
            }
        },
    )
    addLocalAction(
        object : DockingAction("Apply Slot Names to Vftables", owner) {
            override fun actionPerformed(context: ActionContext?) =
                applySlotNames { selectedMethods().flatMap { (f, _) -> f.slots } }
        }.apply {
            popupMenuData = MenuData(arrayOf("Apply Slot Names to Vftables..."), PROCESS_ICON)
            popupWhen { selectedMethods().hasSlots() }
        },
    )
    addLocalAction(
        object : DockingAction("Rename Virtual Slot", owner) {
            override fun actionPerformed(context: ActionContext?) {
                selectedUnfilled?.let { u -> renameSlot(u.name) { u.slot.rename(it) } }
                    ?: selectedMethods().singleOrNull()?.let { (f, _) -> renameSlot(f.name) { f.rename(it) } }
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Rename Virtual Slot"), "1")
            popupWhen { selectedUnfilled != null || selectedMethods().let { it.size == 1 && it.hasSlots() } }
        },
    )
    addLocalAction(
        object : DockingAction("Go to Overridden", owner) {
            override fun actionPerformed(context: ActionContext?) {
                goTo(selectedOverridden?.address)
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Go to Overridden"), PARENT_ICON, "0")
            popupWhen { selectedMember?.kind == MemberKind.FUNCTION }
            enabledWhen { selectedOverridden != null }
        },
    )
    addLocalAction(
        object : DockingAction("Go to Base Method", owner) {
            override fun actionPerformed(context: ActionContext?) {
                selectedBaseMethod?.let(tree::setSelectedNode)
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Go to Base Method"), PARENT_ICON, "0")
            popupWhen { selectedNode is InheritedSlotNode }
            enabledWhen { selectedBaseMethod != null }
        },
    )
    addLocalAction(
        object : DockingAction("Edit Member Attributes", owner) {
            override fun actionPerformed(context: ActionContext?) {
                program?.setMemberAttrs(selectedMembers, tool, component)
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Edit Member Attributes"), EDIT_ATTRIBUTES_ICON, "0")
            popupWhen { selectedMembers.let { it.isNotEmpty() && it.all { (m, _) -> m.takesAttrs } } }
        },
    )
}

/**
 * The Symbol Tree's actions on a member's symbol. Not on a class's: renaming or deleting its namespace
 * would part it from its struct and the class record.
 */
private fun ClassTree.addSymbolActions() {
    val group = "1"
    addLocalAction(
        object : DockingAction("Rename Class Member", owner) {
            override fun actionPerformed(context: ActionContext) {
                val symbol = memberSymbols(context).single()
                AddEditDialog("Rename", tool).editLabel(symbol, symbol.program, this@addSymbolActions)
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Rename"), group)
            popupWhen { memberSymbols(it).size == 1 }
        },
    )
    addLocalAction(
        object : DockingAction("Delete Class Members", owner) {
            override fun actionPerformed(context: ActionContext) {
                val symbols = memberSymbols(context)
                symbols.first().program.runTransaction("Delete Symbol(s)") { symbols.forEach(Symbol::delete) }
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Delete"), Icons.DELETE_ICON, group)
            popupWhen { memberSymbols(it).isNotEmpty() }
        },
    )
    addLocalAction(
        object : DockingAction("Show References to Class Member", owner) {
            override fun actionPerformed(context: ActionContext) {
                val symbol = memberSymbols(context).single()
                // A function's, at its signature, as the Symbol Tree has them: else only its entry's.
                val at = if (symbol.symbolType == SymbolType.FUNCTION) {
                    FunctionSignatureFieldLocation(symbol.program, symbol.address)
                } else {
                    symbol.programLocation
                }
                tool.getService(LocationReferencesService::class.java)
                    ?.showReferencesToLocation(at, tool.getService(CodeViewerService::class.java)?.navigatable)
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Show References to"), "2")
            popupWhen {
                memberSymbols(it).size == 1 && tool.getService(LocationReferencesService::class.java) != null
            }
        },
    )
    // Ghidra's own SetSymbolPrimaryAction is 12.0's.
    addLocalAction(
        object : DockingAction("Set Class Member Primary", owner) {
            override fun actionPerformed(context: ActionContext) {
                val symbol = memberSymbols(context).single()
                val cmd = SetLabelPrimaryCmd(symbol.address, symbol.name, symbol.parentNamespace)
                if (!tool.execute(cmd, symbol.program)) Msg.showError(this, component, "Set Primary", cmd.statusMsg)
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Set Primary"), "2")
            popupWhen { memberSymbols(it).singleOrNull()?.isPrimary == false }
        },
    )
    addLocalAction(PinSymbolAction(owner, "2"))
    addLocalAction(ClearPinSymbolAction(owner, "2"))
}

/** The context's symbols, when they are all members': none else. */
private fun memberSymbols(context: ActionContext): List<Symbol> =
    (context as? ProgramSymbolActionContext)?.symbols?.toList().orEmpty()
        .takeIf { all -> all.all { it.symbolType == SymbolType.FUNCTION || it.symbolType == SymbolType.LABEL } }
        .orEmpty()

/**
 * Types the fields of each class of [targets] from the methods paired with it, or from all of its own when they
 * are null, and those methods' parameters ([typeFields]), in a task that can be cancelled. A dialog then lists
 * what it typed and the warnings, and the log lists them all.
 */
private fun ClassTree.typeFields(targets: List<Pair<ClassView, List<Function>?>>) {
    val p = program ?: return
    val log = TypingLog()
    TaskLauncher.launchModal("Type Fields") { monitor ->
        p.runTransaction("Type fields") { p.typeFields(targets, monitor, log) }
    }
    (log.typed + log.warnings).forEach { Msg.info(this, it) }
    val sections = listOf("Typed" to log.typed, "Not typed" to log.warnings).filter { it.second.isNotEmpty() }
    val text = sections.joinToString("\n\n") { (title, lines) -> "$title:\n" + lines.listed() }
    Msg.showInfo(this, component, "Type Fields", text.ifEmpty { "Nothing changed." })
}

/** The first [MAX_LISTED] of these, one per line, and how many more the log holds. */
private fun List<String>.listed() =
    take(MAX_LISTED).joinToString("\n") + if (size > MAX_LISTED) "\nand ${size - MAX_LISTED} more, in the log" else ""

/** How many lines a section of the dialog lists at most. */
private const val MAX_LISTED = 40

/** The fields and parameters a typing run logs as typed, and its warnings. */
private class TypingLog : DiagnosticSink {
    val typed = mutableListOf<String>()
    val warnings = mutableListOf<String>()

    override fun log(
        category: String,
        message: String?,
        level: Level,
        address: Address?,
        degrades: String?,
        count: Long,
    ) {
        val text = diagnosticText(degrades, message) ?: return
        when {
            category in TYPED -> typed += text
            level >= Level.WARN -> warnings += "[$category] $text" + address?.let { " at $it" }.orEmpty()
        }
    }

    private companion object {
        val TYPED = setOf("member-pointer-typed", "parameter-typed", "field-typed")
    }
}

/** The selected members' functions with their classes, when they are all functions; empty otherwise. */
private fun ClassTree.selectedMethods(): List<Pair<Function, ClassView>> {
    val p = program ?: return emptyList()
    return selectedMembers.map { (m, cls) -> (p.functionOf(m) ?: return emptyList()) to cls }
}

/** Whether every one of [this] is in a vftable. */
private fun List<Pair<Function, ClassView>>.hasSlots() =
    isNotEmpty() && all { (f, _) -> f.slotDefinitions().isNotEmpty() }

/** Names the slots [of] picks after the functions they hold. */
private fun ClassTree.applySlotNames(of: VirtualSlots.() -> List<VirtualSlot>) {
    val p = program ?: return
    val h = shown ?: return
    val done = p.runTransaction("Apply slot names to vftables") { VirtualSlots(p, h).run { applyNames(of(this)) } }
    tool.statusInfo = "Named ${done.fields} vftable slot(s)"
    if (done.skipped.isNotEmpty()) {
        Msg.showWarn(this, component, "Apply Slot Names", "Kept their old names:\n" + done.skipped.joinToString("\n"))
    }
}

/**
 * Asks for a new name for the slot named [current], then renames that slot and every function implementing it with
 * [rename].
 */
private fun ClassTree.renameSlot(current: String, rename: VirtualSlots.(String) -> SlotRenames) {
    val p = program ?: return
    val h = shown ?: return
    val dialog = InputDialog("Rename Virtual Slot", "New name:", current)
    tool.showDialog(dialog, this)
    val name = dialog.value?.trim()?.takeUnless { dialog.isCanceled || it.isEmpty() } ?: return
    val done = VirtualSlots(p, h).runCatching {
        p.runTransaction("Rename virtual slot $current") { rename(name) }
    }
        .getOrElse { return Msg.showError(this, component, "Rename Virtual Slot", it.message) }
    tool.statusInfo = "Renamed ${done.functions} function(s) and ${done.fields} vftable slot(s)"
    if (done.skipped.isNotEmpty()) {
        Msg.showWarn(
            this,
            component,
            "Rename Virtual Slot",
            "Kept their old names:\n" + done.skipped.joinToString("\n"),
        )
    }
}

/** A struct for [cls], which has none, where Ghidra files a class's; its datatype id. */
private fun ClassTree.createStruct(cls: ClassView): Long? {
    val program = program ?: return null
    val ns = program.resolve(cls) ?: return null
    val dtm = program.dataTypeManager
    return program.runTransaction("Create class struct") {
        val struct = VariableUtilities.findOrCreateClassStruct(ns, dtm)
        dtm.getID(dtm.resolve(struct, DataTypeConflictHandler.DEFAULT_HANDLER))
    }
}

/** Ask for [node]'s new name, then [renameClass]: a name Ghidra refuses changes nothing. */
private fun ClassTree.renameNamespace(node: NamespaceNode) {
    val p = program ?: return
    val ns = p.namespaceAt(node.path) ?: return
    val dialog = InputDialog("Rename Namespace", "New name:", ns.name)
    tool.showDialog(dialog, this)
    val name = dialog.value?.trim()?.takeUnless { dialog.isCanceled || it.isEmpty() || it == ns.name } ?: return
    val skipped = runCatching {
        p.runTransaction("Rename namespace ${ns.name}") { p.relocateNamespace(ns, ns.parentNamespace, name) }
    }.onFailure { Msg.showError(this, component, "Rename Namespace", it.message, it) }.getOrNull()
    if (!skipped.isNullOrEmpty()) {
        Msg.showWarn(this, component, "Rename Namespace", "Kept their old place:\n" + skipped.joinToString("\n"))
    }
}

private fun ClassTree.renameSelected(cls: ClassView) {
    val p = program ?: return
    val h = shown ?: return
    val dialog = InputDialog("Rename Class", "New name:", cls.name)
    tool.showDialog(dialog, this)
    val name = dialog.value?.trim()?.takeUnless { dialog.isCanceled || it.isEmpty() || it == cls.name } ?: return
    val skipped = runCatching { p.runTransaction("Rename class ${cls.name}") { p.renameClass(h, cls, name) } }
        .getOrElse { return Msg.showError(this, component, "Rename Class", it.message) }
    if (skipped.isNotEmpty()) {
        Msg.showWarn(this, component, "Rename Class", "Kept their old names:\n" + skipped.joinToString("\n"))
    }
}

private fun ClassTree.openStruct(id: Long) = program?.apply {
    dataTypeManager.getDataType(id)?.let {
        tool.getService(DataTypeManagerService::class.java)?.edit(it)
    }
}

/** The window's toolbar: Refresh, and the toggles for what the tree shows and how it follows the listing. */
internal fun ClassTree.addToolbarActions() {
    addViewToggles()
    addDirectionAndNavigateToggles()
}

// A toggle per kind of member: functions with their thunks and the labels. Each shows its first kind's icon.
// The vtables and the RTTI always show.
private val MEMBER_TOGGLES = listOf(
    "Functions and Labels" to setOf(MemberKind.FUNCTION, MemberKind.THUNK, MemberKind.LABEL),
)

/** Refresh, and what the tree shows: each kind of member, empty classes, everything expanded. */
private fun ClassTree.addViewToggles() {
    addLocalAction(
        object : DockingAction("Refresh Class Hierarchy", owner) {
            override fun actionPerformed(context: ActionContext?) = rebuild()
        }.apply {
            toolBarData = ToolBarData(Icons.REFRESH_ICON, null)
            description = "Rebuild the class hierarchy from the program"
            helpLocation = CLASS_HIERARCHY_HELP
        },
    )
    for ((name, kinds) in MEMBER_TOGGLES) {
        addLocalAction(
            object : ToggleDockingAction("Show Class $name", owner) {
                override fun actionPerformed(context: ActionContext?) {
                    memberKinds = if (isSelected) memberKinds + kinds else memberKinds - kinds
                    reshow()
                }
            }.apply {
                toolBarData = ToolBarData(memberKindIcon(kinds.first()), null)
                description = "Show each class's ${name.lowercase()}"
                isSelected = true
                helpLocation = CLASS_HIERARCHY_HELP
            },
        )
    }
    addLocalAction(
        object : ToggleDockingAction("Show Inherited Slots", owner) {
            override fun actionPerformed(context: ActionContext?) {
                showInherited = isSelected
                reshow()
            }
        }.apply {
            toolBarData = ToolBarData(INHERITED_ICON, null)
            description = "Also show, muted, each vftable slot a class leaves to its base's function " +
                "(Base::f), in slot order among its own virtual functions; pure virtual slots left out"
            helpLocation = CLASS_HIERARCHY_HELP
        },
    )
    addLocalAction(
        object : ToggleDockingAction("Show Unfilled Slots", owner) {
            override fun actionPerformed(context: ActionContext?) {
                showUnfilled = isSelected
                reshow()
            }
        }.apply {
            toolBarData = ToolBarData(UNFILLED_ICON, null)
            description = "Also show each vftable slot no function fills: a pure or deleted virtual, or a null slot, " +
                "in slot order among the virtual functions"
            helpLocation = CLASS_HIERARCHY_HELP
        },
    )
    addLocalAction(
        object : ToggleDockingAction("Show Empty Classes", owner) {
            override fun actionPerformed(context: ActionContext?) {
                showEmpty = isSelected
                reshow()
            }
        }.apply {
            toolBarData = ToolBarData(CLASS_ICON, null)
            description = "Also show the classes with nothing in them: no member, vtable, typeinfo, base " +
                "or derived class (C structs and STL tags, mostly)"
            helpLocation = CLASS_HIERARCHY_HELP
        },
    )
    addLocalAction(
        object : ToggleDockingAction("Expand All Classes", owner) {
            override fun actionPerformed(context: ActionContext?) {
                expandAll = isSelected
                if (expandAll) {
                    tree.expandAll()
                } else {
                    tree.collapseAll(tree.viewRoot)
                    tree.expandPath(tree.viewRoot)
                }
            }
        }.apply {
            toolBarData = ToolBarData(GIcon("icon.expand.all"), null)
            description = "Keep every class expanded, through rebuilds too"
            helpLocation = CLASS_HIERARCHY_HELP
        },
    )
}

/** Which way the tree runs, and whether it follows the listing and the listing it. */
private fun ClassTree.addDirectionAndNavigateToggles() {
    addLocalAction(
        object : ToggleDockingAction("Show Derived Classes", owner) {
            override fun actionPerformed(context: ActionContext?) {
                inverted = isSelected
                showDirection()
                reshow()
            }

            // The arrow and the tooltip say which way the tree runs now: up to the bases, or down
            // to the derived classes.
            fun showDirection() {
                toolBarData = ToolBarData(GIcon(if (isSelected) "icon.down" else "icon.up"), null)
                description = if (isSelected) {
                    "Basal classes at the root, each expanding into the classes derived from it. " +
                        "Toggle off to expand each class into its bases"
                } else {
                    "Each class expands into its bases. " +
                        "Toggle on to put the basal classes at the root, expanding into the classes derived from them"
                }
            }
        }.apply {
            isSelected = inverted
            showDirection()
            helpLocation = CLASS_HIERARCHY_HELP
        },
    )
    addLocalAction(
        object : ToggleDockingAction("Navigate on Incoming", owner) {
            override fun actionPerformed(context: ActionContext?) {
                if (isSelected) lastLocation?.let(::select)
            }
        }.apply {
            toolBarData = ToolBarData(Icons.NAVIGATE_ON_INCOMING_EVENT_ICON, null)
            description = HTMLUtilities.toHTML(
                "Toggle <b>On</b> means to select the matching tree\nsymbol on program location changes",
            )
            helpLocation = CLASS_HIERARCHY_HELP
        }.also { navigateIncoming = it },
    )
    addLocalAction(
        object : ToggleDockingAction("Navigate on Outgoing", owner) {
            override fun actionPerformed(context: ActionContext?) {
                if (isSelected) openSelected()
            }
        }.apply {
            toolBarData = ToolBarData(Icons.NAVIGATE_ON_OUTGOING_EVENT_ICON, null)
            description = HTMLUtilities.toHTML(
                "Toggle <b>On</b> means to go to the selected member\nor class in the program",
            )
            isSelected = true
            helpLocation = CLASS_HIERARCHY_HELP
        }.also { navigateOutgoing = it },
    )
}
