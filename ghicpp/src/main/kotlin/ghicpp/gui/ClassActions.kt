package ghicpp.gui

import docking.ActionContext
import docking.ComponentProvider
import docking.action.DockingAction
import docking.action.MenuData
import docking.action.ToggleDockingAction
import docking.action.ToolBarData
import docking.widgets.OptionDialog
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
import ghidra.program.model.data.DataTypeConflictHandler
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.VariableUtilities
import ghidra.program.model.symbol.Symbol
import ghidra.program.model.symbol.SymbolType
import ghidra.program.util.FunctionSignatureFieldLocation
import ghidra.util.HTMLUtilities
import ghidra.util.Msg
import ghidra.util.Swing
import ghidra.util.task.MonitoredRunnable
import ghidra.util.task.TaskLauncher
import ghidrakt.*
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
                applySlotNames { it.slotsOf(cls) }
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Apply Slot Names to Vftables..."), PROCESS_ICON, "2")
            popupWhen { selectedClass?.vftable != null }
        },
    )

    addLocalAction(
        object : DockingAction("Not a Vftable", owner) {
            override fun actionPerformed(context: ActionContext?) {
                selectedClass?.let(::dismissSelected)
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Not a Vftable..."), Icons.DELETE_ICON, "2")
            popupWhen { selectedClass?.let { shown?.whyNotDismissable(it) == null } == true }
        },
    )

    addLocalAction(
        object : DockingAction("Update Class Field Types", owner) {
            override fun actionPerformed(context: ActionContext?) {
                selectedClass?.let { updateFieldTypes(listOf(it to null)) }
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Update Field Types..."), PROCESS_ICON, "2")
            popupWhen { selectedClass?.let { it.structId != null && it.origin != Origin.LIBRARY } == true }
        },
    )
}

/** The popup actions on the selected members: their field types, the function overridden, their attributes. */
private fun ClassTree.addMemberActions() {
    addLocalAction(
        object : DockingAction("Update Field Types from Method", owner) {
            override fun actionPerformed(context: ActionContext?) {
                updateFieldTypes(selectedMethods().groupBy({ it.second }, { it.first }).toList())
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Update Field Types..."), PROCESS_ICON)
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
                val applied = p.runTransaction("Apply signature to vftables") {
                    funcs.map { it.getName(true) to p.applySignatureToSlots(it) }
                }
                Msg.showInfo(this, component, "Apply Signature to Vftables", signaturesResult(applied))
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Apply Signature to Vftables..."), PROCESS_ICON)
            popupWhen {
                selectedMethods().let { sel ->
                    sel.isNotEmpty() && sel.all { (f, _) -> program?.slotDefinitionsOf(f)?.isNotEmpty() == true }
                }
            }
        },
    )
    addLocalAction(
        object : DockingAction("Apply Slot Names to Vftables", owner) {
            override fun actionPerformed(context: ActionContext?) =
                applySlotNames { slots -> selectedMethods().flatMap { (f, _) -> slots.slotsOf(f) } }
        }.apply {
            popupMenuData = MenuData(arrayOf("Apply Slot Names to Vftables..."), PROCESS_ICON)
            popupWhen { hasSlots(selectedMethods()) }
        },
    )
    addLocalAction(
        object : DockingAction("Rename Virtual Slot", owner) {
            override fun actionPerformed(context: ActionContext?) {
                selectedMethods().singleOrNull()?.let { (f, _) -> renameSlot(f) }
            }
        }.apply {
            popupMenuData = MenuData(arrayOf("Rename Virtual Slot"), "1")
            popupWhen { selectedMethods().let { it.size == 1 && hasSlots(it) } }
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
 * Retypes each class's fields off the methods paired with it, or off all its own when null, decompiling
 * them in a task that can be cancelled: what it retyped before then stays. A dialog then lists the fields typed.
 */
private fun ClassTree.updateFieldTypes(targets: List<Pair<ClassView, List<Function>?>>) {
    val p = program ?: return
    TaskLauncher.launchModal(
        "Update Field Types",
        MonitoredRunnable { monitor ->
            val retyped = p.runTransaction("Update field types") {
                targets.asSequence().takeWhile { !monitor.isCancelled }
                    .map { (cls, methods) -> cls.qualifiedName to p.updateFieldTypes(cls, methods, monitor) }
                    .toList()
            }
            val text = fieldTypesResult(retyped, monitor.isCancelled)
            Swing.runLater { Msg.showInfo(this, component, "Update Field Types", text) }
        },
    )
}

/** The selected members' functions with their classes, when they are all functions; empty otherwise. */
private fun ClassTree.selectedMethods(): List<Pair<Function, ClassView>> {
    val p = program ?: return emptyList()
    return selectedMembers.map { (m, cls) -> (p.functionOf(m) ?: return emptyList()) to cls }
}

/** Whether every one of [methods] is in a vftable. */
private fun ClassTree.hasSlots(methods: List<Pair<Function, ClassView>>) =
    methods.isNotEmpty() && methods.all { (f, _) -> program?.slotDefinitionsOf(f)?.isNotEmpty() == true }

/** Names the slots [of] picks after the functions they hold, then says in a dialog how many, and what it skipped. */
private fun ClassTree.applySlotNames(of: (VirtualSlots) -> List<VirtualSlot>) {
    val p = program ?: return
    val h = shown ?: return
    val done = p.runTransaction("Apply slot names to vftables") { VirtualSlots(p, h).run { applyNames(of(this)) } }
    if (done.skipped.isEmpty()) {
        Msg.showInfo(this, component, "Apply Slot Names to Vftables", slotNamesResult(done))
    } else {
        Msg.showWarn(this, component, "Apply Slot Names to Vftables", slotNamesResult(done))
    }
}

/** Ask for [func]'s slot's new name, then rename the slot, and every function that implements it. */
private fun ClassTree.renameSlot(func: Function) {
    val p = program ?: return
    val h = shown ?: return
    val dialog = InputDialog("Rename Virtual Slot", "New name:", func.name)
    tool.showDialog(dialog, this)
    val name = dialog.value?.trim()?.takeUnless { dialog.isCanceled || it.isEmpty() } ?: return
    val done = runCatching {
        p.runTransaction("Rename virtual slot ${func.name}") { VirtualSlots(p, h).rename(func, name) }
    }
        .getOrElse { return Msg.showError(this, component, "Rename Virtual Slot", it.message) }
    tool.statusInfo = "Renamed ${done.functions} function(s) and ${done.fields} vftable slot(s)"
    warnKept("Rename Virtual Slot", done.skipped)
}

/**
 * Asks, then undoes [cls], whose table is no vftable ([dismissVftable]): its table stays laid as plain pointers
 * that the vftable finder passes over.
 */
private fun ClassTree.dismissSelected(cls: ClassView) {
    val p = program ?: return
    val h = shown ?: return
    val message = "Lay ${cls.name}'s table as plain pointers and undo the class?\n" +
        "Its functions go back to the global namespace, and the vftable finder will pass the table over."
    if (OptionDialog.showYesNoDialog(component, "Not a Vftable", message) != OptionDialog.YES_OPTION) return
    val why = runCatching { p.runTransaction("Not a vftable: ${cls.name}") { p.dismissVftable(h, cls) } }
        .getOrElse { return Msg.showError(this, component, "Not a Vftable", it.message, it) }
    if (why != null) {
        Msg.showWarn(this, component, "Not a Vftable", "${cls.name} stays: $why")
    } else {
        tool.statusInfo = "${cls.name}'s table is laid as plain pointers"
    }
}

/** Asks, then lays [cls]'s table as plain pointers and undoes the class ([dismissVftable]). */
private fun ClassTree.dismissSelected(cls: ClassView) {
    val p = program ?: return
    val h = shown ?: return
    val message = "Lay ${cls.name}'s table as plain pointers and undo the class?\n" +
        "Its functions go back to the global namespace, and the vftable finder will pass the table over."
    if (!component.confirm("Not a Vftable", message)) return
    val why = runCatching { p.runTransaction("Not a vftable: ${cls.name}") { p.dismissVftable(h, cls) } }
        .getOrElse { return Msg.showError(this, component, "Not a Vftable", it.message, it) }
    if (why == null) {
        tool.statusInfo = "${cls.name}'s table is laid as plain pointers"
    } else {
        Msg.showWarn(this, component, "Not a Vftable", "${cls.name} stays: $why")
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

/** Ask for [cls]'s new name, then [renameClass]: a name Ghidra refuses changes nothing. */
private fun ClassTree.renameNamespace(node: NamespaceNode) {
    val p = program ?: return
    val ns = p.namespaceAt(node.path) ?: return
    val dialog = InputDialog("Rename Namespace", "New name:", ns.name)
    tool.showDialog(dialog, this)
    val name = dialog.value?.trim()?.takeUnless { dialog.isCanceled || it.isEmpty() || it == ns.name } ?: return
    val skipped = runCatching {
        p.runTransaction("Rename namespace ${ns.name}") { p.relocateNamespace(ns, ns.parentNamespace, name) }
    }.onFailure { Msg.showError(this, component, "Rename Namespace", it.message, it) }.getOrNull()
    warnKept("Rename Namespace", skipped.orEmpty(), what = "place")
}

private fun ClassTree.renameSelected(cls: ClassView) {
    val p = program ?: return
    val h = shown ?: return
    val dialog = InputDialog("Rename Class", "New name:", cls.name)
    tool.showDialog(dialog, this)
    val name = dialog.value?.trim()?.takeUnless { dialog.isCanceled || it.isEmpty() || it == cls.name } ?: return
    val skipped = runCatching { p.runTransaction("Rename class ${cls.name}") { p.renameClass(h, cls, name) } }
        .getOrElse { return Msg.showError(this, component, "Rename Class", it.message) }
    warnKept("Rename Class", skipped)
}

/** Warns, in a dialog titled [title], of the [skipped] that kept their old [what], if any. */
internal fun ComponentProvider.warnKept(title: String, skipped: List<String>, what: String = "names") {
    if (skipped.isNotEmpty()) {
        Msg.showWarn(
            this,
            component,
            title,
            "Kept their old $what:\n" + skipped.joinToString("\n"),
        )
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

// A toggle per kind of member: functions with their thunks and the labels, vtables, and typeinfo with the
// other ABI objects. Each shows its first kind's icon.
private val MEMBER_TOGGLES = listOf(
    "Functions and Labels" to setOf(MemberKind.FUNCTION, MemberKind.THUNK, MemberKind.LABEL),
    "Vtables" to setOf(MemberKind.VTABLE),
    "Typeinfo" to setOf(MemberKind.ABI),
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
