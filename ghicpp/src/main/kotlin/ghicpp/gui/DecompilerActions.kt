package ghicpp.gui

import docking.ActionContext
import docking.action.DockingAction
import docking.action.MenuData
import docking.widgets.dialogs.InputDialog
import docking.widgets.dialogs.InputWithChoicesDialog
import ghicpp.ClassRecordSource
import ghicpp.hierarchy.ClassHierarchy
import ghicpp.hierarchy.VirtualSlot
import ghicpp.hierarchy.VirtualSlots
import ghicpp.hierarchy.applySignatureToSlots
import ghicpp.hierarchy.moveIntoClass
import ghicpp.hierarchy.slotDefinitionsOf
import ghidra.app.decompiler.ClangFieldToken
import ghidra.app.decompiler.ClangFuncNameToken
import ghidra.app.decompiler.ClangToken
import ghidra.app.decompiler.component.ClangTextField
import ghidra.app.decompiler.component.DecompilerUtils
import ghidra.app.plugin.core.decompile.DecompilerActionContext
import ghidra.app.plugin.core.decompile.DecompilerProvider
import ghidra.app.plugin.core.decompile.actions.AbstractDecompilerAction
import ghidra.app.services.GoToService
import ghidra.framework.plugintool.Plugin
import ghidra.program.model.data.FunctionDefinition
import ghidra.program.model.data.Pointer
import ghidra.program.model.data.Structure
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.SourceType
import ghidra.program.util.ProgramLocation
import ghidra.util.Msg
import ghidra.util.task.MonitoredRunnable
import ghidra.util.task.TaskLauncher
import ghidrakt.*
import java.awt.event.MouseEvent
import java.util.Collections
import java.util.WeakHashMap
import javax.swing.SwingUtilities

// The decompiler's own popup groups: "Rename Field" is the variable group's third ("02"), "Rename Function"
// the function group's fifth ("04"). A subgroup sorts as a string, so "02a" lands right after "02".
private const val VARIABLE_GROUP = "2 - Variable Group"
private const val FUNCTION_GROUP = "1 - Function Group"

/**
 * The decompiler window's popup actions on classes. Beside Rename Field, on a call through a vftable's field or
 * on a virtual function's name, are Rename Slot, Update Slot Name and Update Slot Signature. They do what the
 * class tree's Rename Virtual Slot, Apply Slot Names to Vftables and Apply Signature to Vftables do. Follow Slot,
 * on the field alone, goes to the function the slot holds. Beside Rename Function is Move Function into Class.
 */
internal fun Plugin.addDecompilerActions() = listOf(
    decompilerAction(
        "Rename Virtual Slot",
        "Rename Slot",
        "02a",
        "Rename a vftable slot: its field in every class's table, and every function overriding it",
        this::renameSlot,
    ),
    decompilerAction(
        "Update Virtual Slot Name",
        "Update Slot Name",
        "02b",
        "Name the vftable slot after the function it holds, in every table holding it",
        this::updateSlotName,
    ),
    decompilerAction(
        "Update Virtual Slot Signature",
        "Update Slot Signature",
        "02c",
        "Type the vftable slot with the signature of the function it holds, in every table holding it",
        this::updateSlotSignature,
    ),
    decompilerAction(
        "Follow Virtual Slot",
        "Follow Slot",
        "02d",
        "Go to the function the vftable slot holds",
        { ctx -> ctx.slotField?.let { followSlot(ctx.componentProvider, it) } },
        shown = { it.slotField != null },
    ),
    decompilerAction(
        "Move Function into Class",
        "Move Function into Class...",
        "04a",
        "Put the function in a class's namespace, and make it a __thiscall method taking that class's this",
        this::moveFunctionIntoClass,
        group = FUNCTION_GROUP,
        shown = { it.movable?.isExternal == false },
    ),
).forEach(tool::addAction)

/** A popup action of the decompiler's, under [menu] in [group] at [subgroup], shown where [shown] holds. */
private fun Plugin.decompilerAction(
    title: String,
    menu: String,
    subgroup: String,
    tip: String,
    perform: (DecompilerActionContext) -> Unit,
    group: String = VARIABLE_GROUP,
    shown: (DecompilerActionContext) -> Boolean = { it.slotPick != null },
) = object : DockingAction(title, name) {
    override fun actionPerformed(context: ActionContext) {
        context.decompiler()?.let(perform)
    }
}.apply {
    popupMenuData = MenuData(arrayOf(menu), null, group, MenuData.NO_MNEMONIC, subgroup)
    description = tip
    helpLocation = CLASS_HIERARCHY_HELP
    validContextWhen { it is DecompilerActionContext }
    popupWhen { it.decompiler()?.let(shown) == true }
}

private fun ActionContext.decompiler() = (this as? DecompilerActionContext)?.takeUnless { it.isDecompiling }

/** What a slot action is on: a vftable's field, or a virtual function's name. */
private sealed interface SlotPick {
    /** The slot's name as the cursor shows it. */
    val name: String?

    /** The slots picked, in every table. */
    fun slotsIn(slots: VirtualSlots): List<VirtualSlot>
}

/** A vftable's field, as `vptr->f` shows it: [struct]'s field at [offset]. */
private data class SlotField(val struct: Structure, val offset: Int) : SlotPick {
    override val name get() = struct.getComponentContaining(offset)?.fieldName

    override fun slotsIn(slots: VirtualSlots) = slots.slotsAt(struct, offset)
}

/** A virtual function, by its name. */
private data class SlotFunction(val func: Function) : SlotPick {
    override val name: String get() = func.name

    override fun slotsIn(slots: VirtualSlots) = slots.slotsOf(func)
}

/** The vftable field [token] is, if it is one. */
private fun slotFieldOf(token: ClangToken?): SlotField? {
    if (token !is ClangFieldToken) return null
    val struct = AbstractDecompilerAction.getCompositeDataType(token) as? Structure ?: return null
    val type = struct.getComponentContaining(token.offset)?.dataType
    return SlotField(struct, token.offset).takeIf { (type as? Pointer)?.dataType is FunctionDefinition }
}

private val DecompilerActionContext.slotField get() = slotFieldOf(tokenAtCursor)

private val DecompilerActionContext.slotPick: SlotPick?
    get() = slotField ?: namedFunction()?.takeIf { program.slotDefinitionsOf(it).isNotEmpty() }?.let(::SlotFunction)

/** The function Move Function into Class moves: the one named under the cursor, else the decompiled one. */
private val DecompilerActionContext.movable get() = namedFunction() ?: function

/**
 * The function whose name the cursor is on, a call's or the decompiled function's own, past a thunk Ghidra
 * made. The decompiler's own Rename Function looks past such thunks too.
 */
private fun DecompilerActionContext.namedFunction(): Function? {
    val token = tokenAtCursor as? ClangFuncNameToken ?: return null
    val named = DecompilerUtils.getFunction(program, token) ?: return null
    return generateSequence(named) { f ->
        f.takeIf { it.isThunk && it.symbol.source == SourceType.DEFAULT }?.getThunkedFunction(false)
    }.last().takeUnless { it.isExternal }
}

private fun Plugin.renameSlot(ctx: DecompilerActionContext) {
    val pick = ctx.slotPick ?: return
    val old = pick.name
    val dialog = InputDialog("Rename Virtual Slot", "New name:", old.orEmpty())
    tool.showDialog(dialog, ctx.componentProvider)
    val newName = dialog.value?.trim()?.takeUnless { dialog.isCanceled || it.isEmpty() || it == old } ?: return
    val done = ctx.componentProvider.withSlots("Rename Virtual Slot", "Rename virtual slot $old") { slots ->
        when (pick) {
            is SlotField -> slots.renameField(pick.struct, pick.offset, newName)
            is SlotFunction -> slots.rename(pick.func, newName)
        }
    } ?: return
    tool.statusInfo = "Renamed ${done.functions} function(s) and ${done.fields} vftable slot(s)"
    ctx.componentProvider.warnKept("Rename Virtual Slot", done.skipped)
}

/**
 * Names each slot holding the virtual function under the cursor after it. On a vftable's field, names that slot
 * in each table laid with its struct after the function that table holds there.
 */
private fun Plugin.updateSlotName(ctx: DecompilerActionContext) {
    val pick = ctx.slotPick ?: return
    val done = ctx.componentProvider.withSlots("Update Slot Name", "Apply slot names to vftables") { slots ->
        slots.applyNames(pick.slotsIn(slots))
    } ?: return
    tool.statusInfo = "Named ${done.fields} vftable slot(s)"
    ctx.componentProvider.warnKept("Update Slot Name", done.skipped)
}

/**
 * Copies the signature of the virtual function under the cursor into the definition its slots are typed with.
 * On a vftable's field, does so for each function the tables laid with its struct hold there.
 */
private fun Plugin.updateSlotSignature(ctx: DecompilerActionContext) {
    val pick = ctx.slotPick ?: return
    val changed = ctx.componentProvider.withSlots("Update Slot Signature", "Apply signature to vftables") { slots ->
        val funcs = when (pick) {
            is SlotField -> pick.slotsIn(slots).mapNotNull(slots::target).distinct()
            is SlotFunction -> listOf(pick.func)
        }
        funcs.sumOf { ctx.program.applySignatureToSlots(it) }
    } ?: return
    tool.statusInfo = "Applied the signature to $changed vftable slot definition(s)"
}

private fun Plugin.moveFunctionIntoClass(ctx: DecompilerActionContext) {
    val func = ctx.movable ?: return
    val p = ctx.program
    val dialog = InputWithChoicesDialog(
        "Move ${func.name} into Class",
        "Class (A::B, made where there is none):",
        p.classPaths().toTypedArray(),
        (func.parentNamespace as? GhidraClass)?.getName(true).orEmpty(),
        true,
        null,
    )
    tool.showDialog(dialog, ctx.componentProvider)
    val path = dialog.value?.trim()?.takeUnless { dialog.isCanceled || it.isEmpty() } ?: return
    runCatching { p.runTransaction("Move ${func.name} into $path") { p.moveIntoClass(func, path) } }
        .onSuccess { tool.statusInfo = "${func.name} is now a method of ${it.getName(true)}" }
        .onFailure { Msg.showError(this, ctx.componentProvider.component, "Move Function into Class", it.message) }
}

/** Every class's path, `A::B`, sorted. */
private fun Program.classPaths(): List<String> =
    symbolTable.classNamespaces.asSequence().filterNot { it.isExternal }.map { it.getName(true) }.sorted().toList()

/**
 * Runs [edit] on the program's [VirtualSlots], read in a modal task, in a transaction named [transaction] unless
 * that is null. Returns what [edit] returns, or null after showing what it threw in a dialog titled [title].
 */
private fun <T> DecompilerProvider.withSlots(title: String, transaction: String?, edit: (VirtualSlots) -> T): T? {
    val p = program ?: return null
    var done: Result<T>? = null
    TaskLauncher.launchModal(
        title,
        MonitoredRunnable { monitor ->
            monitor.message = "Reading classes"
            done = runCatching {
                val slots = slotsOf(p)
                if (transaction == null) edit(slots) else p.runTransaction(transaction) { edit(slots) }
            }
        },
    )
    return done?.getOrElse {
        Msg.showError(this, component, title, it.message)
        null
    }
}

/** Each program's [VirtualSlots] as last read, with the modification number it was read at. */
private val slotCache = WeakHashMap<Program, Pair<Long, VirtualSlots>>()

/** [p]'s [VirtualSlots], read again only once [p] has changed, so that a double-click on a slot needn't wait. */
private fun slotsOf(p: Program): VirtualSlots = synchronized(slotCache) {
    val now = p.modificationNumber
    slotCache[p]?.takeIf { it.first == now }?.second
        ?: VirtualSlots(p, ClassHierarchy.of(p, ClassRecordSource.describedElsewhere(p))).also {
            slotCache[p] =
                now to it
        }
}

/**
 * Goes to the function the slot at [field] holds ([VirtualSlots.targetsAt]). Where the tables hold different
 * functions there, as a base's struct laid over its derived classes' tables does, asks which.
 */
private fun Plugin.followSlot(window: DecompilerProvider, field: SlotField) {
    val targets = window.withSlots("Follow Slot", null) { it.targetsAt(field.struct, field.offset) } ?: return
    val choices = targets.associateBy { "${it.getName(true)} @ ${it.entryPoint}" }.toSortedMap()
    val func = when (choices.size) {
        0 -> return Msg.showInfo(
            this,
            window.component,
            "Follow Slot",
            "No vftable laid with ${field.struct.name} holds a function there, nor one deriving from it: none is " +
                "laid, or the slot is empty or pure virtual in each",
        )

        1 -> choices.values.single()

        else -> {
            val dialog = InputWithChoicesDialog(
                "Follow Slot",
                "The tables laid with ${field.struct.name} hold:",
                choices.keys.toTypedArray(),
                choices.firstKey(),
                false,
                null,
            )
            tool.showDialog(dialog, window)
            dialog.value?.takeUnless { dialog.isCanceled }?.let(choices::get) ?: return
        }
    }
    tool.getService(GoToService::class.java)?.goTo(window, ProgramLocation(func.program, func.entryPoint), func.program)
}

/** The decompiler windows given [hookSlotDoubleClicks]' listener so far. */
private val hookedWindows: MutableSet<DecompilerProvider> = Collections.newSetFromMap(WeakHashMap())

/**
 * Makes a double-click on a vftable's field Follow Slot, in each decompiler window not hooked yet. The decompiler
 * itself does nothing on a double-click on a field. Run on every location change, so that windows opened since,
 * such as snapshots, get it too.
 */
internal fun Plugin.hookSlotDoubleClicks() {
    for (window in tool.windowManager.getComponentProviders(DecompilerProvider::class.java)) {
        if (!hookedWindows.add(window)) continue
        window.decompilerPanel.fieldPanel.addFieldMouseListener { location, field, ev ->
            if (ev.button == MouseEvent.BUTTON1 && ev.clickCount == 2 && !ev.isConsumed) {
                // Later than the panel's own handling of the click, so that its selection doesn't undo the move.
                slotFieldOf((field as? ClangTextField)?.getToken(location))
                    ?.let { SwingUtilities.invokeLater { followSlot(window, it) } }
            }
        }
    }
}
