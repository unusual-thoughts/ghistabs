package ghicpp.gui

import ghidra.program.model.address.Address
import ghidra.program.model.listing.Program
import ghidra.program.util.ProgramTask
import ghidra.util.Msg
import ghidra.util.exception.CancelledException
import ghidra.util.exception.RollbackException
import ghidra.util.task.TaskLauncher
import ghidra.util.task.TaskMonitor
import ghidrakt.diagnose.DiagnosticSink
import ghidrakt.diagnose.Level
import ghidrakt.diagnose.diagnosticText
import java.awt.Component

/** The first [MAX_LISTED] of these, one per line, and how many more the log holds. */
private fun List<String>.listed() =
    take(MAX_LISTED).joinToString("\n") + if (size > MAX_LISTED) "\nand ${size - MAX_LISTED} more, in the log" else ""

/** How many lines a section of the dialog lists at most. */
private const val MAX_LISTED = 40

/**
 * A modal task titled [title] that can be cancelled, and runs [action] in one transaction ([ProgramTask]) with this as
 * its log. It keeps the lines [action] logs under one of the [changed] categories, and its warnings. If [action]
 * throws or is cancelled, the transaction is rolled back. The task says why it failed, and a cancel needs no word.
 *
 * [action] runs off the Swing thread, so it must not read the tree's selection.
 */
internal class LoggedTask(
    program: Program,
    title: String,
    private val done: String,
    private vararg val changed: String,
    private val action: (DiagnosticSink, TaskMonitor) -> Unit,
) : ProgramTask(program, title, true, true, true),
    DiagnosticSink {
    private val changes = mutableListOf<String>()
    private val warnings = mutableListOf<String>()
    private var rolledBack = false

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
            category in changed -> changes += text
            level >= Level.WARN -> warnings += "[$category] $text" + address?.let { " at $it" }.orEmpty()
        }
    }

    override fun doRun(monitor: TaskMonitor) = runCatching { action(this, monitor) }.getOrElse {
        rolledBack = true
        // ProgramTask shows an error for any other throwable, a cancel included.
        throw if (it is CancelledException) RollbackException(it) else it
    }

    /**
     * Runs this over [component], then writes what it kept to the application log and lists it in a dialog, the
     * changes under the heading [done], then the warnings. A task rolled back shows no dialog.
     */
    fun launch(component: Component) {
        TaskLauncher(this, component)
        if (rolledBack) return
        (changes + warnings).forEach { Msg.info(this, it) }
        val sections = listOf(done to changes, "Warnings" to warnings).filter { it.second.isNotEmpty() }
        val text = sections.joinToString("\n\n") { (heading, lines) -> "$heading:\n" + lines.listed() }
        Msg.showInfo(this, component, taskTitle, text.ifEmpty { "Nothing changed." })
    }
}
