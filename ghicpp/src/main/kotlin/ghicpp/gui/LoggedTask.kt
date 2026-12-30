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
 * throws or is cancelled, the transaction is rolled back ([launch]). With no heading [done] for its changes, it lists
 * none, and shows a dialog only for warnings or a failure.
 *
 * [action] runs off the Swing thread, so it must not read the tree's selection.
 */
internal class LoggedTask(
    program: Program,
    title: String,
    private val done: String? = null,
    private vararg val changed: String,
    private val action: (DiagnosticSink, TaskMonitor) -> Unit,
) : ProgramTask(program, title, true, true, true),
    DiagnosticSink {
    private val changes = mutableListOf<String>()
    private val warnings = mutableListOf<String>()
    private var failure: Throwable? = null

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
        failure = it
        // ProgramTask rolls back quietly on this one, and shows its own error for any other throwable.
        throw RollbackException(it)
    }

    /**
     * Runs this over [component], then writes what it kept to the application log and lists it in a dialog, the
     * changes under the heading [done], then the warnings. A run that failed was rolled back, so its dialog is its
     * error, with only the warnings logged before it. A cancelled run shows nothing.
     */
    fun launch(component: Component) {
        TaskLauncher(this, component)
        val failed = failure
        if (failed is CancelledException) return
        val changed = done?.let { it to changes.takeIf { failed == null }.orEmpty() }
        val sections = listOfNotNull(changed, "Warnings" to warnings).filter { it.second.isNotEmpty() }
        sections.forEach { (_, lines) -> lines.forEach { Msg.info(this, it) } }
        val text = sections.joinToString("\n\n") { (heading, lines) -> "$heading:\n" + lines.listed() }
        if (failed == null && done == null && text.isEmpty()) return
        if (failed == null) return Msg.showInfo(this, component, taskTitle, text.ifEmpty { "Nothing changed." })
        val error = listOfNotNull(failed.message, text.ifEmpty { null }).joinToString("\n\n")
        Msg.showError(this, component, taskTitle, error.ifEmpty { "$failed" }, failed)
    }
}
