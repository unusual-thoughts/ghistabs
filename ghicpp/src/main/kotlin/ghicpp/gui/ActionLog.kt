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

/** The lines an action's run logs under one of the [changed] categories, and its warnings. */
internal class ActionLog(private vararg val changed: String) : DiagnosticSink {
    val changes = mutableListOf<String>()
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
            category in changed -> changes += text
            level >= Level.WARN -> warnings += "[$category] $text" + address?.let { " at $it" }.orEmpty()
        }
    }

    /**
     * Runs [action] with this as its log, in a modal task titled [title] that can be cancelled, and returns what it
     * returns. The task is one transaction ([ProgramTask]). A dialog titled [title] then lists what [action] logged,
     * the changes under the heading [done]. If [action] throws or is cancelled, the transaction is rolled back and
     * the result is null. The task says why it failed, and a cancel needs no word.
     *
     * [action] runs off the Swing thread, so it must not read the tree's selection.
     */
    fun <T> run(
        program: Program,
        component: Component,
        title: String,
        done: String,
        action: (DiagnosticSink, TaskMonitor) -> T,
    ): T? {
        var result: T? = null
        var rolledBack = false
        val task = object : ProgramTask(program, title, true, true, true) {
            override fun doRun(monitor: TaskMonitor) {
                result = runCatching { action(this@ActionLog, monitor) }.getOrElse {
                    rolledBack = true
                    // ProgramTask shows an error for any other throwable, a cancel included.
                    throw if (it is CancelledException) RollbackException(it) else it
                }
            }
        }
        TaskLauncher(task, component)
        if (rolledBack) return null
        showLog(component, title, done)
        return result
    }

    /** Writes what this kept to the application log, then lists it in a dialog: the changes, then the warnings. */
    private fun showLog(component: Component, title: String, done: String) {
        (changes + warnings).forEach { Msg.info(this, it) }
        val sections = listOf(done to changes, "Warnings" to warnings).filter { it.second.isNotEmpty() }
        val text = sections.joinToString("\n\n") { (heading, lines) -> "$heading:\n" + lines.listed() }
        Msg.showInfo(this, component, title, text.ifEmpty { "Nothing changed." })
    }
}
