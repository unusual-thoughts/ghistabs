package ghicpp.gui

import ghidra.program.model.address.Address
import ghidra.program.model.listing.Program
import ghidra.util.Msg
import ghidrakt.*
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
     * Runs [action] in a transaction titled [title], with this as its log, and returns what it returns. A dialog
     * titled [title] then lists what it logged, the changes under the heading [done]. If [action] throws, the
     * transaction is rolled back, an error dialog says why, and the result is null.
     */
    fun <T> run(program: Program, component: Component, title: String, done: String, action: (DiagnosticSink) -> T) =
        runCatching { program.runTransaction(title) { action(this) } }
            .onSuccess { showLog(component, title, done) }
            .onFailure { Msg.showError(this, component, title, it.message) }
            .getOrNull()

    /** Writes what this kept to the application log, then lists it in a dialog: the changes, then the warnings. */
    private fun showLog(component: Component, title: String, done: String) {
        (changes + warnings).forEach { Msg.info(this, it) }
        val sections = listOf(done to changes, "Warnings" to warnings).filter { it.second.isNotEmpty() }
        val text = sections.joinToString("\n\n") { (heading, lines) -> "$heading:\n" + lines.listed() }
        Msg.showInfo(this, component, title, text.ifEmpty { "Nothing changed." })
    }
}
