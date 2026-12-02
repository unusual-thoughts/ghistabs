package ghidrakt

import ghidra.app.decompiler.DecompInterface
import ghidra.program.model.data.DataTypeManager
import ghidra.program.model.listing.Program
import ghidra.util.task.CancelOnlyWrappingTaskMonitor
import ghidra.util.task.TaskMonitor

/**
 * [this] passing on cancellation alone, for a Ghidra command run once per item of a loop [this] shows the
 * progress of: `DisassembleCommand` and `CreateFunctionCmd` set a monitor's maximum, progress and message.
 */
val TaskMonitor.cancelOnly: TaskMonitor get() = CancelOnlyWrappingTaskMonitor(this)

/**
 * [Program] rather than `DomainObject`: 11.1 folded `UndoableDomainObject`'s transaction API into
 * `DomainObject`, but a Program reaches it either way. So this needs no version-variant source.
 */
fun <T> Program.runTransaction(description: String = "Kotlin Lambda Transaction", transaction: () -> T): T =
    transacting(startTransaction(description), { id, commit -> endTransaction(id, commit) }, transaction)

/**
 * Runs [block] in a transaction that is always rolled back, whatever [block] changed: for a look at the program
 * as it would be after a change.
 */
fun <T> Program.rolledBack(description: String, block: () -> T): T {
    val txID = startTransaction(description)
    try {
        return block()
    } finally {
        endTransaction(txID, false)
    }
}

fun <T> DataTypeManager.runTransaction(description: String = "Kotlin Lambda Transaction", transaction: () -> T): T =
    transacting(startTransaction(description), { id, commit -> endTransaction(id, commit) }, transaction)

/** [body] in the transaction [id], committed if it returns and rolled back if it throws. */
private fun <T> transacting(id: Int, end: (Int, Boolean) -> Unit, body: () -> T): T = try {
    body().also { end(id, true) }
} catch (e: Throwable) {
    end(id, false)
    throw e
}

/** [f] over this decompiler open on [program], null if it would not open; disposed of either way. */
fun <T> DecompInterface.useWith(program: Program, f: (DecompInterface) -> T): T? = try {
    if (openProgram(program)) f(this) else null
} finally {
    dispose()
}
