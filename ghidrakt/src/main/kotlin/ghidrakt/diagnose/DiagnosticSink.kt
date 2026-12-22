package ghidrakt.diagnose

import ghidra.app.util.importer.MessageLog
import ghidra.program.model.address.Address
import ghidra.program.model.listing.BookmarkType
import ghidra.program.model.listing.Program
import ghidra.util.Msg
import ghidrakt.diagnose.BookmarkSink.Companion.toBookmark
import java.io.Writer

enum class Level { DEBUG, INFO, WARN, ERROR }

/** The one rendering of a diagnostic's text, shared by every terminal. Null when it has none. */
fun diagnosticText(degrades: String?, message: String?) =
    listOfNotNull(degrades, message).joinToString(" :: ").ifEmpty { null }

interface DiagnosticSink {
    /**
     * A diagnostic event. [count] lets one call stand in for a bulk tally (`log(cat, count = n)`
     * replaces the old `inc(cat, n)`); [message] and [degrades] both null means a silent counter bump.
     *
     * A non-null [degrades] names the artifact this event damaged, and *is* what makes the event a
     * **degradation** — see [degradation], which is just this call with that argument filled in.
     * Degradations are otherwise ordinary events: they count, they bookmark, they carry a level, and
     * nothing keys off the category name.
     */
    fun log(
        category: String,
        message: String? = null,
        level: Level = Level.INFO,
        address: Address? = null,
        degrades: String? = null,
        count: Long = 1,
    )

    fun debug(
        category: String,
        message: String? = null,
        address: Address? = null,
        degrades: String? = null,
        count: Long = 1,
    ) = log(category, message, level = Level.DEBUG, address, degrades, count)

    fun warn(
        category: String,
        message: String? = null,
        address: Address? = null,
        degrades: String? = null,
        count: Long = 1,
    ) = log(category, message, level = Level.WARN, address, degrades, count)

    fun err(
        category: String,
        message: String? = null,
        address: Address? = null,
        degrades: String? = null,
        count: Long = 1,
    ) = log(category, message, level = Level.ERROR, address, degrades, count)

    /**
     * Record a materialization degradation: an ordinary [log] carrying a [degrades], which is what
     * marks it. The stabs import's `StabsDiagnostics` accumulator files every degrades-bearing event as a
     * structured `DegradationRecord` for the per-fixture dumps.
     *
     * A degradation is *an artifact that shipped in worse shape than its input allows* — a struct with
     * a field padded to `Undefined4`, a signature missing its `this`, a skeleton row that lost its
     * line. Ship nothing for the item and it is a plain [warn]; break an invariant or let a Ghidra API
     * throw where we believed it wouldn't and it is an [err] (plus a degradation, if a half-built
     * artifact is left behind). The outcome decides, not the cause: [ghistabs.materialize] `field-dropped`
     * comes from a caught exception and is still a degradation, because the struct went into the DTM
     * one field short.
     *
     * The unit is what a user opens in Ghidra — a DataType, a signature, a rendered file — not the node
     * that failed to resolve. Substituting `Undefined4` for one unresolvable field type degrades the
     * *struct*, which shipped carrying the lie. So every `?: <default>` on an apply path is a
     * degradation site by construction; that is where to look for missing ones.
     *
     * [degrades] must name where — type path, symbol, `source:line` — and [address] should be passed
     * whenever there is one, so the degradation bookmarks where the damage landed. A degradation
     * nobody can navigate to is a warn with extra steps, and this is what keeps the dumps a punch list.
     */
    fun degradation(category: String, degrades: String, detail: String? = null, address: Address? = null) =
        log(category, detail, Level.WARN, address, degrades, 1)
}

object DummySink : DiagnosticSink {
    override fun log(
        category: String,
        message: String?,
        level: Level,
        address: Address?,
        degrades: String?,
        count: Long,
    ) = Unit
}

/** Fan-out sink — tees several sinks, such as an accumulator alongside a terminal (Bookmark/Capturing). */
class TeeSink(private vararg val sinks: DiagnosticSink?) : DiagnosticSink {
    override fun log(
        category: String,
        message: String?,
        level: Level,
        address: Address?,
        degrades: String?,
        count: Long,
    ) {
        for (s in sinks) s?.log(category, message, level, address, degrades, count)
    }
}

/**
 * A diagnostic in transit through [Msg], as the message object. An [ghidra.util.ErrorLogger] that knows this
 * type can keep the fields apart. Every other logger prints [toString], which is the same line [MessageLog] gets.
 */
data class DiagnosticMessage(val category: String, val message: String?, val address: Address?, val degrades: String?) {
    override fun toString(): String {
        val text = diagnosticText(degrades, message)?.let { ": $it" }.orEmpty()
        return if (address != null) "$category at $address$text" else "$category$text"
    }

    /** Logs this to [sink] with [originator] as the category, for a sink that shows one category per line. */
    fun logTo(sink: DiagnosticSink, originator: String, level: Level) =
        sink.log(originator, listOfNotNull(category, message).joinToString(": "), level, address, degrades)
}

/**
 * Writes message-bearing diagnostics at/above [minLevel]: warnings and errors to Ghidra's [MessageLog],
 * which Ghidra shows in a "warnings/errors issued during analysis" dialog when analysis ends, and the
 * rest to the application log ([Msg]), where an analyzer's account of what it did belongs.
 */
class MessageLogSink(
    private val messageLog: MessageLog,
    private val minLevel: Level = Level.INFO,
    // The analyzer (or exporter) writing. Msg's log4j logger takes a String originator as its logger name.
    private val originator: String,
) : DiagnosticSink {
    companion object {
        /**
         * Takes warnings and errors in place of the [MessageLog], when set. A front end without Ghidra's
         * analysis dialog sets it, since AutoAnalysisManager clears its MessageLog unread once analysis ends.
         */
        @Volatile
        var forward: DiagnosticSink? = null
    }

    override fun log(
        category: String,
        message: String?,
        level: Level,
        address: Address?,
        degrades: String?,
        count: Long,
    ) {
        if (diagnosticText(degrades, message) == null || level < minLevel) return
        val diagnostic = DiagnosticMessage(category, message, address, degrades)
        val forward = forward
        when {
            forward != null && level >= Level.WARN -> diagnostic.logTo(forward, originator, level)
            level == Level.ERROR -> messageLog.appendMsg(originator, "ERROR: $diagnostic")
            level == Level.WARN -> messageLog.appendMsg(originator, "$diagnostic")
            level == Level.INFO -> Msg.info(originator, diagnostic)
            else -> Msg.debug(originator, diagnostic)
        }
    }
}

/**
 * Places a Ghidra bookmark for any addressed diagnostic (function entry, data, vtable). A bookmark
 * is a navigation marker, so it is unconditional — no level gate; the bookmark's type carries the
 * severity ([toBookmark]). Counting and MessageLog output are other tee'd sinks' jobs.
 */
class BookmarkSink(private val program: Program) : DiagnosticSink {
    companion object {
        private fun Level.toBookmark() = when (this) {
            Level.DEBUG -> BookmarkType.ANALYSIS
            Level.INFO -> BookmarkType.INFO
            Level.WARN -> BookmarkType.WARNING
            Level.ERROR -> BookmarkType.ERROR
        }
    }
    override fun log(
        category: String,
        message: String?,
        level: Level,
        address: Address?,
        degrades: String?,
        count: Long,
    ) {
        if (address == null) return
        program.bookmarkManager.setBookmark(
            address,
            level.toBookmark(),
            "Stabs:$category",
            "[Stabs][${level.name}] $category: ${diagnosticText(degrades, message)}",
        )
    }
}

/** Streams each diagnostic line at or above [minLevel] to [out], flushing so the log is live. */
class WriterSink(private val minLevel: Level, private val out: Writer) : DiagnosticSink {
    override fun log(
        category: String,
        message: String?,
        level: Level,
        address: Address?,
        degrades: String?,
        count: Long,
    ) {
        val text = diagnosticText(degrades, message)
        if (text == null || level < minLevel) return
        val at = address?.let { "[@$it]" } ?: ""
        out.append("[$level][$category]$at $text\n")
        out.flush()
    }
}
