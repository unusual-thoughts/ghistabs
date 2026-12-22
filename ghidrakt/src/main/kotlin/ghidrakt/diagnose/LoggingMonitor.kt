package ghidrakt.diagnose

import ghidra.util.ErrorLogger
import ghidra.util.task.TaskMonitor
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import java.time.Duration
import java.time.Instant

@Suppress("TooManyFunctions")
class LoggingMonitor(val inner: TaskMonitor = TaskMonitor.DUMMY) : TaskMonitor by inner {
    @Serializable
    data class Event(
        @Serializable(with = InstantSerializer::class) val time: Instant = Instant.now(),
        val progress: Long,
        val msg: String? = null,
    )

    @Serializable
    data class Phase(val max: Long, val events: MutableList<Event> = mutableListOf()) {
        fun summary() = Summary(
            max,
            events.firstOrNull()?.time,
            events.lastOrNull()?.time?.let { events.first().time.until(it) },
            events.zipWithNext().groupingBy { it.first.msg.orEmpty() }
                .fold(Duration.ZERO) { acc, (a, b) -> acc + a.time.until(b.time) },
            events.size,
            events.minOfOrNull { it.progress },
            events.maxOfOrNull { it.progress },
            events.zipWithNext().all { (x, y) -> y.progress >= x.progress },
        )
    }
    val phases = mutableListOf<Phase>()

    @Serializable
    data class Summary(
        val max: Long,
        @Serializable(with = InstantSerializer::class) val start: Instant?,
        @Serializable(with = DurationSerializer::class) val duration: Duration?,
        val messages: Map<
            String,
            @Serializable(with = DurationSerializer::class)
            Duration,
            >,
        val events: Int,
        val from: Long?,
        val to: Long?,
        val monotonous: Boolean,
    )

    fun event(p: Long, msg: String? = null) {
        phases.lastOrNull()?.events?.apply {
            val last = lastOrNull()
            if (last == null || last.progress != p || last.msg != msg) {
                add(Event(msg = msg, progress = p))
            }
        }
    }

    private var lastMessage: String? = null
    override fun getMessage(): String? = lastMessage
    override fun setMessage(msg: String?) {
        if (msg == "") {
            (inner as ErrorLogger).error(this, "empty message", Exception())
        }
        lastMessage = msg
        event(progress, msg)
        inner.message = msg
    }

    override fun getProgress(): Long = phases.lastOrNull()?.events?.lastOrNull()?.progress ?: 0
    override fun setProgress(p: Long) {
        event(p, message)
        inner.progress = p
    }

    override fun getMaximum(): Long = phases.lastOrNull()?.max ?: 0
    override fun setMaximum(max: Long) {
        event(0, message)
        inner.maximum = max
    }

    override fun incrementProgress(by: Long) {
        progress += by
        inner.incrementProgress(by)
    }

    override fun initialize(max: Long) {
        phases.add(Phase(max))
        inner.initialize(max)
    }

    override fun initialize(max: Long, msg: String) {
        initialize(max)
        message = msg
    }

    override fun incrementProgress() {
        incrementProgress(1L)
    }

    override fun increment() {
        checkCancelled()
        incrementProgress(1L)
    }

    override fun increment(incrementAmount: Long) {
        checkCancelled()
        incrementProgress(incrementAmount)
    }

    object InstantSerializer : KSerializer<Instant> {
        override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("java.time.Instant", PrimitiveKind.STRING)
        override fun serialize(encoder: Encoder, value: Instant) = encoder.encodeString(value.toString())
        override fun deserialize(decoder: Decoder): Instant = Instant.parse(decoder.decodeString())
    }

    object DurationSerializer : KSerializer<Duration> {
        override val descriptor: SerialDescriptor =
            PrimitiveSerialDescriptor("java.time.Duration", PrimitiveKind.DOUBLE)
        override fun serialize(encoder: Encoder, value: Duration) = encoder.encodeDouble(value.toNanos() / 1e9)
        override fun deserialize(decoder: Decoder): Duration = Duration.ofNanos((decoder.decodeDouble() * 1e9).toLong())
    }
}
