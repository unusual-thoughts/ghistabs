package ghicpp.score

import ghicpp.ClassRecordSource
import ghicpp.analyzers.*
import ghicpp.ooa.OoFactExporter
import ghicpp.score.Truth.Companion.withBasesOf
import ghidra.app.plugin.core.analysis.AutoAnalysisManager
import ghidra.framework.options.OptionType
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.SourceType
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.test.TestBinaries
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.io.File

/**
 * How a subject binary's classes are recovered: off its RTTI, the default analysis, or as if it had none,
 * every RTTI analyzer off and the vftables found from pointer tables instead.
 */
enum class Recovery { RTTI, NO_RTTI }

/**
 * One scorecard: [subject], a binary with no symbols, recovered by [recovery], scored against what is known
 * of its classes. [twin] is the binary it was stripped from, so the same addresses; [source] a build of the
 * same source with stabs, for a subject with no twin, or whose twin has symbols but no stabs, to say its
 * bases. [labelled] names the runtime functions the heuristics look for (operator new and delete, memset,
 * the pure virtual stub) before the analysis, at the twin's addresses for them.
 */
data class ScorecardCase(
    val subject: String,
    val recovery: Recovery,
    val twin: String? = null,
    val source: String? = null,
    val labelled: Boolean = false,
    /** The [twin] is the subject itself, its classes recovered off its RTTI: their vtables known, their methods not. */
    val twinRecovered: Boolean = false,
    /** The compiler spec the subject loads with: `windows` for an MSVC build, whose class analyzer wants it. */
    val compiler: String = "gcc",
    /** The subject keeps its debug info, so what is scored is the class record a source such as DWARF reads off it. */
    val described: Boolean = false,
    val dir: File = TestBinaries.DIR,
) {
    /** The twin loads as the subject does when it is the subject; a stabs or symbols build is gcc's. */
    val twinCompiler: String get() = if (twinRecovered) compiler else "gcc"

    val id: String get() =
        subject.substringBefore('.') + "-" + recovery.name.lowercase().replace('_', '-') +
            if (labelled) "-labelled" else ""

    override fun toString() = id
}

/** Slice [n] of [of] of a scorecard's cases: every case whose index is `n - 1` modulo [of]. */
data class Shard(val n: Int, val of: Int)

/**
 * The C++ class recovery's integration entrypoint: scores what it makes of each of [cases] against ground
 * truth, and holds every score to its baseline.
 *
 * The truth is committed, one gzipped JSON per truth binary under `src/test/resources/ghicpp/scorecard/truth/`: the
 * class view a stabs import, or a binary's own symbols, gives its twin. So scoring needs nothing but the
 * subject binaries and this package; the root project's `scorecardTruth -PregenerateTruth=true` rebuilds the files from
 * the truth binaries ([Truths]),
 * which takes the stabs importer. Review their diff as you would a fixture's.
 *
 * Each score is a counter per attribute (`<attribute>-tp`, `-fp`, `-fn`), checked against
 * `src/test/resources/ghicpp/scorecard/baselines/<case>.json`. The instances behind each `-fp` and `-fn` counter,
 * one `<counter> <instance>` line each, are checked against `<case>.instances.txt` next to it.
 *
 * The test fails when a counter moves or an instance appears or disappears. With `-PignoreBaselines=true` it
 * writes the new baseline to `build/test-output/shifted-baselines/` instead, which CI uploads.
 * `-PregenerateBaselines=true` rewrites the committed baselines. Each case's scorecard, its instances by
 * attribute, and both serialized class views are written to `build/test-output/scorecards/<case>/`.
 *
 * Each scorecard is an abstract `<Name>Scorecards` class. The build generates its test classes,
 * `<Name>ScorecardIntegrationTest1` to `N`, one per [Shard] (`:ghicpp:generateScorecardShards`). Gradle hands
 * whole classes to its test JVMs, so a scorecard's cases are shared between them that way.
 */
@Tag("integration")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
abstract class ScorecardFixtureTest : AbstractGhidraHeadlessIntegrationTest() {
    abstract fun cases(): List<ScorecardCase>

    abstract val shard: Shard

    fun shardCases() = cases().filterIndexed { i, _ -> i % shard.of == shard.n - 1 }

    // One read, or generation, of each truth for every case scored against it.
    private val truths = mutableMapOf<String, TruthFile>()

    @ParameterizedTest(name = "{0}")
    @MethodSource("shardCases")
    fun scorecard(case: ScorecardCase) {
        val subjectFile = File(case.dir, case.subject)
        assumeTrue(accepts(case.subject), "excluded by -Pfixture")
        assumeTrue(subjectFile.isFile, "${case.subject} is not on disk")
        val truth = truthFor(case)
        val runtime = case.twin?.takeIf { case.labelled }?.let { truthOf(case, it).runtime }.orEmpty()
        assumeTrue(!case.labelled || runtime.isNotEmpty(), "the twin names no runtime function to label")
        val out = File(OUTPUT_DIR, case.id).apply { mkdirs() }
        val prolog = System.getProperty("ooprolog").orEmpty().takeIf { it.isNotEmpty() }?.let(::File)
        // Decompiles every function of the subject, so only on request: -PooFacts, or -Pooprolog to solve them.
        val facts = File(out, "ooanalyzer.facts").takeIf { prolog != null || System.getProperty("ooFacts") == "true" }
        var slots: Set<Long>? = null
        val subject = snapshotOf(subjectFile, case.compiler, { prepare(case, runtime) }) {
            if (truth.sameBinary) slots = slotTargets(truth.snapshot.vtables)
            facts?.bufferedWriter()?.use { OoFactExporter(this).write(it) }
        }
        val card = Scorer(truth, subject, slots).score()

        val against = listOfNotNull(case.twin, case.source).joinToString(" + ")
        val labels = runtime.entries.joinToString("\n", "\n## Labelled before the analysis\n\n", "\n") {
            "- `${it.key}` at %x".format(it.value)
        }
        File(out, "scorecard.md").writeText(
            card.markdown("${case.id}: ${case.subject} against $against") +
                labels.takeIf { runtime.isNotEmpty() }.orEmpty(),
        )
        File(out, "subject.json").writeText(PRETTY.encodeToString(Snapshot.serializer(), subject))
        File(out, "truth.json").writeText(PRETTY.encodeToString(Snapshot.serializer(), truth.snapshot))
        checkBaseline(case, card.counters() + (UNATTACHED to subject.unattachedVirtuals.toLong()), card.instanceLines())
        if (prolog != null && facts != null) solve(case, truth, facts, prolog)
        System.getProperty("pharosResults").orEmpty().takeIf { it.isNotEmpty() }?.let { dir ->
            // A no-RTTI case takes the results of the same facts solved with `--rtti false`, where there are some.
            val ran = listOfNotNull("no-rtti.".takeIf { case.recovery == Recovery.NO_RTTI }, "")
                .map { File(dir, "${case.subject}.${it}results") }.firstOrNull { it.isFile } ?: return@let
            score(truth, File(dir, "${case.subject}.facts"), ran, "pharos", "${case.id}: Pharos' ooanalyzer", out)
        }
    }

    /**
     * Runs OOAnalyzer's Prolog rules, from Pharos' `share/prolog` at [prolog], over the facts the subject's
     * program gave, and scores the classes they recover as ours are, into `ooanalyzer-scorecard.md` beside
     * ours. Not held to a baseline: what moves it is OOAnalyzer's rules and the facts' fidelity.
     */
    private fun solve(case: ScorecardCase, truth: Truth, facts: File, prolog: File) {
        val out = facts.parentFile
        val results = File(out, "ooanalyzer.results")
        val log = File(out, "ooprolog.log")
        val process = ProcessBuilder(
            "swipl",
            File(prolog, "oorules/ooprolog.pl").path,
            "--library-path",
            File(prolog, "oorules").path,
            "--facts",
            facts.path,
            "--results",
            results.path,
            // A case recovered as if it had no RTTI has the solver ignore the RTTI facts the memory still gives.
            "--rtti",
            (case.recovery == Recovery.RTTI).toString(),
        ).redirectErrorStream(true).redirectOutput(log).start()
        val done = process.waitFor(OOPROLOG_TIMEOUT_MINUTES, java.util.concurrent.TimeUnit.MINUTES)
        if (!done) process.destroyForcibly()
        assumeTrue(done && results.isFile, "ooprolog gave no results for ${case.id}: see $log")
        score(truth, facts, results, "ooanalyzer", "${case.id}: OOAnalyzer's rules over our facts", out)
    }

    /**
     * OOAnalyzer's [results], from [facts], scored against [truth]: `<prefix>-scorecard.md`, its class view and
     * its counters, in [out]. `-PpharosResults=<dir>` scores a Pharos `ooanalyzer` run's `<subject>.results`
     * (with its `<subject>.facts`, `-F`) this way too, beside ours.
     */
    private fun score(truth: Truth, facts: File, results: File, prefix: String, title: String, out: File = OUTPUT_DIR) {
        val text = facts.takeIf { it.isFile }?.readText().orEmpty()
        val purecalls = PURECALL.findAll(text).map { it.groupValues[1].toLong(16) }.toSet()
        val demangled = TYPE_DESCRIPTOR.findAll(text).associate { it.groupValues[1] to it.groupValues[2] }
        val solved = OoResults(results.readText(), purecalls, demangled).snapshot(results.name)
        val card = Scorer(truth, solved).score()
        File(out, "$prefix-scorecard.md").writeText(card.markdown(title))
        File(out, "$prefix-subject.json").writeText(PRETTY.encodeToString(Snapshot.serializer(), solved))
        File(out, "$prefix-counters.json")
            .writeText(PRETTY.encodeToString(COUNTERS, card.counters().toSortedMap()) + "\n")
    }

    private fun truthFor(case: ScorecardCase): Truth {
        val twin = case.twin?.let { truthOf(case, it).snapshot }
        val source = case.source?.let { truthOf(case, it, asSource = true).snapshot }
        return when {
            twin != null && source == null ->
                Truth(twin, Truth.describedScope(twin.hierarchy), sameBinary = true, sameLayout = true)

            twin != null && source != null -> {
                val sourceScope = Truth.describedScope(source.hierarchy)
                val names = sourceScope.mapNotNull { source.hierarchy[it]?.qualifiedName }.toSet()
                val scope = twin.hierarchy.classes.filter { it.qualifiedName in names }.mapTo(HashSet()) { it.id }
                val described = twin.withBasesOf(source.hierarchy, sourceScope)
                Truth(described, scope, sameBinary = true, sameLayout = false, membersKnown = !case.twinRecovered)
            }

            source != null ->
                Truth(source, Truth.describedScope(source.hierarchy), sameBinary = false, sameLayout = false)

            else -> error("${case.id} has neither a twin nor a source to score against")
        }
    }

    /** The committed truth [binary] gives; a twin that is the subject's own RTTI recovery is named after that. */
    private fun truthOf(case: ScorecardCase, binary: String, asSource: Boolean = false): TruthFile {
        val name = binary.substringBefore('.') + if (case.twinRecovered && !asSource) "-rtti" else ""
        return truths.getOrPut(name) { readTruth(name) }
    }

    /** The addresses that the words of the truth's [vtables] hold, read from this program, the binary they describe. */
    private fun Program.slotTargets(vtables: List<VtableExtent>): Set<Long> = vtables.flatMapTo(HashSet()) { v ->
        val ptr = defaultPointerSize.toLong()
        (v.start until v.end step ptr).mapNotNull { at ->
            runCatching { pointerAt(addressFactory.defaultAddressSpace.getAddress(at)) }.getOrNull()?.offset
        }
    }

    private fun Program.prepare(case: ScorecardCase, runtime: Map<String, Long>) {
        if (!case.described) {
            // A subject that still carries stabs (a `_stripped` PE keeps them) is recovered as if it had none.
            runTransaction("strip") {
                for (name in listOf(".stab", ".stabstr")) {
                    memory.getBlock(name)?.let { memory.removeBlock(it, TaskMonitor.DUMMY) }
                }
            }
            check(!ClassRecordSource.describedElsewhere(this)) { "$name is still described by something else" }
        }
        if (case.recovery == Recovery.NO_RTTI) {
            // The analyzers' options are registered only once the manager has been asked for them.
            AutoAnalysisManager.getAnalysisManager(this).initializeOptions()
            val analysis = getOptions(Program.ANALYSIS_PROPERTIES)
            val rttiAnalyzers = analysis.optionNames.filter { name ->
                analysis.getType(name) == OptionType.BOOLEAN_TYPE && '.' !in name &&
                    (name in OUR_RTTI_ANALYZERS || "RTTI" in name)
            }
            runTransaction("no rtti") {
                rttiAnalyzers.forEach { analysis.setBoolean(it, false) }
                analysis.setBoolean(GenericVftableAnalyzer.NAME, true)
            }
        }
        if (runtime.isNotEmpty()) {
            runTransaction("label runtime") {
                for ((name, offset) in runtime) {
                    symbolTable.createLabel(imageBase.getNewAddress(offset), name, SourceType.USER_DEFINED).setPrimary()
                }
            }
        }
    }

    private fun checkBaseline(case: ScorecardCase, counters: Map<String, Long>, instances: List<String>) {
        val committed = File(BASELINE_DIR, "${case.id}.json")
        val committedInstances = File(BASELINE_DIR, "${case.id}.instances.txt")
        val text = PRETTY.encodeToString(COUNTERS, counters.toSortedMap()) + "\n"
        val instanceText = instances.joinToString("") { "$it\n" }
        if (System.getProperty("regenerateBaselines") == "true") {
            committed.parentFile.mkdirs()
            committed.writeText(text)
            committedInstances.writeText(instanceText)
            return
        }
        assumeTrue(committed.isFile, "no committed baseline for ${case.id}")
        val baseline = COMPACT.decodeFromString(COUNTERS, committed.readText())
        val baselineInstances = committedInstances.takeIf { it.isFile }?.readLines().orEmpty()
        if (baseline == counters && baselineInstances == instances) return
        SHIFTED_DIR.mkdirs()
        File(SHIFTED_DIR, "scorecard-${case.id}.json").writeText(text)
        File(SHIFTED_DIR, "scorecard-${case.id}.instances.txt").writeText(instanceText)
        val drift = (baseline.keys + counters.keys).toSortedSet()
            .filter { baseline[it] != counters[it] }
            .map { "$it: ${baseline[it]} -> ${counters[it]}" } +
            (instances - baselineInstances.toSet()).map { "+ $it" } +
            (baselineInstances - instances.toSet()).map { "- $it" }
        if (System.getProperty("ignoreBaselines") != "true") {
            assertEquals(emptyList<String>(), drift, "${case.id} scorecard moved")
        }
    }

    companion object {
        val OUTPUT_DIR = File("build/test-output/scorecards")
        private val SHIFTED_DIR = File("build/test-output/shifted-baselines")
        private val BASELINE_DIR = File("src/test/resources/ghicpp/scorecard/baselines")
        private val PRETTY = Json { prettyPrint = true }
        private val COMPACT = Json { ignoreUnknownKeys = true }
        private val COUNTERS = MapSerializer(String.serializer(), Long.serializer())
        private val PURECALL = Regex("""^purecall\(0x([0-9a-f]+)\)\.""", RegexOption.MULTILINE)
        private val TYPE_DESCRIPTOR =
            Regex("""^rTTITypeDescriptor\(\w+, \w+, '([^']*)', '([^']*)'\)\.""", RegexOption.MULTILINE)
        private const val OOPROLOG_TIMEOUT_MINUTES = 30L

        /** The counter of the subject's virtual functions in no class, trivial stubs left out: fewer is better. */
        private const val UNATTACHED = "vfunctions-unattached"

        /** `-Pfixture=<subject>[,…]` narrows the cases to those subjects. */
        private fun accepts(subject: String) = System.getProperty("fixtureFilter").orEmpty()
            .split(',').map(String::trim).filter(String::isNotEmpty).let { it.isEmpty() || subject in it }

        private val OUR_RTTI_ANALYZERS = setOf(
            ItaniumRttiAnalyzer.NAME,
            MsvcRttiAnalyzer.NAME,
            ItaniumLabelAnalyzer.NAME,
            ItaniumLayoutAnalyzer.NAME,
            ItaniumVirtualBaseAnalyzer.NAME,
            GccVftableLayoutAnalyzer.NAME,
        )
    }
}
