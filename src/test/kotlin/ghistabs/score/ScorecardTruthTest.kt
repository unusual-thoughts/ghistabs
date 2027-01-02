package ghistabs.score

import ghicpp.score.TruthSpec
import ghicpp.score.Truths
import ghicpp.score.json
import ghicpp.score.readTruth
import ghicpp.score.truthOf
import ghicpp.score.writeTruth
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.io.File

/**
 * Makes each of ghicpp's scorecard [Truths] again, stabs importer and all, and holds it to the committed one:
 * a change to the stabs import that moves a truth shows here. With `-PregenerateTruth=true` it writes the truth
 * instead, and `-Pfixture=<binary>[,…]` narrows it to those. Review a truth's diff as you would a fixture's.
 */
@Tag("truth")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class ScorecardTruthTest : AbstractGhidraHeadlessIntegrationTest() {
    fun truths() = Truths.ALL

    @ParameterizedTest(name = "{0}")
    @MethodSource("truths")
    fun truth(spec: TruthSpec) {
        val only = System.getProperty("fixtureFilter").orEmpty().split(',').map(String::trim).filter(String::isNotEmpty)
        assumeTrue(only.isEmpty() || spec.binary in only, "excluded by -Pfixture")
        assumeTrue(File(spec.dir, spec.binary).isFile, "${spec.binary} is not on disk")
        val truth = truthOf(spec)
        check(spec.recovered || spec.symbols || truth.snapshot.hierarchy.classes.any { it.origin.isDescribed }) {
            "${spec.name}: no class came from debug info"
        }
        if (System.getProperty("regenerateTruth") == "true") {
            writeTruth(spec.name, truth)
        } else {
            assertEquals(readTruth(spec.name).json, truth.json, "${spec.name} moved: -PregenerateTruth=true writes it")
        }
    }
}
