package ghistabs.entrypoints

import ghicpp.ClassRecordSource
import ghicpp.analyzers.ItaniumRttiAnalyzer
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidrakt.*
import ghidrakt.test.mustBe
import ghistabs.integration.FeatureFixtureTest
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/**
 * The Itanium class analyzer leaves a binary with stabs to them, told through [StabsClassRecordSource], which
 * Ghidra's ClassSearcher finds.
 */
@Tag("integration")
class StabsClassRecordSourceIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private fun analyzes(fixture: String): Pair<Boolean, Boolean> =
        loadProgram(FeatureFixtureTest.feature(fixture), "gcc").use {
            ClassRecordSource.describedElsewhere(it.program) to ItaniumRttiAnalyzer().canAnalyze(it.program)
        }

    @Test
    fun `a binary with stabs is described by the stabs, so the analyzer skips it`() {
        analyzes("hello_elf_gcc12") mustBe (true to false)
    }

    @Test
    fun `a stripped binary has no other source, so the analyzer runs`() {
        analyzes("hello_elf_gcc12_stripped") mustBe (false to true)
    }
}
