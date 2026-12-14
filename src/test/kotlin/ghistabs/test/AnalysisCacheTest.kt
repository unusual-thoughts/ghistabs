package ghistabs.test

import ghicpp.analyzers.VtableSweepAnalyzer
import ghidra.app.services.Analyzer
import ghidrakt.test.mustBeEmpty
import ghistabs.entrypoints.StabsAnalyzer
import org.junit.jupiter.api.Test
import java.io.File
import java.util.jar.JarFile

/** What [AnalysisCache]'s key covers: the analysis pass AFTER mode snapshots, and not the import that follows it. */
class AnalysisCacheTest {
    /** Every analyzer ghistabs and ghicpp build, as ClassSearcher finds them, without starting Ghidra. */
    private val analyzers = listOf(StabsAnalyzer::class.java, VtableSweepAnalyzer::class.java).flatMap { analyzer ->
        val root = File(analyzer.protectionDomain.codeSource.location.toURI())
        val paths = when {
            root.isDirectory -> root.walk().map { it.relativeTo(root).invariantSeparatorsPath }.toList()
            else -> JarFile(root).use { jar -> jar.entries().toList().map { it.name } }
        }
        paths.filter { it.endsWith("Analyzer.class") }
            .map { it.removeSuffix(".class").replace('/', '.') }
            .map { Class.forName(it, false, javaClass.classLoader) }
            .filter { Analyzer::class.java.isAssignableFrom(it) && !it.isInterface }
            .toList()
    }

    private val code = AnalysisCache.analysisCode(analyzers)

    @Test
    fun `every analyzer but the stabs one runs`() {
        val added = code.methods.filter { ".added(" in it }.map { it.substringBefore('.') }
        val expected = (analyzers - StabsAnalyzer::class.java).map { it.name.replace('.', '/') }
        (expected - added.toSet()).mustBeEmpty("analyzers whose added() the walk missed")
    }

    @Test
    fun `the stabs import is not part of the key`() {
        // By name and receiver rather than owner, so a move between files cannot make this vacuous.
        code.methods.filter { ".import(Lghistabs/importer/ImportContext;)" in it || ".runOnRecords(" in it }
            .mustBeEmpty("the import is reached")
        code.methods.filter { it.startsWith("ghistabs/render/") }.mustBeEmpty("render code is reached")
    }
}
