package ghicpp.hierarchy

import ghicpp.hierarchy.ClassHierarchy.ClassView
import ghicpp.hierarchy.ClassHierarchy.Member
import ghicpp.hierarchy.ClassHierarchy.MemberKind
import ghidra.app.plugin.core.analysis.AutoAnalysisManager
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.test.TestBinaries
import ghidrakt.test.disableWindowsResourceAnalyzer
import ghidrakt.test.mustBe
import ghistabs.importer.ImportOptions.Companion.enableStabsAnalyzer
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.io.File

/**
 * The Class Hierarchy model of a stabs build and a DWARF build of `features/hello.cc`, compared class by class.
 * Each pair comes from one compiler, so the two debug formats describe the same classes: the same bases and size,
 * the same members with the same access, virtuality, cv-qualifiers and parameters, and the same static data members.
 *
 * A line only one build shows is a bug in one of the two readers. `baselines/stabs-dwarf/<DWARF build>.txt` lists the
 * differences not yet fixed, so a fix fails this test until its line is taken out. `-PregenerateBaselines=true`
 * rewrites those files from what the builds show.
 */
@Tag("integration")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class StabsDwarfParityIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    private val described = mutableMapOf<String, Set<String>>()

    @ParameterizedTest(name = "{0} / {1}")
    @MethodSource("pairs")
    fun `the DWARF describes each class as the stabs do`(stabs: String, dwarf: String) {
        val (fromStabs, fromDwarf) = listOf(stabs, dwarf).map { described.getOrPut(it) { describe(it) } }
        val diff = (fromStabs - fromDwarf).map { "stabs only: $it" } + (fromDwarf - fromStabs).map { "DWARF only: $it" }
        val text = diff.sorted().joinToString("") { "$it\n" }
        val baseline = File(BASELINES, "${dwarf.removeSuffix(".exe")}.txt")
        if (System.getProperty("regenerateBaselines") == "true") {
            baseline.parentFile.mkdirs()
            baseline.writeText(text)
        } else {
            text mustBe baseline.takeIf { it.isFile }?.readText().orEmpty()
        }
    }

    private fun describe(fixture: String) = loadProgram(TestBinaries.file("features/$fixture")).use { loaded ->
        val program = loaded.program
        val mgr = AutoAnalysisManager.getAnalysisManager(program)
        program.enableStabsAnalyzer()
        mgr.initializeOptions()
        program.disableWindowsResourceAnalyzer()
        mgr.reAnalyzeAll(null)
        program.runTransaction("auto-analyze") {
            mgr.startAnalysis(TaskMonitor.DUMMY)
            mgr.waitForAnalysis(null, TaskMonitor.DUMMY)
        }
        ClassHierarchy.of(program).lines()
    }

    /** One line for each fact about a class that its debug info states, every class the debug info describes. */
    private fun ClassHierarchy.lines() = classes.filter { it.origin.isDescribed }.flatMap { cls ->
        fun Member.facts() = listOfNotNull(
            parameters,
            signature,
            attrs?.run {
                listOfNotNull(access?.name, virt?.name, "const".takeIf { isConst }, "volatile".takeIf { isVolatile })
            }
                ?.joinToString(" "),
            variants.takeIf { it.isNotEmpty() }?.joinToString(",", "[", "]") { it.code },
            overridden(cls, this)?.let { "overrides ${it.signature}" },
        )
        val members = cls.members.map { m ->
            listOf(m.kind.name, m.name) + (m.facts().takeIf { m.kind >= MemberKind.FUNCTION }.orEmpty())
        }
        (
            listOfNotNull(
                cls.bases.joinToString(", ", "bases ") {
                    listOfNotNull(
                        "virtual".takeIf { _ ->
                            it.isVirtual
                        },
                        it.access?.name,
                        it.name,
                        it.offset?.let { o -> "@$o" },
                    )
                        .joinToString(" ")
                },
                cls.size?.let { "size $it" },
                "abstract".takeIf { cls.isAbstract },
            ) + members.map { it.joinToString(" | ") } + cls.inherited.map { "inherits ${it.label}" } +
                cls.unfilled.map { "unfilled ${it.name}" }
            ).map { "${cls.qualifiedName}: $it" }
    }.toSet()

    private fun pairs() = PAIRS.map { (stabs, dwarf) -> Arguments.of(stabs, dwarf) }

    private companion object {
        val PAIRS = listOf(
            "hello_elf_gcc12" to "hello_elf_gcc12_dwarf3",
            "hello_elf_gcc12" to "hello_elf_gcc12_dwarf4",
            "hello_elf_gcc12" to "hello_elf_gcc12_dwarf5",
            "hello_elf_gcc41" to "hello_elf_gcc41_dwarf2",
            "hello_gcc421.exe" to "hello_gcc421_dwarf2.exe",
        )

        val BASELINES = File("src/test/resources/baselines/stabs-dwarf")
    }
}
