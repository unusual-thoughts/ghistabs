package ghicpp.dissect

import ghidra.app.plugin.core.analysis.AutoAnalysisManager
import ghidra.program.model.pcode.Varnode
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.test.TestBinaries
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import java.io.File

/**
 * How often the decompiler leaves an add's or a subtract's offset as something other than a literal constant that
 * still traces back to one, and where [constant] reads a varnode differently from the trace through [offsetFrom].
 */
@Tag("probe")
class ConstantFoldingProbe : AbstractGhidraHeadlessIntegrationTest() {
    @ParameterizedTest
    @CsvSource("crypto_mi_test_gcc421.exe, gcc", "box2d_tests, gcc", "xmltest, gcc")
    fun dump(name: String, compiler: String) {
        val only = System.getenv("PROBE_FIXTURE")
        assumeTrue(only == null || name.contains(only))
        val file = TestBinaries.file(name)
        loadProgram(file, compiler).use { loaded ->
            val program = loaded.program
            val mgr = AutoAnalysisManager.getAnalysisManager(program)
            mgr.initializeOptions()
            mgr.reAnalyzeAll(null)
            program.runTransaction("auto-analyze") {
                mgr.startAnalysis(TaskMonitor.DUMMY)
                mgr.waitForAnalysis(null, TaskMonitor.DUMMY)
            }
            val funcs = program.functionManager.functions.filterNot { it.isExternal || it.isThunk }.toList()
            val offsetting = mutableMapOf<String, Int>()
            val literal = mutableMapOf<String, Int>()
            val traced = mutableListOf<String>()
            val differ = mutableListOf<String>()
            var varnodes = 0
            fun Varnode.oldConstant() = offsetFrom().let { (base, offset) -> base.asConstant()?.plus(offset) }
            fun Varnode.chain(depth: Int = 0): String = when {
                isConstant -> "0x${offset.toString(16)}"

                depth > 3 -> "…"

                else -> definition?.let {
                    "${it::class.simpleName}(${it.inputs.joinToString { v -> v.chain(depth + 1) }})"
                }
                    ?: "v"
            }
            program.decompileEach(funcs, TaskMonitor.DUMMY, "probe") { f, high ->
                val ops = high.pcodeOps.asSequence().map { it.typed }.toList()
                for (op in ops.filterIsInstance<Op.Offsetting>()) {
                    val kind = op::class.simpleName.orEmpty()
                    offsetting.merge(kind, 1, Int::plus)
                    if (op.constantOffset != null) {
                        literal.merge(kind, 1, Int::plus)
                    } else if (op.offset { it.constant() } != null) {
                        traced += "${f.entryPoint} ${f.name}: ${op.raw.seqnum.target} ${op.output.chain()}"
                    }
                }
                for (v in ops.flatMap { it.inputs + listOfNotNull(it.output) }.distinct()) {
                    varnodes++
                    val (old, new) = v.oldConstant() to v.constant()
                    if (old != new) differ += "${f.entryPoint} ${f.name}: old=$old new=$new ${v.chain()}"
                }
            }
            val out = File("build/test-output/constant-folding/${file.name}.txt")
            out.parentFile.mkdirs()
            out.bufferedWriter().use { w ->
                w.write("functions: ${funcs.size}, varnodes read: $varnodes\n\n")
                w.write("offsetting ops: total, literal constant offset\n")
                offsetting.toSortedMap().forEach { (k, n) -> w.write("$k: $n ${literal[k] ?: 0}\n") }
                w.write("\noffsets that are not literal but trace to a constant: ${traced.size}\n")
                traced.forEach { w.write("$it\n") }
                w.write("\nvarnodes where constant() now differs from the offsetFrom trace: ${differ.size}\n")
                differ.forEach { w.write("$it\n") }
            }
        }
    }
}
