package ghicpp.analyzers

import ghicpp.fixup.StartupArrays
import ghidra.app.services.AbstractAnalyzer
import ghidra.app.services.AnalysisPriority
import ghidra.app.services.AnalyzerType
import ghidra.app.util.importer.MessageLog
import ghidra.program.model.address.AddressSetView
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import ghidrakt.diagnose.AnalysisProbe
import ghidrakt.diagnose.MessageLogSink
import ghidrakt.diagnose.report

/**
 * Lays the arrays of functions the C runtime calls before `main` and at exit ([StartupArrays]): MSVC's
 * `_initterm` arrays, gcc's `.init_array`, `.fini_array`, `.ctors` and `.dtors`, and MinGW's `__CTOR_LIST__`
 * and `__DTOR_LIST__`. Their functions are defined, and named `INIT_<address>` or `TERM_<address>` when nothing
 * else named them.
 *
 * Such an array is a run of function pointers whose start code takes the address of, as a vtable's is.
 * Laid as an array, it is no longer one [GenericVftableAnalyzer] seeds a class from.
 */
class StartupArrayAnalyzer :
    AbstractAnalyzer(
        NAME,
        "Lay the arrays of initializer and terminator functions the C runtime calls (_initterm, .init_array, " +
            ".ctors, __CTOR_LIST__ and their exit counterparts), and define and name the functions in them.",
        AnalyzerType.BYTE_ANALYZER,
    ) {
    init {
        // After the debug-info import, whose names win, and before the analyzers that seed vtables from pointer tables.
        priority = AnalysisPriority.LOW_PRIORITY.after()
        setDefaultEnablement(true)
        setSupportsOneTimeAnalysis()
    }

    override fun canAnalyze(program: Program) = true

    override fun added(program: Program, set: AddressSetView, monitor: TaskMonitor, log: MessageLog): Boolean {
        val sink = AnalysisProbe.sinkFor(program, MessageLogSink(log, originator = NAME))
        val laid = StartupArrays(program, sink).lay(set, monitor)
        if (laid > 0) report("laid $laid init or term array(s)")
        return true
    }

    companion object {
        const val NAME = "Init and term function arrays"
    }
}
