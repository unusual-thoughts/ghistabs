package ghicpp.analyzers

import ghicpp.VfptrModel
import ghicpp.abi.msvc.MsvcRttiParser
import ghicpp.recover.ClassPass
import ghicpp.recover.ClassPass.Companion.DISCOVER_OPERATORS
import ghicpp.recover.ClassPass.Companion.FILL_ARRAYS
import ghicpp.recover.ClassPass.Companion.INLINED_CONSTRUCTORS
import ghicpp.recover.ClassPass.Companion.LOCAL_OBJECTS
import ghicpp.recover.ClassPass.Companion.MEMBER_OBJECTS
import ghicpp.recover.ClassPass.Companion.METHOD_SIZES
import ghidra.app.plugin.prototype.MicrosoftCodeAnalyzerPlugin.PEUtil
import ghidra.app.services.AbstractAnalyzer
import ghidra.app.services.AnalysisPriority
import ghidra.app.services.AnalyzerType
import ghidra.app.util.importer.MessageLog
import ghidra.framework.options.Options
import ghidra.program.model.address.AddressSetView
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import ghidrakt.diagnose.AnalysisProbe
import ghidrakt.diagnose.MessageLogSink
import ghidrakt.diagnose.report
import ghidrakt.options.analyzerOptions
import ghidrakt.options.register

/**
 * Class records and virtual members off the MSVC RTTI ([MsvcRttiParser]), for the Class Hierarchy window
 * on a binary with nothing else to say about its classes. Ghidra's `Windows x86 PE RTTI Analyzer` lays
 * and labels the RTTI and the vftables, in class namespaces, but records no base and moves no method:
 * only `RecoverClassesFromRTTIScript` does, and it keeps its hierarchy in a struct description.
 *
 * Late, after that analyzer and after the functions its vftables point at have been made.
 */
class MsvcClassAnalyzer :
    AbstractAnalyzer(
        NAME,
        "Record each class's bases from its MSVC RTTI, and move each virtual function into the class " +
            "that introduced it, and its constructors and destructors off the vftable stores they make",
        AnalyzerType.BYTE_ANALYZER,
    ) {
    init {
        priority = AnalysisPriority.LOW_PRIORITY.after().after()
        setDefaultEnablement(true)
        setSupportsOneTimeAnalysis()
    }

    override fun canAnalyze(program: Program) = PEUtil.isVisualStudioOrClangPe(program)

    override fun registerOptions(options: Options, program: Program) = options.register(
        VfptrModel.OPTION,
        FILL_ARRAYS,
        INLINED_CONSTRUCTORS,
        DISCOVER_OPERATORS,
        MEMBER_OBJECTS,
        LOCAL_OBJECTS,
        METHOD_SIZES,
    )

    override fun added(program: Program, set: AddressSetView, monitor: TaskMonitor, log: MessageLog): Boolean {
        // Nothing to read without RTTI, and the pass would otherwise go over the classes another analyzer made.
        if (!MsvcRttiParser.hasRtti(program)) return false
        val sink = AnalysisProbe.sinkFor(program, MessageLogSink(log, originator = NAME))
        val pass = ClassPass(program, MsvcRttiParser(program, sink), sink, program.analyzerOptions(NAME))
        val result = pass.run(monitor)
        val members = pass.layMembers(result, monitor)
        if (result.classes > 0) {
            report(
                "${result.classes} class(es), ${result.owned} virtual function(s) owned, ${result.moved} moved, " +
                    "${result.shared} shared, ${result.structors} constructor(s) and destructor(s) named, " +
                    "${result.sized} class size(s) recorded, ${result.filled} struct(s) filled, " +
                    "$members member object class(es)",
            )
        }
        return true
    }

    companion object {
        const val NAME = "MSVC RTTI classes"
    }
}
