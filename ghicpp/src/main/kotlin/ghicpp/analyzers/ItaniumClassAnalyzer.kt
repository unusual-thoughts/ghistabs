package ghicpp.analyzers

import ghicpp.ClassRecordSource
import ghicpp.VfptrModel
import ghicpp.abi.itanium.ItaniumRttiParser
import ghicpp.recover.ClassPass
import ghicpp.recover.ClassPass.Companion.DISCOVER_OPERATORS
import ghicpp.recover.ClassPass.Companion.FILL_ARRAYS
import ghicpp.recover.ClassPass.Companion.INLINED_CONSTRUCTORS
import ghicpp.recover.ClassPass.Companion.LOCAL_OBJECTS
import ghicpp.recover.ClassPass.Companion.MEMBER_OBJECTS
import ghicpp.recover.ClassPass.Companion.METHOD_SIZES
import ghidra.app.services.AbstractAnalyzer
import ghidra.app.services.AnalysisPriority
import ghidra.app.services.AnalyzerType
import ghidra.app.util.demangler.gnu.GnuDemangler
import ghidra.app.util.importer.MessageLog
import ghidra.framework.options.Options
import ghidra.program.model.address.AddressSetView
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import ghidrakt.demangleAsCompiled
import ghidrakt.diagnose.AnalysisProbe
import ghidrakt.diagnose.MessageLogSink
import ghidrakt.diagnose.report
import ghidrakt.options.analyzerOptions
import ghidrakt.options.register

/**
 * Class records and virtual members off the Itanium RTTI ([ItaniumRttiParser]), what [MsvcClassAnalyzer] does
 * for MSVC: on a gcc 3+ binary with no debug info, a stripped one included once [RttiSymbolAnalyzer] has put
 * its RTTI labels back. A binary another [ClassRecordSource] describes gets its classes from it.
 *
 * After [VtableSweepAnalyzer], whose `vtable` labels it reads.
 */
class ItaniumClassAnalyzer :
    AbstractAnalyzer(
        NAME,
        "Record each class's bases from its Itanium typeinfo, and move each virtual function into the class " +
            "that introduced it, and its destructors off the vtable stores they make",
        AnalyzerType.BYTE_ANALYZER,
    ) {
    init {
        priority = AnalysisPriority.LOW_PRIORITY.after().after().after()
        setDefaultEnablement(true)
        setSupportsOneTimeAnalysis()
    }

    override fun canAnalyze(program: Program) =
        GnuDemangler().canDemangle(program) && !ClassRecordSource.describedElsewhere(program)

    /** Also has the GNU demangler spell its names as compiled ([demangleAsCompiled]), as the class records do. */
    override fun registerOptions(options: Options, program: Program) {
        options.register(
            VfptrModel.OPTION,
            FILL_ARRAYS,
            INLINED_CONSTRUCTORS,
            DISCOVER_OPERATORS,
            MEMBER_OBJECTS,
            LOCAL_OBJECTS,
            METHOD_SIZES,
        )
        if (canAnalyze(program)) program.demangleAsCompiled()
    }

    override fun added(program: Program, set: AddressSetView, monitor: TaskMonitor, log: MessageLog): Boolean {
        // Nothing to read without RTTI, and the pass would otherwise go over the classes another analyzer made.
        if (!ItaniumRttiParser.hasRtti(program)) return false
        val sink = AnalysisProbe.sinkFor(program, MessageLogSink(log, originator = NAME))
        val pass = ClassPass(program, ItaniumRttiParser(program, sink), sink, program.analyzerOptions(NAME))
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
        const val NAME = "Itanium RTTI classes"
    }
}
