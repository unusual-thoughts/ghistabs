package ghicpp.analyzers

import ghicpp.VfptrModel
import ghicpp.abi.itanium.Itanium
import ghicpp.abi.itanium.ItaniumRttiParser
import ghicpp.recover.ClassStructFiller
import ghicpp.recover.VirtualBasePass
import ghidra.app.services.AbstractAnalyzer
import ghidra.app.services.AnalysisPriority
import ghidra.app.services.AnalyzerType
import ghidra.app.util.demangler.gnu.GnuDemangler
import ghidra.app.util.importer.MessageLog
import ghidra.framework.options.Options
import ghidra.program.model.address.AddressSetView
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import ghidrakt.diagnose.AnalysisProbe
import ghidrakt.diagnose.MessageLogSink
import ghidrakt.diagnose.report
import ghidrakt.options.BoolOption
import ghidrakt.options.analyzerOptions
import ghidrakt.options.get
import ghidrakt.options.register

/**
 * Places the virtual bases a class struct lacks where its Itanium vtable says they are ([VirtualBasePass] over
 * [ItaniumRttiParser.withVtables]), on whatever class structs the program has. Then points each untyped `{vfptr}`
 * at the vftable the sweep laid where it points ([ClassStructFiller.typeVfptrs]), once the virtual bases that hold
 * some of them are in place, under the [VfptrModel] set for [ItaniumRttiAnalyzer]'s class structs. After
 * [GccVftableLayoutAnalyzer] and the Demangler analyzer, whose labels it finds classes by, and after the debug-info
 * importer, whose recorded class structs it falls back on.
 */
class ItaniumVirtualBaseAnalyzer :
    AbstractAnalyzer(
        NAME,
        "Lay the virtual bases a gcc class struct lacks where its Itanium vtable and typeinfo say they are, " +
            "and point its untyped vtable pointers at their vftables",
        AnalyzerType.BYTE_ANALYZER,
    ) {
    init {
        priority = AnalysisPriority.LOW_PRIORITY.after().after().after()
        setDefaultEnablement(true)
        setSupportsOneTimeAnalysis()
    }

    override fun canAnalyze(program: Program) = GnuDemangler().canDemangle(program)

    override fun added(program: Program, set: AddressSetView, monitor: TaskMonitor, log: MessageLog): Boolean {
        val sink = AnalysisProbe.sinkFor(program, MessageLogSink(log, originator = NAME))
        val classes = ItaniumRttiParser(program, sink).withVtables()
        val placed = VirtualBasePass(program, Itanium, sink).placeAll(classes)
        if (placed > 0) report("placed $placed virtual base(s)")
        if (program.analyzerOptions(NAME)[TYPE_VFPTRS]) {
            val model = program.analyzerOptions(ItaniumRttiAnalyzer.NAME)[VfptrModel.OPTION]
            val typed = ClassStructFiller(program, Itanium, sink, model).typeVfptrs(classes)
            if (typed > 0) report("typed $typed vtable pointer(s)")
        }
        return true
    }

    override fun registerOptions(options: Options, program: Program) = options.register(TYPE_VFPTRS)

    companion object {
        const val NAME = "Itanium virtual bases"

        val TYPE_VFPTRS = BoolOption(
            "Type vtable pointers",
            "Point each {vfptr} that the debug info left untyped, as DWARF does, at the vftable laid where it points",
            true,
        )
    }
}
