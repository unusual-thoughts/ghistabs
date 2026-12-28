package ghicpp.analyzers

import ghicpp.recover.MethodClassPass
import ghicpp.recover.MethodFieldPass
import ghicpp.recover.ParameterTypePass
import ghidra.app.plugin.core.analysis.AutoAnalysisManager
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
import ghidrakt.options.*

/**
 * Guess the class of each non-virtual method from incomplete evidence ([MethodClassPass]). No vtable or RTTI lists
 * these methods, so an unnamed function that takes a `this` goes into the class of the objects its callers pass it.
 * The evidence is the classes that a class pass (MSVC or Itanium RTTI classes, or vftables and classes from pointer
 * tables) or a debug-info import recorded, with their methods and constructors.
 * The pass moves nothing more when run again over an unchanged program, so a run right after another of this
 * instance, with no change to the program between, by an analyzer or a user, returns at once ([isUpToDate]). A class
 * pass that auto-analysis may not follow with this, as a one-time run of *Vftables and classes from pointer
 * tables*, asks for a run of it after ([followClassPass]). With [TYPE_PARAMETERS], parameters then take the classes
 * of the objects their callers pass ([ParameterTypePass]). With [TYPE_FIELDS], each class's fields then take their
 * types from all of its methods ([MethodFieldPass]), so a field a typed parameter is stored in takes its type.
 */
class MethodClassAnalyzer :
    AbstractAnalyzer(
        NAME,
        "Guess, from incomplete evidence, the class of each non-virtual method. No vtable or RTTI lists these " +
            "methods, so an unnamed function that takes a `this` goes into the class of the objects its callers " +
            "pass it, or into the base those classes share. Each guess leaves an Analysis bookmark.",
        AnalyzerType.BYTE_ANALYZER,
    ) {
    /** The program this last ran on, by [Program.getUniqueProgramID], and its modification number then. */
    private var lastRun: Pair<Long, Long>? = null

    init {
        // After MSVC RTTI classes, Itanium RTTI classes and Vftables and classes from pointer tables, whose methods and
        // constructors are the evidence.
        priority = AnalysisPriority.LOW_PRIORITY.after().after().after().after().after()
        setDefaultEnablement(true)
        setSupportsOneTimeAnalysis()
    }

    override fun registerOptions(options: Options, program: Program) =
        options.register(TRUST_GUESSES, TYPE_POINTER_FIELDS, TYPE_PARAMETERS, TYPE_FIELDS)

    override fun canAnalyze(program: Program) = program.compilerSpec.callingConventions.any { it.hasThisPointer() }

    override fun added(program: Program, set: AddressSetView, monitor: TaskMonitor, log: MessageLog): Boolean {
        if (isUpToDate(program)) return true
        val sink = AnalysisProbe.sinkFor(program, MessageLogSink(log, originator = NAME))
        val options = program.analyzerOptions(NAME)
        val result = MethodClassPass(
            program,
            sink,
            trustGuesses = options[TRUST_GUESSES],
            typePointerFields = options[TYPE_POINTER_FIELDS],
        ).run(monitor)
        if (result.moved > 0) report("$result")
        val params = if (options[TYPE_PARAMETERS]) ParameterTypePass(program, sink).run(monitor) else 0
        if (params > 0) report("$params parameter(s) typed from the objects their callers pass")
        val typed = if (options[TYPE_FIELDS]) MethodFieldPass(program, sink).run(monitor) else 0
        if (typed > 0) report("$typed field(s) typed from their classes' methods")
        lastRun = program.uniqueProgramID to program.modificationNumber
        return true
    }

    /** Whether this ran on [program] and nothing changed it since: a run now would move nothing more. */
    fun isUpToDate(program: Program) = lastRun == program.uniqueProgramID to program.modificationNumber

    companion object {
        const val NAME = "Guessed classes of non-virtual methods"

        /** Whether [MethodClassPass] counts its own guesses as evidence, and guesses again off them. */
        val TRUST_GUESSES = BoolOption(
            "Trust guessed method classes",
            "Count the methods it guessed the class of as evidence, as it does the ones a class pass placed, " +
                "and guess again off the calls they make, until nothing more moves",
            false,
        )

        /** Whether [MethodClassPass] types the pointer fields the calls and stores of its evidence show. */
        val TYPE_POINTER_FIELDS = BoolOption(
            "Type pointer fields from calls",
            "Type each undefined pointer field of a class as a pointer to the class whose methods its methods call " +
                "through it, or whose constructor built the objects they store there. The next round counts the " +
                "calls made through a typed field as calls on an object of that class.",
            true,
        )

        /** Whether [ParameterTypePass] types parameters from the class objects their callers pass. */
        val TYPE_PARAMETERS = BoolOption(
            "Type parameters from callers",
            "Type each parameter that an analysis left undefined or an integer as a pointer to the class " +
                "of the objects its callers pass",
            true,
        )

        /** Whether [MethodFieldPass] types each class's fields from all of its methods once they are placed. */
        val TYPE_FIELDS = BoolOption(
            "Type fields from methods",
            "Type each class's fields from what all of its methods load and store through this, " +
                "not only its constructors",
            true,
        )

        /**
         * Have a run of this follow the class pass that just ran on [program], when this is enabled: a one-time
         * run of auto-analysis's instance, with this analyzer's own options, at its priority. In auto-analysis that
         * instance's own run comes first, with nothing between, and the follow-up returns at once
         * ([isUpToDate]); a one-time class pass runs alone.
         */
        fun followClassPass(program: Program, set: AddressSetView) {
            if (!program.isAnalyzerEnabled(NAME)) return
            val mgr = AutoAnalysisManager.getAnalysisManager(program)
            mgr.getAnalyzer(NAME)?.let { mgr.scheduleOneTimeAnalysis(it, set) }
        }
    }
}
