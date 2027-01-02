package ghicpp.analyzers

import ghicpp.recover.MethodClassPass
import ghicpp.recover.MethodFieldPass
import ghicpp.recover.ParameterTypePass
import ghicpp.recover.ThisClusterPass
import ghidra.app.plugin.core.analysis.AutoAnalysisManager
import ghidra.app.services.AbstractAnalyzer
import ghidra.app.services.AnalysisPriority
import ghidra.app.services.AnalyzerType
import ghidra.app.util.importer.MessageLog
import ghidra.framework.options.Options
import ghidra.program.model.address.AddressSetView
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import ghidrakt.diagnose.AnalysisProbe
import ghidrakt.diagnose.MessageLogSink
import ghidrakt.diagnose.report
import ghidrakt.options.*

/**
 * Spread the classes that a class pass (MSVC or Itanium RTTI classes, or vftables and classes from pointer tables) or
 * a debug-info import recorded to the code that uses their objects. A class pass finds a class's virtual functions
 * and structors through its vtables, but no vtable or RTTI lists its non-virtual methods. This guesses their classes
 * from the objects their callers pass them ([MethodClassPass]). With [THIS_CLUSTERS], the functions called on one
 * object then go into one class, a recorded one or a new one ([ThisClusterPass]). With
 * [TYPE_POINTER_FIELDS], [TYPE_PARAMETERS] and [TYPE_FIELDS], it also types pointer fields, parameters and fields
 * from those objects and methods. Every result is a guess from incomplete evidence.
 *
 * The pass moves nothing more when run again over an unchanged program, so a run right after another of this
 * instance, with no change to the program between, by an analyzer or a user, returns at once ([isUpToDate]). A class
 * pass that auto-analysis may not follow with this, as a one-time run of *Vftables and classes from pointer
 * tables*, asks for a run of it after ([followClassPass]). Parameters are typed before fields ([ParameterTypePass],
 * [MethodFieldPass]), so a field that a typed parameter is stored in takes its type.
 *
 * A field or a parameter typed as a pointer to a class shows the class of the objects that methods are called on
 * through it. The passes therefore run again until a round moves no method, and each round reads only what the round
 * before changed. The functions called by the methods of the classes holding newly typed fields, and by the functions
 * with newly typed parameters, are guessed again, off all their call sites. The methods that moved are read for the
 * objects they pass, and the fields of their classes are typed again.
 */
class MethodClassAnalyzer :
    AbstractAnalyzer(
        NAME,
        "Spread the classes that the class analyzers or a debug-info import recovered to the code that uses " +
            "their objects. Its main job is the non-virtual methods, which no vtable or RTTI lists. An unnamed " +
            "function that takes a `this` goes into the class of the objects its callers pass it, or into the base " +
            "those classes share. Its options also type pointer fields, parameters and fields from those objects. " +
            "All of it is guessed from incomplete evidence, and each method it moves gets an Analysis bookmark.",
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

    override fun registerOptions(options: Options, program: Program) = options.register(
        TRUST_GUESSES,
        TYPE_POINTER_FIELDS,
        THIS_CLUSTERS,
        TYPE_PARAMETERS,
        TYPE_FIELDS,
        PLACEHOLDER_VTABLES,
    )

    override fun canAnalyze(program: Program) = program.compilerSpec.callingConventions.any { it.hasThisPointer() }

    override fun added(program: Program, set: AddressSetView, monitor: TaskMonitor, log: MessageLog): Boolean {
        if (isUpToDate(program)) return true
        val sink = AnalysisProbe.sinkFor(program, MessageLogSink(log, originator = NAME))
        val options = program.analyzerOptions(NAME)

        // Each run reads the recorded classes afresh, the ones a group of calls on `this` made among them.
        fun classes() = MethodClassPass(
            program,
            sink,
            trustGuesses = options[TRUST_GUESSES],
            typePointerFields = options[TYPE_POINTER_FIELDS],
            placeholderVtables = options[PLACEHOLDER_VTABLES],
        )
        val clusters = ThisClusterPass(program, sink).takeIf { options[THIS_CLUSTERS] }
        val params = ParameterTypePass(program, sink).takeIf { options[TYPE_PARAMETERS] }
        val fields = MethodFieldPass(program, sink).takeIf { options[TYPE_FIELDS] }

        tailrec fun settle(typedIn: Set<Long>, typedParams: Set<Function>, round: Int = 2) {
            if ((typedIn.isEmpty() && typedParams.isEmpty()) || round > MAX_ROUNDS) return
            val result = classes().run(monitor, typedIn, typedParams)
            if (result.moved == 0) return
            val inParams = params?.run(result.placed, monitor).orEmpty()
            val typed = fields?.run(monitor, result.placed.map { it.parentNamespace.id }).orEmpty()
            val counts = "${inParams.values.sum()} parameter(s) and ${typed.values.sum()} field(s) typed"
            report("Round $round: $result, $counts")
            settle(typed.keys, inParams.keys, round + 1)
        }

        val result = classes().run(monitor)
        if (result.moved > 0) report("$result")
        clusters?.run(monitor)?.takeIf { it.placed.isNotEmpty() }?.let { report("$it") }
        val inParams = params?.run(monitor).orEmpty()
        if (inParams.isNotEmpty()) {
            report("${inParams.values.sum()} parameter(s) typed from the objects their callers pass")
        }
        val typed = fields?.run(monitor).orEmpty()
        if (typed.isNotEmpty()) report("${typed.values.sum()} field(s) typed from their classes' methods")
        settle(typed.keys, inParams.keys)
        lastRun = program.uniqueProgramID to program.modificationNumber
        return true
    }

    /** Whether this ran on [program] and nothing changed it since: a run now would move nothing more. */
    fun isUpToDate(program: Program) = lastRun == program.uniqueProgramID to program.modificationNumber

    companion object {
        const val NAME = "C++ class propagation (guesses)"

        /** How many rounds of the passes a run goes through at most. */
        private const val MAX_ROUNDS = 8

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

        /** Whether [ThisClusterPass] moves the functions called on one object into one class. */
        val THIS_CLUSTERS = BoolOption(
            "Group functions by calls on this",
            "Put in one class the unnamed functions that pass their own this to each other, and those that a " +
                "class's methods call on one member or through one pointer field: the class of the methods linked " +
                "to them, where those are of one class that no class derives from, else a new one. Only where this " +
                "comes in a register of its own, as under __thiscall.",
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
         * Whether [MethodClassPass] lays a generic vfptr where methods make virtual calls through a vtable pointer no
         * vftable was found for, and points a field of unknown class called through so to a placeholder struct.
         */
        val PLACEHOLDER_VTABLES = BoolOption(
            "Placeholder vtables",
            "Where methods make virtual calls through a vtable pointer that no vftable was found for, lay a " +
                "placeholder vftable with a slot for each one called: in the struct of the class the object is " +
                "of, or, for a pointer field whose class nothing tells, in a placeholder struct named after it " +
                "that the field is typed to point to",
            false,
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
