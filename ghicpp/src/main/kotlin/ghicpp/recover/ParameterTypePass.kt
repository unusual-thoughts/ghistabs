package ghicpp.recover

import ghicpp.MemberAttrs.Companion.memberAttrs
import ghicpp.StructorRole
import ghicpp.classStruct
import ghicpp.dissect.decompileEach
import ghidra.program.model.data.AbstractIntegerDataType
import ghidra.program.model.data.DataType
import ghidra.program.model.data.DataTypeManager
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.GhidraClass
import ghidra.program.model.listing.Parameter
import ghidra.program.model.listing.Program
import ghidra.program.model.pcode.PcodeOp
import ghidra.program.model.pcode.PcodeOpAST
import ghidra.program.model.pcode.Varnode
import ghidra.program.model.symbol.SourceType
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink

/**
 * Types the parameters of functions from the class objects their callers pass. An argument is a class object when
 * the decompiler types it as a pointer to the struct of a class [addressBases] holds. That is the caller's own
 * `this`, a field or a parameter typed so, or an object a constructor built. The parameter becomes a pointer to the
 * most derived class that all of those objects are or derive from, through the bases at their address.
 *
 * Only an open parameter changes ([isOpen]). A method's `this` is left to [MethodClassPass].
 */
class ParameterTypePass(private val program: Program, sink: DiagnosticSink) : DiagnosticSink by sink {
    val dtm: DataTypeManager = program.dataTypeManager
    val DataType.id get() = dtm.getID(this)

    private val bases by lazy { program.addressBases() }
    private val guesser by lazy { MethodClassGuesser(bases) }
    private val byStruct by lazy {
        bases.keys.mapNotNull(program::classWithId).mapNotNull { cls -> program.classStruct(cls)?.id?.to(cls) }.toMap()
    }

    /**
     * Types parameters from the calls that the recorded classes' methods, their constructors' callers and the
     * functions taking a class object make, and returns how many it typed, each logged as `parameter-typed`. It
     * starts from the functions with a parameter it may type ([mayTake]), and decompiles only those of the callers
     * above that call one ([callers]).
     */
    fun run(monitor: TaskMonitor): Int {
        fun <T> Iterable<T>.filterSet(f: (T) -> Boolean): Set<T> = filterTo(mutableSetOf(), f)
        fun Collection<Function>.allCallers() = flatMapTo(mutableSetOf()) { it.callers() }
        val functions = program.functions.filterNot { it.isThunk || it.isExternal }.toList()
        val methods = functions.filterSet { it.parentNamespace.id in bases }
        val ctors = methods.filter { program.memberAttrs(it.entryPoint)?.structor == StructorRole.CONSTRUCTOR }
        val takers = functions.filterSet { f -> f.parameters.any { classPointedTo(it.dataType) != null } }
        val evidence = methods + ctors.allCallers() + takers
        val open = functions.filterSet { f -> f.parameters.any { it.mayTake() } }
        return run(open.allCallers().intersect(evidence), monitor, callees = open)
    }

    /**
     * Types the parameters of [callees], or of any function when null, from the arguments [callers] pass, and
     * returns how many it typed. A function whose parameter a round typed passes it on in the next round.
     */
    fun run(callers: Collection<Function>, monitor: TaskMonitor, callees: Set<Function>? = null, round: Int = 1): Int {
        val typed = typeFrom(callers.toSet(), callees, monitor)
        if (typed.isEmpty() || round == MAX_ROUNDS) return typed.size
        return typed.size + run(typed.distinct(), monitor, callees, round + 1)
    }

    /** The function of each parameter it typed from what [callers] pass. */
    private fun typeFrom(callers: Set<Function>, callees: Set<Function>?, monitor: TaskMonitor): List<Function> {
        val sites = mutableListOf<Site>()
        program.decompileEach(callers, monitor, "Decompiling callers for the objects they pass") { _, high ->
            high.pcodeOps.asSequence().filter { it.opcode == PcodeOp.CALL }.flatMapTo(sites, ::sitesOf)
        }
        return sites.filter { callees == null || it.callee in callees }
            .groupBy({ it.callee to it.index }, { it.cls })
            .mapNotNull { (param, classes) -> guesser.commonBase(classes)?.let { type(param.first, param.second, it) } }
    }

    /** A call passing an object of [cls] as the parameter [index] of [callee]. */
    private data class Site(val callee: Function, val index: Int, val cls: GhidraClass)

    /** The class objects [call] passes, where its callee takes as many parameters as it passes. */
    private fun sitesOf(call: PcodeOpAST): Sequence<Site> {
        val callee = program.functionManager.getFunctionAt(call.getInput(0).address)?.orThunked
        if (callee == null || callee.parameterCount != call.numInputs - 1) return emptySequence()
        return (1 until call.numInputs).asSequence().mapNotNull { i ->
            classPassed(call.getInput(i))?.let { Site(callee, i - 1, it) }
        }
    }

    /** The class of the object [arg] points to, before the casts the decompiler adds to fit the callee. */
    private fun classPassed(arg: Varnode): GhidraClass? = generateSequence(arg) { v ->
        v.def?.takeIf { it.opcode == PcodeOp.CAST || it.opcode == PcodeOp.COPY }?.getInput(0)
    }.take(MAX_CASTS).filterNot { it.isConstant }.firstNotNullOfOrNull { it.high?.dataType?.let(::classPointedTo) }

    private fun classPointedTo(dt: DataType) = dt.pointee?.let { byStruct[it.id] }

    /** Whether this is an open parameter ([isOpen]) as wide as a pointer, and not one the compiler adds. */
    private fun Parameter.mayTake() = !isAutoParameter && length == dtm.dataOrganization.pointerSize && isOpen()

    /** Types the parameter [index] of [f] as a pointer to [cls]'s struct, where it is open, and returns [f] if so. */
    private fun type(f: Function, index: Int, cls: GhidraClass): Function? {
        val param = f.getParameter(index)?.takeIf { it.mayTake() } ?: return null
        val target = PointerDataType(program.classStruct(cls) ?: return null, dtm)
        val old = param.dataType.displayName
        return runCatching {
            param.setDataType(target, SourceType.ANALYSIS)
            debug("parameter-typed", "${f.getName(true)} parameter $index: $old -> ${target.displayName}", f.entryPoint)
            f
        }.onFailure { warn("parameter-untyped", "${f.getName(true)} parameter $index: $it", f.entryPoint) }.getOrNull()
    }

    private companion object {
        /** How many rounds a run types parameters in at most. */
        const val MAX_ROUNDS = 8

        /** How many casts and copies [classPassed] looks through. */
        const val MAX_CASTS = 8
    }
}

/**
 * Whether an analysis may still type this parameter. That holds for an undefined type or a pointer to one. It also
 * holds for an integer wider than a byte, or a pointer to one, that no user set. Decompiler Parameter ID commits
 * those from how the function alone uses the parameter.
 */
fun Parameter.isOpen(): Boolean {
    val inner = dataType.pointee ?: dataType
    return inner.isUndefined ||
        (source.isLowerPriorityThan(SourceType.USER_DEFINED) && inner is AbstractIntegerDataType && inner.length > 1)
}
