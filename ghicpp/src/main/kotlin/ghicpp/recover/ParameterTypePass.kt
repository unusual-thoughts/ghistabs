package ghicpp.recover

import ghicpp.MemberAttrs.Companion.memberAttrs
import ghicpp.StructorRole
import ghicpp.classStruct
import ghicpp.dissect.copyChain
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
import ghidra.program.model.pcode.Varnode
import ghidra.program.model.symbol.SourceType
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.diagnose.DiagnosticSink

/**
 * Types the parameters of functions from the class objects their callers pass. An argument is a class object when
 * the decompiler types it as a pointer to the struct of a class [primaryBases] holds. That is the caller's own
 * `this`, a field or a parameter typed so, or an object a constructor built. The parameter becomes a pointer to the
 * most derived class that all of those objects are or derive from, through their primary bases.
 *
 * Only an open parameter changes ([isOpen]). A method's `this` is left to [MethodClassPass].
 */
class ParameterTypePass(private val program: Program, sink: DiagnosticSink) : DiagnosticSink by sink {
    val dtm: DataTypeManager = program.dataTypeManager
    val DataType.id get() = dtm.getID(this)

    private val bases by lazy { program.primaryBases() }
    private val guesser by lazy { MethodClassGuesser(bases) }
    private val byStruct by lazy {
        bases.keys.mapNotNull(program::classWithId).mapNotNull { cls -> program.classStruct(cls)?.id?.to(cls) }.toMap()
    }

    /**
     * Types parameters from the calls that the recorded classes' methods, their constructors' callers and the
     * functions taking a class object make, and returns how many it typed in each function, each logged as
     * `parameter-typed`. It starts from the functions with a parameter it may type ([mayTake]), and decompiles only
     * those of the callers above that call one ([callers]).
     */
    fun run(monitor: TaskMonitor): Map<Function, Int> {
        val functions = program.functions.filterNot { it.isThunk || it.isExternal }.toList()
        val methods = functions.filterToSet { it.parentNamespace.id in bases }
        val ctors = methods.filter { program.memberAttrs(it.entryPoint)?.structor == StructorRole.CONSTRUCTOR }
        val takers = functions.filterToSet { f -> f.parameters.any { classPointedTo(it.dataType) != null } }
        val evidence = methods + ctors.callers() + takers
        val open = functions.filterToSet { f -> f.parameters.any { it.mayTake() } }
        return run(open.callers().intersect(evidence), monitor, callees = open)
    }

    /**
     * Types the parameters of [callees], or of any function when null, from the arguments [callers] pass, and
     * returns how many it typed in each function. A function whose parameter a round typed passes it on in the next
     * round.
     */
    fun run(callers: Collection<Function>, monitor: TaskMonitor, callees: Set<Function>? = null): Map<Function, Int> {
        fun rounds(from: Collection<Function>, round: Int): List<Site> {
            val typed = typeFrom(from.toSet(), callees, monitor)
            if (typed.isEmpty() || round == MAX_ROUNDS) return typed
            return typed + rounds(typed.map { it.callee }, round + 1)
        }
        return rounds(callers, 1).groupingBy { it.callee }.eachCount()
    }

    /** The parameters it typed from what [callers] pass, each with the class it typed it to. */
    private fun typeFrom(callers: Set<Function>, callees: Set<Function>?, monitor: TaskMonitor): List<Site> {
        val sites = mutableListOf<Site>()
        program.decompileEach(callers, monitor, "Decompiling callers for the objects they pass") { _, high ->
            high.pcodeOps.asSequence().flatMapTo(sites, ::sitesOf)
        }
        return sites.filter { callees == null || it.callee in callees }
            .groupBy({ it.callee to it.index }, { it.cls })
            .mapNotNull { (param, classes) ->
                val (callee, index) = param
                guesser.commonBase(classes)?.let { base -> Site(callee, index, base).takeIf { it.tryType() } }
            }
    }

    /** The parameter [index] of [callee], and [cls], the class of what is passed in it. */
    private data class Site(val callee: Function, val index: Int, val cls: GhidraClass)

    /** The class objects [call] passes, where its callee takes as many parameters as it passes. */
    private fun sitesOf(call: PcodeOp): Sequence<Site> {
        val callee = call.directCallee(program) ?: return emptySequence()
        val args = call.asCallArgs()?.takeIf { it.size == callee.parameterCount } ?: return emptySequence()
        return args.asSequence().mapIndexedNotNull { i, arg -> classPassed(arg)?.let { Site(callee, i, it) } }
    }

    /** The class of the object [arg] points to, before the casts the decompiler adds to fit the callee. */
    private fun classPassed(arg: Varnode): GhidraClass? =
        arg.copyChain().filterNot { it.isConstant }.firstNotNullOfOrNull { it.high?.dataType?.let(::classPointedTo) }

    private fun classPointedTo(dt: DataType) = dt.pointee?.let { byStruct[it.id] }

    /** Whether this is an open parameter ([isOpen]) as wide as a pointer, and not one the compiler adds. */
    private fun Parameter.mayTake() = !isAutoParameter && length == dtm.dataOrganization.pointerSize && isOpen()

    /** Attempts to type the parameter [index] of [callee] as a pointer to [cls]'s struct, where it is open. */
    private fun Site.tryType(): Boolean {
        val param = callee.getParameter(index)?.takeIf { it.mayTake() } ?: return false
        val target = PointerDataType(program.classStruct(cls) ?: return false, dtm)
        val old = param.dataType.displayName
        val name = callee.qualifiedName
        return runCatching {
            param.setDataType(target, SourceType.ANALYSIS)
            debug("parameter-typed", "$name parameter $index: $old -> ${target.displayName}", callee.entryPoint)
        }.onFailure {
            warn("parameter-untyped", "$name parameter $index: $it", callee.entryPoint)
        }.isSuccess
    }

    private companion object {
        /** How many rounds a run types parameters in at most. */
        const val MAX_ROUNDS = 8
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
