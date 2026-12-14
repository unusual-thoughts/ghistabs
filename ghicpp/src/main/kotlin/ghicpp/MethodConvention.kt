@file:UsesShims

package ghicpp

import ghidra.program.model.address.Address
import ghidra.program.model.data.DataType
import ghidra.program.model.data.DoubleDataType
import ghidra.program.model.data.Float10DataType
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.lang.CompilerSpec
import ghidra.program.model.lang.PrototypeModel
import ghidra.program.model.listing.*
import ghidra.program.model.listing.Function
import ghidra.program.model.pcode.PcodeOp
import ghidra.program.model.pcode.Varnode
import ghidra.program.model.symbol.SourceType
import ghidrakt.*
import ghidrakt.compat.*

/** Where `this` comes in: ECX under x86 `__thiscall`, the first argument register elsewhere. */
fun Program.thisStorage(): Address? {
    val model = functionManager.getCallingConvention(THISCALL) ?: compilerSpec.defaultCallingConvention
    return storageFor(model, PointerDataType(dataTypeManager)).args.firstOrNull()?.firstVarnode?.address
}

/**
 * Where [this]'s [i]th argument comes in, a pointer, under its calling convention or the program's default:
 * the ones before it taken as pointers too, as a hidden return pointer ahead of `this` is.
 */
fun Function.argumentAt(i: Int): Address? {
    val pointers = Array<DataType>(i + 1) { PointerDataType(program.dataTypeManager) }
    val model = callingConvention ?: program.compilerSpec.defaultCallingConvention
    return program.storageFor(model, *pointers).args.lastOrNull()?.firstVarnode?.address
}

/**
 * Whether [this]'s first argument comes in at [thisStorage], where a method's `this` does: not a `cdecl`
 * function's, which `strcpy(this->name, ...)` is passed. Under `__thiscall` or `__fastcall` with MSVC, and under
 * `__cdecl` too with MinGW gcc before 4.7, which passes `this` on the stack.
 */
fun Function.takesThisAt(thisStorage: Address?) = !isExternal && thisStorage != null && argumentAt(0) == thisStorage

/**
 * Whether [this] takes a hidden pointer to the object it returns ahead of its arguments, and pops it itself:
 * a 32-bit `__cdecl` function popping one word, as gcc's i386 code returns a class in memory. One whose
 * convention Ghidra doesn't know goes by the program's default, so MSVC's, `__stdcall`, never counts.
 */
fun Function.returnsInSlot(): Boolean {
    if (program.defaultPointerSize != 4 || stackPurgeSize != 4) return false
    val named = callingConventionName.takeUnless {
        it == Function.UNKNOWN_CALLING_CONVENTION_STRING || it == Function.DEFAULT_CALLING_CONVENTION_STRING
    }
    return (named ?: program.compilerSpec.defaultCallingConvention.name) == CDECL
}

/** Which of its arguments is `this`: the second after a hidden return pointer ([returnsInSlot]), else the first. */
fun Function.thisIndex() = if (returnsInSlot()) 1 else 0

/**
 * Where [this]'s `this` comes in: [thisStorage], the program's, or past a hidden return pointer
 * ([returnsInSlot]), the second argument.
 */
fun Function.thisAt(thisStorage: Address? = program.thisStorage()): Address? =
    if (returnsInSlot()) argumentAt(1) else thisStorage

/** The argument a call passes [callee] as its `this`. */
fun PcodeOp.thisArgument(callee: Function): Varnode? = this[callee.thisIndex() + 1]

/**
 * Turns a method's x86 `__fastcall` with nothing in EDX into the `__thiscall` it really is, the ECX
 * parameter becoming `this`. Ghidra picks `__fastcall` when `this` is the only register argument.
 * Not where `__thiscall` would return the value elsewhere ([keepsReturn]). Returns whether it changed anything.
 */
fun Function.fastcallToThiscall(): Boolean {
    if (callingConventionName != FASTCALL) return false
    val model = program.functionManager.getCallingConvention(THISCALL) ?: return false
    val (ecx, edx) = listOf("ECX", "EDX").map { program.language.getRegister(it) ?: return false }
    if (parameters.any { it.register?.baseRegister == edx.baseRegister }) return false
    val returned = returnTypeUnder(model) ?: return false
    val params = parameters.toList()
    val rest = if (params.firstOrNull()?.register?.baseRegister == ecx.baseRegister) params.drop(1) else params
    return runCatching {
        updateFunction(
            THISCALL,
            ReturnParameterImpl(returned, program),
            rest.map { ParameterImpl(it.name, it.dataType, program, it.source) },
            Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,
            true,
            signatureSource,
        )
    }.isSuccess
}

/**
 * The return type to give this function under [model]'s own storage, or null where [model] would return it
 * somewhere else than it now is: a `float10` in ST0, which a `__thiscall` with dynamic storage returns through
 * a hidden pointer, its aligned size past ST0's. Under MSVC a `long double` is a `double`, so there a `float10`
 * in ST0 is the `double` it was, which `__thiscall` returns in ST0 too.
 */
private fun Function.returnTypeUnder(model: PrototypeModel): DataType? {
    val now = `return`
    val type = if (now.dataType is Float10DataType && program.compilerSpec.compilerSpecID.idAsString == MSVC) {
        DoubleDataType.dataType
    } else {
        now.dataType
    }
    if (now.variableStorage.isVoidStorage || now.variableStorage.isUnassignedStorage) return type
    val then = program.storageFor(model, returned = type).ret ?: return null
    val keepsReturn = !then.isForcedIndirect && then.firstVarnode?.address == now.variableStorage.firstVarnode?.address
    return type.takeIf { keepsReturn }
}

/**
 * Gives a method back the auto-`this` Ghidra's "Decompiler Parameter ID" froze out: it commits a decompiled
 * signature, `this` as an ordinary parameter, in custom storage whenever that storage disagrees with the
 * convention's, and custom storage is what suppresses the auto-parameter. Re-applying the formals with dynamic
 * storage drops it, and Ghidra re-derives `this` from the class. A method it committed with no parameter at all,
 * having seen `this` go unread, gets `this` back the same way. Whether it changed anything; throws where
 * Ghidra refuses the signature.
 */
fun Function.restoreThisParam(): Boolean {
    // Custom storage means no auto-params, so a `this` among the parameters is a stored one: the shape to undo.
    // So is no parameter at all, where an analysis saw `this` go unread, as in a `what()` returning a literal.
    // Or its first parameter where the convention passes `this`, named as any other: what it commits for a method
    // whose convention alone was set ([thiscallFromDefaultConvention]).
    val thisAt = callingConvention?.let {
        program.storageFor(it, PointerDataType(program.dataTypeManager)).args.firstOrNull()
    }
    val unnamed = parameters.firstOrNull()
        ?.takeIf { it.name != Function.THIS_PARAM_NAME && it.variableStorage == thisAt }
    val storedThis = unnamed != null || parameters.any { it.name == Function.THIS_PARAM_NAME }
    val unreadThis = parameterCount == 0 && !signatureSource.isHigherPriorityThan(SourceType.ANALYSIS)
    val frozen = isMethod && hasCustomVariableStorage() && callingConvention?.hasThisPointer() == true &&
        (storedThis || unreadThis)
    if (!frozen) return false
    // Dynamic storage re-derives the return's too: not where that moves it ([returnTypeUnder]).
    val returned = callingConvention?.let { returnTypeUnder(it) } ?: return false
    // Ours to drop: `updateFunction` strips an explicit `this` only when it is pointer-typed. Copies, not the
    // live parameters: `updateFunction` clears the names off those before reading the list back, so passing
    // them in loses the name and source it is being asked to keep.
    updateFunction(
        callingConventionName,
        ReturnParameterImpl(returned, program),
        parameters.filterNot { it.isInjected || it == unnamed }
            .map { ParameterImpl(it.name, it.dataType, program, it.source) },
        Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,
        true,
        signatureSource,
    )
    return true
}

/**
 * Gives a function that takes `this` but no convention saying so the `__thiscall` that does: its convention
 * unknown, the default or the compiler's default, set by an analysis, and its return where `__thiscall` puts it
 * ([returnTypeUnder]). Under x86 gcc, whose `__thiscall` takes `this` on the stack as `__cdecl` takes its
 * first argument, that argument becomes `this`. Under MSVC, whose `__thiscall` takes `this` in ECX, a
 * `__stdcall` an analysis committed becomes it with its stack arguments where they are, both popping them:
 * what Ghidra makes of a method that never reads `this` ([fastcallToThiscall] covers one that does). One with
 * no signature yet, as a class pass makes a slot's target, takes the convention alone, its signature still the
 * default for Decompiler Parameter ID to read under it. Only for a function known to take `this`: a static
 * member function sits in its class too. Whether it changed anything.
 */
fun Function.thiscallFromDefaultConvention(): Boolean {
    val fm = program.functionManager
    val thiscall = fm.getCallingConvention(THISCALL) ?: return false
    val defaultModel = program.compilerSpec.defaultCallingConvention
    val current = when (callingConventionName) {
        Function.UNKNOWN_CALLING_CONVENTION_STRING, Function.DEFAULT_CALLING_CONVENTION_STRING -> defaultModel
        defaultModel.name -> defaultModel
        else -> return false
    }
    // No signature yet: the convention alone, the signature left to Decompiler Parameter ID, which reads one only
    // while its source is the default, and reads it under the convention.
    if (signatureSource == SourceType.DEFAULT) {
        return runCatching { setCallingConvention(THISCALL) }.isSuccess && callingConventionName == THISCALL
    }
    if (signatureSource.isHigherPriorityThan(SourceType.ANALYSIS)) return false
    val pointer = PointerDataType(program.dataTypeManager)
    val thisAt = program.storageFor(thiscall, pointer).args.firstOrNull() ?: return false
    val params = parameters.filterNot { it.isAutoParameter }
    val rest = when {
        program.storageFor(current, pointer).args.firstOrNull() == thisAt ->
            if (params.firstOrNull()?.variableStorage == thisAt) params.drop(1) else params

        // An analysis's signature only: a function just made has none yet, and its registers may yet show EDX.
        current.name == STDCALL && thisAt.isRegisterStorage && signatureSource == SourceType.ANALYSIS &&
            params.keepStorageUnder(thiscall, program) -> params

        else -> return false
    }
    val returned = returnTypeUnder(thiscall) ?: return false
    return runCatching {
        updateFunction(
            THISCALL,
            ReturnParameterImpl(returned, program),
            rest.map { ParameterImpl(it.name, it.dataType, program, it.source) },
            Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,
            true,
            signatureSource,
        )
    }.isSuccess
}

/** Whether these parameters, after a `this`, sit where [model] puts them, as a `__stdcall`'s stack ones do. */
private fun List<Parameter>.keepStorageUnder(model: PrototypeModel, program: Program): Boolean {
    val types = map { it.dataType }.toTypedArray()
    val storage = program.storageFor(model, PointerDataType(program.dataTypeManager), *types).args.drop(1)
    return zip(storage).all { (param, at) -> param.variableStorage == at }
}

/**
 * A method's convention as `this` makes it: [fastcallToThiscall], then [restoreThisParam], and where the
 * caller knows it [takesThis] (a class pass placed it: a virtual function, a structor, a method guessed off its
 * callers), [thiscallFromDefaultConvention]. What every function that lands in a class goes through, from the
 * analyzer ([ghicpp.analyzers.MethodConventionAnalyzer]) or a class pass placing it. Whether it changed
 * anything; throws where Ghidra refuses the signature.
 */
fun Function.fixMethodConvention(takesThis: Boolean = false): Boolean =
    fastcallToThiscall() or (takesThis && thiscallFromDefaultConvention()) or restoreThisParam()

/**
 * Types the return of [this], a structor whose ABI returns `this` ([StructorConvention.returnsThis]), as its
 * `this`: a pointer to its class. Not where a user or the debug info gave the signature. Whether it changed it.
 */
fun Function.returnThis(): Boolean {
    if (signatureSource.isHigherPriorityThan(SourceType.ANALYSIS)) return false
    val self = parameters.firstOrNull { it.name == Function.THIS_PARAM_NAME }?.dataType ?: return false
    if (returnType.isEquivalent(self)) return false
    setReturnType(self, SourceType.ANALYSIS)
    return true
}

/**
 * Makes [this], a function a user moved into a class, a method taking `this`, whatever its signature's source.
 * [fixMethodConvention] where that gives it a convention with `this`. Else, where the program has a `__thiscall`,
 * that: its first parameter dropped where it comes in where `this` does (a gcc x86 `__cdecl`'s first stack
 * argument) or is named `this`, the others kept, so Ghidra derives `this` from the class. Else, where no
 * convention takes `this` (x86-64, most other targets), its first parameter becomes `this`, a pointer to the
 * class's struct, or a `this` is added. Whether it changed anything; throws where Ghidra refuses the signature.
 */
fun Function.makeMethod(): Boolean {
    val fixed = fixMethodConvention(takesThis = true)
    if (callingConvention?.hasThisPointer() == true && !hasCustomVariableStorage()) return fixed
    val thiscall = program.functionManager.getCallingConvention(THISCALL)
    val source = signatureSource.takeUnless { it == SourceType.DEFAULT } ?: SourceType.ANALYSIS
    val params = parameters.filterNot { it.isAutoParameter }
    if (thiscall != null) {
        val thisAt = program.storageFor(thiscall, PointerDataType(program.dataTypeManager)).args.firstOrNull()
        val first = params.firstOrNull()
        val rest = params.filterNot {
            it.name == Function.THIS_PARAM_NAME || (it === first && it.variableStorage == thisAt)
        }
        updateFunction(
            THISCALL,
            ReturnParameterImpl(returnTypeUnder(thiscall) ?: `return`.dataType, program),
            rest.map { ParameterImpl(it.name, it.dataType, program, it.source) },
            Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,
            true,
            source,
        )
        return true
    }
    val cls = parentNamespace as? GhidraClass ?: return fixed
    val dtm = program.dataTypeManager
    val thisType = PointerDataType(VariableUtilities.findOrCreateClassStruct(cls, dtm), dtm)
    val first = params.firstOrNull()
    if (first != null && first.length == program.defaultPointerSize) {
        if (first.name == Function.THIS_PARAM_NAME && first.dataType.isEquivalent(thisType)) return fixed
        first.setName(Function.THIS_PARAM_NAME, SourceType.USER_DEFINED)
        first.setDataType(thisType, SourceType.USER_DEFINED)
    } else {
        // A `this` ahead of the others, their storage derived again from the convention.
        updateFunction(
            callingConventionName,
            `return`,
            listOf(ParameterImpl(Function.THIS_PARAM_NAME, thisType, program, SourceType.USER_DEFINED)) +
                params.map { ParameterImpl(it.name, it.dataType, program, it.source) },
            Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,
            true,
            SourceType.USER_DEFINED,
        )
    }
    return true
}

/**
 * Gives [this], a function with no parameter, a `this`: as a method's where its convention can be made one
 * ([fixMethodConvention]), else as a first pointer parameter, where a `__cdecl` method such as gcc's takes it.
 */
fun Function.giveThis() {
    if (fixMethodConvention(takesThis = true) && parameterCount > 0) return
    val pointer = PointerDataType(program.dataTypeManager)
    updateFunction(
        callingConventionName,
        null,
        listOf(ParameterImpl(Function.THIS_PARAM_NAME, pointer, program, SourceType.ANALYSIS)),
        Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,
        true,
        SourceType.ANALYSIS,
    )
}

/**
 * Whether [this] does nothing ([footprint]): it calls nothing, stores nothing outside its frame, and returns no
 * value. Such are the constructors of an empty class, as gcc emits them out of line.
 */
fun Function.hasEmptyBody() = footprint()?.run { !calls && !storesOutside && !setsReturn } == true

private const val FASTCALL = CompilerSpec.CALLING_CONVENTION_fastcall
private const val STDCALL = CompilerSpec.CALLING_CONVENTION_stdcall
internal const val THISCALL = CompilerSpec.CALLING_CONVENTION_thiscall
private const val CDECL = CompilerSpec.CALLING_CONVENTION_cdecl
private const val MSVC = "windows"

/**
 * Whether this function is one the linker may fold alike across classes ([footprint]): it calls nothing and stores
 * nothing, as `ret`, `xor eax, eax; ret 4` or `mov eax, [ecx+0x10]; ret`.
 *
 * Identical code folding is for optimised builds, and it folds functions of any size: MSVC's `/OPT:ICF`, gold's and
 * lld's `--icf`, and gcc's `-fipa-icf` from gcc 5 at `-O2`. A function compiled without optimisation pushes its frame
 * pointer, so it stores into its frame and is never taken for a stub. There the same small function in several
 * vtables is one a base introduced.
 */
fun Function.isTrivialStub() = footprint()?.run { !calls && !storesOutside && !storesInside } == true

/** Whether this function never returns: Ghidra says so, or no path through it exits ([Footprint.exits]). */
fun Function.neverReturns() = hasNoReturn() || footprint()?.exits == false
