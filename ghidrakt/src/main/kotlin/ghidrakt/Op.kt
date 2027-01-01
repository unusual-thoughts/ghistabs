@file:Suppress("ktlint:standard:class-signature")

package ghidrakt

import ghidra.program.model.address.Address
import ghidra.program.model.pcode.PcodeOp
import ghidra.program.model.pcode.Varnode

/**
 * A p-code op by what it does, with its inputs named after their role in the p-code reference. [PcodeOp.typed]
 * wraps an op. Wrapping checks the number of inputs against [arity], and that the op has an output when it is an
 * [Assignment], which always writes one.
 *
 * Each op is a data class of its own. Its interfaces give its shape, such as [Unary] or [Binary], and what it shares
 * with other ops, such as being [Commutative], [Offsetting] a pointer or [Branching].
 */
sealed interface Op {
    val raw: PcodeOp

    /** How many inputs the op takes. */
    val arity: IntRange
    val output: Varnode? get() = raw.output
    val inputs: List<Varnode> get() = raw.inputs.asList()

    /** An op that always writes its output. */
    sealed interface Assignment : Op {
        override val output: Varnode get() = raw.output
    }

    sealed interface Unary : Assignment {
        override val arity get() = 1..1
        val input: Varnode get() = arg(0)
    }

    sealed interface Binary : Assignment {
        override val arity get() = 2..2
        val left: Varnode get() = arg(0)
        val right: Varnode get() = arg(1)
    }

    /** Changes something besides its output: memory, the flow of control, or state the op doesn't model. */
    sealed interface SideEffect : Op

    /** Gives the same output with its two inputs swapped. */
    sealed interface Commutative : Binary {
        /** What [match] finds in the inputs in their order, or else swapped. */
        fun <T : Any> either(match: (Varnode, Varnode) -> T?): T? = match(left, right) ?: match(right, left)

        /** The other input, and the signed value of the input that is a constant, when one is. */
        fun withConstant(): Pair<Varnode, Long>? = either { v, k -> k.asSignedConstant()?.let { v to it } }
    }

    /** Writes a boolean: a one-byte output that is 0 or 1. */
    sealed interface Predicate : Assignment

    sealed interface Comparison : Binary, Predicate

    /** Tests two integers for equality or inequality, bit for bit. */
    sealed interface Equality : Comparison, Commutative

    /**
     * Reads or writes integers as signed, in two's complement: its result would differ if they were read as unsigned.
     * An op whose bits come out the same either way, such as INT_ADD or INT_2COMP, is neither [Signed] nor [Unsigned].
     */
    sealed interface Signed : Op

    /** Reads or writes integers as unsigned: its result would differ if they were read as signed. */
    sealed interface Unsigned : Op

    /** Reads or writes floating-point values, in the format the processor's language gives for their size. */
    sealed interface Floating : Op

    /** Writes [source] to its output unchanged. */
    sealed interface Copying : Unary {
        val source get() = input
    }

    /** Writes [source] into the low bytes of a larger output, and fills the high bytes with zeros or the sign. */
    sealed interface Extension : Unary {
        val source get() = input
    }

    sealed interface Shift : Binary {
        val value get() = left

        /** The number of bits to shift by, as an unsigned integer of any size. */
        val amount get() = right
    }

    /** Writes [base] moved by an offset: an integer add or subtract, or the address of an array element or field. */
    sealed interface Offsetting : Assignment {
        val base: Varnode get() = arg(0)

        /**
         * The offset in bytes, from what [value] knows of the inputs that aren't constants. A constant offset needs
         * nothing from [value].
         */
        fun offset(value: (Varnode) -> Long?): Long?

        /** The offset in bytes, when it is a constant. */
        val constantOffset get() = offset { null }

        /** What this writes, from what [value] knows of its inputs. */
        fun evaluate(value: (Varnode) -> Long?): Long? = value(base)?.let { b -> offset(value)?.plus(b) }
    }

    /** Writes [base] plus [addend]. */
    sealed interface Sum : Binary, Offsetting {
        val addend: Varnode
    }

    /** Reads or writes memory in the space with ID [spaceId], at the offset [pointer] holds. */
    sealed interface MemoryAccess : Op {
        val spaceId get() = constant(0).toInt()
        val pointer: Varnode get() = arg(1)
    }

    sealed interface Branching : SideEffect

    /**
     * Goes to the address [destination] names, which is not read as a value. A constant destination is a p-code
     * relative branch: it counts ops from this one within the same instruction.
     */
    sealed interface DirectBranch : Branching {
        val destination: Varnode get() = arg(0)
        val address: Address? get() = destination.takeUnless { it.isConstant }?.address

        /** How many ops forward this goes, or backward when negative, for a p-code relative branch. */
        val relative: Int? get() = destination.asSignedConstant()?.toInt()
    }

    /** Goes to the offset that [target] holds, in the space of the instruction this op is part of. */
    sealed interface IndirectBranch : Branching {
        val target: Varnode get() = arg(0)
    }

    /** A call. Raw p-code has no [arguments]: the decompiler adds what it recovers of them. */
    sealed interface Calling : Branching {
        override val arity get() = AT_LEAST_1
        val arguments get() = inputs.drop(1)
    }

    /** Reads or writes [width] bits from bit [position], where bit 0 is the least significant. */
    sealed interface Bitfield : Assignment {
        val position: Int
        val width: Int
    }

    /** Reads [width] bits of [source] from bit [position] into its output. */
    sealed interface Pull : Bitfield {
        override val arity get() = 3..3
        val source: Varnode get() = arg(0)
        override val position get() = constant(1).toInt()
        override val width get() = constant(2).toInt()
    }

    data class Unimplemented(override val raw: PcodeOp) : SideEffect {
        override val arity get() = ANY
    }

    data class Copy(override val raw: PcodeOp) : Copying

    data class Load(override val raw: PcodeOp) : Assignment, MemoryAccess {
        override val arity get() = 2..2
    }

    data class Store(override val raw: PcodeOp) : MemoryAccess, SideEffect {
        override val arity get() = 3..3
        val value: Varnode get() = arg(2)
    }

    data class Branch(override val raw: PcodeOp) : DirectBranch {
        override val arity get() = 1..1
    }

    data class CBranch(override val raw: PcodeOp) : DirectBranch {
        override val arity get() = 2..2
        val condition: Varnode get() = arg(1)
    }

    data class BranchInd(override val raw: PcodeOp) : IndirectBranch {
        override val arity get() = 1..1
    }

    data class Call(override val raw: PcodeOp) : DirectBranch, Calling
    data class CallInd(override val raw: PcodeOp) : IndirectBranch, Calling

    /** A user-defined op of the processor's language, which may write an output and change anything else. */
    data class CallOther(override val raw: PcodeOp) : SideEffect {
        override val arity get() = AT_LEAST_1

        /** The index of the op among the language's user-defined ops. */
        val userOp get() = constant(0).toInt()
        val arguments get() = inputs.drop(1)
    }

    data class Return(override val raw: PcodeOp) : IndirectBranch {
        override val arity get() = 1..2

        /** What the function returns, which only the decompiler's p-code gives. */
        val value: Varnode? get() = raw.getInput(1)
    }

    data class IntEqual(override val raw: PcodeOp) : Equality
    data class IntNotEqual(override val raw: PcodeOp) : Equality
    data class IntSLess(override val raw: PcodeOp) : Comparison, Signed
    data class IntSLessEqual(override val raw: PcodeOp) : Comparison, Signed
    data class IntLess(override val raw: PcodeOp) : Comparison, Unsigned
    data class IntLessEqual(override val raw: PcodeOp) : Comparison, Unsigned
    data class IntZext(override val raw: PcodeOp) : Extension, Unsigned
    data class IntSext(override val raw: PcodeOp) : Extension, Signed

    /** An add of a constant offset reads it as signed, so a 32-bit `p + 0xfffffffc` goes back 4 bytes. */
    data class IntAdd(override val raw: PcodeOp) : Sum, Commutative {
        override val base get() = withConstant()?.first ?: left
        override val addend get() = if (base == left) right else left
        override fun offset(value: (Varnode) -> Long?) = addend.asSignedConstant() ?: value(addend)
    }

    data class IntSub(override val raw: PcodeOp) : Binary, Offsetting {
        override fun offset(value: (Varnode) -> Long?) = (right.asSignedConstant() ?: value(right))?.unaryMinus()
    }

    data class IntCarry(override val raw: PcodeOp) : Commutative, Predicate, Unsigned
    data class IntSCarry(override val raw: PcodeOp) : Commutative, Predicate, Signed
    data class IntSBorrow(override val raw: PcodeOp) : Binary, Predicate, Signed
    data class Int2Comp(override val raw: PcodeOp) : Unary
    data class IntNegate(override val raw: PcodeOp) : Unary
    data class IntXor(override val raw: PcodeOp) : Commutative
    data class IntAnd(override val raw: PcodeOp) : Commutative
    data class IntOr(override val raw: PcodeOp) : Commutative
    data class IntLeft(override val raw: PcodeOp) : Shift
    data class IntRight(override val raw: PcodeOp) : Shift, Unsigned
    data class IntSRight(override val raw: PcodeOp) : Shift, Signed
    data class IntMult(override val raw: PcodeOp) : Commutative
    data class IntDiv(override val raw: PcodeOp) : Binary, Unsigned
    data class IntSDiv(override val raw: PcodeOp) : Binary, Signed
    data class IntRem(override val raw: PcodeOp) : Binary, Unsigned
    data class IntSRem(override val raw: PcodeOp) : Binary, Signed
    data class BoolNegate(override val raw: PcodeOp) : Unary, Predicate
    data class BoolXor(override val raw: PcodeOp) : Commutative, Predicate
    data class BoolAnd(override val raw: PcodeOp) : Commutative, Predicate
    data class BoolOr(override val raw: PcodeOp) : Commutative, Predicate
    data class FloatEqual(override val raw: PcodeOp) : Comparison, Commutative, Floating
    data class FloatNotEqual(override val raw: PcodeOp) : Comparison, Commutative, Floating
    data class FloatLess(override val raw: PcodeOp) : Comparison, Floating
    data class FloatLessEqual(override val raw: PcodeOp) : Comparison, Floating
    data class FloatNan(override val raw: PcodeOp) : Unary, Predicate, Floating
    data class FloatAdd(override val raw: PcodeOp) : Commutative, Floating
    data class FloatDiv(override val raw: PcodeOp) : Binary, Floating
    data class FloatMult(override val raw: PcodeOp) : Commutative, Floating
    data class FloatSub(override val raw: PcodeOp) : Binary, Floating
    data class FloatNeg(override val raw: PcodeOp) : Unary, Floating
    data class FloatAbs(override val raw: PcodeOp) : Unary, Floating
    data class FloatSqrt(override val raw: PcodeOp) : Unary, Floating
    data class Int2Float(override val raw: PcodeOp) : Unary, Floating, Signed
    data class Float2Float(override val raw: PcodeOp) : Unary, Floating
    data class Trunc(override val raw: PcodeOp) : Unary, Floating, Signed
    data class FloatCeil(override val raw: PcodeOp) : Unary, Floating
    data class FloatFloor(override val raw: PcodeOp) : Unary, Floating
    data class FloatRound(override val raw: PcodeOp) : Unary, Floating

    /** A phi node: writes the input from the control-flow path that reached it. */
    data class MultiEqual(override val raw: PcodeOp) : Assignment {
        override val arity get() = AT_LEAST_1
        val sources get() = inputs
    }

    /** Writes [source], which the op that [cause] refers to may have changed, as by aliasing or a call. */
    data class Indirect(override val raw: PcodeOp) : Assignment {
        override val arity get() = 2..2
        val source: Varnode get() = arg(0)
        val cause: Varnode get() = arg(1)
    }

    /** Writes [high] and [low] side by side, with [high] as the most significant bytes. */
    data class Piece(override val raw: PcodeOp) : Binary {
        val high get() = left
        val low get() = right
    }

    data class SubPiece(override val raw: PcodeOp) : Assignment {
        override val arity get() = 2..2
        val source: Varnode get() = arg(0)

        /** How many of the least significant bytes of [source] the output leaves out. */
        val offset get() = constant(1).toInt()
    }

    /** A copy at which the value's data type changes. */
    data class Cast(override val raw: PcodeOp) : Copying

    /** The address of element [index] of the array at [base]. A constant index is signed. */
    data class PtrAdd(override val raw: PcodeOp) : Offsetting {
        override val arity get() = 3..3
        val index: Varnode get() = arg(1)
        val elementSize get() = constant(2)
        override fun offset(value: (Varnode) -> Long?) = (index.asSignedConstant() ?: value(index))?.times(elementSize)
    }

    /**
     * The address of the field at byte [addend] of the structure at [base]. The offset is unsigned, because
     * `PTRSUB 0, addr` is how the decompiler writes an address.
     */
    data class PtrSub(override val raw: PcodeOp) : Sum {
        override val addend get() = right
        override fun offset(value: (Varnode) -> Long?) = right.asConstant() ?: value(right)
    }

    /** The address in the space with ID [spaceId] that a segmented [segment] and [offset] make. */
    data class SegmentOp(override val raw: PcodeOp) : Assignment {
        override val arity get() = 3..3
        val spaceId get() = constant(0).toInt()
        val segment: Varnode get() = arg(1)
        val offset: Varnode get() = arg(2)
    }

    /** A value from the constant pool of a managed runtime: what [query] asks about the object at [pointer]. */
    data class CPoolRef(override val raw: PcodeOp) : Assignment {
        override val arity get() = AT_LEAST_2
        val pointer: Varnode get() = arg(0)
        val query get() = inputs.drop(1)
    }

    /** Allocates [count] objects of the class [classRef] refers to, or one when there is no count. */
    data class New(override val raw: PcodeOp) : Assignment, SideEffect {
        override val arity get() = 1..2
        val classRef: Varnode get() = arg(0)
        val count: Varnode? get() = raw.getInput(1)
    }

    /** Writes [target] with the low [width] bits of [value] put in at bit [position]. */
    data class Insert(override val raw: PcodeOp) : Bitfield {
        override val arity get() = 4..4
        val target: Varnode get() = arg(0)
        val value: Varnode get() = arg(1)
        override val position get() = constant(2).toInt()
        override val width get() = constant(3).toInt()
    }

    /** Zero-extends the bits to its output. Opcode 71 is called EXTRACT before Ghidra 12.1. */
    data class ZPull(override val raw: PcodeOp) : Pull, Unsigned

    /** Sign-extends the bits to its output. Ghidra has the op from 12.1. */
    data class SPull(override val raw: PcodeOp) : Pull, Signed

    data class PopCount(override val raw: PcodeOp) : Unary
    data class LzCount(override val raw: PcodeOp) : Unary

    /** An opcode this version of ghidrakt doesn't know. */
    data class Unknown(override val raw: PcodeOp) : Op {
        override val arity get() = ANY
    }

    companion object {
        /** The opcodes that Ghidra before 12.1 lacks or names differently. */
        const val ZPULL = 71
        const val SPULL = 74
    }
}

private val ANY = 0..Int.MAX_VALUE
private val AT_LEAST_1 = 1..Int.MAX_VALUE
private val AT_LEAST_2 = 2..Int.MAX_VALUE

private fun Op.arg(i: Int): Varnode = raw.getInput(i)

/** Input [i], which the p-code reference defines as a constant. */
private fun Op.constant(i: Int) =
    arg(i).also { require(it.isConstant) { "${raw.mnemonic} input $i is not a constant: $raw" } }.offset

private fun IntRange.describe() = when {
    first == last -> "$first"
    last == Int.MAX_VALUE -> "at least $first"
    else -> "$first to $last"
}

private fun <T : Op> T.checked() = apply {
    require(raw.numInputs in arity) { "${raw.mnemonic} takes ${arity.describe()} inputs, not ${raw.numInputs}: $raw" }
    require(this !is Op.Assignment || raw.output != null) { "${raw.mnemonic} writes no output: $raw" }
}

/** This op by what it does. Throws when its inputs or output don't fit its opcode's definition. */
val PcodeOp.typed: Op get() = when (opcode) {
    PcodeOp.UNIMPLEMENTED -> Op.Unimplemented(this)
    PcodeOp.COPY -> Op.Copy(this)
    PcodeOp.LOAD -> Op.Load(this)
    PcodeOp.STORE -> Op.Store(this)
    PcodeOp.BRANCH -> Op.Branch(this)
    PcodeOp.CBRANCH -> Op.CBranch(this)
    PcodeOp.BRANCHIND -> Op.BranchInd(this)
    PcodeOp.CALL -> Op.Call(this)
    PcodeOp.CALLIND -> Op.CallInd(this)
    PcodeOp.CALLOTHER -> Op.CallOther(this)
    PcodeOp.RETURN -> Op.Return(this)
    PcodeOp.INT_EQUAL -> Op.IntEqual(this)
    PcodeOp.INT_NOTEQUAL -> Op.IntNotEqual(this)
    PcodeOp.INT_SLESS -> Op.IntSLess(this)
    PcodeOp.INT_SLESSEQUAL -> Op.IntSLessEqual(this)
    PcodeOp.INT_LESS -> Op.IntLess(this)
    PcodeOp.INT_LESSEQUAL -> Op.IntLessEqual(this)
    PcodeOp.INT_ZEXT -> Op.IntZext(this)
    PcodeOp.INT_SEXT -> Op.IntSext(this)
    PcodeOp.INT_ADD -> Op.IntAdd(this)
    PcodeOp.INT_SUB -> Op.IntSub(this)
    PcodeOp.INT_CARRY -> Op.IntCarry(this)
    PcodeOp.INT_SCARRY -> Op.IntSCarry(this)
    PcodeOp.INT_SBORROW -> Op.IntSBorrow(this)
    PcodeOp.INT_2COMP -> Op.Int2Comp(this)
    PcodeOp.INT_NEGATE -> Op.IntNegate(this)
    PcodeOp.INT_XOR -> Op.IntXor(this)
    PcodeOp.INT_AND -> Op.IntAnd(this)
    PcodeOp.INT_OR -> Op.IntOr(this)
    PcodeOp.INT_LEFT -> Op.IntLeft(this)
    PcodeOp.INT_RIGHT -> Op.IntRight(this)
    PcodeOp.INT_SRIGHT -> Op.IntSRight(this)
    PcodeOp.INT_MULT -> Op.IntMult(this)
    PcodeOp.INT_DIV -> Op.IntDiv(this)
    PcodeOp.INT_SDIV -> Op.IntSDiv(this)
    PcodeOp.INT_REM -> Op.IntRem(this)
    PcodeOp.INT_SREM -> Op.IntSRem(this)
    PcodeOp.BOOL_NEGATE -> Op.BoolNegate(this)
    PcodeOp.BOOL_XOR -> Op.BoolXor(this)
    PcodeOp.BOOL_AND -> Op.BoolAnd(this)
    PcodeOp.BOOL_OR -> Op.BoolOr(this)
    PcodeOp.FLOAT_EQUAL -> Op.FloatEqual(this)
    PcodeOp.FLOAT_NOTEQUAL -> Op.FloatNotEqual(this)
    PcodeOp.FLOAT_LESS -> Op.FloatLess(this)
    PcodeOp.FLOAT_LESSEQUAL -> Op.FloatLessEqual(this)
    PcodeOp.FLOAT_NAN -> Op.FloatNan(this)
    PcodeOp.FLOAT_ADD -> Op.FloatAdd(this)
    PcodeOp.FLOAT_DIV -> Op.FloatDiv(this)
    PcodeOp.FLOAT_MULT -> Op.FloatMult(this)
    PcodeOp.FLOAT_SUB -> Op.FloatSub(this)
    PcodeOp.FLOAT_NEG -> Op.FloatNeg(this)
    PcodeOp.FLOAT_ABS -> Op.FloatAbs(this)
    PcodeOp.FLOAT_SQRT -> Op.FloatSqrt(this)
    PcodeOp.FLOAT_INT2FLOAT -> Op.Int2Float(this)
    PcodeOp.FLOAT_FLOAT2FLOAT -> Op.Float2Float(this)
    PcodeOp.FLOAT_TRUNC -> Op.Trunc(this)
    PcodeOp.FLOAT_CEIL -> Op.FloatCeil(this)
    PcodeOp.FLOAT_FLOOR -> Op.FloatFloor(this)
    PcodeOp.FLOAT_ROUND -> Op.FloatRound(this)
    PcodeOp.MULTIEQUAL -> Op.MultiEqual(this)
    PcodeOp.INDIRECT -> Op.Indirect(this)
    PcodeOp.PIECE -> Op.Piece(this)
    PcodeOp.SUBPIECE -> Op.SubPiece(this)
    PcodeOp.CAST -> Op.Cast(this)
    PcodeOp.PTRADD -> Op.PtrAdd(this)
    PcodeOp.PTRSUB -> Op.PtrSub(this)
    PcodeOp.SEGMENTOP -> Op.SegmentOp(this)
    PcodeOp.CPOOLREF -> Op.CPoolRef(this)
    PcodeOp.NEW -> Op.New(this)
    PcodeOp.INSERT -> Op.Insert(this)
    Op.ZPULL -> Op.ZPull(this)
    PcodeOp.POPCOUNT -> Op.PopCount(this)
    PcodeOp.LZCOUNT -> Op.LzCount(this)
    Op.SPULL -> Op.SPull(this)
    else -> Op.Unknown(this)
}.checked()

/** The op that writes this, by what it does, or null for an input or a constant. */
val Varnode.definition: Op? get() = def?.typed

/** This op as a [T], or null when it is another op. */
inline fun <reified T : Op> PcodeOp.asOp(): T? = typed as? T

/** The op that writes this, when it is a [T]. */
inline fun <reified T : Op> Varnode.definedBy(): T? = definition as? T

/** The ops among these that are a [T]. */
inline fun <reified T : Op> Sequence<PcodeOp>.ops(): Sequence<T> = mapNotNull { it.asOp<T>() }

/** The ops that read this and are a [T]. */
inline fun <reified T : Op> Varnode.uses(): Sequence<T> = descendants.asSequence().ops<T>()
