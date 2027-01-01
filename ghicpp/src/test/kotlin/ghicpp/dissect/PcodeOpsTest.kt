package ghicpp.dissect

import ghidra.program.model.address.AddressSpace
import ghidra.program.model.address.GenericAddressSpace
import ghidra.program.model.pcode.PcodeOp
import ghidra.program.model.pcode.SequenceNumber
import ghidra.program.model.pcode.Varnode
import ghidrakt.Op
import ghidrakt.test.mustBe
import ghidrakt.typed
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class PcodeOpsTest {
    private val consts = GenericAddressSpace("const", 64, AddressSpace.TYPE_CONSTANT, 0)
    private val regs = GenericAddressSpace("register", 32, AddressSpace.TYPE_REGISTER, 1)
    private val out = Varnode(regs.getAddress(8), 4)

    private fun const(value: Long, size: Int = 4) = Varnode(consts.getAddress(value), size)

    private fun op(opcode: Int, inputs: List<Varnode>, output: Varnode? = out) =
        PcodeOp(SequenceNumber(regs.getAddress(0), 0), opcode, inputs.toTypedArray(), output)

    /** Each opcode Ghidra defines, wrapped with the fewest inputs it accepts. */
    private val everyOp = (0 until PcodeOp.PCODE_MAX).filter { PcodeOp.getMnemonic(it) != "INVALID_OP" }.map { opcode ->
        (0..4).firstNotNullOfOrNull { n -> runCatching { op(opcode, List(n) { const(1) }).typed }.getOrNull() }
            ?: error("no arity fits ${PcodeOp.getMnemonic(opcode)}")
    }

    @Test
    fun `knows every opcode Ghidra defines`() {
        everyOp.filterIsInstance<Op.Unknown>().map { it.raw.mnemonic } mustBe emptyList()
    }

    @Test
    fun `marks as commutative the ops Ghidra does`() {
        everyOp.filter { (it is Op.Commutative) != it.raw.isCommutative }.map { it.raw.mnemonic } mustBe emptyList()
    }

    @Test
    fun `rejects a store without a value`() {
        assertThrows<IllegalArgumentException> { op(PcodeOp.STORE, listOf(const(1), const(2)), output = null).typed }
    }

    @Test
    fun `rejects an add without an output`() {
        assertThrows<IllegalArgumentException> { op(PcodeOp.INT_ADD, listOf(const(1), const(2)), output = null).typed }
    }

    @Test
    fun `reads a constant branch destination as going back within the instruction`() {
        val branch = op(PcodeOp.BRANCH, listOf(const(0xfffffffd)), output = null).typed as Op.Branch
        branch.relative mustBe -3
        branch.address mustBe null
    }
}
