package ghicpp.dissect

import ghidra.program.model.address.AddressSpace
import ghidra.program.model.address.GenericAddressSpace
import ghidra.program.model.pcode.PcodeOp
import ghidra.program.model.pcode.SequenceNumber
import ghidra.program.model.pcode.Varnode
import ghidrakt.asConstantOffset
import ghidrakt.test.mustBe
import org.junit.jupiter.api.Test

class ConstantOffsetTest {
    private val consts = GenericAddressSpace("const", 64, AddressSpace.TYPE_CONSTANT, 0)
    private val regs = GenericAddressSpace("register", 32, AddressSpace.TYPE_REGISTER, 1)
    private val ecx = Varnode(regs.getAddress(4), 4)

    private fun const(value: Long, size: Int = 4) = Varnode(consts.getAddress(value), size)

    private fun op(opcode: Int, vararg inputs: Varnode) =
        PcodeOp(SequenceNumber(regs.getAddress(0), 0), opcode, arrayOf(*inputs), Varnode(regs.getAddress(8), 4))

    @Test
    fun `reads a 32-bit add of a negative constant as going back`() {
        op(PcodeOp.INT_ADD, ecx, const(0xfffffffc)).asConstantOffset() mustBe (ecx to -4L)
    }

    @Test
    fun `reads a subtract as going back`() {
        op(PcodeOp.INT_SUB, ecx, const(4)).asConstantOffset() mustBe (ecx to -4L)
    }

    @Test
    fun `reads a negative PTRADD index as going back by whole elements`() {
        op(PcodeOp.PTRADD, ecx, const(0xffffffff), const(8)).asConstantOffset() mustBe (ecx to -8L)
    }

    @Test
    fun `keeps an address written as PTRSUB 0 unsigned`() {
        val zero = const(0)
        op(PcodeOp.PTRSUB, zero, const(0x80401000)).asConstantOffset() mustBe (zero to 0x80401000L)
    }
}
