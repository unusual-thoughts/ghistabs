package ghicpp.dissect

import ghidra.program.model.address.AddressSpace
import ghidra.program.model.address.GenericAddressSpace
import ghidra.program.model.pcode.PcodeOp
import ghidra.program.model.pcode.SequenceNumber
import ghidra.program.model.pcode.Varnode
import ghidrakt.Op
import ghidrakt.asOp
import ghidrakt.test.mustBe
import org.junit.jupiter.api.Test

class ConstantOffsetTest {
    private val consts = GenericAddressSpace("const", 64, AddressSpace.TYPE_CONSTANT, 0)
    private val regs = GenericAddressSpace("register", 32, AddressSpace.TYPE_REGISTER, 1)
    private val ecx = Varnode(regs.getAddress(4), 4)

    private fun const(value: Long, size: Int = 4) = Varnode(consts.getAddress(value), size)

    private fun op(opcode: Int, vararg inputs: Varnode) =
        PcodeOp(SequenceNumber(regs.getAddress(0), 0), opcode, arrayOf(*inputs), Varnode(regs.getAddress(8), 4))

    private fun PcodeOp.constantOffset() = asOp<Op.Offsetting>()?.let { it.base to it.constantOffset }

    @Test
    fun `reads a 32-bit add of a negative constant as going back`() {
        op(PcodeOp.INT_ADD, ecx, const(0xfffffffc)).constantOffset() mustBe (ecx to -4L)
    }

    @Test
    fun `reads an add with the constant on the left from the other input`() {
        op(PcodeOp.INT_ADD, const(8), ecx).constantOffset() mustBe (ecx to 8L)
    }

    @Test
    fun `evaluates a subtract of a register from what is known of both inputs`() {
        val eax = Varnode(regs.getAddress(0), 4)
        val known = mapOf(ecx to 100L, eax to 30L)
        op(PcodeOp.INT_SUB, ecx, eax).asOp<Op.Offsetting>()?.evaluate(known::get) mustBe 70L
    }

    @Test
    fun `reads a subtract as going back`() {
        op(PcodeOp.INT_SUB, ecx, const(4)).constantOffset() mustBe (ecx to -4L)
    }

    @Test
    fun `reads a negative PTRADD index as going back by whole elements`() {
        op(PcodeOp.PTRADD, ecx, const(0xffffffff), const(8)).constantOffset() mustBe (ecx to -8L)
    }

    @Test
    fun `keeps an address written as PTRSUB 0 unsigned`() {
        val zero = const(0)
        op(PcodeOp.PTRSUB, zero, const(0x80401000)).constantOffset() mustBe (zero to 0x80401000L)
    }
}
