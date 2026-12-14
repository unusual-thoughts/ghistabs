package ghidrakt.compat

import ghidra.program.util.VarnodeContext

/**
 * `getAddressSpace` took the space's size in bits from 11.4 on. Before it every symbolic space is sized as the
 * program's addresses are. Callers reach it through `import ghidrakt.compat.*`.
 */
@Suppress("UNUSED_PARAMETER")
fun VarnodeContext.getAddressSpace(name: String, bitSize: Int) = getAddressSpace(name)
