package ghidrakt.compat

import ghidra.program.model.pcode.HighFunction
import ghidra.program.model.pcode.HighFunctionDBUtil
import ghidra.program.model.symbol.SourceType

/** Pre-11.1: there is no `ReturnCommitOption`, and committing the parameters never touches the return type. */
fun commitParamsKeepingReturn(high: HighFunction, useDataTypes: Boolean, source: SourceType) =
    HighFunctionDBUtil.commitParamsToDatabase(high, useDataTypes, source)
