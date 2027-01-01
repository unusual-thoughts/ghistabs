package ghidrakt.compat

import ghidra.program.model.pcode.HighFunction
import ghidra.program.model.pcode.HighFunctionDBUtil
import ghidra.program.model.pcode.HighFunctionDBUtil.ReturnCommitOption
import ghidra.program.model.symbol.SourceType

/** Commits [high]'s parameters and leaves the function's return type as it was. */
fun commitParamsKeepingReturn(high: HighFunction, useDataTypes: Boolean, source: SourceType) =
    HighFunctionDBUtil.commitParamsToDatabase(high, useDataTypes, ReturnCommitOption.NO_COMMIT, source)
