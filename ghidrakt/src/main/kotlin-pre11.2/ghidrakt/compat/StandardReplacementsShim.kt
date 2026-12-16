package ghidrakt.compat

import ghidra.app.util.demangler.DemangledObject
import ghidra.app.util.demangler.gnu.GnuDemanglerOptions
import ghidra.app.util.demangler.gnu.GnuDemanglerParser

/**
 * Before 11.2 the GNU demangler has no standard replacements: a name always keeps its compiled spelling, so
 * there is nothing to turn off. Callers reach it through `import ghidrakt.compat.*`.
 */
@Suppress("UNUSED_PARAMETER", "UnusedParameter", "UnusedReceiverParameter")
fun GnuDemanglerOptions.setUseStandardReplacements(replace: Boolean) = Unit

/** Before 11.2 the parser never simplifies, so [simplify] has nothing to choose. */
@Suppress("UNUSED_PARAMETER", "UnusedParameter")
fun GnuDemanglerParser.parse(mangled: String, demangled: String, simplify: Boolean): DemangledObject? =
    parse(mangled, demangled)
