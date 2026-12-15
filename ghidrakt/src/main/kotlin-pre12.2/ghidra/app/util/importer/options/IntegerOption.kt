package ghidra.app.util.importer.options

import ghidra.app.util.Option

/** [BooleanOption]'s backport for an `Int`: the typed [Option] 12.2 (GP-6483) added, shaped as it is there. */
open class IntegerOption(
    name: String,
    value: Int,
    arg: String?,
    group: String?,
    private val stateKey: String?,
    private val hidden: Boolean,
    val description: String?,
) : Option(name, Int::class.javaObjectType, value, arg, group) {
    override fun copy() = IntegerOption(name, value as Int, arg, group, stateKey, hidden, description)
}
