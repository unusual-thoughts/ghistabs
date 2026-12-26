@file:UseSerializers(AddressSerializer::class)

package ghicpp.hierarchy

import ghicpp.abi.itanium.Vtt
import ghicpp.abi.itanium.VttReader
import ghicpp.abi.itanium.VttWord
import ghidra.program.model.address.Address
import ghidra.program.model.listing.Program
import ghidrakt.*
import kotlinx.serialization.Serializable
import kotlinx.serialization.UseSerializers

/**
 * A part of a VTT: a sub-VTT ([parts], named `sub-VTT for Left`, at its first word), or one word, named by its
 * index and what it is there (`[2] vptr for Named`), with the address point it holds ([target]).
 */
@Serializable
data class VttPart(
    val name: String,
    val address: Address,
    val target: Address? = null,
    val parts: List<VttPart> = emptyList(),
)

/** [this] VTT's words, each sub-VTT a part holding its own. */
internal fun Vtt.parts(program: Program): List<VttPart> = words.withIndex().toList().parts(program, 0)

/** The parts of the VTT at [at], none if no VTT is there. */
internal fun VttReader.partsAt(at: Address, program: Program): List<VttPart> = vttAt(at)?.parts(program).orEmpty()

private fun List<IndexedValue<VttWord>>.parts(program: Program, depth: Int): List<VttPart> {
    val (index, word) = firstOrNull() ?: return emptyList()
    val sub = word.within.getOrNull(depth)
    val run = if (sub == null) 1 else takeWhile { it.value.within.getOrNull(depth) == sub }.size
    val part = when (sub) {
        null -> VttPart("[$index] ${word.role}", word.address, program.pointerAt(word.address))
        else -> VttPart(sub, word.address, parts = take(run).parts(program, depth + 1))
    }
    return listOf(part) + drop(run).parts(program, depth)
}
