package ghicpp.score

import ghicpp.hierarchy.ClassHierarchy
import kotlinx.serialization.Serializable

/**
 * What a class recovery left in a program, as the scorecard compares it: the Class Hierarchy window's
 * [hierarchy], serialized, plus the two things that view only points at, each class's struct's
 * [fields] (and [fieldTypes]) and the extent of each vtable a class's members label ([vtables]).
 */
@Serializable
data class Snapshot(
    val fixture: String,
    val hierarchy: ClassHierarchy,
    /** Each class's struct's leaf fields, by class id: offset to size, base classes and nested structs flattened. */
    val fields: Map<Long, Map<Long, Int>> = emptyMap(),
    val vtables: List<VtableExtent> = emptyList(),
    /**
     * The type of each of those fields, by class id then offset, where the program types it: a vptr as [VPTR], an
     * undefined field left out.
     */
    val fieldTypes: Map<Long, Map<Long, String>> = emptyMap(),
    /** Each class function's signature, by address, its type names spelled as [typeName] spells them. */
    val signatures: Map<Long, Signature> = emptyMap(),
    /** How many virtual functions no class has, folded stubs left out ([ghicpp.hierarchy.unattachedVirtuals]). */
    val unattachedVirtuals: Int = 0,
)

/**
 * A function's return type and the types of all its parameters. The first [hidden] of them are the ones the compiler
 * passes on its own, such as `this` or a VTT pointer. [guessed] says nothing set the signature, so its parameter list
 * is whatever analysis left, empty more often than not.
 */
@Serializable
data class Signature(val returns: String, val params: List<String>, val hidden: Int = 0, val guessed: Boolean = false)

/** What [Snapshot.fieldTypes] calls a vptr, whatever the table it points to is named. */
const val VPTR = "vptr"

/** A vtable label of class [classId] at [start], up to the next symbol ([end], exclusive): offsets in the program. */
@Serializable
data class VtableExtent(val start: Long, val end: Long, val classId: Long)
