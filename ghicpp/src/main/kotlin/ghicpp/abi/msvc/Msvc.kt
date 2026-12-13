package ghicpp.abi.msvc

import ghicpp.*
import ghicpp.CxxAbi
import ghicpp.Structor
import ghicpp.StructorRole
import ghicpp.VtableRecord
import ghidra.app.cmd.data.rtti.Rtti3Model
import ghidra.app.util.datatype.microsoft.DataValidationOptions
import ghidra.app.util.demangler.DemangledObject
import ghidra.program.model.address.Address
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Program
import ghidra.program.model.pcode.PcodeOp
import ghidra.program.model.symbol.Namespace
import ghidra.program.model.symbol.Symbol
import ghidrakt.*

/**
 * The Microsoft Visual C++ ABI: its `??` special names, and the labels Ghidra's RTTI analyzer puts on the
 * RTTI, which [ghicpp.abi.msvc.MsvcRttiParser] reads. No compiler that emits stabs uses it.
 */
object Msvc : CxxAbi {
    /** `_purecall`, from the CRT. */
    override fun isPureVirtualStub(name: String) = name.trimStart('_') == "purecall"

    /** A class's vftable: `??_7Foo@ns@@6B@` is `const ns::Foo::vftable`. */
    const val VFTABLE_PREFIX = "??_7"

    /** How a class's only vftable ends, with no `{for <Base>}` qualifier. */
    const val UNQUALIFIED_VFTABLE_SUFFIX = "6B@"

    // The labels the RTTI analyzer gives each RTTI record, in the namespace of the class it describes.
    const val TYPE_DESCRIPTOR = "RTTI_Type_Descriptor"
    const val COMPLETE_OBJECT_LOCATOR = "RTTI_Complete_Object_Locator"
    const val CLASS_HIERARCHY_DESCRIPTOR = "RTTI_Class_Hierarchy_Descriptor"

    /** The pointer to a table's complete object locator, just before its first slot. */
    const val VFTABLE_META_PTR = "vftable_meta_ptr"

    // RTTIBaseClassDescriptor.attributes: the base is not visible from the most derived class, or is
    // a private or protected base (of it, or somewhere in the complete object). None says which.
    private const val BCD_NOTVISIBLE = 0x1
    private const val BCD_PRIVORPROTBASE = 0x4
    private const val BCD_PRIVORPROTINCOMPOBJ = 0x8
    const val BCD_NONPUBLIC = BCD_NOTVISIBLE or BCD_PRIVORPROTBASE or BCD_PRIVORPROTINCOMPOBJ

    /** A virtual base (clang's `IsVirtual`). Not a set pDisp, which a base inside a virtual one has too. */
    const val BCD_VBOFCONTOBJ = 0x10

    /** `??_7` labels the address point; the meta pointer in front is no part of the record. */
    override fun recordAt(program: Program, at: Address) = VtableRecord(at, null, this)

    /** Its `??_7` symbol at the address point, else the [VFTABLE_META_PTR] to its locator just before. */
    override fun ownsVftable(program: Program, vftable: Address): Boolean {
        if (super.ownsVftable(program, vftable)) return true
        val meta = runCatching { vftable.subtract(program.defaultPointerSize.toLong()) }.getOrNull() ?: return false
        return program.symbolTable.getSymbols(meta).any { it.name == VFTABLE_META_PTR }
    }

    /** The offset of the subobject the record serves, by its complete object locator. */
    override fun vfptrOffsetOf(record: VtableRecord, program: Program) =
        program.msvcSubobjectOffset(record.address)?.toLong()

    override val virtualBaseRecord get() = "vbtable"

    override val mangledOperatorNew get() = setOf("??2@YAPAXI@Z", "??2@YAPEAX_K@Z")

    override val mangledOperatorDelete get() = setOf(
        "??3@YAXPAX@Z",
        "??3@YAXPEAX@Z",
        "??3@YAXPAXI@Z",
        "??3@YAXPEAX_K@Z",
    )

    /** The constructor, destructor, or deleting destructor, scalar unless it tests the vector flag. */
    override fun structorFor(role: StructorRole, func: Function) = when (role) {
        StructorRole.CONSTRUCTOR -> MsvcStructor.CONSTRUCTOR

        StructorRole.DESTRUCTOR -> MsvcStructor.DESTRUCTOR

        StructorRole.DELETING_DESTRUCTOR -> when {
            func.testsVectorFlag() -> MsvcStructor.VECTOR_DELETING_DESTRUCTOR
            else -> MsvcStructor.SCALAR_DELETING_DESTRUCTOR
        }
    }

    /** A constructor and a deleting destructor return `this` in EAX or RAX. A plain destructor returns nothing. */
    override fun returnsThis(role: StructorRole, program: Program) = role != StructorRole.DESTRUCTOR

    /** Whether this tests its flags for bit 2, which a vector deleting destructor does to free an array. */
    private fun Function.testsVectorFlag() = program.listing.getInstructions(body, true).any { insn ->
        insn.pcode.any { op -> op.opcode == PcodeOp.INT_AND && op.inputs.any { it.asConstant() == 2L } }
    }

    override fun isProbablyMangled(name: String) = name.startsWith("?")

    /** Off the class's Class Hierarchy Descriptor, which the RTTI analyzer labels in its namespace. */
    override fun basesOf(program: Program, cls: Namespace): List<BaseDecl>? =
        program.symbolTable.getSymbols(cls).firstOrNull { it.name == CLASS_HIERARCHY_DESCRIPTOR }?.let { chd ->
            runCatching { directBases(Rtti3Model(program, chd.address, DataValidationOptions()).baseClassArray()) }
                .getOrNull()
        }

    override fun looksLikeVtable(symbolName: String) = symbolName.startsWith(VFTABLE_PREFIX)

    /**
     * A class's only table is unqualified, `??_7D@@6B@`. Once it has several, each is qualified with the base it
     * is for, `??_7D@@6BB1@@@` for `B1`, the one at offset 0 too, which the name alone can't tell.
     */
    fun isOnlyVftable(symbolName: String) =
        looksLikeVtable(symbolName) && symbolName.endsWith(UNQUALIFIED_VFTABLE_SUFFIX)

    /** Its class's only table ([isOnlyVftable]), else one whose complete object locator gives offset 0. */
    override fun isPrimaryTableSymbol(sym: Symbol) =
        isOnlyVftable(sym.name) || sym.program.msvcSubobjectOffset(sym.address) == 0

    /** A template's name has no closed form, as its arguments mangle as types. */
    override fun vtableCandidates(className: String) = listOfNotNull(
        "$VFTABLE_PREFIX${mangleClassName(className)}$UNQUALIFIED_VFTABLE_SUFFIX".takeUnless { className.isTemplated },
        className.member(ClassNaming.VFTABLE),
    )

    /** Ghidra demangles `??_7` as `` `vftable' `` in the class's namespace. */
    override fun demangledVtableClass(obj: DemangledObject) =
        obj.namespaces.qualifiedName.takeIf { obj.name.trim('`', '\'') == ClassNaming.VFTABLE && it.isNotEmpty() }

    /** The scalar deleting destructor, which frees the one object it destroys. */
    override fun slotDestructorName(className: String) = MsvcStructor.SCALAR_DELETING_DESTRUCTOR.displayName(className)

    /** By its code (`??0`, `??_G`), whichever class it is in. */
    override fun structorOf(mangled: String, className: String?) = MsvcStructor.entries.firstOrNull {
        mangled.startsWith(it.code)
    }

    /** `a::b::Foo` as MSVC mangles a class name: `Foo@b@a@@`. Not for templates. */
    fun mangleClassName(name: String) = name.nameSegments.reversed().joinToString("") { "$it@" } + "@"
}

/**
 * An MSVC constructor or destructor, by its special name. A class with virtual bases builds them in its
 * one constructor, behind a flag, and destroys them in [VBASE_DESTRUCTOR].
 */
enum class MsvcStructor(
    val code: String,
    /** What the Class Hierarchy window calls it. */
    val label: String,
    override val isDestructor: Boolean,
    override val isDeleting: Boolean = false,
    private val demangled: String? = null,
) : Structor {
    CONSTRUCTOR("??0", "constructor", false),

    /** Destroys all but the virtual bases. */
    DESTRUCTOR("??1", "destructor", true),
    VBASE_DESTRUCTOR("??_D", "vbase destructor", true, demangled = "`vbase_destructor'"),

    /** The vftable slot that destroys and frees one object. */
    SCALAR_DELETING_DESTRUCTOR("??_G", "scalar deleting destructor", true, true, "`scalar_deleting_destructor'"),

    /** The vftable slot that destroys and frees an array instead when its flags have bit 2 set. */
    VECTOR_DELETING_DESTRUCTOR("??_E", "vector deleting destructor", true, true, "`vector_deleting_destructor'"),
    ;

    companion object {
        /** The variant a mangled name says, `??1Foo@@QAE@XZ` a destructor. */
        fun ofMangled(name: String): MsvcStructor? = entries.firstOrNull { name.startsWith(it.code) }

        /** The variant [name] is in the class [className], as the class pass names one: `Foo`, `~Foo`. */
        fun ofName(name: String, className: String): MsvcStructor? =
            entries.firstOrNull { it.displayName(className) == name }
    }

    /** The source's name, or for a compiler-made function the one Ghidra's demangler gives it. */
    override fun displayName(className: String) =
        demangled ?: if (isDestructor) "~${className.leafName}" else className.leafName
}
