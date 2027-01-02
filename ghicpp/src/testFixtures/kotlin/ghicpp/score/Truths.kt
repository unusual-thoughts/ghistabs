package ghicpp.score

import ghicpp.abi.gcc2.Gcc2
import ghicpp.abi.itanium.Itanium
import ghicpp.hierarchy.ClassHierarchy
import ghicpp.hierarchy.ClassHierarchy.MemberKind
import ghicpp.hierarchy.unattachedVirtuals
import ghidra.app.plugin.core.analysis.AutoAnalysisManager
import ghidra.program.model.address.Address
import ghidra.program.model.data.Array
import ghidra.program.model.data.DataType
import ghidra.program.model.data.DataTypeComponent
import ghidra.program.model.data.Pointer
import ghidra.program.model.data.Structure
import ghidra.program.model.data.TypeDef
import ghidra.program.model.data.Union
import ghidra.program.model.gclass.ClassUtils
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.SourceType
import ghidra.util.task.TaskMonitor
import ghidrakt.*
import ghidrakt.test.TestBinaries
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

/** A truth binary's [snapshot], as committed, with the runtime functions its symbols name, at their offsets. */
@Serializable
data class TruthFile(val snapshot: Snapshot, val runtime: Map<String, Long> = emptyMap())

/**
 * A binary whose class view the scorecards take as known: what the stabs import, or the binary's own symbols,
 * make of it. [recovered] says the view is instead the binary's own classes recovered off its RTTI, for an MSVC
 * build, which has nothing else to tell them; its truth is named `<binary>-rtti`. [symbols] says the binary has no
 * debug info, so every class in its view is one ghicpp found from its symbols.
 */
data class TruthSpec(
    val binary: String,
    val dir: File = TestBinaries.HELLOS,
    val compiler: String = "gcc",
    val recovered: Boolean = false,
    val symbols: Boolean = false,
) {
    val name: String get() = binary.substringBefore('.') + if (recovered) "-rtti" else ""

    override fun toString() = name
}

/**
 * Every truth the scorecards score against, committed gzipped under `ghicpp/src/test/resources/ghicpp/scorecard/truth/`.
 * The root project writes them, since only it has the stabs importer: `./gradlew scorecardTruth -PregenerateTruth=true`.
 */
object Truths {
    val ALL = listOf(
        TruthSpec("crypto_mi_test_gcc421.exe", TestBinaries.DIR),
        TruthSpec("crypto_mi_test_gcc421_fullstabs.exe", TestBinaries.DIR),
        TruthSpec("xmltest_gcc421.exe", TestBinaries.DIR),
        TruthSpec("xmltest_gcc421_fullstabs.exe", TestBinaries.DIR),
        TruthSpec("hello_gcc421.exe"),
        TruthSpec("hello_elf_gcc12"),
        TruthSpec("hello_elf64_gcc13_nortti", symbols = true),
        TruthSpec("hello_msvc.exe", compiler = "windows", recovered = true),
        TruthSpec("hello_msvc_clang.exe", compiler = "windows", recovered = true),
        TruthSpec("crypto_elf_gcc12"),
        TruthSpec("xml_elf_gcc12"),
        TruthSpec("box2d_elf_gcc12"),
    )

    val DIR = File(
        System.getProperty("scorecardTruthDir")?.takeIf { it.isNotEmpty() }
            ?: "src/test/resources/ghicpp/scorecard/truth",
    )
}

private val COMPACT = Json { ignoreUnknownKeys = true }

/** The committed truth named [name]. */
fun readTruth(name: String): TruthFile {
    val file = File(Truths.DIR, "$name.json.gz")
    check(file.isFile) { "no committed truth $name: write it with ./gradlew scorecardTruth -PregenerateTruth=true" }
    val text = GZIPInputStream(file.inputStream()).bufferedReader().use { it.readText() }
    return COMPACT.decodeFromString(TruthFile.serializer(), text)
}

/** This truth as committed, before gzip. */
val TruthFile.json: String get() = COMPACT.encodeToString(TruthFile.serializer(), this) + "\n"

/** Commits [truth] as [name]'s, gzipped: a Crypto++ build's truth is megabytes of JSON. */
fun writeTruth(name: String, truth: TruthFile) {
    Truths.DIR.mkdirs()
    GZIPOutputStream(File(Truths.DIR, "$name.json.gz").outputStream()).bufferedWriter().use { it.write(truth.json) }
}

/** The truth [spec]'s binary gives now, with whatever analyzers are installed; [this] holds the program meanwhile. */
fun Any.truthOf(spec: TruthSpec): TruthFile {
    var runtime = emptyMap<String, Long>()
    val snapshot = snapshotOf(File(spec.dir, spec.binary), spec.compiler, { runtime = runtimeFunctions() })
    return TruthFile(snapshot, runtime)
}

/** [file] loaded with [compiler]'s spec, [setup], fully analyzed, then [analysed], and its [Snapshot]. */
fun Any.snapshotOf(
    file: File,
    compiler: String,
    setup: Program.() -> Unit,
    analysed: Program.() -> Unit = {},
): Snapshot = loadProgram(file, compiler).use { loaded ->
    val program = loaded.program
    program.runTransaction("options") {
        // Runs a Ghidra script on a PE, which the headless harness has no bundle host for.
        program.getOptions(Program.ANALYSIS_PROPERTIES).setBoolean("WindowsResourceReference", false)
    }
    program.setup()
    analyzeAll(program)
    program.analysed()
    program.snapshot(file.name)
}

private fun analyzeAll(program: Program) {
    val mgr = AutoAnalysisManager.getAnalysisManager(program)
    mgr.initializeOptions()
    mgr.reAnalyzeAll(null)
    program.runTransaction("auto-analyze") {
        mgr.startAnalysis(TaskMonitor.DUMMY)
        mgr.waitForAnalysis(null, TaskMonitor.DUMMY)
    }
}

/** Operator new and delete, scalar and array, 32- and 64-bit; memset; the pure virtual stubs. */
val RUNTIME_FUNCTIONS = listOf(
    "_Znwj", "_Znwm", "_Znaj", "_Znam", "_ZdlPv", "_ZdaPv", "_ZdlPvj", "_ZdlPvm",
    "memset", "__cxa_pure_virtual", "_purecall",
)

/** Where the runtime functions the heuristics go by name sit, while the loader's symbols still name them. */
private fun Program.runtimeFunctions(): Map<String, Long> = RUNTIME_FUNCTIONS.mapNotNull { name ->
    // A PE's COFF symbols keep the leading underscore of the C name.
    listOf(name, "_$name").firstNotNullOfOrNull { spelled ->
        symbolTable.getSymbols(spelled).seq
            .firstOrNull { !it.isExternal && memory.getBlock(it.address)?.isExecute == true }
    }?.let { name to it.address.offset }
}.toMap()

/** This program's [Snapshot]: its class view, each class's struct's leaf fields and their types, its vtables' extents. */
fun Program.snapshot(fixture: String): Snapshot {
    val hierarchy = ClassHierarchy.of(this)
    val leaves = hierarchy.classes.mapNotNull { cls ->
        val struct = cls.structId?.let(dataTypeManager::getDataType) as? Structure ?: return@mapNotNull null
        struct.takeUnless { it.isZeroLength }?.let { cls.id to leafFields(it) }
    }.toMap()
    val fields = leaves.mapValues { (_, parts) -> parts.mapValues { it.value.length } }
    val fieldTypes = leaves.mapValues { (_, parts) ->
        parts.mapNotNull { (at, c) -> c.typeName()?.let { at to it } }.toMap()
    }
        .filterValues { it.isNotEmpty() }
    val vtables = hierarchy.classes.flatMap { cls ->
        cls.members.filter { it.kind < MemberKind.RTTI && it.library == null }.map { m ->
            VtableExtent(m.address.offset, nextSymbolAfter(m.address).offset, cls.id)
        }
    }.distinct()
    val signatures = hierarchy.classes.flatMap { it.members }.filter { it.kind == MemberKind.FUNCTION }
        .mapNotNull { m ->
            functionManager.getFunctionAt(m.address)?.let { m.address.offset to it.signature() }
        }.toMap()
    return Snapshot(fixture, hierarchy, fields, vtables, fieldTypes, signatures, hierarchy.unattachedVirtuals().size)
}

private fun Program.nextSymbolAfter(at: Address): Address {
    val end = memory.getBlock(at)?.end ?: at
    return symbolTable.getPrimarySymbolIterator(at.next() ?: at, true).seq
        .map { it.address }.firstOrNull { it > at }?.takeIf { it <= end } ?: end.next() ?: end
}

/** [struct]'s leaf fields by offset, every nested struct (a base, a member object) laid out in its place. */
private fun leafFields(
    struct: Structure,
    base: Long = 0,
    into: MutableMap<Long, DataTypeComponent> = sortedMapOf(),
): Map<Long, DataTypeComponent> {
    for (c in struct.definedComponents) {
        val type = c.dataType.unwrapped()
        if (type is Structure && !type.isZeroLength) {
            leafFields(type, base + c.offset, into)
        } else if (c.length > 0 && !(type is Array && type.numElements == 0)) {
            into[base + c.offset] = c
        }
    }
    return into
}

/**
 * This field's type as the scorecard compares it, with typedefs seen through. It is null when the program leaves
 * the field undefined. Every vtable pointer is [VPTR], since the truth and the subject name their tables differently.
 */
private fun DataTypeComponent.typeName(): String? {
    val type = dataType.unwrapped()
    val table = type.pointee?.name.orEmpty()
    return when {
        ((type as? Array)?.dataType?.unwrapped() ?: type).isUndefined -> null
        type is Pointer && (fieldName == ClassUtils.VFPTR || fieldName.orEmpty().startsWith("_vptr")) -> VPTR
        type is Pointer && listOf("vftable", "vtable", "vtbl").any { it in table } -> VPTR
        else -> type.typeName
    }
}

/** This function's [Signature], with the parameters the compiler passes on its own counted as hidden. */
private fun Function.signature() = Signature(
    returnType.typeName,
    parameters.map { it.dataType.typeName },
    parameters.count { it.isAutoParameter || it.name in HIDDEN_PARAMS },
    guessed = signatureSource == SourceType.DEFAULT,
)

private val HIDDEN_PARAMS = Itanium.VTT_PARAMS + Gcc2.IN_CHARGE

/**
 * This type's name as the scorecard compares it, which is the same however a debug format spells the type. Typedefs
 * are seen through at every pointer and array level. A sized builtin takes its C name, and a name Ghidra made unique
 * with `.conflict` loses that suffix.
 */
private val DataType.typeName: String get() {
    val type = unwrapped()
    return when {
        type is Pointer -> (type.dataType?.typeName ?: "void") + " *"
        type is Array -> "${type.dataType.typeName}[${type.numElements}]"
        ANONYMOUS.containsMatchIn(type.name) -> "anonymous " + if (type is Union) "union" else "struct"
        else -> BUILTIN_NAMES[type.name] ?: type.displayName.replace(CONFLICT, "")
    }
}

/** How stabs (`._anon_3`) and Ghidra's DWARF import (`anon_union_4_2_…_for_Quals_15`) name an anonymous type. */
private val ANONYMOUS = Regex("""^(\._anon_|anon_(struct|union|class)_)""")

private val BUILTIN_NAMES = mapOf(
    "sbyte" to "schar",
    "byte" to "uchar",
    "sword" to "short",
    "word" to "ushort",
    "sdword" to "int",
    "dword" to "uint",
    "sqword" to "longlong",
    "qword" to "ulonglong",
)

private val CONFLICT = Regex("""\.conflict\d*""")

private fun DataType.unwrapped(): DataType = (this as? TypeDef)?.baseDataType?.unwrapped() ?: this
