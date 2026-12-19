package ghidrakt
import ghidra.app.util.bin.FileByteProvider
import ghidra.app.util.bin.format.pe.PortableExecutable
import ghidra.app.util.importer.MessageLog
import ghidra.app.util.importer.ProgramLoader
import ghidra.app.util.opinion.LoaderTier
import ghidra.framework.store.db.PackedDatabase
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import ghidrakt.compat.*
import java.io.File
import java.nio.file.AccessMode

class LoadedProgram internal constructor(val program: Program, private val consumer: Any) : AutoCloseable {
    override fun close() {
        program.release(consumer)
    }
}

/**
 * Imports [binary], hinting the [compiler] spec where the file's own loaders offer one (see
 * [offersCompilerSpec]; null leaves the loader its own preference), unless Microsoft's linker made it
 * ([isMsvcLinked]). The caller owns the result and must [close][LoadedProgram.close] it - prefer
 * [withProgram] when the program's life is a single scope.
 *
 * `load()` holds what it loads with the builder as consumer, so the program is taken over with a
 * reference of our own and the builder's is dropped.
 */
fun Any.loadProgram(binary: File, compiler: String? = "gcc", log: MessageLog? = null, monitor: TaskMonitor? = null) =
    ProgramLoader.builder()
        .source(binary)
        .apply {
            if (compiler != null && binary.offersCompilerSpec(compiler) && !binary.isMsvcLinked()) compiler(compiler)
            if (monitor != null) monitor(monitor)
            if (log != null) log(log)
        }
        .let { builder ->
            builder.load().primary.getDomainObject(this).let { program ->
                program.release(builder)
                LoadedProgram(program, this)
            }
        }

/**
 * Opens a packed program database (`.gzf`) as it was saved, analysis and all. Not through Ghidra's
 * GzfLoader: that opens for upgrade, whose source-archive pass swaps any root typedef named `int`,
 * `long`, `bool`… for the built-in and does it without the lock, so such a program never loads.
 *
 * `neverCache`: the database is unpacked to a private temp copy, so two runs can open one file.
 */
fun Any.loadPackedProgram(file: File, monitor: TaskMonitor = TaskMonitor.DUMMY): LoadedProgram {
    val packed = PackedDatabase.getPackedDatabase(file, true, monitor)
    return runCatching { LoadedProgram(openProgramDb(packed.open(monitor), this), this) }
        .onFailure { packed.dispose() }
        .getOrThrow()
}

/** Whether [file] is a packed database rather than a binary to import. */
fun isPackedProgram(file: File) = file.extension.equals("gzf", ignoreCase = true)

/** [loadProgram] scoped to [func], released even when it throws. */
fun <R> Any.withProgram(
    binary: File,
    compiler: String? = "gcc",
    log: MessageLog? = null,
    monitor: TaskMonitor? = null,
    func: (Program) -> R,
): R = loadProgram(binary, compiler, log, monitor).use { func(it.program) }

/** Whether some loader that actually targets this file offers a spec carrying [compiler].  */
internal fun File.offersCompilerSpec(compiler: String) = FileByteProvider(this, null, AccessMode.READ).use { provider ->
    provider.allSupportedLoadSpecs().any { (loader, specs) ->
        loader.tier != LoaderTier.UNTARGETED_LOADER &&
            specs.any { it.languageCompilerSpec?.compilerSpecID?.idAsString == compiler }
    }
}

/**
 * Whether this is a PE that Microsoft's linker made, by its Rich header: `link` always writes one and
 * GNU `ld` never does. Ghidra's PE loader offers the `gcc` spec for those too, and under it the MSVC
 * analyzers (RTTI, exception handling) find nothing.
 */
fun File.isMsvcLinked() = FileByteProvider(this, null, AccessMode.READ).use { provider ->
    runCatching { PortableExecutable(provider, PortableExecutable.SectionLayout.FILE, false, false) }
        .getOrNull()?.richHeader?.records?.isNotEmpty() == true
}
