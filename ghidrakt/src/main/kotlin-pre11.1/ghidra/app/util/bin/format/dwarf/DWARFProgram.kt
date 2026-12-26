package ghidra.app.util.bin.format.dwarf

import ghidra.app.util.bin.format.dwarf.sectionprovider.DWARFSectionProvider
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import java.io.Closeable
import ghidra.app.util.bin.format.dwarf4.DWARFUtil as Dwarf4Util
import ghidra.app.util.bin.format.dwarf4.next.DWARFNameInfo
import ghidra.app.util.bin.format.dwarf4.next.DWARFProgram as Dwarf4Program
import ghidra.app.util.bin.format.dwarf4.next.DWARFSourceInfo as Dwarf4SourceInfo
import ghidra.app.util.bin.format.dwarf4.next.DWARFVariable as Dwarf4Variable

typealias DWARFImportOptions = ghidra.app.util.bin.format.dwarf4.next.DWARFImportOptions

/**
 * 10.4's DWARF program as 11.1's. It reads every compilation unit's DIEs at once, where 10.4 reads one unit at a
 * time unless told to preload them, and it reads them when made, so [init] has nothing left to do.
 */
class DWARFProgram(
    program: Program,
    options: DWARFImportOptions,
    monitor: TaskMonitor,
    sections: DWARFSectionProvider,
) : Closeable {
    private val raw = Dwarf4Program(program, options.apply { isPreloadAllDIEs = true }, monitor, sections)

    val ghidraProgram: Program get() = raw.ghidraProgram
    val rootDNI get() = DWARFName(raw.rootDNI)
    val uncategorizedRootDNI get() = DWARFName(raw.uncategorizedRootDNI)

    @Suppress("UNUSED_PARAMETER", "UnusedParameter")
    fun init(monitor: TaskMonitor) = Unit

    fun allAggregates(): Iterable<DIEAggregate> = raw.aggregates.map { DIEAggregate(it, this) }
    fun getAggregate(die: DebugInfoEntry) = DIEAggregate(raw.getAggregate(die.raw), this)
    fun getName(diea: DIEAggregate) = DWARFName(raw.getName(diea.raw))
    fun getCodeAddress(offset: Long) = raw.getCodeAddress(offset)

    override fun close() = raw.close()

    companion object {
        @JvmStatic
        fun isDWARF(program: Program) = Dwarf4Program.isDWARF(program)
    }
}

/** 10.4's `DWARFNameInfo` as 11.1's `DWARFName`. */
class DWARFName(private val raw: DWARFNameInfo) {
    val namespacePath get() = raw.namespacePath
    val organizationalCategoryPath get() = raw.organizationalCategoryPath
    fun asNamespace(program: Program) = raw.asNamespace(program)
    fun asDataTypePath() = raw.asDataTypePath()
    fun asCategoryPath() = raw.asCategoryPath()
}

class DWARFSourceInfo(private val raw: Dwarf4SourceInfo) {
    fun filename(): String? = raw.filename

    companion object {
        @JvmStatic
        fun create(diea: DIEAggregate) = Dwarf4SourceInfo.create(diea.raw)?.let(::DWARFSourceInfo)
    }
}

object DWARFUtil {
    @JvmStatic
    fun isThisParam(diea: DIEAggregate) = Dwarf4Util.isThisParam(diea.raw)
}

object DWARFVariable {
    @JvmStatic
    fun readGlobalVariable(diea: DIEAggregate): Dwarf4Variable? = Dwarf4Variable.readGlobalVariable(diea.raw)
}
