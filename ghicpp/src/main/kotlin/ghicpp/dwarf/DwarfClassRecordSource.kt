package ghicpp.dwarf

import ghicpp.ClassHierarchyRecords
import ghicpp.ClassHierarchyRecords.Companion.areClassesRecorded
import ghicpp.ClassHierarchyRecords.Companion.readClassRecord
import ghicpp.ClassHierarchyRecords.Companion.writeClassRecord
import ghicpp.ClassRecordSource
import ghicpp.MemberAttrs
import ghidra.app.util.bin.format.dwarf.DWARFImportOptions
import ghidra.app.util.bin.format.dwarf.DWARFProgram
import ghidra.app.util.bin.format.dwarf.sectionprovider.BaseSectionProvider
import ghidra.app.util.bin.format.dwarf.sectionprovider.CompressedSectionProvider
import ghidra.app.util.bin.format.dwarf.sectionprovider.DWARFSectionId
import ghidra.app.util.bin.format.dwarf.sectionprovider.DWARFSectionProviderFactory
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor
import ghidrakt.options.IntOption
import ghidrakt.options.get
import ghidrakt.options.set

/**
 * The DWARF import of class records. Until [recordDwarfClasses] has run, a program with DWARF sections counts as
 * described by it unless another source wrote a class record. Afterwards it counts only if that wrote the record and
 * found a class. The DWARF of a
 * static C++ binary can be the C library's alone, and a stabs build can carry the DWARF of its startup code.
 */
class DwarfClassRecordSource : ClassRecordSource {
    override val name = "DWARF"

    override fun describes(program: Program) =
        program.dwarfClassesRecorded?.let { it > 0 } ?: (!program.areClassesRecorded() && program.hasDwarfSections)

    /**
     * Whether the program holds DWARF sections itself. [DWARFProgram.isDWARF] also says yes for a stripped ELF
     * whose build id could name a separate debug file, which is seldom at hand.
     */
    private val Program.hasDwarfSections
        get() = CompressedSectionProvider(BaseSectionProvider(this)).use {
            it.hasSection(*DWARFSectionId.MINIMAL_DWARF_SECTIONS)
        }

    override fun missingRecordHint(program: Program) =
        "no DWARF class record: the $ANALYZER analyzer has not run".takeIf { DWARFProgram.isDWARF(program) }

    companion object {
        /** The analyzer that records the classes, named here for the hint. */
        const val ANALYZER = "DWARF classes"

        /**
         * Whether [recordDwarfClasses] has run, and whether it wrote the class record: the classes it recorded when it
         * wrote the record first, 0 when something else had, -1 before it runs. DWARF sections alone don't say whose
         * classes the record holds: a stabs build's startup code and a static binary's libc carry DWARF of their own.
         */
        internal val RECORDED = IntOption(
            "DWARF classes recorded",
            "How many classes the DWARF classes analyzer wrote to the class record, 0 if another source wrote it first",
            -1,
        )

        /**
         * How many classes [recordDwarfClasses] recorded when it wrote the record, 0 when it didn't;
         * null if it hasn't run.
         */
        val Program.dwarfClassesRecorded: Int? get() =
            getOptions(ClassHierarchyRecords.CATEGORY)[RECORDED].takeIf { it >= 0 }

        /**
         * How many classes and member functions [recordDwarfClasses] recorded, whether it wrote the class record
         * ([first]) or only added to one another source, the stabs import, had written, how many class namespaces it
         * turned back into namespaces, how many empty demangler structs it replaced with DWARF ones, and how many
         * structors it took parameters out of that their code is not passed.
         */
        data class Count(
            val classes: Int,
            val members: Int,
            val first: Boolean = true,
            val namespaces: Int = 0,
            val stubs: Int = 0,
            val structors: Int = 0,
        )

        /**
         * Records the classes [this] program's DWARF describes, as the stabs import records its own: each class's
         * direct bases in [ClassHierarchyRecords], and each member function's access, virtuality and cv-qualifiers in
         * [MemberAttrs]. A class that a record already describes, and a member whose attributes were stated already,
         * keep what they have. The base and vptr fields of each recorded class's struct take the names the class passes
         * use.
         *
         * Ghidra's DWARF import keeps none of this. It lays each base as a `super_<Base>` field with no virtuality nor
         * access, drops a virtual base because its location is an expression that reads the vptr, and drops an empty
         * base whose field clashes with the first member.
         */
        fun Program.recordDwarfClasses(monitor: TaskMonitor): Count {
            // Null when the DWARF a stripped binary's build id or debug link names is nowhere to be found.
            val sections = DWARFSectionProviderFactory.createSectionProviderFor(this, monitor)
            val count = sections?.let { DWARFProgram(this, DWARFImportOptions(), it) }?.use { prog ->
                prog.init(monitor)
                DwarfClassReader(prog).run {
                    val old = readClassRecord().orEmpty()
                    // Ghidra's DWARF indexing leaves the message empty, which would leave these steps unnamed.
                    monitor.message = "DWARF classes: reading classes"
                    val entries = classEntries().filterKeys { it !in old }
                    if (entries.isNotEmpty()) writeClassRecord(old + entries)
                    monitor.message = "DWARF classes: recording members"
                    val members = recordMembers()
                    monitor.message = "DWARF classes: restoring namespaces"
                    val namespaces = restoreNamespaces(old.keys + entries.keys)
                    monitor.message = "DWARF classes: replacing demangler placeholders"
                    val stubs = replaceDemanglerStubs()
                    monitor.message = "DWARF classes: dropping structor parameters"
                    Count(entries.size, members, old.isEmpty(), namespaces, stubs, dropUnpassedParams())
                }
            } ?: Count(0, 0)
            getOptions(ClassHierarchyRecords.CATEGORY)[RECORDED] = if (count.first) count.classes else 0
            return count
        }
    }
}
