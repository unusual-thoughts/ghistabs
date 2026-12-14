package ghicpp.hierarchy

import ghicpp.ClassHierarchyRecords
import ghicpp.ClassHierarchyRecords.Companion.CATEGORY
import ghicpp.ClassHierarchyRecords.Companion.EDITS
import ghicpp.ClassHierarchyRecords.Companion.readClassEdits
import ghicpp.ClassHierarchyRecords.Companion.readClassRecord
import ghicpp.ClassHierarchyRecords.Companion.writeClassRecord
import ghicpp.MemberAttrs.Companion.MEMBERS
import ghicpp.MemberAttrs.Companion.memberAttrs
import ghicpp.hierarchy.ClassHierarchy.ClassView
import ghicpp.hierarchy.ClassHierarchy.Origin
import ghidra.program.model.data.ArrayDataType
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.listing.BookmarkType
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.SourceType
import ghidra.program.model.symbol.SymbolType
import ghidrakt.*

/** The bookmark category a table [dismissVftable] laid as plain pointers is marked with. */
const val NOT_A_VFTABLE = "Not a vftable"

/**
 * Why [cls] can't be dismissed as no class ([dismissVftable]), or null when it can: only a class the class pass
 * inferred off a table it seeded, which no other class derives from.
 */
fun ClassHierarchy.whyNotDismissable(cls: ClassView): String? = when {
    cls.origin != Origin.INFERRED || cls.vftable == null -> "only a class inferred off a pointer table can be"
    derivedOf(cls).isNotEmpty() -> "classes derive from it: " + derivedOf(cls).joinToString { it.cls.name }
    else -> null
}

/**
 * Undoes the class the class pass inferred off [cls]'s table, which is no vftable: its functions go back to the
 * global namespace, under their default names where the pass named them, its labels, record and structs go, and
 * the table is laid as an array of pointers, which the vftable finder passes over, with a bookmark saying why.
 * Returns why it did nothing ([whyNotDismissable]), or null.
 */
fun Program.dismissVftable(hierarchy: ClassHierarchy, cls: ClassView): String? {
    hierarchy.whyNotDismissable(cls)?.let { return it }
    val ns = resolve(cls) ?: return "no class namespace"
    val table = cls.vftable ?: return "no vftable"
    val laid = listing.getDefinedDataAt(table)
    val ptr = defaultPointerSize
    val words = maxOf(1, (laid?.length ?: ptr) / ptr)
    val functions = symbolTable.getSymbols(ns).filter { it.symbolType == SymbolType.FUNCTION && !it.isExternal }
        .mapNotNull { functionManager.getFunctionAt(it.address) }
    for (func in functions) {
        val named = func.symbol.source == SourceType.ANALYSIS
        func.symbol.setNamespace(globalNamespace)
        if (named) func.symbol.setName(null, SourceType.DEFAULT)
        if (memberAttrs(func.entryPoint)?.source == SourceType.ANALYSIS) {
            listing.getCodeUnitAt(func.entryPoint)?.removeProperty(MEMBERS)
        }
    }
    symbolTable.getSymbols(ns).filter { it.symbolType == SymbolType.LABEL }.forEach { it.delete() }
    ns.symbol.delete()
    writeClassRecord(readClassRecord().orEmpty() - cls.id)
    readClassEdits().takeIf { cls.id in it }?.let {
        getOptions(CATEGORY).setCustomOption(EDITS, ClassHierarchyRecords(it - cls.id))
    }
    listing.clearCodeUnits(table, table.add(words.toLong() * ptr - 1), false)
    listOfNotNull(cls.structId, cls.vftableStructId).mapNotNull(dataTypeManager::getDataType)
        .forEach { dataTypeManager.remove(it) }
    listing.createData(table, ArrayDataType(PointerDataType(dataTypeManager), words, ptr))
    bookmarkManager.setBookmark(table, BookmarkType.NOTE, NOT_A_VFTABLE, "${cls.name} was no class")
    return null
}
