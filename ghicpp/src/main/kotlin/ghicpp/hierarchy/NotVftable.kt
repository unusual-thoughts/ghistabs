package ghicpp.hierarchy

import ghicpp.ClassHierarchyRecords.Companion.forgetClass
import ghicpp.MemberAttrs.Companion.MEMBERS
import ghicpp.MemberAttrs.Companion.isPlacedByClassPass
import ghicpp.hierarchy.ClassHierarchy.ClassView
import ghicpp.hierarchy.ClassHierarchy.Origin
import ghidra.program.model.data.ArrayDataType
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.listing.BookmarkType
import ghidra.program.model.listing.Program
import ghidra.program.model.symbol.SourceType
import ghidra.program.model.symbol.SymbolType
import ghidrakt.*
import ghidrakt.compat.*

/** The bookmark category of a table that [dismissVftable] laid as plain pointers. */
const val NOT_A_VFTABLE = "Not a vftable"

/**
 * Why [cls] can't be dismissed with [dismissVftable], or null when it can. Only a class that the class pass inferred
 * from a table it seeded can be, and only while no other class derives from it.
 */
fun ClassHierarchy.whyNotDismissable(cls: ClassView): String? = when {
    cls.origin != Origin.INFERRED || cls.vftable == null -> "only a class inferred off a pointer table can be"
    else -> derivedOf(cls).ifEmpty { null }?.let { d -> "classes derive from it: " + d.joinToString { it.cls.name } }
}

/**
 * Undoes the class that the class pass inferred from [cls]'s table, when that table is no vftable. The class's
 * functions go back to the global namespace under their default names, and its labels, record and structs are
 * deleted. The table is laid as an array of pointers, which the vftable finder passes over, and is bookmarked.
 * Returns why nothing changed ([whyNotDismissable]), or null.
 */
fun Program.dismissVftable(hierarchy: ClassHierarchy, cls: ClassView): String? {
    hierarchy.whyNotDismissable(cls)?.let { return it }
    val ns = resolve(cls) ?: return "no class namespace"
    val table = cls.vftable ?: return "no vftable"
    val ptr = defaultPointerSize
    val words = ((listing.getDefinedDataAt(table)?.length ?: ptr) / ptr).coerceAtLeast(1)
    val (functions, others) = symbolTable.getSymbols(ns).partition { it.symbolType == SymbolType.FUNCTION }
    for (func in functions.filterNot { it.isExternal }.mapNotNull { functionManager.getFunctionAt(it.address) }) {
        if (func.isPlacedByClassPass()) listing.getCodeUnitAt(func.entryPoint)?.removeProperty(MEMBERS)
        func.symbol.setNamespace(globalNamespace)
        if (func.symbol.source == SourceType.ANALYSIS) func.symbol.setName(null, SourceType.DEFAULT)
    }
    others.filter { it.symbolType == SymbolType.LABEL }.forEach { it.delete() }
    ns.symbol.delete()
    forgetClass(cls.id)
    listOfNotNull(cls.structId, cls.vftableStructId).mapNotNull(dataTypeManager::getDataType)
        .forEach { dataTypeManager.remove(it) }
    forceCreateData(table, ArrayDataType(PointerDataType(dataTypeManager), words, ptr))
    bookmarkManager.setBookmark(table, BookmarkType.NOTE, NOT_A_VFTABLE, "${cls.name} was no class")
    return null
}
