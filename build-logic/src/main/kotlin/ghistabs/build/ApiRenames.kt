package ghistabs.build

/**
 * A star import of the latest Ghidra API that a Ghidra older than [before] spells otherwise. A typealias in a
 * `kotlin-pre` shim can stand in for a class, but nothing can be star-imported from one. The rewrite keeps the
 * line, so a compile error points at the source's own line.
 */
class ApiRename(val before: String, oldImport: String, newImport: String) {
    private val imports = "import $oldImport" to "import $newImport"

    fun rewrite(line: String) = if (line == imports.first) imports.second else line
}

val API_RENAMES = listOf(
    // Before 11.1 a DWARF tag is an int, one of the constants of the dwarf4 package's DWARFTag.
    ApiRename(
        "11.1",
        "ghidra.app.util.bin.format.dwarf.DWARFTag.*",
        "ghidra.app.util.bin.format.dwarf4.encoding.DWARFTag.*",
    ),
)
