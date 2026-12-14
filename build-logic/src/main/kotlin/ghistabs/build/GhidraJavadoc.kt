package ghistabs.build

import java.nio.file.Path
import java.util.zip.ZipFile
import kotlin.io.path.createDirectories
import kotlin.io.path.exists
import kotlin.io.path.invariantSeparatorsPathString
import kotlin.io.path.isDirectory
import kotlin.io.path.isRegularFile
import kotlin.io.path.name
import kotlin.io.path.outputStream
import kotlin.io.path.readLines
import kotlin.io.path.relativeTo
import kotlin.io.path.walk
import kotlin.io.path.writeLines
import kotlin.io.path.writeText

/**
 * Javadoc for every module of a Ghidra install, built from the `*-src.zip` that each module ships beside
 * its jar. Ghidra's own `createJavadocs` only takes in the modules whose `build.gradle` applies
 * `gradle/javadoc.gradle`. The pages that the install's `docs/GhidraAPI_javadoc.zip` lacks are marked
 * unofficial ([unofficialPages]).
 */
object GhidraJavadoc {
    /** The JDK-only packages that a few of Ghidra's GUI classes use. */
    val ADD_EXPORTS = listOf("java.desktop/sun.awt=ALL-UNNAMED", "java.desktop/sun.swing=ALL-UNNAMED")

    /** The stylesheets and scripts, from this build's resources, that javadoc adds to every page. */
    val STYLESHEETS = listOf("dark.css", "unofficial.css")
    const val PAGES_SCRIPT = "unofficial-pages.js"
    val SCRIPTS = listOf(PAGES_SCRIPT, "unofficial.js")

    /** Each source zip's module, as its path under `Ghidra/` names it: `Features/MicrosoftCodeAnalyzer`. */
    fun sourceZips(install: Path): Map<Path, String> = install.resolve("Ghidra").let { ghidra ->
        ghidra.walk().filter { it.name.endsWith("-src.zip") }.sorted()
            .associateWith { it.parent.parent.relativeTo(ghidra).invariantSeparatorsPathString }
    }

    /**
     * Every `.java` in [install]'s source zips into [into], and each one's module into [modules] as
     * `path<TAB>module` lines. `module-info.java` is left out, since the sources are documented unnamed.
     */
    fun extract(install: Path, into: Path, modules: Path) = modules.writeLines(
        sourceZips(install).flatMap { (zip, module) ->
            ZipFile(zip.toFile()).use { z ->
                z.entries().asSequence()
                    .filter { !it.isDirectory && it.name.endsWith(".java") && !it.name.endsWith("module-info.java") }
                    .map { entry ->
                        val to = into.resolve(entry.name).normalize()
                        require(to.startsWith(into)) { "${entry.name} in $zip escapes $into" }
                        to.parent.createDirectories()
                        z.getInputStream(entry).use { input -> to.outputStream().use(input::copyTo) }
                        "${entry.name}\t$module"
                    }.toList()
            }
        },
    )

    /** The page paths, from the doc root, of [zip]'s `api/` javadoc: Ghidra's published API. */
    fun officialPages(zip: Path): Set<String> = ZipFile(zip.toFile()).use { z ->
        z.entries().asSequence().map { it.name }
            .filter { it.startsWith("api/") && it.endsWith(".html") }
            .map { it.removePrefix("api/") }.toSet()
    }

    /**
     * The source file that a class or package page documents, by the page's path from the doc root.
     * `a/b/Outer.Inner.html` documents `a/b/Outer.java`, and a `package-summary.html` documents its
     * directory. Any other page documents no source: the indexes, trees and uses.
     */
    fun sourceOf(page: String): String? {
        val dir = page.substringBeforeLast('/', "")
        val name = page.substringAfterLast('/').removeSuffix(".html")
        return when {
            dir.isEmpty() || "/class-use" in "/$dir" || "/doc-files" in "/$dir" -> null
            name == "package-summary" -> "$dir/"
            name == "package-tree" || name == "package-use" -> null
            else -> "$dir/${name.substringBefore('.')}.java"
        }
    }

    /**
     * The class and package pages under [api] that [official] lacks, each with its module from [modules].
     * A package split across modules names them all. Pages are keyed the way `unofficial.js` looks them
     * up, by their path from the doc root without `.html`.
     */
    fun unofficialPages(api: Path, official: Set<String>, modules: Map<String, String>): Map<String, String> {
        val byDir = modules.entries.groupBy({ it.key.substringBeforeLast('/') + "/" }, { it.value })
            .mapValues { (_, dirModules) -> dirModules.distinct().sorted().joinToString(", ") }
        return api.walk().filter { it.isRegularFile() && it.name.endsWith(".html") }
            .map { it.relativeTo(api).invariantSeparatorsPathString }
            .filterNot { it in official }
            .mapNotNull { page ->
                sourceOf(page)?.let { if (it.endsWith('/')) byDir[it] else modules[it] }
                    ?.let { page.removeSuffix(".html") to it }
            }
            .toMap(sortedMapOf())
    }

    /** [pages] as the `window.ghidraUnofficial` that [PAGES_SCRIPT] defines, each module named once. */
    fun pagesScript(pages: Map<String, String>): String {
        val modules = pages.values.distinct().sorted()
        val index = modules.withIndex().associate { (i, m) -> m to i }
        return buildString {
            append("window.ghidraUnofficial = {\n  \"modules\": [")
            modules.joinTo(this, ", ") { json(it) }
            append("],\n  \"pages\": {\n")
            pages.entries.joinTo(this, ",\n") { (page, module) -> "    ${json(page)}: ${index.getValue(module)}" }
            append("\n  }\n};\n")
        }
    }

    /** Writes the real [PAGES_SCRIPT] over the stand-in that javadoc copied. */
    fun markUnofficial(api: Path, officialZip: Path, modules: Path) {
        val official = if (officialZip.exists()) officialPages(officialZip) else emptySet()
        val byFile = modules.readLines().associate { it.substringBefore('\t') to it.substringAfter('\t') }
        val scripts = api.resolve("script-files").takeIf { it.isDirectory() } ?: api
        scripts.resolve(PAGES_SCRIPT).writeText(pagesScript(unofficialPages(api, official, byFile)))
    }

    private fun json(s: String) = "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
}
