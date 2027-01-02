package ghicpp

import generic.jar.ResourceFile
import ghidra.GhidraTestApplicationLayout
import ghidra.framework.GModule
import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import utility.application.ApplicationLayout
import java.io.File

/**
 * A headless Ghidra test whose application has, besides the module it runs in, the Ghidra modules its project
 * bundles ([BundledModulesLayout]). Every test of a project that bundles one extends it: the first test of a JVM
 * sets up the application for all of them.
 */
abstract class GhidraHeadlessTest : AbstractGhidraHeadlessIntegrationTest() {
    override fun createApplicationLayout(): ApplicationLayout = BundledModulesLayout(File(getTestDirectoryPath()))
}

/**
 * The test layout, with the module directories in the [MODULES] system property as well: a bundled module's
 * data/, its extension points and themes, is read as the extension zip ships it.
 */
class BundledModulesLayout(userSettingsDir: File) : GhidraTestApplicationLayout(userSettingsDir) {
    override fun findGhidraModules(): Map<String, GModule> = super.findGhidraModules() +
        System.getProperty(MODULES).orEmpty().split(File.pathSeparator).filter { it.isNotBlank() }
            .map(::ResourceFile).associate { it.name to GModule(applicationRootDirs, it) }

    companion object {
        /** The bundled modules' directories, by [File.pathSeparator]. */
        const val MODULES = "ghicpp.test.bundledModules"
    }
}
