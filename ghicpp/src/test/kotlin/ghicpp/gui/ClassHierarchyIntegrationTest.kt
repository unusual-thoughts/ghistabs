package ghicpp.gui

import ghicpp.HelloFixtureTest
import ghicpp.HelloFixtureTest.Companion.dwarfHellos
import ghicpp.HelloFixtureTest.Companion.rttiHellos
import org.junit.jupiter.api.Tag

/**
 * [ClassHierarchyChecks] on every Itanium build with its RTTI or DWARF, the classes and their bases off either
 * through ghicpp's own analyzers. Only the DWARF describes the member functions.
 */
@Tag("integration")
class ClassHierarchyIntegrationTest : ClassHierarchyChecks() {
    override val debugInfo = "DWARF"

    override fun open(fixture: String) = HelloFixtureTest.open(this, fixture)

    companion object {
        @JvmStatic
        fun hellos() = rttiHellos() + dwarfHellos()

        @JvmStatic
        fun describedHellos() = dwarfHellos()
    }
}
