package ghicpp.score

import ghidrakt.test.TestBinaries

/**
 * The classes of `features/crypto.cc`, `features/xml.cc` and `features/box2d.cc`, programs over Crypto++, TinyXML-2
 * and Box2D, as each DWARF 2 to 5 build of them describes them, scored by name against the gcc 12 stabs build of the
 * same source.
 */
class DwarfScorecardIntegrationTest : ScorecardFixtureTest() {
    override fun cases(): List<ScorecardCase> = listOf("crypto", "xml", "box2d").flatMap { s ->
        TOOLCHAINS.flatMap { t -> (2..5).map { "${s}_${t}_dwarf$it" } }.map {
            ScorecardCase(it, Recovery.RTTI, source = "${s}_elf_gcc12", described = true, dir = TestBinaries.HELLOS)
        }
    }

    private companion object {
        val TOOLCHAINS = listOf("elf_gcc12", "elf64_gcc13", "elf64_clang18")
    }
}
