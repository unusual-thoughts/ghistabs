package ghicpp.score

import ghidrakt.test.TestBinaries

/**
 * The classes of `features/crypto.cc` and `features/xml.cc`, programs over Crypto++ and TinyXML-2, as each
 * DWARF build of them describes them, scored by name against the gcc 12 stabs build of the same source.
 */
class DwarfScorecardIntegrationTest : ScorecardFixtureTest() {
    override fun cases(): List<ScorecardCase> = listOf("crypto", "xml", "box2d").flatMap { s ->
        listOf("${s}_elf_gcc12_dwarf5", "${s}_elf64_gcc13_dwarf5", "${s}_elf64_clang18_dwarf5").map {
            ScorecardCase(it, Recovery.RTTI, source = "${s}_elf_gcc12", described = true, dir = TestBinaries.HELLOS)
        }
    }
}
