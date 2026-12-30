package ghicpp.abi.gcc2

import ghidra.test.AbstractGhidraHeadlessIntegrationTest
import ghidrakt.test.mustBe
import ghidrakt.test.mustBeNull
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test

/**
 * gcc 2.x gives a secondary vtable its own symbol, `_vt<m><class><m><base>`, instead of packing it
 * behind the primary: `_vt$9TeeStream$3ios`, `_vt.8iostream.3ios`.
 */
@Tag("integration")
class Gcc2SecondaryVtableIntegrationTest : AbstractGhidraHeadlessIntegrationTest() {
    /** The names are [ghidrakt.Demangler]'s, so this needs Ghidra's native demangler: not a unit test. */
    @Test
    fun `reads the class and the base off a secondary vtable symbol`() {
        Gcc2.secondaryVtableClasses("_vt.8iostream.3ios") mustBe ("iostream" to "ios")
        Gcc2.secondaryVtableClasses($$"__vt$9TeeStream$3ios") mustBe ("TeeStream" to "ios")
        Gcc2.secondaryVtableClasses("_vt.14CExposedStream.11PRevertable") mustBe ("CExposedStream" to "PRevertable")
        // Where the class ends comes off the mangled form: demangled, both read Outer::Inner::ios.
        Gcc2.secondaryVtableClasses($$"_vt$Q25Outer5Inner$3ios") mustBe ("Outer::Inner" to "ios")
        Gcc2.secondaryVtableClasses($$"_vt$5Outer$Q25Inner3ios") mustBe ("Outer" to "Inner::ios")
        // A template's `t` form, which a length-prefix walk cannot read.
        Gcc2.secondaryVtableClasses("_vt.t5Stack1Zi.3ios") mustBe ("Stack<int>" to "ios")
        Gcc2.secondaryVtableClasses("_vt.Q2t5Stack1Zi4Iter.3ios") mustBe ("Stack<int>::Iter" to "ios")
        // A class's own table names one class, not two; three segments are a path through bases.
        Gcc2.secondaryVtableClasses("_vt.8iostream").mustBeNull()
        Gcc2.secondaryVtableClasses("__vt_9TiXmlNode").mustBeNull()
        Gcc2.secondaryVtableClasses("_vt.7Diamond.4Left.4Base").mustBeNull()
    }
}
