package ghistabs.parse

import ghicpp.isVptrFieldName
import ghidrakt.test.mustBe
import org.junit.jupiter.api.Test

class NamesTest {
    @Test
    fun `recognizes all three vptr field spellings gcc emits`() {
        isVptrFieldName($$"_vptr$Foo") mustBe true
        isVptrFieldName("_vptr.Bar") mustBe true
        isVptrFieldName("_vptr") mustBe true
        isVptrFieldName("m_member") mustBe false
    }
}
