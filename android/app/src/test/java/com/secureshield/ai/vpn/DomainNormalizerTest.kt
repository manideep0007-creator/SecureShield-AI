package com.secureshield.ai.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DomainNormalizerTest {

    @Test
    fun normalize_handlesWhitespaceTrailingDotsAndCase() {
        assertEquals("example.com", DomainNormalizer.normalize("  EXAMPLE.COM.  "))
        assertEquals("sub.example.co.uk", DomainNormalizer.normalize("Sub.Example.CO.UK.."))
    }

    @Test
    fun normalize_stripsSchemePortAndPath() {
        assertEquals("login.example.com", DomainNormalizer.normalize("https://user@LOGIN.EXAMPLE.COM:8443/auth?a=1"))
        assertEquals("192.168.1.1", DomainNormalizer.normalize("http://192.168.1.1:8080/test"))
        assertEquals("2001:4860:4860::8888", DomainNormalizer.normalize("[2001:4860:4860::8888]:443"))
    }

    @Test
    fun normalize_handlesIdnAndPunycode() {
        val puny = DomainNormalizer.normalize("münchen.de")
        assertEquals("xn--mnchen-3ya.de", puny)
        assertEquals("münchen.de", DomainNormalizer.toUnicode("xn--mnchen-3ya.de"))
    }

    @Test
    fun normalize_rejectsMalformedAndOverlongDomains() {
        assertNull(DomainNormalizer.normalize(null))
        assertNull(DomainNormalizer.normalize("   "))
        assertNull(DomainNormalizer.normalize("-invalid.com"))
        assertNull(DomainNormalizer.normalize("bad..domain.com"))
        assertNull(DomainNormalizer.normalize("a".repeat(64) + ".com"))
        assertNull(DomainNormalizer.normalize(("a.".repeat(130)) + "com"))
    }

    @Test
    fun subdomainBoundary_preventsFalseMatches() {
        assertTrue(DomainNormalizer.isSameOrSubdomain("sub.example.com", "example.com"))
        assertTrue(DomainNormalizer.isSameOrSubdomain("example.com", "example.com"))
        assertFalse(DomainNormalizer.isSameOrSubdomain("badexample.com", "example.com"))
        assertFalse(DomainNormalizer.isSameOrSubdomain("example.com.evil.xyz", "example.com"))
    }

    @Test
    fun domainHierarchy_ordersFromSpecificToRoot() {
        assertEquals(
            listOf("a.b.example.com", "b.example.com", "example.com"),
            DomainNormalizer.domainHierarchy("a.b.example.com")
        )
    }
}

