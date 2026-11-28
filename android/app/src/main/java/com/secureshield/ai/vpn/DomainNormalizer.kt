package com.secureshield.ai.vpn

import java.net.IDN
import java.text.Normalizer

/**
 * Normalizes hostnames and extracts domain boundaries consistently with the backend.
 * Handles IDN/Punycode, trailing dots, whitespace, port stripping, and IP literal detection.
 */
object DomainNormalizer {

    private const val MAX_DOMAIN_LENGTH = 253
    private const val MAX_LABEL_LENGTH = 63

    private val ASCII_LABEL_REGEX = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    private val IPV4_REGEX = Regex(
        "^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
    )

    /**
     * Normalizes a raw hostname or domain into canonical ASCII Punycode lowercase form.
     * Returns null if the input is blank, malformed, or exceeds RFC 1035 bounds.
     */
    fun normalize(rawHost: String?): String? {
        if (rawHost.isNullOrBlank()) return null
        var candidate = rawHost.trim()

        // Strip scheme if a URL was passed accidentally
        val schemeIdx = candidate.indexOf("://")
        if (schemeIdx >= 0) {
            candidate = candidate.substring(schemeIdx + 3)
        }
        // Strip userinfo if present (e.g. user@host)
        val atIdx = candidate.lastIndexOf('@')
        if (atIdx >= 0) {
            candidate = candidate.substring(atIdx + 1)
        }
        // Strip path/query/fragment
        val slashIdx = candidate.indexOfAny(charArrayOf('/', '?', '#'))
        if (slashIdx >= 0) {
            candidate = candidate.substring(0, slashIdx)
        }
        // Handle bracketed IPv6 or host:port
        if (candidate.startsWith("[")) {
            val closeBracket = candidate.indexOf(']')
            if (closeBracket <= 1) return null
            candidate = candidate.substring(1, closeBracket)
        } else if (candidate.count { it == ':' } == 1) {
            candidate = candidate.substringBefore(':')
        }

        candidate = candidate.trim().trimEnd('.').lowercase()
        if (candidate.isEmpty()) return null

        // If IPv4 or IPv6 literal, return normalized literal if valid
        if (isIpLiteral(candidate)) {
            return candidate
        }

        // NFKC normalize Unicode before IDNA conversion
        val nfkc = Normalizer.normalize(candidate, Normalizer.Form.NFKC).lowercase()
        val ascii = try {
            IDN.toASCII(nfkc, IDN.ALLOW_UNASSIGNED).trimEnd('.').lowercase()
        } catch (_: Exception) {
            return null
        }

        if (ascii.isEmpty() || ascii.length > MAX_DOMAIN_LENGTH) return null
        val labels = ascii.split('.')
        if (labels.any { it.isEmpty() || it.length > MAX_LABEL_LENGTH || !ASCII_LABEL_REGEX.matches(it) }) {
            return null
        }
        return ascii
    }

    /**
     * Converts a domain to Unicode form (NFKC-normalized) for homograph inspection.
     */
    fun toUnicode(rawHost: String?): String? {
        val ascii = normalize(rawHost) ?: return null
        if (isIpLiteral(ascii)) return ascii
        return try {
            Normalizer.normalize(IDN.toUnicode(ascii), Normalizer.Form.NFKC).lowercase()
        } catch (_: Exception) {
            ascii
        }
    }

    fun isIpLiteral(host: String): Boolean {
        if (IPV4_REGEX.matches(host)) return true
        // Basic IPv6 literal check (contains colons and only hex/colons/dots)
        return host.contains(':') && host.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }
    }

    /**
     * Returns candidate domains from most-specific to parent domain (excluding bare TLD)
     * for boundary-safe lookup, e.g. "a.b.example.com" -> ["a.b.example.com", "b.example.com", "example.com"].
     */
    fun domainHierarchy(normalizedDomain: String): List<String> {
        if (normalizedDomain.isBlank() || isIpLiteral(normalizedDomain)) {
            return if (normalizedDomain.isBlank()) emptyList() else listOf(normalizedDomain)
        }
        val labels = normalizedDomain.split('.')
        if (labels.size <= 1) return listOf(normalizedDomain)
        val result = ArrayList<String>(labels.size - 1)
        for (i in 0 until labels.size - 1) {
            result.add(labels.subList(i, labels.size).joinToString("."))
        }
        return result
    }

    /**
     * Boundary-safe subdomain check: returns true iff candidate == parent or candidate ends with ".parent".
     * Never matches "badexample.com" against "example.com".
     */
    fun isSameOrSubdomain(candidate: String, parent: String): Boolean {
        val normCandidate = normalize(candidate) ?: return false
        val normParent = normalize(parent) ?: return false
        return normCandidate == normParent || normCandidate.endsWith(".$normParent")
    }
}

