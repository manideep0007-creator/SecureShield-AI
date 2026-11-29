package com.secureshield.ai.audit

enum class AuditExecutionState {
    IDLE,
    RUNNING,
    COMPLETED,
    FAILED
}

enum class ShieldVisualTone {
    SAFE,
    WARNING,
    THREAT,
    NEUTRAL
}

data class SecurityStatusInput(
    val isAuthenticated: Boolean,
    val authRejected: Boolean,
    val auditState: AuditExecutionState,
    val latestThreatDetected: Boolean,
    val backendReachable: Boolean,
    val guardianActive: Boolean,
    val guardianSetupRequired: Boolean,
    val vpnActive: Boolean
)

data class SecurityStatusDisplay(
    val title: String,
    val subtitle: String,
    val tone: ShieldVisualTone
)

/**
 * Derives honest, evidence-backed dashboard security status from actual system state.
 * Never claims full protection at startup without checking auth, backend, and active modules.
 */
object SecurityStatusPolicy {

    fun evaluate(input: SecurityStatusInput): SecurityStatusDisplay {
        if (input.authRejected || !input.isAuthenticated) {
            return SecurityStatusDisplay(
                title = "AUTHENTICATION REQUIRED",
                subtitle = "Sign in to verify cloud engines and sync your threat vault",
                tone = ShieldVisualTone.WARNING
            )
        }

        if (input.auditState == AuditExecutionState.RUNNING) {
            return SecurityStatusDisplay(
                title = "AUDIT RUNNING",
                subtitle = "Executing authenticated backend security audit...",
                tone = ShieldVisualTone.NEUTRAL
            )
        }

        if (input.auditState == AuditExecutionState.FAILED) {
            return SecurityStatusDisplay(
                title = "AUDIT FAILED",
                subtitle = "Backend audit could not complete; protection metrics not updated",
                tone = ShieldVisualTone.WARNING
            )
        }

        if (input.latestThreatDetected) {
            return SecurityStatusDisplay(
                title = "THREAT DETECTED",
                subtitle = "Verified threat indicators detected during scan",
                tone = ShieldVisualTone.THREAT
            )
        }

        val activeLayers = buildList {
            if (input.guardianActive) add("Screen Guardian")
            if (input.vpnActive) add("Network DNS Shield")
        }

        if (!input.backendReachable) {
            val layerText = if (activeLayers.isEmpty()) "On-device heuristics only" else activeLayers.joinToString(" + ")
            return SecurityStatusDisplay(
                title = "PROTECTION DEGRADED",
                subtitle = "Cloud backend unreachable ($layerText)",
                tone = ShieldVisualTone.WARNING
            )
        }

        if (input.guardianSetupRequired && activeLayers.isEmpty()) {
            return SecurityStatusDisplay(
                title = "PROTECTION DEGRADED",
                subtitle = "Grant Accessibility or enable Network DNS Shield",
                tone = ShieldVisualTone.WARNING
            )
        }

        if (activeLayers.isNotEmpty()) {
            return SecurityStatusDisplay(
                title = "PROTECTED",
                subtitle = "Cloud AI online • Active: ${activeLayers.joinToString(" + ")}",
                tone = ShieldVisualTone.SAFE
            )
        }

        return SecurityStatusDisplay(
            title = "PROTECTION DEGRADED",
            subtitle = "Cloud AI online • Enable Guardian or Network DNS Shield",
            tone = ShieldVisualTone.NEUTRAL
        )
    }
}

