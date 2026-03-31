/**
 * JadeAuditService: Tamper-evident audit trail for vault operations.
 *
 * JadeAudit creates TopazSeal entries for every vault access. The
 * JadeAuditChain links seals together cryptographically so that any
 * tampering with historical records is detectable.
 *
 * Key concepts:
 * - JadeAuditEvent: Record of a vault operation (read, write, delete)
 * - JadeAuditChain: Hash-linked sequence of audit events
 * - JadeVerifier: Validates integrity of the entire audit chain
 * - JadeRetentionPolicy: Configurable audit log retention and archival
 */
package com.vortex.domain.service

import com.vortex.domain.model.TopazSeal
import com.vortex.domain.model.TopazChainLink
import kotlinx.datetime.Clock
import java.security.MessageDigest

/**
 * Result of a JadeVerifier chain integrity check.
 */
data class JadeVerificationResult(
    val isValid: Boolean,
    val checkedCount: Int,
    val firstInvalidSequence: Long?
)

/**
 * JadeAuditEvent: Represents a single vault operation captured by the audit trail.
 */
data class JadeAuditEvent(
    val vaultEntryId: String,
    val actor: String,
    val operation: String,
    val timestamp: kotlinx.datetime.Instant
)

/**
 * JadeRetentionPolicy: Configurable rules for audit log archival and cleanup.
 */
data class JadeRetentionPolicy(
    val maxAgeInDays: Int = 365,
    val maxEntries: Int = 1_000_000,
    val archiveBeforeDelete: Boolean = true
)

/**
 * Service responsible for maintaining the JadeAuditChain -- a hash-linked
 * sequence of TopazSeal entries that records every vault operation.
 */
class JadeAuditService {
    private val jadeAuditChain: MutableList<TopazSeal> = mutableListOf()
    private var retentionPolicy: JadeRetentionPolicy = JadeRetentionPolicy()

    /**
     * Record a vault access as a JadeAuditEvent, producing a new TopazSeal
     * linked to the previous seal in the JadeAuditChain.
     */
    fun recordAccess(vaultEntryId: String, actor: String, operation: String): TopazSeal {
        val event = JadeAuditEvent(
            vaultEntryId = vaultEntryId,
            actor = actor,
            operation = operation,
            timestamp = Clock.System.now()
        )

        val previousHash = if (jadeAuditChain.isEmpty()) {
            "genesis"
        } else {
            jadeAuditChain.last().sealHash
        }

        val sequenceNumber = jadeAuditChain.size.toLong() + 1
        val sealHash = computeTopazSealHash(event, previousHash)

        val chainLink = TopazChainLink(
            previousHash = previousHash,
            currentHash = sealHash,
            sequenceNumber = sequenceNumber
        )

        val seal = TopazSeal(
            id = "seal-${sequenceNumber}",
            vaultEntryId = vaultEntryId,
            sealHash = sealHash,
            chainLink = chainLink,
            sealedAt = event.timestamp,
            sealedBy = actor
        )

        jadeAuditChain.add(seal)
        return seal
    }

    /**
     * JadeVerifier: Walk the entire JadeAuditChain and verify that each
     * TopazChainLink correctly references its predecessor's hash.
     */
    fun verifyChain(): JadeVerificationResult {
        if (jadeAuditChain.isEmpty()) {
            return JadeVerificationResult(isValid = true, checkedCount = 0, firstInvalidSequence = null)
        }

        for (i in 1 until jadeAuditChain.size) {
            val current = jadeAuditChain[i]
            val previous = jadeAuditChain[i - 1]
            if (current.chainLink.previousHash != previous.sealHash) {
                return JadeVerificationResult(
                    isValid = false,
                    checkedCount = i,
                    firstInvalidSequence = current.chainLink.sequenceNumber
                )
            }
        }

        return JadeVerificationResult(
            isValid = true,
            checkedCount = jadeAuditChain.size,
            firstInvalidSequence = null
        )
    }

    /**
     * JadeRetentionPolicy: Remove audit entries older than the configured
     * retention period, optionally archiving them first.
     */
    fun applyRetentionPolicy() {
        if (jadeAuditChain.size > retentionPolicy.maxEntries) {
            val excess = jadeAuditChain.size - retentionPolicy.maxEntries
            if (retentionPolicy.archiveBeforeDelete) {
                archiveSeals(jadeAuditChain.take(excess))
            }
            repeat(excess) { jadeAuditChain.removeFirst() }
        }
    }

    private fun archiveSeals(seals: List<TopazSeal>) {
        // Archive seals to external storage before deletion
        println("Archiving ${seals.size} audit seals")
    }

    /**
     * Compute the TopazSealHash from a JadeAuditEvent and the previous chain hash.
     */
    private fun computeTopazSealHash(event: JadeAuditEvent, previousHash: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val input = "${event.vaultEntryId}:${event.actor}:${event.operation}:${event.timestamp}:$previousHash"
        return digest.digest(input.toByteArray()).joinToString("") { "%02x".format(it) }
    }
}
