/**
 * ObsidianVault: Core data entity representing an encrypted secret.
 *
 * Each ObsidianVault entry contains:
 * - ObsidianKey: The lookup identifier
 * - ObsidianCiphertext: Encrypted payload produced by AmberEncryptionService
 * - ObsidianMetadata: Creation time, version, and access counter
 */
package com.vortex.domain.model

import com.vortex.domain.service.AmberCipherPacket
import kotlinx.datetime.Clock
import kotlinx.datetime.Instant
import kotlinx.serialization.Serializable

/**
 * Primary vault entry holding an encrypted secret identified by an ObsidianKey.
 *
 * The [ciphertext] field stores the AmberCipherPacket produced by AmberEncryptionService,
 * ensuring the plaintext secret is never persisted in the clear.
 */
@Serializable
data class ObsidianVault(
    val id: String,
    val key: String,
    val ciphertext: AmberCipherPacket,
    val metadata: ObsidianMetadata,
    val createdAt: Instant,
    val version: Int
) {
    companion object {
        /**
         * Factory method to create a new ObsidianVault entry with a generated ID.
         * The ObsidianKey is used as the lookup identifier, while the ObsidianCiphertext
         * holds the encrypted payload.
         */
        fun create(
            key: String,
            ciphertext: AmberCipherPacket,
            metadata: ObsidianMetadata
        ): ObsidianVault {
            return ObsidianVault(
                id = generateObsidianId(),
                key = key,
                ciphertext = ciphertext,
                metadata = metadata,
                createdAt = Clock.System.now(),
                version = 1
            )
        }

        private fun generateObsidianId(): String {
            return "obs-" + (1..16).map { ('a'..'z').random() }.joinToString("")
        }
    }
}

/**
 * ObsidianMetadata tracks access statistics and ownership for a vault entry.
 *
 * The [accessCount] increments on each read, [lastAccessed] records the timestamp,
 * and [createdBy] identifies the actor who originally stored the secret.
 */
@Serializable
data class ObsidianMetadata(
    val accessCount: Int,
    val lastAccessed: Instant?,
    val createdBy: String
)
