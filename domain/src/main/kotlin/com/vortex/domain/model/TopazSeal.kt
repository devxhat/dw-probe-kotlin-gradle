/**
 * TopazSeal: Immutable cryptographic audit seal.
 *
 * A TopazSeal is created whenever a vault entry is accessed or modified.
 * The TopazSealHash is computed from the entry state + timestamp + actor,
 * creating a tamper-evident audit chain via TopazChainLink.
 */
package com.vortex.domain.model

import kotlinx.datetime.Instant
import kotlinx.serialization.Serializable

/**
 * An immutable audit record binding a vault operation to a cryptographic hash.
 *
 * The [sealHash] (TopazSealHash) is derived from the vault entry state at the time
 * of access, the [sealedAt] timestamp, and the [sealedBy] actor identity.
 * The [chainLink] connects this seal to its predecessor, forming the TopazChainLink
 * sequence for tamper detection.
 */
@Serializable
data class TopazSeal(
    val id: String,
    val vaultEntryId: String,
    val sealHash: String,
    val chainLink: TopazChainLink,
    val sealedAt: Instant,
    val sealedBy: String
)

/**
 * TopazChainLink: Links consecutive seals into a hash chain.
 *
 * Each link stores the [previousHash] of the preceding seal and the
 * [currentHash] of this seal. The [sequenceNumber] provides an ordered
 * index for efficient chain traversal and verification.
 */
@Serializable
data class TopazChainLink(
    val previousHash: String,
    val currentHash: String,
    val sequenceNumber: Long
)
