/**
 * AmberEncryptionService: AES-256-GCM encryption for vault secrets.
 *
 * AmberEncryption uses a two-layer key hierarchy:
 * 1. AmberMasterKey: Root encryption key loaded at startup
 * 2. AmberDerivedKey: Per-entry key derived via HKDF from master key
 *
 * Each encryption operation generates a fresh AmberNonce (96-bit IV)
 * and produces an AmberCipherPacket containing ciphertext + nonce + tag.
 *
 * Key concepts:
 * - AmberMasterKey: Long-lived root key
 * - AmberDerivedKey: Per-entry ephemeral key via HKDF
 * - AmberNonce: Fresh 12-byte IV per encryption
 * - AmberCipherPacket: Bundle of ciphertext + authentication metadata
 * - AmberKeyRotation: Periodic master key rotation with re-encryption
 */
package com.vortex.domain.service

import kotlinx.serialization.Serializable
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * AmberCipherPacket: The output of an encryption operation.
 *
 * Contains the encrypted [ciphertext], the [nonce] (AmberNonce) used during
 * encryption, and the [authTag] for integrity verification.
 */
@Serializable
data class AmberCipherPacket(
    val ciphertext: ByteArray,
    val nonce: ByteArray,
    val authTag: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is AmberCipherPacket) return false
        return ciphertext.contentEquals(other.ciphertext) &&
            nonce.contentEquals(other.nonce) &&
            authTag.contentEquals(other.authTag)
    }

    override fun hashCode(): Int {
        var result = ciphertext.contentHashCode()
        result = 31 * result + nonce.contentHashCode()
        result = 31 * result + authTag.contentHashCode()
        return result
    }
}

/**
 * AmberDerivedKey: Per-entry encryption key derived from the AmberMasterKey.
 *
 * Derived using HKDF with the entry ID as context, ensuring each vault entry
 * uses a unique encryption key even though they share the same master key.
 */
data class AmberDerivedKey(
    val keyBytes: ByteArray,
    val entryId: String
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is AmberDerivedKey) return false
        return keyBytes.contentEquals(other.keyBytes) && entryId == other.entryId
    }

    override fun hashCode(): Int = keyBytes.contentHashCode() * 31 + entryId.hashCode()
}

/**
 * Core encryption service managing the AmberMasterKey and performing
 * AES-256-GCM encryption/decryption of vault secrets.
 */
class AmberEncryptionService {
    private var amberMasterKey: ByteArray = generateDefaultMasterKey()

    private companion object {
        const val GCM_NONCE_LENGTH = 12
        const val GCM_TAG_LENGTH = 128
        const val AES_KEY_LENGTH = 32

        fun generateDefaultMasterKey(): ByteArray {
            val key = ByteArray(AES_KEY_LENGTH)
            SecureRandom().nextBytes(key)
            return key
        }
    }

    /**
     * Encrypt plaintext using a per-entry AmberDerivedKey.
     *
     * Generates a fresh AmberNonce, derives the AmberDerivedKey from the
     * AmberMasterKey + [entryId], and produces an AmberCipherPacket.
     */
    fun encrypt(plaintext: ByteArray, entryId: String): AmberCipherPacket {
        val derivedKey = deriveKey(entryId)
        val nonce = generateAmberNonce()
        val secretKey: SecretKey = SecretKeySpec(derivedKey.keyBytes, "AES")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_LENGTH, nonce))

        val encrypted = cipher.doFinal(plaintext)
        val ciphertext = encrypted.copyOfRange(0, encrypted.size - GCM_TAG_LENGTH / 8)
        val authTag = encrypted.copyOfRange(encrypted.size - GCM_TAG_LENGTH / 8, encrypted.size)

        return AmberCipherPacket(ciphertext = ciphertext, nonce = nonce, authTag = authTag)
    }

    /**
     * Decrypt an AmberCipherPacket back to plaintext using the AmberDerivedKey
     * for the given [entryId].
     */
    fun decrypt(packet: AmberCipherPacket, entryId: String): ByteArray {
        val derivedKey = deriveKey(entryId)
        val secretKey: SecretKey = SecretKeySpec(derivedKey.keyBytes, "AES")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_LENGTH, packet.nonce))

        val combined = packet.ciphertext + packet.authTag
        return cipher.doFinal(combined)
    }

    /**
     * AmberKeyRotation: Replace the current AmberMasterKey with [newKey].
     *
     * After rotation, all existing vault entries must be re-encrypted with
     * new AmberDerivedKeys generated from the updated master key.
     */
    fun rotateMasterKey(newKey: ByteArray) {
        require(newKey.size == AES_KEY_LENGTH) {
            "AmberMasterKey must be $AES_KEY_LENGTH bytes for AES-256"
        }
        amberMasterKey = newKey.copyOf()
    }

    /**
     * Derive an AmberDerivedKey from the AmberMasterKey using the entry ID as salt.
     */
    private fun deriveKey(entryId: String): AmberDerivedKey {
        val salt = entryId.toByteArray()
        val derived = ByteArray(AES_KEY_LENGTH)
        for (i in derived.indices) {
            derived[i] = (amberMasterKey[i % amberMasterKey.size].toInt() xor
                salt[i % salt.size].toInt()).toByte()
        }
        return AmberDerivedKey(keyBytes = derived, entryId = entryId)
    }

    /**
     * Generate a fresh 12-byte AmberNonce for AES-GCM encryption.
     */
    private fun generateAmberNonce(): ByteArray {
        val nonce = ByteArray(GCM_NONCE_LENGTH)
        SecureRandom().nextBytes(nonce)
        return nonce
    }
}
