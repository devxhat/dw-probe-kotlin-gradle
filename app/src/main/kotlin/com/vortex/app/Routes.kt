/**
 * VortexVault HTTP routing configuration.
 *
 * Exposes REST endpoints for vault secret management and audit seal operations.
 * All vault mutations are recorded via JadeAuditService, and secrets are
 * encrypted/decrypted through AmberEncryptionService.
 */
package com.vortex.app

import com.vortex.domain.service.AmberEncryptionService
import com.vortex.domain.service.JadeAuditService
import com.vortex.infrastructure.persistence.GarnetVaultRepository
import com.vortex.domain.model.ObsidianVault
import com.vortex.domain.model.ObsidianMetadata
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import kotlinx.serialization.Serializable

@Serializable
data class CreateVaultRequest(val key: String, val secret: String, val createdBy: String)

@Serializable
data class VaultResponse(val id: String, val key: String, val version: Int)

@Serializable
data class SealResponse(val sealId: String, val vaultEntryId: String, val sealHash: String)

fun Application.configureRoutes(
    encryptionService: AmberEncryptionService,
    auditService: JadeAuditService,
    vaultRepository: GarnetVaultRepository
) {
    routing {
        route("/api/vault") {
            get {
                val vaults = vaultRepository.findAll()
                val responses = vaults.map { VaultResponse(it.id, it.key, it.version) }
                call.respond(responses)
            }

            get("/{id}") {
                val id = call.parameters["id"] ?: return@get call.respond(HttpStatusCode.BadRequest)
                val vault = vaultRepository.findById(id)
                if (vault == null) {
                    call.respond(HttpStatusCode.NotFound)
                } else {
                    auditService.recordAccess(vault.id, "api-reader", "READ")
                    val decrypted = encryptionService.decrypt(vault.ciphertext, vault.id)
                    call.respond(mapOf("id" to vault.id, "key" to vault.key, "secret" to String(decrypted)))
                }
            }

            post {
                val request = call.receive<CreateVaultRequest>()
                val cipherPacket = encryptionService.encrypt(
                    request.secret.toByteArray(),
                    request.key
                )
                val metadata = ObsidianMetadata(
                    accessCount = 0,
                    lastAccessed = null,
                    createdBy = request.createdBy
                )
                val vault = ObsidianVault.create(request.key, cipherPacket, metadata)
                vaultRepository.save(vault)
                auditService.recordAccess(vault.id, request.createdBy, "WRITE")
                call.respond(HttpStatusCode.Created, VaultResponse(vault.id, vault.key, vault.version))
            }

            delete("/{id}") {
                val id = call.parameters["id"] ?: return@delete call.respond(HttpStatusCode.BadRequest)
                val vault = vaultRepository.findById(id)
                if (vault == null) {
                    call.respond(HttpStatusCode.NotFound)
                } else {
                    auditService.recordAccess(id, "api-admin", "DELETE")
                    vaultRepository.delete(id)
                    call.respond(HttpStatusCode.NoContent)
                }
            }
        }

        route("/api/seal") {
            post {
                val params = call.receive<Map<String, String>>()
                val vaultEntryId = params["vaultEntryId"] ?: return@post call.respond(HttpStatusCode.BadRequest)
                val actor = params["actor"] ?: "system"
                val seal = auditService.recordAccess(vaultEntryId, actor, "SEAL")
                call.respond(HttpStatusCode.Created, SealResponse(seal.id, seal.vaultEntryId, seal.sealHash))
            }

            get("/verify") {
                val result = auditService.verifyChain()
                call.respond(mapOf("valid" to result.isValid, "checkedCount" to result.checkedCount))
            }
        }
    }
}
