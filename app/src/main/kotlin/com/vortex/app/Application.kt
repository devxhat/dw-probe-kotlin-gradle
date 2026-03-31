/**
 * VortexVault Ktor application entry point.
 *
 * Initializes the HTTP server with:
 * - AmberEncryptionService for vault encryption
 * - JadeAuditService for audit trail management
 * - GarnetVaultRepository for persistence
 * - SapphireTlsProvider for transport security
 */
package com.vortex.app

import com.vortex.domain.service.AmberEncryptionService
import com.vortex.domain.service.JadeAuditService
import com.vortex.infrastructure.persistence.GarnetVaultRepository
import com.vortex.infrastructure.persistence.RubyDatabase
import com.vortex.infrastructure.network.SapphireTlsProvider
import io.ktor.server.application.*
import io.ktor.server.engine.*
import io.ktor.server.netty.*
import io.ktor.server.plugins.contentnegotiation.*
import io.ktor.serialization.kotlinx.json.*

fun main() {
    val rubyDatabase = RubyDatabase
    rubyDatabase.init()

    val encryptionService = AmberEncryptionService()
    val auditService = JadeAuditService()
    val vaultRepository = GarnetVaultRepository(rubyDatabase)
    val tlsProvider = SapphireTlsProvider()

    tlsProvider.loadCertificates()

    embeddedServer(Netty, port = 8443, host = "0.0.0.0") {
        module(encryptionService, auditService, vaultRepository)
    }.start(wait = true)
}

fun Application.module(
    encryptionService: AmberEncryptionService,
    auditService: JadeAuditService,
    vaultRepository: GarnetVaultRepository
) {
    install(ContentNegotiation) {
        json()
    }

    configureRoutes(encryptionService, auditService, vaultRepository)

    environment.monitor.subscribe(ApplicationStarted) {
        println("VortexVault server started on port 8443")
    }

    environment.monitor.subscribe(ApplicationStopped) {
        println("VortexVault server stopped")
    }
}
