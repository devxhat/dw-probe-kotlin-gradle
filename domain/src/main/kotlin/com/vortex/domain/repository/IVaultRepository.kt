package com.vortex.domain.repository

import com.vortex.domain.model.ObsidianVault

/**
 * Repository interface for ObsidianVault persistence.
 * Implemented by GarnetVaultRepository in the infrastructure module.
 */
interface IVaultRepository {
    suspend fun findById(id: String): ObsidianVault?
    suspend fun findByKey(key: String): ObsidianVault?
    suspend fun save(vault: ObsidianVault)
    suspend fun delete(id: String)
    suspend fun findAll(): List<ObsidianVault>
}
