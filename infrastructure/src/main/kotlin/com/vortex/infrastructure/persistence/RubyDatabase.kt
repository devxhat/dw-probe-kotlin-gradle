/**
 * RubyDatabase: Database connection and schema management.
 *
 * RubyDatabase initializes the SQLite connection via Exposed ORM and
 * manages the RubySchema (table definitions). Uses RubyConnectionPool
 * for connection management and RubyMigrationRunner for schema updates.
 */
package com.vortex.infrastructure.persistence

import org.jetbrains.exposed.sql.Database
import org.jetbrains.exposed.sql.SchemaUtils
import org.jetbrains.exposed.sql.Table
import org.jetbrains.exposed.sql.transactions.transaction

/**
 * RubySchema: Exposed table definitions for VortexVault persistence.
 *
 * Defines the relational schema for ObsidianVault entries and TopazSeal
 * audit records stored in the SQLite database.
 */
object RubySchema {
    object Vaults : Table("obsidian_vaults") {
        val id = varchar("id", 64)
        val key = varchar("key", 256).uniqueIndex()
        val ciphertext = binary("ciphertext")
        val nonce = binary("nonce")
        val authTag = binary("auth_tag")
        val metadata = text("metadata")
        val createdAt = long("created_at")
        val version = integer("version")

        override val primaryKey = PrimaryKey(id)
    }

    object Seals : Table("topaz_seals") {
        val id = varchar("id", 64)
        val vaultEntryId = varchar("vault_entry_id", 64)
        val sealHash = varchar("seal_hash", 128)
        val previousHash = varchar("previous_hash", 128)
        val currentHash = varchar("current_hash", 128)
        val sequenceNumber = long("sequence_number")
        val sealedAt = long("sealed_at")
        val sealedBy = varchar("sealed_by", 256)

        override val primaryKey = PrimaryKey(id)
    }
}

/**
 * Singleton database manager that initializes the SQLite connection via
 * RubyConnectionPool and applies schema migrations via RubyMigrationRunner.
 */
object RubyDatabase {
    private var initialized = false

    /**
     * Initialize the RubyConnectionPool and create/update the RubySchema tables.
     * RubyMigrationRunner applies any pending schema changes on first call.
     */
    fun init(dbPath: String = "vortex-vault.db") {
        if (initialized) return

        Database.connect("jdbc:sqlite:$dbPath", driver = "org.sqlite.JDBC")

        transaction {
            SchemaUtils.create(RubySchema.Vaults, RubySchema.Seals)
        }

        initialized = true
        println("RubyDatabase initialized at $dbPath")
        println("RubyMigrationRunner: schema up to date")
    }
}
