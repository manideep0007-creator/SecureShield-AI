package com.secureshield.ai.vpn

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper

import java.util.concurrent.CopyOnWriteArraySet

enum class ReputationVerdict {
    ALLOW,
    WARN,
    BLOCK,
    UNKNOWN
}

data class ReputationEntry(
    val domain: String,
    val verdict: ReputationVerdict,
    val riskScore: Float,
    val source: String,
    val reason: String,
    val updatedAtMillis: Long,
    val expiresAtMillis: Long,
    val userAllowlisted: Boolean = false
) {
    fun isExpired(nowMillis: Long = System.currentTimeMillis()): Boolean =
        !userAllowlisted && expiresAtMillis > 0L && nowMillis >= expiresAtMillis
}

/**
 * Bounded, indexed SQLite store for local domain reputation and user allowlisting.
 * Supports offline decisions and enforces max entry bounds via oldest-entry eviction.
 */
class LocalReputationStore(
    context: Context,
    dbName: String = DEFAULT_DB_NAME,
    private val maxEntries: Int = DEFAULT_MAX_ENTRIES
) : SQLiteOpenHelper(context.applicationContext, dbName, null, DB_VERSION) {

    companion object {
        const val DEFAULT_DB_NAME = "secureshield_reputation.db"
        private const val DB_VERSION = 1
        private const val TABLE_REPUTATION = "domain_reputation"
        const val DEFAULT_MAX_ENTRIES = 5000

        private val domainChangeListeners = CopyOnWriteArraySet<(String) -> Unit>()

        fun addDomainChangeListener(listener: (String) -> Unit) {
            domainChangeListeners.add(listener)
        }

        fun removeDomainChangeListener(listener: (String) -> Unit) {
            domainChangeListeners.remove(listener)
        }

        private fun notifyDomainChanged(domain: String) {
            for (listener in domainChangeListeners) {
                runCatching { listener(domain) }
            }
        }
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS $TABLE_REPUTATION (
                domain TEXT PRIMARY KEY,
                verdict TEXT NOT NULL,
                risk_score REAL NOT NULL DEFAULT 0.0,
                source TEXT NOT NULL DEFAULT 'local',
                reason TEXT NOT NULL DEFAULT '',
                updated_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                user_allowlisted INTEGER NOT NULL DEFAULT 0
            )
            """.trimIndent()
        )
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_rep_expires ON $TABLE_REPUTATION(expires_at)")
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_rep_updated ON $TABLE_REPUTATION(updated_at)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        db.execSQL("DROP TABLE IF EXISTS $TABLE_REPUTATION")
        onCreate(db)
    }

    @Synchronized
    fun get(domain: String): ReputationEntry? {
        val db = readableDatabase
        db.query(
            TABLE_REPUTATION,
            null,
            "domain = ?",
            arrayOf(domain),
            null,
            null,
            null,
            "1"
        ).use { cursor ->
            if (!cursor.moveToFirst()) return null
            val verdictStr = cursor.getString(cursor.getColumnIndexOrThrow("verdict"))
            val verdict = runCatching { ReputationVerdict.valueOf(verdictStr) }.getOrDefault(ReputationVerdict.UNKNOWN)
            return ReputationEntry(
                domain = cursor.getString(cursor.getColumnIndexOrThrow("domain")),
                verdict = verdict,
                riskScore = cursor.getFloat(cursor.getColumnIndexOrThrow("risk_score")),
                source = cursor.getString(cursor.getColumnIndexOrThrow("source")),
                reason = cursor.getString(cursor.getColumnIndexOrThrow("reason")),
                updatedAtMillis = cursor.getLong(cursor.getColumnIndexOrThrow("updated_at")),
                expiresAtMillis = cursor.getLong(cursor.getColumnIndexOrThrow("expires_at")),
                userAllowlisted = cursor.getInt(cursor.getColumnIndexOrThrow("user_allowlisted")) == 1
            )
        }
    }

    @Synchronized
    fun put(entry: ReputationEntry) {
        val db = writableDatabase
        db.beginTransaction()
        try {
            val cv = ContentValues().apply {
                put("domain", entry.domain)
                put("verdict", entry.verdict.name)
                put("risk_score", entry.riskScore)
                put("source", entry.source)
                put("reason", entry.reason)
                put("updated_at", entry.updatedAtMillis)
                put("expires_at", entry.expiresAtMillis)
                put("user_allowlisted", if (entry.userAllowlisted) 1 else 0)
            }
            db.insertWithOnConflict(TABLE_REPUTATION, null, cv, SQLiteDatabase.CONFLICT_REPLACE)
            enforceBound(db)
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        notifyDomainChanged(entry.domain)
    }

    @Synchronized
    fun putBatch(entries: List<ReputationEntry>) {
        if (entries.isEmpty()) return
        val db = writableDatabase
        db.beginTransaction()
        try {
            for (entry in entries) {
                val cv = ContentValues().apply {
                    put("domain", entry.domain)
                    put("verdict", entry.verdict.name)
                    put("risk_score", entry.riskScore)
                    put("source", entry.source)
                    put("reason", entry.reason)
                    put("updated_at", entry.updatedAtMillis)
                    put("expires_at", entry.expiresAtMillis)
                    put("user_allowlisted", if (entry.userAllowlisted) 1 else 0)
                }
                db.insertWithOnConflict(TABLE_REPUTATION, null, cv, SQLiteDatabase.CONFLICT_REPLACE)
            }
            enforceBound(db)
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        entries.forEach { notifyDomainChanged(it.domain) }
    }

    @Synchronized
    fun setUserAllowlisted(domain: String, allowlisted: Boolean, nowMillis: Long = System.currentTimeMillis()) {
        val normalized = DomainNormalizer.normalize(domain) ?: return
        if (allowlisted) {
            put(
                ReputationEntry(
                    domain = normalized,
                    verdict = ReputationVerdict.ALLOW,
                    riskScore = 0f,
                    source = "user_allowlist",
                    reason = "Allowed by user",
                    updatedAtMillis = nowMillis,
                    expiresAtMillis = Long.MAX_VALUE,
                    userAllowlisted = true
                )
            )
        } else {
            writableDatabase.delete(TABLE_REPUTATION, "domain = ? AND user_allowlisted = 1", arrayOf(normalized))
            notifyDomainChanged(normalized)
        }
    }

    @Synchronized
    fun purgeExpired(nowMillis: Long = System.currentTimeMillis()): Int {
        return writableDatabase.delete(
            TABLE_REPUTATION,
            "user_allowlisted = 0 AND expires_at > 0 AND expires_at <= ?",
            arrayOf(nowMillis.toString())
        )
    }

    @Synchronized
    fun count(): Int {
        readableDatabase.rawQuery("SELECT COUNT(*) FROM $TABLE_REPUTATION", null).use { cursor ->
            return if (cursor.moveToFirst()) cursor.getInt(0) else 0
        }
    }

    @Synchronized
    fun clear() {
        writableDatabase.delete(TABLE_REPUTATION, null, null)
    }

    private fun enforceBound(db: SQLiteDatabase) {
        if (maxEntries <= 0) return
        db.rawQuery("SELECT COUNT(*) FROM $TABLE_REPUTATION WHERE user_allowlisted = 0", null).use { cursor ->
            val current = if (cursor.moveToFirst()) cursor.getInt(0) else 0
            val excess = current - maxEntries
            if (excess > 0) {
                db.execSQL(
                    """
                    DELETE FROM $TABLE_REPUTATION
                    WHERE domain IN (
                        SELECT domain FROM $TABLE_REPUTATION
                        WHERE user_allowlisted = 0
                        ORDER BY updated_at ASC
                        LIMIT ?
                    )
                    """.trimIndent(),
                    arrayOf(excess)
                )
            }
        }
    }
}

