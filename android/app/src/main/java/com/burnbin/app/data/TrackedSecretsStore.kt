package com.burnbin.app.data

import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.security.SecureRandom
import java.text.DateFormat
import java.util.Base64
import java.util.Date
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

@Serializable
data class TrackedSecretItem(
  val id: String,
  val baseUrl: String,
  val label: String = "",
  val createdAtMs: Long,
  val expiresAtMs: Long,
  val maxViews: Int,
  val viewsLeft: Int,
  val deleteToken: String = "",
  val statusToken: String = "",
  val receiptOutcome: String? = null,
  val finalizedAtSec: Long? = null,
  val hasAttachment: Boolean = false,
  val status: String = "active",
)

@Serializable
data class TrackedDropItem(
  val id: String,
  val baseUrl: String,
  val label: String = "",
  val publicKeyB64u: String,
  val privateKeyPkcs8B64u: String,
  val fingerprintHex: String,
  val readToken: String,
  val writeToken: String = "",
  val createdAtMs: Long,
  val expiresAtMs: Long,
  val status: String = "open", // open, filled, consumed, revoked, expired
)

internal object KeystorePrefsCipher {
  private const val ANDROID_KEYSTORE = "AndroidKeyStore"
  private const val KEY_ALIAS = "burnbin_local_tracker_aes_v1"
  private const val KEYSTORE_PREFIX = "KS1:"
  private const val PLAIN_PREFIX = "PLAIN:"
  private const val GCM_TAG_BITS = 128

  private fun getOrCreateKeystoreKey(): SecretKey? {
    return try {
      val ks = KeyStore.getInstance(ANDROID_KEYSTORE)
      ks.load(null)
      val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
      if (existing != null) return existing

      val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
      val spec =
        KeyGenParameterSpec.Builder(
          KEY_ALIAS,
          KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
          .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
          .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
          .setKeySize(256)
          .build()
      keyGenerator.init(spec)
      keyGenerator.generateKey()
    } catch (_: Throwable) {
      // AndroidKeyStore is unavailable in pure JVM unit tests.
      null
    }
  }

  fun encryptForPrefs(plaintext: String): String {
    val key = getOrCreateKeystoreKey() ?: return PLAIN_PREFIX + plaintext
    return try {
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.ENCRYPT_MODE, key)
      val iv = cipher.iv
      val ct = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
      val b64 = Base64.getEncoder()
      "$KEYSTORE_PREFIX${b64.encodeToString(iv)}:${b64.encodeToString(ct)}"
    } catch (_: Throwable) {
      // Fallback only if Keystore is genuinely unavailable (e.g. non-Android JVM host)
      PLAIN_PREFIX + plaintext
    }
  }

  fun decryptFromPrefs(stored: String): String? {
    if (stored.startsWith(PLAIN_PREFIX)) {
      return stored.removePrefix(PLAIN_PREFIX)
    }
    if (!stored.startsWith(KEYSTORE_PREFIX)) {
      // Legacy unencrypted JSON
      return stored
    }
    val payload = stored.removePrefix(KEYSTORE_PREFIX)
    val sep = payload.indexOf(':')
    if (sep <= 0) return null
    val key = getOrCreateKeystoreKey() ?: return null
    return try {
      val iv = Base64.getDecoder().decode(payload.substring(0, sep))
      val ct = Base64.getDecoder().decode(payload.substring(sep + 1))
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
      String(cipher.doFinal(ct), Charsets.UTF_8)
    } catch (_: Throwable) {
      null
    }
  }
}

object TrackedSecretsStore {
  private const val SENT_SECRETS_PREF_KEY = "burnbin_sent_secrets"
  private const val TRACKING_DISABLED_PREF_KEY = "burnbin_disable_tracking"
  private const val MAX_ITEMS = 25
  private const val RETENTION_AFTER_EXPIRY_MS = 7L * 24 * 60 * 60 * 1000
  private val json = Json { ignoreUnknownKeys = true }

  fun isTrackingDisabled(prefs: SharedPreferences): Boolean =
    prefs.getBoolean(TRACKING_DISABLED_PREF_KEY, false)

  fun setTrackingDisabled(prefs: SharedPreferences, disabled: Boolean) {
    prefs.edit().putBoolean(TRACKING_DISABLED_PREF_KEY, disabled).apply()
  }

  fun load(prefs: SharedPreferences, nowMs: Long = System.currentTimeMillis()): List<TrackedSecretItem> {
    val rawStored = prefs.getString(SENT_SECRETS_PREF_KEY, null) ?: return emptyList()
    val rawJson = KeystorePrefsCipher.decryptFromPrefs(rawStored) ?: return emptyList()
    return try {
      val parsed = json.decodeFromString<List<TrackedSecretItem>>(rawJson)
      val cutoff = nowMs - RETENTION_AFTER_EXPIRY_MS
      val pruned = sanitizeItems(parsed.filter { it.expiresAtMs > cutoff }, nowMs).take(MAX_ITEMS)
      val needsRewrite =
        pruned.size != parsed.size ||
          pruned != parsed ||
          (!rawStored.startsWith("KS1:") && !rawStored.startsWith("PLAIN:"))
      if (needsRewrite) {
        save(prefs, pruned, nowMs)
      }
      pruned
    } catch (_: Exception) {
      emptyList()
    }
  }

  fun save(
    prefs: SharedPreferences,
    items: List<TrackedSecretItem>,
    nowMs: Long = System.currentTimeMillis(),
  ) {
    val cutoff = nowMs - RETENTION_AFTER_EXPIRY_MS
    val sanitized = sanitizeItems(items.filter { it.expiresAtMs > cutoff }, nowMs).take(MAX_ITEMS)
    val encoded = json.encodeToString(sanitized)
    val encrypted = KeystorePrefsCipher.encryptForPrefs(encoded)
    prefs.edit().putString(SENT_SECRETS_PREF_KEY, encrypted).apply()
  }

  fun clearAll(prefs: SharedPreferences) {
    prefs.edit().remove(SENT_SECRETS_PREF_KEY).apply()
  }

  private fun sanitizeItems(items: List<TrackedSecretItem>, nowMs: Long): List<TrackedSecretItem> {
    return items.map { item ->
      val isTerminal =
        item.status == "burned" ||
          item.status == "revoked" ||
          item.receiptOutcome == "consumed" ||
          item.receiptOutcome == "revoked" ||
          item.receiptOutcome == "expired" ||
          nowMs >= item.expiresAtMs
      if (isTerminal && item.deleteToken.isNotEmpty()) {
        item.copy(deleteToken = "")
      } else {
        item
      }
    }
  }

  fun formatExpiryCountdown(expiresAtMs: Long, nowMs: Long = System.currentTimeMillis()): String {
    val diffSec = (expiresAtMs - nowMs) / 1000L
    return when {
      diffSec <= 0L -> "Expired"
      diffSec < 60L -> "${diffSec}s left"
      diffSec < 3600L -> "${(diffSec + 59) / 60}m left"
      diffSec < 86400L -> "${(diffSec + 3599) / 3600}h left"
      else -> "${(diffSec + 86399) / 86400}d left"
    }
  }

  fun formatAbsoluteExpiry(expiresAtSec: Long): String {
    if (expiresAtSec <= 0L) return ""
    return try {
      DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
        .format(Date(expiresAtSec * 1000L))
    } catch (_: Exception) {
      ""
    }
  }
}

object TrackedDropStore {
  private const val TRACKED_DROPS_PREF_KEY = "burnbin_tracked_drops"
  private const val MAX_ITEMS = 25
  private const val RETENTION_AFTER_EXPIRY_MS = 7L * 24 * 60 * 60 * 1000
  private val json = Json { ignoreUnknownKeys = true }

  fun load(prefs: SharedPreferences, nowMs: Long = System.currentTimeMillis()): List<TrackedDropItem> {
    val rawStored = prefs.getString(TRACKED_DROPS_PREF_KEY, null) ?: return emptyList()
    val rawJson = KeystorePrefsCipher.decryptFromPrefs(rawStored) ?: return emptyList()
    return try {
      val parsed = json.decodeFromString<List<TrackedDropItem>>(rawJson)
      val cutoff = nowMs - RETENTION_AFTER_EXPIRY_MS
      val pruned = sanitizeDrops(parsed.filter { it.expiresAtMs > cutoff }, nowMs).take(MAX_ITEMS)
      if (pruned.size != parsed.size || pruned != parsed) {
        save(prefs, pruned, nowMs)
      }
      pruned
    } catch (_: Exception) {
      emptyList()
    }
  }

  fun save(
    prefs: SharedPreferences,
    items: List<TrackedDropItem>,
    nowMs: Long = System.currentTimeMillis(),
  ) {
    val cutoff = nowMs - RETENTION_AFTER_EXPIRY_MS
    val sanitized = sanitizeDrops(items.filter { it.expiresAtMs > cutoff }, nowMs).take(MAX_ITEMS)
    val encoded = json.encodeToString(sanitized)
    val encrypted = KeystorePrefsCipher.encryptForPrefs(encoded)
    prefs.edit().putString(TRACKED_DROPS_PREF_KEY, encrypted).apply()
  }

  fun clearAll(prefs: SharedPreferences) {
    prefs.edit().remove(TRACKED_DROPS_PREF_KEY).apply()
  }

  private fun sanitizeDrops(items: List<TrackedDropItem>, nowMs: Long): List<TrackedDropItem> {
    return items.map { item ->
      val isTerminal = item.status == "consumed" || item.status == "revoked" || nowMs >= item.expiresAtMs
      if (isTerminal && (item.privateKeyPkcs8B64u.isNotEmpty() || item.readToken.isNotEmpty() || item.writeToken.isNotEmpty())) {
        item.copy(
          privateKeyPkcs8B64u = "",
          readToken = "",
          writeToken = "",
          status = if (nowMs >= item.expiresAtMs && item.status == "open") "expired" else item.status,
        )
      } else {
        item
      }
    }
  }
}
