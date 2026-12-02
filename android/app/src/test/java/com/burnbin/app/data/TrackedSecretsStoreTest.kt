package com.burnbin.app.data

import android.content.SharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

private class InMemorySharedPreferences : SharedPreferences {
  private val data = linkedMapOf<String, Any?>()

  override fun getAll(): MutableMap<String, *> = data.toMutableMap()
  override fun getString(key: String?, defValue: String?): String? = data[key] as? String ?: defValue
  override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
  override fun getInt(key: String?, defValue: Int): Int = data[key] as? Int ?: defValue
  override fun getLong(key: String?, defValue: Long): Long = data[key] as? Long ?: defValue
  override fun getFloat(key: String?, defValue: Float): Float = data[key] as? Float ?: defValue
  override fun getBoolean(key: String?, defValue: Boolean): Boolean = data[key] as? Boolean ?: defValue
  override fun contains(key: String?): Boolean = data.containsKey(key)
  override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
  override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}

  override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
    private val pending = linkedMapOf<String, Any?>()
    private val removals = linkedSetOf<String>()
    private var clearAll = false

    override fun putString(key: String?, value: String?) = apply { if (key != null) pending[key] = value }
    override fun putStringSet(key: String?, values: MutableSet<String>?) = apply { if (key != null) pending[key] = values }
    override fun putInt(key: String?, value: Int) = apply { if (key != null) pending[key] = value }
    override fun putLong(key: String?, value: Long) = apply { if (key != null) pending[key] = value }
    override fun putFloat(key: String?, value: Float) = apply { if (key != null) pending[key] = value }
    override fun putBoolean(key: String?, value: Boolean) = apply { if (key != null) pending[key] = value }
    override fun remove(key: String?) = apply { if (key != null) removals += key }
    override fun clear() = apply { clearAll = true }
    override fun commit(): Boolean { apply(); return true }
    override fun apply() {
      if (clearAll) data.clear()
      removals.forEach { data.remove(it) }
      data.putAll(pending)
    }
  }
}

class TrackedSecretsStoreTest {

  @Test
  fun saveAndLoad_capsAt25_prunesExpiredAndStripsDeleteTokenOnTerminal() {
    val prefs = InMemorySharedPreferences()
    val now = 1_700_000_000_000L
    val oldExpired = now - 8L * 24 * 60 * 60 * 1000
    val items =
      listOf(
        TrackedSecretItem("expiredOld", "https://burnbin.cloud.run", "old", now, oldExpired, 1, 1, "del-old"),
        TrackedSecretItem("burnedOne", "https://burnbin.cloud.run", "burned", now, now + 60_000L, 1, 0, "del-burned", status = "burned"),
      ) + (1..30).map { i ->
        TrackedSecretItem("id_$i", "https://burnbin.cloud.run", "lbl $i", now, now + 3_600_000L, 1, 1, "del-$i", statusToken = "st-$i")
      }

    TrackedSecretsStore.save(prefs, items, nowMs = now)
    val loaded = TrackedSecretsStore.load(prefs, nowMs = now)

    assertEquals(25, loaded.size)
    assertFalse(loaded.any { it.id == "expiredOld" })
    val burned = loaded.first { it.id == "burnedOne" }
    assertEquals("", burned.deleteToken)
    val active = loaded.first { it.id == "id_1" }
    assertEquals("del-1", active.deleteToken)
    assertEquals("st-1", active.statusToken)
  }

  @Test
  fun load_handlesCorruptJson_andClearAll_andTrackingDisabled() {
    val prefs = InMemorySharedPreferences()
    prefs.edit().putString("burnbin_sent_secrets", "PLAIN:{corrupt-json").apply()
    assertEquals(emptyList<TrackedSecretItem>(), TrackedSecretsStore.load(prefs))

    assertFalse(TrackedSecretsStore.isTrackingDisabled(prefs))
    TrackedSecretsStore.setTrackingDisabled(prefs, true)
    assertTrue(TrackedSecretsStore.isTrackingDisabled(prefs))

    val now = 1_700_000_000_000L
    TrackedSecretsStore.save(
      prefs,
      listOf(TrackedSecretItem("a1", "https://burnbin.cloud.run", "", now, now + 60_000L, 1, 1)),
      nowMs = now,
    )
    assertEquals(1, TrackedSecretsStore.load(prefs, nowMs = now).size)
    TrackedSecretsStore.clearAll(prefs)
    assertEquals(0, TrackedSecretsStore.load(prefs, nowMs = now).size)
  }

  @Test
  fun trackedDropStore_stripsPrivateKeyAndTokensWhenTerminal() {
    val prefs = InMemorySharedPreferences()
    val now = 1_700_000_000_000L
    val drops = listOf(
      TrackedDropItem("open1", "https://burnbin.cloud.run", "open", "pub1", "priv1", "fp1", "rt1", "wt1", now, now + 60_000L, "open"),
      TrackedDropItem("done1", "https://burnbin.cloud.run", "done", "pub2", "priv2", "fp2", "rt2", "wt2", now, now + 60_000L, "consumed"),
    )
    TrackedDropStore.save(prefs, drops, nowMs = now)
    val loaded = TrackedDropStore.load(prefs, nowMs = now)
    assertEquals(2, loaded.size)
    assertEquals("priv1", loaded[0].privateKeyPkcs8B64u)
    assertEquals("", loaded[1].privateKeyPkcs8B64u)
    assertEquals("", loaded[1].readToken)
    assertEquals("", loaded[1].writeToken)
  }
}
