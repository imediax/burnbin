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

  @Test
  fun trackedDropStore_handlesCorruptJson_clearAll_andPurgesLegacySentPrefs() {
    val prefs = InMemorySharedPreferences()
    prefs.edit()
      .putString("burnbin_sent_secrets", "PLAIN:[{\"id\":\"old\"}]")
      .putBoolean("burnbin_disable_tracking", true)
      .putString("burnbin_tracked_drops", "PLAIN:{corrupt-json")
      .apply()

    assertEquals(emptyList<TrackedDropItem>(), TrackedDropStore.load(prefs))

    TrackedDropStore.purgeLegacySentSecrets(prefs)
    assertFalse(prefs.contains("burnbin_sent_secrets"))
    assertFalse(prefs.contains("burnbin_disable_tracking"))

    val now = 1_700_000_000_000L
    TrackedDropStore.save(
      prefs,
      listOf(TrackedDropItem("d1", "https://burnbin.cloud.run", "req", "pub", "priv", "fp", "rt", "wt", now, now + 60_000L)),
      nowMs = now,
    )
    assertEquals(1, TrackedDropStore.load(prefs, nowMs = now).size)
    TrackedDropStore.clearAll(prefs)
    assertEquals(0, TrackedDropStore.load(prefs, nowMs = now).size)
    assertTrue(TrackedDropStore.formatAbsoluteExpiry(now / 1000L).isNotBlank())
    assertEquals("", TrackedDropStore.formatAbsoluteExpiry(0L))
  }
}
