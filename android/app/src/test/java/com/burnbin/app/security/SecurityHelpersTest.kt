package com.burnbin.app.security

import com.burnbin.app.MainActivity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SecurityHelpersTest {

  @Test
  fun clipboardOwnershipTracker_enforcesWallClockDeadlineAndOwnership() {
    val tracker = ClipboardOwnershipTracker()
    assertFalse(tracker.isActive())

    tracker.recordCopy("super-secret-value", nowElapsedMs = 10_000L, ttlMs = 45_000L)
    assertTrue(tracker.isActive())
    assertEquals(45, tracker.remainingSeconds(10_000L))
    assertEquals(15, tracker.remainingSeconds(40_000L))
    assertFalse(tracker.isExpired(54_999L))
    assertTrue(tracker.isExpired(55_000L))

    assertTrue(tracker.matchesOwner("super-secret-value"))
    assertFalse(tracker.matchesOwner("user-copied-something-else"))
    assertFalse(tracker.matchesOwner(null))

    tracker.clear()
    assertFalse(tracker.isActive())
    assertFalse(tracker.matchesOwner("super-secret-value"))
  }

  @Test
  fun formatByteSize_formatsBytesKbAndMb() {
    assertEquals("512 B", formatByteSize(512))
    assertEquals("2.0 KB", formatByteSize(2048))
    assertEquals("1.50 MB", formatByteSize(1572864L))
  }

  @Test
  fun extractBurnBinLinkFromSharedText_requiresStrictUrlPattern() {
    assertNull(MainActivity.extractBurnBinLinkFromSharedText("Just a note mentioning /secret/ path"))
    assertNull(MainActivity.extractBurnBinLinkFromSharedText("https://burnbin.cloud.run/secret/short"))

    val secretUrl = "https://burnbin.cloud.run/secret/AbCdEf1234567890#key=${"a".repeat(64)}"
    assertEquals(
      secretUrl,
      MainActivity.extractBurnBinLinkFromSharedText("Check this: $secretUrl"),
    )

    val dropUrl = "https://burnbin.cloud.run/drop/DropId12345678#pub=abc&wt=xyz"
    assertEquals(dropUrl, MainActivity.extractBurnBinLinkFromSharedText(dropUrl))
  }
}
