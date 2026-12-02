package com.burnbin.app.ui.main

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/** UI tests for [com.burnbin.app.ui.main.MainScreen]. */
class MainScreenTest {

  @get:Rule val composeTestRule = createAndroidComposeRule<ComponentActivity>()

  @Before
  fun setup() {
    composeTestRule.setContent { MainScreen() }
  }

  @Test
  fun burnBinHeaderAndAllTabs_existAndNavigate() {
    composeTestRule.onNodeWithText("BurnBin").assertExists()
    composeTestRule.onNodeWithText("🔒 Create").assertExists()
    composeTestRule.onNodeWithText("🔓 Reveal").assertExists()
    composeTestRule.onNodeWithText("📥 Drop").assertExists()

    composeTestRule.onNodeWithContentDescription("Reveal Secret Tab").performClick()
    composeTestRule.onNodeWithText("Paste a BurnBin Link Above").assertExists()

    composeTestRule.onNodeWithContentDescription("Dead-Drop Tab").performClick()
    composeTestRule.onNodeWithText("Request a Secret (ECDH Dead-Drop)").assertExists()

    composeTestRule.onNodeWithContentDescription("Create Secret Tab").performClick()
    composeTestRule.onNodeWithText("Share a Self-Destructing Secret").assertExists()
  }

  @Test
  fun settingsDialog_opensAndShowsHardenedControls() {
    composeTestRule.onNodeWithContentDescription("Vault Settings").performClick()
    composeTestRule.onNodeWithText("⚙️ BurnBin Vault Settings").assertExists()
    composeTestRule.onNodeWithText("🔌 Test Vault Connection").assertExists()
    composeTestRule.onNodeWithText("Biometric / PIN to Open App").assertExists()
    composeTestRule.onNodeWithText("Cancel").performClick()
  }
}
