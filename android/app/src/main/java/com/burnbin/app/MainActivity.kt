package com.burnbin.app

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.core.content.IntentCompat
import androidx.fragment.app.FragmentActivity
import com.burnbin.app.theme.BurnBinTheme
import com.burnbin.app.ui.main.MainScreen

class MainActivity : FragmentActivity() {
  private val incomingSharedText = mutableStateOf<String?>(null)
  private val sharedTextTrigger = mutableStateOf(0L)
  private val incomingSharedFileUris = mutableStateOf<List<Uri>>(emptyList())
  private val sharedFileTrigger = mutableStateOf(0L)
  private val incomingDeepLinkUrl = mutableStateOf<String?>(null)
  private val deepLinkTrigger = mutableStateOf(0L)
  private var nextTriggerId = 1L

  companion object {
    private val BURNBIN_LINK_REGEX =
      Regex("""https?://[^\s?#]+/(?:secret|drop)/[A-Za-z0-9_-]{12,64}(?:[^\s]*)?""", RegexOption.IGNORE_CASE)

    fun extractBurnBinLinkFromSharedText(text: String): String? =
      BURNBIN_LINK_REGEX.find(text)?.value
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)

    // Protect screen by default immediately before first composition
    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    handleIncomingIntent(intent)

    enableEdgeToEdge()
    setContent {
      BurnBinTheme {
        Surface(
          modifier = Modifier.fillMaxSize(),
          color = MaterialTheme.colorScheme.background,
        ) {
          MainScreen(
            modifier = Modifier.fillMaxSize().safeDrawingPadding(),
            initialSharedText = incomingSharedText.value,
            sharedTextTrigger = sharedTextTrigger.value,
            initialSharedFileUris = incomingSharedFileUris.value,
            sharedFileTrigger = sharedFileTrigger.value,
            initialDeepLinkUrl = incomingDeepLinkUrl.value,
            deepLinkTrigger = deepLinkTrigger.value,
            onToggleSecureScreen = { enableSecure ->
              if (enableSecure) {
                window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
              } else {
                window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
              }
            },
          )
        }
      }
    }
  }

  override fun onNewIntent(intent: Intent) {
    super.onNewIntent(intent)
    setIntent(intent)
    handleIncomingIntent(intent)
  }

  private fun handleIncomingIntent(intent: Intent?) {
    if (intent == null) return
    val action = intent.action ?: return
    when (action) {
      Intent.ACTION_VIEW -> {
        val uriString = intent.data?.toString() ?: intent.dataString
        if (!uriString.isNullOrBlank()) {
          incomingDeepLinkUrl.value = uriString
          deepLinkTrigger.value = nextTriggerId++
        }
      }
      Intent.ACTION_SEND -> {
        val streamUri = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
        val rawText = intent.getStringExtra(Intent.EXTRA_TEXT)
        val matchedLink = rawText?.let { extractBurnBinLinkFromSharedText(it) }
        if (streamUri != null) {
          incomingSharedFileUris.value = listOf(streamUri)
          sharedFileTrigger.value = nextTriggerId++
          if (!rawText.isNullOrBlank() && matchedLink == null) {
            incomingSharedText.value = rawText
            sharedTextTrigger.value = nextTriggerId++
          }
        } else if (matchedLink != null) {
          incomingDeepLinkUrl.value = rawText.trim()
          deepLinkTrigger.value = nextTriggerId++
        } else if (!rawText.isNullOrBlank()) {
          incomingSharedText.value = rawText
          sharedTextTrigger.value = nextTriggerId++
        }
      }
      Intent.ACTION_SEND_MULTIPLE -> {
        val uris = IntentCompat.getParcelableArrayListExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
        if (!uris.isNullOrEmpty()) {
          incomingSharedFileUris.value = uris
          sharedFileTrigger.value = nextTriggerId++
        }
      }
    }
    // Consume intent action so configuration changes / rotation do not replay it
    intent.action = null
    intent.data = null
    intent.replaceExtras(Bundle())
  }
}
