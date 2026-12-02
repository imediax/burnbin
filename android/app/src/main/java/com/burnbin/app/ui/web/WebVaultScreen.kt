package com.burnbin.app.ui.web

import android.annotation.SuppressLint
import android.net.Uri
import android.webkit.CookieManager
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import com.burnbin.app.BuildConfig
import com.burnbin.app.data.BurnBinApiClient
import com.burnbin.app.theme.AccentPrimary
import com.burnbin.app.theme.BgSurface
import com.burnbin.app.theme.BgSurfaceElevated
import com.burnbin.app.theme.TextSecondary
import com.burnbin.app.ui.components.AlertBox
import com.burnbin.app.ui.components.AlertType

private fun effectivePort(uri: Uri): Int {
  if (uri.port != -1) return uri.port
  return when (uri.scheme?.lowercase()) {
    "https" -> 443
    "http" -> 80
    else -> -1
  }
}

private fun isLoopbackHost(host: String): Boolean {
  val lower = host.lowercase()
  return lower == "localhost" || lower == "127.0.0.1" || lower == "10.0.2.2"
}

internal fun isAllowedWebVaultNavigation(targetUri: Uri?, configuredUrl: String): Boolean {
  if (targetUri == null) return false
  val validConfigured = runCatching { BurnBinApiClient.normalizeAndValidateBaseUrl(configuredUrl) }.getOrNull()
    ?: return false
  val configuredUri = Uri.parse(validConfigured)
  val configuredScheme = configuredUri.scheme?.lowercase() ?: return false
  val configuredHost = configuredUri.host?.lowercase()?.takeIf { it.isNotBlank() } ?: return false
  val targetScheme = targetUri.scheme?.lowercase() ?: return false
  val targetHost = targetUri.host?.lowercase()?.takeIf { it.isNotBlank() } ?: return false

  val schemeAllowed =
    when (targetScheme) {
      "https" -> configuredScheme == "https"
      "http" -> BuildConfig.DEBUG && configuredScheme == "http" && isLoopbackHost(targetHost)
      else -> false
    }
  if (!schemeAllowed) return false
  if (targetHost != configuredHost) return false
  return effectivePort(targetUri) == effectivePort(configuredUri)
}

private fun wipeWebViewData(webView: WebView?) {
  webView?.apply {
    stopLoading()
    clearCache(true)
    clearFormData()
    clearHistory()
    destroy()
  }
  runCatching {
    CookieManager.getInstance().removeAllCookies(null)
    CookieManager.getInstance().flush()
  }
  runCatching {
    WebStorage.getInstance().deleteAllData()
  }
}

@SuppressLint("SetJavaScriptEnabled")
@Composable
fun WebVaultScreen(
  serverUrl: String,
  onOpenLinkInApp: (String) -> Unit,
) {
  val context = LocalContext.current
  val validatedUrl =
    remember(serverUrl) {
      runCatching { BurnBinApiClient.normalizeAndValidateBaseUrl(serverUrl) }
    }
  val safeBaseUrl = validatedUrl.getOrNull()

  var isLoading by remember { mutableStateOf(true) }
  var webViewRef by remember { mutableStateOf<WebView?>(null) }
  var loadedBaseUrl by remember { mutableStateOf(safeBaseUrl ?: "") }

  DisposableEffect(Unit) {
    onDispose {
      wipeWebViewData(webViewRef)
      webViewRef = null
    }
  }

  Column(modifier = Modifier.fillMaxSize()) {
    Row(
      modifier =
        Modifier
          .fillMaxWidth()
          .background(BgSurfaceElevated)
          .padding(horizontal = 16.dp, vertical = 8.dp),
      horizontalArrangement = Arrangement.SpaceBetween,
      verticalAlignment = Alignment.CenterVertically,
    ) {
      Text(
        text = safeBaseUrl ?: serverUrl,
        color = TextSecondary,
        fontFamily = FontFamily.Monospace,
        fontSize = 12.sp,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
        modifier = Modifier.weight(1f),
      )
      if (safeBaseUrl != null) {
        TextButton(
          onClick = { webViewRef?.reload() },
          contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
        ) {
          Text(text = "↻ Reload", color = AccentPrimary, fontSize = 12.sp, fontWeight = FontWeight.Bold)
        }
      }
    }

    if (safeBaseUrl == null) {
      Column(modifier = Modifier.padding(16.dp)) {
        AlertBox(
          type = AlertType.DANGER,
          title = "Blocked Vault URL:",
          message = validatedUrl.exceptionOrNull()?.message ?: "Vault URL must use https://.",
        )
      }
      return
    }

    if (isLoading) {
      LinearProgressIndicator(
        color = AccentPrimary,
        trackColor = BgSurface,
        modifier = Modifier.fillMaxWidth().height(2.dp),
      )
    }

    AndroidView(
      factory = { ctx ->
        WebView(ctx).apply {
          settings.javaScriptEnabled = true
          settings.domStorageEnabled = true
          settings.allowFileAccess = false
          settings.allowContentAccess = false
          settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
          settings.setSupportMultipleWindows(false)
          settings.javaScriptCanOpenWindowsAutomatically = false
          @Suppress("DEPRECATION")
          settings.databaseEnabled = false
          webViewClient =
            object : WebViewClient() {
              override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                val reqUri = request?.url ?: return true
                val urlStr = reqUri.toString()
                if (urlStr.startsWith("intent://", ignoreCase = true)) {
                  val schemePrefix = if (safeBaseUrl.startsWith("http://")) "http://" else "https://"
                  val cleanUrl = schemePrefix + urlStr.removePrefix("intent://").substringBefore("#Intent")
                  val parsed = Uri.parse(cleanUrl)
                  val path = parsed.path ?: ""
                  if (isAllowedWebVaultNavigation(parsed, safeBaseUrl) &&
                    (path.startsWith("/secret/") || path.startsWith("/drop/"))
                  ) {
                    onOpenLinkInApp(cleanUrl)
                  }
                  return true
                }
                if (!isAllowedWebVaultNavigation(reqUri, safeBaseUrl)) {
                  Toast.makeText(context, "Blocked navigation outside configured BurnBin vault.", Toast.LENGTH_SHORT).show()
                  return true
                }
                return false
              }

              override fun onPageFinished(view: WebView?, url: String?) {
                isLoading = false
              }
            }
          webChromeClient = WebChromeClient()
          loadUrl(safeBaseUrl)
          webViewRef = this
        }
      },
      update = { view ->
        if (loadedBaseUrl != safeBaseUrl) {
          loadedBaseUrl = safeBaseUrl
          isLoading = true
          view.loadUrl(safeBaseUrl)
        }
      },
      modifier = Modifier.fillMaxSize(),
    )
  }
}
