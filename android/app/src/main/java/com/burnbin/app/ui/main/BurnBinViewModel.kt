package com.burnbin.app.ui.main

import android.app.Application
import android.content.Context
import android.net.Uri
import android.os.SystemClock
import android.widget.Toast
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.burnbin.app.crypto.DecodedAttachment
import com.burnbin.app.crypto.DecodedSecretContent
import com.burnbin.app.crypto.EnvelopeFormatException
import com.burnbin.app.crypto.InvalidKeyException
import com.burnbin.app.crypto.InvalidPassphraseException
import com.burnbin.app.crypto.ParsedDropLink
import com.burnbin.app.crypto.ParsedSecretLink
import com.burnbin.app.crypto.SecretCrypto
import com.burnbin.app.data.ApiException
import com.burnbin.app.data.BurnBinApiClient
import com.burnbin.app.data.ConsumedSecretResponse
import com.burnbin.app.data.DropMetaResponse
import com.burnbin.app.data.HealthResponse
import com.burnbin.app.data.SecretMetaResponse
import com.burnbin.app.data.TrackedDropItem
import com.burnbin.app.data.TrackedDropStore
import com.burnbin.app.data.TrackedSecretItem
import com.burnbin.app.data.TrackedSecretsStore
import com.burnbin.app.data.VaultConfigResponse
import com.burnbin.app.security.AppLockController
import com.burnbin.app.security.ClipboardOwnershipTracker
import com.burnbin.app.security.authenticateForReveal
import com.burnbin.app.security.canAuthenticateDeviceOrBiometric
import com.burnbin.app.security.clearClipboardIfOwned
import com.burnbin.app.security.copyToClipboard
import com.burnbin.app.security.readAttachmentFromUri
import com.burnbin.app.ui.components.BurnBinTab
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

enum class SecretTemplate(val kind: String, val label: String) {
  TEXT("text", "Plain Note"),
  ENV("env", ".env Variables"),
  CREDENTIALS("credentials", "Credentials"),
  WIFI("wifi", "Wi-Fi QR"),
  RECOVERY("recovery", "Recovery Codes"),
}

@Serializable
private data class ChunkedSecretManifest(
  val chunked: Boolean = true,
  val format: String = "bb3",
  @SerialName("chunk_key") val chunkKeyHex: String,
  @SerialName("chunk_salt") val chunkSaltHex: String,
  @SerialName("total_chunks") val totalChunks: Int,
  @SerialName("total_bytes") val totalBytes: Int = 0,
)

data class PendingOriginConfirmation(
  val rawUrl: String,
  val parsedOrigin: String,
  val configuredOrigin: String,
  val isDrop: Boolean,
)

sealed interface ConnectionTestState {
  data object Idle : ConnectionTestState
  data object Testing : ConnectionTestState
  data class Success(val health: HealthResponse, val config: VaultConfigResponse?) : ConnectionTestState
  data class Error(val message: String) : ConnectionTestState
}

sealed interface RevealUiState {
  data object Idle : RevealUiState
  data object CheckingVault : RevealUiState
  data class Error(val message: String) : RevealUiState
  data class PreReveal(
    val parsedLink: ParsedSecretLink,
    val meta: SecretMetaResponse,
    val cachedConsumed: ConsumedSecretResponse? = null,
    val passphraseError: String? = null,
    val isRevealing: Boolean = false,
    val revealStatusLabel: String = "Retrieving & Decrypting...",
    val failedPassphraseAttempts: Int = 0,
  ) : RevealUiState

  data class Revealed(
    val plaintext: String,
    val attachment: DecodedAttachment? = null,
    val attachments: List<DecodedAttachment> = listOfNotNull(attachment),
    val kind: String = "text",
    val fields: Map<String, String>? = null,
    val burned: Boolean,
    val viewsLeft: Int,
  ) : RevealUiState
}

sealed interface DropSubmitUiState {
  data object Idle : DropSubmitUiState
  data object Checking : DropSubmitUiState
  data class Ready(
    val parsedLink: ParsedDropLink,
    val meta: DropMetaResponse,
    val fingerprintVerified: Boolean,
    val isSubmitting: Boolean = false,
    val error: String? = null,
  ) : DropSubmitUiState

  data class Submitted(val dropId: String) : DropSubmitUiState
  data class Error(val message: String) : DropSubmitUiState
}

data class BurnBinUiState(
  val serverUrl: String = BurnBinApiClient.DEFAULT_SERVER_URL,
  val vaultConfig: VaultConfigResponse = VaultConfigResponse(),
  val connectionTestState: ConnectionTestState = ConnectionTestState.Idle,
  val secureScreenEnabled: Boolean = true,
  val autoClearClipboardEnabled: Boolean = true,
  val appLockEnabled: Boolean = false,
  val isAppLocked: Boolean = false,
  val appLockPromptTrigger: Long = 0L,
  val appLockError: String? = null,
  val biometricRevealEnabled: Boolean = false,
  val trackingDisabled: Boolean = false,
  val autoWipeScreenSeconds: Int = 60,
  val holdToRevealEnabled: Boolean = false,
  val activeTab: BurnBinTab = BurnBinTab.CREATE,
  // Create state
  val selectedTemplate: SecretTemplate = SecretTemplate.TEXT,
  val secretText: String = "",
  val credUsername: String = "",
  val credPassword: String = "",
  val credUrl: String = "",
  val credNotes: String = "",
  val wifiSsid: String = "",
  val wifiPassword: String = "",
  val wifiSecurity: String = "WPA",
  val wifiHidden: Boolean = false,
  val pwLength: Int = 24,
  val pwIncludeSymbols: Boolean = true,
  val selectedTtlSeconds: Int = 3600,
  val selectedMaxViews: Int = 1,
  val usePassphrase: Boolean = false,
  val passphrase: String = "",
  val showPassphraseText: Boolean = false,
  val useSplitSecret: Boolean = false,
  val requestBurnReceipt: Boolean = false,
  val localLabel: String = "",
  val selectedAttachments: List<DecodedAttachment> = emptyList(),
  val isSubmitting: Boolean = false,
  val submitStatusLabel: String = "",
  val createErrorBanner: String? = null,
  val generatedSecretId: String? = null,
  val generatedUrlKey: String? = null,
  val generatedShareUrl: String? = null,
  val generatedShareB: String? = null,
  val generatedExpiresAtSec: Long = 0L,
  val lastUsedPassphrase: Boolean = false,
  val copyLinkFeedback: Boolean = false,
  val copyShareBFeedback: Boolean = false,
  val trackedSecrets: List<TrackedSecretItem> = emptyList(),
  val trackerError: String? = null,
  // Reveal state
  val revealLinkInput: String = "",
  val revealUiState: RevealUiState = RevealUiState.Idle,
  val decryptPassphrase: String = "",
  val manualKeyInput: String = "",
  val manualShareBInput: String = "",
  val showDecryptPassphrase: Boolean = false,
  val copiedSecretFeedback: Boolean = false,
  val isCurtainCovered: Boolean = false,
  val autoWipeRemainingSeconds: Int = 0,
  val screenWipedBanner: Boolean = false,
  // Origin confirmation
  val pendingOriginConfirmation: PendingOriginConfirmation? = null,
  // Dead-Drop state
  val dropRequestLabel: String = "",
  val dropRequestTtlSeconds: Int = 86400,
  val isCreatingDrop: Boolean = false,
  val generatedDropUrl: String? = null,
  val generatedDropFingerprint: String? = null,
  val copyDropLinkFeedback: Boolean = false,
  val dropErrorBanner: String? = null,
  val trackedDrops: List<TrackedDropItem> = emptyList(),
  val dropLinkInput: String = "",
  val dropSubmitUiState: DropSubmitUiState = DropSubmitUiState.Idle,
  val dropSubmitText: String = "",
  val dropSubmitAttachments: List<DecodedAttachment> = emptyList(),
  val dropRevealedContent: DecodedSecretContent? = null,
  // Persistent clipboard auto-clear timer
  val clipboardCountdownSeconds: Int = 0,
  val clipboardClearedBanner: Boolean = false,
)

class BurnBinViewModel @JvmOverloads constructor(
  application: Application,
  private val elapsedRealtimeProvider: () -> Long = { SystemClock.elapsedRealtime() },
) : AndroidViewModel(application) {
  companion object {
    const val MAX_PASSPHRASE_ATTEMPTS = 5
    const val CLIPBOARD_CLEAR_SECONDS = 45
    private const val MAX_CHUNKS = 50
    private val manifestJson = Json { ignoreUnknownKeys = true }
  }

  private val prefs = application.getSharedPreferences("burnbin_prefs", Context.MODE_PRIVATE)
  private val clipboardTracker = ClipboardOwnershipTracker()
  private val secureRandom = SecureRandom()
  private val initialAppLockEnabled =
    prefs.getBoolean("app_lock_enabled", false) && canAuthenticateDeviceOrBiometric(application)
  private val appLockController = AppLockController(initialEnabled = initialAppLockEnabled)
  private val initialAppLockSnapshot = appLockController.snapshot()

  private val initialServerUrl =
    runCatching {
      BurnBinApiClient.normalizeAndValidateBaseUrl(
        prefs.getString("server_url", BurnBinApiClient.DEFAULT_SERVER_URL)
          ?: BurnBinApiClient.DEFAULT_SERVER_URL
      )
    }.getOrElse { BurnBinApiClient.DEFAULT_SERVER_URL }

  private val _uiState = MutableStateFlow(
    BurnBinUiState(
      serverUrl = initialServerUrl,
      secureScreenEnabled = prefs.getBoolean("secure_screen", true),
      autoClearClipboardEnabled = prefs.getBoolean("auto_clear_clipboard", true),
      appLockEnabled = initialAppLockSnapshot.enabled,
      isAppLocked = initialAppLockSnapshot.isLocked,
      appLockPromptTrigger = initialAppLockSnapshot.promptTrigger,
      appLockError = initialAppLockSnapshot.errorMessage,
      biometricRevealEnabled = prefs.getBoolean("biometric_reveal", false),
      trackingDisabled = TrackedSecretsStore.isTrackingDisabled(prefs),
      autoWipeScreenSeconds = prefs.getInt("auto_wipe_seconds", 60),
      holdToRevealEnabled = prefs.getBoolean("hold_to_reveal", false),
      trackedSecrets = TrackedSecretsStore.load(prefs),
      trackedDrops = TrackedDropStore.load(prefs),
    )
  )
  val uiState: StateFlow<BurnBinUiState> = _uiState.asStateFlow()

  private var clipboardTimerJob: Job? = null
  private var autoWipeTimerJob: Job? = null
  private var hasStartedAutoWipeTimer: Boolean = false
  private var checkSecretJob: Job? = null
  private var checkDropJob: Job? = null
  private var lastHandledDeepLinkTrigger = -1L
  private var lastHandledSharedTextTrigger = -1L
  private var lastHandledSharedFileTrigger = -1L
  private var isSavingAttachment = false

  init {
    refreshVaultConfig()
  }

  fun selectTab(tab: BurnBinTab) {
    _uiState.update { it.copy(activeTab = tab) }
  }

  fun onStartSavingAttachment() {
    isSavingAttachment = true
  }

  fun onFinishSavingAttachment() {
    isSavingAttachment = false
  }

  private fun applyAppLockSnapshot(snapshot: com.burnbin.app.security.AppLockSnapshot) {
    _uiState.update {
      it.copy(
        appLockEnabled = snapshot.enabled,
        isAppLocked = snapshot.isLocked,
        appLockPromptTrigger = snapshot.promptTrigger,
        appLockError = snapshot.errorMessage,
      )
    }
  }

  fun suppressNextAppLockOnce() {
    appLockController.suppressNextAutoLockOnce()
  }

  fun tryBeginAppLockAutoPrompt(): Boolean = appLockController.tryBeginAutoPrompt()

  fun tryBeginAppLockManualPrompt(): Boolean {
    val started = appLockController.tryBeginManualPrompt()
    if (started) {
      applyAppLockSnapshot(appLockController.snapshot())
    }
    return started
  }

  fun onAppLockUnlockSucceeded() {
    applyAppLockSnapshot(appLockController.onUnlockSucceeded())
  }

  fun onAppLockUnlockFailed(message: String) {
    applyAppLockSnapshot(appLockController.onUnlockFailed(message))
  }

  fun disableAppLockWhenUnavailable() {
    prefs.edit().putBoolean("app_lock_enabled", false).apply()
    applyAppLockSnapshot(appLockController.disableWhenUnavailable())
  }

  fun onAppBackgrounded() {
    val lockSnap = appLockController.onAppBackgrounded()
    applyAppLockSnapshot(lockSnap)
    if (isSavingAttachment) return
    autoWipeTimerJob?.cancel()
    _uiState.update { s ->
      val nextReveal =
        when (val r = s.revealUiState) {
          is RevealUiState.Revealed -> RevealUiState.Idle
          is RevealUiState.PreReveal ->
            r.copy(cachedConsumed = null, isRevealing = false, passphraseError = null)
          else -> r
        }
      s.copy(
        revealUiState = nextReveal,
        decryptPassphrase = "",
        manualKeyInput = if (nextReveal is RevealUiState.PreReveal) "" else s.manualKeyInput,
        manualShareBInput = "",
        isCurtainCovered = false,
        autoWipeRemainingSeconds = 0,
        screenWipedBanner = s.revealUiState is RevealUiState.Revealed,
        dropRevealedContent = null,
      )
    }
  }

  fun onAppResumed() {
    applyAppLockSnapshot(appLockController.onAppForegrounded())
    if (!clipboardTracker.isActive()) return
    val now = elapsedRealtimeProvider()
    if (clipboardTracker.isExpired(now)) {
      clearClipboardIfOwned(getApplication(), clipboardTracker)
      clipboardTimerJob?.cancel()
      _uiState.update {
        it.copy(
          clipboardCountdownSeconds = 0,
          copiedSecretFeedback = false,
          copyLinkFeedback = false,
          copyShareBFeedback = false,
          copyDropLinkFeedback = false,
          clipboardClearedBanner = true,
        )
      }
    } else {
      _uiState.update { it.copy(clipboardCountdownSeconds = clipboardTracker.remainingSeconds(now)) }
    }
  }

  fun refreshVaultConfig() {
    val base = _uiState.value.serverUrl
    viewModelScope.launch {
      BurnBinApiClient.getConfig(base).onSuccess { cfg ->
        _uiState.update { it.copy(vaultConfig = cfg) }
      }
    }
  }

  fun testVaultConnection(candidateUrl: String) {
    val cleanRes = runCatching { BurnBinApiClient.normalizeAndValidateBaseUrl(candidateUrl) }
    val validUrl = cleanRes.getOrNull()
    if (validUrl == null) {
      _uiState.update {
        it.copy(
          connectionTestState = ConnectionTestState.Error(
            cleanRes.exceptionOrNull()?.message ?: "Invalid vault URL."
          )
        )
      }
      return
    }
    _uiState.update { it.copy(connectionTestState = ConnectionTestState.Testing) }
    viewModelScope.launch {
      val healthRes = BurnBinApiClient.getHealth(validUrl)
      val health = healthRes.getOrNull()
      if (health == null) {
        _uiState.update {
          it.copy(
            connectionTestState = ConnectionTestState.Error(
              healthRes.exceptionOrNull()?.message ?: "Could not connect to vault."
            )
          )
        }
        return@launch
      }
      val cfg = BurnBinApiClient.getConfig(validUrl).getOrNull()
      _uiState.update {
        it.copy(
          connectionTestState = ConnectionTestState.Success(health, cfg),
          vaultConfig = if (validUrl == it.serverUrl && cfg != null) cfg else it.vaultConfig,
        )
      }
    }
  }

  fun resetConnectionTestState() {
    _uiState.update { it.copy(connectionTestState = ConnectionTestState.Idle) }
  }

  fun saveSettings(
    newUrl: String,
    secureScreen: Boolean,
    autoClearClipboard: Boolean,
    appLock: Boolean,
    biometricReveal: Boolean,
    disableTracking: Boolean,
    autoWipeSeconds: Int,
    holdToReveal: Boolean,
  ): Result<Unit> {
    val validated =
      runCatching {
        val raw = newUrl.trim().ifEmpty { BurnBinApiClient.DEFAULT_SERVER_URL }
        BurnBinApiClient.normalizeAndValidateBaseUrl(raw)
      }
    val cleaned = validated.getOrElse { return Result.failure(it) }
    val effectiveAppLock = appLock && canAuthenticateDeviceOrBiometric(getApplication())
    val lockSnap = appLockController.setEnabled(effectiveAppLock)
    TrackedSecretsStore.setTrackingDisabled(prefs, disableTracking)
    prefs.edit()
      .putString("server_url", cleaned)
      .putBoolean("secure_screen", secureScreen)
      .putBoolean("auto_clear_clipboard", autoClearClipboard)
      .putBoolean("app_lock_enabled", effectiveAppLock)
      .putBoolean("biometric_reveal", biometricReveal)
      .putInt("auto_wipe_seconds", autoWipeSeconds)
      .putBoolean("hold_to_reveal", holdToReveal)
      .apply()
    _uiState.update {
      it.copy(
        serverUrl = cleaned,
        secureScreenEnabled = secureScreen,
        autoClearClipboardEnabled = autoClearClipboard,
        appLockEnabled = lockSnap.enabled,
        isAppLocked = lockSnap.isLocked,
        appLockPromptTrigger = lockSnap.promptTrigger,
        appLockError = lockSnap.errorMessage,
        biometricRevealEnabled = biometricReveal,
        trackingDisabled = disableTracking,
        autoWipeScreenSeconds = autoWipeSeconds,
        holdToRevealEnabled = holdToReveal,
        connectionTestState = ConnectionTestState.Idle,
      )
    }
    if (!autoClearClipboard) {
      clipboardTimerJob?.cancel()
      clipboardTracker.clear()
      _uiState.update { it.copy(clipboardCountdownSeconds = 0) }
    }
    refreshVaultConfig()
    return Result.success(Unit)
  }

  fun handleDeepLink(url: String?, trigger: Long) {
    if (url.isNullOrBlank() || trigger == lastHandledDeepLinkTrigger) return
    lastHandledDeepLinkTrigger = trigger
    if (url.contains("/drop/", ignoreCase = true)) {
      _uiState.update { it.copy(dropLinkInput = url, activeTab = BurnBinTab.DROP) }
      checkDropLink(url)
    } else {
      _uiState.update { it.copy(revealLinkInput = url, activeTab = BurnBinTab.REVEAL) }
      checkSecretLink(url)
    }
  }

  fun handleSharedText(text: String?, trigger: Long) {
    if (text.isNullOrBlank() || trigger == lastHandledSharedTextTrigger) return
    lastHandledSharedTextTrigger = trigger
    _uiState.update {
      it.copy(
        activeTab = BurnBinTab.CREATE,
        selectedTemplate = SecretTemplate.TEXT,
        secretText = text,
        generatedShareUrl = null,
        generatedSecretId = null,
        generatedUrlKey = null,
        generatedShareB = null,
        createErrorBanner = null,
        copyLinkFeedback = false,
      )
    }
  }

  fun handleSharedFiles(uris: List<Uri>, trigger: Long) {
    if (uris.isEmpty() || trigger == lastHandledSharedFileTrigger) return
    lastHandledSharedFileTrigger = trigger
    _uiState.update {
      it.copy(
        activeTab = BurnBinTab.CREATE,
        generatedShareUrl = null,
        generatedSecretId = null,
        generatedUrlKey = null,
        generatedShareB = null,
        createErrorBanner = null,
        copyLinkFeedback = false,
      )
    }
    attachFilesFromUris(uris)
  }

  // Create form actions
  fun selectTemplate(template: SecretTemplate) {
    _uiState.update { it.copy(selectedTemplate = template, createErrorBanner = null) }
  }

  fun updateSecretText(value: String) {
    _uiState.update { it.copy(secretText = value, createErrorBanner = null) }
  }

  fun updateCredentialFields(username: String, password: String, url: String, notes: String) {
    _uiState.update {
      it.copy(
        credUsername = username,
        credPassword = password,
        credUrl = url,
        credNotes = notes,
        createErrorBanner = null,
      )
    }
  }

  fun updateWifiFields(ssid: String, password: String, security: String, hidden: Boolean) {
    _uiState.update {
      it.copy(
        wifiSsid = ssid,
        wifiPassword = password,
        wifiSecurity = security,
        wifiHidden = hidden,
        createErrorBanner = null,
      )
    }
  }

  fun updatePasswordOptions(length: Int, includeSymbols: Boolean) {
    _uiState.update { it.copy(pwLength = length, pwIncludeSymbols = includeSymbols) }
  }

  fun generateStrongPassword() {
    val s = _uiState.value
    val pw = SecretCrypto.generateStrongPassword(s.pwLength, s.pwIncludeSymbols)
    _uiState.update {
      when (it.selectedTemplate) {
        SecretTemplate.CREDENTIALS -> it.copy(credPassword = pw, createErrorBanner = null)
        SecretTemplate.WIFI -> it.copy(wifiPassword = pw, createErrorBanner = null)
        else -> it.copy(secretText = pw, createErrorBanner = null)
      }
    }
  }

  fun selectTtl(seconds: Int) {
    _uiState.update { it.copy(selectedTtlSeconds = seconds) }
  }

  fun selectMaxViews(views: Int) {
    _uiState.update { it.copy(selectedMaxViews = views) }
  }

  fun toggleUsePassphrase(enabled: Boolean) {
    _uiState.update {
      it.copy(
        usePassphrase = enabled,
        passphrase = if (enabled) it.passphrase else "",
        createErrorBanner = null,
      )
    }
  }

  fun updatePassphrase(value: String) {
    _uiState.update { it.copy(passphrase = value, createErrorBanner = null) }
  }

  fun toggleShowPassphraseText() {
    _uiState.update { it.copy(showPassphraseText = !it.showPassphraseText) }
  }

  fun generateShareablePassphrase() {
    val phrase = SecretCrypto.generateShareablePassphrase()
    _uiState.update { it.copy(passphrase = phrase, showPassphraseText = true, createErrorBanner = null) }
  }

  fun toggleSplitSecret(enabled: Boolean) {
    _uiState.update { it.copy(useSplitSecret = enabled) }
  }

  fun toggleBurnReceipt(enabled: Boolean) {
    _uiState.update { it.copy(requestBurnReceipt = enabled) }
  }

  fun updateLocalLabel(label: String) {
    if (label.length <= 80) {
      _uiState.update { it.copy(localLabel = label) }
    }
  }

  fun attachFilesFromUris(uris: List<Uri>) {
    if (uris.isEmpty()) return
    val appCtx = getApplication<Application>()
    val cfg = _uiState.value.vaultConfig
    val maxTotal =
      if (cfg.features.chunkedUploads) cfg.maxChunkedTotalBytes else cfg.maxAttachmentBytes
    viewModelScope.launch {
      val added = mutableListOf<DecodedAttachment>()
      var errorMsg: String? = null
      withContext(Dispatchers.IO) {
        for (uri in uris) {
          val res = readAttachmentFromUri(appCtx, uri, maxBytes = maxTotal)
          res.onSuccess { added += it }.onFailure { err ->
            errorMsg = err.message ?: "Could not attach selected file."
          }
        }
      }
      _uiState.update { s ->
        val merged = s.selectedAttachments + added
        val totalBytes = merged.sumOf { it.size.toLong() }
        if (totalBytes > maxTotal) {
          s.copy(
            createErrorBanner =
              "Total attachments exceed the vault limit (${com.burnbin.app.security.formatByteSize(maxTotal)})."
          )
        } else {
          s.copy(selectedAttachments = merged, createErrorBanner = errorMsg)
        }
      }
    }
  }

  fun removeAttachmentAt(index: Int) {
    _uiState.update { s ->
      if (index !in s.selectedAttachments.indices) s
      else s.copy(selectedAttachments = s.selectedAttachments.toMutableList().apply { removeAt(index) })
    }
  }

  fun copyGeneratedLink() {
    val shareUrl = _uiState.value.generatedShareUrl ?: return
    copyWithAutoClear("BurnBin Secret Link", shareUrl, isLink = true)
    _uiState.update { it.copy(copyLinkFeedback = true) }
  }

  fun copyGeneratedShareB() {
    val shareB = _uiState.value.generatedShareB ?: return
    copyWithAutoClear("BurnBin Split Key Share B", shareB, isLink = false)
    _uiState.update { it.copy(copyShareBFeedback = true) }
  }

  fun resetCreateForm() {
    _uiState.update {
      it.copy(
        secretText = "",
        credUsername = "",
        credPassword = "",
        credUrl = "",
        credNotes = "",
        wifiSsid = "",
        wifiPassword = "",
        passphrase = "",
        usePassphrase = false,
        showPassphraseText = false,
        useSplitSecret = false,
        requestBurnReceipt = false,
        localLabel = "",
        selectedAttachments = emptyList(),
        generatedShareUrl = null,
        generatedSecretId = null,
        generatedUrlKey = null,
        generatedShareB = null,
        generatedExpiresAtSec = 0L,
        copyLinkFeedback = false,
        copyShareBFeedback = false,
        createErrorBanner = null,
      )
    }
  }

  private fun buildTemplatePayload(s: BurnBinUiState): Triple<String, String, Map<String, String>?> {
    return when (s.selectedTemplate) {
      SecretTemplate.TEXT -> Triple(s.secretText, "text", null)
      SecretTemplate.ENV -> {
        val fields = linkedMapOf<String, String>()
        s.secretText.lines().forEach { line ->
          val clean = line.trim()
          if (clean.isNotEmpty() && !clean.startsWith("#") && clean.contains("=")) {
            val idx = clean.indexOf('=')
            val k = clean.substring(0, idx).trim()
            val v = clean.substring(idx + 1)
            if (k.isNotEmpty()) fields[k] = v
          }
        }
        Triple(s.secretText, "env", fields.ifEmpty { null })
      }
      SecretTemplate.CREDENTIALS -> {
        val fields = linkedMapOf<String, String>()
        if (s.credUsername.isNotBlank()) fields["username"] = s.credUsername
        if (s.credPassword.isNotEmpty()) fields["password"] = s.credPassword
        if (s.credUrl.isNotBlank()) fields["url"] = s.credUrl
        if (s.credNotes.isNotBlank()) fields["notes"] = s.credNotes
        val text = buildString {
          if (s.credUrl.isNotBlank()) appendLine("URL: ${s.credUrl}")
          if (s.credUsername.isNotBlank()) appendLine("Username: ${s.credUsername}")
          if (s.credPassword.isNotEmpty()) appendLine("Password: ${s.credPassword}")
          if (s.credNotes.isNotBlank()) appendLine("Notes: ${s.credNotes}")
        }.trimEnd()
        Triple(text, "credentials", fields.ifEmpty { null })
      }
      SecretTemplate.WIFI -> {
        val fields = linkedMapOf<String, String>()
        fields["ssid"] = s.wifiSsid
        fields["password"] = s.wifiPassword
        fields["security"] = s.wifiSecurity
        fields["hidden"] = s.wifiHidden.toString()
        val esc = { v: String -> v.replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace(":", "\\:") }
        val wifiQr = "WIFI:T:${s.wifiSecurity};S:${esc(s.wifiSsid)};P:${esc(s.wifiPassword)};H:${s.wifiHidden};;"
        Triple(wifiQr, "wifi", fields)
      }
      SecretTemplate.RECOVERY -> {
        val codes = s.secretText.lines().map { it.trim() }.filter { it.isNotEmpty() }
        val fields = codes.mapIndexed { idx, code -> "code_${idx + 1}" to code }.toMap()
        Triple(s.secretText, "recovery", fields.ifEmpty { null })
      }
    }
  }

  fun submitSecret() {
    val s = _uiState.value
    val (rawText, kind, fields) = buildTemplatePayload(s)
    val attachmentsToSend = s.selectedAttachments
    if (rawText.isBlank() && attachmentsToSend.isEmpty()) {
      _uiState.update { it.copy(createErrorBanner = "Please enter a secret message or attach an encrypted file.") }
      return
    }
    val normalizedPass = SecretCrypto.normalizePassphrase(if (s.usePassphrase) s.passphrase else null)
    if (s.usePassphrase && normalizedPass == null) {
      _uiState.update { it.copy(createErrorBanner = "Please enter a passphrase or uncheck passphrase protection.") }
      return
    }

    _uiState.update {
      it.copy(createErrorBanner = null, isSubmitting = true, submitStatusLabel = "Compressing payload...")
    }

    viewModelScope.launch {
      try {
        val cfg = s.vaultConfig
        val payloadBytes =
          withContext(Dispatchers.Default) {
            SecretCrypto.encodePayload(rawText, attachmentsToSend, kind, fields)
          }

        val totalAttBytes = attachmentsToSend.sumOf { it.size }
        val estimatedB64Len = (payloadBytes.size * 4L / 3L) + 128L
        val needsChunking =
          estimatedB64Len > cfg.maxCiphertextChars || totalAttBytes > cfg.maxAttachmentBytes

        if (needsChunking && (!cfg.features.chunkedUploads || payloadBytes.size > cfg.maxChunkedTotalBytes)) {
          _uiState.update {
            it.copy(
              createErrorBanner =
                "Encrypted payload exceeds the vault limit (${com.burnbin.app.security.formatByteSize(cfg.maxChunkedTotalBytes)})."
            )
          }
          return@launch
        }

        _uiState.update {
          it.copy(
            submitStatusLabel =
              if (normalizedPass != null) "Deriving key (600k PBKDF2)..." else "Encrypting locally..."
          )
        }

        var createdId: String
        var expiresAtSec: Long
        var maxViewsResult: Int
        var deleteToken: String
        var statusToken: String
        var rawUrlKey: String

        if (!needsChunking) {
          val encrypted =
            withContext(Dispatchers.Default) {
              SecretCrypto.encryptBytes(payloadBytes, normalizedPass)
            }
          _uiState.update { it.copy(submitStatusLabel = "Uploading to vault...") }
          val created =
            BurnBinApiClient.createSecret(
              baseUrl = s.serverUrl,
              ciphertext = encrypted.ciphertext,
              iv = encrypted.iv,
              salt = encrypted.salt,
              maxViews = s.selectedMaxViews,
              ttlSeconds = s.selectedTtlSeconds,
              receipt = s.requestBurnReceipt,
            ).getOrElse { err ->
              _uiState.update { it.copy(createErrorBanner = err.message ?: "Failed to save secret to vault.") }
              return@launch
            }
          createdId = created.id
          expiresAtSec =
            if (created.expiresAt > 0L) created.expiresAt
            else (System.currentTimeMillis() / 1000L) + s.selectedTtlSeconds
          maxViewsResult = created.maxViews
          deleteToken = created.deleteToken ?: ""
          statusToken = created.statusToken ?: ""
          rawUrlKey = encrypted.urlKey
        } else {
          // Chunked upload flow
          val minChunkSize = ((payloadBytes.size + MAX_CHUNKS - 1) / MAX_CHUNKS).coerceAtLeast(1)
          val chunkSize = maxOf(cfg.chunkSizeBytes.coerceIn(65_536, 524_288), minChunkSize)
          val chunkSlices =
            (0 until payloadBytes.size step chunkSize).map { start ->
              payloadBytes.copyOfRange(start, minOf(start + chunkSize, payloadBytes.size))
            }
          if (chunkSlices.size > MAX_CHUNKS) {
            _uiState.update { it.copy(createErrorBanner = "Payload exceeds maximum $MAX_CHUNKS chunks.") }
            return@launch
          }
          val chunkKeyBytes = ByteArray(32).also { secureRandom.nextBytes(it) }
          val chunkSaltBytes = ByteArray(16).also { secureRandom.nextBytes(it) }
          try {
            val manifestBytes =
              manifestJson.encodeToString(
                ChunkedSecretManifest(
                  chunked = true,
                  format = "bb3",
                  chunkKeyHex = SecretCrypto.buf2hex(chunkKeyBytes),
                  chunkSaltHex = SecretCrypto.buf2hex(chunkSaltBytes),
                  totalChunks = chunkSlices.size,
                  totalBytes = payloadBytes.size,
                )
              ).toByteArray(Charsets.UTF_8)
            val encryptedManifest =
              withContext(Dispatchers.Default) {
                SecretCrypto.encryptBytes(manifestBytes, normalizedPass)
              }
            _uiState.update { it.copy(submitStatusLabel = "Initializing chunked upload...") }
            val initRes =
              BurnBinApiClient.initChunkedSecret(
                baseUrl = s.serverUrl,
                ciphertext = encryptedManifest.ciphertext,
                iv = encryptedManifest.iv,
                salt = encryptedManifest.salt,
                maxViews = s.selectedMaxViews,
                ttlSeconds = s.selectedTtlSeconds,
                totalChunks = chunkSlices.size,
                receipt = s.requestBurnReceipt,
              ).getOrElse { err ->
                _uiState.update { it.copy(createErrorBanner = err.message ?: "Failed to initialize chunked secret.") }
                return@launch
              }

            for ((idx, slice) in chunkSlices.withIndex()) {
              _uiState.update {
                it.copy(submitStatusLabel = "Uploading chunk ${idx + 1}/${chunkSlices.size}...")
              }
              val encChunk =
                withContext(Dispatchers.Default) {
                  SecretCrypto.encryptChunk(chunkKeyBytes, chunkSaltBytes, idx, chunkSlices.size, slice)
                }
              BurnBinApiClient.uploadChunk(
                baseUrl = s.serverUrl,
                secretId = initRes.id,
                index = idx,
                uploadToken = initRes.uploadToken,
                ciphertext = encChunk.ciphertext,
                iv = encChunk.iv,
              ).getOrElse { err ->
                _uiState.update { it.copy(createErrorBanner = err.message ?: "Chunk upload failed.") }
                return@launch
              }
            }
            _uiState.update { it.copy(submitStatusLabel = "Finalizing...") }
            val fin =
              BurnBinApiClient.finalizeChunkedSecret(s.serverUrl, initRes.id, initRes.uploadToken)
                .getOrElse { err ->
                  _uiState.update { it.copy(createErrorBanner = err.message ?: "Failed to finalize secret.") }
                  return@launch
                }
            createdId = initRes.id
            expiresAtSec =
              if (fin.expiresAt > 0L) fin.expiresAt
              else (System.currentTimeMillis() / 1000L) + s.selectedTtlSeconds
            maxViewsResult = fin.maxViews
            deleteToken = initRes.deleteToken ?: ""
            statusToken = initRes.statusToken ?: ""
            rawUrlKey = encryptedManifest.urlKey
          } finally {
            chunkKeyBytes.fill(0)
            chunkSaltBytes.fill(0)
          }
        }

        val cleanServer = s.serverUrl.trim().trimEnd('/')
        val (linkKey, formattedShareB) =
          if (s.useSplitSecret) {
            val (shareA, shareB) = SecretCrypto.splitKey(rawUrlKey)
            shareA to SecretCrypto.formatKeyShare(shareB)
          } else {
            rawUrlKey to null
          }
        val splitSuffix = if (formattedShareB != null) "&split=1" else ""
        val shareUrl = "$cleanServer/secret/$createdId#key=$linkKey$splitSuffix"

        val trackedEntry =
          TrackedSecretItem(
            id = createdId,
            baseUrl = cleanServer,
            label = s.localLabel.trim(),
            createdAtMs = System.currentTimeMillis(),
            expiresAtMs = expiresAtSec * 1000L,
            maxViews = maxViewsResult,
            viewsLeft = maxViewsResult,
            deleteToken = deleteToken,
            statusToken = statusToken,
            receiptOutcome = if (statusToken.isNotEmpty()) "active" else null,
            hasAttachment = attachmentsToSend.isNotEmpty(),
            status = "active",
          )

        var nextTracked = _uiState.value.trackedSecrets
        if (!s.trackingDisabled) {
          nextTracked = listOf(trackedEntry) + nextTracked.filterNot { it.id == createdId }
          TrackedSecretsStore.save(prefs, nextTracked)
        }

        // Immediately clear plaintext secret inputs & passphrase on creation success
        _uiState.update {
          it.copy(
            secretText = "",
            credUsername = "",
            credPassword = "",
            credUrl = "",
            credNotes = "",
            wifiSsid = "",
            wifiPassword = "",
            passphrase = "",
            usePassphrase = false,
            showPassphraseText = false,
            selectedAttachments = emptyList(),
            generatedSecretId = createdId,
            generatedUrlKey = linkKey,
            generatedShareUrl = shareUrl,
            generatedShareB = formattedShareB,
            generatedExpiresAtSec = expiresAtSec,
            lastUsedPassphrase = normalizedPass != null,
            copyLinkFeedback = false,
            copyShareBFeedback = false,
            trackedSecrets = nextTracked,
          )
        }
      } catch (e: Exception) {
        _uiState.update { it.copy(createErrorBanner = "Encryption error: ${e.message ?: "Unknown error"}") }
      } finally {
        _uiState.update { it.copy(isSubmitting = false, submitStatusLabel = "") }
      }
    }
  }

  // Sent secrets tracker actions
  fun checkTrackedSecretStatus(item: TrackedSecretItem) {
    _uiState.update { it.copy(trackerError = null) }
    viewModelScope.launch {
      if (item.statusToken.isNotBlank()) {
        val receiptRes = BurnBinApiClient.getSecretReceipt(item.baseUrl, item.id, item.statusToken)
        val receipt = receiptRes.getOrNull()
        if (receipt != null) {
          _uiState.update { s ->
            val updatedList =
              s.trackedSecrets.map { current ->
                if (current.id != item.id) current
                else {
                  val terminal = receipt.outcome in setOf("consumed", "revoked", "expired")
                  current.copy(
                    status = if (receipt.outcome == "consumed") "burned" else receipt.outcome,
                    receiptOutcome = receipt.outcome,
                    finalizedAtSec = receipt.finalizedAt,
                    viewsLeft = receipt.viewsLeft ?: if (terminal) 0 else current.viewsLeft,
                    expiresAtMs = receipt.expiresAt?.let { it * 1000L } ?: current.expiresAtMs,
                    deleteToken = if (terminal) "" else current.deleteToken,
                  )
                }
              }
            TrackedSecretsStore.save(prefs, updatedList)
            s.copy(trackedSecrets = updatedList)
          }
          return@launch
        }
      }

      val metaRes = BurnBinApiClient.getSecretMeta(item.baseUrl, item.id)
      metaRes
        .onSuccess { meta ->
          _uiState.update { s ->
            val updatedList =
              s.trackedSecrets.map { current ->
                if (current.id == item.id) {
                  current.copy(
                    status = "active",
                    viewsLeft = meta.viewsLeft,
                    expiresAtMs = if (meta.expiresAt > 0L) meta.expiresAt * 1000L else current.expiresAtMs,
                  )
                } else {
                  current
                }
              }
            TrackedSecretsStore.save(prefs, updatedList)
            s.copy(trackedSecrets = updatedList)
          }
        }
        .onFailure { err ->
          if (err is ApiException.NotFound) {
            _uiState.update { s ->
              val updatedList =
                s.trackedSecrets.map { current ->
                  if (current.id == item.id) {
                    current.copy(status = "burned", viewsLeft = 0, deleteToken = "")
                  } else {
                    current
                  }
                }
              TrackedSecretsStore.save(prefs, updatedList)
              s.copy(trackedSecrets = updatedList)
            }
          } else {
            _uiState.update {
              it.copy(trackerError = err.message ?: "Could not check secret status (check network).")
            }
          }
        }
    }
  }

  fun revokeTrackedSecret(item: TrackedSecretItem) {
    _uiState.update { it.copy(trackerError = null) }
    viewModelScope.launch {
      val revokeRes =
        BurnBinApiClient.revokeSecret(
          baseUrl = item.baseUrl,
          secretId = item.id,
          deleteToken = item.deleteToken,
        )
      revokeRes
        .onSuccess {
          _uiState.update { s ->
            val updatedList =
              s.trackedSecrets.map { current ->
                if (current.id == item.id) {
                  current.copy(
                    status = "burned",
                    receiptOutcome = if (current.statusToken.isNotBlank()) "revoked" else current.receiptOutcome,
                    viewsLeft = 0,
                    deleteToken = "",
                  )
                } else {
                  current
                }
              }
            TrackedSecretsStore.save(prefs, updatedList)
            s.copy(trackedSecrets = updatedList)
          }
          Toast.makeText(getApplication(), "Secret burned on server", Toast.LENGTH_SHORT).show()
        }
        .onFailure { err ->
          _uiState.update { it.copy(trackerError = err.message ?: "Failed to burn secret.") }
        }
    }
  }

  fun dismissTrackedSecret(id: String) {
    _uiState.update { s ->
      val updatedList = s.trackedSecrets.filterNot { it.id == id }
      TrackedSecretsStore.save(prefs, updatedList)
      s.copy(trackedSecrets = updatedList)
    }
  }

  fun clearAllTrackedSecrets() {
    TrackedSecretsStore.clearAll(prefs)
    _uiState.update { it.copy(trackedSecrets = emptyList(), trackerError = null) }
  }

  // Reveal actions
  fun openGeneratedInReveal() {
    val shareUrl = _uiState.value.generatedShareUrl ?: return
    _uiState.update { it.copy(revealLinkInput = shareUrl, activeTab = BurnBinTab.REVEAL) }
    checkSecretLink(shareUrl)
  }

  fun switchToCreateFromReveal() {
    autoWipeTimerJob?.cancel()
    _uiState.update {
      it.copy(
        revealLinkInput = "",
        revealUiState = RevealUiState.Idle,
        decryptPassphrase = "",
        manualKeyInput = "",
        manualShareBInput = "",
        isCurtainCovered = false,
        autoWipeRemainingSeconds = 0,
        screenWipedBanner = false,
        activeTab = BurnBinTab.CREATE,
      )
    }
  }

  fun updateRevealLinkInput(url: String) {
    _uiState.update { s ->
      // Preserve PreReveal if cachedConsumed is held unless user explicitly clears
      val hasCached = (s.revealUiState as? RevealUiState.PreReveal)?.cachedConsumed != null
      val nextState =
        if (hasCached || s.revealUiState is RevealUiState.Idle) s.revealUiState
        else RevealUiState.Idle
      s.copy(revealLinkInput = url, revealUiState = nextState, screenWipedBanner = false)
    }
  }

  fun updateManualKeyInput(value: String) {
    _uiState.update { s ->
      val nextReveal =
        if (s.revealUiState is RevealUiState.PreReveal && !s.revealUiState.passphraseError.isNullOrBlank()) {
          s.revealUiState.copy(passphraseError = null)
        } else {
          s.revealUiState
        }
      s.copy(manualKeyInput = value.trim(), revealUiState = nextReveal)
    }
  }

  fun updateManualShareBInput(value: String) {
    _uiState.update { s ->
      val nextReveal =
        if (s.revealUiState is RevealUiState.PreReveal && !s.revealUiState.passphraseError.isNullOrBlank()) {
          s.revealUiState.copy(passphraseError = null)
        } else {
          s.revealUiState
        }
      s.copy(manualShareBInput = value.trim(), revealUiState = nextReveal)
    }
  }

  fun updateDecryptPassphrase(value: String) {
    _uiState.update { s ->
      val nextReveal =
        if (s.revealUiState is RevealUiState.PreReveal && !s.revealUiState.passphraseError.isNullOrBlank()) {
          s.revealUiState.copy(passphraseError = null)
        } else {
          s.revealUiState
        }
      s.copy(decryptPassphrase = value, revealUiState = nextReveal)
    }
  }

  fun toggleShowDecryptPassphrase() {
    _uiState.update { it.copy(showDecryptPassphrase = !it.showDecryptPassphrase) }
  }

  fun setCurtainCovered(covered: Boolean) {
    _uiState.update { it.copy(isCurtainCovered = covered) }
    if (!covered && _uiState.value.revealUiState is RevealUiState.Revealed && !hasStartedAutoWipeTimer) {
      startAutoWipeScreenTimer()
    }
  }

  fun clearRevealState(wipeActiveTimerClipboard: Boolean = false) {
    autoWipeTimerJob?.cancel()
    autoWipeTimerJob = null
    hasStartedAutoWipeTimer = false
    if (wipeActiveTimerClipboard && clipboardTracker.isActive()) {
      clearClipboardIfOwned(getApplication(), clipboardTracker)
      clipboardTimerJob?.cancel()
    }
    _uiState.update {
      it.copy(
        revealLinkInput = "",
        decryptPassphrase = "",
        manualKeyInput = "",
        manualShareBInput = "",
        revealUiState = RevealUiState.Idle,
        copiedSecretFeedback = false,
        isCurtainCovered = false,
        autoWipeRemainingSeconds = 0,
        screenWipedBanner = false,
        clipboardCountdownSeconds = if (wipeActiveTimerClipboard) 0 else it.clipboardCountdownSeconds,
        clipboardClearedBanner = false,
      )
    }
  }

  private fun normalizedOriginOrNull(url: String): String? =
    runCatching { BurnBinApiClient.normalizeAndValidateBaseUrl(url) }.getOrNull()

  fun checkSecretLink(rawUrl: String, bypassOriginCheck: Boolean = false) {
    val parsedRes = SecretCrypto.parseSecretLink(rawUrl, _uiState.value.serverUrl)
    val parsed = parsedRes.getOrElse { err ->
      _uiState.update { it.copy(revealUiState = RevealUiState.Error(err.message ?: "Invalid BurnBin link.")) }
      return
    }

    val linkOrigin = normalizedOriginOrNull(parsed.baseUrl)
    val configuredOrigin = normalizedOriginOrNull(_uiState.value.serverUrl) ?: _uiState.value.serverUrl
    if (linkOrigin == null) {
      _uiState.update {
        it.copy(revealUiState = RevealUiState.Error("Blocked link with insecure or invalid server URL."))
      }
      return
    }
    if (!bypassOriginCheck && !linkOrigin.equals(configuredOrigin, ignoreCase = true)) {
      _uiState.update {
        it.copy(
          pendingOriginConfirmation =
            PendingOriginConfirmation(
              rawUrl = rawUrl,
              parsedOrigin = linkOrigin,
              configuredOrigin = configuredOrigin,
              isDrop = false,
            )
        )
      }
      return
    }

    val effectiveParsed = parsed.copy(baseUrl = linkOrigin)
    checkSecretJob?.cancel()
    _uiState.update {
      it.copy(
        revealUiState = RevealUiState.CheckingVault,
        decryptPassphrase = "",
        manualKeyInput = effectiveParsed.urlKey ?: "",
        manualShareBInput = "",
        copiedSecretFeedback = false,
        screenWipedBanner = false,
      )
    }
    checkSecretJob =
      viewModelScope.launch {
        val metaRes = BurnBinApiClient.getSecretMeta(effectiveParsed.baseUrl, effectiveParsed.secretId)
        metaRes
          .onSuccess { meta ->
            _uiState.update {
              it.copy(revealUiState = RevealUiState.PreReveal(parsedLink = effectiveParsed, meta = meta))
            }
          }
          .onFailure { err ->
            _uiState.update {
              it.copy(
                revealUiState = RevealUiState.Error(
                  err.message ?: "This secret does not exist, has expired, or has already been burned."
                )
              )
            }
          }
      }
  }

  fun confirmOriginAndProceed(useLinkOrigin: Boolean) {
    val pending = _uiState.value.pendingOriginConfirmation ?: return
    _uiState.update { it.copy(pendingOriginConfirmation = null) }
    val targetUrl =
      if (useLinkOrigin) {
        pending.rawUrl
      } else {
        pending.rawUrl.replace(pending.parsedOrigin, pending.configuredOrigin, ignoreCase = true)
      }
    if (pending.isDrop) {
      checkDropLink(targetUrl, bypassOriginCheck = true)
    } else {
      checkSecretLink(targetUrl, bypassOriginCheck = true)
    }
  }

  fun dismissOriginConfirmation() {
    _uiState.update { it.copy(pendingOriginConfirmation = null) }
  }

  fun revealCurrentSecret(uiContext: Context) {
    val state = _uiState.value.revealUiState as? RevealUiState.PreReveal ?: return
    if (state.isRevealing) return

    val effectiveShareA =
      if (!state.parsedLink.urlKey.isNullOrBlank()) state.parsedLink.urlKey else _uiState.value.manualKeyInput.trim()

    if (effectiveShareA.isBlank() || !effectiveShareA.matches(Regex("^[a-fA-F0-9]{64}$"))) {
      _uiState.update {
        it.copy(
          revealUiState = state.copy(
            passphraseError = "Missing or invalid decryption key. Please enter a valid 64-character hexadecimal key."
          )
        )
      }
      return
    }

    val effectiveKey =
      if (state.parsedLink.isSplit) {
        val shareB = _uiState.value.manualShareBInput.trim()
        if (shareB.isBlank()) {
          _uiState.update {
            it.copy(
              revealUiState = state.copy(
                passphraseError = "This secret uses 2-Channel Split-Secret mode. Paste Key Share B to unlock."
              )
            )
          }
          return
        }
        try {
          SecretCrypto.combineKeyShares(effectiveShareA, shareB)
        } catch (e: Exception) {
          _uiState.update {
            it.copy(revealUiState = state.copy(passphraseError = e.message ?: "Invalid Key Share B."))
          }
          return
        }
      } else {
        effectiveShareA
      }

    val pass =
      if (state.meta.requiresPassphrase) {
        SecretCrypto.normalizePassphrase(_uiState.value.decryptPassphrase)
      } else {
        null
      }
    if (state.meta.requiresPassphrase && pass == null) {
      _uiState.update {
        it.copy(revealUiState = state.copy(passphraseError = "Please enter the passphrase to unlock this secret."))
      }
      return
    }

    // Lock isRevealing BEFORE BiometricPrompt so double-taps cannot double-trigger
    _uiState.update {
      val current = it.revealUiState as? RevealUiState.PreReveal ?: state
      it.copy(revealUiState = current.copy(isRevealing = true, passphraseError = null))
    }

    val executeConsumeAndDecrypt: () -> Unit = {
      viewModelScope.launch {
        val currentPre = _uiState.value.revealUiState as? RevealUiState.PreReveal ?: state
        val payload =
          if (currentPre.cachedConsumed != null) {
            currentPre.cachedConsumed
          } else {
            val res =
              BurnBinApiClient.consumeSecret(
                baseUrl = currentPre.parsedLink.baseUrl,
                secretId = currentPre.parsedLink.secretId,
              )
            val consumed = res.getOrNull()
            if (consumed == null) {
              _uiState.update {
                it.copy(
                  revealUiState = RevealUiState.Error(
                    res.exceptionOrNull()?.message
                      ?: "This secret could not be retrieved. It may have just been burned or expired."
                  )
                )
              }
              return@launch
            }
            consumed
          }

        try {
          _uiState.update { s ->
            val pre = s.revealUiState as? RevealUiState.PreReveal
            if (pre != null) s.copy(revealUiState = pre.copy(revealStatusLabel = "Decrypting locally...")) else s
          }
          val decoded =
            if (!payload.chunked) {
              withContext(Dispatchers.Default) {
                val plainBytes =
                  SecretCrypto.decryptBytes(
                    ciphertextB64 = payload.ciphertext,
                    ivCombined = payload.iv,
                    saltHex = payload.salt,
                    urlKeyHex = effectiveKey,
                    passphrase = pass,
                  )
                SecretCrypto.decodePayload(plainBytes)
              }
            } else {
              val manifestBytes =
                withContext(Dispatchers.Default) {
                  SecretCrypto.decryptBytes(
                    ciphertextB64 = payload.ciphertext,
                    ivCombined = payload.iv,
                    saltHex = payload.salt,
                    urlKeyHex = effectiveKey,
                    passphrase = pass,
                  )
                }
              val manifest = manifestJson.decodeFromString<ChunkedSecretManifest>(String(manifestBytes, Charsets.UTF_8))
              val chunkReadToken = payload.chunkReadToken
                ?: throw EnvelopeFormatException("Missing chunk read token from server.")
              val chunkKeyBytes = SecretCrypto.hex2buf(manifest.chunkKeyHex)
              val chunkSaltBytes = SecretCrypto.hex2buf(manifest.chunkSaltHex)
              val assembled = ByteArrayOutputStream()
              val maxBytes = _uiState.value.vaultConfig.maxChunkedTotalBytes
              try {
                for (idx in 0 until manifest.totalChunks) {
                  _uiState.update { s ->
                    val pre = s.revealUiState as? RevealUiState.PreReveal
                    if (pre != null) {
                      s.copy(revealUiState = pre.copy(revealStatusLabel = "Downloading chunk ${idx + 1}/${manifest.totalChunks}..."))
                    } else {
                      s
                    }
                  }
                  val chunkResp =
                    BurnBinApiClient.downloadChunk(
                      baseUrl = currentPre.parsedLink.baseUrl,
                      secretId = currentPre.parsedLink.secretId,
                      index = idx,
                      chunkReadToken = chunkReadToken,
                    ).getOrThrow()
                  val decryptedChunk =
                    withContext(Dispatchers.Default) {
                      SecretCrypto.decryptChunk(
                        chunkKeyBytes = chunkKeyBytes,
                        chunkSaltBytes = chunkSaltBytes,
                        index = idx,
                        totalChunks = manifest.totalChunks,
                        ciphertextB64 = chunkResp.ciphertext,
                        ivHex = chunkResp.iv,
                      )
                    }
                  if (assembled.size() + decryptedChunk.size > maxBytes) {
                    throw EnvelopeFormatException("Assembled chunked payload exceeds vault limit.")
                  }
                  assembled.write(decryptedChunk)
                }
                BurnBinApiClient.completeChunkedDownload(
                  baseUrl = currentPre.parsedLink.baseUrl,
                  secretId = currentPre.parsedLink.secretId,
                  chunkReadToken = chunkReadToken,
                )
                withContext(Dispatchers.Default) {
                  SecretCrypto.decodePayload(assembled.toByteArray())
                }
              } finally {
                chunkKeyBytes.fill(0)
                chunkSaltBytes.fill(0)
              }
            }

          val holdCurtain = _uiState.value.holdToRevealEnabled
          hasStartedAutoWipeTimer = false
          _uiState.update {
            it.copy(
              decryptPassphrase = "",
              manualKeyInput = "",
              manualShareBInput = "",
              isCurtainCovered = holdCurtain,
              autoWipeRemainingSeconds = 0,
              revealUiState = RevealUiState.Revealed(
                plaintext = decoded.text,
                attachment = decoded.attachment,
                attachments = decoded.attachments,
                kind = decoded.kind,
                fields = decoded.fields,
                burned = payload.burned,
                viewsLeft = payload.viewsLeft,
              ),
            )
          }
          if (!holdCurtain) {
            startAutoWipeScreenTimer()
          }
        } catch (e: InvalidPassphraseException) {
          val nextAttempts = currentPre.failedPassphraseAttempts + 1
          if (nextAttempts >= MAX_PASSPHRASE_ATTEMPTS) {
            _uiState.update {
              it.copy(
                decryptPassphrase = "",
                revealUiState = RevealUiState.Error(
                  "Maximum attempts reached ($MAX_PASSPHRASE_ATTEMPTS of $MAX_PASSPHRASE_ATTEMPTS). Encrypted payload has been permanently wiped from device memory."
                ),
              )
            }
          } else {
            val errorText =
              if (nextAttempts == MAX_PASSPHRASE_ATTEMPTS - 1) {
                "Final attempt ($nextAttempts of $MAX_PASSPHRASE_ATTEMPTS) — one more wrong passphrase permanently wipes this secret from memory."
              } else {
                "Incorrect passphrase (attempt $nextAttempts of $MAX_PASSPHRASE_ATTEMPTS). Check spelling and try again."
              }
            _uiState.update {
              it.copy(
                revealUiState = currentPre.copy(
                  cachedConsumed = payload,
                  isRevealing = false,
                  failedPassphraseAttempts = nextAttempts,
                  passphraseError = errorText,
                )
              )
            }
          }
        } catch (e: InvalidKeyException) {
          _uiState.update {
            it.copy(
              manualKeyInput = effectiveShareA,
              revealUiState = currentPre.copy(
                parsedLink = currentPre.parsedLink.copy(urlKey = null),
                cachedConsumed = payload,
                isRevealing = false,
                passphraseError = e.message ?: "Decryption failed: Invalid or corrupted key in link.",
              ),
            )
          }
        } catch (e: EnvelopeFormatException) {
          _uiState.update {
            it.copy(
              revealUiState = RevealUiState.Error(
                e.message ?: "Corrupted or tampered encryption envelope."
              )
            )
          }
        } catch (e: Exception) {
          _uiState.update {
            it.copy(
              revealUiState = currentPre.copy(
                cachedConsumed = payload,
                isRevealing = false,
                passphraseError = e.message ?: "Failed to decrypt secret.",
              )
            )
          }
        }
      }
    }

    if (_uiState.value.biometricRevealEnabled && state.cachedConsumed == null) {
      appLockController.onRevealPromptStarted()
      authenticateForReveal(
        context = uiContext,
        onSuccess = {
          appLockController.onRevealPromptFinished()
          executeConsumeAndDecrypt()
        },
        onErrorOrCancel = { errMsg ->
          appLockController.onRevealPromptFinished()
          _uiState.update { s ->
            val currentPre = s.revealUiState as? RevealUiState.PreReveal ?: state
            s.copy(revealUiState = currentPre.copy(isRevealing = false, passphraseError = errMsg))
          }
        },
      )
    } else {
      executeConsumeAndDecrypt()
    }
  }

  private fun startAutoWipeScreenTimer() {
    autoWipeTimerJob?.cancel()
    hasStartedAutoWipeTimer = true
    val wipeSec = _uiState.value.autoWipeScreenSeconds
    if (wipeSec <= 0) {
      _uiState.update { it.copy(autoWipeRemainingSeconds = 0) }
      return
    }
    val deadline = elapsedRealtimeProvider() + wipeSec * 1000L
    autoWipeTimerJob =
      viewModelScope.launch {
        while (true) {
          val remMs = deadline - elapsedRealtimeProvider()
          if (remMs <= 0L) {
            _uiState.update {
              it.copy(
                revealUiState = RevealUiState.Idle,
                autoWipeRemainingSeconds = 0,
                isCurtainCovered = false,
                screenWipedBanner = true,
              )
            }
            break
          }
          val remSec = ((remMs + 999L) / 1000L).toInt()
          _uiState.update { it.copy(autoWipeRemainingSeconds = remSec) }
          delay(1_000L)
        }
      }
  }

  // Persistent wall-clock clipboard auto-clear (applied to BOTH secrets and copied links)
  fun copyRevealedSecret(plaintext: String) {
    copyWithAutoClear("Decrypted Secret", plaintext, isLink = false)
    _uiState.update { it.copy(copiedSecretFeedback = true) }
  }

  private fun copyWithAutoClear(label: String, text: String, isLink: Boolean) {
    val appCtx = getApplication<Application>()
    copyToClipboard(appCtx, label, text, sensitive = true)
    _uiState.update { it.copy(clipboardClearedBanner = false) }
    clipboardTimerJob?.cancel()
    if (_uiState.value.autoClearClipboardEnabled) {
      val now = elapsedRealtimeProvider()
      clipboardTracker.recordCopy(text, now, CLIPBOARD_CLEAR_SECONDS * 1000L)
      clipboardTimerJob =
        viewModelScope.launch {
          while (true) {
            val curNow = elapsedRealtimeProvider()
            if (clipboardTracker.isExpired(curNow)) {
              clearClipboardIfOwned(appCtx, clipboardTracker)
              _uiState.update {
                it.copy(
                  clipboardCountdownSeconds = 0,
                  copiedSecretFeedback = false,
                  copyLinkFeedback = false,
                  copyShareBFeedback = false,
                  copyDropLinkFeedback = false,
                  clipboardClearedBanner = !isLink || it.clipboardClearedBanner,
                )
              }
              break
            }
            val remSec = clipboardTracker.remainingSeconds(curNow)
            _uiState.update { it.copy(clipboardCountdownSeconds = remSec) }
            delay(1_000L)
          }
        }
    }
  }

  fun clearClipboardNow() {
    clipboardTimerJob?.cancel()
    clearClipboardIfOwned(getApplication(), clipboardTracker)
    _uiState.update {
      it.copy(
        clipboardCountdownSeconds = 0,
        copiedSecretFeedback = false,
        copyLinkFeedback = false,
        copyShareBFeedback = false,
        copyDropLinkFeedback = false,
        clipboardClearedBanner = true,
      )
    }
  }

  // Dead-Drop actions
  fun updateDropRequestLabel(label: String) {
    if (label.length <= 80) _uiState.update { it.copy(dropRequestLabel = label) }
  }

  fun selectDropRequestTtl(ttlSeconds: Int) {
    _uiState.update { it.copy(dropRequestTtlSeconds = ttlSeconds) }
  }

  fun createDeadDrop() {
    val s = _uiState.value
    _uiState.update { it.copy(isCreatingDrop = true, dropErrorBanner = null) }
    viewModelScope.launch {
      try {
        val kp = withContext(Dispatchers.Default) { SecretCrypto.generateDropKeyPair() }
        val res = BurnBinApiClient.createDrop(s.serverUrl, kp.fingerprintHex, s.dropRequestTtlSeconds)
        val created =
          res.getOrElse { err ->
            _uiState.update { it.copy(dropErrorBanner = err.message ?: "Failed to create Dead-Drop.") }
            return@launch
          }
        val cleanServer = s.serverUrl.trim().trimEnd('/')
        val shareUrl = "$cleanServer/drop/${created.id}#pub=${kp.publicKeyB64u}&wt=${created.writeToken}"
        val expiresAtMs =
          if (created.expiresAt > 0L) created.expiresAt * 1000L
          else System.currentTimeMillis() + s.dropRequestTtlSeconds * 1000L

        val entry =
          TrackedDropItem(
            id = created.id,
            baseUrl = cleanServer,
            label = s.dropRequestLabel.trim(),
            publicKeyB64u = kp.publicKeyB64u,
            privateKeyPkcs8B64u = kp.privateKeyPkcs8B64u,
            fingerprintHex = kp.fingerprintHex,
            readToken = created.readToken,
            writeToken = created.writeToken,
            createdAtMs = System.currentTimeMillis(),
            expiresAtMs = expiresAtMs,
            status = "open",
          )
        val updatedDrops = listOf(entry) + _uiState.value.trackedDrops.filterNot { it.id == created.id }
        TrackedDropStore.save(prefs, updatedDrops)

        _uiState.update {
          it.copy(
            dropRequestLabel = "",
            generatedDropUrl = shareUrl,
            generatedDropFingerprint = kp.fingerprintHex,
            copyDropLinkFeedback = false,
            trackedDrops = updatedDrops,
          )
        }
      } catch (e: Exception) {
        _uiState.update { it.copy(dropErrorBanner = e.message ?: "Failed to generate Dead-Drop keys.") }
      } finally {
        _uiState.update { it.copy(isCreatingDrop = false) }
      }
    }
  }

  fun copyGeneratedDropUrl() {
    val url = _uiState.value.generatedDropUrl ?: return
    copyWithAutoClear("BurnBin Dead-Drop Link", url, isLink = true)
    _uiState.update { it.copy(copyDropLinkFeedback = true) }
  }

  fun clearGeneratedDrop() {
    _uiState.update {
      it.copy(generatedDropUrl = null, generatedDropFingerprint = null, copyDropLinkFeedback = false)
    }
  }

  fun checkDropStatusAndConsume(item: TrackedDropItem) {
    _uiState.update { it.copy(dropErrorBanner = null) }
    viewModelScope.launch {
      val metaRes = BurnBinApiClient.getDropMeta(item.baseUrl, item.id)
      val meta = metaRes.getOrNull()
      if (meta == null) {
        val err = metaRes.exceptionOrNull()
        if (err is ApiException.NotFound) {
          _uiState.update { s ->
            val updated =
              s.trackedDrops.map {
                if (it.id == item.id) it.copy(status = "expired", privateKeyPkcs8B64u = "", readToken = "") else it
              }
            TrackedDropStore.save(prefs, updated)
            s.copy(trackedDrops = updated)
          }
        } else {
          _uiState.update { it.copy(dropErrorBanner = err?.message ?: "Failed to check Dead-Drop.") }
        }
        return@launch
      }

      if (meta.status != "filled") {
        _uiState.update { s ->
          val updated = s.trackedDrops.map { if (it.id == item.id) it.copy(status = meta.status) else it }
          TrackedDropStore.save(prefs, updated)
          s.copy(trackedDrops = updated)
        }
        Toast.makeText(getApplication(), "Dead-Drop is still waiting for sender", Toast.LENGTH_SHORT).show()
        return@launch
      }

      val consumed =
        BurnBinApiClient.consumeDrop(item.baseUrl, item.id, item.readToken).getOrElse { err ->
          _uiState.update { it.copy(dropErrorBanner = err.message ?: "Failed to retrieve Dead-Drop.") }
          return@launch
        }
      try {
        val decoded =
          withContext(Dispatchers.Default) {
            val plain =
              SecretCrypto.decryptFromDrop(
                dropId = item.id,
                recipientPubB64u = item.publicKeyB64u,
                recipientPrivPkcs8B64u = item.privateKeyPkcs8B64u,
                ephemeralPubB64u = consumed.ephemeralPub,
                ciphertextB64 = consumed.ciphertext,
                ivString = consumed.iv,
              )
            SecretCrypto.decodePayload(plain)
          }
        _uiState.update { s ->
          val updated =
            s.trackedDrops.map {
              if (it.id == item.id) {
                it.copy(status = "consumed", privateKeyPkcs8B64u = "", readToken = "", writeToken = "")
              } else {
                it
              }
            }
          TrackedDropStore.save(prefs, updated)
          s.copy(trackedDrops = updated, dropRevealedContent = decoded)
        }
      } catch (e: Exception) {
        _uiState.update { it.copy(dropErrorBanner = e.message ?: "Dead-Drop decryption failed.") }
      }
    }
  }

  fun revokeTrackedDrop(item: TrackedDropItem) {
    _uiState.update { it.copy(dropErrorBanner = null) }
    viewModelScope.launch {
      BurnBinApiClient.revokeDrop(item.baseUrl, item.id, item.readToken)
        .onSuccess {
          _uiState.update { s ->
            val updated =
              s.trackedDrops.map {
                if (it.id == item.id) {
                  it.copy(status = "revoked", privateKeyPkcs8B64u = "", readToken = "", writeToken = "")
                } else {
                  it
                }
              }
            TrackedDropStore.save(prefs, updated)
            s.copy(trackedDrops = updated)
          }
        }
        .onFailure { err ->
          _uiState.update { it.copy(dropErrorBanner = err.message ?: "Failed to revoke Dead-Drop.") }
        }
    }
  }

  fun dismissTrackedDrop(id: String) {
    _uiState.update { s ->
      val updated = s.trackedDrops.filterNot { it.id == id }
      TrackedDropStore.save(prefs, updated)
      s.copy(trackedDrops = updated)
    }
  }

  fun clearAllTrackedDrops() {
    TrackedDropStore.clearAll(prefs)
    _uiState.update { it.copy(trackedDrops = emptyList(), dropErrorBanner = null) }
  }

  fun clearDropRevealed() {
    _uiState.update { it.copy(dropRevealedContent = null) }
  }

  fun updateDropLinkInput(input: String) {
    _uiState.update { it.copy(dropLinkInput = input) }
  }

  fun updateDropSubmitText(text: String) {
    _uiState.update { it.copy(dropSubmitText = text) }
  }

  fun attachFilesToDropFromUris(uris: List<Uri>) {
    if (uris.isEmpty()) return
    val appCtx = getApplication<Application>()
    val maxBytes = _uiState.value.vaultConfig.maxAttachmentBytes
    viewModelScope.launch {
      val added = mutableListOf<DecodedAttachment>()
      var errMsg: String? = null
      withContext(Dispatchers.IO) {
        for (uri in uris) {
          readAttachmentFromUri(appCtx, uri, maxBytes)
            .onSuccess { added += it }
            .onFailure { errMsg = it.message }
        }
      }
      _uiState.update { s ->
        val merged = s.dropSubmitAttachments + added
        if (merged.sumOf { it.size } > maxBytes) {
          s.copy(dropErrorBanner = "Drop attachments exceed ${com.burnbin.app.security.formatByteSize(maxBytes)}.")
        } else {
          s.copy(dropSubmitAttachments = merged, dropErrorBanner = errMsg)
        }
      }
    }
  }

  fun removeDropAttachmentAt(index: Int) {
    _uiState.update { s ->
      if (index !in s.dropSubmitAttachments.indices) s
      else s.copy(dropSubmitAttachments = s.dropSubmitAttachments.toMutableList().apply { removeAt(index) })
    }
  }

  fun checkDropLink(rawUrl: String, bypassOriginCheck: Boolean = false) {
    val parsed =
      SecretCrypto.parseDropLink(rawUrl, _uiState.value.serverUrl).getOrElse { err ->
        _uiState.update { it.copy(dropSubmitUiState = DropSubmitUiState.Error(err.message ?: "Invalid Drop link.")) }
        return
      }
    val linkOrigin = normalizedOriginOrNull(parsed.baseUrl)
    val configuredOrigin = normalizedOriginOrNull(_uiState.value.serverUrl) ?: _uiState.value.serverUrl
    if (linkOrigin == null) {
      _uiState.update { it.copy(dropSubmitUiState = DropSubmitUiState.Error("Blocked insecure Drop URL.")) }
      return
    }
    if (!bypassOriginCheck && !linkOrigin.equals(configuredOrigin, ignoreCase = true)) {
      _uiState.update {
        it.copy(
          pendingOriginConfirmation =
            PendingOriginConfirmation(
              rawUrl = rawUrl,
              parsedOrigin = linkOrigin,
              configuredOrigin = configuredOrigin,
              isDrop = true,
            )
        )
      }
      return
    }
    val effective = parsed.copy(baseUrl = linkOrigin)
    if (effective.publicKeyB64u.isNullOrBlank() || effective.writeToken.isNullOrBlank()) {
      _uiState.update {
        it.copy(dropSubmitUiState = DropSubmitUiState.Error("Drop link is missing #pub or #wt parameters."))
      }
      return
    }
    checkDropJob?.cancel()
    _uiState.update { it.copy(dropSubmitUiState = DropSubmitUiState.Checking) }
    checkDropJob =
      viewModelScope.launch {
        val meta =
          BurnBinApiClient.getDropMeta(effective.baseUrl, effective.dropId).getOrElse { err ->
            _uiState.update {
              it.copy(dropSubmitUiState = DropSubmitUiState.Error(err.message ?: "Dead-Drop unavailable."))
            }
            return@launch
          }
        if (meta.status != "open") {
          _uiState.update {
            it.copy(dropSubmitUiState = DropSubmitUiState.Error("This Dead-Drop has already been filled."))
          }
          return@launch
        }
        val fpMatches =
          runCatching {
            SecretCrypto.computePubFingerprint(effective.publicKeyB64u) == meta.pubFingerprint.lowercase()
          }.getOrDefault(false)
        if (!fpMatches) {
          _uiState.update {
            it.copy(
              dropSubmitUiState = DropSubmitUiState.Error(
                "Public key fingerprint mismatch! Link may have been tampered with."
              )
            )
          }
          return@launch
        }
        _uiState.update {
          it.copy(
            dropSubmitUiState = DropSubmitUiState.Ready(
              parsedLink = effective,
              meta = meta,
              fingerprintVerified = true,
            )
          )
        }
      }
  }

  fun submitToDrop() {
    val s = _uiState.value
    val ready = s.dropSubmitUiState as? DropSubmitUiState.Ready ?: return
    if (ready.isSubmitting) return
    val text = s.dropSubmitText
    val atts = s.dropSubmitAttachments
    if (text.isBlank() && atts.isEmpty()) {
      _uiState.update { it.copy(dropSubmitUiState = ready.copy(error = "Enter a secret or attach a file.")) }
      return
    }
    val pub = ready.parsedLink.publicKeyB64u ?: return
    val wt = ready.parsedLink.writeToken ?: return
    _uiState.update { it.copy(dropSubmitUiState = ready.copy(isSubmitting = true, error = null)) }
    viewModelScope.launch {
      try {
        val encrypted =
          withContext(Dispatchers.Default) {
            val payload = SecretCrypto.encodePayload(text, atts)
            SecretCrypto.encryptForDrop(ready.parsedLink.dropId, pub, payload)
          }
        BurnBinApiClient.submitDrop(
          baseUrl = ready.parsedLink.baseUrl,
          dropId = ready.parsedLink.dropId,
          writeToken = wt,
          ciphertext = encrypted.ciphertext,
          iv = encrypted.iv,
          ephemeralPub = encrypted.ephemeralPub,
        ).getOrElse { err ->
          _uiState.update {
            it.copy(dropSubmitUiState = ready.copy(isSubmitting = false, error = err.message ?: "Drop failed."))
          }
          return@launch
        }
        _uiState.update {
          it.copy(
            dropSubmitText = "",
            dropSubmitAttachments = emptyList(),
            dropLinkInput = "",
            dropSubmitUiState = DropSubmitUiState.Submitted(ready.parsedLink.dropId),
          )
        }
      } catch (e: Exception) {
        _uiState.update {
          it.copy(dropSubmitUiState = ready.copy(isSubmitting = false, error = e.message ?: "Encryption error."))
        }
      }
    }
  }

  fun resetDropSubmit() {
    _uiState.update {
      it.copy(dropSubmitUiState = DropSubmitUiState.Idle, dropSubmitText = "", dropSubmitAttachments = emptyList())
    }
  }
}
