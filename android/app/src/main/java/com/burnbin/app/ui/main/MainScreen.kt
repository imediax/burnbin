package com.burnbin.app.ui.main

import android.net.Uri
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.burnbin.app.security.authenticateForAppUnlock
import com.burnbin.app.security.canAuthenticateDeviceOrBiometric
import com.burnbin.app.security.isChangingConfigurations
import com.burnbin.app.theme.AccentDarkText
import com.burnbin.app.theme.AccentPrimary
import com.burnbin.app.theme.BgPrimary
import com.burnbin.app.theme.BgSurface
import com.burnbin.app.theme.BurnBinTheme
import com.burnbin.app.theme.TextPrimary
import com.burnbin.app.theme.TextSecondary
import com.burnbin.app.ui.components.ActivityBottomSheet
import com.burnbin.app.ui.components.AppLockScreen
import com.burnbin.app.ui.components.BurnBinHeader
import com.burnbin.app.ui.components.BurnBinTab
import com.burnbin.app.ui.components.BurnBinTabBar
import com.burnbin.app.ui.components.SecureDialogEffect
import com.burnbin.app.ui.create.CreateSecretScreen
import com.burnbin.app.ui.drop.DropSecretScreen
import com.burnbin.app.ui.reveal.RevealSecretScreen
import com.burnbin.app.ui.settings.VaultSettingsDialog

@Composable
fun MainScreen(
  modifier: Modifier = Modifier,
  initialSharedText: String? = null,
  sharedTextTrigger: Long = 0L,
  initialSharedFileUris: List<Uri> = emptyList(),
  sharedFileTrigger: Long = 0L,
  initialDeepLinkUrl: String? = null,
  deepLinkTrigger: Long = 0L,
  onToggleSecureScreen: (Boolean) -> Unit = {},
  viewModel: BurnBinViewModel = viewModel(),
) {
  val context = LocalContext.current
  val lifecycleOwner = LocalLifecycleOwner.current
  val state by viewModel.uiState.collectAsStateWithLifecycle()
  var showSettingsDialog by rememberSaveable { mutableStateOf(false) }
  var showActivitySheet by rememberSaveable { mutableStateOf(false) }
  var initialActivityTab by rememberSaveable { mutableIntStateOf(0) }

  val isRevealedVisible =
    state.revealUiState is RevealUiState.Revealed || state.dropRevealedContent != null
  LaunchedEffect(state.secureScreenEnabled, state.activeTab, isRevealedVisible) {
    onToggleSecureScreen(
      state.secureScreenEnabled ||
        ((state.activeTab == BurnBinTab.REVEAL || state.activeTab == BurnBinTab.DROP) && isRevealedVisible)
    )
  }

  DisposableEffect(lifecycleOwner) {
    val observer = LifecycleEventObserver { _, event ->
      when (event) {
        Lifecycle.Event.ON_START,
        Lifecycle.Event.ON_RESUME -> viewModel.onAppResumed()
        Lifecycle.Event.ON_STOP -> {
          if (!context.isChangingConfigurations()) {
            viewModel.onAppBackgrounded()
          }
        }
        else -> Unit
      }
    }
    lifecycleOwner.lifecycle.addObserver(observer)
    onDispose {
      lifecycleOwner.lifecycle.removeObserver(observer)
    }
  }

  LaunchedEffect(state.isAppLocked, state.appLockPromptTrigger) {
    if (state.isAppLocked && viewModel.tryBeginAppLockAutoPrompt()) {
      authenticateForAppUnlock(
        context = context,
        onSuccess = viewModel::onAppLockUnlockSucceeded,
        onErrorOrCancel = { err ->
          if (!canAuthenticateDeviceOrBiometric(context)) {
            viewModel.disableAppLockWhenUnavailable()
          } else {
            viewModel.onAppLockUnlockFailed(err)
          }
        },
      )
    }
  }

  LaunchedEffect(initialDeepLinkUrl, deepLinkTrigger) {
    viewModel.handleDeepLink(initialDeepLinkUrl, deepLinkTrigger)
  }

  LaunchedEffect(initialSharedText, sharedTextTrigger) {
    viewModel.handleSharedText(initialSharedText, sharedTextTrigger)
  }

  LaunchedEffect(initialSharedFileUris, sharedFileTrigger) {
    viewModel.handleSharedFiles(initialSharedFileUris, sharedFileTrigger)
  }

  Box(modifier = modifier.fillMaxSize().background(BgPrimary)) {
    Column(
      modifier = Modifier.fillMaxSize(),
    ) {
      BurnBinHeader(
        activityCount = state.trackedSecrets.size + state.trackedDrops.size,
        onLogoClick = { viewModel.selectTab(BurnBinTab.CREATE) },
        onActivityClick = {
          initialActivityTab = if (state.activeTab == BurnBinTab.DROP) 1 else 0
          showActivitySheet = true
        },
        onSettingsClick = { showSettingsDialog = true },
      )

      BurnBinTabBar(
        activeTab = state.activeTab,
        onTabSelected = viewModel::selectTab,
      )

      Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
        when (state.activeTab) {
          BurnBinTab.CREATE -> {
            CreateSecretScreen(
              state = state,
              onSelectTemplate = viewModel::selectTemplate,
              onSecretTextChange = viewModel::updateSecretText,
              onCredentialFieldsChange = viewModel::updateCredentialFields,
              onWifiFieldsChange = viewModel::updateWifiFields,
              onPasswordOptionsChange = viewModel::updatePasswordOptions,
              onGenerateStrongPassword = viewModel::generateStrongPassword,
              onAttachFilesUris = viewModel::attachFilesFromUris,
              onRemoveAttachmentAt = viewModel::removeAttachmentAt,
              onSelectTtl = viewModel::selectTtl,
              onSelectMaxViews = viewModel::selectMaxViews,
              onToggleUsePassphrase = viewModel::toggleUsePassphrase,
              onPassphraseChange = viewModel::updatePassphrase,
              onToggleShowPassphrase = viewModel::toggleShowPassphraseText,
              onGeneratePassphrase = viewModel::generateShareablePassphrase,
              onToggleSplitSecret = viewModel::toggleSplitSecret,
              onToggleBurnReceipt = viewModel::toggleBurnReceipt,
              onLocalLabelChange = viewModel::updateLocalLabel,
              onSubmitSecret = viewModel::submitSecret,
              onCopyGeneratedLink = viewModel::copyGeneratedLink,
              onCopyGeneratedShareB = viewModel::copyGeneratedShareB,
              onClearClipboardNow = viewModel::clearClipboardNow,
              onOpenGeneratedInReveal = viewModel::openGeneratedInReveal,
              onResetCreateForm = viewModel::resetCreateForm,
              onStartSavingFile = viewModel::onStartSavingAttachment,
              onFinishSavingFile = viewModel::onFinishSavingAttachment,
              onBeforeExternalActivity = viewModel::suppressNextAppLockOnce,
            )
          }
          BurnBinTab.REVEAL -> {
            RevealSecretScreen(
              state = state,
              onLinkInputChange = viewModel::updateRevealLinkInput,
              onCheckSecretLink = viewModel::checkSecretLink,
              onManualKeyChange = viewModel::updateManualKeyInput,
              onManualShareBChange = viewModel::updateManualShareBInput,
              onDecryptPassphraseChange = viewModel::updateDecryptPassphrase,
              onToggleShowDecryptPassphrase = viewModel::toggleShowDecryptPassphrase,
              onRevealSecretClick = { viewModel.revealCurrentSecret(context) },
              onSetCurtainCovered = viewModel::setCurtainCovered,
              onCopySecretClick = viewModel::copyRevealedSecret,
              onClearClipboardNow = viewModel::clearClipboardNow,
              onClearReveal = viewModel::clearRevealState,
              onCreateNewClick = viewModel::switchToCreateFromReveal,
              onStartSavingFile = viewModel::onStartSavingAttachment,
              onFinishSavingFile = viewModel::onFinishSavingAttachment,
              onBeforeExternalActivity = viewModel::suppressNextAppLockOnce,
            )
          }
          BurnBinTab.DROP -> {
            DropSecretScreen(
              state = state,
              onDropLabelChange = viewModel::updateDropRequestLabel,
              onSelectDropTtl = viewModel::selectDropRequestTtl,
              onCreateDrop = viewModel::createDeadDrop,
              onCopyDropUrl = viewModel::copyGeneratedDropUrl,
              onClearGeneratedDrop = viewModel::clearGeneratedDrop,
              onOpenRequestsInActivity = {
                initialActivityTab = 1
                showActivitySheet = true
              },
              onClearDropRevealed = viewModel::clearDropRevealed,
              onCopySecretText = viewModel::copyRevealedSecret,
              onDropLinkInputChange = viewModel::updateDropLinkInput,
              onCheckDropLink = viewModel::checkDropLink,
              onDropSubmitTextChange = viewModel::updateDropSubmitText,
              onAttachDropFiles = viewModel::attachFilesToDropFromUris,
              onRemoveDropAttachmentAt = viewModel::removeDropAttachmentAt,
              onSubmitToDrop = viewModel::submitToDrop,
              onResetDropSubmit = viewModel::resetDropSubmit,
              onStartSavingFile = viewModel::onStartSavingAttachment,
              onFinishSavingFile = viewModel::onFinishSavingAttachment,
              onBeforeExternalActivity = viewModel::suppressNextAppLockOnce,
            )
          }
        }
      }
    }

    if (state.isAppLocked) {
      AppLockScreen(
        errorMessage = state.appLockError,
        deviceLockAvailable = canAuthenticateDeviceOrBiometric(context),
        onUnlockClick = {
          if (viewModel.tryBeginAppLockManualPrompt()) {
            authenticateForAppUnlock(
              context = context,
              onSuccess = viewModel::onAppLockUnlockSucceeded,
              onErrorOrCancel = { err ->
                if (!canAuthenticateDeviceOrBiometric(context)) {
                  viewModel.disableAppLockWhenUnavailable()
                } else {
                  viewModel.onAppLockUnlockFailed(err)
                }
              },
            )
          }
        },
        onDisableLockWhenUnavailable = viewModel::disableAppLockWhenUnavailable,
      )
    }
  }

  state.pendingOriginConfirmation?.let { pending ->
    AlertDialog(
      onDismissRequest = viewModel::dismissOriginConfirmation,
      containerColor = BgSurface,
      titleContentColor = TextPrimary,
      textContentColor = TextSecondary,
      title = {
        SecureDialogEffect(secure = state.secureScreenEnabled)
        Text(text = "External Vault Origin", fontWeight = FontWeight.Bold, fontSize = 17.sp)
      },
      text = {
        Text(
          text =
            "This link points to:\n${pending.parsedOrigin}\n\n" +
              "Your configured vault is:\n${pending.configuredOrigin}\n\n" +
              "Only connect to the link's server if you trust it.",
          fontSize = 13.sp,
        )
      },
      confirmButton = {
        Button(
          onClick = { viewModel.confirmOriginAndProceed(useLinkOrigin = true) },
          colors = ButtonDefaults.buttonColors(containerColor = AccentPrimary, contentColor = AccentDarkText),
        ) {
          Text(text = "Trust & Check", fontWeight = FontWeight.Bold)
        }
      },
      dismissButton = {
        TextButton(onClick = { viewModel.confirmOriginAndProceed(useLinkOrigin = false) }) {
          Text(text = "Use Configured Vault", color = AccentPrimary)
        }
      },
    )
  }

  if (showSettingsDialog && !state.isAppLocked) {
    VaultSettingsDialog(
      currentServerUrl = state.serverUrl,
      secureScreenEnabled = state.secureScreenEnabled,
      autoClearClipboardEnabled = state.autoClearClipboardEnabled,
      appLockEnabled = state.appLockEnabled,
      biometricRevealEnabled = state.biometricRevealEnabled,
      trackingDisabled = state.trackingDisabled,
      autoWipeScreenSeconds = state.autoWipeScreenSeconds,
      holdToRevealEnabled = state.holdToRevealEnabled,
      connectionTestState = state.connectionTestState,
      onTestConnection = viewModel::testVaultConnection,
      onResetConnectionTest = viewModel::resetConnectionTestState,
      onDismiss = {
        viewModel.resetConnectionTestState()
        showSettingsDialog = false
      },
      onSave = { newUrl, newSecure, newAutoClear, newAppLock, newBiometric, newDisableTrack, newAutoWipe, newHold ->
        val res =
          viewModel.saveSettings(
            newUrl = newUrl,
            secureScreen = newSecure,
            autoClearClipboard = newAutoClear,
            appLock = newAppLock,
            biometricReveal = newBiometric,
            disableTracking = newDisableTrack,
            autoWipeSeconds = newAutoWipe,
            holdToReveal = newHold,
          )
        res.onSuccess {
          showSettingsDialog = false
          Toast.makeText(context, "Settings saved", Toast.LENGTH_SHORT).show()
        }
        res
      },
    )
  }

  if (showActivitySheet && !state.isAppLocked) {
    ActivityBottomSheet(
      initialTab = initialActivityTab,
      trackedSecrets = state.trackedSecrets,
      trackedDrops = state.trackedDrops,
      trackingDisabled = state.trackingDisabled,
      trackerError = state.trackerError,
      dropError = state.dropErrorBanner,
      onDismissRequest = { showActivitySheet = false },
      onCheckSecretStatus = viewModel::checkTrackedSecretStatus,
      onBurnSecretNow = viewModel::revokeTrackedSecret,
      onDismissSecret = viewModel::dismissTrackedSecret,
      onClearAllSecrets = viewModel::clearAllTrackedSecrets,
      onCheckDropStatus = { drop ->
        if (drop.status == "filled") {
          showActivitySheet = false
        }
        viewModel.checkDropStatusAndConsume(drop)
      },
      onRevokeDrop = viewModel::revokeTrackedDrop,
      onDismissDrop = viewModel::dismissTrackedDrop,
      onClearAllDrops = viewModel::clearAllTrackedDrops,
    )
  }
}

@Preview(showBackground = true)
@Composable
fun MainScreenPreview() {
  BurnBinTheme { MainScreen() }
}
