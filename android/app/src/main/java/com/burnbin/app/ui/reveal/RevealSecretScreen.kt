package com.burnbin.app.ui.reveal

import android.graphics.Bitmap
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.burnbin.app.crypto.DecodedAttachment
import com.burnbin.app.crypto.SecretCrypto
import com.burnbin.app.data.TrackedSecretsStore
import com.burnbin.app.security.formatByteSize
import com.burnbin.app.security.generateQrBitmap
import com.burnbin.app.security.readClipboard
import com.burnbin.app.security.writeBytesToUri
import com.burnbin.app.theme.AccentDarkText
import com.burnbin.app.theme.AccentPrimary
import com.burnbin.app.theme.BgInset
import com.burnbin.app.theme.BgSurface
import com.burnbin.app.theme.BgSurfaceElevated
import com.burnbin.app.theme.BorderColor
import com.burnbin.app.theme.DangerPrimary
import com.burnbin.app.theme.DangerTextLight
import com.burnbin.app.theme.SecretGreenText
import com.burnbin.app.theme.TabularMonoTextStyle
import com.burnbin.app.theme.TextMuted
import com.burnbin.app.theme.TextPrimary
import com.burnbin.app.theme.TextSecondary
import com.burnbin.app.theme.WarningPrimary
import com.burnbin.app.theme.WarningTextLight
import com.burnbin.app.ui.components.AlertBox
import com.burnbin.app.ui.components.AlertType
import com.burnbin.app.ui.components.BurnBinIcons
import com.burnbin.app.ui.components.StatusPill
import com.burnbin.app.ui.components.TrustFooter
import com.burnbin.app.ui.components.burnBinTextFieldColors
import com.burnbin.app.ui.main.BurnBinUiState
import com.burnbin.app.ui.main.RevealUiState
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun RevealSecretScreen(
  state: BurnBinUiState,
  onLinkInputChange: (String) -> Unit,
  onCheckSecretLink: (String) -> Unit,
  onManualKeyChange: (String) -> Unit,
  onManualShareBChange: (String) -> Unit,
  onDecryptPassphraseChange: (String) -> Unit,
  onToggleShowDecryptPassphrase: () -> Unit,
  onRevealSecretClick: () -> Unit,
  onSetCurtainCovered: (Boolean) -> Unit,
  onCopySecretClick: (String) -> Unit,
  onClearClipboardNow: () -> Unit,
  onClearReveal: (Boolean) -> Unit,
  onCreateNewClick: () -> Unit,
  onStartSavingFile: () -> Unit,
  onFinishSavingFile: () -> Unit,
  onBeforeExternalActivity: () -> Unit = {},
) {
  val context = LocalContext.current
  val scope = rememberCoroutineScope()
  val scrollState = rememberScrollState()

  var pendingSaveAttachment by remember { mutableStateOf<DecodedAttachment?>(null) }
  val saveFileLauncher =
    rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri ->
      onFinishSavingFile()
      val attachment = pendingSaveAttachment
      pendingSaveAttachment = null
      if (uri != null && attachment != null) {
        scope.launch {
          val saved = withContext(Dispatchers.IO) { writeBytesToUri(context, uri, attachment.bytes) }
          Toast.makeText(
            context,
            if (saved) "Saved ${attachment.name}" else "Failed to save file",
            Toast.LENGTH_SHORT,
          ).show()
        }
      }
    }

  val qrScanLauncher =
    rememberLauncherForActivityResult(ScanContract()) { scanResult ->
      val scanned = scanResult.contents?.trim()
      if (!scanned.isNullOrBlank()) {
        onLinkInputChange(scanned)
        onCheckSecretLink(scanned)
      }
    }

  Column(
    modifier =
      Modifier
        .fillMaxSize()
        .verticalScroll(scrollState)
        .padding(horizontal = 16.dp, vertical = 6.dp),
    verticalArrangement = Arrangement.spacedBy(14.dp),
  ) {
    Surface(
      color = BgSurface,
      shape = RoundedCornerShape(16.dp),
      border = BorderStroke(1.dp, BorderColor),
      modifier = Modifier.fillMaxWidth(),
    ) {
      Column(modifier = Modifier.padding(16.dp)) {
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.SpaceBetween,
          verticalAlignment = Alignment.CenterVertically,
        ) {
          Text(
            text = "Secret Link or ID",
            color = TextSecondary,
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold,
          )
          Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(4.dp),
              modifier =
                Modifier
                  .clip(RoundedCornerShape(6.dp))
                  .clickable {
                    val opts =
                      ScanOptions().apply {
                        setPrompt("Scan BurnBin Secret QR Code")
                        setBeepEnabled(false)
                        setOrientationLocked(false)
                      }
                    onBeforeExternalActivity()
                    qrScanLauncher.launch(opts)
                  }
                  .padding(horizontal = 6.dp, vertical = 2.dp),
            ) {
              Icon(
                imageVector = BurnBinIcons.Camera,
                contentDescription = null,
                tint = SecretGreenText,
                modifier = Modifier.size(14.dp),
              )
              Text(
                text = "Scan QR",
                color = SecretGreenText,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
              )
            }
            Row(
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(4.dp),
              modifier =
                Modifier
                  .clip(RoundedCornerShape(6.dp))
                  .clickable {
                    val clip = readClipboard(context)
                    if (!clip.isNullOrBlank()) {
                      onLinkInputChange(clip)
                      onCheckSecretLink(clip)
                    } else {
                      Toast.makeText(context, "Clipboard is empty", Toast.LENGTH_SHORT).show()
                    }
                  }
                  .padding(horizontal = 6.dp, vertical = 2.dp),
            ) {
              Icon(
                imageVector = BurnBinIcons.Paste,
                contentDescription = null,
                tint = SecretGreenText,
                modifier = Modifier.size(14.dp),
              )
              Text(
                text = "Paste & Check",
                color = SecretGreenText,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
              )
            }
          }
        }

        Spacer(modifier = Modifier.height(8.dp))

        OutlinedTextField(
          value = state.revealLinkInput,
          onValueChange = onLinkInputChange,
          placeholder = {
            Text(
              text = "${state.serverUrl}/secret/...#key=...",
              color = TextMuted,
              fontFamily = FontFamily.Monospace,
              fontSize = 13.sp,
            )
          },
          trailingIcon = {
            if (state.revealLinkInput.isNotEmpty()) {
              TextButton(
                onClick = { onClearReveal(false) },
                contentPadding = PaddingValues(horizontal = 8.dp),
              ) {
                Text(text = "Clear", color = TextMuted, fontSize = 12.sp)
              }
            }
          },
          keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Uri),
          textStyle =
            TextStyle(
              color = TextPrimary,
              fontFamily = FontFamily.Monospace,
              fontSize = 13.sp,
            ),
          singleLine = true,
          shape = RoundedCornerShape(10.dp),
          colors = burnBinTextFieldColors(),
          modifier = Modifier.fillMaxWidth(),
        )

        Spacer(modifier = Modifier.height(10.dp))

        Button(
          onClick = { onCheckSecretLink(state.revealLinkInput) },
          shape = RoundedCornerShape(10.dp),
          colors =
            ButtonDefaults.buttonColors(
              containerColor = BgSurfaceElevated,
              contentColor = TextPrimary,
            ),
          border = BorderStroke(1.dp, BorderColor),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Text(
            text = "Verify Status Without Burning",
            fontWeight = FontWeight.SemiBold,
            fontSize = 14.sp,
          )
        }
      }
    }

    if (state.screenWipedBanner) {
      AlertBox(
        type = AlertType.INFO,
        title = "Wiped from Memory:",
        message = "The decrypted secret was cleared from screen and device memory.",
      )
    }

    when (val revealState = state.revealUiState) {
      RevealUiState.Idle -> {
        Surface(
          color = BgSurface,
          shape = RoundedCornerShape(16.dp),
          border = BorderStroke(1.dp, BorderColor),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Column(
            modifier = Modifier.padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
          ) {
            Icon(
              imageVector = BurnBinIcons.Lock,
              contentDescription = null,
              tint = SecretGreenText,
              modifier = Modifier.size(30.dp),
            )
            Spacer(modifier = Modifier.height(10.dp))
            Text(
              text = "Paste a BurnBin Link Above",
              color = TextPrimary,
              fontSize = 17.sp,
              fontWeight = FontWeight.Bold,
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
              text = "Checks vault availability first without burning any views, then decrypts locally on your device.",
              color = TextSecondary,
              fontSize = 13.sp,
              textAlign = TextAlign.Center,
            )
          }
        }
      }

      RevealUiState.CheckingVault -> {
        Surface(
          color = BgSurface,
          shape = RoundedCornerShape(16.dp),
          border = BorderStroke(1.dp, BorderColor),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Column(
            modifier = Modifier.padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
          ) {
            CircularProgressIndicator(color = AccentPrimary, strokeWidth = 3.dp)
            Spacer(modifier = Modifier.height(14.dp))
            Text(
              text = "Checking Secret Vault...",
              color = TextPrimary,
              fontSize = 18.sp,
              fontWeight = FontWeight.Bold,
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
              text = "Verifying availability and encryption envelope.",
              color = TextSecondary,
              fontSize = 14.sp,
            )
          }
        }
      }

      is RevealUiState.Error -> {
        Surface(
          color = BgSurface,
          shape = RoundedCornerShape(16.dp),
          border = BorderStroke(1.dp, BorderColor),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Column(modifier = Modifier.padding(20.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
              Icon(
                imageVector = BurnBinIcons.AlertTriangle,
                contentDescription = null,
                tint = DangerTextLight,
                modifier = Modifier.size(20.dp),
              )
              Text(
                text = "Secret Unavailable",
                color = DangerTextLight,
                fontSize = 19.sp,
                fontWeight = FontWeight.Bold,
              )
            }
            Spacer(modifier = Modifier.height(12.dp))
            AlertBox(type = AlertType.DANGER, title = null, message = revealState.message)
            Spacer(modifier = Modifier.height(12.dp))
            Text(
              text = "BurnBin permanently purges secrets once read. Once gone, it cannot be recovered by anyone—even the server operator.",
              color = TextSecondary,
              fontSize = 13.sp,
            )
            Spacer(modifier = Modifier.height(14.dp))
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              Button(
                onClick = { onClearReveal(false) },
                shape = RoundedCornerShape(10.dp),
                colors =
                  ButtonDefaults.buttonColors(
                    containerColor = BgSurfaceElevated,
                    contentColor = TextPrimary,
                  ),
                border = BorderStroke(1.dp, BorderColor),
                contentPadding = PaddingValues(vertical = 12.dp),
                modifier = Modifier.weight(1f),
              ) {
                Text(text = "Clear Link", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
              }

              OutlinedButton(
                onClick = onCreateNewClick,
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, BorderColor),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = TextPrimary),
                contentPadding = PaddingValues(vertical = 12.dp),
                modifier = Modifier.weight(1f),
              ) {
                Text(text = "Share Secret", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
              }
            }
          }
        }
      }

      is RevealUiState.PreReveal -> {
        Surface(
          color = BgSurface,
          shape = RoundedCornerShape(16.dp),
          border = BorderStroke(1.dp, BorderColor),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Column(modifier = Modifier.padding(20.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
              Icon(
                imageVector = BurnBinIcons.Lock,
                contentDescription = null,
                tint = SecretGreenText,
                modifier = Modifier.size(20.dp),
              )
              Text(
                text = "Sealed Secret Waiting",
                color = TextPrimary,
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold,
              )
            }
            Spacer(modifier = Modifier.height(6.dp))
            Text(
              text =
                if (revealState.meta.chunked) {
                  "A multi-chunk encrypted secret (${revealState.meta.totalChunks} parts) is ready to decrypt locally."
                } else {
                  "Decrypting happens inside this device only after you confirm below."
                },
              color = TextSecondary,
              fontSize = 13.sp,
            )

            val expiryLabel = TrackedSecretsStore.formatAbsoluteExpiry(revealState.meta.expiresAt)
            if (expiryLabel.isNotBlank()) {
              Spacer(modifier = Modifier.height(4.dp))
              Text(
                text = "Expires $expiryLabel",
                color = TextMuted,
                style = TabularMonoTextStyle.copy(fontSize = 12.sp),
              )
            }

            Spacer(modifier = Modifier.height(14.dp))

            val destructMsg =
              if (revealState.meta.viewsLeft == 1) {
                "This is a single-use secret. Revealing immediately consumes and burns it from the server."
              } else {
                "This secret has ${revealState.meta.viewsLeft} view(s) remaining before being permanently destroyed."
              }

            AlertBox(
              type = AlertType.WARNING,
              title = "Burn Notice:",
              message = destructMsg,
            )

            if (revealState.parsedLink.hadQueryKey) {
              Spacer(modifier = Modifier.height(10.dp))
              AlertBox(
                type = AlertType.WARNING,
                title = "Legacy Query Key Link:",
                message = "The decryption key was passed in the URL query string and may appear in server or proxy logs.",
              )
            }

            if (revealState.parsedLink.urlKey.isNullOrBlank()) {
              Spacer(modifier = Modifier.height(14.dp))
              AlertBox(
                type = AlertType.WARNING,
                title = "Decryption Key Needed:",
                message = "The link opened without its hash fragment key. Paste the 64-character hex key below to decrypt.",
              )
              Spacer(modifier = Modifier.height(8.dp))
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
              ) {
                Text(
                  text = "256-Bit Hex Key",
                  color = TextSecondary,
                  fontSize = 13.sp,
                  fontWeight = FontWeight.SemiBold,
                )
                Text(
                  text = "Paste Key",
                  color = SecretGreenText,
                  fontSize = 12.sp,
                  fontWeight = FontWeight.SemiBold,
                  modifier =
                    Modifier
                      .clip(RoundedCornerShape(6.dp))
                      .clickable {
                        val clip = readClipboard(context)
                        if (!clip.isNullOrBlank()) {
                          val extracted =
                            SecretCrypto.parseSecretLink(clip, state.serverUrl).getOrNull()?.urlKey
                              ?: clip.trim()
                          onManualKeyChange(extracted)
                        } else {
                          Toast.makeText(context, "Clipboard is empty", Toast.LENGTH_SHORT).show()
                        }
                      }
                      .padding(horizontal = 6.dp, vertical = 2.dp),
                )
              }
              Spacer(modifier = Modifier.height(6.dp))
              OutlinedTextField(
                value = state.manualKeyInput,
                onValueChange = onManualKeyChange,
                placeholder = {
                  Text(
                    text = "Paste 64-character hex key",
                    color = TextMuted,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 13.sp,
                  )
                },
                singleLine = true,
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
                textStyle =
                  TextStyle(
                    color = TextPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 13.sp,
                  ),
                shape = RoundedCornerShape(8.dp),
                colors = burnBinTextFieldColors(),
                modifier = Modifier.fillMaxWidth(),
              )
            }

            if (revealState.parsedLink.isSplit) {
              Spacer(modifier = Modifier.height(14.dp))
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
              ) {
                Text(
                  text = "Second-Channel Key Share (Share B)",
                  color = TextSecondary,
                  fontSize = 13.sp,
                  fontWeight = FontWeight.SemiBold,
                )
                Text(
                  text = "Paste Share B",
                  color = SecretGreenText,
                  fontSize = 12.sp,
                  fontWeight = FontWeight.SemiBold,
                  modifier =
                    Modifier
                      .clip(RoundedCornerShape(6.dp))
                      .clickable {
                        val clip = readClipboard(context)
                        if (!clip.isNullOrBlank()) onManualShareBChange(clip.trim())
                      }
                      .padding(horizontal = 6.dp, vertical = 2.dp),
                )
              }
              Spacer(modifier = Modifier.height(6.dp))
              OutlinedTextField(
                value = state.manualShareBInput,
                onValueChange = onManualShareBChange,
                placeholder = {
                  Text(
                    text = "Paste Share B received separately",
                    color = TextMuted,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 13.sp,
                  )
                },
                singleLine = true,
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
                textStyle =
                  TextStyle(
                    color = TextPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 13.sp,
                  ),
                shape = RoundedCornerShape(8.dp),
                colors = burnBinTextFieldColors(),
                modifier = Modifier.fillMaxWidth(),
              )
            }

            if (revealState.meta.requiresPassphrase) {
              Spacer(modifier = Modifier.height(14.dp))
              Text(
                text = "Secret Passphrase",
                color = TextSecondary,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
              )
              Spacer(modifier = Modifier.height(6.dp))
              OutlinedTextField(
                value = state.decryptPassphrase,
                onValueChange = onDecryptPassphraseChange,
                placeholder = { Text("Required by the sender", color = TextMuted, fontSize = 14.sp) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
                visualTransformation =
                  if (state.showDecryptPassphrase) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                  TextButton(onClick = onToggleShowDecryptPassphrase) {
                    Text(
                      text = if (state.showDecryptPassphrase) "Hide" else "Show",
                      color = SecretGreenText,
                      fontSize = 12.sp,
                    )
                  }
                },
                shape = RoundedCornerShape(8.dp),
                colors = burnBinTextFieldColors(),
                modifier = Modifier.fillMaxWidth(),
              )
            }

            if (!revealState.passphraseError.isNullOrBlank()) {
              Spacer(modifier = Modifier.height(10.dp))
              AlertBox(type = AlertType.DANGER, title = null, message = revealState.passphraseError)
            }

            Spacer(modifier = Modifier.height(18.dp))

            Button(
              onClick = onRevealSecretClick,
              enabled = !revealState.isRevealing,
              shape = RoundedCornerShape(10.dp),
              colors =
                ButtonDefaults.buttonColors(
                  containerColor = AccentPrimary,
                  contentColor = AccentDarkText,
                ),
              contentPadding = PaddingValues(vertical = 14.dp),
              modifier = Modifier.fillMaxWidth(),
            ) {
              if (revealState.isRevealing) {
                CircularProgressIndicator(
                  color = AccentDarkText,
                  strokeWidth = 2.dp,
                  modifier = Modifier.size(18.dp),
                )
                Spacer(modifier = Modifier.width(10.dp))
                Text(text = revealState.revealStatusLabel, fontWeight = FontWeight.Bold, fontSize = 15.sp)
              } else {
                Icon(
                  imageVector = BurnBinIcons.Eye,
                  contentDescription = null,
                  modifier = Modifier.size(18.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                val label =
                  when {
                    revealState.cachedConsumed == null -> "Unlock & Reveal Secret"
                    revealState.meta.requiresPassphrase && !revealState.parsedLink.urlKey.isNullOrBlank() -> "Try Passphrase Again"
                    else -> "Try Decrypting Again"
                  }
                Text(text = label, fontWeight = FontWeight.Bold, fontSize = 15.sp)
              }
            }
          }
        }
      }

      is RevealUiState.Revealed -> {
        Surface(
          color = BgSurface,
          shape = RoundedCornerShape(16.dp),
          border = BorderStroke(1.dp, BorderColor),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Column(modifier = Modifier.padding(20.dp)) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(
                  imageVector = BurnBinIcons.Unlock,
                  contentDescription = null,
                  tint = SecretGreenText,
                  modifier = Modifier.size(20.dp),
                )
                Text(
                  text = "Decrypted Secret",
                  color = TextPrimary,
                  fontSize = 20.sp,
                  fontWeight = FontWeight.Bold,
                )
              }

              StatusPill(
                text = if (revealState.burned) "Purged from Server" else "${revealState.viewsLeft} Views Left",
                accentColor = if (revealState.burned) DangerTextLight else WarningTextLight,
                containerColor = if (revealState.burned) DangerPrimary.copy(alpha = 0.14f) else WarningPrimary.copy(alpha = 0.14f),
              )
            }

            if (state.autoWipeRemainingSeconds > 0) {
              Spacer(modifier = Modifier.height(6.dp))
              Text(
                text = "Auto-wiping screen in ${state.autoWipeRemainingSeconds}s",
                color = WarningTextLight,
                style = TabularMonoTextStyle.copy(fontSize = 12.sp, fontWeight = FontWeight.SemiBold),
              )
            } else if (state.isCurtainCovered && state.autoWipeScreenSeconds > 0) {
              Spacer(modifier = Modifier.height(6.dp))
              Text(
                text = "Auto-wipe (${state.autoWipeScreenSeconds}s) starts on reveal",
                color = TextMuted,
                style = TabularMonoTextStyle.copy(fontSize = 12.sp),
              )
            }

            Spacer(modifier = Modifier.height(12.dp))

            val bannerMsg =
              if (revealState.burned) {
                "This secret has been burned and completely purged from the server database."
              } else {
                "This secret can still be viewed ${revealState.viewsLeft} more time(s) before burning."
              }

            AlertBox(type = AlertType.INFO, title = null, message = bannerMsg)

            Spacer(modifier = Modifier.height(10.dp))

            // Privacy Curtain Controls
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.End,
            ) {
              TextButton(
                onClick = { onSetCurtainCovered(!state.isCurtainCovered) },
                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
              ) {
                Icon(
                  imageVector = if (state.isCurtainCovered) BurnBinIcons.Eye else BurnBinIcons.EyeOff,
                  contentDescription = null,
                  tint = SecretGreenText,
                  modifier = Modifier.size(14.dp),
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                  text = if (state.isCurtainCovered) "Unlock View" else "Hide View",
                  color = SecretGreenText,
                  fontSize = 12.sp,
                  fontWeight = FontWeight.SemiBold,
                )
              }
            }

            if (state.isCurtainCovered) {
              Box(
                modifier =
                  Modifier
                    .fillMaxWidth()
                    .background(BgSurfaceElevated, RoundedCornerShape(10.dp))
                    .border(1.dp, AccentPrimary.copy(alpha = 0.4f), RoundedCornerShape(10.dp))
                    .pointerInput(Unit) {
                      detectTapGestures(
                        onPress = {
                          onSetCurtainCovered(false)
                          tryAwaitRelease()
                          onSetCurtainCovered(true)
                        }
                      )
                    }
                    .padding(24.dp),
                contentAlignment = Alignment.Center,
              ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                  Text(text = "Privacy Curtain Active", color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                  Spacer(modifier = Modifier.height(4.dp))
                  Text(
                    text = "Press and hold here to peek, or tap Unlock View above.",
                    color = TextSecondary,
                    fontSize = 12.sp,
                    textAlign = TextAlign.Center,
                  )
                }
              }
              Spacer(modifier = Modifier.height(14.dp))
            } else {
              if (!revealState.fields.isNullOrEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                  revealState.fields.forEach { (fieldKey, fieldVal) ->
                    Surface(
                      color = BgInset,
                      shape = RoundedCornerShape(8.dp),
                      border = BorderStroke(1.dp, BorderColor),
                      modifier = Modifier.fillMaxWidth(),
                    ) {
                      Row(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                      ) {
                        Column(modifier = Modifier.weight(1f)) {
                          Text(text = fieldKey, color = TextMuted, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                          Text(
                            text = fieldVal,
                            color = SecretGreenText,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 13.sp,
                          )
                        }
                        TextButton(
                          onClick = { onCopySecretClick(fieldVal) },
                          contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                        ) {
                          Text(text = "Copy", color = SecretGreenText, fontSize = 11.sp)
                        }
                      }
                    }
                  }
                }
                Spacer(modifier = Modifier.height(12.dp))
              }

              if (revealState.kind == "wifi" && revealState.plaintext.startsWith("WIFI:")) {
                val wifiQr by produceState<Bitmap?>(initialValue = null, key1 = revealState.plaintext) {
                  value = withContext(Dispatchers.Default) { generateQrBitmap(revealState.plaintext, 400) }
                }
                wifiQr?.let { bmp ->
                  Surface(
                    color = Color.White,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.align(Alignment.CenterHorizontally),
                  ) {
                    Image(
                      bitmap = bmp.asImageBitmap(),
                      contentDescription = "Wi-Fi QR Code",
                      modifier = Modifier.size(180.dp).padding(10.dp),
                    )
                  }
                  Spacer(modifier = Modifier.height(12.dp))
                }
              }

              if (revealState.plaintext.isNotBlank()) {
                SelectionContainer {
                  Box(
                    modifier =
                      Modifier
                        .fillMaxWidth()
                        .background(BgInset, RoundedCornerShape(10.dp))
                        .border(1.dp, BorderColor, RoundedCornerShape(10.dp))
                        .padding(16.dp)
                  ) {
                    Text(
                      text = revealState.plaintext,
                      color = SecretGreenText,
                      fontFamily = FontFamily.Monospace,
                      fontSize = 14.sp,
                      lineHeight = 20.sp,
                    )
                  }
                }

                Spacer(modifier = Modifier.height(14.dp))
              }
            }

            if (revealState.attachments.isNotEmpty()) {
              Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                revealState.attachments.forEach { attachment ->
                  Surface(
                    color = BgInset,
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, BorderColor),
                    modifier = Modifier.fillMaxWidth(),
                  ) {
                    Row(
                      modifier = Modifier.fillMaxWidth().padding(14.dp),
                      horizontalArrangement = Arrangement.SpaceBetween,
                      verticalAlignment = Alignment.CenterVertically,
                    ) {
                      Column(modifier = Modifier.weight(1f)) {
                        Text(
                          text = attachment.name,
                          color = TextPrimary,
                          fontSize = 14.sp,
                          fontWeight = FontWeight.SemiBold,
                          maxLines = 1,
                          overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                          text = "${attachment.mime} | ${formatByteSize(attachment.size)}",
                          color = TextMuted,
                          style = TabularMonoTextStyle.copy(fontSize = 12.sp),
                        )
                      }
                      Spacer(modifier = Modifier.width(8.dp))
                      Button(
                        onClick = {
                          pendingSaveAttachment = attachment
                          onBeforeExternalActivity()
                          onStartSavingFile()
                          saveFileLauncher.launch(attachment.name)
                        },
                        shape = RoundedCornerShape(8.dp),
                        colors =
                          ButtonDefaults.buttonColors(
                            containerColor = AccentPrimary,
                            contentColor = AccentDarkText,
                          ),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                      ) {
                        Icon(
                          imageVector = BurnBinIcons.Download,
                          contentDescription = null,
                          modifier = Modifier.size(14.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(text = "Save", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                      }
                    }
                  }
                }
              }
              Spacer(modifier = Modifier.height(14.dp))
            }

            if (revealState.plaintext.isNotBlank()) {
              Button(
                onClick = { onCopySecretClick(revealState.plaintext) },
                shape = RoundedCornerShape(10.dp),
                colors =
                  ButtonDefaults.buttonColors(
                    containerColor = AccentPrimary,
                    contentColor = AccentDarkText,
                  ),
                contentPadding = PaddingValues(vertical = 12.dp),
                modifier = Modifier.fillMaxWidth(),
              ) {
                Icon(
                  imageVector = if (state.copiedSecretFeedback) BurnBinIcons.Check else BurnBinIcons.Copy,
                  contentDescription = null,
                  modifier = Modifier.size(16.dp),
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                  text = if (state.copiedSecretFeedback) "Copied" else "Copy Secret",
                  fontWeight = FontWeight.Bold,
                  fontSize = 14.sp,
                )
              }
            }

            if (state.clipboardCountdownSeconds > 0 || state.clipboardClearedBanner) {
              Spacer(modifier = Modifier.height(8.dp))
              Surface(
                color = BgSurfaceElevated,
                shape = RoundedCornerShape(8.dp),
                border = BorderStroke(1.dp, BorderColor),
                modifier = Modifier.fillMaxWidth(),
              ) {
                Row(
                  modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                  horizontalArrangement = Arrangement.SpaceBetween,
                  verticalAlignment = Alignment.CenterVertically,
                ) {
                  Text(
                    text =
                      if (state.clipboardCountdownSeconds > 0) {
                        "Auto-clearing clipboard in ${state.clipboardCountdownSeconds}s"
                      } else {
                        "Clipboard wiped"
                      },
                    color = if (state.clipboardCountdownSeconds > 0) WarningTextLight else SecretGreenText,
                    style = TabularMonoTextStyle.copy(fontSize = 12.sp),
                    modifier = Modifier.weight(1f),
                  )
                  if (state.clipboardCountdownSeconds > 0) {
                    Text(
                      text = "Clear Now",
                      color = SecretGreenText,
                      fontSize = 12.sp,
                      fontWeight = FontWeight.Bold,
                      modifier =
                        Modifier
                          .clip(RoundedCornerShape(6.dp))
                          .clickable { onClearClipboardNow() }
                          .padding(horizontal = 6.dp, vertical = 2.dp),
                    )
                  }
                }
              }
            }

            Spacer(modifier = Modifier.height(10.dp))

            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              Button(
                onClick = { onClearReveal(false) },
                shape = RoundedCornerShape(10.dp),
                colors =
                  ButtonDefaults.buttonColors(
                    containerColor = BgSurfaceElevated,
                    contentColor = TextPrimary,
                  ),
                border = BorderStroke(1.dp, BorderColor),
                contentPadding = PaddingValues(vertical = 12.dp),
                modifier = Modifier.weight(1f),
              ) {
                Text(text = "Open Another", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
              }

              Button(
                onClick = {
                  onClearReveal(true)
                  Toast.makeText(context, "Secret wiped from screen", Toast.LENGTH_SHORT).show()
                },
                shape = RoundedCornerShape(10.dp),
                colors =
                  ButtonDefaults.buttonColors(
                    containerColor = DangerPrimary.copy(alpha = 0.15f),
                    contentColor = DangerTextLight,
                  ),
                border = BorderStroke(1.dp, DangerPrimary.copy(alpha = 0.35f)),
                contentPadding = PaddingValues(vertical = 12.dp),
                modifier = Modifier.weight(1f),
              ) {
                Text(text = "Wipe Screen", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
              }
            }

            Spacer(modifier = Modifier.height(10.dp))

            OutlinedButton(
              onClick = onCreateNewClick,
              shape = RoundedCornerShape(10.dp),
              border = BorderStroke(1.dp, BorderColor),
              colors = ButtonDefaults.outlinedButtonColors(contentColor = TextSecondary),
              contentPadding = PaddingValues(vertical = 12.dp),
              modifier = Modifier.fillMaxWidth(),
            ) {
              Text(text = "Share a Secret", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
            }
          }
        }
      }
    }

    TrustFooter()
  }
}
