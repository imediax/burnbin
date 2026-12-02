package com.burnbin.app.ui.create

import android.graphics.Bitmap
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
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
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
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
import com.burnbin.app.crypto.SecretCrypto
import com.burnbin.app.data.TrackedSecretItem
import com.burnbin.app.data.TrackedSecretsStore
import com.burnbin.app.security.formatByteSize
import com.burnbin.app.security.generateQrBitmap
import com.burnbin.app.security.readClipboard
import com.burnbin.app.security.saveBitmapAsPngToUri
import com.burnbin.app.security.shareBitmapQr
import com.burnbin.app.theme.AccentDarkText
import com.burnbin.app.theme.AccentPrimary
import com.burnbin.app.theme.BgPrimary
import com.burnbin.app.theme.BgSurface
import com.burnbin.app.theme.BgSurfaceElevated
import com.burnbin.app.theme.BorderColor
import com.burnbin.app.theme.DangerPrimary
import com.burnbin.app.theme.DangerTextLight
import com.burnbin.app.theme.InfoPrimary
import com.burnbin.app.theme.TextMuted
import com.burnbin.app.theme.TextPrimary
import com.burnbin.app.theme.TextSecondary
import com.burnbin.app.theme.WarningPrimary
import com.burnbin.app.theme.WarningTextLight
import com.burnbin.app.ui.components.AlertBox
import com.burnbin.app.ui.components.AlertType
import com.burnbin.app.ui.components.SecurityHighlightsSection
import com.burnbin.app.ui.components.SelectableChip
import com.burnbin.app.ui.components.burnBinTextFieldColors
import com.burnbin.app.ui.components.shareTextIntent
import com.burnbin.app.ui.main.BurnBinUiState
import com.burnbin.app.ui.main.SecretTemplate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CreateSecretScreen(
  state: BurnBinUiState,
  onSelectTemplate: (SecretTemplate) -> Unit,
  onSecretTextChange: (String) -> Unit,
  onCredentialFieldsChange: (String, String, String, String) -> Unit,
  onWifiFieldsChange: (String, String, String, Boolean) -> Unit,
  onPasswordOptionsChange: (Int, Boolean) -> Unit,
  onGenerateStrongPassword: () -> Unit,
  onAttachFilesUris: (List<Uri>) -> Unit,
  onRemoveAttachmentAt: (Int) -> Unit,
  onSelectTtl: (Int) -> Unit,
  onSelectMaxViews: (Int) -> Unit,
  onToggleUsePassphrase: (Boolean) -> Unit,
  onPassphraseChange: (String) -> Unit,
  onToggleShowPassphrase: () -> Unit,
  onGeneratePassphrase: () -> Unit,
  onToggleSplitSecret: (Boolean) -> Unit,
  onToggleBurnReceipt: (Boolean) -> Unit,
  onLocalLabelChange: (String) -> Unit,
  onSubmitSecret: () -> Unit,
  onSelectShareFormat: (Boolean) -> Unit,
  onCopyGeneratedLink: () -> Unit,
  onCopyGeneratedShareB: () -> Unit,
  onClearClipboardNow: () -> Unit,
  onOpenGeneratedInReveal: () -> Unit,
  onResetCreateForm: () -> Unit,
  onCheckTrackedStatus: (TrackedSecretItem) -> Unit,
  onBurnTrackedSecret: (TrackedSecretItem) -> Unit,
  onDismissTrackedSecret: (String) -> Unit,
  onClearAllTrackedSecrets: () -> Unit,
  onStartSavingFile: () -> Unit,
  onFinishSavingFile: () -> Unit,
) {
  val context = LocalContext.current
  val scope = rememberCoroutineScope()
  val scrollState = rememberScrollState()
  var showQrCard by rememberSaveable(state.generatedSecretId) { mutableStateOf(false) }
  var showPrivacyInspector by rememberSaveable { mutableStateOf(false) }

  val attachmentPickerLauncher =
    rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
      if (uris.isNotEmpty()) onAttachFilesUris(uris)
    }

  var pendingQrBitmap by remember { mutableStateOf<Bitmap?>(null) }
  val saveQrLauncher =
    rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("image/png")) { uri ->
      onFinishSavingFile()
      val bmp = pendingQrBitmap
      pendingQrBitmap = null
      if (uri != null && bmp != null) {
        scope.launch {
          val ok = withContext(Dispatchers.IO) { saveBitmapAsPngToUri(context, bmp, uri) }
          Toast.makeText(
            context,
            if (ok) "Saved QR PNG" else "Failed to save QR PNG",
            Toast.LENGTH_SHORT,
          ).show()
        }
      }
    }

  val ttlOptions =
    listOf(
      300 to "5 mins",
      600 to "10 mins",
      3600 to "1 hour",
      86400 to "24 hours",
      604800 to "7 days",
      2592000 to "30 days",
    )

  val viewOptions =
    listOf(
      1 to "1 view (Single-use)",
      3 to "3 views",
      5 to "5 views",
    )

  Column(
    modifier =
      Modifier
        .fillMaxSize()
        .verticalScroll(scrollState)
        .padding(horizontal = 16.dp, vertical = 6.dp),
    verticalArrangement = Arrangement.spacedBy(16.dp),
  ) {
    if (state.generatedShareUrl == null) {
      Surface(
        color = BgSurface,
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(1.dp, BorderColor),
        modifier = Modifier.fillMaxWidth(),
      ) {
        Column(modifier = Modifier.padding(20.dp)) {
          Text(
            text = "Share a Self-Destructing Secret",
            color = TextPrimary,
            fontSize = 21.sp,
            fontWeight = FontWeight.Bold,
          )
          Spacer(modifier = Modifier.height(6.dp))
          Text(
            text = "Encrypted locally on your device with AES-256-GCM (v3 + AAD) before upload.",
            color = TextSecondary,
            fontSize = 14.sp,
            lineHeight = 20.sp,
          )

          Spacer(modifier = Modifier.height(14.dp))

          // Secret Templates
          Text(
            text = "Secret Template",
            color = TextSecondary,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
          )
          Spacer(modifier = Modifier.height(6.dp))
          FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            SecretTemplate.entries.forEach { tpl ->
              SelectableChip(
                label = tpl.label,
                selected = state.selectedTemplate == tpl,
                onClick = { onSelectTemplate(tpl) },
              )
            }
          }

          Spacer(modifier = Modifier.height(14.dp))

          when (state.selectedTemplate) {
            SecretTemplate.CREDENTIALS -> {
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
              ) {
                Text(
                  text = "API / Login Credentials",
                  color = TextSecondary,
                  fontSize = 13.sp,
                  fontWeight = FontWeight.SemiBold,
                )
                Text(
                  text = "🎲 Gen Password",
                  color = AccentPrimary,
                  fontSize = 12.sp,
                  fontWeight = FontWeight.SemiBold,
                  modifier =
                    Modifier
                      .clip(RoundedCornerShape(6.dp))
                      .clickable { onGenerateStrongPassword() }
                      .padding(horizontal = 6.dp, vertical = 2.dp),
                )
              }
              Spacer(modifier = Modifier.height(8.dp))
              OutlinedTextField(
                value = state.credUrl,
                onValueChange = { onCredentialFieldsChange(state.credUsername, state.credPassword, it, state.credNotes) },
                label = { Text("Service / URL", fontSize = 12.sp) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Uri),
                colors = burnBinTextFieldColors(),
                modifier = Modifier.fillMaxWidth(),
              )
              Spacer(modifier = Modifier.height(8.dp))
              OutlinedTextField(
                value = state.credUsername,
                onValueChange = { onCredentialFieldsChange(it, state.credPassword, state.credUrl, state.credNotes) },
                label = { Text("Username / Key ID", fontSize = 12.sp) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                colors = burnBinTextFieldColors(),
                modifier = Modifier.fillMaxWidth(),
              )
              Spacer(modifier = Modifier.height(8.dp))
              OutlinedTextField(
                value = state.credPassword,
                onValueChange = { onCredentialFieldsChange(state.credUsername, it, state.credUrl, state.credNotes) },
                label = { Text("Password / Secret Key", fontSize = 12.sp) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
                colors = burnBinTextFieldColors(),
                modifier = Modifier.fillMaxWidth(),
              )
              Spacer(modifier = Modifier.height(8.dp))
              OutlinedTextField(
                value = state.credNotes,
                onValueChange = { onCredentialFieldsChange(state.credUsername, state.credPassword, state.credUrl, it) },
                label = { Text("Notes (optional)", fontSize = 12.sp) },
                minLines = 2,
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                colors = burnBinTextFieldColors(),
                modifier = Modifier.fillMaxWidth(),
              )
            }

            SecretTemplate.WIFI -> {
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
              ) {
                Text(
                  text = "Wi-Fi Network Credentials",
                  color = TextSecondary,
                  fontSize = 13.sp,
                  fontWeight = FontWeight.SemiBold,
                )
                Text(
                  text = "🎲 Gen Key",
                  color = AccentPrimary,
                  fontSize = 12.sp,
                  fontWeight = FontWeight.SemiBold,
                  modifier =
                    Modifier
                      .clip(RoundedCornerShape(6.dp))
                      .clickable { onGenerateStrongPassword() }
                      .padding(horizontal = 6.dp, vertical = 2.dp),
                )
              }
              Spacer(modifier = Modifier.height(8.dp))
              OutlinedTextField(
                value = state.wifiSsid,
                onValueChange = { onWifiFieldsChange(it, state.wifiPassword, state.wifiSecurity, state.wifiHidden) },
                label = { Text("Network SSID", fontSize = 12.sp) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                colors = burnBinTextFieldColors(),
                modifier = Modifier.fillMaxWidth(),
              )
              Spacer(modifier = Modifier.height(8.dp))
              OutlinedTextField(
                value = state.wifiPassword,
                onValueChange = { onWifiFieldsChange(state.wifiSsid, it, state.wifiSecurity, state.wifiHidden) },
                label = { Text("Wi-Fi Password", fontSize = 12.sp) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
                colors = burnBinTextFieldColors(),
                modifier = Modifier.fillMaxWidth(),
              )
              Spacer(modifier = Modifier.height(8.dp))
              FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
              ) {
                listOf("WPA", "WEP", "nopass").forEach { sec ->
                  SelectableChip(
                    label = sec,
                    selected = state.wifiSecurity == sec,
                    onClick = { onWifiFieldsChange(state.wifiSsid, state.wifiPassword, sec, state.wifiHidden) },
                  )
                }
                SelectableChip(
                  label = if (state.wifiHidden) "Hidden: Yes" else "Hidden: No",
                  selected = state.wifiHidden,
                  onClick = { onWifiFieldsChange(state.wifiSsid, state.wifiPassword, state.wifiSecurity, !state.wifiHidden) },
                )
              }
            }

            else -> {
              // Plain Note, .env, or Recovery Codes
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
              ) {
                Text(
                  text =
                    when (state.selectedTemplate) {
                      SecretTemplate.ENV -> ".env Key=Value Pairs"
                      SecretTemplate.RECOVERY -> "Recovery Codes (one per line)"
                      else -> "Secret Content"
                    },
                  color = TextSecondary,
                  fontSize = 13.sp,
                  fontWeight = FontWeight.SemiBold,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                  Text(
                    text = "🎲 Generate",
                    color = AccentPrimary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier =
                      Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .clickable { onGenerateStrongPassword() }
                        .padding(horizontal = 6.dp, vertical = 2.dp),
                  )
                  Text(
                    text = "📋 Paste",
                    color = AccentPrimary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier =
                      Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .clickable {
                          val clip = readClipboard(context)
                          if (!clip.isNullOrEmpty()) {
                            onSecretTextChange(clip)
                          } else {
                            Toast.makeText(context, "Clipboard is empty", Toast.LENGTH_SHORT).show()
                          }
                        }
                        .padding(horizontal = 6.dp, vertical = 2.dp),
                  )
                }
              }

              Spacer(modifier = Modifier.height(6.dp))

              FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
              ) {
                listOf(16, 24, 32).forEach { len ->
                  SelectableChip(
                    label = "${len}c",
                    selected = state.pwLength == len,
                    onClick = { onPasswordOptionsChange(len, state.pwIncludeSymbols) },
                  )
                }
                SelectableChip(
                  label = if (state.pwIncludeSymbols) "Symbols: ON" else "Symbols: OFF",
                  selected = state.pwIncludeSymbols,
                  onClick = { onPasswordOptionsChange(state.pwLength, !state.pwIncludeSymbols) },
                )
              }

              Spacer(modifier = Modifier.height(8.dp))

              OutlinedTextField(
                value = state.secretText,
                onValueChange = onSecretTextChange,
                placeholder = {
                  Text(
                    text =
                      when (state.selectedTemplate) {
                        SecretTemplate.ENV -> "API_KEY=sk_live_...\nDB_PASS=..."
                        SecretTemplate.RECOVERY -> "ABCD-1234-EFGH\nIJKL-5678-MNOP"
                        else -> "e.g. sk_live_51Msz..."
                      },
                    color = TextMuted,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 14.sp,
                  )
                },
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                textStyle =
                  TextStyle(
                    color = TextPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 14.sp,
                    lineHeight = 20.sp,
                  ),
                minLines = 6,
                maxLines = 12,
                shape = RoundedCornerShape(10.dp),
                colors = burnBinTextFieldColors(),
                modifier = Modifier.fillMaxWidth(),
              )

              Row(
                modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
              ) {
                if (state.secretText.isNotEmpty()) {
                  Text(
                    text = "Clear",
                    color = TextMuted,
                    fontSize = 12.sp,
                    modifier = Modifier.clickable { onSecretTextChange("") },
                  )
                } else {
                  Spacer(modifier = Modifier.width(1.dp))
                }
                Text(
                  text = "${state.secretText.length} characters",
                  color = TextMuted,
                  fontSize = 12.sp,
                )
              }
            }
          }

          Spacer(modifier = Modifier.height(12.dp))

          // Multi-File Attachment Picker (supports single-request + automatic chunked upload)
          val totalAttBytes = state.selectedAttachments.sumOf { it.size.toLong() }
          val cfg = state.vaultConfig
          val ceilingBytes = if (cfg.features.chunkedUploads) cfg.maxChunkedTotalBytes else cfg.maxAttachmentBytes
          Surface(
            color = BgSurfaceElevated,
            shape = RoundedCornerShape(10.dp),
            border = BorderStroke(1.dp, BorderColor),
            modifier = Modifier.fillMaxWidth(),
          ) {
            Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp)) {
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
              ) {
                Column(modifier = Modifier.weight(1f)) {
                  Text(
                    text =
                      if (state.selectedAttachments.isEmpty()) {
                        "File Attachments (Max ${formatByteSize(ceilingBytes)})"
                      } else {
                        "${state.selectedAttachments.size} file(s) • ${formatByteSize(totalAttBytes)}"
                      },
                    color = if (state.selectedAttachments.isNotEmpty()) TextPrimary else TextSecondary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                  )
                  Text(
                    text =
                      if (totalAttBytes > cfg.maxAttachmentBytes) {
                        "Large upload: automatic encrypted chunking enabled"
                      } else {
                        "Attach one or more files — encrypted locally before upload"
                      },
                    color = TextMuted,
                    fontSize = 11.sp,
                  )
                }
                Spacer(modifier = Modifier.width(8.dp))
                OutlinedButton(
                  onClick = { attachmentPickerLauncher.launch(arrayOf("*/*")) },
                  shape = RoundedCornerShape(8.dp),
                  border = BorderStroke(1.dp, BorderColor),
                  contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                ) {
                  Text(text = "📎 Add Files", color = AccentPrimary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                }
              }

              if (state.selectedAttachments.isNotEmpty()) {
                Spacer(modifier = Modifier.height(8.dp))
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                  state.selectedAttachments.forEachIndexed { idx, att ->
                    Row(
                      modifier =
                        Modifier
                          .fillMaxWidth()
                          .background(BgPrimary, RoundedCornerShape(8.dp))
                          .padding(horizontal = 10.dp, vertical = 6.dp),
                      horizontalArrangement = Arrangement.SpaceBetween,
                      verticalAlignment = Alignment.CenterVertically,
                    ) {
                      Text(
                        text = "${att.name} (${formatByteSize(att.size)})",
                        color = TextPrimary,
                        fontSize = 12.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                      )
                      Text(
                        text = "✕",
                        color = DangerTextLight,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Bold,
                        modifier =
                          Modifier
                            .clip(RoundedCornerShape(4.dp))
                            .clickable { onRemoveAttachmentAt(idx) }
                            .semantics { contentDescription = "Remove ${att.name}" }
                            .padding(horizontal = 6.dp, vertical = 2.dp),
                      )
                    }
                  }
                }
              }
            }
          }

          Spacer(modifier = Modifier.height(14.dp))

          // Options Box
          Column(
            modifier =
              Modifier
                .fillMaxWidth()
                .background(BgSurfaceElevated, RoundedCornerShape(10.dp))
                .border(1.dp, BorderColor, RoundedCornerShape(10.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
          ) {
            Column {
              Text(
                text = "Expires After",
                color = TextSecondary,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
              )
              Spacer(modifier = Modifier.height(8.dp))
              FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
              ) {
                ttlOptions.forEach { (seconds, label) ->
                  SelectableChip(
                    label = label,
                    selected = state.selectedTtlSeconds == seconds,
                    onClick = { onSelectTtl(seconds) },
                  )
                }
              }
            }

            Column {
              Text(
                text = "Destruction Rule",
                color = TextSecondary,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
              )
              Spacer(modifier = Modifier.height(8.dp))
              FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
              ) {
                viewOptions.forEach { (views, label) ->
                  SelectableChip(
                    label = "Burn after $label",
                    selected = state.selectedMaxViews == views,
                    onClick = { onSelectMaxViews(views) },
                  )
                }
              }
            }
          }

          Spacer(modifier = Modifier.height(12.dp))

          // Passphrase Toggle
          Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier =
              Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(8.dp))
                .clickable { onToggleUsePassphrase(!state.usePassphrase) }
                .padding(vertical = 4.dp),
          ) {
            Checkbox(
              checked = state.usePassphrase,
              onCheckedChange = onToggleUsePassphrase,
              colors =
                CheckboxDefaults.colors(
                  checkedColor = AccentPrimary,
                  checkmarkColor = AccentDarkText,
                  uncheckedColor = TextSecondary,
                ),
            )
            Text(
              text = "Protect with a custom passphrase (optional)",
              color = TextSecondary,
              fontSize = 14.sp,
              fontWeight = FontWeight.SemiBold,
            )
          }

          if (state.usePassphrase) {
            Spacer(modifier = Modifier.height(6.dp))
            OutlinedTextField(
              value = state.passphrase,
              onValueChange = onPassphraseChange,
              placeholder = { Text("Enter a secret passphrase", color = TextMuted, fontSize = 14.sp) },
              singleLine = true,
              keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
              visualTransformation =
                if (state.showPassphraseText) VisualTransformation.None else PasswordVisualTransformation(),
              trailingIcon = {
                Row(verticalAlignment = Alignment.CenterVertically) {
                  TextButton(
                    onClick = onGeneratePassphrase,
                    contentPadding = PaddingValues(horizontal = 6.dp),
                  ) {
                    Text(text = "🎲 Gen", color = AccentPrimary, fontSize = 12.sp)
                  }
                  TextButton(
                    onClick = onToggleShowPassphrase,
                    contentPadding = PaddingValues(horizontal = 6.dp),
                  ) {
                    Text(
                      text = if (state.showPassphraseText) "Hide" else "Show",
                      color = AccentPrimary,
                      fontSize = 12.sp,
                    )
                  }
                }
              },
              shape = RoundedCornerShape(8.dp),
              colors = burnBinTextFieldColors(),
              modifier = Modifier.fillMaxWidth(),
            )

            val strength = remember(state.passphrase) { SecretCrypto.evaluatePassphraseStrength(state.passphrase) }
            if (strength.score > 0) {
              Spacer(modifier = Modifier.height(6.dp))
              val barColor =
                when (strength.score) {
                  1 -> DangerPrimary
                  2 -> WarningPrimary
                  3 -> InfoPrimary
                  else -> AccentPrimary
                }
              Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
              ) {
                LinearProgressIndicator(
                  progress = { strength.score / 4f },
                  color = barColor,
                  trackColor = BgPrimary,
                  modifier = Modifier.weight(1f).height(6.dp).clip(RoundedCornerShape(999.dp)),
                )
                Text(
                  text = strength.label,
                  color = TextSecondary,
                  fontSize = 11.sp,
                  fontWeight = FontWeight.SemiBold,
                )
              }
            }

            Spacer(modifier = Modifier.height(4.dp))
            Text(
              text = "The recipient will be required to enter this passphrase to decrypt the content.",
              color = TextMuted,
              fontSize = 12.sp,
            )
          }

          // 2-Channel Split-Secret toggle
          Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier =
              Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(8.dp))
                .clickable { onToggleSplitSecret(!state.useSplitSecret) }
                .padding(vertical = 2.dp),
          ) {
            Checkbox(
              checked = state.useSplitSecret,
              onCheckedChange = onToggleSplitSecret,
              colors =
                CheckboxDefaults.colors(
                  checkedColor = AccentPrimary,
                  checkmarkColor = AccentDarkText,
                  uncheckedColor = TextSecondary,
                ),
            )
            Column {
              Text(
                text = "2-Channel Split-Secret Mode",
                color = TextSecondary,
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
              )
              Text(
                text = "Splits key into Link (Share A) + separate Share B recovery code.",
                color = TextMuted,
                fontSize = 11.sp,
              )
            }
          }

          // Burn Receipt opt-in
          if (state.vaultConfig.features.receipts) {
            Row(
              verticalAlignment = Alignment.CenterVertically,
              modifier =
                Modifier
                  .fillMaxWidth()
                  .clip(RoundedCornerShape(8.dp))
                  .clickable { onToggleBurnReceipt(!state.requestBurnReceipt) }
                  .padding(vertical = 2.dp),
            ) {
              Checkbox(
                checked = state.requestBurnReceipt,
                onCheckedChange = onToggleBurnReceipt,
                colors =
                  CheckboxDefaults.colors(
                    checkedColor = AccentPrimary,
                    checkmarkColor = AccentDarkText,
                    uncheckedColor = TextSecondary,
                  ),
              )
              Column {
                Text(
                  text = "Request Burn Receipt",
                  color = TextSecondary,
                  fontSize = 14.sp,
                  fontWeight = FontWeight.SemiBold,
                )
                Text(
                  text = "Check when consumed or burned without storing reader IP/UA.",
                  color = TextMuted,
                  fontSize = 11.sp,
                )
              }
            }
          }

          Spacer(modifier = Modifier.height(10.dp))

          OutlinedTextField(
            value = state.localLabel,
            onValueChange = onLocalLabelChange,
            label = { Text("Local Tracker Label (optional — stays on this device)", fontSize = 12.sp) },
            placeholder = { Text("e.g. Staging API key for Alex", color = TextMuted, fontSize = 13.sp) },
            singleLine = true,
            shape = RoundedCornerShape(8.dp),
            colors = burnBinTextFieldColors(),
            modifier = Modifier.fillMaxWidth(),
          )

          Spacer(modifier = Modifier.height(10.dp))

          // Collapsible "What Leaves Your Device" Inspector
          Surface(
            color = BgSurfaceElevated,
            shape = RoundedCornerShape(10.dp),
            border = BorderStroke(1.dp, BorderColor),
            modifier = Modifier.fillMaxWidth(),
          ) {
            Column(modifier = Modifier.padding(12.dp)) {
              Row(
                modifier =
                  Modifier
                    .fillMaxWidth()
                    .clickable { showPrivacyInspector = !showPrivacyInspector },
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
              ) {
                Text(
                  text = "🔍 What Leaves Your Device",
                  color = TextPrimary,
                  fontSize = 12.sp,
                  fontWeight = FontWeight.SemiBold,
                )
                Text(
                  text = if (showPrivacyInspector) "▲" else "▼",
                  color = AccentPrimary,
                  fontSize = 12.sp,
                )
              }
              if (showPrivacyInspector) {
                Spacer(modifier = Modifier.height(6.dp))
                val estPlainBytes =
                  state.secretText.toByteArray(Charsets.UTF_8).size +
                    state.credUsername.length + state.credPassword.length + state.wifiSsid.length +
                    state.selectedAttachments.sumOf { it.size }
                Text(
                  text =
                    "• Uploaded: AES-256-GCM ciphertext (~${formatByteSize((estPlainBytes * 4 / 3) + 64)}), random IV, PBKDF2 salt (if passphrase).\n" +
                      "• Never uploaded: Plaintext, filenames, local label, or #key= encryption key.\n" +
                      "• Vault ceiling: ${formatByteSize(cfg.maxAttachmentBytes)} single / ${formatByteSize(cfg.maxChunkedTotalBytes)} chunked.",
                  color = TextMuted,
                  fontSize = 11.sp,
                  lineHeight = 16.sp,
                )
              }
            }
          }

          if (state.createErrorBanner != null) {
            Spacer(modifier = Modifier.height(12.dp))
            AlertBox(
              type = AlertType.DANGER,
              title = "Error:",
              message = state.createErrorBanner,
            )
          }

          Spacer(modifier = Modifier.height(18.dp))

          Button(
            onClick = onSubmitSecret,
            enabled = !state.isSubmitting,
            shape = RoundedCornerShape(10.dp),
            colors =
              ButtonDefaults.buttonColors(
                containerColor = AccentPrimary,
                contentColor = AccentDarkText,
                disabledContainerColor = AccentPrimary.copy(alpha = 0.4f),
                disabledContentColor = AccentDarkText,
              ),
            contentPadding = PaddingValues(vertical = 14.dp),
            modifier = Modifier.fillMaxWidth(),
          ) {
            if (state.isSubmitting) {
              CircularProgressIndicator(
                color = AccentDarkText,
                strokeWidth = 2.dp,
                modifier = Modifier.size(18.dp),
              )
              Spacer(modifier = Modifier.width(10.dp))
              Text(
                text = state.submitStatusLabel,
                fontWeight = FontWeight.Bold,
                fontSize = 15.sp,
              )
            } else {
              Text(
                text = "🔒 Create Encrypted Secret Link",
                fontWeight = FontWeight.Bold,
                fontSize = 15.sp,
              )
            }
          }
        }
      }
    } else {
      val shareUrl = state.generatedShareUrl
      Surface(
        color = BgSurface,
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(1.dp, BorderColor),
        modifier = Modifier.fillMaxWidth(),
      ) {
        Column(modifier = Modifier.padding(20.dp)) {
          Text(
            text = "🔥 Secret Created & Armed",
            color = TextPrimary,
            fontSize = 21.sp,
            fontWeight = FontWeight.Bold,
          )
          Spacer(modifier = Modifier.height(6.dp))
          Text(
            text = "Your secret has been encrypted and stored. Share this one-time link with your recipient:",
            color = TextSecondary,
            fontSize = 14.sp,
          )

          val expiryLabel = TrackedSecretsStore.formatAbsoluteExpiry(state.generatedExpiresAtSec)
          if (expiryLabel.isNotBlank()) {
            Spacer(modifier = Modifier.height(4.dp))
            Text(
              text = "Expires $expiryLabel",
              color = TextMuted,
              fontSize = 12.sp,
            )
          }

          Spacer(modifier = Modifier.height(14.dp))

          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
          ) {
            Text(
              text = "Format:",
              color = TextSecondary,
              fontSize = 12.sp,
              fontWeight = FontWeight.SemiBold,
            )
            SelectableChip(
              label = "🔒 Hash (#key=)",
              selected = !state.useQueryKeyFormat,
              onClick = { onSelectShareFormat(false) },
            )
            SelectableChip(
              label = "💬 Compat (?key=)",
              selected = state.useQueryKeyFormat,
              onClick = { onSelectShareFormat(true) },
            )
          }

          Spacer(modifier = Modifier.height(6.dp))

          if (state.useQueryKeyFormat && !state.lastUsedPassphrase) {
            AlertBox(
              type = AlertType.WARNING,
              title = "Compatibility Mode Warning:",
              message = "?key= places the decryption key in the URL query string (visible to server/proxy HTTP logs). Pair with a passphrase or switch to #key=.",
            )
            Spacer(modifier = Modifier.height(8.dp))
          } else {
            Text(
              text = "Hash (#key=): Recommended — key stays purely client-side. Compat (?key=): prevents messaging apps from cutting at #.",
              color = TextMuted,
              fontSize = 11.sp,
              lineHeight = 15.sp,
            )
          }

          Spacer(modifier = Modifier.height(10.dp))

          SelectionContainer {
            Box(
              modifier =
                Modifier
                  .fillMaxWidth()
                  .background(BgPrimary, RoundedCornerShape(8.dp))
                  .border(1.dp, AccentPrimary, RoundedCornerShape(8.dp))
                  .padding(12.dp)
            ) {
              Text(
                text = shareUrl,
                color = AccentPrimary,
                fontFamily = FontFamily.Monospace,
                fontSize = 13.sp,
                lineHeight = 18.sp,
              )
            }
          }

          if (state.generatedShareB != null) {
            Spacer(modifier = Modifier.height(12.dp))
            Surface(
              color = BgSurfaceElevated,
              shape = RoundedCornerShape(10.dp),
              border = BorderStroke(1.dp, WarningPrimary.copy(alpha = 0.5f)),
              modifier = Modifier.fillMaxWidth(),
            ) {
              Column(modifier = Modifier.padding(12.dp)) {
                Text(
                  text = "🔑 2-Channel Share B (Send via a different channel!)",
                  color = WarningTextLight,
                  fontSize = 12.sp,
                  fontWeight = FontWeight.Bold,
                )
                Spacer(modifier = Modifier.height(6.dp))
                SelectionContainer {
                  Text(
                    text = state.generatedShareB,
                    color = TextPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                  )
                }
                Spacer(modifier = Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                  OutlinedButton(
                    onClick = onCopyGeneratedShareB,
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.dp, BorderColor),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                  ) {
                    Text(
                      text = if (state.copyShareBFeedback) "✓ Copied Share B" else "📋 Copy Share B",
                      color = AccentPrimary,
                      fontSize = 12.sp,
                    )
                  }
                  OutlinedButton(
                    onClick = { shareTextIntent(context, state.generatedShareB, "Share BurnBin Key Share B") },
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.dp, BorderColor),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                  ) {
                    Text(text = "📤 Share B", color = TextPrimary, fontSize = 12.sp)
                  }
                }
              }
            }
          }

          if (state.clipboardCountdownSeconds > 0) {
            Spacer(modifier = Modifier.height(8.dp))
            Row(
              modifier =
                Modifier
                  .fillMaxWidth()
                  .background(BgSurfaceElevated, RoundedCornerShape(8.dp))
                  .border(1.dp, BorderColor, RoundedCornerShape(8.dp))
                  .padding(horizontal = 12.dp, vertical = 8.dp),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Text(
                text = "🔒 Auto-clearing clipboard in ${state.clipboardCountdownSeconds}s",
                color = WarningTextLight,
                fontSize = 12.sp,
              )
              Text(
                text = "Clear Now",
                color = AccentPrimary,
                fontSize = 12.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.clickable { onClearClipboardNow() },
              )
            }
          }

          Spacer(modifier = Modifier.height(12.dp))

          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            Button(
              onClick = onCopyGeneratedLink,
              shape = RoundedCornerShape(10.dp),
              colors =
                ButtonDefaults.buttonColors(
                  containerColor = if (state.copyLinkFeedback) AccentPrimary else BgSurfaceElevated,
                  contentColor = if (state.copyLinkFeedback) AccentDarkText else TextPrimary,
                ),
              border = BorderStroke(1.dp, if (state.copyLinkFeedback) AccentPrimary else BorderColor),
              contentPadding = PaddingValues(vertical = 12.dp),
              modifier = Modifier.weight(1f),
            ) {
              Text(
                text = if (state.copyLinkFeedback) "✓ Copied!" else "📋 Copy Link",
                fontWeight = FontWeight.Bold,
                fontSize = 14.sp,
              )
            }

            Button(
              onClick = { shareTextIntent(context, shareUrl) },
              shape = RoundedCornerShape(10.dp),
              colors =
                ButtonDefaults.buttonColors(
                  containerColor = AccentPrimary,
                  contentColor = AccentDarkText,
                ),
              contentPadding = PaddingValues(vertical = 12.dp),
              modifier = Modifier.weight(1f),
            ) {
              Text(
                text = "📤 Share Link",
                fontWeight = FontWeight.Bold,
                fontSize = 14.sp,
              )
            }
          }

          Spacer(modifier = Modifier.height(10.dp))

          OutlinedButton(
            onClick = {
              val viewsNote =
                if (state.selectedMaxViews == 1) "This secret self-destructs after 1 view."
                else "This secret self-destructs after ${state.selectedMaxViews} views."
              val passNote =
                if (state.lastUsedPassphrase) "\nA separate passphrase is required to unlock it."
                else ""
              val splitNote =
                if (state.generatedShareB != null) "\nA separate Key Share B is also required."
                else ""
              val body =
                "I shared an end-to-end encrypted secret with you via BurnBin.\n" +
                  "$viewsNote$passNote$splitNote\n$shareUrl"
              shareTextIntent(context, body)
            },
            shape = RoundedCornerShape(10.dp),
            border = BorderStroke(1.dp, BorderColor),
            colors = ButtonDefaults.outlinedButtonColors(contentColor = TextPrimary),
            contentPadding = PaddingValues(vertical = 11.dp),
            modifier = Modifier.fillMaxWidth(),
          ) {
            Text(text = "✉️ Share + Safety Note", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
          }

          Spacer(modifier = Modifier.height(10.dp))

          OutlinedButton(
            onClick = { showQrCard = !showQrCard },
            shape = RoundedCornerShape(10.dp),
            border = BorderStroke(1.dp, BorderColor),
            colors = ButtonDefaults.outlinedButtonColors(contentColor = AccentPrimary),
            contentPadding = PaddingValues(vertical = 10.dp),
            modifier = Modifier.fillMaxWidth(),
          ) {
            Text(
              text = if (showQrCard) "▲ Hide QR Code" else "📱 Show QR Code (In-Person Scan)",
              fontWeight = FontWeight.SemiBold,
              fontSize = 13.sp,
            )
          }

          if (showQrCard) {
            val qrBitmap by produceState<Bitmap?>(initialValue = null, key1 = shareUrl) {
              value = withContext(Dispatchers.Default) { generateQrBitmap(shareUrl, 512) }
            }
            Spacer(modifier = Modifier.height(10.dp))
            if (qrBitmap == null) {
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.Center,
              ) {
                CircularProgressIndicator(color = AccentPrimary, strokeWidth = 2.dp, modifier = Modifier.size(28.dp))
              }
            } else {
              val bmp = qrBitmap!!
              Surface(
                color = Color.White,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.align(Alignment.CenterHorizontally),
              ) {
                Image(
                  bitmap = bmp.asImageBitmap(),
                  contentDescription = "QR Code for BurnBin secret link",
                  modifier = Modifier.size(220.dp).padding(12.dp),
                )
              }
              Spacer(modifier = Modifier.height(8.dp))
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
              ) {
                OutlinedButton(
                  onClick = {
                    pendingQrBitmap = bmp
                    onStartSavingFile()
                    saveQrLauncher.launch("burnbin-qr.png")
                  },
                  shape = RoundedCornerShape(8.dp),
                  border = BorderStroke(1.dp, BorderColor),
                  modifier = Modifier.weight(1f),
                ) {
                  Text(text = "💾 Save QR PNG", color = TextPrimary, fontSize = 12.sp)
                }
                OutlinedButton(
                  onClick = { shareBitmapQr(context, bmp) },
                  shape = RoundedCornerShape(8.dp),
                  border = BorderStroke(1.dp, BorderColor),
                  modifier = Modifier.weight(1f),
                ) {
                  Text(text = "📤 Share QR", color = AccentPrimary, fontSize = 12.sp)
                }
              }
            }
          }

          Spacer(modifier = Modifier.height(14.dp))

          AlertBox(
            type = AlertType.WARNING,
            title = "Burn Warning:",
            message =
              "The server will permanently delete this secret once the view limit is reached. Do not open the link yourself if you selected 1 view!",
          )

          Spacer(modifier = Modifier.height(14.dp))

          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            OutlinedButton(
              onClick = onOpenGeneratedInReveal,
              shape = RoundedCornerShape(10.dp),
              border = BorderStroke(1.dp, BorderColor),
              colors = ButtonDefaults.outlinedButtonColors(contentColor = TextSecondary),
              contentPadding = PaddingValues(vertical = 12.dp),
              modifier = Modifier.weight(1f),
            ) {
              Text(text = "🔓 Open Secret", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
            }

            OutlinedButton(
              onClick = {
                showQrCard = false
                onResetCreateForm()
              },
              shape = RoundedCornerShape(10.dp),
              border = BorderStroke(1.dp, BorderColor),
              colors = ButtonDefaults.outlinedButtonColors(contentColor = TextPrimary),
              contentPadding = PaddingValues(vertical = 12.dp),
              modifier = Modifier.weight(1f),
            ) {
              Text(text = "+ Create Another", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
            }
          }
        }
      }
    }

    SentSecretsSection(
      trackedSecrets = state.trackedSecrets,
      trackingDisabled = state.trackingDisabled,
      trackerError = state.trackerError,
      onCheckStatus = onCheckTrackedStatus,
      onBurnNow = onBurnTrackedSecret,
      onDismiss = onDismissTrackedSecret,
      onClearAll = onClearAllTrackedSecrets,
    )

    SecurityHighlightsSection()

    Text(
      text = "Zero-Knowledge BurnBin v3 • AES-256-GCM + PBKDF2-600k • No cookies or trackers",
      color = TextMuted,
      fontSize = 12.sp,
      textAlign = TextAlign.Center,
      modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp),
    )
  }
}
