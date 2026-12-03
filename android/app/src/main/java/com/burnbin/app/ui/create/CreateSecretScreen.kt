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
import androidx.compose.material3.Icon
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.burnbin.app.crypto.SecretCrypto
import com.burnbin.app.data.TrackedSecretsStore
import com.burnbin.app.security.formatByteSize
import com.burnbin.app.security.generateQrBitmap
import com.burnbin.app.security.readClipboard
import com.burnbin.app.security.saveBitmapAsPngToUri
import com.burnbin.app.security.shareBitmapQr
import com.burnbin.app.theme.AccentDarkText
import com.burnbin.app.theme.AccentPrimary
import com.burnbin.app.theme.BgInset
import com.burnbin.app.theme.BgSurface
import com.burnbin.app.theme.BgSurfaceElevated
import com.burnbin.app.theme.BorderColor
import com.burnbin.app.theme.DangerPrimary
import com.burnbin.app.theme.DangerTextLight
import com.burnbin.app.theme.InfoPrimary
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
import com.burnbin.app.ui.components.DisclosureSection
import com.burnbin.app.ui.components.SelectableChip
import com.burnbin.app.ui.components.TrustFooter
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
  onCopyGeneratedLink: () -> Unit,
  onCopyGeneratedShareB: () -> Unit,
  onClearClipboardNow: () -> Unit,
  onOpenGeneratedInReveal: () -> Unit,
  onResetCreateForm: () -> Unit,
  onStartSavingFile: () -> Unit,
  onFinishSavingFile: () -> Unit,
  onBeforeExternalActivity: () -> Unit = {},
) {
  val context = LocalContext.current
  val scope = rememberCoroutineScope()
  val scrollState = rememberScrollState()
  var showQrCard by rememberSaveable(state.generatedSecretId) { mutableStateOf(false) }
  var showSecurityOptions by rememberSaveable { mutableStateOf(false) }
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
      300 to "5m",
      600 to "10m",
      3600 to "1h",
      86400 to "24h",
      604800 to "7d",
      2592000 to "30d",
    )

  val viewOptions =
    listOf(
      1 to "1 view",
      3 to "3 views",
      5 to "5 views",
    )

  val activeSecurityCount =
    listOf(
      state.usePassphrase,
      state.useSplitSecret,
      state.requestBurnReceipt && state.vaultConfig.features.receipts,
    ).count { it }

  Column(
    modifier =
      Modifier
        .fillMaxSize()
        .verticalScroll(scrollState)
        .padding(horizontal = 16.dp, vertical = 6.dp),
    verticalArrangement = Arrangement.spacedBy(14.dp),
  ) {
    if (state.generatedShareUrl == null) {
      Surface(
        color = BgSurface,
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(1.dp, BorderColor),
        modifier = Modifier.fillMaxWidth(),
      ) {
        Column(modifier = Modifier.padding(18.dp)) {
          Text(
            text = "Share a Self-Destructing Secret",
            color = TextPrimary,
            fontSize = 20.sp,
            fontWeight = FontWeight.Bold,
          )
          Spacer(modifier = Modifier.height(6.dp))
          Text(
            text = "Encrypted locally on your device before upload. Permanently burned once read or expired.",
            color = TextSecondary,
            fontSize = 13.sp,
            lineHeight = 19.sp,
          )

          Spacer(modifier = Modifier.height(14.dp))

          // Tier 1: Format & Secret Payload
          Text(
            text = "Secret Format",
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
                Row(
                  verticalAlignment = Alignment.CenterVertically,
                  horizontalArrangement = Arrangement.spacedBy(4.dp),
                  modifier =
                    Modifier
                      .clip(RoundedCornerShape(6.dp))
                      .clickable { onGenerateStrongPassword() }
                      .padding(horizontal = 6.dp, vertical = 2.dp),
                ) {
                  Icon(
                    imageVector = BurnBinIcons.Sparkles,
                    contentDescription = null,
                    tint = SecretGreenText,
                    modifier = Modifier.size(14.dp),
                  )
                  Text(
                    text = "Generate Password",
                    color = SecretGreenText,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                  )
                }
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
                Row(
                  verticalAlignment = Alignment.CenterVertically,
                  horizontalArrangement = Arrangement.spacedBy(4.dp),
                  modifier =
                    Modifier
                      .clip(RoundedCornerShape(6.dp))
                      .clickable { onGenerateStrongPassword() }
                      .padding(horizontal = 6.dp, vertical = 2.dp),
                ) {
                  Icon(
                    imageVector = BurnBinIcons.Sparkles,
                    contentDescription = null,
                    tint = SecretGreenText,
                    modifier = Modifier.size(14.dp),
                  )
                  Text(
                    text = "Generate Key",
                    color = SecretGreenText,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                  )
                }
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
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                  Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                    modifier =
                      Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .clickable { onGenerateStrongPassword() }
                        .padding(horizontal = 6.dp, vertical = 2.dp),
                  ) {
                    Icon(
                      imageVector = BurnBinIcons.Sparkles,
                      contentDescription = null,
                      tint = SecretGreenText,
                      modifier = Modifier.size(14.dp),
                    )
                    Text(
                      text = "Generate",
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
                          if (!clip.isNullOrEmpty()) {
                            onSecretTextChange(clip)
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
                      text = "Paste",
                      color = SecretGreenText,
                      fontSize = 12.sp,
                      fontWeight = FontWeight.SemiBold,
                    )
                  }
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
                  label = if (state.pwIncludeSymbols) "Symbols: On" else "Symbols: Off",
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
                        else -> "Paste an API key, token, password, or note..."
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
                minLines = 5,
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
                  style = TabularMonoTextStyle.copy(fontSize = 12.sp),
                )
              }
            }
          }

          Spacer(modifier = Modifier.height(12.dp))

          // File Attachments Picker
          val totalAttBytes = state.selectedAttachments.sumOf { it.size.toLong() }
          val cfg = state.vaultConfig
          val ceilingBytes = if (cfg.features.chunkedUploads) cfg.maxChunkedTotalBytes else cfg.maxAttachmentBytes
          Surface(
            color = BgInset,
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
                        "Large upload: encrypted chunking enabled"
                      } else {
                        "Attach files encrypted locally before upload"
                      },
                    color = TextMuted,
                    fontSize = 11.sp,
                  )
                }
                Spacer(modifier = Modifier.width(8.dp))
                OutlinedButton(
                  onClick = {
                    onBeforeExternalActivity()
                    attachmentPickerLauncher.launch(arrayOf("*/*"))
                  },
                  shape = RoundedCornerShape(8.dp),
                  border = BorderStroke(1.dp, BorderColor),
                  contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                ) {
                  Icon(
                    imageVector = BurnBinIcons.Paperclip,
                    contentDescription = null,
                    tint = SecretGreenText,
                    modifier = Modifier.size(14.dp),
                  )
                  Spacer(modifier = Modifier.width(6.dp))
                  Text(text = "Add Files", color = SecretGreenText, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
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
                          .background(BgSurfaceElevated, RoundedCornerShape(8.dp))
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
                      Icon(
                        imageVector = BurnBinIcons.Close,
                        contentDescription = "Remove ${att.name}",
                        tint = DangerTextLight,
                        modifier =
                          Modifier
                            .size(20.dp)
                            .clip(RoundedCornerShape(4.dp))
                            .clickable { onRemoveAttachmentAt(idx) }
                            .padding(2.dp),
                      )
                    }
                  }
                }
              }
            }
          }

          Spacer(modifier = Modifier.height(14.dp))

          // Tier 2: Compact Destruction Defaults
          Column(
            modifier =
              Modifier
                .fillMaxWidth()
                .background(BgSurfaceElevated, RoundedCornerShape(12.dp))
                .border(1.dp, BorderColor, RoundedCornerShape(12.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
          ) {
            Column {
              Text(
                text = "Expires After",
                color = TextSecondary,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
              )
              Spacer(modifier = Modifier.height(6.dp))
              FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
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
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
              )
              Spacer(modifier = Modifier.height(6.dp))
              FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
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

          // Tier 3: Additional Security (Progressive Disclosure)
          DisclosureSection(
            title = "Additional Security",
            badgeText = if (activeSecurityCount > 0) "$activeSecurityCount active" else "Optional",
            badgeActive = activeSecurityCount > 0,
            expanded = showSecurityOptions,
            onToggle = { showSecurityOptions = !showSecurityOptions },
          ) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
              Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier =
                  Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .clickable { onToggleUsePassphrase(!state.usePassphrase) }
                    .padding(vertical = 2.dp),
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
                  text = "Require a custom passphrase to decrypt",
                  color = TextSecondary,
                  fontSize = 13.sp,
                  fontWeight = FontWeight.SemiBold,
                )
              }

              if (state.usePassphrase) {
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
                        Text(text = "Generate", color = SecretGreenText, fontSize = 12.sp)
                      }
                      TextButton(
                        onClick = onToggleShowPassphrase,
                        contentPadding = PaddingValues(horizontal = 6.dp),
                      ) {
                        Text(
                          text = if (state.showPassphraseText) "Hide" else "Show",
                          color = SecretGreenText,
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
                      trackColor = BgInset,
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

                Text(
                  text = "Recipients get 5 attempts before the secret wipes locally.",
                  color = TextMuted,
                  fontSize = 11.sp,
                )
              }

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
                    text = "Split key across 2 channels",
                    color = TextSecondary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                  )
                  Text(
                    text = "Link carries Share A; you send Share B separately.",
                    color = TextMuted,
                    fontSize = 11.sp,
                  )
                }
              }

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
                      text = "Enable burn receipt",
                      color = TextSecondary,
                      fontSize = 13.sp,
                      fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                      text = "Verify consumption or expiry in Activity without storing reader metadata.",
                      color = TextMuted,
                      fontSize = 11.sp,
                    )
                  }
                }
              }
            }
          }

          Spacer(modifier = Modifier.height(10.dp))

          // Tier 4: Local Label & Payload Inspector
          DisclosureSection(
            title = "Local Label & Payload Inspector",
            badgeText = "Privacy check",
            expanded = showPrivacyInspector,
            onToggle = { showPrivacyInspector = !showPrivacyInspector },
          ) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
              OutlinedTextField(
                value = state.localLabel,
                onValueChange = onLocalLabelChange,
                label = { Text("Local Label (stays on this device)", fontSize = 12.sp) },
                placeholder = { Text("e.g. Staging API key for Alex", color = TextMuted, fontSize = 13.sp) },
                singleLine = true,
                shape = RoundedCornerShape(8.dp),
                colors = burnBinTextFieldColors(),
                modifier = Modifier.fillMaxWidth(),
              )

              val estPlainBytes =
                state.secretText.toByteArray(Charsets.UTF_8).size +
                  state.credUsername.length + state.credPassword.length + state.wifiSsid.length +
                  state.selectedAttachments.sumOf { it.size }
              Text(
                text =
                  "Uploaded: AES-256-GCM ciphertext (~${formatByteSize((estPlainBytes * 4 / 3) + 64)}), IV, optional salt.\n" +
                    "Never uploaded: Plaintext, filenames, local label, Share B, or #key=.\n" +
                    "Vault ceiling: ${formatByteSize(cfg.maxAttachmentBytes)} single / ${formatByteSize(cfg.maxChunkedTotalBytes)} chunked.",
                color = TextMuted,
                style = TabularMonoTextStyle.copy(fontSize = 11.sp, lineHeight = 16.sp),
              )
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

          Spacer(modifier = Modifier.height(16.dp))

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
              Icon(
                imageVector = BurnBinIcons.Lock,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
              )
              Spacer(modifier = Modifier.width(8.dp))
              Text(
                text = "Encrypt & Create Link",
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
          Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Icon(
              imageVector = BurnBinIcons.Shield,
              contentDescription = null,
              tint = SecretGreenText,
              modifier = Modifier.size(22.dp),
            )
            Text(
              text = "Secret Armed & Ready",
              color = SecretGreenText,
              fontSize = 20.sp,
              fontWeight = FontWeight.Bold,
            )
          }
          Spacer(modifier = Modifier.height(6.dp))
          Text(
            text = "Your secret is encrypted and stored. Share this one-time link with your recipient:",
            color = TextSecondary,
            fontSize = 13.sp,
          )

          val expiryLabel = TrackedSecretsStore.formatAbsoluteExpiry(state.generatedExpiresAtSec)
          if (expiryLabel.isNotBlank()) {
            Spacer(modifier = Modifier.height(4.dp))
            Text(
              text = "Expires $expiryLabel",
              color = TextMuted,
              style = TabularMonoTextStyle.copy(fontSize = 12.sp),
            )
          }

          Spacer(modifier = Modifier.height(10.dp))

          AlertBox(
            type = AlertType.INFO,
            title = "Fragment-Only Key (#key=):",
            message = "The 256-bit key lives only in the URL hash and never hits server logs.",
          )

          Spacer(modifier = Modifier.height(10.dp))

          SelectionContainer {
            Box(
              modifier =
                Modifier
                  .fillMaxWidth()
                  .background(BgInset, RoundedCornerShape(8.dp))
                  .border(1.dp, AccentPrimary, RoundedCornerShape(8.dp))
                  .padding(12.dp)
            ) {
              Text(
                text = shareUrl,
                color = SecretGreenText,
                fontFamily = FontFamily.Monospace,
                fontSize = 13.sp,
                lineHeight = 18.sp,
              )
            }
          }

          if (state.generatedShareB != null) {
            Spacer(modifier = Modifier.height(12.dp))
            Surface(
              color = WarningPrimary.copy(alpha = 0.1f),
              shape = RoundedCornerShape(10.dp),
              border = BorderStroke(1.dp, WarningPrimary.copy(alpha = 0.45f)),
              modifier = Modifier.fillMaxWidth(),
            ) {
              Column(modifier = Modifier.padding(12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                  Icon(
                    imageVector = BurnBinIcons.Key,
                    contentDescription = null,
                    tint = WarningTextLight,
                    modifier = Modifier.size(16.dp),
                  )
                  Text(
                    text = "Second-Channel Key (Share B)",
                    color = WarningTextLight,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold,
                  )
                }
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
                      text = if (state.copyShareBFeedback) "Copied Share B" else "Copy Share B",
                      color = SecretGreenText,
                      fontSize = 12.sp,
                    )
                  }
                  OutlinedButton(
                    onClick = { shareTextIntent(context, state.generatedShareB, "Share BurnBin Key Share B") },
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.dp, BorderColor),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                  ) {
                    Text(text = "Share B", color = TextPrimary, fontSize = 12.sp)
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
                text = "Auto-clearing clipboard in ${state.clipboardCountdownSeconds}s",
                color = WarningTextLight,
                style = TabularMonoTextStyle.copy(fontSize = 12.sp),
              )
              Text(
                text = "Clear Now",
                color = SecretGreenText,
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
              Icon(
                imageVector = if (state.copyLinkFeedback) BurnBinIcons.Check else BurnBinIcons.Copy,
                contentDescription = null,
                modifier = Modifier.size(16.dp),
              )
              Spacer(modifier = Modifier.width(6.dp))
              Text(
                text = if (state.copyLinkFeedback) "Copied" else "Copy Link",
                fontWeight = FontWeight.Bold,
                fontSize = 14.sp,
              )
            }

            Button(
              onClick = {
                onBeforeExternalActivity()
                shareTextIntent(context, shareUrl)
              },
              shape = RoundedCornerShape(10.dp),
              colors =
                ButtonDefaults.buttonColors(
                  containerColor = AccentPrimary,
                  contentColor = AccentDarkText,
                ),
              contentPadding = PaddingValues(vertical = 12.dp),
              modifier = Modifier.weight(1f),
            ) {
              Icon(
                imageVector = BurnBinIcons.Share,
                contentDescription = null,
                modifier = Modifier.size(16.dp),
              )
              Spacer(modifier = Modifier.width(6.dp))
              Text(
                text = "Share Link",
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
              onBeforeExternalActivity()
              shareTextIntent(context, body)
            },
            shape = RoundedCornerShape(10.dp),
            border = BorderStroke(1.dp, BorderColor),
            colors = ButtonDefaults.outlinedButtonColors(contentColor = TextPrimary),
            contentPadding = PaddingValues(vertical = 11.dp),
            modifier = Modifier.fillMaxWidth(),
          ) {
            Text(text = "Share + Safety Note", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
          }

          Spacer(modifier = Modifier.height(10.dp))

          OutlinedButton(
            onClick = { showQrCard = !showQrCard },
            shape = RoundedCornerShape(10.dp),
            border = BorderStroke(1.dp, BorderColor),
            colors = ButtonDefaults.outlinedButtonColors(contentColor = SecretGreenText),
            contentPadding = PaddingValues(vertical = 10.dp),
            modifier = Modifier.fillMaxWidth(),
          ) {
            Text(
              text = if (showQrCard) "Hide QR Code" else "Show QR Code (Second Device)",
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
                    onBeforeExternalActivity()
                    onStartSavingFile()
                    saveQrLauncher.launch("burnbin-qr.png")
                  },
                  shape = RoundedCornerShape(8.dp),
                  border = BorderStroke(1.dp, BorderColor),
                  modifier = Modifier.weight(1f),
                ) {
                  Text(text = "Save QR PNG", color = TextPrimary, fontSize = 12.sp)
                }
                OutlinedButton(
                  onClick = {
                    onBeforeExternalActivity()
                    shareBitmapQr(context, bmp)
                  },
                  shape = RoundedCornerShape(8.dp),
                  border = BorderStroke(1.dp, BorderColor),
                  modifier = Modifier.weight(1f),
                ) {
                  Text(text = "Share QR", color = SecretGreenText, fontSize = 12.sp)
                }
              }
            }
          }

          Spacer(modifier = Modifier.height(14.dp))

          AlertBox(
            type = AlertType.WARNING,
            title = "Do Not Preview Your Link:",
            message = "Opening a single-use link yourself immediately consumes and burns it.",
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
              Text(text = "Open Secret", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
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
              Text(text = "Share Another", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
            }
          }
        }
      }
    }

    TrustFooter()
  }
}
