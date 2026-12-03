package com.burnbin.app.ui.drop

import android.graphics.Bitmap
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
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
import androidx.compose.foundation.shape.CircleShape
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
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.burnbin.app.crypto.DecodedAttachment
import com.burnbin.app.data.TrackedDropItem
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
import com.burnbin.app.theme.InfoPrimary
import com.burnbin.app.theme.InfoTextLight
import com.burnbin.app.theme.SecretGreenText
import com.burnbin.app.theme.TabularMonoTextStyle
import com.burnbin.app.theme.TextMuted
import com.burnbin.app.theme.TextPrimary
import com.burnbin.app.theme.TextSecondary
import com.burnbin.app.ui.components.AlertBox
import com.burnbin.app.ui.components.AlertType
import com.burnbin.app.ui.components.BurnBinIcons
import com.burnbin.app.ui.components.SelectableChip
import com.burnbin.app.ui.components.TrustFooter
import com.burnbin.app.ui.components.burnBinTextFieldColors
import com.burnbin.app.ui.components.shareTextIntent
import com.burnbin.app.ui.main.BurnBinUiState
import com.burnbin.app.ui.main.DropSubmitUiState
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DropSecretScreen(
  state: BurnBinUiState,
  onDropLabelChange: (String) -> Unit,
  onSelectDropTtl: (Int) -> Unit,
  onCreateDrop: () -> Unit,
  onCopyDropUrl: () -> Unit,
  onClearGeneratedDrop: () -> Unit,
  onCheckDropStatus: (TrackedDropItem) -> Unit,
  onRevokeDrop: (TrackedDropItem) -> Unit,
  onDismissDrop: (String) -> Unit,
  onClearAllDrops: () -> Unit,
  onClearDropRevealed: () -> Unit,
  onCopySecretText: (String) -> Unit,
  onDropLinkInputChange: (String) -> Unit,
  onCheckDropLink: (String) -> Unit,
  onDropSubmitTextChange: (String) -> Unit,
  onAttachDropFiles: (List<Uri>) -> Unit,
  onRemoveDropAttachmentAt: (Int) -> Unit,
  onSubmitToDrop: () -> Unit,
  onResetDropSubmit: () -> Unit,
  onStartSavingFile: () -> Unit,
  onFinishSavingFile: () -> Unit,
  onBeforeExternalActivity: () -> Unit = {},
) {
  val context = LocalContext.current
  val scope = rememberCoroutineScope()
  val scrollState = rememberScrollState()
  var modeIsRequest by rememberSaveable(state.dropLinkInput) {
    mutableStateOf(state.dropLinkInput.isBlank() && state.dropSubmitUiState is DropSubmitUiState.Idle)
  }

  var pendingSaveAttachment by remember { mutableStateOf<DecodedAttachment?>(null) }
  val saveFileLauncher =
    rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri ->
      onFinishSavingFile()
      val att = pendingSaveAttachment
      pendingSaveAttachment = null
      if (uri != null && att != null) {
        scope.launch {
          val ok = withContext(Dispatchers.IO) { writeBytesToUri(context, uri, att.bytes) }
          Toast.makeText(context, if (ok) "Saved ${att.name}" else "Failed to save file", Toast.LENGTH_SHORT).show()
        }
      }
    }

  val dropAttachLauncher =
    rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
      if (uris.isNotEmpty()) onAttachDropFiles(uris)
    }

  val qrScanLauncher =
    rememberLauncherForActivityResult(ScanContract()) { scanResult ->
      val scanned = scanResult.contents?.trim()
      if (!scanned.isNullOrBlank()) {
        modeIsRequest = false
        onDropLinkInputChange(scanned)
        onCheckDropLink(scanned)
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
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
      SelectableChip(
        label = "Request Secret",
        selected = modeIsRequest,
        onClick = { modeIsRequest = true },
      )
      SelectableChip(
        label = "Send to Request",
        selected = !modeIsRequest,
        onClick = { modeIsRequest = false },
      )
    }

    if (!state.dropErrorBanner.isNullOrBlank()) {
      AlertBox(type = AlertType.DANGER, title = "Request Error:", message = state.dropErrorBanner)
    }

    if (modeIsRequest) {
      Surface(
        color = BgSurface,
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(1.dp, BorderColor),
        modifier = Modifier.fillMaxWidth(),
      ) {
        Column(modifier = Modifier.padding(20.dp)) {
          Text(
            text = "Request a Secret",
            color = TextPrimary,
            fontSize = 20.sp,
            fontWeight = FontWeight.Bold,
          )
          Spacer(modifier = Modifier.height(6.dp))
          Text(
            text = "Create a one-time request link so someone else can send you credentials or files safely. Only your device can decrypt what they send.",
            color = TextSecondary,
            fontSize = 13.sp,
            lineHeight = 19.sp,
          )

          if (state.generatedDropUrl == null) {
            Spacer(modifier = Modifier.height(14.dp))
            OutlinedTextField(
              value = state.dropRequestLabel,
              onValueChange = onDropLabelChange,
              label = { Text("Local Request Label (stays on this device)", fontSize = 12.sp) },
              singleLine = true,
              colors = burnBinTextFieldColors(),
              modifier = Modifier.fillMaxWidth(),
            )
            Spacer(modifier = Modifier.height(10.dp))
            FlowRow(
              horizontalArrangement = Arrangement.spacedBy(8.dp),
              verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              listOf(3600 to "1h", 86400 to "24h", 604800 to "7d").forEach { (sec, lbl) ->
                SelectableChip(
                  label = lbl,
                  selected = state.dropRequestTtlSeconds == sec,
                  onClick = { onSelectDropTtl(sec) },
                )
              }
            }
            Spacer(modifier = Modifier.height(14.dp))
            Button(
              onClick = onCreateDrop,
              enabled = !state.isCreatingDrop,
              shape = RoundedCornerShape(10.dp),
              colors = ButtonDefaults.buttonColors(containerColor = AccentPrimary, contentColor = AccentDarkText),
              modifier = Modifier.fillMaxWidth(),
            ) {
              Icon(
                imageVector = BurnBinIcons.Inbox,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
              )
              Spacer(modifier = Modifier.width(8.dp))
              Text(
                text = if (state.isCreatingDrop) "Generating Keys..." else "Generate Request Link",
                fontWeight = FontWeight.Bold,
              )
            }
          } else {
            Spacer(modifier = Modifier.height(12.dp))
            AlertBox(
              type = AlertType.INFO,
              title = "Key Fingerprint:",
              message = state.generatedDropFingerprint?.take(24).orEmpty() + "...",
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
                  text = state.generatedDropUrl,
                  color = SecretGreenText,
                  fontFamily = FontFamily.Monospace,
                  fontSize = 12.sp,
                )
              }
            }
            val qrBitmap by produceState<Bitmap?>(initialValue = null, key1 = state.generatedDropUrl) {
              value = withContext(Dispatchers.Default) { generateQrBitmap(state.generatedDropUrl, 400) }
            }
            qrBitmap?.let { bmp ->
              Spacer(modifier = Modifier.height(10.dp))
              Surface(
                color = Color.White,
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.align(Alignment.CenterHorizontally),
              ) {
                Image(
                  bitmap = bmp.asImageBitmap(),
                  contentDescription = "Request QR Code",
                  modifier = Modifier.size(180.dp).padding(10.dp),
                )
              }
            }
            Spacer(modifier = Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
              Button(
                onClick = onCopyDropUrl,
                colors = ButtonDefaults.buttonColors(containerColor = BgSurfaceElevated, contentColor = TextPrimary),
                border = BorderStroke(1.dp, BorderColor),
                modifier = Modifier.weight(1f),
              ) {
                Icon(
                  imageVector = if (state.copyDropLinkFeedback) BurnBinIcons.Check else BurnBinIcons.Copy,
                  contentDescription = null,
                  modifier = Modifier.size(16.dp),
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(text = if (state.copyDropLinkFeedback) "Copied" else "Copy")
              }
              Button(
                onClick = {
                  onBeforeExternalActivity()
                  shareTextIntent(context, state.generatedDropUrl, "Share BurnBin Request Link")
                },
                colors = ButtonDefaults.buttonColors(containerColor = AccentPrimary, contentColor = AccentDarkText),
                modifier = Modifier.weight(1f),
              ) {
                Icon(
                  imageVector = BurnBinIcons.Share,
                  contentDescription = null,
                  modifier = Modifier.size(16.dp),
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(text = "Share", fontWeight = FontWeight.Bold)
              }
            }
            Spacer(modifier = Modifier.height(8.dp))
            OutlinedButton(
              onClick = onClearGeneratedDrop,
              border = BorderStroke(1.dp, BorderColor),
              modifier = Modifier.fillMaxWidth(),
            ) {
              Text(text = "Create Another Request", color = TextPrimary)
            }
          }
        }
      }

      if (state.dropRevealedContent != null) {
        val revealed = state.dropRevealedContent
        Surface(
          color = BgSurface,
          shape = RoundedCornerShape(16.dp),
          border = BorderStroke(1.dp, AccentPrimary),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Icon(
                  imageVector = BurnBinIcons.Unlock,
                  contentDescription = null,
                  tint = SecretGreenText,
                  modifier = Modifier.size(18.dp),
                )
                Text(text = "Decrypted Submission", color = TextPrimary, fontSize = 18.sp, fontWeight = FontWeight.Bold)
              }
              TextButton(onClick = onClearDropRevealed) { Text(text = "Wipe", color = DangerTextLight) }
            }
            if (revealed.text.isNotBlank()) {
              SelectionContainer {
                Box(
                  modifier =
                    Modifier
                      .fillMaxWidth()
                      .background(BgInset, RoundedCornerShape(8.dp))
                      .border(1.dp, BorderColor, RoundedCornerShape(8.dp))
                      .padding(12.dp)
                ) {
                  Text(text = revealed.text, color = SecretGreenText, fontFamily = FontFamily.Monospace, fontSize = 13.sp)
                }
              }
              Button(
                onClick = { onCopySecretText(revealed.text) },
                colors = ButtonDefaults.buttonColors(containerColor = AccentPrimary, contentColor = AccentDarkText),
                modifier = Modifier.fillMaxWidth(),
              ) {
                Text(text = "Copy Secret", fontWeight = FontWeight.Bold)
              }
            }
            revealed.attachments.forEach { att ->
              Row(
                modifier =
                  Modifier
                    .fillMaxWidth()
                    .background(BgSurfaceElevated, RoundedCornerShape(8.dp))
                    .padding(10.dp),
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
                TextButton(
                  onClick = {
                    pendingSaveAttachment = att
                    onBeforeExternalActivity()
                    onStartSavingFile()
                    saveFileLauncher.launch(att.name)
                  }
                ) {
                  Text(text = "Save", color = SecretGreenText)
                }
              }
            }
          }
        }
      }

      PendingRequestsCard(
        trackedDrops = state.trackedDrops,
        dropError = state.dropErrorBanner,
        onCheckDropStatus = onCheckDropStatus,
        onRevokeDrop = onRevokeDrop,
        onDismissDrop = onDismissDrop,
        onClearAllDrops = onClearAllDrops,
      )
    } else {
      // Send to Request (Sender)
      Surface(
        color = BgSurface,
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(1.dp, BorderColor),
        modifier = Modifier.fillMaxWidth(),
      ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
          ) {
            Text(text = "Send an Encrypted Secret", color = TextPrimary, fontSize = 18.sp, fontWeight = FontWeight.Bold)
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
              Text(
                text = "Scan QR",
                color = SecretGreenText,
                fontSize = 12.sp,
                modifier = Modifier.clickable {
                  onBeforeExternalActivity()
                  qrScanLauncher.launch(ScanOptions().apply { setPrompt("Scan Request QR"); setBeepEnabled(false) })
                },
              )
              Text(
                text = "Paste",
                color = SecretGreenText,
                fontSize = 12.sp,
                modifier = Modifier.clickable {
                  val clip = readClipboard(context)
                  if (!clip.isNullOrBlank()) {
                    onDropLinkInputChange(clip)
                    onCheckDropLink(clip)
                  }
                },
              )
            }
          }

          OutlinedTextField(
            value = state.dropLinkInput,
            onValueChange = { onDropLinkInputChange(it) },
            placeholder = { Text("${state.serverUrl}/drop/...#pub=...&wt=...", color = TextMuted, fontSize = 12.sp) },
            singleLine = true,
            keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Uri),
            textStyle = TextStyle(color = TextPrimary, fontFamily = FontFamily.Monospace, fontSize = 12.sp),
            colors = burnBinTextFieldColors(),
            modifier = Modifier.fillMaxWidth(),
          )

          Button(
            onClick = { onCheckDropLink(state.dropLinkInput) },
            colors = ButtonDefaults.buttonColors(containerColor = BgSurfaceElevated, contentColor = TextPrimary),
            border = BorderStroke(1.dp, BorderColor),
            modifier = Modifier.fillMaxWidth(),
          ) {
            Text(text = "Verify Request Link")
          }

          when (val ds = state.dropSubmitUiState) {
            DropSubmitUiState.Idle -> Unit
            DropSubmitUiState.Checking -> {
              Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center) {
                CircularProgressIndicator(color = AccentPrimary, modifier = Modifier.size(24.dp))
              }
            }
            is DropSubmitUiState.Error -> {
              AlertBox(type = AlertType.DANGER, title = null, message = ds.message)
            }
            is DropSubmitUiState.Ready -> {
              var showKeyDetails by rememberSaveable(ds.meta.pubFingerprint) { mutableStateOf(false) }
              Surface(
                color = AccentPrimary.copy(alpha = 0.12f),
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, AccentPrimary.copy(alpha = 0.35f)),
                modifier = Modifier.fillMaxWidth(),
              ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                  Row(
                    modifier =
                      Modifier
                        .fillMaxWidth()
                        .clickable { showKeyDetails = !showKeyDetails }
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                  ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                      Icon(
                        imageVector = BurnBinIcons.Shield,
                        contentDescription = null,
                        tint = SecretGreenText,
                        modifier = Modifier.size(16.dp),
                      )
                      Text(
                        text = "Verified recipient key",
                        color = SecretGreenText,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                      )
                    }
                    Text(
                      text = if (showKeyDetails) "Hide" else "Fingerprint",
                      color = TextSecondary,
                      fontSize = 11.sp,
                    )
                  }
                  AnimatedVisibility(visible = showKeyDetails) {
                    Column(modifier = Modifier.padding(start = 12.dp, end = 12.dp, bottom = 10.dp)) {
                      Text(
                        text = ds.meta.pubFingerprint.uppercase().chunked(4).joinToString(" "),
                        color = TextPrimary,
                        style = TabularMonoTextStyle.copy(fontSize = 11.sp),
                      )
                    }
                  }
                }
              }

              OutlinedTextField(
                value = state.dropSubmitText,
                onValueChange = onDropSubmitTextChange,
                label = { Text("Secret Content", fontSize = 12.sp) },
                minLines = 4,
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                colors = burnBinTextFieldColors(),
                modifier = Modifier.fillMaxWidth(),
              )
              OutlinedButton(
                onClick = {
                  onBeforeExternalActivity()
                  dropAttachLauncher.launch(arrayOf("*/*"))
                },
                border = BorderStroke(1.dp, BorderColor),
                modifier = Modifier.fillMaxWidth(),
              ) {
                Text(text = "Attach Files (${state.dropSubmitAttachments.size})", color = SecretGreenText)
              }
              state.dropSubmitAttachments.forEachIndexed { idx, att ->
                Row(
                  modifier = Modifier.fillMaxWidth(),
                  horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                  Text(text = "${att.name} (${formatByteSize(att.size)})", color = TextSecondary, fontSize = 12.sp)
                  Text(
                    text = "Remove",
                    color = DangerTextLight,
                    fontSize = 12.sp,
                    modifier = Modifier.clickable { onRemoveDropAttachmentAt(idx) },
                  )
                }
              }
              if (!ds.error.isNullOrBlank()) {
                AlertBox(type = AlertType.DANGER, title = null, message = ds.error)
              }
              Button(
                onClick = onSubmitToDrop,
                enabled = !ds.isSubmitting,
                colors = ButtonDefaults.buttonColors(containerColor = AccentPrimary, contentColor = AccentDarkText),
                modifier = Modifier.fillMaxWidth(),
              ) {
                Icon(
                  imageVector = BurnBinIcons.Lock,
                  contentDescription = null,
                  modifier = Modifier.size(16.dp),
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                  text = if (ds.isSubmitting) "Encrypting & Sending..." else "Encrypt & Deliver Secret",
                  fontWeight = FontWeight.Bold,
                )
              }
            }
            is DropSubmitUiState.Submitted -> {
              AlertBox(
                type = AlertType.INFO,
                title = "Delivered & Locked:",
                message = "Your encrypted secret was delivered for request #${ds.dropId}. Only the requester can unlock it.",
              )
              OutlinedButton(onClick = onResetDropSubmit, modifier = Modifier.fillMaxWidth()) {
                Text(text = "Done", color = TextPrimary)
              }
            }
          }
        }
      }
    }

    TrustFooter()
  }
}

@Composable
private fun PendingRequestsCard(
  trackedDrops: List<TrackedDropItem>,
  dropError: String?,
  onCheckDropStatus: (TrackedDropItem) -> Unit,
  onRevokeDrop: (TrackedDropItem) -> Unit,
  onDismissDrop: (String) -> Unit,
  onClearAllDrops: () -> Unit,
) {
  Surface(
    color = BgSurface,
    shape = RoundedCornerShape(16.dp),
    border = BorderStroke(1.dp, BorderColor),
    modifier = Modifier.fillMaxWidth(),
  ) {
    Column(
      modifier = Modifier.padding(16.dp),
      verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
      ) {
        Text(
          text = "Pending Incoming Requests",
          color = TextPrimary,
          fontSize = 16.sp,
          fontWeight = FontWeight.Bold,
        )
        if (trackedDrops.isNotEmpty()) {
          TextButton(
            onClick = onClearAllDrops,
            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
          ) {
            Text(text = "Clear Requests", color = DangerTextLight, fontSize = 12.sp)
          }
        }
      }
      Text(
        text = "Private decryption keys for incoming requests stay locally on this device and wipe once decrypted.",
        color = TextMuted,
        fontSize = 12.sp,
        lineHeight = 16.sp,
      )
      if (!dropError.isNullOrBlank()) {
        AlertBox(type = AlertType.DANGER, title = null, message = dropError)
      }

      if (trackedDrops.isEmpty()) {
        Text(
          text = "No pending requests stored on this device.",
          color = TextSecondary,
          fontSize = 13.sp,
        )
      } else {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
          trackedDrops.forEach { drop ->
            val statusLabel =
              when (drop.status) {
                "filled" -> "Ready to Decrypt"
                "consumed" -> "Decrypted & Burned"
                "revoked" -> "Revoked"
                else -> "Open"
              }
            val statusColor =
              when (drop.status) {
                "filled" -> InfoTextLight
                "open" -> SecretGreenText
                "consumed", "revoked" -> DangerTextLight
                else -> TextMuted
              }
            val statusBg =
              when (drop.status) {
                "filled" -> InfoPrimary.copy(alpha = 0.14f)
                "open" -> AccentPrimary.copy(alpha = 0.14f)
                "consumed", "revoked" -> DangerPrimary.copy(alpha = 0.14f)
                else -> BgSurfaceElevated
              }

            Surface(
              color = BgInset,
              shape = RoundedCornerShape(10.dp),
              border = BorderStroke(1.dp, BorderColor),
              modifier = Modifier.fillMaxWidth(),
            ) {
              Column(
                modifier = Modifier.padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
              ) {
                Row(
                  modifier = Modifier.fillMaxWidth(),
                  horizontalArrangement = Arrangement.SpaceBetween,
                  verticalAlignment = Alignment.CenterVertically,
                ) {
                  Text(
                    text = drop.label.ifBlank { "Request #${drop.id}" },
                    color = TextPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                  )
                  Spacer(modifier = Modifier.width(8.dp))
                  Box(
                    modifier =
                      Modifier
                        .background(statusBg, CircleShape)
                        .border(1.dp, statusColor.copy(alpha = 0.4f), CircleShape)
                        .padding(horizontal = 8.dp, vertical = 2.dp),
                  ) {
                    Text(
                      text = statusLabel,
                      color = statusColor,
                      fontSize = 11.sp,
                      fontWeight = FontWeight.Bold,
                    )
                  }
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                  if (drop.readToken.isNotBlank() && drop.privateKeyPkcs8B64u.isNotBlank()) {
                    OutlinedButton(
                      onClick = { onCheckDropStatus(drop) },
                      shape = RoundedCornerShape(8.dp),
                      border = BorderStroke(1.dp, BorderColor),
                      contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    ) {
                      Text(
                        text = if (drop.status == "filled") "Decrypt & Burn" else "Check / Unlock",
                        color = SecretGreenText,
                        fontSize = 11.sp,
                      )
                    }
                    OutlinedButton(
                      onClick = { onRevokeDrop(drop) },
                      shape = RoundedCornerShape(8.dp),
                      border = BorderStroke(1.dp, DangerPrimary.copy(alpha = 0.5f)),
                      contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    ) {
                      Text(text = "Revoke", color = DangerTextLight, fontSize = 11.sp)
                    }
                  }
                  TextButton(
                    onClick = { onDismissDrop(drop.id) },
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                  ) {
                    Text(text = "Dismiss", color = TextMuted, fontSize = 11.sp)
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}
