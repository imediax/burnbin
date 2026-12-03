package com.burnbin.app.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.burnbin.app.data.TrackedDropItem
import com.burnbin.app.data.TrackedSecretItem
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
import com.burnbin.app.theme.TextMuted
import com.burnbin.app.theme.TextPrimary
import com.burnbin.app.theme.TextSecondary
import com.burnbin.app.ui.create.SentSecretsListContent

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ActivityBottomSheet(
  initialTab: Int = 0,
  trackedSecrets: List<TrackedSecretItem>,
  trackedDrops: List<TrackedDropItem>,
  trackingDisabled: Boolean,
  trackerError: String?,
  dropError: String?,
  onDismissRequest: () -> Unit,
  onCheckSecretStatus: (TrackedSecretItem) -> Unit,
  onBurnSecretNow: (TrackedSecretItem) -> Unit,
  onDismissSecret: (String) -> Unit,
  onClearAllSecrets: () -> Unit,
  onCheckDropStatus: (TrackedDropItem) -> Unit,
  onRevokeDrop: (TrackedDropItem) -> Unit,
  onDismissDrop: (String) -> Unit,
  onClearAllDrops: () -> Unit,
) {
  val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
  var selectedTab by rememberSaveable(initialTab) { mutableIntStateOf(initialTab) }

  ModalBottomSheet(
    onDismissRequest = onDismissRequest,
    sheetState = sheetState,
    containerColor = BgSurface,
    contentColor = TextPrimary,
  ) {
    Column(
      modifier =
        Modifier
          .fillMaxWidth()
          .heightIn(max = 560.dp)
          .padding(horizontal = 16.dp)
          .padding(bottom = 24.dp),
      verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
      ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
          Icon(
            imageVector = BurnBinIcons.Activity,
            contentDescription = null,
            tint = SecretGreenText,
            modifier = Modifier.size(18.dp),
          )
          Text(
            text = "Activity",
            color = TextPrimary,
            fontSize = 18.sp,
            fontWeight = FontWeight.Bold,
          )
        }
        TextButton(onClick = onDismissRequest) {
          Text(text = "Close", color = TextSecondary, fontSize = 13.sp)
        }
      }

      Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        SelectableChip(
          label = "Sent (${trackedSecrets.size})",
          selected = selectedTab == 0,
          onClick = { selectedTab = 0 },
        )
        SelectableChip(
          label = "Requests (${trackedDrops.size})",
          selected = selectedTab == 1,
          onClick = { selectedTab = 1 },
        )
      }

      Column(
        modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        if (selectedTab == 0) {
          SentSecretsListContent(
            trackedSecrets = trackedSecrets,
            trackingDisabled = trackingDisabled,
            trackerError = trackerError,
            onCheckStatus = onCheckSecretStatus,
            onBurnNow = onBurnSecretNow,
            onDismiss = onDismissSecret,
            onClearAll = onClearAllSecrets,
          )
        } else {
          RequestsListContent(
            trackedDrops = trackedDrops,
            dropError = dropError,
            onCheckDropStatus = { drop ->
              onCheckDropStatus(drop)
            },
            onRevokeDrop = onRevokeDrop,
            onDismissDrop = onDismissDrop,
            onClearAllDrops = onClearAllDrops,
          )
        }
      }
    }
  }
}

@Composable
private fun RequestsListContent(
  trackedDrops: List<TrackedDropItem>,
  dropError: String?,
  onCheckDropStatus: (TrackedDropItem) -> Unit,
  onRevokeDrop: (TrackedDropItem) -> Unit,
  onDismissDrop: (String) -> Unit,
  onClearAllDrops: () -> Unit,
) {
  Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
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
        text = "No secret requests stored on this device yet.",
        color = TextSecondary,
        fontSize = 13.sp,
      )
    } else {
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.End,
      ) {
        TextButton(
          onClick = onClearAllDrops,
          contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
        ) {
          Text(text = "Clear Requests", color = DangerTextLight, fontSize = 12.sp)
        }
      }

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
