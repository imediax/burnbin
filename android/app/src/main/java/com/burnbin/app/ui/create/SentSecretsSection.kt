package com.burnbin.app.ui.create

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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.burnbin.app.data.TrackedSecretItem
import com.burnbin.app.data.TrackedSecretsStore
import com.burnbin.app.theme.AccentPrimary
import com.burnbin.app.theme.BgInset
import com.burnbin.app.theme.BgSurfaceElevated
import com.burnbin.app.theme.BorderColor
import com.burnbin.app.theme.DangerPrimary
import com.burnbin.app.theme.DangerTextLight
import com.burnbin.app.theme.InfoTextLight
import com.burnbin.app.theme.SecretGreenText
import com.burnbin.app.theme.TabularMonoTextStyle
import com.burnbin.app.theme.TextMuted
import com.burnbin.app.theme.TextPrimary
import com.burnbin.app.theme.TextSecondary
import com.burnbin.app.ui.components.AlertBox
import com.burnbin.app.ui.components.AlertType
import kotlinx.coroutines.delay

@Composable
fun SentSecretsListContent(
  trackedSecrets: List<TrackedSecretItem>,
  trackingDisabled: Boolean,
  trackerError: String?,
  onCheckStatus: (TrackedSecretItem) -> Unit,
  onBurnNow: (TrackedSecretItem) -> Unit,
  onDismiss: (String) -> Unit,
  onClearAll: () -> Unit,
) {
  var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }

  LaunchedEffect(trackedSecrets.size) {
    if (trackedSecrets.isNotEmpty()) {
      while (true) {
        nowMs = System.currentTimeMillis()
        delay(1_000L)
      }
    }
  }

  Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
    Text(
      text = "Encrypted locally with Android Keystore. Only non-secret metadata (ID, expiry, revocation/receipt token) is stored.",
      color = TextMuted,
      fontSize = 12.sp,
      lineHeight = 16.sp,
    )
    if (trackingDisabled) {
      Text(
        text = "Local tracking is paused in Vault Settings.",
        color = InfoTextLight,
        fontSize = 12.sp,
        fontWeight = FontWeight.SemiBold,
      )
    }
    if (!trackerError.isNullOrBlank()) {
      AlertBox(type = AlertType.DANGER, title = null, message = trackerError)
    }

    if (trackedSecrets.isEmpty()) {
      Text(
        text = "No secrets tracked on this device yet.",
        color = TextSecondary,
        fontSize = 13.sp,
      )
    } else {
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.End,
      ) {
        TextButton(
          onClick = onClearAll,
          contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
        ) {
          Text(text = "Clear Sent", color = DangerTextLight, fontSize = 12.sp)
        }
      }

      Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        trackedSecrets.forEach { item ->
          val isExpired = nowMs >= item.expiresAtMs
          val effectiveStatus =
            when {
              item.receiptOutcome == "revoked" || item.status == "revoked" -> "revoked"
              item.receiptOutcome == "consumed" || item.status == "burned" -> "burned"
              item.receiptOutcome == "expired" || isExpired -> "expired"
              else -> item.status
            }
          val finalizedTime =
            item.finalizedAtSec?.let { TrackedSecretsStore.formatAbsoluteExpiry(it) }.orEmpty()
          val statusLabelText =
            when (effectiveStatus) {
              "burned" ->
                if (item.receiptOutcome == "consumed" && finalizedTime.isNotBlank()) {
                  "Consumed $finalizedTime"
                } else {
                  "Burned"
                }
              "revoked" ->
                if (finalizedTime.isNotBlank()) "Revoked $finalizedTime" else "Revoked"
              "expired" -> "Expired"
              else -> "Active (${item.viewsLeft} left)"
            }
          val statusColor =
            when (effectiveStatus) {
              "burned", "revoked" -> DangerTextLight
              "active" -> SecretGreenText
              else -> TextMuted
            }
          val statusBg =
            when (effectiveStatus) {
              "burned", "revoked" -> DangerPrimary.copy(alpha = 0.14f)
              "active" -> AccentPrimary.copy(alpha = 0.14f)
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
                  text = if (item.label.isNotBlank()) "${item.label} (${item.id})" else "Secret #${item.id}",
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
                    text = statusLabelText,
                    color = statusColor,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                  )
                }
              }

              Text(
                text =
                  buildString {
                    append(TrackedSecretsStore.formatExpiryCountdown(item.expiresAtMs, nowMs))
                    if (item.hasAttachment) append(" | Files")
                    if (item.statusToken.isNotBlank()) append(" | Receipt")
                  },
                color = TextMuted,
                style = TabularMonoTextStyle.copy(fontSize = 11.sp),
              )

              Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                  onClick = { onCheckStatus(item) },
                  shape = RoundedCornerShape(8.dp),
                  border = BorderStroke(1.dp, BorderColor),
                  contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                ) {
                  Text(
                    text = if (item.statusToken.isNotBlank()) "Check Receipt" else "Check Status",
                    color = TextPrimary,
                    fontSize = 11.sp,
                  )
                }

                if (effectiveStatus == "active" && item.deleteToken.isNotBlank()) {
                  OutlinedButton(
                    onClick = { onBurnNow(item) },
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.dp, DangerPrimary.copy(alpha = 0.5f)),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                  ) {
                    Text(text = "Burn Now", color = DangerTextLight, fontSize = 11.sp)
                  }
                }

                TextButton(
                  onClick = { onDismiss(item.id) },
                  contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                  modifier = Modifier.semantics { contentDescription = "Dismiss tracked secret ${item.id}" },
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
