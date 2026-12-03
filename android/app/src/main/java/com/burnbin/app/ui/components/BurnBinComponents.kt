package com.burnbin.app.ui.components

import android.content.Context
import android.content.Intent
import android.view.WindowManager
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogWindowProvider
import com.burnbin.app.theme.AccentDarkText
import com.burnbin.app.theme.AccentPrimary
import com.burnbin.app.theme.BgInset
import com.burnbin.app.theme.BgSurface
import com.burnbin.app.theme.BgSurfaceElevated
import com.burnbin.app.theme.BorderColor
import com.burnbin.app.theme.BorderFocus
import com.burnbin.app.theme.BorderSubtle
import com.burnbin.app.theme.DangerPrimary
import com.burnbin.app.theme.DangerTextLight
import com.burnbin.app.theme.InfoPrimary
import com.burnbin.app.theme.InfoTextLight
import com.burnbin.app.theme.SecretGreenText
import com.burnbin.app.theme.TextMuted
import com.burnbin.app.theme.TextPrimary
import com.burnbin.app.theme.TextSecondary
import com.burnbin.app.theme.WarningPrimary
import com.burnbin.app.theme.WarningTextLight

enum class BurnBinTab {
  CREATE,
  REVEAL,
  DROP,
}

enum class AlertType {
  WARNING,
  DANGER,
  INFO,
}

private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)

@Composable
fun SecureDialogEffect(secure: Boolean) {
  val view = LocalView.current
  DisposableEffect(view, secure) {
    val window = (view.parent as? DialogWindowProvider)?.window
    if (window != null) {
      if (secure) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
      } else {
        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
      }
    }
    onDispose {}
  }
}

@Composable
fun BurnBinHeader(
  activityCount: Int = 0,
  onLogoClick: () -> Unit,
  onActivityClick: () -> Unit = {},
  onSettingsClick: () -> Unit,
) {
  Column(
    modifier =
      Modifier
        .fillMaxWidth()
        .background(BgSurface.copy(alpha = 0.96f))
  ) {
    Row(
      modifier =
        Modifier
          .fillMaxWidth()
          .padding(horizontal = 16.dp, vertical = 12.dp),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.SpaceBetween,
    ) {
      Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier =
          Modifier
            .clip(RoundedCornerShape(8.dp))
            .clickable(role = Role.Button) { onLogoClick() }
            .semantics { contentDescription = "BurnBin Home" }
            .padding(end = 6.dp),
      ) {
        Box(
          modifier =
            Modifier
              .size(28.dp)
              .background(AccentPrimary.copy(alpha = 0.14f), RoundedCornerShape(7.dp))
              .border(1.dp, AccentPrimary.copy(alpha = 0.35f), RoundedCornerShape(7.dp)),
          contentAlignment = Alignment.Center,
        ) {
          Icon(
            imageVector = BurnBinIcons.Flame,
            contentDescription = null,
            tint = SecretGreenText,
            modifier = Modifier.size(16.dp),
          )
        }
        Spacer(modifier = Modifier.width(8.dp))
        Text(
          text = "BurnBin",
          color = TextPrimary,
          fontSize = 19.sp,
          fontWeight = FontWeight.Bold,
        )
      }

      Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Surface(
          onClick = onActivityClick,
          color = BgSurfaceElevated,
          shape = RoundedCornerShape(8.dp),
          border = BorderStroke(1.dp, BorderColor),
          modifier = Modifier.semantics { contentDescription = "Activity" },
        ) {
          Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            Icon(
              imageVector = BurnBinIcons.Activity,
              contentDescription = null,
              tint = TextSecondary,
              modifier = Modifier.size(15.dp),
            )
            Text(
              text = "Activity",
              color = TextPrimary,
              fontSize = 12.sp,
              fontWeight = FontWeight.SemiBold,
            )
            Box(
              modifier =
                Modifier
                  .background(BgInset, CircleShape)
                  .border(1.dp, BorderColor, CircleShape)
                  .padding(horizontal = 6.dp, vertical = 1.dp),
            ) {
              Text(
                text = activityCount.toString(),
                color = if (activityCount > 0) SecretGreenText else TextMuted,
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold,
              )
            }
          }
        }

        Surface(
          onClick = onSettingsClick,
          color = BgSurfaceElevated,
          shape = RoundedCornerShape(8.dp),
          border = BorderStroke(1.dp, BorderColor),
          modifier = Modifier.semantics { contentDescription = "Vault Settings" },
        ) {
          Box(modifier = Modifier.padding(8.dp)) {
            Icon(
              imageVector = BurnBinIcons.Settings,
              contentDescription = null,
              tint = TextSecondary,
              modifier = Modifier.size(16.dp),
            )
          }
        }
      }
    }
    HorizontalDivider(color = BorderSubtle, thickness = 1.dp)
  }
}

@Composable
fun BurnBinTabBar(
  activeTab: BurnBinTab,
  onTabSelected: (BurnBinTab) -> Unit,
) {
  Row(
    modifier =
      Modifier
        .fillMaxWidth()
        .padding(horizontal = 16.dp, vertical = 10.dp)
        .background(BgInset, RoundedCornerShape(12.dp))
        .border(1.dp, BorderColor, RoundedCornerShape(12.dp))
        .padding(4.dp)
        .selectableGroup(),
    horizontalArrangement = Arrangement.spacedBy(4.dp),
  ) {
    val tabs =
      listOf(
        Quad(BurnBinTab.CREATE, "Share", "Share Secret Tab", BurnBinIcons.Lock),
        Quad(BurnBinTab.REVEAL, "Open", "Open Secret Tab", BurnBinIcons.Eye),
        Quad(BurnBinTab.DROP, "Request", "Request Secret Tab", BurnBinIcons.Inbox),
      )
    tabs.forEach { (tab, title, a11yLabel, icon) ->
      val isSelected = activeTab == tab
      Box(
        modifier =
          Modifier
            .weight(1f)
            .clip(RoundedCornerShape(8.dp))
            .background(if (isSelected) AccentPrimary else Color.Transparent)
            .clickable(role = Role.Tab) { onTabSelected(tab) }
            .semantics {
              selected = isSelected
              contentDescription = a11yLabel
            }
            .padding(vertical = 9.dp, horizontal = 6.dp),
        contentAlignment = Alignment.Center,
      ) {
        Row(
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
          Icon(
            imageVector = icon,
            contentDescription = null,
            tint = if (isSelected) AccentDarkText else TextMuted,
            modifier = Modifier.size(14.dp),
          )
          Text(
            text = title,
            color = if (isSelected) AccentDarkText else TextSecondary,
            fontSize = 13.sp,
            fontWeight = if (isSelected) FontWeight.Bold else FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
          )
        }
      }
    }
  }
}

@Composable
fun SelectableChip(
  label: String,
  selected: Boolean,
  onClick: () -> Unit,
) {
  Surface(
    onClick = onClick,
    color = if (selected) AccentPrimary.copy(alpha = 0.16f) else BgInset,
    shape = RoundedCornerShape(8.dp),
    border = BorderStroke(1.dp, if (selected) AccentPrimary else BorderColor),
  ) {
    Text(
      text = label,
      color = if (selected) SecretGreenText else TextSecondary,
      fontSize = 12.sp,
      fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
      modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
    )
  }
}

@Composable
fun StatusPill(
  text: String,
  accentColor: Color,
  containerColor: Color,
) {
  Box(
    modifier =
      Modifier
        .background(containerColor, CircleShape)
        .border(1.dp, accentColor.copy(alpha = 0.45f), CircleShape)
        .padding(horizontal = 10.dp, vertical = 4.dp)
  ) {
    Text(
      text = text.uppercase(),
      color = accentColor,
      fontSize = 11.sp,
      fontWeight = FontWeight.Bold,
      letterSpacing = 0.5.sp,
    )
  }
}

@Composable
fun DisclosureSection(
  title: String,
  badgeText: String? = null,
  badgeActive: Boolean = false,
  expanded: Boolean,
  onToggle: () -> Unit,
  content: @Composable () -> Unit,
) {
  Surface(
    color = BgSurfaceElevated,
    shape = RoundedCornerShape(12.dp),
    border = BorderStroke(1.dp, BorderSubtle),
    modifier = Modifier.fillMaxWidth(),
  ) {
    Column(modifier = Modifier.fillMaxWidth()) {
      Row(
        modifier =
          Modifier
            .fillMaxWidth()
            .clickable { onToggle() }
            .padding(horizontal = 14.dp, vertical = 12.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
      ) {
        Row(
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.spacedBy(8.dp),
          modifier = Modifier.weight(1f),
        ) {
          Icon(
            imageVector = if (expanded) BurnBinIcons.ChevronUp else BurnBinIcons.ChevronDown,
            contentDescription = null,
            tint = TextMuted,
            modifier = Modifier.size(16.dp),
          )
          Text(
            text = title,
            color = TextPrimary,
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold,
          )
        }
        if (!badgeText.isNullOrBlank()) {
          Box(
            modifier =
              Modifier
                .background(
                  if (badgeActive) AccentPrimary.copy(alpha = 0.14f) else BgInset,
                  CircleShape,
                )
                .border(
                  1.dp,
                  if (badgeActive) AccentPrimary.copy(alpha = 0.4f) else BorderSubtle,
                  CircleShape,
                )
                .padding(horizontal = 8.dp, vertical = 2.dp)
          ) {
            Text(
              text = badgeText,
              color = if (badgeActive) SecretGreenText else TextMuted,
              fontSize = 11.sp,
              fontWeight = FontWeight.SemiBold,
            )
          }
        }
      }

      AnimatedVisibility(visible = expanded) {
        Column(modifier = Modifier.fillMaxWidth()) {
          HorizontalDivider(color = BorderSubtle, thickness = 1.dp)
          Column(modifier = Modifier.padding(14.dp)) {
            content()
          }
        }
      }
    }
  }
}

@Composable
fun AlertBox(
  type: AlertType,
  title: String?,
  message: String,
) {
  val (bgColor, borderColor, textColor, icon) =
    when (type) {
      AlertType.WARNING ->
        Quad(
          WarningPrimary.copy(alpha = 0.12f),
          WarningPrimary.copy(alpha = 0.38f),
          WarningTextLight,
          BurnBinIcons.AlertTriangle,
        )
      AlertType.DANGER ->
        Quad(
          DangerPrimary.copy(alpha = 0.14f),
          DangerPrimary.copy(alpha = 0.4f),
          DangerTextLight,
          BurnBinIcons.AlertTriangle,
        )
      AlertType.INFO ->
        Quad(
          InfoPrimary.copy(alpha = 0.12f),
          InfoPrimary.copy(alpha = 0.36f),
          InfoTextLight,
          BurnBinIcons.Check,
        )
    }

  Row(
    modifier =
      Modifier
        .fillMaxWidth()
        .background(bgColor, RoundedCornerShape(10.dp))
        .border(1.dp, borderColor, RoundedCornerShape(10.dp))
        .padding(12.dp),
    verticalAlignment = Alignment.Top,
  ) {
    Icon(
      imageVector = icon,
      contentDescription = null,
      tint = textColor,
      modifier = Modifier.padding(top = 1.dp).size(16.dp),
    )
    Spacer(modifier = Modifier.width(10.dp))
    Text(
      text = if (title != null) "$title $message" else message,
      color = textColor,
      fontSize = 13.sp,
      lineHeight = 18.sp,
    )
  }
}

@Composable
fun TrustFooter() {
  Row(
    modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp),
    horizontalArrangement = Arrangement.Center,
    verticalAlignment = Alignment.CenterVertically,
  ) {
    Icon(
      imageVector = BurnBinIcons.Shield,
      contentDescription = null,
      tint = TextMuted,
      modifier = Modifier.size(14.dp),
    )
    Spacer(modifier = Modifier.width(6.dp))
    Text(
      text = "AES-256-GCM on device • #key= never leaves device • Atomic burn-on-read",
      color = TextMuted,
      fontSize = 11.sp,
      textAlign = TextAlign.Center,
    )
  }
}

@Composable
fun burnBinTextFieldColors() =
  OutlinedTextFieldDefaults.colors(
    focusedContainerColor = BgInset,
    unfocusedContainerColor = BgInset,
    focusedBorderColor = BorderFocus,
    unfocusedBorderColor = BorderColor,
    cursorColor = AccentPrimary,
    focusedTextColor = TextPrimary,
    unfocusedTextColor = TextPrimary,
  )

fun shareTextIntent(context: Context, text: String, title: String = "Share BurnBin Link") {
  val sendIntent =
    Intent(Intent.ACTION_SEND).apply {
      putExtra(Intent.EXTRA_TEXT, text)
      type = "text/plain"
    }
  val shareIntent = Intent.createChooser(sendIntent, title)
  context.startActivity(shareIntent)
}
