package com.burnbin.app.ui.components

import android.content.Context
import android.content.Intent
import android.view.WindowManager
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogWindowProvider
import com.burnbin.app.theme.AccentDarkText
import com.burnbin.app.theme.AccentPrimary
import com.burnbin.app.theme.BgPrimary
import com.burnbin.app.theme.BgSurface
import com.burnbin.app.theme.BgSurfaceElevated
import com.burnbin.app.theme.BorderColor
import com.burnbin.app.theme.DangerPrimary
import com.burnbin.app.theme.DangerTextLight
import com.burnbin.app.theme.InfoPrimary
import com.burnbin.app.theme.InfoTextLight
import com.burnbin.app.theme.TextMuted
import com.burnbin.app.theme.TextPrimary
import com.burnbin.app.theme.TextSecondary
import com.burnbin.app.theme.WarningPrimary
import com.burnbin.app.theme.WarningTextLight

enum class BurnBinTab {
  CREATE,
  REVEAL,
  DROP,
  WEB,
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
  onLogoClick: () -> Unit,
  onSettingsClick: () -> Unit,
) {
  Column(
    modifier =
      Modifier
        .fillMaxWidth()
        .background(BgSurface.copy(alpha = 0.95f))
  ) {
    Row(
      modifier =
        Modifier
          .fillMaxWidth()
          .padding(horizontal = 16.dp, vertical = 14.dp),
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
        Text(text = "🔥", fontSize = 22.sp)
        Spacer(modifier = Modifier.width(8.dp))
        Text(
          text = "BurnBin",
          color = TextPrimary,
          fontSize = 20.sp,
          fontWeight = FontWeight.Bold,
        )
      }

      Row(verticalAlignment = Alignment.CenterVertically) {
        Box(
          modifier =
            Modifier
              .background(AccentPrimary.copy(alpha = 0.12f), CircleShape)
              .border(1.dp, AccentPrimary.copy(alpha = 0.35f), CircleShape)
              .padding(horizontal = 10.dp, vertical = 4.dp)
        ) {
          Text(
            text = "🛡️ ZERO-KNOWLEDGE",
            color = AccentPrimary,
            fontSize = 11.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 0.5.sp,
          )
        }

        Spacer(modifier = Modifier.width(8.dp))

        Surface(
          onClick = onSettingsClick,
          color = BgSurfaceElevated,
          shape = RoundedCornerShape(8.dp),
          border = BorderStroke(1.dp, BorderColor),
          modifier = Modifier.semantics { contentDescription = "Vault Settings" },
        ) {
          Text(
            text = "⚙️",
            fontSize = 15.sp,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
          )
        }
      }
    }
    HorizontalDivider(color = BorderColor, thickness = 1.dp)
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
        .background(BgSurface, RoundedCornerShape(12.dp))
        .border(1.dp, BorderColor, RoundedCornerShape(12.dp))
        .padding(4.dp)
        .selectableGroup(),
    horizontalArrangement = Arrangement.spacedBy(4.dp),
  ) {
    val tabs =
      listOf(
        Triple(BurnBinTab.CREATE, "🔒 Create", "Create Secret Tab"),
        Triple(BurnBinTab.REVEAL, "🔓 Reveal", "Reveal Secret Tab"),
        Triple(BurnBinTab.DROP, "📥 Drop", "Dead-Drop Tab"),
        Triple(BurnBinTab.WEB, "🌐 Web", "Web Vault Tab"),
      )
    tabs.forEach { (tab, title, a11yLabel) ->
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
            .padding(vertical = 9.dp, horizontal = 4.dp),
        contentAlignment = Alignment.Center,
      ) {
        Text(
          text = title,
          color = if (isSelected) AccentDarkText else TextSecondary,
          fontSize = 12.sp,
          fontWeight = if (isSelected) FontWeight.Bold else FontWeight.SemiBold,
          maxLines = 1,
          overflow = TextOverflow.Ellipsis,
        )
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
    color = if (selected) AccentPrimary.copy(alpha = 0.16f) else BgPrimary,
    shape = RoundedCornerShape(8.dp),
    border = BorderStroke(1.dp, if (selected) AccentPrimary else BorderColor),
  ) {
    Text(
      text = label,
      color = if (selected) AccentPrimary else TextSecondary,
      fontSize = 12.sp,
      fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
      modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
    )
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
          WarningPrimary.copy(alpha = 0.1f),
          WarningPrimary.copy(alpha = 0.35f),
          WarningTextLight,
          "⚠️",
        )
      AlertType.DANGER ->
        Quad(
          DangerPrimary.copy(alpha = 0.12f),
          DangerPrimary.copy(alpha = 0.35f),
          DangerTextLight,
          "🚫",
        )
      AlertType.INFO ->
        Quad(
          InfoPrimary.copy(alpha = 0.1f),
          InfoPrimary.copy(alpha = 0.35f),
          InfoTextLight,
          "✓",
        )
    }

  Row(
    modifier =
      Modifier
        .fillMaxWidth()
        .background(bgColor, RoundedCornerShape(10.dp))
        .border(1.dp, borderColor, RoundedCornerShape(10.dp))
        .padding(14.dp),
    verticalAlignment = Alignment.Top,
  ) {
    Text(text = icon, fontSize = 16.sp)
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
fun SecurityHighlightsSection() {
  Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
    SecurityHighlightCard(
      title = "🔒 End-to-End Encrypted (v3 + AAD)",
      description =
        "Encryption happens locally with AES-256-GCM + AAD binding and PBKDF2-600k. Hash (#key=) keeps the key purely client-side and never leaves your device in HTTP requests.",
    )
    SecurityHighlightCard(
      title = "🔥 True Burn-on-Read & Dead-Drops",
      description =
        "Atomic single-use transactions purge ciphertext permanently once viewed. ECDH P-256 Dead-Drops let others send you secrets safely.",
    )
    SecurityHighlightCard(
      title = "⏱️ Automatic TTL & Screen Protection",
      description =
        "Unopened secrets expire automatically, FLAG_SECURE shields screens by default, and clipboards self-wipe using a wall-clock deadline.",
    )
  }
}

@Composable
private fun SecurityHighlightCard(title: String, description: String) {
  Surface(
    color = BgSurface.copy(alpha = 0.6f),
    shape = RoundedCornerShape(12.dp),
    border = BorderStroke(1.dp, BorderColor),
    modifier = Modifier.fillMaxWidth(),
  ) {
    Column(modifier = Modifier.padding(14.dp)) {
      Text(
        text = title,
        color = TextPrimary,
        fontSize = 14.sp,
        fontWeight = FontWeight.Bold,
      )
      Spacer(modifier = Modifier.height(4.dp))
      Text(
        text = description,
        color = TextMuted,
        fontSize = 12.sp,
        lineHeight = 17.sp,
      )
    }
  }
}

@Composable
fun burnBinTextFieldColors() =
  OutlinedTextFieldDefaults.colors(
    focusedContainerColor = BgPrimary,
    unfocusedContainerColor = BgPrimary,
    focusedBorderColor = AccentPrimary,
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
