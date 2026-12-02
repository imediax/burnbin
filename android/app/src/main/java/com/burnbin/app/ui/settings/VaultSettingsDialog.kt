package com.burnbin.app.ui.settings

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.burnbin.app.data.BurnBinApiClient
import com.burnbin.app.security.canAuthenticateDeviceOrBiometric
import com.burnbin.app.security.formatByteSize
import com.burnbin.app.theme.AccentDarkText
import com.burnbin.app.theme.AccentPrimary
import com.burnbin.app.theme.BgSurface
import com.burnbin.app.theme.BorderColor
import com.burnbin.app.theme.DangerTextLight
import com.burnbin.app.theme.InfoTextLight
import com.burnbin.app.theme.TextMuted
import com.burnbin.app.theme.TextPrimary
import com.burnbin.app.theme.TextSecondary
import com.burnbin.app.theme.WarningPrimary
import com.burnbin.app.ui.components.SecureDialogEffect
import com.burnbin.app.ui.components.SelectableChip
import com.burnbin.app.ui.components.burnBinTextFieldColors
import com.burnbin.app.ui.main.ConnectionTestState

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun VaultSettingsDialog(
  currentServerUrl: String,
  secureScreenEnabled: Boolean,
  autoClearClipboardEnabled: Boolean,
  appLockEnabled: Boolean,
  biometricRevealEnabled: Boolean,
  trackingDisabled: Boolean,
  autoWipeScreenSeconds: Int,
  holdToRevealEnabled: Boolean,
  connectionTestState: ConnectionTestState,
  onTestConnection: (String) -> Unit,
  onResetConnectionTest: () -> Unit,
  onDismiss: () -> Unit,
  onSave: (
    url: String,
    secureScreen: Boolean,
    autoClearClipboard: Boolean,
    appLock: Boolean,
    biometricReveal: Boolean,
    disableTracking: Boolean,
    autoWipeSeconds: Int,
    holdToReveal: Boolean,
  ) -> Result<Unit>,
) {
  val context = LocalContext.current
  var urlInput by rememberSaveable { mutableStateOf(currentServerUrl) }
  var urlError by rememberSaveable { mutableStateOf<String?>(null) }
  var secureToggle by rememberSaveable { mutableStateOf(secureScreenEnabled) }
  var autoClearToggle by rememberSaveable { mutableStateOf(autoClearClipboardEnabled) }
  var appLockToggle by rememberSaveable { mutableStateOf(appLockEnabled) }
  var biometricToggle by rememberSaveable { mutableStateOf(biometricRevealEnabled) }
  var disableTrackingToggle by rememberSaveable { mutableStateOf(trackingDisabled) }
  var autoWipeSec by rememberSaveable { mutableIntStateOf(autoWipeScreenSeconds) }
  var holdToRevealToggle by rememberSaveable { mutableStateOf(holdToRevealEnabled) }

  AlertDialog(
    onDismissRequest = onDismiss,
    containerColor = BgSurface,
    titleContentColor = TextPrimary,
    textContentColor = TextSecondary,
    title = {
      SecureDialogEffect(secure = secureToggle || secureScreenEnabled)
      Text(text = "⚙️ BurnBin Vault Settings", fontWeight = FontWeight.Bold, fontSize = 18.sp)
    },
    text = {
      Column(
        modifier = Modifier.verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
      ) {
        Text(
          text = "Vault Server URL:",
          color = TextSecondary,
          fontSize = 13.sp,
          fontWeight = FontWeight.SemiBold,
        )
        OutlinedTextField(
          value = urlInput,
          onValueChange = {
            urlInput = it
            urlError = null
            onResetConnectionTest()
          },
          singleLine = true,
          keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Uri),
          textStyle = TextStyle(color = TextPrimary, fontFamily = FontFamily.Monospace, fontSize = 13.sp),
          colors = burnBinTextFieldColors(),
          modifier = Modifier.fillMaxWidth(),
        )
        if (!urlError.isNullOrBlank()) {
          Text(text = urlError!!, color = DangerTextLight, fontSize = 12.sp)
        }
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.SpaceBetween,
          verticalAlignment = Alignment.CenterVertically,
        ) {
          TextButton(
            onClick = {
              urlInput = BurnBinApiClient.DEFAULT_SERVER_URL
              urlError = null
              onResetConnectionTest()
            },
            contentPadding = PaddingValues(0.dp),
          ) {
            Text(
              text = "Reset default",
              color = AccentPrimary,
              fontSize = 12.sp,
            )
          }

          OutlinedButton(
            onClick = { onTestConnection(urlInput) },
            shape = RoundedCornerShape(8.dp),
            border = BorderStroke(1.dp, BorderColor),
            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
          ) {
            Text(
              text =
                if (connectionTestState is ConnectionTestState.Testing) "Testing..."
                else "🔌 Test Vault Connection",
              color = AccentPrimary,
              fontSize = 11.sp,
              fontWeight = FontWeight.SemiBold,
            )
          }
        }

        when (connectionTestState) {
          is ConnectionTestState.Success -> {
            val h = connectionTestState.health
            val c = connectionTestState.config
            val limitInfo =
              if (c != null) " • Max file: ${formatByteSize(c.maxAttachmentBytes)}" else ""
            Text(
              text = "✓ Connected (${h.storage}, v${h.version}$limitInfo)",
              color = InfoTextLight,
              fontSize = 12.sp,
            )
          }
          is ConnectionTestState.Error -> {
            Text(text = "✕ ${connectionTestState.message}", color = DangerTextLight, fontSize = 12.sp)
          }
          else -> Unit
        }

        HorizontalDivider(color = BorderColor)

        SettingsSwitchRow(
          title = "Always Block Screenshots",
          subtitle = "Enable FLAG_SECURE across all screens and dialogs.",
          checked = secureToggle,
          onCheckedChange = { secureToggle = it },
        )

        SettingsSwitchRow(
          title = "Auto-Clear Clipboard (45s)",
          subtitle = "Wipe copied secrets and share links using a wall-clock deadline.",
          checked = autoClearToggle,
          onCheckedChange = { autoClearToggle = it },
        )

        SettingsSwitchRow(
          title = "Biometric / PIN to Open App",
          subtitle = "Require biometrics or device PIN/screen lock when opening or returning to BurnBin.",
          checked = appLockToggle,
          onCheckedChange = { wantEnabled ->
            if (wantEnabled && !canAuthenticateDeviceOrBiometric(context)) {
              Toast.makeText(
                context,
                "Set up a screen lock, PIN, or strong biometric in Android Settings first.",
                Toast.LENGTH_LONG,
              ).show()
            } else {
              appLockToggle = wantEnabled
            }
          },
        )

        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
          SettingsSwitchRow(
            title = "Biometric / PIN to Reveal Secrets",
            subtitle = "Require strong biometric or device screen lock before burning a secret.",
            checked = biometricToggle,
            onCheckedChange = { wantEnabled ->
              if (wantEnabled && !canAuthenticateDeviceOrBiometric(context)) {
                Toast.makeText(
                  context,
                  "Set up a screen lock or strong biometric in Android Settings first.",
                  Toast.LENGTH_LONG,
                ).show()
              } else {
                biometricToggle = wantEnabled
              }
            },
          )
          Text(
            text = "Note: Only works inside the BurnBin Android app—not in a web browser. Use a passphrase to protect secrets opened in any browser.",
            color = WarningPrimary,
            fontSize = 11.sp,
          )
        }

        SettingsSwitchRow(
          title = "Hold-to-Reveal Privacy Curtain",
          subtitle = "Cover revealed secrets until you press & hold or toggle reveal.",
          checked = holdToRevealToggle,
          onCheckedChange = { holdToRevealToggle = it },
        )

        SettingsSwitchRow(
          title = "Don't Track Sent Secrets",
          subtitle = "Skip saving sent secret metadata in local device history.",
          checked = disableTrackingToggle,
          onCheckedChange = { disableTrackingToggle = it },
        )

        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
          Text(
            text = "Auto-Wipe Revealed Screen",
            color = TextPrimary,
            fontSize = 14.sp,
            fontWeight = FontWeight.SemiBold,
          )
          FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            listOf(30 to "30s", 60 to "60s", 300 to "5m", 0 to "Off").forEach { (sec, label) ->
              SelectableChip(
                label = label,
                selected = autoWipeSec == sec,
                onClick = { autoWipeSec = sec },
              )
            }
          }
        }
      }
    },
    confirmButton = {
      Button(
        onClick = {
          val res =
            onSave(
              urlInput,
              secureToggle,
              autoClearToggle,
              appLockToggle,
              biometricToggle,
              disableTrackingToggle,
              autoWipeSec,
              holdToRevealToggle,
            )
          res.onFailure { err ->
            urlError = err.message ?: "Invalid vault URL."
          }
        },
        colors = ButtonDefaults.buttonColors(containerColor = AccentPrimary, contentColor = AccentDarkText),
      ) {
        Text(text = "Save", fontWeight = FontWeight.Bold)
      }
    },
    dismissButton = {
      TextButton(onClick = onDismiss) {
        Text(text = "Cancel", color = TextSecondary)
      }
    },
  )
}

@Composable
private fun SettingsSwitchRow(
  title: String,
  subtitle: String,
  checked: Boolean,
  onCheckedChange: (Boolean) -> Unit,
) {
  Row(
    modifier = Modifier.fillMaxWidth(),
    horizontalArrangement = Arrangement.SpaceBetween,
    verticalAlignment = Alignment.CenterVertically,
  ) {
    Column(modifier = Modifier.weight(1f)) {
      Text(
        text = title,
        color = TextPrimary,
        fontSize = 14.sp,
        fontWeight = FontWeight.SemiBold,
      )
      Text(
        text = subtitle,
        color = TextMuted,
        fontSize = 12.sp,
      )
    }
    Spacer(modifier = Modifier.width(8.dp))
    Switch(
      checked = checked,
      onCheckedChange = onCheckedChange,
      colors =
        SwitchDefaults.colors(
          checkedThumbColor = AccentDarkText,
          checkedTrackColor = AccentPrimary,
        ),
    )
  }
}
