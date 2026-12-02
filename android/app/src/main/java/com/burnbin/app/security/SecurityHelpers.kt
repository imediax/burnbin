package com.burnbin.app.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.ContentResolver
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.PersistableBundle
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.burnbin.app.crypto.DecodedAttachment
import com.burnbin.app.crypto.SecretCrypto
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.io.ByteArrayOutputStream
import java.security.MessageDigest

private const val STRONG_OR_CREDENTIAL_AUTHENTICATORS =
  BiometricManager.Authenticators.BIOMETRIC_STRONG or
    BiometricManager.Authenticators.DEVICE_CREDENTIAL

private tailrec fun Context.findFragmentActivity(): FragmentActivity? =
  when (this) {
    is FragmentActivity -> this
    is ContextWrapper -> baseContext.findFragmentActivity()
    else -> null
  }

class ClipboardOwnershipTracker {
  private var ownerSha256Hex: String? = null
  private var deadlineElapsedMs: Long = 0L

  fun isActive(): Boolean = ownerSha256Hex != null && deadlineElapsedMs > 0L

  fun recordCopy(text: String, nowElapsedMs: Long, ttlMs: Long) {
    ownerSha256Hex = sha256Hex(text)
    deadlineElapsedMs = nowElapsedMs + ttlMs
  }

  fun remainingSeconds(nowElapsedMs: Long): Int {
    if (!isActive()) return 0
    val remMs = deadlineElapsedMs - nowElapsedMs
    return if (remMs <= 0L) 0 else ((remMs + 999L) / 1000L).toInt()
  }

  fun isExpired(nowElapsedMs: Long): Boolean = isActive() && nowElapsedMs >= deadlineElapsedMs

  fun matchesOwner(currentClipboardText: String?): Boolean {
    val expected = ownerSha256Hex ?: return false
    if (currentClipboardText == null) return false
    return sha256Hex(currentClipboardText) == expected
  }

  fun clear() {
    ownerSha256Hex = null
    deadlineElapsedMs = 0L
  }

  private fun sha256Hex(value: String): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
    return SecretCrypto.buf2hex(digest)
  }
}

fun canAuthenticateDeviceOrBiometric(context: Context): Boolean {
  return BiometricManager.from(context).canAuthenticate(STRONG_OR_CREDENTIAL_AUTHENTICATORS) ==
    BiometricManager.BIOMETRIC_SUCCESS
}

fun Context.isChangingConfigurations(): Boolean =
  findFragmentActivity()?.isChangingConfigurations == true

private fun authenticateDeviceOrBiometric(
  context: Context,
  title: String,
  subtitle: String,
  missingLockMessage: String,
  onSuccess: () -> Unit,
  onCancelMessage: () -> String,
  onErrorMessage: (CharSequence) -> String,
  onErrorOrCancel: (String) -> Unit,
) {
  val activity = context.findFragmentActivity()
  if (activity == null) {
    onErrorOrCancel("Device authentication prompt is unavailable in this host.")
    return
  }
  if (!canAuthenticateDeviceOrBiometric(context)) {
    onErrorOrCancel(missingLockMessage)
    return
  }

  val executor = ContextCompat.getMainExecutor(activity)
  val prompt =
    BiometricPrompt(
      activity,
      executor,
      object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
          onSuccess()
        }

        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
          if (
            errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
              errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
              errorCode == BiometricPrompt.ERROR_CANCELED
          ) {
            onErrorOrCancel(onCancelMessage())
          } else {
            onErrorOrCancel(onErrorMessage(errString))
          }
        }
      },
    )

  val promptInfo =
    BiometricPrompt.PromptInfo.Builder()
      .setTitle(title)
      .setSubtitle(subtitle)
      .setAllowedAuthenticators(STRONG_OR_CREDENTIAL_AUTHENTICATORS)
      .build()

  prompt.authenticate(promptInfo)
}

fun authenticateForReveal(
  context: Context,
  onSuccess: () -> Unit,
  onErrorOrCancel: (String) -> Unit,
) {
  authenticateDeviceOrBiometric(
    context = context,
    title = "Unlock BurnBin Secret",
    subtitle = "Authenticate before fetching & burning this one-time secret",
    missingLockMessage =
      "No strong biometrics or device screen lock configured. Set a lock in Android Settings or disable this requirement in Vault Settings.",
    onSuccess = onSuccess,
    onCancelMessage = { "Authentication canceled. Secret was NOT burned." },
    onErrorMessage = { errString -> "Authentication failed: $errString (Secret was NOT burned.)" },
    onErrorOrCancel = onErrorOrCancel,
  )
}

fun authenticateForAppUnlock(
  context: Context,
  onSuccess: () -> Unit,
  onErrorOrCancel: (String) -> Unit,
) {
  authenticateDeviceOrBiometric(
    context = context,
    title = "Unlock BurnBin",
    subtitle = "Authenticate with biometrics or your device PIN, pattern, or password",
    missingLockMessage =
      "No strong biometrics or device PIN/screen lock configured. Set a screen lock in Android Settings or disable App Lock below.",
    onSuccess = onSuccess,
    onCancelMessage = { "Unlock canceled. Tap Unlock BurnBin to try again." },
    onErrorMessage = { errString -> "Authentication failed: $errString" },
    onErrorOrCancel = onErrorOrCancel,
  )
}

fun copyToClipboard(
  context: Context,
  label: String,
  text: String,
  sensitive: Boolean = false,
) {
  val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
  val clip = ClipData.newPlainText(label, text)
  if (sensitive && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
    clip.description.extras =
      PersistableBundle().apply {
        putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
      }
  }
  clipboard.setPrimaryClip(clip)
  Toast.makeText(context, "Copied to clipboard", Toast.LENGTH_SHORT).show()
}

fun clearClipboard(context: Context) {
  val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
  if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
    clipboard.clearPrimaryClip()
  } else {
    clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
  }
}

fun clearClipboardIfOwned(context: Context, tracker: ClipboardOwnershipTracker): Boolean {
  val current = readClipboard(context)
  val owned = tracker.matchesOwner(current)
  if (owned) {
    clearClipboard(context)
  }
  tracker.clear()
  return owned
}

fun readClipboard(context: Context): String? {
  val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
  val clip = clipboard.primaryClip ?: return null
  if (clip.itemCount == 0) return null
  val item = clip.getItemAt(0)
  return item?.coerceToText(context)?.toString()
}

fun generateQrBitmap(content: String, sizePx: Int = 512): Bitmap? {
  if (content.isBlank()) return null
  return try {
    val hints =
      mapOf(
        EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.L,
        EncodeHintType.MARGIN to 1,
        EncodeHintType.CHARACTER_SET to "UTF-8",
      )
    val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
    val width = matrix.width
    val height = matrix.height
    val pixels = IntArray(width * height)
    for (y in 0 until height) {
      val rowOffset = y * width
      for (x in 0 until width) {
        pixels[rowOffset + x] = if (matrix[x, y]) Color.BLACK else Color.WHITE
      }
    }
    Bitmap.createBitmap(width, height, Bitmap.Config.RGB_565).apply {
      setPixels(pixels, 0, width, 0, 0, width, height)
    }
  } catch (_: Exception) {
    null
  }
}

fun saveBitmapAsPngToUri(context: Context, bitmap: Bitmap, uri: Uri): Boolean {
  return try {
    val stream = context.contentResolver.openOutputStream(uri) ?: return false
    stream.use { out ->
      bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
      out.flush()
    }
    true
  } catch (_: Exception) {
    false
  }
}

fun writeBytesToUri(context: Context, uri: Uri, bytes: ByteArray): Boolean {
  return try {
    val stream = context.contentResolver.openOutputStream(uri) ?: return false
    stream.use { out ->
      out.write(bytes)
      out.flush()
    }
    true
  } catch (_: Exception) {
    false
  }
}

fun shareBitmapQr(context: Context, bitmap: Bitmap) {
  // Share via MediaStore or fallback toast if URI creation fails; avoids FileProvider complexity if unused
  try {
    val values =
      android.content.ContentValues().apply {
        put(android.provider.MediaStore.Images.Media.DISPLAY_NAME, "burnbin-qr-${System.currentTimeMillis()}.png")
        put(android.provider.MediaStore.Images.Media.MIME_TYPE, "image/png")
      }
    val uri =
      context.contentResolver.insert(android.provider.MediaStore.Images.Media.EXTERNAL_CONTENT_URI, values)
    if (uri != null && saveBitmapAsPngToUri(context, bitmap, uri)) {
      val share =
        Intent(Intent.ACTION_SEND).apply {
          type = "image/png"
          putExtra(Intent.EXTRA_STREAM, uri)
          addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
      context.startActivity(Intent.createChooser(share, "Share BurnBin QR Code"))
    } else {
      Toast.makeText(context, "Could not export QR image.", Toast.LENGTH_SHORT).show()
    }
  } catch (_: Exception) {
    Toast.makeText(context, "Could not share QR image.", Toast.LENGTH_SHORT).show()
  }
}

fun formatByteSize(bytes: Int): String = formatByteSize(bytes.toLong())

fun formatByteSize(bytes: Long): String {
  if (bytes < 1024L) return "$bytes B"
  if (bytes < 1024L * 1024L) return String.format(java.util.Locale.US, "%.1f KB", bytes / 1024.0)
  return String.format(java.util.Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0))
}

fun readAttachmentFromUri(
  context: Context,
  uri: Uri,
  maxBytes: Int = SecretCrypto.MAX_ATTACHMENT_BYTES,
): Result<DecodedAttachment> {
  return try {
    if (uri.scheme != ContentResolver.SCHEME_CONTENT) {
      return Result.failure(
        IllegalArgumentException("Unsupported file URI scheme. Only content:// URIs are allowed.")
      )
    }
    val resolver = context.contentResolver
    var rawFileName = "attachment.bin"
    var declaredSize = -1L
    resolver
      .query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)
      ?.use { cursor ->
        if (cursor.moveToFirst()) {
          val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
          if (nameIdx >= 0) {
            cursor.getString(nameIdx)?.takeIf { it.isNotBlank() }?.let { rawFileName = it }
          }
          val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
          if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
            declaredSize = cursor.getLong(sizeIdx)
          }
        }
      }
    val fileName = SecretCrypto.sanitizeFilename(rawFileName)
    if (declaredSize > maxBytes.toLong()) {
      return Result.failure(
        IllegalArgumentException("File \"$fileName\" exceeds the ${formatByteSize(maxBytes)} attachment limit.")
      )
    }
    val bytes =
      resolver.openInputStream(uri)?.use { stream ->
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (true) {
          val read = stream.read(buf)
          if (read <= 0) break
          total += read
          if (total > maxBytes) {
            return Result.failure(
              IllegalArgumentException("File \"$fileName\" exceeds the ${formatByteSize(maxBytes)} attachment limit.")
            )
          }
          out.write(buf, 0, read)
        }
        out.toByteArray()
      } ?: return Result.failure(IllegalArgumentException("Could not open selected file."))

    val mime = resolver.getType(uri)?.takeIf { it.isNotBlank() } ?: "application/octet-stream"
    Result.success(
      DecodedAttachment(
        name = fileName,
        mime = mime,
        size = bytes.size,
        bytes = bytes,
      )
    )
  } catch (e: Exception) {
    Result.failure(IllegalArgumentException("Failed to read file: ${e.message ?: "Unknown error"}"))
  }
}
