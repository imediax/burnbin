package com.burnbin.app.crypto

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.PKCS8EncodedKeySpec
import java.text.Normalizer
import java.util.Base64
import java.util.regex.Pattern
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import kotlin.math.ceil
import kotlin.math.ln
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

class InvalidKeyException(message: String, cause: Throwable? = null) :
  IllegalArgumentException(message, cause)

class InvalidPassphraseException(message: String, cause: Throwable? = null) :
  IllegalArgumentException(message, cause)

class EnvelopeFormatException(message: String, cause: Throwable? = null) :
  IllegalArgumentException(message, cause)

data class EncryptedPayload(
  val ciphertext: String,
  val iv: String,
  val salt: String?,
  val urlKey: String,
)

data class ParsedSecretLink(
  val baseUrl: String,
  val secretId: String,
  val urlKey: String?,
  val isSplit: Boolean = false,
  val hadQueryKey: Boolean = false,
)

data class ParsedDropLink(
  val baseUrl: String,
  val dropId: String,
  val publicKeyB64u: String?,
  val writeToken: String?,
)

@Serializable
data class SecretBundleFile(
  val name: String,
  val mime: String = "application/octet-stream",
  val size: Int = 0,
  val dataB64: String,
)

@Serializable
data class SecretBundlePayload(
  val text: String = "",
  val file: SecretBundleFile? = null,
)

@Serializable
data class SecretPayloadV2FileMeta(
  val name: String = "attachment.bin",
  val mime: String = "application/octet-stream",
  val size: Int = 0,
)

@Serializable
data class SecretPayloadV2Meta(
  val text: String = "",
  val file: SecretPayloadV2FileMeta? = null,
)

@Serializable
data class SecretPayloadV3Meta(
  val kind: String = "text",
  val textLen: Int = 0,
  val fields: Map<String, String>? = null,
  val files: List<SecretPayloadV2FileMeta> = emptyList(),
)

data class DecodedAttachment(
  val name: String,
  val mime: String,
  val size: Int,
  val bytes: ByteArray,
) {
  override fun equals(other: Any?): Boolean {
    if (this === other) return true
    if (other !is DecodedAttachment) return false
    return name == other.name &&
      mime == other.mime &&
      size == other.size &&
      bytes.contentEquals(other.bytes)
  }

  override fun hashCode(): Int {
    var result = name.hashCode()
    result = 31 * result + mime.hashCode()
    result = 31 * result + size
    result = 31 * result + bytes.contentHashCode()
    return result
  }
}

data class DecodedSecretContent(
  val text: String,
  val attachment: DecodedAttachment? = null,
  val attachments: List<DecodedAttachment> = listOfNotNull(attachment),
  val kind: String = "text",
  val fields: Map<String, String>? = null,
)

data class PassphraseStrength(
  val score: Int,
  val label: String,
)

data class EncryptedChunk(
  val ciphertext: String,
  val iv: String,
)

data class DropKeyPair(
  val publicKeyB64u: String,
  val privateKeyPkcs8B64u: String,
  val fingerprintHex: String,
)

data class EncryptedDropPayload(
  val ciphertext: String,
  val iv: String,
  val ephemeralPub: String,
)

/**
 * Client-side Zero-Knowledge Crypto Utilities compatible with BurnBin's Web Crypto (crypto.js).
 * Uses AES-256-GCM (128-bit tag, 12-byte IV), PBKDF2-HMAC-SHA256 (600,000 iterations),
 * HKDF-SHA256 for chunked/dead-drop keys, and ECDH P-256 for Dead-Drops.
 */
object SecretCrypto {
  private const val GCM_TAG_BITS = 128
  private const val GCM_IV_BYTES = 12
  private const val MASTER_KEY_BYTES = 32
  private const val SALT_BYTES = 16
  const val PBKDF2_ITERATIONS_V2 = 600_000
  const val PBKDF2_ITERATIONS_V3 = 600_000
  const val PBKDF2_ITERATIONS_LEGACY = 100_000

  const val BUNDLE_PREFIX = "__BURNBIN_BUNDLE_V1__:"
  const val MAX_ATTACHMENT_BYTES = 1024 * 1024 // 1 MB single-request binary limit
  private const val MAX_DECOMPRESSED_BYTES = 8 * 1024 * 1024 // 8 MB zip-bomb safety limit
  private const val MAX_META_BYTES = 65_536
  private val BUNDLE_V2_MAGIC = byteArrayOf(0x42, 0x42, 0x32, 0x00) // "BB2\0"
  private val BUNDLE_V3_MAGIC = byteArrayOf(0x42, 0x42, 0x33, 0x00) // "BB3\0"
  private const val FLAG_GZIP: Byte = 0x01

  private val P256_P =
    BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)
  private val P256_A =
    BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC", 16)
  private val P256_B =
    BigInteger("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16)

  private val secureRandom = SecureRandom()

  private val SECRET_ID_REGEX = Pattern.compile("""(?:/secret/|^)([A-Za-z0-9_-]{12,64})""")
  private val DROP_ID_REGEX = Pattern.compile("""(?:/drop/)([A-Za-z0-9_-]{12,64})""")
  private val KEY_PARAM_REGEX = Pattern.compile("""(?:[#?&]key=)([A-Fa-f0-9]{64})""", Pattern.CASE_INSENSITIVE)
  private val SPLIT_PARAM_REGEX = Pattern.compile("""(?:[#?&]split=1)(?:&|$)""", Pattern.CASE_INSENSITIVE)
  private val PUB_PARAM_REGEX = Pattern.compile("""(?:[#?&]pub=)([A-Za-z0-9_-]{40,128})""")
  private val WT_PARAM_REGEX = Pattern.compile("""(?:[#?&]wt=)([A-Za-z0-9_-]{16,128})""")
  private val STANDALONE_HEX_KEY_REGEX = Pattern.compile("""(?:#|\b)([A-Fa-f0-9]{64})\b""", Pattern.CASE_INSENSITIVE)
  private val BASE_URL_REGEX = Pattern.compile("""(https?://[^/\s?#]+)""", Pattern.CASE_INSENSITIVE)
  private val WINDOWS_RESERVED_NAMES =
    setOf(
      "CON", "PRN", "AUX", "NUL",
      "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
      "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    )

  private val bundleJson = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
  }

  fun randomInt(bound: Int): Int {
    if (bound <= 0) {
      throw IllegalArgumentException("randomInt bound must be positive.")
    }
    return secureRandom.nextInt(bound)
  }

  fun buf2hex(bytes: ByteArray): String {
    val sb = StringBuilder(bytes.size * 2)
    for (b in bytes) {
      sb.append(String.format("%02x", b.toInt() and 0xFF))
    }
    return sb.toString()
  }

  fun hex2buf(hexString: String): ByteArray {
    val clean = hexString.trim()
    if (clean.isEmpty() || clean.length % 2 != 0) {
      throw IllegalArgumentException("Invalid hex string")
    }
    val bytes = ByteArray(clean.length / 2)
    for (i in clean.indices step 2) {
      val hi = Character.digit(clean[i], 16)
      val lo = Character.digit(clean[i + 1], 16)
      if (hi == -1 || lo == -1) {
        throw IllegalArgumentException("Invalid hex character in key or IV")
      }
      bytes[i / 2] = ((hi shl 4) + lo).toByte()
    }
    return bytes
  }

  fun buf2b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

  fun b642buf(base64: String): ByteArray =
    try {
      Base64.getDecoder().decode(base64.trim())
    } catch (e: IllegalArgumentException) {
      throw EnvelopeFormatException("Malformed Base64 payload.", e)
    }

  fun buf2b64u(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

  fun b64u2buf(base64Url: String): ByteArray =
    try {
      Base64.getUrlDecoder().decode(base64Url.trim())
    } catch (e: IllegalArgumentException) {
      throw EnvelopeFormatException("Malformed Base64URL data.", e)
    }

  fun normalizePassphrase(passphrase: String?): String? {
    val trimmed = passphrase?.trim { it.isWhitespace() } ?: return null
    if (trimmed.isEmpty()) return null
    return Normalizer.normalize(trimmed, Normalizer.Form.NFC)
  }

  fun sanitizeFilename(rawName: String?): String {
    if (rawName.isNullOrBlank()) return "attachment.bin"
    val stripped = buildString(rawName.length) {
      for (ch in rawName) {
        val code = ch.code
        val isControl = code in 0x00..0x1F || code == 0x7F
        val isBidi = code in 0x202A..0x202E || code in 0x2066..0x2069
        if (!isControl && !isBidi) {
          when (ch) {
            '/', '\\', ':', '*', '?', '"', '<', '>', '|' -> append('_')
            else -> append(ch)
          }
        }
      }
    }
    val noLeadingDots = stripped.trim().trimStart('.').trim()
    val capped = if (noLeadingDots.length > 180) noLeadingDots.take(180) else noLeadingDots
    if (capped.isBlank() || capped == "." || capped == "..") return "attachment.bin"
    val baseName = capped.substringBefore('.').uppercase()
    return if (baseName in WINDOWS_RESERVED_NAMES) "_$capped" else capped
  }

  internal fun parseSalt(saltStr: String): Pair<ByteArray, Int> {
    val clean = saltStr.trim()
    return when {
      clean.startsWith("v3$") -> {
        val parts = clean.split("$")
        val (iterStr, hexSalt) =
          when {
            parts.size == 3 -> parts[1] to parts[2]
            parts.size == 4 && parts[1] == "pbkdf2-sha256" -> parts[2] to parts[3]
            else -> throw EnvelopeFormatException("Corrupted v3 passphrase salt header.")
          }
        val iterations = iterStr.toIntOrNull()
          ?: throw EnvelopeFormatException("Invalid PBKDF2 iteration count in v3 salt.")
        if (iterations !in 100_000..1_000_000) {
          throw EnvelopeFormatException("PBKDF2 iteration count out of safe v3 bounds.")
        }
        val saltBytes =
          try {
            hex2buf(hexSalt)
          } catch (e: Exception) {
            throw EnvelopeFormatException("Invalid hex in v3 salt.", e)
          }
        if (saltBytes.size != SALT_BYTES) {
          throw EnvelopeFormatException("v3 salt must be exactly 16 bytes.")
        }
        saltBytes to iterations
      }
      clean.startsWith("v2$") -> {
        val parts = clean.split("$")
        if (parts.size != 3) {
          throw EnvelopeFormatException("Corrupted v2 passphrase salt header.")
        }
        val iterations = parts[1].toIntOrNull()
          ?: throw EnvelopeFormatException("Invalid PBKDF2 iteration count in v2 salt.")
        if (iterations !in 10_000..1_000_000) {
          throw EnvelopeFormatException("PBKDF2 iteration count out of safe v2 bounds.")
        }
        val saltBytes =
          try {
            hex2buf(parts[2])
          } catch (e: Exception) {
            throw EnvelopeFormatException("Invalid hex in v2 salt.", e)
          }
        if (saltBytes.size != SALT_BYTES) {
          throw EnvelopeFormatException("v2 salt must be exactly 16 bytes.")
        }
        saltBytes to iterations
      }
      else -> {
        val saltBytes =
          try {
            hex2buf(clean)
          } catch (e: Exception) {
            throw EnvelopeFormatException("Corrupted legacy salt header.", e)
          }
        if (saltBytes.isEmpty()) {
          throw EnvelopeFormatException("Legacy salt must not be empty.")
        }
        saltBytes to PBKDF2_ITERATIONS_LEGACY
      }
    }
  }

  private fun derivePassphraseKey(
    passphrase: String,
    saltBytes: ByteArray,
    iterations: Int = PBKDF2_ITERATIONS_V3,
  ): ByteArray {
    val chars = passphrase.toCharArray()
    val spec = PBEKeySpec(chars, saltBytes, iterations, 256)
    return try {
      val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
      factory.generateSecret(spec).encoded
    } finally {
      spec.clearPassword()
      chars.fill('\u0000')
    }
  }

  private fun aesGcmEncrypt(
    keyBytes: ByteArray,
    ivBytes: ByteArray,
    plaintext: ByteArray,
    aad: ByteArray? = null,
  ): ByteArray {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(GCM_TAG_BITS, ivBytes))
    if (aad != null) {
      cipher.updateAAD(aad)
    }
    return cipher.doFinal(plaintext)
  }

  private fun aesGcmDecrypt(
    keyBytes: ByteArray,
    ivBytes: ByteArray,
    ciphertext: ByteArray,
    aad: ByteArray? = null,
  ): ByteArray {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(GCM_TAG_BITS, ivBytes))
    if (aad != null) {
      cipher.updateAAD(aad)
    }
    return cipher.doFinal(ciphertext)
  }

  fun encryptBytes(dataBytes: ByteArray, passphrase: String? = null): EncryptedPayload {
    val rawMasterKey = ByteArray(MASTER_KEY_BYTES).also { secureRandom.nextBytes(it) }
    var passKeyBytes: ByteArray? = null
    return try {
      val urlKeyHex = buf2hex(rawMasterKey)
      val normalizedPass = normalizePassphrase(passphrase)

      if (normalizedPass == null) {
        val iv1 = ByteArray(GCM_IV_BYTES).also { secureRandom.nextBytes(it) }
        val iv1Hex = buf2hex(iv1)
        val aadOuter = "burnbin-v3|outer|no-pass|$iv1Hex".toByteArray(Charsets.UTF_8)
        val encryptedData = aesGcmEncrypt(rawMasterKey, iv1, dataBytes, aadOuter)
        EncryptedPayload(
          ciphertext = buf2b64(encryptedData),
          iv = "v3:$iv1Hex",
          salt = null,
          urlKey = urlKeyHex,
        )
      } else {
        val saltBytes = ByteArray(SALT_BYTES).also { secureRandom.nextBytes(it) }
        val saltHeader = "v3$$PBKDF2_ITERATIONS_V3$${buf2hex(saltBytes)}"
        val ivOuter = ByteArray(GCM_IV_BYTES).also { secureRandom.nextBytes(it) }
        val ivPass = ByteArray(GCM_IV_BYTES).also { secureRandom.nextBytes(it) }
        val ivOuterHex = buf2hex(ivOuter)
        val ivPassHex = buf2hex(ivPass)

        val aadInner = "burnbin-v3|inner|$saltHeader|$ivPassHex".toByteArray(Charsets.UTF_8)
        val aadOuter = "burnbin-v3|outer|$saltHeader|$ivOuterHex|$ivPassHex".toByteArray(Charsets.UTF_8)

        passKeyBytes = derivePassphraseKey(normalizedPass, saltBytes, PBKDF2_ITERATIONS_V3)
        val innerCt = aesGcmEncrypt(passKeyBytes, ivPass, dataBytes, aadInner)
        val outerCt = aesGcmEncrypt(rawMasterKey, ivOuter, innerCt, aadOuter)

        EncryptedPayload(
          ciphertext = buf2b64(outerCt),
          iv = "v3:$ivOuterHex:$ivPassHex",
          salt = saltHeader,
          urlKey = urlKeyHex,
        )
      }
    } finally {
      rawMasterKey.fill(0)
      passKeyBytes?.fill(0)
    }
  }

  /** Encrypts UTF-8 plaintext identically to BurnBin's browser Web Crypto implementation. */
  fun encrypt(plaintext: String, passphrase: String? = null): EncryptedPayload =
    encryptBytes(plaintext.toByteArray(Charsets.UTF_8), passphrase)

  private fun parseIv12(ivHex: String): ByteArray {
    val bytes =
      try {
        hex2buf(ivHex)
      } catch (e: Exception) {
        throw EnvelopeFormatException("Corrupted initialization vector.", e)
      }
    if (bytes.size != GCM_IV_BYTES) {
      throw EnvelopeFormatException("Initialization vector must be exactly 12 bytes.")
    }
    return bytes
  }

  fun decryptBytes(
    ciphertextB64: String,
    ivCombined: String,
    saltHex: String?,
    urlKeyHex: String,
    passphrase: String? = null,
  ): ByteArray {
    val cleanKey = urlKeyHex.trim()
    if (cleanKey.length != 64) {
      throw InvalidKeyException("Decryption key must be exactly 64 hexadecimal characters.")
    }
    val masterKeyBytes =
      try {
        hex2buf(cleanKey)
      } catch (e: Exception) {
        throw InvalidKeyException("Decryption key must be valid hex.", e)
      }
    var passKeyBytes: ByteArray? = null

    return try {
      val encryptedData = b642buf(ciphertextB64)
      val cleanSalt = saltHex?.trim()?.takeIf { it.isNotEmpty() }
      val cleanIv = ivCombined.trim()
      val isV3Iv = cleanIv.startsWith("v3:")
      val isV3Salt = cleanSalt != null && cleanSalt.startsWith("v3$")

      if (isV3Iv || isV3Salt) {
        if (!isV3Iv) {
          throw EnvelopeFormatException("Mismatched v3 salt with non-v3 IV.")
        }
        val ivParts = cleanIv.split(":")
        if (cleanSalt == null) {
          if (ivParts.size != 2) {
            throw EnvelopeFormatException("Corrupted v3 envelope: expected 2 IV segments without passphrase.")
          }
          val iv1Hex = ivParts[1].lowercase()
          val iv1 = parseIv12(iv1Hex)
          val aadOuter = "burnbin-v3|outer|no-pass|$iv1Hex".toByteArray(Charsets.UTF_8)
          return try {
            aesGcmDecrypt(masterKeyBytes, iv1, encryptedData, aadOuter)
          } catch (e: GeneralSecurityException) {
            throw InvalidKeyException("Decryption failed: Invalid or corrupted key in link.", e)
          }
        } else {
          if (!isV3Salt) {
            throw EnvelopeFormatException("Mismatched v3 IV with non-v3 salt.")
          }
          if (ivParts.size != 3) {
            throw EnvelopeFormatException("Corrupted v3 envelope: expected 3 IV segments with passphrase.")
          }
          val (saltBytes, iterations) = parseSalt(cleanSalt)
          val ivOuterHex = ivParts[1].lowercase()
          val ivPassHex = ivParts[2].lowercase()
          val ivOuter = parseIv12(ivOuterHex)
          val ivPass = parseIv12(ivPassHex)

          val aadOuter = "burnbin-v3|outer|$cleanSalt|$ivOuterHex|$ivPassHex".toByteArray(Charsets.UTF_8)
          val aadInner = "burnbin-v3|inner|$cleanSalt|$ivPassHex".toByteArray(Charsets.UTF_8)

          // Decrypt outer (masterKey) FIRST (<1 ms) before running expensive PBKDF2!
          val innerCt =
            try {
              aesGcmDecrypt(masterKeyBytes, ivOuter, encryptedData, aadOuter)
            } catch (e: GeneralSecurityException) {
              throw InvalidKeyException("Decryption failed: Invalid or corrupted key in link.", e)
            }

          val normalizedPass = normalizePassphrase(passphrase)
            ?: throw InvalidPassphraseException("This secret is protected with a passphrase.")

          passKeyBytes = derivePassphraseKey(normalizedPass, saltBytes, iterations)
          return try {
            aesGcmDecrypt(passKeyBytes, ivPass, innerCt, aadInner)
          } catch (e: GeneralSecurityException) {
            throw InvalidPassphraseException("Incorrect passphrase. Please try again.", e)
          }
        }
      }

      // Legacy / v2$ path (PBKDF2 outer, masterKey inner)
      val ivParts = cleanIv.split(":")
      val innerPayload: ByteArray
      if (cleanSalt != null) {
        if (ivParts.size != 2) {
          throw EnvelopeFormatException("Corrupted initialization vector for passphrase-protected secret.")
        }
        val (saltBytes, iterations) = parseSalt(cleanSalt)
        val iv2 = parseIv12(ivParts[1])
        val normalizedPass = normalizePassphrase(passphrase)
          ?: throw InvalidPassphraseException("This secret is protected with a passphrase.")

        passKeyBytes = derivePassphraseKey(normalizedPass, saltBytes, iterations)
        innerPayload =
          try {
            aesGcmDecrypt(passKeyBytes, iv2, encryptedData)
          } catch (e: GeneralSecurityException) {
            throw InvalidPassphraseException("Incorrect passphrase. Please try again.", e)
          }
      } else {
        if (ivParts.size != 1) {
          throw EnvelopeFormatException("Corrupted initialization vector.")
        }
        innerPayload = encryptedData
      }

      val iv1 = parseIv12(ivParts[0])
      try {
        aesGcmDecrypt(masterKeyBytes, iv1, innerPayload)
      } catch (e: GeneralSecurityException) {
        throw InvalidKeyException("Decryption failed: Invalid or corrupted key in link.", e)
      }
    } finally {
      masterKeyBytes.fill(0)
      passKeyBytes?.fill(0)
    }
  }

  /** Decrypts envelope to UTF-8 string. */
  fun decrypt(
    ciphertextB64: String,
    ivCombined: String,
    saltHex: String?,
    urlKeyHex: String,
    passphrase: String? = null,
  ): String = String(decryptBytes(ciphertextB64, ivCombined, saltHex, urlKeyHex, passphrase), Charsets.UTF_8)

  private fun gzip(input: ByteArray): ByteArray {
    val baos = ByteArrayOutputStream()
    GZIPOutputStream(baos).use { it.write(input) }
    return baos.toByteArray()
  }

  private fun gunzipBounded(compressed: ByteArray): ByteArray {
    val baos = ByteArrayOutputStream()
    val buf = ByteArray(8192)
    var total = 0
    GZIPInputStream(ByteArrayInputStream(compressed)).use { gzis ->
      while (true) {
        val read = gzis.read(buf)
        if (read <= 0) break
        total += read
        if (total > MAX_DECOMPRESSED_BYTES) {
          throw EnvelopeFormatException("Decrypted payload exceeds maximum safe decompressed size (8 MB).")
        }
        baos.write(buf, 0, read)
      }
    }
    return baos.toByteArray()
  }

  fun encodePayload(text: String, attachment: DecodedAttachment?): ByteArray =
    encodePayload(text = text, attachments = listOfNotNull(attachment))

  /**
   * Encodes text, optional template kind/fields, and optional binary attachments into BB3\0 format
   * compatible with Web crypto.js (short <512B plain text without magic prefix collisions remains UTF-8).
   */
  fun encodePayload(
    text: String,
    attachments: List<DecodedAttachment> = emptyList(),
    kind: String = "text",
    fields: Map<String, String>? = null,
  ): ByteArray {
    val textBytes = text.toByteArray(Charsets.UTF_8)
    val hasMagicCollision =
      text.startsWith("BB2\u0000") ||
        text.startsWith("BB3\u0000") ||
        text.startsWith(BUNDLE_PREFIX)

    if (attachments.isEmpty() && kind == "text" && fields == null && !hasMagicCollision && textBytes.size < 512) {
      return textBytes
    }

    val fileMetas =
      attachments.map {
        SecretPayloadV2FileMeta(
          name = sanitizeFilename(it.name),
          mime = it.mime.ifBlank { "application/octet-stream" },
          size = it.bytes.size,
        )
      }
    val meta =
      SecretPayloadV3Meta(
        kind = kind.ifBlank { "text" },
        textLen = textBytes.size,
        fields = fields,
        files = fileMetas,
      )
    val metaBytes = bundleJson.encodeToString(meta).toByteArray(Charsets.UTF_8)
    if (metaBytes.size > MAX_META_BYTES) {
      throw EnvelopeFormatException("Payload metadata exceeds 64 KB limit.")
    }

    val totalFileBytes = attachments.sumOf { it.bytes.size }
    val buffer =
      ByteBuffer.allocate(4 + metaBytes.size + textBytes.size + totalFileBytes)
        .order(ByteOrder.BIG_ENDIAN)
        .putInt(metaBytes.size)
        .put(metaBytes)
        .put(textBytes)
    attachments.forEach { buffer.put(it.bytes) }
    val inner = buffer.array()

    val compressed = gzip(inner)
    val useGzip = compressed.size < inner.size
    val body = if (useGzip) compressed else inner
    val out = ByteArray(5 + body.size)
    System.arraycopy(BUNDLE_V3_MAGIC, 0, out, 0, 4)
    out[4] = if (useGzip) FLAG_GZIP else 0x00
    System.arraycopy(body, 0, out, 5, body.size)
    return out
  }

  private fun hasMagicHeader(bytes: ByteArray, magic: ByteArray): Boolean =
    bytes.size >= 5 &&
      bytes[0] == magic[0] &&
      bytes[1] == magic[1] &&
      bytes[2] == magic[2] &&
      bytes[3] == magic[3]

  fun decodePayload(decryptedBytes: ByteArray): DecodedSecretContent {
    if (hasMagicHeader(decryptedBytes, BUNDLE_V3_MAGIC)) {
      val flags = decryptedBytes[4].toInt() and 0xFF
      if ((flags and FLAG_GZIP.toInt().inv()) != 0) {
        throw EnvelopeFormatException("Unsupported BB3 envelope flags.")
      }
      val rawBody = decryptedBytes.copyOfRange(5, decryptedBytes.size)
      val inner = if ((flags and FLAG_GZIP.toInt()) != 0) gunzipBounded(rawBody) else rawBody
      if (inner.size < 4) {
        throw EnvelopeFormatException("Corrupted V3 secret envelope.")
      }
      val metaLen = ByteBuffer.wrap(inner, 0, 4).order(ByteOrder.BIG_ENDIAN).int
      if (metaLen < 0 || metaLen > MAX_META_BYTES || 4L + metaLen > inner.size.toLong()) {
        throw EnvelopeFormatException("Corrupted V3 metadata header.")
      }
      val metaJson = String(inner, 4, metaLen, Charsets.UTF_8)
      val meta =
        try {
          bundleJson.decodeFromString<SecretPayloadV3Meta>(metaJson)
        } catch (e: Exception) {
          throw EnvelopeFormatException("Invalid V3 metadata JSON.", e)
        }
      if (meta.textLen < 0 || meta.files.any { it.size < 0 }) {
        throw EnvelopeFormatException("Negative length in V3 metadata.")
      }
      val expectedTotal = 4L + metaLen + meta.textLen + meta.files.sumOf { it.size.toLong() }
      if (expectedTotal != inner.size.toLong()) {
        throw EnvelopeFormatException("Truncated or padded V3 payload.")
      }
      val textStart = 4 + metaLen
      val text = String(inner, textStart, meta.textLen, Charsets.UTF_8)
      var offset = textStart + meta.textLen
      val decodedFiles =
        meta.files.map { fileMeta ->
          val slice = inner.copyOfRange(offset, offset + fileMeta.size)
          offset += fileMeta.size
          DecodedAttachment(
            name = sanitizeFilename(fileMeta.name),
            mime = fileMeta.mime.ifBlank { "application/octet-stream" },
            size = slice.size,
            bytes = slice,
          )
        }
      return DecodedSecretContent(
        text = text,
        attachment = decodedFiles.firstOrNull(),
        attachments = decodedFiles,
        kind = meta.kind.ifBlank { "text" },
        fields = meta.fields,
      )
    }

    if (hasMagicHeader(decryptedBytes, BUNDLE_V2_MAGIC)) {
      val flags = decryptedBytes[4].toInt() and 0xFF
      if ((flags and FLAG_GZIP.toInt().inv()) != 0) {
        throw EnvelopeFormatException("Unsupported BB2 envelope flags.")
      }
      val rawBody = decryptedBytes.copyOfRange(5, decryptedBytes.size)
      val inner = if ((flags and FLAG_GZIP.toInt()) != 0) gunzipBounded(rawBody) else rawBody
      if (inner.size < 4) {
        throw EnvelopeFormatException("Corrupted V2 secret envelope.")
      }
      val metaLen = ByteBuffer.wrap(inner, 0, 4).order(ByteOrder.BIG_ENDIAN).int
      if (metaLen < 0 || metaLen > MAX_META_BYTES || 4 + metaLen > inner.size) {
        throw EnvelopeFormatException("Corrupted V2 metadata header.")
      }
      val metaJson = String(inner, 4, metaLen, Charsets.UTF_8)
      val meta =
        try {
          bundleJson.decodeFromString<SecretPayloadV2Meta>(metaJson)
        } catch (e: Exception) {
          throw EnvelopeFormatException("Invalid V2 metadata JSON.", e)
        }
      val fileBytes = inner.copyOfRange(4 + metaLen, inner.size)
      val attachment =
        meta.file?.let {
          DecodedAttachment(
            name = sanitizeFilename(it.name),
            mime = it.mime.ifBlank { "application/octet-stream" },
            size = fileBytes.size,
            bytes = fileBytes,
          )
        }
      return DecodedSecretContent(
        text = meta.text,
        attachment = attachment,
        attachments = listOfNotNull(attachment),
      )
    }

    return decodeBundle(String(decryptedBytes, Charsets.UTF_8))
  }

  fun encodeBundle(text: String, attachment: DecodedAttachment?): String {
    if (attachment == null) return text
    val b64 = Base64.getEncoder().encodeToString(attachment.bytes)
    val payload =
      SecretBundlePayload(
        text = text,
        file =
          SecretBundleFile(
            name = sanitizeFilename(attachment.name),
            mime = attachment.mime.ifBlank { "application/octet-stream" },
            size = attachment.bytes.size,
            dataB64 = b64,
          ),
      )
    return BUNDLE_PREFIX + bundleJson.encodeToString(payload)
  }

  fun decodeBundle(decryptedPlaintext: String): DecodedSecretContent {
    if (!decryptedPlaintext.startsWith(BUNDLE_PREFIX)) {
      return DecodedSecretContent(text = decryptedPlaintext)
    }
    return try {
      val parsed = bundleJson.decodeFromString<SecretBundlePayload>(decryptedPlaintext.removePrefix(BUNDLE_PREFIX))
      val fileObj = parsed.file
      val attachment =
        if (fileObj != null && fileObj.dataB64.isNotBlank()) {
          val rawBytes = Base64.getDecoder().decode(fileObj.dataB64)
          DecodedAttachment(
            name = sanitizeFilename(fileObj.name),
            mime = fileObj.mime.ifBlank { "application/octet-stream" },
            size = rawBytes.size,
            bytes = rawBytes,
          )
        } else {
          null
        }
      DecodedSecretContent(
        text = parsed.text,
        attachment = attachment,
        attachments = listOfNotNull(attachment),
      )
    } catch (_: Exception) {
      DecodedSecretContent(text = decryptedPlaintext)
    }
  }

  fun parseSecretLink(rawInput: String, defaultBaseUrl: String): Result<ParsedSecretLink> {
    val trimmed = rawInput.trim()
    if (trimmed.isEmpty()) {
      return Result.failure(IllegalArgumentException("Please enter or paste a BurnBin secret link."))
    }

    val baseMatcher = BASE_URL_REGEX.matcher(trimmed)
    val baseUrl =
      if (baseMatcher.find()) {
        baseMatcher.group(1)?.trimEnd('/') ?: defaultBaseUrl.trimEnd('/')
      } else {
        defaultBaseUrl.trimEnd('/')
      }

    val idMatcher = SECRET_ID_REGEX.matcher(trimmed)
    val secretId = if (idMatcher.find()) idMatcher.group(1) ?: "" else ""

    if (secretId.length < 12) {
      return Result.failure(
        IllegalArgumentException("Could not find a valid secret ID in the link. Expected /secret/<id>.")
      )
    }

    var urlKey: String? = null
    val keyParamMatcher = KEY_PARAM_REGEX.matcher(trimmed)
    if (keyParamMatcher.find()) {
      urlKey = keyParamMatcher.group(1)
    } else {
      val hexMatcher = STANDALONE_HEX_KEY_REGEX.matcher(trimmed)
      while (hexMatcher.find()) {
        val candidate = hexMatcher.group(1)
        if (candidate != null && candidate.length == 64 && candidate != secretId) {
          urlKey = candidate
          break
        }
      }
    }

    val isSplit = SPLIT_PARAM_REGEX.matcher(trimmed).find()
    val hadQueryKey = Regex("(?i)(?:\\?|&)key=").containsMatchIn(trimmed)

    return Result.success(
      ParsedSecretLink(
        baseUrl = baseUrl,
        secretId = secretId,
        urlKey = urlKey?.lowercase(),
        isSplit = isSplit,
        hadQueryKey = hadQueryKey,
      )
    )
  }

  fun parseDropLink(rawInput: String, defaultBaseUrl: String): Result<ParsedDropLink> {
    val trimmed = rawInput.trim()
    if (trimmed.isEmpty()) {
      return Result.failure(IllegalArgumentException("Please enter or paste a BurnBin Dead-Drop link."))
    }
    val baseMatcher = BASE_URL_REGEX.matcher(trimmed)
    val baseUrl =
      if (baseMatcher.find()) {
        baseMatcher.group(1)?.trimEnd('/') ?: defaultBaseUrl.trimEnd('/')
      } else {
        defaultBaseUrl.trimEnd('/')
      }
    val idMatcher = DROP_ID_REGEX.matcher(trimmed)
    val dropId = if (idMatcher.find()) idMatcher.group(1) ?: "" else ""
    if (dropId.length < 12) {
      return Result.failure(
        IllegalArgumentException("Could not find a valid Dead-Drop ID in the link. Expected /drop/<id>.")
      )
    }
    val pubMatcher = PUB_PARAM_REGEX.matcher(trimmed)
    val pubB64u = if (pubMatcher.find()) pubMatcher.group(1) else null
    val wtMatcher = WT_PARAM_REGEX.matcher(trimmed)
    val wt = if (wtMatcher.find()) wtMatcher.group(1) else null
    return Result.success(
      ParsedDropLink(
        baseUrl = baseUrl,
        dropId = dropId,
        publicKeyB64u = pubB64u,
        writeToken = wt,
      )
    )
  }

  // 2-Channel Split-Secret helpers
  fun splitKey(masterKeyHex: String): Pair<String, String> {
    val clean = masterKeyHex.trim().lowercase()
    if (!clean.matches(Regex("^[a-f0-9]{64}$"))) {
      throw InvalidKeyException("Master key must be exactly 64 hexadecimal characters.")
    }
    val masterBytes = hex2buf(clean)
    val shareB = ByteArray(MASTER_KEY_BYTES).also { secureRandom.nextBytes(it) }
    val shareA = ByteArray(MASTER_KEY_BYTES)
    return try {
      for (i in 0 until MASTER_KEY_BYTES) {
        shareA[i] = (masterBytes[i].toInt() xor shareB[i].toInt()).toByte()
      }
      buf2hex(shareA) to buf2hex(shareB)
    } finally {
      masterBytes.fill(0)
      shareA.fill(0)
      shareB.fill(0)
    }
  }

  fun combineKeyShares(shareAHex: String, shareBHex: String): String {
    val cleanA = parseKeyShare(shareAHex)
    val cleanB = parseKeyShare(shareBHex)
    val bytesA = hex2buf(cleanA)
    val bytesB = hex2buf(cleanB)
    val master = ByteArray(MASTER_KEY_BYTES)
    return try {
      for (i in 0 until MASTER_KEY_BYTES) {
        master[i] = (bytesA[i].toInt() xor bytesB[i].toInt()).toByte()
      }
      buf2hex(master)
    } finally {
      bytesA.fill(0)
      bytesB.fill(0)
      master.fill(0)
    }
  }

  fun formatKeyShare(shareHex: String): String {
    val clean = parseKeyShare(shareHex)
    return clean.chunked(8).joinToString("-")
  }

  fun parseKeyShare(formatted: String): String {
    val clean =
      formatted
        .trim()
        .removePrefix("BB-SHARE:")
        .replace(Regex("[\\s-]"), "")
        .lowercase()
    if (!clean.matches(Regex("^[a-f0-9]{64}$"))) {
      throw InvalidKeyException("Key share must be 64 hexadecimal characters.")
    }
    return clean
  }

  // HKDF-SHA256 (RFC 5869)
  internal fun hkdfSha256(
    ikm: ByteArray,
    salt: ByteArray,
    info: ByteArray,
    length: Int = 32,
  ): ByteArray {
    val effectiveSalt = if (salt.isEmpty()) ByteArray(32) else salt
    val extractMac = Mac.getInstance("HmacSHA256")
    extractMac.init(SecretKeySpec(effectiveSalt, "HmacSHA256"))
    val prk = extractMac.doFinal(ikm)
    val out = ByteArray(length)
    var t = ByteArray(0)
    try {
      val expandMac = Mac.getInstance("HmacSHA256")
      expandMac.init(SecretKeySpec(prk, "HmacSHA256"))
      val blocks = ceil(length / 32.0).toInt()
      var pos = 0
      for (counter in 1..blocks) {
        expandMac.reset()
        expandMac.update(t)
        expandMac.update(info)
        expandMac.update(counter.toByte())
        t = expandMac.doFinal()
        val take = minOf(t.size, length - pos)
        System.arraycopy(t, 0, out, pos, take)
        pos += take
      }
      return out
    } finally {
      prk.fill(0)
      t.fill(0)
    }
  }

  // Chunked Secret encryption/decryption
  fun encryptChunk(
    chunkKeyBytes: ByteArray,
    chunkSaltBytes: ByteArray,
    index: Int,
    totalChunks: Int,
    plaintextBytes: ByteArray,
  ): EncryptedChunk {
    require(chunkKeyBytes.size == MASTER_KEY_BYTES) { "Chunk key must be 32 bytes." }
    require(totalChunks > 0 && index in 0 until totalChunks) { "Chunk index out of range." }
    val info = "burnbin-chunk-v1|$index|$totalChunks".toByteArray(Charsets.UTF_8)
    val key = hkdfSha256(chunkKeyBytes, chunkSaltBytes, info, MASTER_KEY_BYTES)
    return try {
      val iv = ByteArray(GCM_IV_BYTES).also { secureRandom.nextBytes(it) }
      val ct = aesGcmEncrypt(key, iv, plaintextBytes, aad = info)
      EncryptedChunk(ciphertext = buf2b64(ct), iv = buf2hex(iv))
    } finally {
      key.fill(0)
    }
  }

  fun decryptChunk(
    chunkKeyBytes: ByteArray,
    chunkSaltBytes: ByteArray,
    index: Int,
    totalChunks: Int,
    ciphertextB64: String,
    ivHex: String,
  ): ByteArray {
    require(chunkKeyBytes.size == MASTER_KEY_BYTES) { "Chunk key must be 32 bytes." }
    require(totalChunks > 0 && index in 0 until totalChunks) { "Chunk index out of range." }
    val iv = parseIv12(ivHex)
    val ct = b642buf(ciphertextB64)
    val info = "burnbin-chunk-v1|$index|$totalChunks".toByteArray(Charsets.UTF_8)
    val key = hkdfSha256(chunkKeyBytes, chunkSaltBytes, info, MASTER_KEY_BYTES)
    return try {
      aesGcmDecrypt(key, iv, ct, aad = info)
    } catch (e: GeneralSecurityException) {
      throw InvalidKeyException("Failed to decrypt chunk $index: invalid key or tampered chunk.", e)
    } finally {
      key.fill(0)
    }
  }

  // ECDH P-256 Dead-Drop helpers (Web Crypto compatible)
  private fun bigIntTo32Bytes(value: BigInteger): ByteArray {
    val raw = value.toByteArray()
    return when {
      raw.size == 32 -> raw
      raw.size > 32 -> raw.copyOfRange(raw.size - 32, raw.size)
      else -> ByteArray(32).also { System.arraycopy(raw, 0, it, 32 - raw.size, raw.size) }
    }
  }

  private fun encodeRawP256PublicKey(pub: ECPublicKey): String {
    val x = bigIntTo32Bytes(pub.w.affineX)
    val y = bigIntTo32Bytes(pub.w.affineY)
    val raw65 = ByteArray(65)
    raw65[0] = 0x04
    System.arraycopy(x, 0, raw65, 1, 32)
    System.arraycopy(y, 0, raw65, 33, 32)
    return buf2b64u(raw65)
  }

  private fun decodeRawP256PublicKey(pubB64u: String): ECPublicKey {
    val raw = b64u2buf(pubB64u)
    if (raw.size != 65 || raw[0] != 0x04.toByte()) {
      throw EnvelopeFormatException("Invalid P-256 public key format.")
    }
    val x = BigInteger(1, raw.copyOfRange(1, 33))
    val y = BigInteger(1, raw.copyOfRange(33, 65))
    if (x >= P256_P || y >= P256_P) {
      throw EnvelopeFormatException("P-256 public key coordinates out of field range.")
    }
    val lhs = y.modPow(BigInteger.TWO, P256_P)
    val rhs = x.modPow(BigInteger.valueOf(3), P256_P).add(P256_A.multiply(x)).add(P256_B).mod(P256_P)
    if (lhs != rhs) {
      throw EnvelopeFormatException("P-256 public key point is not on curve secp256r1.")
    }
    val params = AlgorithmParameters.getInstance("EC")
    params.init(ECGenParameterSpec("secp256r1"))
    val ecSpec = params.getParameterSpec(ECParameterSpec::class.java)
    val kf = KeyFactory.getInstance("EC")
    return kf.generatePublic(ECPublicKeySpec(ECPoint(x, y), ecSpec)) as ECPublicKey
  }

  fun computePubFingerprint(publicKeyB64u: String): String {
    val raw = b64u2buf(publicKeyB64u)
    if (raw.size != 65 || raw[0] != 0x04.toByte()) {
      throw EnvelopeFormatException("Invalid P-256 public key for fingerprint.")
    }
    val digest = MessageDigest.getInstance("SHA-256").digest(raw)
    return buf2hex(digest)
  }

  fun generateDropKeyPair(): DropKeyPair {
    val kpg = KeyPairGenerator.getInstance("EC")
    kpg.initialize(ECGenParameterSpec("secp256r1"), secureRandom)
    val kp = kpg.generateKeyPair()
    val pubB64u = encodeRawP256PublicKey(kp.public as ECPublicKey)
    val privB64u = buf2b64u(kp.private.encoded)
    val fp = computePubFingerprint(pubB64u)
    return DropKeyPair(
      publicKeyB64u = pubB64u,
      privateKeyPkcs8B64u = privB64u,
      fingerprintHex = fp,
    )
  }

  fun encryptForDrop(
    dropId: String,
    recipientPubB64u: String,
    payloadBytes: ByteArray,
  ): EncryptedDropPayload {
    val recipientPub = decodeRawP256PublicKey(recipientPubB64u)
    val kpg = KeyPairGenerator.getInstance("EC")
    kpg.initialize(ECGenParameterSpec("secp256r1"), secureRandom)
    val ephKp = kpg.generateKeyPair()
    val ephPubB64u = encodeRawP256PublicKey(ephKp.public as ECPublicKey)

    val agreement = KeyAgreement.getInstance("ECDH")
    agreement.init(ephKp.private)
    agreement.doPhase(recipientPub, true)
    val sharedSecret = agreement.generateSecret()
    val salt16 = ByteArray(SALT_BYTES).also { secureRandom.nextBytes(it) }
    val iv12 = ByteArray(GCM_IV_BYTES).also { secureRandom.nextBytes(it) }
    val info = "burnbin-drop-v1|$dropId|$recipientPubB64u|$ephPubB64u".toByteArray(Charsets.UTF_8)
    val aesKey = hkdfSha256(sharedSecret, salt16, info, MASTER_KEY_BYTES)
    return try {
      val ct = aesGcmEncrypt(aesKey, iv12, payloadBytes, aad = info)
      EncryptedDropPayload(
        ciphertext = buf2b64(ct),
        iv = "drop-v1:${buf2hex(iv12)}:${buf2hex(salt16)}",
        ephemeralPub = ephPubB64u,
      )
    } finally {
      sharedSecret.fill(0)
      aesKey.fill(0)
    }
  }

  fun decryptFromDrop(
    dropId: String,
    recipientPubB64u: String,
    recipientPrivPkcs8B64u: String,
    ephemeralPubB64u: String,
    ciphertextB64: String,
    ivString: String,
  ): ByteArray {
    val ivParts = ivString.trim().split(":")
    if (ivParts.size != 3 || ivParts[0] != "drop-v1") {
      throw EnvelopeFormatException("Invalid Dead-Drop IV header.")
    }
    val iv12 = parseIv12(ivParts[1])
    val salt16 =
      try {
        hex2buf(ivParts[2])
      } catch (e: Exception) {
        throw EnvelopeFormatException("Invalid Dead-Drop salt hex.", e)
      }
    if (salt16.size != SALT_BYTES) {
      throw EnvelopeFormatException("Dead-Drop salt must be 16 bytes.")
    }

    val ephPub = decodeRawP256PublicKey(ephemeralPubB64u)
    val privKey =
      try {
        KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(b64u2buf(recipientPrivPkcs8B64u)))
      } catch (e: Exception) {
        throw InvalidKeyException("Invalid local Dead-Drop private key.", e)
      }

    val agreement = KeyAgreement.getInstance("ECDH")
    agreement.init(privKey)
    agreement.doPhase(ephPub, true)
    val sharedSecret = agreement.generateSecret()
    val info = "burnbin-drop-v1|$dropId|$recipientPubB64u|$ephemeralPubB64u".toByteArray(Charsets.UTF_8)
    val aesKey = hkdfSha256(sharedSecret, salt16, info, MASTER_KEY_BYTES)
    return try {
      aesGcmDecrypt(aesKey, iv12, b642buf(ciphertextB64), aad = info)
    } catch (e: GeneralSecurityException) {
      throw InvalidKeyException("Dead-Drop decryption failed: invalid key or tampered payload.", e)
    } finally {
      sharedSecret.fill(0)
      aesKey.fill(0)
    }
  }

  fun evaluatePassphraseStrength(passphrase: String): PassphraseStrength {
    val value = passphrase.trim { it.isWhitespace() }
    if (value.isEmpty()) return PassphraseStrength(score = 0, label = "")

    var pool = 0
    if (value.any { it in 'a'..'z' }) pool += 26
    if (value.any { it in 'A'..'Z' }) pool += 26
    if (value.any { it in '0'..'9' }) pool += 10
    if (value.any { !it.isLetterOrDigit() }) pool += 32

    val uniqueCount = value.toSet().size
    val diversityRatio = uniqueCount.toDouble() / value.length.toDouble()

    // Count sequential runs (length >= 3 ascending or descending) and repeated runs
    var sequentialChars = 0
    var runLen = 1
    var lastDiff = Int.MIN_VALUE
    var repeatedChars = 0
    for (i in 1 until value.length) {
      val diff = value[i].code - value[i - 1].code
      if (diff == 0) {
        repeatedChars++
      }
      if ((diff == 1 || diff == -1) && diff == lastDiff) {
        runLen++
        if (runLen == 3) sequentialChars += 3 else if (runLen > 3) sequentialChars++
      } else {
        runLen = if (diff == 1 || diff == -1) 2 else 1
        lastDiff = diff
      }
    }

    val lower = value.lowercase()
    val commonPatterns = listOf("password", "qwerty", "letmein", "admin", "welcome", "123456", "abcdef")
    val hasCommon = commonPatterns.any { lower.contains(it) }

    val words = value.split(Regex("[\\s\\-_]+")).filter { it.length >= 3 }.distinct()
    val baseEntropy =
      if (words.size >= 4 && uniqueCount >= 8) {
        words.size * 11.0 + value.length * 1.2
      } else if (pool > 0) {
        value.length * (ln(pool.toDouble()) / ln(2.0))
      } else {
        0.0
      }

    var effectiveEntropy = baseEntropy
    if (uniqueCount <= 3) {
      effectiveEntropy *= 0.25
    } else if (diversityRatio < 0.45 && words.size < 4) {
      effectiveEntropy *= 0.55
    }
    effectiveEntropy -= (repeatedChars * 4.5)
    effectiveEntropy -= (sequentialChars * 5.0)
    if (hasCommon) effectiveEntropy -= 32.0

    return when {
      value.length < 8 || effectiveEntropy < 42.0 -> PassphraseStrength(score = 1, label = "Weak")
      effectiveEntropy < 64.0 -> PassphraseStrength(score = 2, label = "Fair")
      effectiveEntropy < 84.0 -> PassphraseStrength(score = 3, label = "Good")
      else -> PassphraseStrength(score = 4, label = "Strong")
    }
  }

  fun generateStrongPassword(length: Int = 24, includeSymbols: Boolean = true): String {
    val targetLength = length.coerceIn(12, 64)
    val upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    val lower = "abcdefghijkmnopqrstuvwxyz"
    val digits = "23456789"
    val symbols = "!@#$%^&*()-_=+[]{}"
    val all = upper + lower + digits + if (includeSymbols) symbols else ""

    val chars = ArrayList<Char>(targetLength)
    chars += upper[randomInt(upper.length)]
    chars += lower[randomInt(lower.length)]
    chars += digits[randomInt(digits.length)]
    if (includeSymbols) {
      chars += symbols[randomInt(symbols.length)]
    }
    while (chars.size < targetLength) {
      chars += all[randomInt(all.length)]
    }
    for (i in chars.lastIndex downTo 1) {
      val j = randomInt(i + 1)
      val tmp = chars[i]
      chars[i] = chars[j]
      chars[j] = tmp
    }
    return chars.joinToString("")
  }

  fun generateShareablePassphrase(): String {
    val words = PassphraseWordlist.WORDS
    val picked = (1..5).map { words[randomInt(words.size)] }
    val digits = (10 + randomInt(90)).toString()
    return (picked + digits).joinToString("-")
  }
}
