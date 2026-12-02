package com.burnbin.app.crypto

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.EncodeHintType
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.io.ByteArrayOutputStream
import java.util.zip.GZIPOutputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SecretCryptoTest {
  private val sampleKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

  @Test
  fun wordlist_hasExact2048LowercaseAsciiWords() {
    assertEquals(2048, PassphraseWordlist.WORDS.size)
    assertEquals(2048, PassphraseWordlist.WORDS.toSet().size)
    assertTrue(PassphraseWordlist.WORDS.all { it.all { ch -> ch in 'a'..'z' } })
  }

  @Test
  fun encryptAndDecrypt_v3WithoutPassphrase_roundTrips() {
    val message = "sk_live_51Msz9876543210_super_secret_token 🔥"
    val encrypted = SecretCrypto.encrypt(message, passphrase = null)

    assertNull(encrypted.salt)
    assertEquals(64, encrypted.urlKey.length)
    assertTrue(encrypted.iv.startsWith("v3:"))
    assertEquals(2, encrypted.iv.split(":").size)
    assertEquals(24, encrypted.iv.removePrefix("v3:").length)

    val decrypted =
      SecretCrypto.decrypt(
        ciphertextB64 = encrypted.ciphertext,
        ivCombined = encrypted.iv,
        saltHex = encrypted.salt,
        urlKeyHex = encrypted.urlKey,
        passphrase = null,
      )
    assertEquals(message, decrypted)
  }

  @Test
  fun encryptAndDecrypt_v3WithPassphrase_roundTripsAndNormalizesUnicode() {
    val message = "Top secret launch codes: 0000-1111"
    // NFD "cafe\u0301" vs NFC "caf\u00E9"
    val nfdPass = "  cafe\u0301-secret-42  "
    val nfcPass = "caf\u00E9-secret-42"
    val encrypted = SecretCrypto.encrypt(message, passphrase = nfdPass)

    assertNotNull(encrypted.salt)
    assertTrue(encrypted.salt!!.startsWith("v3$600000$"))
    assertEquals(3, encrypted.iv.split(":").size)

    val decrypted =
      SecretCrypto.decrypt(
        ciphertextB64 = encrypted.ciphertext,
        ivCombined = encrypted.iv,
        saltHex = encrypted.salt,
        urlKeyHex = encrypted.urlKey,
        passphrase = nfcPass,
      )
    assertEquals(message, decrypted)
  }

  @Test
  fun decrypt_v3WithWrongUrlKey_failsOuterFirstWithoutRunningPbkdf2() {
    val encrypted = SecretCrypto.encrypt("My Secret", passphrase = "right-password")
    val wrongKey = "f".repeat(64)
    val startNs = System.nanoTime()
    var threwInvalidKey = false
    try {
      SecretCrypto.decrypt(
        ciphertextB64 = encrypted.ciphertext,
        ivCombined = encrypted.iv,
        saltHex = encrypted.salt,
        urlKeyHex = wrongKey,
        passphrase = "wrong-password",
      )
    } catch (_: InvalidKeyException) {
      threwInvalidKey = true
    }
    val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
    assertTrue(threwInvalidKey)
    assertTrue("Expected fast outer-key rejection (<250ms), took ${elapsedMs}ms", elapsedMs < 250L)
  }

  @Test(expected = InvalidPassphraseException::class)
  fun decrypt_wrongPassphrase_throwsTypedException() {
    val encrypted = SecretCrypto.encrypt("My Secret", passphrase = "right-password")
    SecretCrypto.decrypt(
      ciphertextB64 = encrypted.ciphertext,
      ivCombined = encrypted.iv,
      saltHex = encrypted.salt,
      urlKeyHex = encrypted.urlKey,
      passphrase = "wrong-password",
    )
  }

  @Test(expected = InvalidKeyException::class)
  fun decrypt_wrongUrlKey_throwsTypedException() {
    val encrypted = SecretCrypto.encrypt("My Secret", passphrase = null)
    val wrongKey = "f".repeat(64)
    SecretCrypto.decrypt(
      ciphertextB64 = encrypted.ciphertext,
      ivCombined = encrypted.iv,
      saltHex = null,
      urlKeyHex = wrongKey,
      passphrase = null,
    )
  }

  @Test
  fun decrypt_tamperedEnvelopeAndDowngrade_throwsEnvelopeFormatException() {
    val encrypted = SecretCrypto.encrypt("My Secret", passphrase = "pass")
    val tests = listOf(
      Triple(encrypted.ciphertext, encrypted.iv, null), // stripped salt on 3-part v3 IV
      Triple(encrypted.ciphertext, encrypted.iv, "v3$5000$" + "aa".repeat(16)), // iteration below min
      Triple(encrypted.ciphertext, encrypted.iv, "v3$600000$" + "aa".repeat(8)), // short salt
      Triple(encrypted.ciphertext, encrypted.iv, "v2$600000$" + "aa".repeat(16)), // mixed v2 salt + v3 iv
      Triple(encrypted.ciphertext, "v3:abcd", null), // short IV
      Triple(encrypted.ciphertext, "aa".repeat(12), encrypted.salt), // non-v3 IV with v3 salt
    )
    for ((ct, iv, salt) in tests) {
      var threw = false
      try {
        SecretCrypto.decrypt(ct, iv, salt, encrypted.urlKey, "pass")
      } catch (_: EnvelopeFormatException) {
        threw = true
      }
      assertTrue("Expected EnvelopeFormatException for iv=$iv salt=$salt", threw)
    }
  }

  @Test
  fun parseSalt_supportsV3Pbkdf2Sha256Variant() {
    val hex16 = "0123456789abcdef0123456789abcdef"
    val (bytes, iter) = SecretCrypto.parseSalt("v3\$pbkdf2-sha256\$600000\$$hex16")
    assertEquals(16, bytes.size)
    assertEquals(600_000, iter)
  }

  @Test
  fun decodeWebEncryptedV3AndBB3Vector_matchesCryptoJs() {
    // Generated by static/crypto.js (crypto-web-impl)
    val ciphertextB64 =
      "I/8hgW6kuLQDq1m8DxythWEw0VxP/1YL1u3FaqEOy3T6CAmnT//QjgN6z8iQK/YWGKpVf6HmxQ/3n2bjw1uFnLUMrFNh16ewxEoohudmH5HnUhSZ6qb1eyP59UVRji1rgp2c2HFpvixgAb2KcvaqZjI8lMc42T5uEBwBj0bKo/lEYvsT+BpsT3DPkB1m61yLzasaskKyzUCMr3cX9Oi7utA9dIVHTebx0tkJvwBD+2pkIVrHnjcyBD9/MNupHT2wWzTdziGXJKYg5fs="
    val ivCombined = "v3:6dec5157b6c399f4410fa180:7fb510a1d5ed88574544c915"
    val saltHeader = "v3$600000\$afc239a5e7367a50f47f6ad41b4fa1d2".replace("$600000", "\$600000")
    val urlKey = "26511eef1b71e7822fa752632747c0bfdccc2686fb752bead947264c4139c3bf"

    val plainBytes = SecretCrypto.decryptBytes(
      ciphertextB64 = ciphertextB64,
      ivCombined = ivCombined,
      saltHex = saltHeader,
      urlKeyHex = urlKey,
      passphrase = "abandon-ability-able-about-above-42",
    )
    val decoded = SecretCrypto.decodePayload(plainBytes)
    assertEquals("Cross-platform BurnBin v3 + BB3 test vector 🔥", decoded.text)
    assertNotNull(decoded.attachment)
    assertEquals("vector.txt", decoded.attachment?.name)
    assertEquals("hello-burnbin-bb3", String(decoded.attachment!!.bytes, Charsets.UTF_8))
  }

  @Test
  fun decodeWebEncryptedEcdhDropVector_matchesCryptoJs() {
    val dropId = "DropVector123456"
    val recipientPub = "BJGzYM8RWcODQrEQ8UDJ-yQs7TT_VDwEQJrSRLAf9xpKIvzE4wHvyQxDxy0bCkXEi02ngj_i_nWzfSKAskb1IeA"
    val recipientPriv = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgIqBhxkvY6tm577io2GW2MpYOGiykKai7tn1ArqrnPTChRANCAASRs2DPEVnDg0KxEPFAyfskLO00_1Q8BECa0kSwH_caSiL8xOMB78kMQ8ctGwpFxItNp4I_4v51s30igLJG9SHg"
    val ephPub = "BCoerVETVQtEvK5P18JKMUKU8o7wUn4-GSIr7PjCmFr4nLYLIfLtBXZ-B0BH4msbGDTg60mE4o0im-RNCgArkbw"
    val iv = "drop-v1:c1b9ec2ad3b2bf68f4b4bbbe:dbe5cbb698e9760f3074f7dc6a82b77a"
    val ct = "D2iSfsZ8yZlR0kxmVZuuvYi+oAr+x3gbXdSZtkPXl7AF+BvC+dN6K60Z60c602M="

    assertEquals(
      "89206945c9bfc9b13d63d85a6e37991a57d0211c782615e4b4e465562dc5bf57",
      SecretCrypto.computePubFingerprint(recipientPub),
    )

    val plainBytes = SecretCrypto.decryptFromDrop(
      dropId = dropId,
      recipientPubB64u = recipientPub,
      recipientPrivPkcs8B64u = recipientPriv,
      ephemeralPubB64u = ephPub,
      ciphertextB64 = ct,
      ivString = iv,
    )
    val decoded = SecretCrypto.decodePayload(plainBytes)
    assertEquals("Cross-platform dead-drop vector", decoded.text)
  }

  @Test
  fun decodeWebEncryptedV2Vector_backwardCompat() {
    val ciphertextB64 =
      "SHR38opdmU9SYvJnHc2LSPq7Sb9RmMVMwiHSP+Tk1vwPz6Hjf+8t69jhbVUroHEW0B4uPOm4D8/9niiUS5+OjtXywgnuvVbiTWvMR8axZS5elYjdcaCm4dCHl7kEPFH4I9METgOx/0U7UFIXjKqpylsdYF4GvtOXKQw4sj79ZCddFGnwyAJ5WV3YlYuWvVHpxtnufknmQtqv/U7sXbGmKSh7hgDb8YaIjFoykY2pVWGyzZ5ZagMd"
    val ivCombined = "3bf6b8567b8e017186d44d49:a298ece23195f01900033483"
    val saltHeader = "v2$600000\$b405b8dc0b08bad3dbd27dd4d24ec6a0".replace("$600000", "\$600000")
    val urlKey = "d7a7ba329e128a8560ae805ed9fe6a4f3fb1022244015de83cd88d9239587def"

    val plainBytes = SecretCrypto.decryptBytes(
      ciphertextB64 = ciphertextB64,
      ivCombined = ivCombined,
      saltHex = saltHeader,
      urlKeyHex = urlKey,
      passphrase = "bridge-pass-42",
    )
    val decoded = SecretCrypto.decodePayload(plainBytes)
    assertEquals("Check attached config", decoded.text)
    assertEquals("app-config.txt", decoded.attachment?.name)
    assertEquals("config_entry=value_12345\n".repeat(120), String(decoded.attachment!!.bytes, Charsets.UTF_8))
  }

  @Test
  fun payloadV3_largeTextOver64KB_multiFiles_templates_andMagicPrefixEscape() {
    val largeText = "Secret line 0123456789ABCDEF\n".repeat(2500) // ~72 KB > 65536
    assertTrue(largeText.toByteArray(Charsets.UTF_8).size > 65_536)

    val files = listOf(
      DecodedAttachment("first.txt", "text/plain", 5, "alpha".toByteArray()),
      DecodedAttachment("second.bin", "application/octet-stream", 4, byteArrayOf(1, 2, 3, 4)),
    )
    val fields = mapOf("username" to "alice", "password" to "hunter2")
    val encoded = SecretCrypto.encodePayload(largeText, files, kind = "credentials", fields = fields)
    assertEquals(0x42.toByte(), encoded[0])
    assertEquals(0x42.toByte(), encoded[1])
    assertEquals(0x33.toByte(), encoded[2])
    assertEquals(0x00.toByte(), encoded[3])

    val decoded = SecretCrypto.decodePayload(encoded)
    assertEquals(largeText, decoded.text)
    assertEquals("credentials", decoded.kind)
    assertEquals(fields, decoded.fields)
    assertEquals(2, decoded.attachments.size)
    assertEquals("first.txt", decoded.attachments[0].name)
    assertArrayEquals(byteArrayOf(1, 2, 3, 4), decoded.attachments[1].bytes)

    // Magic prefix collision protection on short plain text
    val magicText = "BB3\u0000spoof"
    val wrapped = SecretCrypto.encodePayload(magicText)
    assertEquals(magicText, SecretCrypto.decodePayload(wrapped).text)
  }

  @Test(expected = EnvelopeFormatException::class)
  fun decodePayload_zipBombOver8MB_throwsEnvelopeFormatException() {
    val oversized = ByteArray(8 * 1024 * 1024 + 1024) { 0x41 }
    val baos = ByteArrayOutputStream()
    GZIPOutputStream(baos).use { it.write(oversized) }
    val gz = baos.toByteArray()
    val packet = byteArrayOf(0x42, 0x42, 0x33, 0x00, 0x01) + gz
    SecretCrypto.decodePayload(packet)
  }

  @Test
  fun sanitizeFilename_stripsBidiControlsSeparatorsDotsAndReservedNames() {
    assertEquals("invoice_gpj.exe", SecretCrypto.sanitizeFilename("invoice_\u202Egpj.exe"))
    val sanitizedPath = SecretCrypto.sanitizeFilename("../../evil/path\\secret.txt")
    assertFalse(sanitizedPath.contains("/"))
    assertFalse(sanitizedPath.contains("\\"))
    assertFalse(sanitizedPath.startsWith("."))
    assertEquals("evil_path_secret.txt", SecretCrypto.sanitizeFilename("evil/path\\secret.txt"))
    assertEquals("htaccess", SecretCrypto.sanitizeFilename("...htaccess"))
    assertEquals("_CON.txt", SecretCrypto.sanitizeFilename("CON.txt"))
    assertEquals("attachment.bin", SecretCrypto.sanitizeFilename(".."))
    assertEquals(180, SecretCrypto.sanitizeFilename("a".repeat(250)).length)
  }

  @Test
  fun splitSecret_andChunkedHkdf_andEcdhDrop_roundTrip() {
    // 2-Channel Split-Secret
    val (shareA, shareB) = SecretCrypto.splitKey(sampleKey)
    assertNotEquals(sampleKey, shareA)
    assertNotEquals(sampleKey, shareB)
    val formattedB = SecretCrypto.formatKeyShare(shareB)
    assertTrue(formattedB.contains("-"))
    assertEquals(sampleKey, SecretCrypto.combineKeyShares(shareA, formattedB))

    // Chunked HKDF-SHA256
    val chunkKey = SecretCrypto.hex2buf(sampleKey)
    val chunkSalt = ByteArray(16) { it.toByte() }
    val chunkData = "chunk-payload-hello".toByteArray()
    val enc = SecretCrypto.encryptChunk(chunkKey, chunkSalt, 2, 5, chunkData)
    assertArrayEquals(chunkData, SecretCrypto.decryptChunk(chunkKey, chunkSalt, 2, 5, enc.ciphertext, enc.iv))

    var wrongIndexRejected = false
    try {
      SecretCrypto.decryptChunk(chunkKey, chunkSalt, 1, 5, enc.ciphertext, enc.iv)
    } catch (_: InvalidKeyException) {
      wrongIndexRejected = true
    }
    assertTrue(wrongIndexRejected)

    // ECDH P-256 Dead-Drop
    val kp = SecretCrypto.generateDropKeyPair()
    assertEquals(64, kp.fingerprintHex.length)
    val dropPayload = "ecdh-secret-message".toByteArray()
    val encDrop = SecretCrypto.encryptForDrop("dropId123456", kp.publicKeyB64u, dropPayload)
    assertTrue(encDrop.iv.startsWith("drop-v1:"))
    val decDrop =
      SecretCrypto.decryptFromDrop(
        "dropId123456",
        kp.publicKeyB64u,
        kp.privateKeyPkcs8B64u,
        encDrop.ephemeralPub,
        encDrop.ciphertext,
        encDrop.iv,
      )
    assertArrayEquals(dropPayload, decDrop)
  }

  @Test
  fun parseLinks_extractSecretSplitAndDropLinks() {
    val splitLink = "https://burnbin.cloud.run/secret/AbCdEf1234567890#key=$sampleKey&split=1"
    val parsed = SecretCrypto.parseSecretLink(splitLink, "https://burnbin.cloud.run").getOrThrow()
    assertEquals("AbCdEf1234567890", parsed.secretId)
    assertEquals(sampleKey, parsed.urlKey)
    assertTrue(parsed.isSplit)

    val dropLink = "https://burnbin.cloud.run/drop/DropId12345678#pub=BJGzYM8RWcODQrEQ8UDJ-yQs7TT_VDwEQJrSRLAf9xpKIvzE4wHvyQxDxy0bCkXEi02ngj_i_nWzfSKAskb1IeA&wt=writeTok1234567890"
    val parsedDrop = SecretCrypto.parseDropLink(dropLink, "https://burnbin.cloud.run").getOrThrow()
    assertEquals("DropId12345678", parsedDrop.dropId)
    assertEquals("writeTok1234567890", parsedDrop.writeToken)
    assertNotNull(parsedDrop.publicKeyB64u)
  }

  @Test
  fun generators_andHonestStrengthEvaluator() {
    val pw = SecretCrypto.generateStrongPassword(24)
    assertEquals(24, pw.length)
    assertTrue(pw.any { it.isUpperCase() })
    assertTrue(pw.any { it.isLowerCase() })
    assertTrue(pw.any { it.isDigit() })
    assertTrue(pw.any { !it.isLetterOrDigit() })

    val phrase = SecretCrypto.generateShareablePassphrase()
    val parts = phrase.split("-")
    assertEquals(6, parts.size) // 5 BIP-39 words + 2-digit number
    assertTrue(parts.take(5).all { it in PassphraseWordlist.WORDS })
    assertTrue(parts.last().toInt() in 10..99)

    assertEquals(0, SecretCrypto.evaluatePassphraseStrength("").score)
    assertEquals("Weak", SecretCrypto.evaluatePassphraseStrength("aaaaaaaaaaaa").label)
    assertEquals("Weak", SecretCrypto.evaluatePassphraseStrength("123456789012").label)
    assertEquals("Weak", SecretCrypto.evaluatePassphraseStrength("abcdefghijkl").label)
    assertEquals("Strong", SecretCrypto.evaluatePassphraseStrength("abandon-ability-able-about-above-42").label)
  }

  @Test
  fun zxingQrEncodeDecode_preservesFullSecretUrl() {
    val secretUrl = "https://burnbin.cloud.run/secret/AbCdEf1234567890#key=$sampleKey"
    val hints =
      mapOf(
        EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.L,
        EncodeHintType.MARGIN to 2,
        EncodeHintType.CHARACTER_SET to "UTF-8",
      )
    val matrix = QRCodeWriter().encode(secretUrl, BarcodeFormat.QR_CODE, 256, 256, hints)
    val width = matrix.width
    val height = matrix.height
    val pixels = IntArray(width * height) { i ->
      val x = i % width
      val y = i / width
      if (matrix[x, y]) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
    }
    val bitmap = BinaryBitmap(HybridBinarizer(RGBLuminanceSource(width, height, pixels)))
    val decoded = QRCodeReader().decode(bitmap)
    assertEquals(secretUrl, decoded.text)
  }
}
