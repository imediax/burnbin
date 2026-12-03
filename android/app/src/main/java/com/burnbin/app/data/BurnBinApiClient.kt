package com.burnbin.app.data

import com.burnbin.app.BuildConfig
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

sealed class ApiException(message: String, cause: Throwable? = null) : RuntimeException(message, cause) {
  class NotFound(message: String) : ApiException(message)
  class Forbidden(message: String) : ApiException(message)
  class Conflict(message: String) : ApiException(message)
  class PayloadTooLarge(message: String) : ApiException(message)
  class RateLimited(message: String, val retryAfterSeconds: Int? = null) : ApiException(message)
  class HttpError(val code: Int, message: String) : ApiException(message)
  class NetworkError(message: String, cause: Throwable? = null) : ApiException(message, cause)
}

@Serializable
data class HealthResponse(
  val status: String = "ok",
  val storage: String = "sqlite",
  val version: String = "3.1.0",
)

@Serializable
data class VaultFeatures(
  val receipts: Boolean = true,
  val drops: Boolean = true,
  @SerialName("chunked_uploads") val chunkedUploads: Boolean = true,
)

@Serializable
data class VaultConfigResponse(
  val version: String = "3.1.0",
  val storage: String = "sqlite",
  @SerialName("max_payload_bytes") val maxPayloadBytes: Int = 2_097_152,
  @SerialName("max_ciphertext_chars") val maxCiphertextChars: Int = 2_000_000,
  @SerialName("max_attachment_bytes") val maxAttachmentBytes: Int = 1_048_576,
  @SerialName("max_chunked_total_bytes") val maxChunkedTotalBytes: Int = 26_214_400,
  @SerialName("chunk_size_bytes") val chunkSizeBytes: Int = 524_288,
  @SerialName("max_ttl_seconds") val maxTtlSeconds: Int = 2_592_000,
  @SerialName("max_views") val maxViews: Int = 20,
  @SerialName("default_link_format") val defaultLinkFormat: String = "hash",
  val features: VaultFeatures = VaultFeatures(),
)

@Serializable
private data class CreateSecretRequest(
  val ciphertext: String,
  val iv: String,
  val salt: String? = null,
  @SerialName("max_views") val maxViews: Int,
  @SerialName("ttl_seconds") val ttlSeconds: Int,
  val receipt: Boolean = false,
)

@Serializable
data class CreatedSecretResponse(
  val id: String,
  @SerialName("expires_at") val expiresAt: Long = 0L,
  @SerialName("max_views") val maxViews: Int = 1,
  @SerialName("delete_token") val deleteToken: String? = null,
  @SerialName("status_token") val statusToken: String? = null,
)

@Serializable
data class SecretMetaResponse(
  val id: String,
  @SerialName("requires_passphrase") val requiresPassphrase: Boolean = false,
  @SerialName("views_left") val viewsLeft: Int = 1,
  @SerialName("max_views") val maxViews: Int = 1,
  @SerialName("expires_at") val expiresAt: Long = 0L,
  val chunked: Boolean = false,
  @SerialName("total_chunks") val totalChunks: Int = 0,
)

@Serializable
data class ConsumedSecretResponse(
  val id: String,
  val ciphertext: String,
  val iv: String,
  val salt: String? = null,
  @SerialName("views_left") val viewsLeft: Int = 0,
  val burned: Boolean = true,
  val chunked: Boolean = false,
  @SerialName("total_chunks") val totalChunks: Int = 0,
  @SerialName("chunk_read_token") val chunkReadToken: String? = null,
)

@Serializable
data class SecretReceiptResponse(
  val id: String,
  val outcome: String,
  @SerialName("views_left") val viewsLeft: Int? = null,
  @SerialName("expires_at") val expiresAt: Long? = null,
  @SerialName("finalized_at") val finalizedAt: Long? = null,
)

@Serializable
private data class ChunkedInitRequest(
  val ciphertext: String,
  val iv: String,
  val salt: String? = null,
  @SerialName("max_views") val maxViews: Int,
  @SerialName("ttl_seconds") val ttlSeconds: Int,
  @SerialName("total_chunks") val totalChunks: Int,
  val receipt: Boolean = false,
)

@Serializable
data class ChunkedInitResponse(
  val id: String,
  @SerialName("upload_token") val uploadToken: String,
  @SerialName("delete_token") val deleteToken: String? = null,
  @SerialName("status_token") val statusToken: String? = null,
  @SerialName("expires_at") val expiresAt: Long = 0L,
  @SerialName("max_views") val maxViews: Int = 1,
  @SerialName("total_chunks") val totalChunks: Int = 0,
)

@Serializable
private data class UploadChunkRequest(
  val ciphertext: String,
  val iv: String,
)

@Serializable
data class ChunkedFinalizeResponse(
  val id: String,
  val ready: Boolean = true,
  @SerialName("expires_at") val expiresAt: Long = 0L,
  @SerialName("max_views") val maxViews: Int = 1,
)

@Serializable
data class ChunkDownloadResponse(
  val index: Int,
  val ciphertext: String,
  val iv: String,
)

@Serializable
private data class CreateDropRequest(
  @SerialName("pub_fingerprint") val pubFingerprint: String,
  @SerialName("ttl_seconds") val ttlSeconds: Int,
)

@Serializable
data class CreatedDropResponse(
  val id: String,
  @SerialName("write_token") val writeToken: String,
  @SerialName("read_token") val readToken: String,
  @SerialName("expires_at") val expiresAt: Long = 0L,
)

@Serializable
data class DropMetaResponse(
  val id: String,
  val status: String,
  @SerialName("pub_fingerprint") val pubFingerprint: String,
  @SerialName("expires_at") val expiresAt: Long = 0L,
)

@Serializable
private data class SubmitDropRequest(
  val ciphertext: String,
  val iv: String,
  @SerialName("ephemeral_pub") val ephemeralPub: String,
)

@Serializable
data class ConsumedDropResponse(
  val id: String,
  val ciphertext: String,
  val iv: String,
  @SerialName("ephemeral_pub") val ephemeralPub: String,
  val burned: Boolean = true,
)

@Serializable
private data class ApiErrorBody(
  val error: String = "",
)

object BurnBinApiClient {
  const val DEFAULT_SERVER_URL = "https://burnbin.cloud.run"
  private const val CONNECT_TIMEOUT_MS = 45_000
  private const val READ_TIMEOUT_MS = 45_000
  private const val MAX_RESPONSE_BYTES = 4 * 1024 * 1024 // 4 MB safety cap

  private val apiJson = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
  }

  fun normalizeAndValidateBaseUrl(
    baseUrl: String,
    allowLoopbackHttp: Boolean = BuildConfig.DEBUG,
  ): String {
    val cleanBase = baseUrl.trim().trimEnd('/')
    val isHttps = cleanBase.startsWith("https://", ignoreCase = true)
    val isHttp = cleanBase.startsWith("http://", ignoreCase = true)
    if (!isHttps && !isHttp) {
      throw IllegalArgumentException("Vault URL must start with https://")
    }
    val parsed =
      try {
        URL(cleanBase)
      } catch (_: Exception) {
        throw IllegalArgumentException("Invalid Vault URL format.")
      }
    if (!parsed.userInfo.isNullOrEmpty() || !parsed.query.isNullOrEmpty() || !parsed.ref.isNullOrEmpty()) {
      throw IllegalArgumentException("Vault URL must not include credentials, query strings, or fragments.")
    }
    if (parsed.path.isNotEmpty() && parsed.path != "/") {
      throw IllegalArgumentException("Vault URL must be an origin without a path.")
    }
    val host = parsed.host.lowercase()
    if (host.isBlank()) {
      throw IllegalArgumentException("Vault URL must include a valid hostname.")
    }
    if (isHttp) {
      val isLoopback = host == "localhost" || host == "127.0.0.1" || host == "10.0.2.2"
      if (!allowLoopbackHttp || !isLoopback) {
        throw IllegalArgumentException("Unencrypted http:// is blocked. Please use https://.")
      }
    }
    return "${parsed.protocol.lowercase()}://$host${if (parsed.port != -1) ":${parsed.port}" else ""}"
  }

  private fun encodeSegment(value: String): String = URLEncoder.encode(value.trim(), "UTF-8")

  private suspend fun <T> executeRequest(
    baseUrl: String,
    path: String,
    method: String,
    bodyJson: String? = null,
    headers: Map<String, String> = emptyMap(),
    sendEmptyBodyOnPost: Boolean = false,
    allow404Success: Boolean = false,
    notFoundMessage: String = "This secret does not exist, has expired, or has already been burned.",
    decode: (Int, String) -> T,
  ): Result<T> =
    withContext(Dispatchers.IO) {
      var conn: HttpURLConnection? = null
      try {
        val cleanBase = normalizeAndValidateBaseUrl(baseUrl)
        val url = URL("$cleanBase$path")
        conn =
          (url.openConnection() as HttpURLConnection).apply {
            requestMethod = method
            instanceFollowRedirects = false
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
            doInput = true
            setRequestProperty("Accept", "application/json")
            headers.forEach { (k, v) -> setRequestProperty(k, v) }
            if (bodyJson != null) {
              doOutput = true
              setRequestProperty("Content-Type", "application/json; charset=utf-8")
            } else if (sendEmptyBodyOnPost && (method == "POST" || method == "PUT")) {
              doOutput = true
              setFixedLengthStreamingMode(0)
            }
          }

        if (bodyJson != null) {
          OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { writer ->
            writer.write(bodyJson)
            writer.flush()
          }
        } else if (sendEmptyBodyOnPost && (method == "POST" || method == "PUT")) {
          conn.outputStream.close()
        }

        val code = conn.responseCode
        if (code in 300..399) {
          return@withContext Result.failure(
            ApiException.HttpError(code, "Unexpected redirect response from vault ($code).")
          )
        }
        val body = readStream(conn, code)
        when {
          code in 200..299 || (allow404Success && code == 404) -> Result.success(decode(code, body))
          code == 404 -> Result.failure(ApiException.NotFound(notFoundMessage))
          else -> Result.failure(mapHttpError(code, body, conn.getHeaderField("Retry-After")))
        }
      } catch (e: ApiException) {
        Result.failure(e)
      } catch (e: IOException) {
        Result.failure(ApiException.NetworkError("Could not reach the vault server. Check your network connection.", e))
      } catch (e: IllegalArgumentException) {
        Result.failure(ApiException.HttpError(0, e.message ?: "Invalid vault URL."))
      } catch (_: Exception) {
        Result.failure(ApiException.HttpError(0, "Unexpected vault communication error."))
      } finally {
        conn?.disconnect()
      }
    }

  suspend fun getHealth(baseUrl: String): Result<HealthResponse> =
    executeRequest(
      baseUrl = baseUrl,
      path = "/health",
      method = "GET",
      notFoundMessage = "Health endpoint not found on vault server.",
    ) { _, body -> apiJson.decodeFromString<HealthResponse>(body) }

  suspend fun getConfig(baseUrl: String): Result<VaultConfigResponse> =
    executeRequest(
      baseUrl = baseUrl,
      path = "/api/config",
      method = "GET",
      notFoundMessage = "Vault config endpoint unavailable.",
    ) { _, body -> apiJson.decodeFromString<VaultConfigResponse>(body) }

  suspend fun createSecret(
    baseUrl: String,
    ciphertext: String,
    iv: String,
    salt: String?,
    maxViews: Int,
    ttlSeconds: Int,
    receipt: Boolean = false,
  ): Result<CreatedSecretResponse> {
    val payloadJson =
      apiJson.encodeToString(
        CreateSecretRequest(
          ciphertext = ciphertext,
          iv = iv,
          salt = salt,
          maxViews = maxViews,
          ttlSeconds = ttlSeconds,
          receipt = receipt,
        )
      )
    return executeRequest(
      baseUrl = baseUrl,
      path = "/api/secrets",
      method = "POST",
      bodyJson = payloadJson,
    ) { _, body -> apiJson.decodeFromString<CreatedSecretResponse>(body) }
  }

  suspend fun getSecretMeta(baseUrl: String, secretId: String): Result<SecretMetaResponse> =
    executeRequest(
      baseUrl = baseUrl,
      path = "/api/secrets/${encodeSegment(secretId)}/meta",
      method = "GET",
    ) { _, body -> apiJson.decodeFromString<SecretMetaResponse>(body) }

  suspend fun consumeSecret(baseUrl: String, secretId: String): Result<ConsumedSecretResponse> =
    executeRequest(
      baseUrl = baseUrl,
      path = "/api/secrets/${encodeSegment(secretId)}/consume",
      method = "POST",
      sendEmptyBodyOnPost = true,
    ) { _, body -> apiJson.decodeFromString<ConsumedSecretResponse>(body) }

  suspend fun revokeSecret(
    baseUrl: String,
    secretId: String,
    deleteToken: String,
  ): Result<Unit> =
    executeRequest(
      baseUrl = baseUrl,
      path = "/api/secrets/${encodeSegment(secretId)}",
      method = "DELETE",
      headers = mapOf("X-BurnBin-Delete-Token" to deleteToken),
      allow404Success = true,
    ) { _, _ -> Unit }

  suspend fun getSecretReceipt(
    baseUrl: String,
    secretId: String,
    statusToken: String,
  ): Result<SecretReceiptResponse> =
    executeRequest(
      baseUrl = baseUrl,
      path = "/api/secrets/${encodeSegment(secretId)}/receipt",
      method = "GET",
      headers = mapOf("X-BurnBin-Status-Token" to statusToken),
      notFoundMessage = "Burn receipt unavailable or expired.",
    ) { _, body -> apiJson.decodeFromString<SecretReceiptResponse>(body) }

  // Chunked Secrets APIs
  suspend fun initChunkedSecret(
    baseUrl: String,
    ciphertext: String,
    iv: String,
    salt: String?,
    maxViews: Int,
    ttlSeconds: Int,
    totalChunks: Int,
    receipt: Boolean = false,
  ): Result<ChunkedInitResponse> {
    val payloadJson =
      apiJson.encodeToString(
        ChunkedInitRequest(
          ciphertext = ciphertext,
          iv = iv,
          salt = salt,
          maxViews = maxViews,
          ttlSeconds = ttlSeconds,
          totalChunks = totalChunks,
          receipt = receipt,
        )
      )
    return executeRequest(
      baseUrl = baseUrl,
      path = "/api/secrets/chunked/init",
      method = "POST",
      bodyJson = payloadJson,
    ) { _, body -> apiJson.decodeFromString<ChunkedInitResponse>(body) }
  }

  suspend fun uploadChunk(
    baseUrl: String,
    secretId: String,
    index: Int,
    uploadToken: String,
    ciphertext: String,
    iv: String,
  ): Result<Unit> {
    val payloadJson = apiJson.encodeToString(UploadChunkRequest(ciphertext = ciphertext, iv = iv))
    return executeRequest(
      baseUrl = baseUrl,
      path = "/api/secrets/${encodeSegment(secretId)}/chunks/$index",
      method = "PUT",
      bodyJson = payloadJson,
      headers = mapOf("X-BurnBin-Upload-Token" to uploadToken),
    ) { _, _ -> Unit }
  }

  suspend fun finalizeChunkedSecret(
    baseUrl: String,
    secretId: String,
    uploadToken: String,
  ): Result<ChunkedFinalizeResponse> =
    executeRequest(
      baseUrl = baseUrl,
      path = "/api/secrets/${encodeSegment(secretId)}/finalize",
      method = "POST",
      sendEmptyBodyOnPost = true,
      headers = mapOf("X-BurnBin-Upload-Token" to uploadToken),
    ) { _, body -> apiJson.decodeFromString<ChunkedFinalizeResponse>(body) }

  suspend fun downloadChunk(
    baseUrl: String,
    secretId: String,
    index: Int,
    chunkReadToken: String,
  ): Result<ChunkDownloadResponse> =
    executeRequest(
      baseUrl = baseUrl,
      path = "/api/secrets/${encodeSegment(secretId)}/chunks/$index",
      method = "GET",
      headers = mapOf("X-BurnBin-Chunk-Token" to chunkReadToken),
    ) { _, body -> apiJson.decodeFromString<ChunkDownloadResponse>(body) }

  suspend fun completeChunkedDownload(
    baseUrl: String,
    secretId: String,
    chunkReadToken: String,
  ): Result<Unit> =
    executeRequest(
      baseUrl = baseUrl,
      path = "/api/secrets/${encodeSegment(secretId)}/chunks/complete",
      method = "POST",
      sendEmptyBodyOnPost = true,
      headers = mapOf("X-BurnBin-Chunk-Token" to chunkReadToken),
      allow404Success = true,
    ) { _, _ -> Unit }

  // Dead-Drop APIs
  suspend fun createDrop(
    baseUrl: String,
    pubFingerprint: String,
    ttlSeconds: Int,
  ): Result<CreatedDropResponse> {
    val payloadJson = apiJson.encodeToString(CreateDropRequest(pubFingerprint = pubFingerprint, ttlSeconds = ttlSeconds))
    return executeRequest(
      baseUrl = baseUrl,
      path = "/api/drops",
      method = "POST",
      bodyJson = payloadJson,
    ) { _, body -> apiJson.decodeFromString<CreatedDropResponse>(body) }
  }

  suspend fun getDropMeta(baseUrl: String, dropId: String): Result<DropMetaResponse> =
    executeRequest(
      baseUrl = baseUrl,
      path = "/api/drops/${encodeSegment(dropId)}/meta",
      method = "GET",
      notFoundMessage = "This Dead-Drop does not exist, has expired, or was already closed.",
    ) { _, body -> apiJson.decodeFromString<DropMetaResponse>(body) }

  suspend fun submitDrop(
    baseUrl: String,
    dropId: String,
    writeToken: String,
    ciphertext: String,
    iv: String,
    ephemeralPub: String,
  ): Result<Unit> {
    val payloadJson =
      apiJson.encodeToString(
        SubmitDropRequest(
          ciphertext = ciphertext,
          iv = iv,
          ephemeralPub = ephemeralPub,
        )
      )
    return executeRequest(
      baseUrl = baseUrl,
      path = "/api/drops/${encodeSegment(dropId)}/submit",
      method = "POST",
      bodyJson = payloadJson,
      headers = mapOf("X-BurnBin-Write-Token" to writeToken),
      notFoundMessage = "This Dead-Drop does not exist or has expired.",
    ) { _, _ -> Unit }
  }

  suspend fun consumeDrop(
    baseUrl: String,
    dropId: String,
    readToken: String,
  ): Result<ConsumedDropResponse> =
    executeRequest(
      baseUrl = baseUrl,
      path = "/api/drops/${encodeSegment(dropId)}/consume",
      method = "POST",
      sendEmptyBodyOnPost = true,
      headers = mapOf("X-BurnBin-Read-Token" to readToken),
      notFoundMessage = "This Dead-Drop does not exist or has expired.",
    ) { _, body -> apiJson.decodeFromString<ConsumedDropResponse>(body) }

  suspend fun revokeDrop(
    baseUrl: String,
    dropId: String,
    readToken: String,
  ): Result<Unit> =
    executeRequest(
      baseUrl = baseUrl,
      path = "/api/drops/${encodeSegment(dropId)}",
      method = "DELETE",
      headers = mapOf("X-BurnBin-Read-Token" to readToken),
      allow404Success = true,
    ) { _, _ -> Unit }

  private fun readStream(conn: HttpURLConnection, responseCode: Int): String {
    val stream = if (responseCode in 200..299) conn.inputStream else conn.errorStream
    if (stream == null) return ""
    return stream.use { input ->
      val out = ByteArrayOutputStream()
      val buf = ByteArray(8192)
      var total = 0
      while (true) {
        val read = input.read(buf)
        if (read <= 0) break
        total += read
        if (total > MAX_RESPONSE_BYTES) {
          throw ApiException.PayloadTooLarge("Server response exceeded 4 MB safety limit.")
        }
        out.write(buf, 0, read)
      }
      out.toString(Charsets.UTF_8.name())
    }
  }

  private fun parseErrorMessage(body: String, fallback: String): String {
    return try {
      apiJson.decodeFromString<ApiErrorBody>(body).error.ifBlank { fallback }
    } catch (_: Exception) {
      fallback
    }
  }

  private fun mapHttpError(code: Int, body: String, retryAfterHeader: String?): ApiException {
    val msg = parseErrorMessage(body, "Server error ($code)")
    return when (code) {
      403 -> ApiException.Forbidden(msg)
      404 -> ApiException.NotFound("This secret does not exist, has expired, or has already been burned.")
      409 -> ApiException.Conflict(msg)
      413 -> ApiException.PayloadTooLarge(msg)
      429 -> ApiException.RateLimited(msg, retryAfterHeader?.trim()?.toIntOrNull())
      else -> ApiException.HttpError(code, msg)
    }
  }
}
