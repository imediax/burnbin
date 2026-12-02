package com.burnbin.app.data

import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.net.ServerSocket
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BurnBinApiClientTest {

  private fun startMockServer(
    handler: (method: String, path: String, headers: Map<String, String>, body: String) -> Triple<Int, Map<String, String>, String>
  ): Pair<HttpServer, String> {
    val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    server.createContext("/") { exchange ->
      val reqBody = exchange.requestBody.readBytes().toString(Charsets.UTF_8)
      val headerMap = exchange.requestHeaders.mapKeys { it.key.lowercase() }.mapValues { it.value.firstOrNull().orEmpty() }
      val (status, respHeaders, body) = handler(exchange.requestMethod, exchange.requestURI.path, headerMap, reqBody)
      val bytes = body.toByteArray(Charsets.UTF_8)
      exchange.responseHeaders.add("Content-Type", "application/json; charset=utf-8")
      respHeaders.forEach { (k, v) -> exchange.responseHeaders.add(k, v) }
      exchange.sendResponseHeaders(status, if (bytes.isEmpty()) -1L else bytes.size.toLong())
      if (bytes.isNotEmpty()) {
        exchange.responseBody.use { it.write(bytes) }
      } else {
        exchange.responseBody.close()
      }
    }
    server.start()
    return server to "http://127.0.0.1:${server.address.port}"
  }

  @Test
  fun normalizeAndValidateBaseUrl_enforcesHttpsAndDebugLoopbackGuard() {
    assertEquals("https://burnbin.cloud.run", BurnBinApiClient.normalizeAndValidateBaseUrl("https://BurnBin.Cloud.Run/"))
    assertEquals(
      "http://127.0.0.1:8080",
      BurnBinApiClient.normalizeAndValidateBaseUrl("http://127.0.0.1:8080/", allowLoopbackHttp = true),
    )

    val invalidUrls = listOf(
      "http://example.com" to true,
      "http://127.0.0.1:8080" to false, // blocked when allowLoopbackHttp = false (release)
      "file:///etc/passwd" to true,
      "javascript:alert(1)" to true,
      "https://user:pass@burnbin.cloud.run" to true,
      "https://burnbin.cloud.run/extra" to true,
      "https://burnbin.cloud.run?q=1" to true,
    )
    for ((url, allowLoopback) in invalidUrls) {
      var failed = false
      try {
        BurnBinApiClient.normalizeAndValidateBaseUrl(url, allowLoopbackHttp = allowLoopback)
      } catch (_: IllegalArgumentException) {
        failed = true
      }
      assertTrue("Expected failure for $url (allowLoopback=$allowLoopback)", failed)
    }
  }

  @Test
  fun createReceiptAndRevokeSecret_succeedsAndHandles404Idempotency() = runTest {
    val (server, baseUrl) = startMockServer { method, path, headers, body ->
      when {
        method == "POST" && path == "/api/secrets" -> {
          assertTrue(body.contains("\"receipt\":true"))
          Triple(
            201,
            emptyMap(),
            """{"id":"secretId123456","expires_at":1999999999,"max_views":2,"delete_token":"del-tok-1","status_token":"st-tok-1"}""",
          )
        }
        method == "GET" && path == "/api/secrets/secretId123456/receipt" -> {
          if (headers["x-burnbin-status-token"] == "st-tok-1") {
            Triple(200, emptyMap(), """{"id":"secretId123456","outcome":"active","views_left":2,"expires_at":1999999999}""")
          } else {
            Triple(403, emptyMap(), """{"error":"Forbidden"}""")
          }
        }
        method == "DELETE" && path == "/api/secrets/secretId123456" -> {
          if (headers["x-burnbin-delete-token"] == "del-tok-1") {
            Triple(200, emptyMap(), """{"revoked":true,"id":"secretId123456"}""")
          } else {
            Triple(403, emptyMap(), """{"error":"Invalid revocation token"}""")
          }
        }
        else -> Triple(404, emptyMap(), """{"error":"Not found"}""")
      }
    }
    try {
      val created = BurnBinApiClient.createSecret(baseUrl, "ct", "iv", null, 2, 3600, receipt = true).getOrThrow()
      assertEquals("secretId123456", created.id)
      assertEquals("st-tok-1", created.statusToken)

      val receipt = BurnBinApiClient.getSecretReceipt(baseUrl, "secretId123456", "st-tok-1").getOrThrow()
      assertEquals("active", receipt.outcome)

      assertTrue(BurnBinApiClient.revokeSecret(baseUrl, "secretId123456", "del-tok-1").isSuccess)
      assertTrue(BurnBinApiClient.revokeSecret(baseUrl, "alreadyGone123", "del-tok-1").isSuccess)

      val badRevoke = BurnBinApiClient.revokeSecret(baseUrl, "secretId123456", "wrong")
      assertTrue(badRevoke.exceptionOrNull() is ApiException.Forbidden)
    } finally {
      server.stop(0)
    }
  }

  @Test
  fun consumeSecret_onlyUsesPostAndNeverFallsBackToGet() = runTest {
    val methodsSeen = mutableListOf<String>()
    val (server, baseUrl) = startMockServer { method, path, _, _ ->
      methodsSeen += "$method $path"
      when {
        method == "POST" && path == "/api/secrets/modernSecret12/consume" ->
          Triple(200, emptyMap(), """{"id":"modernSecret12","ciphertext":"ct","iv":"iv","salt":null,"views_left":0,"burned":true}""")
        method == "POST" && path == "/api/secrets/legacySecret12/consume" ->
          Triple(405, emptyMap(), """{"error":"Method not allowed"}""")
        else -> Triple(404, emptyMap(), """{"error":"Not found"}""")
      }
    }
    try {
      val modern = BurnBinApiClient.consumeSecret(baseUrl, "modernSecret12").getOrThrow()
      assertTrue(modern.burned)
      assertEquals(listOf("POST /api/secrets/modernSecret12/consume"), methodsSeen.toList())

      val rejected = BurnBinApiClient.consumeSecret(baseUrl, "legacySecret12")
      assertTrue(rejected.isFailure)
      assertFalse(methodsSeen.any { it.startsWith("GET ") })
    } finally {
      server.stop(0)
    }
  }

  @Test
  fun errorMapping_413_429_500_302_andNetworkError() = runTest {
    val (server, baseUrl) = startMockServer { _, path, _, _ ->
      when (path) {
        "/api/secrets/tooLarge1234/meta" -> Triple(413, emptyMap(), """{"error":"Payload too large"}""")
        "/api/secrets/rateLimit123/meta" -> Triple(429, mapOf("Retry-After" to "17"), """{"error":"Slow down"}""")
        "/api/secrets/redirect1234/meta" -> Triple(302, mapOf("Location" to "https://evil.example"), "")
        else -> Triple(500, emptyMap(), "not-json")
      }
    }
    try {
      assertTrue(BurnBinApiClient.getSecretMeta(baseUrl, "tooLarge1234").exceptionOrNull() is ApiException.PayloadTooLarge)

      val rl = BurnBinApiClient.getSecretMeta(baseUrl, "rateLimit123").exceptionOrNull() as ApiException.RateLimited
      assertEquals(17, rl.retryAfterSeconds)

      val redir = BurnBinApiClient.getSecretMeta(baseUrl, "redirect1234").exceptionOrNull() as ApiException.HttpError
      assertEquals(302, redir.code)

      val srv = BurnBinApiClient.getSecretMeta(baseUrl, "broken123456").exceptionOrNull() as ApiException.HttpError
      assertEquals(500, srv.code)
    } finally {
      server.stop(0)
    }

    val unusedPort = ServerSocket(0).use { it.localPort }
    val networkRes = BurnBinApiClient.getSecretMeta("http://127.0.0.1:$unusedPort", "activeId123456")
    assertTrue(networkRes.exceptionOrNull() is ApiException.NetworkError)
  }

  @Test
  fun healthConfigChunkedAndDeadDropEndpoints_succeed() = runTest {
    val (server, baseUrl) = startMockServer { method, path, _, _ ->
      when {
        method == "GET" && path == "/health" ->
          Triple(200, emptyMap(), """{"status":"ok","storage":"sqlite","version":"3.0.0"}""")
        method == "GET" && path == "/api/config" ->
          Triple(200, emptyMap(), """{"version":"3.0.0","storage":"sqlite","max_attachment_bytes":1048576,"max_chunked_total_bytes":26214400}""")
        method == "POST" && path == "/api/secrets/chunked/init" ->
          Triple(201, emptyMap(), """{"id":"chunkId123456","upload_token":"up-1","delete_token":"del-1","expires_at":1999999999,"max_views":1,"total_chunks":1}""")
        method == "PUT" && path == "/api/secrets/chunkId123456/chunks/0" ->
          Triple(200, emptyMap(), """{"stored":true,"index":0}""")
        method == "POST" && path == "/api/secrets/chunkId123456/finalize" ->
          Triple(200, emptyMap(), """{"id":"chunkId123456","ready":true,"expires_at":1999999999,"max_views":1}""")
        method == "GET" && path == "/api/secrets/chunkId123456/chunks/0" ->
          Triple(200, emptyMap(), """{"index":0,"ciphertext":"chunk-ct","iv":"00112233445566778899aabb"}""")
        method == "POST" && path == "/api/secrets/chunkId123456/chunks/complete" ->
          Triple(200, emptyMap(), """{"completed":true}""")
        method == "POST" && path == "/api/drops" ->
          Triple(201, emptyMap(), """{"id":"dropId1234567","write_token":"wt-1","read_token":"rt-1","expires_at":1999999999}""")
        method == "GET" && path == "/api/drops/dropId1234567/meta" ->
          Triple(200, emptyMap(), """{"id":"dropId1234567","status":"open","pub_fingerprint":"abcd","expires_at":1999999999}""")
        method == "POST" && path == "/api/drops/dropId1234567/submit" ->
          Triple(200, emptyMap(), """{"id":"dropId1234567","status":"filled"}""")
        method == "POST" && path == "/api/drops/dropId1234567/consume" ->
          Triple(200, emptyMap(), """{"id":"dropId1234567","ciphertext":"drop-ct","iv":"drop-v1:aa:bb","ephemeral_pub":"eph","burned":true}""")
        method == "DELETE" && path == "/api/drops/dropId1234567" ->
          Triple(200, emptyMap(), """{"revoked":true,"id":"dropId1234567"}""")
        else -> Triple(404, emptyMap(), """{"error":"Not found"}""")
      }
    }
    try {
      assertEquals("sqlite", BurnBinApiClient.getHealth(baseUrl).getOrThrow().storage)
      assertEquals(26_214_400, BurnBinApiClient.getConfig(baseUrl).getOrThrow().maxChunkedTotalBytes)

      val init = BurnBinApiClient.initChunkedSecret(baseUrl, "ct", "iv", null, 1, 3600, 1).getOrThrow()
      assertTrue(BurnBinApiClient.uploadChunk(baseUrl, init.id, 0, init.uploadToken, "ct0", "iv0").isSuccess)
      assertTrue(BurnBinApiClient.finalizeChunkedSecret(baseUrl, init.id, init.uploadToken).getOrThrow().ready)
      assertEquals("chunk-ct", BurnBinApiClient.downloadChunk(baseUrl, init.id, 0, "tok").getOrThrow().ciphertext)
      assertTrue(BurnBinApiClient.completeChunkedDownload(baseUrl, init.id, "tok").isSuccess)

      val drop = BurnBinApiClient.createDrop(baseUrl, "abcd", 3600).getOrThrow()
      assertEquals("open", BurnBinApiClient.getDropMeta(baseUrl, drop.id).getOrThrow().status)
      assertTrue(BurnBinApiClient.submitDrop(baseUrl, drop.id, drop.writeToken, "ct", "iv", "eph").isSuccess)
      assertTrue(BurnBinApiClient.consumeDrop(baseUrl, drop.id, drop.readToken).getOrThrow().burned)
      assertTrue(BurnBinApiClient.revokeDrop(baseUrl, drop.id, drop.readToken).isSuccess)
    } finally {
      server.stop(0)
    }
  }
}
