import assert from "node:assert";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import {
  parseArgs,
  validateServerUrl,
  parseDurationSeconds,
  parseBurnBinUrl,
  renderTerminalQr,
  runCli,
} from "./cli/burnbin.mjs";

function startMockServer() {
  const secrets = new Map();
  const chunks = new Map();
  const drops = new Map();

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    const reqPath = url.pathname;
    const bodyChunks = [];
    for await (const c of req) bodyChunks.push(c);
    const rawBody = Buffer.concat(bodyChunks).toString("utf-8");
    const jsonBody = rawBody ? JSON.parse(rawBody) : {};

    const send = (status, data) => {
      const buf = Buffer.from(JSON.stringify(data));
      res.writeHead(status, { "Content-Type": "application/json", "Content-Length": buf.length });
      res.end(buf);
    };

    if (req.method === "GET" && reqPath === "/api/config") {
      return send(200, {
        version: "3.1.0",
        storage: "sqlite",
        max_payload_bytes: 2097152,
        max_ciphertext_chars: 2000000,
        max_attachment_bytes: 16384, // Small ceiling in test to exercise auto-chunking cleanly
        max_chunked_total_bytes: 26214400,
        chunk_size_bytes: 8192,
        max_ttl_seconds: 2592000,
        max_views: 20,
        default_link_format: "hash",
      });
    }

    if (req.method === "POST" && reqPath === "/api/secrets") {
      const id = crypto.randomBytes(12).toString("base64url");
      const deleteToken = crypto.randomBytes(16).toString("hex");
      const statusToken = jsonBody.receipt ? crypto.randomBytes(16).toString("hex") : null;
      const expiresAt = Math.floor(Date.now() / 1000) + (jsonBody.ttl_seconds || 86400);
      secrets.set(id, {
        id,
        ciphertext: jsonBody.ciphertext,
        iv: jsonBody.iv,
        salt: jsonBody.salt || null,
        views_left: jsonBody.max_views || 1,
        max_views: jsonBody.max_views || 1,
        expires_at: expiresAt,
        delete_token: deleteToken,
        status_token: statusToken,
        outcome: "active",
        chunked: false,
      });
      return send(201, {
        id,
        expires_at: expiresAt,
        max_views: jsonBody.max_views || 1,
        delete_token: deleteToken,
        ...(statusToken ? { status_token: statusToken } : {}),
      });
    }

    if (req.method === "POST" && reqPath === "/api/secrets/chunked/init") {
      const id = crypto.randomBytes(12).toString("base64url");
      const uploadToken = crypto.randomBytes(16).toString("hex");
      const deleteToken = crypto.randomBytes(16).toString("hex");
      const expiresAt = Math.floor(Date.now() / 1000) + (jsonBody.ttl_seconds || 86400);
      secrets.set(id, {
        id,
        ciphertext: jsonBody.ciphertext,
        iv: jsonBody.iv,
        salt: jsonBody.salt || null,
        views_left: jsonBody.max_views || 1,
        max_views: jsonBody.max_views || 1,
        expires_at: expiresAt,
        delete_token: deleteToken,
        upload_token: uploadToken,
        finalized: false,
        chunked: true,
        total_chunks: jsonBody.total_chunks,
      });
      chunks.set(id, new Map());
      return send(201, {
        id,
        upload_token: uploadToken,
        delete_token: deleteToken,
        expires_at: expiresAt,
        max_views: jsonBody.max_views || 1,
        total_chunks: jsonBody.total_chunks,
      });
    }

    const chunkPutMatch = reqPath.match(/^\/api\/secrets\/([^/]+)\/chunks\/(\d+)$/);
    if (req.method === "PUT" && chunkPutMatch) {
      const [, id, idxStr] = chunkPutMatch;
      const rec = secrets.get(id);
      if (!rec || req.headers["x-burnbin-upload-token"] !== rec.upload_token) return send(403, { error: "Forbidden" });
      chunks.get(id).set(Number(idxStr), { index: Number(idxStr), ciphertext: jsonBody.ciphertext, iv: jsonBody.iv });
      return send(200, { stored: true, index: Number(idxStr) });
    }

    const finMatch = reqPath.match(/^\/api\/secrets\/([^/]+)\/finalize$/);
    if (req.method === "POST" && finMatch) {
      const rec = secrets.get(finMatch[1]);
      if (!rec || req.headers["x-burnbin-upload-token"] !== rec.upload_token) return send(403, { error: "Forbidden" });
      rec.finalized = true;
      return send(200, { id: rec.id, ready: true, expires_at: rec.expires_at, max_views: rec.max_views });
    }

    const metaMatch = reqPath.match(/^\/api\/secrets\/([^/]+)\/meta$/);
    if (req.method === "GET" && metaMatch) {
      const rec = secrets.get(metaMatch[1]);
      if (!rec || (rec.chunked && !rec.finalized)) return send(404, { error: "Not found" });
      return send(200, {
        id: rec.id,
        requires_passphrase: Boolean(rec.salt),
        views_left: rec.views_left,
        max_views: rec.max_views,
        expires_at: rec.expires_at,
        chunked: rec.chunked,
        total_chunks: rec.total_chunks || 0,
      });
    }

    const receiptMatch = reqPath.match(/^\/api\/secrets\/([^/]+)\/receipt$/);
    if (req.method === "GET" && receiptMatch) {
      const rec = secrets.get(receiptMatch[1]);
      if (!rec || req.headers["x-burnbin-status-token"] !== rec.status_token) return send(403, { error: "Forbidden" });
      return send(200, { id: rec.id, outcome: rec.outcome, views_left: rec.views_left, expires_at: rec.expires_at });
    }

    const consumeMatch = reqPath.match(/^\/api\/secrets\/([^/]+)\/consume$/);
    if (req.method === "POST" && consumeMatch) {
      const rec = secrets.get(consumeMatch[1]);
      if (!rec || (rec.chunked && !rec.finalized)) return send(404, { error: "Not found" });
      rec.views_left -= 1;
      const burned = rec.views_left <= 0;
      let chunkReadToken = null;
      if (rec.chunked) {
        chunkReadToken = crypto.randomBytes(12).toString("hex");
        rec.chunk_read_token = chunkReadToken;
      }
      if (burned && !rec.chunked) {
        rec.outcome = "consumed";
        if (!rec.status_token) secrets.delete(rec.id);
      }
      return send(200, {
        id: rec.id,
        ciphertext: rec.ciphertext,
        iv: rec.iv,
        salt: rec.salt,
        views_left: rec.views_left,
        burned,
        chunked: rec.chunked,
        total_chunks: rec.total_chunks || 0,
        ...(chunkReadToken ? { chunk_read_token: chunkReadToken } : {}),
      });
    }

    if (req.method === "GET" && chunkPutMatch) {
      const [, id, idxStr] = chunkPutMatch;
      const rec = secrets.get(id);
      if (!rec || req.headers["x-burnbin-chunk-token"] !== rec.chunk_read_token) return send(403, { error: "Forbidden" });
      return send(200, chunks.get(id).get(Number(idxStr)));
    }

    const completeMatch = reqPath.match(/^\/api\/secrets\/([^/]+)\/chunks\/complete$/);
    if (req.method === "POST" && completeMatch) {
      const rec = secrets.get(completeMatch[1]);
      if (!rec || req.headers["x-burnbin-chunk-token"] !== rec.chunk_read_token) return send(403, { error: "Forbidden" });
      if (rec.views_left <= 0) {
        secrets.delete(rec.id);
        chunks.delete(rec.id);
      }
      return send(200, { completed: true });
    }

    const delMatch = reqPath.match(/^\/api\/secrets\/([^/]+)$/);
    if (req.method === "DELETE" && delMatch) {
      const rec = secrets.get(delMatch[1]);
      if (!rec || req.headers["x-burnbin-delete-token"] !== rec.delete_token) return send(403, { error: "Forbidden" });
      secrets.delete(rec.id);
      chunks.delete(rec.id);
      return send(200, { revoked: true, id: rec.id });
    }

    // Dead-drops
    if (req.method === "POST" && reqPath === "/api/drops") {
      const id = crypto.randomBytes(12).toString("base64url");
      const writeToken = crypto.randomBytes(16).toString("hex");
      const readToken = crypto.randomBytes(16).toString("hex");
      const expiresAt = Math.floor(Date.now() / 1000) + (jsonBody.ttl_seconds || 86400);
      drops.set(id, {
        id,
        status: "open",
        pub_fingerprint: jsonBody.pub_fingerprint,
        write_token: writeToken,
        read_token: readToken,
        expires_at: expiresAt,
      });
      return send(201, { id, write_token: writeToken, read_token: readToken, expires_at: expiresAt });
    }

    const dropMetaMatch = reqPath.match(/^\/api\/drops\/([^/]+)\/meta$/);
    if (req.method === "GET" && dropMetaMatch) {
      const d = drops.get(dropMetaMatch[1]);
      if (!d) return send(404, { error: "Not found" });
      return send(200, { id: d.id, status: d.status, pub_fingerprint: d.pub_fingerprint, expires_at: d.expires_at });
    }

    const dropSubmitMatch = reqPath.match(/^\/api\/drops\/([^/]+)\/submit$/);
    if (req.method === "POST" && dropSubmitMatch) {
      const d = drops.get(dropSubmitMatch[1]);
      if (!d || req.headers["x-burnbin-write-token"] !== d.write_token) return send(403, { error: "Forbidden" });
      if (d.status !== "open") return send(409, { error: "Already filled" });
      d.status = "filled";
      d.ciphertext = jsonBody.ciphertext;
      d.iv = jsonBody.iv;
      d.ephemeral_pub = jsonBody.ephemeral_pub;
      return send(200, { id: d.id, status: "filled" });
    }

    const dropConsumeMatch = reqPath.match(/^\/api\/drops\/([^/]+)\/consume$/);
    if (req.method === "POST" && dropConsumeMatch) {
      const d = drops.get(dropConsumeMatch[1]);
      if (!d || req.headers["x-burnbin-read-token"] !== d.read_token) return send(403, { error: "Forbidden" });
      if (d.status !== "filled") return send(409, { error: "Not filled" });
      drops.delete(d.id);
      return send(200, {
        id: d.id,
        ciphertext: d.ciphertext,
        iv: d.iv,
        ephemeral_pub: d.ephemeral_pub,
        burned: true,
      });
    }

    return send(404, { error: "Not found" });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

async function runTests() {
  console.log("Running BurnBin CLI tests...");

  // 1. Helper unit tests
  assert.strictEqual(validateServerUrl("https://burnbin.cloud.run/"), "https://burnbin.cloud.run");
  assert.strictEqual(validateServerUrl("http://localhost:8080"), "http://localhost:8080");
  assert.strictEqual(validateServerUrl("http://127.0.0.1:9000"), "http://127.0.0.1:9000");
  assert.throws(() => validateServerUrl("http://example.com"), /Refusing insecure HTTP/);
  assert.strictEqual(validateServerUrl("http://example.com", true), "http://example.com");
  assert.throws(() => validateServerUrl("https://user:pass@example.com"), /credentials/);

  assert.strictEqual(parseDurationSeconds("30m"), 1800);
  assert.strictEqual(parseDurationSeconds("24h"), 86400);
  assert.strictEqual(parseDurationSeconds("7d"), 604800);

  const parsedSec = parseBurnBinUrl(`https://burnbin.cloud.run/secret/AbCdEf1234567890#key=${"a".repeat(64)}&split=1`);
  assert.strictEqual(parsedSec.kind, "secret");
  assert.strictEqual(parsedSec.id, "AbCdEf1234567890");
  assert.strictEqual(parsedSec.split, true);

  const qrText = renderTerminalQr("https://burnbin.cloud.run/secret/AbCdEf1234567890#key=" + "b".repeat(64));
  assert.ok(qrText.includes("█") && qrText.split("\n").length >= 10);

  const parsedCli = parseArgs(["create", "--file", "a.txt", "--file", "b.txt", "--split", "--ttl=2h"]);
  assert.strictEqual(parsedCli.command, "create");
  assert.deepStrictEqual(parsedCli.flags.file, ["a.txt", "b.txt"]);
  assert.strictEqual(parsedCli.flags.split, true);
  assert.strictEqual(parsedCli.flags.ttl, "2h");
  console.log("  [ok] CLI helpers (URL validation, durations, QR, arg parser)");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "burnbin-cli-test-"));
  const { server, baseUrl } = await startMockServer();
  const silentIo = { out: () => {}, err: () => {} };

  try {
    // 2. End-to-end: create (split + receipt + passphrase + attachment) -> status -> reveal
    process.env.BURNBIN_TEST_PASS = "test-cli-pass-99";
    const attInPath = path.join(tmpDir, "notes.txt");
    fs.writeFileSync(attInPath, "attachment-content-123");

    const created = await runCli(
      [
        "create",
        "CLI secret message",
        "--server",
        baseUrl,
        "--passphrase-env",
        "BURNBIN_TEST_PASS",
        "--file",
        attInPath,
        "--receipt",
        "--split",
        "--views",
        "1",
        "--json",
      ],
      silentIo
    );
    assert.ok(created.url.includes("#key=") && created.url.includes("&split=1"));
    assert.ok(created.status_token);
    assert.ok(created.share_b);

    const receiptBefore = await runCli(
      ["status", created.id, "--server", baseUrl, "--status-token", created.status_token, "--json"],
      silentIo
    );
    assert.strictEqual(receiptBefore.outcome, "active");

    const outDir = path.join(tmpDir, "revealed");
    const revealed = await runCli(
      [
        "reveal",
        created.url,
        "--share-b",
        created.share_b,
        "--passphrase-env",
        "BURNBIN_TEST_PASS",
        "--out-dir",
        outDir,
        "--json",
      ],
      silentIo
    );
    assert.strictEqual(revealed.text, "CLI secret message");
    assert.strictEqual(revealed.burned, true);
    assert.strictEqual(fs.readFileSync(revealed.files[0].saved_path, "utf-8"), "attachment-content-123");

    const receiptAfter = await runCli(
      ["status", created.id, "--server", baseUrl, "--status-token", created.status_token, "--json"],
      silentIo
    );
    assert.strictEqual(receiptAfter.outcome, "consumed");
    console.log("  [ok] CLI create -> receipt -> split reveal -> attachment save");

    // 3. Burn revocation flow
    const toBurn = await runCli(["create", "burn-me", "--server", baseUrl, "--json"], silentIo);
    const burned = await runCli(
      ["burn", toBurn.id, "--server", baseUrl, "--delete-token", toBurn.delete_token, "--json"],
      silentIo
    );
    assert.strictEqual(burned.revoked, true);
    console.log("  [ok] CLI burn revocation");

    // 4. Auto-chunked upload & download flow (> mock server 16 KB attachment cap)
    const bigBytes = crypto.randomBytes(24 * 1024); // Incompressible random bytes -> triggers multi-chunk upload!
    const bigPath = path.join(tmpDir, "random24k.bin");
    fs.writeFileSync(bigPath, bigBytes);

    const chunkCreated = await runCli(
      ["create", "Chunked CLI test", "--server", baseUrl, "--file", bigPath, "--json"],
      silentIo
    );
    assert.strictEqual(chunkCreated.chunked, true);
    assert.ok(chunkCreated.total_chunks >= 2);

    const chunkOutDir = path.join(tmpDir, "chunked_out");
    const chunkRevealed = await runCli(
      ["reveal", chunkCreated.url, "--out-dir", chunkOutDir, "--json"],
      silentIo
    );
    assert.strictEqual(chunkRevealed.text, "Chunked CLI test");
    assert.deepStrictEqual(fs.readFileSync(chunkRevealed.files[0].saved_path), bigBytes);
    console.log(`  [ok] CLI auto-chunked upload & download (${chunkCreated.total_chunks} chunks)`);

    // 5. Dead-Drop end-to-end (create -> fingerprint check -> submit -> consume)
    const keyfilePath = path.join(tmpDir, "drop-creds.json");
    const dropCreated = await runCli(
      ["drop-create", "--server", baseUrl, "--keyfile", keyfilePath, "--json"],
      silentIo
    );
    assert.ok(dropCreated.url.includes(`/drop/${dropCreated.id}#pub=`));

    const dropSubmitted = await runCli(
      ["drop-submit", dropCreated.url, "Dead-drop secret from CLI!", "--json"],
      silentIo
    );
    assert.strictEqual(dropSubmitted.status, "filled");

    const dropConsumed = await runCli(
      ["drop-consume", "--server", baseUrl, "--keyfile", keyfilePath, "--json"],
      silentIo
    );
    assert.strictEqual(dropConsumed.text, "Dead-drop secret from CLI!");
    assert.strictEqual(dropConsumed.burned, true);
    console.log("  [ok] CLI dead-drop create -> submit -> consume");

    // 6. Strict #key= enforcement (--query-format rejected)
    await assert.rejects(
      () => runCli(["create", "blocked", "--server", baseUrl, "--query-format"], silentIo),
      /strict #key=/i
    );
    console.log("  [ok] CLI strict #key= enforcement (--query-format rejected)");

    console.log("All BurnBin CLI tests passed!");
  } finally {
    delete process.env.BURNBIN_TEST_PASS;
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
