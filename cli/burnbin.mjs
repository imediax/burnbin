#!/usr/bin/env node
/**
 * BurnBin Zero-Dependency Node 22+ CLI
 * Uses native Web Crypto, CompressionStream/DecompressionStream, and BurnBin's shared crypto/QR modules.
 */
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import readline from "node:readline";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const require = createRequire(import.meta.url);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const STATIC_DIR = path.resolve(__dirname, "..", "static");

require(path.join(STATIC_DIR, "wordlist.js"));
const BurnBinShared = require(path.join(STATIC_DIR, "shared.js"));
const SecretCrypto = require(path.join(STATIC_DIR, "crypto.js"));
const BurnBinQR = require(path.join(STATIC_DIR, "qr.js"));

const DEFAULT_SERVER = "https://burnbin.cloud.run";
const DEFAULT_CHUNK_SIZE = 524288;
const DEFAULT_MAX_CIPHERTEXT_CHARS = 1800000;
const DEFAULT_MAX_ATTACHMENT_BYTES = 1048576;
const SECRET_ID_REGEX = /^[A-Za-z0-9_-]{12,64}$/;
const HEX64_REGEX = /^[0-9a-fA-F]{64}$/;

export function isLoopbackHost(hostname) {
  const clean = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
  return clean === "localhost" || clean === "127.0.0.1" || clean === "::1";
}

export function validateServerUrl(rawUrl, allowInsecureHttp = false) {
  const input = String(rawUrl || DEFAULT_SERVER).trim();
  let parsed;
  try {
    parsed = new URL(input);
  } catch (_) {
    throw new Error(`Invalid server URL: ${input}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Server URL must not contain embedded credentials.");
  }
  if (parsed.search || parsed.hash) {
    throw new Error("Server URL must not contain query parameters or hash fragments.");
  }
  if (parsed.protocol === "https:") {
    return parsed.origin;
  }
  if (parsed.protocol === "http:") {
    if (isLoopbackHost(parsed.hostname) || allowInsecureHttp) {
      return parsed.origin;
    }
    throw new Error(
      `Refusing insecure HTTP server '${parsed.origin}'. Use https:// or pass --allow-insecure-http for local development.`
    );
  }
  throw new Error(`Unsupported server URL scheme '${parsed.protocol}'. Use https://.`);
}

export function parseDurationSeconds(spec) {
  if (spec === undefined || spec === null || spec === "") return 86400;
  if (typeof spec === "number" && Number.isInteger(spec)) return spec;
  const s = String(spec).trim().toLowerCase();
  if (/^\d+$/.test(s)) return parseInt(s, 10);
  const match = s.match(/^(\d+)\s*(s|m|h|d)$/);
  if (!match) {
    throw new Error(`Invalid TTL duration '${spec}'. Use seconds or e.g. 60m, 24h, 7d.`);
  }
  const n = parseInt(match[1], 10);
  const mult = { s: 1, m: 60, h: 3600, d: 86400 }[match[2]];
  return n * mult;
}

export function parseBurnBinUrl(input) {
  const str = String(input || "").trim();
  if (!str) {
    throw new Error("Missing BurnBin URL or ID.");
  }
  if (SECRET_ID_REGEX.test(str)) {
    return { kind: "id", origin: null, id: str, key: null, split: false, pub: null, writeToken: null };
  }
  let parsed;
  try {
    parsed = new URL(str);
  } catch (_) {
    throw new Error(`Invalid BurnBin URL or ID: ${str}`);
  }
  const parts = parsed.pathname.split("/").filter(Boolean);
  const hashParams = new URLSearchParams(parsed.hash.startsWith("#") ? parsed.hash.slice(1) : parsed.hash);
  const queryParams = parsed.searchParams;

  if (parts.length >= 2 && parts[0] === "secret" && SECRET_ID_REGEX.test(parts[1])) {
    let key = (hashParams.get("key") || queryParams.get("key") || "").trim();
    if (!key && parsed.hash.startsWith("#")) {
      const bare = parsed.hash.slice(1).trim();
      if (HEX64_REGEX.test(bare)) key = bare;
    }
    const splitVal = hashParams.get("split") || queryParams.get("split");
    return {
      kind: "secret",
      origin: parsed.origin,
      id: parts[1],
      key: HEX64_REGEX.test(key) ? key.toLowerCase() : null,
      hadQueryKey: queryParams.has("key"),
      split: splitVal === "1" || splitVal === "true",
      pub: null,
      writeToken: null,
    };
  }

  if (parts.length >= 2 && parts[0] === "drop" && SECRET_ID_REGEX.test(parts[1])) {
    return {
      kind: "drop",
      origin: parsed.origin,
      id: parts[1],
      key: null,
      split: false,
      pub: hashParams.get("pub") || queryParams.get("pub") || null,
      writeToken: hashParams.get("wt") || queryParams.get("wt") || null,
    };
  }

  throw new Error(`Unrecognized BurnBin URL path: ${parsed.pathname}`);
}

export function renderTerminalQr(text) {
  const { size, grid } = BurnBinQR.createMatrix(text);
  const quiet = 2;
  const total = size + quiet * 2;
  const isDark = (r, c) => {
    const gr = r - quiet;
    const gc = c - quiet;
    if (gr < 0 || gr >= size || gc < 0 || gc >= size) return false;
    return grid[gr][gc] === 1;
  };
  const lines = [];
  for (let r = 0; r < total; r += 2) {
    let line = "";
    for (let c = 0; c < total; c++) {
      const top = isDark(r, c);
      const bottom = r + 1 < total ? isDark(r + 1, c) : false;
      // Render light modules as solid light blocks and dark modules as spaces or vice versa;
      // standard dark-on-light invert-safe blocks: dark="\u2588" -> wait, in half blocks:
      // top&&bottom -> "█", top&&!bottom -> "▀", !top&&bottom -> "▄", !top&&!bottom -> " "
      if (top && bottom) line += "█";
      else if (top && !bottom) line += "▀";
      else if (!top && bottom) line += "▄";
      else line += " ";
    }
    lines.push(line);
  }
  return lines.join("\n");
}

export function parseArgs(argv) {
  const booleanFlags = new Set([
    "allow-insecure-http",
    "passphrase-prompt",
    "generate-passphrase",
    "receipt",
    "split",
    "query-format",
    "qr",
    "stdin",
    "json",
    "help",
    "h",
  ]);
  const repeatableFlags = new Set(["file"]);
  const flags = {};
  const positionals = [];

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === "--") {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (token.startsWith("--")) {
      const eqIdx = token.indexOf("=");
      let key = eqIdx !== -1 ? token.slice(2, eqIdx) : token.slice(2);
      let val = eqIdx !== -1 ? token.slice(eqIdx + 1) : undefined;
      if (booleanFlags.has(key)) {
        flags[key] = val === undefined ? true : val !== "false";
        continue;
      }
      if (val === undefined) {
        if (i + 1 >= argv.length) {
          throw new Error(`Flag --${key} requires a value.`);
        }
        val = argv[++i];
      }
      if (repeatableFlags.has(key)) {
        if (!Array.isArray(flags[key])) flags[key] = [];
        flags[key].push(val);
      } else {
        flags[key] = val;
      }
    } else if (token === "-h") {
      flags.help = true;
    } else if (token === "-f") {
      if (i + 1 >= argv.length) throw new Error("Flag -f requires a file path.");
      if (!Array.isArray(flags.file)) flags.file = [];
      flags.file.push(argv[++i]);
    } else {
      positionals.push(token);
    }
  }
  return { command: positionals[0] || "help", positionals: positionals.slice(1), flags };
}

async function promptLine(promptText, hidden = false) {
  if (!process.stdin.isTTY) {
    throw new Error(`Cannot prompt interactively (${promptText}) when stdin is not a TTY.`);
  }
  return await new Promise((resolve) => {
    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stderr,
      terminal: true,
    });
    const origWrite = rl._writeToOutput;
    if (hidden) {
      rl._writeToOutput = function (str) {
        if (str.includes(promptText)) {
          origWrite.call(this, promptText);
        }
      };
    }
    rl.question(promptText, (answer) => {
      if (hidden) process.stderr.write("\n");
      rl.close();
      resolve(answer);
    });
  });
}

async function readStdinUtf8() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString("utf-8");
}

async function apiRequest(baseUrl, method, apiPath, body = null, headers = {}) {
  const reqHeaders = { ...headers };
  let payload;
  if (body !== null && body !== undefined) {
    reqHeaders["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${apiPath}`, {
    method,
    headers: reqHeaders,
    body: payload,
    redirect: "error",
  });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch (_) {
    data = { raw: text };
  }
  if (!res.ok) {
    const msg = (data && data.error) || `HTTP ${res.status} on ${method} ${apiPath}`;
    const err = new Error(msg);
    err.status = res.status;
    err.body = data;
    throw err;
  }
  return data;
}

async function fetchServerConfig(baseUrl) {
  try {
    return await apiRequest(baseUrl, "GET", "/api/config");
  } catch (_) {
    return {
      max_ciphertext_chars: DEFAULT_MAX_CIPHERTEXT_CHARS,
      max_attachment_bytes: DEFAULT_MAX_ATTACHMENT_BYTES,
      chunk_size_bytes: DEFAULT_CHUNK_SIZE,
      max_chunked_total_bytes: 26214400,
    };
  }
}

async function resolvePassphrase(flags, requiredPrompt = false) {
  if (flags["passphrase-env"]) {
    const envName = flags["passphrase-env"];
    const val = process.env[envName];
    if (!val) throw new Error(`Environment variable '${envName}' is empty or unset.`);
    return val;
  }
  if (flags.passphrase !== undefined) {
    return String(flags.passphrase);
  }
  if (flags["generate-passphrase"]) {
    return BurnBinShared.generateShareablePassphrase();
  }
  if (flags["passphrase-prompt"] || requiredPrompt) {
    return await promptLine("Passphrase: ", true);
  }
  return null;
}

function loadFilesFromFlags(filePaths) {
  if (!Array.isArray(filePaths) || filePaths.length === 0) return [];
  return filePaths.map((fp) => {
    const abs = path.resolve(fp);
    const bytes = new Uint8Array(fs.readFileSync(abs));
    return {
      name: BurnBinShared.sanitizeFilename(path.basename(abs)),
      mime: "application/octet-stream",
      bytes,
    };
  });
}

function saveDecodedFiles(files, outDir) {
  if (!files || files.length === 0) return [];
  const targetDir = path.resolve(outDir || ".");
  fs.mkdirSync(targetDir, { recursive: true });
  const saved = [];
  for (const f of files) {
    let baseName = BurnBinShared.sanitizeFilename(f.name);
    let targetPath = path.join(targetDir, baseName);
    if (fs.existsSync(targetPath)) {
      const ext = path.extname(baseName);
      const stem = ext ? baseName.slice(0, -ext.length) : baseName;
      let n = 1;
      while (fs.existsSync(targetPath)) {
        targetPath = path.join(targetDir, `${stem}_${n}${ext}`);
        n++;
      }
    }
    fs.writeFileSync(targetPath, f.bytes);
    saved.push(targetPath);
  }
  return saved;
}

async function cmdCreate(positionals, flags, io) {
  const allowInsecure = Boolean(flags["allow-insecure-http"]);
  const baseUrl = validateServerUrl(flags.server || process.env.BURNBIN_SERVER || DEFAULT_SERVER, allowInsecure);

  const files = loadFilesFromFlags(flags.file);
  let text = "";
  if (flags.text !== undefined) {
    text = String(flags.text);
  } else if (positionals.length > 0) {
    text = positionals.join(" ");
  } else if (flags.stdin || (!process.stdin.isTTY && files.length === 0)) {
    text = await readStdinUtf8();
  }

  if (!text.trim() && files.length === 0) {
    throw new Error("Provide secret text, --stdin, or --file <path>.");
  }

  const kind = flags.kind ? String(flags.kind).trim().toLowerCase() : "text";
  let fields = null;
  if (kind !== "text") {
    const parsedTemplate = BurnBinShared.parseTemplateText(kind, text);
    fields = parsedTemplate.fields || null;
  }

  const passphrase = await resolvePassphrase(flags, false);
  const ttlSeconds = parseDurationSeconds(flags.ttl);
  const maxViews = flags.views !== undefined ? parseInt(flags.views, 10) : 1;
  if (!Number.isInteger(maxViews) || maxViews < 1) {
    throw new Error("--views must be a positive integer.");
  }
  const wantReceipt = Boolean(flags.receipt);
  const wantSplit = Boolean(flags.split);
  if (flags["query-format"]) {
    throw new Error("--query-format is disabled: BurnBin enforces strict #key= zero-knowledge URLs.");
  }

  const config = await fetchServerConfig(baseUrl);
  const encodedPayload = await SecretCrypto.encodePayload(text, files.length > 0 ? files : null, { kind, fields });
  const maxSingleRaw = config.max_attachment_bytes || DEFAULT_MAX_ATTACHMENT_BYTES;
  const maxSingleCtChars = config.max_ciphertext_chars || DEFAULT_MAX_CIPHERTEXT_CHARS;
  const chunkSize = config.chunk_size_bytes || DEFAULT_CHUNK_SIZE;

  let secretResp;
  let urlKey;

  // Estimate base64 ciphertext length (~4/3 of raw + overhead); use chunked upload when exceeding single limits
  const estimatedCtChars = Math.ceil((encodedPayload.byteLength + 64) / 3) * 4;
  if (encodedPayload.byteLength > maxSingleRaw || estimatedCtChars > maxSingleCtChars) {
    const totalChunks = Math.ceil(encodedPayload.byteLength / chunkSize);
    if (totalChunks > 50) {
      throw new Error(`Payload requires ${totalChunks} chunks (server limit is 50 chunks).`);
    }
    const chunkKeyBytes = crypto.randomBytes(32);
    const chunkSaltBytes = crypto.randomBytes(16);
    const manifestJson = JSON.stringify({
      chunked: true,
      format: "bb3",
      chunk_key: SecretCrypto.buf2hex(chunkKeyBytes),
      chunk_salt: SecretCrypto.buf2hex(chunkSaltBytes),
      total_chunks: totalChunks,
      total_bytes: encodedPayload.byteLength,
    });
    const encryptedManifest = await SecretCrypto.encrypt(manifestJson, passphrase);
    urlKey = encryptedManifest.urlKey;

    const initResp = await apiRequest(baseUrl, "POST", "/api/secrets/chunked/init", {
      ciphertext: encryptedManifest.ciphertext,
      iv: encryptedManifest.iv,
      salt: encryptedManifest.salt,
      max_views: maxViews,
      ttl_seconds: ttlSeconds,
      total_chunks: totalChunks,
      receipt: wantReceipt,
    });

    for (let i = 0; i < totalChunks; i++) {
      const slice = encodedPayload.subarray(i * chunkSize, Math.min((i + 1) * chunkSize, encodedPayload.byteLength));
      const encChunk = await SecretCrypto.encryptChunk(slice, chunkKeyBytes, chunkSaltBytes, i, totalChunks);
      await apiRequest(
        baseUrl,
        "PUT",
        `/api/secrets/${encodeURIComponent(initResp.id)}/chunks/${i}`,
        encChunk,
        { "X-BurnBin-Upload-Token": initResp.upload_token }
      );
    }
    chunkKeyBytes.fill(0);
    chunkSaltBytes.fill(0);

    const finResp = await apiRequest(
      baseUrl,
      "POST",
      `/api/secrets/${encodeURIComponent(initResp.id)}/finalize`,
      {},
      { "X-BurnBin-Upload-Token": initResp.upload_token }
    );

    secretResp = {
      id: initResp.id,
      expires_at: finResp.expires_at || initResp.expires_at,
      max_views: finResp.max_views || initResp.max_views,
      delete_token: initResp.delete_token,
      status_token: initResp.status_token || null,
      chunked: true,
      total_chunks: totalChunks,
    };
  } else {
    const encrypted = await SecretCrypto.encryptBytes(encodedPayload, passphrase);
    urlKey = encrypted.urlKey;
    secretResp = await apiRequest(baseUrl, "POST", "/api/secrets", {
      ciphertext: encrypted.ciphertext,
      iv: encrypted.iv,
      salt: encrypted.salt,
      max_views: maxViews,
      ttl_seconds: ttlSeconds,
      receipt: wantReceipt,
    });
  }

  let linkKey = urlKey;
  let shareBFormatted = null;
  if (wantSplit) {
    const split = SecretCrypto.splitKey(urlKey);
    linkKey = split.shareA;
    shareBFormatted = split.formattedShareB;
  }

  const splitSuffix = wantSplit ? "&split=1" : "";
  const url = `${baseUrl}/secret/${secretResp.id}#key=${linkKey}${splitSuffix}`;

  const output = {
    id: secretResp.id,
    url,
    expires_at: secretResp.expires_at,
    max_views: secretResp.max_views,
    delete_token: secretResp.delete_token,
    ...(secretResp.status_token ? { status_token: secretResp.status_token } : {}),
    ...(flags["generate-passphrase"] && passphrase ? { passphrase } : {}),
    ...(shareBFormatted ? { share_b: shareBFormatted } : {}),
    ...(secretResp.chunked ? { chunked: true, total_chunks: secretResp.total_chunks } : {}),
  };

  if (flags.json) {
    io.out(JSON.stringify(output, null, 2));
    return output;
  }

  io.out(`Secret created: ${output.url}`);
  io.out(`ID: ${output.id}`);
  io.out(`Delete token: ${output.delete_token}`);
  if (output.status_token) io.out(`Status token: ${output.status_token}`);
  if (output.passphrase) io.out(`Generated passphrase: ${output.passphrase}`);
  if (output.share_b) io.out(`Share B (send via separate channel): ${output.share_b}`);
  if (flags.qr) {
    io.out("");
    io.out(renderTerminalQr(output.url));
  }
  return output;
}

async function cmdReveal(positionals, flags, io) {
  if (positionals.length === 0) {
    throw new Error("Usage: burnbin reveal <url-or-id> [--key <hex>]");
  }
  const parsed = parseBurnBinUrl(positionals[0]);
  if (parsed.hadQueryKey) {
    io.err("Warning: legacy ?key= link detected; the decryption key was transmitted in the URL query string.");
  }
  const allowInsecure = Boolean(flags["allow-insecure-http"]);
  const rawServer = flags.server || parsed.origin || process.env.BURNBIN_SERVER || DEFAULT_SERVER;
  const baseUrl = validateServerUrl(rawServer, allowInsecure);

  let urlKey = flags.key || (flags["key-env"] ? process.env[flags["key-env"]] : null) || parsed.key;
  if (!urlKey) {
    urlKey = (await promptLine("Decryption key (64 hex): ", true)).trim();
  }
  if (!HEX64_REGEX.test(urlKey)) {
    throw new Error("Invalid decryption key: expected 64 hexadecimal characters.");
  }

  const isSplit = Boolean(parsed.split || flags["share-b"] || flags["share-b-env"]);
  if (isSplit) {
    const rawShareB =
      flags["share-b"] ||
      (flags["share-b-env"] ? process.env[flags["share-b-env"]] : null) ||
      (await promptLine("Share B recovery key: ", true));
    const shareB = SecretCrypto.parseKeyShare(rawShareB);
    urlKey = SecretCrypto.combineKeyShares(urlKey, shareB);
  }

  const meta = await apiRequest(baseUrl, "GET", `/api/secrets/${encodeURIComponent(parsed.id)}/meta`);
  const passphrase = await resolvePassphrase(flags, Boolean(meta.requires_passphrase));

  const consumed = await apiRequest(baseUrl, "POST", `/api/secrets/${encodeURIComponent(parsed.id)}/consume`, {});
  const plainBytes = await SecretCrypto.decryptBytes(
    consumed.ciphertext,
    consumed.iv,
    consumed.salt || null,
    urlKey,
    passphrase
  );

  let payloadBytes = plainBytes;
  if (consumed.chunked) {
    const manifest = JSON.parse(new TextDecoder().decode(plainBytes));
    const totalChunks = manifest.total_chunks;
    const chunkKey = SecretCrypto.hex2buf(manifest.chunk_key);
    const chunkSalt = SecretCrypto.hex2buf(manifest.chunk_salt);
    const parts = [];
    let totalLen = 0;
    for (let i = 0; i < totalChunks; i++) {
      const ch = await apiRequest(
        baseUrl,
        "GET",
        `/api/secrets/${encodeURIComponent(parsed.id)}/chunks/${i}`,
        null,
        { "X-BurnBin-Chunk-Token": consumed.chunk_read_token }
      );
      const decPart = await SecretCrypto.decryptChunk(ch.ciphertext, ch.iv, chunkKey, chunkSalt, i, totalChunks);
      parts.push(decPart);
      totalLen += decPart.byteLength;
    }
    chunkKey.fill(0);
    chunkSalt.fill(0);
    await apiRequest(
      baseUrl,
      "POST",
      `/api/secrets/${encodeURIComponent(parsed.id)}/chunks/complete`,
      {},
      { "X-BurnBin-Chunk-Token": consumed.chunk_read_token }
    );
    payloadBytes = new Uint8Array(totalLen);
    let offset = 0;
    for (const p of parts) {
      payloadBytes.set(p, offset);
      offset += p.byteLength;
    }
  }

  const decoded = await SecretCrypto.decodePayload(payloadBytes);
  const savedFiles = saveDecodedFiles(decoded.files, flags["out-dir"] || ".");

  const result = {
    id: consumed.id,
    burned: Boolean(consumed.burned),
    views_left: consumed.views_left,
    kind: decoded.kind,
    text: decoded.text,
    fields: decoded.fields,
    files: decoded.files.map((f, idx) => ({ name: f.name, size: f.size, saved_path: savedFiles[idx] })),
  };

  if (flags.json) {
    io.out(JSON.stringify(result, null, 2));
    return result;
  }

  if (decoded.text) io.out(decoded.text);
  if (decoded.fields && decoded.kind === "wifi") {
    io.out(`Wi-Fi QR Payload: ${BurnBinShared.buildWifiQrPayload(decoded.fields)}`);
  }
  for (const savedPath of savedFiles) {
    io.err(`Saved attachment: ${savedPath}`);
  }
  return result;
}

async function cmdStatus(positionals, flags, io) {
  if (positionals.length === 0) {
    throw new Error("Usage: burnbin status <url-or-id> [--status-token <token>]");
  }
  const parsed = parseBurnBinUrl(positionals[0]);
  if (parsed.hadQueryKey) {
    io.err("Warning: legacy ?key= link detected; the decryption key was transmitted in the URL query string.");
  }
  const allowInsecure = Boolean(flags["allow-insecure-http"]);
  const baseUrl = validateServerUrl(flags.server || parsed.origin || process.env.BURNBIN_SERVER || DEFAULT_SERVER, allowInsecure);
  const statusToken = flags["status-token"] || flags["receipt-token"] || null;

  let data;
  if (statusToken) {
    data = await apiRequest(
      baseUrl,
      "GET",
      `/api/secrets/${encodeURIComponent(parsed.id)}/receipt`,
      null,
      { "X-BurnBin-Status-Token": statusToken }
    );
  } else {
    data = await apiRequest(baseUrl, "GET", `/api/secrets/${encodeURIComponent(parsed.id)}/meta`);
  }

  if (flags.json) {
    io.out(JSON.stringify(data, null, 2));
  } else {
    io.out(JSON.stringify(data));
  }
  return data;
}

async function cmdBurn(positionals, flags, io) {
  if (positionals.length === 0) {
    throw new Error("Usage: burnbin burn <url-or-id> --delete-token <token>");
  }
  const parsed = parseBurnBinUrl(positionals[0]);
  if (parsed.hadQueryKey) {
    io.err("Warning: legacy ?key= link detected; the decryption key was transmitted in the URL query string.");
  }
  const allowInsecure = Boolean(flags["allow-insecure-http"]);
  const baseUrl = validateServerUrl(flags.server || parsed.origin || process.env.BURNBIN_SERVER || DEFAULT_SERVER, allowInsecure);
  const deleteToken = flags["delete-token"] || flags.token || (flags["token-env"] ? process.env[flags["token-env"]] : null);
  if (!deleteToken) {
    throw new Error("--delete-token <token> is required to burn a secret.");
  }
  const data = await apiRequest(
    baseUrl,
    "DELETE",
    `/api/secrets/${encodeURIComponent(parsed.id)}`,
    null,
    { "X-BurnBin-Delete-Token": deleteToken }
  );
  if (flags.json) {
    io.out(JSON.stringify(data, null, 2));
  } else {
    io.out(`Revoked secret ${data.id}`);
  }
  return data;
}

async function cmdDropCreate(flags, io) {
  const allowInsecure = Boolean(flags["allow-insecure-http"]);
  const baseUrl = validateServerUrl(flags.server || process.env.BURNBIN_SERVER || DEFAULT_SERVER, allowInsecure);
  const ttlSeconds = parseDurationSeconds(flags.ttl);

  const kp = await SecretCrypto.generateDropKeyPair();
  const created = await apiRequest(baseUrl, "POST", "/api/drops", {
    pub_fingerprint: kp.pubFingerprint,
    ttl_seconds: ttlSeconds,
  });

  const dropUrl = `${baseUrl}/drop/${created.id}#pub=${kp.publicKeyB64u}&wt=${created.write_token}`;
  const output = {
    id: created.id,
    url: dropUrl,
    expires_at: created.expires_at,
    read_token: created.read_token,
    write_token: created.write_token,
    pub_fingerprint: kp.pubFingerprint,
    public_key: kp.publicKeyB64u,
    private_key: kp.privateKeyB64u,
  };

  if (flags.keyfile) {
    fs.writeFileSync(path.resolve(flags.keyfile), JSON.stringify(output, null, 2), { mode: 0o600 });
  }

  if (flags.json) {
    io.out(JSON.stringify(output, null, 2));
    return output;
  }

  io.out(`Dead-Drop created: ${dropUrl}`);
  io.out(`ID: ${created.id}`);
  io.out(`Fingerprint: ${kp.pubFingerprint}`);
  io.out(`Read token: ${created.read_token}`);
  if (!flags.keyfile) {
    io.out(`Private key (PKCS8 base64url): ${kp.privateKeyB64u}`);
  } else {
    io.err(`Saved drop credentials to ${path.resolve(flags.keyfile)}`);
  }
  if (flags.qr) {
    io.out("");
    io.out(renderTerminalQr(dropUrl));
  }
  return output;
}

async function cmdDropSubmit(positionals, flags, io) {
  if (positionals.length === 0) {
    throw new Error("Usage: burnbin drop-submit <drop-url-or-id> [text] [--file <path>]");
  }
  const parsed = parseBurnBinUrl(positionals[0]);
  const allowInsecure = Boolean(flags["allow-insecure-http"]);
  const baseUrl = validateServerUrl(flags.server || parsed.origin || process.env.BURNBIN_SERVER || DEFAULT_SERVER, allowInsecure);

  const pubB64u = flags.pub || parsed.pub;
  const writeToken = flags["write-token"] || parsed.writeToken;
  if (!pubB64u || !writeToken) {
    throw new Error("Drop link or --pub and --write-token are required.");
  }

  const files = loadFilesFromFlags(flags.file);
  let text = "";
  if (flags.text !== undefined) {
    text = String(flags.text);
  } else if (positionals.length > 1) {
    text = positionals.slice(1).join(" ");
  } else if (flags.stdin || (!process.stdin.isTTY && files.length === 0)) {
    text = await readStdinUtf8();
  }
  if (!text.trim() && files.length === 0) {
    throw new Error("Provide secret text, --stdin, or --file <path> to submit to dead-drop.");
  }

  const meta = await apiRequest(baseUrl, "GET", `/api/drops/${encodeURIComponent(parsed.id)}/meta`);
  const computedFp = await SecretCrypto.computePubFingerprint(pubB64u);
  if (meta.pub_fingerprint && meta.pub_fingerprint.toLowerCase() !== computedFp.toLowerCase()) {
    throw new Error(
      `Drop public key fingerprint mismatch! Server=${meta.pub_fingerprint} vs URL=${computedFp}. Aborting.`
    );
  }

  const kind = flags.kind ? String(flags.kind).trim().toLowerCase() : "text";
  const fields = kind !== "text" ? BurnBinShared.parseTemplateText(kind, text).fields || null : null;
  const encoded = await SecretCrypto.encodePayload(text, files.length > 0 ? files : null, { kind, fields });
  const encrypted = await SecretCrypto.encryptForDrop(encoded, parsed.id, pubB64u);

  const resp = await apiRequest(
    baseUrl,
    "POST",
    `/api/drops/${encodeURIComponent(parsed.id)}/submit`,
    encrypted,
    { "X-BurnBin-Write-Token": writeToken }
  );

  if (flags.json) {
    io.out(JSON.stringify(resp, null, 2));
  } else {
    io.out(`Submitted encrypted payload to drop ${resp.id} (status: ${resp.status})`);
  }
  return resp;
}

async function cmdDropConsume(positionals, flags, io) {
  let dropId = positionals[0] || null;
  let readToken = flags["read-token"] || null;
  let privB64u = flags["private-key"] || null;
  let pubB64u = flags.pub || null;

  if (flags.keyfile) {
    const creds = JSON.parse(fs.readFileSync(path.resolve(flags.keyfile), "utf-8"));
    dropId = dropId || creds.id;
    readToken = readToken || creds.read_token;
    privB64u = privB64u || creds.private_key;
    pubB64u = pubB64u || creds.public_key;
  }

  if (!dropId || !readToken || !privB64u) {
    throw new Error("Usage: burnbin drop-consume <id> --read-token <token> --private-key <b64u> (or --keyfile <path>)");
  }
  const parsed = parseBurnBinUrl(dropId);
  const allowInsecure = Boolean(flags["allow-insecure-http"]);
  const baseUrl = validateServerUrl(flags.server || parsed.origin || process.env.BURNBIN_SERVER || DEFAULT_SERVER, allowInsecure);

  const consumed = await apiRequest(
    baseUrl,
    "POST",
    `/api/drops/${encodeURIComponent(parsed.id)}/consume`,
    {},
    { "X-BurnBin-Read-Token": readToken }
  );

  const plainBytes = await SecretCrypto.decryptFromDrop(
    consumed.ciphertext,
    consumed.iv,
    consumed.ephemeral_pub,
    parsed.id,
    privB64u,
    pubB64u
  );
  const decoded = await SecretCrypto.decodePayload(plainBytes);
  const savedFiles = saveDecodedFiles(decoded.files, flags["out-dir"] || ".");

  const result = {
    id: consumed.id,
    burned: Boolean(consumed.burned),
    kind: decoded.kind,
    text: decoded.text,
    fields: decoded.fields,
    files: decoded.files.map((f, idx) => ({ name: f.name, size: f.size, saved_path: savedFiles[idx] })),
  };

  if (flags.json) {
    io.out(JSON.stringify(result, null, 2));
  } else {
    if (decoded.text) io.out(decoded.text);
    for (const savedPath of savedFiles) {
      io.err(`Saved attachment: ${savedPath}`);
    }
  }
  return result;
}

function printHelp(io) {
  io.out(`BurnBin CLI (zero-dependency Node 22+)

Usage:
  burnbin create [text] [--stdin] [--file <path> ...] [--ttl 24h] [--views 1]
                 [--passphrase-prompt | --passphrase-env VAR | --generate-passphrase]
                 [--kind text|env|credentials|wifi|recovery] [--receipt] [--split]
                 [--qr] [--server URL] [--allow-insecure-http] [--json]
  burnbin reveal <url-or-id> [--key <hex>] [--share-b <share>] [--out-dir <dir>] [--json]
  burnbin status <url-or-id> [--status-token <token>] [--json]
  burnbin burn   <url-or-id> --delete-token <token> [--json]
  burnbin drop-create [--ttl 24h] [--keyfile <path>] [--qr] [--json]
  burnbin drop-submit <drop-url-or-id> [text] [--stdin] [--file <path> ...] [--json]
  burnbin drop-consume <id> (--keyfile <path> | --read-token <tok> --private-key <b64u>) [--out-dir <dir>] [--json]
`);
}

export async function runCli(argv, io = { out: console.log, err: console.error }) {
  const { command, positionals, flags } = parseArgs(argv);
  if (flags.help || command === "help" || command === "--help") {
    printHelp(io);
    return null;
  }
  switch (command) {
    case "create":
      return await cmdCreate(positionals, flags, io);
    case "reveal":
      return await cmdReveal(positionals, flags, io);
    case "status":
      return await cmdStatus(positionals, flags, io);
    case "burn":
      return await cmdBurn(positionals, flags, io);
    case "drop-create":
      return await cmdDropCreate(flags, io);
    case "drop-submit":
      return await cmdDropSubmit(positionals, flags, io);
    case "drop-consume":
      return await cmdDropConsume(positionals, flags, io);
    default:
      throw new Error(`Unknown command '${command}'. Run 'burnbin --help' for usage.`);
  }
}

const isEntrypoint =
  process.argv[1] &&
  fs.realpathSync(path.resolve(process.argv[1])) === fs.realpathSync(__filename);

if (isEntrypoint) {
  runCli(process.argv.slice(2)).catch((err) => {
    console.error(`Error: ${err && err.message ? err.message : err}`);
    process.exit(1);
  });
}
