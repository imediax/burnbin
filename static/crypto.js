/**
 * Client-side Zero-Knowledge Web Crypto Utilities (v3).
 * Uses AES-256-GCM (128-bit auth tag, 12-byte IV, AAD), PBKDF2-HMAC-SHA256
 * (600,000 iterations), HKDF-SHA256 (chunked & ECDH dead-drop), and ECDH P-256.
 * Backward compatible with legacy 100k, v2$600000$, BB2\0, and V1 JSON bundles.
 */
(function (root) {
  "use strict";

  const PBKDF2_ITERATIONS_V3 = 600000;
  const PBKDF2_ITERATIONS_V2 = 600000;
  const PBKDF2_ITERATIONS_LEGACY = 100000;
  const BUNDLE_V1_PREFIX = "__BURNBIN_BUNDLE_V1__:";
  const BUNDLE_V2_MAGIC = [0x42, 0x42, 0x32, 0x00]; // "BB2\0"
  const BUNDLE_V3_MAGIC = [0x42, 0x42, 0x33, 0x00]; // "BB3\0"
  const FLAG_GZIP = 0x01;
  const MAX_DECOMPRESSED_BYTES = 8 * 1024 * 1024; // 8 MB zip-bomb safety ceiling
  const MAX_META_BYTES = 65536;
  const GUNZIP_WRITE_CHUNK_BYTES = 16384;

  const textEncoder = new TextEncoder();
  const textDecoder = new TextDecoder();

  function makeCodedError(code, message) {
    const err = new Error(message);
    err.code = code;
    return err;
  }

  function getCrypto() {
    const c =
      (typeof globalThis !== "undefined" && globalThis.crypto) ||
      (root && root.crypto);
    if (!c || !c.subtle || !c.getRandomValues) {
      throw new Error("Web Crypto API unavailable in this environment.");
    }
    return c;
  }

  function getSharedSanitizer() {
    const shared =
      (typeof globalThis !== "undefined" && globalThis.BurnBinShared) ||
      (root && root.BurnBinShared) ||
      (typeof require === "function" ? require("./shared.js") : null);
    if (shared && typeof shared.sanitizeFilename === "function") {
      return shared.sanitizeFilename;
    }
    return function fallbackSanitizeFilename(name) {
      let clean = typeof name === "string" ? name : "";
      clean = clean.replace(/[\u0000-\u001F\u007F\u202A-\u202E\u2066-\u2069]/g, "");
      clean = clean.replace(/[/\\:*?"<>|]/g, "_");
      clean = clean.trim().replace(/^\.+/, "").trim();
      if (clean.length > 180) {
        clean = clean.slice(0, 180).trim();
      }
      return clean || "attachment.bin";
    };
  }

  function normalizePassphrase(passphrase) {
    if (typeof passphrase !== "string") return "";
    return passphrase.trim().normalize("NFC");
  }

  function concatUint8Arrays(chunks, totalLength) {
    const len =
      typeof totalLength === "number"
        ? totalLength
        : chunks.reduce((acc, c) => acc + c.byteLength, 0);
    const out = new Uint8Array(len);
    let offset = 0;
    for (const chunk of chunks) {
      out.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return out;
  }

  async function gzipBytes(bytes) {
    if (typeof CompressionStream !== "function") {
      return null;
    }
    try {
      const cs = new CompressionStream("gzip");
      const writer = cs.writable.getWriter();
      const writePromise = writer.write(bytes).then(() => writer.close());
      const reader = cs.readable.getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        chunks.push(value);
        total += value.byteLength;
      }
      await writePromise;
      return concatUint8Arrays(chunks, total);
    } catch (_) {
      return null;
    }
  }

  async function gunzipBytes(bytes) {
    if (typeof DecompressionStream !== "function") {
      throw makeCodedError("ENVELOPE_ERROR", "This browser cannot decompress gzipped payloads.");
    }
    const ds = new DecompressionStream("gzip");
    const writer = ds.writable.getWriter();
    const reader = ds.readable.getReader();
    let aborted = false;

    const writePromise = (async () => {
      try {
        for (let offset = 0; offset < bytes.byteLength; offset += GUNZIP_WRITE_CHUNK_BYTES) {
          if (aborted) break;
          await writer.ready;
          if (aborted) break;
          const end = Math.min(offset + GUNZIP_WRITE_CHUNK_BYTES, bytes.byteLength);
          await writer.write(bytes.subarray(offset, end));
        }
        if (!aborted) {
          await writer.close();
        }
      } catch (_) {
        // Ignore write errors when reader aborts on zip-bomb or corrupt stream
      }
    })();

    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_DECOMPRESSED_BYTES) {
          aborted = true;
          await reader.cancel("Payload exceeds maximum decompressed size").catch(() => {});
          await writer.abort("Payload exceeds maximum decompressed size").catch(() => {});
          throw makeCodedError(
            "ENVELOPE_ERROR",
            "Decrypted payload exceeds maximum safe decompressed size (8 MB)."
          );
        }
        chunks.push(value);
      }
      await writePromise;
      return concatUint8Arrays(chunks, total);
    } catch (err) {
      aborted = true;
      await writer.abort(err).catch(() => {});
      if (err && err.code === "ENVELOPE_ERROR") throw err;
      throw makeCodedError("ENVELOPE_ERROR", "Corrupted compressed secret payload.");
    } finally {
      reader.releaseLock();
    }
  }

  function toUint8Array(input) {
    if (input instanceof Uint8Array) return input;
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    if (ArrayBuffer.isView(input)) {
      return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    }
    return new Uint8Array(input || 0);
  }

  const SecretCrypto = {
    PBKDF2_ITERATIONS_V3,
    PBKDF2_ITERATIONS_V2,
    PBKDF2_ITERATIONS_LEGACY,
    BUNDLE_V1_PREFIX,

    buf2hex(buffer) {
      return Array.from(buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
    },

    hex2buf(hexString) {
      const clean = (hexString || "").trim();
      if (!clean || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
        throw makeCodedError("ENVELOPE_ERROR", "Invalid hex string.");
      }
      const bytes = new Uint8Array(clean.length / 2);
      for (let i = 0; i < clean.length; i += 2) {
        bytes[i / 2] = parseInt(clean.slice(i, i + 2), 16);
      }
      return bytes;
    },

    buf2b64(buffer) {
      const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
      const chunkSize = 8192;
      let binary = "";
      for (let i = 0; i < bytes.length; i += chunkSize) {
        binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
      }
      return btoa(binary);
    },

    b642buf(base64) {
      try {
        const binary = atob((base64 || "").trim());
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
          bytes[i] = binary.charCodeAt(i);
        }
        return bytes;
      } catch (_) {
        throw makeCodedError("ENVELOPE_ERROR", "Corrupted base64 payload.");
      }
    },

    buf2b64u(buffer) {
      return this.buf2b64(buffer)
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/g, "");
    },

    b64u2buf(b64u) {
      const clean = String(b64u || "").trim().replace(/-/g, "+").replace(/_/g, "/");
      if (!clean || !/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) {
        throw makeCodedError("ENVELOPE_ERROR", "Invalid base64url string.");
      }
      const padLen = (4 - (clean.length % 4)) % 4;
      return this.b642buf(clean + "=".repeat(padLen));
    },

    parseSalt(saltStr) {
      const clean = typeof saltStr === "string" ? saltStr.trim() : "";
      if (!clean) {
        throw makeCodedError("ENVELOPE_ERROR", "Missing passphrase salt header.");
      }
      if (clean.startsWith("v3$")) {
        const parts = clean.split("$");
        let iterStr = "";
        let hexStr = "";
        if (parts.length === 3) {
          iterStr = parts[1];
          hexStr = parts[2];
        } else if (parts.length === 4 && parts[1] === "pbkdf2-sha256") {
          iterStr = parts[2];
          hexStr = parts[3];
        } else {
          throw makeCodedError("ENVELOPE_ERROR", "Corrupted v3 passphrase salt header.");
        }
        if (!/^\d+$/.test(iterStr)) {
          throw makeCodedError("ENVELOPE_ERROR", "Invalid PBKDF2 iteration count in v3 salt.");
        }
        const iterations = Number(iterStr);
        if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 1000000) {
          throw makeCodedError("ENVELOPE_ERROR", "PBKDF2 iteration count out of v3 bounds.");
        }
        if (!/^[0-9a-fA-F]{32}$/.test(hexStr)) {
          throw makeCodedError("ENVELOPE_ERROR", "Invalid v3 salt length.");
        }
        return {
          version: "v3",
          saltHeader: clean,
          saltBytes: this.hex2buf(hexStr),
          iterations,
        };
      }
      if (clean.startsWith("v2$")) {
        const parts = clean.split("$");
        if (parts.length !== 3) {
          throw makeCodedError("ENVELOPE_ERROR", "Corrupted passphrase salt header.");
        }
        if (!/^\d+$/.test(parts[1])) {
          throw makeCodedError("ENVELOPE_ERROR", "Invalid PBKDF2 iteration count in salt.");
        }
        const iterations = Number(parts[1]);
        if (!Number.isInteger(iterations) || iterations < 10000 || iterations > 1000000) {
          throw makeCodedError("ENVELOPE_ERROR", "Invalid PBKDF2 iteration count in salt.");
        }
        if (!/^[0-9a-fA-F]{32}$/.test(parts[2])) {
          throw makeCodedError("ENVELOPE_ERROR", "Invalid v2 salt length.");
        }
        return {
          version: "v2",
          saltHeader: clean,
          saltBytes: this.hex2buf(parts[2]),
          iterations,
        };
      }
      if (!/^[0-9a-fA-F]{32}$/.test(clean)) {
        throw makeCodedError("ENVELOPE_ERROR", "Invalid legacy salt length.");
      }
      return {
        version: "v1",
        saltHeader: clean,
        saltBytes: this.hex2buf(clean),
        iterations: PBKDF2_ITERATIONS_LEGACY,
      };
    },

    async derivePassphraseKey(passphrase, saltBytes, iterations = PBKDF2_ITERATIONS_V3) {
      const c = getCrypto();
      const passBytes = textEncoder.encode(passphrase);
      try {
        const baseKey = await c.subtle.importKey(
          "raw",
          passBytes,
          "PBKDF2",
          false,
          ["deriveKey"]
        );

        return await c.subtle.deriveKey(
          {
            name: "PBKDF2",
            salt: saltBytes,
            iterations,
            hash: "SHA-256",
          },
          baseKey,
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt", "decrypt"]
        );
      } finally {
        passBytes.fill(0);
      }
    },

    /**
     * Encrypts raw bytes using v3 AES-256-GCM with AAD.
     * When passphrase is supplied: Inner = PBKDF2-SHA256(600k), Outer = Master Key.
     */
    async encryptBytes(plaintextBytes, passphrase = null) {
      const c = getCrypto();
      const dataBytes = toUint8Array(plaintextBytes);
      const rawMasterKey = c.getRandomValues(new Uint8Array(32));

      try {
        const urlKey = this.buf2hex(rawMasterKey);
        const masterKey = await c.subtle.importKey(
          "raw",
          rawMasterKey,
          "AES-GCM",
          false,
          ["encrypt"]
        );

        const normalizedPass = normalizePassphrase(passphrase);
        if (normalizedPass.length === 0) {
          const iv1 = c.getRandomValues(new Uint8Array(12));
          const iv1Hex = this.buf2hex(iv1);
          const aadOuter = textEncoder.encode(`burnbin-v3|outer|no-pass|${iv1Hex}`);
          const encryptedData = await c.subtle.encrypt(
            { name: "AES-GCM", iv: iv1, additionalData: aadOuter },
            masterKey,
            dataBytes
          );
          return {
            ciphertext: this.buf2b64(encryptedData),
            iv: `v3:${iv1Hex}`,
            salt: null,
            urlKey,
          };
        }

        const saltBytes = c.getRandomValues(new Uint8Array(16));
        const saltHeader = `v3$${PBKDF2_ITERATIONS_V3}$${this.buf2hex(saltBytes)}`;
        const passKey = await this.derivePassphraseKey(normalizedPass, saltBytes, PBKDF2_ITERATIONS_V3);

        const ivPass = c.getRandomValues(new Uint8Array(12));
        const ivPassHex = this.buf2hex(ivPass);
        const aadInner = textEncoder.encode(`burnbin-v3|inner|${saltHeader}|${ivPassHex}`);
        const innerCt = new Uint8Array(
          await c.subtle.encrypt(
            { name: "AES-GCM", iv: ivPass, additionalData: aadInner },
            passKey,
            dataBytes
          )
        );

        const ivOuter = c.getRandomValues(new Uint8Array(12));
        const ivOuterHex = this.buf2hex(ivOuter);
        const aadOuter = textEncoder.encode(
          `burnbin-v3|outer|${saltHeader}|${ivOuterHex}|${ivPassHex}`
        );
        const outerCt = await c.subtle.encrypt(
          { name: "AES-GCM", iv: ivOuter, additionalData: aadOuter },
          masterKey,
          innerCt
        );

        return {
          ciphertext: this.buf2b64(outerCt),
          iv: `v3:${ivOuterHex}:${ivPassHex}`,
          salt: saltHeader,
          urlKey,
        };
      } finally {
        rawMasterKey.fill(0);
      }
    },

    /**
     * Encrypts UTF-8 string plaintext.
     */
    async encrypt(plaintext, passphrase = null) {
      const dataBytes = textEncoder.encode(plaintext);
      return this.encryptBytes(dataBytes, passphrase);
    },

    /**
     * Decrypts v3, v2, or legacy 100k envelope to raw Uint8Array bytes.
     * Enforces strict envelope validation and outer-first verification for v3.
     */
    async decryptBytes(ciphertextB64, ivCombined, saltStr, urlKeyHex, passphrase = null) {
      const c = getCrypto();
      const cleanKey = (urlKeyHex || "").trim();
      if (!/^[0-9a-fA-F]{64}$/.test(cleanKey)) {
        throw makeCodedError("KEY_ERROR", "Decryption key must be exactly 64 hexadecimal characters.");
      }

      const encryptedData = this.b642buf(ciphertextB64);
      if (encryptedData.byteLength < 16) {
        throw makeCodedError("ENVELOPE_ERROR", "Ciphertext payload is truncated or invalid.");
      }

      const ivStr = typeof ivCombined === "string" ? ivCombined.trim() : "";
      if (!ivStr) {
        throw makeCodedError("ENVELOPE_ERROR", "Missing initialization vector.");
      }

      const hasSalt = typeof saltStr === "string" && saltStr.trim().length > 0;
      const masterKeyBytes = this.hex2buf(cleanKey);

      try {
        const masterKey = await c.subtle.importKey(
          "raw",
          masterKeyBytes,
          "AES-GCM",
          false,
          ["decrypt"]
        );

        if (ivStr.startsWith("v3:")) {
          const parts = ivStr.split(":");
          if (!hasSalt) {
            if (parts.length !== 2 || !/^[0-9a-fA-F]{24}$/.test(parts[1])) {
              throw makeCodedError("ENVELOPE_ERROR", "Malformed v3 initialization vector.");
            }
            const iv1Hex = parts[1].toLowerCase();
            const iv1 = this.hex2buf(iv1Hex);
            const aadOuter = textEncoder.encode(`burnbin-v3|outer|no-pass|${iv1Hex}`);
            try {
              const plain = await c.subtle.decrypt(
                { name: "AES-GCM", iv: iv1, additionalData: aadOuter },
                masterKey,
                encryptedData
              );
              return new Uint8Array(plain);
            } catch (_) {
              throw makeCodedError("KEY_ERROR", "Decryption failed: Invalid or corrupted key in link.");
            }
          }

          if (parts.length !== 3 || !/^[0-9a-fA-F]{24}$/.test(parts[1]) || !/^[0-9a-fA-F]{24}$/.test(parts[2])) {
            throw makeCodedError("ENVELOPE_ERROR", "Malformed v3 passphrase initialization vector.");
          }

          const saltInfo = this.parseSalt(saltStr);
          if (saltInfo.version !== "v3") {
            throw makeCodedError("ENVELOPE_ERROR", "Salt version mismatch for v3 envelope.");
          }

          const ivOuterHex = parts[1].toLowerCase();
          const ivPassHex = parts[2].toLowerCase();
          const ivOuter = this.hex2buf(ivOuterHex);
          const ivPass = this.hex2buf(ivPassHex);
          const aadOuter = textEncoder.encode(
            `burnbin-v3|outer|${saltInfo.saltHeader}|${ivOuterHex}|${ivPassHex}`
          );

          // Decrypt outer (masterKey) FIRST (<1 ms) so bad urlKey fails without PBKDF2 work
          let innerCt;
          try {
            innerCt = await c.subtle.decrypt(
              { name: "AES-GCM", iv: ivOuter, additionalData: aadOuter },
              masterKey,
              encryptedData
            );
          } catch (_) {
            throw makeCodedError("KEY_ERROR", "Decryption failed: Invalid or corrupted key in link.");
          }

          const normalizedPass = normalizePassphrase(passphrase);
          if (!normalizedPass) {
            throw makeCodedError("PASSPHRASE_ERROR", "This secret is protected with a passphrase.");
          }

          const passKey = await this.derivePassphraseKey(
            normalizedPass,
            saltInfo.saltBytes,
            saltInfo.iterations
          );
          const aadInner = textEncoder.encode(
            `burnbin-v3|inner|${saltInfo.saltHeader}|${ivPassHex}`
          );
          try {
            const plain = await c.subtle.decrypt(
              { name: "AES-GCM", iv: ivPass, additionalData: aadInner },
              passKey,
              innerCt
            );
            return new Uint8Array(plain);
          } catch (_) {
            throw makeCodedError("PASSPHRASE_ERROR", "Incorrect passphrase. Please try again.");
          }
        }

        // Legacy v2 / unversioned envelopes (no AAD; passKey outer, masterKey inner)
        const ivParts = ivStr.split(":");
        let currentData = encryptedData;

        if (hasSalt) {
          if (ivParts.length !== 2 || !/^[0-9a-fA-F]{24}$/.test(ivParts[0]) || !/^[0-9a-fA-F]{24}$/.test(ivParts[1])) {
            throw makeCodedError("ENVELOPE_ERROR", "Corrupted initialization vector.");
          }
          const saltInfo = this.parseSalt(saltStr);
          if (saltInfo.version === "v3") {
            throw makeCodedError("ENVELOPE_ERROR", "v3 salt header used with non-v3 initialization vector.");
          }

          const normalizedPass = normalizePassphrase(passphrase);
          if (!normalizedPass) {
            throw makeCodedError("PASSPHRASE_ERROR", "This secret is protected with a passphrase.");
          }

          const passKey = await this.derivePassphraseKey(
            normalizedPass,
            saltInfo.saltBytes,
            saltInfo.iterations
          );
          const iv2 = this.hex2buf(ivParts[1]);
          try {
            currentData = await c.subtle.decrypt(
              { name: "AES-GCM", iv: iv2 },
              passKey,
              currentData
            );
          } catch (_) {
            throw makeCodedError("PASSPHRASE_ERROR", "Incorrect passphrase. Please try again.");
          }
        } else {
          if (ivParts.length !== 1 || !/^[0-9a-fA-F]{24}$/.test(ivParts[0])) {
            throw makeCodedError("ENVELOPE_ERROR", "Corrupted initialization vector.");
          }
        }

        const iv1 = this.hex2buf(ivParts[0]);
        try {
          const decryptedBuffer = await c.subtle.decrypt(
            { name: "AES-GCM", iv: iv1 },
            masterKey,
            currentData
          );
          return new Uint8Array(decryptedBuffer);
        } catch (_) {
          throw makeCodedError("KEY_ERROR", "Decryption failed: Invalid or corrupted key in link.");
        }
      } finally {
        masterKeyBytes.fill(0);
      }
    },

    /**
     * Decrypts envelope directly to UTF-8 string.
     */
    async decrypt(ciphertextB64, ivCombined, saltStr, urlKeyHex, passphrase = null) {
      const decryptedBytes = await this.decryptBytes(
        ciphertextB64,
        ivCombined,
        saltStr,
        urlKeyHex,
        passphrase
      );
      return textDecoder.decode(decryptedBytes);
    },

    /**
     * Packs text + optional single/multi-file attachments + template fields into BB3\0 binary+gzip envelope.
     * Short (<512B) plain text secrets without files, fields, or magic prefixes remain raw UTF-8.
     */
    async encodePayload(text, filesOrFileObj = null, options = {}) {
      const sanitizeName = getSharedSanitizer();
      const opts = options && typeof options === "object" ? options : {};
      const kind = typeof opts.kind === "string" && opts.kind.trim() ? opts.kind.trim() : "text";
      const fields = opts.fields !== undefined && opts.fields !== null ? opts.fields : null;
      const forceEnvelope = Boolean(opts.forceEnvelope);

      let filesList = [];
      if (Array.isArray(filesOrFileObj)) {
        filesList = filesOrFileObj.filter(Boolean);
      } else if (filesOrFileObj) {
        filesList = [filesOrFileObj];
      }

      const safeText = typeof text === "string" ? text : "";
      const textBytes = textEncoder.encode(safeText);

      const hasMagicPrefix =
        safeText.startsWith("BB2\0") ||
        safeText.startsWith("BB3\0") ||
        safeText.startsWith(BUNDLE_V1_PREFIX);

      if (
        !forceEnvelope &&
        filesList.length === 0 &&
        kind === "text" &&
        fields === null &&
        textBytes.byteLength < 512 &&
        !hasMagicPrefix
      ) {
        return textBytes;
      }

      const fileMetaList = [];
      const fileByteArrays = [];
      let totalFileBytes = 0;

      for (const f of filesList) {
        const fBytes = f && f.bytes ? toUint8Array(f.bytes) : new Uint8Array(0);
        fileMetaList.push({
          name: sanitizeName(f && f.name),
          mime: (f && f.mime) || "application/octet-stream",
          size: fBytes.byteLength,
        });
        fileByteArrays.push(fBytes);
        totalFileBytes += fBytes.byteLength;
      }

      const meta = {
        kind,
        textLen: textBytes.byteLength,
        fields,
        files: fileMetaList,
      };
      const metaBytes = textEncoder.encode(JSON.stringify(meta));
      if (metaBytes.byteLength > MAX_META_BYTES) {
        throw makeCodedError("ENVELOPE_ERROR", "Payload metadata header exceeds 64 KB limit.");
      }

      const inner = new Uint8Array(4 + metaBytes.byteLength + textBytes.byteLength + totalFileBytes);
      const view = new DataView(inner.buffer, inner.byteOffset, inner.byteLength);
      view.setUint32(0, metaBytes.byteLength, false);
      let offset = 4;
      inner.set(metaBytes, offset);
      offset += metaBytes.byteLength;
      inner.set(textBytes, offset);
      offset += textBytes.byteLength;
      for (const fBytes of fileByteArrays) {
        inner.set(fBytes, offset);
        offset += fBytes.byteLength;
      }

      const compressed = await gzipBytes(inner);
      const useGzip = compressed !== null && compressed.byteLength < inner.byteLength;
      const body = useGzip ? compressed : inner;

      const out = new Uint8Array(5 + body.byteLength);
      out.set(BUNDLE_V3_MAGIC, 0);
      out[4] = useGzip ? FLAG_GZIP : 0x00;
      out.set(body, 5);
      return out;
    },

    /**
     * Decodes decrypted bytes (supports BB3\0, BB2\0, V1 JSON, and plain UTF-8 text).
     */
    async decodePayload(decryptedBytes) {
      const sanitizeName = getSharedSanitizer();
      const bytes = toUint8Array(decryptedBytes);

      const isV3 =
        bytes.byteLength >= 5 &&
        bytes[0] === BUNDLE_V3_MAGIC[0] &&
        bytes[1] === BUNDLE_V3_MAGIC[1] &&
        bytes[2] === BUNDLE_V3_MAGIC[2] &&
        bytes[3] === BUNDLE_V3_MAGIC[3];

      if (isV3) {
        const flags = bytes[4];
        if ((flags & ~FLAG_GZIP) !== 0) {
          throw makeCodedError("ENVELOPE_ERROR", "Unsupported BB3 payload flags.");
        }
        const rawBody = bytes.subarray(5);
        const inner = (flags & FLAG_GZIP) !== 0 ? await gunzipBytes(rawBody) : rawBody;
        if (inner.byteLength < 4) {
          throw makeCodedError("ENVELOPE_ERROR", "Corrupted BB3 secret envelope.");
        }
        const view = new DataView(inner.buffer, inner.byteOffset, inner.byteLength);
        const metaLen = view.getUint32(0, false);
        if (metaLen > MAX_META_BYTES || 4 + metaLen > inner.byteLength) {
          throw makeCodedError("ENVELOPE_ERROR", "Corrupted BB3 metadata header.");
        }

        let meta;
        try {
          meta = JSON.parse(textDecoder.decode(inner.subarray(4, 4 + metaLen)));
        } catch (_) {
          throw makeCodedError("ENVELOPE_ERROR", "Invalid BB3 metadata JSON.");
        }
        if (!meta || typeof meta !== "object") {
          throw makeCodedError("ENVELOPE_ERROR", "Corrupted BB3 metadata object.");
        }

        const textLen = meta.textLen;
        if (!Number.isInteger(textLen) || textLen < 0 || 4 + metaLen + textLen > inner.byteLength) {
          throw makeCodedError("ENVELOPE_ERROR", "Invalid BB3 text length.");
        }

        const metaFiles = Array.isArray(meta.files) ? meta.files : [];
        let sumFileSizes = 0;
        for (const mf of metaFiles) {
          if (!mf || !Number.isInteger(mf.size) || mf.size < 0) {
            throw makeCodedError("ENVELOPE_ERROR", "Invalid BB3 file metadata size.");
          }
          sumFileSizes += mf.size;
        }
        if (4 + metaLen + textLen + sumFileSizes !== inner.byteLength) {
          throw makeCodedError("ENVELOPE_ERROR", "BB3 payload size mismatch.");
        }

        const textStart = 4 + metaLen;
        const text = textDecoder.decode(inner.subarray(textStart, textStart + textLen));
        let cursor = textStart + textLen;
        const files = [];
        for (const mf of metaFiles) {
          const fBytes = inner.subarray(cursor, cursor + mf.size);
          cursor += mf.size;
          files.push({
            name: sanitizeName(mf.name),
            mime: typeof mf.mime === "string" && mf.mime ? mf.mime : "application/octet-stream",
            size: fBytes.byteLength,
            bytes: fBytes,
          });
        }

        return {
          text,
          kind: typeof meta.kind === "string" && meta.kind ? meta.kind : "text",
          fields: meta.fields !== undefined ? meta.fields : null,
          files,
          file: files[0] || null,
        };
      }

      const isV2 =
        bytes.byteLength >= 9 &&
        bytes[0] === BUNDLE_V2_MAGIC[0] &&
        bytes[1] === BUNDLE_V2_MAGIC[1] &&
        bytes[2] === BUNDLE_V2_MAGIC[2] &&
        bytes[3] === BUNDLE_V2_MAGIC[3];

      if (isV2) {
        const flags = bytes[4];
        if ((flags & ~FLAG_GZIP) !== 0) {
          throw makeCodedError("ENVELOPE_ERROR", "Unsupported V2 payload flags.");
        }
        const rawBody = bytes.subarray(5);
        const inner = (flags & FLAG_GZIP) !== 0 ? await gunzipBytes(rawBody) : rawBody;
        if (inner.byteLength < 4) {
          throw makeCodedError("ENVELOPE_ERROR", "Corrupted V2 secret envelope.");
        }
        const view = new DataView(inner.buffer, inner.byteOffset, inner.byteLength);
        const metaLen = view.getUint32(0, false);
        if (metaLen > MAX_META_BYTES || 4 + metaLen > inner.byteLength) {
          throw makeCodedError("ENVELOPE_ERROR", "Corrupted V2 metadata header.");
        }
        let meta;
        try {
          meta = JSON.parse(textDecoder.decode(inner.subarray(4, 4 + metaLen)));
        } catch (_) {
          throw makeCodedError("ENVELOPE_ERROR", "Invalid V2 metadata JSON.");
        }
        const fileBytes = inner.subarray(4 + metaLen);
        const file = meta && meta.file
          ? {
              name: sanitizeName(meta.file.name),
              mime: meta.file.mime || "application/octet-stream",
              size: fileBytes.byteLength,
              bytes: fileBytes,
            }
          : null;
        return {
          text: meta && typeof meta.text === "string" ? meta.text : "",
          kind: "text",
          fields: null,
          files: file ? [file] : [],
          file,
        };
      }

      const plaintext = textDecoder.decode(bytes);
      if (plaintext.startsWith(BUNDLE_V1_PREFIX)) {
        try {
          const parsed = JSON.parse(plaintext.slice(BUNDLE_V1_PREFIX.length));
          if (parsed && typeof parsed === "object") {
            const text = typeof parsed.text === "string" ? parsed.text : "";
            let file = null;
            if (parsed.file && parsed.file.dataB64) {
              const rawBytes = this.b642buf(parsed.file.dataB64);
              file = {
                name: sanitizeName(parsed.file.name),
                mime: parsed.file.mime || "application/octet-stream",
                size: rawBytes.byteLength,
                bytes: rawBytes,
              };
            }
            return {
              text,
              kind: "text",
              fields: null,
              files: file ? [file] : [],
              file,
            };
          }
        } catch (_) {
          return { text: plaintext, kind: "text", fields: null, files: [], file: null };
        }
      }

      return { text: plaintext, kind: "text", fields: null, files: [], file: null };
    },

    // --- 2-Channel Split-Secret (XOR 32-byte Master Key) ---

    splitKey(urlKeyHex) {
      const c = getCrypto();
      const clean = (urlKeyHex || "").trim();
      if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
        throw makeCodedError("KEY_ERROR", "Master key must be exactly 64 hexadecimal characters.");
      }
      const masterBytes = this.hex2buf(clean);
      const shareBBytes = c.getRandomValues(new Uint8Array(32));
      const shareABytes = new Uint8Array(32);
      try {
        for (let i = 0; i < 32; i++) {
          shareABytes[i] = masterBytes[i] ^ shareBBytes[i];
        }
        const shareA = this.buf2hex(shareABytes);
        const shareB = this.buf2hex(shareBBytes);
        return {
          shareA,
          shareB,
          formattedShareB: this.formatKeyShare(shareB),
        };
      } finally {
        masterBytes.fill(0);
        shareABytes.fill(0);
        shareBBytes.fill(0);
      }
    },

    combineKeyShares(hexA, hexB) {
      const cleanA = (hexA || "").trim();
      const cleanB = (hexB || "").trim();
      if (!/^[0-9a-fA-F]{64}$/.test(cleanA) || !/^[0-9a-fA-F]{64}$/.test(cleanB)) {
        throw makeCodedError("KEY_ERROR", "Each key share must be exactly 64 hexadecimal characters.");
      }
      const bytesA = this.hex2buf(cleanA);
      const bytesB = this.hex2buf(cleanB);
      const out = new Uint8Array(32);
      try {
        for (let i = 0; i < 32; i++) {
          out[i] = bytesA[i] ^ bytesB[i];
        }
        return this.buf2hex(out);
      } finally {
        bytesA.fill(0);
        bytesB.fill(0);
        out.fill(0);
      }
    },

    formatKeyShare(hex) {
      const clean = (hex || "").trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(clean)) {
        throw makeCodedError("KEY_ERROR", "Key share must be 64 hex characters.");
      }
      const groups = [];
      for (let i = 0; i < 64; i += 4) {
        groups.push(clean.slice(i, i + 4));
      }
      return groups.join("-");
    },

    parseKeyShare(input) {
      let clean = String(input || "").trim();
      clean = clean.replace(/^BB[-_ ]?SHARE[-_ :]?/i, "");
      clean = clean.replace(/[\s-]+/g, "");
      if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
        throw makeCodedError("KEY_ERROR", "Invalid recovery share format; expected 64 hex characters.");
      }
      return clean.toLowerCase();
    },

    // --- Chunked HKDF-SHA256 + AES-256-GCM ---

    async deriveChunkKey(chunkKeyBytes, chunkSaltBytes, index, totalChunks) {
      const c = getCrypto();
      if (!Number.isInteger(index) || index < 0 || !Number.isInteger(totalChunks) || totalChunks <= 0 || index >= totalChunks) {
        throw makeCodedError("ENVELOPE_ERROR", "Invalid chunk index or total chunk count.");
      }
      const keyBytes = typeof chunkKeyBytes === "string" ? this.hex2buf(chunkKeyBytes) : toUint8Array(chunkKeyBytes);
      const saltBytes = typeof chunkSaltBytes === "string" ? this.hex2buf(chunkSaltBytes) : toUint8Array(chunkSaltBytes);
      if (keyBytes.byteLength !== 32 || saltBytes.byteLength < 16) {
        throw makeCodedError("ENVELOPE_ERROR", "Invalid chunk key or salt length.");
      }
      const info = textEncoder.encode(`burnbin-chunk-v1|${index}|${totalChunks}`);
      const baseKey = await c.subtle.importKey("raw", keyBytes, "HKDF", false, ["deriveKey"]);
      return await c.subtle.deriveKey(
        { name: "HKDF", hash: "SHA-256", salt: saltBytes, info },
        baseKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
      );
    },

    async encryptChunk(chunkBytes, chunkKeyBytes, chunkSaltBytes, index, totalChunks) {
      const c = getCrypto();
      const dataBytes = toUint8Array(chunkBytes);
      const aesKey = await this.deriveChunkKey(chunkKeyBytes, chunkSaltBytes, index, totalChunks);
      const iv = c.getRandomValues(new Uint8Array(12));
      const aad = textEncoder.encode(`burnbin-chunk-v1|${index}|${totalChunks}`);
      const ct = await c.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: aad },
        aesKey,
        dataBytes
      );
      return {
        ciphertext: this.buf2b64(ct),
        iv: this.buf2hex(iv),
      };
    },

    async decryptChunk(ciphertextB64, ivHex, chunkKeyBytes, chunkSaltBytes, index, totalChunks) {
      const c = getCrypto();
      const cleanIv = (ivHex || "").trim();
      if (!/^[0-9a-fA-F]{24}$/.test(cleanIv)) {
        throw makeCodedError("ENVELOPE_ERROR", "Invalid chunk initialization vector.");
      }
      const ctBytes = this.b642buf(ciphertextB64);
      const iv = this.hex2buf(cleanIv);
      const aesKey = await this.deriveChunkKey(chunkKeyBytes, chunkSaltBytes, index, totalChunks);
      const aad = textEncoder.encode(`burnbin-chunk-v1|${index}|${totalChunks}`);
      try {
        const plain = await c.subtle.decrypt(
          { name: "AES-GCM", iv, additionalData: aad },
          aesKey,
          ctBytes
        );
        return new Uint8Array(plain);
      } catch (_) {
        throw makeCodedError("KEY_ERROR", `Chunk ${index} decryption failed.`);
      }
    },

    // --- ECDH P-256 Dead-Drop ---

    async computePubFingerprint(rawPub65OrB64u) {
      const c = getCrypto();
      const rawPub =
        typeof rawPub65OrB64u === "string"
          ? this.b64u2buf(rawPub65OrB64u)
          : toUint8Array(rawPub65OrB64u);
      if (rawPub.byteLength !== 65 || rawPub[0] !== 0x04) {
        throw makeCodedError("ENVELOPE_ERROR", "Expected 65-byte uncompressed P-256 public key.");
      }
      const digest = await c.subtle.digest("SHA-256", rawPub);
      return this.buf2hex(digest);
    },

    async generateDropKeyPair() {
      const c = getCrypto();
      const keyPair = await c.subtle.generateKey(
        { name: "ECDH", namedCurve: "P-256" },
        true,
        ["deriveBits"]
      );
      const rawPub = new Uint8Array(await c.subtle.exportKey("raw", keyPair.publicKey));
      if (rawPub.byteLength !== 65 || rawPub[0] !== 0x04) {
        throw new Error("Unexpected P-256 public key length.");
      }
      const pkcs8Priv = new Uint8Array(await c.subtle.exportKey("pkcs8", keyPair.privateKey));
      try {
        const publicKeyB64u = this.buf2b64u(rawPub);
        const privateKeyB64u = this.buf2b64u(pkcs8Priv);
        const pubFingerprint = await this.computePubFingerprint(rawPub);
        return {
          publicKey: publicKeyB64u,
          privateKey: privateKeyB64u,
          publicKeyB64u,
          privateKeyB64u,
          pubFingerprint,
        };
      } finally {
        pkcs8Priv.fill(0);
      }
    },

    async encryptForDrop(payloadBytes, dropId, recipientPubB64u) {
      const c = getCrypto();
      if (!dropId || typeof dropId !== "string") {
        throw makeCodedError("ENVELOPE_ERROR", "Missing drop ID.");
      }
      const recipientPubBytes = this.b64u2buf(recipientPubB64u);
      if (recipientPubBytes.byteLength !== 65 || recipientPubBytes[0] !== 0x04) {
        throw makeCodedError("ENVELOPE_ERROR", "Invalid recipient P-256 public key.");
      }
      const canonicalRecipientB64u = this.buf2b64u(recipientPubBytes);

      const recipientPubKey = await c.subtle.importKey(
        "raw",
        recipientPubBytes,
        { name: "ECDH", namedCurve: "P-256" },
        false,
        []
      );

      const ephPair = await c.subtle.generateKey(
        { name: "ECDH", namedCurve: "P-256" },
        true,
        ["deriveBits"]
      );
      const ephRawPub = new Uint8Array(await c.subtle.exportKey("raw", ephPair.publicKey));
      const ephPubB64u = this.buf2b64u(ephRawPub);

      const sharedBits = await c.subtle.deriveBits(
        { name: "ECDH", public: recipientPubKey },
        ephPair.privateKey,
        256
      );
      const ecdhSecret = new Uint8Array(sharedBits);
      try {
        const salt16 = c.getRandomValues(new Uint8Array(16));
        const iv12 = c.getRandomValues(new Uint8Array(12));
        const info = textEncoder.encode(
          `burnbin-drop-v1|${dropId}|${canonicalRecipientB64u}|${ephPubB64u}`
        );

        const hkdfBase = await c.subtle.importKey("raw", ecdhSecret, "HKDF", false, ["deriveKey"]);
        const aesKey = await c.subtle.deriveKey(
          { name: "HKDF", hash: "SHA-256", salt: salt16, info },
          hkdfBase,
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt"]
        );

        const dataBytes = toUint8Array(payloadBytes);
        const ct = await c.subtle.encrypt(
          { name: "AES-GCM", iv: iv12, additionalData: info },
          aesKey,
          dataBytes
        );

        return {
          ciphertext: this.buf2b64(ct),
          iv: `drop-v1:${this.buf2hex(iv12)}:${this.buf2hex(salt16)}`,
          ephemeral_pub: ephPubB64u,
        };
      } finally {
        ecdhSecret.fill(0);
      }
    },

    async decryptFromDrop(
      ciphertextB64,
      ivStr,
      ephemeralPubB64u,
      dropId,
      recipientPrivB64u,
      recipientPubB64u = null
    ) {
      const c = getCrypto();
      if (!dropId || typeof dropId !== "string") {
        throw makeCodedError("ENVELOPE_ERROR", "Missing drop ID.");
      }

      const ivParts = String(ivStr || "").trim().split(":");
      if (
        ivParts.length !== 3 ||
        ivParts[0] !== "drop-v1" ||
        !/^[0-9a-fA-F]{24}$/.test(ivParts[1]) ||
        !/^[0-9a-fA-F]{32}$/.test(ivParts[2])
      ) {
        throw makeCodedError("ENVELOPE_ERROR", "Malformed dead-drop initialization vector.");
      }
      const iv12 = this.hex2buf(ivParts[1]);
      const salt16 = this.hex2buf(ivParts[2]);

      const ephPubBytes = this.b64u2buf(ephemeralPubB64u);
      if (ephPubBytes.byteLength !== 65 || ephPubBytes[0] !== 0x04) {
        throw makeCodedError("ENVELOPE_ERROR", "Invalid ephemeral P-256 public key.");
      }
      const canonicalEphB64u = this.buf2b64u(ephPubBytes);

      const privBytes = this.b64u2buf(recipientPrivB64u);
      let ecdhSecret = null;
      try {
        const needPubExport = !recipientPubB64u;
        const privKey = await c.subtle.importKey(
          "pkcs8",
          privBytes,
          { name: "ECDH", namedCurve: "P-256" },
          needPubExport,
          ["deriveBits"]
        );

        let canonicalRecipientB64u;
        if (recipientPubB64u) {
          const pubBytes = this.b64u2buf(recipientPubB64u);
          if (pubBytes.byteLength !== 65 || pubBytes[0] !== 0x04) {
            throw makeCodedError("ENVELOPE_ERROR", "Invalid recipient P-256 public key.");
          }
          canonicalRecipientB64u = this.buf2b64u(pubBytes);
        } else {
          const jwk = await c.subtle.exportKey("jwk", privKey);
          const x = this.b64u2buf(jwk.x);
          const y = this.b64u2buf(jwk.y);
          const rawPub = new Uint8Array(65);
          rawPub[0] = 0x04;
          rawPub.set(x, 1);
          rawPub.set(y, 33);
          canonicalRecipientB64u = this.buf2b64u(rawPub);
        }

        const ephPubKey = await c.subtle.importKey(
          "raw",
          ephPubBytes,
          { name: "ECDH", namedCurve: "P-256" },
          false,
          []
        );

        const sharedBits = await c.subtle.deriveBits(
          { name: "ECDH", public: ephPubKey },
          privKey,
          256
        );
        ecdhSecret = new Uint8Array(sharedBits);

        const info = textEncoder.encode(
          `burnbin-drop-v1|${dropId}|${canonicalRecipientB64u}|${canonicalEphB64u}`
        );
        const hkdfBase = await c.subtle.importKey("raw", ecdhSecret, "HKDF", false, ["deriveKey"]);
        const aesKey = await c.subtle.deriveKey(
          { name: "HKDF", hash: "SHA-256", salt: salt16, info },
          hkdfBase,
          { name: "AES-GCM", length: 256 },
          false,
          ["decrypt"]
        );

        const ctBytes = this.b642buf(ciphertextB64);
        try {
          const plain = await c.subtle.decrypt(
            { name: "AES-GCM", iv: iv12, additionalData: info },
            aesKey,
            ctBytes
          );
          return new Uint8Array(plain);
        } catch (_) {
          throw makeCodedError("KEY_ERROR", "Dead-drop decryption failed: invalid key or tampered payload.");
        }
      } finally {
        privBytes.fill(0);
        if (ecdhSecret) ecdhSecret.fill(0);
      }
    },

    // --- Direct + Web Worker Execution ---

    async _executeOpDirect(op, payload, onProgress) {
      const notify = typeof onProgress === "function" ? onProgress : () => {};
      const p = payload || {};

      if (op === "encryptPayload") {
        notify("compressing");
        const encoded = await this.encodePayload(
          p.text || "",
          p.files !== undefined ? p.files : (p.file || null),
          p.options || {}
        );
        const hasPass = normalizePassphrase(p.passphrase).length > 0;
        if (hasPass) {
          notify("deriving");
        }
        notify("encrypting");
        const encrypted = await this.encryptBytes(encoded, p.passphrase || null);
        return { ...encrypted, rawPayloadBytes: encoded.byteLength };
      }

      if (op === "decryptPayload") {
        if (p.salt) {
          notify("deriving");
        }
        notify("decrypting");
        const decryptedBytes = await this.decryptBytes(
          p.ciphertext,
          p.iv,
          p.salt || null,
          p.urlKey,
          p.passphrase || null
        );
        return await this.decodePayload(decryptedBytes);
      }

      if (op === "encryptBytes") {
        if (normalizePassphrase(p.passphrase).length > 0) notify("deriving");
        notify("encrypting");
        return await this.encryptBytes(p.bytes || new Uint8Array(0), p.passphrase || null);
      }

      if (op === "decryptBytes") {
        if (p.salt) notify("deriving");
        notify("decrypting");
        return await this.decryptBytes(p.ciphertext, p.iv, p.salt || null, p.urlKey, p.passphrase || null);
      }

      throw makeCodedError("ENVELOPE_ERROR", `Unsupported crypto worker op: ${op}`);
    },

    async runInWorker(op, payload, onProgress = null) {
      const notify = typeof onProgress === "function" ? onProgress : () => {};
      const canUseWorker = typeof window !== "undefined" && typeof Worker === "function";
      if (!canUseWorker) {
        return this._executeOpDirect(op, payload, notify);
      }

      return await new Promise((resolve, reject) => {
        let worker;
        let settled = false;
        try {
          worker = new Worker("/static/crypto-worker.js");
        } catch (_) {
          this._executeOpDirect(op, payload, notify).then(resolve, reject);
          return;
        }

        const cleanup = () => {
          try {
            worker.terminate();
          } catch (_) {}
        };

        worker.onmessage = (event) => {
          const msg = event && event.data;
          if (!msg || typeof msg !== "object") return;
          if (msg.type === "progress") {
            notify(msg.stage, msg);
            return;
          }
          if (msg.type === "result") {
            settled = true;
            cleanup();
            resolve(msg.result);
            return;
          }
          if (msg.type === "error") {
            settled = true;
            cleanup();
            const err = new Error(msg.message || "Crypto worker error");
            if (msg.code) err.code = msg.code;
            reject(err);
          }
        };

        worker.onerror = () => {
          if (settled) return;
          settled = true;
          cleanup();
          // Fallback to main-thread SubtleCrypto if Worker failed to load/initialize
          this._executeOpDirect(op, payload, notify).then(resolve, reject);
        };

        worker.postMessage({ op, payload });
      });
    },
  };

  if (typeof window !== "undefined") {
    window.SecretCrypto = SecretCrypto;
  } else if (root) {
    root.SecretCrypto = SecretCrypto;
  }
  if (typeof globalThis !== "undefined") {
    globalThis.SecretCrypto = SecretCrypto;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = SecretCrypto;
  }
})(typeof window !== "undefined" ? window : (typeof self !== "undefined" ? self : globalThis));
