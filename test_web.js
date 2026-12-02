const assert = require("assert");
const crypto = require("crypto");
const zlib = require("zlib");
const WORDLIST = require("./static/wordlist.js");
const BurnBinShared = require("./static/shared.js");
const SecretCrypto = require("./static/crypto.js");
const BurnBinQR = require("./static/qr.js");

async function expectErrorCode(promise, expectedCode, label) {
  let caught = null;
  try {
    await promise;
  } catch (err) {
    caught = err;
  }
  assert.ok(caught, `Expected error (${expectedCode}) for ${label}, but succeeded`);
  assert.strictEqual(
    caught.code,
    expectedCode,
    `Expected error code ${expectedCode} for ${label}, got ${caught.code}: ${caught.message}`
  );
}

async function runTests() {
  console.log("Running BurnBin Web JS tests...");

  // 1. 2,048-word BIP-39 wordlist validation & checksum
  assert.strictEqual(WORDLIST.length, 2048);
  assert.strictEqual(new Set(WORDLIST).size, 2048);
  for (const w of WORDLIST) {
    assert.ok(/^[a-z]{3,8}$/.test(w), `Invalid wordlist word: ${w}`);
  }
  const wordlistSha256 = crypto.createHash("sha256").update(WORDLIST.join("\n") + "\n", "utf-8").digest("hex");
  assert.strictEqual(wordlistSha256, "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda");
  console.log(`  [ok] 2,048-word wordlist validated (SHA-256: ${wordlistSha256})`);

  // 2. v3 Plain UTF-8 encrypt/decrypt (no passphrase)
  const plainMsg = "sk_live_51Msz9876543210_super_secret 🔥";
  const enc1 = await SecretCrypto.encrypt(plainMsg);
  assert.strictEqual(enc1.salt, null);
  assert.ok(enc1.iv.startsWith("v3:"), `Expected v3 IV, got: ${enc1.iv}`);
  assert.strictEqual(enc1.urlKey.length, 64);
  const dec1 = await SecretCrypto.decrypt(enc1.ciphertext, enc1.iv, enc1.salt, enc1.urlKey);
  assert.strictEqual(dec1, plainMsg);
  console.log("  [ok] v3 plain text round-trip");

  // 3. v3 Hardened PBKDF2 v3$600000$ round-trip, Unicode NFC, & outer-first error separation
  const encPass = await SecretCrypto.encrypt("top-secret-with-pass", "caf\u00e9-anchor-cloud");
  assert.ok(encPass.salt && encPass.salt.startsWith("v3$600000$"), `Expected v3 salt header, got: ${encPass.salt}`);
  assert.strictEqual(encPass.iv.split(":").length, 3);

  // NFD equivalent passphrase ("cafe\u0301") must normalize to NFC and decrypt identically
  const decPass = await SecretCrypto.decrypt(
    encPass.ciphertext,
    encPass.iv,
    encPass.salt,
    encPass.urlKey,
    "  cafe\u0301-anchor-cloud  "
  );
  assert.strictEqual(decPass, "top-secret-with-pass");

  // Alternate v3$pbkdf2-sha256$600000$ format check
  const parsedAlt = SecretCrypto.parseSalt(`v3$pbkdf2-sha256$600000$${"ab".repeat(16)}`);
  assert.strictEqual(parsedAlt.version, "v3");
  assert.strictEqual(parsedAlt.iterations, 600000);
  assert.strictEqual(parsedAlt.saltBytes.length, 16);

  // Outer-first: wrong urlKey fails immediately (<50ms) with KEY_ERROR without running 600k PBKDF2
  const badKeyStart = Date.now();
  await expectErrorCode(
    SecretCrypto.decrypt(encPass.ciphertext, encPass.iv, encPass.salt, "f".repeat(64), "wrong-pass"),
    "KEY_ERROR",
    "wrong urlKey on v3 passphrase secret"
  );
  const badKeyElapsed = Date.now() - badKeyStart;
  assert.ok(badKeyElapsed < 200, `Expected fast outer-first KEY_ERROR, took ${badKeyElapsed}ms`);

  // Wrong passphrase throws PASSPHRASE_ERROR
  await expectErrorCode(
    SecretCrypto.decrypt(encPass.ciphertext, encPass.iv, encPass.salt, encPass.urlKey, "wrong-pass"),
    "PASSPHRASE_ERROR",
    "wrong passphrase on v3"
  );
  console.log(`  [ok] v3$600000$ NFC round-trip, outer-first KEY_ERROR (${badKeyElapsed}ms), & PASSPHRASE_ERROR`);

  // 4. Envelope tampering & downgrade protection
  await expectErrorCode(
    SecretCrypto.decrypt(encPass.ciphertext, encPass.iv, null, encPass.urlKey),
    "ENVELOPE_ERROR",
    "salt stripping on v3"
  );
  await expectErrorCode(
    SecretCrypto.decrypt(encPass.ciphertext, "v3:abcd", null, encPass.urlKey),
    "ENVELOPE_ERROR",
    "short IV on v3"
  );
  await expectErrorCode(
    SecretCrypto.decrypt(encPass.ciphertext, encPass.iv, `v3$1000$${"aa".repeat(16)}`, encPass.urlKey, "x"),
    "ENVELOPE_ERROR",
    "below-min iterations on v3"
  );
  await expectErrorCode(
    SecretCrypto.decrypt(encPass.ciphertext, encPass.iv, `v3$2000000$${"aa".repeat(16)}`, encPass.urlKey, "x"),
    "ENVELOPE_ERROR",
    "above-max iterations on v3"
  );
  console.log("  [ok] envelope tampering & downgrade rejection (ENVELOPE_ERROR)");

  // 5. Legacy v2$600000$ and 100k PBKDF2 backwards compatibility
  const rawSalt = crypto.randomBytes(16);
  const legacySaltHex = SecretCrypto.buf2hex(rawSalt);
  const { saltBytes, iterations } = SecretCrypto.parseSalt(legacySaltHex);
  assert.strictEqual(iterations, 100000);
  assert.strictEqual(saltBytes.length, 16);
  const legacyKey = await SecretCrypto.derivePassphraseKey("legacy-pass", saltBytes, iterations);
  const iv1 = crypto.randomBytes(12);
  const iv2 = crypto.randomBytes(12);
  const rawMasterKey = crypto.randomBytes(32);
  const masterKey = await globalThis.crypto.subtle.importKey("raw", rawMasterKey, "AES-GCM", false, ["encrypt"]);
  const innerCt = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv1 },
    masterKey,
    new TextEncoder().encode("legacy-secret")
  );
  const outerCt = await globalThis.crypto.subtle.encrypt({ name: "AES-GCM", iv: iv2 }, legacyKey, innerCt);
  const legacyDecrypted = await SecretCrypto.decrypt(
    SecretCrypto.buf2b64(outerCt),
    `${SecretCrypto.buf2hex(iv1)}:${SecretCrypto.buf2hex(iv2)}`,
    legacySaltHex,
    SecretCrypto.buf2hex(rawMasterKey),
    "legacy-pass"
  );
  assert.strictEqual(legacyDecrypted, "legacy-secret");

  // Explicit v2$600000$ format check
  const v2SaltHeader = `v2$600000$${SecretCrypto.buf2hex(rawSalt)}`;
  const v2PassKey = await SecretCrypto.derivePassphraseKey("v2-pass", rawSalt, 600000);
  const v2Inner = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv1 },
    masterKey,
    new TextEncoder().encode("v2-secret")
  );
  const v2Outer = await globalThis.crypto.subtle.encrypt({ name: "AES-GCM", iv: iv2 }, v2PassKey, v2Inner);
  const v2Decrypted = await SecretCrypto.decrypt(
    SecretCrypto.buf2b64(v2Outer),
    `${SecretCrypto.buf2hex(iv1)}:${SecretCrypto.buf2hex(iv2)}`,
    v2SaltHeader,
    SecretCrypto.buf2hex(rawMasterKey),
    "v2-pass"
  );
  assert.strictEqual(v2Decrypted, "v2-secret");
  console.log("  [ok] legacy 100k & v2$600000$ PBKDF2 compatibility");

  // 6. V1 JSON and BB2\0 binary decoding backwards compatibility
  const rawV1File = new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x00, 0x42]);
  const v1Envelope = "__BURNBIN_BUNDLE_V1__:" + JSON.stringify({
    text: "V1 note",
    file: {
      name: "legacy.bin",
      mime: "application/octet-stream",
      size: rawV1File.byteLength,
      dataB64: SecretCrypto.buf2b64(rawV1File),
    },
  });
  const decV1 = await SecretCrypto.decodePayload(new TextEncoder().encode(v1Envelope));
  assert.strictEqual(decV1.text, "V1 note");
  assert.strictEqual(decV1.file.name, "legacy.bin");
  assert.deepStrictEqual(Array.from(decV1.file.bytes), Array.from(rawV1File));

  // Manual BB2\0 packet
  const bb2Meta = new TextEncoder().encode(JSON.stringify({ text: "V2 binary", file: { name: "x.txt", mime: "text/plain", size: 3 } }));
  const bb2Inner = new Uint8Array(4 + bb2Meta.byteLength + 3);
  new DataView(bb2Inner.buffer).setUint32(0, bb2Meta.byteLength, false);
  bb2Inner.set(bb2Meta, 4);
  bb2Inner.set(new Uint8Array([65, 66, 67]), 4 + bb2Meta.byteLength);
  const bb2Out = new Uint8Array(5 + bb2Inner.byteLength);
  bb2Out.set([0x42, 0x42, 0x32, 0x00, 0x00], 0);
  bb2Out.set(bb2Inner, 5);
  const decBB2 = await SecretCrypto.decodePayload(bb2Out);
  assert.strictEqual(decBB2.text, "V2 binary");
  assert.strictEqual(decBB2.file.name, "x.txt");
  assert.deepStrictEqual(Array.from(decBB2.file.bytes), [65, 66, 67]);
  console.log("  [ok] V1 JSON & BB2\\0 decode compatibility");

  // 7. BB3\0 binary+gzip envelope: >64KB text, multi-file, template fields, magic-prefix escape, zip-bomb cap
  const largeText = "secret_line_value=0123456789abcdef\n".repeat(2200); // ~77 KB (> 64 KB metadata ceiling!)
  const f1 = new Uint8Array([1, 2, 3, 4, 5]);
  const f2 = new TextEncoder().encode("config_entry=value_12345\n".repeat(120));
  const encodedBB3 = await SecretCrypto.encodePayload(
    largeText,
    [
      { name: "../../evil/\u202Eexe.txt", mime: "text/plain", bytes: f1 },
      { name: "app-config.txt", mime: "text/plain", bytes: f2 },
    ],
    { kind: "env", fields: { APP_ENV: "prod" } }
  );
  assert.strictEqual(encodedBB3[0], 0x42);
  assert.strictEqual(encodedBB3[1], 0x42);
  assert.strictEqual(encodedBB3[2], 0x33);
  assert.strictEqual(encodedBB3[3], 0x00);
  assert.strictEqual(encodedBB3[4], 0x01);

  const encBB3 = await SecretCrypto.encryptBytes(encodedBB3, "bridge-pass-42");
  const decBB3Bytes = await SecretCrypto.decryptBytes(encBB3.ciphertext, encBB3.iv, encBB3.salt, encBB3.urlKey, "bridge-pass-42");
  const decBB3 = await SecretCrypto.decodePayload(decBB3Bytes);
  assert.strictEqual(decBB3.text, largeText);
  assert.strictEqual(decBB3.kind, "env");
  assert.deepStrictEqual(decBB3.fields, { APP_ENV: "prod" });
  assert.strictEqual(decBB3.files.length, 2);
  assert.strictEqual(decBB3.files[0].name, "_.._evil_exe.txt");
  assert.deepStrictEqual(Array.from(decBB3.files[0].bytes), Array.from(f1));
  assert.strictEqual(decBB3.files[1].name, "app-config.txt");
  assert.deepStrictEqual(Array.from(decBB3.files[1].bytes), Array.from(f2));
  assert.strictEqual(decBB3.file.name, "_.._evil_exe.txt");

  // Magic prefix collision guard
  const magicText = "BB3\0spoofed-header";
  const magicEncoded = await SecretCrypto.encodePayload(magicText);
  assert.strictEqual(magicEncoded[0], 0x42);
  assert.strictEqual(magicEncoded[2], 0x33);
  const magicDecoded = await SecretCrypto.decodePayload(magicEncoded);
  assert.strictEqual(magicDecoded.text, magicText);

  // Zip-bomb 8 MB guard
  const bombInner = Buffer.alloc(9 * 1024 * 1024, 0x41);
  const bombGz = zlib.gzipSync(bombInner);
  const bombPacket = new Uint8Array(5 + bombGz.byteLength);
  bombPacket.set([0x42, 0x42, 0x33, 0x00, 0x01], 0);
  bombPacket.set(bombGz, 5);
  await expectErrorCode(SecretCrypto.decodePayload(bombPacket), "ENVELOPE_ERROR", "zip bomb > 8MB");

  // Unsupported BB3 flags
  const badFlagPacket = new Uint8Array(encodedBB3);
  badFlagPacket[4] = 0x02;
  await expectErrorCode(SecretCrypto.decodePayload(badFlagPacket), "ENVELOPE_ERROR", "unsupported BB3 flag");
  console.log(`  [ok] BB3\\0 >64KB text, multi-file, magic escape, & 8MB zip-bomb guard`);

  // 8. 2-Channel Split-Secret
  const split = SecretCrypto.splitKey(enc1.urlKey);
  assert.strictEqual(split.shareA.length, 64);
  assert.strictEqual(split.shareB.length, 64);
  const parsedB = SecretCrypto.parseKeyShare(split.formattedShareB);
  assert.strictEqual(parsedB, split.shareB);
  const recombined = SecretCrypto.combineKeyShares(split.shareA, parsedB);
  assert.strictEqual(recombined, enc1.urlKey);
  await expectErrorCode(
    Promise.resolve().then(() => SecretCrypto.combineKeyShares("bad", split.shareB)),
    "KEY_ERROR",
    "invalid share length"
  );
  console.log("  [ok] 2-channel XOR split-secret");

  // 9. Chunked HKDF Encryption
  const chunkKey = crypto.randomBytes(32);
  const chunkSalt = crypto.randomBytes(16);
  const chunkPlain = new TextEncoder().encode("chunk-payload-segment-0");
  const encChunk0 = await SecretCrypto.encryptChunk(chunkPlain, chunkKey, chunkSalt, 0, 3);
  const decChunk0 = await SecretCrypto.decryptChunk(encChunk0.ciphertext, encChunk0.iv, chunkKey, chunkSalt, 0, 3);
  assert.deepStrictEqual(Array.from(decChunk0), Array.from(chunkPlain));
  await expectErrorCode(
    SecretCrypto.decryptChunk(encChunk0.ciphertext, encChunk0.iv, chunkKey, chunkSalt, 1, 3),
    "KEY_ERROR",
    "wrong chunk index AAD"
  );
  console.log("  [ok] Chunked HKDF-SHA256 + AES-GCM");

  // 10. ECDH P-256 Dead-Drop
  const dropKp = await SecretCrypto.generateDropKeyPair();
  assert.strictEqual(dropKp.pubFingerprint.length, 64);
  const dropPayload = await SecretCrypto.encodePayload("dead-drop-secret-content");
  const dropEnc = await SecretCrypto.encryptForDrop(dropPayload, "DropId1234567890", dropKp.publicKeyB64u);
  assert.ok(dropEnc.iv.startsWith("drop-v1:"));
  const dropDec = await SecretCrypto.decryptFromDrop(
    dropEnc.ciphertext,
    dropEnc.iv,
    dropEnc.ephemeral_pub,
    "DropId1234567890",
    dropKp.privateKeyB64u
  );
  const dropDecoded = await SecretCrypto.decodePayload(dropDec);
  assert.strictEqual(dropDecoded.text, "dead-drop-secret-content");
  await expectErrorCode(
    SecretCrypto.decryptFromDrop(
      dropEnc.ciphertext,
      dropEnc.iv,
      dropEnc.ephemeral_pub,
      "WrongDropId12345",
      dropKp.privateKeyB64u,
      dropKp.publicKeyB64u
    ),
    "KEY_ERROR",
    "wrong dropId AAD"
  );
  console.log("  [ok] ECDH P-256 dead-drop round-trip & AAD binding");

  // 11. BurnBinShared generators, strength evaluator, sanitizer, templates
  assert.throws(() => BurnBinShared.randomInt(0), RangeError);
  assert.throws(() => BurnBinShared.randomInt(-5), RangeError);
  assert.throws(() => BurnBinShared.randomInt(1.5), RangeError);
  const pw16NoSym = BurnBinShared.generateStrongPassword({ length: 16, includeSymbols: false });
  assert.strictEqual(pw16NoSym.length, 16);
  assert.ok(/^[A-Za-z0-9]+$/.test(pw16NoSym));
  const phrase = BurnBinShared.generateShareablePassphrase();
  const phraseParts = phrase.split("-");
  assert.strictEqual(phraseParts.length, 6); // 5 words + 2-digit number

  assert.strictEqual(BurnBinShared.evaluatePassphraseStrength("").score, 0);
  assert.strictEqual(BurnBinShared.evaluatePassphraseStrength("abc").level, "weak");
  assert.strictEqual(BurnBinShared.evaluatePassphraseStrength("aaaaaaaaaaaa").level, "weak");
  assert.ok(BurnBinShared.evaluatePassphraseStrength("Password123!").score <= 2);
  assert.strictEqual(BurnBinShared.evaluatePassphraseStrength(phrase).level, "strong");

  assert.strictEqual(BurnBinShared.sanitizeFilename(".../.env\u202E.txt"), "_.env.txt");
  assert.strictEqual(BurnBinShared.sanitizeFilename("..."), "attachment.bin");

  const parsedEnv = BurnBinShared.parseTemplateText("env", "# comment\nexport API_KEY=\"sk_123\"\nPORT=8080\n");
  assert.strictEqual(parsedEnv.fields.API_KEY, "sk_123");
  assert.strictEqual(parsedEnv.fields.PORT, "8080");

  const wifiPayload = BurnBinShared.buildWifiQrPayload({
    ssid: "My;Wi:Fi\\Net",
    password: "pass;word:1\\2",
    security: "WPA",
    hidden: true,
  });
  assert.strictEqual(wifiPayload, "WIFI:T:WPA;S:My\\;Wi\\:Fi\\\\Net;P:pass\\;word\\:1\\\\2;H:true;;");
  const parsedWifi = BurnBinShared.parseTemplateText("wifi", wifiPayload);
  assert.strictEqual(parsedWifi.ssid, "My;Wi:Fi\\Net");
  assert.strictEqual(parsedWifi.password, "pass;word:1\\2");
  assert.strictEqual(parsedWifi.hidden, true);
  console.log("  [ok] BurnBinShared generators, honest strength meter, sanitizer, & templates");

  // 12. BurnBinQR matrix generation for short, split, and dead-drop URLs (up to V22)
  const qrUrls = [
    `https://burnbin.cloud.run/secret/AbCdEf1234567890#key=${"a".repeat(64)}`,
    `https://selfhosted.internal.example.org:8443/custom-vault/secret/AbCdEf1234567890#key=${"a".repeat(64)}&split=1`,
    `https://selfhosted.internal.example.org:8443/drop/DropId1234567890#pub=${"A".repeat(87)}&wt=${"B".repeat(48)}`,
  ];
  for (const u of qrUrls) {
    const m = BurnBinQR.createMatrix(u);
    assert.ok(m.version >= 1 && m.version <= 22 && m.grid.length === m.size);
  }
  console.log("  [ok] BurnBinQR matrix generation (Versions 1-22)");

  // 13. runInWorker fallback in Node
  const stages = [];
  const workerEnc = await SecretCrypto.runInWorker(
    "encryptPayload",
    { text: "worker-test-secret", passphrase: "worker-pass-word-12" },
    (stage) => stages.push(stage)
  );
  assert.ok(stages.includes("compressing") && stages.includes("deriving") && stages.includes("encrypting"));
  const workerDec = await SecretCrypto.runInWorker("decryptPayload", {
    ciphertext: workerEnc.ciphertext,
    iv: workerEnc.iv,
    salt: workerEnc.salt,
    urlKey: workerEnc.urlKey,
    passphrase: "worker-pass-word-12",
  });
  assert.strictEqual(workerDec.text, "worker-test-secret");
  console.log("  [ok] runInWorker encryptPayload/decryptPayload");

  // Optional deterministic cross-platform JSON vector generation for Web <-> Android verification
  if (process.env.PRINT_VECTOR === "1") {
    const vecV3Bytes = await SecretCrypto.encodePayload("Cross-platform BurnBin v3 + BB3 test vector 🔥", {
      name: "vector.txt",
      mime: "text/plain",
      bytes: new TextEncoder().encode("hello-burnbin-bb3"),
    }, { kind: "text" });
    const vecV3 = await SecretCrypto.encryptBytes(vecV3Bytes, "abandon-ability-able-about-above-42");

    const vecDropKp = await SecretCrypto.generateDropKeyPair();
    const vecDropPlain = await SecretCrypto.encodePayload("Cross-platform dead-drop vector");
    const vecDrop = await SecretCrypto.encryptForDrop(vecDropPlain, "DropVector123456", vecDropKp.publicKeyB64u);

    const deterministicBundle = {
      wordlist_sha256: wordlistSha256,
      v3_bb3_vector: {
        passphrase: "abandon-ability-able-about-above-42",
        urlKey: vecV3.urlKey,
        salt: vecV3.salt,
        iv: vecV3.iv,
        ciphertext: vecV3.ciphertext,
        expected_text: "Cross-platform BurnBin v3 + BB3 test vector 🔥",
        expected_file_name: "vector.txt",
        expected_file_utf8: "hello-burnbin-bb3",
      },
      ecdh_drop_vector: {
        drop_id: "DropVector123456",
        pub_fingerprint: vecDropKp.pubFingerprint,
        recipient_pub_b64u: vecDropKp.publicKeyB64u,
        recipient_priv_b64u: vecDropKp.privateKeyB64u,
        ephemeral_pub: vecDrop.ephemeral_pub,
        iv: vecDrop.iv,
        ciphertext: vecDrop.ciphertext,
        expected_text: "Cross-platform dead-drop vector",
      },
    };
    console.log("CROSS_PLATFORM_VECTOR=" + JSON.stringify(deterministicBundle));
  }

  console.log("All BurnBin Web JS tests passed!");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
