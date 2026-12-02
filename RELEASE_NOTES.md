# 🔥 BurnBin v3.0.0 — `v3` / `BB3\0` Cryptography, Dead-Drops, Chunked Transfers, CLI & App Lock

📱 **[Download BurnBin.apk (v3.0.0)](https://github.com/imediax/burnbin/releases/download/v3.0.0/BurnBin.apk)**  
🌐 **Web App / PWA:** [https://burnbin.cloud.run](https://burnbin.cloud.run)

---

## 🔒 Cryptography & Zero-Knowledge Protocol (`v3` / `BB3\0`)
- **Master-Key-Outer / Passphrase-Inner (`v3`):** Passphrase-protected secrets now encrypt with the PBKDF2-derived passphrase key (`v3$600000$`, Unicode NFC normalized) on the inner layer and the 256-bit random master link key on the outer layer—eliminating DB-only offline passphrase cracking and rejecting invalid link keys in `<1 ms`.
- **AES-GCM AAD Binding & Strict Validation:** Both AES-256-GCM layers bind envelope version, passphrase flag, salt header, and IVs via `additionalData` (AAD), while strictly validating 12-byte IVs, 16-byte salts, and PBKDF2 iteration bounds (with full backward decoding for `v2$600000$`, legacy `100,000`-iteration, `BB2\0`, and `V1` links).
- **Strict `#key=`-Only Link Generation:** Web, Android, and CLI now generate URL-fragment `#key=` links exclusively so decryption keys are never sent in HTTP request query strings or edge proxy logs. Legacy `?key=` links remain readable with immediate URL scrubbing and an explicit transit-exposure warning.
- **`BB3\0` Multi-File & Large-Text Payload Format:** Moves secret text out of the 64 KB JSON metadata header into the binary payload body (fixing `>= 65 KB` text failures), supports multiple attachments per secret, and enforces strict `8 MB` bounded gzip decompression plus path/bidi filename sanitization.
- **2,048-Word Passphrase Generator & Diversity-Aware Strength Meter:** Replaced the 64-word list with the shared 2,048-word BIP-39 English wordlist (`5` words + `2` digits, ~61.5 bits) across Web, CLI, and Android.

## ✨ New Security-Preserving Features
- **ECDH P-256 Dead-Drop Secret Requests (`/drop/<id>`):** Request a secret safely—recipients verify the public-key fingerprint, derive an ephemeral `ECDH + HKDF-SHA256` key, and submit encrypted text/files that only your local private key can decrypt.
- **Chunked Encrypted Transfers (up to 25 MB):** Automatically splits multi-file or large payloads into `512 KB` chunks encrypted with per-chunk `HKDF-SHA256` keys (`POST /api/secrets/chunked/init`, `PUT /chunks/<idx>`, `/finalize`, and authenticated draining).
- **2-Channel Split-Secret Sharing:** Optional 2-of-2 XOR key split (`#key=<shareA>&split=1` link + out-of-band Share B recovery code).
- **Secret Templates & Structured Viewers:** Built-in support for `.env` variables, API/login credentials, Wi-Fi networks (with local scannable `WIFI:` QR), and recovery codes.
- **Hold-to-Reveal Curtain & Auto-Wipe Screen Timer:** Blur/curtain revealed secrets until held or unlocked, with configurable `30s` / `60s` / `5m` / tab-hide auto-wipe and wall-clock ownership-verified clipboard auto-clear (`45s`).
- **Zero-Knowledge Burn Receipts:** Optional status tombstones (`GET /api/secrets/<id>/receipt`) distinguish **Active**, **Consumed**, **Revoked**, and **Expired** without logging reader IPs or keys.
- **Zero-Dependency Node 22+ CLI (`cli/burnbin.mjs`):** `create`, `reveal`, `status`, `burn`, `drop-create`, `drop-submit`, `drop-consume`, and terminal QR output.

## 🛡️ Backend, PWA & Android Hardening
- **Backend & Storage (`app.py`, `db.py`):** `BoundedThreadingHTTPServer` (128 max connections + `25s` wall-clock body read deadline), `OrderedDict` LRU-bounded `RateLimiter` (`TRUST_PROXY_HOPS=0` default + `ipaddress` validation), `GET /api/secrets/<id>` removed (`405 Method Not Allowed`), `1e999` `OverflowError` fix, `GET /api/config`, `/health?stats=1`, SQLite `journal_mode=DELETE` + `temp_store=MEMORY` + `secure_delete=ON`, and Firestore native TTL (`firestore.indexes.json`) + deny-all `firestore.rules`.
- **Web / PWA:** Off-main-thread Web Crypto Worker (`crypto-worker.js`), `application/octet-stream` Blob downloads, hardened `burnbin-shell-v2` Service Worker, WCAG AA contrast/focus-visible updates, and Create | Reveal | Request Secret navigation.
- **Android App (`versionCode = 5`, `3.0.0`):** Added **Biometric / PIN App Lock** (`AppLockController` + `AppLockScreen`), removed embedded `WebVaultScreen`, defaulted `FLAG_SECURE` on across all screens/dialogs, added Android Keystore AES-256-GCM encryption for `TrackedSecretsStore` / `TrackedDropStore`, enforced `content://` `ACTION_SEND` URIs + cross-host origin confirmation, blocked backup/D2D transfers (`backup_rules.xml` / `data_extraction_rules.xml`), and restricted cleartext loopback to debug builds.

---

### APK Verification & Sideloading
- **Signing Certificate SHA-256 Fingerprint:**  
  `FE:44:EB:5B:68:84:F9:C7:5A:67:5F:E1:81:F1:EF:9B:21:0C:05:9E:6E:C6:4B:90:D2:83:C2:11:7B:A5:4D:A5`
- **Upgrade Note:** `v3.0.0` uses the same release signing certificate introduced in `v2.0.3` and upgrades cleanly in place from `v2.0.3`. If upgrading from an older `v2.0.0`/`v2.0.1` APK, uninstall the previous app once before installing `v3.0.0`.
- Enable **Install unknown apps** if prompted by Android when opening `BurnBin.apk`, and enable **Open supported links** in **App info → Open by default** so `burnbin.cloud.run/secret/...` and `/drop/...` links open directly in BurnBin.
