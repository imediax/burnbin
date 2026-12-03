# 🔥 BurnBin — Zero-Knowledge Self-Destructing Secret Pastebin

A lightweight, high-security secret and file sharing application designed for transmitting passwords, API credentials, confidential notes, and encrypted multi-file bundles. Secrets automatically self-destruct once read or after a chosen expiration window (1 minute to 30 days).

Built with **Zero External Python Dependencies** (stdlib HTTP server + SQLite or optional Cloud Firestore REST backend), W3C Web Crypto API + PWA support, a **Zero-Dependency Node 22+ CLI**, and a native Jetpack Compose Android client.

Latest release notes: [**RELEASE_NOTES.md**](RELEASE_NOTES.md) · Live Web App: [**burnbin.cloud.run**](https://burnbin.cloud.run)

---

## 🔒 Security Architecture: Zero-Knowledge (`v3` / `BB3\0`)

BurnBin operates under a zero-knowledge threat model:

```
[Sender Browser / PWA / CLI / Android App]
  1. Packs text + templates (.env, credentials, Wi-Fi, recovery) + files into compressed binary V3 "BB3\0" envelope
  2. Generates random 256-bit AES-GCM master key (or 2-of-2 XOR split shares)
  3. (Optional) Inner-encrypts with PBKDF2-HMAC-SHA256 (600,000 iterations, Unicode NFC, "v3$600000$...")
  4. Outer-encrypts with master key + AES-GCM AAD binding envelope metadata ("v3:<ivOuter>:<ivPass>")
  5. Sends ONLY ciphertext, IV, salt header, views & TTL to server (chunked 512 KB HKDF-SHA256 upload if > single limit)
  6. URL generated strictly as Hash-Only: https://domain/secret/<id>#key=<hex>
                                                                    ▲
                                       Client decryption key (never sent in HTTP requests)

[Server Vault (Python / Cloud Run)]
  - Stores only AES-256-GCM ciphertext in SQLite (journal_mode=DELETE, temp_store=MEMORY, secure_delete=ON) or Cloud Firestore
  - Has ZERO ability to decrypt the secret (keep Firestore PITR/backups disabled for strict post-burn erasure)
  - Enforces strict CSP (script-src 'self', style-src 'self'), Fetch Metadata guards, bounded server concurrency,
    wall-clock body read deadline, and LRU-bounded rate limiting (TRUST_PROXY_HOPS=0 by default)
  - Rejects legacy GET /api/secrets/<id> consumption (405 Method Not Allowed) in favor of POST /consume

[Recipient Browser / CLI / Android App]
  1. Checks metadata (without burning) and displays exact expiration timestamp (warning if a legacy ?key= link is opened)
  2. User clicks "Reveal Secret" (optionally gated by Android Biometric / PIN App Lock & Reveal Lock)
  3. Consumes & burns ciphertext via POST /api/secrets/<id>/consume (checking outer master key first in <1 ms)
  4. Decrypts & decompresses locally (8 MB ceiling), with Hold-to-Reveal curtain, auto-wipe timer,
     and wall-clock 45s clipboard auto-clear + 5-attempt passphrase wipe
```

---

## ✨ Key Features

- **End-to-End `v3` Encryption (`AES-256-GCM` + AAD + `PBKDF2-HMAC-SHA256`):** Master-key-outer / passphrase-inner layering blocks DB-only offline brute-forcing, binds envelope metadata with GCM AAD, normalizes passphrases to Unicode NFC, and stays backward-compatible with legacy `v2$600000$`, `100,000`-iteration, `BB2\0`, and `V1` payloads.
- **Strict `#key=`-Only Link Generation:** Web, Android, and CLI generate `#key=` fragment URLs exclusively so decryption keys never leave the client in HTTP request lines or proxy logs (legacy `?key=` links remain readable with immediate address-bar scrubbing and a transit-exposure warning).
- **Multi-File `BB3\0` Bundles & Chunked Transfers (up to 25 MB):** Fixes `>64 KB` text payloads, sanitizes filenames against path/bidi spoofing, and automatically splits large attachments into 512 KB chunks encrypted with per-chunk `HKDF-SHA256` keys (`POST /api/secrets/chunked/init`).
- **2-Channel Split-Secret Sharing:** Optionally splits the 256-bit key into two XOR shares (`#key=<shareA>&split=1` link + separate out-of-band Share-B recovery code).
- **Dead-Drop Secret Requests (`ECDH` P-256 + `HKDF-SHA256`):** Request a secret from someone via `/drop/<id>#pub=...&wt=...` so they can submit an encrypted payload that only your local private key can decrypt.
- **Secret Templates & Structured Viewers:** Built-in support for `.env` blocks, API/login credentials, Wi-Fi networks (with local scannable `WIFI:` QR on reveal), and recovery codes.
- **Zero-Knowledge Burn Receipts:** Optional status tombstones (`GET /api/secrets/<id>/receipt` with `X-BurnBin-Status-Token`) distinguish **Active**, **Consumed**, **Revoked**, and **Expired** without logging reader IPs or keys.
- **2,048-Word Passphrase & Strong Password Generators:** Shared BIP-39 2,048-word 5-word passphrase generator (~61.5 bits), configurable CSPRNG password generator (`16 / 24 / 32`), and diversity-aware strength meter.
- **Zero-Dependency Node 22+ CLI (`cli/burnbin.mjs`):** Pipe stdin or attach multiple files straight from your terminal (`create`, `reveal`, `status`, `burn`, `drop-create`, `drop-submit`, `drop-consume`) with terminal QR output.
- **PWA + Native Android App (No WebView):** Strict-CSP Web/PWA (`manifest.webmanifest` + `burnbin-shell-v3` Service Worker) and pure Jetpack Compose Android client featuring a Slate-Obsidian WCAG AA redesign (`Share | Open | Request` + unified Activity drawer / bottom sheet, 4-tier progressive disclosure, monochrome SVG/Vector icons), **Biometric / PIN App Lock**, unconditional `FLAG_SECURE` default, `ON_STOP` wipe, Android Keystore-encrypted tracker storage, `ACTION_SEND` sharing, and App Links (`/.well-known/assetlinks.json`).

---

## 🚀 Quick Start (Local)

No virtual environment or `pip install` required!

```bash
# Start the server (default: port 8000, SQLite backend)
python3 app.py

# Or customize host/port/database:
python3 app.py --host 0.0.0.0 --port 8080 --db /path/to/secrets.db
```

Then visit `http://localhost:8000/` in your browser, or run with Docker Compose:

```bash
docker compose up -d --build
```

### Node 22+ CLI Usage

```bash
# Create a passphrase-protected secret from stdin
cat .env | node cli/burnbin.mjs create --stdin --ttl 1h -p --receipt --qr

# Reveal & save attachments
node cli/burnbin.mjs reveal "https://burnbin.cloud.run/secret/<id>#key=<hex>" --out-dir ./downloads
```

### Optional Cloud Firestore Backend

To persist secrets across multiple Cloud Run instances or cold starts using Google Cloud Firestore (`firestore.googleapis.com` REST API, zero Python packages required):

```bash
STORAGE_BACKEND=firestore \
FIRESTORE_PROJECT=your-gcp-project-id \
FIRESTORE_COLLECTION=burnbin_secrets \
FIRESTORE_DATABASE="(default)" \
python3 app.py
```

Native Firestore TTL overrides and deny-all client security rules are provided in [`firestore.indexes.json`](firestore.indexes.json) and [`firestore.rules`](firestore.rules).

---

## 🧪 Running Automated Tests

```bash
# Python backend & database suite
python3 test_app.py -v

# Web JS crypto (v3/BB3\0/ECDH/chunked), wordlist, shared helpers & QR suite (Node 22+)
node test_web.js

# Zero-dependency Node CLI integration suite (Node 22+)
node test_cli.mjs

# Android unit tests, instrumentation compile check & lint
cd android && ./gradlew testDebugUnitTest compileDebugAndroidTestKotlin lintVitalRelease
```

---

## ☁️ Deploy to Google Cloud Run

```bash
gcloud run deploy burnbin \
  --source . \
  --project plasma-winter-169521 \
  --region europe-west1 \
  --max-instances 1 \
  --memory 512Mi \
  --allow-unauthenticated \
  --set-env-vars DB_PATH=/app/data/secrets.db,TRUST_PROXY_HOPS=1
```

Artifact Registry Cloud Build configuration is in [`cloudbuild.yaml`](cloudbuild.yaml), self-hosting Docker setup is in [`docker-compose.yml`](docker-compose.yml), and CI/Release workflows are configured under [`.github/workflows/`](.github/workflows/).

---

## 📱 Android App & Sideloading Guide

- **Direct Download:** [**BurnBin.apk (v3.1.0)**](https://github.com/imediax/burnbin/releases/download/v3.1.0/BurnBin.apk) ([Latest Release](https://github.com/imediax/burnbin/releases/latest))
- **Signing Certificate SHA-256 Fingerprint:**  
  `FE:44:EB:5B:68:84:F9:C7:5A:67:5F:E1:81:F1:EF:9B:21:0C:05:9E:6E:C6:4B:90:D2:83:C2:11:7B:A5:4D:A5`
- **Source Code:** Located in [`android/`](android/).
- **Link Association (Android 12+):** App info → **Open by default** → enable **Open supported links** (`burnbin.cloud.run`) so `https://burnbin.cloud.run/secret/...` and `/drop/...` links open directly in the app.

---

## 📁 Project Structure

```
├── app.py                   # Bounded HTTP server, REST API v3, CSP/Fetch Metadata, Receipts/Chunks/Drops
├── db.py                    # SQLite (DELETE + secure_delete) & optional Firestore REST backend
├── firestore.rules          # Deny-all direct client access rules for Cloud Firestore
├── firestore.indexes.json   # Firestore TTL (expires_at_ts) & encrypted field index exemptions
├── cli/burnbin.mjs          # Zero-dependency Node 22+ CLI client
├── test_app.py              # Python backend unit & integration tests
├── test_web.js              # Node JS Web Crypto v3, BB3\0, ECDH, wordlist, generator & QR tests
├── test_cli.mjs             # Node CLI end-to-end tests
├── Dockerfile               # Hardened non-root container specification with HEALTHCHECK
├── docker-compose.yml       # Self-hosting Docker Compose configuration
├── cloudbuild.yaml          # Google Cloud Build pipeline (Artifact Registry)
├── .github/workflows/       # CI test workflow and signed APK GitHub Release workflow
├── android/                 # Jetpack Compose Android source (App Lock + Keystore storage + v3/BB3\0/ECDH)
└── static/
    ├── index.html           # Secret creation, quick reveal, dead-drop request & Sent Secrets tracker
    ├── view.html            # Secret reveal, hold-to-reveal curtain, structured viewers & downloads
    ├── drop.html            # Recipient Dead-Drop ECDH submission page
    ├── wordlist.js          # Shared 2,048-word BIP-39 English passphrase wordlist
    ├── shared.js            # Generators, strength meter, filename sanitizer & template helpers
    ├── crypto.js            # AES-256-GCM v3 + AAD, BB3\0, HKDF chunks, ECDH P-256 & Worker bridge
    ├── crypto-worker.js     # Web Worker for off-main-thread crypto & compression
    ├── qr.js                # Zero-dependency ISO/IEC 18004 QR SVG/PNG generator (Versions 1-22)
    ├── create.js            # Creation, quick-reveal, dead-drop request & tracker controller
    ├── view.js              # Reveal, consume, chunked reassembly, auto-wipe & clipboard controller
    ├── drop.js              # Dead-drop recipient verification & submission controller
    ├── style.css            # Strict-CSP WCAG AA dark theme styling
    ├── manifest.webmanifest # PWA web app manifest
    ├── sw.js                # Static shell Service Worker (never caches /api/, /secret/, or /drop/)
    └── icon.svg / *.png     # App & PWA icons
```
