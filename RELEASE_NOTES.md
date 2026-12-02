# 🔥 BurnBin v3.0.1 — Android Launch Crash Hotfix & R8 Keep Rules

📱 **[Download BurnBin.apk (v3.0.1)](https://github.com/imediax/burnbin/releases/download/v3.0.1/BurnBin.apk)**  
🌐 **Web App / PWA:** [https://burnbin.cloud.run](https://burnbin.cloud.run)

---

## 🛠️ Fixes in v3.0.1
- **Android Immediate Launch Crash Fix (`BurnBinViewModel`):** Added `@JvmOverloads` to `BurnBinViewModel`'s primary constructor so Kotlin emits the public 1-argument `BurnBinViewModel(Application)` constructor required by AndroidX `AndroidViewModelFactory` on startup (fixing the `NoSuchMethodException` crash in `v3.0.0`).
- **Release R8 Keep Rules (`proguard-rules.pro`):** Added explicit ProGuard/R8 keep rules for `BurnBinViewModel(Application)` and `ChunkedSecretManifest` (`kotlinx.serialization` serializer/companion) in minified release APKs.
- **Regression Test:** Added `BurnBinViewModelConstructorTest` to verify via reflection that `BurnBinViewModel(Application)` remains public in CI.

---

### APK Verification & Sideloading
- **Signing Certificate SHA-256 Fingerprint:**  
  `FE:44:EB:5B:68:84:F9:C7:5A:67:5F:E1:81:F1:EF:9B:21:0C:05:9E:6E:C6:4B:90:D2:83:C2:11:7B:A5:4D:A5`
- **Upgrade Note:** `v3.0.1` uses the same release signing certificate introduced in `v2.0.3` and upgrades cleanly in place from `v2.0.3` / `v3.0.0`. If upgrading from an older `v2.0.0`/`v2.0.1` APK, uninstall the previous app once before installing `v3.0.1`.
- Enable **Install unknown apps** if prompted by Android when opening `BurnBin.apk`, and enable **Open supported links** in **App info → Open by default** so `burnbin.cloud.run/secret/...` and `/drop/...` links open directly in BurnBin.
