# BurnBin v3.1.0 — Slate-Obsidian UI Redesign, Activity Drawer/Sheet & Cloud Build Hardening

- **[Download BurnBin.apk (v3.1.0)](https://github.com/imediax/burnbin/releases/download/v3.1.0/BurnBin.apk)**
- **Web App / PWA:** [https://burnbin.cloud.run](https://burnbin.cloud.run)

---

## Web & PWA Redesign (Slate-Obsidian WCAG AA, Strict CSP)
- **Cascaded Design System (`@layer`):** Rebuilt `static/style.css` around explicit `@layer tokens, base, layout, components, states, utilities` using Slate-Obsidian dark-mode tokens (`#090C12` canvas, `#101520` surface, `#10B981` accent, `#DC2626` danger), WCAG AA text contrast, `tabular-nums` alignment, and native `:root { color-scheme: dark }` / `accent-color` theming.
- **Monochrome SVG Icon Sprite (Zero Emojis):** Replaced UI emojis across `index.html`, `view.html`, `drop.html`, and client scripts with an inline 24-icon monochrome `<svg class="svg-sprite">` (zero external font or icon CDNs, strict `script-src 'self'; style-src 'self'` CSP).
- **4-Tier Progressive Disclosure (`Share | Open | Request`):** Simplified the workspace into **Share**, **Open**, and **Request** tabs, organizing optional security controls (Passphrase, 2-Channel Split-Secret, Burn Receipt) and the Local Label & Payload Inspector into collapsible `<details>` disclosures with live active counts and `dragDepth`-safe file dropzones.
- **Unified Activity Drawer (`<dialog>`):** Consolidated Sent secrets and incoming Secret Requests into a top-layer modal `<dialog id="activity-drawer">` with `showModal()` focus handling, backdrop light-dismiss, `Escape` handling, and segmented **Sent** / **Requests** tabs.
- **Reveal Screen & Privacy Curtain Fixes (`view.html`):** Updated the pre-reveal badge so pages display `End-to-End Encrypted` before decryption and `Decrypted in Memory` after, switched the primary reveal CTA from danger red to accent primary (`Unlock & Reveal Secret`), replaced tilted `DESTROYED` stamps with level status pills, added a 45s GPU-composited clipboard drain bar (`scaleX`), and delayed starting the auto-wipe countdown until the secret is actually peeked or unlocked.
- **Humanized `/drop/<id>` Flow (`drop.html`):** Replaced raw protocol jargon with plain-language guidance and an expandable **Verified recipient key** pill revealing the SHA-256 fingerprint, plus `Delivered & Locked` confirmation.
- **PWA Cache Update (`burnbin-shell-v3`):** Updated `sw.js` cache versioning and `manifest.webmanifest` theme colors (`#090C12`).

## Android Jetpack Compose Parity (`versionCode = 7`, `3.1.0`)
- **Theme, Type & Monochrome Vectors:** Updated `Color.kt`, `Theme.kt`, and `Type.kt` (adding `TabularMonoTextStyle` with `tnum`) to match the Web Slate-Obsidian design system, and introduced `BurnBinIcons.kt` custom stroke `ImageVector`s (zero extra dependencies, zero UI emojis).
- **Unified Activity Sheet & Composer Disclosure:** Added `ActivityBottomSheet.kt` (`ModalBottomSheet` unifying Sent secrets and Requests), added `DisclosureSection`, `StatusPill`, and compact 1-line `TrustFooter` in `BurnBinComponents.kt`, and updated `CreateSecretScreen`, `RevealSecretScreen`, `DropSecretScreen`, `AppLockScreen`, and `VaultSettingsDialog`.
- **Delayed Auto-Wipe Parity & v3.0.1 Hotfix Included (`BurnBinViewModel.kt`):** Preserves `@JvmOverloads` ViewModel construction + R8 keep rules from `v3.0.1`, holds auto-wipe timers until the user first peeks or uncovers the Privacy Curtain, and aligns 5-attempt passphrase lockout messaging plus `clearAllTrackedDrops()`.

## Deployment & Cloud Build Hardening (`cloudbuild.yaml`)
- Restored Cloud Build substitutions for `_STORAGE_BACKEND: firestore`, `_MAX_INSTANCES: '10'`, dedicated Cloud Run service account (`burnbin-run@$PROJECT_ID.iam.gserviceaccount.com`), and added `_TRUST_PROXY_HOPS: '1'`.

---

### APK Verification & Sideloading
- **Signing Certificate SHA-256 Fingerprint:**  
  `FE:44:EB:5B:68:84:F9:C7:5A:67:5F:E1:81:F1:EF:9B:21:0C:05:9E:6E:C6:4B:90:D2:83:C2:11:7B:A5:4D:A5`
- **Upgrade Note:** `v3.1.0` uses the same release signing certificate introduced in `v2.0.3` and upgrades cleanly in place from `v2.0.3` / `v3.0.0` / `v3.0.1`. If upgrading from an older `v2.0.0`/`v2.0.1` APK, uninstall the previous app once before installing `v3.1.0`.
- Enable **Install unknown apps** if prompted by Android when opening `BurnBin.apk`, and enable **Open supported links** in **App info → Open by default** so `burnbin.cloud.run/secret/...` and `/drop/...` links open directly in BurnBin.
