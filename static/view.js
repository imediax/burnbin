(function (root) {
  "use strict";

  const Shared = root.BurnBinShared || {};
  const MAX_PASSPHRASE_ATTEMPTS = 5;
  const CLIPBOARD_CLEAR_SECONDS = 45;
  const SECRET_ID_REGEX = /^[A-Za-z0-9_-]{12,64}$/;
  const HEX_KEY_REGEX = /^[a-fA-F0-9]{64}$/;

  function createIconEl(symbolId) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", `#${symbolId}`);
    svg.appendChild(use);
    return svg;
  }

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  }

  // Extract and immediately scrub secret key/split params on /secret/<id> pages
  let initialPageContext = null;
  if (window.location.pathname.startsWith("/secret/")) {
    const pathParts = window.location.pathname.split("/").filter(Boolean);
    const secretId = pathParts[0] === "secret" ? (pathParts[1] || "") : "";
    const hashRaw = window.location.hash.substring(1);
    const hashParams = new URLSearchParams(hashRaw);
    const queryParams = new URLSearchParams(window.location.search);

    let rawUrlKey = "";
    if (HEX_KEY_REGEX.test(hashRaw.trim())) {
      rawUrlKey = hashRaw.trim();
    } else {
      rawUrlKey = (hashParams.get("key") || queryParams.get("key") || "").trim();
    }

    const hadQueryKey = queryParams.has("key");
    const isSplitLink = hashParams.get("split") === "1" || queryParams.get("split") === "1";
    const hasMalformedUrlKey = rawUrlKey.length > 0 && !HEX_KEY_REGEX.test(rawUrlKey);
    const urlKey = HEX_KEY_REGEX.test(rawUrlKey) ? rawUrlKey : null;

    if (queryParams.has("key") || queryParams.has("split") || window.location.hash.length > 0) {
      try {
        window.history.replaceState({}, document.title, window.location.pathname);
      } catch (_) {}
    }

    initialPageContext = {
      secretId,
      rawUrlKey,
      urlKey,
      hasMalformedUrlKey,
      isSplitLink,
      hadQueryKey,
    };
  }

  function sanitizeFilename(name) {
    if (Shared && typeof Shared.sanitizeFilename === "function") {
      return Shared.sanitizeFilename(name);
    }
    const cleaned = String(name || "")
      .replace(/[\u0000-\u001F\u007F\u202A-\u202E\u2066-\u2069]/g, "")
      .replace(/[/\\:*?"<>|]/g, "_")
      .replace(/^\.+/, "")
      .trim()
      .slice(0, 180);
    return cleaned || "attachment.bin";
  }

  function parseSecretLinkInput(rawInput) {
    const trimmed = String(rawInput || "").trim();
    if (!trimmed) {
      return { secretId: "", rawUrlKey: "", urlKey: null, hasMalformedUrlKey: false, isSplitLink: false };
    }

    if (SECRET_ID_REGEX.test(trimmed)) {
      return { secretId: trimmed, rawUrlKey: "", urlKey: null, hasMalformedUrlKey: false, isSplitLink: false };
    }

    let parsedUrl = null;
    try {
      parsedUrl = new URL(trimmed, window.location.origin);
    } catch (_) {
      return { secretId: "", rawUrlKey: "", urlKey: null, hasMalformedUrlKey: false, isSplitLink: false };
    }

    const parts = parsedUrl.pathname.split("/").filter(Boolean);
    let secretId = "";
    if (parts[0] === "secret" && parts[1]) {
      secretId = parts[1];
    }

    const hashRaw = parsedUrl.hash.substring(1);
    const hashParams = new URLSearchParams(hashRaw);
    const queryParams = parsedUrl.searchParams;

    let rawUrlKey = "";
    if (HEX_KEY_REGEX.test(hashRaw.trim())) {
      rawUrlKey = hashRaw.trim();
    } else {
      rawUrlKey = (hashParams.get("key") || queryParams.get("key") || "").trim();
    }

    const hadQueryKey = queryParams.has("key");
    const isSplitLink = hashParams.get("split") === "1" || queryParams.get("split") === "1";
    const hasMalformedUrlKey = rawUrlKey.length > 0 && !HEX_KEY_REGEX.test(rawUrlKey);
    const urlKey = HEX_KEY_REGEX.test(rawUrlKey) ? rawUrlKey : null;

    return { secretId, rawUrlKey, urlKey, hasMalformedUrlKey, isSplitLink, hadQueryKey };
  }

  function parseKeyInput(rawInput) {
    const clean = String(rawInput || "").trim();
    if (!clean) return "";
    if (HEX_KEY_REGEX.test(clean)) return clean;
    try {
      const parsed = parseSecretLinkInput(clean);
      if (parsed.urlKey) return parsed.urlKey;
    } catch (_) {}
    const hexMatch = clean.match(/([a-fA-F0-9]{64})/);
    return hexMatch ? hexMatch[1] : clean;
  }

  function parseShareBInput(rawInput) {
    if (window.SecretCrypto && typeof window.SecretCrypto.parseKeyShare === "function") {
      return window.SecretCrypto.parseKeyShare(rawInput);
    }
    return String(rawInput || "").replace(/[\s-]+/g, "").trim();
  }

  function formatProgressStage(stage) {
    switch (stage) {
      case "compressing":
        return "Compressing payload…";
      case "deriving":
        return "Deriving key (PBKDF2)…";
      case "encrypting":
        return "Encrypting locally…";
      case "decrypting":
        return "Decrypting locally…";
      default:
        return "Processing locally…";
    }
  }

  async function runDecryptSingle(ciphertext, iv, salt, key, passphrase, onStage) {
    if (window.SecretCrypto && typeof window.SecretCrypto.runInWorker === "function") {
      return await window.SecretCrypto.runInWorker(
        "decryptPayload",
        { ciphertext, iv, salt, urlKey: key, passphrase },
        onStage
      );
    }
    if (typeof onStage === "function") onStage("decrypting");
    const decryptedBytes = await window.SecretCrypto.decryptBytes(ciphertext, iv, salt, key, passphrase);
    return await window.SecretCrypto.decodePayload(decryptedBytes);
  }

  async function runDecryptOnly(ciphertext, iv, salt, key, passphrase, onStage) {
    if (typeof onStage === "function") onStage("decrypting");
    return await window.SecretCrypto.decryptBytes(ciphertext, iv, salt, key, passphrase);
  }

  function concatUint8Arrays(chunks) {
    const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      out.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return out;
  }

  async function decryptConsumedPayload({ secretId, payload, keyHex, passphrase, onProgress }) {
    const report = (label, pct) => {
      if (typeof onProgress === "function") onProgress(label, pct);
    };

    if (!payload.chunked) {
      report("Decrypting locally…", 45);
      const decoded = await runDecryptSingle(
        payload.ciphertext,
        payload.iv,
        payload.salt,
        keyHex,
        passphrase,
        (stage) => report(formatProgressStage(stage), stage === "deriving" ? 55 : 75)
      );
      report("Complete", 100);
      return decoded;
    }

    // Chunked secret: first decrypt manifest (outer/passphrase errors bubble cleanly before chunk downloads)
    report("Decrypting chunk manifest…", 15);
    const manifestBytes = await runDecryptOnly(
      payload.ciphertext,
      payload.iv,
      payload.salt,
      keyHex,
      passphrase,
      () => report("Deriving key for manifest…", 20)
    );

    const decodedManifest = await window.SecretCrypto.decodePayload(manifestBytes);
    let manifest = decodedManifest.fields && typeof decodedManifest.fields === "object"
      ? decodedManifest.fields
      : null;
    if (!manifest && decodedManifest.text) {
      try {
        manifest = JSON.parse(decodedManifest.text);
      } catch (_) {
        manifest = null;
      }
    }
    if (!manifest || (!manifest.chunk_key && !manifest.chunk_key_b64 && !manifest.chunkKeyB64)) {
      const envErr = new Error("Corrupted chunked secret manifest.");
      envErr.code = "ENVELOPE_ERROR";
      throw envErr;
    }

    const chunkKeyBytes = manifest.chunk_key
      ? window.SecretCrypto.hex2buf(manifest.chunk_key)
      : window.SecretCrypto.b642buf(manifest.chunk_key_b64 || manifest.chunkKeyB64);
    const chunkSaltBytes = manifest.chunk_salt
      ? window.SecretCrypto.hex2buf(manifest.chunk_salt)
      : window.SecretCrypto.b642buf(manifest.chunk_salt_b64 || manifest.chunkSaltB64);
    const totalChunks = Number(manifest.total_chunks || manifest.totalChunks || payload.total_chunks || 0);
    if (!Number.isInteger(totalChunks) || totalChunks <= 0) {
      const envErr = new Error("Invalid chunk count in manifest.");
      envErr.code = "ENVELOPE_ERROR";
      throw envErr;
    }

    const chunkToken = payload.chunk_read_token || "";
    const plainChunks = [];

    try {
      for (let i = 0; i < totalChunks; i++) {
        const pct = Math.round(25 + ((i + 1) / totalChunks) * 65);
        report(`Downloading & decrypting chunk ${i + 1} of ${totalChunks}…`, pct);
        const resp = await fetch(`/api/secrets/${encodeURIComponent(secretId)}/chunks/${i}`, {
          headers: chunkToken ? { "X-BurnBin-Chunk-Token": chunkToken } : {},
        });
        if (!resp.ok) {
          const errData = await resp.json().catch(() => ({}));
          const err = new Error(errData.error || `Failed to fetch chunk ${i + 1} (HTTP ${resp.status}).`);
          err.code = "ENVELOPE_ERROR";
          throw err;
        }
        const chunkData = await resp.json();
        const plainSlice = await window.SecretCrypto.decryptChunk(
          chunkData.ciphertext,
          chunkData.iv,
          chunkKeyBytes,
          chunkSaltBytes,
          i,
          totalChunks
        );
        plainChunks.push(plainSlice);
      }

      report("Reassembling & decoding payload…", 95);
      const assembled = concatUint8Arrays(plainChunks);
      try {
        const decoded = await window.SecretCrypto.decodePayload(assembled);
        await fetch(`/api/secrets/${encodeURIComponent(secretId)}/chunks/complete`, {
          method: "POST",
          headers: chunkToken ? { "X-BurnBin-Chunk-Token": chunkToken } : {},
        }).catch(() => {});
        report("Complete", 100);
        return decoded;
      } finally {
        assembled.fill(0);
      }
    } finally {
      chunkKeyBytes.fill(0);
      chunkSaltBytes.fill(0);
      for (const slice of plainChunks) {
        slice.fill(0);
      }
    }
  }

  function createClipboardManager({ statusRow, countdownEl, clearBtn, trackFillEl, announceEl }) {
    let intervalId = null;
    let deadlineMs = 0;
    let lastCopiedText = "";
    let lastAnnouncement = "";
    let pendingOnFocus = false;

    function announce(msg) {
      if (!announceEl) return;
      let out = msg;
      if (out === lastAnnouncement) out += "\u00A0";
      lastAnnouncement = msg;
      announceEl.textContent = out;
    }

    function stopDrainTrack() {
      if (trackFillEl) trackFillEl.classList.remove("is-draining");
    }

    function startDrainTrack() {
      if (!trackFillEl) return;
      trackFillEl.classList.remove("is-draining");
      void trackFillEl.offsetWidth;
      trackFillEl.classList.add("is-draining");
    }

    function stop() {
      if (intervalId !== null) {
        clearInterval(intervalId);
        intervalId = null;
      }
      deadlineMs = 0;
      pendingOnFocus = false;
      stopDrainTrack();
    }

    async function clearNow(isAuto = false) {
      if (isAuto && typeof document.hasFocus === "function" && !document.hasFocus()) {
        pendingOnFocus = true;
        if (countdownEl) {
          countdownEl.textContent =
            "Auto-clear pending — will clear clipboard when tab regains focus (or click Clear Now).";
        }
        if (clearBtn) clearBtn.classList.remove("is-hidden");
        announce("Clipboard auto-clear pending tab focus.");
        if (intervalId !== null) {
          clearInterval(intervalId);
          intervalId = null;
        }
        stopDrainTrack();
        return;
      }

      stop();

      // Verify clipboard ownership before wiping if readText is supported
      let shouldSkipOverwrite = false;
      if (navigator.clipboard && typeof navigator.clipboard.readText === "function" && lastCopiedText) {
        try {
          const current = await navigator.clipboard.readText();
          if (current !== "" && current !== lastCopiedText) {
            shouldSkipOverwrite = true;
          }
        } catch (_) {
          // Permission denied or unsupported; proceed with best-effort clear
        }
      }

      if (shouldSkipOverwrite) {
        if (countdownEl) {
          countdownEl.textContent = "Clipboard changed since copy — skipped overwrite.";
        }
        if (clearBtn) clearBtn.classList.add("is-hidden");
        announce("Clipboard changed since copy; skipped overwrite.");
        lastCopiedText = "";
        return;
      }

      try {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          await navigator.clipboard.writeText("");
        }
        if (countdownEl) {
          countdownEl.textContent = isAuto
            ? `Clipboard automatically cleared after ${CLIPBOARD_CLEAR_SECONDS}s.`
            : "Clipboard cleared.";
        }
        if (clearBtn) clearBtn.classList.add("is-hidden");
        announce("Clipboard cleared.");
        lastCopiedText = "";
      } catch (_) {
        pendingOnFocus = true;
        if (countdownEl) {
          countdownEl.textContent =
            "Auto-clear requires tab focus — click Clear Clipboard Now to wipe it.";
        }
        if (clearBtn) clearBtn.classList.remove("is-hidden");
        announce("Clipboard auto-clear requires tab focus.");
      }
    }

    function checkDeadline() {
      if (deadlineMs > 0 && Date.now() >= deadlineMs) {
        clearNow(true);
      } else if (pendingOnFocus && (!document.hasFocus || document.hasFocus())) {
        clearNow(true);
      }
    }

    window.addEventListener("focus", checkDeadline);
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) checkDeadline();
    });

    if (clearBtn) {
      clearBtn.addEventListener("click", () => clearNow(false));
    }

    function start(copiedText) {
      stop();
      lastCopiedText = copiedText;
      deadlineMs = Date.now() + CLIPBOARD_CLEAR_SECONDS * 1000;
      if (statusRow) statusRow.classList.remove("is-hidden");
      if (clearBtn) clearBtn.classList.remove("is-hidden");
      startDrainTrack();
      if (countdownEl) {
        countdownEl.textContent = `Copied. Auto-clearing clipboard in ${CLIPBOARD_CLEAR_SECONDS}s...`;
      }
      announce(`Copied. Auto-clearing clipboard in ${CLIPBOARD_CLEAR_SECONDS} seconds.`);

      intervalId = setInterval(() => {
        const remaining = Math.max(0, Math.ceil((deadlineMs - Date.now()) / 1000));
        if (remaining <= 0) {
          clearNow(true);
        } else if (countdownEl) {
          countdownEl.textContent = `Auto-clearing clipboard in ${remaining}s...`;
        }
      }, 1000);
    }

    async function copyText(text, buttonEl, labelEl, originalLabel) {
      if (!text) return false;
      let copied = false;
      if (Shared && typeof Shared.copyTextWithFeedback === "function") {
        copied = await Shared.copyTextWithFeedback(text, buttonEl, labelEl, originalLabel);
      } else if (navigator.clipboard && navigator.clipboard.writeText) {
        try {
          await navigator.clipboard.writeText(text);
          copied = true;
        } catch (_) {
          copied = false;
        }
      }
      if (copied) {
        start(text);
      } else {
        announce("Copy failed.");
      }
      return copied;
    }

    function reset() {
      if (lastCopiedText && (intervalId !== null || pendingOnFocus)) {
        clearNow(false);
      } else {
        stop();
      }
      lastCopiedText = "";
      if (statusRow) statusRow.classList.add("is-hidden");
    }

    return { start, clearNow, copyText, stop, reset };
  }

  function createCurtainAndWipeManager(elements, onWipe) {
    const {
      holdBtn,
      toggleBtn,
      overlayBtn,
      wrapperEl,
      bodyEl,
      overlayEl,
      selectEl,
      countdownEl,
      wipeOnHideToggle,
    } = elements;

    let isCurtained = true;
    let isPeeking = false;
    let hasUnveiled = false;
    let wipeInterval = null;
    let wipeDeadlineMs = 0;

    function triggerFirstUnveil() {
      if (hasUnveiled) return;
      hasUnveiled = true;
      startWipeTimer();
    }

    function applyCurtainState() {
      const hiddenNow = isCurtained && !isPeeking;
      if (bodyEl) bodyEl.classList.toggle("is-curtained", hiddenNow);
      if (wrapperEl) wrapperEl.classList.toggle("is-peeking", Boolean(isPeeking && isCurtained));
      if (overlayEl) overlayEl.classList.toggle("is-hidden", !hiddenNow);
      if (toggleBtn) {
        toggleBtn.setAttribute("aria-pressed", String(isCurtained));
        toggleBtn.textContent = isCurtained ? "Unlock View" : "Hide View";
      }
      if (!hiddenNow) {
        triggerFirstUnveil();
      }
    }

    function setPeeking(active) {
      isPeeking = Boolean(active);
      applyCurtainState();
    }

    if (holdBtn) {
      holdBtn.addEventListener("pointerdown", () => setPeeking(true));
      holdBtn.addEventListener("pointerup", () => setPeeking(false));
      holdBtn.addEventListener("pointerleave", () => setPeeking(false));
      holdBtn.addEventListener("pointercancel", () => setPeeking(false));
      holdBtn.addEventListener("keydown", (e) => {
        if (e.key === " " || e.key === "Enter") {
          e.preventDefault();
          setPeeking(true);
        }
      });
      holdBtn.addEventListener("keyup", (e) => {
        if (e.key === " " || e.key === "Enter") {
          e.preventDefault();
          setPeeking(false);
        }
      });
    }

    if (toggleBtn) {
      toggleBtn.addEventListener("click", () => {
        isCurtained = !isCurtained;
        isPeeking = false;
        applyCurtainState();
      });
    }

    if (overlayBtn) {
      overlayBtn.addEventListener("click", () => {
        isCurtained = false;
        isPeeking = false;
        applyCurtainState();
      });
    }

    function stopWipeTimer() {
      if (wipeInterval !== null) {
        clearInterval(wipeInterval);
        wipeInterval = null;
      }
      wipeDeadlineMs = 0;
      if (countdownEl) countdownEl.textContent = "";
    }

    function startWipeTimer() {
      stopWipeTimer();
      const seconds = selectEl ? parseInt(selectEl.value, 10) : 0;
      if (!seconds || seconds <= 0) {
        if (countdownEl) countdownEl.textContent = "Timer off";
        return;
      }
      wipeDeadlineMs = Date.now() + seconds * 1000;
      if (countdownEl) countdownEl.textContent = `${seconds}s left`;

      wipeInterval = setInterval(() => {
        const remaining = Math.max(0, Math.ceil((wipeDeadlineMs - Date.now()) / 1000));
        if (remaining <= 0) {
          stopWipeTimer();
          if (typeof onWipe === "function") onWipe("Auto-wipe screen timer expired.");
        } else if (countdownEl) {
          countdownEl.textContent = `${remaining}s left`;
        }
      }, 1000);
    }

    if (selectEl) {
      selectEl.addEventListener("change", () => {
        const seconds = parseInt(selectEl.value, 10);
        if (!hasUnveiled) {
          if (countdownEl) {
            countdownEl.textContent = seconds > 0 ? "Starts on reveal" : "Timer off";
          }
          return;
        }
        if (wipeDeadlineMs > 0 || (seconds > 0 && bodyEl && !bodyEl.closest(".is-hidden"))) {
          startWipeTimer();
        }
      });
    }

    document.addEventListener("visibilitychange", () => {
      if (document.hidden && wipeOnHideToggle && wipeOnHideToggle.checked) {
        if (bodyEl && !bodyEl.closest(".card.is-hidden")) {
          stopWipeTimer();
          if (typeof onWipe === "function") onWipe("Wiped automatically on tab switch.");
        }
      } else if (!document.hidden && wipeDeadlineMs > 0 && Date.now() >= wipeDeadlineMs) {
        stopWipeTimer();
        if (typeof onWipe === "function") onWipe("Auto-wipe screen timer expired.");
      }
    });

    function activate() {
      stopWipeTimer();
      isCurtained = true;
      isPeeking = false;
      hasUnveiled = false;
      applyCurtainState();
      const seconds = selectEl ? parseInt(selectEl.value, 10) : 0;
      if (countdownEl) {
        countdownEl.textContent = seconds > 0 ? "Starts on reveal" : "Timer off";
      }
    }

    function reset() {
      stopWipeTimer();
      isCurtained = true;
      isPeeking = false;
      hasUnveiled = false;
      applyCurtainState();
    }

    return { activate, reset, stopWipeTimer };
  }

  function appendStructuredFieldRow(container, label, value, clipboardMgr, maskable = false) {
    const card = document.createElement("div");
    card.className = "structured-field-card";

    const main = document.createElement("div");
    main.className = "structured-field-main";

    const lbl = document.createElement("span");
    lbl.className = "structured-field-label";
    lbl.textContent = label;

    const val = document.createElement("div");
    val.className = "structured-field-value";
    let revealed = !maskable;
    val.textContent = revealed ? value : "•".repeat(Math.min(16, Math.max(8, value.length)));

    main.appendChild(lbl);
    main.appendChild(val);

    const actions = document.createElement("div");
    actions.className = "generator-controls";

    if (maskable) {
      const toggle = document.createElement("button");
      toggle.type = "button";
      toggle.className = "btn-mini";
      toggle.textContent = "Show";
      toggle.setAttribute("aria-pressed", "false");
      toggle.addEventListener("click", () => {
        revealed = !revealed;
        val.textContent = revealed ? value : "•".repeat(Math.min(16, Math.max(8, value.length)));
        toggle.textContent = revealed ? "Hide" : "Show";
        toggle.setAttribute("aria-pressed", String(revealed));
      });
      actions.appendChild(toggle);
    }

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn-mini";
    const copySpan = document.createElement("span");
    copySpan.textContent = "Copy";
    copyBtn.appendChild(copySpan);
    copyBtn.addEventListener("click", () => {
      clipboardMgr.copyText(value, copyBtn, copySpan, "Copy");
    });
    actions.appendChild(copyBtn);

    card.appendChild(main);
    card.appendChild(actions);
    container.appendChild(card);
  }

  function renderDecodedPayload(decoded, opts) {
    const {
      secretContentEl,
      structuredContainerEl,
      attachmentsContainerEl,
      copySecretBtn,
      activeUrls,
      clipboardMgr,
    } = opts;

    while (activeUrls.length > 0) {
      URL.revokeObjectURL(activeUrls.pop());
    }

    const displayText = decoded.text || "";
    const kind = decoded.kind || "text";
    const fields = decoded.fields && typeof decoded.fields === "object" ? decoded.fields : null;
    const files = Array.isArray(decoded.files) && decoded.files.length > 0
      ? decoded.files
      : (decoded.file ? [decoded.file] : []);

    if (structuredContainerEl) {
      structuredContainerEl.replaceChildren();
      structuredContainerEl.classList.add("is-hidden");
    }

    let renderedStructured = false;

    if (structuredContainerEl && kind === "env") {
      const parsed = fields && Array.isArray(fields.entries)
        ? fields.entries
        : (Shared && typeof Shared.parseTemplateText === "function"
          ? Shared.parseTemplateText("env", displayText)
          : []);
      const entries = Array.isArray(parsed) ? parsed : (parsed && parsed.entries) || [];
      if (entries.length > 0) {
        const list = document.createElement("div");
        list.className = "structured-fields-list";
        for (const entry of entries) {
          if (entry && entry.key) {
            appendStructuredFieldRow(list, entry.key, String(entry.value ?? ""), clipboardMgr, true);
          }
        }
        if (list.childElementCount > 0) {
          structuredContainerEl.appendChild(list);
          structuredContainerEl.classList.remove("is-hidden");
          renderedStructured = true;
        }
      }
    } else if (structuredContainerEl && kind === "credentials") {
      const creds = fields || (Shared && typeof Shared.parseTemplateText === "function"
        ? Shared.parseTemplateText("credentials", displayText)
        : null);
      if (creds && (creds.url || creds.username || creds.password || creds.notes)) {
        const list = document.createElement("div");
        list.className = "structured-fields-list";
        if (creds.url) appendStructuredFieldRow(list, "Service / URL", String(creds.url), clipboardMgr, false);
        if (creds.username) appendStructuredFieldRow(list, "Username / Key ID", String(creds.username), clipboardMgr, false);
        if (creds.password) appendStructuredFieldRow(list, "Password / Secret", String(creds.password), clipboardMgr, true);
        if (creds.notes) appendStructuredFieldRow(list, "Notes", String(creds.notes), clipboardMgr, false);
        structuredContainerEl.appendChild(list);
        structuredContainerEl.classList.remove("is-hidden");
        renderedStructured = true;
      }
    } else if (structuredContainerEl && kind === "wifi") {
      const wifi = fields || (Shared && typeof Shared.parseTemplateText === "function"
        ? Shared.parseTemplateText("wifi", displayText)
        : null);
      if (wifi && wifi.ssid) {
        const list = document.createElement("div");
        list.className = "structured-fields-list";
        appendStructuredFieldRow(list, "Network Name (SSID)", String(wifi.ssid), clipboardMgr, false);
        appendStructuredFieldRow(list, "Security", String(wifi.security || "WPA"), clipboardMgr, false);
        if (wifi.password) {
          appendStructuredFieldRow(list, "Wi-Fi Password", String(wifi.password), clipboardMgr, true);
        }
        if (wifi.hidden) {
          appendStructuredFieldRow(list, "Visibility", "Hidden Network", clipboardMgr, false);
        }
        structuredContainerEl.appendChild(list);

        if (window.BurnBinQR && Shared && typeof Shared.buildWifiQrPayload === "function") {
          try {
            const wifiUri = Shared.buildWifiQrPayload(wifi);
            const qrWrap = document.createElement("div");
            qrWrap.className = "wifi-qr-box";
            const qrLabel = document.createElement("span");
            qrLabel.className = "structured-field-label";
            qrLabel.textContent = "Scan with Phone Camera to Join Wi-Fi";
            const qrBox = document.createElement("div");
            qrBox.className = "qr-box";
            qrBox.appendChild(window.BurnBinQR.toSvgElement(wifiUri, 200));
            qrWrap.appendChild(qrLabel);
            qrWrap.appendChild(qrBox);
            structuredContainerEl.appendChild(qrWrap);
          } catch (_) {}
        }
        structuredContainerEl.classList.remove("is-hidden");
        renderedStructured = true;
      }
    } else if (structuredContainerEl && kind === "recovery") {
      const parsed = fields && Array.isArray(fields.codes)
        ? fields.codes
        : (Shared && typeof Shared.parseTemplateText === "function"
          ? Shared.parseTemplateText("recovery", displayText)
          : displayText.split(/\r?\n/).map((s) => s.trim()).filter(Boolean));
      const codes = Array.isArray(parsed) ? parsed : (parsed && parsed.codes) || [];
      if (codes.length > 0) {
        const grid = document.createElement("div");
        grid.className = "recovery-codes-grid";
        for (const code of codes) {
          const chip = document.createElement("div");
          chip.className = "recovery-code-chip";
          const txt = document.createElement("span");
          txt.className = "recovery-code-text";
          txt.textContent = String(code);
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "btn-mini";
          const span = document.createElement("span");
          span.textContent = "Copy";
          btn.appendChild(span);
          btn.addEventListener("click", () => clipboardMgr.copyText(String(code), btn, span, "Copy"));
          chip.appendChild(txt);
          chip.appendChild(btn);
          grid.appendChild(chip);
        }
        structuredContainerEl.appendChild(grid);
        structuredContainerEl.classList.remove("is-hidden");
        renderedStructured = true;
      }
    }

    if (secretContentEl) {
      secretContentEl.textContent = displayText;
      secretContentEl.classList.toggle("is-hidden", !displayText || renderedStructured);
    }
    if (copySecretBtn) {
      copySecretBtn.classList.toggle("is-hidden", !displayText);
    }

    if (attachmentsContainerEl) {
      attachmentsContainerEl.replaceChildren();
      if (files.length > 0) {
        const card = document.createElement("div");
        card.className = "attachment-result-card";

        for (const attachedFile of files) {
          const row = document.createElement("div");
          row.className = "attachment-result-header";

          const info = document.createElement("div");
          const safeName = sanitizeFilename(attachedFile.name);
          const nameEl = document.createElement("div");
          nameEl.className = "attachment-filename";
          nameEl.appendChild(createIconEl("icon-paperclip"));
          nameEl.appendChild(document.createTextNode(safeName));

          const displayMime = (attachedFile.mime || "application/octet-stream").trim() || "application/octet-stream";
          const byteLen = attachedFile.bytes ? attachedFile.bytes.byteLength : (attachedFile.size || 0);
          const detailsEl = document.createElement("div");
          detailsEl.className = "attachment-details";
          const sizeLabel = Shared && Shared.formatBytes ? Shared.formatBytes(byteLen) : `${byteLen} B`;
          detailsEl.textContent = `${displayMime} - ${sizeLabel}`;

          info.appendChild(nameEl);
          info.appendChild(detailsEl);

          // Strict application/octet-stream prevents active HTML/SVG blob execution
          const blob = new Blob([attachedFile.bytes], { type: "application/octet-stream" });
          const blobUrl = URL.createObjectURL(blob);
          activeUrls.push(blobUrl);

          const dlBtn = document.createElement("a");
          dlBtn.className = "btn btn-primary btn-compact";
          dlBtn.href = blobUrl;
          dlBtn.download = safeName;
          dlBtn.appendChild(createIconEl("icon-download"));
          dlBtn.appendChild(document.createTextNode("Download File"));

          row.appendChild(info);
          row.appendChild(dlBtn);
          card.appendChild(row);
        }

        attachmentsContainerEl.appendChild(card);
        attachmentsContainerEl.classList.remove("is-hidden");
      } else {
        attachmentsContainerEl.classList.add("is-hidden");
      }
    }
  }

  function bindRevealController(els) {
    const activeAttachmentUrls = [];
    let currentSecretId = "";
    let currentMeta = null;
    let currentUrlKey = null;
    let currentHasMalformedKey = false;
    let currentRawMalformedKey = "";
    let currentIsSplit = false;
    let cachedPayload = null;
    let failedPassphraseAttempts = 0;
    let isRevealing = false;

    const clipboardMgr = createClipboardManager({
      statusRow: els.clipboardStatusRow,
      countdownEl: els.clipboardCountdown,
      clearBtn: els.clearClipboardBtn,
      trackFillEl: els.clipboardTrackFill,
      announceEl: els.clipboardAnnounce,
    });

    function setHeaderBadge(text, stateClass = "") {
      if (!els.headerBadge) return;
      els.headerBadge.classList.remove("is-danger", "is-muted");
      if (stateClass) els.headerBadge.classList.add(stateClass);
      const labelSpan = els.headerBadge.querySelector("span");
      if (labelSpan) {
        labelSpan.textContent = text;
      } else {
        els.headerBadge.textContent = text;
      }
    }

    function revokeAllAttachments() {
      while (activeAttachmentUrls.length > 0) {
        URL.revokeObjectURL(activeAttachmentUrls.pop());
      }
      if (els.attachmentsContainer) {
        els.attachmentsContainer.replaceChildren();
        els.attachmentsContainer.classList.add("is-hidden");
      }
    }

    function wipeSensitiveInputs() {
      if (els.decryptPassphrase) {
        els.decryptPassphrase.value = "";
        els.decryptPassphrase.type = "password";
      }
      if (els.togglePassphraseBtn) {
        els.togglePassphraseBtn.textContent = "Show";
        els.togglePassphraseBtn.setAttribute("aria-pressed", "false");
      }
      if (els.manualKeyInput) els.manualKeyInput.value = "";
      if (els.splitShareBInput) els.splitShareBInput.value = "";
    }

    function setProgress(active, label = "", pct = 0) {
      if (els.revealBtn) els.revealBtn.setAttribute("aria-busy", String(active));
      if (!els.progressBox) return;
      if (!active) {
        els.progressBox.classList.add("is-hidden");
        if (els.progressBar) els.progressBar.value = 0;
        return;
      }
      els.progressBox.classList.remove("is-hidden");
      if (els.progressLabel) els.progressLabel.textContent = label || "Processing…";
      if (els.progressBar) els.progressBar.value = Math.max(0, Math.min(100, pct));
    }

    function hideAllCards() {
      if (els.loadingCard) els.loadingCard.classList.add("is-hidden");
      if (els.preRevealCard) els.preRevealCard.classList.add("is-hidden");
      if (els.revealedCard) els.revealedCard.classList.add("is-hidden");
      if (els.clearedCard) els.clearedCard.classList.add("is-hidden");
      if (els.errorCard) els.errorCard.classList.add("is-hidden");
    }

    function showError(msg) {
      curtainMgr.reset();
      revokeAllAttachments();
      cachedPayload = null;
      isRevealing = false;
      setProgress(false);
      wipeSensitiveInputs();
      if (els.secretContent) els.secretContent.textContent = "";
      if (els.structuredRevealContainer) els.structuredRevealContainer.replaceChildren();
      hideAllCards();
      setHeaderBadge("Unavailable", "is-danger");
      if (els.errorMessage) els.errorMessage.textContent = msg;
      if (els.errorCard) els.errorCard.classList.remove("is-hidden");
      if (els.errorHeading) els.errorHeading.focus();
    }

    function clearSecretView(reasonText = "") {
      curtainMgr.reset();
      clipboardMgr.reset();
      cachedPayload = null;
      isRevealing = false;
      setProgress(false);
      revokeAllAttachments();
      if (els.secretContent) {
        els.secretContent.textContent = "";
        els.secretContent.classList.remove("is-hidden");
      }
      if (els.structuredRevealContainer) {
        els.structuredRevealContainer.replaceChildren();
        els.structuredRevealContainer.classList.add("is-hidden");
      }
      if (els.copySecretBtn) els.copySecretBtn.classList.remove("is-hidden");
      wipeSensitiveInputs();
      hideAllCards();
      setHeaderBadge("End-to-End Encrypted");
      setHeaderBadge("Memory Wiped", "is-muted");
      if (els.clearedCard) {
        if (reasonText && els.clearedReason) {
          els.clearedReason.textContent = reasonText;
        }
        els.clearedCard.classList.remove("is-hidden");
        if (els.clearedHeading) els.clearedHeading.focus();
      } else {
        showError(reasonText || "Secret cleared from view.");
      }
    }

    const curtainMgr = createCurtainAndWipeManager(
      {
        holdBtn: els.curtainHoldBtn,
        toggleBtn: els.curtainToggleBtn,
        overlayBtn: els.curtainOverlayBtn,
        wrapperEl: els.curtainedWrapper,
        bodyEl: els.revealedSecretBody,
        overlayEl: els.curtainOverlay,
        selectEl: els.autoWipeSelect,
        countdownEl: els.autoWipeCountdown,
        wipeOnHideToggle: els.wipeOnHideToggle,
      },
      (reason) => clearSecretView(reason)
    );

    window.addEventListener("pagehide", () => {
      revokeAllAttachments();
      curtainMgr.stopWipeTimer();
      clipboardMgr.stop();
      cachedPayload = null;
    });

    if (els.togglePassphraseBtn && els.decryptPassphrase) {
      els.togglePassphraseBtn.addEventListener("click", () => {
        const reveal = els.decryptPassphrase.type === "password";
        els.decryptPassphrase.type = reveal ? "text" : "password";
        els.togglePassphraseBtn.textContent = reveal ? "Hide" : "Show";
        els.togglePassphraseBtn.setAttribute("aria-pressed", String(reveal));
      });
    }

    if (els.manualKeyInput && els.keyError) {
      els.manualKeyInput.addEventListener("input", () => {
        els.keyError.classList.add("is-hidden");
        els.manualKeyInput.removeAttribute("aria-invalid");
      });
    }

    if (els.splitShareBInput && els.splitShareBError) {
      els.splitShareBInput.addEventListener("input", () => {
        els.splitShareBError.classList.add("is-hidden");
        els.splitShareBInput.removeAttribute("aria-invalid");
      });
    }

    if (els.decryptPassphrase && els.passphraseError) {
      els.decryptPassphrase.addEventListener("input", () => {
        els.passphraseError.classList.add("is-hidden");
        els.decryptPassphrase.removeAttribute("aria-invalid");
      });
    }

    async function handleRevealClick() {
      if (isRevealing || !currentSecretId || !currentMeta) return;

      let shareAOrFullKey = currentUrlKey;
      if (!shareAOrFullKey) {
        const parsedKey = parseKeyInput(els.manualKeyInput ? els.manualKeyInput.value : "");
        if (!parsedKey || !HEX_KEY_REGEX.test(parsedKey)) {
          if (els.keyError) {
            els.keyError.textContent = "Please enter a valid 64-character hexadecimal decryption key.";
            els.keyError.classList.remove("is-hidden");
          }
          if (els.manualKeyInput) {
            els.manualKeyInput.setAttribute("aria-invalid", "true");
            els.manualKeyInput.focus();
          }
          return;
        }
        shareAOrFullKey = parsedKey;
      }

      let effectiveKey = shareAOrFullKey;
      if (currentIsSplit) {
        let shareBHex = "";
        try {
          shareBHex = parseShareBInput(els.splitShareBInput ? els.splitShareBInput.value : "");
        } catch (err) {
          shareBHex = "";
        }
        if (!HEX_KEY_REGEX.test(shareBHex)) {
          if (els.splitShareBError) {
            els.splitShareBError.textContent = "Please enter a valid 64-character Share B key from your second channel.";
            els.splitShareBError.classList.remove("is-hidden");
          }
          if (els.splitShareBInput) {
            els.splitShareBInput.setAttribute("aria-invalid", "true");
            els.splitShareBInput.focus();
          }
          return;
        }
        try {
          effectiveKey = window.SecretCrypto.combineKeyShares(shareAOrFullKey, shareBHex);
        } catch (err) {
          if (els.splitShareBError) {
            els.splitShareBError.textContent = err.message || "Invalid Share B key.";
            els.splitShareBError.classList.remove("is-hidden");
          }
          if (els.splitShareBInput) {
            els.splitShareBInput.setAttribute("aria-invalid", "true");
            els.splitShareBInput.focus();
          }
          return;
        }
      }

      const passphrase = currentMeta.requires_passphrase
        ? (els.decryptPassphrase ? els.decryptPassphrase.value.trim() : "")
        : null;
      if (currentMeta.requires_passphrase && !passphrase) {
        if (els.passphraseError) {
          els.passphraseError.textContent = "Please enter the passphrase to unlock this secret.";
          els.passphraseError.classList.remove("is-hidden");
        }
        if (els.decryptPassphrase) {
          els.decryptPassphrase.setAttribute("aria-invalid", "true");
          els.decryptPassphrase.focus();
        }
        return;
      }

      isRevealing = true;
      if (els.revealBtn) els.revealBtn.disabled = true;
      if (els.revealBtnText) els.revealBtnText.textContent = "Retrieving & Decrypting…";
      setProgress(true, "Fetching encrypted envelope…", 15);

      try {
        if (!cachedPayload) {
          const response = await fetch(`/api/secrets/${encodeURIComponent(currentSecretId)}/consume`, {
            method: "POST",
          });
          if (!response.ok) {
            showError("This secret could not be retrieved. It may have just been burned or expired.");
            return;
          }
          cachedPayload = await response.json();
        }

        if (els.keyError) els.keyError.classList.add("is-hidden");
        if (els.splitShareBError) els.splitShareBError.classList.add("is-hidden");
        if (els.passphraseError) els.passphraseError.classList.add("is-hidden");
        if (els.manualKeyInput) els.manualKeyInput.removeAttribute("aria-invalid");
        if (els.splitShareBInput) els.splitShareBInput.removeAttribute("aria-invalid");
        if (els.decryptPassphrase) els.decryptPassphrase.removeAttribute("aria-invalid");

        let decoded;
        try {
          decoded = await decryptConsumedPayload({
            secretId: currentSecretId,
            payload: cachedPayload,
            keyHex: effectiveKey,
            passphrase,
            onProgress: (label, pct) => setProgress(true, label, pct),
          });
        } catch (err) {
          const code = err && err.code;
          const msg = (err && err.message) || "Failed to decrypt secret.";

          if (code === "KEY_ERROR") {
            currentUrlKey = null;
            if (els.manualKeyContainer) els.manualKeyContainer.classList.remove("is-hidden");
            if (currentIsSplit && els.splitShareBError) {
              els.splitShareBError.textContent = "Decryption failed — verify both Link Share A and Share B.";
              els.splitShareBError.classList.remove("is-hidden");
            }
            if (els.keyError) {
              els.keyError.textContent = msg;
              els.keyError.classList.remove("is-hidden");
            }
            if (els.manualKeyInput) {
              els.manualKeyInput.setAttribute("aria-invalid", "true");
              els.manualKeyInput.focus();
            }
            setProgress(false);
            isRevealing = false;
            if (els.revealBtn) els.revealBtn.disabled = false;
            if (els.revealBtnText) els.revealBtnText.textContent = "Try Decrypting Again";
            return;
          }

          if (code === "PASSPHRASE_ERROR") {
            failedPassphraseAttempts += 1;
            if (failedPassphraseAttempts >= MAX_PASSPHRASE_ATTEMPTS) {
              showError("Maximum attempts reached (5 of 5). The encrypted payload has been permanently wiped from browser memory.");
              return;
            }
            const errText = failedPassphraseAttempts === MAX_PASSPHRASE_ATTEMPTS - 1
              ? `Final attempt (${failedPassphraseAttempts} of ${MAX_PASSPHRASE_ATTEMPTS}) — one more wrong passphrase permanently wipes this secret from browser memory.`
              : `Incorrect passphrase (attempt ${failedPassphraseAttempts} of ${MAX_PASSPHRASE_ATTEMPTS}). Check spelling and try again.`;
            if (els.passphraseError) {
              els.passphraseError.textContent = errText;
              els.passphraseError.classList.remove("is-hidden");
            }
            if (els.decryptPassphrase) {
              els.decryptPassphrase.setAttribute("aria-invalid", "true");
              els.decryptPassphrase.focus();
            }
            setProgress(false);
            isRevealing = false;
            if (els.revealBtn) els.revealBtn.disabled = false;
            if (els.revealBtnText) els.revealBtnText.textContent = "Try Passphrase Again";
            return;
          }

          // ENVELOPE_ERROR or decodePayload corruption -> fatal error, never retry/passphrase-blame
          showError(`Envelope decoding failed: ${msg}`);
          return;
        }

        showRevealedPayload(decoded, {
          burned: Boolean(cachedPayload.burned),
          viewsLeft: cachedPayload.views_left,
        });
      } catch (err) {
        showError(`Error: ${err.message}`);
      } finally {
        setProgress(false);
        isRevealing = false;
      }
    }

    function showRevealedPayload(decoded, statusInfo = {}) {
      hideAllCards();
      setHeaderBadge("Decrypted in Memory");
      renderDecodedPayload(decoded, {
        secretContentEl: els.secretContent,
        structuredContainerEl: els.structuredRevealContainer,
        attachmentsContainerEl: els.attachmentsContainer,
        copySecretBtn: els.copySecretBtn,
        activeUrls: activeAttachmentUrls,
        clipboardMgr,
      });

      if (els.statusStamp && els.destructionText) {
        if (statusInfo.isDeadDrop) {
          els.statusStamp.textContent = "Request Purged";
          els.statusStamp.classList.remove("is-remaining");
          els.destructionText.textContent = "This submitted secret has been decrypted and permanently purged from the server.";
        } else if (statusInfo.burned) {
          els.statusStamp.textContent = "Purged from Server";
          els.statusStamp.classList.remove("is-remaining");
          els.destructionText.textContent = "This secret has been consumed and permanently purged from the server database.";
        } else {
          const left = statusInfo.viewsLeft ?? 1;
          els.statusStamp.textContent = `${left} View(s) Left`;
          els.statusStamp.classList.add("is-remaining");
          els.destructionText.textContent = `This secret can still be viewed ${left} more time(s) before burning.`;
        }
      }

      if (els.revealedCard) els.revealedCard.classList.remove("is-hidden");
      curtainMgr.activate();
      if (els.revealedHeading) els.revealedHeading.focus();
    }

    if (els.revealBtn) {
      els.revealBtn.addEventListener("click", handleRevealClick);
    }

    for (const inputEl of [els.manualKeyInput, els.splitShareBInput, els.decryptPassphrase]) {
      if (inputEl) {
        inputEl.addEventListener("keydown", (e) => {
          if (e.key === "Enter") {
            e.preventDefault();
            handleRevealClick();
          }
        });
      }
    }

    if (els.copySecretBtn) {
      els.copySecretBtn.addEventListener("click", () => {
        const text = els.secretContent ? els.secretContent.textContent : "";
        if (!text) return;
        clipboardMgr.copyText(text, els.copySecretBtn, els.copySecretText, "Copy to Clipboard");
      });
    }

    if (els.clearSecretBtn) {
      els.clearSecretBtn.addEventListener("click", () => clearSecretView());
    }

    async function loadSecret({ secretId, urlKey, rawUrlKey = "", hasMalformedUrlKey = false, isSplitLink = false, hadQueryKey = false }) {
      curtainMgr.reset();
      clipboardMgr.reset();
      revokeAllAttachments();
      cachedPayload = null;
      failedPassphraseAttempts = 0;
      isRevealing = false;
      wipeSensitiveInputs();
      hideAllCards();
      setHeaderBadge("End-to-End Encrypted");

      if (!secretId || !SECRET_ID_REGEX.test(secretId)) {
        showError("Invalid URL: Missing or malformed secret identifier.");
        return;
      }

      currentSecretId = secretId;
      currentUrlKey = urlKey || null;
      currentHasMalformedKey = Boolean(hasMalformedUrlKey);
      currentRawMalformedKey = rawUrlKey || "";
      currentIsSplit = Boolean(isSplitLink);

      if (els.loadingCard) {
        els.loadingCard.setAttribute("aria-busy", "true");
        els.loadingCard.classList.remove("is-hidden");
      }

      let meta = null;
      try {
        const metaRes = await fetch(`/api/secrets/${encodeURIComponent(secretId)}/meta`);
        if (!metaRes.ok) {
          showError("This secret does not exist, has expired, or has already been burned.");
          return;
        }
        meta = await metaRes.json();
      } catch (_) {
        showError("Could not connect to the secret vault. Please verify your connection.");
        return;
      } finally {
        if (els.loadingCard) els.loadingCard.setAttribute("aria-busy", "false");
      }

      currentMeta = meta;
      if (els.loadingCard) els.loadingCard.classList.add("is-hidden");
      if (els.preRevealCard) els.preRevealCard.classList.remove("is-hidden");

      if (els.revealBtn) els.revealBtn.disabled = false;
      if (els.revealBtnText) els.revealBtnText.textContent = "Unlock & Reveal Secret";

      if (els.preRevealExpiry) {
        if (meta.expires_at && Shared && typeof Shared.formatAbsoluteExpiry === "function") {
          const formatted = Shared.formatAbsoluteExpiry(meta.expires_at * 1000);
          if (formatted) {
            els.preRevealExpiry.textContent = `Expires ${formatted}`;
            els.preRevealExpiry.classList.remove("is-hidden");
          } else {
            els.preRevealExpiry.classList.add("is-hidden");
          }
        } else {
          els.preRevealExpiry.classList.add("is-hidden");
        }
      }

      if (els.destructDetail) {
        const chunkNote = meta.chunked && meta.total_chunks
          ? ` (${meta.total_chunks} encrypted chunks)`
          : "";
        if (meta.views_left === 1) {
          els.destructDetail.textContent = `This is a single-use secret${chunkNote}. It will be permanently burned from the server immediately when revealed.`;
        } else {
          els.destructDetail.textContent = `This secret has ${meta.views_left} view(s) remaining before being permanently destroyed${chunkNote}.`;
        }
      }

      if (els.queryKeyWarning) {
        els.queryKeyWarning.classList.toggle("is-hidden", !hadQueryKey);
      }

      if (els.manualKeyContainer) {
        els.manualKeyContainer.classList.toggle("is-hidden", Boolean(currentUrlKey));
      }
      if (els.keyError) els.keyError.classList.add("is-hidden");
      if (!currentUrlKey && currentHasMalformedKey && els.manualKeyInput && els.keyError) {
        els.manualKeyInput.value = currentRawMalformedKey;
        els.keyError.textContent = "The decryption key in the link appears incomplete. Please verify or paste the full 64-character hex key.";
        els.keyError.classList.remove("is-hidden");
        els.manualKeyInput.setAttribute("aria-invalid", "true");
      }

      if (els.splitShareBContainer) {
        els.splitShareBContainer.classList.toggle("is-hidden", !currentIsSplit);
      }
      if (els.splitShareBError) els.splitShareBError.classList.add("is-hidden");

      if (els.passphraseContainer) {
        els.passphraseContainer.classList.toggle("is-hidden", !meta.requires_passphrase);
      }
      if (els.passphraseError) els.passphraseError.classList.add("is-hidden");

      if (!currentUrlKey && els.manualKeyInput) {
        els.manualKeyInput.focus();
      } else if (currentIsSplit && els.splitShareBInput) {
        els.splitShareBInput.focus();
      } else if (meta.requires_passphrase && els.decryptPassphrase) {
        els.decryptPassphrase.focus();
      } else if (els.preRevealHeading) {
        els.preRevealHeading.focus();
      }
    }

    return {
      loadSecret,
      showRevealedPayload,
      showError,
      clearSecretView,
      resetAll: () => {
        curtainMgr.reset();
        clipboardMgr.reset();
        revokeAllAttachments();
        cachedPayload = null;
        currentMeta = null;
        currentSecretId = "";
        wipeSensitiveInputs();
        hideAllCards();
      },
    };
  }

  root.BurnBinRevealUI = {
    SECRET_ID_REGEX,
    HEX_KEY_REGEX,
    parseSecretLinkInput,
    parseKeyInput,
    sanitizeFilename,
    bindRevealController,
  };

  // Standalone /secret/<id> page initialization
  document.addEventListener("DOMContentLoaded", () => {
    const pageType = document.body ? document.body.dataset.page : "";
    if (pageType !== "view" && !initialPageContext) return;

    const ctx = initialPageContext || {
      secretId: "",
      rawUrlKey: "",
      urlKey: null,
      hasMalformedUrlKey: false,
      isSplitLink: false,
    };

    // Android quick-open banner (strictly validated secretId, preserves #key= & S.burnbin_key)
    if (/android/i.test(navigator.userAgent) && SECRET_ID_REGEX.test(ctx.secretId)) {
      const androidBanner = document.getElementById("android-app-banner");
      const androidLink = document.getElementById("android-app-link");
      if (androidBanner && androidLink) {
        const safePath = `/secret/${encodeURIComponent(ctx.secretId)}`;
        const fragParts = [];
        if (ctx.urlKey) fragParts.push(`key=${encodeURIComponent(ctx.urlKey)}`);
        if (ctx.isSplitLink) fragParts.push("split=1");
        const fragment = fragParts.length > 0 ? `#${fragParts.join("&")}` : "";
        const fallbackUrl = `${window.location.origin}${safePath}${fragment}`;
        const keyExtra = ctx.urlKey ? `S.burnbin_key=${encodeURIComponent(ctx.urlKey)};` : "";
        const splitExtra = ctx.isSplitLink ? "S.burnbin_split=1;" : "";

        androidLink.href =
          `intent://${window.location.host}${safePath}${fragment}` +
          `#Intent;scheme=https;package=com.burnbin.app;${keyExtra}${splitExtra}` +
          `S.browser_fallback_url=${encodeURIComponent(fallbackUrl)};end`;
        androidBanner.classList.remove("is-hidden");
      }
    }

    const controller = bindRevealController({
      headerBadge: document.getElementById("view-header-badge"),
      loadingCard: document.getElementById("loading-card"),
      loadingHeading: document.getElementById("loading-heading"),
      clearedCard: document.getElementById("cleared-card"),
      clearedHeading: document.getElementById("cleared-heading"),
      clearedReason: document.getElementById("cleared-reason"),
      errorCard: document.getElementById("error-card"),
      errorHeading: document.getElementById("error-heading"),
      errorMessage: document.getElementById("error-message"),
      preRevealCard: document.getElementById("pre-reveal-card"),
      preRevealHeading: document.getElementById("pre-reveal-heading"),
      preRevealExpiry: document.getElementById("pre-reveal-expiry"),
      destructDetail: document.getElementById("destruct-detail"),
      queryKeyWarning: document.getElementById("query-key-warning"),
      manualKeyContainer: document.getElementById("manual-key-container"),
      manualKeyInput: document.getElementById("manual-key-input"),
      keyError: document.getElementById("key-error"),
      splitShareBContainer: document.getElementById("split-share-b-container"),
      splitShareBInput: document.getElementById("split-share-b-input"),
      splitShareBError: document.getElementById("split-share-b-error"),
      passphraseContainer: document.getElementById("passphrase-container"),
      decryptPassphrase: document.getElementById("decrypt-passphrase"),
      togglePassphraseBtn: document.getElementById("toggle-decrypt-passphrase-btn"),
      passphraseError: document.getElementById("passphrase-error"),
      progressBox: document.getElementById("reveal-progress-box"),
      progressLabel: document.getElementById("reveal-progress-label"),
      progressBar: document.getElementById("reveal-progress-bar"),
      revealBtn: document.getElementById("reveal-btn"),
      revealBtnText: document.getElementById("reveal-btn-text"),
      revealedCard: document.getElementById("revealed-card"),
      revealedHeading: document.getElementById("revealed-heading"),
      statusStamp: document.getElementById("status-stamp"),
      destructionText: document.getElementById("destruction-text"),
      curtainHoldBtn: document.getElementById("curtain-hold-btn"),
      curtainToggleBtn: document.getElementById("curtain-toggle-btn"),
      curtainOverlayBtn: document.getElementById("curtain-overlay-btn"),
      curtainedWrapper: document.getElementById("curtained-wrapper"),
      revealedSecretBody: document.getElementById("revealed-secret-body"),
      curtainOverlay: document.getElementById("curtain-overlay"),
      autoWipeSelect: document.getElementById("auto-wipe-select"),
      autoWipeCountdown: document.getElementById("auto-wipe-countdown"),
      wipeOnHideToggle: document.getElementById("wipe-on-hide-toggle"),
      secretContent: document.getElementById("secret-content"),
      structuredRevealContainer: document.getElementById("structured-reveal-container"),
      attachmentsContainer: document.getElementById("attachments-container"),
      copySecretBtn: document.getElementById("copy-secret-btn"),
      copySecretText: document.getElementById("copy-secret-text"),
      clearSecretBtn: document.getElementById("clear-secret-btn"),
      clipboardStatusRow: document.getElementById("clipboard-status-row"),
      clipboardCountdown: document.getElementById("clipboard-countdown"),
      clearClipboardBtn: document.getElementById("clear-clipboard-btn"),
      clipboardTrackFill: document.getElementById("clipboard-track-fill"),
      clipboardAnnounce: document.getElementById("clipboard-announce"),
    });

    controller.loadSecret(ctx);
  });
})(typeof window !== "undefined" ? window : globalThis);
