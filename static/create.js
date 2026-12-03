document.addEventListener("DOMContentLoaded", () => {
  const Shared = window.BurnBinShared || {};
  const RevealUI = window.BurnBinRevealUI;

  const SENT_STORAGE_KEY = "burnbin_sent_secrets_v1";
  const TRACKING_DISABLED_KEY = "burnbin_tracking_disabled_v1";
  const DROPS_STORAGE_KEY = "burnbin_drops_v1";
  const MAX_SENT_ITEMS = 25;
  const MAX_DROP_ITEMS = 25;
  const RECEIPT_GRACE_MS = 72 * 60 * 60 * 1000;

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  }

  let serverConfig = {
    version: "3.1.0",
    storage: "sqlite",
    max_payload_bytes: 2 * 1024 * 1024,
    max_ciphertext_chars: 2000000,
    max_attachment_bytes: 1024 * 1024,
    max_chunked_total_bytes: 25 * 1024 * 1024,
    chunk_size_bytes: 512 * 1024,
    max_ttl_seconds: 2592000,
    max_views: 20,
    default_link_format: "hash",
    features: { receipts: true, drops: true, chunked_uploads: true },
  };

  // Header Mode Tabs
  const tabButtons = [
    { btn: document.getElementById("tab-create-btn"), panel: document.getElementById("panel-create") },
    { btn: document.getElementById("tab-reveal-btn"), panel: document.getElementById("panel-reveal") },
    { btn: document.getElementById("tab-drop-btn"), panel: document.getElementById("panel-drop") },
  ];

  function activateTab(targetBtn) {
    for (const item of tabButtons) {
      if (!item.btn || !item.panel) continue;
      const active = item.btn === targetBtn;
      item.btn.classList.toggle("is-active", active);
      item.btn.setAttribute("aria-selected", String(active));
      item.panel.classList.toggle("is-hidden", !active);
    }
  }

  for (let i = 0; i < tabButtons.length; i++) {
    const entry = tabButtons[i];
    if (!entry.btn) continue;
    entry.btn.addEventListener("click", () => activateTab(entry.btn));
    entry.btn.addEventListener("keydown", (e) => {
      if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
        e.preventDefault();
        const dir = e.key === "ArrowRight" ? 1 : -1;
        const nextIdx = (i + dir + tabButtons.length) % tabButtons.length;
        const nextBtn = tabButtons[nextIdx].btn;
        if (nextBtn) {
          activateTab(nextBtn);
          nextBtn.focus();
        }
      }
    });
  }

  // Create Form DOM Elements
  const templateSelect = document.getElementById("template-select");
  const textTemplateGroup = document.getElementById("text-template-group");
  const secretTextLabel = document.getElementById("secret-text-label");
  const secretText = document.getElementById("secret-text");
  const pasteSecretBtn = document.getElementById("paste-secret-btn");
  const pwLengthSelect = document.getElementById("pw-length-select");
  const pwSymbolsToggle = document.getElementById("pw-symbols-toggle");
  const generateSecretBtn = document.getElementById("generate-secret-btn");
  const charCount = document.getElementById("char-count");

  const credentialsTemplateGroup = document.getElementById("credentials-template-group");
  const credUrl = document.getElementById("cred-url");
  const credUsername = document.getElementById("cred-username");
  const credPassword = document.getElementById("cred-password");
  const toggleCredPwBtn = document.getElementById("toggle-cred-pw-btn");
  const genCredPwBtn = document.getElementById("gen-cred-pw-btn");
  const credNotes = document.getElementById("cred-notes");

  const wifiTemplateGroup = document.getElementById("wifi-template-group");
  const wifiSsid = document.getElementById("wifi-ssid");
  const wifiSecurity = document.getElementById("wifi-security");
  const wifiPasswordGroup = document.getElementById("wifi-password-group");
  const wifiPassword = document.getElementById("wifi-password");
  const toggleWifiPwBtn = document.getElementById("toggle-wifi-pw-btn");
  const wifiHidden = document.getElementById("wifi-hidden");

  const attachmentLimitLabel = document.getElementById("attachment-limit-label");
  const attachmentInput = document.getElementById("attachment-input");
  const attachmentInfo = document.getElementById("attachment-info");
  const attachmentList = document.getElementById("attachment-list");
  const clearAttachmentBtn = document.getElementById("clear-attachment-btn");

  const ttlSelect = document.getElementById("ttl-select");
  const viewsSelect = document.getElementById("views-select");
  const passphraseToggle = document.getElementById("passphrase-toggle");
  const passphraseWrapper = document.getElementById("passphrase-wrapper");
  const passphraseInput = document.getElementById("passphrase-input");
  const togglePassphraseBtn = document.getElementById("toggle-passphrase-btn");
  const generatePassphraseBtn = document.getElementById("generate-passphrase-btn");
  const passphraseStrengthRow = document.getElementById("passphrase-strength-row");
  const passphraseStrengthBar = document.getElementById("passphrase-strength-bar");
  const passphraseStrengthLabel = document.getElementById("passphrase-strength-label");

  const splitSecretToggle = document.getElementById("split-secret-toggle");
  const receiptToggle = document.getElementById("receipt-toggle");
  const secretLabelInput = document.getElementById("secret-label");

  const inspectorPlainSize = document.getElementById("inspector-plain-size");
  const inspectorUploadSize = document.getElementById("inspector-upload-size");
  const inspectorLimitSize = document.getElementById("inspector-limit-size");
  const inspectorMode = document.getElementById("inspector-mode");

  const createErrorBanner = document.getElementById("create-error-banner");
  const createErrorText = document.getElementById("create-error-text");
  const createProgressBox = document.getElementById("create-progress-box");
  const createProgressLabel = document.getElementById("create-progress-label");
  const createProgressBar = document.getElementById("create-progress-bar");
  const secretForm = document.getElementById("secret-form");
  const submitBtn = document.getElementById("submit-btn");
  const submitBtnText = document.getElementById("submit-btn-text");

  // Result Card DOM Elements
  const createCard = document.getElementById("create-card");
  const resultCard = document.getElementById("result-card");
  const resultHeading = document.getElementById("result-heading");
  const resultExpiry = document.getElementById("result-expiry");
  const secretLinkInput = document.getElementById("secret-link-input");
  const copyBtn = document.getElementById("copy-btn");
  const copyText = document.getElementById("copy-text");
  const copyNoteBtn = document.getElementById("copy-note-btn");
  const copyNoteText = document.getElementById("copy-note-text");
  const webShareBtn = document.getElementById("web-share-btn");
  const newSecretBtn = document.getElementById("new-secret-btn");

  const resultSplitCard = document.getElementById("result-split-card");
  const resultShareBValue = document.getElementById("result-share-b-value");
  const copyShareBBtn = document.getElementById("copy-share-b-btn");
  const copyShareBText = document.getElementById("copy-share-b-text");

  const qrErrorBanner = document.getElementById("qr-error-banner");
  const qrErrorText = document.getElementById("qr-error-text");
  const qrDetails = document.getElementById("qr-details");
  const qrContainer = document.getElementById("qr-container");
  const downloadQrBtn = document.getElementById("download-qr-btn");

  // Sent Secrets Tracker Elements
  const sentCount = document.getElementById("sent-count");
  const sentTrackerError = document.getElementById("sent-tracker-error");
  const sentSecretsList = document.getElementById("sent-secrets-list");
  const disableTrackingToggle = document.getElementById("disable-tracking-toggle");
  const clearAllHistoryBtn = document.getElementById("clear-all-history-btn");

  let lastSecretId = null;
  let lastUrlKey = null;
  let lastShareB = null;
  let lastIsSplit = false;
  let lastMaxViews = 1;
  let lastRequiredPassphrase = false;
  let selectedFiles = [];

  const checkingIds = new Set();
  const burningIds = new Set();

  function createIconEl(symbolId) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", `#${symbolId}`);
    svg.appendChild(use);
    return svg;
  }

  // Shell Helpers: Unified Activity Drawer, Tier 3 Security Badge, Attachment Dropzone
  const activityOpenBtn = document.getElementById("activity-open-btn");
  const activityTotalBadge = document.getElementById("activity-total-badge");
  const activityDrawer = document.getElementById("activity-drawer");
  const activityCloseBtn = document.getElementById("activity-close-btn");
  const activityTabSent = document.getElementById("activity-tab-sent");
  const activityTabRequests = document.getElementById("activity-tab-requests");
  const activityPanelSent = document.getElementById("activity-panel-sent");
  const activityPanelRequests = document.getElementById("activity-panel-requests");
  const openRequestsActivityBtn = document.getElementById("open-requests-activity-btn");
  const securityActiveSummary = document.getElementById("security-active-summary");
  const attachmentDropzone = document.getElementById("attachment-dropzone");

  function activateActivityTab(targetName) {
    const isRequests = targetName === "requests";
    if (activityTabSent && activityPanelSent) {
      activityTabSent.classList.toggle("is-active", !isRequests);
      activityTabSent.setAttribute("aria-selected", String(!isRequests));
      activityPanelSent.classList.toggle("is-hidden", isRequests);
    }
    if (activityTabRequests && activityPanelRequests) {
      activityTabRequests.classList.toggle("is-active", isRequests);
      activityTabRequests.setAttribute("aria-selected", String(isRequests));
      activityPanelRequests.classList.toggle("is-hidden", !isRequests);
    }
  }

  function openActivityDrawer(initialTab = "sent") {
    if (!activityDrawer) return;
    activateActivityTab(initialTab);
    if (typeof activityDrawer.showModal === "function") {
      if (!activityDrawer.open) activityDrawer.showModal();
    } else {
      activityDrawer.setAttribute("open", "");
    }
    if (activityOpenBtn) activityOpenBtn.setAttribute("aria-expanded", "true");
    if (activityCloseBtn) activityCloseBtn.focus();
  }

  function closeActivityDrawer() {
    if (!activityDrawer) return;
    if (typeof activityDrawer.close === "function" && activityDrawer.open) {
      activityDrawer.close();
    } else {
      activityDrawer.removeAttribute("open");
    }
    if (activityOpenBtn) activityOpenBtn.setAttribute("aria-expanded", "false");
  }

  function updateActivityBadge() {
    if (!activityTotalBadge) return;
    const total = loadSentSecrets().length + loadTrackedDrops().length;
    activityTotalBadge.textContent = String(total);
  }

  function updateSecuritySummaryBadge() {
    if (!securityActiveSummary) return;
    let enabledCount = 0;
    if (passphraseToggle && passphraseToggle.checked) enabledCount += 1;
    if (splitSecretToggle && splitSecretToggle.checked) enabledCount += 1;
    if (receiptToggle && receiptToggle.checked) enabledCount += 1;
    securityActiveSummary.textContent = enabledCount > 0 ? `${enabledCount} active` : "Optional";
    securityActiveSummary.classList.toggle("is-active", enabledCount > 0);
  }

  function initCreateShellHelpers() {
    if (activityOpenBtn) {
      activityOpenBtn.addEventListener("click", () => openActivityDrawer("sent"));
    }
    if (openRequestsActivityBtn) {
      openRequestsActivityBtn.addEventListener("click", () => openActivityDrawer("requests"));
    }
    if (activityCloseBtn) {
      activityCloseBtn.addEventListener("click", closeActivityDrawer);
    }
    if (activityDrawer) {
      activityDrawer.addEventListener("click", (e) => {
        if (e.target === activityDrawer) {
          closeActivityDrawer();
        }
      });
      activityDrawer.addEventListener("cancel", () => {
        if (activityOpenBtn) activityOpenBtn.setAttribute("aria-expanded", "false");
      });
      activityDrawer.addEventListener("close", () => {
        if (activityOpenBtn) activityOpenBtn.setAttribute("aria-expanded", "false");
        if (activityOpenBtn) activityOpenBtn.focus();
      });
    }
    if (activityTabSent) {
      activityTabSent.addEventListener("click", () => activateActivityTab("sent"));
    }
    if (activityTabRequests) {
      activityTabRequests.addEventListener("click", () => activateActivityTab("requests"));
    }
    for (const toggleEl of [passphraseToggle, splitSecretToggle, receiptToggle]) {
      if (toggleEl) {
        toggleEl.addEventListener("change", updateSecuritySummaryBadge);
      }
    }
    updateSecuritySummaryBadge();
  }

  function formatBytes(n) {
    return Shared && typeof Shared.formatBytes === "function"
      ? Shared.formatBytes(n)
      : `${n} B`;
  }

  function showCreateError(msg, focusEl = null) {
    if (createErrorText) createErrorText.textContent = msg;
    if (createErrorBanner) createErrorBanner.classList.remove("is-hidden");
    if (focusEl) {
      focusEl.setAttribute("aria-invalid", "true");
      focusEl.focus();
    }
  }

  function clearCreateError() {
    if (createErrorBanner) createErrorBanner.classList.add("is-hidden");
    if (createErrorText) createErrorText.textContent = "";
    for (const el of [secretText, passphraseInput, credPassword, wifiSsid]) {
      if (el) el.removeAttribute("aria-invalid");
    }
  }

  function setCreateProgress(active, label = "", pct = 0) {
    if (secretForm) secretForm.setAttribute("aria-busy", String(active));
    if (submitBtn) submitBtn.setAttribute("aria-busy", String(active));
    if (!createProgressBox) return;
    if (!active) {
      createProgressBox.classList.add("is-hidden");
      if (createProgressBar) createProgressBar.value = 0;
      return;
    }
    createProgressBox.classList.remove("is-hidden");
    if (createProgressLabel) createProgressLabel.textContent = label;
    if (createProgressBar) createProgressBar.value = Math.max(0, Math.min(100, pct));
  }

  function showQrError(msg) {
    if (!qrErrorBanner || !qrErrorText) return;
    if (msg) {
      qrErrorText.textContent = msg;
      qrErrorBanner.classList.remove("is-hidden");
    } else {
      qrErrorText.textContent = "";
      qrErrorBanner.classList.add("is-hidden");
    }
  }

  function showTrackerError(msg) {
    if (!sentTrackerError) return;
    if (msg) {
      sentTrackerError.textContent = msg;
      sentTrackerError.classList.remove("is-hidden");
    } else {
      sentTrackerError.textContent = "";
      sentTrackerError.classList.add("is-hidden");
    }
  }

  function getMaxAttachmentLimitBytes() {
    if (serverConfig.features && serverConfig.features.chunked_uploads) {
      return serverConfig.max_chunked_total_bytes || (25 * 1024 * 1024);
    }
    return serverConfig.max_attachment_bytes || (1024 * 1024);
  }

  function buildTemplatePayloadInput() {
    const kind = templateSelect ? templateSelect.value : "text";
    if (kind === "credentials") {
      const url = credUrl ? credUrl.value.trim() : "";
      const username = credUsername ? credUsername.value.trim() : "";
      const password = credPassword ? credPassword.value : "";
      const notes = credNotes ? credNotes.value.trim() : "";
      const hasAny = Boolean(url || username || password || notes);
      const lines = [];
      if (url) lines.push(`URL: ${url}`);
      if (username) lines.push(`Username: ${username}`);
      if (password) lines.push(`Password: ${password}`);
      if (notes) lines.push(`Notes: ${notes}`);
      return {
        kind: "credentials",
        hasContent: hasAny,
        rawText: lines.join("\n"),
        fields: { url, username, password, notes },
        focusTarget: credPassword || credUrl,
      };
    }

    if (kind === "wifi") {
      const ssid = wifiSsid ? wifiSsid.value.trim() : "";
      const security = wifiSecurity ? wifiSecurity.value : "WPA";
      const password = security === "nopass" ? "" : (wifiPassword ? wifiPassword.value : "");
      const hidden = Boolean(wifiHidden && wifiHidden.checked);
      const fields = { ssid, security, password, hidden };
      const wifiText = Shared && typeof Shared.buildWifiQrPayload === "function"
        ? Shared.buildWifiQrPayload(fields)
        : `WIFI:T:${security};S:${ssid};P:${password};H:${hidden ? "true" : "false"};;`;
      return {
        kind: "wifi",
        hasContent: Boolean(ssid),
        rawText: ssid ? wifiText : "",
        fields,
        focusTarget: wifiSsid,
      };
    }

    const rawText = secretText ? secretText.value : "";
    const trimmed = rawText.trim();
    if (kind === "env") {
      const parsed = Shared && typeof Shared.parseTemplateText === "function"
        ? Shared.parseTemplateText("env", rawText)
        : [];
      const entries = Array.isArray(parsed) ? parsed : (parsed && parsed.entries) || [];
      return {
        kind: "env",
        hasContent: Boolean(trimmed),
        rawText,
        fields: { entries },
        focusTarget: secretText,
      };
    }

    if (kind === "recovery") {
      const parsed = Shared && typeof Shared.parseTemplateText === "function"
        ? Shared.parseTemplateText("recovery", rawText)
        : trimmed.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      const codes = Array.isArray(parsed) ? parsed : (parsed && parsed.codes) || [];
      return {
        kind: "recovery",
        hasContent: Boolean(trimmed),
        rawText,
        fields: { codes },
        focusTarget: secretText,
      };
    }

    return {
      kind: "text",
      hasContent: Boolean(trimmed),
      rawText,
      fields: null,
      focusTarget: secretText,
    };
  }

  function updateInspector() {
    if (!inspectorPlainSize || !inspectorUploadSize || !inspectorLimitSize || !inspectorMode) return;
    const tpl = buildTemplatePayloadInput();
    const textBytes = new TextEncoder().encode(tpl.rawText || "").byteLength;
    const fileBytes = selectedFiles.reduce((sum, f) => sum + (f.size || 0), 0);
    const totalPlain = textBytes + fileBytes;
    const estEncryptedChars = Math.ceil((totalPlain + 128) * 4 / 3);
    const singleLimitBytes = serverConfig.max_attachment_bytes || (1024 * 1024);
    const singleMaxChars = (serverConfig.max_ciphertext_chars || 2000000) - 1024;
    const willChunk = Boolean(
      serverConfig.features &&
      serverConfig.features.chunked_uploads &&
      (estEncryptedChars > singleMaxChars || fileBytes > singleLimitBytes)
    );

    inspectorPlainSize.textContent = formatBytes(totalPlain);
    inspectorUploadSize.textContent = `~${formatBytes(estEncryptedChars)}`;
    inspectorLimitSize.textContent = `${formatBytes(singleLimitBytes)} single / ${formatBytes(getMaxAttachmentLimitBytes())} chunked`;
    inspectorMode.textContent = willChunk ? "Chunked (512 KB parts)" : "Single Request";
  }

  function updateTemplateVisibility() {
    const kind = templateSelect ? templateSelect.value : "text";
    const isTextGroup = kind === "text" || kind === "env" || kind === "recovery";
    if (textTemplateGroup) textTemplateGroup.classList.toggle("is-hidden", !isTextGroup);
    if (credentialsTemplateGroup) credentialsTemplateGroup.classList.toggle("is-hidden", kind !== "credentials");
    if (wifiTemplateGroup) wifiTemplateGroup.classList.toggle("is-hidden", kind !== "wifi");

    if (secretTextLabel && secretText) {
      if (kind === "env") {
        secretTextLabel.textContent = ".env Variables (KEY=VALUE per line)";
        secretText.placeholder = "DATABASE_URL=postgres://...\nAPI_SECRET=...";
      } else if (kind === "recovery") {
        secretTextLabel.textContent = "Recovery / Backup Codes (one per line)";
        secretText.placeholder = "ABCD-1234\nEFGH-5678\n...";
      } else {
        secretTextLabel.textContent = "Secret Content (Passwords, API Keys, Notes)";
        secretText.placeholder = "e.g. sk_live_51Msz... (or attach encrypted files below)";
      }
    }
    updateInspector();
  }

  if (templateSelect) {
    templateSelect.addEventListener("change", () => {
      clearCreateError();
      updateTemplateVisibility();
    });
  }

  if (wifiSecurity && wifiPasswordGroup) {
    wifiSecurity.addEventListener("change", () => {
      wifiPasswordGroup.classList.toggle("is-hidden", wifiSecurity.value === "nopass");
      updateInspector();
    });
  }

  function bindShowHideToggle(btn, input) {
    if (!btn || !input) return;
    btn.addEventListener("click", () => {
      const reveal = input.type === "password";
      input.type = reveal ? "text" : "password";
      btn.textContent = reveal ? "Hide" : "Show";
      btn.setAttribute("aria-pressed", String(reveal));
    });
  }

  bindShowHideToggle(toggleCredPwBtn, credPassword);
  bindShowHideToggle(toggleWifiPwBtn, wifiPassword);
  bindShowHideToggle(togglePassphraseBtn, passphraseInput);

  if (genCredPwBtn && credPassword) {
    genCredPwBtn.addEventListener("click", () => {
      credPassword.value = Shared.generateStrongPassword({ length: 24, includeSymbols: true });
      credPassword.type = "text";
      if (toggleCredPwBtn) {
        toggleCredPwBtn.textContent = "Hide";
        toggleCredPwBtn.setAttribute("aria-pressed", "true");
      }
      updateInspector();
    });
  }

  for (const el of [credUrl, credUsername, credPassword, credNotes, wifiSsid, wifiPassword, wifiHidden]) {
    if (el) {
      el.addEventListener("input", () => {
        clearCreateError();
        updateInspector();
      });
    }
  }

  // Paste Quick Button
  if (pasteSecretBtn && secretText) {
    pasteSecretBtn.addEventListener("click", async () => {
      clearCreateError();
      if (!navigator.clipboard || !navigator.clipboard.readText) {
        showCreateError("Clipboard paste button requires a browser supporting Clipboard readText. Use Ctrl/Cmd+V.");
        return;
      }
      try {
        const text = await navigator.clipboard.readText();
        if (text) {
          secretText.value = text;
          if (charCount) charCount.textContent = secretText.value.length.toLocaleString();
          updateInspector();
          secretText.focus();
        }
      } catch (_) {
        showCreateError("Clipboard read permission denied. Press Ctrl/Cmd+V inside the text box instead.");
      }
    });
  }

  // Config discovery
  async function loadServerConfig() {
    try {
      const resp = await fetch("/api/config");
      if (!resp.ok) return;
      const cfg = await resp.json();
      if (cfg && typeof cfg === "object") {
        serverConfig = { ...serverConfig, ...cfg };
      }
    } catch (_) {
      // Keep default config
    } finally {
      if (attachmentLimitLabel) {
        const maxSingle = formatBytes(serverConfig.max_attachment_bytes || 1048576);
        const maxChunked = formatBytes(getMaxAttachmentLimitBytes());
        attachmentLimitLabel.textContent = serverConfig.features && serverConfig.features.chunked_uploads
          ? `Optional Encrypted File Attachments (Single ${maxSingle}, Chunked up to ${maxChunked})`
          : `Optional Encrypted File Attachments (Max ${maxSingle})`;
      }
      if (receiptToggle && serverConfig.features && serverConfig.features.receipts === false) {
        const row = receiptToggle.closest("label");
        if (row) row.classList.add("is-hidden");
        receiptToggle.checked = false;
      }
      const dropTab = document.getElementById("tab-drop-btn");
      if (dropTab && serverConfig.features && serverConfig.features.drops === false) {
        dropTab.classList.add("is-hidden");
      }
      updateInspector();
    }
  }

  function updateStrengthMeter() {
    if (!passphraseStrengthRow || !passphraseStrengthBar || !passphraseStrengthLabel) return;
    const strength = Shared.evaluatePassphraseStrength(passphraseInput.value);
    passphraseStrengthBar.className = "strength-bar";
    if (strength.score === 0) {
      passphraseStrengthRow.classList.add("is-hidden");
      passphraseStrengthLabel.textContent = "";
      return;
    }
    passphraseStrengthRow.classList.remove("is-hidden");
    passphraseStrengthBar.classList.add(`strength-${strength.level}`);
    passphraseStrengthLabel.textContent = strength.label;
  }

  // Multi-File Attachment Management
  function renderAttachmentList() {
    if (!attachmentList || !attachmentInfo || !clearAttachmentBtn) return;
    attachmentList.replaceChildren();
    if (selectedFiles.length === 0) {
      attachmentInfo.textContent = "";
      attachmentInfo.classList.add("is-hidden");
      attachmentList.classList.add("is-hidden");
      clearAttachmentBtn.classList.add("is-hidden");
      updateInspector();
      return;
    }

    const totalSize = selectedFiles.reduce((sum, f) => sum + f.size, 0);
    attachmentInfo.textContent = `${selectedFiles.length} file(s) selected (${formatBytes(totalSize)})`;
    attachmentInfo.classList.remove("is-hidden");
    attachmentList.classList.remove("is-hidden");
    clearAttachmentBtn.classList.remove("is-hidden");

    selectedFiles.forEach((file, idx) => {
      const row = document.createElement("div");
      row.className = "attachment-file-row";

      const info = document.createElement("span");
      info.className = "attachment-file-info";
      info.appendChild(createIconEl("icon-paperclip"));
      info.appendChild(document.createTextNode(`${file.name} (${formatBytes(file.size)})`));

      const removeBtn = document.createElement("button");
      removeBtn.type = "button";
      removeBtn.className = "btn-mini btn-danger-mini";
      removeBtn.appendChild(createIconEl("icon-x"));
      removeBtn.appendChild(document.createTextNode("Remove"));
      removeBtn.addEventListener("click", () => {
        selectedFiles.splice(idx, 1);
        if (selectedFiles.length === 0 && attachmentInput) {
          attachmentInput.value = "";
        }
        renderAttachmentList();
      });

      row.appendChild(info);
      row.appendChild(removeBtn);
      attachmentList.appendChild(row);
    });

    updateInspector();
  }

  function clearAttachments() {
    selectedFiles = [];
    if (attachmentInput) attachmentInput.value = "";
    renderAttachmentList();
  }

  function handleIncomingAttachments(incomingList) {
    clearCreateError();
    const incoming = Array.from(incomingList || []);
    if (incoming.length === 0) return;

    const merged = [...selectedFiles];
    for (const file of incoming) {
      const dup = merged.some(
        (f) => f.name === file.name && f.size === file.size && f.lastModified === file.lastModified
      );
      if (!dup) merged.push(file);
    }

    const totalSize = merged.reduce((sum, f) => sum + f.size, 0);
    const maxTotal = getMaxAttachmentLimitBytes();
    if (totalSize > maxTotal) {
      showCreateError(
        `Selected attachments (${formatBytes(totalSize)}) exceed the ${formatBytes(maxTotal)} vault limit.`
      );
      if (attachmentInput) attachmentInput.value = "";
      return;
    }

    selectedFiles = merged;
    if (attachmentInput) attachmentInput.value = "";
    renderAttachmentList();
  }

  if (attachmentInput) {
    attachmentInput.addEventListener("change", () => {
      handleIncomingAttachments(attachmentInput.files);
    });
  }

  if (attachmentDropzone) {
    let dragDepth = 0;
    attachmentDropzone.addEventListener("dragenter", (e) => {
      e.preventDefault();
      dragDepth += 1;
      attachmentDropzone.classList.add("is-drag-active");
    });
    attachmentDropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
    });
    attachmentDropzone.addEventListener("dragleave", () => {
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) {
        attachmentDropzone.classList.remove("is-drag-active");
      }
    });
    attachmentDropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dragDepth = 0;
      attachmentDropzone.classList.remove("is-drag-active");
      if (e.dataTransfer && e.dataTransfer.files) {
        handleIncomingAttachments(e.dataTransfer.files);
      }
    });
  }

  if (clearAttachmentBtn) {
    clearAttachmentBtn.addEventListener("click", clearAttachments);
  }

  // Sent Secrets Tracker (Hardened)
  function isTrackingDisabled() {
    try {
      return localStorage.getItem(TRACKING_DISABLED_KEY) === "1";
    } catch (_) {
      return false;
    }
  }

  if (disableTrackingToggle) {
    disableTrackingToggle.checked = isTrackingDisabled();
    disableTrackingToggle.addEventListener("change", () => {
      try {
        localStorage.setItem(TRACKING_DISABLED_KEY, disableTrackingToggle.checked ? "1" : "0");
      } catch (_) {}
    });
  }

  function sanitizeTrackedEntry(item) {
    const copy = { ...item };
    if (copy.status === "burned" || copy.status === "revoked" || copy.status === "expired") {
      delete copy.deleteToken;
    }
    return copy;
  }

  function loadSentSecrets() {
    try {
      const raw = localStorage.getItem(SENT_STORAGE_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];

      const now = Date.now();
      let mutated = false;
      const kept = [];

      for (const item of parsed) {
        if (!item || !item.id) {
          mutated = true;
          continue;
        }
        const exp = item.expiresAt || 0;
        const maxAge = item.statusToken ? exp + RECEIPT_GRACE_MS : exp;
        if (maxAge <= now) {
          mutated = true;
          continue;
        }
        const clean = sanitizeTrackedEntry(item);
        if (Boolean(item.deleteToken) && !clean.deleteToken) {
          mutated = true;
        }
        kept.push(clean);
      }

      if (mutated) {
        saveSentSecrets(kept);
      }
      return kept;
    } catch (_) {
      return [];
    }
  }

  function saveSentSecrets(items) {
    try {
      localStorage.setItem(
        SENT_STORAGE_KEY,
        JSON.stringify(items.slice(0, MAX_SENT_ITEMS).map(sanitizeTrackedEntry))
      );
    } catch (_) {}
  }

  function addTrackedSecret(entry) {
    if (isTrackingDisabled()) return;
    const items = loadSentSecrets().filter((item) => item.id !== entry.id);
    items.unshift(sanitizeTrackedEntry(entry));
    saveSentSecrets(items);
    renderSentSecrets();
  }

  function updateTrackedSecret(id, updater) {
    const items = loadSentSecrets().map((item) => {
      if (item.id !== id) return item;
      const patch = typeof updater === "function" ? updater(item) : updater;
      if (!patch) return item;
      return sanitizeTrackedEntry({ ...item, ...patch });
    });
    saveSentSecrets(items);
    renderSentSecrets();
  }

  function removeTrackedSecret(id) {
    const items = loadSentSecrets().filter((item) => item.id !== id);
    saveSentSecrets(items);
    renderSentSecrets();
  }

  if (clearAllHistoryBtn) {
    clearAllHistoryBtn.addEventListener("click", () => {
      showTrackerError("");
      try {
        localStorage.removeItem(SENT_STORAGE_KEY);
      } catch (_) {}
      renderSentSecrets();
    });
  }

  function renderSentSecrets() {
    if (!sentSecretsList || !sentCount) return;

    // Preserve keyboard focus across DOM rebuild
    const active = document.activeElement;
    const focusId = active && active.dataset ? active.dataset.id : null;
    const focusAction = active && active.dataset ? active.dataset.action : null;

    const items = loadSentSecrets();
    sentCount.textContent = String(items.length);
    updateActivityBadge();
    sentSecretsList.replaceChildren();

    if (items.length === 0) {
      const empty = document.createElement("p");
      empty.className = "sent-secret-meta";
      empty.textContent = isTrackingDisabled()
        ? "Local tracking is paused on this device."
        : "No secrets tracked on this browser yet.";
      sentSecretsList.appendChild(empty);
      return;
    }

    for (const item of items) {
      const row = document.createElement("div");
      row.className = "sent-secret-item";

      const top = document.createElement("div");
      top.className = "sent-secret-top";

      const title = document.createElement("span");
      title.className = "sent-secret-title";
      title.textContent = item.label ? `${item.label} (${item.id})` : `Secret #${item.id}`;

      const statusBadge = document.createElement("span");
      const isExpiredLocally = Date.now() >= (item.expiresAt || 0);
      const effectiveStatus = item.status === "burned" || item.status === "consumed"
        ? "burned"
        : item.status === "revoked"
          ? "revoked"
          : item.status === "expired" || isExpiredLocally
            ? "expired"
            : "active";

      statusBadge.className = "sent-secret-status tabular-nums";
      if (effectiveStatus === "burned") {
        statusBadge.classList.add("status-burned");
        const when = item.finalizedAt
          ? ` at ${Shared.formatAbsoluteExpiry(item.finalizedAt * 1000)}`
          : "";
        statusBadge.textContent = `Consumed / Burned${when}`;
      } else if (effectiveStatus === "revoked") {
        statusBadge.classList.add("status-revoked");
        const when = item.finalizedAt
          ? ` at ${Shared.formatAbsoluteExpiry(item.finalizedAt * 1000)}`
          : "";
        statusBadge.textContent = `Revoked${when}`;
      } else if (effectiveStatus === "expired") {
        statusBadge.textContent = "Expired";
      } else {
        statusBadge.classList.add("status-active");
        const viewsLeft = item.viewsLeft ?? item.maxViews ?? 1;
        statusBadge.textContent = `Active (${viewsLeft} view${viewsLeft === 1 ? "" : "s"} left)`;
      }

      top.appendChild(title);
      top.appendChild(statusBadge);

      const meta = document.createElement("div");
      meta.className = "sent-secret-meta tabular-nums";
      const createdStr = item.createdAt ? new Date(item.createdAt).toLocaleString() : "";
      const attachNote = item.hasAttachment ? " | Files" : "";
      const receiptNote = item.statusToken ? " | Receipt enabled" : "";
      const remainingStr = Shared.formatRemainingTime
        ? Shared.formatRemainingTime(item.expiresAt || 0)
        : "";
      meta.textContent = `Created ${createdStr} | ${remainingStr}${attachNote}${receiptNote}`;

      const actions = document.createElement("div");
      actions.className = "sent-secret-actions";

      const isChecking = checkingIds.has(item.id);
      const isBurning = burningIds.has(item.id);

      const checkBtn = document.createElement("button");
      checkBtn.type = "button";
      checkBtn.className = "btn-mini";
      checkBtn.dataset.id = item.id;
      checkBtn.dataset.action = "check";
      checkBtn.disabled = isChecking || isBurning;
      if (!isChecking) checkBtn.appendChild(createIconEl("icon-refresh"));
      checkBtn.appendChild(document.createTextNode(isChecking ? "Checking..." : "Check Status"));
      checkBtn.addEventListener("click", async () => {
        if (checkingIds.has(item.id)) return;
        showTrackerError("");
        checkingIds.add(item.id);
        renderSentSecrets();
        try {
          if (item.statusToken) {
            const resp = await fetch(`/api/secrets/${encodeURIComponent(item.id)}/receipt`, {
              headers: { "X-BurnBin-Status-Token": item.statusToken },
            });
            if (resp.ok) {
              const receiptData = await resp.json();
              updateTrackedSecret(item.id, (latest) => {
                if (latest.status === "burned" || latest.status === "revoked") return null;
                if (receiptData.outcome === "consumed") {
                  return {
                    status: "burned",
                    viewsLeft: 0,
                    finalizedAt: receiptData.finalized_at || null,
                  };
                }
                if (receiptData.outcome === "revoked") {
                  return {
                    status: "revoked",
                    viewsLeft: 0,
                    finalizedAt: receiptData.finalized_at || null,
                  };
                }
                if (receiptData.outcome === "expired") {
                  return {
                    status: "expired",
                    viewsLeft: 0,
                    finalizedAt: receiptData.finalized_at || null,
                  };
                }
                return {
                  status: "active",
                  viewsLeft: receiptData.views_left ?? latest.viewsLeft,
                  expiresAt: receiptData.expires_at ? receiptData.expires_at * 1000 : latest.expiresAt,
                };
              });
            } else if (resp.status === 404) {
              updateTrackedSecret(item.id, (latest) => {
                if (latest.status === "revoked") return null;
                return { status: "burned", viewsLeft: 0 };
              });
            } else {
              const errData = await resp.json().catch(() => ({}));
              throw new Error(errData.error || `Server error (${resp.status})`);
            }
          } else {
            const resp = await fetch(`/api/secrets/${encodeURIComponent(item.id)}/meta`);
            if (resp.ok) {
              const metaData = await resp.json();
              updateTrackedSecret(item.id, (latest) => {
                // Prevent stale meta response from reverting burned/revoked state
                if (latest.status === "burned" || latest.status === "revoked") return null;
                if (metaData.views_left === 0) {
                  return { status: "burned", viewsLeft: 0 };
                }
                return {
                  status: "active",
                  viewsLeft: metaData.views_left,
                  expiresAt: (metaData.expires_at || 0) * 1000,
                };
              });
            } else if (resp.status === 404) {
              updateTrackedSecret(item.id, (latest) => {
                if (latest.status === "revoked") return null;
                return { status: "burned", viewsLeft: 0 };
              });
            } else {
              const errData = await resp.json().catch(() => ({}));
              throw new Error(errData.error || `Server error (${resp.status})`);
            }
          }
        } catch (err) {
          showTrackerError(`Could not check secret status: ${err.message}`);
        } finally {
          checkingIds.delete(item.id);
          renderSentSecrets();
        }
      });

      const burnBtn = document.createElement("button");
      burnBtn.type = "button";
      burnBtn.className = "btn-mini btn-danger-mini";
      burnBtn.dataset.id = item.id;
      burnBtn.dataset.action = "burn";
      if (!isBurning) burnBtn.appendChild(createIconEl("icon-flame"));
      burnBtn.appendChild(document.createTextNode(isBurning ? "Burning..." : "Burn Now"));
      // Never disable Burn Now solely due to client clock skew
      burnBtn.disabled =
        isBurning ||
        item.status === "burned" ||
        item.status === "revoked" ||
        !item.deleteToken;
      burnBtn.addEventListener("click", async () => {
        if (burningIds.has(item.id) || !item.deleteToken) return;
        showTrackerError("");
        burningIds.add(item.id);
        renderSentSecrets();
        try {
          const resp = await fetch(`/api/secrets/${encodeURIComponent(item.id)}`, {
            method: "DELETE",
            headers: { "X-BurnBin-Delete-Token": item.deleteToken },
          });
          if (resp.ok || resp.status === 404) {
            updateTrackedSecret(item.id, {
              status: resp.ok ? "revoked" : "burned",
              viewsLeft: 0,
              finalizedAt: Math.floor(Date.now() / 1000),
            });
          } else {
            const errData = await resp.json().catch(() => ({}));
            throw new Error(errData.error || `HTTP ${resp.status}`);
          }
        } catch (err) {
          showTrackerError(`Failed to burn secret: ${err.message}`);
        } finally {
          burningIds.delete(item.id);
          renderSentSecrets();
        }
      });

      const dismissBtn = document.createElement("button");
      dismissBtn.type = "button";
      dismissBtn.className = "btn-mini";
      dismissBtn.dataset.id = item.id;
      dismissBtn.dataset.action = "dismiss";
      dismissBtn.appendChild(createIconEl("icon-x"));
      dismissBtn.appendChild(document.createTextNode("Dismiss"));
      dismissBtn.addEventListener("click", () => removeTrackedSecret(item.id));

      actions.appendChild(checkBtn);
      actions.appendChild(burnBtn);
      actions.appendChild(dismissBtn);

      row.appendChild(top);
      row.appendChild(meta);
      row.appendChild(actions);
      sentSecretsList.appendChild(row);
    }

    if (focusId && focusAction) {
      const target = sentSecretsList.querySelector(
        `button[data-id="${CSS.escape(focusId)}"][data-action="${CSS.escape(focusAction)}"]`
      );
      if (target) target.focus();
    }
  }

  function renderShareQr() {
    if (!qrContainer) return;
    qrContainer.replaceChildren();
    showQrError("");
    if (!secretLinkInput.value || !window.BurnBinQR) {
      if (downloadQrBtn) downloadQrBtn.classList.add("is-hidden");
      return;
    }
    try {
      const svg = window.BurnBinQR.toSvgElement(secretLinkInput.value, 240);
      qrContainer.appendChild(svg);
      if (downloadQrBtn) downloadQrBtn.classList.remove("is-hidden");
    } catch (err) {
      if (downloadQrBtn) downloadQrBtn.classList.add("is-hidden");
      showQrError(`QR code unavailable: ${err.message || "URL exceeds QR capacity."}`);
      const msg = document.createElement("span");
      msg.className = "sent-secret-meta";
      msg.textContent = "QR code unavailable for this URL length.";
      qrContainer.appendChild(msg);
    }
  }

  function updateShareLinkDisplay() {
    if (!lastSecretId || !lastUrlKey) return;
    const splitParam = lastIsSplit ? "&split=1" : "";
    secretLinkInput.value = `${window.location.origin}/secret/${lastSecretId}#key=${lastUrlKey}${splitParam}`;
    renderShareQr();
  }

  if (secretText) {
    secretText.addEventListener("input", () => {
      if (charCount) charCount.textContent = secretText.value.length.toLocaleString();
      secretText.removeAttribute("aria-invalid");
      if (createErrorBanner && !createErrorBanner.classList.contains("is-hidden")) {
        clearCreateError();
      }
      updateInspector();
    });
  }

  if (generateSecretBtn && secretText) {
    generateSecretBtn.addEventListener("click", () => {
      clearCreateError();
      const length = pwLengthSelect ? parseInt(pwLengthSelect.value, 10) : 24;
      const includeSymbols = pwSymbolsToggle ? pwSymbolsToggle.checked : true;
      secretText.value = Shared.generateStrongPassword({ length, includeSymbols });
      if (charCount) charCount.textContent = secretText.value.length.toLocaleString();
      updateInspector();
      secretText.focus();
    });
  }

  passphraseToggle.addEventListener("change", () => {
    clearCreateError();
    if (passphraseToggle.checked) {
      passphraseWrapper.classList.remove("is-hidden");
      passphraseInput.focus();
    } else {
      passphraseWrapper.classList.add("is-hidden");
      passphraseInput.value = "";
      passphraseInput.type = "password";
      if (togglePassphraseBtn) {
        togglePassphraseBtn.textContent = "Show";
        togglePassphraseBtn.setAttribute("aria-pressed", "false");
      }
      updateStrengthMeter();
    }
  });

  passphraseInput.addEventListener("input", () => {
    passphraseInput.removeAttribute("aria-invalid");
    if (createErrorBanner && !createErrorBanner.classList.contains("is-hidden")) {
      clearCreateError();
    }
    updateStrengthMeter();
  });

  if (generatePassphraseBtn) {
    generatePassphraseBtn.addEventListener("click", () => {
      clearCreateError();
      passphraseInput.value = Shared.generateShareablePassphrase();
      passphraseInput.type = "text";
      if (togglePassphraseBtn) {
        togglePassphraseBtn.textContent = "Hide";
        togglePassphraseBtn.setAttribute("aria-pressed", "true");
      }
      updateStrengthMeter();
      passphraseInput.focus();
    });
  }

  function wipeFormInputsImmediately() {
    if (secretText) secretText.value = "";
    if (charCount) charCount.textContent = "0";
    if (credUrl) credUrl.value = "";
    if (credUsername) credUsername.value = "";
    if (credPassword) {
      credPassword.value = "";
      credPassword.type = "password";
    }
    if (toggleCredPwBtn) {
      toggleCredPwBtn.textContent = "Show";
      toggleCredPwBtn.setAttribute("aria-pressed", "false");
    }
    if (credNotes) credNotes.value = "";
    if (wifiSsid) wifiSsid.value = "";
    if (wifiPassword) {
      wifiPassword.value = "";
      wifiPassword.type = "password";
    }
    if (toggleWifiPwBtn) {
      toggleWifiPwBtn.textContent = "Show";
      toggleWifiPwBtn.setAttribute("aria-pressed", "false");
    }
    if (wifiHidden) wifiHidden.checked = false;
    clearAttachments();
    if (secretLabelInput) secretLabelInput.value = "";
    passphraseInput.value = "";
    passphraseInput.type = "password";
    if (togglePassphraseBtn) {
      togglePassphraseBtn.textContent = "Show";
      togglePassphraseBtn.setAttribute("aria-pressed", "false");
    }
    updateStrengthMeter();
    passphraseToggle.checked = false;
    passphraseWrapper.classList.add("is-hidden");
    updateSecuritySummaryBadge();
    if (qrContainer) qrContainer.replaceChildren();
    updateInspector();
  }

  function stageLabel(stage) {
    switch (stage) {
      case "compressing":
        return { text: "Compressing payload…", pct: 20 };
      case "deriving":
        return { text: "Deriving key (PBKDF2)…", pct: 45 };
      case "encrypting":
        return { text: "Encrypting locally…", pct: 65 };
      default:
        return { text: "Processing locally…", pct: 35 };
    }
  }

  async function encryptPayloadWithWorkerOrFallback(text, filesPayload, options, passphrase) {
    if (window.SecretCrypto && typeof window.SecretCrypto.runInWorker === "function") {
      return await window.SecretCrypto.runInWorker(
        "encryptPayload",
        { text, files: filesPayload, options, passphrase },
        (stage) => {
          const info = stageLabel(stage);
          setCreateProgress(true, info.text, info.pct);
        }
      );
    }
    setCreateProgress(true, "Compressing payload…", 25);
    const payloadBytes = await window.SecretCrypto.encodePayload(text, filesPayload, options);
    setCreateProgress(true, passphrase ? "Deriving key & encrypting…" : "Encrypting locally…", 60);
    return await window.SecretCrypto.encryptBytes(payloadBytes, passphrase);
  }

  // Create Secret Submit
  secretForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    clearCreateError();

    const tpl = buildTemplatePayloadInput();
    if (!tpl.hasContent && selectedFiles.length === 0) {
      showCreateError("Please enter secret content or attach an encrypted file.", tpl.focusTarget);
      return;
    }

    const passphrase = passphraseToggle.checked ? passphraseInput.value.trim() : null;
    if (passphraseToggle.checked && !passphrase) {
      showCreateError(
        "Please enter a passphrase or uncheck passphrase protection.",
        passphraseInput
      );
      return;
    }

    const ttlSeconds = parseInt(ttlSelect.value, 10);
    const maxViews = parseInt(viewsSelect.value, 10);
    const localLabel = secretLabelInput ? secretLabelInput.value.trim() : "";
    const wantSplit = Boolean(splitSecretToggle && splitSecretToggle.checked);
    const wantReceipt = Boolean(receiptToggle && receiptToggle.checked);
    const hadAttachments = selectedFiles.length > 0;

    submitBtn.disabled = true;
    if (submitBtnText) submitBtnText.textContent = "Encrypting locally…";
    setCreateProgress(true, "Reading files…", 10);

    try {
      let filesPayload = null;
      if (selectedFiles.length > 0) {
        filesPayload = [];
        for (const f of selectedFiles) {
          const buffer = await f.arrayBuffer();
          filesPayload.push({
            name: f.name || "attachment.bin",
            mime: f.type || "application/octet-stream",
            size: buffer.byteLength,
            bytes: new Uint8Array(buffer),
          });
        }
      }

      const rawFileTotal = filesPayload ? filesPayload.reduce((s, f) => s + f.size, 0) : 0;
      const payloadBytes = await window.SecretCrypto.encodePayload(
        tpl.rawText,
        filesPayload,
        { kind: tpl.kind, fields: tpl.fields }
      );
      const estimatedCipherChars = Math.ceil((payloadBytes.byteLength + 64) * 4 / 3);
      const singleLimitChars = (serverConfig.max_ciphertext_chars || 2000000) - 1024;
      const useChunked =
        estimatedCipherChars > singleLimitChars ||
        rawFileTotal > (serverConfig.max_attachment_bytes || 1048576);

      let encrypted = null;
      let result = null;

      if (!useChunked) {
        payloadBytes.fill(0);
        encrypted = await encryptPayloadWithWorkerOrFallback(
          tpl.rawText,
          filesPayload,
          { kind: tpl.kind, fields: tpl.fields },
          passphrase
        );
        setCreateProgress(true, "Uploading to vault…", 85);
        if (submitBtnText) submitBtnText.textContent = "Uploading to vault…";

        const response = await fetch("/api/secrets", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ciphertext: encrypted.ciphertext,
            iv: encrypted.iv,
            salt: encrypted.salt,
            max_views: maxViews,
            ttl_seconds: ttlSeconds,
            receipt: wantReceipt,
          }),
        });
        if (!response.ok) {
          const errData = await response.json().catch(() => ({}));
          throw new Error(errData.error || `Server error (${response.status})`);
        }
        result = await response.json();
      } else {
        if (!serverConfig.features || !serverConfig.features.chunked_uploads) {
          payloadBytes.fill(0);
          throw new Error("Encrypted payload exceeds the single-request limit on this server.");
        }
        const chunkSize = serverConfig.chunk_size_bytes || (512 * 1024);
        const totalChunks = Math.ceil(payloadBytes.byteLength / chunkSize);
        if (totalChunks < 1 || totalChunks > 50 || payloadBytes.byteLength > getMaxAttachmentLimitBytes()) {
          payloadBytes.fill(0);
          throw new Error(`Payload exceeds maximum chunked limit (${formatBytes(getMaxAttachmentLimitBytes())}).`);
        }

        const chunkKeyBytes = window.crypto.getRandomValues(new Uint8Array(32));
        const chunkSaltBytes = window.crypto.getRandomValues(new Uint8Array(16));

        try {
          const manifestJson = JSON.stringify({
            chunked: true,
            format: "bb3",
            chunk_key: window.SecretCrypto.buf2hex(chunkKeyBytes),
            chunk_salt: window.SecretCrypto.buf2hex(chunkSaltBytes),
            total_chunks: totalChunks,
            total_bytes: payloadBytes.byteLength,
          });
          setCreateProgress(true, "Encrypting chunk manifest…", 20);
          encrypted = await window.SecretCrypto.encrypt(manifestJson, passphrase);

          setCreateProgress(true, "Initializing chunked upload…", 25);
          if (submitBtnText) submitBtnText.textContent = "Uploading chunks…";
          const initResp = await fetch("/api/secrets/chunked/init", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              ciphertext: encrypted.ciphertext,
              iv: encrypted.iv,
              salt: encrypted.salt,
              max_views: maxViews,
              ttl_seconds: ttlSeconds,
              total_chunks: totalChunks,
              receipt: wantReceipt,
            }),
          });
          if (!initResp.ok) {
            const errData = await initResp.json().catch(() => ({}));
            throw new Error(errData.error || `Chunk init failed (${initResp.status})`);
          }
          const initData = await initResp.json();
          const uploadToken = initData.upload_token;

          for (let idx = 0; idx < totalChunks; idx++) {
            const start = idx * chunkSize;
            const end = Math.min(start + chunkSize, payloadBytes.byteLength);
            const slice = payloadBytes.subarray(start, end);
            const pct = Math.round(30 + ((idx + 1) / totalChunks) * 60);
            setCreateProgress(true, `Encrypting & uploading chunk ${idx + 1} of ${totalChunks}…`, pct);
            const encChunk = await window.SecretCrypto.encryptChunk(
              slice,
              chunkKeyBytes,
              chunkSaltBytes,
              idx,
              totalChunks
            );
            const putResp = await fetch(`/api/secrets/${encodeURIComponent(initData.id)}/chunks/${idx}`, {
              method: "PUT",
              headers: {
                "Content-Type": "application/json",
                "X-BurnBin-Upload-Token": uploadToken,
              },
              body: JSON.stringify({
                ciphertext: encChunk.ciphertext,
                iv: encChunk.iv,
              }),
            });
            if (!putResp.ok) {
              const errData = await putResp.json().catch(() => ({}));
              throw new Error(errData.error || `Chunk ${idx + 1} upload failed (${putResp.status})`);
            }
          }

          setCreateProgress(true, "Finalizing secret…", 95);
          const finResp = await fetch(`/api/secrets/${encodeURIComponent(initData.id)}/finalize`, {
            method: "POST",
            headers: { "X-BurnBin-Upload-Token": uploadToken },
          });
          if (!finResp.ok) {
            const errData = await finResp.json().catch(() => ({}));
            throw new Error(errData.error || `Finalize failed (${finResp.status})`);
          }
          const finData = await finResp.json();
          result = {
            id: initData.id,
            expires_at: finData.expires_at || initData.expires_at,
            max_views: finData.max_views || initData.max_views || maxViews,
            delete_token: initData.delete_token,
            status_token: initData.status_token || "",
          };
        } finally {
          chunkKeyBytes.fill(0);
          chunkSaltBytes.fill(0);
          payloadBytes.fill(0);
        }
      }

      if (filesPayload) {
        for (const f of filesPayload) {
          if (f.bytes) f.bytes.fill(0);
        }
      }

      lastSecretId = result.id;
      lastMaxViews = result.max_views || maxViews;
      lastRequiredPassphrase = Boolean(passphrase);

      if (wantSplit) {
        const splitRes = window.SecretCrypto.splitKey(encrypted.urlKey);
        lastUrlKey = splitRes.shareA || splitRes.shareAHex || splitRes[0];
        lastShareB = splitRes.shareB || splitRes.shareBHex || splitRes[1];
        lastIsSplit = true;
      } else {
        lastUrlKey = encrypted.urlKey;
        lastShareB = null;
        lastIsSplit = false;
      }

      const expiresAtMs = (result.expires_at || (Math.floor(Date.now() / 1000) + ttlSeconds)) * 1000;
      if (resultExpiry && Shared.formatAbsoluteExpiry) {
        resultExpiry.textContent = `Expires ${Shared.formatAbsoluteExpiry(expiresAtMs)}`;
        resultExpiry.classList.remove("is-hidden");
      }

      addTrackedSecret({
        id: result.id,
        label: localLabel,
        createdAt: Date.now(),
        expiresAt: expiresAtMs,
        maxViews: lastMaxViews,
        viewsLeft: lastMaxViews,
        deleteToken: result.delete_token || "",
        statusToken: result.status_token || "",
        hasAttachment: hadAttachments,
        status: "active",
      });

      // Immediately wipe secret plaintext, passphrase, files, and DOM form state
      wipeFormInputsImmediately();

      if (resultSplitCard && resultShareBValue) {
        if (lastIsSplit && lastShareB) {
          resultShareBValue.textContent = typeof window.SecretCrypto.formatKeyShare === "function"
            ? window.SecretCrypto.formatKeyShare(lastShareB)
            : lastShareB;
          resultSplitCard.classList.remove("is-hidden");
        } else {
          resultShareBValue.textContent = "";
          resultSplitCard.classList.add("is-hidden");
        }
      }

      if (qrDetails) qrDetails.open = false;
      if (webShareBtn) {
        webShareBtn.classList.toggle("is-hidden", typeof navigator.share !== "function");
      }

      updateShareLinkDisplay();
      createCard.classList.add("is-hidden");
      resultCard.classList.remove("is-hidden");
      if (resultHeading) resultHeading.focus();
      secretLinkInput.select();
    } catch (err) {
      showCreateError(`Failed to create secret: ${err.message}`);
    } finally {
      setCreateProgress(false);
      submitBtn.disabled = false;
      if (submitBtnText) submitBtnText.textContent = "Encrypt & Create Link";
    }
  });

  // Result Card Actions
  if (copyBtn) {
    copyBtn.addEventListener("click", () => {
      Shared.copyTextWithFeedback(secretLinkInput.value, copyBtn, copyText, "Copy");
    });
  }

  if (copyNoteBtn) {
    copyNoteBtn.addEventListener("click", () => {
      const viewsNote = lastMaxViews === 1
        ? "This secret self-destructs after 1 view."
        : `This secret self-destructs after ${lastMaxViews} views.`;
      const passNote = lastRequiredPassphrase
        ? "\nA separate passphrase is required to unlock it."
        : "";
      const splitNote = lastIsSplit
        ? "\n2-Channel Split-Secret is enabled — I will send Share B separately."
        : "";
      const message =
        `I shared an end-to-end encrypted secret with you via BurnBin.\n` +
        `${viewsNote}${passNote}${splitNote}\n` +
        `${secretLinkInput.value}`;
      Shared.copyTextWithFeedback(message, copyNoteBtn, copyNoteText || copyNoteBtn, "Copy + Note");
    });
  }

  if (webShareBtn) {
    webShareBtn.addEventListener("click", async () => {
      if (typeof navigator.share !== "function" || !secretLinkInput.value) return;
      try {
        await navigator.share({
          title: "BurnBin Encrypted Secret",
          text: "Self-destructing zero-knowledge secret:",
          url: secretLinkInput.value,
        });
      } catch (_) {}
    });
  }

  if (copyShareBBtn) {
    copyShareBBtn.addEventListener("click", () => {
      const shareText = resultShareBValue ? resultShareBValue.textContent : "";
      if (!shareText) return;
      Shared.copyTextWithFeedback(shareText, copyShareBBtn, copyShareBText, "Copy Share B");
    });
  }

  if (downloadQrBtn) {
    downloadQrBtn.addEventListener("click", () => {
      showQrError("");
      if (!secretLinkInput.value || !window.BurnBinQR) return;
      try {
        const pngUrl = window.BurnBinQR.toPngDataUrl(secretLinkInput.value, 6);
        const link = document.createElement("a");
        link.href = pngUrl;
        link.download = `burnbin-${lastSecretId || "secret"}.png`;
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
      } catch (err) {
        showQrError(`Failed to export QR PNG: ${err.message}`);
      }
    });
  }

  if (newSecretBtn) {
    newSecretBtn.addEventListener("click", () => {
      lastSecretId = null;
      lastUrlKey = null;
      lastShareB = null;
      lastIsSplit = false;
      secretLinkInput.value = "";
      clearCreateError();
      showQrError("");
      wipeFormInputsImmediately();
      if (resultSplitCard) resultSplitCard.classList.add("is-hidden");
      if (resultShareBValue) resultShareBValue.textContent = "";
      if (resultExpiry) resultExpiry.classList.add("is-hidden");
      resultCard.classList.add("is-hidden");
      createCard.classList.remove("is-hidden");
      if (secretText && !textTemplateGroup.classList.contains("is-hidden")) {
        secretText.focus();
      } else if (templateSelect) {
        templateSelect.focus();
      }
    });
  }

  // TAB 2: PWA Reveal Tab
  const homeRevealController = RevealUI
    ? RevealUI.bindRevealController({
        loadingCard: document.getElementById("home-loading-card"),
        loadingHeading: document.getElementById("home-loading-heading"),
        clearedCard: document.getElementById("home-cleared-card"),
        clearedHeading: document.getElementById("home-cleared-heading"),
        clearedReason: document.getElementById("home-cleared-reason"),
        errorCard: document.getElementById("home-error-card"),
        errorHeading: document.getElementById("home-error-heading"),
        errorMessage: document.getElementById("home-error-message"),
        preRevealCard: document.getElementById("home-pre-reveal-card"),
        preRevealHeading: document.getElementById("home-pre-reveal-heading"),
        preRevealExpiry: document.getElementById("home-pre-reveal-expiry"),
        destructDetail: document.getElementById("home-destruct-detail"),
        queryKeyWarning: document.getElementById("home-query-key-warning"),
        manualKeyContainer: document.getElementById("home-manual-key-container"),
        manualKeyInput: document.getElementById("home-manual-key-input"),
        keyError: document.getElementById("home-key-error"),
        splitShareBContainer: document.getElementById("home-split-share-b-container"),
        splitShareBInput: document.getElementById("home-split-share-b-input"),
        splitShareBError: document.getElementById("home-split-share-b-error"),
        passphraseContainer: document.getElementById("home-passphrase-container"),
        decryptPassphrase: document.getElementById("home-decrypt-passphrase"),
        togglePassphraseBtn: document.getElementById("home-toggle-passphrase-btn"),
        passphraseError: document.getElementById("home-passphrase-error"),
        progressBox: document.getElementById("home-reveal-progress-box"),
        progressLabel: document.getElementById("home-reveal-progress-label"),
        progressBar: document.getElementById("home-reveal-progress-bar"),
        revealBtn: document.getElementById("home-reveal-btn"),
        revealBtnText: document.getElementById("home-reveal-btn-text"),
        revealedCard: document.getElementById("home-revealed-card"),
        revealedHeading: document.getElementById("home-revealed-heading"),
        statusStamp: document.getElementById("home-status-stamp"),
        destructionText: document.getElementById("home-destruction-text"),
        curtainHoldBtn: document.getElementById("home-curtain-hold-btn"),
        curtainToggleBtn: document.getElementById("home-curtain-toggle-btn"),
        curtainOverlayBtn: document.getElementById("home-curtain-overlay-btn"),
        curtainedWrapper: document.getElementById("home-curtained-wrapper"),
        revealedSecretBody: document.getElementById("home-revealed-secret-body"),
        curtainOverlay: document.getElementById("home-curtain-overlay"),
        autoWipeSelect: document.getElementById("home-auto-wipe-select"),
        autoWipeCountdown: document.getElementById("home-auto-wipe-countdown"),
        wipeOnHideToggle: document.getElementById("home-wipe-on-hide-toggle"),
        secretContent: document.getElementById("home-secret-content"),
        structuredRevealContainer: document.getElementById("home-structured-reveal-container"),
        attachmentsContainer: document.getElementById("home-attachments-container"),
        copySecretBtn: document.getElementById("home-copy-secret-btn"),
        copySecretText: document.getElementById("home-copy-secret-text"),
        clearSecretBtn: document.getElementById("home-clear-secret-btn"),
        clipboardStatusRow: document.getElementById("home-clipboard-status-row"),
        clipboardCountdown: document.getElementById("home-clipboard-countdown"),
        clearClipboardBtn: document.getElementById("home-clear-clipboard-btn"),
        clipboardTrackFill: document.getElementById("home-clipboard-track-fill"),
        clipboardAnnounce: document.getElementById("home-clipboard-announce"),
      })
    : null;

  const homeRevealLookupForm = document.getElementById("home-reveal-lookup-form");
  const pwaRevealLinkInput = document.getElementById("pwa-reveal-link-input");
  const pwaRevealLookupError = document.getElementById("pwa-reveal-lookup-error");

  if (homeRevealLookupForm && pwaRevealLinkInput && homeRevealController) {
    pwaRevealLinkInput.addEventListener("input", () => {
      if (pwaRevealLookupError) pwaRevealLookupError.classList.add("is-hidden");
      pwaRevealLinkInput.removeAttribute("aria-invalid");
    });

    homeRevealLookupForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (pwaRevealLookupError) pwaRevealLookupError.classList.add("is-hidden");
      const parsed = RevealUI.parseSecretLinkInput(pwaRevealLinkInput.value);
      if (!parsed.secretId || !RevealUI.SECRET_ID_REGEX.test(parsed.secretId)) {
        if (pwaRevealLookupError) {
          pwaRevealLookupError.textContent = "Please paste a valid BurnBin secret link or 12–64 character secret ID.";
          pwaRevealLookupError.classList.remove("is-hidden");
        }
        pwaRevealLinkInput.setAttribute("aria-invalid", "true");
        pwaRevealLinkInput.focus();
        return;
      }
      pwaRevealLinkInput.value = "";
      await homeRevealController.loadSecret(parsed);
    });
  }

  // TAB 3: Dead-Drop Requests
  const dropForm = document.getElementById("drop-form");
  const dropLabelInput = document.getElementById("drop-label");
  const dropTtlSelect = document.getElementById("drop-ttl-select");
  const dropCreateError = document.getElementById("drop-create-error");
  const createDropBtn = document.getElementById("create-drop-btn");
  const createDropBtnText = document.getElementById("create-drop-btn-text");
  const dropCreateCard = document.getElementById("drop-create-card");
  const dropResultCard = document.getElementById("drop-result-card");
  const dropResultHeading = document.getElementById("drop-result-heading");
  const dropResultExpiry = document.getElementById("drop-result-expiry");
  const dropResultFingerprint = document.getElementById("drop-result-fingerprint");
  const dropLinkInput = document.getElementById("drop-link-input");
  const copyDropLinkBtn = document.getElementById("copy-drop-link-btn");
  const copyDropLinkText = document.getElementById("copy-drop-link-text");
  const webShareDropBtn = document.getElementById("web-share-drop-btn");
  const dropQrError = document.getElementById("drop-qr-error");
  const dropQrContainer = document.getElementById("drop-qr-container");
  const newDropBtn = document.getElementById("new-drop-btn");

  const dropsCount = document.getElementById("drops-count");
  const dropsList = document.getElementById("drops-list");
  const dropsTrackerError = document.getElementById("drops-tracker-error");
  const clearAllDropsBtn = document.getElementById("clear-all-drops-btn");

  const checkingDrops = new Set();
  const burningDrops = new Set();

  function showDropCreateError(msg) {
    if (!dropCreateError) return;
    if (msg) {
      dropCreateError.textContent = msg;
      dropCreateError.classList.remove("is-hidden");
    } else {
      dropCreateError.textContent = "";
      dropCreateError.classList.add("is-hidden");
    }
  }

  function showDropsTrackerError(msg) {
    if (!dropsTrackerError) return;
    if (msg) {
      dropsTrackerError.textContent = msg;
      dropsTrackerError.classList.remove("is-hidden");
    } else {
      dropsTrackerError.textContent = "";
      dropsTrackerError.classList.add("is-hidden");
    }
  }

  function formatFingerprint(hex) {
    return String(hex || "").toUpperCase().replace(/(.{4})(?=.)/g, "$1 ");
  }

  function sanitizeDropEntry(item) {
    const copy = { ...item };
    if (copy.status === "consumed" || copy.status === "revoked") {
      delete copy.privB64u;
      delete copy.readToken;
    }
    return copy;
  }

  function loadTrackedDrops() {
    try {
      const raw = localStorage.getItem(DROPS_STORAGE_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      const now = Date.now();
      let mutated = false;
      const kept = [];
      for (const item of parsed) {
        if (!item || !item.id || (item.expiresAt || 0) <= now) {
          mutated = true;
          continue;
        }
        kept.push(sanitizeDropEntry(item));
      }
      if (mutated) saveTrackedDrops(kept);
      return kept;
    } catch (_) {
      return [];
    }
  }

  function saveTrackedDrops(items) {
    try {
      localStorage.setItem(
        DROPS_STORAGE_KEY,
        JSON.stringify(items.slice(0, MAX_DROP_ITEMS).map(sanitizeDropEntry))
      );
    } catch (_) {}
  }

  function addTrackedDrop(entry) {
    const items = loadTrackedDrops().filter((d) => d.id !== entry.id);
    items.unshift(sanitizeDropEntry(entry));
    saveTrackedDrops(items);
    renderDrops();
  }

  function updateTrackedDrop(id, patch) {
    const items = loadTrackedDrops().map((d) => {
      if (d.id !== id) return d;
      return sanitizeDropEntry({ ...d, ...patch });
    });
    saveTrackedDrops(items);
    renderDrops();
  }

  function removeTrackedDrop(id) {
    const items = loadTrackedDrops().filter((d) => d.id !== id);
    saveTrackedDrops(items);
    renderDrops();
  }

  if (clearAllDropsBtn) {
    clearAllDropsBtn.addEventListener("click", () => {
      showDropsTrackerError("");
      try {
        localStorage.removeItem(DROPS_STORAGE_KEY);
      } catch (_) {}
      renderDrops();
    });
  }

  function renderDrops() {
    if (!dropsList || !dropsCount) return;

    const active = document.activeElement;
    const focusId = active && active.dataset ? active.dataset.id : null;
    const focusAction = active && active.dataset ? active.dataset.action : null;

    const items = loadTrackedDrops();
    dropsCount.textContent = String(items.length);
    updateActivityBadge();
    dropsList.replaceChildren();

    if (items.length === 0) {
      const empty = document.createElement("p");
      empty.className = "sent-secret-meta";
      empty.textContent = "No secret requests stored on this browser.";
      dropsList.appendChild(empty);
      return;
    }

    for (const drop of items) {
      const row = document.createElement("div");
      row.className = "sent-secret-item";

      const top = document.createElement("div");
      top.className = "sent-secret-top";

      const title = document.createElement("span");
      title.className = "sent-secret-title";
      title.textContent = drop.label ? `${drop.label} (${drop.id})` : `Request #${drop.id}`;

      const badge = document.createElement("span");
      badge.className = "sent-secret-status tabular-nums";
      if (drop.status === "consumed") {
        badge.classList.add("status-burned");
        badge.textContent = "Decrypted & Burned";
      } else if (drop.status === "revoked") {
        badge.classList.add("status-revoked");
        badge.textContent = "Revoked";
      } else if (drop.status === "filled") {
        badge.classList.add("status-filled");
        badge.textContent = "Submission Ready";
      } else {
        badge.classList.add("status-active");
        badge.textContent = "Open (Awaiting Sender)";
      }

      top.appendChild(title);
      top.appendChild(badge);

      const meta = document.createElement("div");
      meta.className = "sent-secret-meta tabular-nums";
      const remaining = Shared.formatRemainingTime ? Shared.formatRemainingTime(drop.expiresAt || 0) : "";
      meta.textContent = `Key ${(drop.pubFingerprint || "").slice(0, 16)}... | ${remaining}`;

      const actions = document.createElement("div");
      actions.className = "sent-secret-actions";

      const isChecking = checkingDrops.has(drop.id);
      const isBurning = burningDrops.has(drop.id);

      const checkBtn = document.createElement("button");
      checkBtn.type = "button";
      checkBtn.className = "btn-mini";
      checkBtn.dataset.id = drop.id;
      checkBtn.dataset.action = "drop-check";
      checkBtn.disabled = isChecking || isBurning || drop.status === "consumed" || drop.status === "revoked";
      if (!isChecking) checkBtn.appendChild(createIconEl("icon-refresh"));
      checkBtn.appendChild(document.createTextNode(isChecking ? "Checking..." : "Check Status"));
      checkBtn.addEventListener("click", async () => {
        showDropsTrackerError("");
        checkingDrops.add(drop.id);
        renderDrops();
        try {
          const resp = await fetch(`/api/drops/${encodeURIComponent(drop.id)}/meta`);
          if (resp.ok) {
            const m = await resp.json();
            updateTrackedDrop(drop.id, {
              status: m.status === "filled" ? "filled" : "open",
              expiresAt: m.expires_at ? m.expires_at * 1000 : drop.expiresAt,
            });
          } else if (resp.status === 404) {
            updateTrackedDrop(drop.id, { status: "consumed" });
          } else {
            const errData = await resp.json().catch(() => ({}));
            throw new Error(errData.error || `HTTP ${resp.status}`);
          }
        } catch (err) {
          showDropsTrackerError(`Failed to check Dead-Drop: ${err.message}`);
        } finally {
          checkingDrops.delete(drop.id);
          renderDrops();
        }
      });

      if (drop.status === "filled" && drop.privB64u && drop.readToken && homeRevealController) {
        const decryptBtn = document.createElement("button");
        decryptBtn.type = "button";
        decryptBtn.className = "btn-mini";
        decryptBtn.dataset.id = drop.id;
        decryptBtn.dataset.action = "drop-decrypt";
        decryptBtn.appendChild(createIconEl("icon-unlock"));
        decryptBtn.appendChild(document.createTextNode("Decrypt & Burn"));
        decryptBtn.addEventListener("click", async () => {
          showDropsTrackerError("");
          try {
            const resp = await fetch(`/api/drops/${encodeURIComponent(drop.id)}/consume`, {
              method: "POST",
              headers: { "X-BurnBin-Read-Token": drop.readToken },
            });
            if (!resp.ok) {
              const errData = await resp.json().catch(() => ({}));
              throw new Error(errData.error || `HTTP ${resp.status}`);
            }
            const data = await resp.json();
            const plainBytes = await window.SecretCrypto.decryptFromDrop(
              data.ciphertext,
              data.iv,
              data.ephemeral_pub,
              drop.id,
              drop.privB64u,
              drop.pubB64u
            );
            const decoded = await window.SecretCrypto.decodePayload(plainBytes);
            plainBytes.fill(0);

            updateTrackedDrop(drop.id, { status: "consumed" });
            closeActivityDrawer();
            const revealTabBtn = document.getElementById("tab-reveal-btn");
            if (revealTabBtn) activateTab(revealTabBtn);
            homeRevealController.showRevealedPayload(decoded, { isDeadDrop: true });
          } catch (err) {
            showDropsTrackerError(`Could not decrypt request: ${err.message}`);
          }
        });
        actions.appendChild(decryptBtn);
      }

      const revokeBtn = document.createElement("button");
      revokeBtn.type = "button";
      revokeBtn.className = "btn-mini btn-danger-mini";
      revokeBtn.dataset.id = drop.id;
      revokeBtn.dataset.action = "drop-revoke";
      if (!isBurning) revokeBtn.appendChild(createIconEl("icon-flame"));
      revokeBtn.appendChild(document.createTextNode(isBurning ? "Revoking..." : "Revoke"));
      revokeBtn.disabled = isBurning || !drop.readToken || drop.status === "consumed" || drop.status === "revoked";
      revokeBtn.addEventListener("click", async () => {
        showDropsTrackerError("");
        burningDrops.add(drop.id);
        renderDrops();
        try {
          const resp = await fetch(`/api/drops/${encodeURIComponent(drop.id)}`, {
            method: "DELETE",
            headers: { "X-BurnBin-Read-Token": drop.readToken },
          });
          if (resp.ok || resp.status === 404) {
            updateTrackedDrop(drop.id, { status: "revoked" });
          } else {
            const errData = await resp.json().catch(() => ({}));
            throw new Error(errData.error || `HTTP ${resp.status}`);
          }
        } catch (err) {
          showDropsTrackerError(`Failed to revoke request: ${err.message}`);
        } finally {
          burningDrops.delete(drop.id);
          renderDrops();
        }
      });

      const dismissBtn = document.createElement("button");
      dismissBtn.type = "button";
      dismissBtn.className = "btn-mini";
      dismissBtn.dataset.id = drop.id;
      dismissBtn.dataset.action = "drop-dismiss";
      dismissBtn.appendChild(createIconEl("icon-x"));
      dismissBtn.appendChild(document.createTextNode("Dismiss"));
      dismissBtn.addEventListener("click", () => removeTrackedDrop(drop.id));

      actions.appendChild(checkBtn);
      actions.appendChild(revokeBtn);
      actions.appendChild(dismissBtn);

      row.appendChild(top);
      row.appendChild(meta);
      row.appendChild(actions);
      dropsList.appendChild(row);
    }

    if (focusId && focusAction) {
      const target = dropsList.querySelector(
        `button[data-id="${CSS.escape(focusId)}"][data-action="${CSS.escape(focusAction)}"]`
      );
      if (target) target.focus();
    }
  }

  if (dropForm) {
    dropForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      showDropCreateError("");
      if (!window.SecretCrypto || typeof window.SecretCrypto.generateDropKeyPair !== "function") {
        showDropCreateError("Dead-Drop cryptography is unavailable in this browser.");
        return;
      }

      const ttlSeconds = parseInt(dropTtlSelect ? dropTtlSelect.value : "3600", 10);
      const label = dropLabelInput ? dropLabelInput.value.trim() : "";

      if (createDropBtn) createDropBtn.disabled = true;
      if (createDropBtnText) createDropBtnText.textContent = "Generating encryption keys...";

      try {
        const kp = await window.SecretCrypto.generateDropKeyPair();
        const pubB64u = kp.publicKeyB64u || kp.publicKey || kp.pub;
        const privB64u = kp.privateKeyB64u || kp.privateKey || kp.priv;
        const pubFingerprint = kp.pubFingerprint || kp.fingerprint || await window.SecretCrypto.computePubFingerprint(pubB64u);

        if (createDropBtnText) createDropBtnText.textContent = "Registering request...";
        const resp = await fetch("/api/drops", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            pub_fingerprint: pubFingerprint,
            ttl_seconds: ttlSeconds,
          }),
        });
        if (!resp.ok) {
          const errData = await resp.json().catch(() => ({}));
          throw new Error(errData.error || `Server error (${resp.status})`);
        }
        const created = await resp.json();
        const expiresAtMs = (created.expires_at || (Math.floor(Date.now() / 1000) + ttlSeconds)) * 1000;

        addTrackedDrop({
          id: created.id,
          label,
          pubB64u,
          privB64u,
          readToken: created.read_token,
          pubFingerprint,
          createdAt: Date.now(),
          expiresAt: expiresAtMs,
          status: "open",
        });

        if (dropLabelInput) dropLabelInput.value = "";
        if (dropResultFingerprint) {
          dropResultFingerprint.textContent = formatFingerprint(pubFingerprint);
        }
        if (dropResultExpiry && Shared.formatAbsoluteExpiry) {
          dropResultExpiry.textContent = `Expires ${Shared.formatAbsoluteExpiry(expiresAtMs)}`;
          dropResultExpiry.classList.remove("is-hidden");
        }
        const shareUrl = `${window.location.origin}/drop/${created.id}#pub=${encodeURIComponent(pubB64u)}&wt=${encodeURIComponent(created.write_token)}`;
        if (dropLinkInput) dropLinkInput.value = shareUrl;
        if (webShareDropBtn) {
          webShareDropBtn.classList.toggle("is-hidden", typeof navigator.share !== "function");
        }

        if (dropQrContainer && window.BurnBinQR) {
          dropQrContainer.replaceChildren();
          if (dropQrError) dropQrError.classList.add("is-hidden");
          try {
            dropQrContainer.appendChild(window.BurnBinQR.toSvgElement(shareUrl, 240));
          } catch (qrErr) {
            if (dropQrError) {
              dropQrError.textContent = `QR code unavailable: ${qrErr.message}`;
              dropQrError.classList.remove("is-hidden");
            }
          }
        }

        if (dropCreateCard) dropCreateCard.classList.add("is-hidden");
        if (dropResultCard) dropResultCard.classList.remove("is-hidden");
        if (dropResultHeading) dropResultHeading.focus();
      } catch (err) {
        showDropCreateError(`Failed to create request link: ${err.message}`);
      } finally {
        if (createDropBtn) createDropBtn.disabled = false;
        if (createDropBtnText) createDropBtnText.textContent = "Generate Request Link";
      }
    });
  }

  if (copyDropLinkBtn && dropLinkInput) {
    copyDropLinkBtn.addEventListener("click", () => {
      Shared.copyTextWithFeedback(dropLinkInput.value, copyDropLinkBtn, copyDropLinkText, "Copy");
    });
  }

  if (webShareDropBtn && dropLinkInput) {
    webShareDropBtn.addEventListener("click", async () => {
      if (typeof navigator.share !== "function" || !dropLinkInput.value) return;
      try {
        await navigator.share({
          title: "BurnBin Secret Request",
          text: "Use this one-time encrypted link to send me a secret:",
          url: dropLinkInput.value,
        });
      } catch (_) {}
    });
  }

  if (newDropBtn) {
    newDropBtn.addEventListener("click", () => {
      if (dropLinkInput) dropLinkInput.value = "";
      if (dropQrContainer) dropQrContainer.replaceChildren();
      if (dropResultCard) dropResultCard.classList.add("is-hidden");
      if (dropCreateCard) dropCreateCard.classList.remove("is-hidden");
      if (dropLabelInput) dropLabelInput.focus();
    });
  }

  initCreateShellHelpers();
  loadServerConfig();
  updateTemplateVisibility();
  renderSentSecrets();
  renderDrops();
});
