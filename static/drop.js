(function () {
  "use strict";

  const Shared = window.BurnBinShared || {};
  const DROP_ID_REGEX = /^[A-Za-z0-9_-]{12,64}$/;

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  }

  // Extract dropId, pub, and writeToken immediately, then scrub URL
  const pathParts = window.location.pathname.split("/").filter(Boolean);
  const dropId = pathParts[0] === "drop" ? (pathParts[1] || "") : "";
  const hashParams = new URLSearchParams(window.location.hash.substring(1));
  const queryParams = new URLSearchParams(window.location.search);

  let pubB64u = (hashParams.get("pub") || queryParams.get("pub") || "").trim();
  let writeToken = (hashParams.get("wt") || queryParams.get("wt") || "").trim();

  if (queryParams.has("pub") || queryParams.has("wt") || window.location.hash.length > 0) {
    try {
      window.history.replaceState({}, document.title, window.location.pathname);
    } catch (_) {}
  }

  document.addEventListener("DOMContentLoaded", async () => {
    const loadingCard = document.getElementById("drop-loading-card");
    const errorCard = document.getElementById("drop-error-card");
    const errorHeading = document.getElementById("drop-error-heading");
    const errorMessage = document.getElementById("drop-error-message");
    const submitCard = document.getElementById("drop-submit-card");
    const submitHeading = document.getElementById("drop-submit-heading");
    const dropExpiry = document.getElementById("drop-expiry");
    const pubFingerprintEl = document.getElementById("drop-pub-fingerprint");

    const dropForm = document.getElementById("drop-submit-form");
    const dropPasteBtn = document.getElementById("drop-paste-btn");
    const dropSecretText = document.getElementById("drop-secret-text");
    const dropCharCount = document.getElementById("drop-char-count");
    const attachmentLimitLabel = document.getElementById("drop-attachment-limit-label");
    const attachmentDropzone = document.getElementById("drop-attachment-dropzone");
    const attachmentInput = document.getElementById("drop-attachment-input");
    const attachmentInfo = document.getElementById("drop-attachment-info");
    const attachmentList = document.getElementById("drop-attachment-list");
    const clearAttachmentBtn = document.getElementById("drop-clear-attachment-btn");
    const submitError = document.getElementById("drop-submit-error");
    const submitErrorText = document.getElementById("drop-submit-error-text");
    const submitBtn = document.getElementById("drop-submit-btn");
    const submitBtnText = document.getElementById("drop-submit-btn-text");

    const successCard = document.getElementById("drop-success-card");
    const successHeading = document.getElementById("drop-success-heading");

    let maxAttachmentBytes = 1048576;
    let maxCiphertextChars = 2000000;
    let selectedFiles = [];

    function createIconEl(symbolId) {
      const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      svg.setAttribute("class", "icon");
      svg.setAttribute("aria-hidden", "true");
      const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
      use.setAttribute("href", `#${symbolId}`);
      svg.appendChild(use);
      return svg;
    }

    function formatBytes(n) {
      return Shared && typeof Shared.formatBytes === "function"
        ? Shared.formatBytes(n)
        : `${n} B`;
    }

    function formatFingerprint(hex) {
      return String(hex || "").toUpperCase().replace(/(.{4})(?=.)/g, "$1 ");
    }

    function showFatalError(msg) {
      pubB64u = "";
      writeToken = "";
      selectedFiles = [];
      if (dropSecretText) dropSecretText.value = "";
      if (loadingCard) loadingCard.classList.add("is-hidden");
      if (submitCard) submitCard.classList.add("is-hidden");
      if (successCard) successCard.classList.add("is-hidden");
      if (errorMessage) errorMessage.textContent = msg;
      if (errorCard) errorCard.classList.remove("is-hidden");
      if (errorHeading) errorHeading.focus();
    }

    function showFormError(msg, focusEl = null) {
      if (submitErrorText) submitErrorText.textContent = msg;
      if (submitError) submitError.classList.remove("is-hidden");
      if (focusEl) {
        focusEl.setAttribute("aria-invalid", "true");
        focusEl.focus();
      }
    }

    function clearFormError() {
      if (submitError) submitError.classList.add("is-hidden");
      if (submitErrorText) submitErrorText.textContent = "";
      if (dropSecretText) dropSecretText.removeAttribute("aria-invalid");
    }

    if (!DROP_ID_REGEX.test(dropId)) {
      showFatalError("Invalid request URL: missing or malformed identifier.");
      return;
    }
    if (!pubB64u || !writeToken) {
      showFatalError("Incomplete request link: missing the recipient encryption key or write token. Ask the sender for the complete URL.");
      return;
    }

    try {
      const cfgResp = await fetch("/api/config").catch(() => null);
      if (cfgResp && cfgResp.ok) {
        const cfg = await cfgResp.json();
        if (cfg && cfg.max_attachment_bytes) maxAttachmentBytes = cfg.max_attachment_bytes;
        if (cfg && cfg.max_ciphertext_chars) maxCiphertextChars = cfg.max_ciphertext_chars;
      }
      if (attachmentLimitLabel) {
        attachmentLimitLabel.textContent = `Optional Encrypted File Attachments (Max ${formatBytes(maxAttachmentBytes)})`;
      }

      const metaResp = await fetch(`/api/drops/${encodeURIComponent(dropId)}/meta`);
      if (!metaResp.ok) {
        showFatalError("This request link does not exist, has expired, or was revoked by the requester.");
        return;
      }
      const meta = await metaResp.json();
      if (meta.status !== "open") {
        showFatalError("This request has already received an encrypted submission and is now sealed.");
        return;
      }

      const computedFp = await window.SecretCrypto.computePubFingerprint(pubB64u);
      if (!meta.pub_fingerprint || computedFp.toLowerCase() !== String(meta.pub_fingerprint).toLowerCase()) {
        showFatalError("Key verification failed (SHA-256 fingerprint mismatch). Do not submit secrets through this link; ask the requester for a new one.");
        return;
      }

      if (pubFingerprintEl) {
        pubFingerprintEl.textContent = formatFingerprint(computedFp);
      }
      if (dropExpiry && meta.expires_at && Shared.formatAbsoluteExpiry) {
        dropExpiry.textContent = `Expires ${Shared.formatAbsoluteExpiry(meta.expires_at * 1000)}`;
        dropExpiry.classList.remove("is-hidden");
      }

      if (loadingCard) {
        loadingCard.setAttribute("aria-busy", "false");
        loadingCard.classList.add("is-hidden");
      }
      if (submitCard) submitCard.classList.remove("is-hidden");
      if (dropSecretText) {
        dropSecretText.focus();
      } else if (submitHeading) {
        submitHeading.focus();
      }
    } catch (err) {
      showFatalError(`Could not verify request link (check connection and try again): ${err.message}`);
      return;
    }

    if (dropSecretText) {
      dropSecretText.addEventListener("input", () => {
        if (dropCharCount) dropCharCount.textContent = dropSecretText.value.length.toLocaleString();
        clearFormError();
      });
    }

    if (dropPasteBtn && dropSecretText) {
      dropPasteBtn.addEventListener("click", async () => {
        clearFormError();
        if (!navigator.clipboard || !navigator.clipboard.readText) {
          showFormError("Clipboard read unavailable in this browser. Use Ctrl/Cmd+V.");
          return;
        }
        try {
          const text = await navigator.clipboard.readText();
          if (text) {
            dropSecretText.value = text;
            if (dropCharCount) dropCharCount.textContent = dropSecretText.value.length.toLocaleString();
            dropSecretText.focus();
          }
        } catch (_) {
          showFormError("Clipboard permission denied. Press Ctrl/Cmd+V inside the text box.");
        }
      });
    }

    function renderAttachmentList() {
      if (!attachmentList || !attachmentInfo || !clearAttachmentBtn) return;
      attachmentList.replaceChildren();
      if (selectedFiles.length === 0) {
        attachmentInfo.textContent = "";
        attachmentInfo.classList.add("is-hidden");
        attachmentList.classList.add("is-hidden");
        clearAttachmentBtn.classList.add("is-hidden");
        return;
      }
      const total = selectedFiles.reduce((s, f) => s + f.size, 0);
      attachmentInfo.textContent = `${selectedFiles.length} file(s) selected (${formatBytes(total)})`;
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
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn-mini btn-danger-mini";
        btn.appendChild(createIconEl("icon-x"));
        btn.appendChild(document.createTextNode("Remove"));
        btn.addEventListener("click", () => {
          selectedFiles.splice(idx, 1);
          renderAttachmentList();
        });
        row.appendChild(info);
        row.appendChild(btn);
        attachmentList.appendChild(row);
      });
    }

    function clearAttachments() {
      selectedFiles = [];
      if (attachmentInput) attachmentInput.value = "";
      renderAttachmentList();
    }

    function handleIncomingFiles(incomingList) {
      clearFormError();
      const incoming = Array.from(incomingList || []);
      if (incoming.length === 0) return;
      const merged = [...selectedFiles];
      for (const f of incoming) {
        if (!merged.some((m) => m.name === f.name && m.size === f.size && m.lastModified === f.lastModified)) {
          merged.push(f);
        }
      }
      const totalSize = merged.reduce((s, f) => s + f.size, 0);
      if (totalSize > maxAttachmentBytes) {
        showFormError(`Attachments total ${formatBytes(totalSize)}, which exceeds the ${formatBytes(maxAttachmentBytes)} single-request limit.`);
        if (attachmentInput) attachmentInput.value = "";
        return;
      }
      selectedFiles = merged;
      if (attachmentInput) attachmentInput.value = "";
      renderAttachmentList();
    }

    if (attachmentInput) {
      attachmentInput.addEventListener("change", () => {
        handleIncomingFiles(attachmentInput.files);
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
          handleIncomingFiles(e.dataTransfer.files);
        }
      });
    }

    if (clearAttachmentBtn) {
      clearAttachmentBtn.addEventListener("click", clearAttachments);
    }

    if (dropForm) {
      dropForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        clearFormError();

        const rawText = dropSecretText ? dropSecretText.value : "";
        if (!rawText.trim() && selectedFiles.length === 0) {
          showFormError("Please enter a secret message or attach at least one file.", dropSecretText);
          return;
        }

        if (submitBtn) {
          submitBtn.disabled = true;
          submitBtn.setAttribute("aria-busy", "true");
        }
        if (submitBtnText) submitBtnText.textContent = "Encrypting for recipient…";

        let payloadBytes = null;
        let filesPayload = null;
        try {
          if (selectedFiles.length > 0) {
            filesPayload = [];
            for (const f of selectedFiles) {
              const buf = await f.arrayBuffer();
              filesPayload.push({
                name: f.name || "attachment.bin",
                mime: f.type || "application/octet-stream",
                size: buf.byteLength,
                bytes: new Uint8Array(buf),
              });
            }
          }

          payloadBytes = await window.SecretCrypto.encodePayload(rawText, filesPayload, {
            kind: "text",
            fields: null,
          });
          const estChars = Math.ceil((payloadBytes.byteLength + 64) * 4 / 3);
          if (estChars > maxCiphertextChars) {
            throw new Error(`Encrypted payload exceeds the server limit (${formatBytes(maxAttachmentBytes)}).`);
          }

          const encrypted = await window.SecretCrypto.encryptForDrop(payloadBytes, dropId, pubB64u);
          if (submitBtnText) submitBtnText.textContent = "Submitting to Dead-Drop…";

          const resp = await fetch(`/api/drops/${encodeURIComponent(dropId)}/submit`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-BurnBin-Write-Token": writeToken,
            },
            body: JSON.stringify({
              ciphertext: encrypted.ciphertext,
              iv: encrypted.iv,
              ephemeral_pub: encrypted.ephemeral_pub,
            }),
          });
          if (!resp.ok) {
            const errData = await resp.json().catch(() => ({}));
            throw new Error(errData.error || `Submission failed (HTTP ${resp.status})`);
          }

          // Immediately wipe all sensitive state
          if (dropSecretText) dropSecretText.value = "";
          if (dropCharCount) dropCharCount.textContent = "0";
          clearAttachments();
          pubB64u = "";
          writeToken = "";

          if (submitCard) submitCard.classList.add("is-hidden");
          if (successCard) successCard.classList.remove("is-hidden");
          if (successHeading) successHeading.focus();
        } catch (err) {
          showFormError(`Failed to submit Dead-Drop: ${err.message}`);
        } finally {
          if (payloadBytes) payloadBytes.fill(0);
          if (filesPayload) {
            for (const f of filesPayload) {
              if (f.bytes) f.bytes.fill(0);
            }
          }
          if (submitBtn) {
            submitBtn.disabled = false;
            submitBtn.setAttribute("aria-busy", "false");
          }
          if (submitBtnText) submitBtnText.textContent = "Encrypt & Deliver Secret";
        }
      });
    }
  });
})();
