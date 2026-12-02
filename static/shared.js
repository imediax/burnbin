(function (root) {
  "use strict";

  const PASSPHRASE_WORDS =
    (typeof globalThis !== "undefined" && Array.isArray(globalThis.BURNBIN_WORDLIST) && globalThis.BURNBIN_WORDLIST) ||
    (root && Array.isArray(root.BURNBIN_WORDLIST) && root.BURNBIN_WORDLIST) ||
    (typeof require === "function" ? require("./wordlist.js") : []);

  const WORDLIST_SET = new Set(PASSPHRASE_WORDS);
  const copyFeedbackTimers = new WeakMap();

  function getCrypto() {
    const c =
      (typeof globalThis !== "undefined" && globalThis.crypto) ||
      (root && root.crypto);
    if (!c || !c.getRandomValues) {
      throw new Error("Cryptographic RNG unavailable.");
    }
    return c;
  }

  function randomInt(maxExclusive) {
    if (!Number.isInteger(maxExclusive) || maxExclusive <= 0 || maxExclusive > 0x100000000) {
      throw new RangeError("maxExclusive must be an integer between 1 and 2^32.");
    }
    const cryptoApi = getCrypto();
    const buf = new Uint32Array(1);
    const limit = Math.floor(0x100000000 / maxExclusive) * maxExclusive;
    while (true) {
      cryptoApi.getRandomValues(buf);
      if (buf[0] < limit) {
        return buf[0] % maxExclusive;
      }
    }
  }

  function generateStrongPassword(options = 24) {
    const opts = typeof options === "number" ? { length: options, includeSymbols: true } : (options || {});
    const length = Math.max(12, Math.min(64, parseInt(opts.length, 10) || 24));
    const includeSymbols = opts.includeSymbols !== false;

    const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    const lower = "abcdefghijkmnopqrstuvwxyz";
    const digits = "23456789";
    const symbols = "!@#$%^&*()-_=+[]{}";
    const all = upper + lower + digits + (includeSymbols ? symbols : "");

    const chars = [
      upper[randomInt(upper.length)],
      lower[randomInt(lower.length)],
      digits[randomInt(digits.length)],
    ];
    if (includeSymbols) {
      chars.push(symbols[randomInt(symbols.length)]);
    }
    while (chars.length < length) {
      chars.push(all[randomInt(all.length)]);
    }
    for (let i = chars.length - 1; i > 0; i--) {
      const j = randomInt(i + 1);
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return chars.join("");
  }

  function generateShareablePassphrase(wordCount = 5) {
    if (!PASSPHRASE_WORDS || PASSPHRASE_WORDS.length === 0) {
      throw new Error("Passphrase wordlist is unavailable.");
    }
    const count = Number.isInteger(wordCount) && wordCount > 0 ? wordCount : 5;
    const picked = [];
    for (let i = 0; i < count; i++) {
      picked.push(PASSPHRASE_WORDS[randomInt(PASSPHRASE_WORDS.length)]);
    }
    picked.push(String(10 + randomInt(90)));
    return picked.join("-");
  }

  function countSequentialRuns(str) {
    if (str.length < 3) return 0;
    const lower = str.toLowerCase();
    const keyboardRows = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "0123456789", "abcdefghijklmnopqrstuvwxyz"];
    let penalties = 0;
    let i = 0;
    while (i <= lower.length - 3) {
      const d1 = lower.charCodeAt(i + 1) - lower.charCodeAt(i);
      const d2 = lower.charCodeAt(i + 2) - lower.charCodeAt(i + 1);
      if ((d1 === 1 && d2 === 1) || (d1 === -1 && d2 === -1)) {
        penalties++;
        i += 3;
        continue;
      }
      const tri = lower.slice(i, i + 3);
      const revTri = tri.split("").reverse().join("");
      if (keyboardRows.some((row) => row.includes(tri) || row.includes(revTri))) {
        penalties++;
        i += 3;
        continue;
      }
      i++;
    }
    return penalties;
  }

  function evaluatePassphraseStrength(passphrase) {
    const value = (passphrase || "").trim();
    if (!value) {
      return { score: 0, label: "", level: "none" };
    }

    // Check multi-word diceware-style passphrases first
    const tokens = value.split(/[\s\-_]+/).filter(Boolean);
    if (tokens.length >= 4) {
      const wordTokens = tokens.filter((t) => /^[a-zA-Z]{3,}$/.test(t));
      const uniqueWords = new Set(wordTokens.map((t) => t.toLowerCase()));
      const wordlistHits = Array.from(uniqueWords).filter((w) => WORDLIST_SET.has(w)).length;
      const numericTokens = tokens.filter((t) => /^\d+$/.test(t)).length;

      if (uniqueWords.size >= 3 && wordTokens.length >= 4) {
        // Each 2048-word token provides 11 bits; generic 3+ letter words ~9.5 bits
        const effectiveWords = wordlistHits >= 3
          ? Math.max(wordlistHits, Math.min(wordTokens.length, uniqueWords.size + 1))
          : uniqueWords.size;
        const wordBits = (wordlistHits >= 3 ? effectiveWords * 11 : uniqueWords.size * 9.5) + (numericTokens > 0 ? 6 : 0);

        if (wordBits >= 55 && uniqueWords.size >= 4) {
          return { score: 4, label: "Strong", level: "strong" };
        }
        if (wordBits >= 44) {
          return { score: 3, label: "Good", level: "good" };
        }
        if (wordBits >= 30) {
          return { score: 2, label: "Fair", level: "fair" };
        }
        return { score: 1, label: "Weak", level: "weak" };
      }
    }

    let pool = 0;
    if (/[a-z]/.test(value)) pool += 26;
    if (/[A-Z]/.test(value)) pool += 26;
    if (/[0-9]/.test(value)) pool += 10;
    if (/[^A-Za-z0-9]/.test(value)) pool += 32;

    const uniqueCount = new Set(value).size;
    const uniqueRatio = uniqueCount / value.length;

    // Effective length discounts repeated characters instead of letting "aaaaaaaaaaaa" inflate
    const effectiveLength = uniqueCount + (value.length - uniqueCount) * 0.35;
    let entropy = pool > 0 ? effectiveLength * Math.log2(pool) : 0;

    if (uniqueCount <= 3 || uniqueRatio < 0.35) {
      entropy = Math.min(entropy, 24);
    } else if (uniqueRatio < 0.6) {
      entropy *= uniqueRatio / 0.6;
    }

    // Penalize repeated character runs like "aaa" or "1111"
    const repeatMatches = value.match(/(.)\1{2,}/g);
    if (repeatMatches) {
      entropy -= repeatMatches.length * 12;
    }

    // Penalize sequential runs like "abc", "123", "qwe"
    entropy -= countSequentialRuns(value) * 14;

    // Penalize common weak words/patterns
    const lowerVal = value.toLowerCase();
    const weakTokens = ["password", "passphrase", "qwerty", "123456", "letmein", "admin", "welcome", "burnbin", "secret"];
    for (const token of weakTokens) {
      if (lowerVal.includes(token)) {
        entropy -= 22;
      }
    }

    if (value.length < 8 || entropy < 42) {
      return { score: 1, label: "Weak", level: "weak" };
    }
    if (entropy < 64) {
      return { score: 2, label: "Fair", level: "fair" };
    }
    if (entropy < 86) {
      return { score: 3, label: "Good", level: "good" };
    }
    return { score: 4, label: "Strong", level: "strong" };
  }

  function sanitizeFilename(name) {
    let clean = typeof name === "string" ? name : "";
    // Strip ASCII control chars (0x00-0x1F, 0x7F) and Unicode bidi override/isolate chars
    clean = clean.replace(/[\u0000-\u001F\u007F\u202A-\u202E\u2066-\u2069]/g, "");
    // Replace path separators and reserved filesystem characters
    clean = clean.replace(/[/\\:*?"<>|]/g, "_");
    clean = clean.trim().replace(/^\.+/, "").trim();
    if (clean.length > 180) {
      clean = clean.slice(0, 180).trim();
    }
    return clean || "attachment.bin";
  }

  function escapeWifiField(val) {
    return String(val == null ? "" : val)
      .replace(/\\/g, "\\\\")
      .replace(/;/g, "\\;")
      .replace(/:/g, "\\:")
      .replace(/,/g, "\\,")
      .replace(/"/g, '\\"');
  }

  function unescapeWifiField(val) {
    return String(val == null ? "" : val).replace(/\\([\\;:,\"])/g, "$1");
  }

  function buildWifiQrPayload(fields) {
    const f = fields && typeof fields === "object" ? fields : {};
    const ssid = String(f.ssid || "");
    const password = String(f.password || "");
    const rawSec = String(f.security || (password ? "WPA" : "nopass")).trim().toUpperCase();
    let sec = "WPA";
    if (rawSec === "NOPASS" || rawSec === "NONE" || rawSec === "OPEN") {
      sec = "nopass";
    } else if (rawSec === "WEP") {
      sec = "WEP";
    } else if (rawSec === "SAE" || rawSec === "WPA3") {
      sec = "SAE";
    }
    const hidden = f.hidden === true || String(f.hidden || "").toLowerCase() === "true";
    const escapedPass = sec === "nopass" ? "" : escapeWifiField(password);
    return `WIFI:T:${sec};S:${escapeWifiField(ssid)};P:${escapedPass};H:${hidden ? "true" : "false"};;`;
  }

  function parseKeyValLines(text) {
    const out = {};
    for (const rawLine of String(text || "").split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      const match = line.match(/^([^:=]+)\s*[:=]\s*(.*)$/);
      if (match) {
        out[match[1].trim().toLowerCase()] = match[2].trim();
      }
    }
    return out;
  }

  function parseWifiString(wifiUri) {
    const body = wifiUri.slice(5);
    const parts = [];
    let current = "";
    let escaped = false;
    for (let i = 0; i < body.length; i++) {
      const ch = body[i];
      if (escaped) {
        current += "\\" + ch;
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === ";") {
        if (current) parts.push(current);
        current = "";
      } else {
        current += ch;
      }
    }
    const map = {};
    for (const p of parts) {
      const idx = p.indexOf(":");
      if (idx > 0) {
        map[p.slice(0, idx).toUpperCase()] = unescapeWifiField(p.slice(idx + 1));
      }
    }
    return {
      ssid: map.S || "",
      password: map.P || "",
      security: map.T || (map.P ? "WPA" : "nopass"),
      hidden: String(map.H || "").toLowerCase() === "true",
    };
  }

  function parseTemplateText(kind, text) {
    const safeKind = String(kind || "text").trim().toLowerCase();
    const raw = typeof text === "string" ? text : "";

    if (safeKind === "env") {
      const entries = [];
      const fields = {};
      for (const rawLine of raw.split(/\r?\n/)) {
        let line = rawLine.trim();
        if (!line || line.startsWith("#")) continue;
        if (line.startsWith("export ")) {
          line = line.slice(7).trim();
        }
        const eqIdx = line.indexOf("=");
        if (eqIdx <= 0) continue;
        const key = line.slice(0, eqIdx).trim();
        if (!/^[A-Za-z_][A-Za-z0-9_.-]*$/.test(key)) continue;
        let value = line.slice(eqIdx + 1).trim();
        if (
          (value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
          (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
        ) {
          value = value.slice(1, -1);
        }
        entries.push({ key, value });
        fields[key] = value;
      }
      return { kind: "env", entries, fields };
    }

    if (safeKind === "credentials") {
      let obj = null;
      const trimmed = raw.trim();
      if (trimmed.startsWith("{")) {
        try {
          const parsed = JSON.parse(trimmed);
          if (parsed && typeof parsed === "object") obj = parsed;
        } catch (_) {}
      }
      if (!obj) {
        obj = parseKeyValLines(raw);
      }
      const fields = {
        username: String(obj.username || obj.user || obj.login || obj.email || ""),
        password: String(obj.password || obj.pass || obj.secret || ""),
        url: String(obj.url || obj.site || obj.host || ""),
        notes: String(obj.notes || obj.note || ""),
      };
      return { kind: "credentials", ...fields, fields };
    }

    if (safeKind === "wifi") {
      const trimmed = raw.trim();
      let obj = null;
      if (trimmed.toUpperCase().startsWith("WIFI:")) {
        obj = parseWifiString(trimmed);
      } else if (trimmed.startsWith("{")) {
        try {
          const parsed = JSON.parse(trimmed);
          if (parsed && typeof parsed === "object") obj = parsed;
        } catch (_) {}
      } else {
        const kv = parseKeyValLines(raw);
        obj = {
          ssid: kv.ssid || kv.network || "",
          password: kv.password || kv.pass || kv.psk || "",
          security: kv.security || kv.type || kv.encryption || (kv.password || kv.pass ? "WPA" : "nopass"),
          hidden: kv.hidden === "true" || kv.hidden === "1",
        };
      }
      const fields = {
        ssid: String((obj && obj.ssid) || ""),
        password: String((obj && obj.password) || ""),
        security: String((obj && obj.security) || ((obj && obj.password) ? "WPA" : "nopass")),
        hidden: Boolean(obj && (obj.hidden === true || String(obj.hidden).toLowerCase() === "true")),
      };
      return {
        kind: "wifi",
        ...fields,
        qrPayload: buildWifiQrPayload(fields),
        fields,
      };
    }

    if (safeKind === "recovery") {
      const codes = raw
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean);
      return { kind: "recovery", codes, fields: { codes } };
    }

    return { kind: "text", text: raw, fields: null };
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function formatRemainingTime(expiresAtMs) {
    const diffSec = Math.floor((expiresAtMs - Date.now()) / 1000);
    if (diffSec <= 0) return "Expired";
    if (diffSec < 60) return `${diffSec}s left`;
    if (diffSec < 3600) return `${Math.ceil(diffSec / 60)}m left`;
    if (diffSec < 86400) return `${Math.ceil(diffSec / 3600)}h left`;
    return `${Math.ceil(diffSec / 86400)}d left`;
  }

  function formatAbsoluteExpiry(expiresAtMs) {
    if (!expiresAtMs || expiresAtMs <= 0) return "";
    try {
      return new Intl.DateTimeFormat(undefined, {
        dateStyle: "medium",
        timeStyle: "short",
      }).format(new Date(expiresAtMs));
    } catch (_) {
      return new Date(expiresAtMs).toLocaleString();
    }
  }

  function legacyCopy(text) {
    if (typeof document === "undefined") return false;
    const field = Object.assign(document.createElement("textarea"), { value: text });
    field.setAttribute("readonly", "");
    field.className = "offscreen-copy-buffer";
    document.body.append(field);
    field.select();
    try {
      return document.execCommand("copy");
    } catch (_) {
      return false;
    } finally {
      field.remove();
    }
  }

  async function copyTextWithFeedback(textToCopy, buttonEl, labelEl, originalLabel) {
    if (!textToCopy) return false;
    let copied = false;
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(textToCopy);
        copied = true;
      }
    } catch (_) {
      copied = false;
    }

    if (!copied) {
      copied = legacyCopy(textToCopy);
    }

    if (buttonEl && labelEl) {
      clearTimeout(copyFeedbackTimers.get(buttonEl));
      if (copied) {
        labelEl.textContent = "Copied!";
        buttonEl.classList.add("is-copied");
        const timerId = setTimeout(() => {
          labelEl.textContent = originalLabel;
          buttonEl.classList.remove("is-copied");
        }, 2500);
        copyFeedbackTimers.set(buttonEl, timerId);
      } else {
        labelEl.textContent = "Copy Failed";
        const timerId = setTimeout(() => {
          labelEl.textContent = originalLabel;
        }, 2500);
        copyFeedbackTimers.set(buttonEl, timerId);
      }
    }
    return copied;
  }

  const BurnBinShared = {
    PASSPHRASE_WORDS,
    randomInt,
    generateStrongPassword,
    generateShareablePassphrase,
    evaluatePassphraseStrength,
    sanitizeFilename,
    parseTemplateText,
    buildWifiQrPayload,
    formatBytes,
    formatRemainingTime,
    formatAbsoluteExpiry,
    legacyCopy,
    copyTextWithFeedback,
  };

  if (root) {
    root.BurnBinShared = BurnBinShared;
  }
  if (typeof globalThis !== "undefined") {
    globalThis.BurnBinShared = BurnBinShared;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = BurnBinShared;
  }
})(typeof window !== "undefined" ? window : (typeof self !== "undefined" ? self : globalThis));
