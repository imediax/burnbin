"use strict";

importScripts("wordlist.js", "shared.js", "crypto.js");

self.onmessage = async (event) => {
  const msg = event && event.data;
  if (!msg || typeof msg !== "object") {
    return;
  }
  const { id, op, payload } = msg;
  const post = (body) => {
    if (id !== undefined) {
      self.postMessage({ id, ...body });
    } else {
      self.postMessage(body);
    }
  };

  try {
    const cryptoApi = self.SecretCrypto || globalThis.SecretCrypto;
    if (!cryptoApi || typeof cryptoApi._executeOpDirect !== "function") {
      throw new Error("SecretCrypto failed to load in worker.");
    }
    const result = await cryptoApi._executeOpDirect(op, payload, (stage) => {
      post({ type: "progress", stage });
    });
    post({ type: "result", result });
  } catch (err) {
    post({
      type: "error",
      message: err && err.message ? err.message : "Crypto worker operation failed.",
      code: err && err.code ? err.code : undefined,
    });
  }
};
