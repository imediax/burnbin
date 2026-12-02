const SHELL_CACHE = "burnbin-shell-v2";
const SHELL_ASSETS = [
  "/",
  "/static/style.css",
  "/static/wordlist.js",
  "/static/shared.js",
  "/static/crypto.js",
  "/static/crypto-worker.js",
  "/static/qr.js",
  "/static/create.js",
  "/static/view.js",
  "/static/drop.js",
  "/static/icon.svg",
  "/static/icon-192.png",
  "/static/icon-512.png"
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(SHELL_CACHE)
      .then((cache) => cache.addAll(SHELL_ASSETS))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((k) => k !== SHELL_CACHE).map((k) => caches.delete(k)))
      )
      .then(() => self.clients.claim())
  );
});

function isCacheableBasicOk(response) {
  return Boolean(response && response.status === 200 && response.type === "basic");
}

self.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  // Never cache API calls, secret reveal pages, or dead-drop pages
  if (
    url.pathname.startsWith("/api/") ||
    url.pathname.startsWith("/secret/") ||
    url.pathname.startsWith("/drop/")
  ) {
    return;
  }

  // Serve cached "/" offline for top-level navigation to "/" only
  if (url.pathname === "/" && request.mode === "navigate") {
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (isCacheableBasicOk(response)) {
            const copy = response.clone();
            event.waitUntil(
              caches.open(SHELL_CACHE).then((cache) => cache.put("/", copy))
            );
          }
          return response;
        })
        .catch(() => caches.match("/"))
    );
    return;
  }

  if (url.pathname.startsWith("/static/")) {
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (isCacheableBasicOk(response)) {
            const copy = response.clone();
            event.waitUntil(
              caches.open(SHELL_CACHE).then((cache) => cache.put(request, copy))
            );
          }
          return response;
        })
        .catch(() => caches.match(request))
    );
  }
});
