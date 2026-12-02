"""
Zero-Knowledge Self-Destructing Secret Pastebin (Burn-on-Read).
Standard library Python HTTP Server with pluggable SQLite/Firestore persistence.
"""

import argparse
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import signal
import sys
import threading
import time
from collections import OrderedDict, deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, unquote, urlparse

from db import ConcurrencyConflictError, PayloadTooLargeError, SecretStore, create_secret_store

APP_VERSION = "3.0.0"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

# Safety limits
MAX_PAYLOAD_BYTES = 2 * 1024 * 1024  # 2MB max encrypted envelope
MAX_CHUNK_BODY_BYTES = 819200  # 800 KB max single chunk PUT body
MAX_CHUNKS = 50
MAX_VIEWS = 20
MIN_TTL_SECONDS = 60
MAX_TTL_SECONDS = 2592000  # 30 days
SOCKET_TIMEOUT_SECONDS = 15.0
BODY_READ_DEADLINE_SECONDS = 25.0
MAX_CONCURRENT_CONNECTIONS = 128

SECRET_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{12,64}$")
FINGERPRINT_64_HEX_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")
KEY_LOG_REDACT_PATTERN = re.compile(r"([?&]key=)[^&\s\"']+", re.IGNORECASE)
PATH_QS_REDACT_PATTERN = re.compile(
    r"((?:/secret/|/drop/)[^\s?#\"']*)\?(?!key=\[REDACTED\](?:[\s\"']|$))[^\s\"']*",
    re.IGNORECASE,
)

DEFAULT_SHA256_FINGERPRINT = "7E:D4:97:03:14:8D:3C:F6:EA:7C:12:EC:BC:D8:9B:29:21:42:EC:AF:AA:BE:6C:E5:6F:46:DC:DB:DC:5E:65:FA"
RELEASE_SHA256_FINGERPRINT = "FE:44:EB:5B:68:84:F9:C7:5A:67:5F:E1:81:F1:EF:9B:21:0C:05:9E:6E:C6:4B:90:D2:83:C2:11:7B:A5:4D:A5"

_EXPLICIT_MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".webmanifest": "application/manifest+json; charset=utf-8",
}

_STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none';"
)


class ServerStats:
    """Thread-safe in-memory zero-knowledge operational counters (no IDs, IPs, or keys)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._counts = {
            "created": 0,
            "consumed": 0,
            "revoked": 0,
            "purged": 0,
            "rate_limited": 0,
            "drops_created": 0,
            "drops_consumed": 0,
        }

    def inc(self, key: str, amount: int = 1) -> None:
        if amount <= 0:
            return
        with self._lock:
            if key in self._counts:
                self._counts[key] += amount

    def snapshot(self) -> Dict[str, int]:
        with self._lock:
            return dict(self._counts)


class RateLimiter:
    """Thread-safe in-memory sliding-window per-IP rate limiter with LRU cap."""

    def __init__(self, max_requests: int = 30, window_seconds: int = 60, max_entries: int = 50000):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_entries = max(1, max_entries)
        self._hits: "OrderedDict[str, deque]" = OrderedDict()
        self._lock = threading.Lock()
        self._last_prune = time.monotonic()

    def allow(self, client_ip: str) -> tuple[bool, int]:
        if self.max_requests <= 0 or self.window_seconds <= 0:
            return True, 0

        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            # Periodically prune inactive IPs to keep memory bounded
            if now - self._last_prune >= self.window_seconds:
                stale_ips = [ip for ip, q in self._hits.items() if not q or q[-1] <= cutoff]
                for ip in stale_ips:
                    del self._hits[ip]
                self._last_prune = now

            if client_ip in self._hits:
                self._hits.move_to_end(client_ip)
                q = self._hits[client_ip]
            else:
                while len(self._hits) >= self.max_entries:
                    self._hits.popitem(last=False)
                q = deque()
                self._hits[client_ip] = q

            while q and q[0] <= cutoff:
                q.popleft()

            if len(q) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - q[0])) + 1)
                return False, retry_after

            q.append(now)
            return True, 0


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer bounded by max concurrent connections and daemon threads."""

    daemon_threads = True
    request_queue_size = 64
    allow_reuse_address = True

    def __init__(self, server_address, RequestHandlerClass, max_concurrent: int = MAX_CONCURRENT_CONNECTIONS):
        self._conn_semaphore = threading.BoundedSemaphore(max(1, max_concurrent))
        super().__init__(server_address, RequestHandlerClass)

    def process_request(self, request, client_address):
        if not self._conn_semaphore.acquire(blocking=False):
            try:
                request.settimeout(0.5)
                try:
                    request.recv(4096)
                except Exception:
                    pass
                body = b'{"error": "Server busy, please retry shortly"}'
                resp = (
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json; charset=utf-8\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode("ascii")
                    + b"Cache-Control: no-store\r\n"
                    + b"X-Content-Type-Options: nosniff\r\n"
                    + b"X-Frame-Options: DENY\r\n"
                    + b"Referrer-Policy: no-referrer\r\n"
                    + b"Connection: close\r\n\r\n"
                    + body
                )
                request.sendall(resp)
            except Exception:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_semaphore.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_semaphore.release()


class SecretRequestHandler(BaseHTTPRequestHandler):
    db: SecretStore
    stats: ServerStats = ServerStats()
    rate_limiter: Optional[RateLimiter] = None
    read_rate_limiter: Optional[RateLimiter] = None
    chunk_rate_limiter: Optional[RateLimiter] = None

    def version_string(self) -> str:
        return "BurnBin"

    def setup(self):
        super().setup()
        if getattr(self, "request", None) is not None:
            try:
                self.request.settimeout(SOCKET_TIMEOUT_SECONDS)
            except Exception:
                pass

    def _get_client_ip(self) -> str:
        try:
            hops = int(os.environ.get("TRUST_PROXY_HOPS", "0"))
        except (TypeError, ValueError):
            hops = 0
        forwarded_for = self.headers.get("X-Forwarded-For", "").strip()
        if hops > 0 and forwarded_for:
            parts = [p.strip() for p in forwarded_for.split(",") if p.strip()]
            if parts:
                candidate = parts[-min(hops, len(parts))]
                try:
                    return str(ipaddress.ip_address(candidate))
                except ValueError:
                    pass
        if self.client_address:
            raw_ip = self.client_address[0]
            try:
                return str(ipaddress.ip_address(raw_ip))
            except ValueError:
                return raw_ip
        return "unknown"

    def log_message(self, format, *args):
        # Sanitize logged URLs so ?key=... and /secret|/drop query params are never written to logs
        message = KEY_LOG_REDACT_PATTERN.sub(r"\1[REDACTED]", format % args)
        message = PATH_QS_REDACT_PATTERN.sub(r"\1?[REDACTED]", message)
        sys.stderr.write(f"[{self.log_date_time_string()}] {self.address_string()} - {message}\n")

    def send_error(self, code, message=None, explain=None):
        """Override default BaseHTTPRequestHandler error page so strict security headers always apply."""
        head_only = getattr(self, "command", "") == "HEAD"
        try:
            status = HTTPStatus(code)
            err_msg = message or status.phrase
        except ValueError:
            err_msg = message or "Error"
        self._send_json(code, {"error": err_msg}, head_only=head_only)

    def _send_security_headers(self, corp: str = "same-origin"):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Robots-Tag", "noindex, nofollow, noarchive")
        self.send_header("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", corp)
        self.send_header("Content-Security-Policy", _STRICT_CSP)
        if self.headers.get("X-Forwarded-Proto", "").strip().lower() == "https":
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

    def _send_text(self, status: int, text: str, head_only: bool = False):
        payload = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "public, max-age=3600")
        self._send_security_headers()
        self.end_headers()
        if not head_only:
            self.wfile.write(payload)

    def _send_json(
        self,
        status: int,
        data: Any,
        corp: str = "same-origin",
        extra_headers: Optional[Dict[str, str]] = None,
        head_only: bool = False,
    ):
        payload = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Vary", "Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        if getattr(self, "close_connection", False):
            self.send_header("Connection", "close")
        self._send_security_headers(corp=corp)
        self.end_headers()
        if not head_only:
            self.wfile.write(payload)

    def _send_file(
        self,
        file_path: str,
        status: int = 200,
        content_type: Optional[str] = None,
        cache_control: Optional[str] = None,
        head_only: bool = False,
    ):
        if not os.path.isfile(file_path):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "File not found"}, head_only=head_only)
            return

        if not content_type:
            ext = os.path.splitext(file_path)[1].lower()
            content_type = _EXPLICIT_MIME_TYPES.get(ext) or mimetypes.guess_type(file_path)[0] or "application/octet-stream"

        try:
            with open(file_path, "rb") as f:
                content = f.read()

            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            if cache_control:
                self.send_header("Cache-Control", cache_control)
            elif file_path.endswith((".html", ".js", ".css", ".webmanifest")):
                self.send_header("Cache-Control", "no-cache")
            else:
                self.send_header("Cache-Control", "public, max-age=86400")
            self._send_security_headers()
            self.end_headers()
            if not head_only:
                self.wfile.write(content)
        except Exception as e:
            sys.stderr.write(f"[Server] Error reading static file '{file_path}': {e}\n")
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal server error"}, head_only=head_only)

    def _read_json_body(self, max_bytes: int = MAX_PAYLOAD_BYTES) -> Optional[Dict[str, Any]]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing Content-Length header"})
            return None
        try:
            content_length = int(raw_len)
        except (TypeError, ValueError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length header"})
            return None

        if content_length <= 0:
            self._send_json(HTTPStatus.BAD_REQUEST, {
                "error": f"Payload must be between 1 byte and {max_bytes} bytes"
            })
            return None
        if content_length > max_bytes:
            self.close_connection = True
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {
                "error": f"Payload exceeds maximum size of {max_bytes} bytes"
            })
            return None

        deadline = time.monotonic() + BODY_READ_DEADLINE_SECONDS
        chunks = []
        remaining = content_length
        sock = getattr(self, "request", None)
        try:
            while remaining > 0:
                time_left = deadline - time.monotonic()
                if time_left <= 0:
                    self.close_connection = True
                    self._send_json(HTTPStatus.REQUEST_TIMEOUT, {"error": "Request body read timed out"})
                    return None
                if sock is not None:
                    try:
                        sock.settimeout(min(SOCKET_TIMEOUT_SECONDS, max(0.05, time_left)))
                    except Exception:
                        pass
                chunk = self.rfile.read(min(remaining, 65536))
                if not chunk:
                    self.close_connection = True
                    try:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Incomplete request body"})
                    except OSError:
                        pass
                    return None
                if time.monotonic() > deadline:
                    self.close_connection = True
                    self._send_json(HTTPStatus.REQUEST_TIMEOUT, {"error": "Request body read timed out"})
                    return None
                chunks.append(chunk)
                remaining -= len(chunk)
        except TimeoutError:
            self.close_connection = True
            try:
                self._send_json(HTTPStatus.REQUEST_TIMEOUT, {"error": "Request body read timed out"})
            except OSError:
                pass
            return None
        except OSError:
            self.close_connection = True
            try:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Failed reading request body"})
            except OSError:
                pass
            return None
        finally:
            if sock is not None:
                try:
                    sock.settimeout(SOCKET_TIMEOUT_SECONDS)
                except Exception:
                    pass

        try:
            data = json.loads(b"".join(chunks).decode("utf-8"))
        except Exception:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON format"})
            return None

        if not isinstance(data, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON payload must be an object"})
            return None
        return data

    @staticmethod
    def _parse_strict_int(val: Any, min_val: int, max_val: int) -> Optional[int]:
        if isinstance(val, bool) or not isinstance(val, int):
            return None
        if val < min_val or val > max_val:
            return None
        return val

    def _enforce_rate_limit(self, limiter: Optional[RateLimiter], message: str) -> bool:
        if limiter is None:
            return True
        allowed, retry_after = limiter.allow(self._get_client_ip())
        if not allowed:
            self.stats.inc("rate_limited")
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {"error": message},
                extra_headers={"Retry-After": str(retry_after)},
            )
            return False
        return True

    def _check_fetch_metadata_mutation(self) -> bool:
        fetch_site = self.headers.get("Sec-Fetch-Site", "").strip().lower()
        if fetch_site and fetch_site not in ("same-origin", "none"):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Cross-site API request blocked"})
            return False
        return True

    def _handle_non_mutating_routes(self, parsed, path: str, head_only: bool = False) -> bool:
        """Handles GET/HEAD routes that never burn secrets. Returns True if matched."""
        if path == "/":
            self._send_file(os.path.join(STATIC_DIR, "index.html"), head_only=head_only)
            return True

        if path == "/robots.txt":
            self._send_text(
                HTTPStatus.OK,
                "User-agent: *\nDisallow: /secret/\nDisallow: /drop/\nDisallow: /api/\n",
                head_only=head_only,
            )
            return True

        if path in ("/health", "/healthz"):
            resp: Dict[str, Any] = {
                "status": "ok",
                "storage": self.db.backend_name,
                "version": APP_VERSION,
            }
            qs = parse_qs(parsed.query)
            if qs.get("stats") == ["1"]:
                resp["stats"] = self.stats.snapshot()
            self._send_json(HTTPStatus.OK, resp, head_only=head_only)
            return True

        if path == "/api/config":
            is_firestore = self.db.backend_name == "firestore"
            self._send_json(
                HTTPStatus.OK,
                {
                    "version": APP_VERSION,
                    "storage": self.db.backend_name,
                    "max_payload_bytes": MAX_PAYLOAD_BYTES,
                    "max_ciphertext_chars": 950000 if is_firestore else 2000000,
                    "max_attachment_bytes": 700000 if is_firestore else 1048576,
                    "max_chunked_total_bytes": 26214400,
                    "chunk_size_bytes": 524288,
                    "max_ttl_seconds": MAX_TTL_SECONDS,
                    "max_views": MAX_VIEWS,
                    "default_link_format": "hash",
                    "features": {
                        "receipts": True,
                        "drops": True,
                        "chunked_uploads": True,
                    },
                },
                head_only=head_only,
            )
            return True

        if path == "/manifest.webmanifest":
            self._send_file(
                os.path.join(STATIC_DIR, "manifest.webmanifest"),
                content_type="application/manifest+json; charset=utf-8",
                cache_control="no-cache",
                head_only=head_only,
            )
            return True

        if path == "/sw.js":
            self._send_file(
                os.path.join(STATIC_DIR, "sw.js"),
                content_type="application/javascript; charset=utf-8",
                cache_control="no-cache",
                head_only=head_only,
            )
            return True

        if path == "/.well-known/assetlinks.json":
            fingerprints = [RELEASE_SHA256_FINGERPRINT]
            if os.environ.get("ASSETLINKS_INCLUDE_DEBUG", "").strip() == "1":
                if DEFAULT_SHA256_FINGERPRINT not in fingerprints:
                    fingerprints.append(DEFAULT_SHA256_FINGERPRINT)
            extra = os.environ.get("ASSETLINKS_RELEASE_SHA256", "")
            for fp in extra.split(","):
                clean_fp = fp.strip().upper()
                if clean_fp and clean_fp not in fingerprints:
                    fingerprints.append(clean_fp)

            assetlinks = [
                {
                    "relation": ["delegate_permission/common.handle_all_urls"],
                    "target": {
                        "namespace": "android_app",
                        "package_name": "com.burnbin.app",
                        "sha256_cert_fingerprints": fingerprints,
                    },
                }
            ]
            self._send_json(HTTPStatus.OK, assetlinks, corp="cross-origin", head_only=head_only)
            return True

        if path.startswith("/secret/"):
            self._send_file(os.path.join(STATIC_DIR, "view.html"), head_only=head_only)
            return True

        if path.startswith("/drop/"):
            self._send_file(os.path.join(STATIC_DIR, "drop.html"), head_only=head_only)
            return True

        if path.startswith("/static/"):
            rel_path = unquote(path[len("/static/"):]).lstrip("/")
            if "\x00" in rel_path or "\\" in rel_path or ":" in rel_path or not rel_path or os.path.splitdrive(rel_path)[0]:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden"}, head_only=head_only)
                return True
            static_root = os.path.realpath(STATIC_DIR)
            try:
                safe_path = os.path.realpath(os.path.join(static_root, rel_path))
                if os.path.commonpath([static_root, safe_path]) != static_root:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden"}, head_only=head_only)
                    return True
            except ValueError:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden"}, head_only=head_only)
                return True
            self._send_file(safe_path, head_only=head_only)
            return True

        return False

    def _consume_secret_response(self, secret_id: str):
        if not SECRET_ID_PATTERN.fullmatch(secret_id):
            return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid secret ID"})
        try:
            secret = self.db.consume_secret(secret_id)
        except ConcurrencyConflictError as e:
            return self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(e)})
        except Exception as e:
            sys.stderr.write(f"[Server] Error consuming secret '{secret_id}': {e}\n")
            return self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal server error"})
        if not secret:
            return self._send_json(HTTPStatus.NOT_FOUND, {"error": "Secret not found, expired, or already destroyed"})
        self.stats.inc("consumed")
        return self._send_json(HTTPStatus.OK, secret)

    def do_HEAD(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        if self._handle_non_mutating_routes(parsed, path, head_only=True):
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"}, head_only=True)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        if self._handle_non_mutating_routes(parsed, path, head_only=False):
            return

        parts = path.split("/")

        # GET /api/secrets/<id>/meta
        if len(parts) == 5 and parts[1] == "api" and parts[2] == "secrets" and parts[4] == "meta":
            if not self._enforce_rate_limit(
                self.read_rate_limiter,
                "Too many requests. Please slow down and try again shortly.",
            ):
                return
            secret_id = parts[3]
            if not SECRET_ID_PATTERN.fullmatch(secret_id):
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid secret ID"})
            try:
                meta = self.db.get_meta(secret_id)
            except Exception as e:
                sys.stderr.write(f"[Server] Error getting metadata for '{secret_id}': {e}\n")
                return self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal server error"})
            if not meta:
                return self._send_json(HTTPStatus.NOT_FOUND, {"error": "Secret not found or already destroyed"})
            return self._send_json(HTTPStatus.OK, meta)

        # GET /api/secrets/<id>/receipt
        if len(parts) == 5 and parts[1] == "api" and parts[2] == "secrets" and parts[4] == "receipt":
            if not self._enforce_rate_limit(
                self.read_rate_limiter,
                "Too many requests. Please slow down and try again shortly.",
            ):
                return
            secret_id = parts[3]
            if not SECRET_ID_PATTERN.fullmatch(secret_id):
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid secret ID"})
            status_token = self.headers.get("X-BurnBin-Status-Token", "").strip()
            if not status_token:
                return self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing status token"})
            try:
                outcome, receipt_data = self.db.get_receipt(secret_id, status_token)
            except Exception as e:
                sys.stderr.write(f"[Server] Error getting receipt for '{secret_id}': {e}\n")
                return self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal server error"})
            if outcome == "forbidden":
                return self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid status token"})
            if outcome == "not_found" or receipt_data is None:
                return self._send_json(HTTPStatus.NOT_FOUND, {"error": "Receipt not found or expired"})
            return self._send_json(HTTPStatus.OK, receipt_data)

        # GET /api/secrets/<id>/chunks/<index>
        if len(parts) == 6 and parts[1] == "api" and parts[2] == "secrets" and parts[4] == "chunks":
            if not self._enforce_rate_limit(
                self.chunk_rate_limiter or self.read_rate_limiter,
                "Too many requests. Please slow down and try again shortly.",
            ):
                return
            secret_id, idx_str = parts[3], parts[5]
            if not SECRET_ID_PATTERN.fullmatch(secret_id):
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid secret ID"})
            if not idx_str.isdigit():
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid chunk index"})
            chunk_token = self.headers.get("X-BurnBin-Chunk-Token", "").strip()
            if not chunk_token:
                return self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing chunk token"})
            try:
                outcome, chunk_data = self.db.get_chunk(secret_id, int(idx_str), chunk_token)
            except Exception as e:
                sys.stderr.write(f"[Server] Error getting chunk for '{secret_id}': {e}\n")
                return self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal server error"})
            if outcome == "forbidden":
                return self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid chunk token"})
            if outcome == "bad_index":
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Chunk index out of range"})
            if outcome == "not_found" or chunk_data is None:
                return self._send_json(HTTPStatus.NOT_FOUND, {"error": "Chunk not found or expired"})
            return self._send_json(HTTPStatus.OK, chunk_data)

        # GET /api/secrets/<id> -> 405 by default (unless ALLOW_LEGACY_GET_CONSUME=1)
        if len(parts) == 4 and parts[1] == "api" and parts[2] == "secrets":
            secret_id = parts[3]
            if os.environ.get("ALLOW_LEGACY_GET_CONSUME") != "1":
                return self._send_json(
                    HTTPStatus.METHOD_NOT_ALLOWED,
                    {"error": "Use POST /api/secrets/<id>/consume"},
                    extra_headers={"Allow": "POST, DELETE"},
                )
            if not self._check_fetch_metadata_mutation():
                return
            if self.headers.get("Sec-Fetch-Dest", "").strip().lower() != "empty":
                return self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Legacy GET consume requires Sec-Fetch-Dest: empty"},
                )
            if not self._enforce_rate_limit(
                self.read_rate_limiter,
                "Too many requests. Please slow down and try again shortly.",
            ):
                return
            return self._consume_secret_response(secret_id)

        # GET /api/drops/<id>/meta
        if len(parts) == 5 and parts[1] == "api" and parts[2] == "drops" and parts[4] == "meta":
            if not self._enforce_rate_limit(
                self.read_rate_limiter,
                "Too many requests. Please slow down and try again shortly.",
            ):
                return
            drop_id = parts[3]
            if not SECRET_ID_PATTERN.fullmatch(drop_id):
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid drop ID"})
            try:
                meta = self.db.get_drop_meta(drop_id)
            except Exception as e:
                sys.stderr.write(f"[Server] Error getting drop meta '{drop_id}': {e}\n")
                return self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal server error"})
            if not meta:
                return self._send_json(HTTPStatus.NOT_FOUND, {"error": "Drop not found or expired"})
            return self._send_json(HTTPStatus.OK, meta)

        return self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        parts = path.split("/")

        # POST /api/secrets
        if path == "/api/secrets":
            if not self._check_fetch_metadata_mutation():
                return
            if not self._enforce_rate_limit(
                self.rate_limiter,
                "Too many secrets created. Please slow down and try again shortly.",
            ):
                return

            data = self._read_json_body(MAX_PAYLOAD_BYTES)
            if data is None:
                return

            ciphertext = data.get("ciphertext")
            iv = data.get("iv")
            salt = data.get("salt")
            max_views = self._parse_strict_int(data.get("max_views", 1), 1, MAX_VIEWS)
            ttl_seconds = self._parse_strict_int(data.get("ttl_seconds", 3600), MIN_TTL_SECONDS, MAX_TTL_SECONDS)

            if max_views is None or ttl_seconds is None:
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid 'max_views' or 'ttl_seconds'"})
            if not ciphertext or not isinstance(ciphertext, str):
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing or invalid 'ciphertext'"})
            if not iv or not isinstance(iv, str) or len(iv) > 256:
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing or invalid 'iv'"})
            if salt is not None and (not isinstance(salt, str) or len(salt) > 128):
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid 'salt'"})

            receipt = bool(data.get("receipt", False))
            secret_id = secrets.token_urlsafe(16)

            try:
                result = self.db.save_secret(
                    secret_id=secret_id,
                    ciphertext=ciphertext,
                    iv=iv,
                    salt=salt,
                    max_views=max_views,
                    ttl_seconds=ttl_seconds,
                    receipt=receipt,
                )
            except PayloadTooLargeError as e:
                return self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": str(e)})
            except Exception as e:
                sys.stderr.write(f"[Server] Error saving secret: {e}\n")
                return self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal server error"})
            self.stats.inc("created")
            return self._send_json(HTTPStatus.CREATED, result)

        # POST /api/secrets/chunked/init
        if path == "/api/secrets/chunked/init":
            if not self._check_fetch_metadata_mutation():
                return
            if not self._enforce_rate_limit(
                self.rate_limiter,
                "Too many secrets created. Please slow down and try again shortly.",
            ):
                return

            data = self._read_json_body(MAX_PAYLOAD_BYTES)
            if data is None:
                return

            ciphertext = data.get("ciphertext")
            iv = data.get("iv")
            salt = data.get("salt")
            max_views = self._parse_strict_int(data.get("max_views", 1), 1, MAX_VIEWS)
            ttl_seconds = self._parse_strict_int(data.get("ttl_seconds", 3600), MIN_TTL_SECONDS, MAX_TTL_SECONDS)
            total_chunks = self._parse_strict_int(data.get("total_chunks"), 1, MAX_CHUNKS)

            if max_views is None or ttl_seconds is None:
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid 'max_views' or 'ttl_seconds'"})
            if total_chunks is None:
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"'total_chunks' must be an integer between 1 and {MAX_CHUNKS}"})
            if not ciphertext or not isinstance(ciphertext, str):
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing or invalid 'ciphertext'"})
            if not iv or not isinstance(iv, str) or len(iv) > 256:
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing or invalid 'iv'"})
            if salt is not None and (not isinstance(salt, str) or len(salt) > 128):
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid 'salt'"})

            receipt = bool(data.get("receipt", False))
            secret_id = secrets.token_urlsafe(16)
            try:
                result = self.db.init_chunked_secret(
                    secret_id=secret_id,
                    ciphertext=ciphertext,
                    iv=iv,
                    total_chunks=total_chunks,
                    salt=salt,
                    max_views=max_views,
                    ttl_seconds=ttl_seconds,
                    receipt=receipt,
                )
            except PayloadTooLargeError as e:
                return self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": str(e)})
            except Exception as e:
                sys.stderr.write(f"[Server] Error initializing chunked secret: {e}\n")
                return self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal server error"})
            return self._send_json(HTTPStatus.CREATED, result)

        # POST /api/secrets/<id>/finalize
        if len(parts) == 5 and parts[1] == "api" and parts[2] == "secrets" and parts[4] == "finalize":
            if not self._check_fetch_metadata_mutation():
                return
            if not self._enforce_rate_limit(
                self.rate_limiter,
                "Too many requests. Please slow down and try again shortly.",
            ):
                return
            secret_id = parts[3]
            if not SECRET_ID_PATTERN.fullmatch(secret_id):
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid secret ID"})
            upload_token = self.headers.get("X-BurnBin-Upload-Token", "").strip()
            if not upload_token:
                return self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing upload token"})
            try:
                outcome, result = self.db.finalize_chunked_secret(secret_id, upload_token)
            except ConcurrencyConflictError as e:
                return self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(e)})
            except Exception as e:
                sys.stderr.write(f"[Server] Error finalizing chunked secret '{secret_id}': {e}\n")
                return self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal server error"})

            if outcome == "forbidden":
                return self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid upload token"})
            if outcome == "not_found":
                return self._send_json(HTTPStatus.NOT_FOUND, {"error": "Secret not found or expired"})
            if outcome == "conflict":
                return self._send_json(HTTPStatus.CONFLICT, {"error": "Secret already finalized"})
            if outcome == "incomplete":
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing chunks", **(result or {})})
            self.stats.inc("created")
            return self._send_json(HTTPStatus.OK, result)

        # POST /api/secrets/<id>/consume
        if len(parts) == 5 and parts[1] == "api" and parts[2] == "secrets" and parts[4] == "consume":
            if not self._check_fetch_metadata_mutation():
                return
            if not self._enforce_rate_limit(
                self.read_rate_limiter,
                "Too many requests. Please slow down and try again shortly.",
            ):
                return
            return self._consume_secret_response(parts[3])

        # POST /api/secrets/<id>/chunks/complete
        if len(parts) == 6 and parts[1] == "api" and parts[2] == "secrets" and parts[4] == "chunks" and parts[5] == "complete":
            if not self._check_fetch_metadata_mutation():
                return
            if not self._enforce_rate_limit(
                self.chunk_rate_limiter or self.read_rate_limiter,
                "Too many requests. Please slow down and try again shortly.",
            ):
                return
            secret_id = parts[3]
            if not SECRET_ID_PATTERN.fullmatch(secret_id):
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid secret ID"})
            chunk_token = self.headers.get("X-BurnBin-Chunk-Token", "").strip()
            if not chunk_token:
                return self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing chunk token"})
            try:
                outcome = self.db.complete_chunks(secret_id, chunk_token)
            except ConcurrencyConflictError as e:
                return self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(e)})
            except Exception as e:
                sys.stderr.write(f"[Server] Error completing chunks for '{secret_id}': {e}\n")
                return self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal server error"})
            if outcome == "forbidden":
                return self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid chunk token"})
            if outcome == "not_found":
                return self._send_json(HTTPStatus.NOT_FOUND, {"error": "Secret or chunk session not found"})
            return self._send_json(HTTPStatus.OK, {"completed": True})

        # POST /api/drops
        if path == "/api/drops":
            if not self._check_fetch_metadata_mutation():
                return
            if not self._enforce_rate_limit(
                self.rate_limiter,
                "Too many drops created. Please slow down and try again shortly.",
            ):
                return
            data = self._read_json_body(MAX_PAYLOAD_BYTES)
            if data is None:
                return
            pub_fp = data.get("pub_fingerprint")
            if not isinstance(pub_fp, str) or not FINGERPRINT_64_HEX_PATTERN.fullmatch(pub_fp.strip()):
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid 'pub_fingerprint' (expected 64 hex characters)"})
            ttl_seconds = self._parse_strict_int(data.get("ttl_seconds", 3600), MIN_TTL_SECONDS, MAX_TTL_SECONDS)
            if ttl_seconds is None:
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid 'ttl_seconds'"})
            drop_id = secrets.token_urlsafe(16)
            try:
                result = self.db.create_drop(drop_id, pub_fp.strip().lower(), ttl_seconds=ttl_seconds)
            except Exception as e:
                sys.stderr.write(f"[Server] Error creating drop: {e}\n")
                return self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal server error"})
            self.stats.inc("drops_created")
            return self._send_json(HTTPStatus.CREATED, result)

        # POST /api/drops/<id>/submit
        if len(parts) == 5 and parts[1] == "api" and parts[2] == "drops" and parts[4] == "submit":
            if not self._check_fetch_metadata_mutation():
                return
            if not self._enforce_rate_limit(
                self.rate_limiter,
                "Too many requests. Please slow down and try again shortly.",
            ):
                return
            drop_id = parts[3]
            if not SECRET_ID_PATTERN.fullmatch(drop_id):
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid drop ID"})
            write_token = self.headers.get("X-BurnBin-Write-Token", "").strip()
            if not write_token:
                return self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing write token"})
            data = self._read_json_body(MAX_PAYLOAD_BYTES)
            if data is None:
                return
            ciphertext = data.get("ciphertext")
            iv = data.get("iv")
            ephemeral_pub = data.get("ephemeral_pub")
            if not ciphertext or not isinstance(ciphertext, str):
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing or invalid 'ciphertext'"})
            if not iv or not isinstance(iv, str) or len(iv) > 256:
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing or invalid 'iv'"})
            if not ephemeral_pub or not isinstance(ephemeral_pub, str) or len(ephemeral_pub) > 512:
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing or invalid 'ephemeral_pub'"})

            try:
                outcome = self.db.submit_drop(drop_id, write_token, ciphertext, iv, ephemeral_pub)
            except PayloadTooLargeError as e:
                return self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": str(e)})
            except ConcurrencyConflictError as e:
                return self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(e)})
            except Exception as e:
                sys.stderr.write(f"[Server] Error submitting drop '{drop_id}': {e}\n")
                return self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal server error"})

            if outcome == "forbidden":
                return self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid write token"})
            if outcome == "not_found":
                return self._send_json(HTTPStatus.NOT_FOUND, {"error": "Drop not found or expired"})
            if outcome == "conflict":
                return self._send_json(HTTPStatus.CONFLICT, {"error": "Drop already filled"})
            return self._send_json(HTTPStatus.OK, {"id": drop_id, "status": "filled"})

        # POST /api/drops/<id>/consume
        if len(parts) == 5 and parts[1] == "api" and parts[2] == "drops" and parts[4] == "consume":
            if not self._check_fetch_metadata_mutation():
                return
            if not self._enforce_rate_limit(
                self.read_rate_limiter,
                "Too many requests. Please slow down and try again shortly.",
            ):
                return
            drop_id = parts[3]
            if not SECRET_ID_PATTERN.fullmatch(drop_id):
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid drop ID"})
            read_token = self.headers.get("X-BurnBin-Read-Token", "").strip()
            if not read_token:
                return self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing read token"})
            try:
                outcome, result = self.db.consume_drop(drop_id, read_token)
            except ConcurrencyConflictError as e:
                return self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(e)})
            except Exception as e:
                sys.stderr.write(f"[Server] Error consuming drop '{drop_id}': {e}\n")
                return self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal server error"})

            if outcome == "forbidden":
                return self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid read token"})
            if outcome == "not_found":
                return self._send_json(HTTPStatus.NOT_FOUND, {"error": "Drop not found or expired"})
            if outcome == "conflict":
                return self._send_json(HTTPStatus.CONFLICT, {"error": "Drop is still open"})
            self.stats.inc("drops_consumed")
            return self._send_json(HTTPStatus.OK, result)

        return self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})

    def do_PUT(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        parts = path.split("/")

        # PUT /api/secrets/<id>/chunks/<index>
        if len(parts) == 6 and parts[1] == "api" and parts[2] == "secrets" and parts[4] == "chunks":
            if not self._check_fetch_metadata_mutation():
                return
            if not self._enforce_rate_limit(
                self.chunk_rate_limiter or self.rate_limiter,
                "Too many chunk uploads. Please slow down and try again shortly.",
            ):
                return
            secret_id, idx_str = parts[3], parts[5]
            if not SECRET_ID_PATTERN.fullmatch(secret_id):
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid secret ID"})
            if not idx_str.isdigit():
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid chunk index"})
            upload_token = self.headers.get("X-BurnBin-Upload-Token", "").strip()
            if not upload_token:
                return self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing upload token"})

            data = self._read_json_body(MAX_CHUNK_BODY_BYTES)
            if data is None:
                return
            ciphertext = data.get("ciphertext")
            iv = data.get("iv")
            if not ciphertext or not isinstance(ciphertext, str):
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing or invalid 'ciphertext'"})
            if not iv or not isinstance(iv, str) or len(iv) > 256:
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing or invalid 'iv'"})

            idx = int(idx_str)
            try:
                outcome = self.db.put_chunk(secret_id, idx, ciphertext, iv, upload_token)
            except PayloadTooLargeError as e:
                return self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": str(e)})
            except Exception as e:
                sys.stderr.write(f"[Server] Error storing chunk {idx} for '{secret_id}': {e}\n")
                return self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal server error"})

            if outcome == "forbidden":
                return self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid upload token"})
            if outcome == "not_found":
                return self._send_json(HTTPStatus.NOT_FOUND, {"error": "Secret not found or expired"})
            if outcome == "conflict":
                return self._send_json(HTTPStatus.CONFLICT, {"error": "Secret already finalized"})
            if outcome == "bad_index":
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Chunk index out of range"})
            return self._send_json(HTTPStatus.OK, {"stored": True, "index": idx})

        return self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})

    def do_DELETE(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        parts = path.split("/")

        # DELETE /api/secrets/<id>
        if len(parts) == 4 and parts[1] == "api" and parts[2] == "secrets":
            if not self._check_fetch_metadata_mutation():
                return
            if not self._enforce_rate_limit(
                self.read_rate_limiter,
                "Too many requests. Please slow down and try again shortly.",
            ):
                return
            secret_id = parts[3]
            if not SECRET_ID_PATTERN.fullmatch(secret_id):
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid secret ID"})

            delete_token = self.headers.get("X-BurnBin-Delete-Token", "").strip()
            if not delete_token:
                return self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing revocation token"})

            try:
                outcome = self.db.revoke_secret(secret_id, delete_token)
            except ConcurrencyConflictError as e:
                return self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(e)})
            except Exception as e:
                sys.stderr.write(f"[Server] Error revoking secret '{secret_id}': {e}\n")
                return self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal server error"})
            if outcome == "ok":
                self.stats.inc("revoked")
                return self._send_json(HTTPStatus.OK, {"revoked": True, "id": secret_id})
            if outcome == "forbidden":
                return self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid revocation token"})
            return self._send_json(HTTPStatus.NOT_FOUND, {"error": "Secret not found, expired, or already destroyed"})

        # DELETE /api/drops/<id>
        if len(parts) == 4 and parts[1] == "api" and parts[2] == "drops":
            if not self._check_fetch_metadata_mutation():
                return
            if not self._enforce_rate_limit(
                self.read_rate_limiter,
                "Too many requests. Please slow down and try again shortly.",
            ):
                return
            drop_id = parts[3]
            if not SECRET_ID_PATTERN.fullmatch(drop_id):
                return self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid drop ID"})

            read_token = self.headers.get("X-BurnBin-Read-Token", "").strip()
            if not read_token:
                return self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing read token"})

            try:
                outcome = self.db.revoke_drop(drop_id, read_token)
            except ConcurrencyConflictError as e:
                return self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(e)})
            except Exception as e:
                sys.stderr.write(f"[Server] Error revoking drop '{drop_id}': {e}\n")
                return self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal server error"})
            if outcome == "ok":
                return self._send_json(HTTPStatus.OK, {"revoked": True, "id": drop_id})
            if outcome == "forbidden":
                return self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid read token"})
            return self._send_json(HTTPStatus.NOT_FOUND, {"error": "Drop not found or expired"})

        return self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})


def run_background_purger(
    db: SecretStore,
    interval_seconds: int = 60,
    stats: Optional[ServerStats] = None,
    stop_event: Optional[threading.Event] = None,
):
    """Periodically purges expired secrets/drops/receipts in a daemon thread."""
    while True:
        if stop_event is not None:
            if stop_event.wait(interval_seconds):
                break
        else:
            time.sleep(interval_seconds)
        try:
            purged = db.purge_expired()
            if purged > 0:
                if stats is not None:
                    stats.inc("purged", purged)
                print(f"[Purger] Removed {purged} expired records.")
        except Exception as e:
            print(f"[Purger] Error purging records: {e}", file=sys.stderr)


def run_server(host: str = "0.0.0.0", port: int = 8000, db_path: str = "secrets.db"):
    os.makedirs(STATIC_DIR, exist_ok=True)

    db = create_secret_store(db_path=db_path)
    stats = ServerStats()
    stop_event = threading.Event()

    purger_thread = threading.Thread(
        target=run_background_purger,
        args=(db, 60, stats, stop_event),
        daemon=True,
    )
    purger_thread.start()

    max_req = int(os.environ.get("RATE_LIMIT_MAX", 30))
    read_max_req = int(os.environ.get("READ_RATE_LIMIT_MAX", 60))
    chunk_max_req = int(os.environ.get("CHUNK_RATE_LIMIT_MAX", 300))
    window_sec = int(os.environ.get("RATE_LIMIT_WINDOW", 60))
    max_conns = int(os.environ.get("MAX_CONCURRENT_CONNECTIONS", MAX_CONCURRENT_CONNECTIONS))

    limiter = RateLimiter(max_requests=max_req, window_seconds=window_sec)
    read_limiter = RateLimiter(max_requests=read_max_req, window_seconds=window_sec)
    chunk_limiter = RateLimiter(max_requests=chunk_max_req, window_seconds=window_sec)

    class BoundRequestHandler(SecretRequestHandler):
        pass

    BoundRequestHandler.db = db
    BoundRequestHandler.stats = stats
    BoundRequestHandler.rate_limiter = limiter
    BoundRequestHandler.read_rate_limiter = read_limiter
    BoundRequestHandler.chunk_rate_limiter = chunk_limiter

    server = BoundedThreadingHTTPServer((host, port), BoundRequestHandler, max_concurrent=max_conns)

    def _shutdown_handler(signum, frame):
        stop_event.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    try:
        signal.signal(signal.SIGINT, _shutdown_handler)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _shutdown_handler)
    except ValueError:
        pass

    print(f"BurnBin v{APP_VERSION} running at http://{host}:{port}/")
    storage_desc = os.path.abspath(db_path) if db.backend_name == "sqlite" else f"Firestore ({getattr(db, 'project_id', '')})"
    print(f"Storage ({db.backend_name}): {storage_desc}")
    print("Zero-Knowledge client-side encryption ready.")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
    finally:
        stop_event.set()
        server.server_close()


if __name__ == "__main__":
    default_port = int(os.environ.get("PORT", 8000))
    default_db = os.environ.get("DB_PATH", "secrets.db")

    parser = argparse.ArgumentParser(description="Zero-Knowledge Self-Destructing Secret Pastebin")
    parser.add_argument("--host", default="0.0.0.0", help="Host address to bind to (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=default_port, help=f"Port to bind to (default: {default_port})")
    parser.add_argument("--db", default=default_db, help=f"Path to SQLite database (default: {default_db})")

    args = parser.parse_args()
    run_server(host=args.host, port=args.port, db_path=args.db)
