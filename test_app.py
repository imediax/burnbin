"""
Automated Integration and Unit Tests for BurnBin Backend & Storage.
"""

import io
import json
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr
from http.server import BaseHTTPRequestHandler
from urllib import error, request

import app as app_module
from app import BoundedThreadingHTTPServer, RateLimiter, SecretRequestHandler, ServerStats
from db import ConcurrencyConflictError, FirestoreSecretDB, PayloadTooLargeError, SecretDB


class TestSecretDB(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.db_path = os.path.join(self.temp_dir, "test_secrets.db")
        self.db = SecretDB(self.db_path)

    def tearDown(self):
        shutil.rmtree(self.temp_dir)

    def test_save_and_get_meta(self):
        secret_id = "test-secret-1234"
        res = self.db.save_secret(
            secret_id=secret_id,
            ciphertext="my-encrypted-data",
            iv="iv123456",
            salt="salt123456",
            max_views=1,
            ttl_seconds=3600,
        )
        self.assertEqual(res["id"], secret_id)

        meta = self.db.get_meta(secret_id)
        self.assertIsNotNone(meta)
        self.assertEqual(meta["id"], secret_id)
        self.assertTrue(meta["requires_passphrase"])
        self.assertEqual(meta["views_left"], 1)
        self.assertFalse(meta["chunked"])
        self.assertEqual(meta["total_chunks"], 0)

    def test_single_use_burn_on_read(self):
        secret_id = "test-secret-single"
        self.db.save_secret(
            secret_id=secret_id,
            ciphertext="single-use-cipher",
            iv="single-iv",
            max_views=1,
            ttl_seconds=300,
        )

        res = self.db.consume_secret(secret_id)
        self.assertIsNotNone(res)
        self.assertEqual(res["ciphertext"], "single-use-cipher")
        self.assertTrue(res["burned"])
        self.assertEqual(res["views_left"], 0)

        self.assertIsNone(self.db.consume_secret(secret_id))
        self.assertIsNone(self.db.get_meta(secret_id))

    def test_multi_view_secret(self):
        secret_id = "test-secret-multi"
        self.db.save_secret(
            secret_id=secret_id,
            ciphertext="multi-cipher",
            iv="multi-iv",
            max_views=3,
            ttl_seconds=300,
        )

        res1 = self.db.consume_secret(secret_id)
        self.assertFalse(res1["burned"])
        self.assertEqual(res1["views_left"], 2)

        res2 = self.db.consume_secret(secret_id)
        self.assertFalse(res2["burned"])
        self.assertEqual(res2["views_left"], 1)

        res3 = self.db.consume_secret(secret_id)
        self.assertTrue(res3["burned"])
        self.assertEqual(res3["views_left"], 0)

        self.assertIsNone(self.db.consume_secret(secret_id))

    def test_expiration_purge_and_wal_checkpoint(self):
        secret_id = "test-secret-expired"
        created = self.db.save_secret(
            secret_id=secret_id,
            ciphertext="expired-cipher",
            iv="expired-iv",
            max_views=1,
            ttl_seconds=1,
            receipt=True,
        )
        drop = self.db.create_drop("test-drop-exp-12", "a" * 64, ttl_seconds=1)
        time.sleep(1.2)

        purged = self.db.purge_expired()
        self.assertGreaterEqual(purged, 2)

        # Secret and drop are gone, but receipt tombstone persists as expired
        self.assertIsNone(self.db.consume_secret(secret_id))
        self.assertIsNone(self.db.get_drop_meta(drop["id"]))
        outcome, rec = self.db.get_receipt(secret_id, created["status_token"])
        self.assertEqual(outcome, "ok")
        self.assertEqual(rec["outcome"], "expired")

    def test_concurrent_consume_atomicity_sqlite(self):
        single_id = "conc-single-1234"
        self.db.save_secret(single_id, "cipher", "iv", max_views=1, ttl_seconds=300)

        def try_consume(sid):
            return self.db.consume_secret(sid)

        with ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(try_consume, [single_id] * 10))
        successes = [r for r in results if r is not None]
        self.assertEqual(len(successes), 1)
        self.assertTrue(successes[0]["burned"])

        multi_id = "conc-multi-12345"
        self.db.save_secret(multi_id, "cipher-m", "iv-m", max_views=3, ttl_seconds=300)
        with ThreadPoolExecutor(max_workers=10) as pool:
            results_m = list(pool.map(try_consume, [multi_id] * 10))
        successes_m = [r for r in results_m if r is not None]
        self.assertEqual(len(successes_m), 3)
        self.assertEqual(sorted(r["views_left"] for r in successes_m), [0, 1, 2])


class TestSecretServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.mkdtemp()
        cls.db_path = os.path.join(cls.temp_dir, "test_server.db")
        cls.db = SecretDB(cls.db_path)

        class BoundHandler(SecretRequestHandler):
            pass

        BoundHandler.db = cls.db
        BoundHandler.stats = ServerStats()
        BoundHandler.chunk_rate_limiter = RateLimiter(max_requests=300, window_seconds=60)

        cls.server = BoundedThreadingHTTPServer(("127.0.0.1", 0), BoundHandler, max_concurrent=64)
        cls.port = cls.server.server_port
        cls.base_url = f"http://127.0.0.1:{cls.port}"

        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        shutil.rmtree(cls.temp_dir)

    def _json_req(self, path: str, method: str = "GET", body=None, headers=None):
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            if isinstance(body, (bytes, bytearray)):
                data = body
            else:
                data = json.dumps(body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
        elif method == "POST":
            data = b""
        req = request.Request(f"{self.base_url}{path}", data=data, headers=hdrs, method=method)
        with request.urlopen(req) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, resp.headers, json.loads(raw) if raw else {}

    def test_create_and_burn_flow(self):
        status, _, data = self._json_req(
            "/api/secrets",
            method="POST",
            body={
                "ciphertext": "encrypted-payload-12345",
                "iv": "abcdef123456",
                "salt": None,
                "max_views": 1,
                "ttl_seconds": 600,
            },
        )
        self.assertEqual(status, 201)
        secret_id = data["id"]

        # Check metadata without burning
        status, _, meta = self._json_req(f"/api/secrets/{secret_id}/meta")
        self.assertEqual(status, 200)
        self.assertEqual(meta["views_left"], 1)
        self.assertFalse(meta["requires_passphrase"])
        self.assertFalse(meta["chunked"])

        # Consume via POST /consume
        status, _, body = self._json_req(f"/api/secrets/{secret_id}/consume", method="POST")
        self.assertEqual(status, 200)
        self.assertEqual(body["ciphertext"], "encrypted-payload-12345")
        self.assertTrue(body["burned"])

        # Subsequent retrieval must be 404 (Burned)
        with self.assertRaises(error.HTTPError) as ctx:
            self._json_req(f"/api/secrets/{secret_id}/consume", method="POST")
        self.assertEqual(ctx.exception.code, 404)

    def test_legacy_get_consume_405_and_opt_in_guards(self):
        _, _, created = self._json_req(
            "/api/secrets",
            method="POST",
            body={"ciphertext": "legacy-test", "iv": "iv123"},
        )
        sid = created["id"]

        # Default: GET /api/secrets/<id> returns 405 with Allow: POST, DELETE
        with self.assertRaises(error.HTTPError) as ctx:
            request.urlopen(f"{self.base_url}/api/secrets/{sid}")
        self.assertEqual(ctx.exception.code, 405)
        self.assertEqual(ctx.exception.headers.get("Allow"), "POST, DELETE")

        # When ALLOW_LEGACY_GET_CONSUME=1, require Sec-Fetch-Site and Sec-Fetch-Dest: empty
        old = os.environ.get("ALLOW_LEGACY_GET_CONSUME")
        os.environ["ALLOW_LEGACY_GET_CONSUME"] = "1"
        try:
            # Missing Sec-Fetch-Dest: empty -> 403
            with self.assertRaises(error.HTTPError) as ctx_no_dest:
                request.urlopen(f"{self.base_url}/api/secrets/{sid}")
            self.assertEqual(ctx_no_dest.exception.code, 403)

            # Cross-site -> 403
            with self.assertRaises(error.HTTPError) as ctx_cross:
                request.urlopen(
                    request.Request(
                        f"{self.base_url}/api/secrets/{sid}",
                        headers={"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Dest": "empty"},
                    )
                )
            self.assertEqual(ctx_cross.exception.code, 403)

            # Valid same-origin + empty -> 200
            status, _, data = self._json_req(
                f"/api/secrets/{sid}",
                headers={"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Dest": "empty"},
            )
            self.assertEqual(status, 200)
            self.assertTrue(data["burned"])
        finally:
            if old is None:
                os.environ.pop("ALLOW_LEGACY_GET_CONSUME", None)
            else:
                os.environ["ALLOW_LEGACY_GET_CONSUME"] = old

    def test_static_routes_health_stats_and_config(self):
        with request.urlopen(f"{self.base_url}/") as resp:
            self.assertEqual(resp.status, 200)
            body = resp.read()
            self.assertIn(b"BurnBin", body)
            self.assertEqual(resp.headers.get("X-Robots-Tag"), "noindex, nofollow, noarchive")
            self.assertEqual(resp.headers.get("Server"), "BurnBin")

        with request.urlopen(f"{self.base_url}/secret/dummy-id") as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn(b"BurnBin", resp.read())

        with request.urlopen(f"{self.base_url}/robots.txt") as resp:
            self.assertEqual(resp.status, 200)
            robots = resp.read().decode("utf-8")
            self.assertIn("Disallow: /secret/", robots)
            self.assertIn("Disallow: /drop/", robots)
            self.assertIn("Disallow: /api/", robots)

        with request.urlopen(f"{self.base_url}/static/crypto.js") as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn(b"SecretCrypto", resp.read())

        # /health without stats vs /health?stats=1
        status, hdrs, health = self._json_req("/health")
        self.assertEqual(status, 200)
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["version"], app_module.APP_VERSION)
        self.assertNotIn("stats", health)
        self.assertEqual(hdrs.get("Referrer-Policy"), "no-referrer")
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")

        status, _, health_stats = self._json_req("/health?stats=1")
        self.assertEqual(status, 200)
        self.assertIn("stats", health_stats)
        for key in ("created", "consumed", "revoked", "purged", "rate_limited", "drops_created", "drops_consumed"):
            self.assertIn(key, health_stats["stats"])

        # /api/config
        status, _, cfg = self._json_req("/api/config")
        self.assertEqual(status, 200)
        self.assertEqual(cfg["version"], app_module.APP_VERSION)
        self.assertEqual(cfg["storage"], "sqlite")
        self.assertEqual(cfg["max_payload_bytes"], 2097152)
        self.assertEqual(cfg["max_ciphertext_chars"], 2000000)
        self.assertEqual(cfg["max_attachment_bytes"], 1048576)
        self.assertEqual(cfg["max_chunked_total_bytes"], 26214400)
        self.assertEqual(cfg["chunk_size_bytes"], 524288)
        self.assertEqual(cfg["default_link_format"], "hash")
        self.assertTrue(cfg["features"]["receipts"])
        self.assertTrue(cfg["features"]["drops"])
        self.assertTrue(cfg["features"]["chunked_uploads"])

    def test_input_validation_overflow_and_traversal_protection(self):
        # Bad JSON / strict int / out-of-range / 1e999 Infinity OverflowError guard
        bad_bodies = [
            b"[1,2,3]",
            b"null",
            b'{"ciphertext": "abc", "iv": "def", "max_views": 1e999}',
            b'{"ciphertext": "abc", "iv": "def", "ttl_seconds": 1e999}',
            json.dumps({"ciphertext": "abc", "iv": "def", "max_views": "bad"}).encode(),
            json.dumps({"ciphertext": "abc", "iv": "def", "max_views": True}).encode(),
            json.dumps({"ciphertext": "abc", "iv": "def", "max_views": 1.5}).encode(),
            json.dumps({"ciphertext": "abc", "iv": "def", "max_views": 0}).encode(),
            json.dumps({"ciphertext": "abc", "iv": "def", "max_views": 21}).encode(),
            json.dumps({"ciphertext": "abc", "iv": "def", "ttl_seconds": 59}).encode(),
            json.dumps({"ciphertext": "abc", "iv": "def", "ttl_seconds": 2592001}).encode(),
            json.dumps({"ciphertext": "abc", "iv": "def", "salt": 123}).encode(),
        ]
        for bad_body in bad_bodies:
            req = request.Request(
                f"{self.base_url}/api/secrets",
                data=bad_body,
                headers={"Content-Type": "application/json"},
            )
            with self.assertRaises(error.HTTPError) as ctx:
                request.urlopen(req)
            self.assertEqual(ctx.exception.code, 400)
            self.assertEqual(ctx.exception.headers.get("X-Frame-Options"), "DENY")

        # Content-Length > MAX_PAYLOAD_BYTES -> 413
        s_over = socket.create_connection(("127.0.0.1", self.port), timeout=5.0)
        try:
            s_over.sendall(
                f"POST /api/secrets HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {app_module.MAX_PAYLOAD_BYTES + 1}\r\n\r\n".encode(
                    "ascii"
                )
            )
            over_resp = s_over.recv(4096).decode("utf-8", errors="replace")
            self.assertRegex(over_resp, r"HTTP/1\.[01] 413 ")
        finally:
            s_over.close()

        # Static path traversal / null byte / Windows drive / backslash + security headers on error
        for bad_path in [
            "/static/../app.py",
            "/static/%2e%2e/app.py",
            "/static/%00",
            "/static/D:/Windows/System32",
            "/static/..\\app.py",
        ]:
            with self.assertRaises(error.HTTPError) as ctx:
                request.urlopen(f"{self.base_url}{bad_path}")
            self.assertEqual(ctx.exception.code, 403)
            self.assertEqual(ctx.exception.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(ctx.exception.headers.get("X-Frame-Options"), "DENY")
            self.assertIn("default-src 'self'", ctx.exception.headers.get("Content-Security-Policy", ""))

        # Missing static file returns 404 JSON WITH security headers (never send_error HTML)
        with self.assertRaises(error.HTTPError) as nf_ctx:
            request.urlopen(f"{self.base_url}/static/does-not-exist-123.js")
        self.assertEqual(nf_ctx.exception.code, 404)
        self.assertEqual(nf_ctx.exception.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(nf_ctx.exception.headers.get("Referrer-Policy"), "no-referrer")

    def test_log_redaction_strips_query_key_and_drop_params(self):
        class DummyHandler(SecretRequestHandler):
            def __init__(self):
                pass

            def address_string(self):
                return "127.0.0.1"

            def log_date_time_string(self):
                return "now"

        handler = DummyHandler()
        buf = io.StringIO()
        with redirect_stderr(buf):
            handler.log_message('"%s" %s %s', "GET /secret/AbCdEf123456?key=0123456789abcdef HTTP/1.1", "200", "-")
            handler.log_message('"%s" %s %s', "GET /drop/DropId123456?token=supersecret HTTP/1.1", "200", "-")
        logged = buf.getvalue()
        self.assertNotIn("0123456789abcdef", logged)
        self.assertNotIn("supersecret", logged)
        self.assertIn("?key=[REDACTED]", logged)
        self.assertIn("/drop/DropId123456?[REDACTED]", logged)

    def test_rate_limiter_lru_cap_and_pruning(self):
        limiter = RateLimiter(max_requests=2, window_seconds=60, max_entries=3)
        self.assertTrue(limiter.allow("10.0.0.1")[0])
        self.assertTrue(limiter.allow("10.0.0.2")[0])
        self.assertTrue(limiter.allow("10.0.0.3")[0])
        # Touch 10.0.0.1 so 10.0.0.2 becomes LRU
        self.assertTrue(limiter.allow("10.0.0.1")[0])
        # Adding 10.0.0.4 evicts 10.0.0.2, keeping total entries <= 3
        self.assertTrue(limiter.allow("10.0.0.4")[0])
        self.assertEqual(len(limiter._hits), 3)
        self.assertNotIn("10.0.0.2", limiter._hits)
        # 10.0.0.1 already hit 2 times -> blocked
        allowed, retry_after = limiter.allow("10.0.0.1")
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry_after, 1)

    def test_trust_proxy_hops_default_zero_and_malformed_xff(self):
        original_limiter = self.server.RequestHandlerClass.rate_limiter
        self.server.RequestHandlerClass.rate_limiter = RateLimiter(max_requests=1, window_seconds=60)
        old_hops = os.environ.pop("TRUST_PROXY_HOPS", None)
        try:
            # With default TRUST_PROXY_HOPS=0, rotating XFF must NOT bypass rate limit
            _, _, _ = self._json_req(
                "/api/secrets",
                method="POST",
                body={"ciphertext": "a", "iv": "b"},
                headers={"X-Forwarded-For": "203.0.113.10"},
            )
            with self.assertRaises(error.HTTPError) as ctx:
                self._json_req(
                    "/api/secrets",
                    method="POST",
                    body={"ciphertext": "a", "iv": "b"},
                    headers={"X-Forwarded-For": "203.0.113.11"},
                )
            self.assertEqual(ctx.exception.code, 429)

            # With TRUST_PROXY_HOPS=1 and malformed XFF, falls back to peer IP (already rate-limited)
            os.environ["TRUST_PROXY_HOPS"] = "1"
            with self.assertRaises(error.HTTPError) as ctx_bad_xff:
                self._json_req(
                    "/api/secrets",
                    method="POST",
                    body={"ciphertext": "a", "iv": "b"},
                    headers={"X-Forwarded-For": "not-an-ip-address"},
                )
            self.assertEqual(ctx_bad_xff.exception.code, 429)
        finally:
            self.server.RequestHandlerClass.rate_limiter = original_limiter
            if old_hops is not None:
                os.environ["TRUST_PROXY_HOPS"] = old_hops
            else:
                os.environ.pop("TRUST_PROXY_HOPS", None)

    def test_proxy_xff_spoof_resistant_and_read_rate_limit(self):
        original_create = self.server.RequestHandlerClass.rate_limiter
        original_read = self.server.RequestHandlerClass.read_rate_limiter
        self.server.RequestHandlerClass.rate_limiter = RateLimiter(max_requests=1, window_seconds=60)
        self.server.RequestHandlerClass.read_rate_limiter = RateLimiter(max_requests=2, window_seconds=60)
        old_hops = os.environ.get("TRUST_PROXY_HOPS")
        os.environ["TRUST_PROXY_HOPS"] = "1"
        try:
            payload = {"ciphertext": "abc", "iv": "def"}
            status, _, _ = self._json_req(
                "/api/secrets",
                method="POST",
                body=payload,
                headers={"X-Forwarded-For": "1.1.1.1, 198.51.100.77"},
            )
            self.assertEqual(status, 201)

            with self.assertRaises(error.HTTPError) as ctx:
                self._json_req(
                    "/api/secrets",
                    method="POST",
                    body=payload,
                    headers={"X-Forwarded-For": "2.2.2.2, 198.51.100.77"},
                )
            self.assertEqual(ctx.exception.code, 429)
            self.assertIsNotNone(ctx.exception.headers.get("Retry-After"))

            for _ in range(2):
                with self.assertRaises(error.HTTPError) as m_ctx:
                    self._json_req(
                        "/api/secrets/nonexistent1234/meta",
                        headers={"X-Forwarded-For": "9.9.9.9, 198.51.100.88"},
                    )
                self.assertEqual(m_ctx.exception.code, 404)

            with self.assertRaises(error.HTTPError) as rl_ctx:
                self._json_req(
                    "/api/secrets/nonexistent1234/meta",
                    headers={"X-Forwarded-For": "8.8.8.8, 198.51.100.88"},
                )
            self.assertEqual(rl_ctx.exception.code, 429)
        finally:
            self.server.RequestHandlerClass.rate_limiter = original_create
            self.server.RequestHandlerClass.read_rate_limiter = original_read
            if old_hops is None:
                os.environ.pop("TRUST_PROXY_HOPS", None)
            else:
                os.environ["TRUST_PROXY_HOPS"] = old_hops

    def test_assetlinks_release_only_default_and_opt_in_debug(self):
        extra_fp = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
        old_extra = os.environ.pop("ASSETLINKS_RELEASE_SHA256", None)
        old_dbg = os.environ.pop("ASSETLINKS_INCLUDE_DEBUG", None)
        try:
            _, _, base = self._json_req("/.well-known/assetlinks.json")
            fps = base[0]["target"]["sha256_cert_fingerprints"]
            self.assertEqual(fps, [app_module.RELEASE_SHA256_FINGERPRINT])
            self.assertNotIn(app_module.DEFAULT_SHA256_FINGERPRINT, fps)

            os.environ["ASSETLINKS_INCLUDE_DEBUG"] = "1"
            os.environ["ASSETLINKS_RELEASE_SHA256"] = extra_fp.lower()
            _, _, with_dbg = self._json_req("/.well-known/assetlinks.json")
            fps_dbg = with_dbg[0]["target"]["sha256_cert_fingerprints"]
            self.assertIn(app_module.DEFAULT_SHA256_FINGERPRINT, fps_dbg)
            self.assertIn(extra_fp, fps_dbg)
        finally:
            if old_extra is not None:
                os.environ["ASSETLINKS_RELEASE_SHA256"] = old_extra
            else:
                os.environ.pop("ASSETLINKS_RELEASE_SHA256", None)
            if old_dbg is not None:
                os.environ["ASSETLINKS_INCLUDE_DEBUG"] = old_dbg
            else:
                os.environ.pop("ASSETLINKS_INCLUDE_DEBUG", None)

    def test_early_revocation_and_fetch_metadata_guards(self):
        _, _, created = self._json_req(
            "/api/secrets",
            method="POST",
            body={"ciphertext": "burn-before-read", "iv": "iv001122", "max_views": 2, "ttl_seconds": 600},
        )
        sid = created["id"]
        delete_token = created["delete_token"]

        # Cross-site consume and delete blocked
        for path, method in [(f"/api/secrets/{sid}/consume", "POST"), (f"/api/secrets/{sid}", "DELETE")]:
            with self.assertRaises(error.HTTPError) as ctx:
                self._json_req(
                    path,
                    method=method,
                    headers={"Sec-Fetch-Site": "cross-site", "X-BurnBin-Delete-Token": delete_token},
                )
            self.assertEqual(ctx.exception.code, 403)

        # Missing delete token -> 403
        with self.assertRaises(error.HTTPError) as ctx_miss:
            self._json_req(f"/api/secrets/{sid}", method="DELETE")
        self.assertEqual(ctx_miss.exception.code, 403)

        # Wrong delete token -> 403
        with self.assertRaises(error.HTTPError) as ctx_bad:
            self._json_req(
                f"/api/secrets/{sid}",
                method="DELETE",
                headers={"X-BurnBin-Delete-Token": "wrong-token"},
            )
        self.assertEqual(ctx_bad.exception.code, 403)

        # Correct delete token -> 200
        status, _, rev = self._json_req(
            f"/api/secrets/{sid}",
            method="DELETE",
            headers={"X-BurnBin-Delete-Token": delete_token},
        )
        self.assertEqual(status, 200)
        self.assertTrue(rev["revoked"])

        with self.assertRaises(error.HTTPError) as ctx_gone:
            self._json_req(f"/api/secrets/{sid}/meta")
        self.assertEqual(ctx_gone.exception.code, 404)

    def test_post_consume_head_security_headers_and_pwa_routes(self):
        status, hdrs, created = self._json_req(
            "/api/secrets",
            method="POST",
            body={"ciphertext": "post-consume-cipher", "iv": "iv001122", "max_views": 1, "ttl_seconds": 2592000},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        self.assertEqual(status, 201)
        csp = hdrs.get("Content-Security-Policy", "")
        self.assertNotIn("unsafe-inline", csp)
        self.assertIn("style-src 'self'", csp)
        self.assertIn("object-src 'none'", csp)
        self.assertEqual(hdrs.get("Cross-Origin-Resource-Policy"), "same-origin")
        self.assertEqual(hdrs.get("Cross-Origin-Opener-Policy"), "same-origin")
        self.assertIn("camera=()", hdrs.get("Permissions-Policy", ""))

        # HEAD /health and HSTS
        head_req = request.Request(
            f"{self.base_url}/health",
            method="HEAD",
            headers={"X-Forwarded-Proto": "https"},
        )
        with request.urlopen(head_req) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.read(), b"")
            self.assertIn("max-age=", resp.headers.get("Strict-Transport-Security", ""))

        with request.urlopen(f"{self.base_url}/manifest.webmanifest") as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(json.loads(resp.read().decode())["short_name"], "BurnBin")

        with request.urlopen(f"{self.base_url}/sw.js") as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("burnbin-shell", resp.read().decode())

    def test_receipt_tombstone_lifecycle(self):
        # 1. Receipt on consumed secret
        _, _, c1 = self._json_req(
            "/api/secrets",
            method="POST",
            body={"ciphertext": "rcpt-1", "iv": "iv1", "max_views": 2, "ttl_seconds": 600, "receipt": True},
        )
        sid1, tok1 = c1["id"], c1["status_token"]
        self.assertTrue(tok1)

        # Missing/wrong token -> 403
        with self.assertRaises(error.HTTPError) as ctx_m:
            self._json_req(f"/api/secrets/{sid1}/receipt")
        self.assertEqual(ctx_m.exception.code, 403)
        with self.assertRaises(error.HTTPError) as ctx_w:
            self._json_req(f"/api/secrets/{sid1}/receipt", headers={"X-BurnBin-Status-Token": "wrong"})
        self.assertEqual(ctx_w.exception.code, 403)

        # Active receipt
        _, _, r_act = self._json_req(f"/api/secrets/{sid1}/receipt", headers={"X-BurnBin-Status-Token": tok1})
        self.assertEqual(r_act["outcome"], "active")
        self.assertEqual(r_act["views_left"], 2)

        # Consume once -> still active, views_left = 1
        self._json_req(f"/api/secrets/{sid1}/consume", method="POST")
        _, _, r_mid = self._json_req(f"/api/secrets/{sid1}/receipt", headers={"X-BurnBin-Status-Token": tok1})
        self.assertEqual(r_mid["outcome"], "active")
        self.assertEqual(r_mid["views_left"], 1)

        # Final consume -> consumed tombstone
        self._json_req(f"/api/secrets/{sid1}/consume", method="POST")
        _, _, r_done = self._json_req(f"/api/secrets/{sid1}/receipt", headers={"X-BurnBin-Status-Token": tok1})
        self.assertEqual(r_done["outcome"], "consumed")
        self.assertIsNotNone(r_done["finalized_at"])

        # 2. Receipt on revoked secret
        _, _, c2 = self._json_req(
            "/api/secrets",
            method="POST",
            body={"ciphertext": "rcpt-2", "iv": "iv2", "ttl_seconds": 600, "receipt": True},
        )
        self._json_req(
            f"/api/secrets/{c2['id']}",
            method="DELETE",
            headers={"X-BurnBin-Delete-Token": c2["delete_token"]},
        )
        _, _, r_rev = self._json_req(
            f"/api/secrets/{c2['id']}/receipt",
            headers={"X-BurnBin-Status-Token": c2["status_token"]},
        )
        self.assertEqual(r_rev["outcome"], "revoked")

        # 3. Secret created without receipt -> 404 on /receipt
        _, _, c3 = self._json_req(
            "/api/secrets",
            method="POST",
            body={"ciphertext": "no-rcpt", "iv": "iv3"},
        )
        with self.assertRaises(error.HTTPError) as ctx_404:
            self._json_req(
                f"/api/secrets/{c3['id']}/receipt",
                headers={"X-BurnBin-Status-Token": "some-token"},
            )
        self.assertEqual(ctx_404.exception.code, 404)

    def test_chunked_secret_full_lifecycle_and_validation(self):
        # Invalid total_chunks -> 400
        for bad_tc in (0, 51, "2", True):
            with self.assertRaises(error.HTTPError) as ctx_tc:
                self._json_req(
                    "/api/secrets/chunked/init",
                    method="POST",
                    body={"ciphertext": "manifest", "iv": "iv0", "total_chunks": bad_tc},
                )
            self.assertEqual(ctx_tc.exception.code, 400)

        # Init chunked secret with 3 chunks & receipt
        status, _, init_res = self._json_req(
            "/api/secrets/chunked/init",
            method="POST",
            body={
                "ciphertext": "manifest-ct",
                "iv": "manifest-iv",
                "total_chunks": 3,
                "max_views": 1,
                "ttl_seconds": 600,
                "receipt": True,
            },
        )
        self.assertEqual(status, 201)
        sid = init_res["id"]
        up_tok = init_res["upload_token"]
        st_tok = init_res["status_token"]

        # Unfinalized secret must be hidden from /meta and /consume
        with self.assertRaises(error.HTTPError) as ctx_hide_meta:
            self._json_req(f"/api/secrets/{sid}/meta")
        self.assertEqual(ctx_hide_meta.exception.code, 404)
        with self.assertRaises(error.HTTPError) as ctx_hide_con:
            self._json_req(f"/api/secrets/{sid}/consume", method="POST")
        self.assertEqual(ctx_hide_con.exception.code, 404)

        # Upload 2 of 3 chunks -> finalize must fail 400
        for idx in (0, 1):
            st, _, put_res = self._json_req(
                f"/api/secrets/{sid}/chunks/{idx}",
                method="PUT",
                body={"ciphertext": f"chunk-ct-{idx}", "iv": f"chunk-iv-{idx}"},
                headers={"X-BurnBin-Upload-Token": up_tok},
            )
            self.assertEqual(st, 200)
            self.assertTrue(put_res["stored"])

        with self.assertRaises(error.HTTPError) as ctx_inc:
            self._json_req(
                f"/api/secrets/{sid}/finalize",
                method="POST",
                headers={"X-BurnBin-Upload-Token": up_tok},
            )
        self.assertEqual(ctx_inc.exception.code, 400)

        # Wrong upload token -> 403; oversized chunk (>819200) -> 413; out of range index -> 400
        with self.assertRaises(error.HTTPError) as ctx_bad_tok:
            self._json_req(
                f"/api/secrets/{sid}/chunks/2",
                method="PUT",
                body={"ciphertext": "c2", "iv": "iv2"},
                headers={"X-BurnBin-Upload-Token": "wrong"},
            )
        self.assertEqual(ctx_bad_tok.exception.code, 403)

        with self.assertRaises(error.HTTPError) as ctx_big:
            s_big = socket.create_connection(("127.0.0.1", self.port), timeout=5.0)
            try:
                s_big.sendall(
                    f"PUT /api/secrets/{sid}/chunks/2 HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nX-BurnBin-Upload-Token: {up_tok}\r\nContent-Length: 819201\r\n\r\n".encode(
                        "ascii"
                    )
                )
                big_resp = s_big.recv(4096).decode("utf-8", errors="replace")
                self.assertRegex(big_resp, r"HTTP/1\.[01] 413 ")
                raise error.HTTPError(f"{self.base_url}/api/secrets/{sid}/chunks/2", 413, "Payload Too Large", {}, None)
            finally:
                s_big.close()
        self.assertEqual(ctx_big.exception.code, 413)

        with self.assertRaises(error.HTTPError) as ctx_idx:
            self._json_req(
                f"/api/secrets/{sid}/chunks/3",
                method="PUT",
                body={"ciphertext": "c3", "iv": "iv3"},
                headers={"X-BurnBin-Upload-Token": up_tok},
            )
        self.assertEqual(ctx_idx.exception.code, 400)

        # Upload chunk 2 and finalize
        self._json_req(
            f"/api/secrets/{sid}/chunks/2",
            method="PUT",
            body={"ciphertext": "chunk-ct-2", "iv": "chunk-iv-2"},
            headers={"X-BurnBin-Upload-Token": up_tok},
        )
        st, _, fin = self._json_req(
            f"/api/secrets/{sid}/finalize",
            method="POST",
            headers={"X-BurnBin-Upload-Token": up_tok},
        )
        self.assertEqual(st, 200)
        self.assertTrue(fin["ready"])

        # Meta now visible
        _, _, meta = self._json_req(f"/api/secrets/{sid}/meta")
        self.assertTrue(meta["chunked"])
        self.assertEqual(meta["total_chunks"], 3)

        # Consume returns chunk_read_token and marks burned
        _, _, con = self._json_req(f"/api/secrets/{sid}/consume", method="POST")
        self.assertTrue(con["burned"])
        self.assertTrue(con["chunked"])
        self.assertEqual(con["total_chunks"], 3)
        chunk_tok = con["chunk_read_token"]
        self.assertTrue(chunk_tok)

        # Second consume or meta is 404 while draining
        with self.assertRaises(error.HTTPError) as ctx_meta_after:
            self._json_req(f"/api/secrets/{sid}/meta")
        self.assertEqual(ctx_meta_after.exception.code, 404)

        # Receipt immediately shows consumed
        _, _, rcpt = self._json_req(f"/api/secrets/{sid}/receipt", headers={"X-BurnBin-Status-Token": st_tok})
        self.assertEqual(rcpt["outcome"], "consumed")

        # Download chunks with token; wrong token rejected 403
        with self.assertRaises(error.HTTPError) as ctx_ctok:
            self._json_req(f"/api/secrets/{sid}/chunks/0", headers={"X-BurnBin-Chunk-Token": "wrong"})
        self.assertEqual(ctx_ctok.exception.code, 403)

        for idx in range(3):
            _, _, ch = self._json_req(
                f"/api/secrets/{sid}/chunks/{idx}",
                headers={"X-BurnBin-Chunk-Token": chunk_tok},
            )
            self.assertEqual(ch["index"], idx)
            self.assertEqual(ch["ciphertext"], f"chunk-ct-{idx}")

        # Complete drains and purges immediately
        _, _, comp = self._json_req(
            f"/api/secrets/{sid}/chunks/complete",
            method="POST",
            headers={"X-BurnBin-Chunk-Token": chunk_tok},
        )
        self.assertTrue(comp["completed"])

        with self.assertRaises(error.HTTPError) as ctx_purged:
            self._json_req(
                f"/api/secrets/{sid}/chunks/0",
                headers={"X-BurnBin-Chunk-Token": chunk_tok},
            )
        self.assertEqual(ctx_purged.exception.code, 404)

    def test_chunked_secret_multi_view_and_revocation(self):
        _, _, init_res = self._json_req(
            "/api/secrets/chunked/init",
            method="POST",
            body={
                "ciphertext": "mv-manifest",
                "iv": "mv-iv",
                "total_chunks": 2,
                "max_views": 2,
                "ttl_seconds": 600,
                "receipt": True,
            },
        )
        sid = init_res["id"]
        up_tok = init_res["upload_token"]
        del_tok = init_res["delete_token"]
        st_tok = init_res["status_token"]

        for idx in (0, 1):
            self._json_req(
                f"/api/secrets/{sid}/chunks/{idx}",
                method="PUT",
                body={"ciphertext": f"mv-c{idx}", "iv": f"mv-iv{idx}"},
                headers={"X-BurnBin-Upload-Token": up_tok},
            )
        self._json_req(
            f"/api/secrets/{sid}/finalize",
            method="POST",
            headers={"X-BurnBin-Upload-Token": up_tok},
        )

        # First view leaves 1 view
        _, _, con1 = self._json_req(f"/api/secrets/{sid}/consume", method="POST")
        self.assertFalse(con1["burned"])
        self.assertEqual(con1["views_left"], 1)
        self._json_req(
            f"/api/secrets/{sid}/chunks/complete",
            method="POST",
            headers={"X-BurnBin-Chunk-Token": con1["chunk_read_token"]},
        )

        # Revoke before 2nd view -> cleans up chunks & marks receipt revoked
        st, _, rev = self._json_req(
            f"/api/secrets/{sid}",
            method="DELETE",
            headers={"X-BurnBin-Delete-Token": del_tok},
        )
        self.assertEqual(st, 200)
        self.assertTrue(rev["revoked"])
        _, _, rcpt = self._json_req(f"/api/secrets/{sid}/receipt", headers={"X-BurnBin-Status-Token": st_tok})
        self.assertEqual(rcpt["outcome"], "revoked")
        with self.db.get_db() as conn:
            cnt = conn.execute("SELECT COUNT(*) FROM secret_chunks WHERE secret_id = ?", (sid,)).fetchone()[0]
            self.assertEqual(cnt, 0)

    def test_dead_drop_full_lifecycle(self):
        fp = "ab" * 32
        # Bad fingerprint -> 400
        with self.assertRaises(error.HTTPError) as ctx_fp:
            self._json_req("/api/drops", method="POST", body={"pub_fingerprint": "not-hex"})
        self.assertEqual(ctx_fp.exception.code, 400)

        st, _, drop = self._json_req(
            "/api/drops",
            method="POST",
            body={"pub_fingerprint": fp.upper(), "ttl_seconds": 600},
        )
        self.assertEqual(st, 201)
        did = drop["id"]
        wtok = drop["write_token"]
        rtok = drop["read_token"]

        # Meta shows open
        _, _, meta = self._json_req(f"/api/drops/{did}/meta")
        self.assertEqual(meta["status"], "open")
        self.assertEqual(meta["pub_fingerprint"], fp)

        # Consume while open -> 409
        with self.assertRaises(error.HTTPError) as ctx_open:
            self._json_req(
                f"/api/drops/{did}/consume",
                method="POST",
                headers={"X-BurnBin-Read-Token": rtok},
            )
        self.assertEqual(ctx_open.exception.code, 409)

        # Submit with wrong write token -> 403
        with self.assertRaises(error.HTTPError) as ctx_wt:
            self._json_req(
                f"/api/drops/{did}/submit",
                method="POST",
                body={"ciphertext": "drop-ct", "iv": "drop-iv", "ephemeral_pub": "eph"},
                headers={"X-BurnBin-Write-Token": "wrong"},
            )
        self.assertEqual(ctx_wt.exception.code, 403)

        # Submit valid -> 200 filled
        st, _, sub = self._json_req(
            f"/api/drops/{did}/submit",
            method="POST",
            body={"ciphertext": "drop-ct", "iv": "drop-iv", "ephemeral_pub": "eph-pub"},
            headers={"X-BurnBin-Write-Token": wtok},
        )
        self.assertEqual(st, 200)
        self.assertEqual(sub["status"], "filled")

        # Second submit -> 409 conflict
        with self.assertRaises(error.HTTPError) as ctx_sub2:
            self._json_req(
                f"/api/drops/{did}/submit",
                method="POST",
                body={"ciphertext": "overwrite", "iv": "iv", "ephemeral_pub": "eph"},
                headers={"X-BurnBin-Write-Token": wtok},
            )
        self.assertEqual(ctx_sub2.exception.code, 409)

        # Meta shows filled
        _, _, meta2 = self._json_req(f"/api/drops/{did}/meta")
        self.assertEqual(meta2["status"], "filled")

        # Consume with wrong read token -> 403
        with self.assertRaises(error.HTTPError) as ctx_rt:
            self._json_req(
                f"/api/drops/{did}/consume",
                method="POST",
                headers={"X-BurnBin-Read-Token": "wrong"},
            )
        self.assertEqual(ctx_rt.exception.code, 403)

        # Consume valid -> 200 + burned
        st, _, res = self._json_req(
            f"/api/drops/{did}/consume",
            method="POST",
            headers={"X-BurnBin-Read-Token": rtok},
        )
        self.assertEqual(st, 200)
        self.assertTrue(res["burned"])
        self.assertEqual(res["ciphertext"], "drop-ct")
        self.assertEqual(res["ephemeral_pub"], "eph-pub")

        # Subsequent meta or consume -> 404
        with self.assertRaises(error.HTTPError) as ctx_gone:
            self._json_req(f"/api/drops/{did}/meta")
        self.assertEqual(ctx_gone.exception.code, 404)

        # Revoke open drop flow
        _, _, drop2 = self._json_req("/api/drops", method="POST", body={"pub_fingerprint": fp})
        st, _, rev = self._json_req(
            f"/api/drops/{drop2['id']}",
            method="DELETE",
            headers={"X-BurnBin-Read-Token": drop2["read_token"]},
        )
        self.assertEqual(st, 200)
        self.assertTrue(rev["revoked"])

    def test_bounded_server_saturation_returns_503(self):
        class SlowHandler(SecretRequestHandler):
            pass

        SlowHandler.db = self.db
        srv = BoundedThreadingHTTPServer(("127.0.0.1", 0), SlowHandler, max_concurrent=1)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        port = srv.server_port
        try:
            # Open 1 idle TCP connection that occupies the sole semaphore slot
            s1 = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            s1.sendall(b"POST /api/secrets HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n{")
            time.sleep(0.15)

            # Second request must immediately get 503
            with self.assertRaises(error.HTTPError) as ctx:
                request.urlopen(f"http://127.0.0.1:{port}/health", timeout=3.0)
            self.assertEqual(ctx.exception.code, 503)
            s1.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_slow_body_deadline_timeout(self):
        old_deadline = app_module.BODY_READ_DEADLINE_SECONDS
        app_module.BODY_READ_DEADLINE_SECONDS = 0.25
        try:
            s = socket.create_connection(("127.0.0.1", self.port), timeout=5.0)
            s.sendall(b"POST /api/secrets HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{\"a\":")
            time.sleep(0.45)
            resp = s.recv(4096).decode("utf-8", errors="replace")
            self.assertIn("408 Request Timeout", resp)
            s.close()
        finally:
            app_module.BODY_READ_DEADLINE_SECONDS = old_deadline

    def test_firestore_backend_mock_flow(self):
        docs = {}
        version_counter = [0]
        inject_401 = [0]
        force_conflict_targets = set()

        class MockFirestoreHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if inject_401[0] > 0:
                    inject_401[0] -= 1
                    self.send_response(401)
                    self.end_headers()
                    return
                doc_path = self.path.split("/v1/")[-1]
                doc = docs.get(doc_path)
                if not doc:
                    self.send_response(404)
                    self.end_headers()
                    return
                body = json.dumps(doc).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                if "?documentId=" in self.path:
                    base, qs = self.path.split("?documentId=", 1)
                    doc_id = qs.split("&")[0]
                    collection_path = base.split("/v1/")[-1]
                    doc_name = f"{collection_path}/{doc_id}"
                    version_counter[0] += 1
                    docs[doc_name] = {
                        "name": doc_name,
                        "fields": data["fields"],
                        "updateTime": f"v{version_counter[0]}",
                    }
                    body = json.dumps(docs[doc_name]).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if self.path.endswith(":runQuery"):
                    sq = data.get("structuredQuery", {})
                    col_id = sq["from"][0]["collectionId"]
                    ff = sq["where"]["fieldFilter"]
                    field_path = ff["field"]["fieldPath"]
                    cutoff = int(ff["value"]["integerValue"])
                    matched = []
                    for dname, doc in list(docs.items()):
                        if f"/{col_id}/" not in dname:
                            continue
                        val_obj = doc.get("fields", {}).get(field_path, {})
                        if "integerValue" in val_obj and int(val_obj["integerValue"]) <= cutoff:
                            matched.append({"document": doc})
                    body = json.dumps(matched).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if self.path.endswith(":commit"):
                    for w in data.get("writes", []):
                        pre = w.get("currentDocument", {}).get("updateTime")
                        if "delete" in w:
                            target = w["delete"]
                            if target in force_conflict_targets:
                                self.send_response(409)
                                self.end_headers()
                                return
                            if target not in docs or (pre and docs[target]["updateTime"] != pre):
                                self.send_response(409 if target in docs else 404)
                                self.end_headers()
                                return
                            del docs[target]
                        elif "update" in w:
                            target = w["update"]["name"]
                            if target in force_conflict_targets:
                                self.send_response(409)
                                self.end_headers()
                                return
                            if target not in docs or (pre and docs[target]["updateTime"] != pre):
                                self.send_response(409 if target in docs else 404)
                                self.end_headers()
                                return
                            version_counter[0] += 1
                            docs[target]["fields"] = w["update"]["fields"]
                            docs[target]["updateTime"] = f"v{version_counter[0]}"
                    body = b"{}"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

        mock_srv = BoundedThreadingHTTPServer(("127.0.0.1", 0), MockFirestoreHandler)
        mock_port = mock_srv.server_port
        t = threading.Thread(target=mock_srv.serve_forever, daemon=True)
        t.start()
        try:
            fs = FirestoreSecretDB(
                project_id="test-proj",
                emulator_host=f"127.0.0.1:{mock_port}",
            )
            # Save with receipt and verify timestampValue expires_at_ts
            created = fs.save_secret(
                "fsSecret123456",
                "cipher-fs",
                "iv-fs",
                max_views=2,
                ttl_seconds=300,
                receipt=True,
            )
            raw_doc = docs["projects/test-proj/databases/(default)/documents/burnbin_secrets/fsSecret123456"]
            self.assertIn("timestampValue", raw_doc["fields"]["expires_at_ts"])

            meta = fs.get_meta("fsSecret123456")
            self.assertEqual(meta["views_left"], 2)

            first = fs.consume_secret("fsSecret123456")
            self.assertFalse(first["burned"])
            self.assertEqual(first["views_left"], 1)

            second = fs.consume_secret("fsSecret123456")
            self.assertTrue(second["burned"])
            self.assertEqual(second["views_left"], 0)
            self.assertIsNone(fs.consume_secret("fsSecret123456"))

            out_rcpt, rcpt = fs.get_receipt("fsSecret123456", created["status_token"])
            self.assertEqual(out_rcpt, "ok")
            self.assertEqual(rcpt["outcome"], "consumed")

            # Save and revoke before read
            created2 = fs.save_secret("fsSecretRevoke12", "cipher-2", "iv-2", max_views=1, ttl_seconds=300)
            self.assertEqual(fs.revoke_secret("fsSecretRevoke12", "bad"), "forbidden")
            self.assertEqual(fs.revoke_secret("fsSecretRevoke12", created2["delete_token"]), "ok")
            self.assertEqual(fs.revoke_secret("fsSecretRevoke12", created2["delete_token"]), "not_found")

            # Oversized payload (> 950k chars) raises PayloadTooLargeError
            with self.assertRaises(PayloadTooLargeError):
                fs.save_secret("fsTooBig12345678", "x" * 960000, "iv-big", max_views=1, ttl_seconds=300)

            # Chunked secret on Firestore
            ch_init = fs.init_chunked_secret("fsChunked12345", "m-ct", "m-iv", total_chunks=2, max_views=1, ttl_seconds=300)
            self.assertEqual(fs.put_chunk("fsChunked12345", 0, "c0", "iv0", ch_init["upload_token"]), "ok")
            self.assertEqual(fs.put_chunk("fsChunked12345", 1, "c1", "iv1", ch_init["upload_token"]), "ok")
            fin_st, fin_res = fs.finalize_chunked_secret("fsChunked12345", ch_init["upload_token"])
            self.assertEqual(fin_st, "ok")
            self.assertTrue(fin_res["ready"])
            con_ch = fs.consume_secret("fsChunked12345")
            self.assertTrue(con_ch["burned"])
            g_st, g_ch = fs.get_chunk("fsChunked12345", 1, con_ch["chunk_read_token"])
            self.assertEqual(g_st, "ok")
            self.assertEqual(g_ch["ciphertext"], "c1")
            self.assertEqual(fs.complete_chunks("fsChunked12345", con_ch["chunk_read_token"]), "ok")
            self.assertNotIn("projects/test-proj/databases/(default)/documents/burnbin_secrets/fsChunked12345", docs)

            # Dead-drop on Firestore
            d = fs.create_drop("fsDrop12345678", "cd" * 32, ttl_seconds=300)
            self.assertEqual(fs.submit_drop("fsDrop12345678", d["write_token"], "d-ct", "d-iv", "d-eph"), "ok")
            d_st, d_res = fs.consume_drop("fsDrop12345678", d["read_token"])
            self.assertEqual(d_st, "ok")
            self.assertTrue(d_res["burned"])

            # Expired purge_expired on Firestore
            fs.save_secret("fsExpired12345", "old", "iv", max_views=1, ttl_seconds=-10)
            purged = fs.purge_expired()
            self.assertGreaterEqual(purged, 1)

            # CAS conflict exhaustion raises ConcurrencyConflictError
            fs.save_secret("fsConflict1234", "ct", "iv", max_views=2, ttl_seconds=300)
            force_conflict_targets.add("projects/test-proj/databases/(default)/documents/burnbin_secrets/fsConflict1234")
            with self.assertRaises(ConcurrencyConflictError):
                fs.consume_secret("fsConflict1234")
            force_conflict_targets.clear()

            # Non-emulator 401 token refresh retry once
            fs_oauth = FirestoreSecretDB(project_id="test-proj")
            fs_oauth.emulator_host = ""
            # Point _api_origin via subclass property or override for test
            class LocalOAuthFS(FirestoreSecretDB):
                @property
                def _api_origin(self):
                    return f"http://127.0.0.1:{mock_port}"

            tokens_fetched = []

            def fake_meta(path):
                if "token" in path:
                    n = len(tokens_fetched) + 1
                    tokens_fetched.append(n)
                    return json.dumps({"access_token": f"tok-{n}", "expires_in": 300})
                return None

            fs2 = LocalOAuthFS(project_id="test-proj")
            fs2._fetch_metadata = fake_meta
            inject_401[0] = 1
            res_401 = fs2.get_meta("nonexistent-doc")
            self.assertIsNone(res_401)
            self.assertEqual(len(tokens_fetched), 2)
        finally:
            mock_srv.shutdown()
            mock_srv.server_close()

    def test_sqlite_secure_delete_enabled(self):
        with self.db.get_db() as conn:
            val = conn.execute("PRAGMA secure_delete;").fetchone()[0]
            self.assertEqual(val, 1)
            journal = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            self.assertEqual(str(journal).lower(), "delete")
            temp_store = conn.execute("PRAGMA temp_store;").fetchone()[0]
            self.assertEqual(temp_store, 2)


if __name__ == "__main__":
    unittest.main()
