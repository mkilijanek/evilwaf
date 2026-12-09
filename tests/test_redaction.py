import json
import os
import tempfile
import unittest

from evilwaf.core.models import InterceptedRequest, InterceptedResponse, ProxyRecord
from evilwaf.core.record_store import RecordStore
from evilwaf.core.redaction import REDACTED, RedactionPolicy


def make_record():
    req = InterceptedRequest(
        method="POST",
        url="https://user:pw@host.test/login?next=/home&access_token=abc&Q=1",
        path="/login?next=/home&access_token=abc&Q=1",
        host="host.test",
        headers={
            "authorization": "Bearer s3cret",
            "cookie": "sid=1",
            "x-api-key": "k",
            "x-custom-token": "t",
            "user-agent": "ua",
            "content-type": "application/json",
        },
        raw_headers=[("Authorization", "Bearer s3cret"), ("User-Agent", "ua")],
        cookies={"sid": "1"},
        query_params={"access_token": "abc", "next": "/home"},
        body=json.dumps({"user": "bob", "password": "pw", "n": {"api_key": "x"}, "l": [{"secret": 1}]}).encode(),
    )
    resp = InterceptedResponse(
        status_code=200,
        headers={"set-cookie": "a=b", "content-type": "application/x-www-form-urlencoded", "server": "x"},
        raw_headers=[("Set-Cookie", "a=b"), ("Server", "x")],
        cookies={"a": "b"},
        body=b"token=zzz&ok=1",
    )
    return ProxyRecord(request=req, response=resp, passed=True)


class PolicyTest(unittest.TestCase):
    def test_invalid_mode_rejected(self):
        with self.assertRaisesRegex(ValueError, "unknown capture policy"):
            RedactionPolicy("everything")

    def test_from_env_defaults_and_overrides(self):
        self.assertEqual(RedactionPolicy.from_env({}).mode, "redact")
        p = RedactionPolicy.from_env(
            {"EVILWAF_CAPTURE_POLICY": " Minimal ", "EVILWAF_REDACT_NAMES": "foo, Bar,,"}
        )
        self.assertEqual(p.mode, "minimal")
        self.assertTrue(p.sensitive("FOO") and p.sensitive("bar"))
        with self.assertRaises(ValueError):
            RedactionPolicy.from_env({"EVILWAF_CAPTURE_POLICY": "nope"})

    def test_from_env_reads_process_environment(self):
        old = os.environ.get("EVILWAF_CAPTURE_POLICY")
        os.environ["EVILWAF_CAPTURE_POLICY"] = "raw"
        try:
            self.assertEqual(RedactionPolicy.from_env().mode, "raw")
        finally:
            if old is None:
                del os.environ["EVILWAF_CAPTURE_POLICY"]
            else:
                os.environ["EVILWAF_CAPTURE_POLICY"] = old

    def test_sensitive_names(self):
        p = RedactionPolicy()
        for name in ("Authorization", "X-Auth-Token", "password", "api_key",
                     "SessionId", "sig", "code", "client_secret", "x-csrf-token"):
            self.assertTrue(p.sensitive(name), name)
        for name in ("user-agent", "monkey", "keyboard", "page", "q", "host"):
            self.assertFalse(p.sensitive(name), name)

    def test_query_and_path(self):
        p = RedactionPolicy()
        self.assertEqual(p.query("a=1&token=x&b"), f"a=1&token={REDACTED}&b")
        self.assertEqual(p.query("pass%77ord=x"), f"pass%77ord={REDACTED}")
        self.assertEqual(p.path("/x?key=1"), f"/x?key={REDACTED}")
        self.assertEqual(p.path("/plain"), "/plain")

    def test_url_credentials_and_query(self):
        p = RedactionPolicy()
        self.assertEqual(
            p.url("https://u:p@h.test/x?token=1&a=2"),
            f"https://{REDACTED}@h.test/x?token={REDACTED}&a=2",
        )
        self.assertEqual(p.url("http://[bad"), REDACTED)

    def test_bodies(self):
        p = RedactionPolicy()
        self.assertEqual(p.body(b"", "application/json"), b"")
        self.assertEqual(
            json.loads(p.body(b'{"a":{"password":"x"},"b":[{"token":1},2],"c":1}', "application/json; charset=utf-8")),
            {"a": {"password": REDACTED}, "b": [{"token": REDACTED}, 2], "c": 1},
        )
        self.assertIn(REDACTED.encode(), p.body(b'{"token":1}', "application/vnd.api+json"))
        self.assertEqual(p.body(b"a=1&pwd=x", "application/x-www-form-urlencoded"), f"a=1&pwd={REDACTED}".encode())
        self.assertEqual(p.body(b"not json", "application/json"), b"")
        self.assertEqual(p.body(b"\xff\xfe", "application/x-www-form-urlencoded"), b"")
        self.assertEqual(p.body(b"plain", "text/plain"), b"plain")
        self.assertEqual(RedactionPolicy("minimal").body(b"x", "text/plain"), b"")

    def test_record_is_redacted_copy_and_original_untouched(self):
        rec = make_record()
        out = RedactionPolicy().record(rec)
        self.assertIsNot(out, rec)
        r = out.request
        self.assertEqual(r.headers["authorization"], REDACTED)
        self.assertEqual(r.headers["x-custom-token"], REDACTED)
        self.assertEqual(r.headers["user-agent"], "ua")
        self.assertEqual(r.raw_headers, [("Authorization", REDACTED), ("User-Agent", "ua")])
        self.assertEqual(r.cookies, {"sid": REDACTED})
        self.assertEqual(r.query_params["access_token"], REDACTED)
        self.assertEqual(r.query_params["next"], "/home")
        self.assertNotIn("abc", r.path + r.url)
        self.assertNotIn("pw@", r.url)
        self.assertIn("Q=1", r.path)
        body = json.loads(r.body)
        self.assertEqual((body["user"], body["password"]), ("bob", REDACTED))
        self.assertEqual(body["n"]["api_key"], REDACTED)
        o = out.response
        self.assertEqual(o.headers["set-cookie"], REDACTED)
        self.assertEqual(o.raw_headers[0], ("Set-Cookie", REDACTED))
        self.assertEqual(o.cookies, {"a": REDACTED})
        self.assertEqual(o.body, f"token={REDACTED}&ok=1".encode())
        # the live record the pipeline still holds is unchanged
        self.assertEqual(rec.request.headers["authorization"], "Bearer s3cret")
        self.assertEqual(rec.request.cookies, {"sid": "1"})

    def test_request_correlation_id_survives_redaction(self):
        rec = make_record()
        rec.request.headers["x-evilwaf-request-id"] = "abc123"
        out = RedactionPolicy().record(rec)
        self.assertEqual(out.request.headers["x-evilwaf-request-id"], "abc123")
        self.assertEqual(RecordStore.serialize_record(out)["request_id"], "abc123")

    def test_raw_policy_stores_unmodified(self):
        rec = make_record()
        self.assertIs(RedactionPolicy("raw").record(rec), rec)

    def test_minimal_drops_bodies_but_keeps_redaction(self):
        out = RedactionPolicy("minimal").record(make_record())
        self.assertEqual((out.request.body, out.response.body), (b"", b""))
        self.assertEqual(out.request.headers["authorization"], REDACTED)


class UrlHeaderAndMultipartTest(unittest.TestCase):
    def setUp(self):
        self.policy = RedactionPolicy()

    def test_url_bearing_headers_have_their_secrets_redacted(self):
        h = self.policy.headers(
            {
                "Referer": "https://app.test/cb?access_token=abc&x=1#id_token=zzz",
                "Location": "/cb?code=123&state=s",
                "Content-Location": "https://u:p@app.test/a?password=1",
                "Origin": "https://app.test",
                "User-Agent": "ua",
            }
        )
        self.assertEqual(
            h["Referer"],
            f"https://app.test/cb?access_token={REDACTED}&x=1#id_token={REDACTED}",
        )
        self.assertEqual(h["Location"], f"/cb?code={REDACTED}&state=s")
        self.assertNotIn("p@", h["Content-Location"])
        self.assertIn(f"password={REDACTED}", h["Content-Location"])
        self.assertEqual(h["Origin"], "https://app.test")
        self.assertEqual(h["User-Agent"], "ua")

    def test_url_header_pairs_and_bad_urls(self):
        pairs = self.policy.pairs([("Location", "/x?token=1"), ("X-Other", "v")])
        self.assertEqual(pairs, [("Location", f"/x?token={REDACTED}"), ("X-Other", "v")])
        self.assertEqual(self.policy.header_value("Referer", "http://[bad"), REDACTED)

    def test_fragment_without_pairs_is_kept(self):
        self.assertEqual(self.policy.url("https://a.test/p#section"), "https://a.test/p#section")

    def multipart(self, *parts, boundary="XX"):
        body = b""
        for head, content in parts:
            body += b"--" + boundary.encode() + b"\r\n" + head + b"\r\n\r\n" + content + b"\r\n"
        return body + b"--" + boundary.encode() + b"--\r\n"

    def test_multipart_sensitive_fields_are_redacted(self):
        body = self.multipart(
            (b'Content-Disposition: form-data; name="user"', b"bob"),
            (b'Content-Disposition: form-data; name="password"', b"hunter2"),
            (b'Content-Disposition: form-data; filename="a.txt"; name="api_key"', b"k-123"),
            (b'Content-Disposition: form-data; name=csrf_token', b"c-9"),
            (b'Content-Disposition: form-data; name="f"; filename="a.txt"', b"file data"),
        )
        out = self.policy.body(body, 'multipart/form-data; boundary="XX"')
        self.assertIn(b"bob", out)
        self.assertIn(b"file data", out)
        for secret in (b"hunter2", b"k-123", b"c-9"):
            self.assertNotIn(secret, out)
        self.assertEqual(out.count(REDACTED.encode()), 3)

    def test_multipart_unnamed_part_and_odd_pieces(self):
        body = (
            b"preamble\r\n--XX\r\nContent-Type: text/plain\r\n\r\nsecret?\r\n"
            b"--XX\r\nbroken-no-blank-line--XX--\r\n"
        )
        out = self.policy.body(body, "multipart/form-data; boundary=XX")
        self.assertNotIn(b"secret?", out)
        self.assertTrue(out.startswith(b"preamble"))

    def test_multipart_without_a_boundary_is_dropped(self):
        self.assertEqual(self.policy.body(b"password=1", "multipart/form-data"), b"")

    def test_minimal_and_raw_policies_unchanged_for_multipart(self):
        body = self.multipart((b'Content-Disposition: form-data; name="password"', b"x"))
        ctype = "multipart/form-data; boundary=XX"
        self.assertEqual(RedactionPolicy("minimal").body(body, ctype), b"")
        raw = RedactionPolicy("raw")
        self.assertFalse(raw.active)


class StoreTest(unittest.TestCase):
    def test_memory_and_spool_hold_only_redacted_data(self):
        with tempfile.TemporaryDirectory() as d:
            spool = os.path.join(d, "s.jsonl")
            store = RecordStore(record_limit=1000, spool_path=spool)
            first = make_record()
            store.append(first)
            self.assertEqual(store.get_records()[0].request.headers["authorization"], REDACTED)
            self.assertEqual(first.request.headers["authorization"], "Bearer s3cret")
            for _ in range(1000):
                store.append(ProxyRecord())
            spooled = json.dumps(store.get_spooled_records(limit=5000))
            self.assertIn("/login?next=/home", spooled)
            self.assertNotIn("access_token=abc", spooled)
            self.assertIn(f"access_token={REDACTED}", spooled)

    def test_metrics_count_live_record(self):
        store = RecordStore()
        store.append(make_record())
        self.assertEqual(store.total_passed, 1)

    def test_raw_policy_store_keeps_secrets_on_request(self):
        store = RecordStore(redaction=RedactionPolicy("raw"))
        store.append(make_record())
        self.assertEqual(store.get_records()[0].request.headers["authorization"], "Bearer s3cret")


if __name__ == "__main__":
    unittest.main()
