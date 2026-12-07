# -*- coding: utf-8 -*-
"""
Tests for the bound, multi-provider authorization flow.

The tests reuse the fixture values of the repository's
``WebApplicationClientTest`` (same client id, authorization code, state and
callback host) and exercise :class:`oauthlib.oauth2.AuthorizationFlowStore`
together with the flow-aware methods of
:class:`oauthlib.oauth2.WebApplicationClient`.

The module is written with ``unittest.TestCase`` so it runs under both
``python -m unittest`` and ``pytest``; temporary files and threads are used
instead of pytest-only fixtures.
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import urllib.parse as urlparse
from pathlib import Path
from unittest import mock

from oauthlib.oauth2 import AuthorizationFlowStore, WebApplicationClient

from tests.oauth2.rfc6749.clients import test_web_application as repo_fixtures
from tests.unittest import TestCase

REPO_ROOT = Path(__file__).resolve().parents[4]

# Fixture values reused from the repository's WebApplicationClientTest.
CLIENT_ID = repo_fixtures.WebApplicationClientTest.client_id          # "someclientid"
CODE = repo_fixtures.WebApplicationClientTest.code                    # "zzzzaaaa"
FIXED_STATE = repo_fixtures.WebApplicationClientTest.state            # "xyz"

AUTH_URL = "https://server.example.com/authorize"
REDIRECT_URL = "https://client.example.com/cb"    # base of repo response_uri
ISSUER_URL = "https://issuer.example.com"
TOKEN_URL = "https://server.example.com/token"

BAD_URLS = [
    "http://server.example.com/authorize",
    "https:///no-host",
    "https://server.example.com/authorize?x=1",
    "https://server.example.com/authorize#fragment",
    "https://user@server.example.com/authorize",
    "https://user:secret@server.example.com/authorize",
    "https://@server.example.com/authorize",
    "",
    None,
    123,
]

BAD_TTLS = [0, -1, True, False, 1.5, "60", None]


def encode_query(pairs):
    return urlparse.urlencode(list(pairs))


def callback_uri(redirect_url, state, issuer, code, extra=()):
    pairs = [("state", state), ("iss", issuer), ("code", code)]
    pairs.extend(extra)
    return redirect_url + "?" + encode_query(pairs)


class AuthorizationFlowTest(TestCase):

    def setUp(self):
        self._tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tempdir.cleanup)
        self.path = os.path.join(self._tempdir.name, "authorization-flows.json")
        self.now = {"t": 1000}
        self.clock = lambda: self.now["t"]
        self.store = AuthorizationFlowStore(self.path, clock=self.clock)
        self.client = WebApplicationClient(
            CLIENT_ID,
            flow_store=self.store,
            state_generator=lambda: FIXED_STATE,
        )

    def start_flow(self, client=None, **overrides):
        client = client if client is not None else self.client
        kwargs = {
            "url": AUTH_URL,
            "redirect_url": REDIRECT_URL,
            "issuer": ISSUER_URL,
            "token_url": TOKEN_URL,
            "ttl": 60,
        }
        kwargs.update(overrides)
        return client.prepare_authorization_request(**kwargs)

    def valid_callback(self, **overrides):
        kwargs = {
            "redirect_url": REDIRECT_URL,
            "state": FIXED_STATE,
            "issuer": ISSUER_URL,
            "code": CODE,
        }
        kwargs.update(overrides)
        return callback_uri(**kwargs)

    def read_store_data(self):
        with open(self.path, "r", encoding="utf-8") as handle:
            return json.load(handle)

    # ------------------------------------------------------------------
    # prepare_authorization_request
    # ------------------------------------------------------------------

    def test_prepare_returns_original_tuple_and_freezes_binding(self):
        url, headers, body = self.start_flow()

        self.assertIsInstance(url, str)
        self.assertEqual(headers, {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(body, "")

        parsed = urlparse.urlparse(url)
        self.assertEqual(parsed.scheme, "https")
        self.assertEqual(parsed.netloc, "server.example.com")
        self.assertEqual(parsed.path, "/authorize")
        query = dict(urlparse.parse_qsl(parsed.query))
        self.assertEqual(query["response_type"], "code")
        self.assertEqual(query["client_id"], CLIENT_ID)
        self.assertEqual(query["redirect_uri"], REDIRECT_URL)
        self.assertEqual(query["state"], FIXED_STATE)

        data = self.read_store_data()
        record = data["flows"][FIXED_STATE]
        self.assertEqual(record["client_id"], CLIENT_ID)
        self.assertEqual(record["redirect_uri"], REDIRECT_URL)
        self.assertEqual(record["issuer"], ISSUER_URL)
        self.assertEqual(record["token_url"], TOKEN_URL)
        self.assertEqual(record["issued_at"], 1000)
        self.assertEqual(record["expires_at"], 1060)
        self.assertFalse(record["used"])

    def test_generated_states_are_unique_random(self):
        random_path = os.path.join(self._tempdir.name, "random.json")
        store = AuthorizationFlowStore(random_path, clock=self.clock)
        client = WebApplicationClient(CLIENT_ID, flow_store=store)

        states = set()
        for _ in range(5):
            url, _headers, _body = client.prepare_authorization_request(
                AUTH_URL,
                redirect_url=REDIRECT_URL,
                issuer=ISSUER_URL,
                token_url=TOKEN_URL,
                ttl=60,
            )
            state = dict(urlparse.parse_qsl(urlparse.urlparse(url).query))["state"]
            self.assertTrue(state)
            states.add(state)

        self.assertEqual(len(states), 5)
        with open(random_path, "r", encoding="utf-8") as handle:
            persisted = json.load(handle)["flows"]
        self.assertEqual(set(persisted), states)

    def test_prepare_rejects_invalid_urls(self):
        for bad in BAD_URLS:
            with self.subTest(slot="url", value=bad), self.assertRaises(ValueError):
                self.start_flow(url=bad)
            with self.subTest(slot="redirect_url", value=bad), self.assertRaises(ValueError):
                self.start_flow(redirect_url=bad)
            with self.subTest(slot="issuer", value=bad), self.assertRaises(ValueError):
                self.start_flow(issuer=bad)
            with self.subTest(slot="token_url", value=bad), self.assertRaises(ValueError):
                self.start_flow(token_url=bad)

    def test_prepare_accepts_uppercase_https_scheme(self):
        url, _headers, _body = self.start_flow(
            url="HTTPS://SERVER.EXAMPLE.COM/AUTHORIZE"
        )
        parsed = urlparse.urlparse(url)
        self.assertEqual(parsed.scheme, "https")
        self.assertEqual(parsed.hostname, "server.example.com")
        self.assertEqual(parsed.path, "/AUTHORIZE")
        self.assertIn("response_type=code", url)

    def test_prepare_rejects_bad_ttl_and_boolean(self):
        for ttl in BAD_TTLS:
            with self.subTest(ttl=ttl), self.assertRaises(ValueError):
                self.start_flow(ttl=ttl)

    def test_clock_must_return_non_negative_integer(self):
        for bad_now in (True, False, -1, 1.5, "10"):
            path = os.path.join(self._tempdir.name, "clock-%r.json" % (bad_now,))
            store = AuthorizationFlowStore(path, clock=lambda value=bad_now: value)
            client = WebApplicationClient(CLIENT_ID, flow_store=store)
            with self.subTest(now=bad_now), self.assertRaises(ValueError):
                client.prepare_authorization_request(
                    AUTH_URL,
                    redirect_url=REDIRECT_URL,
                    issuer=ISSUER_URL,
                    token_url=TOKEN_URL,
                    ttl=10,
                )

    def test_methods_only_accept_listed_parameters(self):
        self.start_flow()
        cb = self.valid_callback()
        with self.assertRaises(TypeError):
            self.client.prepare_authorization_request(
                AUTH_URL,
                redirect_url=REDIRECT_URL,
                issuer=ISSUER_URL,
                token_url=TOKEN_URL,
                ttl=60,
                scope=["/profile"],
            )
        with self.assertRaises(TypeError):
            self.client.parse_request_uri_response(
                cb, flow_state=FIXED_STATE, state=FIXED_STATE
            )
        with self.assertRaises(TypeError):
            self.client.prepare_token_request(
                TOKEN_URL,
                authorization_response=cb,
                flow_state=FIXED_STATE,
                body="grant_type=authorization_code",
            )

    # ------------------------------------------------------------------
    # parse_request_uri_response
    # ------------------------------------------------------------------

    def test_parse_returns_state_iss_code_and_does_not_consume(self):
        self.start_flow()
        cb = self.valid_callback()

        response = self.client.parse_request_uri_response(cb, flow_state=FIXED_STATE)
        self.assertEqual(
            response,
            {"state": FIXED_STATE, "iss": ISSUER_URL, "code": CODE},
        )

        # Parsing is non-consuming: repeat and then redeem successfully.
        again = self.client.parse_request_uri_response(cb, flow_state=FIXED_STATE)
        self.assertEqual(again["code"], CODE)
        record = self.read_store_data()["flows"][FIXED_STATE]
        self.assertFalse(record["used"])

        _url, _headers, body = self.client.prepare_token_request(
            TOKEN_URL, authorization_response=cb, flow_state=FIXED_STATE
        )
        self.assertIn("code=" + CODE, body)

    def test_parse_accepts_percent_encoded_values_and_extra_params(self):
        special_issuer = "https://issuer.example.com/issuer with spaces"
        self.start_flow(issuer=special_issuer)
        cb = callback_uri(
            REDIRECT_URL,
            FIXED_STATE,
            special_issuer,
            "code with spaces/&",
            extra=(("custom", "value"),),
        )
        response = self.client.parse_request_uri_response(cb, flow_state=FIXED_STATE)
        self.assertEqual(response["iss"], special_issuer)
        self.assertEqual(response["code"], "code with spaces/&")
        self.assertEqual(
            self.client.parse_request_uri_response(cb, flow_state=FIXED_STATE)["state"],
            FIXED_STATE,
        )

    def test_parse_rejects_malformed_and_mismatched_callbacks(self):
        self.start_flow()
        valid_query = urlparse.urlparse(self.valid_callback()).query

        def reject(uri, flow_state=FIXED_STATE, client=None):
            target = client if client is not None else self.client
            with self.assertRaises(ValueError):
                target.parse_request_uri_response(uri, flow_state=flow_state)

        # Fragment (including an empty trailing fragment).
        reject(self.valid_callback() + "#fragment")
        reject(self.valid_callback() + "#")

        # Query-stripped URI must equal the frozen redirect URL verbatim.
        reject("https://client.example.com/other?" + valid_query)
        reject("https://client.example.com/cb/?" + valid_query)
        reject("https://client.example.com:443/cb?" + valid_query)
        reject("https://client.example.com.CB/cb?" + valid_query)

        # State supplied by the caller must equal the query state.
        reject(self.valid_callback(), flow_state="other-state")

        # Query state must equal the caller supplied flow_state.
        reject(self.valid_callback(state="query-state"), flow_state=FIXED_STATE)

        # iss must equal the frozen issuer verbatim.
        reject(self.valid_callback(issuer="https://other-issuer.example.com"))
        reject(self.valid_callback(issuer=ISSUER_URL + "/"))

        # Current client id must match the frozen client id.
        other_client = WebApplicationClient("a-different-client", flow_store=self.store)
        reject(self.valid_callback(), client=other_client)

        # Unknown flow state.
        reject(self.valid_callback(), flow_state="never-issued")

        # Non-string / empty URI and flow_state.
        reject(None)
        reject("")
        with self.assertRaises(ValueError):
            self.client.parse_request_uri_response(self.valid_callback(), flow_state=None)

    def test_parse_rejects_duplicate_empty_and_error_parameters(self):
        self.start_flow()

        def raw(query):
            return REDIRECT_URL + "?" + query

        cases = [
            "state=" + FIXED_STATE + "&iss=" + ISSUER_URL + "&code=" + CODE
            + "&state=again",
            "state=&iss=" + ISSUER_URL + "&code=" + CODE,
            "state=" + FIXED_STATE + "&iss=" + ISSUER_URL + "&iss=other&code=" + CODE,
            "state=" + FIXED_STATE + "&iss=&code=" + CODE,
            "state=" + FIXED_STATE + "&iss=" + ISSUER_URL + "&code=" + CODE + "&code=other",
            "state=" + FIXED_STATE + "&iss=" + ISSUER_URL + "&code=",
            "state=" + FIXED_STATE + "&iss=" + ISSUER_URL + "&code=" + CODE
            + "&error=access_denied",
            "state=" + FIXED_STATE + "&iss=" + ISSUER_URL + "&code=" + CODE + "&error=",
            "iss=" + ISSUER_URL + "&code=" + CODE,  # missing state
            "state=" + FIXED_STATE + "&code=" + CODE,  # missing iss
            "state=" + FIXED_STATE + "&iss=" + ISSUER_URL,  # missing code
        ]
        for query in cases:
            with self.subTest(query=query), self.assertRaises(ValueError):
                self.client.parse_request_uri_response(
                    raw(query), flow_state=FIXED_STATE
                )

    def test_expiry_boundary(self):
        self.start_flow(ttl=10)

        self.now["t"] = 1009  # one second before expiry: still valid
        response = self.client.parse_request_uri_response(
            self.valid_callback(), flow_state=FIXED_STATE
        )
        self.assertEqual(response["code"], CODE)

        self.now["t"] = 1010  # exactly ttl seconds elapsed: expired
        with self.assertRaises(ValueError):
            self.client.parse_request_uri_response(
                self.valid_callback(), flow_state=FIXED_STATE
            )
        with self.assertRaises(ValueError):
            self.client.prepare_token_request(
                TOKEN_URL,
                authorization_response=self.valid_callback(),
                flow_state=FIXED_STATE,
            )

        # An expired rejection must not consume the state; moving the clock
        # back inside its lifetime (test clocks are controllable) allows a
        # successful redemption.
        self.now["t"] = 1005
        _url, _headers, body = self.client.prepare_token_request(
            TOKEN_URL,
            authorization_response=self.valid_callback(),
            flow_state=FIXED_STATE,
        )
        self.assertIn("redirect_uri=" + urlparse.quote(REDIRECT_URL, safe=""), body)

    # ------------------------------------------------------------------
    # prepare_token_request
    # ------------------------------------------------------------------

    def test_token_requires_exact_frozen_token_url_and_uses_frozen_redirect(self):
        self.start_flow()
        cb = self.valid_callback()

        with self.assertRaises(ValueError):
            self.client.prepare_token_request(
                "https://evil.example.com/token",
                authorization_response=cb,
                flow_state=FIXED_STATE,
            )
        with self.assertRaises(ValueError):
            self.client.prepare_token_request(
                TOKEN_URL + "/",
                authorization_response=cb,
                flow_state=FIXED_STATE,
            )
        with self.assertRaises(ValueError):
            self.client.prepare_token_request(
                "http://server.example.com/token",
                authorization_response=cb,
                flow_state=FIXED_STATE,
            )

        token_url, headers, body = self.client.prepare_token_request(
            TOKEN_URL, authorization_response=cb, flow_state=FIXED_STATE
        )
        self.assertEqual(token_url, TOKEN_URL)
        self.assertEqual(headers, {"Content-Type": "application/x-www-form-urlencoded"})
        form = dict(urlparse.parse_qsl(body))
        self.assertEqual(form["grant_type"], "authorization_code")
        self.assertEqual(form["client_id"], CLIENT_ID)
        self.assertEqual(form["code"], CODE)
        self.assertEqual(form["redirect_uri"], REDIRECT_URL)

    def test_token_consumes_state_once(self):
        self.start_flow()
        cb = self.valid_callback()
        self.client.prepare_token_request(
            TOKEN_URL, authorization_response=cb, flow_state=FIXED_STATE
        )

        with self.assertRaises(ValueError):
            self.client.prepare_token_request(
                TOKEN_URL, authorization_response=cb, flow_state=FIXED_STATE
            )
        with self.assertRaises(ValueError):
            self.client.parse_request_uri_response(cb, flow_state=FIXED_STATE)

        self.assertTrue(self.read_store_data()["flows"][FIXED_STATE]["used"])

    def test_failed_redemption_does_not_consume_state(self):
        self.start_flow()
        cb = self.valid_callback()

        # Binding mismatch fails before the claim.
        with self.assertRaises(ValueError):
            self.client.prepare_token_request(
                "https://wrong.example.com/token",
                authorization_response=cb,
                flow_state=FIXED_STATE,
            )
        self.assertFalse(self.read_store_data()["flows"][FIXED_STATE]["used"])

        # A failure while building the original-format form also leaves the
        # state unused.
        with mock.patch(
            "oauthlib.oauth2.rfc6749.clients.web_application.prepare_token_request",
            side_effect=RuntimeError("redemption preparation failed"),
        ), self.assertRaises(RuntimeError):
            self.client.prepare_token_request(
                TOKEN_URL, authorization_response=cb, flow_state=FIXED_STATE
            )
        self.assertFalse(self.read_store_data()["flows"][FIXED_STATE]["used"])

        # The corrected redemption then succeeds exactly once.
        _t, _h, body = self.client.prepare_token_request(
            TOKEN_URL, authorization_response=cb, flow_state=FIXED_STATE
        )
        self.assertEqual(dict(urlparse.parse_qsl(body))["code"], CODE)
        with self.assertRaises(ValueError):
            self.client.prepare_token_request(
                TOKEN_URL, authorization_response=cb, flow_state=FIXED_STATE
            )

    def test_concurrent_redemption_succeeds_exactly_once(self):
        self.start_flow(ttl=3600)
        cb = self.valid_callback()
        thread_count = 8
        barrier = threading.Barrier(thread_count)
        outcomes = []
        outcomes_lock = threading.Lock()

        def redeem():
            barrier.wait()
            try:
                self.client.prepare_token_request(
                    TOKEN_URL, authorization_response=cb, flow_state=FIXED_STATE
                )
            except ValueError:
                with outcomes_lock:
                    outcomes.append("rejected")
            else:
                with outcomes_lock:
                    outcomes.append("ok")

        threads = [threading.Thread(target=redeem) for _ in range(thread_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
            self.assertFalse(thread.is_alive())

        self.assertEqual(sorted(outcomes), ["ok"] + ["rejected"] * (thread_count - 1))
        self.assertTrue(self.read_store_data()["flows"][FIXED_STATE]["used"])

    def test_used_state_is_rejected_after_reopening_store(self):
        self.start_flow()
        cb = self.valid_callback()
        self.client.prepare_token_request(
            TOKEN_URL, authorization_response=cb, flow_state=FIXED_STATE
        )

        reopened_store = AuthorizationFlowStore(self.path, clock=self.clock)
        reopened_client = WebApplicationClient(CLIENT_ID, flow_store=reopened_store)

        with self.assertRaises(ValueError):
            reopened_client.parse_request_uri_response(cb, flow_state=FIXED_STATE)
        with self.assertRaises(ValueError):
            reopened_client.prepare_token_request(
                TOKEN_URL, authorization_response=cb, flow_state=FIXED_STATE
            )

    def test_fresh_flow_binding_survives_reopening(self):
        self.start_flow()
        cb = self.valid_callback()

        reopened_store = AuthorizationFlowStore(self.path, clock=self.clock)
        reopened_client = WebApplicationClient(CLIENT_ID, flow_store=reopened_store)

        response = reopened_client.parse_request_uri_response(
            cb, flow_state=FIXED_STATE
        )
        self.assertEqual(response["code"], CODE)

        _t, _h, body = reopened_client.prepare_token_request(
            TOKEN_URL, authorization_response=cb, flow_state=FIXED_STATE
        )
        form = dict(urlparse.parse_qsl(body))
        self.assertEqual(form["redirect_uri"], REDIRECT_URL)
        self.assertEqual(form["code"], CODE)

    def test_two_providers_are_independently_bound(self):
        states = iter(["state-a", "state-b"])
        client = WebApplicationClient(
            CLIENT_ID,
            flow_store=self.store,
            state_generator=lambda: next(states),
        )

        provider_a = {
            "url": "https://a.example.com/authorize",
            "redirect_url": "https://client.example.com/a/cb",
            "issuer": "https://issuer-a.example.com",
            "token_url": "https://a.example.com/token",
            "code": "code-a",
        }
        provider_b = {
            "url": "https://b.example.com/authorize",
            "redirect_url": "https://client.example.com/b/cb",
            "issuer": "https://issuer-b.example.com",
            "token_url": "https://b.example.com/token",
            "code": "code-b",
        }

        url_a, _h, _b = client.prepare_authorization_request(
            url=provider_a["url"],
            redirect_url=provider_a["redirect_url"],
            issuer=provider_a["issuer"],
            token_url=provider_a["token_url"],
            ttl=60,
        )
        url_b, _h, _b = client.prepare_authorization_request(
            url=provider_b["url"],
            redirect_url=provider_b["redirect_url"],
            issuer=provider_b["issuer"],
            token_url=provider_b["token_url"],
            ttl=60,
        )
        state_a = dict(urlparse.parse_qsl(urlparse.urlparse(url_a).query))["state"]
        state_b = dict(urlparse.parse_qsl(urlparse.urlparse(url_b).query))["state"]
        self.assertEqual(state_a, "state-a")
        self.assertEqual(state_b, "state-b")

        cb_a = callback_uri(
            provider_a["redirect_url"], state_a, provider_a["issuer"], provider_a["code"]
        )
        cb_b = callback_uri(
            provider_b["redirect_url"], state_b, provider_b["issuer"], provider_b["code"]
        )

        self.assertEqual(
            client.parse_request_uri_response(cb_a, flow_state=state_a)["iss"],
            provider_a["issuer"],
        )
        self.assertEqual(
            client.parse_request_uri_response(cb_b, flow_state=state_b)["code"],
            provider_b["code"],
        )

        _t, _h, body_a = client.prepare_token_request(
            provider_a["token_url"],
            authorization_response=cb_a,
            flow_state=state_a,
        )
        _t, _h, body_b = client.prepare_token_request(
            provider_b["token_url"],
            authorization_response=cb_b,
            flow_state=state_b,
        )
        self.assertEqual(dict(urlparse.parse_qsl(body_a))["code"], "code-a")
        self.assertEqual(
            dict(urlparse.parse_qsl(body_a))["redirect_uri"],
            provider_a["redirect_url"],
        )
        self.assertEqual(dict(urlparse.parse_qsl(body_b))["code"], "code-b")
        self.assertEqual(
            dict(urlparse.parse_qsl(body_b))["redirect_uri"],
            provider_b["redirect_url"],
        )

        # Cross-provider binding attacks are rejected.
        with self.assertRaises(ValueError):
            client.prepare_token_request(
                provider_b["token_url"],
                authorization_response=cb_a,
                flow_state=state_a,
            )
        wrong_iss = callback_uri(
            provider_a["redirect_url"], state_a, provider_b["issuer"], provider_a["code"]
        )
        with self.assertRaises(ValueError):
            client.parse_request_uri_response(wrong_iss, flow_state=state_a)
        wrong_base = callback_uri(
            provider_b["redirect_url"], state_a, provider_a["issuer"], provider_a["code"]
        )
        with self.assertRaises(ValueError):
            client.parse_request_uri_response(wrong_base, flow_state=state_a)

    def test_instance_state_attributes_are_not_used_or_written(self):
        # Pre-populate the legacy instance attributes; the bound flow must
        # ignore them and still use its own generated/frozen values.
        self.client.state = "legacy-instance-state"
        self.client.code = "legacy-instance-code"
        self.client.redirect_url = "https://legacy.example.com/callback"

        self.start_flow()
        cb = self.valid_callback()
        response = self.client.parse_request_uri_response(cb, flow_state=FIXED_STATE)
        self.assertEqual(response["code"], CODE)

        _t, _h, body = self.client.prepare_token_request(
            TOKEN_URL, authorization_response=cb, flow_state=FIXED_STATE
        )
        form = dict(urlparse.parse_qsl(body))
        self.assertEqual(form["code"], CODE)
        self.assertEqual(form["redirect_uri"], REDIRECT_URL)

        # The bound methods must not mutate the instance attributes.
        self.assertEqual(self.client.state, "legacy-instance-state")
        self.assertEqual(self.client.code, "legacy-instance-code")
        self.assertEqual(self.client.redirect_url, "https://legacy.example.com/callback")

    # ------------------------------------------------------------------
    # Store construction / sharing / processes
    # ------------------------------------------------------------------

    def test_store_constructor_rejects_bad_paths_and_clocks(self):
        clock = lambda: 0  # noqa: E731
        for bad_path in (123, None, ""):
            with self.subTest(path=bad_path), self.assertRaisesRegex(ValueError, "path"):
                AuthorizationFlowStore(bad_path, clock=clock)

        with self.assertRaisesRegex(ValueError, "clock"):
            AuthorizationFlowStore(self.path, clock=42)
        with self.assertRaisesRegex(ValueError, "clock"):
            AuthorizationFlowStore(self.path, clock=True)

        with self.assertRaises(FileNotFoundError):
            AuthorizationFlowStore(
                os.path.join(self._tempdir.name, "missing-dir", "flows.json"),
                clock=clock,
            )
        with self.assertRaises(OSError):
            AuthorizationFlowStore("bad\x00path.json", clock=clock)

    def test_instances_sharing_a_file_share_flow_state(self):
        self.start_flow()
        cb = self.valid_callback()

        second_store = AuthorizationFlowStore(self.path, clock=self.clock)
        second_client = WebApplicationClient(CLIENT_ID, flow_store=second_store)
        response = second_client.parse_request_uri_response(cb, flow_state=FIXED_STATE)
        self.assertEqual(response["code"], CODE)

    def test_state_survives_a_separate_process(self):
        worker = r"""
import json
import sys
import urllib.parse as urlparse

from oauthlib.oauth2 import AuthorizationFlowStore, WebApplicationClient

spec = json.load(sys.stdin)
store = AuthorizationFlowStore(spec["path"], clock=lambda: 1000)
client = WebApplicationClient(
    "someclientid", flow_store=store, state_generator=lambda: "xyz"
)
cb = "https://client.example.com/cb?" + urlparse.urlencode({
    "state": "xyz",
    "iss": "https://issuer.example.com",
    "code": "cross-process-code",
})

if spec["phase"] == "create":
    url, _headers, _body = client.prepare_authorization_request(
        "https://server.example.com/authorize",
        redirect_url="https://client.example.com/cb",
        issuer="https://issuer.example.com",
        token_url="https://server.example.com/token",
        ttl=60,
    )
    state = dict(urlparse.parse_qsl(urlparse.urlparse(url).query))["state"]
    print(json.dumps({"state": state}))
elif spec["phase"] == "redeem":
    response = client.parse_request_uri_response(cb, flow_state="xyz")
    _url, _headers, body = client.prepare_token_request(
        "https://server.example.com/token",
        authorization_response=cb,
        flow_state="xyz",
    )
    print(json.dumps({"response": response, "body": body}))
elif spec["phase"] == "reuse":
    try:
        client.prepare_token_request(
            "https://server.example.com/token",
            authorization_response=cb,
            flow_state="xyz",
        )
    except ValueError:
        print(json.dumps({"reused": False}))
    else:
        print(json.dumps({"reused": True}))
"""
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")

        def run_worker(phase):
            completed = subprocess.run(  # noqa: S603
                [sys.executable, "-c", worker],
                input=json.dumps({"phase": phase, "path": self.path}),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                timeout=30, check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            return json.loads(completed.stdout.strip().splitlines()[-1])

        created = run_worker("create")
        self.assertEqual(created["state"], FIXED_STATE)

        redeemed = run_worker("redeem")
        self.assertEqual(redeemed["response"]["code"], "cross-process-code")
        form = dict(urlparse.parse_qsl(redeemed["body"]))
        self.assertEqual(form["code"], "cross-process-code")
        self.assertEqual(form["redirect_uri"], REDIRECT_URL)

        reused = run_worker("reuse")
        self.assertFalse(reused["reused"])

    # ------------------------------------------------------------------
    # flow_store=None keeps the original usage
    # ------------------------------------------------------------------

    def test_legacy_usage_without_flow_store_is_unchanged(self):
        fixtures = repo_fixtures.WebApplicationClientTest
        client = WebApplicationClient(CLIENT_ID)  # flow_store defaults to None

        url, headers, body = client.prepare_authorization_request(
            fixtures.uri,
            redirect_url=fixtures.redirect_uri,
            state=fixtures.state,
            scope=fixtures.scope,
        )
        self.assertURLEqual(url, fixtures.uri_authorize_code)
        self.assertEqual(headers, {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(body, "")
        self.assertEqual(client.state, fixtures.state)
        self.assertEqual(client.redirect_url, fixtures.redirect_uri)

        response = client.parse_request_uri_response(
            fixtures.response_uri, state=fixtures.state
        )
        self.assertEqual(response, fixtures.response)
        self.assertEqual(client.code, CODE)

        token_url, token_headers, token_body = client.prepare_token_request(
            "https://token.example.com/token",
            authorization_response=fixtures.response_uri,
            redirect_url=fixtures.redirect_uri,
            state=fixtures.state,
        )
        self.assertEqual(token_url, "https://token.example.com/token")
        self.assertEqual(token_headers, headers)
        form = dict(urlparse.parse_qsl(token_body))
        self.assertEqual(form["grant_type"], "authorization_code")
        self.assertEqual(form["client_id"], CLIENT_ID)
        self.assertEqual(form["code"], CODE)
        self.assertEqual(form["redirect_uri"], fixtures.redirect_uri)
