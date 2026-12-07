# -*- coding: utf-8 -*-
"""
Multi-provider authorization code flow with a persisted flow store.

This is a runnable demonstration of the bound ``WebApplicationClient``
flow: one client (and one file backed ``AuthorizationFlowStore``) talks to
two authorization providers, and every login is bound to its own callback
(``redirect_url``), issuer and token endpoint.

The "provider" and the HTTP token exchange are simulated locally; in a real
application the prepared ``(uri, headers, body)`` tuple is handed to an HTTP
library (for example ``requests``) and the token response is parsed with
``client.parse_request_body_response``.

Run it from the repository root with::

    python examples/web_application_multi_provider.py
"""
# A runnable demo intentionally prints its progress.
# ruff: noqa: T201

import json
import os
import tempfile
import urllib.parse as urlparse

from oauthlib.oauth2 import AuthorizationFlowStore, WebApplicationClient


def build_callback(redirect_url, state, issuer, code):
    """Build the redirect URI the (simulated) provider would send back."""
    query = urlparse.urlencode({
        "state": state,
        "iss": issuer,
        "code": code,
    })
    return "%s?%s" % (redirect_url, query)


def main():
    # In production use a stable path such as
    # "/var/lib/my-app/authorization-flows.json" and clock=lambda: int(time.time()).
    temp_dir = tempfile.mkdtemp(prefix="oauthlib-flow-")
    store_path = os.path.join(temp_dir, "authorization-flows.json")
    store = AuthorizationFlowStore(store_path)

    client = WebApplicationClient("my-client-id", flow_store=store)

    providers = {
        "acme": {
            "authorization_url": "https://auth.acme.example/authorize",
            "redirect_url": "https://my-app.example/callback/acme",
            "issuer": "https://issuer.acme.example",
            "token_url": "https://auth.acme.example/token",
            "code": "acme-code-001",
        },
        "globex": {
            "authorization_url": "https://auth.globex.example/authorize",
            "redirect_url": "https://my-app.example/callback/globex",
            "issuer": "https://issuer.globex.example",
            "token_url": "https://auth.globex.example/token",
            "code": "globex-code-002",
        },
    }

    for name, provider in providers.items():
        print("=== %s ===" % name)

        # Step 1: start the login. The returned URL is sent to the user's
        # browser (HTTP 302 Location). A unique random state is generated and
        # the binding is frozen in the store for ttl seconds.
        authorization_uri, headers, body = client.prepare_authorization_request(
            provider["authorization_url"],
            redirect_url=provider["redirect_url"],
            issuer=provider["issuer"],
            token_url=provider["token_url"],
            ttl=600,
        )
        state = dict(urlparse.parse_qsl(
            urlparse.urlparse(authorization_uri).query))["state"]
        print("authorize ->", authorization_uri)
        print("headers   ->", headers)
        print("body      ->", repr(body))

        # Step 2: the provider redirects the user back to the callback with
        # state, iss and code. The callback handler verifies everything but
        # does not consume the state yet.
        callback_uri = build_callback(
            provider["redirect_url"], state, provider["issuer"], provider["code"]
        )
        response = client.parse_request_uri_response(
            callback_uri, flow_state=state
        )
        print("callback  ->", response)

        # Step 3: exchange the code at the frozen token endpoint. This returns
        # the original (url, headers, body) tuple for the POST and atomically
        # marks the state used, so the same callback can never be redeemed
        # twice (even by concurrent requests or after restarting the process).
        token_uri, token_headers, token_body = client.prepare_token_request(
            provider["token_url"],
            authorization_response=callback_uri,
            flow_state=state,
        )
        print("token POST->", token_uri)
        print("headers   ->", token_headers)
        print("form      ->", token_body)

        form = dict(urlparse.parse_qsl(token_body))
        assert form["grant_type"] == "authorization_code"  # noqa: S101
        assert form["client_id"] == "my-client-id"  # noqa: S101
        assert form["code"] == provider["code"]  # noqa: S101
        assert form["redirect_uri"] == provider["redirect_url"]  # noqa: S101

        # A second redemption is rejected because the state is already used.
        try:
            client.prepare_token_request(
                provider["token_url"],
                authorization_response=callback_uri,
                flow_state=state,
            )
        except ValueError as exc:
            print("repeat redeem rejected:", exc)
        print()

    print("persisted flow store:", store_path)
    with open(store_path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    print("stored states:", sorted(data["flows"]))


if __name__ == "__main__":
    main()
