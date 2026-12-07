WebApplicationClient
--------------------

.. autoclass:: oauthlib.oauth2.WebApplicationClient
    :members:

Binding each login to its callback and token endpoint
-----------------------------------------------------

When one web application talks to several authorization providers, every
authorization request has its own callback (``redirect_url``), issuer
(``issuer``) and token exchange endpoint (``token_url``).  Passing an
:class:`~oauthlib.oauth2.AuthorizationFlowStore` to the client enables a
strict, per-request bound flow: each login mints a unique random ``state``
and freezes ``client_id`` together with ``redirect_url``, ``issuer``,
``token_url`` and a TTL in a file backed store.  The binding and the
one-shot ``used`` flag survive process restarts and are safe for concurrent
requests and multiple processes sharing the same file.

.. code-block:: python

    import time
    import urllib.parse

    from oauthlib.oauth2 import AuthorizationFlowStore, WebApplicationClient

    # Stable path in production; the file is created if missing.  The clock
    # is a zero-argument callable returning non-negative integer seconds.
    flow_store = AuthorizationFlowStore(
        "/var/lib/my-app/authorization-flows.json",
        clock=lambda: int(time.time()),
    )
    client = WebApplicationClient("my-client-id", flow_store=flow_store)

    providers = {
        "acme": {
            "authorization_url": "https://auth.acme.example/authorize",
            "redirect_url": "https://my-app.example/callback/acme",
            "issuer": "https://issuer.acme.example",
            "token_url": "https://auth.acme.example/token",
            "ttl": 600,
        },
        "globex": {
            "authorization_url": "https://auth.globex.example/authorize",
            "redirect_url": "https://my-app.example/callback/globex",
            "issuer": "https://issuer.globex.example",
            "token_url": "https://auth.globex.example/token",
            "ttl": 600,
        },
    }


    def start_login(provider_name):
        provider = providers[provider_name]
        # Original (url, headers, body) tuple.  Redirect the user-agent to
        # ``url`` (HTTP 302 Location).  The state in the URL is the
        # ``flow_state`` that must be remembered in the server-side session.
        url, headers, body = client.prepare_authorization_request(
            provider["authorization_url"],
            redirect_url=provider["redirect_url"],
            issuer=provider["issuer"],
            token_url=provider["token_url"],
            ttl=provider["ttl"],
        )
        state = dict(urllib.parse.parse_qsl(
            urllib.parse.urlparse(url).query))["state"]
        return url, state


    def handle_callback(provider_name, callback_uri, flow_state):
        provider = providers[provider_name]

        # Verifies the callback without consuming the state.  The returned
        # mapping always contains exactly ``state``, ``iss`` and ``code``.
        response = client.parse_request_uri_response(
            callback_uri, flow_state=flow_state
        )
        assert response["iss"] == provider["issuer"]

        # Re-runs every check, requires ``token_url`` to be verbatim equal to
        # the frozen token endpoint and builds the original token request
        # form with the callback ``code`` and the frozen ``redirect_uri``.
        # On success the state is atomically marked used.
        token_url, headers, body = client.prepare_token_request(
            provider["token_url"],
            authorization_response=callback_uri,
            flow_state=flow_state,
        )
        # POST token_url with headers and body using your HTTP library, then
        # parse the JSON response with client.parse_request_body_response.
        return token_url, headers, body

The binding rules enforced by the three flow methods are:

* All four URLs (authorization endpoint, ``redirect_url``, ``issuer`` and
  ``token_url``) must be ``https`` URLs with a host and must not contain a
  query component, fragment or user information.  Any violation raises
  :class:`ValueError`.
* ``ttl`` is a positive integer number of seconds; booleans are rejected
  even though ``bool`` is an ``int`` subclass.  A flow expires once ``ttl``
  seconds have elapsed since creation (at ``issued_at + ttl`` exactly).
* The callback URI must have no fragment.  After removing its query it must
  equal the frozen ``redirect_url`` verbatim (no URL normalisation).
* In the callback query, ``state``, ``iss`` and ``code`` must each occur
  exactly once with a non-empty value, and an ``error`` parameter is
  forbidden.
* The query ``state`` must equal the caller supplied ``flow_state``, the
  ``iss`` must equal the frozen issuer verbatim, the current
  ``client_id`` must match the frozen one, and the state must be unexpired
  and unused.
* ``parse_request_uri_response`` never consumes the state.
  ``prepare_token_request`` validates the same conditions, additionally
  requires ``token_url`` to match the frozen token endpoint verbatim and
  consumes the state only after the request form has been prepared.  A
  failed redemption does not consume the state; concurrent redemptions of
  the same state succeed at most once; and a used state stays rejected
  after the store file is reopened (including from another process).
* The flow methods accept only the listed parameters and never read or
  write the client instance's legacy ``state``, ``code`` or
  ``redirect_url`` attributes, so several providers can share one client
  instance without cross-talk.

Passing ``flow_store=None`` (the default) keeps the original, stateless
usage of :class:`WebApplicationClient` unchanged, including the
``state=``/``scope=`` keyword arguments and the instance attributes.

A runnable version of the example above lives at
``examples/web_application_multi_provider.py``.

.. autoclass:: oauthlib.oauth2.AuthorizationFlowStore
    :members:
