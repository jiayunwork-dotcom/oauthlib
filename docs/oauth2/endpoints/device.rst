=============
Device
=============

The device endpoint is used to initiate the authorization flow by requesting a set of
verification codes from the authorization server by making an HTTP "POST" request to
the device authorization endpoint.

** Device Authorization Request **
    The client makes a device authorization request to the device
    authorization endpoint by including the following parameters using
    the "application/x-www-form-urlencoded" format:

    POST /device_authorization HTTP/1.1
    Host: server.example.com
    Content-Type: application/x-www-form-urlencoded
    client_id=123456&scope=example_scope

.. code-block:: python

    # Initial setup
    from your_validator import your_validator
    verification_uri = "https://example.com/device"

    # verification_uri_complete can either be a callable that receives user code as an arg
    # or a string (e.g verification_uri_complete = "https://example.com/device=1234")
    verification_uri_complete = lambda user_code: f"https://example.com/device={user_code}"

    def user_code():
       # some logic to generate a random string...
       return "123-456"

    # user code is optional
    server = DeviceApplicationServer(
        request_validator=your_validator,
        verification_uri=verification_uri,
        verification_uri_complete=verification_uri_complete,
        user_code=user_code
    )

    headers, data, status = server.create_device_authorization_response(request)

     # response from /device_authorization endpoint on your server
    from your_framework import http_response
    http_response(data, status=status, headers=headers)



.. code-block:: python

    # example response
    {
        "device_code": "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS",
        "user_code": "123-456",
        "verification_uri": "https://example.com/device",
        "verification_uri_complete":
            "https://example.com/device?user_code=WDJB-MJHT",
        "expires_in": 1800,
        "interval": 5
    }


Shared polling state
--------------------

Multiple devices (or multiple server processes) may share the same OAuth
client.  To make polling intervals survive between processes and restarts,
pass a :class:`~oauthlib.oauth2.rfc8628.DevicePollStore` backed by a local
file to both :class:`~oauthlib.oauth2.DeviceAuthorizationEndpoint` and the
:class:`~oauthlib.oauth2.DeviceCodeGrant` that handles token requests:

.. code-block:: python

    import time

    from oauthlib.oauth2 import DeviceAuthorizationEndpoint, DeviceCodeGrant
    from oauthlib.oauth2.rfc8628 import DevicePollStore

    poll_store = DevicePollStore(
        "/var/lib/oauth/device-polls.json",
        clock=lambda: int(time.time()),
    )

    endpoint = DeviceAuthorizationEndpoint(
        request_validator=your_validator,
        verification_uri="https://example.com/device",
        interval=5,
        poll_store=poll_store,
    )

    grant = DeviceCodeGrant(your_validator, poll_store=poll_store)

    # Device authorization request (the returned interval is at least 2,
    # and defaults to 5 when no interval was configured).
    headers, data, status = endpoint.create_device_authorization_response(request)

    # Polling request from the device.
    headers, body, status = grant.create_token_response(request, bearer)

When a poll store is used:

* The issued ``device_code`` is bound to the client id that the request
  validator wrote to ``request.client.client_id``.
* The announced ``interval`` is the larger of two seconds and the configured
  value (``None`` counts as five seconds).
* A device code expires ``expires_in`` seconds after issuance.
* A poll that is too early, unknown, owned by another client, or expired is
  answered with ``slow_down``, ``invalid_grant`` or ``expired_token``.  Such
  rejections do not change any waiting period and do not call the
  ``post_token`` validators.
* A successful release counts towards both the per-code interval and the
  two second per-client interval, even when a ``post_token`` validator later
  reports ``authorization_pending``.

Passing ``poll_store=None`` preserves the previous, stateless behaviour.

.. autoclass:: oauthlib.oauth2.rfc8628.DevicePollStore

.. autoclass:: oauthlib.oauth2.DeviceAuthorizationEndpoint
    :members:
