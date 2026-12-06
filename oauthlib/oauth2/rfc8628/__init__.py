"""
oauthlib.oauth2.rfc8628
~~~~~~~~~~~~~~~~~~~~~~~

This module is an implementation of various logic needed
for consuming and providing OAuth 2.0 Device Authorization RFC8628.
"""

from oauthlib.oauth2.rfc8628.errors import (
    SlowDownError,
    AuthorizationPendingError,
    ExpiredTokenError,
)
from oauthlib.oauth2.rfc8628.poll_store import DevicePollStore
import logging

log = logging.getLogger(__name__)
