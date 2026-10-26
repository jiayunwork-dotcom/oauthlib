"""
oauthlib.oauth2.rfc9449.tokens
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Token type handler for DPoP-bound access tokens (RFC 9449).
"""
import logging

from oauthlib.oauth2.rfc6749.tokens import TokenBase

from .dpop import DPoPProofValidator

log = logging.getLogger(__name__)


def get_dpop_token_from_header(request):
    """Extract the access token from an ``Authorization: DPoP`` header.

    Unlike Bearer tokens, a DPoP access token cannot be supplied in the URI
    query string or request body, so only the Authorization header with the
    ``DPoP`` scheme is accepted here.

    :return: The token string, or ``None`` if the header is absent/malformed.
    """
    parts = request.headers.get('Authorization', '').split()
    if len(parts) == 2 and parts[0].lower() == 'dpop':
        return parts[1]
    return None


class DPoPToken(TokenBase):
    """Resource-side handler for requests using the ``DPoP`` scheme."""

    __slots__ = ('proof_validator', 'request_validator')

    def __init__(self, request_validator=None, proof_validator=None):
        self.request_validator = request_validator
        self.proof_validator = (
            proof_validator or DPoPProofValidator(request_validator)
        )

    def validate_request(self, request):
        """Validate a DPoP-schemed protected resource request.

        The access token itself is validated with
        :meth:`RequestValidator.validate_bearer_token`, exactly like a Bearer
        token; the validator is expected to place the stored token dictionary
        on ``request.token``. The accompanying DPoP proof is then validated,
        including the ``ath`` hash and the ``cnf`` key binding.
        """
        token = get_dpop_token_from_header(request)
        if token is None:
            return False
        if not self.request_validator.validate_bearer_token(
                token, request.scopes, request):
            return False
        return self.proof_validator.validate_resource_request(request, token)

    def estimate_type(self, request):
        parts = request.headers.get('Authorization', '').split(' ')
        return 9 if parts and parts[0].lower() == 'dpop' else 0
