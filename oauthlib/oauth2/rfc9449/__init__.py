"""
oauthlib.oauth2.rfc9449
~~~~~~~~~~~~~~~~~~~~~~

This module contains server side support for DPoP (Demonstrating Proof of
Possession in the Application Layer), an application-level mechanism for
sender-constraining OAuth 2.0 access tokens as defined by RFC 9449.
"""
from .dpop import (
    DPOP_ALGORITHMS,
    DPoPProofValidator,
    compute_ath,
    jwk_thumbprint,
    parse_dpop_proof,
)
from .tokens import DPoPToken
