"""
oauthlib.oauth2.rfc9449.dpop
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Validation of DPoP proof JWTs for the token and resource endpoints.

A DPoP proof is a compact-serialized JWT, signed with the client's
asymmetric key, whose public key is embedded as a ``jwk`` header and whose
payload binds the proof to a particular HTTP request through the ``htm`` and
``htu`` claims. RFC 9449 sections 4.2 and 4.3 describe the exact checks
performed here.

PyJWT (and, through it, cryptography) is an optional dependency and is only
imported while a proof is actually being validated. Servers running with the
default ``use_dpop=False`` never need it installed.
"""
import base64
import hashlib
import hmac
import json
import logging
import re
import time
from urllib.parse import urlsplit, urlunsplit

from oauthlib.oauth2.rfc6749.errors import InvalidDPoPProofError

log = logging.getLogger(__name__)

DPOP_HEADER = 'DPoP'
DPOP_TOKEN_TYPE = 'DPoP'
DPOP_JWT_TYP = 'dpop+jwt'

#: Asymmetric signature algorithms allowed in DPoP proof JWTs. ``none`` and
#: symmetric algorithms such as the HS series are never accepted.
DPOP_ALGORITHMS = frozenset((
    'ES256', 'ES384', 'ES512', 'RS256', 'PS256', 'EdDSA',
))

#: Required JWK ``kty`` and ``crv`` (``None`` if not fixed) per algorithm.
_ALG_REQUIREMENTS = {
    'ES256': ('EC', 'P-256'),
    'ES384': ('EC', 'P-384'),
    'ES512': ('EC', 'P-521'),
    'RS256': ('RSA', None),
    'PS256': ('RSA', None),
    'EdDSA': ('OKP', None),
}

#: Curves accepted for the EdDSA algorithm.
_EDDSA_CURVES = frozenset(('Ed25519', 'Ed448'))

#: Fixed coordinate octet string sizes for the supported EC curves (JWA).
_EC_COORD_SIZES = {'P-256': 32, 'P-384': 48, 'P-521': 66}

#: JWK members that can only be present in private or symmetric keys. A DPoP
#: header JWK must be a public key, so any of these invalidates the proof.
#: ``d`` is the private member for both RSA and EC/OKP keys; ``oth``/``ri``/
#: ``di`` cover multi-prime RSA keys and ``k`` the symmetric ``oct`` type.
_PRIVATE_JWK_MEMBERS = frozenset((
    'd', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'ri', 'di', 'k',
))

#: Exactly one compact JWS serialization: three non-empty base64url segments.
_JWT_PATTERN = re.compile(r'\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\Z')

#: A proof issued more than 5 minutes before the server's current time is
#: rejected (RFC 9449 section 8.1).
DPOP_PROOF_MAX_AGE = 5 * 60

#: A proof dated more than 1 minute in the future is rejected.
DPOP_PROOF_MAX_SKEW = 60


def _invalid(description):
    raise InvalidDPoPProofError(description=description)


def _import_jwt():
    try:
        import jwt  # noqa: PLC0415
    except ImportError as exc:
        raise InvalidDPoPProofError(
            description='DPoP support requires PyJWT; install oauthlib[signedtoken].'
        ) from exc
    return jwt


def _b64url_sha256(raw):
    """SHA-256 digest of *raw* encoded as unpadded base64url."""
    return base64.urlsafe_b64encode(
        hashlib.sha256(raw).digest()
    ).decode('ascii').rstrip('=')


def compute_ath(access_token):
    """Compute the DPoP ``ath`` claim for an access token string.

    Defined by RFC 9449 section 4.3 as the base64url encoding (without
    padding) of the SHA-256 hash of the access token.
    """
    return _b64url_sha256(access_token.encode('ascii'))


def jwk_thumbprint(jwk):
    """Compute the RFC 7638 JWK thumbprint of *jwk*.

    The thumbprint is the unpadded base64url encoding of the SHA-256 hash of
    the canonical JSON representation of the key's required members. Only
    RSA, EC and OKP public keys are supported.
    """
    kty = jwk.get('kty')
    if kty == 'RSA':
        canonical = {'e': jwk['e'], 'kty': 'RSA', 'n': jwk['n']}
    elif kty == 'EC':
        canonical = {
            'crv': jwk['crv'], 'kty': 'EC', 'x': jwk['x'], 'y': jwk['y'],
        }
    elif kty == 'OKP':
        canonical = {'crv': jwk['crv'], 'kty': 'OKP', 'x': jwk['x']}
    else:
        _invalid('Unsupported JWK key type in the DPoP proof header.')
    serialized = json.dumps(
        canonical, sort_keys=True, separators=(',', ':')
    ).encode('utf-8')
    return _b64url_sha256(serialized)


def _canonical_htu(uri):
    """Canonicalize a URI for the DPoP ``htu`` comparison.

    The comparison ignores the query string and fragment as well as default
    ports (443 for https, 80 for http), and treats scheme and host name
    case-insensitively (RFC 9449 section 4.3).
    """
    if not isinstance(uri, str):
        _invalid('Invalid htu claim in the DPoP proof.')
    parts = urlsplit(uri)
    scheme = parts.scheme.lower()
    host = parts.hostname
    if not host:
        _invalid('Invalid htu claim in the DPoP proof.')
    host = host.lower()
    try:
        port = parts.port
    except ValueError:
        _invalid('Invalid port in the DPoP proof htu claim.')
    if ((port == 443 and scheme == 'https')
            or (port == 80 and scheme == 'http')):
        port = None
    if ':' in host:
        # IPv6 literal, needs brackets when rebuilt.
        host = '[%s]' % host
    netloc = '%s:%d' % (host, port) if port is not None else host
    path = parts.path or '/'
    return urlunsplit((scheme, netloc, path, '', ''))


def _validate_jwk_header(jwk, alg):
    if not isinstance(jwk, dict):
        _invalid('The DPoP proof header must contain a public JWK.')
    kty, required_crv = _ALG_REQUIREMENTS[alg]
    if jwk.get('kty') != kty:
        _invalid('The DPoP proof JWK key type does not match its alg header.')
    if required_crv is not None and jwk.get('crv') != required_crv:
        _invalid('The DPoP proof JWK curve does not match its alg header.')
    if alg == 'EdDSA' and jwk.get('crv') not in _EDDSA_CURVES:
        _invalid('The DPoP proof JWK curve is not supported.')
    if any(member in jwk for member in _PRIVATE_JWK_MEMBERS):
        _invalid('The DPoP proof JWK must be a public key without private members.')


def _normalize_ec_jwk_for_loading(jwk, alg):
    """Return a copy of an EC JWK with fixed-length ``x``/``y`` coordinates.

    JWA requires the coordinates to be encoded as fixed-length octet strings
    (32/48/66 bytes), but some encoders omit the leading zero bytes. Padding
    them back lets the signature be verified with the presented key; the
    original JWK is left untouched so the RFC 7638 thumbprint is still
    computed over the JWK exactly as received.
    """
    kty, crv = _ALG_REQUIREMENTS[alg]
    if kty != 'EC':
        return jwk
    size = _EC_COORD_SIZES[crv]
    normalized = dict(jwk)
    for member in ('x', 'y'):
        encoded = normalized[member]
        raw = base64.urlsafe_b64decode(
            encoded + '=' * (-len(encoded) % 4))
        if len(raw) < size:
            raw = raw.rjust(size, b'\x00')
        normalized[member] = base64.urlsafe_b64encode(
            raw).rstrip(b'=').decode('ascii')
    return normalized


def _verify_proof_signature(jwt, proof, jwk, alg):
    try:
        from jwt import PyJWK  # noqa: PLC0415

        loadable_jwk = _normalize_ec_jwk_for_loading(jwk, alg)
        public_key = PyJWK(loadable_jwk).key
        return jwt.decode(
            proof,
            public_key,
            algorithms=[alg],
            options={
                'verify_signature': True,
                'verify_exp': False,
                'verify_nbf': False,
                'verify_iat': False,
                'verify_aud': False,
            },
        )
    except jwt.PyJWTError:
        log.debug('DPoP proof signature verification failed.', exc_info=True)
        _invalid('The DPoP proof signature could not be verified.')
    except (KeyError, TypeError, ValueError):
        log.debug('DPoP proof JWK could not be loaded.', exc_info=True)
        _invalid('The DPoP proof JWK is invalid.')


def _validate_claims(request, payload, jwk):
    if not isinstance(payload, dict):
        _invalid('Malformed DPoP proof JWT payload.')
    jti = payload.get('jti')
    htm = payload.get('htm')
    htu = payload.get('htu')
    iat = payload.get('iat')
    if not isinstance(jti, str) or not jti:
        _invalid('Missing or invalid jti claim in the DPoP proof.')
    if not isinstance(htm, str) or htm != request.http_method.upper():
        _invalid('The DPoP proof htm claim does not match the HTTP method.')
    if not isinstance(htu, str) or _canonical_htu(htu) != _canonical_htu(request.uri):
        _invalid('The DPoP proof htu claim does not match the request URI.')
    if isinstance(iat, bool) or not isinstance(iat, (int, float)):
        _invalid('Missing or invalid iat claim in the DPoP proof.')
    now = time.time()
    if now - iat > DPOP_PROOF_MAX_AGE:
        _invalid('The DPoP proof was issued too far in the past.')
    if iat - now > DPOP_PROOF_MAX_SKEW:
        _invalid('The DPoP proof was issued too far in the future.')
    try:
        return jwk_thumbprint(jwk)
    except (KeyError, TypeError):
        _invalid('The DPoP proof JWK is invalid.')


def parse_dpop_proof(request):
    """Parse and validate the ``DPoP`` proof header on *request*.

    Returns the tuple ``(payload, jwk, jkt)`` where ``payload`` is the
    verified proof payload, ``jwk`` the public JWK from the header and
    ``jkt`` its RFC 7638 thumbprint.

    :raises InvalidDPoPProofError: if any check described by RFC 9449
        sections 4.2 and 4.3 fails.
    """
    jwt = _import_jwt()
    proof = request.headers.get(DPOP_HEADER)
    if not isinstance(proof, str) or _JWT_PATTERN.fullmatch(proof) is None:
        _invalid('The DPoP header must contain exactly one JWT.')

    try:
        header = jwt.get_unverified_header(proof)
    except jwt.PyJWTError:
        log.debug('Malformed DPoP proof header.', exc_info=True)
        _invalid('Malformed DPoP proof JWT header.')

    if not isinstance(header, dict):
        _invalid('Malformed DPoP proof JWT header.')
    if header.get('typ') != DPOP_JWT_TYP:
        _invalid('The DPoP proof typ header must be "dpop+jwt".')
    alg = header.get('alg')
    if alg not in DPOP_ALGORITHMS:
        _invalid('The DPoP proof alg header must be an asymmetric algorithm.')
    jwk = header.get('jwk')
    _validate_jwk_header(jwk, alg)

    payload = _verify_proof_signature(jwt, proof, jwk, alg)
    jkt = _validate_claims(request, payload, jwk)
    return payload, jwk, jkt


def _bound_jkt(saved_token):
    if not isinstance(saved_token, dict):
        return None
    cnf = saved_token.get('cnf')
    if not isinstance(cnf, dict):
        return None
    return cnf.get('jkt')


class DPoPProofValidator:
    """Validate DPoP proofs using a :class:`RequestValidator` for jti replay."""

    __slots__ = ('request_validator',)

    def __init__(self, request_validator):
        self.request_validator = request_validator

    def validate_token_request(self, request):
        """Validate the DPoP proof accompanying a token request.

        Only invoked when the request carries a ``DPoP`` header and the
        server has DPoP enabled. On success, ``request.dpop_jkt`` is set to
        the thumbprint of the proof's public key so that the issued token is
        marked with the corresponding ``cnf`` member.

        :raises InvalidDPoPProofError: if the proof is invalid or its
            ``jti`` has already been used.
        """
        payload, _jwk, jkt = parse_dpop_proof(request)
        if not self.request_validator.validate_dpop_jti(payload['jti'], request):
            _invalid('The DPoP proof jti has already been used.')
        request.dpop_jkt = jkt

    def validate_resource_request(self, request, access_token):
        """Validate the DPoP proof accompanying a resource request.

        In addition to the common proof checks, the ``ath`` claim must match
        *access_token* and the proof key thumbprint must match the ``jkt``
        the access token was bound to (``request.token['cnf']['jkt']``).
        The ``jti`` replay check is performed last.

        :return: ``True`` if and only if every check passes.
        """
        try:
            payload, _jwk, proof_jkt = parse_dpop_proof(request)
        except InvalidDPoPProofError:
            log.debug('Rejected request carrying an invalid DPoP proof.',
                      exc_info=True)
            return False

        bound_jkt = _bound_jkt(getattr(request, 'token', None))
        if not isinstance(bound_jkt, str) or not hmac.compare_digest(
                proof_jkt, bound_jkt):
            log.debug('DPoP proof key does not match the token binding.')
            return False

        ath = payload.get('ath')
        if not isinstance(ath, str) or not hmac.compare_digest(
                ath, compute_ath(access_token)):
            log.debug('DPoP proof ath does not match the access token.')
            return False

        if not self.request_validator.validate_dpop_jti(payload['jti'], request):
            log.debug('DPoP proof jti has already been used.')
            return False
        return True
