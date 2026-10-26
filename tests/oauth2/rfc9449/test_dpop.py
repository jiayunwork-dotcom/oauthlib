"""
Tests for server side DPoP support (RFC 9449).
"""
import base64
import hashlib
import json
import time
from unittest import mock

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from oauthlib.common import Request
from oauthlib.oauth2 import (
    BackendApplicationServer,
    InvalidDPoPProofError,
    LegacyApplicationServer,
    Server,
    WebApplicationServer,
)
from oauthlib.oauth2.rfc6749.request_validator import RequestValidator
from oauthlib.oauth2.rfc9449 import compute_ath, jwk_thumbprint
from oauthlib.oauth2.rfc9449.dpop import parse_dpop_proof
from oauthlib.oauth2.rfc9449.tokens import DPoPToken

TOKEN_URI = 'https://example.com/token'
RESOURCE_URI = 'https://example.com/resource'
REDIRECT_URI = 'https://example.com/cb'

PASSWORD_BODY = 'grant_type=password&username=user&password=pass'
CLIENT_CREDENTIALS_BODY = 'grant_type=client_credentials'
AUTH_CODE_BODY = (
    'grant_type=authorization_code&code=code-1'
    '&redirect_uri=https%3A%2F%2Fexample.com%2Fcb&client_id=clientid'
)


# ---------------------------------------------------------------------------
# Test keys and proof helpers
# ---------------------------------------------------------------------------

def _b64u(data):
    if isinstance(data, int):
        length = (data.bit_length() + 7) // 8
        data = data.to_bytes(length, 'big')
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


_EC_COORD_SIZES = {'P-256': 32, 'P-384': 48, 'P-521': 66}


def _fixed_b64u(value, size):
    """Base64url of an integer padded to the JWA fixed coordinate length."""
    raw = value.to_bytes(size, 'big')
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')


def public_jwk(key, minimal_encoding=False):
    """Build a public JWK dict from a cryptography private/public key.

    EC coordinates use the fixed-length encoding required by JWA; pass
    ``minimal_encoding=True`` to omit leading zero bytes (accepted by the
    library but not strictly JWA compliant).
    """
    pub = key.public_key() if hasattr(key, 'public_key') else key
    if isinstance(pub, rsa.RSAPublicKey):
        numbers = pub.public_numbers()
        return {'kty': 'RSA', 'n': _b64u(numbers.n), 'e': _b64u(numbers.e)}
    if isinstance(pub, ec.EllipticCurvePublicKey):
        numbers = pub.public_numbers()
        curves = {
            'secp256r1': 'P-256',
            'secp384r1': 'P-384',
            'secp521r1': 'P-521',
        }
        crv = curves[pub.curve.name]
        encode = _b64u if minimal_encoding else (
            lambda value: _fixed_b64u(value, _EC_COORD_SIZES[crv]))
        return {
            'kty': 'EC',
            'crv': crv,
            'x': encode(numbers.x),
            'y': encode(numbers.y),
        }
    if isinstance(pub, ed25519.Ed25519PublicKey):
        raw = pub.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return {'kty': 'OKP', 'crv': 'Ed25519', 'x': _b64u(raw)}
    raise AssertionError('Unsupported key type %r' % (pub,))


RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KEYS = {
    'RS256': RSA_KEY,
    'PS256': RSA_KEY,
    'ES256': ec.generate_private_key(ec.SECP256R1()),
    'ES384': ec.generate_private_key(ec.SECP384R1()),
    'ES512': ec.generate_private_key(ec.SECP521R1()),
    'EdDSA': ed25519.Ed25519PrivateKey.generate(),
}
OTHER_ES256_KEY = ec.generate_private_key(ec.SECP256R1())


def make_proof(key, alg, htu=TOKEN_URI, htm='POST', iat=None, jti='jti-1',
               ath=None, payload=None, headers=None, jwk='auto'):
    """Create a signed DPoP proof JWT."""
    proof_header = {'typ': 'dpop+jwt', 'alg': alg}
    if jwk != 'omit':
        proof_header['jwk'] = public_jwk(key) if jwk == 'auto' else jwk
    if headers:
        proof_header.update(headers)
    claims = {
        'jti': jti,
        'htm': htm,
        'htu': htu,
        'iat': int(time.time()) if iat is None else iat,
    }
    if ath is not None:
        claims['ath'] = ath
    if payload:
        claims.update(payload)
    return jwt.encode(claims, key, algorithm=alg, headers=proof_header)


def make_unsigned_proof(key):
    """Create an ``alg: none`` DPoP proof (compact serialization)."""
    def segment(obj):
        return base64.urlsafe_b64encode(
            json.dumps(obj, separators=(',', ':')).encode('utf-8')
        ).rstrip(b'=').decode('ascii')

    header = {'typ': 'dpop+jwt', 'alg': 'none', 'jwk': public_jwk(key)}
    payload = {'jti': 'jti-none', 'htm': 'POST', 'htu': TOKEN_URI,
               'iat': int(time.time())}
    return segment(header) + '.' + segment(payload) + '.'


# ---------------------------------------------------------------------------
# Fake RequestValidator
# ---------------------------------------------------------------------------

class FakeClient:
    client_id = 'clientid'


class FakeValidator(RequestValidator):
    def __init__(self):
        self.tokens = {}
        self.saved = []
        self.seen_jtis = set()
        self.jti_calls = []

    # client authentication
    def client_authentication_required(self, request):
        return True

    def authenticate_client(self, request):
        request.client = FakeClient()
        request.client_id = 'clientid'
        return True

    def validate_grant_type(self, client_id, grant_type, client, request):
        return True

    def get_default_scopes(self, client_id, request):
        return ['profile']

    def validate_scopes(self, client_id, scopes, client, request):
        return True

    # password grant
    def validate_user(self, username, password, client, request):
        request.user = 'user-1'
        return True

    # authorization code grant
    def validate_code(self, client_id, code, client, request):
        request.user = 'user-1'
        request.scopes = ['profile']
        return True

    def confirm_redirect_uri(self, client_id, code, redirect_uri, client, request):
        return True

    def invalidate_authorization_code(self, client_id, code, request):
        pass

    # authorization endpoint (implicit grant)
    def validate_client_id(self, client_id, request):
        return True

    def validate_redirect_uri(self, client_id, redirect_uri, request):
        return True

    def validate_response_type(self, client_id, response_type, client, request):
        return True

    # token persistence
    def _persist(self, token, request):
        record = dict(token)
        self.saved.append(record)
        self.tokens[token['access_token']] = record

    save_token = _persist
    save_bearer_token = _persist

    def validate_bearer_token(self, token, scopes, request):
        record = self.tokens.get(token)
        if record is None:
            return False
        request.token = dict(record)
        request.user = 'user-1'
        return True

    def validate_dpop_jti(self, jti, request):
        self.jti_calls.append(jti)
        if jti in self.seen_jtis:
            return False
        self.seen_jtis.add(jti)
        return True


# ---------------------------------------------------------------------------
# Low level proof validation
# ---------------------------------------------------------------------------

class TestProofValidation:
    @pytest.mark.parametrize('alg', ['ES256', 'ES384', 'ES512', 'RS256',
                                    'PS256', 'EdDSA'])
    def test_allowed_algorithms(self, alg):
        request = Request(TOKEN_URI, http_method='POST',
                          headers={'DPoP': make_proof(KEYS[alg], alg)})
        _payload, jwk, jkt = parse_dpop_proof(request)
        assert jkt == jwk_thumbprint(jwk)

    @pytest.mark.parametrize('alg', ['HS256', 'HS384', 'HS512'])
    def test_symmetric_algorithms_rejected(self, alg):
        header = {'typ': 'dpop+jwt', 'jwk': public_jwk(KEYS['RS256'])}
        proof = jwt.encode(
            {'jti': 'j', 'htm': 'POST', 'htu': TOKEN_URI,
             'iat': int(time.time())},
            '0123456789abcdef0123456789abcdef0123456789abcdef',
            algorithm=alg, headers=header)
        request = Request(TOKEN_URI, http_method='POST',
                          headers={'DPoP': proof})
        with pytest.raises(InvalidDPoPProofError):
            parse_dpop_proof(request)

    def test_none_algorithm_rejected(self):
        request = Request(TOKEN_URI, http_method='POST',
                          headers={'DPoP': make_unsigned_proof(KEYS['RS256'])})
        with pytest.raises(InvalidDPoPProofError):
            parse_dpop_proof(request)

    @pytest.mark.parametrize('bad_value', [
        'not-a-jwt',
        'a.b',
        '',
        'a b',
        'header.payload.sig extra',
    ])
    def test_header_must_be_exactly_one_jwt(self, bad_value):
        request = Request(TOKEN_URI, http_method='POST',
                          headers={'DPoP': bad_value})
        with pytest.raises(InvalidDPoPProofError):
            parse_dpop_proof(request)

    @pytest.mark.parametrize('typ', ['jwt', 'DPoP+jwt', 'dpop+jwt ', ''])
    def test_typ_must_be_dpop_jwt(self, typ):
        proof = make_proof(KEYS['ES256'], 'ES256', headers={'typ': typ})
        request = Request(TOKEN_URI, http_method='POST',
                          headers={'DPoP': proof})
        with pytest.raises(InvalidDPoPProofError):
            parse_dpop_proof(request)

    def test_jwk_required(self):
        proof = make_proof(KEYS['ES256'], 'ES256', jwk='omit')
        request = Request(TOKEN_URI, http_method='POST',
                          headers={'DPoP': proof})
        with pytest.raises(InvalidDPoPProofError):
            parse_dpop_proof(request)

    def test_jwk_missing_required_members(self):
        proof = make_proof(KEYS['ES256'], 'ES256',
                           jwk={'kty': 'EC', 'crv': 'P-256'})
        request = Request(TOKEN_URI, http_method='POST',
                          headers={'DPoP': proof})
        with pytest.raises(InvalidDPoPProofError):
            parse_dpop_proof(request)

    @pytest.mark.parametrize('private_member', ['d', 'p', 'q', 'dp', 'dq',
                                               'qi', 'oth', 'k'])
    def test_jwk_with_private_members_rejected(self, private_member):
        leaking_jwk = dict(public_jwk(KEYS['ES256']), **{private_member: 'AAAA'})
        proof = make_proof(KEYS['ES256'], 'ES256', jwk=leaking_jwk)
        request = Request(TOKEN_URI, http_method='POST',
                          headers={'DPoP': proof})
        with pytest.raises(InvalidDPoPProofError):
            parse_dpop_proof(request)

    def test_wrong_key_type_for_alg_rejected(self):
        proof = make_proof(KEYS['ES256'], 'ES256', jwk=public_jwk(KEYS['RS256']))
        request = Request(TOKEN_URI, http_method='POST',
                          headers={'DPoP': proof})
        with pytest.raises(InvalidDPoPProofError):
            parse_dpop_proof(request)

    def test_wrong_curve_for_alg_rejected(self):
        jwk = dict(public_jwk(KEYS['ES384']), crv='P-256')
        proof = make_proof(KEYS['ES384'], 'ES384', jwk=jwk)
        request = Request(TOKEN_URI, http_method='POST',
                          headers={'DPoP': proof})
        with pytest.raises(InvalidDPoPProofError):
            parse_dpop_proof(request)

    def test_bad_signature_rejected(self):
        # Header carries the JWK of one key while signed with another.
        proof = make_proof(OTHER_ES256_KEY, 'ES256',
                           jwk=public_jwk(KEYS['ES256']))
        request = Request(TOKEN_URI, http_method='POST',
                          headers={'DPoP': proof})
        with pytest.raises(InvalidDPoPProofError):
            parse_dpop_proof(request)

    def test_unpadded_ec_coordinates_accepted(self):
        # Some encoders omit leading zero bytes in EC coordinates; the
        # signature must still verify while the thumbprint is computed over
        # the JWK exactly as received.
        while True:
            key = ec.generate_private_key(ec.SECP256R1())
            minimal_jwk = public_jwk(key, minimal_encoding=True)
            fixed_jwk = public_jwk(key)
            if (minimal_jwk['x'] != fixed_jwk['x']
                    or minimal_jwk['y'] != fixed_jwk['y']):
                break
        proof = make_proof(key, 'ES256', jti='unpadded', jwk=minimal_jwk)
        request = Request(TOKEN_URI, http_method='POST',
                          headers={'DPoP': proof})
        _payload, received_jwk, jkt = parse_dpop_proof(request)
        assert received_jwk == minimal_jwk
        assert jkt == jwk_thumbprint(minimal_jwk)

    @pytest.mark.parametrize('missing_claim', ['jti', 'htm', 'htu', 'iat'])
    def test_required_claims(self, missing_claim):
        claims = {'jti': 'j', 'htm': 'POST', 'htu': TOKEN_URI,
                  'iat': int(time.time())}
        del claims[missing_claim]
        header = {'typ': 'dpop+jwt', 'alg': 'ES256',
                  'jwk': public_jwk(KEYS['ES256'])}
        proof = jwt.encode(claims, KEYS['ES256'], algorithm='ES256',
                           headers=header)
        request = Request(TOKEN_URI, http_method='POST',
                          headers={'DPoP': proof})
        with pytest.raises(InvalidDPoPProofError):
            parse_dpop_proof(request)

    def test_htm_must_match_method(self):
        proof = make_proof(KEYS['ES256'], 'ES256', htm='GET')
        request = Request(TOKEN_URI, http_method='POST',
                          headers={'DPoP': proof})
        with pytest.raises(InvalidDPoPProofError):
            parse_dpop_proof(request)

    @pytest.mark.parametrize(('proof_htu', 'request_uri'), [
        # query string and fragment are ignored on both sides
        (TOKEN_URI + '?foo=bar', TOKEN_URI),
        (TOKEN_URI + '#frag', TOKEN_URI),
        (TOKEN_URI, TOKEN_URI + '?foo=bar'),
        (TOKEN_URI, TOKEN_URI + '#frag'),
        # scheme/host are case insensitive
        ('HTTPS://EXAMPLE.COM/token', TOKEN_URI),
        # default ports are equivalent whether present or not
        ('https://example.com:443/token', TOKEN_URI),
        ('https://example.com/token', 'https://example.com:443/token'),
        ('http://example.com:80/token', 'http://example.com/token'),
        # trailing query on both, different values
        ('https://example.com/token?a=1', 'https://example.com/token?a=2'),
    ])
    def test_htu_normalization_matches(self, proof_htu, request_uri):
        proof = make_proof(KEYS['ES256'], 'ES256', htu=proof_htu)
        request = Request(request_uri, http_method='POST',
                          headers={'DPoP': proof})
        parse_dpop_proof(request)

    @pytest.mark.parametrize(('proof_htu', 'request_uri'), [
        ('https://example.org/token', TOKEN_URI),       # different host
        ('https://example.com:444/token', TOKEN_URI),   # non default port
        ('https://example.com/token', 'http://example.com/token'),  # scheme
        ('https://example.com/other', TOKEN_URI),       # path
    ])
    def test_htu_mismatches_rejected(self, proof_htu, request_uri):
        proof = make_proof(KEYS['ES256'], 'ES256', htu=proof_htu)
        request = Request(request_uri, http_method='POST',
                          headers={'DPoP': proof})
        with pytest.raises(InvalidDPoPProofError):
            parse_dpop_proof(request)

    def test_iat_boundaries(self):
        now = 2_000_000_000

        def request_with_iat(iat):
            return Request(TOKEN_URI, http_method='POST',
                           headers={'DPoP': make_proof(
                               KEYS['ES256'], 'ES256', iat=iat)})

        with mock.patch(
                'oauthlib.oauth2.rfc9449.dpop.time.time', return_value=now):
            parse_dpop_proof(request_with_iat(now - 300))   # exactly 5 min
            parse_dpop_proof(request_with_iat(now + 60))    # exactly 1 min
            with pytest.raises(InvalidDPoPProofError):
                parse_dpop_proof(request_with_iat(now - 301))
            with pytest.raises(InvalidDPoPProofError):
                parse_dpop_proof(request_with_iat(now + 61))


class TestJwkThumbprint:
    def test_rfc7638_rsa_vector(self):
        # Test vector from RFC 7638, section 3.2.
        jwk = {
            'kty': 'RSA',
            'n': ('0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbb'
                  'fAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3o'
                  'knjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ'
                  '5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZ'
                  'Hzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6W'
                  'eZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-k'
                  'EgU8awapJzKnqDKgw'),
            'e': 'AQAB',
        }
        assert jwk_thumbprint(jwk) == (
            'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs')

    def test_ath(self):
        token = 'the-access-token'
        expected = base64.urlsafe_b64encode(
            hashlib.sha256(token.encode('ascii')).digest()
        ).decode('ascii').rstrip('=')
        assert compute_ath(token) == expected


# ---------------------------------------------------------------------------
# Token endpoint
# ---------------------------------------------------------------------------

def token_request(server, body, proof=None, uri=TOKEN_URI):
    headers = {'Content-Type': 'application/x-www-form-urlencoded'}
    if proof is not None:
        headers['DPoP'] = proof
    return server.create_token_response(
        uri, http_method='POST', body=body, headers=headers)


def assert_invalid_dpop(response, validator):
    headers, body, status = response
    assert status == 400
    payload = json.loads(body)
    assert payload['error'] == 'invalid_dpop_proof'
    assert headers['Content-Type'] == 'application/json'
    assert validator.saved == []


class TestTokenEndpointDPoP:
    def setup_method(self):
        self.validator = FakeValidator()
        self.server = Server(self.validator, use_dpop=True)

    @pytest.mark.parametrize('alg', ['ES256', 'ES384', 'ES512', 'RS256',
                                    'PS256', 'EdDSA'])
    def test_valid_proof_issues_dpop_token(self, alg):
        _headers, body, status = token_request(
            self.server, CLIENT_CREDENTIALS_BODY,
            proof=make_proof(KEYS[alg], alg, jti='jti-' + alg))
        assert status == 200, body
        payload = json.loads(body)
        assert payload['token_type'] == 'DPoP'
        assert 'cnf' not in payload
        saved = self.validator.saved[-1]
        expected_jkt = jwk_thumbprint(public_jwk(KEYS[alg]))
        assert saved['cnf'] == {'jkt': expected_jkt}

    def test_request_without_proof_issues_bearer(self):
        _headers, body, status = token_request(
            self.server, CLIENT_CREDENTIALS_BODY)
        assert status == 200, body
        payload = json.loads(body)
        assert payload['token_type'] == 'Bearer'
        assert 'cnf' not in self.validator.saved[-1]

    def test_password_grant(self):
        response = token_request(
            self.server, PASSWORD_BODY,
            proof=make_proof(KEYS['ES256'], 'ES256'))
        assert response[2] == 200, response[1]
        assert json.loads(response[1])['token_type'] == 'DPoP'

    def test_authorization_code_grant(self):
        response = token_request(
            self.server, AUTH_CODE_BODY,
            proof=make_proof(KEYS['ES256'], 'ES256'))
        assert response[2] == 200, response[1]
        assert json.loads(response[1])['token_type'] == 'DPoP'

    def test_preconfigured_servers(self):
        cases = [
            (WebApplicationServer, AUTH_CODE_BODY),
            (LegacyApplicationServer, PASSWORD_BODY),
            (BackendApplicationServer, CLIENT_CREDENTIALS_BODY),
        ]
        for server_class, request_body in cases:
            validator = FakeValidator()
            server = server_class(validator, use_dpop=True)
            response = token_request(
                server, request_body,
                proof=make_proof(KEYS['ES256'], 'ES256',
                                 jti='jti-' + server_class.__name__))
            assert response[2] == 200, response[1]
            assert json.loads(response[1])['token_type'] == 'DPoP'

    def test_invalid_proof_does_not_save_token(self):
        response = token_request(
            self.server, PASSWORD_BODY,
            proof=make_proof(KEYS['ES256'], 'ES256', htm='GET'))
        assert_invalid_dpop(response, self.validator)

    def test_hs_alg_rejected(self):
        header = {'typ': 'dpop+jwt', 'jwk': public_jwk(KEYS['RS256'])}
        proof = jwt.encode(
            {'jti': 'j', 'htm': 'POST', 'htu': TOKEN_URI,
             'iat': int(time.time())},
            '0123456789abcdef0123456789abcdef0123456789abcdef',
            algorithm='HS256', headers=header)
        assert_invalid_dpop(
            token_request(self.server, PASSWORD_BODY, proof=proof),
            self.validator)

    def test_none_alg_rejected(self):
        response = token_request(
            self.server, PASSWORD_BODY,
            proof=make_unsigned_proof(KEYS['RS256']))
        assert_invalid_dpop(response, self.validator)

    def test_empty_dpop_header_rejected(self):
        headers = {
            'Content-Type': 'application/x-www-form-urlencoded',
            'DPoP': '',
        }
        response = self.server.create_token_response(
            TOKEN_URI, http_method='POST', body=PASSWORD_BODY,
            headers=headers)
        assert_invalid_dpop(response, self.validator)

    def test_private_jwk_rejected(self):
        leaking_jwk = dict(public_jwk(KEYS['RS256']), d='AAAA')
        response = token_request(
            self.server, PASSWORD_BODY,
            proof=make_proof(KEYS['RS256'], 'RS256', jwk=leaking_jwk))
        assert_invalid_dpop(response, self.validator)

    def test_bad_signature_rejected(self):
        proof = make_proof(OTHER_ES256_KEY, 'ES256',
                           jwk=public_jwk(KEYS['ES256']))
        response = token_request(
            self.server, PASSWORD_BODY, proof=proof)
        assert_invalid_dpop(response, self.validator)

    def test_htu_mismatch_rejected(self):
        proof = make_proof(KEYS['ES256'], 'ES256',
                           htu='https://example.org/token')
        response = token_request(
            self.server, PASSWORD_BODY, proof=proof)
        assert_invalid_dpop(response, self.validator)

    def test_htu_query_still_matches(self):
        proof = make_proof(KEYS['ES256'], 'ES256',
                           htu=TOKEN_URI + '?code=abc')
        response = token_request(
            self.server, PASSWORD_BODY, proof=proof, uri=TOKEN_URI)
        assert response[2] == 200, response[1]

    def test_stale_proof_rejected(self):
        proof = make_proof(KEYS['ES256'], 'ES256',
                           iat=int(time.time()) - 400)
        response = token_request(
            self.server, PASSWORD_BODY, proof=proof)
        assert_invalid_dpop(response, self.validator)

    def test_future_proof_rejected(self):
        proof = make_proof(KEYS['ES256'], 'ES256',
                           iat=int(time.time()) + 200)
        response = token_request(
            self.server, PASSWORD_BODY, proof=proof)
        assert_invalid_dpop(response, self.validator)

    def test_replayed_jti_rejected_and_not_saved(self):
        proof = make_proof(KEYS['ES256'], 'ES256', jti='replayed')
        assert token_request(self.server, PASSWORD_BODY, proof=proof)[2] == 200
        saved_after_first = len(self.validator.saved)
        proof2 = make_proof(KEYS['ES256'], 'ES256', jti='replayed',
                            iat=int(time.time()))
        response = token_request(self.server, PASSWORD_BODY, proof=proof2)
        assert response[2] == 400
        assert json.loads(response[1])['error'] == 'invalid_dpop_proof'
        # The replayed request must not have saved another token.
        assert len(self.validator.saved) == saved_after_first

    def test_jti_not_checked_before_other_checks_pass(self):
        bad_proof = make_proof(KEYS['ES256'], 'ES256', htm='GET')
        response = token_request(
            self.server, PASSWORD_BODY, proof=bad_proof)
        assert response[2] == 400
        assert self.validator.jti_calls == []

    def test_check_applies_to_any_grant_type(self):
        # An unsupported grant type still yields invalid_dpop_proof when the
        # proof itself is bad, proving the check precedes grant dispatch.
        body = 'grant_type=totally_unknown'
        proof = make_proof(KEYS['ES256'], 'ES256', htm='DELETE')
        response = token_request(self.server, body, proof=proof)
        assert_invalid_dpop(response, self.validator)

    def test_implicit_token_stays_bearer(self):
        body = ('response_type=token&client_id=clientid'
                '&redirect_uri=https%3A%2F%2Fexample.com%2Fcb')
        proof = make_proof(KEYS['ES256'], 'ES256',
                           htu='https://example.com/authorize', htm='GET')
        headers, _body, status = self.server.create_authorization_response(
            'https://example.com/authorize', http_method='GET', body=body,
            headers={'DPoP': proof})
        assert status == 302
        assert 'token_type=Bearer' in headers['Location']
        assert 'cnf' not in headers['Location']


class TestDPoPDisabled:
    def setup_method(self):
        self.validator = FakeValidator()
        self.server = Server(self.validator)

    def test_dpop_header_ignored_on_token_endpoint(self):
        proof = make_proof(KEYS['ES256'], 'ES256')
        response = token_request(self.server, PASSWORD_BODY, proof=proof)
        assert response[2] == 200, response[1]
        assert json.loads(response[1])['token_type'] == 'Bearer'
        assert 'cnf' not in self.validator.saved[-1]

    def test_malformed_dpop_header_ignored_on_token_endpoint(self):
        response = token_request(
            self.server, PASSWORD_BODY, proof='garbage-value')
        assert response[2] == 200, response[1]
        assert json.loads(response[1])['token_type'] == 'Bearer'

    def test_dpop_scheme_fails_on_resource_endpoint(self):
        # Issue a normal Bearer token.
        response = token_request(self.server, PASSWORD_BODY)
        access_token = json.loads(response[1])['access_token']
        valid, _request = self.server.verify_request(
            RESOURCE_URI, http_method='GET',
            headers={'Authorization': 'DPoP ' + access_token,
                     'DPoP': make_proof(KEYS['ES256'], 'ES256',
                                        htu=RESOURCE_URI, htm='GET',
                                        ath=compute_ath(access_token))})
        assert valid is False

    def test_bearer_still_works(self):
        response = token_request(self.server, PASSWORD_BODY)
        access_token = json.loads(response[1])['access_token']
        valid, _request = self.server.verify_request(
            RESOURCE_URI, http_method='GET',
            headers={'Authorization': 'Bearer ' + access_token})
        assert valid is True


# ---------------------------------------------------------------------------
# Resource endpoint
# ---------------------------------------------------------------------------

class TestResourceEndpointDPoP:
    def setup_method(self):
        self.validator = FakeValidator()
        self.server = Server(self.validator, use_dpop=True)
        proof = make_proof(KEYS['ES256'], 'ES256', jti='issue-1')
        response = token_request(self.server, PASSWORD_BODY, proof=proof)
        assert response[2] == 200, response[1]
        self.bound_token = json.loads(response[1])['access_token']

        response = token_request(self.server, PASSWORD_BODY)
        assert response[2] == 200, response[1]
        self.bearer_token = json.loads(response[1])['access_token']

    def _resource_proof(self, token, key=KEYS['ES256'], alg='ES256',
                        htu=RESOURCE_URI, htm='GET', jti='res-1', ath=None,
                        **kwargs):
        return make_proof(key, alg, htu=htu, htm=htm, jti=jti,
                          ath=compute_ath(token) if ath is None else ath,
                          **kwargs)

    def verify(self, token, presentation='dpop', proof=None, uri=RESOURCE_URI,
               method='GET'):
        body = None
        if presentation == 'dpop':
            headers = {
                'Authorization': 'DPoP ' + token,
                'DPoP': proof or self._resource_proof(token),
            }
        elif presentation == 'bearer':
            headers = {'Authorization': 'Bearer ' + token}
        elif presentation == 'query':
            headers = None
            uri = uri + '?access_token=' + token
        elif presentation == 'body':
            headers = {'Content-Type': 'application/x-www-form-urlencoded'}
            body = 'access_token=' + token
        else:
            raise AssertionError(presentation)
        return self.server.verify_request(
            uri, http_method=method, body=body, headers=headers)

    def test_bound_token_with_valid_proof(self):
        valid, request = self.verify(self.bound_token)
        assert valid is True
        assert request.token_type == 'DPoP'

    def test_proof_with_query_and_fragment_in_request_uri(self):
        proof = self._resource_proof(
            self.bound_token, htu=RESOURCE_URI + '?x=1#f')
        headers = {
            'Authorization': 'DPoP ' + self.bound_token,
            'DPoP': proof,
        }
        valid, _request = self.server.verify_request(
            RESOURCE_URI + '?y=2#z', http_method='GET', headers=headers)
        assert valid is True

    def test_bound_token_via_bearer_header_rejected(self):
        valid, _request = self.verify(self.bound_token, presentation='bearer')
        assert valid is False

    def test_bound_token_via_query_rejected(self):
        valid, _request = self.verify(self.bound_token, presentation='query')
        assert valid is False

    def test_bound_token_via_body_rejected(self):
        valid, _request = self.verify(self.bound_token, presentation='body')
        assert valid is False

    def test_unbound_token_via_dpop_rejected(self):
        valid, _request = self.verify(self.bearer_token)
        assert valid is False

    def test_unbound_token_via_bearer_allowed(self):
        valid, _request = self.verify(self.bearer_token,
                                      presentation='bearer')
        assert valid is True

    def test_unbound_token_via_query_allowed(self):
        valid, _request = self.verify(self.bearer_token,
                                      presentation='query')
        assert valid is True

    def test_wrong_ath_rejected(self):
        proof = self._resource_proof(self.bound_token, ath='not-the-ath')
        valid, _request = self.server.verify_request(
            RESOURCE_URI, headers={
                'Authorization': 'DPoP ' + self.bound_token,
                'DPoP': proof,
            })
        assert valid is False
        # jti must not have been checked because ath failed first
        assert 'res-1' not in self.validator.jti_calls

    def test_jkt_mismatch_rejected(self):
        proof = self._resource_proof(
            self.bound_token, key=OTHER_ES256_KEY)
        valid, _request = self.server.verify_request(
            RESOURCE_URI, headers={
                'Authorization': 'DPoP ' + self.bound_token,
                'DPoP': proof,
            })
        assert valid is False
        assert 'res-1' not in self.validator.jti_calls

    def test_bad_signature_rejected(self):
        proof = self._resource_proof(
            self.bound_token, key=OTHER_ES256_KEY,
            jwk=public_jwk(KEYS['ES256']))
        valid, _request = self.server.verify_request(
            RESOURCE_URI, headers={
                'Authorization': 'DPoP ' + self.bound_token,
                'DPoP': proof,
            })
        assert valid is False

    def test_htm_mismatch_rejected(self):
        proof = self._resource_proof(self.bound_token, htm='POST')
        valid, _request = self.server.verify_request(
            RESOURCE_URI, http_method='GET', headers={
                'Authorization': 'DPoP ' + self.bound_token,
                'DPoP': proof,
            })
        assert valid is False

    def test_htu_mismatch_rejected(self):
        proof = self._resource_proof(
            self.bound_token, htu='https://example.org/resource')
        valid, _request = self.server.verify_request(
            RESOURCE_URI, headers={
                'Authorization': 'DPoP ' + self.bound_token,
                'DPoP': proof,
            })
        assert valid is False

    def test_stale_proof_rejected(self):
        proof = self._resource_proof(
            self.bound_token, iat=int(time.time()) - 400)
        valid, _request = self.server.verify_request(
            RESOURCE_URI, headers={
                'Authorization': 'DPoP ' + self.bound_token,
                'DPoP': proof,
            })
        assert valid is False

    def test_missing_dpop_header_rejected(self):
        valid, _request = self.server.verify_request(
            RESOURCE_URI,
            headers={'Authorization': 'DPoP ' + self.bound_token})
        assert valid is False

    def test_malformed_authorization_header_rejected(self):
        valid, _request = self.server.verify_request(
            RESOURCE_URI, headers={
                'Authorization': 'DPoP',
                'DPoP': self._resource_proof(self.bound_token),
            })
        assert valid is False

    def test_unknown_token_rejected(self):
        proof = self._resource_proof('unknown-token')
        valid, _request = self.server.verify_request(
            RESOURCE_URI, headers={
                'Authorization': 'DPoP unknown-token',
                'DPoP': proof,
            })
        assert valid is False

    def test_replayed_jti_rejected(self):
        proof = self._resource_proof(self.bound_token, jti='res-replay')
        headers = {
            'Authorization': 'DPoP ' + self.bound_token,
            'DPoP': proof,
        }
        assert self.server.verify_request(
            RESOURCE_URI, headers=headers)[0] is True
        # Same proof replayed.
        assert self.server.verify_request(
            RESOURCE_URI, headers=headers)[0] is False

    def test_estimate_type(self):
        dpop_token = self.server.dpop
        assert dpop_token.estimate_type(
            Request(RESOURCE_URI, headers={'Authorization': 'DPoP abc'})) == 9
        assert dpop_token.estimate_type(
            Request(RESOURCE_URI, headers={'Authorization': 'Bearer abc'})) == 0


def test_validator_validate_dpop_jti_is_abstract():
    validator = RequestValidator()
    with pytest.raises(NotImplementedError):
        validator.validate_dpop_jti('jti', Request(RESOURCE_URI))


def test_dpop_token_handler_is_used():
    assert isinstance(Server(FakeValidator(), use_dpop=True).dpop, DPoPToken)
    assert Server(FakeValidator()).dpop is None
