import base64
import json

import pytest
from conftest import unsigned_jwt
from jwcrypto import jws

from auth0_api_python._internal.jws import MAX_JWS_LENGTH, import_jwk, verify_compact_jws
from auth0_api_python.token_utils import (
    PRIVATE_EC_JWK,
    PRIVATE_JWK,
    _sign_jwt,
    generate_dpop_proof,
    generate_token,
)

PUBLIC_RSA_JWK = {k: PRIVATE_JWK[k] for k in ["kty", "n", "e", "alg", "use", "kid"]}
PUBLIC_EC_JWK = {k: PRIVATE_EC_JWK[k] for k in ["kty", "crv", "x", "y"]}


def _unsigned(header, payload) -> str:
    """A JWT-shaped string whose signature segment is well-formed base64url but not a valid signature."""
    return unsigned_jwt(header, payload).rsplit(".", 1)[0] + ".AAAA"


async def _signed_token(**kwargs) -> str:
    return await generate_token(domain="auth0.local", user_id="user_123", audience="my-audience", **kwargs)


# ===== verify_compact_jws =====

@pytest.mark.asyncio
async def test_verify_compact_jws_returns_claims():
    token = await _signed_token(claims={"scope": "read:stuff"})

    claims = verify_compact_jws(token, import_jwk(PUBLIC_RSA_JWK), ["RS256"])

    assert claims["sub"] == "user_123"
    assert claims["aud"] == "my-audience"
    assert claims["scope"] == "read:stuff"


@pytest.mark.asyncio
async def test_verify_compact_jws_accepts_bytes():
    token = await _signed_token()

    claims = verify_compact_jws(token.encode("utf-8"), import_jwk(PUBLIC_RSA_JWK), ["RS256"])

    assert claims["sub"] == "user_123"


@pytest.mark.asyncio
async def test_verify_compact_jws_rejects_tampered_signature():
    header, payload, signature = (await _signed_token()).split(".")

    with pytest.raises(ValueError, match="^bad_signature$"):
        verify_compact_jws(f"{header}.{payload}.{signature[:-4]}AAAA", import_jwk(PUBLIC_RSA_JWK), ["RS256"])


@pytest.mark.asyncio
async def test_verify_compact_jws_rejects_tampered_payload():
    header, _, signature = (await _signed_token()).split(".")
    forged = unsigned_jwt({"alg": "RS256"}, {"sub": "admin"}).split(".")[1]

    with pytest.raises(ValueError, match="^bad_signature$"):
        verify_compact_jws(f"{header}.{forged}.{signature}", import_jwk(PUBLIC_RSA_JWK), ["RS256"])


@pytest.mark.asyncio
async def test_verify_compact_jws_rejects_signature_from_another_key():
    token = await _signed_token()
    other_key = {**PUBLIC_RSA_JWK, "n": PUBLIC_RSA_JWK["n"][:-4] + "AAAA"}

    with pytest.raises(ValueError, match="^bad_signature$"):
        verify_compact_jws(token, import_jwk(other_key), ["RS256"])


@pytest.mark.asyncio
@pytest.mark.parametrize("alg", ["none", "None", "HS256", "RS384", "PS256", "ES256", "rs256"])
async def test_verify_compact_jws_rejects_algorithm_outside_allow_list(alg):
    token = _unsigned({"alg": alg, "kid": "TEST_KEY"}, {"sub": "user_123"})

    with pytest.raises(ValueError, match="^unsupported_algorithm$"):
        verify_compact_jws(token, import_jwk(PUBLIC_RSA_JWK), ["RS256"])


def test_verify_compact_jws_rejects_missing_algorithm():
    with pytest.raises(ValueError, match="^missing_algorithm$"):
        verify_compact_jws(_unsigned({"kid": "TEST_KEY"}, {}), import_jwk(PUBLIC_RSA_JWK), ["RS256"])


@pytest.mark.asyncio
async def test_verify_compact_jws_rejects_rsa_token_when_only_es256_is_allowed():
    token = await _signed_token()

    with pytest.raises(ValueError, match="^unsupported_algorithm$"):
        verify_compact_jws(token, import_jwk(PUBLIC_RSA_JWK), ["ES256"])


@pytest.mark.asyncio
async def test_verify_compact_jws_rejects_key_whose_use_is_not_signature():
    token = await _signed_token()

    with pytest.raises(ValueError, match="^bad_signature$"):
        verify_compact_jws(token, import_jwk({**PUBLIC_RSA_JWK, "use": "enc"}), ["RS256"])


@pytest.mark.asyncio
async def test_verify_compact_jws_rejects_key_whose_key_ops_exclude_verify():
    token = await _signed_token()

    with pytest.raises(ValueError, match="^bad_signature$"):
        verify_compact_jws(token, import_jwk({**{k: v for k, v in PUBLIC_RSA_JWK.items() if k != "use"}, "key_ops": ["encrypt"]}), ["RS256"])


@pytest.mark.asyncio
async def test_verify_compact_jws_rejects_key_of_another_type():
    token = await _signed_token()

    with pytest.raises(ValueError, match="^bad_signature$"):
        verify_compact_jws(token, import_jwk(PUBLIC_EC_JWK), ["RS256"])


@pytest.mark.asyncio
async def test_verify_compact_jws_verifies_es256_with_ec_key():
    proof = await generate_dpop_proof(
        access_token="test_token", http_method="GET", http_url="https://api.example.com/resource"
    )

    claims = verify_compact_jws(proof, import_jwk(PUBLIC_EC_JWK), ["ES256"])

    assert claims["htm"] == "GET"


@pytest.mark.asyncio
async def test_verify_compact_jws_rejects_es256_signature_of_wrong_length():
    header, payload, _ = (await generate_dpop_proof(
        access_token="test_token", http_method="GET", http_url="https://api.example.com/resource"
    )).split(".")

    with pytest.raises(ValueError, match="^bad_signature$"):
        verify_compact_jws(f"{header}.{payload}.AAAA", import_jwk(PUBLIC_EC_JWK), ["ES256"])


@pytest.mark.asyncio
async def test_verify_compact_jws_rejects_json_serialized_jws():
    header, payload, signature = (await _signed_token()).split(".")
    flattened = json.dumps({"protected": header, "payload": payload, "signature": signature})

    with pytest.raises(ValueError, match="Not a compact JWS"):
        verify_compact_jws(flattened, import_jwk(PUBLIC_RSA_JWK), ["RS256"])


@pytest.mark.parametrize("token", ["", "a", "a.b", "a.b.c.d", "a.b.c.d.e", " a.b.c", "a.b.c\n", "a.b.c d"])
def test_verify_compact_jws_rejects_token_that_is_not_three_segments(token):
    with pytest.raises(ValueError, match="Not a compact JWS"):
        verify_compact_jws(token, import_jwk(PUBLIC_RSA_JWK), ["RS256"])


@pytest.mark.asyncio
@pytest.mark.parametrize("segment_index", [0, 1, 2])
@pytest.mark.parametrize("mutate", ["padding", "standard_alphabet", "trailing_bits", "extra_char"])
async def test_verify_compact_jws_rejects_non_canonical_segments_on_any_jwcrypto_version(segment_index, mutate):
    """Rejected by this module itself, so the outcome does not depend on the installed jwcrypto."""
    segments = (await _signed_token()).split(".")
    segment = segments[segment_index]
    if mutate == "padding":
        segment += "=" * (-len(segment) % 4 or 2)
    elif mutate == "standard_alphabet":
        segment = segment.replace("-", "+").replace("_", "/") + "+"
    elif mutate == "trailing_bits":
        # Change the last character to another that decodes to the same bytes except for the unused low bits.
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        segment = segment[:-1] + alphabet[(alphabet.index(segment[-1]) + 1) % 64] if len(segment) % 4 in (2, 3) else segment + "A"
    else:
        segment += "\u00e9"
    segments[segment_index] = segment

    with pytest.raises(ValueError, match="Not a compact JWS"):
        verify_compact_jws(".".join(segments), import_jwk(PUBLIC_RSA_JWK), ["RS256"])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "crit_header",
    [
        {"crit": ["b64"], "b64": True},
        {"crit": ["b64"], "b64": False},
        {"crit": []},
        {"crit": "b64"},
        {"crit": ["x-unknown"], "x-unknown": 1},
        {"crit": ["exp"], "exp": 1},
    ],
)
async def test_verify_compact_jws_rejects_any_crit_header(crit_header):
    """The crit header is rejected before the signature is looked at, so the stale signature here does not matter."""
    _, payload, signature = (await _signed_token()).split(".")
    header = json.dumps({"alg": "RS256", "kid": "TEST_KEY", **crit_header}, separators=(",", ":"))
    token = f"{base64.urlsafe_b64encode(header.encode()).rstrip(b'=').decode()}.{payload}.{signature}"

    with pytest.raises(ValueError, match="^invalid_jws$"):
        verify_compact_jws(token, import_jwk(PUBLIC_RSA_JWK), ["RS256"])


def test_verify_compact_jws_rejects_oversized_token():
    with pytest.raises(ValueError, match="too long"):
        verify_compact_jws("a." + "b" * MAX_JWS_LENGTH + ".c", import_jwk(PUBLIC_RSA_JWK), ["RS256"])


def test_verify_compact_jws_rejects_payload_that_is_not_an_object():
    token = _sign_jwt({"alg": "RS256", "kid": "TEST_KEY"}, [1, 2], PRIVATE_JWK)

    with pytest.raises(ValueError, match="^Invalid payload type$"):
        verify_compact_jws(token, import_jwk(PUBLIC_RSA_JWK), ["RS256"])


@pytest.mark.parametrize("payload", [b"not json", b"\xef\xbb\xbf{}", b"\xff"])
def test_verify_compact_jws_rejects_payload_that_is_not_json(payload):
    header = json.dumps({"alg": "RS256", "kid": "TEST_KEY"}, separators=(",", ":"))
    core = jws.JWSCore("RS256", import_jwk(PRIVATE_JWK), header, payload)
    signed = core.sign()
    token = f"{signed['protected']}.{signed['payload'].decode('ascii')}.{signed['signature']}"

    with pytest.raises(ValueError, match="^Invalid payload value$"):
        verify_compact_jws(token, import_jwk(PUBLIC_RSA_JWK), ["RS256"])


@pytest.mark.asyncio
async def test_verify_compact_jws_rejects_unknown_critical_header():
    token = _unsigned({"alg": "RS256", "crit": ["x-unknown"], "x-unknown": 1}, {"sub": "user_123"})

    with pytest.raises(ValueError, match="^invalid_jws$"):
        verify_compact_jws(token, import_jwk(PUBLIC_RSA_JWK), ["RS256"])


def test_verify_compact_jws_error_messages_do_not_echo_the_token():
    token = _unsigned({"alg": "RS256", "crit": ["x-secret-value"], "x-secret-value": 1}, {"sub": "user_123"})

    with pytest.raises(ValueError) as err:
        verify_compact_jws(token, import_jwk(PUBLIC_RSA_JWK), ["RS256"])

    assert "x-secret-value" not in str(err.value)
    assert '"' not in str(err.value)


# ===== import_jwk =====

def test_import_jwk_returns_public_key():
    key = import_jwk(PUBLIC_RSA_JWK)

    assert key["kty"] == "RSA"
    assert key["kid"] == "TEST_KEY"
    assert not key.has_private


def test_import_jwk_does_not_generate_a_key_for_a_generate_member():
    """An attacker-controlled DPoP jwk header must not make the SDK generate a key."""
    key = import_jwk({**PUBLIC_EC_JWK, "generate": "RSA", "size": 16384})

    assert key["kty"] == "EC"
    assert key["x"] == PUBLIC_EC_JWK["x"]


@pytest.mark.parametrize(
    "key_data",
    [
        {"kty": "FOO", "kid": "TEST_KEY"},
        {"n": PUBLIC_RSA_JWK["n"], "e": "AQAB"},
        {"kty": "RSA", "n": PUBLIC_RSA_JWK["n"]},
        {"kty": "RSA", "n": "!!!", "e": "AQAB"},
        {"kty": "EC", "crv": "P-256", "x": 5, "y": 5},
        {},
    ],
)
def test_import_jwk_rejects_invalid_key_with_fixed_message(key_data):
    with pytest.raises(ValueError, match="^invalid_jwk$"):
        import_jwk(key_data)
