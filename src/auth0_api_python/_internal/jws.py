"""Key import and compact JWS signature verification shared by access token and DPoP proof verification."""

import base64
import json
from collections.abc import Mapping
from typing import Any

from jwcrypto import jwk, jws
from jwcrypto.common import JWException

# Longest compact serialization accepted, so an oversized token is rejected before any parsing.
MAX_JWS_LENGTH = 256000

_BASE64URL_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def _is_canonical_base64url(segment: str) -> bool:
    """True if segment is unpadded base64url that re-encodes to itself (no stray alphabet, padding or trailing bits)."""
    if not _BASE64URL_ALPHABET.issuperset(segment):
        return False
    try:
        decoded = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except ValueError:
        return False
    return base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") == segment


def import_jwk(key_data: Mapping[str, Any]) -> jwk.JWK:
    """
    Import a JWK dictionary as a verification key.

    Raises:
        ValueError: If the key type or its parameters are not supported or not valid. The message is
            a fixed string.
    """
    # import_key is used rather than JWK(**key_data), which generates a new key when key_data has a "generate" member.
    key = jwk.JWK()
    try:
        key.import_key(**key_data)
    except Exception as e:
        raise ValueError("invalid_jwk") from e
    return key


def verify_compact_jws(token: str | bytes, key: jwk.JWK, algorithms: list[str]) -> dict[str, Any]:
    """
    Verify a compact JWS and return its payload claims.

    Args:
        token: The compact JWS (three dot-separated segments).
        key: The verification key, from import_jwk.
        algorithms: The only values of the header ``alg`` that are accepted.

    Returns:
        The payload, which must be a JSON object.

    Raises:
        ValueError: If the token is too long or is not a valid compact JWS, has a ``crit`` header, has a missing or
            unsupported ``alg``, has an invalid signature, or its payload is not a JSON object.
            The messages are fixed strings, so they never echo the token.
    """
    if isinstance(token, bytes):
        token = token.decode("utf-8")

    if len(token) > MAX_JWS_LENGTH:
        raise ValueError("Serialization is too long.")

    # Checked here rather than left to jwcrypto, whose handling of padding, the standard alphabet and
    # non-canonical encodings differs between versions. Also keeps a JSON-serialized JWS, which jwcrypto
    # would otherwise accept, from being read as a compact one.
    segments = token.split(".")
    if len(segments) != 3 or not all(_is_canonical_base64url(segment) for segment in segments):
        raise ValueError("Not a compact JWS")

    signed = jws.JWS()
    signed.allowed_algs = list(algorithms)
    try:
        signed.deserialize(token)
        header = signed.jose_header
    except Exception as e:
        raise ValueError("invalid_jws") from e

    # Neither access tokens nor DPoP proofs use critical headers (RFC 7515 4.1.11), so none is honored.
    if "crit" in header:
        raise ValueError("invalid_jws")

    alg = header.get("alg")

    if alg is None:
        raise ValueError("missing_algorithm")
    if alg not in algorithms:
        raise ValueError("unsupported_algorithm")

    try:
        signed.verify(key)
    except JWException as e:
        raise ValueError("bad_signature") from e

    try:
        payload = json.loads(signed.objects["payload"].decode("utf-8"))
    except ValueError as e:
        raise ValueError("Invalid payload value") from e
    if not isinstance(payload, dict):
        raise ValueError("Invalid payload type")
    return payload
