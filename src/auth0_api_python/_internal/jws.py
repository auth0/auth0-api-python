"""Key import and compact JWS signature verification shared by access token and DPoP proof verification."""

import json
import re
from collections.abc import Mapping
from typing import Any

from jwcrypto import jwk, jws
from jwcrypto.common import JWException

# Longest compact serialization accepted, so an oversized token is rejected before any parsing.
MAX_JWS_LENGTH = 256000

# Three dot-separated segments of base64 characters (urlsafe, with the padding and standard characters left to the parser).
_COMPACT_JWS = re.compile(r"[A-Za-z0-9_=+/-]*\.[A-Za-z0-9_=+/-]*\.[A-Za-z0-9_=+/-]*")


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
        ValueError: If the token is too long or is not a valid compact JWS, has a missing or
            unsupported ``alg``, has an invalid signature, or its payload is not a JSON object.
            The messages are fixed strings, so they never echo the token.
    """
    if isinstance(token, bytes):
        token = token.decode("utf-8")

    if len(token) > MAX_JWS_LENGTH:
        raise ValueError("Serialization is too long.")

    # Also keeps a JSON-serialized JWS, which jwcrypto would otherwise accept, from being read as a compact one.
    if not _COMPACT_JWS.fullmatch(token):
        raise ValueError("Not a compact JWS")

    signed = jws.JWS()
    signed.allowed_algs = list(algorithms)
    try:
        signed.deserialize(token)
        alg = signed.jose_header.get("alg")
    except Exception as e:
        raise ValueError("invalid_jws") from e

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
