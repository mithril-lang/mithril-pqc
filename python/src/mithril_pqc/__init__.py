"""mithril-pqc: hybrid post-quantum envelope encryption.

KEM  : X-Wing (ML-KEM-768 + X25519, SHA3-256 combiner)
KDF  : HKDF-SHA-256 with mithril-pqc domain-separation labels
AEAD : AES-256-GCM, key and nonce derived per envelope

All primitives come from the ``cryptography`` package (ML-KEM-768, X25519, HKDF, AES-GCM, backed by
the OpenSSL it bundles) and ``hashlib`` (SHA3-256, SHAKE256). See SPEC.md in the repository.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from typing import Any, Mapping, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

__all__ = [
    "SPEC_VERSION", "VERSION", "ALG_ID", "ALG_NAME", "SECRET_KEY_LENGTH", "PUBLIC_KEY_LENGTH",
    "KEM_CIPHERTEXT_LENGTH", "KID_LENGTH", "HEADER_LENGTH", "TAG_LENGTH", "MAX_PLAINTEXT_LENGTH",
    "MAX_AAD_LENGTH", "MpqcError", "SecretKey", "KeyPair", "generate_key_pair", "public_key_from_secret_key",
    "fingerprint", "fingerprint_hex", "seal", "encapsulate", "open", "decapsulate", "seal_json", "open_json",
    "envelope_to_json", "envelope_from_json", "kem_encapsulate", "kem_decapsulate", "zeroize",
    "base64url_encode", "base64url_decode",
]

__version__ = "0.1.0"
SPEC_VERSION = "1.0.0"
VERSION = 0x01
ALG_ID = 0x01
ALG_NAME = "mpqc1-xwing768-hkdfsha256-aes256gcm"
SECRET_KEY_LENGTH = 32
PUBLIC_KEY_LENGTH = 1216
KEM_CIPHERTEXT_LENGTH = 1120
KID_LENGTH = 16
HEADER_LENGTH = 2 + KID_LENGTH
TAG_LENGTH = 16
MAX_PLAINTEXT_LENGTH = 1 << 30
MAX_AAD_LENGTH = 1 << 30

_MLKEM_EK = 1184
_MLKEM_CT = 1088
_XWING_LABEL = b"\\.//^\\"
_HKDF_SALT = b"mithril-pqc/v1/hkdf-salt"
_HKDF_INFO = b"mithril-pqc/v1/aead-key-nonce"
_FP_LABEL = b"mithril-pqc/v1/fingerprint"

Bytes = Union[bytes, bytearray, memoryview]


class MpqcError(Exception):
    """Every failure raised by this library. ``code`` is stable across languages (SPEC.md §9)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def zeroize(buf: bytearray | None) -> None:
    """Overwrite a bytearray with zeros. Python cannot guarantee no other copies exist."""
    if buf is not None:
        for i in range(len(buf)):
            buf[i] = 0


class SecretKey:
    """A 32-byte X-Wing decapsulation seed, held in a bytearray that ``zeroize()`` clears."""

    __slots__ = ("_b",)

    def __init__(self, data: Bytes) -> None:
        b = bytearray(data)
        if len(b) != SECRET_KEY_LENGTH:
            zeroize(b)
            raise MpqcError("invalid_key", "secret key must be 32 bytes")
        self._b = b

    def __bytes__(self) -> bytes:
        return bytes(self._b)

    def __repr__(self) -> str:
        return "SecretKey(..)"

    def zeroize(self) -> None:
        zeroize(self._b)

    def __enter__(self) -> "SecretKey":
        return self

    def __exit__(self, *exc: object) -> None:
        self.zeroize()

    def public_key(self) -> bytes:
        return _Expanded(self._b).public_key()


@dataclass
class KeyPair:
    secret_key: SecretKey
    public_key: bytes


def _as_sk(sk: Union[SecretKey, Bytes]) -> bytearray:
    if isinstance(sk, SecretKey):
        return sk._b
    b = bytearray(sk)
    if len(b) != SECRET_KEY_LENGTH:
        raise MpqcError("invalid_key", "secret key must be 32 bytes")
    return b


class _Expanded:
    def __init__(self, seed: bytearray) -> None:
        if len(seed) != SECRET_KEY_LENGTH:
            raise MpqcError("invalid_key", "secret key must be 32 bytes")
        expanded = bytearray(hashlib.shake_256(bytes(seed)).digest(96))
        self.dk_m = mlkem.MLKEM768PrivateKey.from_seed_bytes(bytes(expanded[:64]))
        self.sk_x = X25519PrivateKey.from_private_bytes(bytes(expanded[64:96]))
        zeroize(expanded)
        self.pk_m = self.dk_m.public_key().public_bytes_raw()
        self.pk_x = self.sk_x.public_key().public_bytes_raw()

    def public_key(self) -> bytes:
        return self.pk_m + self.pk_x


def generate_key_pair(seed: Bytes | None = None) -> KeyPair:
    """Generate a key pair. ``seed`` (32 bytes) is for tests and escrow; omit it to use os.urandom."""
    sk = SecretKey(os.urandom(SECRET_KEY_LENGTH) if seed is None else seed)
    return KeyPair(secret_key=sk, public_key=sk.public_key())


def public_key_from_secret_key(sk: Union[SecretKey, Bytes]) -> bytes:
    return _Expanded(_as_sk(sk)).public_key()


def _check_pk(pk: Bytes) -> bytes:
    pk = bytes(pk)
    if len(pk) != PUBLIC_KEY_LENGTH:
        raise MpqcError("invalid_key", "public key must be 1216 bytes")
    return pk


def fingerprint(pk: Bytes) -> bytes:
    """32-byte fingerprint: SHA-256("mithril-pqc/v1/fingerprint" || pk)."""
    return hashlib.sha256(_FP_LABEL + _check_pk(pk)).digest()


def fingerprint_hex(pk: Bytes) -> str:
    return fingerprint(pk).hex()


def _combiner(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + _XWING_LABEL).digest()


def _x25519(sk: X25519PrivateKey, pk: bytes) -> bytes:
    try:
        ss = sk.exchange(X25519PublicKey.from_public_bytes(pk))
    except ValueError:  # OpenSSL refuses an all-zero (low-order) result
        return bytes(32)
    return ss


def _kem_encapsulate_parts(pk: bytes, ct_m: bytes, ss_m: bytes, ek_x: bytes) -> tuple[bytes, bytes]:
    pk_x = pk[_MLKEM_EK:]
    esk = X25519PrivateKey.from_private_bytes(ek_x)
    ct_x = esk.public_key().public_bytes_raw()
    ss_x = _x25519(esk, pk_x)
    if not any(ss_x):
        raise MpqcError("invalid_key", "X25519 public key is low order")
    return ct_m + ct_x, _combiner(ss_m, ss_x, ct_x, pk_x)


def _mlkem_ek(pk: bytes) -> "mlkem.MLKEM768PublicKey":
    try:
        return mlkem.MLKEM768PublicKey.from_public_bytes(pk[:_MLKEM_EK])
    except ValueError:
        raise MpqcError("invalid_key", "ML-KEM encapsulation key check failed") from None


def kem_encapsulate(pk: Bytes) -> tuple[bytes, bytes]:
    """X-Wing Encapsulate. Returns ``(kem_ciphertext, shared_secret)``. Most callers want seal()."""
    pk = _check_pk(pk)
    ek = _mlkem_ek(pk)
    ss_m, ct_m = ek.encapsulate()
    ek_x = bytearray(os.urandom(32))
    try:
        return _kem_encapsulate_parts(pk, ct_m, ss_m, bytes(ek_x))
    finally:
        zeroize(ek_x)


def _decapsulate_expanded(kem_ct: bytes, e: _Expanded) -> bytes:
    ct_m, ct_x = kem_ct[:_MLKEM_CT], kem_ct[_MLKEM_CT:]
    ss_m = e.dk_m.decapsulate(ct_m)
    ss_x = _x25519(e.sk_x, ct_x)
    if not any(ss_x):
        raise MpqcError("decrypt", "decryption failed")
    return _combiner(ss_m, ss_x, ct_x, e.pk_x)


def kem_decapsulate(kem_ciphertext: Bytes, sk: Union[SecretKey, Bytes]) -> bytes:
    """X-Wing Decapsulate. Returns the 32-byte shared secret."""
    kem_ciphertext = bytes(kem_ciphertext)
    if len(kem_ciphertext) != KEM_CIPHERTEXT_LENGTH:
        raise MpqcError("format", "KEM ciphertext must be 1120 bytes")
    return _decapsulate_expanded(kem_ciphertext, _Expanded(_as_sk(sk)))


def _header(kid: bytes) -> bytes:
    return bytes([VERSION, ALG_ID]) + kid


def _key_nonce(ss: bytes, header: bytes) -> tuple[bytes, bytes]:
    okm = HKDF(algorithm=hashes.SHA256(), length=44, salt=_HKDF_SALT, info=_HKDF_INFO + header).derive(ss)
    return okm[:32], okm[32:]


def _seal_from_kem(plaintext: bytes, aad: bytes, pk: bytes, kem_ct: bytes, ss: bytes) -> bytes:
    h = _header(fingerprint(pk)[:KID_LENGTH])
    key, nonce = _key_nonce(ss, h)
    return h + kem_ct + AESGCM(key).encrypt(nonce, plaintext, h + kem_ct + aad)


def _check_limits(plaintext: bytes, aad: bytes) -> None:
    if len(plaintext) > MAX_PLAINTEXT_LENGTH or len(aad) > MAX_AAD_LENGTH:
        raise MpqcError("limit", "input too long")


def _seal_deterministic_from_mlkem(plaintext: Bytes, aad: Bytes, pk: Bytes, ct_m: bytes, ss_m: bytes, ek_x: bytes) -> bytes:
    """Test hook: seal() given the ML-KEM output and X25519 ephemeral secret (cryptography has no
    deterministic ML-KEM encapsulation). Never use outside tests."""
    pk, plaintext, aad = _check_pk(pk), bytes(plaintext), bytes(aad)
    _check_limits(plaintext, aad)
    _mlkem_ek(pk)
    kem_ct, ss = _kem_encapsulate_parts(pk, ct_m, ss_m, ek_x)
    return _seal_from_kem(plaintext, aad, pk, kem_ct, ss)


def seal(plaintext: Bytes, aad: Bytes, recipient_public_key: Bytes) -> bytes:
    """Encrypt ``plaintext`` to ``recipient_public_key``, binding ``aad`` (not stored in the envelope)."""
    pk, plaintext, aad = _check_pk(recipient_public_key), bytes(plaintext), bytes(aad)
    _check_limits(plaintext, aad)
    kem_ct, ss = kem_encapsulate(pk)
    return _seal_from_kem(plaintext, aad, pk, kem_ct, ss)


encapsulate = seal


def open(envelope: Bytes, aad: Bytes, secret_key: Union[SecretKey, Bytes]) -> bytes:  # noqa: A001
    """Decrypt an envelope produced by any mithril-pqc implementation."""
    env, aad = bytes(envelope), bytes(aad)
    if len(env) < 2:
        raise MpqcError("format", "envelope too short")
    if env[0] != VERSION or env[1] != ALG_ID:
        raise MpqcError("unsupported", "unsupported version or algorithm")
    if len(env) < HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH + TAG_LENGTH:
        raise MpqcError("format", "envelope too short")
    if len(env) > HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH + MAX_PLAINTEXT_LENGTH + TAG_LENGTH or len(aad) > MAX_AAD_LENGTH:
        raise MpqcError("limit", "input too long")
    e = _Expanded(_as_sk(secret_key))
    h = env[:HEADER_LENGTH]
    if not hmac.compare_digest(fingerprint(e.public_key())[:KID_LENGTH], h[2:]):
        raise MpqcError("key_mismatch", "envelope is addressed to a different key")
    kem_ct = env[HEADER_LENGTH : HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH]
    ss = _decapsulate_expanded(kem_ct, e)
    key, nonce = _key_nonce(ss, h)
    try:
        return AESGCM(key).decrypt(nonce, env[HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH :], h + kem_ct + aad)
    except InvalidTag:
        raise MpqcError("decrypt", "decryption failed") from None


decapsulate = open

# ------------------------------------------------------------------ JSON form (SPEC.md §5.2)

_B64URL = re.compile(r"\A[A-Za-z0-9_-]*\Z")
_HEX = re.compile(r"\A[0-9a-f]*\Z")


def base64url_encode(b: Bytes) -> str:
    return base64.urlsafe_b64encode(bytes(b)).rstrip(b"=").decode("ascii")


def base64url_decode(s: str) -> bytes:
    """Strict, canonical base64url without padding."""
    if not isinstance(s, str) or len(s) % 4 == 1 or not _B64URL.match(s):
        raise MpqcError("format", "invalid base64url")
    try:
        out = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (binascii.Error, ValueError):
        raise MpqcError("format", "invalid base64url") from None
    if base64url_encode(out) != s:
        raise MpqcError("format", "non-canonical base64url")
    return out


def envelope_to_json(envelope: Bytes) -> dict[str, Any]:
    env = bytes(envelope)
    if len(env) < HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH + TAG_LENGTH:
        raise MpqcError("format", "envelope too short")
    if env[0] != VERSION or env[1] != ALG_ID:
        raise MpqcError("unsupported", "unsupported envelope")
    return {
        "v": 1,
        "alg": ALG_NAME,
        "kid": env[2:HEADER_LENGTH].hex(),
        "enc": base64url_encode(env[HEADER_LENGTH : HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH]),
        "ct": base64url_encode(env[HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH :]),
    }


def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    d: dict[str, Any] = {}
    for k, v in pairs:
        if k in d:
            raise MpqcError("format", "duplicate JSON member")
        d[k] = v
    return d


def envelope_from_json(doc: Union[str, bytes, Mapping[str, Any]]) -> bytes:
    """Parse the JSON form (string or mapping). Strict: exactly v, alg, kid, enc, ct."""
    if isinstance(doc, (str, bytes)):
        try:
            o = json.loads(doc, object_pairs_hook=_no_dupes)
        except ValueError:
            raise MpqcError("format", "invalid JSON") from None
    else:
        o = doc
    if not isinstance(o, Mapping):
        raise MpqcError("format", "JSON envelope must be an object")
    if sorted(o.keys()) != ["alg", "ct", "enc", "kid", "v"]:
        raise MpqcError("format", "JSON envelope must have exactly v, alg, kid, enc, ct")
    v = o["v"]
    if not (type(v) is int and v == 1):
        raise MpqcError("unsupported", "unsupported version")
    if o["alg"] != ALG_NAME:
        raise MpqcError("unsupported", "unsupported algorithm")
    kid = o["kid"]
    if not isinstance(kid, str) or len(kid) != 2 * KID_LENGTH or not _HEX.match(kid):
        raise MpqcError("format", "invalid kid")
    enc = base64url_decode(o["enc"])
    if len(enc) != KEM_CIPHERTEXT_LENGTH:
        raise MpqcError("format", "invalid enc length")
    ct = base64url_decode(o["ct"])
    if len(ct) < TAG_LENGTH:
        raise MpqcError("format", "ct too short")
    return _header(bytes.fromhex(kid)) + enc + ct


def seal_json(plaintext: Bytes, aad: Bytes, recipient_public_key: Bytes) -> str:
    return json.dumps(envelope_to_json(seal(plaintext, aad, recipient_public_key)), separators=(",", ":"))


def open_json(doc: Union[str, bytes, Mapping[str, Any]], aad: Bytes, secret_key: Union[SecretKey, Bytes]) -> bytes:
    return open(envelope_from_json(doc), aad, secret_key)
