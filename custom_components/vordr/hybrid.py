"""Hybrid signatures, Ed25519 and ML-DSA-65 (ADR-0223), exactly as internal/hybrid makes and checks them.

A key is one 32-byte seed. The Ed25519 key is the seed's, as before ADR-0223; the ML-DSA-65 key comes from the seed
by HKDF-SHA256 (ADR-0224), so a key stored before keeps its Ed25519 key and gains the second half. The public key is
the Ed25519 key followed by the ML-DSA-65 key, a signature the Ed25519 signature followed by the ML-DSA-65 one. Both
halves sign the domain, the SHA-256 of the whole public key and the message: neither half holds without the other's
key, and nobody can put another ML-DSA key next to an Ed25519 key.

ML-DSA comes from the OpenSSL that cryptography is built with; `supported` says whether it has it.
"""

from __future__ import annotations

from collections.abc import Callable
import hashlib
from typing import Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SEED_SIZE: Final = 32
CLASSICAL_KEY_SIZE: Final = 32
CLASSICAL_SIGNATURE_SIZE: Final = 64
ML_KEY_SIZE: Final = 1952
ML_SIGNATURE_SIZE: Final = 3309
PUBLIC_KEY_SIZE: Final = CLASSICAL_KEY_SIZE + ML_KEY_SIZE
SIGNATURE_SIZE: Final = CLASSICAL_SIGNATURE_SIZE + ML_SIGNATURE_SIZE
# Exactly as internal/hybrid: the HKDF info of the ML-DSA seed, and the domain both halves sign under (also the
# ML-DSA context).
ML_SEED_INFO: Final = b"vordr/ml-dsa-65-seed/v1"
DOMAIN: Final = b"vordr/hybrid/ed25519+ml-dsa-65/v1"


def supported() -> bool:
    """Whether ML-DSA-65 can be used here. The backend reports it; an older cryptography has no such report and no
    ML-DSA either."""
    report = getattr(backend, "mldsa_supported", None)
    return bool(report()) if callable(report) else False


def ml_seed(seed: bytes) -> bytes:
    """The ML-DSA-65 seed derived from a key's seed (ADR-0224)."""
    return HKDF(algorithm=hashes.SHA256(), length=SEED_SIZE, salt=None, info=ML_SEED_INFO).derive(seed)


def _bound(pub: bytes, msg: bytes) -> bytes:
    """What both halves sign: the domain, the hash of the hybrid public key, the message."""
    return DOMAIN + b"\x00" + hashlib.sha256(pub).digest() + msg


class PrivateKey:
    """A key from its seed. Its hybrid form exists only where ML-DSA is supported; the Ed25519 form always."""

    def __init__(self, seed: bytes) -> None:
        if len(seed) != SEED_SIZE:
            raise ValueError(f"a key's seed has {SEED_SIZE} bytes")
        self._ed = Ed25519PrivateKey.from_private_bytes(seed)
        # The Ed25519 public key alone, what a hub before ADR-0223 knows.
        self.classical: bytes = self._ed.public_key().public_bytes_raw()
        self._ml: MLDSA65PrivateKey | None = None
        # The hybrid public key; None where ML-DSA is not supported.
        self.hybrid: bytes | None = None
        if supported():
            self._ml = MLDSA65PrivateKey.from_seed_bytes(ml_seed(seed))
            self.hybrid = self.classical + self._ml.public_key().public_bytes_raw()

    def sign(self, msg: bytes) -> bytes:
        """The hybrid signature of msg; only for a key whose hybrid form exists."""
        if self._ml is None or self.hybrid is None:
            raise RuntimeError("ML-DSA is not supported here: no hybrid signature")
        bound = _bound(self.hybrid, msg)
        return self._ed.sign(bound) + self._ml.sign(bound, DOMAIN)

    def sign_classical(self, msg: bytes) -> bytes:
        """The Ed25519 signature of msg alone, for a peer before ADR-0223."""
        return self._ed.sign(msg)


def is_key(key: bytes) -> bool:
    """A key of a length Vördr takes: Ed25519 alone or hybrid."""
    return len(key) in (CLASSICAL_KEY_SIZE, PUBLIC_KEY_SIZE)


def classical(key: bytes) -> bytes:
    """The Ed25519 part of a key: the key itself, or the first part of a hybrid key."""
    return key[:CLASSICAL_KEY_SIZE]


def verify(key: bytes, msg: bytes, sig: bytes) -> bool:
    """sig over msg in the form of the key: a hybrid key takes only a hybrid signature with both halves valid, an
    Ed25519 key only an Ed25519 signature. Any other length, and a hybrid key where ML-DSA is not supported, is
    False."""
    if len(key) == PUBLIC_KEY_SIZE and len(sig) == SIGNATURE_SIZE:
        if not supported():
            return False
        bound = _bound(key, msg)
        return _holds(
            lambda: Ed25519PublicKey.from_public_bytes(key[:CLASSICAL_KEY_SIZE]).verify(
                sig[:CLASSICAL_SIGNATURE_SIZE], bound
            )
        ) and _holds(
            lambda: MLDSA65PublicKey.from_public_bytes(key[CLASSICAL_KEY_SIZE:]).verify(
                sig[CLASSICAL_SIGNATURE_SIZE:], bound, DOMAIN
            )
        )
    if len(key) == CLASSICAL_KEY_SIZE and len(sig) == CLASSICAL_SIGNATURE_SIZE:
        return _holds(lambda: Ed25519PublicKey.from_public_bytes(key).verify(sig, msg))
    return False


def _holds(check: Callable[[], None]) -> bool:
    """Whether a check of cryptography's passes."""
    try:
        check()
    except InvalidSignature:  # the signature check answers only by raising
        return False
    except ValueError:  # a public key that does not decode: only decoding tells
        return False
    return True
