"""RSABSSA-SHA384-PSS-Randomized (RFC 9474), written for teaching and testing.

Implements the client and server operations of RFC 9474 Section 4 for the one
variant this project uses (Section 5): Hash = SHA-384, MGF = MGF1-SHA-384,
sLen = 48, preparation = PrepareRandomize.

* EMSA-PSS-ENCODE follows RFC 8017 Section 9.1.1.
* Final verification is delegated to pyca/cryptography's standard RSA-PSS
  verifier, so a finished signature is checked by independent code.
* Conformance evidence: tests/test_rfc9474_vectors.py replays RFC 9474
  Appendix A.1. Only that variant is supported here.

Not production code: the private-key operation uses Python's pow() without CRT
or constant-time hardening (RFC 9474 Section 7.1 recommends side-channel
mitigations), and keys are held in memory.
"""
from __future__ import annotations

import hashlib
import math
import secrets
import struct
from dataclasses import dataclass
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

VARIANT = "RSABSSA-SHA384-PSS-Randomized"
HLEN = 48          # SHA-384 output length
SLEN = 48          # salt length for the PSS (non-zero) variants
PREFIX_LEN = 32    # PrepareRandomize prefix length


class BlindRSAError(Exception):
    """Raised for the error conditions named in RFC 9474 Section 4."""


def _h(data: bytes) -> bytes:
    return hashlib.sha384(data).digest()


def i2osp(x: int, length: int) -> bytes:
    return x.to_bytes(length, "big")


def os2ip(data: bytes) -> int:
    return int.from_bytes(data, "big")


def _mgf1(seed: bytes, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += _h(seed + struct.pack(">I", counter))
        counter += 1
    return out[:length]


def emsa_pss_encode(message: bytes, em_bits: int, salt: bytes) -> bytes:
    """RFC 8017 Section 9.1.1 with SHA-384 / MGF1-SHA-384."""
    em_len = (em_bits + 7) // 8
    if em_len < HLEN + len(salt) + 2:
        raise BlindRSAError("encoding error")
    m_hash = _h(message)
    h = _h(b"\x00" * 8 + m_hash + salt)
    db = b"\x00" * (em_len - len(salt) - HLEN - 2) + b"\x01" + salt
    masked = bytes(a ^ b for a, b in zip(db, _mgf1(h, em_len - HLEN - 1)))
    masked = bytes([masked[0] & (0xFF >> (8 * em_len - em_bits))]) + masked[1:]
    return masked + h + b"\xbc"


def _modulus_len(n: int) -> int:
    return (n.bit_length() + 7) // 8


@dataclass(frozen=True)
class PublicKey:
    n: int
    e: int

    @property
    def modulus_len(self) -> int:
        return _modulus_len(self.n)

    def to_crypto(self) -> rsa.RSAPublicKey:
        return rsa.RSAPublicNumbers(self.e, self.n).public_key()

    def fingerprint(self) -> str:
        """SHA-256 over (n, e), used to publish and pin the election key."""
        k = self.modulus_len
        return hashlib.sha256(b"BRSA-PK" + i2osp(self.n, k) + i2osp(self.e, 4)).hexdigest()


@dataclass(frozen=True)
class PrivateKey:
    n: int
    e: int
    d: int

    @property
    def public(self) -> PublicKey:
        return PublicKey(self.n, self.e)


def generate_key(bits: int = 3072) -> PrivateKey:
    """Key generation is delegated to pyca/cryptography (RFC 9474 Section 6.2
    recommends FIPS 186-5). A key MUST be used only for this protocol."""
    k = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    pn = k.private_numbers()
    return PrivateKey(pn.public_numbers.n, pn.public_numbers.e, pn.d)


# --------------------------------------------------------------------------
# RFC 9474 Section 4 operations
# --------------------------------------------------------------------------

def prepare(msg: bytes, *, prefix: Optional[bytes] = None) -> bytes:
    """4.1 PrepareRandomize: 32 fresh random bytes || msg. `prefix` is for test vectors only."""
    prefix = secrets.token_bytes(PREFIX_LEN) if prefix is None else prefix
    if len(prefix) != PREFIX_LEN:
        raise ValueError("prefix must be 32 bytes")
    return prefix + msg


def blind(pk: PublicKey, input_msg: bytes, *, salt: Optional[bytes] = None,
          r: Optional[int] = None) -> tuple[bytes, int]:
    """4.2 Blind -> (blinded_msg, inv). `salt` and `r` are injectable for test vectors only;
    in normal use both come from the CSPRNG, as RFC 9474 Sections 4.2 and 7.4 require."""
    salt = secrets.token_bytes(SLEN) if salt is None else salt
    encoded = emsa_pss_encode(input_msg, pk.n.bit_length() - 1, salt)
    m = os2ip(encoded)
    if math.gcd(m, pk.n) != 1:
        raise BlindRSAError("invalid input")
    if r is None:
        while True:
            r = secrets.randbelow(pk.n - 1) + 1          # uniform in [1, n)
            if math.gcd(r, pk.n) == 1:
                break
    try:
        inv = pow(r, -1, pk.n)
    except ValueError as exc:
        raise BlindRSAError("blinding error") from exc
    x = pow(r, pk.e, pk.n)
    z = (m * x) % pk.n
    return i2osp(z, pk.modulus_len), inv


def blind_sign(sk: PrivateKey, blinded_msg: bytes) -> bytes:
    """4.3 BlindSign: deterministic RSASP1 followed by the RSAVP1 fault check."""
    k = _modulus_len(sk.n)
    if len(blinded_msg) != k:
        raise BlindRSAError("unexpected input size")
    m = os2ip(blinded_msg)
    if m >= sk.n:
        raise BlindRSAError("message representative out of range")
    s = pow(m, sk.d, sk.n)
    if pow(s, sk.e, sk.n) != m:
        raise BlindRSAError("signing failure")
    return i2osp(s, k)


def verify(pk: PublicKey, input_msg: bytes, sig: bytes) -> bool:
    """4.5 Verification: RSASSA-PSS-VERIFY over the PREPARED message (prefix included)."""
    try:
        pk.to_crypto().verify(
            sig, input_msg,
            padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=SLEN),
            hashes.SHA384(),
        )
        return True
    except InvalidSignature:
        return False


def finalize(pk: PublicKey, input_msg: bytes, blind_sig: bytes, inv: int) -> bytes:
    """4.4 Finalize: unblind, then verify; raises if the signature is invalid."""
    if len(blind_sig) != pk.modulus_len:
        raise BlindRSAError("unexpected input size")
    z = os2ip(blind_sig)
    sig = i2osp((z * inv) % pk.n, pk.modulus_len)
    if not verify(pk, input_msg, sig):
        raise BlindRSAError("invalid signature")
    return sig
