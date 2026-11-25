"""Shared message formats, errors and a test clock."""
from __future__ import annotations

import hashlib
import time

MSG_DOMAIN = b"EVOTE-v1"      # application message tag (inside the signed message)
RCPT_DOMAIN = b"RCPT-v1"      # receipt tag (Ballot Box signatures)
TOKEN_LEN = 32                # t: 256-bit random entitlement identifier
ELECTION_ID_LEN = 16          # election identifier: 16 bytes (UUID)
PREFIX_LEN = 32               # RFC 9474 PrepareRandomize prefix


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def lp(data: bytes) -> bytes:
    """2-byte length prefix so concatenated fields parse unambiguously."""
    if len(data) > 0xFFFF:
        raise ValueError("field too long")
    return len(data).to_bytes(2, "big") + data


def build_msg(election_id: bytes, token: bytes) -> bytes:
    """Application message signed (blindly) by the RA: "EVOTE-v1" || lp(E) || lp(t)."""
    if len(election_id) != ELECTION_ID_LEN or len(token) != TOKEN_LEN:
        raise ValueError("bad election id or token length")
    return MSG_DOMAIN + lp(election_id) + lp(token)


def parse_input_msg(input_msg: bytes, expected_election_id: bytes) -> bytes:
    """Strictly parse prefix(32) || msg and return t. Raises ProtocolError('BAD_FORMAT')."""
    body = input_msg[PREFIX_LEN:]
    expected_len = len(MSG_DOMAIN) + 2 + ELECTION_ID_LEN + 2 + TOKEN_LEN
    if len(input_msg) != PREFIX_LEN + expected_len or not body.startswith(MSG_DOMAIN):
        raise ProtocolError("BAD_FORMAT")
    pos = len(MSG_DOMAIN)
    if int.from_bytes(body[pos:pos + 2], "big") != ELECTION_ID_LEN:
        raise ProtocolError("BAD_FORMAT")
    eid = body[pos + 2:pos + 2 + ELECTION_ID_LEN]
    pos += 2 + ELECTION_ID_LEN
    if int.from_bytes(body[pos:pos + 2], "big") != TOKEN_LEN:
        raise ProtocolError("BAD_FORMAT")
    if eid != expected_election_id:
        raise ProtocolError("WRONG_ELECTION")
    return body[pos + 2:]


def receipt_payload(election_id: bytes, input_msg: bytes, ballot: str) -> bytes:
    return RCPT_DOMAIN + lp(election_id) + sha256(input_msg) + sha256(ballot.encode("utf-8"))


class ProtocolError(Exception):
    """A refused request. `code` is a stable machine-readable reason."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class ResponseLost(Exception):
    """Simulated network failure: the server COMMITTED, but the reply never arrived."""


class SimulatedCrash(Exception):
    """Simulated server crash before COMMIT: the transaction is rolled back."""


class Clock:
    def now(self) -> float:
        return time.time()


class FakeClock(Clock):
    """Deterministic clock for expiry tests."""

    def __init__(self, start: float = 1_800_000_000.0):
        self.t = start

    def now(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds
