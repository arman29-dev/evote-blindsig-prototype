"""Public Bulletin Board and the public audit.

The board is a public, append-only record (here: a JSON file). It holds the
election parameters BEFORE issuance (so clients can pin the RA key), the RA's
issued count after issuance, and the sorted ballot list after voting.

The audit checks only what published data can show. It cannot show that the
RA issued one entitlement per real person, that every issued entitlement went
to an eligible voter, or that the BB published every ballot it accepted.
"""
from __future__ import annotations

import json
from collections import Counter
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import blindrsa
from .common import ProtocolError, parse_input_msg, receipt_payload


class BulletinBoard:
    def __init__(self):
        self.data: dict = {"setup": None, "issued_count": None, "ballots": None}

    def post_setup(self, election_id: bytes, ra_pk: blindrsa.PublicKey,
                   bb_receipt_pk: Ed25519PublicKey, candidates: list[str]) -> None:
        if self.data["setup"] is not None:
            raise ValueError("setup already published (append-only)")
        self.data["setup"] = {
            "election_id": election_id.hex(),
            "scheme": blindrsa.VARIANT,
            "ra_key": {"n": format(ra_pk.n, "x"), "e": ra_pk.e, "fingerprint": ra_pk.fingerprint()},
            "bb_receipt_key": bb_receipt_pk.public_bytes(serialization.Encoding.Raw,
                                                         serialization.PublicFormat.Raw).hex(),
            "candidates": list(candidates),
        }

    def post_issued_count(self, count: int) -> None:
        if self.data["issued_count"] is not None:
            raise ValueError("already published")
        self.data["issued_count"] = count

    def post_ballots(self, entries: list[dict]) -> None:
        if self.data["ballots"] is not None:
            raise ValueError("already published")
        self.data["ballots"] = entries

    # -------- convenience readers
    def ra_public_key(self) -> blindrsa.PublicKey:
        k = self.data["setup"]["ra_key"]
        return blindrsa.PublicKey(int(k["n"], 16), k["e"])

    def election_id(self) -> bytes:
        return bytes.fromhex(self.data["setup"]["election_id"])

    def bb_receipt_key(self) -> Ed25519PublicKey:
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.data["setup"]["bb_receipt_key"]))

    def save(self, path: str) -> None:
        with open(path, "w") as f:
            json.dump(self.data, f, indent=1)


def verify_receipt(board: BulletinBoard, input_msg: bytes, ballot: str, receipt: bytes) -> bool:
    try:
        board.bb_receipt_key().verify(receipt, receipt_payload(board.election_id(), input_msg, ballot))
        return True
    except InvalidSignature:
        return False


def find_my_ballot(board: BulletinBoard, input_msg: bytes) -> Optional[str]:
    """Voter-side inclusion check: returns the ballot published next to MY input_msg."""
    for e in board.data["ballots"] or []:
        if e["input_msg"] == input_msg.hex():
            return e["ballot"]
    return None


def audit(board: BulletinBoard) -> dict:
    """Public audit using ONLY published data."""
    s = board.data["setup"]
    pk = board.ra_public_key()
    eid = board.election_id()
    ballots = board.data["ballots"]
    ballots_published = ballots is not None
    report = {"entries": 0, "bad_signature": 0, "bad_format": 0, "invalid_choice": 0,
              "duplicate_tokens": 0, "tally": {}, "issued_count": board.data["issued_count"],
              "ballots_published": ballots_published,
              "ballots_not_more_than_issued": None, "key_fingerprint_matches": None}
    report["key_fingerprint_matches"] = (pk.fingerprint() == s["ra_key"]["fingerprint"])
    tokens = Counter()
    tally = Counter()
    for e in ballots or []:
        report["entries"] += 1
        try:
            input_msg, sig = bytes.fromhex(e["input_msg"]), bytes.fromhex(e["sig"])
            choice = e["ballot"]
        except (ValueError, TypeError, KeyError):
            report["bad_format"] += 1
            continue
        try:
            t = parse_input_msg(input_msg, eid)
        except ProtocolError:
            report["bad_format"] += 1
            continue
        if not blindrsa.verify(pk, input_msg, sig):
            report["bad_signature"] += 1
            continue
        if choice not in s["candidates"]:
            report["invalid_choice"] += 1
            continue
        tokens[t] += 1
        tally[choice] += 1
    report["duplicate_tokens"] = sum(c - 1 for c in tokens.values() if c > 1)
    report["tally"] = dict(sorted(tally.items()))
    if board.data["issued_count"] is not None:
        report["ballots_not_more_than_issued"] = report["entries"] <= board.data["issued_count"]
    report["passed"] = (ballots_published
                        and report["bad_signature"] == report["bad_format"] == report["invalid_choice"]
                        == report["duplicate_tokens"] == 0 and report["key_fingerprint_matches"]
                        and report["ballots_not_more_than_issued"] is not False)
    return report
