"""Voter Client: the only component that sees both sides.

Local state lives in a JSON "wallet" file that stands in for durable device
storage. The client writes its state BEFORE each request (write-ahead), so a
lost response can be retried with byte-identical data.
"""
from __future__ import annotations

import json
import os
import secrets
from typing import Optional

from . import blindrsa
from .bulletin import BulletinBoard, verify_receipt
from .common import ProtocolError, ResponseLost, TOKEN_LEN, build_msg


class VoterClient:
    def __init__(self, wallet_path: str, board: BulletinBoard, pinned_fingerprint: Optional[str] = None):
        self.wallet_path = wallet_path
        self.board = board
        self.pk = board.ra_public_key()
        # Key pinning: refuse any RA key other than the pinned one. Without an explicit
        # pinned_fingerprint this only checks the board against itself (no real pinning).
        expected = pinned_fingerprint or board.data["setup"]["ra_key"]["fingerprint"]
        if self.pk.fingerprint() != expected:
            raise ProtocolError("KEY_NOT_PINNED")
        self.election_id = board.election_id()
        self.state = self._load()

    # ------------------------------------------------------------ storage
    def _load(self) -> dict:
        if os.path.exists(self.wallet_path):
            with open(self.wallet_path) as f:
                return json.load(f)
        return {}

    def _save(self) -> None:
        tmp = self.wallet_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.state, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.wallet_path)          # atomic replace

    # ------------------------------------------------------------ issuance
    def prepare_request(self) -> bytes:
        """Create t, input_msg, blinded_msg, inv ONCE and persist them before any request."""
        if "blinded_msg" not in self.state and "sig" not in self.state:
            t = secrets.token_bytes(TOKEN_LEN)
            input_msg = blindrsa.prepare(build_msg(self.election_id, t))
            blinded_msg, inv = blindrsa.blind(self.pk, input_msg)
            self.state.update(input_msg=input_msg.hex(), blinded_msg=blinded_msg.hex(), inv=format(inv, "x"))
            self._save()
        return bytes.fromhex(self.state["blinded_msg"])

    def obtain_entitlement(self, send, max_attempts: int = 3) -> None:
        """`send(blinded_msg) -> blind_sig` is the network call to the RA.
        On ResponseLost the SAME blinded_msg is re-sent (never re-blinded)."""
        if "sig" in self.state:
            return
        blinded_msg = self.prepare_request()
        for attempt in range(max_attempts):
            try:
                blind_sig = send(blinded_msg)
                break
            except ResponseLost:
                if attempt == max_attempts - 1:
                    raise
        input_msg = bytes.fromhex(self.state["input_msg"])
        sig = blindrsa.finalize(self.pk, input_msg, blind_sig, int(self.state["inv"], 16))
        self.state["sig"] = sig.hex()
        del self.state["inv"], self.state["blinded_msg"]       # no longer needed
        self._save()

    # ------------------------------------------------------------ casting
    def cast(self, bb, choice: str, max_attempts: int = 3, fail_first: Optional[str] = None) -> bytes:
        """Persist the exact ballot first, then send; retries re-send identical bytes."""
        if "sig" not in self.state:
            raise ProtocolError("NO_ENTITLEMENT")
        if "ballot" not in self.state:
            self.state["ballot"] = choice
            self._save()
        input_msg, sig = bytes.fromhex(self.state["input_msg"]), bytes.fromhex(self.state["sig"])
        ballot = self.state["ballot"]
        for attempt in range(max_attempts):
            try:
                receipt = bb.cast(input_msg, sig, ballot, fail=fail_first if attempt == 0 else None)
                break
            except ResponseLost:
                if attempt == max_attempts - 1:
                    raise
        if not verify_receipt(self.board, input_msg, ballot, receipt):
            raise ProtocolError("BAD_RECEIPT")
        self.state["receipt"] = receipt.hex()
        self._save()
        return receipt

    @property
    def input_msg(self) -> bytes:
        return bytes.fromhex(self.state["input_msg"])
