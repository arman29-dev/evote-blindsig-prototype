"""Wires the four components together for one election (prototype harness)."""
from __future__ import annotations

import os
import uuid
from dataclasses import dataclass
from typing import Optional

from .ballot_box import BallotBox
from .bulletin import BulletinBoard
from .client import VoterClient
from .common import Clock
from .registration import RegistrationAuthority


@dataclass
class Election:
    workdir: str
    ra: RegistrationAuthority
    bb: BallotBox
    board: BulletinBoard
    pinned_fingerprint: str   # captured when the setup is published, BEFORE issuance

    # ---- phases: issuance and voting never overlap
    def open_issuance(self) -> None:
        self.ra.set_phase("issuance")

    def close_issuance(self) -> int:
        count = self.ra.close_issuance()
        self.board.post_issued_count(count)
        return count

    def open_voting(self) -> None:
        self.bb.set_phase("voting")

    def close_voting(self) -> None:
        self.board.post_ballots(self.bb.close_and_export())

    # ---- voter helpers
    def client(self, voter_id: str) -> VoterClient:
        # The client checks the board's key against the fingerprint recorded at setup.
        # In a real election the voter would obtain this fingerprint out of band.
        return VoterClient(os.path.join(self.workdir, f"wallet_{voter_id}.json"), self.board,
                           pinned_fingerprint=self.pinned_fingerprint)

    def login(self, voter_id: str) -> str:
        return self.ra.login(voter_id, self.ra.request_otp(voter_id))


def new_election(workdir: str, voters: list[str], candidates: list[str], *,
                 key_bits: int = 3072, clock: Optional[Clock] = None) -> Election:
    os.makedirs(workdir, exist_ok=True)
    election_id = uuid.uuid4().bytes
    ra = RegistrationAuthority(os.path.join(workdir, "ra.db"), election_id, key_bits=key_bits, clock=clock)
    for v in voters:
        ra.register_voter(v)
    bb = BallotBox(os.path.join(workdir, "bb.db"), election_id, ra.public_key, candidates)
    board = BulletinBoard()
    board.post_setup(election_id, ra.public_key, bb.receipt_public_key, candidates)  # before issuance
    return Election(workdir, ra, bb, board, board.data["setup"]["ra_key"]["fingerprint"])
