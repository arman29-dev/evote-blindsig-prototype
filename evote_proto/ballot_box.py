"""Ballot Box (BB): the ANONYMOUS side.

Accepts (input_msg, sig, ballot) without any login, session or voter
identifier. Each token t is accepted once. Stores no timestamps and no network
addresses. Never sees voter identities, sessions or RA records.
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from typing import Iterable, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import blindrsa
from .common import ProtocolError, ResponseLost, SimulatedCrash, parse_input_msg, receipt_payload, sha256

SCHEMA = """
CREATE TABLE IF NOT EXISTS ballots (
    election_id BLOB NOT NULL,
    token       BLOB NOT NULL,     -- t, the anonymous entitlement identifier
    input_msg   BLOB NOT NULL,     -- RFC 9474 prepared message (prefix || msg)
    sig         BLOB NOT NULL,     -- RA signature, publicly verifiable
    ballot      TEXT NOT NULL,     -- plaintext choice (no fairness, see limitations)
    PRIMARY KEY (election_id, token)
);
CREATE TABLE IF NOT EXISTS phase (
    id    INTEGER PRIMARY KEY CHECK (id = 1),
    value TEXT NOT NULL
);
"""


class BallotBox:
    def __init__(self, db_path: str, election_id: bytes, ra_public_key: blindrsa.PublicKey,
                 candidates: Iterable[str], *, receipt_key: Optional[Ed25519PrivateKey] = None):
        self.db_path = db_path
        self.election_id = election_id
        self.pk = ra_public_key                     # the ONE pinned election key
        self.candidates = frozenset(candidates)
        self._rk = receipt_key or Ed25519PrivateKey.generate()
        with self._auto() as db:
            db.executescript(SCHEMA)
            db.execute("INSERT OR IGNORE INTO phase VALUES (1, 'setup')")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.db_path, timeout=30, isolation_level=None)
        db.execute("PRAGMA journal_mode=WAL")
        return db

    @contextmanager
    def _auto(self):
        """Autocommit connection that is always closed."""
        db = self._connect()
        try:
            yield db
        finally:
            db.close()

    @property
    def receipt_public_key(self) -> Ed25519PublicKey:
        return self._rk.public_key()

    def set_phase(self, value: str) -> None:
        with self._auto() as db:
            db.execute("UPDATE phase SET value=? WHERE id=1", (value,))

    def get_phase(self) -> str:
        with self._auto() as db:
            return db.execute("SELECT value FROM phase WHERE id=1").fetchone()[0]

    def cast(self, input_msg: bytes, sig: bytes, ballot: str, *, fail: Optional[str] = None) -> bytes:
        """Accept one ballot per token. Returns a deterministic Ed25519 receipt.

        Checks before the transaction: format, election id, RA signature, ballot value.
        Atomic unit: phase check + insert-first on (election, token) + COMMIT.
        Identical retry -> same receipt. Same token, different ballot -> TOKEN_ALREADY_USED.
        """
        token = parse_input_msg(input_msg, self.election_id)
        if not blindrsa.verify(self.pk, input_msg, sig):
            raise ProtocolError("BAD_SIGNATURE")
        if ballot not in self.candidates:
            raise ProtocolError("INVALID_BALLOT")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            try:
                if db.execute("SELECT value FROM phase WHERE id=1").fetchone()[0] != "voting":
                    raise ProtocolError("VOTING_CLOSED")
                try:
                    db.execute("INSERT INTO ballots VALUES (?,?,?,?,?)",
                               (self.election_id, token, input_msg, sig, ballot))
                except sqlite3.IntegrityError:
                    stored = db.execute("SELECT input_msg, ballot FROM ballots WHERE election_id=? AND token=?",
                                        (self.election_id, token)).fetchone()
                    if stored[0] != input_msg or stored[1] != ballot:
                        raise ProtocolError("TOKEN_ALREADY_USED")
                    # identical request: a retry after a lost response
                if fail == "crash_before_commit":
                    raise SimulatedCrash()
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
        finally:
            db.close()
        receipt = self._rk.sign(receipt_payload(self.election_id, input_msg, ballot))  # Ed25519: deterministic
        if fail == "lose_response":
            raise ResponseLost()
        return receipt

    def close_and_export(self) -> list[dict]:
        """Ends voting and returns all ballots sorted by SHA-256(input_msg) (no arrival order)."""
        with self._auto() as db:
            db.execute("UPDATE phase SET value='closed' WHERE id=1")
            rows = db.execute("SELECT input_msg, sig, ballot FROM ballots WHERE election_id=?",
                              (self.election_id,)).fetchall()
        rows.sort(key=lambda r: sha256(r[0]))
        return [{"input_msg": r[0].hex(), "sig": r[1].hex(), "ballot": r[2]} for r in rows]
