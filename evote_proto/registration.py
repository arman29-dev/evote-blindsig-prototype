"""Registration Authority (RA): the IDENTIFIED side.

Knows who the voter is (roll, OTP login, session). Blind-signs at most one
token per (election, voter). Never sees t, input_msg, the final signature,
the ballot or the receipt.
"""
from __future__ import annotations

import secrets
import sqlite3
from contextlib import contextmanager
from typing import Optional

from . import blindrsa
from .common import Clock, ProtocolError, ResponseLost, SimulatedCrash, sha256

OTP_TTL = 5 * 60            # one-time passcode lifetime (seconds)
OTP_MAX_ATTEMPTS = 5        # maximum wrong OTP guesses before lockout
SESSION_TTL = 15 * 60       # absolute session lifetime
SESSION_IDLE = 5 * 60       # inactivity timeout

SCHEMA = """
CREATE TABLE IF NOT EXISTS roll (
    voter_id        TEXT PRIMARY KEY,
    session_version INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS otp (
    voter_id   TEXT PRIMARY KEY,
    otp_hash   BLOB NOT NULL,
    expires_at REAL NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
    session_hash    BLOB PRIMARY KEY,
    voter_id        TEXT NOT NULL,
    session_version INTEGER NOT NULL,
    expires_at      REAL NOT NULL,
    last_seen       REAL NOT NULL,
    status          TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS issued (
    election_id      BLOB NOT NULL,
    voter_id         TEXT NOT NULL,
    blinded_msg_hash BLOB,            -- kept only during issuance, for safe retries
    PRIMARY KEY (election_id, voter_id)
);
CREATE TABLE IF NOT EXISTS phase (
    id    INTEGER PRIMARY KEY CHECK (id = 1),
    value TEXT NOT NULL
);
"""


class RegistrationAuthority:
    def __init__(self, db_path: str, election_id: bytes, *, key_bits: int = 3072,
                 clock: Optional[Clock] = None, signing_key: Optional[blindrsa.PrivateKey] = None):
        self.db_path = db_path
        self.election_id = election_id
        self.clock = clock or Clock()
        # One key per election, used ONLY for RSABSSA-SHA384-PSS-Randomized (RFC 9474 s6.2).
        self._sk = signing_key or blindrsa.generate_key(key_bits)
        with self._auto() as db:
            db.executescript(SCHEMA)
            db.execute("INSERT OR IGNORE INTO phase VALUES (1, 'setup')")

    # ---------------------------------------------------------------- helpers
    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.db_path, timeout=30, isolation_level=None)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA secure_delete=ON")      # overwrite freed content (best effort)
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
    def public_key(self) -> blindrsa.PublicKey:
        return self._sk.public

    def set_phase(self, value: str) -> None:
        with self._auto() as db:
            db.execute("UPDATE phase SET value=? WHERE id=1", (value,))

    def get_phase(self) -> str:
        with self._auto() as db:
            return db.execute("SELECT value FROM phase WHERE id=1").fetchone()[0]

    def register_voter(self, voter_id: str) -> None:
        with self._auto() as db:
            db.execute("INSERT INTO roll (voter_id) VALUES (?)", (voter_id,))

    # ---------------------------------------------------------------- login
    def request_otp(self, voter_id: str) -> str:
        """Simulates sending an OTP by SMS/e-mail; the prototype returns it directly."""
        code = f"{secrets.randbelow(10**6):06d}"
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM roll WHERE voter_id=?", (voter_id,)).fetchone() is None:
                db.execute("ROLLBACK")
                raise ProtocolError("NOT_ELIGIBLE")
            db.execute("INSERT OR REPLACE INTO otp VALUES (?,?,?,0)",
                       (voter_id, sha256(code.encode()), self.clock.now() + OTP_TTL))
            db.execute("COMMIT")
        finally:
            db.close()
        return code

    def login(self, voter_id: str, otp: str) -> str:
        """Verifies the OTP (single use, bounded attempts) and opens a new session.
        A new login supersedes older sessions (session_version is incremented)."""
        now = self.clock.now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT otp_hash, expires_at, attempts FROM otp WHERE voter_id=?", (voter_id,)).fetchone()
            if row is None or now >= row[1] or not secrets.compare_digest(row[0], sha256(otp.encode())):
                if row is not None and now < row[1]:
                    if row[2] + 1 >= OTP_MAX_ATTEMPTS:
                        db.execute("DELETE FROM otp WHERE voter_id=?", (voter_id,))
                    else:
                        db.execute("UPDATE otp SET attempts = attempts + 1 WHERE voter_id=?", (voter_id,))
                    db.execute("COMMIT")
                else:
                    db.execute("ROLLBACK")
                raise ProtocolError("LOGIN_FAILED")
            db.execute("DELETE FROM otp WHERE voter_id=?", (voter_id,))
            db.execute("UPDATE roll SET session_version = session_version + 1 WHERE voter_id=?", (voter_id,))
            version = db.execute("SELECT session_version FROM roll WHERE voter_id=?", (voter_id,)).fetchone()[0]
            db.execute("UPDATE sessions SET status='superseded' WHERE voter_id=? AND status='active'", (voter_id,))
            token = secrets.token_urlsafe(32)
            db.execute("INSERT INTO sessions VALUES (?,?,?,?,?, 'active')",
                       (sha256(token.encode()), voter_id, version, now + SESSION_TTL, now))
            db.execute("COMMIT")
            return token
        finally:
            db.close()

    def _validate_active_session(self, db: sqlite3.Connection, session_token: str, now: float) -> str:
        """Verifies active, non-superseded, non-expired session and refreshes idle timestamp."""
        s = db.execute(
            "SELECT s.voter_id, s.session_version, s.expires_at, s.last_seen, s.status, r.session_version "
            "FROM sessions s JOIN roll r ON r.voter_id = s.voter_id WHERE s.session_hash=?",
            (sha256(session_token.encode()),)).fetchone()
        if s is None:
            raise ProtocolError("SESSION_INVALID")
        voter_id, s_version, expires_at, last_seen, status, current_version = s
        if status != "active" or s_version != current_version:
            raise ProtocolError("SESSION_SUPERSEDED")
        if now >= expires_at or now >= last_seen + SESSION_IDLE:
            raise ProtocolError("SESSION_EXPIRED")
        db.execute("UPDATE sessions SET last_seen=? WHERE session_hash=?",
                   (now, sha256(session_token.encode())))
        return voter_id

    # ---------------------------------------------------------------- issuance
    def issue(self, session_token: str, blinded_msg: bytes, *, fail: Optional[str] = None) -> bytes:
        """Blind-sign at most once per (election, voter).

        Atomic unit (one serialized transaction): phase check, session check,
        insert-first uniqueness on (election, voter), BlindSign, COMMIT.
        The response is released only after COMMIT.
        `fail` simulates faults: 'crash_before_commit' or 'lose_response'.
        """
        if len(blinded_msg) != self.public_key.modulus_len:
            raise ProtocolError("BAD_REQUEST")
        now = self.clock.now()
        h_b = sha256(blinded_msg)
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            try:
                if db.execute("SELECT value FROM phase WHERE id=1").fetchone()[0] != "issuance":
                    raise ProtocolError("ISSUANCE_CLOSED")
                voter_id = self._validate_active_session(db, session_token, now)
                try:
                    db.execute("INSERT INTO issued VALUES (?,?,?)", (self.election_id, voter_id, h_b))
                except sqlite3.IntegrityError:
                    stored = db.execute("SELECT blinded_msg_hash FROM issued WHERE election_id=? AND voter_id=?",
                                        (self.election_id, voter_id)).fetchone()[0]
                    if stored != h_b:
                        raise ProtocolError("ALREADY_ISSUED")
                    # identical blinded_msg: a retry after a lost response -> same signature
                blind_sig = blindrsa.blind_sign(self._sk, blinded_msg)   # deterministic
                if fail == "crash_before_commit":
                    raise SimulatedCrash()
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
        finally:
            db.close()
        if fail == "lose_response":
            raise ResponseLost()
        return blind_sig

    # ---------------------------------------------------------------- close
    def close_issuance(self) -> int:
        """Ends issuance, erases the stored blinded-message hashes, returns the issued count.

        Erasure is best effort and covers the SQLite files only: secure_delete
        (set on every RA connection) zeroes freed content in ra.db, and a
        TRUNCATE checkpoint copies the WAL into ra.db and empties the WAL file.
        If the checkpoint cannot complete (busy), RuntimeError is raised so the
        operator can retry; the hashes are already NULL in the table.
        """
        with self._auto() as db:
            db.execute("UPDATE phase SET value='closed' WHERE id=1")
            db.execute("UPDATE issued SET blinded_msg_hash=NULL")
            busy, log_frames, _ = db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if busy != 0 or log_frames != 0:
                raise RuntimeError("WAL truncation incomplete; retry close_issuance()")
            return db.execute("SELECT count(*) FROM issued WHERE election_id=?", (self.election_id,)).fetchone()[0]

    def has_entitlement(self, session_token: str) -> bool:
        """Authenticated per-voter entitlement check (uses caller's active session)."""
        now = self.clock.now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            try:
                voter_id = self._validate_active_session(db, session_token, now)
                issued = db.execute("SELECT 1 FROM issued WHERE election_id=? AND voter_id=?",
                                    (self.election_id, voter_id)).fetchone() is not None
                db.execute("COMMIT")
                return issued
            except BaseException:
                db.execute("ROLLBACK")
                raise
        finally:
            db.close()
