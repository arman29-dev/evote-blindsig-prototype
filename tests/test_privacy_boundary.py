"""Privacy-boundary checks on the STORED data of a completed 3-voter election.

What this shows: which columns each component stores, that no foreign key or
shared identifier connects an RA row to a BB row, and that no stored RA value
reappears in the BB database (or vice versa) except the public election id.

What this does NOT show: unlinkability against timing, network metadata or
logs outside these databases, or a cryptographic proof of blindness (that rests
on RFC 9474 Section 7 and the literature, not on this test).
"""
import os
import shutil
import sqlite3
import tempfile
import unittest

from evote_proto.common import ELECTION_ID_LEN
from evote_proto.election import new_election

KEY_BITS = int(os.environ.get("EVOTE_TEST_KEY_BITS", "2048"))
VOTERS, CANDIDATES = ["alice", "bob", "carol"], ["Red", "Green", "Blue"]
REPORT = os.path.join(os.path.dirname(__file__), "..", "results", "privacy_boundary.txt")


def schema(path):
    db = sqlite3.connect(path)
    try:
        tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        cols = {t: [r[1] for r in db.execute(f"PRAGMA table_info({t})")] for t in tables}
        fks = {t: db.execute(f"PRAGMA foreign_key_list({t})").fetchall() for t in tables}
        values = set()
        for t in tables:
            if t == "phase":            # election phase flag ('setup'/'issuance'/...), not per-voter data
                continue
            for row in db.execute(f"SELECT * FROM {t}"):
                for v in row:
                    if v is None:
                        continue
                    values.add(bytes(v) if isinstance(v, (bytes, memoryview)) else str(v).encode())
        return cols, fks, values
    finally:
        db.close()


class TestPrivacyBoundary(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="evote_priv_")
        e = new_election(cls.dir, VOTERS, CANDIDATES, key_bits=KEY_BITS)
        e.open_issuance()
        for v in VOTERS:
            s = e.login(v)
            e.client(v).obtain_entitlement(lambda b, s=s: e.ra.issue(s, b))
        db = sqlite3.connect(os.path.join(cls.dir, "ra.db"))
        cls.hashes_before_close = [r[0] for r in db.execute("SELECT blinded_msg_hash FROM issued")]
        db.close()
        e.close_issuance()
        wal = os.path.join(cls.dir, "ra.db-wal")
        cls.wal_size_at_close = os.path.getsize(wal) if os.path.exists(wal) else 0
        e.open_voting()
        for v, choice in zip(VOTERS, ["Red", "Green", "Green"]):
            e.client(v).cast(e.bb, choice)
        e.close_voting()
        cls.e = e
        cls.ra = schema(os.path.join(cls.dir, "ra.db"))
        cls.bb = schema(os.path.join(cls.dir, "bb.db"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def test_01_ra_stores_no_token_signature_or_ballot(self):
        ra_cols = {c for cols in self.ra[0].values() for c in cols}
        for forbidden in ("token", "input_msg", "sig", "ballot", "receipt"):
            self.assertNotIn(forbidden, ra_cols)

    def test_02_bb_stores_no_identity_session_or_time(self):
        bb_cols = {c for cols in self.bb[0].values() for c in cols}
        for forbidden in ("voter_id", "session_hash", "session_version", "issued_at", "cast_at",
                          "expires_at", "last_seen", "ip", "created_at"):
            self.assertNotIn(forbidden, bb_cols)

    def test_03_no_foreign_keys_anywhere(self):
        self.assertTrue(all(not v for v in self.ra[1].values()))
        self.assertTrue(all(not v for v in self.bb[1].values()))

    def test_04_no_shared_stored_values_except_public_election_id(self):
        shared = {v for v in (self.ra[2] & self.bb[2]) if len(v) != ELECTION_ID_LEN}
        self.assertEqual(shared, set(), "a value stored by both sides would be a join key")

    def test_05_no_bb_value_embedded_in_an_ra_value(self):
        eid = self.e.board.election_id()            # public; deliberately inside every signed message
        ra_blobs = [v for v in self.ra[2] if len(v) >= 16 and v != eid]
        bb_blobs = [v for v in self.bb[2] if len(v) >= 16 and len(v) != ELECTION_ID_LEN]
        hits = [1 for a in ra_blobs for b in bb_blobs if a in b or b in a]
        self.assertEqual(hits, [])

    def test_06_blinded_message_hashes_erased_after_issuance(self):
        db = sqlite3.connect(os.path.join(self.dir, "ra.db"))
        try:
            self.assertEqual(db.execute("SELECT count(*) FROM issued WHERE blinded_msg_hash IS NOT NULL").fetchone()[0], 0)
        finally:
            db.close()

    def test_07_erased_hashes_not_found_in_raw_db_files(self):
        """Best-effort check of the SQLite files only (not of OS caches, backups or disks)."""
        raw = b""
        for suffix in ("", "-wal", "-journal"):
            path = os.path.join(self.dir, "ra.db" + suffix)
            if os.path.exists(path):
                with open(path, "rb") as f:
                    raw += f.read()
        self.assertEqual(len(self.hashes_before_close), 3)
        # Holds here also because SQLite removes the WAL when the last connection closes;
        # the explicit TRUNCATE checkpoint matters for long-lived server connections.
        self.assertEqual(self.wal_size_at_close, 0, "ra.db-wal must be empty at close")
        self.assertEqual([h for h in self.hashes_before_close if h in raw], [])

    def test_99_write_report(self):
        os.makedirs(os.path.dirname(REPORT), exist_ok=True)
        lines = ["PRIVACY BOUNDARY REPORT (generated by tests/test_privacy_boundary.py)", ""]
        for name, (cols, fks, values) in (("Registration Authority (ra.db)", self.ra),
                                         ("Ballot Box (bb.db)", self.bb)):
            lines.append(name)
            for t, cs in cols.items():
                lines.append(f"  {t}({', '.join(cs)})  foreign keys: {len(fks[t])}")
            lines.append("")
        shared = {v for v in (self.ra[2] & self.bb[2]) if len(v) != ELECTION_ID_LEN}
        lines.append("Excluded by design: the phase table (election state flag) and the public election id.")
        lines.append(f"Stored values present in BOTH databases (excluding the public election id): {len(shared)}")
        lines.append("Not covered by this check: timing, IP addresses, server/proxy logs, OS/DB journals, collusion with a network observer.")
        with open(REPORT, "w") as f:
            f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    unittest.main()
