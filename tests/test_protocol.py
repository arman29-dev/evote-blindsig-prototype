"""Functional tests of the protocol (each test = one scenario from the proposal).

Passing these tests shows the prototype behaves as specified for these
inputs. It is NOT a security proof. test_29 and test_30 document limitations:
they pass because the limitation is present (e.g. the public audit does NOT
detect the change made in test_29), not because a guarantee holds.
Keys are 2048-bit here only to keep the suite fast; the demo uses 3072.
"""
import copy
import hashlib
import os
import shutil
import sqlite3
import tempfile
import threading
import unittest

from evote_proto import blindrsa
from evote_proto.bulletin import audit, find_my_ballot, verify_receipt
from evote_proto.common import (TOKEN_LEN, FakeClock, ProtocolError, ResponseLost, SimulatedCrash,
                                build_msg)
from evote_proto.election import new_election
from evote_proto.registration import OTP_MAX_ATTEMPTS, OTP_TTL, SESSION_IDLE, SESSION_TTL

KEY_BITS = int(os.environ.get("EVOTE_TEST_KEY_BITS", "2048"))
VOTERS = ["alice", "bob", "carol"]
CANDIDATES = ["Red", "Green", "Blue"]


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="evote_")
        self.clock = FakeClock()
        self.e = new_election(self.dir, VOTERS, CANDIDATES, key_bits=KEY_BITS, clock=self.clock)
        self.e.open_issuance()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def count(self, db, sql, *args):
        c = sqlite3.connect(os.path.join(self.dir, db))
        try:
            return c.execute(sql, args).fetchone()[0]
        finally:
            c.close()

    def issued_rows(self, voter):
        return self.count("ra.db", "SELECT count(*) FROM issued WHERE voter_id=?", voter)

    def ballot_rows(self):
        return self.count("bb.db", "SELECT count(*) FROM ballots")

    def entitle(self, voter):
        c = self.e.client(voter)
        s = self.e.login(voter)
        c.obtain_entitlement(lambda b: self.e.ra.issue(s, b))
        return c, s

    def start_voting(self):
        self.e.close_issuance()
        self.e.open_voting()

    def assertRefused(self, code, fn, *a, **kw):
        with self.assertRaises(ProtocolError) as cm:
            fn(*a, **kw)
        self.assertEqual(cm.exception.code, code)


class TestProtocol(Base):

    def test_01_eligible_voter_votes_successfully(self):
        c, _ = self.entitle("alice")
        self.start_voting()
        receipt = c.cast(self.e.bb, "Green")              # client verifies the receipt signature
        self.e.close_voting()
        self.assertEqual(find_my_ballot(self.e.board, c.input_msg), "Green")   # inclusion
        rep = audit(self.e.board)
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["tally"], {"Green": 1})
        self.assertEqual(len(receipt), 64)

    def test_02_second_issuance_same_voter_refused(self):
        c, s = self.entitle("alice")
        other = self.e.client("alice-second-device")      # a fresh wallet = a new blinded message
        b2 = other.prepare_request()
        self.assertRefused("ALREADY_ISSUED", self.e.ra.issue, s, b2)
        self.assertEqual(self.issued_rows("alice"), 1)

    def test_03_relogin_gives_no_new_entitlement(self):
        c, s1 = self.entitle("alice")
        s2 = self.e.login("alice")                         # logs in again
        self.assertRefused("SESSION_SUPERSEDED", self.e.ra.issue, s1, os.urandom(KEY_BITS // 8))
        fresh = self.e.client("alice-other-wallet").prepare_request()
        self.assertRefused("ALREADY_ISSUED", self.e.ra.issue, s2, fresh)
        self.assertEqual(self.issued_rows("alice"), 1)

    def test_04_same_entitlement_submitted_twice_identical(self):
        c, _ = self.entitle("alice")
        self.start_voting()
        r1 = c.cast(self.e.bb, "Red")
        r2 = self.e.bb.cast(c.input_msg, bytes.fromhex(c.state["sig"]), "Red")
        self.assertEqual(r1, r2)                           # idempotent: same receipt
        self.assertEqual(self.ballot_rows(), 1)

    def test_05_same_entitlement_different_ballot_refused(self):
        c, _ = self.entitle("alice")
        self.start_voting()
        c.cast(self.e.bb, "Red")
        self.assertRefused("TOKEN_ALREADY_USED", self.e.bb.cast, c.input_msg,
                           bytes.fromhex(c.state["sig"]), "Blue")
        self.assertEqual(self.ballot_rows(), 1)
        self.assertEqual(self.count("bb.db", "SELECT ballot FROM ballots"), "Red")

    def test_06_concurrent_issuance_requests(self):
        s = self.e.login("alice")
        msgs = [self.e.client(f"alice-dev{i}").prepare_request() for i in range(2)]  # 2 distinct requests
        results = []

        def worker(b):
            try:
                results.append(("ok", self.e.ra.issue(s, b)))
            except ProtocolError as err:
                results.append(("refused", err.code))
        threads = [threading.Thread(target=worker, args=(msgs[i % 2],)) for i in range(12)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        sigs = {r[1] for r in results if r[0] == "ok"}
        self.assertEqual(len(sigs), 1, "exactly one blind signature value is ever released")
        self.assertEqual(sum(1 for r in results if r == ("refused", "ALREADY_ISSUED")), 6)
        self.assertEqual(self.issued_rows("alice"), 1)

    def test_07_concurrent_casting_requests(self):
        c, _ = self.entitle("alice")
        self.start_voting()
        im, sig = c.input_msg, bytes.fromhex(c.state["sig"])
        results = []

        def worker(choice):
            try:
                results.append(("ok", choice, self.e.bb.cast(im, sig, choice)))
            except ProtocolError as err:
                results.append(("refused", choice, err.code))
        threads = [threading.Thread(target=worker, args=(["Red", "Blue"][i % 2],)) for i in range(12)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(self.ballot_rows(), 1)
        stored = self.count("bb.db", "SELECT ballot FROM ballots")
        accepted = {r[1] for r in results if r[0] == "ok"}
        self.assertEqual(accepted, {stored}, "only the stored choice is ever acknowledged")
        self.assertTrue(all(r[2] == "TOKEN_ALREADY_USED" for r in results if r[0] == "refused"))
        self.assertEqual(len({r[2] for r in results if r[0] == "ok"}), 1, "one receipt value")

    def test_08_lost_issuance_response_then_retry(self):
        c = self.e.client("alice")
        s = self.e.login("alice")
        calls = {"n": 0}

        def flaky_send(b):
            calls["n"] += 1
            return self.e.ra.issue(s, b, fail="lose_response" if calls["n"] == 1 else None)
        c.obtain_entitlement(flaky_send)                   # first reply lost after COMMIT, retried
        self.assertEqual(calls["n"], 2)
        self.assertEqual(self.issued_rows("alice"), 1)
        self.assertIn("sig", c.state)
        self.start_voting()
        c.cast(self.e.bb, "Green")
        self.assertEqual(self.ballot_rows(), 1)

    def test_09_lost_casting_response_then_retry(self):
        c, _ = self.entitle("alice")
        self.start_voting()
        receipt = c.cast(self.e.bb, "Blue", fail_first="lose_response")   # committed, reply lost, retried
        self.assertEqual(self.ballot_rows(), 1)
        again = self.e.bb.cast(c.input_msg, bytes.fromhex(c.state["sig"]), "Blue")
        self.assertEqual(receipt, again)

    def test_10_expired_login_session(self):
        c = self.e.client("alice")
        b = c.prepare_request()
        s = self.e.login("alice")
        self.clock.advance(SESSION_IDLE + 1)               # inactivity timeout
        self.assertRefused("SESSION_EXPIRED", self.e.ra.issue, s, b)
        s2 = self.e.login("alice")
        for _ in range(2):                                 # stay active (580 s), then hit the absolute limit
            self.clock.advance(SESSION_IDLE - 10)
            self.e.ra.issue(s2, b)                         # same blinded msg: idempotent
        self.clock.advance(SESSION_TTL)
        self.assertRefused("SESSION_EXPIRED", self.e.ra.issue, s2, b)
        self.assertEqual(self.issued_rows("alice"), 1)

    def test_11_crash_during_issuance_transaction(self):
        c = self.e.client("alice")
        b = c.prepare_request()
        s = self.e.login("alice")
        with self.assertRaises(SimulatedCrash):
            self.e.ra.issue(s, b, fail="crash_before_commit")
        self.assertEqual(self.issued_rows("alice"), 0, "rolled back: no entitlement recorded")
        c.obtain_entitlement(lambda bm: self.e.ra.issue(s, bm))   # retry succeeds
        self.assertEqual(self.issued_rows("alice"), 1)

    def test_12_crash_during_casting_transaction(self):
        c, _ = self.entitle("alice")
        self.start_voting()
        with self.assertRaises(SimulatedCrash):
            self.e.bb.cast(c.input_msg, bytes.fromhex(c.state["sig"]), "Red", fail="crash_before_commit")
        self.assertEqual(self.ballot_rows(), 0)
        c.cast(self.e.bb, "Red")
        self.assertEqual(self.ballot_rows(), 1)

    # ---------------------------------------------------------------- extra checks
    def test_13_phase_separation_enforced(self):
        c, _ = self.entitle("alice")
        self.assertRefused("VOTING_CLOSED", c.cast, self.e.bb, "Red")      # voting not open yet
        self.e.close_issuance()
        s = self.e.login("bob")
        self.assertRefused("ISSUANCE_CLOSED", self.e.ra.issue, s, self.e.client("bob").prepare_request())

    def test_14_forged_or_malformed_submissions_refused(self):
        c, _ = self.entitle("alice")
        self.start_voting()
        im, sig = bytearray(c.input_msg), bytes.fromhex(c.state["sig"])
        im[-1] ^= 1                                        # change one bit of t
        self.assertRefused("BAD_SIGNATURE", self.e.bb.cast, bytes(im), sig, "Red")
        wrong = bytearray(c.input_msg); wrong[42] ^= 1     # inside the election id
        self.assertRefused("WRONG_ELECTION", self.e.bb.cast, bytes(wrong), sig, "Red")
        self.assertRefused("INVALID_BALLOT", self.e.bb.cast, c.input_msg, sig, "Purple")
        self.assertRefused("BAD_FORMAT", self.e.bb.cast, c.input_msg[:-1], sig, "Red")

    def test_15_ineligible_voter_cannot_log_in(self):
        self.assertRefused("NOT_ELIGIBLE", self.e.ra.request_otp, "mallory")

    def test_16_wrong_or_reused_otp_refused(self):
        otp = self.e.ra.request_otp("alice")
        self.assertRefused("LOGIN_FAILED", self.e.ra.login, "alice", "000000" if otp != "000000" else "111111")
        self.e.ra.login("alice", otp)
        self.assertRefused("LOGIN_FAILED", self.e.ra.login, "alice", otp)   # single use

    def test_17_lost_device_after_issuance_is_not_recoverable(self):
        """Documents limitation R1: no second entitlement, so the voter cannot vote."""
        c, s = self.entitle("alice")
        os.remove(c.wallet_path)                           # device lost
        new = self.e.client("alice")
        s2 = self.e.login("alice")
        self.assertRefused("ALREADY_ISSUED", new.obtain_entitlement, lambda b: self.e.ra.issue(s2, b))

    def test_18_audit_detects_tampered_board(self):
        for v in VOTERS:
            self.entitle(v)
        self.start_voting()
        for v, choice in zip(VOTERS, CANDIDATES):
            self.e.client(v).cast(self.e.bb, choice)
        self.e.close_voting()
        self.assertTrue(audit(self.e.board)["passed"])
        self.e.board.data["ballots"].append(dict(self.e.board.data["ballots"][0]))   # duplicate entry
        rep = audit(self.e.board)
        self.assertFalse(rep["passed"])
        self.assertEqual(rep["duplicate_tokens"], 1)
        self.assertFalse(rep["ballots_not_more_than_issued"])

    def test_19_key_pinning_refuses_substituted_key(self):
        """The election harness pins the fingerprint recorded at setup; a key swapped
        on the board afterwards is refused by every newly created client."""
        rogue = blindrsa.generate_key(KEY_BITS).public
        self.e.board.data["setup"]["ra_key"]["n"] = format(rogue.n, "x")
        self.e.board.data["setup"]["ra_key"]["fingerprint"] = rogue.fingerprint()   # attacker updates both
        self.assertRefused("KEY_NOT_PINNED", self.e.client, "dave")

    # ------------------------------------------- added after the 11 Nov consistency audit
    def test_20_absolute_session_limit_while_active(self):
        """V4, absolute limit alone: the session is used every 290 s, so the idle limit
        never fires, and it is still refused 15 minutes after login."""
        b = self.e.client("alice").prepare_request()
        s = self.e.login("alice")
        start = self.clock.now()
        for _ in range(3):                                 # used at 290, 580 and 870 s
            self.clock.advance(SESSION_IDLE - 10)
            self.e.ra.issue(s, b)                          # identical request: same entitlement
        last_use = self.clock.now()
        self.clock.advance(start + SESSION_TTL - last_use) # exactly 900 s after login
        self.assertLess(self.clock.now() - last_use, SESSION_IDLE, "idle limit not reached")
        self.assertRefused("SESSION_EXPIRED", self.e.ra.issue, s, b)
        self.assertEqual(self.issued_rows("alice"), 1)

    def test_21_session_status_and_version_checked_independently(self):
        """V3, white-box: a new login changes the session status and the voter's session
        version together, so each check is exercised alone by editing one field directly."""
        b = self.e.client("alice").prepare_request()
        s1 = self.e.login("alice")
        db = sqlite3.connect(os.path.join(self.dir, "ra.db"))
        try:
            db.execute("UPDATE roll SET session_version = session_version + 1 WHERE voter_id='alice'")
            db.commit()
        finally:
            db.close()
        self.assertRefused("SESSION_SUPERSEDED", self.e.ra.issue, s1, b)   # status still 'active'
        s2 = self.e.login("alice")
        db = sqlite3.connect(os.path.join(self.dir, "ra.db"))
        try:
            db.execute("UPDATE sessions SET status='superseded' WHERE voter_id='alice' AND status='active'")
            db.commit()
        finally:
            db.close()
        self.assertRefused("SESSION_SUPERSEDED", self.e.ra.issue, s2, b)   # version still current
        self.assertEqual(self.issued_rows("alice"), 0)

    def test_22_expired_otp_refused(self):
        """L2: an OTP is refused 5 minutes after it was issued and accepted one second earlier."""
        otp = self.e.ra.request_otp("alice")
        self.clock.advance(OTP_TTL)
        self.assertRefused("LOGIN_FAILED", self.e.ra.login, "alice", otp)
        otp2 = self.e.ra.request_otp("alice")
        self.clock.advance(OTP_TTL - 1)
        self.assertTrue(self.e.ra.login("alice", otp2))

    def test_23_remaining_refusal_codes(self):
        """R1 BAD_REQUEST, V2 SESSION_INVALID, C1 NO_ENTITLEMENT, C6 BAD_RECEIPT, and
        B5 VOTING_CLOSED for a retry sent after voting has closed."""
        s = self.e.login("alice")
        self.assertRefused("BAD_REQUEST", self.e.ra.issue, s, b"\x01" * 10)
        b = self.e.client("alice").prepare_request()
        self.assertRefused("SESSION_INVALID", self.e.ra.issue, "not-a-session-token", b)
        self.assertEqual(self.issued_rows("alice"), 0)
        c, _ = self.entitle("bob")
        self.start_voting()
        self.assertRefused("NO_ENTITLEMENT", self.e.client("alice").cast, self.e.bb, "Red")

        class AlteredReceipt:                              # the reply is changed in transit
            def __init__(self, bb):
                self.bb = bb

            def cast(self, *a, **kw):
                r = bytearray(self.bb.cast(*a, **kw))
                r[0] ^= 1
                return bytes(r)
        self.assertRefused("BAD_RECEIPT", c.cast, AlteredReceipt(self.e.bb), "Red")
        self.assertNotIn("receipt", c.state)
        self.e.close_voting()
        self.assertRefused("VOTING_CLOSED", self.e.bb.cast, c.input_msg, bytes.fromhex(c.state["sig"]), "Red")
        self.assertEqual(find_my_ballot(self.e.board, c.input_msg), "Red")   # stored before the close

    def test_24_copied_token_with_new_signature_refused(self):
        """B7 compares input_msg as well as the ballot: bob uses his own entitlement to get a
        signature on alice's token t under a new prefix; the AVS refuses it, same choice or not."""
        a, _ = self.entitle("alice")
        t = a.input_msg[-TOKEN_LEN:]
        pk = self.e.board.ra_public_key()
        im_b = blindrsa.prepare(build_msg(self.e.board.election_id(), t))   # same E and t, new prefix
        blinded, inv = blindrsa.blind(pk, im_b)
        s = self.e.login("bob")
        sig_b = blindrsa.finalize(pk, im_b, self.e.ra.issue(s, blinded), inv)
        self.assertNotEqual(im_b, a.input_msg)
        self.start_voting()
        a.cast(self.e.bb, "Red")
        self.assertRefused("TOKEN_ALREADY_USED", self.e.bb.cast, im_b, sig_b, "Red")
        self.assertEqual(self.ballot_rows(), 1)

    def test_25_wallet_restart_during_issuance_resends_stored_request(self):
        """Restart after the RA committed but before the reply arrived: the wallet reloaded
        from its file resends the same blinded message and gets the entitlement (W2, W5, R8)."""
        c = self.e.client("alice")
        s = self.e.login("alice")
        b = c.prepare_request()
        with self.assertRaises(ResponseLost):
            self.e.ra.issue(s, b, fail="lose_response")    # committed; reply lost
        del c                                              # device restarts
        reloaded = self.e.client("alice")
        sent = []

        def send(bm):
            sent.append(bm)
            return self.e.ra.issue(s, bm)
        reloaded.obtain_entitlement(send)
        self.assertEqual(sent, [b], "identical bytes, not a new request")
        self.assertIn("sig", reloaded.state)
        self.assertEqual(self.issued_rows("alice"), 1)

    def test_26_wallet_restart_during_casting_resends_stored_ballot(self):
        """Restart after the AVS committed but before the receipt arrived: the reloaded wallet
        resends the stored ballot even if a different choice is passed (C2, B7)."""
        c, _ = self.entitle("alice")
        self.start_voting()

        class PowerCut(Exception):
            pass

        class CutAfterCommit:
            def __init__(self, bb):
                self.bb = bb

            def cast(self, *a, **kw):
                self.bb.cast(*a, **kw)
                raise PowerCut()
        with self.assertRaises(PowerCut):
            c.cast(CutAfterCommit(self.e.bb), "Green")
        reloaded = self.e.client("alice")
        self.assertEqual(reloaded.state["ballot"], "Green")
        receipt = reloaded.cast(self.e.bb, "Red")          # "Red" is ignored: the stored ballot is sent
        self.assertEqual(self.ballot_rows(), 1)
        self.assertEqual(self.count("bb.db", "SELECT ballot FROM ballots"), "Green")
        self.assertTrue(verify_receipt(self.e.board, reloaded.input_msg, "Green", receipt))

    def test_27_audit_reports_each_check_independently(self):
        """U1, U4, U5, U6 and F2: each kind of change to the board is reported on its own."""
        for v in VOTERS:
            self.entitle(v)
        self.start_voting()
        for v, choice in zip(VOTERS, CANDIDATES):
            self.e.client(v).cast(self.e.bb, choice)
        self.e.close_voting()
        good = copy.deepcopy(self.e.board.data)

        def audit_with(change):
            self.e.board.data = copy.deepcopy(good)
            change(self.e.board.data)
            return audit(self.e.board)

        def other_hex_digit(h):
            return h[:-1] + ("0" if h[-1] != "0" else "1")
        cases = {
            "bad_format": lambda d: d["ballots"][0].update(input_msg=d["ballots"][0]["input_msg"][:-2]),
            "bad_signature": lambda d: d["ballots"][0].update(sig=other_hex_digit(d["ballots"][0]["sig"])),
            "invalid_choice": lambda d: d["ballots"][0].update(ballot="Purple"),
        }
        for field, change in cases.items():
            rep = audit_with(change)
            self.assertFalse(rep["passed"], field)
            for f in cases:
                self.assertEqual(rep[f], 1 if f == field else 0, (field, f))
            self.assertTrue(rep["key_fingerprint_matches"], field)
            self.assertEqual(rep["duplicate_tokens"], 0, field)
        rogue_n = format(blindrsa.generate_key(KEY_BITS).public.n, "x")
        rep = audit_with(lambda d: d["setup"]["ra_key"].update(n=rogue_n))   # fingerprint left unchanged
        self.assertFalse(rep["key_fingerprint_matches"])
        self.assertFalse(rep["passed"])
        self.e.board.data = copy.deepcopy(good)
        self.assertIsNone(find_my_ballot(self.e.board, bytes(92)))         # F2: not on the board
        self.assertTrue(audit(self.e.board)["passed"])

    def test_28_board_lists_ballots_in_hash_order(self):
        """P3: the published list is sorted by SHA-256(input_msg), not by arrival order."""
        voters = [f"v{i:02d}" for i in range(12)]
        d = tempfile.mkdtemp(prefix="evote_order_")
        try:
            e = new_election(d, voters, CANDIDATES, key_bits=KEY_BITS, clock=self.clock)
            e.open_issuance()
            for v in voters:
                s = e.login(v)
                e.client(v).obtain_entitlement(lambda b, s=s: e.ra.issue(s, b))
            e.close_issuance()
            e.open_voting()
            for i, v in enumerate(voters):
                e.client(v).cast(e.bb, CANDIDATES[i % 3])
            e.close_voting()
            keys = [hashlib.sha256(bytes.fromhex(x["input_msg"])).digest() for x in e.board.data["ballots"]]
            self.assertEqual(len(keys), 12)
            self.assertEqual(keys, sorted(keys))
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_29_limitation_avs_changes_accepted_choice(self):
        """Documents a LIMITATION, not a guarantee: the RA signature covers input_msg but not the
        choice, so an AVS that stores or publishes another valid candidate passes the public
        audit. Only the voter's own check (her published entry against her receipt) detects it."""
        c, _ = self.entitle("alice")
        self.start_voting()
        receipt = c.cast(self.e.bb, "Green")
        db = sqlite3.connect(os.path.join(self.dir, "bb.db"))
        try:
            db.execute("UPDATE ballots SET ballot='Red'")  # dishonest AVS operator
            db.commit()
        finally:
            db.close()
        self.e.close_voting()
        rep = audit(self.e.board)
        self.assertTrue(rep["passed"], "the public audit does NOT detect the change")
        self.assertEqual(rep["tally"], {"Red": 1})
        published = find_my_ballot(self.e.board, c.input_msg)
        self.assertEqual(published, "Red")
        self.assertFalse(verify_receipt(self.e.board, c.input_msg, published, receipt))
        self.assertTrue(verify_receipt(self.e.board, c.input_msg, "Green", receipt))

    def test_30_limitation_lost_issuance_reply_then_issuance_closes(self):
        """Documents a LIMITATION: identical retries work only while issuance is open. If the RA
        commits, the reply is lost and issuance closes before the retry, the voter is counted
        in the published issued count but holds no signature and cannot vote."""
        c = self.e.client("alice")
        s = self.e.login("alice")
        b = c.prepare_request()
        with self.assertRaises(ResponseLost):
            self.e.ra.issue(s, b, fail="lose_response")    # committed; reply lost
        self.assertEqual(self.e.close_issuance(), 1)
        self.assertEqual(self.e.board.data["issued_count"], 1, "alice is counted as issued")
        s2 = self.e.login("alice")
        self.assertRefused("ISSUANCE_CLOSED", c.obtain_entitlement, lambda bm: self.e.ra.issue(s2, bm))
        self.assertNotIn("sig", c.state)
        self.e.open_voting()
        self.assertRefused("NO_ENTITLEMENT", c.cast, self.e.bb, "Red")

    # ------------------------------------------- regression tests for audited hardening
    def test_31_otp_locked_out_after_max_attempts(self):
        otp = self.e.ra.request_otp("alice")
        wrong = "000000" if otp != "000000" else "111111"
        for _ in range(OTP_MAX_ATTEMPTS):
            self.assertRefused("LOGIN_FAILED", self.e.ra.login, "alice", wrong)
        # Even the valid OTP is now invalidated until a fresh OTP is requested
        self.assertRefused("LOGIN_FAILED", self.e.ra.login, "alice", otp)
        fresh = self.e.ra.request_otp("alice")
        self.assertTrue(self.e.ra.login("alice", fresh))

    def test_32_has_entitlement_requires_valid_session(self):
        s_alice = self.e.login("alice")
        self.assertFalse(self.e.ra.has_entitlement(s_alice))
        self.assertRefused("SESSION_INVALID", self.e.ra.has_entitlement, "alice")
        c = self.e.client("alice")
        c.obtain_entitlement(lambda b: self.e.ra.issue(s_alice, b))
        self.assertTrue(self.e.ra.has_entitlement(s_alice))
        s_alice_2 = self.e.login("alice")
        self.assertRefused("SESSION_SUPERSEDED", self.e.ra.has_entitlement, s_alice)
        self.assertTrue(self.e.ra.has_entitlement(s_alice_2))
        self.clock.advance(SESSION_IDLE)
        self.assertRefused("SESSION_EXPIRED", self.e.ra.has_entitlement, s_alice_2)

    def test_33_audit_handles_malformed_hex_and_unpublished_ballots(self):
        # Unpublished board (ballots=None) must fail audit cleanly
        pre_rep = audit(self.e.board)
        self.assertFalse(pre_rep["ballots_published"])
        self.assertFalse(pre_rep["passed"])

        c, _ = self.entitle("alice")
        self.start_voting()
        c.cast(self.e.bb, "Red")
        self.e.close_voting()
        self.e.board.data["ballots"][0]["input_msg"] = "not-valid-hex!"
        rep = audit(self.e.board)
        self.assertTrue(rep["ballots_published"])
        self.assertFalse(rep["passed"])
        self.assertEqual(rep["bad_format"], 1)

    def test_34_election_prevents_phase_overlap_and_out_of_order_transitions(self):
        # In setUp, open_issuance() was already called; cannot open issuance again or open voting early
        self.assertRefused("INVALID_PHASE", self.e.open_issuance)
        self.assertRefused("INVALID_PHASE", self.e.open_voting)
        self.assertRefused("INVALID_PHASE", self.e.close_voting)
        self.e.close_issuance()
        self.assertRefused("INVALID_PHASE", self.e.close_issuance)
        self.assertRefused("INVALID_PHASE", self.e.open_issuance)
        self.e.open_voting()
        self.assertRefused("INVALID_PHASE", self.e.open_voting)
        self.e.close_voting()
        self.assertRefused("INVALID_PHASE", self.e.close_voting)


if __name__ == "__main__":
    unittest.main()
