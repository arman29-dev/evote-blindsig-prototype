"""Mutation check: weaken one condition in a temporary COPY of the prototype and re-run the full test suite.
A mutant that 'survives' (all tests still pass) marks a condition no test isolates.
Not part of the prototype's test suite; the original source is never modified."""
import os, sys, shutil, subprocess, tempfile
SRC = sys.argv[1]
M = [
 ("M1 absolute session limit removed", "evote_proto/registration.py",
  "if now >= expires_at or now >= last_seen + SESSION_IDLE:", "if now >= last_seen + SESSION_IDLE:"),
 ("M2 idle limit removed", "evote_proto/registration.py",
  "if now >= expires_at or now >= last_seen + SESSION_IDLE:", "if now >= expires_at:"),
 ("M3 OTP expiry check removed", "evote_proto/registration.py",
  "if row is None or now >= row[1] or not", "if row is None or not"),
 ("M4 OTP not deleted after login (reusable)", "evote_proto/registration.py",
  'db.execute("DELETE FROM otp WHERE voter_id=?", (voter_id,))', "pass"),
 ("M5 session status check removed (version only)", "evote_proto/registration.py",
  'if status != "active" or s_version != current_version:', "if s_version != current_version:"),
 ("M6 session version check removed (status only)", "evote_proto/registration.py",
  'if status != "active" or s_version != current_version:', 'if status != "active":'),
 ("M7 R7 hash comparison removed (any retry signed)", "evote_proto/registration.py",
  "if stored != h_b:", "if False:"),
 ("M8 issuance phase check removed", "evote_proto/registration.py",
  '!= "issuance":', '!= "issuance" and False:  #'),
 ("M9 hashes not erased at close", "evote_proto/registration.py",
  'db.execute("UPDATE issued SET blinded_msg_hash=NULL")', "pass"),
 ("M10 B7 compares input_msg only", "evote_proto/ballot_box.py",
  "if stored[0] != input_msg or stored[1] != ballot:", "if stored[0] != input_msg:"),
 ("M11 B7 compares ballot only", "evote_proto/ballot_box.py",
  "if stored[0] != input_msg or stored[1] != ballot:", "if stored[1] != ballot:"),
 ("M12 voting phase check removed", "evote_proto/ballot_box.py",
  '!= "voting":', '!= "voting" and False:  #'),
 ("M13 wallet ignores the pinned fingerprint", "evote_proto/client.py",
  'expected = pinned_fingerprint or board.data["setup"]["ra_key"]["fingerprint"]',
  'expected = board.data["setup"]["ra_key"]["fingerprint"]'),
 ("M14 wallet re-prepares on every call (W2 reuse removed)", "evote_proto/client.py",
  'if "blinded_msg" not in self.state and "sig" not in self.state:', 'if "sig" not in self.state:'),
 ("M15 wallet overwrites stored ballot (C2 removed)", "evote_proto/client.py",
  'if "ballot" not in self.state:', "if True:"),
 ("M16 wallet skips receipt check (C6 removed)", "evote_proto/client.py",
  "if not verify_receipt(self.board, input_msg, ballot, receipt):", "if False:"),
 ("M17 audit key check always true (U1)", "evote_proto/bulletin.py",
  'report["key_fingerprint_matches"] = (pk.fingerprint() == s["ra_key"]["fingerprint"])',
  'report["key_fingerprint_matches"] = True'),
 ("M18 audit ignores issued count (U9)", "evote_proto/bulletin.py",
  'report["ballots_not_more_than_issued"] = report["entries"] <= board.data["issued_count"]',
  'report["ballots_not_more_than_issued"] = True'),
 ("M19 audit ignores invalid choices (U6)", "evote_proto/bulletin.py",
  'if choice not in s["candidates"]:', "if False:"),
 ("M20 audit ignores bad signatures (U5)", "evote_proto/bulletin.py",
  "if not blindrsa.verify(pk, input_msg, sig):", "if False:"),
 ("M21 board sorting removed (P3)", "evote_proto/ballot_box.py", "rows.sort(key=lambda r: sha256(r[0]))", "pass"),
 ("M22 BlindSign fault check removed", "evote_proto/blindrsa.py", "if pow(s, sk.e, sk.n) != m:", "if False:"),
 ("M23 BEGIN IMMEDIATE -> deferred BEGIN at RA.issue", "evote_proto/registration.py",
  'db.execute("BEGIN IMMEDIATE")\n            try:', 'db.execute("BEGIN")\n            try:'),
 ("M24 OTP attempt lockout removed", "evote_proto/registration.py",
  "if row[2] + 1 >= OTP_MAX_ATTEMPTS:", "if False:"),
 ("M25 has_entitlement session check skipped", "evote_proto/registration.py",
  "voter_id = self._validate_active_session(db, session_token, now)\n                issued =",
  "voter_id = db.execute(\"SELECT voter_id FROM sessions WHERE session_hash=?\", (sha256(session_token.encode()),)).fetchone()[0]\n                issued ="),
 ("M26 audit unpublished ballots guard removed", "evote_proto/bulletin.py",
  'ballots_published = ballots is not None', "ballots_published = True"),
 ("M27 Election.open_voting phase-overlap guard removed", "evote_proto/election.py",
  'if self.ra.get_phase() != "closed" or self.bb.get_phase() != "setup":', "if False:"),
]
only = set(sys.argv[2].split(",")) if len(sys.argv) > 2 else None
results = []
for name, f, old, new in M:
    if only and name.split()[0] not in only:
        continue
    d = tempfile.mkdtemp(prefix="mut_")
    shutil.copytree(SRC, d, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__", ".coverage*", "htmlcov", ".venv"))
    p = os.path.join(d, f); s = open(p).read()
    n = s.count(old)
    if n == 0:
        results.append((name, "NOT APPLIED (pattern missing)")); shutil.rmtree(d); continue
    open(p, "w").write(s.replace(old, new, 1))
    r = subprocess.run([sys.executable, "-m", "unittest", "tests.test_rfc9474_vectors", "tests.test_protocol",
                        "tests.test_privacy_boundary"], cwd=d, capture_output=True, text=True, timeout=600)
    tail = r.stderr.strip().splitlines()
    failed = [l for l in tail if l.startswith(("FAIL:", "ERROR:"))]
    verdict = "SURVIVED (all tests pass)" if r.returncode == 0 else "killed by " + "; ".join(x.split("(")[0].replace("FAIL: ", "").replace("ERROR: ", "") for x in failed)
    results.append((name, verdict + f" [pattern hits={n}]"))
    shutil.rmtree(d)
for n, v in results: print(f"{n}: {v}")
