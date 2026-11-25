"""Illustrative three-voter election (NOT a security proof).

Alice votes normally. Bob loses the RA's reply, retries, and later tries to
obtain a second entitlement and to reuse his token with another choice.
Carol logs in twice, then loses the Ballot Box's reply and retries; she also
fires concurrent duplicate casts.

Run:  python3 demo.py      (writes results/demo_output.txt and results/board.json)
"""
import os
import shutil
import tempfile
import threading

from evote_proto.bulletin import audit, find_my_ballot
from evote_proto.common import ProtocolError
from evote_proto.election import new_election

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "results")
rows = []


def step(actor, action, fn):
    try:
        result = fn()
        outcome = "OK" if result is None else str(result)
    except ProtocolError as err:
        outcome = f"REFUSED: {err.code}"
    rows.append((len(rows) + 1, actor, action, outcome))
    print(f"{len(rows):>2}  {actor:<6} {action:<58} {outcome}")


def main():
    os.makedirs(OUT, exist_ok=True)
    work = tempfile.mkdtemp(prefix="evote_demo_")
    e = new_election(work, ["alice", "bob", "carol"], ["Red", "Green", "Blue"], key_bits=3072)
    print(f"Election key fingerprint published before issuance: {e.board.data['setup']['ra_key']['fingerprint'][:16]}...")
    e.open_issuance()

    # ---------------- issuance (identified side)
    sa = e.login("alice")
    alice = e.client("alice")
    step("Alice", "log in (OTP) and obtain entitlement",
         lambda: alice.obtain_entitlement(lambda b: e.ra.issue(sa, b)))

    sb = e.login("bob")
    bob = e.client("bob")
    calls = {"n": 0}

    def lossy(b):
        calls["n"] += 1
        return e.ra.issue(sb, b, fail="lose_response" if calls["n"] == 1 else None)
    step("Bob", "obtain entitlement; 1st reply lost, client retries same b",
         lambda: (bob.obtain_entitlement(lossy), f"OK after {calls['n']} sends")[1])
    bob_second_wallet = e.client("bob-second-device")
    step("Bob", "request a SECOND entitlement (new blinded message)",
         lambda: e.ra.issue(sb, bob_second_wallet.prepare_request()))

    sc1 = e.login("carol")
    sc2 = e.login("carol")                                       # logs in again
    carol = e.client("carol")
    step("Carol", "use her OLD session after logging in again",
         lambda: e.ra.issue(sc1, carol.prepare_request()))
    step("Carol", "obtain entitlement with the NEW session",
         lambda: carol.obtain_entitlement(lambda b: e.ra.issue(sc2, b)))

    issued = e.close_issuance()
    step("RA", "close issuance; publish issued count", lambda: f"issued = {issued}")
    e.open_voting()

    # ---------------- casting (anonymous side)
    step("Alice", "cast 'Green' (receipt verified by client)", lambda: (alice.cast(e.bb, "Green"), "ACCEPTED")[1])
    step("Bob", "cast 'Red'", lambda: (bob.cast(e.bb, "Red"), "ACCEPTED")[1])
    step("Bob", "reuse his token with a different ballot 'Blue'",
         lambda: e.bb.cast(bob.input_msg, bytes.fromhex(bob.state["sig"]), "Blue"))
    step("Carol", "cast 'Green'; 1st reply lost, client retries identical bytes",
         lambda: (carol.cast(e.bb, "Green", fail_first="lose_response"), "ACCEPTED (one row)")[1])

    res = []
    ts = [threading.Thread(target=lambda: res.append(
        e.bb.cast(carol.input_msg, bytes.fromhex(carol.state["sig"]), "Green"))) for _ in range(5)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    step("Carol", "5 concurrent identical re-submissions",
         lambda: f"{len(res)} replies, {len(set(res))} distinct receipt")

    e.close_voting()
    rep = audit(e.board)
    step("Public", "audit the published board",
         lambda: f"passed={rep['passed']} entries={rep['entries']} tally={rep['tally']}")
    step("Alice", "find her ballot on the board", lambda: find_my_ballot(e.board, alice.input_msg))

    e.board.save(os.path.join(OUT, "board.json"))
    with open(os.path.join(OUT, "demo_output.txt"), "w") as f:
        f.write("ILLUSTRATIVE EXAMPLE - not a security proof\n\n")
        for r in rows:
            f.write(f"{r[0]:>2} | {r[1]:<6} | {r[2]:<58} | {r[3]}\n")
    shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
