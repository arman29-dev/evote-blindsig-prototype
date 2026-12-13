"""Reproducible performance and scalability benchmarks for the RFC 9474 e-voting prototype.

Measures real execution latencies on the local machine:
1. Per-primitive cryptographic micro-benchmarks at RSA-2048 and RSA-3072.
2. End-to-end election scaling across N = 10, 25, 50, 100, 200 voters (RSA-3072):
   setup, login+issuance+close, casting+export, public audit, and storage sizes.
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import statistics
import sys
import tempfile
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import cryptography
from evote_proto import blindrsa
from evote_proto.bulletin import audit, find_my_ballot, verify_receipt
from evote_proto.common import TOKEN_LEN, build_msg
from evote_proto.election import new_election


def summarize_ms(samples_ns: list[int]) -> dict:
    ms = [s / 1_000_000.0 for s in samples_ns]
    return {
        "n": len(ms),
        "mean_ms": round(statistics.mean(ms), 3),
        "median_ms": round(statistics.median(ms), 3),
        "stdev_ms": round(statistics.stdev(ms), 3) if len(ms) > 1 else 0.0,
        "min_ms": round(min(ms), 3),
        "max_ms": round(max(ms), 3),
    }


def run_microbenchmarks(key_bits: int, iterations: int = 20) -> dict:
    keygen_ns = []
    for _ in range(5):
        t0 = time.perf_counter_ns()
        sk = blindrsa.generate_key(key_bits)
        keygen_ns.append(time.perf_counter_ns() - t0)
    pk = sk.public
    eid = os.urandom(16)

    prep_ns, blind_ns, sign_ns, fin_ns, ver_ns = [], [], [], [], []
    for _ in range(iterations):
        raw = build_msg(eid, os.urandom(TOKEN_LEN))

        t0 = time.perf_counter_ns()
        im = blindrsa.prepare(raw)
        prep_ns.append(time.perf_counter_ns() - t0)

        t0 = time.perf_counter_ns()
        bm, inv = blindrsa.blind(pk, im)
        blind_ns.append(time.perf_counter_ns() - t0)

        t0 = time.perf_counter_ns()
        bs = blindrsa.blind_sign(sk, bm)
        sign_ns.append(time.perf_counter_ns() - t0)

        t0 = time.perf_counter_ns()
        sig = blindrsa.finalize(pk, im, bs, inv)
        fin_ns.append(time.perf_counter_ns() - t0)

        t0 = time.perf_counter_ns()
        ok = blindrsa.verify(pk, im, sig)
        ver_ns.append(time.perf_counter_ns() - t0)
        assert ok

    return {
        "key_bits": key_bits,
        "keygen_5runs": summarize_ms(keygen_ns),
        "prepare": summarize_ms(prep_ns),
        "blind": summarize_ms(blind_ns),
        "blind_sign": summarize_ms(sign_ns),
        "finalize": summarize_ms(fin_ns),
        "verify": summarize_ms(ver_ns),
    }


def run_election_scale(n_voters: int, key_bits: int = 3072) -> dict:
    workdir = tempfile.mkdtemp(prefix=f"evote_bench_{n_voters}_")
    candidates = ["Candidate_A", "Candidate_B", "Candidate_C"]
    voters = [f"v_{i:04d}" for i in range(n_voters)]
    try:
        t0 = time.perf_counter_ns()
        e = new_election(workdir, voters, candidates, key_bits=key_bits)
        e.open_issuance()
        t_setup = (time.perf_counter_ns() - t0) / 1e9

        clients = []
        t1 = time.perf_counter_ns()
        for v in voters:
            s = e.login(v)
            c = e.client(v)
            c.obtain_entitlement(lambda b, s=s: e.ra.issue(s, b))
            clients.append(c)
        issued_count = e.close_issuance()
        t_issuance = (time.perf_counter_ns() - t1) / 1e9
        assert issued_count == n_voters

        e.open_voting()
        t2 = time.perf_counter_ns()
        receipts = []
        for i, c in enumerate(clients):
            choice = candidates[i % len(candidates)]
            r = c.cast(e.bb, choice)
            receipts.append((c, choice, r))
        e.close_voting()
        t_voting = (time.perf_counter_ns() - t2) / 1e9

        t3 = time.perf_counter_ns()
        rep = audit(e.board)
        # Verify inclusion and receipt check for all voters
        for c, choice, r in receipts:
            assert find_my_ballot(e.board, c.input_msg) == choice
            assert verify_receipt(e.board, c.input_msg, choice, r)
        t_audit_and_verify = (time.perf_counter_ns() - t3) / 1e9
        assert rep["passed"] and rep["entries"] == n_voters

        board_path = os.path.join(workdir, "board.json")
        e.board.save(board_path)

        return {
            "n_voters": n_voters,
            "key_bits": key_bits,
            "setup_s": round(t_setup, 4),
            "issuance_s": round(t_issuance, 4),
            "issuance_per_voter_ms": round((t_issuance * 1000.0) / n_voters, 2),
            "voting_s": round(t_voting, 4),
            "voting_per_voter_ms": round((t_voting * 1000.0) / n_voters, 2),
            "audit_verify_s": round(t_audit_and_verify, 4),
            "total_s": round(t_setup + t_issuance + t_voting + t_audit_and_verify, 4),
            "ra_db_bytes": os.path.getsize(os.path.join(workdir, "ra.db")),
            "bb_db_bytes": os.path.getsize(os.path.join(workdir, "bb.db")),
            "board_json_bytes": os.path.getsize(board_path),
        }
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def main() -> None:
    env = {
        "python": platform.python_version(),
        "cryptography": cryptography.__version__,
        "platform": platform.platform(),
        "machine": platform.machine(),
    }
    micro = {
        "rsa_2048": run_microbenchmarks(2048, iterations=20),
        "rsa_3072": run_microbenchmarks(3072, iterations=20),
    }
    scaling = [run_election_scale(n, key_bits=3072) for n in (10, 25, 50, 100, 200)]
    payload = {"environment": env, "microbenchmarks": micro, "election_scaling_rsa3072": scaling}

    out_dir = os.path.join(os.path.dirname(__file__), "..", "results")
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "benchmark_results.json"), "w") as f:
        json.dump(payload, f, indent=2)

    lines = [
        f"Environment: Python {env['python']}, cryptography {env['cryptography']}, {env['platform']}",
        "",
        "=== Cryptographic Micro-Benchmarks (mean ms over 20 runs; keygen over 5 runs) ===",
    ]
    for label, m in micro.items():
        lines.append(
            f"{label}: keygen={m['keygen_5runs']['mean_ms']}ms | "
            f"prepare={m['prepare']['mean_ms']}ms | blind={m['blind']['mean_ms']}ms | "
            f"blind_sign={m['blind_sign']['mean_ms']}ms | finalize={m['finalize']['mean_ms']}ms | "
            f"verify={m['verify']['mean_ms']}ms"
        )
    lines.append("")
    lines.append("=== End-to-End Election Scaling (RSA-3072) ===")
    lines.append("N | Setup(s) | Issuance(s) [ms/voter] | Voting(s) [ms/voter] | Audit+Verify(s) | Total(s) | ra.db(KB) | bb.db(KB) | board.json(KB)")
    for s in scaling:
        lines.append(
            f"{s['n_voters']:3d} | {s['setup_s']:7.3f} | "
            f"{s['issuance_s']:7.3f} [{s['issuance_per_voter_ms']:6.2f}] | "
            f"{s['voting_s']:7.3f} [{s['voting_per_voter_ms']:6.2f}] | "
            f"{s['audit_verify_s']:7.3f} | {s['total_s']:7.3f} | "
            f"{s['ra_db_bytes']/1024:7.1f} | {s['bb_db_bytes']/1024:7.1f} | {s['board_json_bytes']/1024:7.1f}"
        )
    summary = "\n".join(lines) + "\n"
    with open(os.path.join(out_dir, "benchmark_summary.txt"), "w") as f:
        f.write(summary)
    print(summary)


if __name__ == "__main__":
    main()
