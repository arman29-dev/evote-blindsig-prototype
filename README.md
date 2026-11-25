# Unlinkable One-Person-One-Vote E-Voting Using Blind-Signature-Based Credential Issuance

Python research prototype for the B.Tech 7th-semester project at the School of Computer Science and Engineering, KIIT Deemed to be University. The project was guided by Dr. Suman Majumder.

This prototype demonstrates a FOO-style voting protocol using RSA blind signatures, specifically the RFC 9474 variant `RSABSSA-SHA384-PSS-Randomized`.

- The **Registration Authority (RA)** checks the voter roll and issues at most one blind-signed credential per voter and election.
- The **Anonymous Verification Service (AVS), implemented as the ballot box**, accepts each valid credential at most once without receiving the voter's identity.
- The public bulletin board publishes accepted ballots and supports public audit checks.

**This is a research and academic demonstration prototype, not a voting system for real elections.** Passing the included tests shows functional behaviour for the tested cases. It is not a formal security proof or a guarantee of election security.

## What is implemented

| Component | File | Role |
|---|---|---|
| Voter client / wallet | `evote_proto/client.py` | Creates and blinds the token, unblinds the signature, casts the ballot, verifies the receipt and checks the bulletin board. It saves state before requests so retries can resend the same data. |
| Registration Authority (RA) | `evote_proto/registration.py` | Checks the voter roll, handles simulated OTP delivery and sessions, and enforces at most one blind-signature issuance per voter and election. |
| Anonymous Verification Service (AVS) / ballot box | `evote_proto/ballot_box.py` | Verifies credentials and accepts at most one ballot per token, without receiving the voter's identity. It returns an Ed25519-signed receipt. |
| Public bulletin board | `evote_proto/bulletin.py` | Publishes election information and accepted ballots, performs public audit checks and supports a voter's own-ballot lookup. |
| Blind signatures | `evote_proto/blindrsa.py` | Implements `RSABSSA-SHA384-PSS-Randomized` from RFC 9474 and checks against the RFC 9474 Appendix A.1 test vector. |

## What is not implemented or guaranteed

- Blockchain or distributed-ledger anchoring is proposed future work. No blockchain or smart-contract code is implemented.
- DID, verifiable credential (VC) and AnonCreds integration is proposed future work and is not implemented.
- The prototype assumes one voter-roll entry corresponds to one eligible person. It does not independently establish one human, one identity.
- There is no coercion resistance or receipt-freeness. A voter may be able to prove their choice by showing their token or other information.
- There is no cast-as-intended verification. The client device is trusted.
- Full operational unlinkability is not guaranteed. Timing, IP addresses, server logs, network observers or collusion between the RA and AVS operators may correlate a voter with a ballot.
- Ballots are plaintext, so the AVS can see voter choices and running totals.
- The prototype does not protect against a dishonest RA issuing extra credentials.
- A voter who loses their wallet state after issuance cannot obtain a second entitlement.
- The cryptographic implementation is not hardened for production use. Private-key operations are not constant-time, and keys are held in memory.
- Only one RFC 9474 variant is implemented and checked against one published test vector. This is not a claim of full RFC 9474 conformance.
- Database erasure is best effort. Filesystem journals, SSD wear-levelling, backups, operating-system caches and memory are outside the guarantee.
- The public audit cannot detect an AVS changing a valid choice after acceptance. The voter may detect a mismatch by comparing their published ballot with their signed receipt.
- Retry behaviour depends on the relevant election phase and, for issuance, a valid session. See the protocol tests and the project report for the documented edge cases.
- Restart behaviour is simulated within one process. This is not a multi-machine deployment.
- OTP delivery is simulated and wrong OTP attempts are not rate-limited.
- The project does not integrate Aadhaar or any other national identity system.

## Repository structure

```text
├── README.md
├── requirements.txt
├── requirements-dev.txt
├── .gitignore
├── run_tests.sh
├── demo.py
├── evote_proto/
│   ├── __init__.py
│   ├── blindrsa.py
│   ├── registration.py
│   ├── client.py
│   ├── ballot_box.py
│   ├── bulletin.py
│   ├── common.py
│   └── election.py
├── tests/
│   ├── test_rfc9474_vectors.py
│   ├── test_protocol.py
│   ├── test_privacy_boundary.py
│   └── vectors/
│       └── rfc9474_A1.json
├── tools/
│   └── mutation_check.py
└── results/
    ├── version_runs.txt
    ├── demo_output.txt
    ├── board.json
    ├── coverage_report.txt
    ├── mutation_check.txt
    ├── privacy_boundary.txt
    └── test_output.txt
```

## Requirements

- Python 3.11, 3.12 or 3.13.
- `cryptography==50.0.2` for the recorded environment. The included version notes also record runs with `cryptography` 50.0.1.
- SQLite is provided by Python's standard library.
- `coverage==7.17.2` is optional and used for the coverage report.

The recorded tests were run on Linux. Windows instructions are included below, but Windows is not listed as a tested environment.

## Setup and run

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

On Windows, activate it with:

```powershell
.venv\\Scripts\\activate
```

Install the runtime dependency and run the demonstration:

```bash
python -m pip install -r requirements.txt
python demo.py
```

Run all test suites on Linux or macOS:

```bash
./run_tests.sh
```

On Windows, run the suites directly:

```bash
python -m unittest -v tests.test_rfc9474_vectors tests.test_protocol tests.test_privacy_boundary
```

The demonstration uses 3072-bit RSA keys. Tests use 2048-bit keys for speed. `demo.py` writes output under `results/`; the generated bulletin-board data changes between runs because each run creates new keys.

## Test suite and recorded results

The supplied test evidence records 47 tests:

| Suite | Tests | Scope |
|---|---:|---|
| `test_rfc9474_vectors.py` | 9 | RFC 9474 Appendix A.1 vector and signature checks |
| `test_protocol.py` | 30 | Issuance, casting, retries, sessions, election phases, malformed inputs and audit scenarios |
| `test_privacy_boundary.py` | 8 | Stored-data separation and privacy-boundary checks |
| **Total** | **47** | |

The included evidence records 47 passing tests and 93% combined statement and branch coverage. The mutation check detected 22 of 23 weakened conditions. These are functional test results, not a security proof. The undetected mutation and test limitations are described in `results/mutation_check.txt` and the project report.

To run the optional coverage check:

```bash
python -m pip install -r requirements-dev.txt
python -m coverage run --branch --source=evote_proto -m unittest tests.test_rfc9474_vectors tests.test_protocol tests.test_privacy_boundary
python -m coverage report -m
```

To run the optional mutation check:

```bash
python tools/mutation_check.py .
```

## Authors

- **Shreyas Bhanja** | [ORCID: 0009-0007-1245-288X](https://orcid.org/0009-0007-1245-288X)
- **Sriballhav Pradhan** | [ORCID: 0009-0000-0183-6772](https://orcid.org/0009-0000-0183-6772)
- **Arman Das** | [ORCID: 0009-0001-1199-5854](https://orcid.org/0009-0001-1199-5854)

**Guide:** Dr. Suman Majumder  
**Institution:** School of Computer Science and Engineering, KIIT Deemed to be University, Bhubaneswar, India.

## Citation

A formal software citation can be added when the research paper or repository citation details are finalised.

## Licence

A licence has not yet been selected by the project team. Add a `LICENSE` file only after the team and guide agree on the licence terms.
