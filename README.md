# KIRA

KIRA is a signature-free post-quantum key establishment protocol with per-message keys for constrained IoT links. Parties authenticate with static ML-KEM keys instead of signatures; the three-message handshake follows the EDHOC-IKR message flow, and a KMAC ratchet with in-channel ML-KEM re-key gives every record its own key. This repository contains the protocol specification, a C11 implementation (suites 1–3), an independent Python implementation with known-answer vectors, four Tamarin models, and the benchmark and lossy-link scripts with the raw measurements behind the paper.

## Repository structure

| Path | Content |
|---|---|
| `docs/specification.md` | Wire format, cipher suites, key derivation, state machines, test vectors |
| `impl/src/`, `impl/tests/`, `impl/tools/` | C11 implementation, tests, known-answer vector generator |
| `impl/kat/` | Known-answer vectors for suites 1–3 and their schema |
| `impl/xcheck/` | Independent Python implementation and comparison script |
| `impl/ct/` | Valgrind constant-time check (Docker) |
| `impl/bench/` | Host benchmarks (KIRA, ephemeral ML-KEM, SIGMA-I with ML-DSA, TLS 1.3) |
| `impl/third_party/` | Pinned mlkem-native v2.1.0 and ascon-c (see `PINS.txt`) |
| `tamarin/` | Tamarin models, runner, stored results |
| `results/` | Raw samples, statistics, loss model output; `ac_power/` holds a second run |

## Requirements

- C11 compiler and `make`; OpenSSL 3 (AES-256-GCM, and ML-DSA and TLS for the baselines).
- Python 3.9+ (the benchmark scripts use the standard library only; the cross-check installs pinned packages).
- Tamarin prover 1.12.0 with Maude 3.5.1.
- Docker, for the constant-time check only.
- The benchmark runner targets macOS on Apple silicon (it uses `clock_gettime_nsec_np` and macOS system tools).

## Build and run

```sh
cd impl
make test        # primitive and protocol tests
make kat         # regenerate kat/suite{1,2,3}.json; exit 0 iff all expected results hold

# Python cross-check: must report "537 fields equal; 0 problems"
sh xcheck/setup.sh /tmp/kira-venv
/tmp/kira-venv/bin/python xcheck/kira_ref.py --out /tmp/pyout
python3 xcheck/compare.py kat /tmp/pyout

sh ct/run.sh     # Valgrind constant-time check in Docker

cd ../tamarin
sh fetch_kemlib.sh   # KEM library of Cremers, Dax and Medinger (CCS 2024), pinned commit
sh run.sh            # every lemma, one result line each

cd ../results
sh run_all.sh 1000   # benchmarks, loss model and statistics (about 2 minutes on an Apple M1)
```

## Paper results

| Paper | Produced by | Output |
|---|---|---|
| Table II (computation and bytes) | `results/run_all.sh` (`impl/bench/`, `results/scripts/analyze.py`) | `results/tables.md`, `results/sizes.json`, `results/tls.json`; samples in `results/raw/` |
| Table III (lossy link) | `results/scripts/lossim.py` (called by `run_all.sh`) | `results/loss.json` |
| Re-key costs (Sec. V) | `results/run_all.sh` (`rec.*`, `sweep.*` series) | `results/tables.md` |
| Run-to-run variation (Sec. VI) | `results/run_all.sh 1000 ac_power` | `results/ac_power/` |
| Symbolic analysis (Sec. IV) | `tamarin/run.sh` | `tamarin/results/summary.txt` and per-lemma logs |

The byte-string labels of the key schedule and test vectors (`"QKIEv2 ..."`) keep the project's working name; changing them would change every derived key. The stored Tamarin logs were produced before the files were renamed and show the working name in model and theory names.

## Citation

```bibtex
@inproceedings{abbad2026kira,
  title     = {{KIRA}: Signature-Free Post-Quantum Key Establishment with Per-Message Keys for Constrained {IoT} Links},
  author    = {Abbad, Taha and Kertiou, Ismail and Kara, Mostefa},
  booktitle = {AIAP 2026},
  year      = {2026}
}
```

## License and authors

MIT License (see `LICENSE`). Third-party code keeps its own license: mlkem-native (Apache-2.0, ISC or MIT) and ascon-c (CC0); the Tamarin KEM library is downloaded, not included.

Taha Abbad, Ismail Kertiou and Mostefa Kara, LIAP Laboratory, University of El Oued, El Oued, Algeria.
