#!/usr/bin/env python3
"""KIRA: Monte-Carlo model of a handshake over a lossy
IEEE 802.15.4 / 6LoWPAN / CoAP link. A model, not a measurement.

Usage: python3 lossim.py RESULTS_DIR [TRIALS]
Reads RESULTS_DIR/sizes.json, writes RESULTS_DIR/loss.json.

Model (each item is an assumption):
- Link: 250 kbit/s O-QPSK; a frame of L bytes of MAC payload takes
  (L + 25 + 21 + 6) * 8 / 250000 s on air (25 B MAC header, 21 B security
  overhead, 6 B PHY header), i.e. a full frame carries 81 B of 6LoWPAN
  payload as in RFC 4944.
- Each packet gets 21 B of compressed IPv6/UDP (10 B) and CoAP (11 B)
  headers. A packet of S bytes after headers fits one frame if S <= 81,
  otherwise it is fragmented (RFC 4944): every fragment carries 72 B (FRAG1
  and FRAGN headers, 8-byte offset units), so frames = ceil(S / 72).
- Frame loss: independent with probability p, after any MAC-layer retries
  (p is the residual loss). A packet arrives only if all its frames arrive;
  lost fragments are not repaired individually.
- Reliability: every protocol message is a confirmable CoAP request answered
  by a 1-frame ACK (also lost with probability p). RFC 7252 parameters:
  ACK_TIMEOUT 2 s, ACK_RANDOM_FACTOR 1.5, MAX_RETRANSMIT 4, the timeout
  doubling at each retransmission. A message that exhausts MAX_RETRANSMIT
  fails the handshake. A lost ACK causes a retransmission of a message that
  had in fact arrived; the next message starts once the sender has its ACK.
- Two transports: "frag" sends each message as one CoAP request fragmented
  by 6LoWPAN; "block64" uses CoAP block-wise transfer (RFC 7959, Block1,
  64-byte blocks, 3 B Block1 option), each block its own confirmable
  exchange (stop-and-wait), so a lost frame costs one block, not the message.
- Not modeled: CSMA/CA backoff, MAC acknowledgments and turnaround times,
  duty cycling, correlated (bursty) loss, computation time (no Cortex-M4
  measurements).
"""
import json
import math
import os
import random
import statistics
import sys

RATE = 250000.0
OVH_FRAME = 25 + 21 + 6
FRAME_PAYLOAD = 81
FRAG_PAYLOAD = 72
PKT_HDR = 21
ACK_TIMEOUT, ACK_RF, MAX_RETX = 2.0, 1.5, 4
ACK_FRAME = 8  # CoAP empty ACK (4 B) + compressed headers
BLOCK, BLOCK_OPT = 64, 3


def frames_of(size):
    """MAC payload length of every frame of one packet"""
    s = size + PKT_HDR
    if s <= FRAME_PAYLOAD:
        return [s]
    n = math.ceil(s / FRAG_PAYLOAD)
    last = s - FRAG_PAYLOAD * (n - 1)
    return [4 + FRAG_PAYLOAD] + [5 + FRAG_PAYLOAD] * (n - 2) + [5 + last]


def airtime(lengths):
    return sum((l + OVH_FRAME) * 8 / RATE for l in lengths)


def send_packet(size, p, rng):
    """one confirmable exchange; returns (ok, elapsed seconds, frames sent)"""
    fr = frames_of(size)
    t_data = airtime(fr)
    t_ack = airtime([ACK_FRAME])
    timeout = rng.uniform(ACK_TIMEOUT, ACK_TIMEOUT * ACK_RF)
    elapsed, frames = 0.0, 0
    for attempt in range(MAX_RETX + 1):
        frames += len(fr)
        delivered = all(rng.random() >= p for _ in fr)
        if delivered:
            frames += 1
            if rng.random() >= p:
                return True, elapsed + t_data + t_ack, frames
        elapsed += max(timeout, t_data)
        timeout *= 2
    return False, elapsed, frames


def send_message(size, p, rng, transport):
    if transport == "frag":
        return send_packet(size, p, rng)
    t, f, left = 0.0, 0, size
    while left > 0:
        chunk = min(BLOCK, left)
        ok, dt, df = send_packet(chunk + BLOCK_OPT, p, rng)
        t += dt
        f += df
        if not ok:
            return False, t, f
        left -= chunk
    return True, t, f


def frames_per_attempt(size, transport):
    if transport == "frag":
        return len(frames_of(size))
    n = math.ceil(size / BLOCK)
    return sum(len(frames_of(min(BLOCK, size - BLOCK * k) + BLOCK_OPT)) for k in range(n))


def airtime0(size, transport):
    """loss-free airtime of one message including its ACK(s)"""
    if transport == "frag":
        return airtime(frames_of(size)) + airtime([ACK_FRAME])
    n = math.ceil(size / BLOCK)
    return sum(airtime(frames_of(min(BLOCK, size - BLOCK * k) + BLOCK_OPT)) + airtime([ACK_FRAME])
               for k in range(n))


def run(sizes, p, trials, rng, transport):
    times, frames, ok = [], [], 0
    for _ in range(trials):
        t, f, good = 0.0, 0, True
        for s in sizes:
            g, dt, df = send_message(s, p, rng, transport)
            t += dt
            f += df
            if not g:
                good = False
                break
        frames.append(f)
        if good:
            ok += 1
            times.append(t)
    times.sort()
    return {
        "completion": ok / trials,
        "t_med": statistics.median(times) if times else float("nan"),
        "t_p95": times[int(0.95 * (len(times) - 1))] if times else float("nan"),
        "frames_mean": statistics.fmean(frames),
    }


def main(d, trials):
    sz = json.load(open(os.path.join(d, "sizes.json")))
    protos = [
        ("KIRA suite 1 (ML-KEM-512)", [sz["bytes.kira.s1.m1"], sz["bytes.kira.s1.m2"], sz["bytes.kira.s1.m3"]]),
        ("KIRA suite 2 (ML-KEM-768)", [sz["bytes.kira.s2.m1"], sz["bytes.kira.s2.m2"], sz["bytes.kira.s2.m3"]]),
        ("ephemeral ML-KEM-512 only", [sz["bytes.kemonly.s1.m1"], sz["bytes.kemonly.s1.m2"]]),
        ("sigma ML-KEM-512 + ML-DSA-44", [sz["bytes.sigma.s1_mldsa44.m1"], sz["bytes.sigma.s1_mldsa44.m2"], sz["bytes.sigma.s1_mldsa44.m3"]]),
        ("sigma ML-KEM-768 + ML-DSA-65", [sz["bytes.sigma.s2_mldsa65.m1"], sz["bytes.sigma.s2_mldsa65.m2"], sz["bytes.sigma.s2_mldsa65.m3"]]),
        ("in-channel re-key suite 1", [sz["bytes.rec.s1.rekey_ek"], sz["bytes.rec.s1.rekey_ct"]]),
        ("in-channel re-key suite 2", [sz["bytes.rec.s2.rekey_ek"], sz["bytes.rec.s2.rekey_ct"]]),
    ]
    rows = []
    for transport in ("frag", "block64"):
        for name, s in protos:
            air0 = sum(airtime0(x, transport) for x in s) * 1000
            for i, p in enumerate((0.0, 0.05, 0.10, 0.20)):
                rng = random.Random(1000 + i)  # same seed per loss level for every protocol
                r = run(s, p, trials, rng, transport)
                r.update({"protocol": name, "transport": transport, "p": p, "airtime0_ms": air0,
                          "frames_per_attempt": [frames_per_attempt(x, transport) for x in s]})
                rows.append(r)
    out = {"trials": trials, "model": __doc__, "rows": rows}
    with open(os.path.join(d, "loss.json"), "w") as f:
        json.dump(out, f, indent=1)
    print(f"lossim.py: {len(rows)} rows, {trials} trials each -> {d}/loss.json")


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 10000)
