#!/usr/bin/env python3
"""KIRA independent Python cross-check (suites 1-3).

Written only from ../../docs/specification.md and ../kat/SCHEMA.md.
Usage: python kira_ref.py --out DIR [--ascon PATH_TO_DIR_WITH_ascon.py]

Writes DIR/suite1.json, DIR/suite2.json, DIR/suite3.json in the
kira-kat-v1 format.  The two parties are separate objects; only packet
bytes and pre-provisioned directory entries cross between them.  Each party
keeps a `trace` dict that is written to the KAT output and never read by the
other party.
"""
import argparse
import hashlib
import hmac
import json
import os
import sys

from Crypto.Cipher import AES
from Crypto.Hash import KMAC256
from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024

ascon = None  # loaded in main()

MAX_U32 = 2 ** 32 - 1

# --------------------------------------------------------------------------
# Deterministic CBOR (spec §2.1, §2.2; RFC 8949 §4.2.1)
# --------------------------------------------------------------------------


class DecodeError(Exception):
    pass


def _head(mt, n):
    if n < 24:
        return bytes([(mt << 5) | n])
    if n < 0x100:
        return bytes([(mt << 5) | 24, n])
    if n < 0x10000:
        return bytes([(mt << 5) | 25]) + n.to_bytes(2, "big")
    if n < 0x100000000:
        return bytes([(mt << 5) | 26]) + n.to_bytes(4, "big")
    return bytes([(mt << 5) | 27]) + n.to_bytes(8, "big")


def enc(v):
    if v is False:
        return b"\xf4"
    if v is True:
        return b"\xf5"
    if v is None:
        return b"\xf6"
    if isinstance(v, int):
        return _head(0, v) if v >= 0 else _head(1, -1 - v)
    if isinstance(v, (bytes, bytearray)):
        return _head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        b = v.encode("utf-8")
        return _head(3, len(b)) + b
    if isinstance(v, list):
        return _head(4, len(v)) + b"".join(enc(x) for x in v)
    raise TypeError(type(v))


def enc_seq(*items):
    return b"".join(enc(x) for x in items)


def _dec_item(buf, pos):
    if pos >= len(buf):
        raise DecodeError("truncated")
    ib = buf[pos]
    pos += 1
    mt, ai = ib >> 5, ib & 31
    if mt == 7:
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai == 22:
            return None, pos
        raise DecodeError("unsupported simple/float")
    if ai < 24:
        n = ai
    elif ai in (24, 25, 26, 27):
        ln = 1 << (ai - 24)
        if pos + ln > len(buf):
            raise DecodeError("truncated head")
        n = int.from_bytes(buf[pos:pos + ln], "big")
        pos += ln
        if n < (24 if ln == 1 else 1 << (4 * ln)):
            raise DecodeError("non-shortest head")
    else:
        raise DecodeError("indefinite/reserved length")
    if mt == 0:
        return n, pos
    if mt == 1:
        return -1 - n, pos
    if mt in (2, 3):
        if pos + n > len(buf):
            raise DecodeError("truncated string")
        s = bytes(buf[pos:pos + n])
        pos += n
        if mt == 3:
            try:
                return s.decode("utf-8"), pos
            except UnicodeDecodeError:
                raise DecodeError("bad utf-8")
        return s, pos
    if mt == 4:
        out = []
        for _ in range(n):
            x, pos = _dec_item(buf, pos)
            out.append(x)
        return out, pos
    raise DecodeError("unsupported major type %d" % mt)


def dec_seq(buf):
    """Strictly decode a CBOR sequence; also re-encodes and compares."""
    items, pos = [], 0
    while pos < len(buf):
        x, pos = _dec_item(buf, pos)
        items.append(x)
    if enc_seq(*items) != bytes(buf):
        raise DecodeError("not deterministic encoding")
    return items


def is_uint(x):
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


def cid_wire(c):
    """RFC 9528 §3.3.2: a 1-byte string equal to enc(int in -24..23) is sent as that int."""
    if len(c) == 1:
        try:
            v, p = _dec_item(c, 0)
            if p == 1 and isinstance(v, int) and not isinstance(v, bool) and -24 <= v <= 23:
                return v
        except DecodeError:
            pass
    return c


def cid_parse(x):
    if isinstance(x, int) and not isinstance(x, bool):
        if not -24 <= x <= 23:
            raise DecodeError("cid int out of range")
        return enc(x)
    if isinstance(x, bytes):
        if cid_wire(x) is not x:
            raise DecodeError("cid must use integer representation")
        return x
    raise DecodeError("cid type")


# --------------------------------------------------------------------------
# Primitives (§4)
# --------------------------------------------------------------------------

SUITES = {
    1: dict(kem=ML_KEM_512, k=2, ek=800, dk=1632, ct=768, nl=16, aead="ascon"),
    2: dict(kem=ML_KEM_768, k=3, ek=1184, dk=2400, ct=1088, nl=12, aead="gcm"),
    3: dict(kem=ML_KEM_1024, k=4, ek=1568, dk=3168, ct=1568, nl=12, aead="gcm"),
}


def suite_from_lengths(lek, lct):
    for s, p in SUITES.items():
        if p["ek"] == lek and p["ct"] == lct:
            return s
    return None


def F(K, S, X):
    assert len(K) == 32
    h = KMAC256.new(key=K, mac_len=32, custom=b"QKIEv2 " + S.encode("ascii"))
    h.update(X)
    return h.digest()


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def comb_terms(S, keys, ctx):
    return [F(k, S, enc([j + 1] + ctx)) for j, k in enumerate(keys)]


def xor_all(ts):
    out = ts[0]
    for t in ts[1:]:
        out = xor(out, t)
    return out


def coins(esk, sigma, l, b):
    return xor(F(esk[:32], "coin", enc([l, b])), F(sigma, "coin", enc([esk[32:], l, b])))


def coins_rk(esk, sigma_rk, b):
    return xor(F(esk[:32], "coin", enc(["rk", b])), F(sigma_rk, "coin", enc([esk[32:], "rk", b])))


def H(suite, name, *vals):
    return hashlib.sha3_256(enc(["QKIEv2 " + name, suite] + list(vals))).digest()


def aead_enc(suite, k, n, a, p):
    if SUITES[suite]["aead"] == "ascon":
        return ascon.ascon_encrypt(k[:16], n, a, p, "Ascon-AEAD128")
    c = AES.new(k, AES.MODE_GCM, nonce=n, mac_len=16)
    c.update(a)
    ct, tag = c.encrypt_and_digest(p)
    return ct + tag


def aead_dec(suite, k, n, a, c):
    if len(c) < 16:
        return None
    if SUITES[suite]["aead"] == "ascon":
        return ascon.ascon_decrypt(k[:16], n, a, c, "Ascon-AEAD128")
    d = AES.new(k, AES.MODE_GCM, nonce=n, mac_len=16)
    d.update(a)
    try:
        return d.decrypt_and_verify(c[:-16], c[-16:])
    except ValueError:
        return None


def rec_nonce(suite, e, i):
    return e.to_bytes(SUITES[suite]["nl"] - 8, "big") + i.to_bytes(8, "big")


def ek_check(suite, ek):
    """FIPS 203 §7.2 type check + modulus check."""
    p = SUITES[suite]
    if not isinstance(ek, bytes) or len(ek) != p["ek"]:
        return False
    body = ek[:384 * p["k"]]
    for j in range(0, len(body), 3):
        b0, b1, b2 = body[j], body[j + 1], body[j + 2]
        if (b0 | ((b1 & 0x0F) << 8)) >= 3329 or ((b1 >> 4) | (b2 << 4)) >= 3329:
            return False
    return True


def ct_check(suite, ct):
    return isinstance(ct, bytes) and len(ct) == SUITES[suite]["ct"]


def kem_keygen(suite, c64):
    return SUITES[suite]["kem"]._keygen_internal(c64[:32], c64[32:64])


def kem_encaps(suite, ek, m):
    if not ek_check(suite, ek):
        raise ValueError("ek check")
    return SUITES[suite]["kem"]._encaps_internal(ek, m)  # (K, ct)


def kem_decaps(suite, dk, ct):
    if not ct_check(suite, ct):
        raise ValueError("ct check")
    return SUITES[suite]["kem"].decaps(dk, ct)


def TV(s, name, n):
    return hashlib.shake_256(enc(["QKIEv2 TV", s, name])).digest(n)


# --------------------------------------------------------------------------
# Record layer and re-key (§7)
# --------------------------------------------------------------------------

APP, REKEY_EK, REKEY_CT, CLOSE = 0, 1, 2, 3


class Channel:
    """Established-session state of one party (§6.6 'established')."""

    def __init__(self, suite, role, ck0, ck1, my_cid, peer_cid):
        self.suite, self.role = suite, role
        self.ck = {0: ck0, 1: ck1}
        self.e = 0
        self.idx = {0: 0, 1: 0}
        self.dsend = 0 if role == "I" else 1
        self.drecv = 1 - self.dsend
        self.my_cid, self.peer_cid = my_cid, peer_cid
        self.dkp = None            # I during re-key
        self.ekp = None            # public, I during re-key
        self.rekey_pending = False
        self.closed = False
        self.last_rekey_ek_pkt = None   # R: bytes of processed REKEY_EK
        self.last_rekey_ct_pkt = None   # R: stored REKEY_CT bytes
        self.encaps_count = 0
        self.trace = {}

    def snapshot(self):
        return (dict(self.ck), self.e, dict(self.idx), self.dkp, self.rekey_pending, self.closed)

    def send(self, ctype, body):
        d, e, i = self.dsend, self.e, self.idx[self.dsend]
        if i > MAX_U32:
            raise RuntimeError("limit")
        ck = self.ck[d]
        mk = F(ck, "mk", enc([]))
        ck_next = F(ck, "ck", enc([]))
        nonce = rec_nonce(self.suite, e, i)
        ad = enc([d, e, i])
        pt = enc(ctype) + enc(body)
        rc = aead_enc(self.suite, mk, nonce, ad, pt)
        pkt = enc_seq(4, cid_wire(self.peer_cid), e, i, rc)
        pre = "rec.%d.%d.%d." % (d, e, i)
        for k, v in (("ck", ck), ("mk", mk), ("ck_next", ck_next), ("nonce", nonce),
                     ("ad", ad), ("plaintext", pt), ("rc", rc), ("packet", pkt)):
            self.trace[pre + k] = v
        self.ck[d] = ck_next
        self.idx[d] = i + 1
        return pkt

    def _new_roots(self, Kp, ekp, ctp):
        e = self.e
        h = H(self.suite, "RK", e, ekp, ctp)
        self.trace["h"] = h
        for d in (0, 1):
            ckj = self.ck[d]
            self.trace["ck.%d.%d.%d" % (d, e, self.idx[d])] = ckj
            t1 = F(ckj, "rk", enc([1, d, h]))
            t2 = F(Kp, "rk", enc([2, d, h]))
            self.trace["rk.%d.1" % d], self.trace["rk.%d.2" % d] = t1, t2
            self.ck[d] = xor(t1, t2)
            self.trace["ck.%d.%d.0" % (d, e + 1)] = self.ck[d]
        self.e = e + 1
        self.idx = {0: 0, 1: 0}

    def start_rekey(self, esk_p, sigma_rk):
        assert self.role == "I" and self.e < MAX_U32
        c1, c2 = coins_rk(esk_p, sigma_rk, 1), coins_rk(esk_p, sigma_rk, 2)
        self.trace["rk.I.coins.1"], self.trace["rk.I.coins.2"] = c1, c2
        self.ekp, self.dkp = kem_keygen(self.suite, c1 + c2)
        self.trace["ekp"], self.trace["dkp"] = self.ekp, self.dkp
        pkt = self.send(REKEY_EK, self.ekp)
        self.rekey_pending = True
        return pkt

    def receive(self, pkt, rbg=None):
        """Returns (result, reply_packet_or_None, app_body_or_None)."""
        if self.closed:
            return "discard", None, None
        # §7.3 dedup: duplicate of an already processed REKEY_EK -> resend stored REKEY_CT
        if self.role == "R" and self.last_rekey_ek_pkt is not None and pkt == self.last_rekey_ek_pkt:
            return "resend", self.last_rekey_ct_pkt, None
        try:
            it = dec_seq(pkt)
            if len(it) != 5 or it[0] != 4 or not is_uint(it[2]) or not is_uint(it[3]) \
                    or it[2] > MAX_U32 or it[3] > MAX_U32 or not isinstance(it[4], bytes):
                raise DecodeError("record shape")
            C = cid_parse(it[1])
        except DecodeError:
            return "discard", None, None
        if C != self.my_cid:
            return "drop", None, None
        e, i, rc = it[2], it[3], it[4]
        d = self.drecv
        if (e, i) != (self.e, self.idx[d]):
            return "discard", None, None
        ck = self.ck[d]
        mk = F(ck, "mk", enc([]))
        ck_next = F(ck, "ck", enc([]))
        pt = aead_dec(self.suite, mk, rec_nonce(self.suite, e, i), enc([d, e, i]), rc)
        if pt is None:
            del mk, ck_next   # nothing retained
            return "discard", None, None
        self.ck[d] = ck_next
        self.idx[d] = i + 1
        try:
            p = dec_seq(pt)
            if len(p) != 2 or not is_uint(p[0]) or not isinstance(p[1], bytes):
                raise DecodeError("plaintext shape")
        except DecodeError:
            self.closed = True
            return "close", None, None
        ctype, body = p
        if ctype == APP:
            return "accept", None, body
        if ctype == CLOSE and body == b"":
            self.closed = True
            return "accept", None, None
        if ctype == REKEY_EK and self.role == "R":
            if not ek_check(self.suite, body):
                self.closed = True
                return "close", None, None
            esk2 = rbg(64)
            c0 = coins_rk(esk2, self.sigma_rk, 0)
            self.trace["rk.R.coins.0"] = c0
            Kp, ctp = kem_encaps(self.suite, body, c0)
            self.encaps_count += 1
            self.trace["Kp"], self.trace["ctp"] = Kp, ctp
            reply = self.send(REKEY_CT, ctp)
            self._new_roots(Kp, body, ctp)
            self.last_rekey_ek_pkt, self.last_rekey_ct_pkt = bytes(pkt), reply
            return "accept", reply, None
        if ctype == REKEY_CT and self.role == "I" and self.rekey_pending:
            if not ct_check(self.suite, body):
                self.closed = True
                return "close", None, None
            Kp = kem_decaps(self.suite, self.dkp, body)
            self.trace["I.Kp"] = Kp
            self._new_roots(Kp, self.ekp, body)
            self.dkp = self.ekp = None
            self.rekey_pending = False
            return "accept", None, None
        self.closed = True
        return "close", None, None


# --------------------------------------------------------------------------
# Handshake parties (§6)
# --------------------------------------------------------------------------


class Party:
    def __init__(self, suite, kid, ek, dk, sigma, sigma_rk):
        self.suite, self.kid, self.ek, self.dk = suite, kid, ek, dk
        self.sigma, self.sigma_rk = sigma, sigma_rk
        self.trace = {}


class Initiator(Party):
    def start(self, peer_kid, peer_ek, esk, C_I):
        s = self.suite
        assert ek_check(s, peer_ek)  # checked at installation (§5)
        tr = self.trace
        tr["I.esk1"], tr["I.esk2"] = esk[:32], esk[32:]
        ckg1, ckg2 = coins(esk, self.sigma, "kg", 1), coins(esk, self.sigma, "kg", 2)
        ceR = coins(esk, self.sigma, "eR", 0)
        cnI = coins(esk, self.sigma, "nI", 0)
        tr["I.coins.kg.1"], tr["I.coins.kg.2"] = ckg1, ckg2
        tr["I.coins.eR.0"], tr["I.coins.nI.0"] = ceR, cnI
        ek_e, dk_e = kem_keygen(s, ckg1 + ckg2)                     # I2
        K_R, ct_R = kem_encaps(s, peer_ek, ceR)                     # I3
        n_I = cnI                                                   # I4
        TH_1 = H(s, "TH1", peer_kid, peer_ek, ek_e, ct_R)           # I5
        k_1 = F(K_R, "m1", enc([TH_1]))                             # I6
        pt1 = enc(self.kid) + enc(n_I)
        c_1 = aead_enc(s, k_1, bytes(SUITES[s]["nl"]), TH_1, pt1)   # I7
        pkt = enc_seq(1, cid_wire(C_I), ek_e, ct_R, c_1)            # I8
        tr.update(ek_e=ek_e, dk_e=dk_e, K_R=K_R, ct_R=ct_R, n_I=n_I, TH_1=TH_1,
                  k_1=k_1, PLAINTEXT_1=pt1, c_1=c_1, m1_packet=pkt)
        # I9: §6.6 state
        self.st = dict(dk_e=dk_e, K_R=K_R, TH_1=TH_1, c_1=c_1, n_I=n_I, ek_e=ek_e,
                       C_I=C_I, peer_kid=peer_kid)
        return pkt

    def on_m2(self, pkt):
        s, st, tr = self.suite, self.st, self.trace
        try:                                                        # I10
            it = dec_seq(pkt)
            if len(it) != 7 or it[0] != 2:
                raise DecodeError("shape")
            C_I, C_R = cid_parse(it[1]), cid_parse(it[2])
            ct_e, ct_I, n_R, t_2 = it[3:7]
            for x in it[3:7]:
                if not isinstance(x, bytes):
                    raise DecodeError("type")
            if len(n_R) != 32 or len(t_2) != 32 or not ct_check(s, ct_e) or not ct_check(s, ct_I):
                raise DecodeError("length")
        except DecodeError:
            self.st = None
            return "abort:I10", None
        if C_I != st["C_I"]:
            return "drop", None
        K_e = kem_decaps(s, st["dk_e"], ct_e)                       # I11
        K_I = kem_decaps(s, self.dk, ct_I)
        TH_2 = H(s, "TH2", st["TH_1"], st["c_1"], self.kid, self.ek, st["n_I"], ct_e, ct_I, n_R)
        kmt = comb_terms("km", [K_e, st["K_R"], K_I], [TH_2])       # I13
        km = xor_all(kmt)
        tr.update({"I.K_e": K_e, "I.K_I": K_I, "I.TH_2": TH_2, "I.km": km})
        if not hmac.compare_digest(F(km, "mac", enc(["R", TH_2])), t_2):
            self.st = None
            return "abort:I13", None
        TH_3 = H(s, "TH3", TH_2, t_2)                               # I14
        t_3 = F(km, "mac", enc(["I", TH_3]))
        K = xor_all(comb_terms("sk", [K_e, st["K_R"], K_I], [TH_3]))
        ck0, ck1 = F(K, "ck", enc([0])), F(K, "ck", enc([1]))       # I15
        m3 = enc_seq(3, cid_wire(C_R), t_3)
        tr.update({"I.TH_3": TH_3, "t_3": t_3, "I.K": K, "m3_packet": m3,
                   "I.ck.0.0.0": ck0, "I.ck.1.0.0": ck1})
        self.st = None                                              # I16
        self.chan = Channel(s, "I", ck0, ck1, st["C_I"], C_R)
        self.chan.sigma_rk = self.sigma_rk
        self.pid = (st["peer_kid"], s)
        return "accept", m3


class Responder(Party):
    def __init__(self, *a, directory):
        super().__init__(*a)
        self.directory = directory   # {(kid, suite): ek}
        self.encaps_count = 0

    def on_m1(self, pkt, rbg, C_R):
        """Returns (result, reply_packet_or_None)."""
        tr = self.trace
        try:                                                        # R1
            it = dec_seq(pkt)
            if len(it) != 5 or it[0] != 1:
                raise DecodeError("shape")
            C_I = cid_parse(it[1])
            ek_e, ct_R, c_1 = it[2:5]
            for x in it[2:5]:
                if not isinstance(x, bytes):
                    raise DecodeError("type")
        except DecodeError:
            return "drop:R1", None
        s = suite_from_lengths(len(ek_e), len(ct_R))
        if s is None or s != self.suite or not 52 <= len(c_1) <= 67:
            return "drop:R1", None
        if not ek_check(s, ek_e):                                   # R2
            return "abort:R2", None
        K_R = kem_decaps(s, self.dk, ct_R)                          # R3
        tr["R.K_R"] = K_R
        TH_1 = H(s, "TH1", self.kid, self.ek, ek_e, ct_R)           # R4
        k_1 = F(K_R, "m1", enc([TH_1]))
        pt1 = aead_dec(s, k_1, bytes(SUITES[s]["nl"]), TH_1, c_1)   # R5
        if pt1 is None:
            return "abort:R5", None
        try:
            p = dec_seq(pt1)
            if len(p) != 2 or not isinstance(p[0], bytes) or not isinstance(p[1], bytes) \
                    or not 1 <= len(p[0]) <= 16 or len(p[1]) != 32:
                raise DecodeError("pt1")
        except DecodeError:
            return "abort:R5", None
        kid_I, n_I = p
        ek_I = self.directory.get((kid_I, s))                       # R6
        if ek_I is None:
            return "abort:R6", enc_seq(5, cid_wire(C_I), 3, True)
        esk = rbg(64)                                               # R7
        ceE = coins(esk, self.sigma, "eE", 0)
        ceI = coins(esk, self.sigma, "eI", 0)
        cnR = coins(esk, self.sigma, "nR", 0)
        tr["R.coins.eE.0"], tr["R.coins.eI.0"], tr["R.coins.nR.0"] = ceE, ceI, cnR
        K_e, ct_e = kem_encaps(s, ek_e, ceE)                        # R8
        K_I, ct_I = kem_encaps(s, ek_I, ceI)                        # R9
        self.encaps_count += 2
        n_R = cnR                                                   # R10
        TH_2 = H(s, "TH2", TH_1, c_1, kid_I, ek_I, n_I, ct_e, ct_I, n_R)
        kmt = comb_terms("km", [K_e, K_R, K_I], [TH_2])             # R12
        km = xor_all(kmt)
        t_2 = F(km, "mac", enc(["R", TH_2]))                        # R13
        TH_3 = H(s, "TH3", TH_2, t_2)                               # R14
        skt = comb_terms("sk", [K_e, K_R, K_I], [TH_3])             # R15
        K = xor_all(skt)
        m2 = enc_seq(2, cid_wire(C_I), cid_wire(C_R), ct_e, ct_I, n_R, t_2)  # R17
        tr.update({"K_e": K_e, "ct_e": ct_e, "K_I": K_I, "ct_I": ct_I, "n_R": n_R,
                   "TH_2": TH_2, "km.1": kmt[0], "km.2": kmt[1], "km.3": kmt[2], "km": km,
                   "t_2": t_2, "TH_3": TH_3, "sk.1": skt[0], "sk.2": skt[1], "sk.3": skt[2],
                   "K": K, "m2_packet": m2, "R.TH_1": TH_1, "R.k_1": k_1})
        self.st = dict(km=km, K=K, TH_3=TH_3, C_I=C_I, C_R=C_R, kid_I=kid_I)  # R16
        return "ok", m2

    def on_m3(self, pkt):
        st = self.st
        try:                                                        # R18
            it = dec_seq(pkt)
            if len(it) != 3 or it[0] != 3 or not isinstance(it[2], bytes) or len(it[2]) != 32:
                raise DecodeError("shape")
            C_R = cid_parse(it[1])
        except DecodeError:
            self.st = None
            return "abort:R18"
        if C_R != st["C_R"]:
            return "drop"
        if not hmac.compare_digest(F(st["km"], "mac", enc(["I", st["TH_3"]])), it[2]):
            self.st = None
            return "abort:R18"
        ck0, ck1 = F(st["K"], "ck", enc([0])), F(st["K"], "ck", enc([1]))  # R19
        self.trace["R.ck.0.0.0"], self.trace["R.ck.1.0.0"] = ck0, ck1
        self.chan = Channel(self.suite, "R", ck0, ck1, st["C_R"], st["C_I"])
        self.chan.sigma_rk = self.sigma_rk
        self.pid = (st["kid_I"], self.suite)
        self.st = None
        return "accept"


# --------------------------------------------------------------------------
# Test-vector driver (§13, SCHEMA.md)
# --------------------------------------------------------------------------

KID_I, KID_R, C_I, C_R = b"\x01", b"\x02", b"\x0b", b"\x0c"


def hx(d):
    return {k: (v.hex() if isinstance(v, (bytes, bytearray)) else v) for k, v in d.items()}


class Fixed:
    """Test RBG returning predetermined seeds in order."""

    def __init__(self, *vals):
        self.vals = list(vals)

    def __call__(self, n):
        v = self.vals.pop(0)
        assert len(v) == n
        return v


def static(s, who):
    dz = TV(s, who + ".dz", 64)
    ek, dk = SUITES[s]["kem"]._keygen_internal(dz[:32], dz[32:])
    return dz, ek, dk


def make_parties(s, kid_I=KID_I):
    _, ekI, dkI = static(s, "I")
    _, ekR, dkR = static(s, "R")
    I = Initiator(s, kid_I, ekI, dkI, TV(s, "I.sigma", 32), TV(s, "I.sigma_rk", 32))
    R = Responder(s, KID_R, ekR, dkR, TV(s, "R.sigma", 32), TV(s, "R.sigma_rk", 32),
                  directory={(KID_I, s): ekI})
    return I, R, ekI, ekR


def handshake(s):
    I, R, ekI, ekR = make_parties(s)
    m1 = I.start(KID_R, ekR, TV(s, "I.esk", 64), C_I)
    r1, m2 = R.on_m1(m1, Fixed(TV(s, "R.esk", 64)), C_R)
    r2, m3 = I.on_m2(m2)
    r3 = R.on_m3(m3)
    return I, R, (r1, r2, r3)


def app(d, e, i):
    return ("QKIEv2 d=%d e=%d i=%d" % (d, e, i)).encode("ascii")


def run_records(I, R, order, e=0):
    res = {}
    for d, i in order:
        snd, rcv = (I.chan, R.chan) if d == 0 else (R.chan, I.chan)
        pkt = snd.send(APP, app(d, e, i))
        r, _, body = rcv.receive(pkt)
        res["rec.%d.%d.%d" % (d, e, i)] = r if body == app(d, e, i) else "bad"
    return res


def rec_fields(I, R, keys):
    out = {}
    for d, e, i in keys:
        src = I.chan.trace if d == 0 else R.chan.trace
        pre = "rec.%d.%d.%d." % (d, e, i)
        out.update({k: v for k, v in src.items() if k.startswith(pre)})
    return out


def flip_last(b):
    return b[:-1] + bytes([b[-1] ^ 1])


def gen_suite(s):
    p = SUITES[s]
    vec = []

    # ---------------- TV-s.1
    I, R, (r1, r2, r3) = handshake(s)
    _, ekI, dkI = static(s, "I")
    _, ekR, dkR = static(s, "R")
    f = {}
    for n, ln in (("I.dz", 64), ("R.dz", 64), ("I.sigma", 32), ("I.sigma_rk", 32), ("R.sigma", 32),
                  ("R.sigma_rk", 32), ("I.esk", 64), ("R.esk", 64)):
        f["in." + n] = TV(s, n, ln)
    f.update({"I.ek": ekI, "I.dk": dkI, "R.ek": ekR, "R.dk": dkR})
    for k in ("I.esk1", "I.esk2", "I.coins.kg.1", "I.coins.kg.2", "I.coins.eR.0", "I.coins.nI.0",
              "ek_e", "dk_e", "K_R", "ct_R", "n_I", "TH_1", "k_1", "PLAINTEXT_1", "c_1", "m1_packet",
              "t_3", "m3_packet"):
        f[k] = I.trace[k]
    for k in ("R.coins.eE.0", "R.coins.eI.0", "R.coins.nR.0", "K_e", "ct_e", "K_I", "ct_I", "n_R",
              "TH_2", "km.1", "km.2", "km.3", "km", "t_2", "TH_3", "sk.1", "sk.2", "sk.3", "K",
              "m2_packet"):
        f[k] = R.trace[k]
    f["ck.0.0.0"], f["ck.1.0.0"] = I.trace["I.ck.0.0.0"], I.trace["I.ck.1.0.0"]
    roots_eq = (I.chan.ck == R.chan.ck and I.trace["I.K"] == R.trace["K"]
                and I.trace["I.km"] == R.trace["km"] and R.trace["R.K_R"] == I.trace["K_R"])
    # self-consistency checks (not KAT results)
    assert len(f["ek_e"]) == p["ek"] and len(f["dk_e"]) == p["dk"] and len(f["ct_R"]) == p["ct"]
    vec.append({"id": "TV-%d.1" % s, "fields": hx(f),
                "results": {"R.m1": r1, "I.m2": r2, "R.m3": r3, "roots_equal": roots_eq}})
    tv1 = dict(f)

    # ---------------- TV-s.2
    order = [(0, 0), (1, 0), (0, 1), (1, 1), (0, 2), (1, 2)]
    res2 = run_records(I, R, order)
    vec.append({"id": "TV-%d.2" % s, "fields": hx(rec_fields(I, R, [(d, 0, i) for d, i in order])),
                "results": res2})

    # ---------------- TV-s.6a (after TV-s.2)
    snap = R.chan.snapshot()
    r6a, _, _ = R.chan.receive(I.chan.trace["rec.0.0.1.packet"])
    six_a = {"R": r6a, "state_unchanged": R.chan.snapshot() == snap}

    # ---------------- TV-s.3
    f3 = {"in.I.esk.rk1": TV(s, "I.esk.rk1", 64), "in.R.esk.rk1": TV(s, "R.esk.rk1", 64)}
    res3 = {}
    ek_pkt = I.chan.start_rekey(TV(s, "I.esk.rk1", 64), I.sigma_rk)
    rr, ct_pkt, _ = R.chan.receive(ek_pkt, Fixed(TV(s, "R.esk.rk1", 64)))
    res3["rec.0.0.3"] = rr
    ri, _, _ = I.chan.receive(ct_pkt)
    res3["rec.1.0.3"] = ri
    res3["roots_equal"] = I.chan.ck == R.chan.ck and I.chan.e == R.chan.e == 1
    res3.update(run_records(I, R, [(0, 0), (1, 0)], e=1))
    it, rt = I.chan.trace, R.chan.trace
    f3.update({"rk.I.coins.1": it["rk.I.coins.1"], "rk.I.coins.2": it["rk.I.coins.2"],
               "rk.R.coins.0": rt["rk.R.coins.0"], "ekp": it["ekp"], "dkp": it["dkp"],
               "Kp": rt["Kp"], "ctp": rt["ctp"], "h": rt["h"]})
    assert it["I.Kp"] == rt["Kp"] and it["h"] == rt["h"]
    for k in ("ck.0.0.4", "ck.1.0.4", "rk.0.1", "rk.0.2", "ck.0.1.0", "rk.1.1", "rk.1.2", "ck.1.1.0"):
        assert it[k] == rt[k], k
        f3[k] = rt[k]
    f3.update(rec_fields(I, R, [(0, 0, 3), (1, 0, 3), (0, 1, 0), (1, 1, 0)]))
    vec.append({"id": "TV-%d.3" % s, "fields": hx(f3), "results": res3})

    # ---------------- TV-s.6d (in TV-s.3: duplicate REKEY_EK)
    n_enc = R.chan.encaps_count
    rd, again, _ = R.chan.receive(ek_pkt, Fixed())
    six_d = {"resend_identical": rd == "resend" and again == ct_pkt,
             "second_encaps": R.chan.encaps_count != n_enc}
    rec_0_0 = {i: I.chan.trace["rec.0.0.%d.packet" % i] for i in range(3)}

    # ---------------- TV-s.4 / 4b: self-session reflection
    for case in ("4", "4b"):
        Iself = Initiator(s, KID_I, ekI, dkI, TV(s, "I.sigma", 32), TV(s, "I.sigma_rk", 32))
        m1 = Iself.start(KID_I, ekI, TV(s, "I.esk", 64), C_I)
        # adversary: parses public m1, knows the trace-recorded transcript inputs
        a = dec_seq(m1)
        ek_e, ct_R = a[2], a[3]
        K_e, ct_e = SUITES[s]["kem"]._encaps_internal(ek_e, TV(s, "A.m", 32))
        ct_I, n_R = ct_R, TV(s, "A.nR", 32)
        t = Iself.trace
        TH_2 = H(s, "TH2", t["TH_1"], t["c_1"], KID_I, ekI, t["n_I"], ct_e, ct_I, n_R)
        if case == "4":
            kmb = F(K_e, "km", enc([1, TH_2]))
        else:
            kmb = F(K_e, "km", enc([TH_2]))
        t2 = F(kmb, "mac", enc(["R", TH_2]))
        m2 = enc_seq(2, cid_wire(C_I), cid_wire(C_R), ct_e, ct_I, n_R, t2)
        r, _ = Iself.on_m2(m2)
        assert t["I.TH_2"] == TH_2 and t["I.K_e"] == K_e
        if case == "4":
            f4 = {"TH_1": t["TH_1"], "c_1": t["c_1"], "m1_packet": m1, "ct_R": ct_R, "K_R": t["K_R"],
                  "ct_e": ct_e, "K_e": K_e, "ct_I": ct_I, "K_I": t["I.K_I"], "n_R": n_R,
                  "TH_2": TH_2, "km": t["I.km"], "km_bad": kmb, "t_2": t2, "m2_packet": m2}
            vec.append({"id": "TV-%d.4" % s, "fields": hx(f4),
                        "results": {"I.m2": r, "K_R_eq_K_I": t["K_R"] == t["I.K_I"]}})
        else:
            vec.append({"id": "TV-%d.4b" % s, "fields": hx({"km_bad2": kmb, "t_2b": t2, "m2_packet_b": m2}),
                        "results": {"I.m2": r}})

    def fresh_R():
        _, R2, _, _ = make_parties(s)
        return R2

    def fresh_I_after_m1():
        I2, _, _, ekR2 = make_parties(s)
        I2.start(KID_R, ekR2, TV(s, "I.esk", 64), C_I)
        return I2

    rbgR = lambda: Fixed(TV(s, "R.esk", 64))
    m1, m2 = tv1["m1_packet"], tv1["m2_packet"]

    # 5a
    mod = flip_last(m1)
    r, _ = fresh_R().on_m1(mod, rbgR(), C_R)
    vec.append({"id": "TV-%d.5a" % s, "fields": hx({"m1_packet_mod": mod}), "results": {"R.m1": r}})
    # 5b
    mod = flip_last(m2)
    r, _ = fresh_I_after_m1().on_m2(mod)
    vec.append({"id": "TV-%d.5b" % s, "fields": hx({"m2_packet_mod": mod}), "results": {"I.m2": r}})
    # 5c
    eke = bytearray(tv1["ek_e"])
    eke[0] = 0x01
    eke[1] = (eke[1] & 0xF0) | 0x0D
    mod = enc_seq(1, cid_wire(C_I), bytes(eke), tv1["ct_R"], tv1["c_1"])
    r, _ = fresh_R().on_m1(mod, rbgR(), C_R)
    vec.append({"id": "TV-%d.5c" % s, "fields": hx({"m1_packet_mod": mod}), "results": {"R.m1": r}})
    # 5d
    hdr = enc(tv1["ek_e"])
    hl = len(hdr) - len(tv1["ek_e"])
    pre = enc_seq(1, cid_wire(C_I))
    assert m1.startswith(pre + hdr)
    mod = pre + b"\x5a" + len(tv1["ek_e"]).to_bytes(4, "big") + m1[len(pre) + hl:]
    r, _ = fresh_R().on_m1(mod, rbgR(), C_R)
    vec.append({"id": "TV-%d.5d" % s, "fields": hx({"m1_packet_mod": mod}), "results": {"R.m1": r}})
    # 5e
    I9, R9, _, ekR9 = make_parties(s, kid_I=b"\x09")
    m1e = I9.start(KID_R, ekR9, TV(s, "I.esk", 64), C_I)
    r, err = R9.on_m1(m1e, rbgR(), C_R)
    vec.append({"id": "TV-%d.5e" % s,
                "fields": hx({"c_1": I9.trace["c_1"], "m1_packet": m1e, "err_packet": err}),
                "results": {"R.m1": r}})
    # 5f
    ctm = TV(s, "A.ctR", len(tv1["ct_R"]))
    mod = enc_seq(1, cid_wire(C_I), tv1["ek_e"], ctm, tv1["c_1"])
    R5f = fresh_R()
    r, _ = R5f.on_m1(mod, rbgR(), C_R)
    vec.append({"id": "TV-%d.5f" % s,
                "fields": hx({"ct_R_mod": ctm, "K_R_rej": R5f.trace["R.K_R"], "m1_packet_mod": mod}),
                "results": {"R.m1": r}})

    # 6a
    vec.append({"id": "TV-%d.6a" % s, "fields": {}, "results": six_a})
    # 6b
    _, Rb, res = handshake(s)
    assert res == ("ok", "accept", "accept")
    s1 = Rb.chan.receive(rec_0_0[1])[0]
    s2 = Rb.chan.receive(rec_0_0[0])[0]
    s3 = Rb.chan.receive(rec_0_0[1])[0]
    vec.append({"id": "TV-%d.6b" % s, "fields": {}, "results": {"step1": s1, "step2": s2, "step3": s3}})
    # 6c
    _, Rc, res = handshake(s)
    forged = flip_last(rec_0_0[0])
    snap = Rc.chan.snapshot()
    c1 = Rc.chan.receive(forged)[0]
    assert Rc.chan.snapshot() == snap
    c2 = Rc.chan.receive(rec_0_0[0])[0]
    vec.append({"id": "TV-%d.6c" % s, "fields": hx({"packet_forged": forged}),
                "results": {"step1": c1, "step2": c2}})
    # 6d
    vec.append({"id": "TV-%d.6d" % s, "fields": {}, "results": six_d})
    return {"format": "kira-kat-v1", "suite": s, "vectors": vec}


def main():
    global ascon
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--ascon", default=os.environ.get("KIRA_ASCON_DIR"),
                    help="directory containing pyascon's ascon.py")
    a = ap.parse_args()
    if a.ascon:
        sys.path.insert(0, a.ascon)
    if not a.ascon:
        venv_asc = os.path.join(sys.prefix, "pyascon")
        if os.path.isfile(os.path.join(venv_asc, "ascon.py")):
            sys.path.insert(0, venv_asc)
    import ascon as _a
    ascon = _a
    os.makedirs(a.out, exist_ok=True)
    for s in (1, 2, 3):
        with open(os.path.join(a.out, "suite%d.json" % s), "w") as fh:
            json.dump(gen_suite(s), fh, indent=1)
            fh.write("\n")


if __name__ == "__main__":
    main()
