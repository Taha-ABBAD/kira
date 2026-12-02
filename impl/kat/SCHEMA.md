# KIRA known-answer vectors: file schema

Normative source: `../../docs/specification.md`, §4, §6, §7, §13

Two implementations produce these files independently: the C11 reference (`../tools/kira_tvgen`) and the Python cross-check (`../xcheck/kira_ref.py`). `../xcheck/compare.py` compares them field by field. This file only fixes **names and order of operations**; every value is defined by the specification.

## 1. File

One file per suite, `suite<s>.json`, `s ∈ {1, 2, 3}`:

```json
{ "format": "kira-kat-v1", "suite": 1,
  "vectors": [ { "id": "TV-1.1", "fields": { "name": "hex", ... }, "results": { "name": "string or bool", ... } }, ... ] }
```

Hex is lowercase without prefix. Field order does not matter. Each vector id is `TV-<s>.<case>` with case ∈ `1, 2, 3, 4, 4b, 5a, 5b, 5c, 5d, 5e, 5f, 6a, 6b, 6c, 6d` (`4b` is the spec's TV-s.4′).

## 2. Inputs (spec §13.1)

`TV(s, name, n) = SHAKE256(enc(["QKIEv2 TV", s, name]), 8n)`, with `enc` deterministic CBOR, `s` an unsigned integer and `name` a text string. Identifiers: `kid_I = h'01'`, `kid_R = h'02'`, `C_I = h'0b'` (wire: integer 11), `C_R = h'0c'` (wire: integer 12). Static keys: `ML-KEM.KeyGen_internal(d = TV(s,"I.dz",64)[0:32], z = TV(s,"I.dz",64)[32:64])`, same for `"R.dz"`.

## 3. Vectors and field names

Notation for records: `rec.<d>.<e>.<i>.<x>` with `d` = 0 (I→R) or 1 (R→I). Chain keys: `ck.<d>.<e>.<i>` is $ck^d_{e,i}$. APP payload of record `(d, e, i)`: ASCII `"QKIEv2 d=<d> e=<e> i=<i>"` (decimal, no padding), `ctype = 0`. Record fields: `ck` (key used to derive), `mk`, `ck_next`, `nonce`, `ad`, `plaintext` (`enc(ctype) || enc(body)`), `rc`, `packet`. Record packets go to the recipient's connection identifier: `C_R` for `d = 0`, `C_I` for `d = 1`.

### TV-s.1 nominal handshake

- **fields:** `in.I.dz`, `in.R.dz`, `in.I.sigma`, `in.I.sigma_rk`, `in.R.sigma`, `in.R.sigma_rk`, `in.I.esk`, `in.R.esk` (all `TV(s, <name without "in.">, n)`: dz 64, sigma 32, esk 64); `I.ek`, `I.dk`, `R.ek`, `R.dk`; `I.esk1`, `I.esk2`; `I.coins.kg.1`, `I.coins.kg.2`, `I.coins.eR.0`, `I.coins.nI.0`; `ek_e`, `dk_e`, `K_R`, `ct_R`, `n_I`, `TH_1`, `k_1`, `PLAINTEXT_1`, `c_1`, `m1_packet`; `R.coins.eE.0`, `R.coins.eI.0`, `R.coins.nR.0`; `K_e`, `ct_e`, `K_I`, `ct_I`, `n_R`, `TH_2`, `km.1`, `km.2`, `km.3`, `km`, `t_2`, `TH_3`, `sk.1`, `sk.2`, `sk.3`, `K`, `m2_packet`, `t_3`, `m3_packet`, `ck.0.0.0`, `ck.1.0.0`.
- `coins.<l>.<b>` is the full value `coins(esk, l, b)` (spec §4.3); `km.<j>` and `sk.<j>` are the individual combiner terms; `dk_e` is the ML-KEM decapsulation key bytes.
- **results:** `R.m1 = "ok"`, `I.m2 = "accept"`, `R.m3 = "accept"`, `roots_equal = true`.

### TV-s.2 epoch-0 records (continues TV-s.1)

- Order: (0,0,0), (1,0,0), (0,0,1), (1,0,1), (0,0,2), (1,0,2).
- **fields:** all record fields of the six records.
- **results:** `rec.<d>.0.<i> = "accept"` for each.

### TV-s.3 re-key (continues TV-s.2)

- I: `esk' = TV(s, "I.esk.rk1", 64)`, coins `coins_rk(esk', 1) || coins_rk(esk', 2)` → `(ekp, dkp)`; sends REKEY_EK (ctype 1, body `ekp`) as record (0,0,3). R: `esk'' = TV(s, "R.esk.rk1", 64)`, `coins_rk(esk'', 0)` → `(Kp, ctp) = Encaps(ekp; ·)`; sends REKEY_CT (ctype 2, body `ctp`) as record (1,0,3); then both new roots; I processes (1,0,3) and computes the roots. Then I sends APP (0,1,0), R sends APP (1,1,0).
- **fields:** `in.I.esk.rk1`, `in.R.esk.rk1`, `rk.I.coins.1`, `rk.I.coins.2`, `rk.R.coins.0`, `ekp`, `dkp`, `Kp`, `ctp`, `h`, `ck.0.0.4`, `ck.1.0.4`, `rk.0.1`, `rk.0.2`, `ck.0.1.0`, `rk.1.1`, `rk.1.2`, `ck.1.1.0`; record fields of (0,0,3), (1,0,3), (0,1,0), (1,1,0).
- `rk.<d>.1 = F(ck.<d>.0.4, "rk", enc([1, d, h]))`, `rk.<d>.2 = F(Kp, "rk", enc([2, d, h]))`, `h = H("RK", 0, ekp, ctp)`.
- **results:** `roots_equal = true`, and `"accept"` for each of the four records.

### TV-s.4 self-session reflection

- I (identity `kid_I = h'01'`, static key `I.ek/I.dk`, `esk = TV(s,"I.esk",64)`) starts a session with peer `kid_R = h'01'`, `ek_R = I.ek`. The adversary answers with `ct_e, K_e = ML-KEM.Encaps_internal(ek_e, TV(s,"A.m",32))`, `ct_I = ct_R`, `n_R = TV(s,"A.nR",32)`, `t_2 = F(km_bad, "mac", enc(["R", TH_2]))`, `km_bad = F(K_e, "km", enc([1, TH_2]))`, packet `(2, C_I, C_R, ct_e, ct_I, n_R, t_2)`.
- **fields:** `TH_1`, `c_1`, `m1_packet`, `ct_R`, `K_R`, `ct_e`, `K_e`, `ct_I`, `K_I` (initiator's decapsulation of `ct_I`), `n_R`, `TH_2`, `km` (initiator's real value), `km_bad`, `t_2`, `m2_packet`.
- **results:** `I.m2 = "abort:I13"`, `K_R_eq_K_I = true`.

### TV-s.4b (spec TV-s.4′)

- As TV-s.4 with `km_bad2 = F(K_e, "km", enc([TH_2]))`, `t_2b = F(km_bad2, "mac", enc(["R", TH_2]))`.
- **fields:** `km_bad2`, `t_2b`, `m2_packet_b`. **results:** `I.m2 = "abort:I13"`.

### TV-s.5a … 5f handshake negatives (each from TV-s.1 inputs)

|Case|Modification|fields|results|
|---|---|---|---|
|5a|`m1_packet` with last byte XOR 0x01|`m1_packet_mod`|`R.m1 = "abort:R5"`|
|5b|`m2_packet` with last byte XOR 0x01, delivered to I|`m2_packet_mod`|`I.m2 = "abort:I13"`|
|5c|in `ek_e`, set coefficient 0 to 3329: `ek_e[0] = 0x01`, `ek_e[1] = (ek_e[1] & 0xF0) | 0x0D`; re-encode `m1_packet` with the other fields unchanged|`m1_packet_mod`|`R.m1 = "abort:R2"`|
|5d|`m1_packet` with the `ek_e` byte-string header replaced by `0x5a` and a 4-byte big-endian length|`m1_packet_mod`|`R.m1 = "drop:R1"`|
|5e|initiator uses `kid_I = h'09'` (same static key and `esk`)|`c_1`, `m1_packet`, `err_packet` (`(5, C_I, 3, true)`)|`R.m1 = "abort:R6"`|
|5f|`ct_R` replaced by `TV(s, "A.ctR", |ct_R|)` in `m1_packet`|`ct_R_mod`, `K_R_rej` (responder's decapsulation output), `m1_packet_mod`|`R.m1 = "abort:R5"`|

### TV-s.6a … 6d record-layer negatives

|Case|Setup|fields|results|
|---|---|---|---|
|6a|after TV-s.2, deliver `rec.0.0.1.packet` again to R|—|`R = "discard"`, `state_unchanged = true`|
|6b|fresh TV-s.1 session; I's records (0,0,0), (0,0,1) of TV-s.2 delivered as (0,0,1), (0,0,0), (0,0,1)|—|`step1 = "discard"`, `step2 = "accept"`, `step3 = "accept"`|
|6c|fresh TV-s.1 session; `rec.0.0.0.packet` with last byte XOR 0x01, then the genuine packet|`packet_forged`|`step1 = "discard"`, `step2 = "accept"`|
|6d|in TV-s.3, deliver `rec.0.0.3.packet` to R a second time after it was processed|—|`resend_identical = true`, `second_encaps = false`|
