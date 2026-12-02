# KIRA protocol specification

This document specifies the wire format, cipher suites, key derivation, state machines and test vectors of KIRA as implemented in `impl/`. The analyzed protocol and its security results are in the paper: T. Abbad, I. Kertiou and M. Kara, "KIRA: Signature-Free Post-Quantum Key Establishment with Per-Message Keys for Constrained IoT Links", AIAP 2026 (referred to below as "the paper"). The cryptographic content of this document is the protocol of the paper's Fig. 1 and Eqs. (1)–(2); this document adds the byte-level encoding around it.

The keywords MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are requirements on implementations when written in capitals.

## 1. Scope and relation to the paper

### 1.1 Scope

- **In scope:** the three-message handshake, the per-direction KMAC ratchet with in-channel re-key, the record layer, error packets, three cipher suites, the transport requirements, and the test-vector set.
- **Not in scope:** credential issuance and certificate formats (keys are pre-provisioned), external authorization data (EAD), application key exporters, 0-RTT data, responder-initiated re-key and out-of-order record delivery.

### 1.2 Correspondence with the paper's notation

|Paper (Fig. 1, Eqs. (1)–(2))|This specification|
|---|---|
|$ID_P$|the pair `(kid, suite)`; `kid` is a byte string of 1–16 bytes (§5)|
|$ek_P, dk_P$|static ML-KEM key pair of the suite (§5)|
|$\sigma_P$, $\sigma^{rk}_P$|32-byte hardening seeds `sigma`, `sigma_rk` (§5)|
|$esk = (esk^1, esk^2)$|64-byte session seed `esk = esk1 \|\| esk2` (§4.3)|
|$F(K, x)$|`F(K, S, X)` = KMAC256 with label `S` and context `X` (§4.1); Table 4.1 maps each string $x$ of the paper to one `(S, X)`|
|$\mathsf{Comb}(K_1,\dots,K_m; x)$, Eq. (1)|`Comb` with the position index $\langle j \rangle$ as the first element of `X` (§4.2)|
|$\mathsf{coins}_P(esk, \ell)$, Eq. (2)|`coins` and `coins_rk` (§4.3)|
|$H$|SHA3-256 over a labeled deterministic-CBOR array (§4.4)|
|$\mathsf{Mac}(k, m) = F(k, m)$|`F(km, "mac", …)`, 32-byte tags (§4.5)|
|$K_e, K_R, K_I$; $ct_e, ct_R, ct_I$; $n_I, n_R$|same names (§6)|
|$TH_1, TH_2, TH_3$, $k_1$, $c_1$, $km$, $t_2$, $t_3$, $K$|`TH_1`, `TH_2`, `TH_3`, `k_1`, `c_1`, `km`, `t_2`, `t_3`, `K` (§6)|
|$m_1 = (ek_e, ct_R, c_1)$, $m_2 = (ct_e, ct_I, n_R, t_2)$, $m_3 = t_3$|`message_1`, `message_2`, `message_3` (§6.1), field for field|
|$ck^d_{e,i}$, $mk^d_{e,i}$|chain and message keys (§7)|
|$ek', ct', K'$|re-key encapsulation key, ciphertext and shared secret (§7.3)|

### 1.3 Additions around the protocol of Fig. 1

The following items are outside the cryptographic messages of Fig. 1.

|Addition|Where|Purpose|
|---|---|---|
|Packet envelope: packet type and connection identifiers `C_I`, `C_R`|§6.1|Routing data only; not in any hash, key or session identifier.|
|Strict deterministic decoding|§2.2|Message bytes and parsed values determine each other, so a session identifier over bytes and transcript hashes over values cannot diverge.|
|Suite identifier and a text label in every hash input|§4.4|A fixed prefix per hash type.|
|Content-type value inside record plaintexts|§7.2|Distinguishes application, re-key and close records.|
|Error packets|§9|Unauthenticated; carry no secret-dependent data and only cause aborts.|
|Retransmission of identical packet bytes|§10|A retransmitted packet equals a replay of an already sent message.|
|`CLOSE` record|§7.5|Ends a session.|

### 1.4 Relation to EDHOC-IKR

KIRA reuses the message structure of the KEM-based IKR method for EDHOC [1], [2] and the EDHOC conventions of [3], but it is **not** an EDHOC method and does not interoperate with EDHOC at the byte level. The key schedule is the one of the paper (Eqs. (1)–(2)), not EDHOC's extract-and-expand chain.

|Aspect|draft-pocero-authkem-ikr-edhoc-03 [1]|KIRA|
|---|---|---|
|`message_1`|`(pk_eph, ct_R, CIPHERTEXT_1)` (§4.1.1)|`(ek_e, ct_R, c_1)`, same order|
|First plaintext|`(METHOD, SUITES_I, ID_CRED_I, C_I, ? EAD_1)` (§4.1.2)|`(kid_I, n_I)`; suite implied by the responder credential and object lengths (§3); `C_I` in the envelope; no EAD|
|`message_2`|`(ct_eph, ct_I, CIPHERTEXT_2)`, with `C_R`, `ID_CRED_R`, `MAC_2` encrypted (§4.2)|`(ct_e, ct_I, n_R, t_2)` in clear; `C_R` in the envelope; `ID_R` is known to the initiator in advance|
|`message_3`|`(CIPHERTEXT_3)` carrying `MAC_3` (§4.3.1)|`(t_3)` in clear|
|`message_4`|optional (§4.4)|none|
|Key schedule|EDHOC_Extract / EDHOC_KDF chain (§3)|KMAC256 XOR combiner, hardened coins (§4)|
|Error message|`(ERR_CODE, ERR_INFO)` [3, §6]|same pair inside an error packet; codes 1 and 3 reused (§9)|
|Encoding|deterministic CBOR, CBOR sequences|same [4], [5]|
|Connection identifiers|byte strings with the one-byte integer representation [3, §3.3.2]|same representation|

Note for anyone aligning with the draft: it defines `TH_1 = H(pk_eph, ct_R)` in §4.1.2 but `TH_1 = H(pk_eph, ct_I)` in §3.1.2, and gives the method value 5 in §2.1.2.1 but suggests 7 in §5.1.

## 2. Conventions and encoding

### 2.1 Notation

- Byte strings; `a || b` is concatenation; `x[i:j]` is bytes `i` to `j−1`; `0^n` is `n` zero bytes.
- `enc(v)`: the core deterministic CBOR encoding of `v` [4, §4.2.1]. Arrays are written `[a, b, …]`; text strings in double quotes are CBOR text strings (major type 3); `h'…'` is a byte string.
- `BE_n(x)`: the unsigned integer `x` as an `n`-byte big-endian string.
- Direction `d`: `0` for initiator→responder (→), `1` for responder→initiator (←).
- Packets and messages are CBOR sequences [5], written in the CDDL-style notation of [3].

### 2.2 Strict decoding (MUST)

A receiver MUST reject a packet unless:
1. it is a well-formed CBOR sequence in the core deterministic encoding (shortest-form integers and lengths, no indefinite lengths) with exactly the items its packet type defines and no trailing bytes;
2. every item has the type and, where fixed, the length this document gives (§6.1, §7.2);
3. every connection identifier uses the representation of [3, §3.3.2] (a one-byte string that equals the encoding of an integer in −24…23 is sent as that integer).

Consequence: every accepted message has exactly one encoding, so the session identifier can be defined over message bytes and transcript hashes over parsed values without the two diverging (§1.3).

### 2.3 Integer limits

Epoch numbers `e` and record indices `i` are unsigned integers with `0 ≤ e, i ≤ 2^32 − 1` (`MAX_EPOCH = MAX_INDEX = 2^32 − 1`).

## 3. Cipher suites

|Suite|Name|$\mathsf{KEM}_e$|$\mathsf{KEM}_s$|$F$|$H$|AEAD (key / nonce / tag bytes)|RBG strength (bits)|Use|
|---|---|---|---|---|---|---|---|---|
|1|`KIRA-512-ASCON`|ML-KEM-512|ML-KEM-512|KMAC256|SHA3-256|Ascon-AEAD128 (16 / 16 / 16)|≥ 128|constrained profile|
|2|`KIRA-768-AESGCM`|ML-KEM-768|ML-KEM-768|KMAC256|SHA3-256|AES-256-GCM (32 / 12 / 16)|≥ 192|default profile|
|3|`KIRA-1024-AESGCM`|ML-KEM-1024|ML-KEM-1024|KMAC256|SHA3-256|AES-256-GCM (32 / 12 / 16)|≥ 256|high profile|

Sources: ML-KEM parameter sets, sizes and RBG strengths [6, Tables 2–3, §3.3]; KMAC256 [7, §4.3]; SHA3-256 [8]; Ascon-AEAD128 with 128-bit key, nonce and tag [9, Algorithm 3]; AES-GCM [10].

- **No negotiation.** A responder credential binds exactly one suite (§5). The initiator uses the suite of the responder credential it holds, so there is nothing to downgrade.
- **Suite recognition.** The pair (`|ek_e|`, `|ct_R|`) identifies the suite: (800, 768) → 1; (1184, 1088) → 2; (1568, 1568) → 3. A responder device MAY hold several responder identities in one suite (for example during a credential rollover, each with its own `kid`; §5). It then MUST run the decapsulation and the `c_1` decryption for every one of them, in an order and with work independent of which one succeeds, so that R5's timing does not reveal the matching identity.
- **Symmetric strength.** Ascon-AEAD128 has 128-bit keys, so suite 1 targets NIST category 1 throughout; all derived keys before the AEAD are 32 bytes.

## 4. Primitive instantiation

### 4.1 PRF $F$ and the label table

For a 32-byte key `K`, an ASCII label `S` and a context byte string `X`:

```
F(K, S, X) = KMAC256(K, X, 256, "QKIEv2 " || S)
```

This is the KMAC-based KDF of SP 800-108 Rev. 1 with `K_IN = K`, `Context = X`, `L = 256` and `Label = "QKIEv2 " || S` [11], [7]. Output: 32 bytes. The byte-string labels of this document (the KMAC customization prefix `"QKIEv2 "`, the hash label prefix of §4.4 and the test-vector labels of §13.1) keep the string "QKIEv2" from the project's working name; changing them would change every derived key.

**Injectivity.** KMAC256 feeds `S` to cSHAKE256 length-prefixed (`encode_string`) and `X` followed by `right_encode(L)` [7, §4.3], so distinct `(S, X)` pairs give distinct cSHAKE inputs. Every string $x$ of the paper maps to one `(S, X)` by Table 4.1. The map is injective because the leading token of $x$ is carried either in `S` (`m1`, `km`, `sk`, `ck`, `mk`, `rk`) or, for the shared labels `coin` and `mac`, as the first non-key element of `X` (coin label `l`, or `"R"`/`"I"`), and each `X` is a fixed-arity CBOR array for its label.

**Disjointness of indexed and unindexed inputs.** Indexed inputs occur only under the labels `km`, `sk` and `rk`; no unindexed input uses these labels. A key used in both kinds of call ($K_R$ in `m1` and `km`/`sk`; chain keys in `mk`/`ck` and `rk`) therefore never sees equal inputs.

**Table 4.1 — every $F$ call.** Each row is one derivation. Its *label* is the leading token of the paper's string: `S` together with, for `coin` and `mac`, the coin label `l` or the role string in `X`. Distinct rows with the same label use distinct keys (F1/F3: `esk1` versus `esk1'`; F2/F4: `sigma` versus `sigma_rk`; F10/F12: `K` versus `ck`, with different `X` arity).

|ID|Value in the paper's notation|Key|`S`|`X`|Output use|
|---|---|---|---|---|---|
|F1|$F(esk^1, \ell \| b)$, first half of $\mathsf{coins}$|`esk1`|`coin`|`enc([l, b])`|KEM coins, nonces (§4.3)|
|F2|$F(\sigma_P, esk^2 \| \ell \| b)$, second half of $\mathsf{coins}$|`sigma`|`coin`|`enc([esk2, l, b])`|as F1|
|F3|$F(esk'^1, \texttt{rk} \| b)$, first half of $\mathsf{coins}^{rk}$|`esk1'`|`coin`|`enc(["rk", b])`|re-key KEM coins|
|F4|$F(\sigma^{rk}_P, esk'^2 \| \texttt{rk} \| b)$|`sigma_rk`|`coin`|`enc([esk2', "rk", b])`|as F3|
|F5|$k_1 = F(K_R, \texttt{m1} \| TH_1)$|`K_R`|`m1`|`enc([TH_1])`|AEAD key for `c_1`|
|F6|$F(K_j, \langle j \rangle \| \texttt{km} \| TH_2)$, $j = 1, 2, 3$|`K_e`, `K_R`, `K_I`|`km`|`enc([j, TH_2])`|XOR → `km`|
|F7|$t_2 = F(km, \texttt{R} \| TH_2)$|`km`|`mac`|`enc(["R", TH_2])`|tag in `message_2`|
|F8|$t_3 = F(km, \texttt{I} \| TH_3)$|`km`|`mac`|`enc(["I", TH_3])`|tag in `message_3`|
|F9|$F(K_j, \langle j \rangle \| \texttt{sk} \| TH_3)$, $j = 1, 2, 3$|`K_e`, `K_R`, `K_I`|`sk`|`enc([j, TH_3])`|XOR → session key `K`|
|F10|$ck^d_{0,0} = F(K, \texttt{ck} \| d)$|`K`|`ck`|`enc([d])`|epoch-0 chain roots|
|F11|$mk^d_{e,i} = F(ck^d_{e,i}, \texttt{mk})$|`ck`|`mk`|`enc([])`|record key|
|F12|$ck^d_{e,i+1} = F(ck^d_{e,i}, \texttt{ck})$|`ck`|`ck`|`enc([])`|next chain key|
|F13|$F(ck^d_{e,j_d}, \langle 1 \rangle \| \texttt{rk} \| d \| h)$|`ck`|`rk`|`enc([1, d, h])`|XOR → new root|
|F14|$F(K', \langle 2 \rangle \| \texttt{rk} \| d \| h)$|`K'`|`rk`|`enc([2, d, h])`|XOR → new root|

In F1–F4, `l` is the text string of the coin label and `b` the block number (§4.3). Keys `sigma` and `sigma_rk` are used only in F2 and F4.

### 4.2 Position-indexed combiner

Eq. (1) of the paper, $\mathsf{Comb}(K_1,\dots,K_m;x)=\bigoplus_{j=1}^m F(K_j,\langle j\rangle\|x)$, is encoded as:

```
Comb(S; K_1, …, K_m; c_1, …, c_n) = F(K_1, S, enc([1, c_1, …, c_n])) XOR … XOR F(K_m, S, enc([m, c_1, …, c_n]))
km           = Comb("km"; K_e, K_R, K_I; TH_2)
K            = Comb("sk"; K_e, K_R, K_I; TH_3)
ck^d_{e+1,0} = Comb("rk"; ck^d_{e,j_d}, K'; d, h)
             = F(ck^d_{e,j_d}, "rk", enc([1, d, h])) XOR F(K', "rk", enc([2, d, h]))
```

In the handshake, positions 1, 2, 3 are $K_e$, $K_R$, $K_I$; in the re-key, positions 1 and 2 are the chain key and $K'$. Implementations MUST NOT drop or merge the index: with $K_R = K_I$ (a self-session reflection, reflecting $ct_R$ back as $ct_I$) the two static terms would cancel (see the paper, discussion of Eq. (1); test vectors TV-s.4, TV-s.4′).

### 4.3 Hardened coins

Eq. (2) of the paper, $\mathsf{coins}_P(esk,\ell)=F(esk^1,\ell)\oplus F(\sigma_P,esk^2\|\ell)$, is encoded as follows. For a party $P$ with seeds `sigma`, `sigma_rk` and a 64-byte session seed `esk = esk1 || esk2` (two 32-byte halves) drawn from an approved RBG of the suite's strength [6, §3.3]:

```
coins(esk, l, b)    = F(esk1, "coin", enc([l, b])) XOR F(sigma,    "coin", enc([esk2, l, b]))
coins_rk(esk, b)    = F(esk1, "coin", enc(["rk", b])) XOR F(sigma_rk, "coin", enc([esk2, "rk", b]))
```

A coin string of 32 bytes uses block `b = 0`; a 64-byte coin string is `coins(esk, l, 1) || coins(esk, l, 2)`.

|Coin label `l`|Role|Purpose|Length|
|---|---|---|---|
|`"kg"`|I|$\mathsf{KEM}_e$ key generation|64 B (ML-KEM: `d || z`)|
|`"eR"`|I|$\mathsf{KEM}_s$ encapsulation to $ek_R$|32 B (`m`)|
|`"nI"`|I|nonce $n_I$|32 B|
|`"eE"`|R|$\mathsf{KEM}_e$ encapsulation to $ek_e$|32 B (`m`)|
|`"eI"`|R|$\mathsf{KEM}_s$ encapsulation to $ek_I$|32 B|
|`"nR"`|R|nonce $n_R$|32 B|
|`"rk"`|I (key generation), R (encapsulation)|re-key $\mathsf{KEM}_e$ coins via `coins_rk`|as `"kg"` (I), as `"eE"` (R)|

### 4.4 Hash $H$

```
H(name, v_1, …, v_n) = SHA3-256(enc(["QKIEv2 " || name, suite, v_1, …, v_n]))
TH_1 = H("TH1", kid_R, ek_R, ek_e, ct_R)
TH_2 = H("TH2", TH_1, c_1, kid_I, ek_I, n_I, ct_e, ct_I, n_R)
TH_3 = H("TH3", TH_2, t_2)
h    = H("RK",  e, ek', ct')
```

`suite` is the suite number (CBOR unsigned integer); `e` an unsigned integer; every other `v_i` a byte string. The arrays are the $H$ inputs of Fig. 1 in the same order, with a constant prefix (§1.3); deterministic CBOR makes the encoding injective.

### 4.5 MAC

`t_2 = F(km, "mac", enc(["R", TH_2]))` and `t_3 = F(km, "mac", enc(["I", TH_3]))`, 32 bytes each, untruncated. Verification MUST use a constant-time comparison.

### 4.6 AEAD

`AEAD.Enc(k, n, a, p)` returns `C || T` (ciphertext then 16-byte tag); `AEAD.Dec` returns the plaintext or failure.
- **Suite 1:** Ascon-AEAD128.enc with key `k[0:16]`, 16-byte nonce `n`, associated data `a` [9, Algorithm 3].
- **Suites 2–3:** AES-256-GCM with key `k`, 12-byte IV `n`, 128-bit tag [10].
- **Nonces.** `c_1` uses the all-zero nonce `0^NL`; record `(e, i)` uses `BE_{NL−8}(e) || BE_8(i)`, where `NL` is the suite's nonce length (16 or 12). Every AEAD key ($k_1$, $mk^d_{e,i}$) encrypts exactly one plaintext, so nonces never repeat under a key; retransmissions resend identical bytes (§10).

### 4.7 KEM interfaces and input checks

|Operation|ML-KEM (all suites, static and ephemeral)|
|---|---|
|KeyGen on coins `c`|`ML-KEM.KeyGen_internal(c[0:32], c[32:64])` [6, Algorithm 16]|
|Encaps on coins `r`|`ML-KEM.Encaps_internal(ek, r)`, 32 bytes [6, Algorithm 17]|
|Decaps|`ML-KEM.Decaps` with implicit rejection [6, Algorithm 21, Algorithm 18]|

- **Encapsulation-key check (MUST).** Before encapsulating to a received or looked-up key, the encapsulator runs the type check and modulus check of [6, §7.2]. Static keys are checked once, when the credential is installed (§5).
- **Ciphertext check (MUST).** The ciphertext type (length) check of [6, §7.3] on every decapsulation; the decapsulation-key check once at installation.
- **Static keys.** Long-term $\mathsf{KEM}_s$ keys are generated with `ML-KEM.KeyGen` (Algorithm 19) on approved-RBG output and MAY be stored as the seed `(d, z)` with decapsulation-key safeguards [6, §3.3]. Static keys are not hardened; hardening applies to per-session randomness only.
- **Constant time (MUST).** KEM code free of secret-dependent timing, including the divisions exploited by KyberSlash [12]; the implicit-rejection flag destroyed inside decapsulation [6, §6.3].

### 4.8 Correctness constants

The decapsulation failure rates $\delta$ of the parameter sets are, from FIPS 203 Table 1 [6]: ML-KEM-512 $2^{-138.8}$, ML-KEM-768 $2^{-164.8}$, ML-KEM-1024 $2^{-174.8}$. FIPS 203 computes them over uniform seeds under the heuristic assumption that hash functions and XOFs behave like uniformly random functions [6, §3.2]. How $\delta$ enters the security bounds is stated in the paper.

## 5. Credentials and long-term state

- **Identity = credential.** The identity $ID_P$ is the pair `(kid, suite)`; `pid` is set to that pair (I16, R19). A party record holds: `kid` (1–16 bytes); `suite`; a static key pair of the suite's $\mathsf{KEM}_s$; `sigma` and `sigma_rk`, 32 bytes each from an approved RBG at provisioning. Long-term secret: `(dk or (d, z)), sigma, sigma_rk`. A device that holds credentials in several suites, or an old and a new credential during rollover (each with its own `kid`), acts as several parties; each credential MUST have its own independently generated `dk`, `sigma` and `sigma_rk`, and corruption of the device corrupts all of them.
- **Directory (pre-provisioned).** Each party stores, for every peer it may talk to, an authenticated entry `(kid, suite) → (ek, entity)`. An entry is installed only after the encapsulation-key check (§4.7) and after the operator's authentication of the credential (out of scope). A party MUST NOT accept two entries with the same `(kid, suite)`, and the operator MUST NOT issue the same `(kid, suite)` to two entities; the application learns the peer as the `entity` of the `pid` entry. The initiator additionally holds the responder entry it targets (the IKR assumption [1, §2.1.2]).
- **Self-sessions.** `(kid_I, suite) = (kid_R, suite)` is permitted; implementations MUST NOT special-case it.

## 6. Handshake

### 6.1 Packet and message formats

```
cid        = bstr / -24..23                  ; [RFC 9528, Sec. 3.3.2] representation
m1_packet  = (1, C_I: cid, message_1)
message_1  = (ek_e: bstr, ct_R: bstr, c_1: bstr)
PLAINTEXT_1 = (kid_I: bstr .size (1..16), n_I: bstr .size 32)
m2_packet  = (2, C_I: cid, C_R: cid, message_2)
message_2  = (ct_e: bstr, ct_I: bstr, n_R: bstr .size 32, t_2: bstr .size 32)
m3_packet  = (3, C_R: cid, message_3)
message_3  = (t_3: bstr .size 32)
```

Field lengths: `ek_e`, `ct_e` = the suite's $\mathsf{KEM}_e$ encapsulation key and ciphertext lengths; `ct_R`, `ct_I` = the $\mathsf{KEM}_s$ ciphertext length (§3, §11); `c_1` = `|PLAINTEXT_1| + 16`. `C_I` is chosen by the initiator and `C_R` by the responder, each unique among its own open sessions; they route packets and have no cryptographic role [3, §3.3]. The connection identifiers are deliberately outside `message_1..3` (§1.3).

### 6.2 Initiator: compose `message_1`

Inputs: own `kid_I`, `dk_I`, `sigma_I`; responder entry `(kid_R, suite, ek_R)`.

- **I1.** `esk ← RBG(64)`; `esk1 = esk[0:32]`, `esk2 = esk[32:64]`.
- **I2.** `(ek_e, dk_e) = KEM_e.KeyGen(coins(esk, "kg", ·))` (64 bytes, §4.3).
- **I3.** `(K_R, ct_R) = KEM_s.Encaps(ek_R; coins(esk, "eR", 0))`.
- **I4.** `n_I = coins(esk, "nI", 0)`.
- **I5.** `TH_1 = H("TH1", kid_R, ek_R, ek_e, ct_R)`.
- **I6.** `k_1 = F(K_R, "m1", enc([TH_1]))`.
- **I7.** `c_1 = AEAD.Enc(k_1, 0^NL, TH_1, enc(kid_I) || enc(n_I))`.
- **I8.** Choose `C_I`; send `m1_packet`.
- **I9.** Erase `esk`, `k_1` and all coins before the activation returns. Keep `dk_e`, `K_R`, `TH_1`, `c_1`, `n_I` and the public values.

### 6.3 Responder: process `message_1`, compose `message_2`

Inputs: own credentials (one per suite) with `kid_R`, `dk_R`, `sigma_R`; directory.

- **R1.** Strict decoding (§2.2). Determine the suite from (`|ek_e|`, `|ct_R|`) (§3); if R holds no credential for it, drop the packet.
- **R2.** Encapsulation-key check on `ek_e` (§4.7); on failure abort (§9).
- **R3.** `K_R = KEM_s.Decaps(dk_R, ct_R)` (ciphertext check first).
- **R4.** `TH_1 = H("TH1", kid_R, ek_R, ek_e, ct_R)`; `k_1 = F(K_R, "m1", enc([TH_1]))`.
- **R5.** `PLAINTEXT_1 = AEAD.Dec(k_1, 0^NL, TH_1, c_1)`; on failure abort. Decode `kid_I`, `n_I` strictly.
- **R6.** Look up `(kid_I, suite)` → `ek_I`; if absent abort with error code 3 (§9).
- **R7.** `esk ← RBG(64)`.
- **R8.** `(K_e, ct_e) = KEM_e.Encaps(ek_e; coins(esk, "eE", ·))`.
- **R9.** `(K_I, ct_I) = KEM_s.Encaps(ek_I; coins(esk, "eI", 0))`.
- **R10.** `n_R = coins(esk, "nR", 0)`.
- **R11.** `TH_2 = H("TH2", TH_1, c_1, kid_I, ek_I, n_I, ct_e, ct_I, n_R)`.
- **R12.** `km = Comb("km"; K_e, K_R, K_I; TH_2)`.
- **R13.** `t_2 = F(km, "mac", enc(["R", TH_2]))`.
- **R14.** `TH_3 = H("TH3", TH_2, t_2)`.
- **R15.** `K = Comb("sk"; K_e, K_R, K_I; TH_3)`.
- **R16.** Erase `K_e`, `K_R`, `K_I`, `k_1`, `esk` and all coins before the activation returns. Keep only `km`, `K`, `TH_3` (secret) and public values.
- **R17.** Choose `C_R`; send `m2_packet`.

**Early key (MUST NOT).** The responder MUST NOT use `K` in any way (no chain roots, no record processing, no export, no logging) before R18 succeeds.

### 6.4 Initiator: process `message_2`, compose `message_3`

- **I10.** Strict decoding; ciphertext checks on `ct_e`, `ct_I`.
- **I11.** `K_e = KEM_e.Decaps(dk_e, ct_e)`; `K_I = KEM_s.Decaps(dk_I, ct_I)`.
- **I12.** `TH_2 = H("TH2", TH_1, c_1, kid_I, ek_I, n_I, ct_e, ct_I, n_R)` with the `c_1`, `n_I` it sent and its own `kid_I`, `ek_I`.
- **I13.** `km = Comb("km"; K_e, K_R, K_I; TH_2)`; verify `t_2` (constant time). On failure erase all session state and abort.
- **I14.** `TH_3 = H("TH3", TH_2, t_2)`; `t_3 = F(km, "mac", enc(["I", TH_3]))`; `K = Comb("sk"; K_e, K_R, K_I; TH_3)`.
- **I15.** `ck^0_{0,0} = F(K, "ck", enc([0]))`; `ck^1_{0,0} = F(K, "ck", enc([1]))`.
- **I16.** Erase `dk_e`, `K_e`, `K_R`, `K_I`, `km`, `K`. Send `m3_packet`. **Accept** with `pid = (kid_R, suite)`.

### 6.5 Responder: process `message_3`

- **R18.** Strict decoding; verify `t_3 = F(km, "mac", enc(["I", TH_3]))` (constant time). On failure erase `km`, `K`, `TH_3` and abort.
- **R19.** Compute the two roots from `K` as in I15; erase `km`, `K`, `TH_3`. **Accept** with `pid = (kid_I, suite)`.

### 6.6 Secret state between activations

Implementations MUST hold no secret between activations other than the following.

|Role|After|Secret state held|
|---|---|---|
|I|sending `message_1`|`dk_e`, `K_R` (plus `n_I`, inside `c_1`)|
|R|sending `message_2`|`km`, `K`, `TH_3`|
|I|accepting|`ck^0_{0,0}`, `ck^1_{0,0}`|
|R|accepting|`ck^0_{0,0}`, `ck^1_{0,0}`|
|Either|established|current sending chain key; current receiving chain key (no message key survives an activation, §7.2); I during a re-key: `dk'`|
|Party|always|`dk` or `(d, z)`, `sigma`, `sigma_rk`|

### 6.7 Message flow

```mermaid
sequenceDiagram
    participant I as Initiator
    participant R as Responder
    rect rgba(46, 204, 113, 0.15)
        Note over I: esk from RBG, coins = F(esk1) xor F(sigma_I, esk2)
        Note over I: (ek_e, dk_e) = KeyGen(coins kg), (K_R, ct_R) = Encaps(ek_R)
        Note over I: TH_1 = H(kid_R, ek_R, ek_e, ct_R), k_1 = F(K_R, m1, TH_1)
        I->>R: 1, C_I, ek_e, ct_R, c_1 = AEAD(k_1, kid_I and n_I)
        Note over R: K_R = Decaps(dk_R, ct_R), open c_1, look up ek_I
        alt c_1 fails
            Note over R: silent abort, erase K_R and k_1
        else kid_I unknown
            R-->>I: error packet code 3 (optional), abort
        else ok
            Note over R: (K_e, ct_e) = Encaps(ek_e), (K_I, ct_I) = Encaps(ek_I)
            Note over R: km = Comb(K_e, K_R, K_I, TH_2), t_2 = F(km, R, TH_2)
            Note over R: K = Comb(K_e, K_R, K_I, TH_3), erase K_e K_R K_I
            R->>I: 2, C_I, C_R, ct_e, ct_I, n_R, t_2
        end
        Note over I: Decaps both, recompute km, check t_2
        alt t_2 wrong
            Note over I: erase state, abort
        else ok
            Note over I: t_3 = F(km, I, TH_3), K, chain roots, accept
            I->>R: 3, C_R, t_3
            Note over R: check t_3, chain roots, accept
        end
    end
    rect rgba(230, 196, 15, 0.12)
        loop records in order, both directions
            Note over I,R: mk = F(ck, mk), ck = F(ck, ck), AEAD(mk, nonce e i, AD d e i)
            I->>R: 4, C_R, e, i, rc
        end
    end
    rect rgba(155, 89, 182, 0.15)
        Note over I: re-key, (ek2, dk2) = KeyGen(coins_rk)
        I->>R: record (e, j) of type REKEY_EK carrying ek2
        Note over R: (K2, ct2) = Encaps(ek2), h = H(e, ek2, ct2)
        R->>I: record (e, j2) of type REKEY_CT carrying ct2
        Note over I,R: new roots = F(ck at next index, rk) xor F(K2, rk), epoch e+1
    end
```

(`ek2`, `dk2`, `K2`, `ct2` stand for $ek', dk', K', ct'$.)

## 7. Ratchet and record layer

### 7.1 Roots

On acceptance both parties hold `ck^0_{0,0}` (direction →) and `ck^1_{0,0}` (direction ←) and have erased `K` (F10). There is no exporter: `K` and chain keys MUST NOT be given to the application.

### 7.2 Record format and processing

```
rec_packet      = (4, C: cid, e: uint, i: uint, rc: bstr)
REC_PLAINTEXT   = (ctype: uint, body: bstr)
ctype: 0 = APP (body = application data), 1 = REKEY_EK (body = ek'),
       2 = REKEY_CT (body = ct'), 3 = CLOSE (body = h'')
```

`C` is the recipient's connection identifier. The associated data is `enc([d, e, i])`.

**Send** (direction `d`, epoch `e`, next index `i`):
1. `mk = F(ck, "mk", enc([]))`; `ck_next = F(ck, "ck", enc([]))`; erase `ck`.
2. `rc = AEAD.Enc(mk, BE_{NL−8}(e) || BE_8(i), enc([d, e, i]), enc(ctype) || enc(body))`; erase `mk`.
3. Send `rec_packet`; set `ck = ck_next`, `i = i + 1`. Keep the packet bytes (not the key) until the transport confirms delivery (§10).

**Receive** (direction `d`, expected `(e_exp, i_exp)`; in-order processing):
1. Strict decoding. If `(e, i) ≠ (e_exp, i_exp)`, discard without state change (duplicate or out of order).
2. Within this activation only: `mk = F(ck, "mk", enc([]))`, `ck_next = F(ck, "ck", enc([]))`.
3. `AEAD.Dec(mk, …)`. On failure erase `mk` and `ck_next`, keep `ck`, and discard the packet: the state is exactly as before the packet arrived. On success erase `mk` and the old `ck`, set `ck = ck_next`, `i_exp = i_exp + 1`, and process `ctype`. A `ctype` that is unknown, or not allowed in the current state (REKEY_EK received by the initiator; REKEY_CT received by the responder, or by the initiator outside a pending re-key; anything after CLOSE), closes the session.

A receiver MUST NOT keep a receive key pending after an AEAD failure: a forged packet carries only public header values, so a pending key would let an adversary make the receiver derive $mk^d_{e,i}$ before the sender does.

The responder processes no record before it accepts (R19); records that arrive earlier are discarded.

### 7.3 In-channel re-key (initiator-triggered only)

Let `N_rk` be the re-key interval (default 50). The initiator starts a re-key from epoch `e` once it has sent plus received `N_rk` records in epoch `e`, or on application request, provided `e < MAX_EPOCH`.

- **I-a.** `esk' ← RBG(64)`; `(ek', dk') = KEM_e.KeyGen(coins_rk(esk', ·))`; erase `esk'` and the coins.
- **I-b.** Send `ek'` as the REKEY_EK record with index `j` in direction → of epoch `e`. After it, the initiator sends no epoch-`e` record (application data is queued).
- **R-a** (one activation, on receiving the REKEY_EK record `j`): encapsulation-key check on `ek'` (failure closes the session); `esk'' ← RBG(64)`; `(K', ct') = KEM_e.Encaps(ek'; coins_rk(esk'', ·))`; send `ct'` as the REKEY_CT record with the next index `j'` of direction ← in epoch `e`; compute `h = H("RK", e, ek', ct')`, and both new roots (§4.2) from `ck^0_{e,j+1}` (its receiving chain key after record `j`) and `ck^1_{e,j'+1}` (its sending chain key after record `j'`); erase `K'`, `esk''`, the coins and both old chain keys; continue in epoch `e + 1` at index 0 in both directions. Keep the REKEY_CT packet bytes for retransmission.
- **I-c** (on receiving the REKEY_CT record `j'`, in order): `K' = KEM_e.Decaps(dk', ct')`; `h`; both roots from `ck^0_{e,j+1}` and `ck^1_{e,j'+1}`; erase `dk'`, `K'` and the old chain keys; continue in epoch `e + 1`.

This is the index rule $j_\to = j + 1$, $j_\leftarrow = j' + 1$ for $ck^d_{e,j_d}$ in Fig. 1. A duplicate of an already processed REKEY_EK record MUST NOT trigger a second encapsulation. Since its index is no longer the expected one and its key is erased, the responder recognizes a duplicate by byte identity: it keeps the received REKEY_EK packet (or its SHA3-256 hash) together with the REKEY_CT packet until the next re-key, and answers a byte-identical packet by resending the stored REKEY_CT packet without decrypting it (the deduplication principle of [3, §7]).

### 7.4 Limits

A party closes the session (§7.5) instead of sending or accepting index `MAX_INDEX + 1` or starting a re-key from `MAX_EPOCH`; a new handshake follows. Deployments SHOULD set much smaller policy limits.

### 7.5 Close

A CLOSE record ends the session: the sender erases all session state after sending; the receiver erases all session state after processing it.

## 8. State machines

```mermaid
stateDiagram-v2
    direction LR
    state "Initiator" as INIT {
        [*] --> I_WAIT_M2: send m1 (I1-I9)
        I_WAIT_M2 --> I_EST: m2 ok, send m3 (I10-I16)
        I_WAIT_M2 --> I_ABORT: t_2 wrong / decode error / error packet
        I_EST --> I_REKEY: send REKEY_EK (I-a, I-b)
        I_REKEY --> I_EST: REKEY_CT processed (I-c)
        I_EST --> I_CLOSED: CLOSE / limits
        I_REKEY --> I_CLOSED: CLOSE received / local close or limit (erase, send nothing)
    }
    state "Responder" as RESP {
        [*] --> R_WAIT_M3: m1 ok, send m2 (R1-R17)
        [*] --> R_ABORT: R2/R5/R6 fails
        R_WAIT_M3 --> R_EST: t_3 ok (R18-R19)
        R_WAIT_M3 --> R_ABORT: t_3 wrong / error packet / timeout
        R_EST --> R_EST: REKEY_EK processed (R-a)
        R_EST --> R_CLOSED: CLOSE / limits
    }
```

In `I_REKEY` the initiator still receives epoch-`e` records and sends nothing. Every transition is one atomic activation (§6.6). A session in `R_WAIT_M3` SHOULD time out after the transport's exchange lifetime (`EXCHANGE_LIFETIME` for CoAP [13, §4.8.2]), erasing `km`, `K`, `TH_3`.

## 9. Error handling

```
err_packet = (5, C: cid / null, ERR_CODE: int, ERR_INFO: any)
```

`ERR_CODE` 1 ("unspecified", `ERR_INFO` a text string) and 3 ("unknown credential referenced", `ERR_INFO` = `true`) have the meanings of [3, §6]; no other codes are defined. `C` is the recipient's connection identifier when known, else `null`. In this section **abort** always means: erase every secret of the session (§6.6) and end it.

|Condition|Action|Error packet|
|---|---|---|
|Packet fails strict decoding (§2.2), unknown packet type|drop; abort the session if one is identified|MAY send code 1, `"malformed"`|
|R2: `ek_e` fails the key check|abort|MAY send code 1, `"malformed"`|
|R1: no credential for the suite|drop|none|
|R5: `c_1` does not decrypt (including implicit rejection of a bad `ct_R`)|abort, erase|SHOULD NOT send (no work for unauthenticated senders)|
|R6: `kid_I` unknown for the suite|abort, erase|MAY send code 3|
|I13: `t_2` wrong|abort, erase all session state including `dk_e`, `K_R`|MAY send code 1, `"auth"`|
|R18: `t_3` wrong|abort, erase `km`, `K`, `TH_3`|MAY send code 1, `"auth"`|
|RBG failure|abort before sending anything|none|
|Record with unknown `C`|drop|none|
|Record out of order or duplicate|discard, no state change (§7.2)|none|
|Record AEAD failure|discard; erase the transient keys; state unchanged (§7.2)|none|
|Authenticated record with unknown `ctype` or malformed body; `ek'` fails the key check|close the session|none|
|Limit reached (§7.4)|close the session|none|
|Error packet received during the handshake|abort|none|
|Error packet received in an established session|ignore (unauthenticated); only a CLOSE record or local policy ends the session|none|

- Error packets are unauthenticated and therefore never carry secret-dependent information; `ERR_INFO` uses only the fixed strings above.
- Tag comparisons and the decision between "decrypt failed" and "unknown `kid_I`" MUST NOT depend on secret data beyond what the rows above reveal; the two cases of R5 (wrong `ct_R`, wrong `c_1`) are indistinguishable by design of implicit rejection.

## 10. Transport requirements

KIRA packets are self-describing (packet type and recipient connection identifier) and can run over any datagram service that provides, per direction of a session:
- **T1 reliable delivery:** lost packets are retransmitted as **identical bytes**; a sender never re-encrypts under a new key or with a new coin draw to retransmit;
- **T2 in-order delivery:** receivers discard out-of-order records (§7.2), so a lossy unordered transport would stall the session; skipped-message keys are not supported;
- **T3 duplicate tolerance:** duplicates are discarded by index (§7.2), and a duplicate `message_1` MAY be answered with the stored `m2_packet` bytes, never with a new `message_2` from the same responder session [3, §7].

**CoAP mapping (recommended).** Each party acts as CoAP client for the packets it sends: every packet is the payload of a confirmable POST to the peer's KIRA resource, with `NSTART = 1` [13, §4.7], which limits each endpoint to one outstanding interaction per peer and so keeps each direction in order; CoAP retransmission and deduplication [13, §4.5] provide T1 and T3. `m2_packet` MAY instead travel in the 2.04 response to the `m1_packet` POST, as EDHOC's forward flow does [3, App. A.2.1]. Large handshake packets need block-wise transfer or link-layer fragmentation [3, App. A.2]. Denial-of-service mitigation such as a reachability check before R3 follows [3, App. A.2].

## 11. Message sizes

Exact on-the-wire sizes, computed from §6.1 and §7.2 with one-byte `kid` and connection identifiers and record indices below 24. CBOR byte-string headers add 1 byte (length < 24), 2 bytes (< 256) or 3 bytes (< 65,536) [4, §4.2.1]. "Crypto payload" is the sum of the message fields of Fig. 1.

|Suite|`m1_packet`|`m2_packet`|`m3_packet`|Handshake total (crypto payload)|REKEY_EK + REKEY_CT packets|
|---|---|---|---|---|---|
|1 (ML-KEM-512)|1,630|1,613|36|3,279 (3,252)|827 + 795 = 1,622|
|2 (ML-KEM-768)|2,334|2,253|36|4,623 (4,596)|1,211 + 1,115 = 2,326|
|3 (ML-KEM-1024)|3,198|3,213|36|6,447 (6,420)|1,595 + 1,595 = 3,190|

An APP record with a `P`-byte payload costs `P + 23` bytes on the wire for `P < 6`, `P + 24` for `6 ≤ P < 24`, and `P + 25` for `24 ≤ P < 237`.

## 12. Security and conformance considerations

### 12.1 Security results

The security results for the protocol of Fig. 1 (suites 1–3), their assumptions and their conditions are stated in the paper (see the paper, Table I); this document makes no further security statement. Table I does not cover: confidentiality and integrity of records as a channel (no AEAD assumption is used), initiator identity privacy (`kid_I` is encrypted under a key derived from $K_R$, but no result states its privacy), denial of service, side channels, fault attacks, and error-packet handling.

### 12.2 Conformance notes

- **C-1 (FIPS 203 derandomized interfaces).** FIPS 203 says the internal functions "should not be made available to applications other than for testing purposes" and that the random seeds "shall be generated by the cryptographic module" with an approved RBG [6, §3.3, §6]. Hardened coins (§4.3) feed derived seeds into `KeyGen_internal`/`Encaps_internal`. Implementations SHOULD run the coin derivation and the KEM call inside one module boundary. Whether a FIPS 140-3 validation accepts derived seeds is not established here. A variant that feeds RBG output directly (no hardening) is not the protocol of Fig. 1.
- **C-2 (KDF approval).** Each $F$ call is the SP 800-108 Rev. 1 KMAC KDF (§4.1), which FIPS 203 names for deriving keys from ML-KEM shared secrets [6, §3.3]. The XOR of three such outputs over three KEM shared secrets is a combined procedure that FIPS 203 asks implementers to assess [6, §3.3]; its approval status for validated modules is not established here.
- **C-3.** Intentionally empty (numbering kept stable).
- **C-4 (randomness strength).** `esk`, `esk'`, `esk''`, `sigma`, `sigma_rk` come from an approved RBG [14], [15], [16] at the suite's strength (§3).

## 13. Test vectors

This section fixes the **inputs and the list of outputs** of every vector. The values are published as known-answer tests in `../impl/kat/` (format: `../impl/kat/SCHEMA.md`, format tag `kira-kat-v1`), generated by the C11 reference implementation and reproduced by the independent Python implementation `../impl/xcheck/kira_ref.py`, written directly from FIPS 203, SP 800-185 and this document.

### 13.1 Inputs

All secret inputs derive from labels:

```
TV(s, name, n) = SHAKE256(enc(["QKIEv2 TV", s, name]), 8n)      ; n bytes, suite s [FIPS 202]
```

|Input|Value|
|---|---|
|Static key of I / R|`ML-KEM.KeyGen_internal` on `TV(s, "I.dz", 64)` / `TV(s, "R.dz", 64)` (test use of the internal function, permitted by [6, §6])|
|`sigma`, `sigma_rk` of I / R|`TV(s, "I.sigma", 32)`, `TV(s, "I.sigma_rk", 32)`, `TV(s, "R.sigma", 32)`, `TV(s, "R.sigma_rk", 32)`|
|Handshake seeds|`esk` of I = `TV(s, "I.esk", 64)`; of R = `TV(s, "R.esk", 64)`|
|Re-key seeds|`TV(s, "I.esk.rk1", 64)`, `TV(s, "R.esk.rk1", 64)`|
|Identifiers|`kid_I = h'01'`, `kid_R = h'02'`, `C_I = h'0b'` (sent as integer 11), `C_R = h'0c'` (integer 12)|
|APP payloads|ASCII `"QKIEv2 d=<d> e=<e> i=<i>"`|

SHAKE256 is specified in [8].

### 13.2 Cases

Each case exists for suites 1, 2 and 3 (`s` = suite).

|ID|Case|Expected result|
|---|---|---|
|TV-s.1|Nominal handshake|both accept with equal roots|
|TV-s.2|Epoch 0 records: I→R and R→I alternately, indices 0–2 each|all six decrypt|
|TV-s.3|Re-key after TV-s.2: REKEY_EK as → (0, 3), REKEY_CT as ← (0, 3); then one APP record each way in epoch 1|equal epoch-1 roots; both records decrypt|
|TV-s.4|Self-session reflection: `(kid_R, suite) = (kid_I, suite)`; the adversary answers `message_1` with `ct_e` = `Encaps_internal(ek_e, TV(s, "A.m", 32))`, `ct_I = ct_R`, `n_R = TV(s, "A.nR", 32)`, and `t_2` computed with `km_bad = F(K_e, "km", enc([1, TH_2]))` (the value of `km` if the two static terms cancelled)|initiator rejects at I13; records `K_R = K_I`, `km` and `km_bad`; the recorded `km` MUST equal the known-answer value|
|TV-s.4′|As TV-s.4, but `t_2` computed with `km_bad′ = F(K_e, "km", enc([TH_2]))` (an implementation that drops the index entirely)|initiator rejects at I13; an implementation without the index accepts this `message_2`|
|TV-s.5a|TV-s.1 with the last byte of `c_1` flipped|responder aborts at R5|
|TV-s.5b|TV-s.1 with the last byte of `t_2` flipped|initiator aborts at I13|
|TV-s.5c|TV-s.1 with the first 12-bit coefficient of `ek_e` set to 3329|responder aborts at R2 (modulus check)|
|TV-s.5d|`message_1` with the `ek_e` length encoded in 4 bytes (`0x5a 00 00 hi lo`)|responder drops at R1 (non-deterministic encoding)|
|TV-s.5e|TV-s.1 with `kid_I = h'09'` (not in R's directory)|responder aborts at R6, error code 3|
|TV-s.5f|TV-s.1 with `ct_R = TV(s, "A.ctR", |ct_R|)`|implicit rejection: records the `K_R` that R derives; responder aborts at R5|
|TV-s.6a|Replay of record → (0, 1) after it was processed|discarded, state unchanged|
|TV-s.6b|Record → (0, 2) delivered before → (0, 1)|(0, 2) discarded; then (0, 1) and (0, 2) accepted|
|TV-s.6c|Record → (0, 1) with one tag byte flipped (a forged record), then the genuine record|first discarded, receive state unchanged and no key retained; genuine record accepted|
|TV-s.6d|Duplicate REKEY_EK in TV-s.3|responder resends the identical REKEY_CT packet; no second encapsulation|

### 13.3 Recorded outputs

For TV-s.1: `esk1`, `esk2`, every coin block, `ek_e`, `dk_e`, `K_R`, `ct_R`, `n_I`, `TH_1`, `k_1`, `c_1`, `K_e`, `ct_e`, `K_I`, `ct_I`, `n_R`, `TH_2`, the three `km` terms and `km`, `t_2`, `TH_3`, the three `K` terms and `K`, `t_3`, both roots, and the three packets in hex. For record cases: per record `ck`, `mk`, nonce, associated data, `rc` and packet. For TV-s.3 additionally `ek'`, `dk'`, `ct'`, `K'`, `h`, the four `rk` terms and the four roots. Format: one JSON object per vector, hex strings, field names as above.

## References

[1] L. Pocero Fraile, C. Koulamas, A. P. Fournaris and E. Haleplidis, "KEM-based Authentication for EDHOC in Initiator-Known Responder (IKR) Scenarios," Internet-Draft draft-pocero-authkem-ikr-edhoc-03, 2026. https://datatracker.ietf.org/doc/html/draft-pocero-authkem-ikr-edhoc-03

[2] L. Pocero Fraile, C. Koulamas and A. P. Fournaris, "Reinventing EDHOC for the Post-Quantum Era," IEEE Access, vol. 13, pp. 196622–196640, 2025. doi:10.1109/ACCESS.2025.3633843

[3] G. Selander, J. Preuß Mattsson and F. Palombini, "Ephemeral Diffie-Hellman Over COSE (EDHOC)," RFC 9528, 2024. doi:10.17487/RFC9528

[4] C. Bormann and P. Hoffman, "Concise Binary Object Representation (CBOR)," RFC 8949 (STD 94), 2020. doi:10.17487/RFC8949

[5] C. Bormann, "Concise Binary Object Representation (CBOR) Sequences," RFC 8742, 2020. doi:10.17487/RFC8742

[6] NIST, "Module-Lattice-Based Key-Encapsulation Mechanism Standard," FIPS 203, 2024. doi:10.6028/NIST.FIPS.203

[7] J. Kelsey, S. Chang and R. Perlner, "SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash, and ParallelHash," NIST Special Publication 800-185, 2016. doi:10.6028/NIST.SP.800-185

[8] National Institute of Standards and Technology, "SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions," FIPS 202, 2015. doi:10.6028/NIST.FIPS.202

[9] M. Sönmez Turan, K. McKay, J. Kang, J. Kelsey and D. Chang, "Ascon-Based Lightweight Cryptography Standards for Constrained Devices," NIST Special Publication 800-232, 2025. doi:10.6028/NIST.SP.800-232

[10] M. Dworkin, "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC," NIST Special Publication 800-38D, 2007. doi:10.6028/NIST.SP.800-38D

[11] L. Chen, "Recommendation for Key Derivation Using Pseudorandom Functions," NIST Special Publication 800-108 Rev. 1 (updated 2024-02-02), 2022. doi:10.6028/NIST.SP.800-108r1-upd1

[12] D. J. Bernstein, K. Bhargavan, S. Bhasin, A. Chattopadhyay, T. K. Chia, M. J. Kannwischer, F. Kiefer, T. Paiva, P. Ravi and G. Tamvada, "KyberSlash: Exploiting secret-dependent division timings in Kyber implementations," IACR Transactions on Cryptographic Hardware and Embedded Systems, vol. 2025, no. 2, pp. 209–234, 2025. doi:10.46586/tches.v2025.i2.209-234

[13] Z. Shelby, K. Hartke and C. Bormann, "The Constrained Application Protocol (CoAP)," RFC 7252, 2014. doi:10.17487/RFC7252

[14] National Institute of Standards and Technology, "Recommendation for Random Number Generation Using Deterministic Random Bit Generators," NIST Special Publication 800-90A Rev. 1, 2015. https://csrc.nist.gov/pubs/sp/800/90/a/r1/final

[15] National Institute of Standards and Technology, "Recommendation for the Entropy Sources Used for Random Bit Generation," NIST Special Publication 800-90B, 2018. https://csrc.nist.gov/pubs/sp/800/90/b/final

[16] E. Barker et al., "Recommendation for Random Bit Generator (RBG) Constructions," NIST Special Publication 800-90C, 2025. https://csrc.nist.gov/pubs/sp/800/90/c/final
