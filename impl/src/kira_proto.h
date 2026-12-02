/* KIRA reference implementation: handshake, ratchet and re-key
 * (spec Sec. 4-9). Step names (I1..I16, R1..R19, I-a.., R-a..) refer to
 * ../../docs/specification.md. */
#ifndef KIRA_PROTO_H
#define KIRA_PROTO_H

#include <stddef.h>
#include <stdint.h>
#include "kira_prims.h"

#define KIRA_MAX_KID 16
#define KIRA_MAX_CID 8
#define KIRA_MAX_PKT 4096
#define KIRA_MAX_BODY 2048
#define KIRA_MAX_INDEX 0xffffffffu
#define KIRA_MAX_EPOCH 0xffffffffu

enum
{
  KIRA_OK = 0,
  KIRA_ACCEPT,       /* handshake accepted / record accepted */
  KIRA_DISCARD,      /* packet dropped, state unchanged */
  KIRA_RESEND,       /* duplicate REKEY_EK: stored REKEY_CT returned in resp */
  KIRA_CLOSED,       /* session closed (CLOSE record, protocol violation) */
  KIRA_DROP_R1,      /* R1: decoding failed / no credential for the suite */
  KIRA_ABORT_R2,     /* R2: ek_e failed the key check */
  KIRA_ABORT_R5,     /* R5: c_1 failed (incl. implicit rejection) */
  KIRA_ABORT_R6,     /* R6: kid_I unknown */
  KIRA_ABORT_I10,    /* I10: message_2 failed decoding */
  KIRA_ABORT_I13,    /* I13: t_2 wrong */
  KIRA_ABORT_R18,    /* R18: message_3 failed decoding or t_3 wrong */
  KIRA_ERR_RBG,      /* randomness failure */
  KIRA_ERR_STATE,    /* call not allowed in the current state */
  KIRA_ERR_INTERNAL  /* buffer or primitive failure */
};

/* Trace hook: called with the name and value of every intermediate that
 * impl/kat/SCHEMA.md lists (test-vector generation only; NULL otherwise). */
typedef void (*kira_trace_fn)(void *ctx, const char *name, const uint8_t *v,
                            size_t n);
/* Randomness: must fill out with n bytes from an approved RBG (spec C-4). */
typedef int (*kira_rbg_fn)(void *ctx, uint8_t *out, size_t n);

typedef struct
{
  kira_rbg_fn rbg;
  void *rbg_ctx;
  kira_trace_fn trace;
  void *trace_ctx;
} kira_env;

/* Own credential = one model identity (kid, suite), spec Sec. 5. */
typedef struct
{
  const kira_suite *suite;
  uint8_t kid[KIRA_MAX_KID];
  size_t kid_len;
  uint8_t ek[KIRA_MAX_EK];
  uint8_t dk[KIRA_MAX_DK];
  uint8_t sigma[32];
  uint8_t sigma_rk[32];
} kira_cred;

/* Directory entry for a peer (already checked and authenticated). */
typedef struct
{
  const kira_suite *suite;
  uint8_t kid[KIRA_MAX_KID];
  size_t kid_len;
  uint8_t ek[KIRA_MAX_EK];
} kira_peer;

typedef struct
{
  const kira_peer *entries;
  size_t n;
} kira_dir;

/* Established channel (spec Sec. 7). */
typedef struct
{
  const kira_suite *suite;
  const kira_cred *me;
  int role; /* 0 initiator, 1 responder; also the sending direction d */
  uint8_t ck_send[32], ck_recv[32];
  uint32_t e_send, i_send, e_recv, i_recv;
  uint8_t cid_own[KIRA_MAX_CID], cid_peer[KIRA_MAX_CID];
  size_t cid_own_len, cid_peer_len;
  uint8_t peer_kid[KIRA_MAX_KID];
  size_t peer_kid_len;
  uint32_t n_in_epoch; /* records sent + received in the current epoch */
  /* initiator re-key state (I-a, I-b) */
  int rekey_pending;
  uint32_t rk_j;
  uint8_t rk_ek[KIRA_MAX_EK], rk_dk[KIRA_MAX_DK];
  /* responder: hash of the last processed REKEY_EK packet and the REKEY_CT
   * packet it produced (kept until the next re-key), for duplicates */
  int have_rk_ct;
  uint8_t rk_ek_hash[32];
  uint8_t rk_ct_pkt[KIRA_MAX_PKT];
  size_t rk_ct_pkt_len;
  int closed;
} kira_chan;

typedef struct
{
  const kira_suite *suite;
  const kira_cred *me;
  kira_peer peer;
  uint8_t cid_I[KIRA_MAX_CID];
  size_t cid_I_len;
  /* secret state after I9 (spec Sec. 6.6) */
  uint8_t dk_e[KIRA_MAX_DK];
  uint8_t K_R[32];
  uint8_t n_I[32];
  /* public state */
  uint8_t TH_1[32];
  uint8_t c_1[KIRA_MAX_KID + 2 + 34 + KIRA_TAG];
  size_t c_1_len;
  int state; /* 0 idle, 1 waiting for m2, 2 done */
} kira_ini;

typedef struct
{
  const kira_suite *suite;
  const kira_cred *me;
  /* secret state after R16 */
  uint8_t km[32], K[32];
  uint8_t TH_3[32];
  uint8_t kid_I[KIRA_MAX_KID];
  size_t kid_I_len;
  uint8_t cid_I[KIRA_MAX_CID], cid_R[KIRA_MAX_CID];
  size_t cid_I_len, cid_R_len;
  uint8_t m2_pkt[KIRA_MAX_PKT];
  size_t m2_pkt_len;
  int state; /* 0 idle, 1 waiting for m3, 2 done */
} kira_resp;

/* I1-I9: writes m1_packet. */
int kira_ini_start(kira_ini *s, const kira_cred *me, const kira_peer *peer,
                 const uint8_t *cid_I, size_t cid_I_len, const kira_env *env,
                 uint8_t *out, size_t *out_len);
/* R1-R17: on success writes m2_packet; on KIRA_ABORT_R6 writes an error packet
 * (code 3); otherwise *out_len = 0. creds: the responder's credentials. */
int kira_resp_m1(kira_resp *s, const kira_cred *creds, size_t ncreds,
               const kira_dir *dir, const uint8_t *cid_R, size_t cid_R_len,
               const kira_env *env, const uint8_t *in, size_t in_len,
               uint8_t *out, size_t *out_len);
/* I10-I16: on KIRA_ACCEPT writes m3_packet and initializes ch. */
int kira_ini_m2(kira_ini *s, const kira_env *env, const uint8_t *in, size_t in_len,
              uint8_t *out, size_t *out_len, kira_chan *ch);
/* R18-R19: on KIRA_ACCEPT initializes ch. */
int kira_resp_m3(kira_resp *s, const kira_env *env, const uint8_t *in,
               size_t in_len, kira_chan *ch);

/* Record types (spec Sec. 7.2) */
enum
{
  KIRA_CT_APP = 0,
  KIRA_CT_REKEY_EK = 1,
  KIRA_CT_REKEY_CT = 2,
  KIRA_CT_CLOSE = 3
};

/* Send an APP or CLOSE record. */
int kira_send(kira_chan *ch, const kira_env *env, unsigned ctype,
            const uint8_t *body, size_t body_len, uint8_t *out,
            size_t *out_len);
/* Receive one record packet. KIRA_ACCEPT: *ctype and body are set; if the
 * record was a REKEY_EK (responder), resp holds the REKEY_CT packet to send.
 * KIRA_RESEND: resp holds the stored REKEY_CT packet. */
int kira_recv(kira_chan *ch, const kira_env *env, const uint8_t *in, size_t in_len,
            unsigned *ctype, uint8_t *body, size_t *body_len, uint8_t *resp,
            size_t *resp_len);
/* I-a, I-b: initiator starts a re-key; writes the REKEY_EK packet. */
int kira_rekey_start(kira_chan *ch, const kira_env *env, uint8_t *out,
                   size_t *out_len);
/* 1 if the initiator should start a re-key after n_rk records (spec 7.3). */
int kira_rekey_due(const kira_chan *ch, uint32_t n_rk);

void kira_ini_wipe(kira_ini *s);
void kira_resp_wipe(kira_resp *s);
void kira_chan_wipe(kira_chan *ch);

/* ---- helpers exposed for test-vector generation and tests ---- */
/* F(K, S, X) = KMAC256(K, X, 256, "QKIEv2 " || S), spec Sec. 4.1 */
void kira_F(uint8_t out[32], const uint8_t key[32], const char *label,
          const uint8_t *x, size_t xlen);
/* TH_2 per spec Sec. 4.4 */
void kira_th2(uint8_t out[32], const kira_suite *s, const uint8_t TH_1[32],
            const uint8_t *c_1, size_t c_1_len, const uint8_t *kid_I,
            size_t kid_I_len, const uint8_t *ek_I, const uint8_t n_I[32],
            const uint8_t *ct_e, const uint8_t *ct_I, const uint8_t n_R[32]);

#endif
