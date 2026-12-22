/* Copyright (C) 2026 Chris Burdess <dog@gnu.org>

   This file is part of quickstep.

   quickstep is free software: you can redistribute it and/or modify it
   under the terms of the GNU General Public License as published
   by the Free Software Foundation, either version 3 of the License, or
   (at your option) any later version.

   quickstep is distributed in the hope that it will be useful, but
   WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
   General Public License for more details.

   You should have received a copy of the GNU General Public
   License along with this program.  If not, see
   <https://www.gnu.org/licenses/>.  */

/* A scripted TLS 1.3 server peer for testing the client engine.

   It is built from the library's own message codecs, key schedule and
   signing, but it is not the server engine: it takes whole messages,
   makes fixed decisions, and exposes every secret so tests can compare
   both ends.  Faults are injected by the tests by editing the messages it
   returns.  */

#ifndef GQ_TST_TLSPEER_H
#define GQ_TST_TLSPEER_H

#include <quickstep/status.h>
#include <quickstep/policy.h>
#include <quickstep/tlsmsg.h>
#include <quickstep/transcript.h>
#include <quickstep/keysched.h>
#include <quickstep/kx.h>
#include <quickstep/sign.h>

#include "tst-util.h"
#include "certcomp.h"
#include "hpke.h"

#define FLIGHT_MAX 8

/* A flight is a list of whole handshake messages.  */
struct flight
{
  uint8_t data[16384];
  size_t off[FLIGHT_MAX], len[FLIGHT_MAX];
  int n;
  size_t used;
};

static inline void
flight_add (struct flight *f, const uint8_t *m, size_t n)
{
  memcpy (f->data + f->used, m, n);
  f->off[f->n] = f->used;
  f->len[f->n] = n;
  f->n++;
  f->used += n;
}

struct tst_peer
{
  gq_transcript *tr;
  enum gq_hash hash;
  enum gq_aead aead;
  uint16_t suite;
  size_t hlen;
  gq_ks ks;
  uint8_t chs[48], shs[48], cas[48], sas[48], exp[48], resm[48];

  /* Configuration.  */
  const gq_privkey *key;
  gq_slice chain[2];
  size_t n_chain;
  int quic;
  gq_slice tp;
  gq_slice alpn_pick;		/* Empty: send no ALPN.  */
  int force_hrr;
  unsigned hrr_group;
  int hrr_cookie;
  int request_cert;
  /* RFC 8879: send the Certificate as a CompressedCertificate made with this
     algorithm (0: plain).  COMPRESS_CLAIM is the uncompressed_length to say
     (0: the true one), and COMPRESS_NOISE sends noise in place of the
     compressed bytes.  An algorithm that is not built in gets noise too.  */
  unsigned compress_alg;
  size_t compress_claim;
  int compress_noise;
  unsigned pick_suite;		/* 0: server preference.  */
  unsigned pick_group;		/* 0: the client's first offered share.  */
  /* Encrypted Client Hello (RFC 9849): the client-facing server and the
     backend in one.  ECH_CONFIG is the ECHConfig we serve, with its key pair
     (an empty one: we know nothing of the extension).  A ClientHello whose
     outer extension we can open is answered as for the inner one it holds;
     any other is answered as for the outer one, with ECH_RETRY in the
     EncryptedExtensions if that is set.  ECH_BAD_SH and ECH_BAD_HRR spoil the
     confirmation we send.  */
  gq_slice ech_config;
  uint8_t ech_pk[GQI_HPKE_PK_MAX], ech_sk[GQI_HPKE_SK_MAX];
  gq_slice ech_retry;
  int ech_bad_sh, ech_bad_hrr;
  int ech_hrr_len;		/* A confirmation of this many octets in the HRR
				   (not 8) and no real one.  */

  /* Observed.  */
  int hrr_done;
  uint8_t sid[32];
  size_t sid_len;
  gq_slice client_tp;
  uint8_t client_tp_buf[512];
  size_t client_tp_len;
  int client_sent_cert;
  uint16_t chosen_group;
  int ech_accepted;		/* The ClientHello was opened.  */
  gqi_hpke_ctx ech_ctx;
  int ech_ctx_ok;
  uint8_t ech_inner[16384];	/* ClientHelloInner, as a message.  */
  size_t ech_inner_len;
  size_t ech_plain_len;		/* EncodedClientHelloInner, with its padding.  */
  int ech_pad_ok;		/* The padding was all zeros.  */
  size_t ech_n_compressed;	/* Extensions the ech_outer_extensions named.  */
  uint8_t ech_inner_random[32];
};

static inline int
peer_suite_params (unsigned s, enum gq_aead *a, enum gq_hash *h)
{
  switch (s)
    {
    case GQ_TLS_AES_128_GCM_SHA256:
      *a = GQ_AEAD_AES_128_GCM; *h = GQ_HASH_SHA256; return 1;
    case GQ_TLS_AES_256_GCM_SHA384:
      *a = GQ_AEAD_AES_256_GCM; *h = GQ_HASH_SHA384; return 1;
    case GQ_TLS_CHACHA20_POLY1305_SHA256:
      *a = GQ_AEAD_CHACHA20_POLY1305; *h = GQ_HASH_SHA256; return 1;
    default:
      return 0;
    }
}

static inline void
peer_finish_wbuf (gq_wbuf *w, struct flight *f, gq_transcript *tr)
{
  CHECK_EQ (gq_wbuf_status (w), GQ_OK);
  if (tr)
    gq_transcript_update (tr, w->p, w->len);
  flight_add (f, w->p, w->len);
}

static inline size_t
peer_cv_content (uint8_t *out, int server, const uint8_t *th, size_t hlen)
{
  memset (out, 0x20, 64);
  memcpy (out + 64, server ? "TLS 1.3, server CertificateVerify"
                           : "TLS 1.3, client CertificateVerify", 33);
  out[97] = 0;
  memcpy (out + 98, th, hlen);
  return 98 + hlen;
}

/* ---- Encrypted Client Hello ---- */

/* The whole of extension WANT (type, length and value) in the extension block
   EXTS, in RAW.  */
static inline int
peer_ext_raw (gq_slice exts, unsigned want, gq_slice *raw)
{
  gq_slice rest = exts, v;
  unsigned type;

  for (;;)
    {
      const uint8_t *start = rest.data;

      if (gq_ext_next (&rest, &type, &v) != 1)
        return 0;
      if (type == want)
        {
          raw->data = start;
          raw->len = (size_t) (rest.data - start);
          return 1;
        }
    }
}

/* Open the ECH extension of the ClientHello CH (a whole message), which is
   the parsed C, and make the ClientHelloInner message in P->ech_inner.
   Returns 1 if there was one for us to open, 0 if not.  */
static inline int
peer_ech_open (struct tst_peer *p, const uint8_t *ch, size_t chlen,
               const gq_client_hello *c)
{
  gq_slice v, cfg_raw = p->ech_config;
  gq_ech_client_hello e;
  gq_ech_config cfg;
  gqi_hpke_ctx ctx;
  uint8_t aad[16384], pt[16384], info[600], ext[16384];
  size_t pk_len, n, plain, off, i, ext_len = 0, nin;
  gq_client_hello inner;
  gq_slice cur, rest, oext;
  unsigned type;
  const uint8_t *q;
  gq_wbuf w;

  if (cfg_raw.len == 0 || !gq_ext_find (c->extensions, GQ_EXT_ENCRYPTED_CLIENT_HELLO, &v))
    return 0;
  if (gq_ech_client_hello_parse (v, &e) != GQ_OK || !e.outer
      || gq_ech_config_parse (cfg_raw, &cfg) != GQ_OK
      || e.config_id != cfg.config_id
      || !gq_ech_config_has_suite (&cfg, e.kdf_id, e.aead_id))
    return 0;
  pk_len = gqi_hpke_pk_len (cfg.kem_id);
  if (p->ech_ctx_ok)
    {
      if (e.enc.len != 0)
        return 0;
      ctx = p->ech_ctx;
    }
  else
    {
      memcpy (info, "tls ech", 8);			/* With the NUL.  */
      memcpy (info + 8, cfg_raw.data, cfg_raw.len);
      if (e.enc.len != pk_len
          || gqi_hpke_setup_r (cfg.kem_id, e.kdf_id, e.aead_id, e.enc.data,
                               e.enc.len, p->ech_sk,
                               gqi_hpke_sk_len (cfg.kem_id), p->ech_pk, pk_len,
                               info, 8 + cfg_raw.len, &ctx) != GQ_OK)
        return 0;
    }
  /* The associated data is the ClientHello with the payload zeroed.  */
  n = chlen - 4;
  memcpy (aad, ch + 4, n);
  off = (size_t) (e.payload.data - (ch + 4));
  memset (aad + off, 0, e.payload.len);
  if (e.payload.len < 16
      || gqi_hpke_open (&ctx, aad, n, e.payload.data, e.payload.len, pt,
                        e.payload.len - 16) != GQ_OK)
    return 0;
  p->ech_ctx = ctx;
  p->ech_ctx_ok = 1;
  plain = e.payload.len - 16;
  p->ech_plain_len = plain;

  /* EncodedClientHelloInner: a ClientHello with an empty session ID, then
     zeros.  Find where the ClientHello ends: 2 + 32 + 1, the suites, the
     compression methods, the extensions.  */
  i = 2 + 32 + 1;
  i += 2 + (((size_t) pt[i] << 8) | pt[i + 1]);
  i += 1 + pt[i];
  i += 2 + (((size_t) pt[i] << 8) | pt[i + 1]);
  if (i > plain || gq_client_hello_parse ((gq_slice) { pt, i }, &inner) != GQ_OK
      || inner.session_id.len != 0)
    return 0;
  p->ech_pad_ok = 1;
  for (nin = i; nin < plain; nin++)
    if (pt[nin] != 0)
      p->ech_pad_ok = 0;

  /* Put back the extensions that ech_outer_extensions stood for, each of
     which has to be in the outer one, in the order it lists.  */
  cur = inner.extensions;
  rest = c->extensions;
  p->ech_n_compressed = 0;
  for (;;)
    {
      const uint8_t *start = cur.data;
      int r = gq_ext_next (&cur, &type, &v);

      if (r != 1)
        break;
      if (type != 0xfd00)
        {
          memcpy (ext + ext_len, start, (size_t) (cur.data - start));
          ext_len += (size_t) (cur.data - start);
          continue;
        }
      /* OuterExtensions<2..254>: one octet of length, then the types.  */
      if (v.len < 3 || v.data[0] != v.len - 1 || (v.len - 1) % 2)
        return 0;
      for (q = v.data + 1; q < v.data + v.len; q += 2)
        {
          unsigned want = ((unsigned) q[0] << 8) | q[1];

          for (;;)
            {
              const uint8_t *os = rest.data;
              unsigned ot;
              gq_slice ov;

              if (gq_ext_next (&rest, &ot, &ov) != 1)
                return 0;			/* Not there, or out of order.  */
              if (ot == want)
                {
                  oext = (gq_slice) { os, (size_t) (rest.data - os) };
                  memcpy (ext + ext_len, oext.data, oext.len);
                  ext_len += oext.len;
                  p->ech_n_compressed++;
                  break;
                }
            }
        }
    }

  /* The message: the session ID is the outer one's.  */
  gq_wbuf_init (&w, p->ech_inner, sizeof p->ech_inner);
  gq_wbuf_hs_open (&w, GQ_HS_CLIENT_HELLO);
  gq_wbuf_u16 (&w, inner.legacy_version);
  gq_wbuf_bytes (&w, inner.random, 32);
  gq_wbuf_open (&w, 1);
  gq_wbuf_slice (&w, c->session_id);
  gq_wbuf_close (&w);
  gq_wbuf_open (&w, 2);
  gq_wbuf_slice (&w, inner.cipher_suites);
  gq_wbuf_close (&w);
  gq_wbuf_open (&w, 1);
  gq_wbuf_u8 (&w, 0);
  gq_wbuf_close (&w);
  gq_wbuf_open (&w, 2);
  gq_wbuf_bytes (&w, ext, ext_len);
  gq_wbuf_close (&w);
  gq_wbuf_close (&w);
  if (gq_wbuf_status (&w) != GQ_OK)
    return 0;
  p->ech_inner_len = w.len;
  memcpy (p->ech_inner_random, inner.random, 32);
  return 1;
}

/* Overwrite the 8 octets at OFFSET of MSG (a ServerHello or a
   HelloRetryRequest, zero there as it is) with the confirmation of RFC 9849
   section 7.2: the transcript so far, with the message, is hashed.  */
static inline void
peer_ech_confirm (struct tst_peer *p, uint8_t *msg, size_t len, size_t offset,
                  const char *label, int spoil)
{
  gq_transcript *tmp = NULL;
  uint8_t th[48], prk[48], out[8];

  memset (msg + offset, 0, 8);
  gq_transcript_copy (p->tr, &tmp);
  gq_transcript_update (tmp, msg, len);
  gq_transcript_hash (tmp, th, p->hlen);
  gq_transcript_free (tmp);
  gq_hkdf_extract (p->hash, NULL, 0, p->ech_inner_random, 32, prk, p->hlen);
  gq_hkdf_expand_label (p->hash, prk, p->hlen, label, th, p->hlen, out, 8);
  if (spoil)
    out[0] ^= 1;
  memcpy (msg + offset, out, 8);
}

/* Handle a ClientHello.  Fills INITIAL with ServerHello (or a
   HelloRetryRequest) and HS with the server's handshake flight.  */
static inline int
peer_handle_ch (struct tst_peer *p, const uint8_t *ch, size_t chlen,
                struct flight *initial, struct flight *hs)
{
  gq_client_hello c;
  gq_slice v, shares, kx, list;
  uint16_t group = 0, g;
  uint8_t buf[8192], th[48], shared[GQ_KX_SHARED_MAX], sh_kx[GQ_KX_SHARE_MAX];
  size_t i, slen, sharedlen;
  gq_wbuf w;
  gq_sh_params sp;
  gq_slice sid_echo;
  int r;
  static const uint16_t pref[] = { GQ_TLS_AES_128_GCM_SHA256,
                                   GQ_TLS_CHACHA20_POLY1305_SHA256,
                                   GQ_TLS_AES_256_GCM_SHA384 };

  memset (initial, 0, sizeof *initial);
  memset (hs, 0, sizeof *hs);
  r = gq_client_hello_parse ((gq_slice) { ch + 4, chlen - 4 }, &c);
  if (r != GQ_OK)
    return r;
  if (peer_ech_open (p, ch, chlen, &c))
    {
      /* Carry on with the ClientHelloInner as if it were what came.  */
      ch = p->ech_inner;
      chlen = p->ech_inner_len;
      r = gq_client_hello_parse ((gq_slice) { ch + 4, chlen - 4 }, &c);
      if (r != GQ_OK)
        return r;
      p->ech_accepted = 1;
    }
  p->sid_len = c.session_id.len;
  memcpy (p->sid, c.session_id.data, c.session_id.len);
  sid_echo = c.session_id;

  if (!gq_ext_find (c.extensions, GQ_EXT_SUPPORTED_VERSIONS, &v)
      || gq_list_u16 (v, 1, &list) != GQ_OK || !gq_u16_contains (list, 0x0304))
    return GQ_ERR_PROTOCOL;
  if (gq_ext_find (c.extensions, GQ_EXT_QUIC_TRANSPORT_PARAMETERS, &v))
    {
      memcpy (p->client_tp_buf, v.data, v.len);
      p->client_tp_len = v.len;
    }

  if (p->suite == 0)
    {
      if (p->pick_suite && gq_u16_contains (c.cipher_suites, p->pick_suite))
        p->suite = (uint16_t) p->pick_suite;
      else
        for (i = 0; i < 3 && p->suite == 0; i++)
          if (gq_u16_contains (c.cipher_suites, pref[i]))
            p->suite = pref[i];
      if (p->suite == 0 || !peer_suite_params (p->suite, &p->aead, &p->hash))
        return GQ_ERR_UNSUPPORTED;
      p->hlen = gq_hash_size (p->hash);
      gq_transcript_new (&p->tr, p->hash);
    }
  gq_transcript_update (p->tr, ch, chlen);

  /* HelloRetryRequest on demand, before looking at any share.  */
  if (p->force_hrr && !p->hrr_done)
    {
      uint8_t ck[] = { 0xc0, 0x0c, 0x1e };

      memset (&sp, 0, sizeof sp);
      sp.hello_retry_request = 1;
      sp.session_id_echo = sid_echo;
      sp.cipher_suite = p->suite;
      sp.group = (uint16_t) p->hrr_group;
      if (p->hrr_cookie)
        sp.cookie = (gq_slice) { ck, sizeof ck };
      gq_wbuf_init (&w, buf, sizeof buf);
      gq_build_server_hello (&w, &sp);
      if (p->ech_accepted)
        {
          /* encrypted_client_hello, eight octets, last: bump both lengths.  */
          size_t at = 4 + 2 + 32 + 1 + sp.session_id_echo.len + 2 + 1;
          size_t old = w.len, ext_len = ((size_t) buf[at] << 8) | buf[at + 1];
          size_t body = ((size_t) buf[1] << 16) | ((size_t) buf[2] << 8) | buf[3];
          size_t clen = p->ech_hrr_len ? (size_t) p->ech_hrr_len : 8;

          buf[old] = 0xfe;
          buf[old + 1] = 0x0d;
          buf[old + 2] = 0;
          buf[old + 3] = (uint8_t) clen;
          memset (buf + old + 4, 0, clen);
          w.len = old + 4 + clen;
          ext_len += 4 + clen;
          body += 4 + clen;
          buf[at] = (uint8_t) (ext_len >> 8);
          buf[at + 1] = (uint8_t) ext_len;
          buf[1] = (uint8_t) (body >> 16);
          buf[2] = (uint8_t) (body >> 8);
          buf[3] = (uint8_t) body;
          if (!p->ech_hrr_len)
            peer_ech_confirm (p, buf, w.len, old + 4,
                              "hrr ech accept confirmation", p->ech_bad_hrr);
        }
      gq_transcript_hello_retry (p->tr);
      peer_finish_wbuf (&w, initial, p->tr);
      p->hrr_done = 1;
      return GQ_OK;
    }

  /* Key share choice: the group we insisted on after a retry, else the
     configured one, else whatever the client listed first.  */
  if (!gq_ext_find (c.extensions, GQ_EXT_KEY_SHARE, &v)
      || gq_ext_key_share_client (v, &shares) != GQ_OK)
    return GQ_ERR_PROTOCOL;
  {
    gq_slice rest = shares;
    unsigned want = p->hrr_done ? p->hrr_group : p->pick_group;
    int found = 0;

    while (!found && gq_key_share_next (&rest, &g, &kx) == 1)
      if (want == 0 || g == want)
        {
          group = g;
          found = 1;
        }
    if (!found)
      return GQ_ERR_PROTOCOL;
  }
  p->chosen_group = group;

  r = gq_kx_respond (group, kx.data, kx.len, sh_kx, sizeof sh_kx,
                     &slen, shared, sizeof shared, &sharedlen);
  if (r != GQ_OK)
    return r;

  /* ServerHello.  */
  memset (&sp, 0, sizeof sp);
  {
    uint8_t rnd[32];

    gq_random (rnd, 32);
    sp.random = rnd;
    sp.session_id_echo = sid_echo;
    sp.cipher_suite = p->suite;
    sp.group = group;
    sp.key_exchange = (gq_slice) { sh_kx, slen };
    gq_wbuf_init (&w, buf, sizeof buf);
    gq_build_server_hello (&w, &sp);
    if (p->ech_accepted)		/* The last 8 octets of the random.  */
      peer_ech_confirm (p, buf, w.len, 4 + 2 + 24, "ech accept confirmation",
                        p->ech_bad_sh);
    peer_finish_wbuf (&w, initial, p->tr);
  }
  gq_ks_early (&p->ks, p->hash, NULL, 0);
  gq_ks_handshake (&p->ks, shared, sharedlen);
  gq_transcript_hash (p->tr, th, p->hlen);
  gq_ks_handshake_traffic (&p->ks, th, p->chs, p->shs);

  /* EncryptedExtensions.  */
  {
    gq_ext exts[4];
    size_t n = 0;
    uint8_t alpn[300], tpx[600];
    gq_wbuf a;

    if (p->alpn_pick.len)
      {
        gq_wbuf_init (&a, alpn, sizeof alpn);
        gq_wbuf_open (&a, 2);
        gq_wbuf_open (&a, 1);
        gq_wbuf_slice (&a, p->alpn_pick);
        gq_wbuf_close (&a);
        gq_wbuf_close (&a);
        exts[n].type = GQ_EXT_ALPN;
        exts[n].value = (gq_slice) { alpn, a.len };
        n++;
      }
    if (p->quic)
      {
        memcpy (tpx, p->tp.data, p->tp.len);
        exts[n].type = GQ_EXT_QUIC_TRANSPORT_PARAMETERS;
        exts[n].value = (gq_slice) { tpx, p->tp.len };
        n++;
      }
    if (!p->ech_accepted && p->ech_retry.len)
      {
        exts[n].type = GQ_EXT_ENCRYPTED_CLIENT_HELLO;
        exts[n].value = p->ech_retry;
        n++;
      }
    gq_wbuf_init (&w, buf, sizeof buf);
    gq_build_encrypted_extensions (&w, exts, n);
    peer_finish_wbuf (&w, hs, p->tr);
  }

  if (p->request_cert)
    {
      gq_wbuf_init (&w, buf, sizeof buf);
      gq_wbuf_hs_open (&w, GQ_HS_CERTIFICATE_REQUEST);
      gq_wbuf_open (&w, 1);
      gq_wbuf_u8 (&w, 0x5a);
      gq_wbuf_u8 (&w, 0xa5);
      gq_wbuf_close (&w);
      gq_wbuf_open (&w, 2);
      gq_wbuf_ext_open (&w, GQ_EXT_SIGNATURE_ALGORITHMS);
      gq_wbuf_open (&w, 2);
      gq_wbuf_u16 (&w, GQ_SIG_ED25519);
      gq_wbuf_u16 (&w, GQ_SIG_ECDSA_SECP256R1_SHA256);
      gq_wbuf_close (&w);
      gq_wbuf_close (&w);
      gq_wbuf_close (&w);
      gq_wbuf_close (&w);
      peer_finish_wbuf (&w, hs, p->tr);
    }

  gq_wbuf_init (&w, buf, sizeof buf);
  gq_build_certificate (&w, (gq_slice) { NULL, 0 }, p->chain, p->n_chain);
  if (p->compress_alg)
    {
      /* The body of the message is what is compressed, without its header
         (RFC 8879 section 4; the length is that of the body too).  */
      uint8_t comp[sizeof buf], packed[sizeof buf];
      size_t body = w.len - 4, cn = 0;
      gq_wbuf w2;

      if (p->compress_noise
          || gqi_certcomp_compress ((uint16_t) p->compress_alg, buf + 4, body,
                                    comp, sizeof comp, &cn) != GQ_OK)
        {
          cn = body < 64 ? body : 64;
          memset (comp, 0xa5, cn);
        }
      gq_wbuf_init (&w2, packed, sizeof packed);
      gq_build_compressed_certificate (&w2, (uint16_t) p->compress_alg,
                                       p->compress_claim ? p->compress_claim
                                                         : body,
                                       (gq_slice) { comp, cn });
      peer_finish_wbuf (&w2, hs, p->tr);
    }
  else
    peer_finish_wbuf (&w, hs, p->tr);

  {
    uint8_t content[200], sig[GQ_SIGNATURE_MAX];
    size_t cn, siglen;

    gq_transcript_hash (p->tr, th, p->hlen);
    cn = peer_cv_content (content, 1, th, p->hlen);
    r = gq_privkey_sign (p->key, GQ_SIG_ECDSA_SECP256R1_SHA256, content, cn,
                         sig, sizeof sig, &siglen);
    if (r != GQ_OK)
      return r;
    gq_wbuf_init (&w, buf, sizeof buf);
    gq_build_certificate_verify (&w, GQ_SIG_ECDSA_SECP256R1_SHA256,
                                 (gq_slice) { sig, siglen });
    peer_finish_wbuf (&w, hs, p->tr);
  }

  {
    uint8_t vd[48];

    gq_transcript_hash (p->tr, th, p->hlen);
    gq_finished_verify_data (p->hash, p->shs, th, vd);
    gq_wbuf_init (&w, buf, sizeof buf);
    gq_build_finished (&w, (gq_slice) { vd, p->hlen });
    peer_finish_wbuf (&w, hs, p->tr);
  }
  gq_transcript_hash (p->tr, th, p->hlen);
  gq_ks_master (&p->ks);
  gq_ks_app_traffic (&p->ks, th, p->cas, p->sas);
  gq_ks_exporter_master (&p->ks, th, p->exp);
  return GQ_OK;
}

/* Process the client's final flight: [Certificate [CertificateVerify]]
   Finished.  Returns GQ_OK, GQ_ERR_CRYPTO on a bad Finished/signature or
   GQ_ERR_PROTOCOL on a structural problem.  */
static inline int
peer_handle_client_flight (struct tst_peer *p, const uint8_t *d, size_t len)
{
  const uint8_t *q = d;
  size_t l = len;
  uint8_t th[48], want[48];
  gq_pubkey *leaf = NULL;
  int r = GQ_OK;

  p->client_sent_cert = 0;
  while (l >= 4)
    {
      size_t n = 4 + (((size_t) q[1] << 16) | ((size_t) q[2] << 8) | q[3]);
      gq_slice body = { q + 4, n - 4 };

      if (n > l)
        return GQ_ERR_PROTOCOL;
      if (q[0] == GQ_HS_CERTIFICATE)
        {
          gq_slice ctx, entries, der, ex;

          if (gq_certificate_parse (body, &ctx, &entries) != GQ_OK
              || ctx.len != 2 || ctx.data[0] != 0x5a)
            return GQ_ERR_PROTOCOL;
          if (gq_cert_entry_next (&entries, &der, &ex) == 1)
            {
              p->client_sent_cert = 1;
              if (gq_pubkey_from_cert (&leaf, der.data, der.len) != GQ_OK)
                return GQ_ERR_CERT;
            }
        }
      else if (q[0] == GQ_HS_CERTIFICATE_VERIFY)
        {
          uint16_t scheme;
          gq_slice sig;
          uint8_t content[200];
          size_t cn;

          if (!leaf
              || gq_certificate_verify_parse (body, &scheme, &sig) != GQ_OK)
            return GQ_ERR_PROTOCOL;
          gq_transcript_hash (p->tr, th, p->hlen);
          cn = peer_cv_content (content, 0, th, p->hlen);
          r = gq_pubkey_verify (leaf, scheme, content, cn, sig.data, sig.len);
          if (r != GQ_OK)
            return GQ_ERR_CRYPTO;
        }
      else if (q[0] == GQ_HS_FINISHED)
        {
          gq_transcript_hash (p->tr, th, p->hlen);
          gq_finished_verify_data (p->hash, p->chs, th, want);
          if (body.len != p->hlen || !gq_ct_equal (want, body.data, p->hlen))
            r = GQ_ERR_CRYPTO;
        }
      else
        return GQ_ERR_PROTOCOL;
      gq_transcript_update (p->tr, q, n);
      q += n;
      l -= n;
    }
  gq_pubkey_free (leaf);
  if (r == GQ_OK)
    {
      gq_transcript_hash (p->tr, th, p->hlen);
      gq_ks_resumption_master (&p->ks, th, p->resm);
    }
  return r;
}

#endif
