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

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <quickstep/status.h>
#include <quickstep/policy.h>
#include <quickstep/crypto.h>
#include <quickstep/transcript.h>
#include <quickstep/tlsmsg.h>
#include <quickstep/tls.h>
#include <quickstep/tls12.h>
#include <quickstep/tls12msg.h>

#define TRY(expr) do { int r_ = (expr); if (r_ != GQ_OK) return r_; } while (0)

#include "backend.h"
#include "tls_int.h"
#include "certcomp.h"

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */

uint64_t
gqi_now_ms (const gq_tls *t)
{
  return t->now_ns / 1000000;
}

int
gqi_fail (gq_tls *t, unsigned alert, int status)
{
  if (t->st != ST_FAILED)
    {
      t->st = ST_FAILED;
      t->alert = (int) alert;
      if (t->sink.alert)
        t->sink.alert (t->sink.user, alert);
    }
  return status;
}

/* Alert for a codec status.  */
int
gqi_fail_parse (gq_tls *t, int status)
{
  return gqi_fail (t, status == GQ_ERR_ENCODING ? GQ_ALERT_DECODE_ERROR
                                            : GQ_ALERT_ILLEGAL_PARAMETER,
               status < 0 ? status : GQ_ERR_PROTOCOL);
}

int
gqi_suite_params (unsigned suite, enum gq_aead *aead, enum gq_hash *hash)
{
  switch (suite)
    {
    case GQ_TLS_AES_128_GCM_SHA256:
      *aead = GQ_AEAD_AES_128_GCM; *hash = GQ_HASH_SHA256; return 1;
    case GQ_TLS_AES_256_GCM_SHA384:
      *aead = GQ_AEAD_AES_256_GCM; *hash = GQ_HASH_SHA384; return 1;
    case GQ_TLS_CHACHA20_POLY1305_SHA256:
      *aead = GQ_AEAD_CHACHA20_POLY1305; *hash = GQ_HASH_SHA256; return 1;
    default:
      return 0;
    }
}

int
gqi_rnd (gq_tls *t, void *buf, size_t n)
{
  if (t->cfg.hooks.random)
    return t->cfg.hooks.random (t->cfg.hooks.user, buf, n) ? GQ_ERR_CRYPTO
                                                            : GQ_OK;
  return gq_random (buf, n);
}

int
gqi_emit (gq_tls *t, enum gq_level level, const uint8_t *data, size_t len)
{
  if (t->sink.send (t->sink.user, level, data, len))
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_HANDLER);
  return GQ_OK;
}

/* Report a secret to the key log, in the NSS format.  Only the first
   secret of each level and direction is logged: a KeyUpdate's secret is
   derived from it by whoever reads the log.  */
static void
keylog_secret (gq_tls *t, enum gq_level level, enum gq_dir dir,
               const uint8_t *secret, size_t len)
{
  static const char hex[] = "0123456789abcdef";
  const char *label = NULL;
  const uint8_t *random;
  unsigned bit = 1u << ((unsigned) level * 2 + (unsigned) dir);
  int from_client = (t->role == ROLE_CLIENT) == (dir == GQ_DIR_WRITE);
  char line[64 + 2 * 32 + 2 * GQ_MAX_HASH_LEN + 8], *p = line;
  size_t i;

  if (t->cfg.keylog == NULL || (t->keylogged & bit))
    return;
  t->keylogged |= bit;
  if (level == GQ_LEVEL_EARLY)
    label = "CLIENT_EARLY_TRAFFIC_SECRET";
  else if (level == GQ_LEVEL_HANDSHAKE)
    label = from_client ? "CLIENT_HANDSHAKE_TRAFFIC_SECRET"
                        : "SERVER_HANDSHAKE_TRAFFIC_SECRET";
  else if (level == GQ_LEVEL_APPLICATION)
    label = from_client ? "CLIENT_TRAFFIC_SECRET_0"
                        : "SERVER_TRAFFIC_SECRET_0";
  if (label == NULL)
    return;
  random = t->role == ROLE_CLIENT ? t->random : t->ch_random;
  p += sprintf (p, "%s ", label);
  for (i = 0; i < 32; i++)
    {
      *p++ = hex[random[i] >> 4];
      *p++ = hex[random[i] & 15];
    }
  *p++ = ' ';
  for (i = 0; i < len; i++)
    {
      *p++ = hex[secret[i] >> 4];
      *p++ = hex[secret[i] & 15];
    }
  *p = 0;
  t->cfg.keylog (t->cfg.keylog_user, line);
  gq_wipe (line, sizeof line);
}

int
gqi_emit_secret (gq_tls *t, enum gq_level level, enum gq_dir dir,
             const uint8_t *secret)
{
  gq_tls_secret s;
  int r;

  memset (&s, 0, sizeof s);
  s.level = level;
  s.dir = dir;
  s.aead = t->aead;
  s.hash = t->hash;
  s.len = t->hlen;
  memcpy (s.secret, secret, t->hlen);
  keylog_secret (t, level, dir, secret, t->hlen);
  r = t->sink.secret (t->sink.user, &s);
  gq_wipe (&s, sizeof s);
  return r ? gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_HANDLER) : GQ_OK;
}

/* As gqi_emit_secret, for a secret of a suite other than the one negotiated
   (yet): the early traffic secret comes from the resumed session's suite.  */
int
gqi_emit_secret_as (gq_tls *t, enum gq_level level, enum gq_dir dir,
                    enum gq_aead aead, enum gq_hash hash,
                    const uint8_t *secret)
{
  gq_tls_secret s;
  int r;

  memset (&s, 0, sizeof s);
  s.level = level;
  s.dir = dir;
  s.aead = aead;
  s.hash = hash;
  s.len = gq_hash_size (hash);
  memcpy (s.secret, secret, s.len);
  keylog_secret (t, level, dir, secret, s.len);
  r = t->sink.secret (t->sink.user, &s);
  gq_wipe (&s, sizeof s);
  return r ? gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_HANDLER) : GQ_OK;
}

/* Feed a message to the transcript(s) in use.  */
int
gqi_tr_update (gq_tls *t, gq_slice msg)
{
  if (t->tr)
    return gq_transcript_update (t->tr, msg.data, msg.len);
  TRY (gq_transcript_update (t->t256, msg.data, msg.len));
  return gq_transcript_update (t->t384, msg.data, msg.len);
}

int
gqi_tr_hash (gq_tls *t, uint8_t *out)
{
  return gq_transcript_hash (t->tr, out, t->hlen);
}

int
gqi_in_list (const uint16_t *l, size_t n, unsigned v)
{
  size_t i;

  for (i = 0; i < n; i++)
    if (l[i] == v)
      return 1;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Creation                                                           */
/* ------------------------------------------------------------------ */

static void
filter_list (uint16_t *dst, size_t *n, size_t cap, const uint16_t *src,
             size_t ns, int (*ok) (unsigned))
{
  size_t i;

  *n = 0;
  for (i = 0; i < ns && *n < cap; i++)
    if (ok (src[i]) && !gqi_in_list (dst, *n, src[i]))
      dst[(*n)++] = src[i];
}

static int
ok_suite (unsigned s)
{
  return gq_policy_allows_suite (GQ_TLS_1_3, s);
}

static int
ok_sig (unsigned s)
{
  return gq_policy_allows_sigscheme (GQ_TLS_1_3, s)
    && gq_sigscheme_available (s);
}

/* Apply policy filtering (and defaults) to the preference lists.  */
void
gqi_filter_lists (gq_tls *t, const uint16_t *suites, size_t n_suites,
                  const uint16_t *groups, size_t n_groups,
                  const uint16_t *sigs, size_t n_sigs)
{
  const uint16_t *l;
  size_t n;

  l = suites ? suites : gq_policy_default_suites (GQ_TLS_1_3, &n);
  n = suites ? n_suites : n;
  filter_list (t->suites, &t->n_suites, MAX_SUITES, l, n, ok_suite);
  l = groups ? groups : gq_policy_default_groups (&n);
  n = groups ? n_groups : n;
  filter_list (t->groups, &t->n_groups, MAX_GROUPS, l, n,
               gq_policy_allows_group);
  l = sigs ? sigs : gq_policy_default_sigschemes (&n);
  n = sigs ? n_sigs : n;
  filter_list (t->sigs, &t->n_sigs, MAX_SIGS, l, n, ok_sig);
}

int
gq_tls_record_limits (const gq_tls *t, uint16_t *send_limit,
                      uint16_t *recv_limit)
{
  if (send_limit)
    *send_limit = t->info.record_send_limit;
  if (recv_limit)
    *recv_limit = t->info.record_recv_limit;
  return t->info.record_send_limit != 0;
}

/* Take the first configuration of the list we can use, and the HPKE context
   for it: the enc is to go in the first ClientHelloOuter.  GQ_ERR_ENCODING if
   the list is not one, GQ_ERR_UNSUPPORTED if there is nothing in it for us
   (including a key that is not one).  */
static int
ech_choose_config (gq_tls *t)
{
  const gq_tls_config *cfg = &t->cfg;
  uint8_t *info;
  gq_slice raw;
  gq_ech_config c;
  unsigned kdf, aead;
  size_t n;
  int r;

  r = gqi_ech_select ((gq_slice) { cfg->ech_config_list,
                                   cfg->ech_config_list_len },
                      &c, &kdf, &aead);
  if (r != GQ_OK)
    return r;
  raw = c.raw;
  /* info = "tls ech" || 0x00 || ECHConfig (section 6.1).  */
  info = malloc (8 + raw.len);
  if (info == NULL)
    return GQ_ERR_NOMEM;
  memcpy (info, "tls ech", 8);
  memcpy (info + 8, raw.data, raw.len);
  n = 8 + raw.len;
  r = gqi_hpke_setup_s (c.kem_id, kdf, aead, c.public_key.data,
                        c.public_key.len, info, n, t->ech_enc, &t->ech_ctx);
  free (info);
  if (r != GQ_OK)
    return GQ_ERR_UNSUPPORTED;
  t->ech_cfg = c;
  t->ech_kdf = kdf;
  t->ech_aead = aead;
  t->ech_enc_len = gqi_hpke_pk_len (c.kem_id);
  memcpy (t->ech_public, c.public_name.data, c.public_name.len);
  t->ech_public[c.public_name.len] = 0;
  t->ech = GQ_ECH_OFFERED;
  t->ech_real = 1;
  return GQ_OK;
}

int
gq_tls_client_new (gq_tls **out, const gq_tls_config *cfg,
                   const gq_tls_sink *sink)
{
  gq_tls *t;

  if (out == NULL || cfg == NULL || sink == NULL || sink->send == NULL
      || sink->secret == NULL)
    return GQ_ERR_INVAL;
  /* A client certificate signed elsewhere needs the sink to ask for the
     signature.  */
  if (gq_privkey_is_external (cfg->client_key) && sink->sign == NULL)
    return GQ_ERR_INVAL;
  /* DANE: records of the server's, which take the place of the trust store,
     and are not to be silently set aside: not for a callback of the
     application's, which decides on its own, nor for the TLS 1.2 engine,
     which does not do them.  Records none of which can be used are the
     application's to turn into a decision, so they are refused, and so is
     a count without an array.  */
  if (cfg->n_tlsa != 0)
    {
      size_t k;
      int usable = 0;

      if (cfg->tlsa == NULL || sink->verify_peer != NULL || cfg->also_tls12)
        return GQ_ERR_INVAL;
      for (k = 0; k < cfg->n_tlsa; k++)
        usable |= gq_tlsa_usable (&cfg->tlsa[k]);
      if (!usable)
        return GQ_ERR_INVAL;
    }
  /* Refuse to run unauthenticated by accident.  */
  if (cfg->trust == NULL && sink->verify_peer == NULL && cfg->n_tlsa == 0)
    return GQ_ERR_INVAL;
  /* The built-in check validates the chain for the name given and for no
     name at all if there is none, which any certificate of any trusted CA
     passes.  Do not let a forgotten server_name do that.  */
  if (sink->verify_peer == NULL && cfg->server_name == NULL
      && !cfg->no_name_check)
    return GQ_ERR_INVAL;
  if (cfg->server_name && strlen (cfg->server_name) > 255)
    return GQ_ERR_INVAL;
  if ((cfg->quic || cfg->transport_params)
      && (cfg->transport_params == NULL || cfg->n_alpn == 0))
    return GQ_ERR_INVAL;
  /* DTLS 1.3 has no 0-RTT here and is not QUIC.  */
  if (cfg->dtls && (cfg->quic || cfg->transport_params || cfg->early_data))
    return GQ_ERR_INVAL;
  if (cfg->n_alpn && cfg->alpn == NULL)
    return GQ_ERR_INVAL;
  /* record_size_limit: 64 to 65535 (RFC 8449 section 4), for TLS 1.3 and
     DTLS 1.3: QUIC has no records, and a TLS 1.2 server that took the
     extension would have it taken for granted.  */
  if (cfg->record_size_limit != 0
      && (cfg->record_size_limit < 64 || cfg->record_size_limit > 65535
          || cfg->quic || cfg->transport_params || cfg->also_tls12))
    return GQ_ERR_INVAL;
  /* Encrypted Client Hello is for TLS 1.3 alone (over a byte stream, QUIC or
     DTLS 1.3, not with a fallback to 1.2), and a list has to be a list.  */
  if ((cfg->ech_config_list_len != 0 && cfg->ech_config_list == NULL)
      || (cfg->ech_required && cfg->ech_config_list_len == 0)
      || (cfg->ech_config_list_len != 0 && cfg->also_tls12))
    return GQ_ERR_INVAL;
  TRY (gqb_ready ());

  t = calloc (1, sizeof *t);
  if (t == NULL)
    return GQ_ERR_NOMEM;
  t->role = ROLE_CLIENT;
  t->cfg = *cfg;
  t->sink = *sink;
  t->quic = cfg->quic || cfg->transport_params != NULL;
  t->dtls = cfg->dtls != 0;
  t->alert = -1;
  /* More than a record can hold is offered as the most there is.  */
  t->rsl_own = (uint16_t) (cfg->record_size_limit > GQ_RSL_MAX
                           ? GQ_RSL_MAX : cfg->record_size_limit);
  if (t->cfg.max_message_len == 0)
    t->cfg.max_message_len = 65536;
  t->n_cc = cfg->no_certificate_compression ? 0 : gqi_certcomp_list (t->cc_algs);

  if (cfg->ech_config_list_len != 0)
    {
      int r = ech_choose_config (t);

      if (r != GQ_OK && (r != GQ_ERR_UNSUPPORTED || cfg->ech_required))
        {
          gq_wipe (t, sizeof *t);
          free (t);
          return r;
        }
    }
  if (t->ech == GQ_ECH_NONE && cfg->ech_grease)
    t->ech = GQ_ECH_GREASE;
  t->info.ech = t->ech == GQ_ECH_OFFERED ? GQ_ECH_NONE : t->ech;

  if (cfg->also_tls12)
    {
      if (cfg->quic || cfg->transport_params
          || gq_tls12_client_offer (cfg, t->suites12, &t->n_suites12,
                                    t->sigs12, &t->n_sigs12) != GQ_OK)
        {
          free (t);
          return GQ_ERR_INVAL;
        }
    }
  gqi_filter_lists (t, cfg->suites, cfg->n_suites, cfg->groups, cfg->n_groups,
                    cfg->sigschemes, cfg->n_sigschemes);
  if (t->n_suites == 0 || t->n_groups == 0 || t->n_sigs == 0)
    {
      free (t);
      return GQ_ERR_INVAL;
    }
  if (gq_transcript_new (&t->t256, GQ_HASH_SHA256) != GQ_OK
      || gq_transcript_new (&t->t384, GQ_HASH_SHA384) != GQ_OK
      || (t->ech_real && (gq_transcript_new (&t->o256, GQ_HASH_SHA256) != GQ_OK
                          || gq_transcript_new (&t->o384, GQ_HASH_SHA384)
                             != GQ_OK)))
    {
      gq_tls_free (t);
      return GQ_ERR_NOMEM;
    }
  t->st = ST_NEW;
  *out = t;
  return GQ_OK;
}

int
gq_tls_ech_status (const gq_tls *t)
{
  return t == NULL ? GQ_ECH_NONE : t->ech;
}

int
gq_tls_ech_retry_configs (const gq_tls *t, const uint8_t **list, size_t *len)
{
  /* Only a connection that was given up because ECH was not accepted, after
     the certificate was good for the public name, has anything to believe.  */
  if (t == NULL || list == NULL || len == NULL || t->role != ROLE_CLIENT
      || t->ech != GQ_ECH_REJECTED
      || t->alert != GQ_ALERT_ECH_REQUIRED)
    return GQ_ERR_INVAL;
  *list = t->ech_retry;
  *len = t->ech_retry_len;
  return GQ_OK;
}

void
gq_tls_free (gq_tls *t)
{
  if (t == NULL)
    return;
  gq_transcript_free (t->t256);
  gq_transcript_free (t->t384);
  gq_transcript_free (t->tr);	/* The one in use, once the hash is chosen.  */
  gq_transcript_free (t->o256);
  gq_transcript_free (t->o384);
  gqi_hpke_wipe (&t->ech_ctx);
  free (t->ech_retry);
  free (t->grease);
  gq_pubkey_free (t->peer_key);
  if (t->msg)
    {
      gq_wipe (t->msg, t->msg_cap);
      free (t->msg);
    }
  gq_wipe (t, sizeof *t);
  free (t);
}

/* ------------------------------------------------------------------ */
/* ClientHello                                                        */
/* ------------------------------------------------------------------ */

/* A group with an ML-KEM part, hybrid or pure: its key share is a
   kilobyte or more, and a plain-curve share may stand in for it.  */
static int
is_pq (unsigned g)
{
  return g == GQ_GROUP_X25519_MLKEM768 || g == GQ_GROUP_SECP256R1_MLKEM768
    || g == GQ_GROUP_SECP384R1_MLKEM1024 || g == GQ_GROUP_MLKEM512
    || g == GQ_GROUP_MLKEM768 || g == GQ_GROUP_MLKEM1024;
}

static int
gen_kx (gq_tls *t, unsigned group, gq_kx_key *key)
{
  if (t->cfg.hooks.kx_generate)
    return t->cfg.hooks.kx_generate (t->cfg.hooks.user, group, key)
      ? GQ_ERR_CRYPTO : GQ_OK;
  return gq_kx_generate (group, key);
}

/* Legacy RSA PKCS#1 schemes are advertised only for certificate
   signatures (signature_algorithms_cert), never for CertificateVerify,
   so servers with common RSA chains can still answer.  */
static const uint16_t cert_only_sigs[] = { 0x0401, 0x0501, 0x0601 };

/* Which ClientHello put_ch makes.  An ordinary one, or one of the three of an
   Encrypted Client Hello offer (RFC 9849): the ClientHelloInner as it is
   hashed; the EncodedClientHelloInner (section 5.1), which has no session ID
   and no message header and stands in the extensions that the outer one
   repeats with one ech_outer_extensions; and the ClientHelloOuter, with the
   extension of the outer form last and a payload of zeros for the sealed
   one.  */
enum chmode { CH_PLAIN, CH_INNER, CH_ENCODED, CH_OUTER };

struct ch_form
{
  enum chmode mode;
  gq_wbuf *scratch;		/* CH_ENCODED: where the extensions that are
				   replaced are written, and thrown away.  */
  unsigned kdf, aead;		/* CH_OUTER: the extension.  */
  unsigned config_id;
  gq_slice enc, payload;
};

#define GQ_EXT_ECH_OUTER_EXTENSIONS 0xfd00

static void
put_ch (gq_tls *t, gq_wbuf *w, int second, size_t *binders_off,
        const struct ch_form *f)
{
  size_t i, nshares = second ? (t->n_kx ? 1 : 0) : t->n_kx;
  static const uint8_t zeros[GQ_MAX_HASH_LEN];
  gq_wbuf *main_w = w;
  uint16_t run[24];
  size_t n_run = 0;
  /* The TLS 1.2 offer is for an ordinary ClientHello.  */
  size_t n12 = f->mode == CH_PLAIN ? t->n_suites12 : 0;
  const char *sni = f->mode == CH_OUTER ? t->ech_public : t->cfg.server_name;

/* An extension of the run that the outer ClientHello repeats: in the encoded
   inner one it is only named.  */
#define RUN_EXT(type) \
  do \
    { \
      if (f->mode == CH_ENCODED && n_run < sizeof run / sizeof run[0]) \
        { \
          run[n_run++] = (uint16_t) (type); \
          w = f->scratch; \
        } \
      gq_wbuf_ext_open (w, (type)); \
    } \
  while (0)

  if (f->mode != CH_ENCODED)
    gq_wbuf_hs_open (w, GQ_HS_CLIENT_HELLO);
  gq_wbuf_u16 (w, t->dtls ? 0xfefd : 0x0303);
  gq_wbuf_bytes (w, f->mode == CH_OUTER ? t->orandom : t->random, 32);
  gq_wbuf_open (w, 1);
  gq_wbuf_bytes (w, t->sid, f->mode == CH_ENCODED ? 0 : t->sid_len);
  gq_wbuf_close (w);
  if (t->dtls)			/* legacy_cookie: always empty (RFC 9147 5.3).  */
    gq_wbuf_u8 (w, 0);
  gq_wbuf_open (w, 2);
  for (i = 0; i < t->n_suites; i++)
    gq_wbuf_u16 (w, t->suites[i]);
  for (i = 0; i < n12; i++)
    gq_wbuf_u16 (w, t->suites12[i]);
  gq_wbuf_close (w);
  gq_wbuf_open (w, 1);
  gq_wbuf_u8 (w, 0);
  gq_wbuf_close (w);

  gq_wbuf_open (w, 2);
  if (t->dtls && second && t->cookie_len)
    {
      /* First, so that it is in the first fragment of a fragmented hello
         (see dtlscookie.h).  */
      gq_wbuf_ext_open (w, GQ_EXT_COOKIE);
      gq_wbuf_open (w, 2);
      gq_wbuf_bytes (w, t->cookie, t->cookie_len);
      gq_wbuf_close (w);
      gq_wbuf_close (w);
    }
  if (sni)
    {
      gq_wbuf_ext_open (w, GQ_EXT_SERVER_NAME);
      gq_wbuf_open (w, 2);
      gq_wbuf_u8 (w, 0);
      gq_wbuf_open (w, 2);
      gq_wbuf_bytes (w, sni, strlen (sni));
      gq_wbuf_close (w);
      gq_wbuf_close (w);
      gq_wbuf_close (w);
    }
  RUN_EXT (GQ_EXT_SUPPORTED_GROUPS);
  gq_wbuf_open (w, 2);
  for (i = 0; i < t->n_groups; i++)
    gq_wbuf_u16 (w, t->groups[i]);
  gq_wbuf_close (w);
  gq_wbuf_close (w);
  RUN_EXT (GQ_EXT_SIGNATURE_ALGORITHMS);
  gq_wbuf_open (w, 2);
  for (i = 0; i < t->n_sigs; i++)
    gq_wbuf_u16 (w, t->sigs[i]);
  /* Also what a TLS 1.2 server may sign its key exchange with.  */
  for (i = 0; i < (n12 ? t->n_sigs12 : 0); i++)
    {
      size_t k;
      int dup = 0;

      for (k = 0; k < t->n_sigs; k++)
        dup |= t->sigs[k] == t->sigs12[i];
      if (!dup)
        gq_wbuf_u16 (w, t->sigs12[i]);
    }
  gq_wbuf_close (w);
  gq_wbuf_close (w);
  RUN_EXT (50);					/* signature_algorithms_cert */
  gq_wbuf_open (w, 2);
  for (i = 0; i < t->n_sigs; i++)
    gq_wbuf_u16 (w, t->sigs[i]);
  for (i = 0; i < sizeof cert_only_sigs / sizeof cert_only_sigs[0]; i++)
    gq_wbuf_u16 (w, cert_only_sigs[i]);
  gq_wbuf_close (w);
  gq_wbuf_close (w);
  RUN_EXT (GQ_EXT_SUPPORTED_VERSIONS);
  gq_wbuf_open (w, 1);
  gq_wbuf_u16 (w, t->dtls ? 0xfefc : 0x0304);
  if (n12)
    gq_wbuf_u16 (w, t->dtls ? 0xfefd : 0x0303);
  gq_wbuf_close (w);
  gq_wbuf_close (w);
  RUN_EXT (GQ_EXT_KEY_SHARE);
  gq_wbuf_open (w, 2);
  for (i = 0; i < nshares; i++)
    {
      gq_wbuf_u16 (w, t->kx[i].group);
      gq_wbuf_open (w, 2);
      gq_wbuf_bytes (w, t->kx[i].share, t->kx[i].share_len);
      gq_wbuf_close (w);
    }
  gq_wbuf_close (w);
  gq_wbuf_close (w);
  if (t->cfg.n_alpn)
    {
      RUN_EXT (GQ_EXT_ALPN);
      gq_wbuf_open (w, 2);
      for (i = 0; i < t->cfg.n_alpn; i++)
        {
          gq_wbuf_open (w, 1);
          gq_wbuf_slice (w, t->cfg.alpn[i]);
          gq_wbuf_close (w);
        }
      gq_wbuf_close (w);
      gq_wbuf_close (w);
    }
  if (n12)
    {
      /* The TLS 1.2 profile's hardening extensions (extended master secret,
         secure renegotiation indication), the point format and the empty
         ticket request, which a TLS 1.2 server answers.  A TLS 1.3 server
         ignores all of them.  */
      gq_wbuf_ext_open (w, GQ_EXT12_EXTENDED_MASTER_SECRET);
      gq_wbuf_close (w);
      gq_wbuf_ext_open (w, GQ_EXT12_RENEGOTIATION_INFO);
      gq_wbuf_u8 (w, 0);
      gq_wbuf_close (w);
      gq_wbuf_ext_open (w, GQ_EXT12_EC_POINT_FORMATS);
      gq_wbuf_open (w, 1);
      gq_wbuf_u8 (w, 0);
      gq_wbuf_close (w);
      gq_wbuf_close (w);
      gq_wbuf_ext_open (w, GQ_EXT12_SESSION_TICKET);
      gq_wbuf_close (w);
    }
  if (t->quic)
    {
      RUN_EXT (GQ_EXT_QUIC_TRANSPORT_PARAMETERS);
      gq_wbuf_bytes (w, t->cfg.transport_params, t->cfg.transport_params_len);
      gq_wbuf_close (w);
    }
  if (t->rsl_own)
    {
      RUN_EXT (GQ_EXT_RECORD_SIZE_LIMIT);
      gq_wbuf_u16 (w, t->rsl_own);
      gq_wbuf_close (w);
    }
  if (t->n_cc)
    {
      size_t k;

      RUN_EXT (GQ_EXT_COMPRESS_CERTIFICATE);
      gq_wbuf_open (w, 1);
      for (k = 0; k < t->n_cc; k++)
        gq_wbuf_u16 (w, t->cc_algs[k]);
      gq_wbuf_close (w);
      gq_wbuf_close (w);
    }
  if (second && t->cookie_len && !t->dtls)
    {
      RUN_EXT (GQ_EXT_COOKIE);
      gq_wbuf_open (w, 2);
      gq_wbuf_bytes (w, t->cookie, t->cookie_len);
      gq_wbuf_close (w);
      gq_wbuf_close (w);
    }
  /* Always say we accept tickets (psk_dhe_ke), so a server may issue them
     even on a first connection.  pre_shared_key, if we have a session to
     resume, must come last; its binder is a placeholder here and is filled
     in once the rest of the message is final.  */
  RUN_EXT (GQ_EXT_PSK_KEY_EXCHANGE_MODES);
  gq_wbuf_open (w, 1);
  gq_wbuf_u8 (w, GQ_PSK_DHE_KE);
  gq_wbuf_close (w);
  gq_wbuf_close (w);
  /* The run ends.  In the encoded inner ClientHello what it held is named in
     an ech_outer_extensions, in the same order (section 5.1).  */
  w = main_w;
  if (f->mode == CH_ENCODED && n_run)
    {
      gq_wbuf_ext_open (w, GQ_EXT_ECH_OUTER_EXTENSIONS);
      gq_wbuf_open (w, 1);
      for (i = 0; i < n_run; i++)
        gq_wbuf_u16 (w, run[i]);
      gq_wbuf_close (w);
      gq_wbuf_close (w);
    }
  switch (f->mode)
    {
    case CH_INNER:
    case CH_ENCODED:
      gq_build_ech_inner_ext (w);
      break;
    case CH_OUTER:
      gq_build_ech_outer_ext (w, f->kdf, f->aead, f->config_id, f->enc,
                              f->payload);
      break;
    default:
      /* A decoy, if that is what this connection is to show.  */
      if (t->ech == GQ_ECH_GREASE && t->grease)
        gq_wbuf_bytes (w, t->grease, t->grease_len);
      break;
    }
  if (t->early_offered && !second)
    {
      gq_wbuf_ext_open (w, GQ_EXT_EARLY_DATA);	/* Empty; before the PSK.  */
      gq_wbuf_close (w);
    }
  if (t->offered)
    {
      const gq_tls_session *r = t->offered;
      uint64_t now = gqi_now_ms (t);
      uint32_t age = (uint32_t) ((now > r->received_ms ? now - r->received_ms
                                                       : 0) + r->age_add);

      gq_wbuf_ext_open (w, GQ_EXT_PRE_SHARED_KEY);
      gq_wbuf_open (w, 2);			/* identities */
      gq_wbuf_open (w, 2);
      gq_wbuf_bytes (w, r->ticket, r->ticket_len);
      gq_wbuf_close (w);
      gq_wbuf_u32 (w, age);
      gq_wbuf_close (w);
      *binders_off = w->len;
      gq_wbuf_open (w, 2);			/* binders */
      gq_wbuf_open (w, 1);
      gq_wbuf_bytes (w, zeros, r->psk_len);
      gq_wbuf_close (w);
      gq_wbuf_close (w);
      gq_wbuf_close (w);
    }
  gq_wbuf_close (w);
  if (f->mode != CH_ENCODED)
    gq_wbuf_close (w);
#undef RUN_EXT
}

/* Compute the PSK binder over the ClientHello truncated before the binders
   (RFC 8446 section 4.2.11.2) and write it over the placeholder.  After a
   HelloRetryRequest the transcript so far (message_hash and the retry) is
   part of the input.  */
static int
fill_binder (gq_tls *t, uint8_t *buf, size_t len, size_t boff, int second)
{
  const gq_tls_session *s = t->offered;
  size_t hl = s->psk_len;
  gq_transcript *tmp = NULL;
  uint8_t th[GQ_MAX_HASH_LEN], bk[GQ_MAX_HASH_LEN];
  gq_ks ks;
  int r;

  r = second ? gq_transcript_copy (t->tr, &tmp)
             : gq_transcript_new (&tmp, s->hash);
  if (r == GQ_OK)
    r = gq_transcript_update (tmp, buf, boff);
  if (r == GQ_OK)
    r = gq_transcript_hash (tmp, th, hl);
  gq_transcript_free (tmp);
  if (r == GQ_OK)
    r = gq_ks_early_v (&ks, s->hash, s->psk, hl, t->dtls);
  if (r == GQ_OK)
    r = gq_ks_binder_key (&ks, 1, bk);
  if (r == GQ_OK)
    r = gq_finished_verify_data_v (s->hash, t->dtls, bk, th, buf + len - hl);
  gq_wipe (bk, sizeof bk);
  gq_ks_wipe (&ks);
  return r;
}

/* Encrypted Client Hello (RFC 9849), the client's side of it.

   The ClientHelloInner is the one we mean, and the transcript of the
   handshake if the server takes it.  It is made again as an
   EncodedClientHelloInner, padded, and sealed to the server's key inside a
   ClientHelloOuter for the public name, which is what goes out; until the
   server's first hello says which of the two it answered, both are hashed.  */
static int
send_ch_ech (gq_tls *t, int second)
{
  uint8_t *inner = malloc (CH_BUF), *enc = malloc (CH_BUF);
  uint8_t *outer = malloc (CH_BUF), *scr = malloc (CH_BUF), *zeros = NULL;
  gq_wbuf wi, we, wo, ws;
  struct ch_form f;
  size_t binders_off = 0, d, m, pad, l, payload;
  int r = GQ_OK;

  if (inner == NULL || enc == NULL || outer == NULL || scr == NULL)
    r = GQ_ERR_NOMEM;
  if (r == GQ_OK)
    {
      /* The ClientHelloInner.  */
      memset (&f, 0, sizeof f);
      f.mode = CH_INNER;
      gq_wbuf_init (&wi, inner, CH_BUF);
      put_ch (t, &wi, second, &binders_off, &f);
      r = gq_wbuf_status (&wi);
    }
  if (r == GQ_OK)
    {
      /* The EncodedClientHelloInner, and the padding of section 6.1.3: for
         a server name that is short of the longest the server has (or, with
         none, as if there were one that long), then to a multiple of 32.  */
      f.mode = CH_ENCODED;
      gq_wbuf_init (&ws, scr, CH_BUF);
      f.scratch = &ws;
      gq_wbuf_init (&we, enc, CH_BUF);
      put_ch (t, &we, second, &binders_off, &f);
      r = gq_wbuf_status (&we);
    }
  if (r == GQ_OK)
    {
      d = t->cfg.server_name ? strlen (t->cfg.server_name) : 0;
      m = t->ech_cfg.max_name_len;
      pad = t->cfg.server_name ? (m > d ? m - d : 0) : m + 9;
      l = we.len + pad;
      pad += 31 - ((l - 1) % 32);
      payload = we.len + pad + GQ_AEAD_TAG_LEN;
      zeros = calloc (1, payload);
      if (zeros == NULL || we.len + pad > CH_BUF)
        r = GQ_ERR_NOMEM;
    }
  if (r == GQ_OK)
    {
      /* The ClientHelloOuter with zeros for the payload, which is also what
         the associated data is (without the message header), and then the
         payload sealed in place.  */
      memset (enc + we.len, 0, pad);
      memset (&f, 0, sizeof f);
      f.mode = CH_OUTER;
      f.kdf = t->ech_kdf;
      f.aead = t->ech_aead;
      f.config_id = t->ech_cfg.config_id;
      f.enc = second ? (gq_slice) { NULL, 0 }
                     : (gq_slice) { t->ech_enc, t->ech_enc_len };
      f.payload = (gq_slice) { zeros, payload };
      gq_wbuf_init (&wo, outer, CH_BUF);
      put_ch (t, &wo, second, &binders_off, &f);
      r = gq_wbuf_status (&wo);
    }
  if (r == GQ_OK)
    r = gqi_hpke_seal (&t->ech_ctx, outer + 4, wo.len - 4, enc, we.len + pad,
                       outer + wo.len - payload, payload);
  if (r == GQ_OK)
    r = gqi_emit (t, GQ_LEVEL_INITIAL, outer, wo.len);
  if (r == GQ_OK)
    {
      gq_slice mi = { inner, wi.len }, mo = { outer, wo.len };

      if (!second)
        r = gqi_tr_update (t, mi)
            | gq_transcript_update (t->o256, mo.data, mo.len)
            | gq_transcript_update (t->o384, mo.data, mo.len);
      else
        r = gqi_tr_update (t, t->ech == GQ_ECH_REJECTED ? mo : mi);
      if (r != GQ_OK)
        r = gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);
    }
  else if (t->st != ST_FAILED)
    r = gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, r);
  free (inner);
  free (enc);
  free (outer);
  free (scr);
  free (zeros);
  return r;
}

/* Build the ClientHello, send it and hash it.  */
static int
send_ch (gq_tls *t, int second)
{
  uint8_t *buf;
  gq_wbuf w;
  size_t binders_off = 0;
  struct ch_form f;
  int r;

  if (t->ech_real)
    return send_ch_ech (t, second);
  buf = malloc (CH_BUF);
  if (buf == NULL)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_NOMEM);
  memset (&f, 0, sizeof f);
  f.mode = CH_PLAIN;
  gq_wbuf_init (&w, buf, CH_BUF);
  put_ch (t, &w, second, &binders_off, &f);
  r = gq_wbuf_status (&w);
  if (r == GQ_OK && t->offered)
    r = fill_binder (t, buf, w.len, binders_off, second);
  if (r == GQ_OK)
    r = gqi_emit (t, GQ_LEVEL_INITIAL, buf, w.len);
  if (r == GQ_OK)
    {
      gq_slice m = { buf, w.len };

      r = gqi_tr_update (t, m);
      if (r != GQ_OK)
        r = gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, r);
    }
  else if (t->st != ST_FAILED)
    r = gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, r);
  /* 0-RTT: the early traffic secret comes from the PSK and the hash of
     this very ClientHello (RFC 8446 section 7.1); the transport may start
     sending early data right away.  */
  if (r == GQ_OK && !second && t->early_offered)
    {
      const gq_tls_session *o = t->offered;
      enum gq_aead a;
      enum gq_hash h;
      uint8_t th[GQ_MAX_HASH_LEN], sec[GQ_MAX_HASH_LEN];
      gq_ks ks;

      /* A session is offered only with a suite we offer; check anyway.  */
      r = gqi_suite_params (o->cipher_suite, &a, &h) ? GQ_OK : GQ_ERR_INVAL;
      if (r == GQ_OK)
        r = gq_hash_compute (h, buf, w.len, th, o->psk_len);
      if (r == GQ_OK)
        r = gq_ks_early_v (&ks, h, o->psk, o->psk_len, t->dtls);
      if (r == GQ_OK)
        r = gq_ks_client_early_traffic (&ks, th, sec);
      if (r == GQ_OK)
        r = gqi_emit_secret_as (t, GQ_LEVEL_EARLY, GQ_DIR_WRITE, a, h, sec);
      gq_wipe (sec, sizeof sec);
      gq_ks_wipe (&ks);
      if (r != GQ_OK && t->st != ST_FAILED)
        r = gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, r);
    }
  free (buf);
  return r;
}

/* The decoy of RFC 9849 section 6.2: an outer extension for a config nobody
   has, with an enc that is a point on X25519 and a payload of random bytes the
   size of what an ECH ClientHello would carry (of this ClientHello, padded to a
   multiple of 32, and a tag).  It is made once, for a second ClientHello after
   a HelloRetryRequest has to repeat it.  */
static int
make_grease (gq_tls *t)
{
  uint8_t pk[GQI_HPKE_PK_MAX], sk[GQI_HPKE_SK_MAX], rb[3];
  uint8_t *enc = malloc (CH_BUF), *scr = malloc (CH_BUF), *payload = NULL;
  uint8_t *ext = NULL;
  gq_wbuf we, ws, wx;
  struct ch_form f;
  size_t binders_off = 0, plen = 0, cap;
  unsigned aead;
  int r = GQ_OK;

  if (enc == NULL || scr == NULL)
    r = GQ_ERR_NOMEM;
  if (r == GQ_OK)
    r = gqi_rnd (t, rb, sizeof rb);
  if (r == GQ_OK)
    r = gqi_hpke_keypair (GQI_HPKE_KEM_X25519, pk, sk);
  gq_wipe (sk, sizeof sk);
  if (r == GQ_OK)
    {
      memset (&f, 0, sizeof f);
      f.mode = CH_ENCODED;
      gq_wbuf_init (&ws, scr, CH_BUF);
      f.scratch = &ws;
      gq_wbuf_init (&we, enc, CH_BUF);
      put_ch (t, &we, 0, &binders_off, &f);
      r = gq_wbuf_status (&we);
    }
  if (r == GQ_OK)
    {
      plen = we.len + (31 - ((we.len - 1) % 32)) + GQ_AEAD_TAG_LEN;
      cap = 4 + 1 + 2 + 2 + 1 + 2 + 32 + 2 + plen;
      payload = malloc (plen);
      ext = malloc (cap);
      if (payload == NULL || ext == NULL)
        r = GQ_ERR_NOMEM;
    }
  if (r == GQ_OK)
    r = gqi_rnd (t, payload, plen);
  if (r == GQ_OK)
    {
      aead = (rb[1] & 1) ? GQI_HPKE_AEAD_CHACHA20_POLY1305
                         : GQI_HPKE_AEAD_AES_128_GCM;
      gq_wbuf_init (&wx, ext, cap);
      gq_build_ech_outer_ext (&wx, GQI_HPKE_KDF_SHA256, aead, rb[0],
                              (gq_slice) { pk, 32 }, (gq_slice) { payload, plen });
      r = gq_wbuf_status (&wx);
    }
  if (r == GQ_OK)
    {
      t->grease = ext;
      t->grease_len = wx.len;
      ext = NULL;
    }
  free (enc);
  free (scr);
  free (payload);
  free (ext);
  return r == GQ_OK ? r : gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, r);
}

int
gq_tls_start (gq_tls *t, uint64_t now_ns)
{
  size_t i, want;
  unsigned first;

  if (t == NULL || t->st != ST_NEW || t->role != ROLE_CLIENT)
    return GQ_ERR_INVAL;
  t->now_ns = now_ns;

  TRY (gqi_rnd (t, t->random, 32));
  if (t->ech_real)
    TRY (gqi_rnd (t, t->orandom, 32));
  if (!t->quic && !t->dtls)
    {
      /* Compatibility session ID for middleboxes (RFC 8446 appendix D.4).
         QUIC and DTLS send an empty one.  */
      t->sid_len = 32;
      TRY (gqi_rnd (t, t->sid, 32));
    }

  /* One key share for the preferred group; if that is a post-quantum one
     (hybrid or pure ML-KEM) and the application also listed a plain-curve
     group, add a share for that too so a server without post-quantum
     support does not force a HelloRetryRequest.  A list of pure groups
     alone gets no plain-curve share: the client does not fall back to a
     classical exchange it was not told it may use.  */
  first = t->groups[0];
  if (t->dtls && is_pq (first))
    {
      /* A big first hello would need several datagrams, which a server
         answering statelessly (dtlscookie.h) cannot judge.  Offer one
         small share; a server that wants the post-quantum group asks for it
         in its HelloRetryRequest, which the cookie exchange needs anyway.  */
      for (i = 0; i < t->n_groups; i++)
        if (!is_pq (t->groups[i])
            && (first == t->groups[0] || t->groups[i] == GQ_GROUP_X25519))
          first = t->groups[i];
    }
  if (t->dtls && is_pq (first))
    t->n_kx = 0;	/* Only post-quantum groups: no share yet, let the server ask.  */
  else
    {
      TRY (gen_kx (t, first, &t->kx[0]));
      t->n_kx = 1;
    }
  if (is_pq (first) && !t->dtls)
    {
      want = 0;
      for (i = 0; i < t->n_groups; i++)
        if (!is_pq (t->groups[i])
            && (want == 0 || t->groups[i] == GQ_GROUP_X25519))
          want = t->groups[i];
      if (want)
        {
          /* The plain share may be the hybrid's own classical key; if not,
             it is a key of its own.  */
          if (gq_kx_classical_of (&t->kx[0], want, &t->kx[1]) != GQ_OK)
            TRY (gen_kx (t, want, &t->kx[1]));
          t->n_kx = 2;
        }
    }
  /* A ticket is not offered with Encrypted Client Hello: it would have to be
     in the inner ClientHello alone (section 6.1.2).  */
  if (t->cfg.resume && !t->ech_real)
    {
      const gq_tls_session *r = t->cfg.resume;
      enum gq_aead a;
      enum gq_hash h;
      uint64_t now = gqi_now_ms (t);
      size_t want_len = t->cfg.server_name ? strlen (t->cfg.server_name) : 0;

      /* Offer only a usable, unexpired session for a suite we offer.  */
      if (r->ticket_len > 0 && r->ticket_len <= GQ_TICKET_MAX
          && gqi_suite_params (r->cipher_suite, &a, &h) && h == r->hash
          && r->psk_len == gq_hash_size (h)
          && gqi_in_list (t->suites, t->n_suites, r->cipher_suite)
          && now >= r->received_ms
          && now - r->received_ms <= (uint64_t) r->lifetime * 1000
          && want_len <= 255 && r->server_name_len == want_len
          && (want_len == 0
              || memcmp (r->server_name, t->cfg.server_name, want_len) == 0))
        t->offered = r;
    }
  /* Early data: only if asked for, the session allows it, and we will
     offer the protocol it was established with (RFC 8446 section 4.2.10).  */
  if (t->offered && t->cfg.early_data && t->offered->max_early_data > 0)
    {
      size_t k;
      int alpn_ok = t->offered->alpn_len == 0;

      for (k = 0; k < t->cfg.n_alpn && !alpn_ok; k++)
        alpn_ok = t->cfg.alpn[k].len == t->offered->alpn_len
          && memcmp (t->cfg.alpn[k].data, t->offered->alpn,
                     t->offered->alpn_len) == 0;
      t->early_offered = alpn_ok;
    }
  if (t->ech == GQ_ECH_GREASE)
    TRY (make_grease (t));
  t->st = ST_WAIT_SH;
  return send_ch (t, 0);
}

/* ------------------------------------------------------------------ */
/* ServerHello and HelloRetryRequest                                  */
/* ------------------------------------------------------------------ */

static int
select_transcript (gq_tls *t)
{
  if (t->hash == GQ_HASH_SHA256)
    {
      t->tr = t->t256;
      t->t256 = NULL;
      gq_transcript_free (t->t384);
      t->t384 = NULL;
    }
  else
    {
      t->tr = t->t384;
      t->t384 = NULL;
      gq_transcript_free (t->t256);
      t->t256 = NULL;
    }
  return GQ_OK;
}

/* Encrypted Client Hello: how the server answered (RFC 9849 section 6.1.4).

   The transcript of the ClientHelloInner so far, with the server's message
   whose last 8 octets (at AT in MSG) are taken as zeros, is hashed, and
   HKDF turns it, with the ClientHelloInner's random, into the 8 octets a
   server that took the inner one puts there.  */
static gq_transcript *
ech_base (const gq_tls *t)
{
  if (t->tr)
    return t->tr;
  return t->hash == GQ_HASH_SHA256 ? t->t256 : t->t384;
}

static int
ech_confirm (const gq_tls *t, gq_slice msg, size_t at, const char *label,
             uint8_t out[8])
{
  return gqi_ech_confirm (t->hash, t->dtls, t->hlen, t->random, ech_base (t),
                          msg, at,
                          label, out);
}

/* The server has answered one of the two: keep the transcript of that one.  */
static void
ech_choose (gq_tls *t, int accepted)
{
  if (accepted)
    {
      gq_transcript_free (t->o256);
      gq_transcript_free (t->o384);
    }
  else
    {
      gq_transcript_free (t->t256);
      gq_transcript_free (t->t384);
      t->t256 = t->o256;
      t->t384 = t->o384;
    }
  t->o256 = t->o384 = NULL;
  t->ech = accepted ? GQ_ECH_ACCEPTED : GQ_ECH_REJECTED;
  t->info.ech = t->ech;
}

static int
ech_check_sh (gq_tls *t, gq_slice msg, const gq_server_hello *sh)
{
  uint8_t want[8];
  size_t at = (size_t) (sh->random - msg.data) + 24;
  int r, match;

  r = ech_confirm (t, msg, at, "ech accept confirmation", want);
  if (r != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, r);
  match = gq_ct_equal (want, sh->random + 24, 8);
  if (t->ech == GQ_ECH_ACCEPTED)	/* Taken at the HelloRetryRequest.  */
    return match ? GQ_OK : gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER,
                                     GQ_ERR_PROTOCOL);
  ech_choose (t, match);
  return GQ_OK;
}

static int
on_hrr (gq_tls *t, gq_slice msg, const gq_server_hello *sh)
{
  gq_slice v, rest = sh->extensions;
  unsigned type;
  uint16_t group = 0, ver = 0;
  int have_ks = 0, have_ver = 0;
  const uint8_t *ech_conf = NULL;
  gq_kx_key nk;
  size_t i;

  if (t->hrr_seen)
    return gqi_fail (t, GQ_ALERT_UNEXPECTED_MESSAGE, GQ_ERR_PROTOCOL);
  /* RFC 8446 section 4.1.3: it is a ServerHello, and says what one does.  */
  if (sh->legacy_version != (t->dtls ? 0xfefd : 0x0303))
    return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
  t->hrr_seen = 1;
  t->hrr_suite = sh->cipher_suite;
  if (!gqi_in_list (t->suites, t->n_suites, sh->cipher_suite)
      || !gqi_suite_params (sh->cipher_suite, &t->aead, &t->hash))
    return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
  t->suite = sh->cipher_suite;
  t->hlen = gq_hash_size (t->hash);
  /* A PSK is only usable with the hash of its own suite.  */
  if (t->offered && t->offered->hash != t->hash)
    t->offered = NULL;
  /* A retry always rejects early data (RFC 8446 section 4.1.2).  */
  if (t->early_offered)
    {
      t->early_offered = 0;
      if (t->sink.early_data && t->sink.early_data (t->sink.user, 0))
        return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_HANDLER);
    }
  if (sh->session_id_echo.len != t->sid_len
      || memcmp (sh->session_id_echo.data, t->sid, t->sid_len) != 0)
    return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);

  while (gq_ext_next (&rest, &type, &v) == 1)
    switch (type)
      {
      case GQ_EXT_SUPPORTED_VERSIONS:
        if (gq_ext_u16 (v, &ver) != GQ_OK || ver != (t->dtls ? 0xfefc : 0x0304))
          return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
        have_ver = 1;
        break;
      case GQ_EXT_KEY_SHARE:
        if (gq_ext_u16 (v, &group) != GQ_OK)
          return gqi_fail (t, GQ_ALERT_DECODE_ERROR, GQ_ERR_ENCODING);
        have_ks = 1;
        break;
      case GQ_EXT_COOKIE:
        {
          gq_slice c;

          if (gq_ext_cookie (v, &c) != GQ_OK)
            return gqi_fail (t, GQ_ALERT_DECODE_ERROR, GQ_ERR_ENCODING);
          if (c.len > MAX_COOKIE)
            return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
          memcpy (t->cookie, c.data, c.len);
          t->cookie_len = c.len;
          break;
        }
      case GQ_EXT_ENCRYPTED_CLIENT_HELLO:
        /* Only for a client that sent one (a decoy is checked and ignored).  */
        if (t->ech != GQ_ECH_OFFERED && t->ech != GQ_ECH_GREASE)
          return gqi_fail (t, GQ_ALERT_UNSUPPORTED_EXTENSION, GQ_ERR_PROTOCOL);
        if (v.len != 8)
          return gqi_fail (t, GQ_ALERT_DECODE_ERROR, GQ_ERR_ENCODING);
        ech_conf = v.data;
        break;
      default:
        return gqi_fail (t, GQ_ALERT_UNSUPPORTED_EXTENSION, GQ_ERR_PROTOCOL);
      }
  if (!have_ver)
    return gqi_fail (t, GQ_ALERT_MISSING_EXTENSION, GQ_ERR_PROTOCOL);
  if (!have_ks && t->cookie_len == 0)
    return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);

  if (have_ks)
    {
      /* The group must be one we support and did not already send a
         share for (RFC 8446 section 4.2.8).  */
      if (!gqi_in_list (t->groups, t->n_groups, group))
        return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
      for (i = 0; i < t->n_kx; i++)
        if (t->kx[i].group == group)
          return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
      i = gen_kx (t, group, &nk);
      if (i != GQ_OK)
        return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, (int) i);
      for (i = 0; i < t->n_kx; i++)
        gq_kx_key_wipe (&t->kx[i]);
      t->kx[0] = nk;
      t->n_kx = 1;
      gq_wipe (&nk, sizeof nk);
    }
  else if (t->n_kx > 1)
    t->n_kx = 1;		/* Cookie-only retry: keep the first share.  */

  /* Encrypted Client Hello: with the extension that confirms it the server
     has taken the inner ClientHello, without it (or with the wrong
     confirmation) the outer one.  */
  if (t->ech == GQ_ECH_OFFERED)
    {
      uint8_t want[8];
      int ok = 0, er;

      if (ech_conf != NULL)
        {
          er = ech_confirm (t, msg, (size_t) (ech_conf - msg.data),
                            "hrr ech accept confirmation", want);
          if (er != GQ_OK)
            return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, er);
          ok = gq_ct_equal (want, ech_conf, 8);
        }
      ech_choose (t, ok);
    }

  /* Transcript restarts from message_hash (ClientHello1).  */
  select_transcript (t);
  if (gq_transcript_hello_retry (t->tr) != GQ_OK
      || gq_transcript_update (t->tr, msg.data, msg.len) != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);
  t->info.hello_retry = 1;
  t->st = ST_WAIT_SH2;
  return send_ch (t, 1);
}

static int
on_server_hello (gq_tls *t, gq_slice msg, gq_slice body)
{
  gq_server_hello sh;
  gq_slice v, rest, kx = { NULL, 0 };
  unsigned type;
  uint16_t group = 0, ver = 0;
  int have_ks = 0, have_ver = 0, r;
  uint8_t th[GQ_MAX_HASH_LEN], shared[GQ_KX_SHARED_MAX];
  size_t shared_len = 0, i;
  gq_kx_key *key = NULL;

  r = gq_server_hello_parse (body, &sh);
  if (r != GQ_OK)
    return gqi_fail_parse (t, r);
  if (sh.is_hello_retry_request)
    {
      if (t->st != ST_WAIT_SH)
        return gqi_fail (t, GQ_ALERT_UNEXPECTED_MESSAGE, GQ_ERR_PROTOCOL);
      return on_hrr (t, msg, &sh);
    }
  if (sh.legacy_version != (t->dtls ? 0xfefd : 0x0303))
    return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
  if (sh.session_id_echo.len != t->sid_len
      || memcmp (sh.session_id_echo.data, t->sid, t->sid_len) != 0)
    return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
  if (!gqi_in_list (t->suites, t->n_suites, sh.cipher_suite)
      || !gqi_suite_params (sh.cipher_suite, &t->aead, &t->hash))
    return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
  if (t->st == ST_WAIT_SH2 && sh.cipher_suite != t->hrr_suite)
    return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);

  rest = sh.extensions;
  while (gq_ext_next (&rest, &type, &v) == 1)
    switch (type)
      {
      case GQ_EXT_SUPPORTED_VERSIONS:
        if (gq_ext_u16 (v, &ver) != GQ_OK)
          return gqi_fail (t, GQ_ALERT_DECODE_ERROR, GQ_ERR_ENCODING);
        have_ver = 1;
        break;
      case GQ_EXT_KEY_SHARE:
        if (gq_ext_key_share_server (v, &group, &kx) != GQ_OK)
          return gqi_fail (t, GQ_ALERT_DECODE_ERROR, GQ_ERR_ENCODING);
        have_ks = 1;
        break;
      case GQ_EXT_PRE_SHARED_KEY:
        {
          uint16_t sel;

          if (!t->offered)		/* We offered no PSK.  */
            return gqi_fail (t, GQ_ALERT_UNSUPPORTED_EXTENSION, GQ_ERR_PROTOCOL);
          if (gq_ext_u16 (v, &sel) != GQ_OK)
            return gqi_fail (t, GQ_ALERT_DECODE_ERROR, GQ_ERR_ENCODING);
          if (sel != 0)			/* We offered exactly one.  */
            return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
          t->resumed = 1;
          break;
        }
      default:
        return gqi_fail (t, GQ_ALERT_UNSUPPORTED_EXTENSION, GQ_ERR_PROTOCOL);
      }
  /* No supported_versions means the server chose an older protocol.  */
  if (!have_ver)
    return gqi_fail (t, GQ_ALERT_PROTOCOL_VERSION, GQ_ERR_PROTOCOL);
  if (ver != (t->dtls ? 0xfefc : 0x0304))
    return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
  if (!have_ks)
    return gqi_fail (t, GQ_ALERT_MISSING_EXTENSION, GQ_ERR_PROTOCOL);

  for (i = 0; i < t->n_kx; i++)
    if (t->kx[i].group == group)
      key = &t->kx[i];
  if (key == NULL)
    return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);

  t->suite = sh.cipher_suite;
  t->hlen = gq_hash_size (t->hash);
  /* A selected PSK must go with a suite of the same hash (RFC 8446
     section 4.2.11).  */
  if (t->resumed && t->offered->hash != t->hash)
    return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
  t->info.resumed = t->resumed;
  if (t->ech == GQ_ECH_OFFERED || (t->ech == GQ_ECH_ACCEPTED && t->hrr_seen))
    TRY (ech_check_sh (t, msg, &sh));
  if (!t->tr)
    select_transcript (t);
  if (gqi_tr_update (t, msg) != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);

  r = gq_kx_complete (key, kx.data, kx.len, shared, sizeof shared,
                      &shared_len);
  if (r == GQ_ERR_ENCODING)
    return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
  if (r != GQ_OK)
    return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, r);
  t->info.group = group;
  t->info.cipher_suite = sh.cipher_suite;

  r = t->resumed ? gq_ks_early_v (&t->ks, t->hash, t->offered->psk, t->hlen,
                                  t->dtls)
                 : gq_ks_early_v (&t->ks, t->hash, NULL, 0, t->dtls);
  if (r == GQ_OK)
    r = gq_ks_handshake (&t->ks, shared, shared_len);
  gq_wipe (shared, sizeof shared);
  if (r == GQ_OK)
    r = gqi_tr_hash (t, th);
  if (r == GQ_OK)
    r = gq_ks_handshake_traffic (&t->ks, th, t->chs, t->shs);
  for (i = 0; i < t->n_kx; i++)
    gq_kx_key_wipe (&t->kx[i]);
  t->n_kx = 0;
  if (r != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, r);

  TRY (gqi_emit_secret (t, GQ_LEVEL_HANDSHAKE, GQ_DIR_READ, t->shs));
  /* If early data is in play over a byte stream, our early keys stay in
     use for writing until EndOfEarlyData has been sent, which is after
     the server's Finished (or at once if the server declines it).  QUIC
     keeps a separate key per level and needs no waiting.  */
  if (t->early_offered && !t->quic)
    t->hs_write_deferred = 1;
  else
    TRY (gqi_emit_secret (t, GQ_LEVEL_HANDSHAKE, GQ_DIR_WRITE, t->chs));
  t->st = ST_WAIT_EE;
  return GQ_OK;
}

/* ------------------------------------------------------------------ */
/* EncryptedExtensions, certificates, Finished                        */
/* ------------------------------------------------------------------ */

static int
on_encrypted_extensions (gq_tls *t, gq_slice msg, gq_slice body)
{
  gq_slice exts, rest, v, list, chosen = { NULL, 0 };
  unsigned type;
  int r, have_tp = 0, i, found;

  r = gq_encrypted_extensions_parse (body, &exts);
  if (r != GQ_OK)
    return gqi_fail_parse (t, r);
  rest = exts;
  while (gq_ext_next (&rest, &type, &v) == 1)
    switch (type)
      {
      case GQ_EXT_SERVER_NAME:
        if (v.len != 0
            || (t->cfg.server_name == NULL && t->ech != GQ_ECH_REJECTED))
          return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
        break;
      case GQ_EXT_ENCRYPTED_CLIENT_HELLO:
        {
          /* The configurations for a retry (RFC 9849 section 6.1.6): to be a
             list, and if it was the outer ClientHello that was answered, to
             be kept.  A decoy's are checked and dropped (section 6.2).  */
          gq_slice configs;

          if (t->ech != GQ_ECH_REJECTED && t->ech != GQ_ECH_GREASE)
            return gqi_fail (t, GQ_ALERT_UNSUPPORTED_EXTENSION,
                             GQ_ERR_PROTOCOL);
          if (gq_ech_retry_parse (v, &configs) != GQ_OK)
            return gqi_fail (t, GQ_ALERT_DECODE_ERROR, GQ_ERR_ENCODING);
          if (t->ech == GQ_ECH_REJECTED)
            {
              free (t->ech_retry);
              t->ech_retry = malloc (v.len);
              if (t->ech_retry == NULL)
                return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_NOMEM);
              memcpy (t->ech_retry, v.data, v.len);
              t->ech_retry_len = v.len;
            }
          break;
        }
      case GQ_EXT_SUPPORTED_GROUPS:
        break;			/* Advice for future connections.  */
      case GQ_EXT_ALPN:
        if (t->cfg.n_alpn == 0)
          return gqi_fail (t, GQ_ALERT_UNSUPPORTED_EXTENSION, GQ_ERR_PROTOCOL);
        if (gq_ext_alpn (v, &list) != GQ_OK
            || gq_alpn_next (&list, &chosen) != 1 || list.len != 0)
          return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
        found = 0;
        for (i = 0; i < (int) t->cfg.n_alpn; i++)
          if (t->cfg.alpn[i].len == chosen.len
              && memcmp (t->cfg.alpn[i].data, chosen.data, chosen.len) == 0)
            found = 1;
        if (!found)
          return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
        memcpy (t->info.alpn, chosen.data, chosen.len);
        t->info.alpn_len = chosen.len;
        break;
      case GQ_EXT_RECORD_SIZE_LIMIT:
        {
          uint16_t lim;

          /* RFC 8449 section 4: only in answer to ours.  Under 64 is not
             a limit, and over a record's size is no more than one.  */
          if (!t->rsl_own)
            return gqi_fail (t, GQ_ALERT_UNSUPPORTED_EXTENSION,
                             GQ_ERR_PROTOCOL);
          if (gq_ext_u16 (v, &lim) != GQ_OK)
            return gqi_fail (t, GQ_ALERT_DECODE_ERROR, GQ_ERR_ENCODING);
          if (lim < GQ_RSL_MIN)
            return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
          t->info.record_send_limit = lim > GQ_RSL_MAX ? GQ_RSL_MAX : lim;
          t->info.record_recv_limit = t->rsl_own;
        }
        break;
      case GQ_EXT_EARLY_DATA:
        /* The server accepts our early data (empty extension).  */
        if (!t->early_offered)
          return gqi_fail (t, GQ_ALERT_UNSUPPORTED_EXTENSION, GQ_ERR_PROTOCOL);
        if (v.len != 0 || !t->resumed)
          return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
        t->early_accepted = 1;
        break;
      case GQ_EXT_QUIC_TRANSPORT_PARAMETERS:
        if (!t->quic)
          return gqi_fail (t, GQ_ALERT_UNSUPPORTED_EXTENSION, GQ_ERR_PROTOCOL);
        have_tp = 1;
        if (t->sink.peer_params
            && t->sink.peer_params (t->sink.user, v.data, v.len))
          return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_HANDLER);
        break;
      default:
        return gqi_fail (t, GQ_ALERT_UNSUPPORTED_EXTENSION, GQ_ERR_PROTOCOL);
      }
  /* RFC 8446 section 4.2.10: accepting early data means the connection
     keeps the cipher suite and the ALPN protocol of the ticket.  What went
     early was written for them; refuse a server that says otherwise.  */
  if (t->early_accepted)
    {
      const gq_tls_session *o = t->offered;

      if (o == NULL || t->suite != o->cipher_suite
          || t->info.alpn_len != o->alpn_len
          || memcmp (t->info.alpn, o->alpn, o->alpn_len) != 0)
        return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
    }
  if (t->quic)
    {
      if (!have_tp)
        return gqi_fail (t, GQ_ALERT_MISSING_EXTENSION, GQ_ERR_PROTOCOL);
      if (t->info.alpn_len == 0)		/* RFC 9001 section 8.1.  */
        return gqi_fail (t, GQ_ALERT_NO_APPLICATION_PROTOCOL, GQ_ERR_PROTOCOL);
    }
  if (gqi_tr_update (t, msg) != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);
  if (t->early_offered)
    {
      t->info.early_data_accepted = t->early_accepted;
      if (t->sink.early_data
          && t->sink.early_data (t->sink.user, t->early_accepted))
        return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_HANDLER);
      /* Declined: the handshake write keys are needed right away.  */
      if (t->hs_write_deferred && !t->early_accepted)
        {
          t->hs_write_deferred = 0;
          TRY (gqi_emit_secret (t, GQ_LEVEL_HANDSHAKE, GQ_DIR_WRITE, t->chs));
        }
    }
  /* A resumed session is authenticated by the PSK: straight to Finished.  */
  t->st = t->resumed ? ST_WAIT_FIN : ST_WAIT_CR_OR_CERT;
  return GQ_OK;
}

static int
on_certificate_request (gq_tls *t, gq_slice msg, gq_slice body)
{
  gq_slice ctx, exts, v, list;
  int r;
  size_t i;

  r = gq_certificate_request_parse (body, &ctx, &exts);
  if (r != GQ_OK)
    return gqi_fail_parse (t, r);
  if (!gq_ext_find (exts, GQ_EXT_SIGNATURE_ALGORITHMS, &v))
    return gqi_fail (t, GQ_ALERT_MISSING_EXTENSION, GQ_ERR_PROTOCOL);
  if (gq_list_u16 (v, 2, &list) != GQ_OK)
    return gqi_fail (t, GQ_ALERT_DECODE_ERROR, GQ_ERR_ENCODING);
  t->n_cr_sigs = 0;
  for (i = 0; i < gq_u16_count (list) && t->n_cr_sigs < MAX_SIGS; i++)
    t->cr_sigs[t->n_cr_sigs++] = (uint16_t) gq_u16_at (list, i);
  memcpy (t->cr_ctx, ctx.data, ctx.len);
  t->cr_ctx_len = ctx.len;
  t->cert_req = 1;
  t->info.client_auth_requested = 1;
  if (gqi_tr_update (t, msg) != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);
  t->st = ST_WAIT_CERT;
  return GQ_OK;
}

unsigned
gqi_cert_error_alert (enum gq_cert_error e)
{
  switch (e)
    {
    case GQ_CERT_UNTRUSTED: return GQ_ALERT_UNKNOWN_CA;
    case GQ_CERT_EXPIRED: return GQ_ALERT_CERTIFICATE_EXPIRED;
    case GQ_CERT_REVOKED: return GQ_ALERT_CERTIFICATE_REVOKED;
    case GQ_CERT_WEAK_ALGORITHM: return GQ_ALERT_INSUFFICIENT_SECURITY;
    default: return GQ_ALERT_BAD_CERTIFICATE;
    }
}

static int
on_certificate (gq_tls *t, gq_slice msg, gq_slice body)
{
  gq_slice ctx, entries, der, ex, chain[MAX_CHAIN];
  const char *name;
  size_t n = 0;
  int r;

  r = gq_certificate_parse (body, &ctx, &entries);
  if (r != GQ_OK)
    return gqi_fail_parse (t, r);
  if (ctx.len != 0)
    return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
  while ((r = gq_cert_entry_next (&entries, &der, &ex)) == 1)
    {
      if (n == MAX_CHAIN)
        return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
      if (ex.len != 0)		/* We asked for no certificate extensions.  */
        return gqi_fail (t, GQ_ALERT_UNSUPPORTED_EXTENSION, GQ_ERR_PROTOCOL);
      chain[n++] = der;
    }
  if (r < 0)
    return gqi_fail_parse (t, r);
  if (n == 0)
    return gqi_fail (t, GQ_ALERT_DECODE_ERROR, GQ_ERR_ENCODING);

  /* After Encrypted Client Hello was not accepted the outer handshake goes
     on, and what the certificate has to be good for is the public name
     (RFC 9849 section 6.1.7), whatever we were asked to check.  */
  name = t->ech == GQ_ECH_REJECTED ? t->ech_public : t->cfg.server_name;
  if (t->sink.verify_peer)
    {
      if (t->sink.verify_peer (t->sink.user, chain, n, name))
        return gqi_fail (t, GQ_ALERT_BAD_CERTIFICATE, GQ_ERR_CERT);
    }
  else if (t->cfg.n_tlsa != 0 && t->ech != GQ_ECH_REJECTED)
    {
      /* The records are for the server we meant to reach.  After Encrypted
         Client Hello was rejected the outer handshake is with the public
         name, which they say nothing of.  */
      enum gq_cert_error why;
      size_t matched = 0;

      if (gq_dane_verify (t->cfg.tlsa, t->cfg.n_tlsa, chain, n, t->cfg.trust,
                          name, gqi_now_ms (t) / 1000, &matched, &why) != GQ_OK)
        return gqi_fail (t, gqi_cert_error_alert (why), GQ_ERR_CERT);
      t->info.dane = t->cfg.tlsa[matched].usage + 1;
    }
  else
    {
      enum gq_cert_error why;

      if (gq_trust_verify_chain (t->cfg.trust, chain, n, name, gqi_now_ms (t) / 1000, &why) != GQ_OK)
        return gqi_fail (t, gqi_cert_error_alert (why), GQ_ERR_CERT);
    }
  if (gq_pubkey_from_cert (&t->peer_key, chain[0].data, chain[0].len) != GQ_OK)
    return gqi_fail (t, GQ_ALERT_BAD_CERTIFICATE, GQ_ERR_CERT);
  if (t->sink.peer_chain && t->ech != GQ_ECH_REJECTED)
    t->sink.peer_chain (t->sink.user, chain, n);
  if (gqi_tr_update (t, msg) != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);
  t->st = ST_WAIT_CV;
  return GQ_OK;
}

/* A CompressedCertificate (RFC 8879) in place of the Certificate.  It has to
   be an algorithm we listed, and say how long the Certificate message body
   will be, which is held to the limit of any message; the decompressed
   bytes are exactly that long or the message is bad.  Then it is the
   Certificate, as if it had come that way, except that the transcript has
   the message as it was sent.  */
static int
on_compressed_certificate (gq_tls *t, gq_slice msg, gq_slice body)
{
  uint16_t alg;
  size_t ulen, k;
  gq_slice comp;
  uint8_t *plain;
  int r, offered = 0;

  r = gq_compressed_certificate_parse (body, &alg, &ulen, &comp);
  if (r != GQ_OK)
    return gqi_fail_parse (t, r);
  for (k = 0; k < t->n_cc; k++)
    if (t->cc_algs[k] == alg)
      offered = 1;
  if (!offered)
    return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
  if (ulen == 0 || ulen > t->cfg.max_message_len)
    return gqi_fail (t, GQ_ALERT_BAD_CERTIFICATE, GQ_ERR_CERT);
  plain = malloc (ulen);
  if (plain == NULL)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_NOMEM);
  if (gqi_certcomp_decompress (alg, comp.data, comp.len, plain, ulen)
      != GQ_OK)
    {
      free (plain);
      return gqi_fail (t, GQ_ALERT_BAD_CERTIFICATE, GQ_ERR_CERT);
    }
  r = on_certificate (t, msg, (gq_slice) { plain, ulen });
  free (plain);
  if (r == GQ_OK)
    t->info.cert_compression = alg;
  return r;
}

/* Content signed by CertificateVerify (RFC 8446 section 4.4.3).  */
size_t
gqi_cv_content (uint8_t *out, int server, const uint8_t *th, size_t hlen)
{
  static const char srv[] = "TLS 1.3, server CertificateVerify";
  static const char cli[] = "TLS 1.3, client CertificateVerify";
  const char *ctx = server ? srv : cli;
  size_t off = 0;

  memset (out, 0x20, 64);
  off = 64;
  memcpy (out + off, ctx, 33);
  off += 33;
  out[off++] = 0;
  memcpy (out + off, th, hlen);
  return off + hlen;
}

static int
on_certificate_verify (gq_tls *t, gq_slice msg, gq_slice body)
{
  uint16_t scheme;
  gq_slice sig;
  uint8_t th[GQ_MAX_HASH_LEN], content[64 + 34 + GQ_MAX_HASH_LEN];
  size_t n;
  int r;

  r = gq_certificate_verify_parse (body, &scheme, &sig);
  if (r != GQ_OK)
    return gqi_fail_parse (t, r);
  /* Only a scheme we offered, and never one of the certificate-only
     legacy schemes, may sign the handshake.  */
  if (!gqi_in_list (t->sigs, t->n_sigs, scheme))
    return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
  if (gqi_tr_hash (t, th) != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);
  n = gqi_cv_content (content, 1, th, t->hlen);
  if (gq_pubkey_verify (t->peer_key, scheme, content, n, sig.data,
                        sig.len) != GQ_OK)
    return gqi_fail (t, GQ_ALERT_DECRYPT_ERROR, GQ_ERR_CRYPTO);
  if (gqi_tr_update (t, msg) != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);
  t->info.sig_scheme = scheme;
  t->st = ST_WAIT_FIN;
  return GQ_OK;
}

/* Send one handshake message at the handshake level and hash it.  */
int
gqi_send_hs (gq_tls *t, const gq_wbuf *w)
{
  gq_slice m;

  if (gq_wbuf_status (w) != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, gq_wbuf_status (w));
  m.data = w->p;
  m.len = w->len;
  TRY (gqi_emit (t, GQ_LEVEL_HANDSHAKE, m.data, m.len));
  if (gqi_tr_update (t, m) != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);
  return GQ_OK;
}

/* Client certificate flight in answer to a CertificateRequest.  An empty
   Certificate is sent if we have no suitable key (RFC 8446 section
   4.4.2.4).  */
static int
send_client_auth (gq_tls *t)
{
  uint8_t th[GQ_MAX_HASH_LEN], content[64 + 34 + GQ_MAX_HASH_LEN];
  uint8_t sig[GQ_SIGNATURE_MAX];
  size_t i, n, siglen, total = 0, cap;
  unsigned scheme = 0;
  gq_wbuf w;
  gq_slice ctx = { t->cr_ctx, t->cr_ctx_len };
  /* To a server that was not asked for, we show nothing (RFC 9849 section
     6.1.7): an empty Certificate.  */
  int have = t->ech != GQ_ECH_REJECTED && t->cfg.client_key
    && t->cfg.client_chain && t->cfg.n_client_chain, r;
  uint8_t *heap;

  if (have)
    for (i = 0; i < t->n_cr_sigs && !scheme; i++)
      if (gqi_in_list (t->sigs, t->n_sigs, t->cr_sigs[i])
          && gq_privkey_supports (t->cfg.client_key, t->cr_sigs[i]))
        scheme = t->cr_sigs[i];
  if (!scheme)
    have = 0;
  for (i = 0; have && i < t->cfg.n_client_chain; i++)
    total += t->cfg.client_chain[i].len + 8;

  cap = total + 1024 + GQ_SIGNATURE_MAX;	/* The CertificateVerify too.  */
  heap = malloc (cap);
  if (heap == NULL)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_NOMEM);

  gq_wbuf_init (&w, heap, cap);
  gq_build_certificate (&w, ctx, have ? t->cfg.client_chain : NULL,
                        have ? t->cfg.n_client_chain : 0);
  r = gqi_send_hs (t, &w);
  if (r == GQ_OK && have)
    {
      t->info.client_auth_sent = 1;
      if (gqi_tr_hash (t, th) != GQ_OK)
        r = gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);
      else if (gq_privkey_is_external (t->cfg.client_key))
        {
          /* The signature is made elsewhere: say what is to be signed and
             wait, from here on in ST_WAIT_CSIGN.  The state is set before
             the sink is asked, which may answer from inside the call.  */
          if (t->sink.sign == NULL)
            r = gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_INVAL);
          else
            {
              t->sign_content_len = gqi_cv_content (t->sign_content, 0, th,
                                                    t->hlen);
              t->sign_scheme = (uint16_t) scheme;
              t->st = ST_WAIT_CSIGN;
              if (t->sink.sign (t->sink.user, scheme, t->sign_content,
                                t->sign_content_len))
                r = gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_HANDLER);
            }
        }
      else
        {
          n = gqi_cv_content (content, 0, th, t->hlen);
          if (gq_privkey_sign (t->cfg.client_key, scheme, content, n, sig,
                               sizeof sig, &siglen) != GQ_OK)
            r = gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);
          else
            {
              gq_slice s = { sig, siglen };

              gq_wbuf_init (&w, heap, cap);
              gq_build_certificate_verify (&w, (uint16_t) scheme, s);
              r = gqi_send_hs (t, &w);
              if (r == GQ_OK)
                t->info.client_sig_scheme = (uint16_t) scheme;
            }
        }
    }
  free (heap);
  return r;
}

/* Our Finished, over the transcript so far.  */
static int
send_finished (gq_tls *t)
{
  uint8_t th[GQ_MAX_HASH_LEN], want[GQ_MAX_HASH_LEN];
  uint8_t fin[4 + GQ_MAX_HASH_LEN];
  gq_wbuf w;

  if (gqi_tr_hash (t, th) != GQ_OK
      || gq_finished_verify_data_v (t->hash, t->dtls, t->chs, th, want)
         != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);
  gq_wbuf_init (&w, fin, sizeof fin);
  {
    gq_slice v = { want, t->hlen };

    gq_build_finished (&w, v);
  }
  return gqi_send_hs (t, &w);
}

/* Our Finished and what follows it: the end of the client's handshake, once
   the certificate flight (if any) is out.  */
static int
client_finish (gq_tls *t)
{
  uint8_t th[GQ_MAX_HASH_LEN];

  TRY (send_finished (t));
  if (gqi_tr_hash (t, th) != GQ_OK
      || gq_ks_resumption_master (&t->ks, th, t->resm) != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);

  TRY (gqi_emit_secret (t, GQ_LEVEL_APPLICATION, GQ_DIR_WRITE, t->cas));
  t->st = ST_CONNECTED;
  if (t->sink.complete && t->sink.complete (t->sink.user, &t->info))
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_HANDLER);
  return GQ_OK;
}

/* The signature our CertificateVerify was waiting for.  */
static int
client_sign_complete (gq_tls *t, const uint8_t *sig, size_t len)
{
  uint8_t buf[GQ_SIGNATURE_MAX + 16];
  gq_slice s = { sig, len };
  gq_wbuf w;

  gq_wbuf_init (&w, buf, sizeof buf);
  gq_build_certificate_verify (&w, t->sign_scheme, s);
  TRY (gqi_send_hs (t, &w));
  t->info.client_sig_scheme = t->sign_scheme;
  return client_finish (t);
}

static int
on_finished (gq_tls *t, gq_slice msg, gq_slice body)
{
  gq_slice verify;
  uint8_t th[GQ_MAX_HASH_LEN], want[GQ_MAX_HASH_LEN];
  int r;

  r = gq_finished_parse (body, t->hlen, &verify);
  if (r != GQ_OK)
    return gqi_fail_parse (t, r);
  if (gqi_tr_hash (t, th) != GQ_OK
      || gq_finished_verify_data_v (t->hash, t->dtls, t->shs, th, want)
         != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);
  if (!gq_ct_equal (want, verify.data, t->hlen))
    return gqi_fail (t, GQ_ALERT_DECRYPT_ERROR, GQ_ERR_CRYPTO);
  if (gqi_tr_update (t, msg) != GQ_OK || gqi_tr_hash (t, th) != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);

  /* The server did not take the ClientHello we meant, and its certificate was
     good for the public name.  That handshake is finished as one would
     (RFC 9849 section 6.1.7: an empty Certificate if asked for, our
     Finished), and then given up, without keys for any data: it is not the
     connection that was wanted (section 6.1.6).  */
  if (t->ech == GQ_ECH_REJECTED)
    {
      if (t->cert_req)
        TRY (send_client_auth (t));
      TRY (send_finished (t));
      return gqi_fail (t, GQ_ALERT_ECH_REQUIRED, GQ_ERR_ECH_REJECTED);
    }

  /* Application secrets come from the transcript through the server
     Finished; read keys can be used at once.  */
  r = gq_ks_master (&t->ks);
  if (r == GQ_OK)
    r = gq_ks_app_traffic (&t->ks, th, t->cas, t->sas);
  if (r == GQ_OK)
    r = gq_ks_exporter_master (&t->ks, th, t->exp);
  if (r != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, r);
  TRY (gqi_emit_secret (t, GQ_LEVEL_APPLICATION, GQ_DIR_READ, t->sas));

  /* Over a byte stream the early data ends with EndOfEarlyData, under the
     early keys, before we switch to the handshake keys.  It is part of the
     transcript that our Finished covers.  */
  if (t->hs_write_deferred)
    {
      uint8_t eoed[8];
      gq_wbuf ew;

      gq_wbuf_init (&ew, eoed, sizeof eoed);
      gq_wbuf_hs_open (&ew, GQ_HS_END_OF_EARLY_DATA);
      gq_wbuf_close (&ew);
      if (gq_wbuf_status (&ew) != GQ_OK)
        return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, gq_wbuf_status (&ew));
      TRY (gqi_emit (t, GQ_LEVEL_EARLY, eoed, ew.len));
      if (gqi_tr_update (t, (gq_slice) { eoed, ew.len }) != GQ_OK)
        return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);
      t->hs_write_deferred = 0;
      TRY (gqi_emit_secret (t, GQ_LEVEL_HANDSHAKE, GQ_DIR_WRITE, t->chs));
    }

  if (t->cert_req)
    TRY (send_client_auth (t));

  /* Our CertificateVerify is being signed elsewhere: the rest follows the
     answer (or already did, if the sink answered from inside the call).  */
  if (t->st != ST_WAIT_FIN)
    return GQ_OK;

  /* Client Finished.  */
  return client_finish (t);
}

/* ------------------------------------------------------------------ */
/* After the handshake                                                */
/* ------------------------------------------------------------------ */

static int
on_new_session_ticket (gq_tls *t, gq_slice body)
{
  gq_new_session_ticket n;
  gq_tls_ticket tk;
  gq_slice v, rest;
  unsigned type;
  int r;

  r = gq_new_session_ticket_parse (body, &n);
  if (r != GQ_OK)
    return gqi_fail_parse (t, r);
  if (t->sink.ticket == NULL)
    return GQ_OK;
  memset (&tk, 0, sizeof tk);
  tk.ticket = n.ticket;
  tk.lifetime = n.lifetime;
  tk.age_add = n.age_add;
  tk.received_ms = gqi_now_ms (t);
  tk.alpn_len = t->info.alpn_len;
  memcpy (tk.alpn, t->info.alpn, t->info.alpn_len);
  tk.cipher_suite = t->suite;
  tk.hash = t->hash;
  tk.psk_len = t->hlen;
  rest = n.extensions;
  while (gq_ext_next (&rest, &type, &v) == 1)
    if (type == GQ_EXT_EARLY_DATA
        && gq_ext_early_data_nst (v, &tk.max_early_data) != GQ_OK)
      return gqi_fail (t, GQ_ALERT_DECODE_ERROR, GQ_ERR_ENCODING);
  if (gq_resumption_psk_v (t->hash, t->dtls, t->resm, n.nonce.data, n.nonce.len,
                         tk.psk) != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);
  r = t->sink.ticket (t->sink.user, &tk);
  gq_wipe (tk.psk, sizeof tk.psk);
  return r ? gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_HANDLER) : GQ_OK;
}

/* Application traffic secrets by direction: the client writes with the
   client secret, the server with the server secret.  */
static uint8_t *
write_secret (gq_tls *t)
{
  return t->role == ROLE_CLIENT ? t->cas : t->sas;
}

static uint8_t *
read_secret (gq_tls *t)
{
  return t->role == ROLE_CLIENT ? t->sas : t->cas;
}

/* Rekey our sending direction and tell the transport.  */
static int
rekey_write (gq_tls *t)
{
  uint8_t next[GQ_MAX_HASH_LEN];

  if (gq_traffic_secret_update_v (t->hash, t->dtls, write_secret (t), next)
      != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);
  memcpy (write_secret (t), next, t->hlen);
  gq_wipe (next, sizeof next);
  return gqi_emit_secret (t, GQ_LEVEL_APPLICATION, GQ_DIR_WRITE,
                          write_secret (t));
}

/* How many KeyUpdates of the peer's are taken with no application data
   between them.  */
#define MAX_IDLE_KEY_UPDATES 16

int
gqi_on_key_update (gq_tls *t, gq_slice body)
{
  int request, r;
  uint8_t next[GQ_MAX_HASH_LEN], msg[8];
  gq_wbuf w;

  if (t->quic)		/* RFC 9001 section 6: QUIC has its own.  */
    return gqi_fail (t, GQ_ALERT_UNEXPECTED_MESSAGE, GQ_ERR_PROTOCOL);
  if (++t->peer_key_updates > MAX_IDLE_KEY_UPDATES)
    return gqi_fail (t, GQ_ALERT_UNEXPECTED_MESSAGE, GQ_ERR_PROTOCOL);
  r = gq_key_update_parse (body, &request);
  if (r != GQ_OK)
    return gqi_fail_parse (t, r);
  if (gq_traffic_secret_update_v (t->hash, t->dtls, read_secret (t), next)
      != GQ_OK)
    return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_CRYPTO);
  memcpy (read_secret (t), next, t->hlen);
  gq_wipe (next, sizeof next);
  t->read_rekeyed = 1;
  TRY (gqi_emit_secret (t, GQ_LEVEL_APPLICATION, GQ_DIR_READ,
                        read_secret (t)));
  if (request && !t->ku_busy)
    {
      /* Answer under the old write keys, then switch.  (DTLS: not while
         one of ours is unacknowledged; RFC 9147 section 8.)  */
      gq_wbuf_init (&w, msg, sizeof msg);
      gq_build_key_update (&w, 0);
      TRY (gqi_emit (t, GQ_LEVEL_APPLICATION, msg, w.len));
      TRY (rekey_write (t));
    }
  return GQ_OK;
}

int
gq_tls_key_update (gq_tls *t, int request_peer)
{
  uint8_t msg[8];
  gq_wbuf w;

  if (t == NULL || t->st != ST_CONNECTED || t->quic || t->ku_busy)
    return GQ_ERR_INVAL;
  gq_wbuf_init (&w, msg, sizeof msg);
  gq_build_key_update (&w, request_peer);
  TRY (gqi_emit (t, GQ_LEVEL_APPLICATION, msg, w.len));
  return rekey_write (t);
}

void
gq_tls_application_data (gq_tls *t)
{
  if (t != NULL)
    t->peer_key_updates = 0;
}

/* ------------------------------------------------------------------ */
/* Input                                                              */
/* ------------------------------------------------------------------ */

static int
dispatch (gq_tls *t, enum gq_level level, gq_slice msg)
{
  unsigned type = msg.data[0];
  gq_slice body = { msg.data + 4, msg.len - 4 };
  enum gq_level want;

  switch (t->st)
    {
    case ST_WAIT_SH:
    case ST_WAIT_SH2:
      if (type != GQ_HS_SERVER_HELLO)
        break;
      if (level != GQ_LEVEL_INITIAL)
        break;
      return on_server_hello (t, msg, body);
    case ST_WAIT_EE:
      if (type == GQ_HS_ENCRYPTED_EXTENSIONS && level == GQ_LEVEL_HANDSHAKE)
        return on_encrypted_extensions (t, msg, body);
      break;
    case ST_WAIT_CR_OR_CERT:
      if (level != GQ_LEVEL_HANDSHAKE)
        break;
      if (type == GQ_HS_CERTIFICATE_REQUEST)
        return on_certificate_request (t, msg, body);
      if (type == GQ_HS_CERTIFICATE)
        return on_certificate (t, msg, body);
      if (type == GQ_HS_COMPRESSED_CERTIFICATE)
        return on_compressed_certificate (t, msg, body);
      break;
    case ST_WAIT_CERT:
      if (type == GQ_HS_CERTIFICATE && level == GQ_LEVEL_HANDSHAKE)
        return on_certificate (t, msg, body);
      if (type == GQ_HS_COMPRESSED_CERTIFICATE && level == GQ_LEVEL_HANDSHAKE)
        return on_compressed_certificate (t, msg, body);
      break;
    case ST_WAIT_CV:
      if (type == GQ_HS_CERTIFICATE_VERIFY && level == GQ_LEVEL_HANDSHAKE)
        return on_certificate_verify (t, msg, body);
      break;
    case ST_WAIT_FIN:
      if (type == GQ_HS_FINISHED && level == GQ_LEVEL_HANDSHAKE)
        return on_finished (t, msg, body);
      break;
    case ST_CONNECTED:
      want = GQ_LEVEL_APPLICATION;
      if (level != want)
        break;
      if (type == GQ_HS_NEW_SESSION_TICKET)
        return on_new_session_ticket (t, body);
      if (type == GQ_HS_KEY_UPDATE)
        return gqi_on_key_update (t, body);
      break;
    default:
      break;
    }
  return gqi_fail (t, GQ_ALERT_UNEXPECTED_MESSAGE, GQ_ERR_PROTOCOL);
}

static int
dispatch_any (gq_tls *t, enum gq_level level, gq_slice msg)
{
  if (t->role == ROLE_SERVER)
    return gqi_server_dispatch (t, level, msg);
  return dispatch (t, level, msg);
}

/* Handle one message.  LEFT is how many bytes of the same input follow it.
   RFC 8446 section 5.1: a message that changes the keys must end its record,
   since what comes after was protected under the keys it retires.  Without
   this a record of KeyUpdates (3,000 fit in one) is taken whole, each one
   rekeying both directions and asking for the same back.  */
static int
dispatch_checked (gq_tls *t, enum gq_level level, gq_slice msg, size_t left)
{
  int r;

  t->read_rekeyed = 0;
  r = dispatch_any (t, level, msg);
  if (r == GQ_OK && t->read_rekeyed && left > 0)
    return gqi_fail (t, GQ_ALERT_UNEXPECTED_MESSAGE, GQ_ERR_PROTOCOL);
  return r;
}

static size_t
body_len (const uint8_t *p)
{
  return ((size_t) p[1] << 16) | ((size_t) p[2] << 8) | p[3];
}

int
gq_tls_feed (gq_tls *t, enum gq_level level, const uint8_t **buf, size_t *len,
             uint64_t now_ns)
{
  if (t == NULL || buf == NULL || len == NULL || t->st == ST_NEW
      || t->st == ST_FAILED)
    return GQ_ERR_INVAL;
  t->now_ns = now_ns;

  while (*len > 0)
    {
      int r;

      /* Fast path: a whole message is in the caller's buffer.  */
      if (t->msg_len == 0 && *len >= 4)
        {
          size_t n = body_len (*buf);
          gq_slice m;

          if (n > t->cfg.max_message_len)
            return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
          if (*len >= 4 + n)
            {
              m.data = *buf;
              m.len = 4 + n;
              *buf += 4 + n;
              *len -= 4 + n;
              r = dispatch_checked (t, level, m, *len);
              if (r != GQ_OK)
                return r;
              continue;
            }
        }

      /* Slow path: accumulate a partial message.  */
      if (t->msg_len > 0 && t->msg_level != level)
        return gqi_fail (t, GQ_ALERT_UNEXPECTED_MESSAGE, GQ_ERR_PROTOCOL);
      if (t->msg == NULL)
        {
          t->msg_cap = 4 + t->cfg.max_message_len;
          t->msg = malloc (t->msg_cap);
          if (t->msg == NULL)
            return gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_NOMEM);
        }
      t->msg_level = level;
      {
        size_t need, take;

        if (t->msg_len < 4)
          need = 4 - t->msg_len;
        else
          need = 4 + body_len (t->msg) - t->msg_len;
        take = *len < need ? *len : need;
        memcpy (t->msg + t->msg_len, *buf, take);
        t->msg_len += take;
        *buf += take;
        *len -= take;
      }
      if (t->msg_len >= 4)
        {
          size_t n = body_len (t->msg);

          if (n > t->cfg.max_message_len)
            return gqi_fail (t, GQ_ALERT_ILLEGAL_PARAMETER, GQ_ERR_PROTOCOL);
          if (t->msg_len == 4 + n)
            {
              gq_slice m = { t->msg, t->msg_len };

              t->msg_len = 0;
              r = dispatch_checked (t, level, m, *len);
              if (r != GQ_OK)
                return r;
            }
        }
    }
  return GQ_OK;
}

void
gq_tls_set_key_update_busy (gq_tls *t, int busy)
{
  if (t)
    t->ku_busy = busy != 0;
}

int
gq_tls_is_complete (const gq_tls *t)
{
  return t != NULL && t->st == ST_CONNECTED;
}

int
gq_tls_is_failed (const gq_tls *t)
{
  return t != NULL && t->st == ST_FAILED;
}

int
gq_tls_alert (const gq_tls *t)
{
  return t ? t->alert : -1;
}

int
gq_tls_export (const gq_tls *t, const char *label, const uint8_t *context,
               size_t context_len, uint8_t *out, size_t out_len)
{
  uint8_t eh[GQ_MAX_HASH_LEN], ch[GQ_MAX_HASH_LEN], derived[GQ_MAX_HASH_LEN];

  if (t == NULL || t->st != ST_CONNECTED || label == NULL || out == NULL
      || (context == NULL && context_len > 0))
    return GQ_ERR_INVAL;
  TRY (gq_hash_compute (t->hash, "", 0, eh, t->hlen));
  TRY (gq_hash_compute (t->hash, context, context_len, ch, t->hlen));
  TRY (gq_hkdf_expand_label_v (t->hash, t->dtls, t->exp, t->hlen, label, eh,
                               t->hlen, derived, t->hlen));
  return gq_hkdf_expand_label_v (t->hash, t->dtls, derived, t->hlen,
                                 "exporter", ch, t->hlen, out, out_len);
}

/* ------------------------------------------------------------------ */
/* Stored sessions                                                    */
/* ------------------------------------------------------------------ */

int
gq_tls_session_store (gq_tls_session *s, const gq_tls_ticket *t)
{
  if (s == NULL || t == NULL || t->ticket.len == 0
      || t->ticket.len > GQ_TICKET_MAX || t->psk_len > GQ_MAX_HASH_LEN)
    return t && t->ticket.len > GQ_TICKET_MAX ? GQ_ERR_BUFSIZE : GQ_ERR_INVAL;
  memset (s, 0, sizeof *s);
  memcpy (s->ticket, t->ticket.data, t->ticket.len);
  s->ticket_len = t->ticket.len;
  s->cipher_suite = t->cipher_suite;
  s->hash = t->hash;
  memcpy (s->psk, t->psk, t->psk_len);
  s->psk_len = t->psk_len;
  s->lifetime = t->lifetime;
  s->age_add = t->age_add;
  s->max_early_data = t->max_early_data;
  s->received_ms = t->received_ms;
  s->alpn_len = t->alpn_len < sizeof s->alpn ? t->alpn_len : 0;
  memcpy (s->alpn, t->alpn, s->alpn_len);
  return GQ_OK;
}

int
gq_tls_session_bind_server_name (gq_tls_session *s, const char *name)
{
  size_t n;

  if (s == NULL)
    return GQ_ERR_INVAL;
  if (name == NULL || name[0] == '\0')
    {
      s->server_name_len = 0;
      return GQ_OK;
    }
  n = strlen (name);
  if (n > sizeof s->server_name)
    return GQ_ERR_INVAL;
  memcpy (s->server_name, name, n);
  s->server_name_len = n;
  return GQ_OK;
}

void
gq_tls_session_wipe (gq_tls_session *s)
{
  gq_wipe (s, sizeof *s);
}

/* Encoding: magic "GQS1", then fixed fields, the PSK and the ticket.  */
int
gq_tls_session_serialize (const gq_tls_session *s, uint8_t *out, size_t cap,
                          size_t *out_len)
{
  size_t need, i;
  uint8_t *p = out;

  if (s == NULL || out == NULL || out_len == NULL || s->ticket_len == 0
      || s->ticket_len > GQ_TICKET_MAX || s->psk_len > GQ_MAX_HASH_LEN)
    return GQ_ERR_INVAL;
  if (s->server_name_len > sizeof s->server_name)
    return GQ_ERR_INVAL;
  need = 4 + 2 + 1 + 1 + s->psk_len + 4 + 4 + 4 + 8 + 1 + s->alpn_len + 1
    + s->server_name_len + 2 + s->ticket_len;
  if (cap < need)
    return GQ_ERR_BUFSIZE;
  memcpy (p, "GQS3", 4);
  p += 4;
  *p++ = (uint8_t) (s->cipher_suite >> 8);
  *p++ = (uint8_t) s->cipher_suite;
  *p++ = (uint8_t) s->hash;
  *p++ = (uint8_t) s->psk_len;
  memcpy (p, s->psk, s->psk_len);
  p += s->psk_len;
#define PUT32(v) do { *p++ = (uint8_t) ((v) >> 24); *p++ = (uint8_t) ((v) >> 16); \
                      *p++ = (uint8_t) ((v) >> 8); *p++ = (uint8_t) (v); } while (0)
  PUT32 (s->lifetime);
  PUT32 (s->age_add);
  PUT32 (s->max_early_data);
  for (i = 0; i < 8; i++)
    *p++ = (uint8_t) (s->received_ms >> (8 * (7 - i)));
  if (s->alpn_len > sizeof s->alpn)
    return GQ_ERR_INVAL;
  *p++ = (uint8_t) s->alpn_len;
  memcpy (p, s->alpn, s->alpn_len);
  p += s->alpn_len;
  *p++ = (uint8_t) s->server_name_len;
  memcpy (p, s->server_name, s->server_name_len);
  p += s->server_name_len;
  *p++ = (uint8_t) (s->ticket_len >> 8);
  *p++ = (uint8_t) s->ticket_len;
  memcpy (p, s->ticket, s->ticket_len);
  p += s->ticket_len;
  *out_len = (size_t) (p - out);
  return GQ_OK;
}

int
gq_tls_session_deserialize (gq_tls_session *s, const uint8_t *d, size_t len)
{
  const uint8_t *p = d, *end = d + len;
  enum gq_aead a;
  enum gq_hash h;
  size_t i, tl;
  uint32_t v;

  int named;

  if (s == NULL || d == NULL || len < 4 + 4)
    return GQ_ERR_ENCODING;
  named = memcmp (d, "GQS3", 4) == 0;
  if (!named && memcmp (d, "GQS2", 4) != 0)
    return GQ_ERR_ENCODING;
  memset (s, 0, sizeof *s);
  p += 4;
  s->cipher_suite = (uint16_t) ((p[0] << 8) | p[1]);
  s->hash = (enum gq_hash) p[2];
  s->psk_len = p[3];
  p += 4;
  if (!gqi_suite_params (s->cipher_suite, &a, &h) || h != s->hash
      || s->psk_len != gq_hash_size (h))
    return GQ_ERR_ENCODING;
  if ((size_t) (end - p) < s->psk_len + 4 + 4 + 4 + 8 + 1)
    return GQ_ERR_ENCODING;
  memcpy (s->psk, p, s->psk_len);
  p += s->psk_len;
#define GET32(dst) do { v = ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) \
                          | ((uint32_t) p[2] << 8) | p[3]; p += 4; dst = v; } while (0)
  GET32 (s->lifetime);
  GET32 (s->age_add);
  GET32 (s->max_early_data);
  for (i = 0; i < 8; i++)
    s->received_ms = (s->received_ms << 8) | *p++;
  s->alpn_len = *p++;
  if ((size_t) (end - p) < s->alpn_len + 2)
    return GQ_ERR_ENCODING;
  memcpy (s->alpn, p, s->alpn_len);
  p += s->alpn_len;
  if (named)
    {
      s->server_name_len = *p++;
      if (s->server_name_len > sizeof s->server_name
          || (size_t) (end - p) < s->server_name_len + 2)
        return GQ_ERR_ENCODING;
      memcpy (s->server_name, p, s->server_name_len);
      p += s->server_name_len;
    }
  tl = ((size_t) p[0] << 8) | p[1];
  p += 2;
  if (tl == 0 || tl > GQ_TICKET_MAX || (size_t) (end - p) != tl)
    return GQ_ERR_ENCODING;
  memcpy (s->ticket, p, tl);
  s->ticket_len = tl;
  return GQ_OK;
}

int
gq_tls_early_data_accepted (const gq_tls *t)
{
  return t != NULL && t->early_accepted;
}

int
gq_tls_sign_pending (const gq_tls *t)
{
  return t != NULL && (t->st == ST_S_WAIT_SIGN || t->st == ST_WAIT_CSIGN);
}

int
gq_tls_sign_complete (gq_tls *t, const uint8_t *sig, size_t len,
                      uint64_t now_ns)
{
  if (t == NULL || (t->st != ST_S_WAIT_SIGN && t->st != ST_WAIT_CSIGN)
      || sig == NULL || len == 0 || len > GQ_SIGNATURE_MAX)
    return GQ_ERR_INVAL;
  t->now_ns = now_ns;
  if (t->st == ST_WAIT_CSIGN)
    return client_sign_complete (t, sig, len);
  return gqi_server_sign_complete (t, sig, len);
}

int
gq_tls_sign_fail (gq_tls *t)
{
  if (t == NULL || (t->st != ST_S_WAIT_SIGN && t->st != ST_WAIT_CSIGN))
    return GQ_ERR_INVAL;
  gqi_fail (t, GQ_ALERT_INTERNAL_ERROR, GQ_ERR_HANDLER);
  return GQ_OK;
}
