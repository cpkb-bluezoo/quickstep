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

#include <quickstep/status.h>
#include <quickstep/tls.h>

#include "tst-util.h"

#ifndef HAVE_GNUTLS

int
main (void)
{
  return 77;			/* Skipped: needs GnuTLS for certificates.  */
}

#else

#include "tst-x509.h"
#include "tst-tlspeer.h"

#include <time.h>

/* ------------------------------------------------------------------ */
/* Fixtures                                                           */
/* ------------------------------------------------------------------ */

static struct tst_cert ca, leaf, other_ca, other_leaf, expired_leaf, cli;
static gq_privkey *server_key, *other_key, *expired_key, *client_key;
static uint8_t leaf_der[2048], other_der[2048], expired_der[2048], cli_der[2048];
static size_t leaf_len, other_len, expired_len, cli_len;
static gq_trust *trust;

static size_t
der_of (const struct tst_cert *c, uint8_t *out, size_t cap)
{
  gnutls_datum_t d;
  size_t n;

  gnutls_x509_crt_export2 (c->crt, GNUTLS_X509_FMT_DER, &d);
  n = d.size;
  if (n <= cap)
    memcpy (out, d.data, n);
  gnutls_free (d.data);
  return n;
}

static gq_privkey *
key_of (const struct tst_cert *c)
{
  gnutls_datum_t pem;
  gq_privkey *k = NULL;

  gnutls_x509_privkey_export2_pkcs8 (c->key, GNUTLS_X509_FMT_PEM, NULL,
                                     GNUTLS_PKCS_PLAIN, &pem);
  CHECK_EQ (gq_privkey_from_pem (&k, pem.data, pem.size), GQ_OK);
  gnutls_free (pem.data);
  return k;
}

/* The classical group the client sends a share of beside its hybrid one, and
   one that it offers but sends no share of, for a HelloRetryRequest to ask
   for.  The FIPS profile has no X25519: there P-256 takes its place, and
   P-384 takes P-256's.  */
static unsigned
shared_group (void)
{
  return tst_fips () ? GQ_GROUP_SECP256R1 : GQ_GROUP_X25519;
}

static unsigned
retry_group (void)
{
  return tst_fips () ? GQ_GROUP_SECP384R1 : GQ_GROUP_SECP256R1;
}

static void
setup_fixtures (void)
{
  gnutls_datum_t pem;

  CHECK_EQ (tst_make_cert (&ca, TST_ECDSA256, "Test CA", NULL, NULL, -3600,
                           86400, GNUTLS_DIG_SHA256), 0);
  CHECK_EQ (tst_make_cert (&leaf, TST_ECDSA256, "example.test", "example.test",
                           &ca, -3600, 86400, GNUTLS_DIG_SHA256), 0);
  CHECK_EQ (tst_make_cert (&other_ca, TST_ECDSA256, "Other CA", NULL, NULL,
                           -3600, 86400, GNUTLS_DIG_SHA256), 0);
  CHECK_EQ (tst_make_cert (&other_leaf, TST_ECDSA256, "example.test",
                           "example.test", &other_ca, -3600, 86400,
                           GNUTLS_DIG_SHA256), 0);
  CHECK_EQ (tst_make_cert (&expired_leaf, TST_ECDSA256, "example.test",
                           "example.test", &ca, -7200, -3600,
                           GNUTLS_DIG_SHA256), 0);
  /* The FIPS profile has no Ed25519.  */
  CHECK_EQ (tst_make_cert (&cli, tst_fips () ? TST_ECDSA256 : TST_ED25519,
                           "client", "client.test", &ca, -3600, 86400,
                           tst_fips () ? GNUTLS_DIG_SHA256
                           : GNUTLS_DIG_UNKNOWN), 0);
  leaf_len = der_of (&leaf, leaf_der, sizeof leaf_der);
  other_len = der_of (&other_leaf, other_der, sizeof other_der);
  expired_len = der_of (&expired_leaf, expired_der, sizeof expired_der);
  cli_len = der_of (&cli, cli_der, sizeof cli_der);
  server_key = key_of (&leaf);
  other_key = key_of (&other_leaf);
  expired_key = key_of (&expired_leaf);
  client_key = key_of (&cli);

  CHECK_EQ (gq_trust_new (&trust), GQ_OK);
  gnutls_x509_crt_export2 (ca.crt, GNUTLS_X509_FMT_PEM, &pem);
  CHECK_EQ (gq_trust_add_pem (trust, pem.data, pem.size), GQ_OK);
  gnutls_free (pem.data);
}

/* ------------------------------------------------------------------ */
/* Sink that records everything                                       */
/* ------------------------------------------------------------------ */

struct sink_log
{
  uint8_t sent[4][8192];
  size_t sent_len[4];
  gq_tls_secret secrets[32];
  int n_secrets;
  int complete;
  gq_tls_info info;
  int alert;
  uint8_t peer_tp[512];
  size_t peer_tp_len;
  int n_tickets;
  uint8_t ticket[512];
  size_t ticket_len;
  uint8_t psk[48];
  size_t psk_len;
  uint32_t lifetime, age_add, max_early;
  int fail_send;		/* Make send return nonzero.  */
  int verify_result;		/* For verify_peer: 0 accept.  */
  int verify_calls;
  int chain_calls;		/* peer_chain was told of a chain.  */
  char verify_name[256];	/* What verify_peer was asked to check for.  */
};

static int
sk_send (void *u, enum gq_level level, const uint8_t *d, size_t n)
{
  struct sink_log *l = u;

  if (l->fail_send)
    return 1;
  memcpy (l->sent[level] + l->sent_len[level], d, n);
  l->sent_len[level] += n;
  return 0;
}

static void
sk_chain (void *u, const gq_slice *chain, size_t n)
{
  struct sink_log *l = u;

  (void) chain;
  (void) n;
  l->chain_calls++;
}

static int
sk_secret (void *u, const gq_tls_secret *s)
{
  struct sink_log *l = u;

  l->secrets[l->n_secrets++] = *s;
  return 0;
}

static int
sk_peer_params (void *u, const uint8_t *d, size_t n)
{
  struct sink_log *l = u;

  memcpy (l->peer_tp, d, n);
  l->peer_tp_len = n;
  return 0;
}

static int
sk_ticket (void *u, const gq_tls_ticket *t)
{
  struct sink_log *l = u;

  l->n_tickets++;
  memcpy (l->ticket, t->ticket.data, t->ticket.len);
  l->ticket_len = t->ticket.len;
  memcpy (l->psk, t->psk, t->psk_len);
  l->psk_len = t->psk_len;
  l->lifetime = t->lifetime;
  l->age_add = t->age_add;
  l->max_early = t->max_early_data;
  return 0;
}

static int
sk_complete (void *u, const gq_tls_info *i)
{
  struct sink_log *l = u;

  l->complete = 1;
  l->info = *i;
  return 0;
}

static int
sk_alert (void *u, unsigned code)
{
  struct sink_log *l = u;

  l->alert = (int) code;
  return 0;
}

static int
sk_verify (void *u, const gq_slice *chain, size_t n, const char *name)
{
  struct sink_log *l = u;

  (void) chain; (void) n;
  snprintf (l->verify_name, sizeof l->verify_name, "%s", name ? name : "(none)");
  l->verify_calls++;
  return l->verify_result;
}

/* ------------------------------------------------------------------ */
/* Test environment                                                   */
/* ------------------------------------------------------------------ */

struct env
{
  gq_tls *tls;
  struct sink_log lg;
  struct tst_peer peer;
  gq_tls_config cfg;
  gq_tls_sink sink;
  struct flight initial, hs;
  uint8_t ch[8192];
  size_t chlen;
  gq_slice alpn[2];
  uint8_t tp[8];
  gq_slice chain[1];
  uint8_t ech_cfg[512], ech_list[600];	/* What the client is given.  */
  size_t ech_cfg_len, ech_list_len;
  uint8_t ech_list2[600];		/* What the server sends for a retry.  */
  size_t ech_list2_len;
};

static struct env *
env_new (void)
{
  struct env *e = calloc (1, sizeof *e);

  e->lg.alert = -1;
  e->cfg.server_name = "example.test";
  e->cfg.trust = trust;
  e->sink.user = &e->lg;
  e->sink.send = sk_send;
  e->sink.secret = sk_secret;
  e->sink.peer_params = sk_peer_params;
  e->sink.peer_chain = sk_chain;
  e->sink.ticket = sk_ticket;
  e->sink.complete = sk_complete;
  e->sink.alert = sk_alert;
  e->peer.key = server_key;
  e->peer.chain[0] = (gq_slice) { leaf_der, leaf_len };
  e->peer.n_chain = 1;
  return e;
}

static void
env_free (struct env *e)
{
  gq_tls_free (e->tls);
  if (e->peer.tr)
    gq_transcript_free (e->peer.tr);
  free (e);
}

static void
env_create (struct env *e)
{
  CHECK_EQ (gq_tls_client_new (&e->tls, &e->cfg, &e->sink), GQ_OK);
}

/* Take the client's bytes for LEVEL.  */
static size_t
take (struct env *e, enum gq_level level, uint8_t *out)
{
  size_t n = e->lg.sent_len[level];

  memcpy (out, e->lg.sent[level], n);
  e->lg.sent_len[level] = 0;
  return n;
}

static void
env_start (struct env *e)
{
  CHECK_EQ (gq_tls_start (e->tls, tst_now_ns ()), GQ_OK);
  e->chlen = take (e, GQ_LEVEL_INITIAL, e->ch);
  CHECK (e->chlen > 4);
}

static void
env_server (struct env *e)
{
  CHECK_EQ (peer_handle_ch (&e->peer, e->ch, e->chlen, &e->initial, &e->hs),
            GQ_OK);
}

static int
feed (struct env *e, enum gq_level level, const uint8_t *d, size_t n,
      size_t chunk)
{
  int r = GQ_OK;

  if (chunk == 0)
    chunk = n ? n : 1;
  while (n > 0 && r == GQ_OK)
    {
      size_t k = n < chunk ? n : chunk;
      const uint8_t *p = d;
      size_t l = k;

      r = gq_tls_feed (e->tls, level, &p, &l, tst_now_ns ());
      d += k;
      n -= k;
    }
  return r;
}

static int
feed_flight (struct env *e, enum gq_level level, const struct flight *f,
             size_t chunk)
{
  int r = GQ_OK, i;

  for (i = 0; i < f->n && r == GQ_OK; i++)
    r = feed (e, level, f->data + f->off[i], f->len[i], chunk);
  return r;
}

/* Run a complete honest handshake, feeding the peer's bytes in CHUNK-byte
   pieces.  Leaves the client's final flight processed by the peer.  */
static void
run_handshake (struct env *e, size_t chunk)
{
  uint8_t out[16384];
  size_t n;

  env_start (e);
  env_server (e);
  CHECK_EQ (feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, chunk), GQ_OK);
  if (e->initial.n && e->lg.sent_len[GQ_LEVEL_INITIAL])
    {
      /* HelloRetryRequest: the client answered with a second ClientHello.  */
      e->chlen = take (e, GQ_LEVEL_INITIAL, e->ch);
      env_server (e);
      CHECK_EQ (feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, chunk), GQ_OK);
    }
  CHECK_EQ (feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->hs, chunk), GQ_OK);
  n = take (e, GQ_LEVEL_HANDSHAKE, out);
  CHECK (n > 0);
  CHECK_EQ (peer_handle_client_flight (&e->peer, out, n), GQ_OK);
}

static int
secret_is (const gq_tls_secret *s, enum gq_level lv, enum gq_dir d,
           const uint8_t *want, size_t len)
{
  return s->level == lv && s->dir == d && s->len == len
    && memcmp (s->secret, want, len) == 0;
}

static void
check_keys_agree (struct env *e)
{
  struct sink_log *l = &e->lg;
  size_t hl = e->peer.hlen;

  CHECK_EQ (l->n_secrets, 4);
  if (l->n_secrets < 4)
    return;
  CHECK (secret_is (&l->secrets[0], GQ_LEVEL_HANDSHAKE, GQ_DIR_READ, e->peer.shs, hl));
  CHECK (secret_is (&l->secrets[1], GQ_LEVEL_HANDSHAKE, GQ_DIR_WRITE, e->peer.chs, hl));
  CHECK (secret_is (&l->secrets[2], GQ_LEVEL_APPLICATION, GQ_DIR_READ, e->peer.sas, hl));
  CHECK (secret_is (&l->secrets[3], GQ_LEVEL_APPLICATION, GQ_DIR_WRITE, e->peer.cas, hl));
  CHECK_EQ (l->secrets[0].aead, e->peer.aead);
  CHECK_EQ (l->secrets[0].hash, e->peer.hash);
  CHECK (l->complete && gq_tls_is_complete (e->tls));
  CHECK_EQ (l->info.cipher_suite, e->peer.suite);
  CHECK_EQ (l->info.group, e->peer.chosen_group);
}

/* ------------------------------------------------------------------ */
/* Happy paths                                                        */
/* ------------------------------------------------------------------ */

static void
test_basic (size_t chunk, unsigned suite, unsigned group)
{
  struct env *e = env_new ();
  uint8_t out[256];
  uint8_t want[64];

  e->peer.pick_suite = suite;
  e->peer.pick_group = group;
  env_create (e);
  run_handshake (e, chunk);
  check_keys_agree (e);
  if (suite)
    CHECK_EQ (e->peer.suite, suite);
  CHECK_EQ (e->lg.info.hello_retry, 0);
  CHECK_EQ (e->lg.info.alpn_len, 0);
  CHECK (e->peer.sid_len == 32);		/* Compatibility session ID.  */
  if (group)
    CHECK_EQ (e->lg.info.group, group);
  else
    CHECK_EQ (e->lg.info.group, tst_fips () ? GQ_GROUP_SECP256R1_MLKEM768
              : GQ_GROUP_X25519_MLKEM768);
  /* ChaCha20-Poly1305 is offered only where the profile has it.  */
  {
    gq_client_hello c;

    CHECK_EQ (gq_client_hello_parse ((gq_slice) { e->ch + 4, e->chlen - 4 },
                                     &c), GQ_OK);
    CHECK (gq_u16_contains (c.cipher_suites, GQ_TLS_CHACHA20_POLY1305_SHA256)
           == !tst_fips ());
  }

  /* Exporter agrees with an independent derivation.  */
  {
    uint8_t eh[48], ch[48], d[48], ctx[3] = { 1, 2, 3 };
    size_t hl = e->peer.hlen;

    gq_hash_compute (e->peer.hash, "", 0, eh, hl);
    gq_hash_compute (e->peer.hash, ctx, 3, ch, hl);
    gq_hkdf_expand_label (e->peer.hash, e->peer.exp, hl, "test label", eh, hl,
                          d, hl);
    gq_hkdf_expand_label (e->peer.hash, d, hl, "exporter", ch, hl, want, 20);
    CHECK_EQ (gq_tls_export (e->tls, "test label", ctx, 3, out, 20), GQ_OK);
    CHECK (memcmp (out, want, 20) == 0);
    CHECK_EQ (gq_tls_export (e->tls, "other", ctx, 3, want, 20), GQ_OK);
    CHECK (memcmp (out, want, 20) != 0);
  }
  env_free (e);
}

static void
test_hrr (int cookie, unsigned hrr_group)
{
  struct env *e = env_new ();

  e->peer.force_hrr = 1;
  e->peer.hrr_group = hrr_group;
  e->peer.hrr_cookie = cookie;
  env_create (e);
  run_handshake (e, 0);
  CHECK_EQ (e->lg.info.hello_retry, 1);
  CHECK_EQ (e->lg.info.group, hrr_group);
  check_keys_agree (e);
  env_free (e);
}

static void
test_quic (void)
{
  struct env *e = env_new ();
  static const uint8_t ptp[] = { 0x01, 0x02, 0x67, 0x10 };
  const uint8_t *ctp;
  size_t i;

  for (i = 0; i < sizeof e->tp; i++)
    e->tp[i] = (uint8_t) (0xa0 + i);
  e->alpn[0] = (gq_slice) { (const uint8_t *) "h3", 2 };
  e->alpn[1] = (gq_slice) { (const uint8_t *) "hq-interop", 10 };
  e->cfg.alpn = e->alpn;
  e->cfg.n_alpn = 2;
  e->cfg.transport_params = e->tp;
  e->cfg.transport_params_len = sizeof e->tp;
  e->cfg.quic = 1;
  e->peer.quic = 1;
  e->peer.tp = (gq_slice) { ptp, sizeof ptp };
  e->peer.alpn_pick = (gq_slice) { (const uint8_t *) "h3", 2 };
  env_create (e);
  run_handshake (e, 0);
  check_keys_agree (e);
  ctp = e->peer.client_tp_buf;
  CHECK_EQ (e->peer.client_tp_len, sizeof e->tp);
  CHECK (memcmp (ctp, e->tp, sizeof e->tp) == 0);
  CHECK_EQ (e->peer.sid_len, 0);		/* QUIC: empty session ID.  */
  CHECK_EQ (e->lg.peer_tp_len, sizeof ptp);
  CHECK (memcmp (e->lg.peer_tp, ptp, sizeof ptp) == 0);
  CHECK (e->lg.info.alpn_len == 2 && memcmp (e->lg.info.alpn, "h3", 2) == 0);
  /* No TLS KeyUpdate in QUIC.  */
  CHECK_EQ (gq_tls_key_update (e->tls, 0), GQ_ERR_INVAL);
  env_free (e);
}

static void
test_mtls (int with_key)
{
  struct env *e = env_new ();

  e->peer.request_cert = 1;
  if (with_key)
    {
      e->chain[0] = (gq_slice) { cli_der, cli_len };
      e->cfg.client_chain = e->chain;
      e->cfg.n_client_chain = 1;
      e->cfg.client_key = client_key;
    }
  env_create (e);
  run_handshake (e, 0);
  check_keys_agree (e);
  CHECK_EQ (e->lg.info.client_auth_requested, 1);
  CHECK_EQ (e->lg.info.client_auth_sent, with_key);
  CHECK_EQ (e->peer.client_sent_cert, with_key);
  env_free (e);
}

static void
test_tickets_and_key_update (void)
{
  struct env *e = env_new ();
  uint8_t buf[512], next[48], want[48];
  gq_wbuf w;
  size_t hl, n;
  const uint8_t *p;
  gq_ext ex;
  uint8_t max[4] = { 0, 0, 0x40, 0 };
  static const uint8_t nonce[2] = { 1, 2 }, ticket[] = { 't', 'i', 'c', 'k', 'e', 't', 'd', 'a', 't', 'a' };
  int before;

  env_create (e);
  run_handshake (e, 0);
  check_keys_agree (e);
  hl = e->peer.hlen;

  /* NewSessionTicket becomes a stored ticket with its derived PSK.  */
  ex.type = GQ_EXT_EARLY_DATA;
  ex.value = (gq_slice) { max, 4 };
  gq_wbuf_init (&w, buf, sizeof buf);
  gq_build_new_session_ticket (&w, 3600, 0xdeadbeef, (gq_slice) { nonce, 2 },
                               (gq_slice) { ticket, sizeof ticket }, &ex, 1);
  CHECK_EQ (feed (e, GQ_LEVEL_APPLICATION, buf, w.len, 0), GQ_OK);
  CHECK_EQ (e->lg.n_tickets, 1);
  CHECK (e->lg.ticket_len == sizeof ticket
         && memcmp (e->lg.ticket, ticket, sizeof ticket) == 0);
  CHECK_EQ (e->lg.lifetime, 3600);
  CHECK_EQ (e->lg.age_add, 0xdeadbeefU);
  CHECK_EQ (e->lg.max_early, 0x4000U);
  gq_resumption_psk (e->peer.hash, e->peer.resm, nonce, 2, want);
  CHECK (e->lg.psk_len == hl && memcmp (e->lg.psk, want, hl) == 0);

  /* Client-initiated KeyUpdate asking the peer to follow.  */
  before = e->lg.n_secrets;
  CHECK_EQ (gq_tls_key_update (e->tls, 1), GQ_OK);
  n = take (e, GQ_LEVEL_APPLICATION, buf);
  CHECK (n == 5 && buf[0] == GQ_HS_KEY_UPDATE && buf[4] == 1);
  gq_traffic_secret_update (e->peer.hash, e->peer.cas, next);
  CHECK_EQ (e->lg.n_secrets, before + 1);
  CHECK (secret_is (&e->lg.secrets[before], GQ_LEVEL_APPLICATION,
                    GQ_DIR_WRITE, next, hl));
  memcpy (e->peer.cas, next, hl);

  /* The peer answers with its own update (not requested): our read side.  */
  buf[0] = GQ_HS_KEY_UPDATE; buf[1] = 0; buf[2] = 0; buf[3] = 1; buf[4] = 0;
  gq_traffic_secret_update (e->peer.hash, e->peer.sas, next);
  CHECK_EQ (feed (e, GQ_LEVEL_APPLICATION, buf, 5, 0), GQ_OK);
  CHECK_EQ (e->lg.n_secrets, before + 2);
  CHECK (secret_is (&e->lg.secrets[before + 1], GQ_LEVEL_APPLICATION,
                    GQ_DIR_READ, next, hl));
  memcpy (e->peer.sas, next, hl);
  CHECK_EQ (e->lg.sent_len[GQ_LEVEL_APPLICATION], 0);

  /* Peer-initiated update requesting a reply: we answer and rekey.  */
  buf[4] = 1;
  gq_traffic_secret_update (e->peer.hash, e->peer.sas, next);
  CHECK_EQ (feed (e, GQ_LEVEL_APPLICATION, buf, 5, 0), GQ_OK);
  CHECK_EQ (e->lg.n_secrets, before + 4);
  CHECK (secret_is (&e->lg.secrets[before + 2], GQ_LEVEL_APPLICATION,
                    GQ_DIR_READ, next, hl));
  gq_traffic_secret_update (e->peer.hash, e->peer.cas, next);
  CHECK (secret_is (&e->lg.secrets[before + 3], GQ_LEVEL_APPLICATION,
                    GQ_DIR_WRITE, next, hl));
  p = e->lg.sent[GQ_LEVEL_APPLICATION];
  CHECK (e->lg.sent_len[GQ_LEVEL_APPLICATION] == 5 && p[0] == GQ_HS_KEY_UPDATE
         && p[4] == 0);
  env_free (e);
}

/* ------------------------------------------------------------------ */
/* Failures                                                           */
/* ------------------------------------------------------------------ */

#define expect_fail(e, s, r, a) expect_fail_ (e, s, r, a, __LINE__)

static void
expect_fail_ (struct env *e, int status, int r, unsigned alert, int line)
{
  if (r != status || e->lg.alert != (int) alert)
    fprintf (stderr, "  (expect_fail called from line %d)\n", line);
  CHECK_EQ (r, status);
  CHECK_EQ (e->lg.alert, (int) alert);
  CHECK_EQ (gq_tls_alert (e->tls), (int) alert);
  CHECK (gq_tls_is_failed (e->tls));
  CHECK (!e->lg.complete);
  /* A failed engine refuses more input.  */
  {
    const uint8_t b[4] = { 0 };
    const uint8_t *p = b;
    size_t l = 4;

    CHECK_EQ (gq_tls_feed (e->tls, GQ_LEVEL_HANDSHAKE, &p, &l, tst_now_ns ()), GQ_ERR_INVAL);
  }
}

/* Get to the point of feeding the server flight.  */
static struct env *
ready (void)
{
  struct env *e = env_new ();

  env_create (e);
  env_start (e);
  env_server (e);
  return e;
}

/* The server's Certificate sent compressed (RFC 8879).  The test peer makes
   the message and signs the transcript as the client must hold it, with the
   CompressedCertificate in it, so the honest cases complete.  */
static void
test_compressed_certificate (void)
{
  struct env *e;
  uint16_t algs[2];
  size_t n = gqi_certcomp_list (algs), i;
  int r;

  for (i = 0; i < n; i++)
    {
      e = env_new ();
      e->peer.compress_alg = algs[i];
      env_create (e);
      run_handshake (e, 0);
      CHECK (e->lg.complete);
      CHECK_EQ (e->lg.info.cert_compression, algs[i]);
      check_keys_agree (e);
      env_free (e);

      /* In pieces the way the network may cut it.  */
      e = env_new ();
      e->peer.compress_alg = algs[i];
      env_create (e);
      run_handshake (e, 7);
      CHECK (e->lg.complete);
      CHECK_EQ (e->lg.info.cert_compression, algs[i]);
      env_free (e);

      /* One that says it is longer or shorter than it is: bad_certificate,
         and so is one that says more than a message may hold (the limit is
         that of a message that was not compressed).  The body is the request
         context (1), the list (3) and the one certificate with its length
         (3) and extensions (2).  */
      {
        const size_t body = 1 + 3 + 3 + leaf_len + 2;
        const size_t claim[3] = { body + 1, body - 1, 0x00ffffff };
        size_t k;

        for (k = 0; k < 3; k++)
          {
            e = env_new ();
            e->peer.compress_alg = algs[i];
            e->peer.compress_claim = claim[k];
            env_create (e);
            env_start (e);
            env_server (e);
            feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
            r = feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->hs, 0);
            expect_fail (e, GQ_ERR_CERT, r, GQ_ALERT_BAD_CERTIFICATE);
            env_free (e);
          }
      }

      /* Noise where the compressed bytes should be.  */
      e = env_new ();
      e->peer.compress_alg = algs[i];
      e->peer.compress_noise = 1;
      env_create (e);
      env_start (e);
      env_server (e);
      feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
      r = feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->hs, 0);
      expect_fail (e, GQ_ERR_CERT, r, GQ_ALERT_BAD_CERTIFICATE);
      env_free (e);
    }

  /* An algorithm the client did not offer, or does not know: the extension
     lists what it can take and nothing else is allowed (RFC 8879 section 4).
     zstd is defined and is not offered.  */
  {
    static const unsigned bad[] = { GQ_CERTCOMP_ZSTD, 0x00ff, 0 + 4 };
    size_t k;

    for (k = 0; k < sizeof bad / sizeof bad[0]; k++)
      {
        e = env_new ();
        e->peer.compress_alg = bad[k];
        env_create (e);
        env_start (e);
        env_server (e);
        feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
        r = feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->hs, 0);
        expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_ILLEGAL_PARAMETER);
        env_free (e);
      }
  }

  /* A client that offered nothing is not sent one, even of an algorithm it
     has.  */
  if (n)
    {
      e = env_new ();
      e->cfg.no_certificate_compression = 1;
      e->peer.compress_alg = algs[0];
      env_create (e);
      env_start (e);
      env_server (e);
      feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
      r = feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->hs, 0);
      expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_ILLEGAL_PARAMETER);
      env_free (e);
    }
}

static void
test_certificate_failures (void)
{
  struct env *e;
  int r;

  /* Untrusted issuer.  */
  e = env_new ();
  e->peer.key = other_key;
  e->peer.chain[0] = (gq_slice) { other_der, other_len };
  env_create (e);
  env_start (e); env_server (e);
  feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  r = feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->hs, 0);
  expect_fail (e, GQ_ERR_CERT, r, GQ_ALERT_UNKNOWN_CA);
  env_free (e);

  /* Expired certificate.  */
  e = env_new ();
  e->peer.key = expired_key;
  e->peer.chain[0] = (gq_slice) { expired_der, expired_len };
  env_create (e);
  env_start (e); env_server (e);
  feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  r = feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->hs, 0);
  expect_fail (e, GQ_ERR_CERT, r, GQ_ALERT_CERTIFICATE_EXPIRED);
  env_free (e);

  /* Wrong host name.  */
  e = env_new ();
  e->cfg.server_name = "other.test";
  env_create (e);
  env_start (e); env_server (e);
  feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  r = feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->hs, 0);
  expect_fail (e, GQ_ERR_CERT, r, GQ_ALERT_BAD_CERTIFICATE);
  env_free (e);

  /* A verify_peer callback replaces the trust store: it can accept an
     untrusted chain, and reject a trusted one.  */
  e = env_new ();
  e->peer.key = other_key;
  e->peer.chain[0] = (gq_slice) { other_der, other_len };
  e->cfg.trust = NULL;
  e->sink.verify_peer = sk_verify;
  env_create (e);
  run_handshake (e, 0);
  CHECK_EQ (e->lg.verify_calls, 1);
  check_keys_agree (e);
  env_free (e);

  e = env_new ();
  e->cfg.trust = NULL;
  e->sink.verify_peer = sk_verify;
  e->lg.verify_result = 1;
  env_create (e);
  env_start (e); env_server (e);
  feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  r = feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->hs, 0);
  expect_fail (e, GQ_ERR_CERT, r, GQ_ALERT_BAD_CERTIFICATE);
  env_free (e);
}

/* Flip one byte inside the Nth message of the server flight.  */
static void
flip (struct env *e, int msg, size_t from_end)
{
  e->hs.data[e->hs.off[msg] + e->hs.len[msg] - 1 - from_end] ^= 0x01;
}

static void
test_signature_failures (void)
{
  struct env *e;
  int r, cv, fin;

  /* Layout of the honest flight: EE, Certificate, CV, Finished.  */
  cv = 2;
  fin = 3;

  e = ready ();
  feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  CHECK_EQ (e->hs.n, 4);
  flip (e, fin, 0);
  r = feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->hs, 0);
  expect_fail (e, GQ_ERR_CRYPTO, r, GQ_ALERT_DECRYPT_ERROR);
  env_free (e);

  e = ready ();
  feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  flip (e, cv, 5);			/* Inside the signature.  */
  r = feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->hs, 0);
  expect_fail (e, GQ_ERR_CRYPTO, r, GQ_ALERT_DECRYPT_ERROR);
  env_free (e);

  /* A signature scheme the client never offered.  */
  e = ready ();
  feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  e->hs.data[e->hs.off[cv] + 4] = 0x02;		/* 0x0201: RSA SHA-1.  */
  e->hs.data[e->hs.off[cv] + 5] = 0x01;
  r = feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->hs, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_ILLEGAL_PARAMETER);
  env_free (e);

  /* Finished of the wrong length.  */
  e = ready ();
  feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  {
    int i;
    uint8_t bad[8] = { GQ_HS_FINISHED, 0, 0, 4, 1, 2, 3, 4 };

    for (i = 0; i < fin; i++)
      CHECK_EQ (feed (e, GQ_LEVEL_HANDSHAKE, e->hs.data + e->hs.off[i],
                      e->hs.len[i], 0), GQ_OK);
    r = feed (e, GQ_LEVEL_HANDSHAKE, bad, sizeof bad, 0);
    expect_fail (e, GQ_ERR_ENCODING, r, GQ_ALERT_DECODE_ERROR);
  }
  env_free (e);
}

/* Room for a ServerHello with the biggest key share (ML-KEM-1024's).  */
#define SH_CAP 4096

/* Build a ServerHello with the given extension block bytes.  */
static size_t
craft_sh (uint8_t *out, const struct env *e, unsigned suite, int echo_sid,
          const uint8_t *exts, size_t exts_len)
{
  gq_wbuf w;
  static const uint8_t rnd[32] = { 7 };

  gq_wbuf_init (&w, out, SH_CAP);
  gq_wbuf_hs_open (&w, GQ_HS_SERVER_HELLO);
  gq_wbuf_u16 (&w, 0x0303);
  gq_wbuf_bytes (&w, rnd, 32);
  gq_wbuf_open (&w, 1);
  if (echo_sid)
    gq_wbuf_bytes (&w, e->peer.sid, e->peer.sid_len);
  gq_wbuf_close (&w);
  gq_wbuf_u16 (&w, suite);
  gq_wbuf_u8 (&w, 0);
  gq_wbuf_open (&w, 2);
  gq_wbuf_bytes (&w, exts, exts_len);
  gq_wbuf_close (&w);
  gq_wbuf_close (&w);
  CHECK_EQ (gq_wbuf_status (&w), GQ_OK);
  return w.len;
}

static void
test_server_hello_failures (void)
{
  struct env *e;
  uint8_t sh[SH_CAP], exts[256];
  static const uint8_t sv13[] = { 0, 43, 0, 2, 3, 4 };
  static const uint8_t sv12[] = { 0, 43, 0, 2, 3, 3 };
  static const uint8_t unknown[] = { 0x0f, 0xff, 0, 0 };
  uint8_t ks_bad_group[4 + 2 + 2 + 32] = { 0, 51, 0, 36, 0, 0x18, 0, 32 };
  uint8_t ks_short[4 + 2 + 2 + 31] = { 0, 51, 0, 35, 0, 0x1d, 0, 31 };
  size_t n, el;
  int r;

  /* Session ID not echoed.  */
  e = ready ();
  n = craft_sh (sh, e, 0x1301, 0, sv13, sizeof sv13);
  r = feed (e, GQ_LEVEL_INITIAL, sh, n, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_ILLEGAL_PARAMETER);
  env_free (e);

  /* Suite the client did not offer: restrict the offer to AES-256.  */
  e = env_new ();
  {
    static const uint16_t only[] = { GQ_TLS_AES_256_GCM_SHA384 };

    e->cfg.suites = only;
    e->cfg.n_suites = 1;
  }
  env_create (e); env_start (e); env_server (e);
  n = craft_sh (sh, e, 0x1301, 1, sv13, sizeof sv13);
  r = feed (e, GQ_LEVEL_INITIAL, sh, n, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_ILLEGAL_PARAMETER);
  env_free (e);

  /* No supported_versions: an older protocol was chosen.  */
  e = ready ();
  n = craft_sh (sh, e, 0x1301, 1, ks_short, sizeof ks_short);
  r = feed (e, GQ_LEVEL_INITIAL, sh, n, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_PROTOCOL_VERSION);
  env_free (e);

  e = ready ();
  memcpy (exts, ks_bad_group, sizeof ks_bad_group);
  el = sizeof ks_bad_group;
  n = craft_sh (sh, e, 0x1301, 1, exts, el);
  r = feed (e, GQ_LEVEL_INITIAL, sh, n, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_PROTOCOL_VERSION);
  env_free (e);

  /* Unknown extension.  */
  e = ready ();
  memcpy (exts, sv13, sizeof sv13);
  memcpy (exts + sizeof sv13, unknown, sizeof unknown);
  n = craft_sh (sh, e, 0x1301, 1, exts, sizeof sv13 + sizeof unknown);
  r = feed (e, GQ_LEVEL_INITIAL, sh, n, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_UNSUPPORTED_EXTENSION);
  env_free (e);

  /* No key_share.  */
  e = ready ();
  n = craft_sh (sh, e, 0x1301, 1, sv13, sizeof sv13);
  r = feed (e, GQ_LEVEL_INITIAL, sh, n, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_MISSING_EXTENSION);
  env_free (e);

  /* Wrong version in supported_versions.  */
  e = ready ();
  n = craft_sh (sh, e, 0x1301, 1, sv12, sizeof sv12);
  r = feed (e, GQ_LEVEL_INITIAL, sh, n, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_ILLEGAL_PARAMETER);
  env_free (e);

  /* Key share for a group the client did not send a share for.  */
  e = ready ();
  memcpy (exts, sv13, sizeof sv13);
  memcpy (exts + sizeof sv13, ks_bad_group, sizeof ks_bad_group);
  n = craft_sh (sh, e, 0x1301, 1, exts, sizeof sv13 + sizeof ks_bad_group);
  r = feed (e, GQ_LEVEL_INITIAL, sh, n, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_ILLEGAL_PARAMETER);
  env_free (e);

  /* A share of the wrong size, for a group the client sent one of.  */
  ks_short[5] = (uint8_t) shared_group ();
  e = ready ();
  memcpy (exts, sv13, sizeof sv13);
  memcpy (exts + sizeof sv13, ks_short, sizeof ks_short);
  n = craft_sh (sh, e, 0x1301, 1, exts, sizeof sv13 + sizeof ks_short);
  r = feed (e, GQ_LEVEL_INITIAL, sh, n, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_ILLEGAL_PARAMETER);
  env_free (e);

  /* Duplicate extension.  */
  e = ready ();
  memcpy (exts, sv13, sizeof sv13);
  memcpy (exts + sizeof sv13, sv13, sizeof sv13);
  n = craft_sh (sh, e, 0x1301, 1, exts, 2 * sizeof sv13);
  r = feed (e, GQ_LEVEL_INITIAL, sh, n, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_ILLEGAL_PARAMETER);
  env_free (e);

  /* Truncated body.  */
  e = ready ();
  sh[0] = GQ_HS_SERVER_HELLO; sh[1] = 0; sh[2] = 0; sh[3] = 10;
  memset (sh + 4, 3, 10);
  r = feed (e, GQ_LEVEL_INITIAL, sh, 14, 0);
  expect_fail (e, GQ_ERR_ENCODING, r, GQ_ALERT_DECODE_ERROR);
  env_free (e);
}

/* ---- Pure ML-KEM groups (draft-ietf-tls-mlkem) ---- */

static const unsigned pure_groups[] = {
  GQ_GROUP_MLKEM512, GQ_GROUP_MLKEM768, GQ_GROUP_MLKEM1024
};

static void
test_pure_groups (void)
{
  size_t i, chunk;

  for (i = 0; i < sizeof pure_groups / sizeof pure_groups[0]; i++)
    for (chunk = 0; chunk < 2; chunk++)
      {
        unsigned g = pure_groups[i];
        uint16_t only[1] = { (uint16_t) g };
        uint16_t after_x[2] = { (uint16_t) shared_group (), (uint16_t) g };
        struct env *e = env_new ();

        /* The group alone: its encapsulation key is the one key share.  */
        e->cfg.groups = only;
        e->cfg.n_groups = 1;
        env_create (e);
        run_handshake (e, chunk);
        check_keys_agree (e);
        CHECK_EQ (e->lg.info.group, g);
        CHECK_EQ (e->lg.info.hello_retry, 0);
        CHECK_EQ (e->peer.chosen_group, g);
        env_free (e);

        /* The client's only share is the classical one; the server asks for
           the pure group and the client sends a fresh key for it.  */
        e = env_new ();
        e->cfg.groups = after_x;
        e->cfg.n_groups = 2;
        e->peer.force_hrr = 1;
        e->peer.hrr_group = g;
        env_create (e);
        run_handshake (e, chunk);
        check_keys_agree (e);
        CHECK_EQ (e->lg.info.hello_retry, 1);
        CHECK_EQ (e->lg.info.group, g);
        env_free (e);
      }
}

/* The client refuses a server ciphertext whose length is not the group's:
   one byte short or one too long with illegal_parameter, and an empty one,
   which is not even a well-formed key_share, with decode_error.  */
static void
test_pure_groups_wrong_ciphertext (void)
{
  static const uint8_t sv13[] = { 0, 43, 0, 2, 3, 4 };
  static const long deltas[] = { -1, 1, 0 };
  size_t i, d;

  for (i = 0; i < sizeof pure_groups / sizeof pure_groups[0]; i++)
    for (d = 0; d < 3; d++)
      {
        unsigned g = pure_groups[i];
        uint16_t only[1] = { (uint16_t) g };
        size_t good = gq_kx_server_share_len (g);
        size_t len = d == 2 ? 0 : (size_t) ((long) good + deltas[d]);
        uint8_t sh[SH_CAP], exts[sizeof sv13 + 8 + 2048];
        struct env *e = env_new ();
        size_t n, el = 0;
        int r;

        CHECK (good > 0);
        e->cfg.groups = only;
        e->cfg.n_groups = 1;
        env_create (e);
        env_start (e);
        env_server (e);
        memcpy (exts, sv13, sizeof sv13);
        el = sizeof sv13;
        exts[el++] = 0; exts[el++] = 51;		/* key_share.  */
        exts[el++] = (uint8_t) ((len + 4) >> 8);
        exts[el++] = (uint8_t) (len + 4);
        exts[el++] = (uint8_t) (g >> 8);
        exts[el++] = (uint8_t) g;
        exts[el++] = (uint8_t) (len >> 8);
        exts[el++] = (uint8_t) len;
        memset (exts + el, 0x42, len);
        el += len;
        n = craft_sh (sh, e, 0x1301, 1, exts, el);
        r = feed (e, GQ_LEVEL_INITIAL, sh, n, 0);
        if (len == 0)
          expect_fail (e, GQ_ERR_ENCODING, r, GQ_ALERT_DECODE_ERROR);
        else
          expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_ILLEGAL_PARAMETER);
        env_free (e);
      }
}

static void
test_sequencing_failures (void)
{
  struct env *e;
  int r;

  /* Messages at the wrong level.  */
  e = ready ();
  r = feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->initial, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_UNEXPECTED_MESSAGE);
  env_free (e);

  e = ready ();
  feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  r = feed (e, GQ_LEVEL_INITIAL, e->hs.data + e->hs.off[0], e->hs.len[0], 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_UNEXPECTED_MESSAGE);
  env_free (e);

  /* Out of order: Certificate before EncryptedExtensions.  */
  e = ready ();
  feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  r = feed (e, GQ_LEVEL_HANDSHAKE, e->hs.data + e->hs.off[1], e->hs.len[1], 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_UNEXPECTED_MESSAGE);
  env_free (e);

  /* Post-handshake messages before the handshake is done.  */
  e = ready ();
  {
    uint8_t ku[5] = { GQ_HS_KEY_UPDATE, 0, 0, 1, 0 };

    r = feed (e, GQ_LEVEL_APPLICATION, ku, 5, 0);
  }
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_UNEXPECTED_MESSAGE);
  env_free (e);

  /* A message split across a key change.  */
  e = ready ();
  feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  r = feed (e, GQ_LEVEL_HANDSHAKE, e->hs.data + e->hs.off[0], 3, 0);
  CHECK_EQ (r, GQ_OK);
  r = feed (e, GQ_LEVEL_APPLICATION, e->hs.data + e->hs.off[0] + 3, 5, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_UNEXPECTED_MESSAGE);
  env_free (e);

  /* Absurd declared length is refused from the header.  */
  e = ready ();
  {
    uint8_t hdr[4] = { GQ_HS_SERVER_HELLO, 0x10, 0, 0 };

    r = feed (e, GQ_LEVEL_INITIAL, hdr, 4, 0);
  }
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_ILLEGAL_PARAMETER);
  env_free (e);

  /* A failing sink aborts with an internal error.  */
  e = env_new ();
  e->lg.fail_send = 1;
  env_create (e);
  r = gq_tls_start (e->tls, tst_now_ns ());
  CHECK_EQ (r, GQ_ERR_HANDLER);
  CHECK_EQ (e->lg.alert, GQ_ALERT_INTERNAL_ERROR);
  env_free (e);
}

static void
test_encrypted_extensions_failures (void)
{
  struct env *e;
  uint8_t ee[128];
  size_t n;
  int r, i;
  gq_wbuf w;
  static const uint8_t unknown[] = { 0x0f, 0xff, 0, 0 };
  static const uint8_t alpn_h2[] = { 0, 3, 2, 'h', '2' };

  /* Unknown extension in EncryptedExtensions.  */
  e = ready ();
  feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  gq_wbuf_init (&w, ee, sizeof ee);
  {
    gq_ext x = { 0x0fff, { unknown + 4, 0 } };

    gq_build_encrypted_extensions (&w, &x, 1);
  }
  r = feed (e, GQ_LEVEL_HANDSHAKE, ee, w.len, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_UNSUPPORTED_EXTENSION);
  env_free (e);

  /* ALPN in the answer although the client offered none.  */
  e = ready ();
  feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  gq_wbuf_init (&w, ee, sizeof ee);
  {
    gq_ext x = { GQ_EXT_ALPN, { alpn_h2, sizeof alpn_h2 } };

    gq_build_encrypted_extensions (&w, &x, 1);
  }
  r = feed (e, GQ_LEVEL_HANDSHAKE, ee, w.len, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_UNSUPPORTED_EXTENSION);
  env_free (e);

  /* ALPN the client did not offer.  */
  e = env_new ();
  e->alpn[0] = (gq_slice) { (const uint8_t *) "h3", 2 };
  e->cfg.alpn = e->alpn;
  e->cfg.n_alpn = 1;
  env_create (e); env_start (e); env_server (e);
  feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  gq_wbuf_init (&w, ee, sizeof ee);
  {
    gq_ext x = { GQ_EXT_ALPN, { alpn_h2, sizeof alpn_h2 } };

    gq_build_encrypted_extensions (&w, &x, 1);
  }
  r = feed (e, GQ_LEVEL_HANDSHAKE, ee, w.len, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_ILLEGAL_PARAMETER);
  env_free (e);

  /* record_size_limit (RFC 8449), not offered: the server may not send it.  */
  e = ready ();
  feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  gq_wbuf_init (&w, ee, sizeof ee);
  {
    static const uint8_t v200[] = { 0, 200 };
    gq_ext x = { GQ_EXT_RECORD_SIZE_LIMIT, { v200, sizeof v200 } };

    gq_build_encrypted_extensions (&w, &x, 1);
  }
  r = feed (e, GQ_LEVEL_HANDSHAKE, ee, w.len, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_UNSUPPORTED_EXTENSION);
  env_free (e);

  /* Offered (200): under 64 is illegal, and so is a value that is not two
     octets; anything else is taken, with the limit above a record's size
     being no more than a record's.  */
  for (i = 0; i < 5; i++)
    {
      static const uint8_t v63[] = { 0, 63 }, v1[] = { 0x10 },
        v3[] = { 0, 0, 100 }, v100[] = { 0, 100 }, v20000[] = { 0x4e, 0x20 };
      static const struct
      {
        const uint8_t *v;
        size_t len;
        int status;
        unsigned alert;
        unsigned send;
      } cases[5] = {
        { v63, 2, GQ_ERR_PROTOCOL, GQ_ALERT_ILLEGAL_PARAMETER, 0 },
        { v1, 1, GQ_ERR_ENCODING, GQ_ALERT_DECODE_ERROR, 0 },
        { v3, 3, GQ_ERR_ENCODING, GQ_ALERT_DECODE_ERROR, 0 },
        { v100, 2, GQ_OK, 0, 100 },
        { v20000, 2, GQ_OK, 0, 16385 }
      };
      uint16_t snd = 7, rcv = 7;

      e = env_new ();
      e->cfg.record_size_limit = 200;
      env_create (e); env_start (e); env_server (e);
      feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
      CHECK_EQ (gq_tls_record_limits (e->tls, &snd, &rcv), 0);
      gq_wbuf_init (&w, ee, sizeof ee);
      {
        gq_ext x = { GQ_EXT_RECORD_SIZE_LIMIT,
                     { cases[i].v, cases[i].len } };

        gq_build_encrypted_extensions (&w, &x, 1);
      }
      r = feed (e, GQ_LEVEL_HANDSHAKE, ee, w.len, 0);
      if (cases[i].status == GQ_OK)
        {
          CHECK_EQ (r, GQ_OK);
          CHECK_EQ (gq_tls_record_limits (e->tls, &snd, &rcv), 1);
          CHECK_EQ (snd, cases[i].send);
          CHECK_EQ (rcv, 200);
        }
      else
        expect_fail (e, cases[i].status, r, cases[i].alert);
      env_free (e);
    }

  /* QUIC: EncryptedExtensions must carry transport parameters and ALPN.  */
  for (i = 0; i < 2; i++)
    {
      static const uint8_t alpn_h3[] = { 0, 3, 2, 'h', '3' };
      static const uint8_t tpv[] = { 1, 2, 3 };

      e = env_new ();
      e->alpn[0] = (gq_slice) { (const uint8_t *) "h3", 2 };
      e->cfg.alpn = e->alpn;
      e->cfg.n_alpn = 1;
      e->cfg.transport_params = e->tp;
      e->cfg.transport_params_len = 4;
      env_create (e); env_start (e); env_server (e);
      feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
      gq_wbuf_init (&w, ee, sizeof ee);
      {
        gq_ext x = i == 0 ? (gq_ext) { GQ_EXT_ALPN, { alpn_h3, sizeof alpn_h3 } }
                          : (gq_ext) { GQ_EXT_QUIC_TRANSPORT_PARAMETERS,
                                       { tpv, sizeof tpv } };

        gq_build_encrypted_extensions (&w, &x, 1);
      }
      r = feed (e, GQ_LEVEL_HANDSHAKE, ee, w.len, 0);
      expect_fail (e, GQ_ERR_PROTOCOL, r,
                   i == 0 ? GQ_ALERT_MISSING_EXTENSION
                          : GQ_ALERT_NO_APPLICATION_PROTOCOL);
      env_free (e);
    }
  (void) n;
}

static void
test_certificate_message_failures (void)
{
  struct env *e;
  uint8_t m[128];
  gq_wbuf w;
  int r;

  /* Empty certificate list from a server.  */
  e = ready ();
  feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  CHECK_EQ (feed (e, GQ_LEVEL_HANDSHAKE, e->hs.data + e->hs.off[0],
                  e->hs.len[0], 0), GQ_OK);
  gq_wbuf_init (&w, m, sizeof m);
  gq_build_certificate (&w, (gq_slice) { NULL, 0 }, NULL, 0);
  r = feed (e, GQ_LEVEL_HANDSHAKE, m, w.len, 0);
  expect_fail (e, GQ_ERR_ENCODING, r, GQ_ALERT_DECODE_ERROR);
  env_free (e);

  /* Non-empty request context in the server's Certificate.  */
  e = ready ();
  feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  CHECK_EQ (feed (e, GQ_LEVEL_HANDSHAKE, e->hs.data + e->hs.off[0],
                  e->hs.len[0], 0), GQ_OK);
  {
    static const uint8_t ctx[1] = { 9 };
    gq_slice c = { leaf_der, leaf_len };

    gq_wbuf_init (&w, m, sizeof m);
    gq_build_certificate (&w, (gq_slice) { ctx, 1 }, &c, 0);
  }
  r = feed (e, GQ_LEVEL_HANDSHAKE, m, w.len, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_ILLEGAL_PARAMETER);
  env_free (e);
}

static void
test_hrr_failures (void)
{
  struct env *e;
  uint8_t out[8192], msg[256];
  size_t n;
  int r;

  /* A second HelloRetryRequest.  */
  e = env_new ();
  e->peer.force_hrr = 1;
  e->peer.hrr_group = retry_group ();
  env_create (e); env_start (e); env_server (e);
  CHECK_EQ (feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0), GQ_OK);
  n = take (e, GQ_LEVEL_INITIAL, out);
  CHECK (n > 4);
  memcpy (msg, e->initial.data, e->initial.len[0]);
  r = feed (e, GQ_LEVEL_INITIAL, msg, e->initial.len[0], 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_UNEXPECTED_MESSAGE);
  env_free (e);

  /* HelloRetryRequest asking for a group we already sent a share for.  */
  e = env_new ();
  e->peer.force_hrr = 1;
  e->peer.hrr_group = shared_group ();
  env_create (e); env_start (e); env_server (e);
  r = feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_ILLEGAL_PARAMETER);
  env_free (e);

  /* ...or for a group outside our list.  */
  e = env_new ();
  e->peer.force_hrr = 1;
  e->peer.hrr_group = 0x0019;
  env_create (e); env_start (e); env_server (e);
  r = feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_ILLEGAL_PARAMETER);
  env_free (e);
}

static unsigned long long rng_state = 0x9e3779b97f4a7c15ULL;

static unsigned
rnd_below (unsigned n)
{
  rng_state ^= rng_state << 13;
  rng_state ^= rng_state >> 7;
  rng_state ^= rng_state << 17;
  return (unsigned) (rng_state % n);
}

/* Corrupt the honest server flight in random ways.  The engine must never
   crash, must fail with an alert whenever it does not finish, and, the
   security-critical part, whenever it does report success both ends must
   hold identical keys.  */
static void
test_mutations (int iterations)
{
  int it, completed = 0, failed = 0, stalled = 0;

  for (it = 0; it < iterations; it++)
    {
      struct env *e = env_new ();
      struct flight f;
      size_t total, chunk, pos, nmut, i;
      uint8_t all[16384];
      int r = GQ_OK;

      e->cfg.trust = trust;
      env_create (e);
      env_start (e);
      env_server (e);

      /* Flatten: initial flight then handshake flight, remembering the
         boundary so each part is fed at its own level.  */
      memset (&f, 0, sizeof f);
      memcpy (all, e->initial.data, e->initial.used);
      memcpy (all + e->initial.used, e->hs.data, e->hs.used);
      total = e->initial.used + e->hs.used;
      nmut = rnd_below (4);
      for (i = 0; i < nmut; i++)
        all[rnd_below ((unsigned) total)] ^= (uint8_t) (1u << rnd_below (8));
      if (rnd_below (6) == 0)
        total = rnd_below ((unsigned) total + 1);
      chunk = rnd_below (3) == 0 ? 1 + rnd_below (200) : 0;

      {
        size_t ilen = e->initial.used < total ? e->initial.used : total;

        r = feed (e, GQ_LEVEL_INITIAL, all, ilen, chunk);
        if (r == GQ_OK && total > ilen)
          r = feed (e, GQ_LEVEL_HANDSHAKE, all + ilen, total - ilen, chunk);
      }
      (void) pos;

      if (r != GQ_OK)
        {
          failed++;
          CHECK (e->lg.alert >= 0 && gq_tls_is_failed (e->tls));
        }
      else if (e->lg.complete)
        {
          uint8_t out[16384];
          size_t n = take (e, GQ_LEVEL_HANDSHAKE, out);

          completed++;
          CHECK_EQ (peer_handle_client_flight (&e->peer, out, n), GQ_OK);
          check_keys_agree (e);
        }
      else
        stalled++;
      env_free (e);
    }
  CHECK (completed > 0 && failed > 0);
  fprintf (stderr, "mutations: %d completed, %d failed, %d stalled\n",
           completed, failed, stalled);
}

static void
test_creation_rules (void)
{
  gq_tls *t;
  gq_tls_config cfg;
  gq_tls_sink sink;
  struct sink_log lg;

  memset (&cfg, 0, sizeof cfg);
  memset (&sink, 0, sizeof sink);
  memset (&lg, 0, sizeof lg);
  sink.user = &lg;
  sink.send = sk_send;
  sink.secret = sk_secret;

  /* No trust store and no verifier: refuse to run unauthenticated.  */
  CHECK_EQ (gq_tls_client_new (&t, &cfg, &sink), GQ_ERR_INVAL);
  cfg.trust = trust;
  /* A trust store and no name to check against: the chain would validate
     for any name, so a certificate bought for another site would do.
     Forgetting the name (it is also the SNI, which an IP literal must not
     send) must not silently switch the check off.  */
  CHECK_EQ (gq_tls_client_new (&t, &cfg, &sink), GQ_ERR_INVAL);
  cfg.server_name = "example.test";
  CHECK_EQ (gq_tls_client_new (&t, &cfg, &sink), GQ_OK);
  gq_tls_free (t);
  cfg.server_name = NULL;
  cfg.no_name_check = 1;	/* Said in so many words.  */
  CHECK_EQ (gq_tls_client_new (&t, &cfg, &sink), GQ_OK);
  gq_tls_free (t);
  cfg.no_name_check = 0;
  sink.verify_peer = sk_verify;	/* The application authenticates, then.  */
  CHECK_EQ (gq_tls_client_new (&t, &cfg, &sink), GQ_OK);
  gq_tls_free (t);
  sink.verify_peer = NULL;
  cfg.server_name = "example.test";
  /* QUIC needs transport parameters and ALPN.  */
  cfg.quic = 1;
  CHECK_EQ (gq_tls_client_new (&t, &cfg, &sink), GQ_ERR_INVAL);
  cfg.quic = 0;
  /* Only groups outside the policy leave nothing to offer.  */
  {
    static const uint16_t bad[] = { 0x0019, 0x0100 };

    cfg.groups = bad;
    cfg.n_groups = 2;
    CHECK_EQ (gq_tls_client_new (&t, &cfg, &sink), GQ_ERR_INVAL);
  }
  cfg.groups = NULL;
  /* A tls object cannot be started twice or fed before start.  */
  CHECK_EQ (gq_tls_client_new (&t, &cfg, &sink), GQ_OK);
  {
    const uint8_t b[4] = { 0 };
    const uint8_t *p = b;
    size_t l = 4;

    CHECK_EQ (gq_tls_feed (t, GQ_LEVEL_INITIAL, &p, &l, tst_now_ns ()), GQ_ERR_INVAL);
  }
  CHECK_EQ (gq_tls_start (t, tst_now_ns ()), GQ_OK);
  CHECK_EQ (gq_tls_start (t, tst_now_ns ()), GQ_ERR_INVAL);
  CHECK_EQ (gq_tls_key_update (t, 0), GQ_ERR_INVAL);
  gq_tls_free (t);
}

/* The plain X25519 share beside the hybrid one is the hybrid's own X25519
   key, not a second one: a scalar multiplication saved on every connection.  */
struct kx_count
{
  int calls;
  gq_kx_key first;
};

static int
count_kx (void *user, unsigned group, gq_kx_key *key)
{
  struct kx_count *c = user;
  int r = gq_kx_generate (group, key);

  if (c->calls++ == 0 && r == GQ_OK)
    c->first = *key;
  return r;
}

static size_t
count_in (const uint8_t *hay, size_t n, const uint8_t *needle, size_t m)
{
  size_t i, found = 0;

  for (i = 0; i + m <= n; i++)
    if (memcmp (hay + i, needle, m) == 0)
      found++;
  return found;
}

static void
test_one_x25519_key (void)
{
  static struct kx_count kc;
  struct env *e = env_new ();

  memset (&kc, 0, sizeof kc);
  e->cfg.hooks.kx_generate = count_kx;
  e->cfg.hooks.user = &kc;
  env_create (e);
  env_start (e);
  CHECK_EQ (kc.calls, 1);
  CHECK_EQ (kc.first.group, tst_fips () ? GQ_GROUP_SECP256R1_MLKEM768
            : GQ_GROUP_X25519_MLKEM768);
  /* The hybrid share ends in its X25519 key, and the plain share is that
     key again.  The FIPS profile's hybrid is the P-256 one, which begins
     with its classical key.  */
  if (tst_fips ())
    CHECK_EQ (count_in (e->ch, e->chlen, kc.first.share, 65), 2);
  else
    CHECK_EQ (count_in (e->ch, e->chlen, kc.first.share + 1184, 32), 2);
  gq_kx_key_wipe (&kc.first);
  env_free (e);
}

/* ------------------------------------------------------------------ */
/* Encrypted Client Hello (RFC 9849)                                  */
/* ------------------------------------------------------------------ */

/* An environment whose client is given an ECHConfigList with one config (id 7,
   X25519, the SUITES, or SHA-256 with AES-128-GCM, ChaCha20-Poly1305 and
   AES-256-GCM) for PUBLIC_NAME and a maximum name length of MAX_NAME.  SERVE:
   0 for a server that knows nothing of ECH, 1 for one that has the key, 2 for
   one that has the config but another key.  The list the server would send
   for a retry (config id 9) is in ech_list2 either way.  */
static struct env *
ech_env (const char *sni, const char *public_name, unsigned max_name,
         const uint16_t *suites, size_t n_suites, int serve)
{
  static const uint16_t def[] = { 1, 1, 1, 3, 1, 2 };
  struct env *e = env_new ();
  uint8_t pk[GQI_HPKE_PK_MAX], sk[GQI_HPKE_SK_MAX];
  uint8_t pk2[GQI_HPKE_PK_MAX], sk2[GQI_HPKE_SK_MAX];
  gq_slice cfgs[1];
  gq_wbuf w;

  if (suites == NULL)
    {
      suites = def;
      n_suites = 3;
    }
  CHECK_EQ (gqi_hpke_keypair (0x20, pk, sk), GQ_OK);
  CHECK_EQ (gqi_hpke_keypair (0x20, pk2, sk2), GQ_OK);
  gq_wbuf_init (&w, e->ech_cfg, sizeof e->ech_cfg);
  gq_build_ech_config (&w, 7, 0x20, (gq_slice) { pk, 32 }, suites, n_suites,
                       max_name, (gq_slice) { (const uint8_t *) public_name,
                                              strlen (public_name) }, NULL, 0);
  CHECK_EQ (gq_wbuf_status (&w), GQ_OK);
  e->ech_cfg_len = w.len;
  cfgs[0] = (gq_slice) { e->ech_cfg, e->ech_cfg_len };
  gq_wbuf_init (&w, e->ech_list, sizeof e->ech_list);
  gq_build_ech_config_list (&w, cfgs, 1);
  e->ech_list_len = w.len;

  gq_wbuf_init (&w, e->ech_cfg, sizeof e->ech_cfg);	/* The retry config.  */
  gq_build_ech_config (&w, 9, 0x20, (gq_slice) { pk2, 32 }, def, 1, 0,
                       (gq_slice) { (const uint8_t *) "example.test", 12 },
                       NULL, 0);
  cfgs[0] = (gq_slice) { e->ech_cfg, w.len };
  gq_wbuf_init (&w, e->ech_list2, sizeof e->ech_list2);
  gq_build_ech_config_list (&w, cfgs, 1);
  e->ech_list2_len = w.len;
  /* Back to the config for the server, which may serve it.  */
  gq_wbuf_init (&w, e->ech_cfg, sizeof e->ech_cfg);
  gq_build_ech_config (&w, 7, 0x20, (gq_slice) { pk, 32 }, suites, n_suites,
                       max_name, (gq_slice) { (const uint8_t *) public_name,
                                              strlen (public_name) }, NULL, 0);
  e->ech_cfg_len = w.len;

  e->cfg.server_name = sni;
  e->cfg.no_name_check = sni == NULL;
  e->cfg.ech_config_list = e->ech_list;
  e->cfg.ech_config_list_len = e->ech_list_len;
  if (serve)
    {
      e->peer.ech_config = (gq_slice) { e->ech_cfg, e->ech_cfg_len };
      memcpy (e->peer.ech_pk, serve == 1 ? pk : pk2, 32);
      memcpy (e->peer.ech_sk, serve == 1 ? sk : sk2, 32);
    }
  return e;
}

/* The ClientHello message CH as parsed, and its ECH extension.  */
static void
ech_outer (const uint8_t *ch, size_t n, gq_client_hello *c,
           gq_ech_client_hello *ech)
{
  gq_slice v;

  CHECK_EQ (gq_client_hello_parse ((gq_slice) { ch + 4, n - 4 }, c), GQ_OK);
  CHECK (gq_ext_find (c->extensions, GQ_EXT_ENCRYPTED_CLIENT_HELLO, &v));
  CHECK_EQ (gq_ech_client_hello_parse (v, ech), GQ_OK);
}

/* The server_name of a ClientHello, in OUT: its length, or -1 if none.  */
static int
sni_of (gq_slice exts, char *out)
{
  gq_slice v;
  size_t n;

  if (!gq_ext_find (exts, GQ_EXT_SERVER_NAME, &v) || v.len < 5)
    return -1;
  n = ((size_t) v.data[3] << 8) | v.data[4];
  CHECK_EQ (n + 5, v.len);
  memcpy (out, v.data + 5, n);
  out[n] = 0;
  return (int) n;
}

static int
offers_only_13 (gq_slice exts)
{
  gq_slice v, list;

  return gq_ext_find (exts, GQ_EXT_SUPPORTED_VERSIONS, &v)
    && gq_list_u16 (v, 1, &list) == GQ_OK && list.len == 2
    && gq_u16_contains (list, 0x0304);
}

static void
test_ech_offer (void)
{
  struct env *e = ech_env ("example.test", "public.test", 0, NULL, 0, 1);
  gq_client_hello c, in;
  gq_ech_client_hello ech, ein;
  gq_slice v, v2;
  char name[256];
  size_t plain0;

  e->cfg.alpn = e->alpn;
  e->alpn[0] = (gq_slice) { (const uint8_t *) "h3", 2 };
  e->cfg.n_alpn = 1;
  env_create (e);
  env_start (e);
  ech_outer (e->ch, e->chlen, &c, &ech);
  CHECK (ech.outer);
  CHECK_EQ (ech.config_id, 7);
  CHECK_EQ (ech.kdf_id, 1);			/* SHA-256 with AES-128-GCM.  */
  CHECK_EQ (ech.aead_id, 1);
  CHECK_EQ (ech.enc.len, 32);
  /* The outer one is for the public name, and offers 1.3 and no ticket.  */
  CHECK_EQ (sni_of (c.extensions, name), 11);
  CHECK (strcmp (name, "public.test") == 0);
  CHECK (offers_only_13 (c.extensions));
  CHECK (!gq_ext_find (c.extensions, GQ_EXT_PRE_SHARED_KEY, &v));
  CHECK_EQ (c.session_id.len, 32);
  env_server (e);
  CHECK (e->peer.ech_accepted);
  CHECK_EQ (ech.payload.len, e->peer.ech_plain_len + 16);
  CHECK_EQ (e->peer.ech_plain_len % 32, 0);
  CHECK (e->peer.ech_pad_ok);
  /* Most of the extensions are left to the outer one to carry.  */
  CHECK (e->peer.ech_n_compressed >= 4);
  /* The inner one is for the name we want, with the extension of its own.  */
  ech_outer (e->peer.ech_inner, e->peer.ech_inner_len, &in, &ein);
  CHECK (!ein.outer);
  CHECK_EQ (sni_of (in.extensions, name), 12);
  CHECK (strcmp (name, "example.test") == 0);
  CHECK (offers_only_13 (in.extensions));
  CHECK (!gq_ext_find (in.extensions, GQ_EXT_PRE_SHARED_KEY, &v));
  CHECK (memcmp (in.random, c.random, 32) != 0);
  CHECK_EQ (in.session_id.len, 32);
  CHECK (memcmp (in.session_id.data, c.session_id.data, 32) == 0);
  /* What the two have in common is the same, byte for byte, and so are the
     ALPN protocols.  */
  CHECK (gq_ext_find (c.extensions, GQ_EXT_KEY_SHARE, &v));
  CHECK (gq_ext_find (in.extensions, GQ_EXT_KEY_SHARE, &v2));
  CHECK (v.len == v2.len && memcmp (v.data, v2.data, v.len) == 0);
  CHECK (gq_ext_find (c.extensions, GQ_EXT_ALPN, &v));
  CHECK (gq_ext_find (in.extensions, GQ_EXT_ALPN, &v2));
  CHECK (v.len == v2.len && memcmp (v.data, v2.data, v.len) == 0);
  plain0 = e->peer.ech_plain_len;
  env_free (e);

  /* maximum_name_length pads a name that is short (section 6.1.3), and a
     name that is not there, by that and the extension's overhead.  */
  e = ech_env ("example.test", "public.test", 40, NULL, 0, 1);
  env_create (e);
  env_start (e);
  env_server (e);
  CHECK (e->peer.ech_accepted);
  CHECK (e->peer.ech_plain_len >= plain0 + 28 - 20);
  CHECK_EQ (e->peer.ech_plain_len % 32, 0);
  CHECK (e->peer.ech_pad_ok);
  env_free (e);

  e = ech_env (NULL, "public.test", 0, NULL, 0, 1);
  env_create (e);
  env_start (e);
  env_server (e);
  CHECK (e->peer.ech_accepted);
  ech_outer (e->peer.ech_inner, e->peer.ech_inner_len, &in, &ein);
  CHECK_EQ (sni_of (in.extensions, name), -1);
  CHECK_EQ (e->peer.ech_plain_len % 32, 0);
  env_free (e);
}

static void
test_ech_suites (void)
{
  static const uint16_t chacha[] = { 1, 3 };
  static const uint16_t sha384[] = { 3, 1, 2, 2, 2, 1 };
  static const uint16_t neither[] = { 3, 1, 1, 0xffff };
  gq_client_hello c;
  gq_ech_client_hello ech;
  gq_slice v;
  struct env *e;

  /* What the config lists and we like best.  The FIPS profile has no
     ChaCha20-Poly1305, so there a config that lists nothing else is one we
     cannot use.  */
  e = ech_env ("example.test", "public.test", 0, chacha, 1, 1);
  env_create (e);
  run_handshake (e, 0);
  if (tst_fips ())
    {
      CHECK (!e->peer.ech_accepted);
      CHECK_EQ (e->lg.info.ech, GQ_ECH_NONE);
    }
  else
    {
      ech_outer (e->ch, e->chlen, &c, &ech);
      CHECK_EQ (ech.kdf_id, 1);
      CHECK_EQ (ech.aead_id, 3);
      CHECK_EQ (e->lg.info.ech, GQ_ECH_ACCEPTED);
    }
  env_free (e);

  e = ech_env ("example.test", "public.test", 0, sha384, 3, 1);
  env_create (e);
  run_handshake (e, 0);
  ech_outer (e->ch, e->chlen, &c, &ech);
  CHECK_EQ (ech.kdf_id, 2);			/* The SHA-512 pair is skipped.  */
  CHECK_EQ (ech.aead_id, 1);
  CHECK_EQ (e->lg.info.ech, GQ_ECH_ACCEPTED);
  env_free (e);

  /* Nothing we can use: no ECH, unless asked for otherwise.  */
  e = ech_env ("example.test", "public.test", 0, neither, 2, 1);
  env_create (e);
  run_handshake (e, 0);
  CHECK (!e->peer.ech_accepted);
  CHECK_EQ (e->lg.info.ech, GQ_ECH_NONE);
  CHECK_EQ (gq_tls_ech_status (e->tls), GQ_ECH_NONE);
  CHECK_EQ (gq_client_hello_parse ((gq_slice) { e->ch + 4, e->chlen - 4 }, &c),
            GQ_OK);
  CHECK (!gq_ext_find (c.extensions, GQ_EXT_ENCRYPTED_CLIENT_HELLO, &v));
  env_free (e);
}

static void
test_ech_accepted (size_t chunk, int hrr, int cookie)
{
  struct env *e = ech_env ("example.test", "public.test", 0, NULL, 0, 1);

  if (hrr)
    {
      e->peer.force_hrr = 1;
      e->peer.hrr_group = retry_group ();
      e->peer.hrr_cookie = cookie;
    }
  e->sink.verify_peer = sk_verify;
  env_create (e);
  run_handshake (e, chunk);
  CHECK (e->peer.ech_accepted);
  check_keys_agree (e);
  CHECK_EQ (e->lg.verify_calls, 1);
  CHECK_EQ (e->lg.chain_calls, 1);
  CHECK (strcmp (e->lg.verify_name, "example.test") == 0);
  CHECK_EQ (e->lg.info.ech, GQ_ECH_ACCEPTED);
  CHECK_EQ (gq_tls_ech_status (e->tls), GQ_ECH_ACCEPTED);
  CHECK_EQ (e->lg.info.hello_retry, hrr);
  env_free (e);
}

/* After a HelloRetryRequest the second ClientHello has the same config, no
   enc, and is opened by the same context; a confirmation that is wrong in
   the ServerHello that follows is illegal.  */
static void
test_ech_retry_hello (void)
{
  struct env *e = ech_env ("example.test", "public.test", 0, NULL, 0, 1);
  gq_client_hello c;
  gq_ech_client_hello ech1, ech2;
  uint8_t first[8192];
  size_t first_len;
  int r;

  e->peer.force_hrr = 1;
  e->peer.hrr_group = retry_group ();
  env_create (e);
  env_start (e);
  ech_outer (e->ch, e->chlen, &c, &ech1);
  first_len = e->chlen;
  memcpy (first, e->ch, first_len);
  env_server (e);
  CHECK (e->peer.hrr_done);
  CHECK_EQ (feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0), GQ_OK);
  e->chlen = take (e, GQ_LEVEL_INITIAL, e->ch);
  CHECK (e->chlen > 4);
  ech_outer (e->ch, e->chlen, &c, &ech2);
  CHECK (ech2.outer);
  CHECK_EQ (ech2.config_id, ech1.config_id);
  CHECK_EQ (ech2.kdf_id, ech1.kdf_id);
  CHECK_EQ (ech2.aead_id, ech1.aead_id);
  CHECK_EQ (ech2.enc.len, 0);
  CHECK (memcmp (first, e->ch, first_len < e->chlen ? first_len : e->chlen) != 0);
  env_server (e);
  CHECK (e->peer.ech_accepted);
  env_free (e);

  /* The ServerHello that does not confirm what the HelloRetryRequest did.  */
  e = ech_env ("example.test", "public.test", 0, NULL, 0, 1);
  e->peer.force_hrr = 1;
  e->peer.hrr_group = retry_group ();
  e->peer.ech_bad_sh = 1;
  env_create (e);
  env_start (e);
  env_server (e);
  CHECK_EQ (feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0), GQ_OK);
  e->chlen = take (e, GQ_LEVEL_INITIAL, e->ch);
  env_server (e);
  r = feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_ILLEGAL_PARAMETER);
  env_free (e);

  /* An extension in the HelloRetryRequest that is not eight octets.  */
  e = ech_env ("example.test", "public.test", 0, NULL, 0, 1);
  e->peer.force_hrr = 1;
  e->peer.hrr_group = retry_group ();
  e->peer.ech_hrr_len = 7;
  env_create (e);
  env_start (e);
  env_server (e);
  r = feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  expect_fail (e, GQ_ERR_ENCODING, r, GQ_ALERT_DECODE_ERROR);
  env_free (e);

  /* Nor longer (a confirmation is exactly eight).  */
  e = ech_env ("example.test", "public.test", 0, NULL, 0, 1);
  e->peer.force_hrr = 1;
  e->peer.hrr_group = retry_group ();
  e->peer.ech_hrr_len = 9;
  env_create (e);
  env_start (e);
  env_server (e);
  r = feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0);
  expect_fail (e, GQ_ERR_ENCODING, r, GQ_ALERT_DECODE_ERROR);
  env_free (e);
}

/* The server did not take it.  */
static void
ech_reject_run (struct env *e, int *r)
{
  env_create (e);
  env_start (e);
  env_server (e);
  CHECK (!e->peer.ech_accepted);
  CHECK_EQ (feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0), GQ_OK);
  *r = feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->hs, 0);
}

static void
test_ech_rejected (void)
{
  struct env *e;
  const uint8_t *list;
  size_t n, out_n;
  uint8_t out[16384];
  int r, serve;

  /* A server that has never heard of ECH, and one with other keys: the
     certificate is checked for the public name, then the connection is
     given up with ech_required, after our Finished.  */
  for (serve = 0; serve <= 2; serve += 2)
    {
      e = ech_env ("secret.test", "example.test", 0, NULL, 0, serve);
      e->sink.verify_peer = sk_verify;
      ech_reject_run (e, &r);
      expect_fail (e, GQ_ERR_ECH_REJECTED, r, GQ_ALERT_ECH_REQUIRED);
      CHECK_EQ (e->lg.verify_calls, 1);
      /* The application is not told of a chain it was not to trust.  */
      CHECK_EQ (e->lg.chain_calls, 0);
      CHECK (strcmp (e->lg.verify_name, "example.test") == 0);
      CHECK_EQ (gq_tls_ech_status (e->tls), GQ_ECH_REJECTED);
      CHECK_EQ (gq_tls_ech_retry_configs (e->tls, &list, &n), GQ_OK);
      CHECK_EQ (n, 0);			/* It sent none: ECH is off there.  */
      CHECK_EQ (e->lg.info.ech, GQ_ECH_NONE);
      /* We finished the outer handshake, on its transcript, and no keys for
         application data were given.  */
      out_n = take (e, GQ_LEVEL_HANDSHAKE, out);
      CHECK (out_n > 0);
      CHECK_EQ (peer_handle_client_flight (&e->peer, out, out_n), GQ_OK);
      {
        int k;

        CHECK_EQ (e->lg.n_secrets, 2);
        for (k = 0; k < e->lg.n_secrets; k++)
          CHECK (e->lg.secrets[k].level == GQ_LEVEL_HANDSHAKE);
      }
      env_free (e);
    }

  /* TLSA records are for the server we meant to reach.  The outer handshake
     is with the public name, which they say nothing of: its certificate is
     checked as without DANE, and the records that would fail it do not.  */
  {
    static uint8_t digest[32];
    static const gq_tlsa nothing = { 3, 1, 1, { digest, 32 } };

    e = ech_env ("secret.test", "example.test", 0, NULL, 0, 0);
    e->cfg.tlsa = &nothing;
    e->cfg.n_tlsa = 1;
    ech_reject_run (e, &r);
    expect_fail (e, GQ_ERR_ECH_REJECTED, r, GQ_ALERT_ECH_REQUIRED);
    CHECK_EQ (e->lg.info.dane, 0);
    env_free (e);
  }

  /* With the configurations to retry with.  */
  for (serve = 0; serve <= 2; serve += 2)
    {
      e = ech_env ("secret.test", "example.test", 0, NULL, 0, serve);
      env_create (e);
      e->peer.ech_retry = (gq_slice) { e->ech_list2, e->ech_list2_len };
      env_start (e);
      env_server (e);
      CHECK_EQ (feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0), GQ_OK);
      r = feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->hs, 0);
      expect_fail (e, GQ_ERR_ECH_REJECTED, r, GQ_ALERT_ECH_REQUIRED);
      CHECK_EQ (gq_tls_ech_retry_configs (e->tls, &list, &n), GQ_OK);
      CHECK_EQ (n, e->ech_list2_len);
      CHECK (memcmp (list, e->ech_list2, n) == 0);
      env_free (e);
    }

  /* The same, in a handshake that went through a HelloRetryRequest.  */
  e = ech_env ("secret.test", "example.test", 0, NULL, 0, 2);
  e->peer.force_hrr = 1;
  e->peer.hrr_group = retry_group ();
  env_create (e);
  env_start (e);
  env_server (e);
  CHECK_EQ (feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0), GQ_OK);
  e->chlen = take (e, GQ_LEVEL_INITIAL, e->ch);
  env_server (e);
  CHECK_EQ (feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0), GQ_OK);
  r = feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->hs, 0);
  expect_fail (e, GQ_ERR_ECH_REJECTED, r, GQ_ALERT_ECH_REQUIRED);
  out_n = take (e, GQ_LEVEL_HANDSHAKE, out);
  CHECK_EQ (peer_handle_client_flight (&e->peer, out, out_n), GQ_OK);
  env_free (e);

  /* A certificate that is not for the public name ends it there: that is the
     failure, and what the server said for a retry is not to be believed.  */
  e = ech_env ("example.test", "wrong.test", 0, NULL, 0, 0);
  e->peer.ech_retry = (gq_slice) { e->ech_list2, e->ech_list2_len };
  ech_reject_run (e, &r);
  expect_fail (e, GQ_ERR_CERT, r, GQ_ALERT_BAD_CERTIFICATE);
  CHECK_EQ (gq_tls_ech_retry_configs (e->tls, &list, &n), GQ_ERR_INVAL);
  env_free (e);

  /* Configurations that are not a list.  */
  e = ech_env ("secret.test", "example.test", 0, NULL, 0, 0);
  {
    static const uint8_t bad[3] = { 0, 1, 7 };

    e->peer.ech_retry = (gq_slice) { bad, 3 };
    ech_reject_run (e, &r);
    expect_fail (e, GQ_ERR_ENCODING, r, GQ_ALERT_DECODE_ERROR);
  }
  env_free (e);

  /* Not asked for: not ours to take.  */
  e = env_new ();
  e->peer.ech_retry = (gq_slice) { (const uint8_t *) "\0\0", 2 };
  env_create (e);
  env_start (e);
  env_server (e);
  CHECK_EQ (feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0), GQ_OK);
  r = feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->hs, 0);
  expect_fail (e, GQ_ERR_PROTOCOL, r, GQ_ALERT_UNSUPPORTED_EXTENSION);
  env_free (e);
}

static void
test_ech_grease (void)
{
  struct env *e = env_new ();
  gq_client_hello c;
  gq_ech_client_hello ech, ech2;
  gq_slice a, b;
  const uint8_t *list;
  size_t n;
  int r;

  e->cfg.ech_grease = 1;
  e->peer.force_hrr = 1;
  e->peer.hrr_group = retry_group ();
  env_create (e);
  env_start (e);
  ech_outer (e->ch, e->chlen, &c, &ech);
  CHECK (ech.outer);
  CHECK_EQ (ech.enc.len, 32);
  CHECK_EQ (ech.kdf_id, 1);
  CHECK (ech.aead_id == 1 || ech.aead_id == 3);
  CHECK_EQ (ech.payload.len % 32, 16);
  CHECK (peer_ext_raw (c.extensions, GQ_EXT_ENCRYPTED_CLIENT_HELLO, &a));
  env_server (e);
  CHECK (!e->peer.ech_accepted);
  CHECK_EQ (feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0), GQ_OK);
  e->chlen = take (e, GQ_LEVEL_INITIAL, e->ch);
  /* After a HelloRetryRequest it is the same extension.  */
  ech_outer (e->ch, e->chlen, &c, &ech2);
  CHECK (peer_ext_raw (c.extensions, GQ_EXT_ENCRYPTED_CLIENT_HELLO, &b));
  CHECK (a.len == b.len && memcmp (a.data, b.data, a.len) == 0);
  env_server (e);
  CHECK_EQ (feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0), GQ_OK);
  CHECK_EQ (feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->hs, 0), GQ_OK);
  CHECK (e->lg.complete);
  CHECK_EQ (e->lg.info.ech, GQ_ECH_GREASE);
  CHECK_EQ (gq_tls_ech_status (e->tls), GQ_ECH_GREASE);
  env_free (e);

  /* A server that sends retry configurations to it is not to be believed:
     they are checked, and dropped.  */
  e = env_new ();
  e->cfg.ech_grease = 1;
  {
    struct env *f = ech_env ("example.test", "public.test", 0, NULL, 0, 0);

    e->peer.ech_retry = (gq_slice) { f->ech_list2, f->ech_list2_len };
    r = 0;
    env_create (e);
    run_handshake (e, 0);
    CHECK (e->lg.complete);
    CHECK_EQ (gq_tls_ech_retry_configs (e->tls, &list, &n), GQ_ERR_INVAL);
    (void) r;
    env_free (e);
    env_free (f);
  }
  e = env_new ();
  e->cfg.ech_grease = 1;
  {
    static const uint8_t bad[3] = { 0, 1, 7 };

    e->peer.ech_retry = (gq_slice) { bad, 3 };
    env_create (e);
    env_start (e);
    env_server (e);
    CHECK_EQ (feed_flight (e, GQ_LEVEL_INITIAL, &e->initial, 0), GQ_OK);
    r = feed_flight (e, GQ_LEVEL_HANDSHAKE, &e->hs, 0);
    expect_fail (e, GQ_ERR_ENCODING, r, GQ_ALERT_DECODE_ERROR);
  }
  env_free (e);
}

static void
test_ech_config_rules (void)
{
  static const uint8_t malformed[] = { 0, 5, 1, 2, 3, 4, 5 };
  static const uint16_t neither[] = { 3, 1 };
  gq_client_hello c;
  gq_slice v;
  struct env *e;

  /* A list that is not one is the application's to hear of.  */
  e = env_new ();
  e->cfg.ech_config_list = malformed;
  e->cfg.ech_config_list_len = sizeof malformed;
  CHECK_EQ (gq_tls_client_new (&e->tls, &e->cfg, &e->sink), GQ_ERR_ENCODING);
  env_free (e);

  /* Nothing usable and required: the application is told before we start.  */
  e = ech_env ("example.test", "public.test", 0, neither, 1, 0);
  e->cfg.ech_required = 1;
  CHECK_EQ (gq_tls_client_new (&e->tls, &e->cfg, &e->sink), GQ_ERR_UNSUPPORTED);
  env_free (e);
  e = env_new ();
  e->cfg.ech_required = 1;			/* ...or no list at all.  */
  CHECK_EQ (gq_tls_client_new (&e->tls, &e->cfg, &e->sink), GQ_ERR_INVAL);
  env_free (e);

  /* Nothing usable: no ECH extension, or a decoy if that is wanted.  */
  e = ech_env ("example.test", "public.test", 0, neither, 1, 0);
  env_create (e);
  env_start (e);
  CHECK_EQ (gq_client_hello_parse ((gq_slice) { e->ch + 4, e->chlen - 4 }, &c),
            GQ_OK);
  CHECK (!gq_ext_find (c.extensions, GQ_EXT_ENCRYPTED_CLIENT_HELLO, &v));
  CHECK_EQ (gq_tls_ech_status (e->tls), GQ_ECH_NONE);
  env_free (e);
  e = ech_env ("example.test", "public.test", 0, neither, 1, 0);
  e->cfg.ech_grease = 1;
  env_create (e);
  env_start (e);
  CHECK_EQ (gq_client_hello_parse ((gq_slice) { e->ch + 4, e->chlen - 4 }, &c),
            GQ_OK);
  CHECK (gq_ext_find (c.extensions, GQ_EXT_ENCRYPTED_CLIENT_HELLO, &v));
  CHECK_EQ (gq_tls_ech_status (e->tls), GQ_ECH_GREASE);
  env_free (e);

  /* ECH is for TLS 1.3 alone: not along with a fallback to TLS 1.2.  DTLS
     1.3 has it too.  */
  e = ech_env ("example.test", "public.test", 0, NULL, 0, 0);
  e->cfg.also_tls12 = 1;
  CHECK_EQ (gq_tls_client_new (&e->tls, &e->cfg, &e->sink), GQ_ERR_INVAL);
  env_free (e);
  e = ech_env ("example.test", "public.test", 0, NULL, 0, 0);
  e->cfg.dtls = 1;
  CHECK_EQ (gq_tls_client_new (&e->tls, &e->cfg, &e->sink), GQ_OK);
  env_free (e);

  /* A session to resume is not offered along with ECH, and is without it.  */
  {
    static gq_tls_session s;

    memset (&s, 0, sizeof s);
    s.ticket_len = 16;
    s.cipher_suite = GQ_TLS_AES_128_GCM_SHA256;
    s.hash = GQ_HASH_SHA256;
    s.psk_len = 32;
    s.lifetime = 3600;
    s.received_ms = tst_now_ns () / 1000000;
    s.server_name_len = 12;
    memcpy (s.server_name, "example.test", 12);

    e = env_new ();
    e->cfg.resume = &s;
    env_create (e);
    env_start (e);
    CHECK_EQ (gq_client_hello_parse ((gq_slice) { e->ch + 4, e->chlen - 4 }, &c),
              GQ_OK);
    CHECK (gq_ext_find (c.extensions, GQ_EXT_PRE_SHARED_KEY, &v));
    env_free (e);

    e = ech_env ("example.test", "public.test", 0, NULL, 0, 1);
    e->cfg.resume = &s;
    env_create (e);
    env_start (e);
    CHECK_EQ (gq_client_hello_parse ((gq_slice) { e->ch + 4, e->chlen - 4 }, &c),
              GQ_OK);
    CHECK (!gq_ext_find (c.extensions, GQ_EXT_PRE_SHARED_KEY, &v));
    env_server (e);
    CHECK (e->peer.ech_accepted);
    CHECK_EQ (gq_client_hello_parse ((gq_slice) { e->peer.ech_inner + 4,
                                                  e->peer.ech_inner_len - 4 },
                                     &c), GQ_OK);
    CHECK (!gq_ext_find (c.extensions, GQ_EXT_PRE_SHARED_KEY, &v));
    env_free (e);
  }
}

int
main (void)
{
  tst_start ();
  setup_fixtures ();

  test_one_x25519_key ();
  test_basic (0, 0, 0);
  test_basic (1, 0, 0);
  test_basic (7, 0, 0);
  test_basic (0, GQ_TLS_AES_256_GCM_SHA384, 0);
  /* A suite and a group other than the first choices.  */
  if (tst_fips ())
    test_basic (0, GQ_TLS_AES_128_GCM_SHA256, GQ_GROUP_SECP256R1);
  else
    test_basic (0, GQ_TLS_CHACHA20_POLY1305_SHA256, GQ_GROUP_X25519);
  test_hrr (0, retry_group ());
  test_hrr (1, GQ_GROUP_SECP384R1);
  test_pure_groups ();
  test_pure_groups_wrong_ciphertext ();
  test_quic ();
  test_mtls (1);
  test_mtls (0);
  test_tickets_and_key_update ();

  test_compressed_certificate ();
  test_certificate_failures ();
  test_signature_failures ();
  test_server_hello_failures ();
  test_sequencing_failures ();
  test_encrypted_extensions_failures ();
  test_certificate_message_failures ();
  test_hrr_failures ();
  test_creation_rules ();
  test_mutations (1500);

  test_ech_offer ();
  test_ech_suites ();
  test_ech_accepted (0, 0, 0);
  test_ech_accepted (7, 0, 0);
  test_ech_accepted (0, 1, 0);
  test_ech_accepted (5, 1, 1);
  test_ech_retry_hello ();
  test_ech_rejected ();
  test_ech_grease ();
  test_ech_config_rules ();

  TST_DONE ();
}

#endif
