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

/* Private keys whose signatures are made elsewhere (sign.h
   gq_privkey_external, tls.h gq_tls_sign_complete): the server engine stops
   before CertificateVerify, asks its sink for a signature and goes on when
   it is given one.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <string.h>

#include <quickstep/status.h>
#include <quickstep/crypto.h>
#include <quickstep/policy.h>
#include <quickstep/sign.h>
#include <quickstep/trust.h>
#include <quickstep/tls.h>
#include <quickstep/tlsmsg.h>
#include <quickstep/tlsconn.h>
#include <quickstep/tlsauto.h>
#include <quickstep/tls12.h>

#include "tst-util.h"

#ifndef HAVE_GNUTLS

int
main (void)
{
  return 77;
}

#else

#include <gnutls/abstract.h>
#include "tst-x509.h"

/* ------------------------------------------------------------------ */
/* Fixtures                                                           */
/* ------------------------------------------------------------------ */

static struct tst_cert ca, ec, ed, cec, ced;	/* c...: client certificates.  */
static gq_privkey *ec_key, *ed_key, *cec_key, *ced_key;	/* The real keys.  */
static uint8_t ec_der[2048], ed_der[2048], cec_der[2048], ced_der[2048];
static gq_slice ec_chain[1], ed_chain[1], cec_chain[1], ced_chain[1];
static gq_trust *client_trust;

static size_t
der_of (const struct tst_cert *c, uint8_t *out)
{
  gnutls_datum_t d;
  size_t n;

  gnutls_x509_crt_export2 (c->crt, GNUTLS_X509_FMT_DER, &d);
  n = d.size;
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

static void
setup_fixtures (void)
{
  gnutls_datum_t pem;

  CHECK_EQ (tst_make_cert (&ca, TST_ECDSA256, "CA", NULL, NULL, -3600, 86400,
                           GNUTLS_DIG_SHA256), 0);
  CHECK_EQ (tst_make_cert (&ec, TST_ECDSA256, "ec", "example.test", &ca, -3600,
                           86400, GNUTLS_DIG_SHA256), 0);
  CHECK_EQ (tst_make_cert (&ed, TST_ED25519, "ed", "example.test", &ca, -3600,
                           86400, GNUTLS_DIG_UNKNOWN), 0);
  CHECK_EQ (tst_make_cert_eku (&cec, TST_ECDSA256, "cec", "client.test", &ca,
                               -3600, 86400, GNUTLS_DIG_SHA256,
                               GNUTLS_KP_TLS_WWW_CLIENT), 0);
  CHECK_EQ (tst_make_cert_eku (&ced, TST_ED25519, "ced", "client.test", &ca,
                               -3600, 86400, GNUTLS_DIG_UNKNOWN,
                               GNUTLS_KP_TLS_WWW_CLIENT), 0);
  cec_chain[0] = (gq_slice) { cec_der, der_of (&cec, cec_der) };
  ced_chain[0] = (gq_slice) { ced_der, der_of (&ced, ced_der) };
  cec_key = key_of (&cec);
  ced_key = key_of (&ced);
  ec_chain[0] = (gq_slice) { ec_der, der_of (&ec, ec_der) };
  ed_chain[0] = (gq_slice) { ed_der, der_of (&ed, ed_der) };
  ec_key = key_of (&ec);
  ed_key = key_of (&ed);
  CHECK_EQ (gq_trust_new (&client_trust), GQ_OK);
  gnutls_x509_crt_export2 (ca.crt, GNUTLS_X509_FMT_PEM, &pem);
  CHECK_EQ (gq_trust_add_pem (client_trust, pem.data, pem.size), GQ_OK);
  gnutls_free (pem.data);
}

/* ------------------------------------------------------------------ */
/* One endpoint                                                       */
/* ------------------------------------------------------------------ */

enum sign_mode
{
  SIGN_DEFER,		/* Keep the request; the test answers later.  */
  SIGN_NOW,		/* Answer from inside the callback.  */
  SIGN_REFUSE		/* Return nonzero from the callback.  */
};

struct end
{
  gq_tls *tls;
  uint8_t sent[4][20000];
  size_t sent_len[4];
  unsigned hs_seen[16];		/* Types of the handshake-level messages.  */
  int n_hs;
  int complete;
  int alert;
  /* The server's signing requests.  */
  enum sign_mode mode;
  int n_sign;
  unsigned sign_scheme;
  uint8_t sign_data[256];
  size_t sign_len;
  const gq_privkey *real;	/* What answers a request.  */
  int bad_sig;			/* Answer with garbage.  */
  gq_tls_info info;		/* What the handshake ended with.  */
};

static void answer (struct end *e);

static int
e_send (void *u, enum gq_level l, const uint8_t *d, size_t n)
{
  struct end *e = u;

  if (l == GQ_LEVEL_HANDSHAKE && n > 0 && e->n_hs < 16)
    e->hs_seen[e->n_hs++] = d[0];
  memcpy (e->sent[l] + e->sent_len[l], d, n);
  e->sent_len[l] += n;
  return 0;
}

static int
e_secret (void *u, const gq_tls_secret *s)
{
  (void) u; (void) s;
  return 0;
}

static int
e_complete (void *u, const gq_tls_info *i)
{
  ((struct end *) u)->info = *i;
  ((struct end *) u)->complete = 1;
  return 0;
}

static int
e_alert (void *u, unsigned code)
{
  ((struct end *) u)->alert = (int) code;
  return 0;
}

static int
e_sign (void *u, unsigned scheme, const uint8_t *data, size_t len)
{
  struct end *e = u;

  e->n_sign++;
  e->sign_scheme = scheme;
  e->sign_len = len;
  memcpy (e->sign_data, data, len < sizeof e->sign_data ? len
          : sizeof e->sign_data);
  if (e->mode == SIGN_REFUSE)
    return 1;
  if (e->mode == SIGN_NOW)
    answer (e);
  return 0;
}

/* Sign the request the way a remote service would, and hand it back.  */
static int
answer_status (struct end *e)
{
  uint8_t sig[GQ_SIGNATURE_MAX];
  size_t n = 0;

  if (e->bad_sig)
    {
      memset (sig, 0x5a, 64);
      n = 64;
    }
  else
    CHECK_EQ (gq_privkey_sign (e->real, e->sign_scheme, e->sign_data,
                               e->sign_len, sig, sizeof sig, &n), GQ_OK);
  return gq_tls_sign_complete (e->tls, sig, n, tst_now_ns ());
}

static void
answer (struct end *e)
{
  CHECK_EQ (answer_status (e), GQ_OK);
}

static gq_tls_sink
sink_for (struct end *e, int with_sign)
{
  gq_tls_sink s;

  memset (&s, 0, sizeof s);
  s.user = e;
  s.send = e_send;
  s.secret = e_secret;
  s.complete = e_complete;
  s.alert = e_alert;
  if (with_sign)
    s.sign = e_sign;
  return s;
}

struct pair
{
  struct end c, s;
  gq_tls_config cc;
  gq_tls_server_config sc;
  gq_tls_sink csink, ssink;
  gq_privkey *ext;
  gq_tls_credentials creds;
};

static struct pair *
pair_new (const gq_slice *chain, const gq_privkey *real,
          const unsigned *schemes, size_t n_schemes, enum sign_mode mode)
{
  struct pair *p = calloc (1, sizeof *p);

  p->c.alert = p->s.alert = -1;
  p->s.mode = mode;
  p->s.real = real;
  CHECK_EQ (gq_privkey_external (&p->ext, schemes, n_schemes), GQ_OK);
  p->creds = (gq_tls_credentials) { chain, 1, p->ext };
  p->cc.server_name = "example.test";
  p->cc.trust = client_trust;
  p->sc.credentials = p->creds;
  p->csink = sink_for (&p->c, 0);
  p->ssink = sink_for (&p->s, 1);
  return p;
}

static void
pair_create (struct pair *p)
{
  CHECK_EQ (gq_tls_client_new (&p->c.tls, &p->cc, &p->csink), GQ_OK);
  CHECK_EQ (gq_tls_server_new (&p->s.tls, &p->sc, &p->ssink), GQ_OK);
  p->c.tls = p->c.tls;
  p->s.tls = p->s.tls;
}

static void
pair_free (struct pair *p)
{
  gq_tls_free (p->c.tls);
  gq_tls_free (p->s.tls);
  gq_privkey_free (p->ext);
  free (p);
}

static int
feed_end (struct end *dst, enum gq_level level, const uint8_t *d, size_t n)
{
  const uint8_t *p = d;
  size_t l = n;

  return gq_tls_feed (dst->tls, level, &p, &l, tst_now_ns ());
}

/* Move every pending byte between the two engines until quiet.  */
static int
pump (struct pair *p)
{
  int moved = 1, r = GQ_OK, lv;

  while (moved && r == GQ_OK)
    {
      moved = 0;
      for (lv = 0; lv < 4 && r == GQ_OK; lv++)
        if (p->c.sent_len[lv])
          {
            uint8_t buf[20000];
            size_t n = p->c.sent_len[lv];

            memcpy (buf, p->c.sent[lv], n);
            p->c.sent_len[lv] = 0;
            r = feed_end (&p->s, (enum gq_level) lv, buf, n);
            moved = 1;
          }
      for (lv = 0; lv < 4 && r == GQ_OK; lv++)
        if (p->s.sent_len[lv])
          {
            uint8_t buf[20000];
            size_t n = p->s.sent_len[lv];

            memcpy (buf, p->s.sent[lv], n);
            p->s.sent_len[lv] = 0;
            r = feed_end (&p->c, (enum gq_level) lv, buf, n);
            moved = 1;
          }
    }
  return r;
}

static int
saw (const struct end *e, unsigned type)
{
  int i;

  for (i = 0; i < e->n_hs; i++)
    if (e->hs_seen[i] == type)
      return 1;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Tests                                                              */
/* ------------------------------------------------------------------ */

/* The external key as an object.  */
static void
test_key_object (void)
{
  /* The second is one the profile has: Ed25519 is not in the FIPS one.  */
  const unsigned two[] = { GQ_SIG_ECDSA_SECP256R1_SHA256,
                           tst_fips () ? GQ_SIG_RSA_PSS_RSAE_SHA256
                                       : GQ_SIG_ED25519 };
  static const unsigned bad[] = { 0x7777 };
  static const unsigned mixed[] = { GQ_SIG_ED25519, 0x7777 };
  gq_privkey *k = NULL;
  uint8_t sig[GQ_SIGNATURE_MAX];
  size_t n;

  CHECK_EQ (gq_privkey_external (&k, two, 2), GQ_OK);
  CHECK_EQ (gq_privkey_is_external (k), 1);
  CHECK_EQ (gq_privkey_is_external (ec_key), 0);
  CHECK_EQ (gq_privkey_is_external (NULL), 0);
  CHECK_EQ (gq_privkey_supports (k, two[1]), 1);
  CHECK_EQ (gq_privkey_supports (k, GQ_SIG_ECDSA_SECP256R1_SHA256), 1);
  CHECK_EQ (gq_privkey_supports (k, GQ_SIG_ECDSA_SECP384R1_SHA384), 0);
  /* It cannot sign here: the engines ask elsewhere.  */
  CHECK_EQ (gq_privkey_sign (k, two[1], "x", 1, sig, sizeof sig, &n),
            GQ_ERR_INVAL);
  gq_privkey_free (k);
  /* No schemes, none that policy allows, or a list that is not there.  */
  CHECK_EQ (gq_privkey_external (&k, two, 0), GQ_ERR_INVAL);
  CHECK_EQ (gq_privkey_external (&k, NULL, 1), GQ_ERR_INVAL);
  CHECK_EQ (gq_privkey_external (NULL, two, 2), GQ_ERR_INVAL);
  CHECK_EQ (gq_privkey_external (&k, bad, 1), GQ_ERR_UNSUPPORTED);
  CHECK_EQ (gq_privkey_external (&k, mixed, 2), GQ_ERR_UNSUPPORTED);
  if (tst_fips ())
    CHECK_EQ (gq_privkey_external (&k, mixed, 1), GQ_ERR_UNSUPPORTED);
}

/* The server stops before CertificateVerify, and goes on when answered.  */
static void
test_deferred (void)
{
  static const unsigned s[] = { GQ_SIG_ECDSA_SECP256R1_SHA256 };
  struct pair *p = pair_new (ec_chain, ec_key, s, 1, SIGN_DEFER);

  pair_create (p);
  CHECK_EQ (gq_tls_start (p->c.tls, tst_now_ns ()), GQ_OK);
  CHECK_EQ (pump (p), GQ_OK);
  /* Asked once, for the right thing.  */
  CHECK_EQ (p->s.n_sign, 1);
  CHECK_EQ (p->s.sign_scheme, GQ_SIG_ECDSA_SECP256R1_SHA256);
  CHECK_EQ (gq_tls_sign_pending (p->s.tls), 1);
  /* The content of RFC 8446 section 4.4.3: 64 spaces, the label, a zero
     octet and the transcript hash (32 or 48 octets).  */
  CHECK (p->s.sign_len == 64 + 34 + 32 || p->s.sign_len == 64 + 34 + 48);
  CHECK (memcmp (p->s.sign_data, "                                "
                 "                                ", 64) == 0);
  CHECK (memcmp (p->s.sign_data + 64, "TLS 1.3, server CertificateVerify", 33)
         == 0);
  CHECK_EQ (p->s.sign_data[64 + 33], 0);
  /* Up to the Certificate has gone out; nothing after it has, and nobody is
     connected.  */
  CHECK (saw (&p->s, GQ_HS_ENCRYPTED_EXTENSIONS));
  CHECK (saw (&p->s, GQ_HS_CERTIFICATE)
         || saw (&p->s, GQ_HS_COMPRESSED_CERTIFICATE));
  CHECK (!saw (&p->s, GQ_HS_CERTIFICATE_VERIFY));
  CHECK (!saw (&p->s, GQ_HS_FINISHED));
  CHECK (!p->s.complete && !p->c.complete);
  /* Answer, and the handshake finishes.  */
  CHECK_EQ (answer_status (&p->s), GQ_OK);
  CHECK_EQ (gq_tls_sign_pending (p->s.tls), 0);
  CHECK (saw (&p->s, GQ_HS_CERTIFICATE_VERIFY));
  CHECK (saw (&p->s, GQ_HS_FINISHED));
  CHECK_EQ (pump (p), GQ_OK);
  CHECK (p->s.complete && p->c.complete);
  CHECK (gq_tls_is_complete (p->c.tls) && gq_tls_is_complete (p->s.tls));
  CHECK_EQ (p->s.n_sign, 1);
  /* A second answer has nothing to answer.  */
  CHECK_EQ (gq_tls_sign_complete (p->s.tls, (const uint8_t *) "x", 1,
                                  tst_now_ns ()), GQ_ERR_INVAL);
  pair_free (p);
}

/* The callback may answer at once.  */
static void
test_immediate (void)
{
  static const unsigned s[] = { GQ_SIG_ECDSA_SECP256R1_SHA256 };
  struct pair *p = pair_new (ec_chain, ec_key, s, 1, SIGN_NOW);

  pair_create (p);
  CHECK_EQ (gq_tls_start (p->c.tls, tst_now_ns ()), GQ_OK);
  CHECK_EQ (pump (p), GQ_OK);
  CHECK_EQ (p->s.n_sign, 1);
  CHECK (p->s.complete && p->c.complete);
  CHECK_EQ (gq_tls_sign_pending (p->s.tls), 0);
  pair_free (p);
}

/* The scheme asked for is one the key has: Ed25519 when that is all it
   lists (ECDSA in the FIPS profile, which has no Ed25519).  */
static void
test_scheme (void)
{
  const unsigned s[] = { tst_fips () ? GQ_SIG_ECDSA_SECP256R1_SHA256
                                     : GQ_SIG_ED25519 };
  struct pair *p = tst_fips () ? pair_new (ec_chain, ec_key, s, 1, SIGN_NOW)
                               : pair_new (ed_chain, ed_key, s, 1, SIGN_NOW);

  pair_create (p);
  CHECK_EQ (gq_tls_start (p->c.tls, tst_now_ns ()), GQ_OK);
  CHECK_EQ (pump (p), GQ_OK);
  CHECK_EQ (p->s.sign_scheme, s[0]);
  CHECK (p->s.complete && p->c.complete);
  pair_free (p);
}

/* While it waits, the server takes no handshake message.  */
static void
test_input_while_waiting (void)
{
  static const unsigned s[] = { GQ_SIG_ECDSA_SECP256R1_SHA256 };
  struct pair *p = pair_new (ec_chain, ec_key, s, 1, SIGN_DEFER);
  static const uint8_t fin[4 + 32] = { GQ_HS_FINISHED, 0, 0, 32 };

  pair_create (p);
  CHECK_EQ (gq_tls_start (p->c.tls, tst_now_ns ()), GQ_OK);
  CHECK_EQ (pump (p), GQ_OK);
  CHECK_EQ (gq_tls_sign_pending (p->s.tls), 1);
  CHECK_EQ (feed_end (&p->s, GQ_LEVEL_HANDSHAKE, fin, sizeof fin),
            GQ_ERR_PROTOCOL);
  CHECK_EQ (p->s.alert, GQ_ALERT_UNEXPECTED_MESSAGE);
  /* The handshake is over, so there is nothing to answer.  */
  CHECK_EQ (gq_tls_sign_pending (p->s.tls), 0);
  CHECK_EQ (gq_tls_sign_complete (p->s.tls, (const uint8_t *) "x", 1,
                                  tst_now_ns ()), GQ_ERR_INVAL);
  pair_free (p);
}

/* The application says it cannot sign.  */
static void
test_sign_fail (void)
{
  static const unsigned s[] = { GQ_SIG_ECDSA_SECP256R1_SHA256 };
  struct pair *p = pair_new (ec_chain, ec_key, s, 1, SIGN_DEFER);

  pair_create (p);
  CHECK_EQ (gq_tls_start (p->c.tls, tst_now_ns ()), GQ_OK);
  CHECK_EQ (pump (p), GQ_OK);
  CHECK_EQ (gq_tls_sign_fail (p->s.tls), GQ_OK);
  CHECK_EQ (p->s.alert, GQ_ALERT_INTERNAL_ERROR);
  CHECK_EQ (gq_tls_sign_pending (p->s.tls), 0);
  CHECK (!saw (&p->s, GQ_HS_FINISHED));
  /* Nothing is waiting any more.  */
  CHECK_EQ (gq_tls_sign_fail (p->s.tls), GQ_ERR_INVAL);
  pair_free (p);

  /* A callback that refuses fails the handshake from the feed that asked.  */
  p = pair_new (ec_chain, ec_key, s, 1, SIGN_REFUSE);
  pair_create (p);
  CHECK_EQ (gq_tls_start (p->c.tls, tst_now_ns ()), GQ_OK);
  CHECK_EQ (pump (p), GQ_ERR_HANDLER);
  CHECK_EQ (p->s.alert, GQ_ALERT_INTERNAL_ERROR);
  CHECK (!p->s.complete);
  pair_free (p);
}

/* A signature that is wrong is the client's to find.  */
static void
test_bad_signature (void)
{
  static const unsigned s[] = { GQ_SIG_ECDSA_SECP256R1_SHA256 };
  struct pair *p = pair_new (ec_chain, ec_key, s, 1, SIGN_DEFER);

  p->s.bad_sig = 1;
  pair_create (p);
  CHECK_EQ (gq_tls_start (p->c.tls, tst_now_ns ()), GQ_OK);
  CHECK_EQ (pump (p), GQ_OK);
  CHECK_EQ (answer_status (&p->s), GQ_OK);
  CHECK (pump (p) != GQ_OK);
  CHECK_EQ (p->c.alert, GQ_ALERT_DECRYPT_ERROR);
  CHECK (!p->c.complete);
  pair_free (p);
}

/* An empty or too long signature is refused, and the engine goes on
   waiting for a good one.  */
static void
test_bad_lengths (void)
{
  static const unsigned s[] = { GQ_SIG_ECDSA_SECP256R1_SHA256 };
  static uint8_t big[GQ_SIGNATURE_MAX + 1];
  struct pair *p = pair_new (ec_chain, ec_key, s, 1, SIGN_DEFER);

  pair_create (p);
  CHECK_EQ (gq_tls_start (p->c.tls, tst_now_ns ()), GQ_OK);
  CHECK_EQ (pump (p), GQ_OK);
  CHECK_EQ (gq_tls_sign_complete (p->s.tls, big, 0, tst_now_ns ()),
            GQ_ERR_INVAL);
  CHECK_EQ (gq_tls_sign_complete (p->s.tls, NULL, 8, tst_now_ns ()),
            GQ_ERR_INVAL);
  CHECK_EQ (gq_tls_sign_complete (p->s.tls, big, sizeof big, tst_now_ns ()),
            GQ_ERR_INVAL);
  CHECK_EQ (gq_tls_sign_pending (p->s.tls), 1);
  CHECK_EQ (answer_status (&p->s), GQ_OK);
  CHECK_EQ (pump (p), GQ_OK);
  CHECK (p->s.complete && p->c.complete);
  pair_free (p);
}

/* A key that signs elsewhere needs a sink that is told: otherwise nobody
   would sign.  */
static void
test_needs_callback (void)
{
  static const unsigned s[] = { GQ_SIG_ECDSA_SECP256R1_SHA256 };
  struct pair *p = pair_new (ec_chain, ec_key, s, 1, SIGN_DEFER);
  gq_tls *t = NULL;

  p->ssink = sink_for (&p->s, 0);
  CHECK_EQ (gq_tls_server_new (&t, &p->sc, &p->ssink), GQ_ERR_INVAL);
  CHECK (t == NULL);
  /* A real key needs none.  */
  p->sc.credentials.key = ec_key;
  CHECK_EQ (gq_tls_server_new (&t, &p->sc, &p->ssink), GQ_OK);
  gq_tls_free (t);
  pair_free (p);
}

/* The functions say so for an engine that is not a server, or has no key.  */
static void
test_misuse (void)
{
  static const unsigned s[] = { GQ_SIG_ECDSA_SECP256R1_SHA256 };
  struct pair *p = pair_new (ec_chain, ec_key, s, 1, SIGN_DEFER);

  pair_create (p);
  CHECK_EQ (gq_tls_sign_pending (NULL), 0);
  CHECK_EQ (gq_tls_sign_complete (NULL, (const uint8_t *) "x", 1, 0),
            GQ_ERR_INVAL);
  CHECK_EQ (gq_tls_sign_fail (NULL), GQ_ERR_INVAL);
  CHECK_EQ (gq_tls_sign_pending (p->c.tls), 0);
  CHECK_EQ (gq_tls_sign_complete (p->c.tls, (const uint8_t *) "x", 1,
                                  tst_now_ns ()), GQ_ERR_INVAL);
  CHECK_EQ (gq_tls_sign_pending (p->s.tls), 0);
  CHECK_EQ (gq_tls_sign_complete (p->s.tls, (const uint8_t *) "x", 1,
                                  tst_now_ns ()), GQ_ERR_INVAL);
  pair_free (p);
}

/* The engines that cannot wait for a signature refuse a key that signs
   elsewhere, at the start and not half way through a handshake.  */
static int
nop_send12 (void *u, const uint8_t *d, size_t n)
{
  (void) u; (void) d; (void) n;
  return 0;
}

static int
nop_keys12 (void *u, enum gq_dir dir, enum gq_aead aead, const uint8_t *key,
            size_t key_len, const uint8_t *iv, size_t iv_len)
{
  (void) u; (void) dir; (void) aead; (void) key; (void) key_len; (void) iv;
  (void) iv_len;
  return 0;
}

static int
nop_write (void *u, const uint8_t *d, size_t n)
{
  (void) u; (void) d; (void) n;
  return 0;
}

static int
nop_sign (void *u, unsigned scheme, const uint8_t *d, size_t n)
{
  (void) u; (void) scheme; (void) d; (void) n;
  return 0;
}

static void
test_refused_elsewhere (void)
{
  static const unsigned s[] = { GQ_SIG_ECDSA_SECP256R1_SHA256 };
  gq_privkey *ext = NULL;
  gq_tls_config cc;
  gq_tls_server_config sc;
  gq_tls_sink csink;
  gq_tls12_sink s12;
  gq_tlsconn_events ev;
  struct end e;
  gq_tls *t = NULL;
  gq_tls12 *t12 = NULL;
  gq_tlsauto *ta = NULL;

  CHECK_EQ (gq_privkey_external (&ext, s, 1), GQ_OK);
  memset (&e, 0, sizeof e);
  memset (&cc, 0, sizeof cc);
  memset (&sc, 0, sizeof sc);
  csink = sink_for (&e, 0);
  memset (&s12, 0, sizeof s12);
  s12.send = nop_send12;
  s12.change_keys = nop_keys12;
  memset (&ev, 0, sizeof ev);
  ev.write = nop_write;
  ev.data = nop_write;
  ev.sign = nop_sign;
  cc.server_name = "example.test";
  cc.trust = client_trust;
  sc.credentials = (gq_tls_credentials) { ec_chain, 1, ext };

  /* A client certificate that is signed elsewhere: TLS 1.2 and the choice
     between the two cannot wait for it (TLS 1.3 can, see
     test_client_needs_callback).  */
  cc.client_chain = ec_chain;
  cc.n_client_chain = 1;
  cc.client_key = ext;
  CHECK_EQ (gq_tls12_client_new (&t12, &cc, &s12), GQ_ERR_INVAL);
  CHECK_EQ (gq_tlsauto_client_new (&ta, &cc, &ev, GQ_TLSAUTO_TLS13),
            GQ_ERR_INVAL);
  cc.client_chain = NULL;
  cc.n_client_chain = 0;
  cc.client_key = NULL;
  /* ...and they work without it.  */
  CHECK_EQ (gq_tls_client_new (&t, &cc, &csink), GQ_OK);
  gq_tls_free (t);
  CHECK_EQ (gq_tls12_client_new (&t12, &cc, &s12), GQ_OK);
  gq_tls12_free (t12);

  /* A server: TLS 1.2 and the automatic choice between the two cannot.  */
  CHECK_EQ (gq_tls12_server_new (&t12, &sc, &s12), GQ_ERR_INVAL);
  CHECK_EQ (gq_tlsauto_server_new (&ta, &sc, &ev, GQ_TLSAUTO_TLS13
                                   | GQ_TLSAUTO_TLS12), GQ_ERR_INVAL);
  CHECK_EQ (gq_tlsauto_server_new (&ta, &sc, &ev, GQ_TLSAUTO_TLS13),
            GQ_ERR_INVAL);
  /* The same configuration with a key held here is fine.  */
  sc.credentials.key = ec_key;
  CHECK_EQ (gq_tls12_server_new (&t12, &sc, &s12), GQ_OK);
  gq_tls12_free (t12);
  gq_privkey_free (ext);
}

/* A pair in which the CLIENT's key signs elsewhere and the server asks for
   a certificate.  */
static struct pair *
cpair_new (const gq_slice *chain, const gq_privkey *real,
           const unsigned *schemes, size_t n_schemes, enum sign_mode mode)
{
  struct pair *p = calloc (1, sizeof *p);

  p->c.alert = p->s.alert = -1;
  p->c.mode = mode;
  p->c.real = real;
  CHECK_EQ (gq_privkey_external (&p->ext, schemes, n_schemes), GQ_OK);
  p->cc.server_name = "example.test";
  p->cc.trust = client_trust;
  p->cc.client_chain = chain;
  p->cc.n_client_chain = 1;
  p->cc.client_key = p->ext;
  p->sc.credentials = (gq_tls_credentials) { ec_chain, 1, ec_key };
  p->sc.client_auth = GQ_CLIENT_AUTH_REQUIRED;
  p->sc.client_trust = client_trust;
  p->csink = sink_for (&p->c, 1);
  p->ssink = sink_for (&p->s, 0);
  return p;
}

/* The client stops after its Certificate, and goes on when answered.  */
static void
test_client_deferred (void)
{
  static const unsigned s[] = { GQ_SIG_ECDSA_SECP256R1_SHA256 };
  struct pair *p = cpair_new (cec_chain, cec_key, s, 1, SIGN_DEFER);

  pair_create (p);
  CHECK_EQ (gq_tls_start (p->c.tls, tst_now_ns ()), GQ_OK);
  CHECK_EQ (pump (p), GQ_OK);
  CHECK_EQ (p->c.n_sign, 1);
  CHECK_EQ (p->s.n_sign, 0);
  CHECK_EQ (p->c.sign_scheme, GQ_SIG_ECDSA_SECP256R1_SHA256);
  CHECK_EQ (gq_tls_sign_pending (p->c.tls), 1);
  CHECK_EQ (gq_tls_sign_pending (p->s.tls), 0);
  CHECK (p->c.sign_len == 64 + 34 + 32 || p->c.sign_len == 64 + 34 + 48);
  CHECK (memcmp (p->c.sign_data, "                                "
                 "                                ", 64) == 0);
  CHECK (memcmp (p->c.sign_data + 64, "TLS 1.3, client CertificateVerify", 33)
         == 0);
  CHECK_EQ (p->c.sign_data[64 + 33], 0);
  /* Its Certificate has gone out; nothing after it has, and neither end is
     connected.  */
  CHECK (saw (&p->c, GQ_HS_CERTIFICATE)
         || saw (&p->c, GQ_HS_COMPRESSED_CERTIFICATE));
  CHECK (!saw (&p->c, GQ_HS_CERTIFICATE_VERIFY));
  CHECK (!saw (&p->c, GQ_HS_FINISHED));
  CHECK (!p->c.complete && !p->s.complete);
  /* Answer, and the handshake finishes, the server taking it as it would
     one made here.  */
  CHECK_EQ (answer_status (&p->c), GQ_OK);
  CHECK_EQ (gq_tls_sign_pending (p->c.tls), 0);
  CHECK (saw (&p->c, GQ_HS_CERTIFICATE_VERIFY));
  CHECK (saw (&p->c, GQ_HS_FINISHED));
  CHECK_EQ (pump (p), GQ_OK);
  CHECK (p->c.complete && p->s.complete);
  CHECK (gq_tls_is_complete (p->c.tls) && gq_tls_is_complete (p->s.tls));
  CHECK_EQ (p->c.info.client_sig_scheme, GQ_SIG_ECDSA_SECP256R1_SHA256);
  CHECK_EQ (p->c.info.client_auth_sent, 1);
  CHECK_EQ (p->s.info.client_auth_sent, 1);
  /* A second answer has nothing to answer.  */
  CHECK_EQ (gq_tls_sign_complete (p->c.tls, (const uint8_t *) "x", 1,
                                  tst_now_ns ()), GQ_ERR_INVAL);
  pair_free (p);
}

/* Answered from inside the callback, with a key the server's policy can
   take as well.  */
static void
test_client_immediate (void)
{
  const unsigned s[] = { tst_fips () ? GQ_SIG_ECDSA_SECP256R1_SHA256
                                     : GQ_SIG_ED25519 };
  struct pair *p = tst_fips ()
    ? cpair_new (cec_chain, cec_key, s, 1, SIGN_NOW)
    : cpair_new (ced_chain, ced_key, s, 1, SIGN_NOW);

  pair_create (p);
  CHECK_EQ (gq_tls_start (p->c.tls, tst_now_ns ()), GQ_OK);
  CHECK_EQ (pump (p), GQ_OK);
  CHECK_EQ (p->c.n_sign, 1);
  CHECK_EQ (p->c.sign_scheme, s[0]);
  CHECK (p->c.complete && p->s.complete);
  CHECK_EQ (p->c.info.client_sig_scheme, s[0]);
  pair_free (p);
}

/* The server speaks while we wait; the client takes nothing, and a failure
   to sign ends the handshake with internal_error.  */
static void
test_client_waiting (void)
{
  static const unsigned s[] = { GQ_SIG_ECDSA_SECP256R1_SHA256 };
  struct pair *p = cpair_new (cec_chain, cec_key, s, 1, SIGN_DEFER);
  /* A Finished message, which is not what a client waits for.  */
  uint8_t fin[4 + 32] = { GQ_HS_FINISHED, 0, 0, 32 };
  const uint8_t *q = fin;
  size_t l = sizeof fin;

  pair_create (p);
  CHECK_EQ (gq_tls_start (p->c.tls, tst_now_ns ()), GQ_OK);
  CHECK_EQ (pump (p), GQ_OK);
  CHECK_EQ (gq_tls_sign_pending (p->c.tls), 1);
  CHECK_EQ (gq_tls_feed (p->c.tls, GQ_LEVEL_HANDSHAKE, &q, &l, tst_now_ns ()),
            GQ_ERR_PROTOCOL);
  CHECK_EQ (p->c.alert, GQ_ALERT_UNEXPECTED_MESSAGE);
  CHECK_EQ (gq_tls_sign_pending (p->c.tls), 0);
  pair_free (p);

  p = cpair_new (cec_chain, cec_key, s, 1, SIGN_DEFER);
  pair_create (p);
  CHECK_EQ (gq_tls_start (p->c.tls, tst_now_ns ()), GQ_OK);
  CHECK_EQ (pump (p), GQ_OK);
  CHECK_EQ (gq_tls_sign_fail (p->c.tls), GQ_OK);
  CHECK_EQ (p->c.alert, GQ_ALERT_INTERNAL_ERROR);
  CHECK_EQ (gq_tls_sign_pending (p->c.tls), 0);
  CHECK_EQ (gq_tls_sign_complete (p->c.tls, (const uint8_t *) "x", 1,
                                  tst_now_ns ()), GQ_ERR_INVAL);
  CHECK (!p->c.complete && !p->s.complete);
  pair_free (p);

  /* The callback refuses.  */
  p = cpair_new (cec_chain, cec_key, s, 1, SIGN_REFUSE);
  pair_create (p);
  CHECK_EQ (gq_tls_start (p->c.tls, tst_now_ns ()), GQ_OK);
  CHECK_EQ (pump (p), GQ_ERR_HANDLER);
  CHECK_EQ (p->c.n_sign, 1);
  CHECK_EQ (p->c.alert, GQ_ALERT_INTERNAL_ERROR);
  CHECK (!p->c.complete);
  pair_free (p);
}

/* A signature that is not the key's is found by the server.  */
static void
test_client_bad_signature (void)
{
  static const unsigned s[] = { GQ_SIG_ECDSA_SECP256R1_SHA256 };
  struct pair *p = cpair_new (cec_chain, cec_key, s, 1, SIGN_DEFER);

  p->c.bad_sig = 1;
  pair_create (p);
  CHECK_EQ (gq_tls_start (p->c.tls, tst_now_ns ()), GQ_OK);
  CHECK_EQ (pump (p), GQ_OK);
  CHECK_EQ (answer_status (&p->c), GQ_OK);
  CHECK (pump (p) != GQ_OK);
  CHECK_EQ (p->s.alert, GQ_ALERT_DECRYPT_ERROR);
  CHECK (!p->s.complete);
  pair_free (p);
}

/* Without the callback to ask, a client whose key is external is not made.
   It was refused for any sink before the client could wait.  */
static void
test_client_needs_callback (void)
{
  static const unsigned s[] = { GQ_SIG_ECDSA_SECP256R1_SHA256 };
  gq_privkey *ext = NULL;
  gq_tls_config cc;
  struct end e;
  gq_tls_sink with, without;
  gq_tls *t = NULL;

  CHECK_EQ (gq_privkey_external (&ext, s, 1), GQ_OK);
  memset (&e, 0, sizeof e);
  memset (&cc, 0, sizeof cc);
  cc.server_name = "example.test";
  cc.trust = client_trust;
  cc.client_chain = cec_chain;
  cc.n_client_chain = 1;
  cc.client_key = ext;
  with = sink_for (&e, 1);
  without = sink_for (&e, 0);
  CHECK_EQ (gq_tls_client_new (&t, &cc, &without), GQ_ERR_INVAL);
  CHECK (t == NULL);
  CHECK_EQ (gq_tls_client_new (&t, &cc, &with), GQ_OK);
  gq_tls_free (t);
  gq_privkey_free (ext);
}

/* Freeing an engine that waits is safe.  */
static void
test_free_while_waiting (void)
{
  static const unsigned s[] = { GQ_SIG_ECDSA_SECP256R1_SHA256 };
  struct pair *p = pair_new (ec_chain, ec_key, s, 1, SIGN_DEFER);

  pair_create (p);
  CHECK_EQ (gq_tls_start (p->c.tls, tst_now_ns ()), GQ_OK);
  CHECK_EQ (pump (p), GQ_OK);
  CHECK_EQ (gq_tls_sign_pending (p->s.tls), 1);
  pair_free (p);
}

int
main (void)
{
  tst_start ();
  setup_fixtures ();
  test_key_object ();
  test_deferred ();
  test_immediate ();
  test_scheme ();
  test_input_while_waiting ();
  test_sign_fail ();
  test_bad_signature ();
  test_bad_lengths ();
  test_needs_callback ();
  test_misuse ();
  test_client_deferred ();
  test_client_immediate ();
  test_client_waiting ();
  test_client_bad_signature ();
  test_client_needs_callback ();
  test_refused_elsewhere ();
  test_free_while_waiting ();
  TST_DONE ();
}

#endif
