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

/* DANE (dane.h): the matching of a TLSA record against a certificate, and the
   authentication of a chain by the four usages of RFC 6698.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <string.h>

#include <quickstep/status.h>
#include <quickstep/crypto.h>
#include <quickstep/dane.h>
#include <quickstep/trust.h>

#include "tst-util.h"

#ifndef HAVE_GNUTLS

int
main (void)
{
  gq_tlsa r = { 3, 1, 1, { NULL, 0 } };

  CHECK_EQ (gq_tlsa_usable (&r), 0);
  TST_DONE ();
}

#else

#include <gnutls/abstract.h>
#include "tst-x509.h"

#define DIGEST_MAX 64

/* One certificate as DER, and the digests a record can have of it.  */
struct der
{
  gnutls_datum_t cert, spki;
};

static void
der_of (struct der *d, const struct tst_cert *c)
{
  gnutls_pubkey_t pk;

  CHECK_EQ (gnutls_x509_crt_export2 (c->crt, GNUTLS_X509_FMT_DER, &d->cert), 0);
  CHECK_EQ (gnutls_pubkey_init (&pk), 0);
  CHECK_EQ (gnutls_pubkey_import_x509 (pk, c->crt, 0), 0);
  CHECK_EQ (gnutls_pubkey_export2 (pk, GNUTLS_X509_FMT_DER, &d->spki), 0);
  gnutls_pubkey_deinit (pk);
}

static void
der_free (struct der *d)
{
  gnutls_free (d->cert.data);
  gnutls_free (d->spki.data);
}

static gq_slice
sl (const gnutls_datum_t *d)
{
  return (gq_slice) { d->data, d->size };
}

/* The record of USAGE, SELECTOR, MATCHING for D, its data in BUF.  */
static gq_tlsa
rec (unsigned usage, unsigned selector, unsigned matching, const struct der *d,
     uint8_t buf[DIGEST_MAX])
{
  gq_tlsa r;
  const gnutls_datum_t *sel = selector == GQ_TLSA_SPKI ? &d->spki : &d->cert;

  r.usage = (uint8_t) usage;
  r.selector = (uint8_t) selector;
  r.matching = (uint8_t) matching;
  if (matching == GQ_TLSA_SHA256)
    {
      CHECK_EQ (gq_hash_compute (GQ_HASH_SHA256, sel->data, sel->size, buf, 32),
                GQ_OK);
      r.data = (gq_slice) { buf, 32 };
    }
  else if (matching == GQ_TLSA_SHA512)
    {
      CHECK_EQ (gq_sha512 (sel->data, sel->size, buf), GQ_OK);
      r.data = (gq_slice) { buf, 64 };
    }
  else
    r.data = sl (sel);
  return r;
}

static void
test_usable (void)
{
  uint8_t b[DIGEST_MAX] = { 0 };
  gq_tlsa r;

  r = (gq_tlsa) { 3, 1, 1, { b, 32 } };
  CHECK_EQ (gq_tlsa_usable (&r), 1);
  r = (gq_tlsa) { 3, 1, 2, { b, 64 } };
  CHECK_EQ (gq_tlsa_usable (&r), 1);
  r = (gq_tlsa) { 2, 0, 0, { b, 10 } };
  CHECK_EQ (gq_tlsa_usable (&r), 1);
  r = (gq_tlsa) { 0, 0, 1, { b, 32 } };
  CHECK_EQ (gq_tlsa_usable (&r), 1);
  /* Sizes that no digest has, an empty full form, and what is not known.  */
  r = (gq_tlsa) { 3, 1, 1, { b, 31 } };
  CHECK_EQ (gq_tlsa_usable (&r), 0);
  r = (gq_tlsa) { 3, 1, 1, { b, 64 } };
  CHECK_EQ (gq_tlsa_usable (&r), 0);
  r = (gq_tlsa) { 3, 1, 2, { b, 32 } };
  CHECK_EQ (gq_tlsa_usable (&r), 0);
  r = (gq_tlsa) { 3, 0, 0, { b, 0 } };
  CHECK_EQ (gq_tlsa_usable (&r), 0);
  r = (gq_tlsa) { 4, 0, 1, { b, 32 } };
  CHECK_EQ (gq_tlsa_usable (&r), 0);
  r = (gq_tlsa) { 3, 2, 1, { b, 32 } };
  CHECK_EQ (gq_tlsa_usable (&r), 0);
  r = (gq_tlsa) { 3, 1, 3, { b, 32 } };
  CHECK_EQ (gq_tlsa_usable (&r), 0);
  CHECK_EQ (gq_tlsa_usable (NULL), 0);
}

static void
test_match (const struct der *a, const struct der *b)
{
  uint8_t buf[DIGEST_MAX], bad[DIGEST_MAX];
  unsigned sel, mt;
  gq_tlsa r;

  /* Every selector and matching type: the certificate it was made of
     matches, and another does not.  The SPKI one is the walker's, and
     GnuTLS says what the SubjectPublicKeyInfo is.  */
  for (sel = 0; sel < 2; sel++)
    for (mt = 0; mt < 3; mt++)
      {
        r = rec (3, sel, mt, a, buf);
        CHECK_EQ (gq_tlsa_match (&r, sl (&a->cert)), 1);
        CHECK_EQ (gq_tlsa_match (&r, sl (&b->cert)), 0);
        /* One octet different in the data.  */
        memcpy (bad, buf, DIGEST_MAX);
        if (mt == GQ_TLSA_FULL)
          {
            uint8_t *copy = malloc (r.data.len);

            CHECK (copy != NULL);
            memcpy (copy, r.data.data, r.data.len);
            copy[r.data.len - 1] ^= 1;
            r.data.data = copy;
            CHECK_EQ (gq_tlsa_match (&r, sl (&a->cert)), 0);
            free (copy);
          }
        else
          {
            bad[0] ^= 1;
            r.data.data = bad;
            CHECK_EQ (gq_tlsa_match (&r, sl (&a->cert)), 0);
          }
      }
  /* A certificate cannot be told from its key by a digest of the wrong
     thing: the key's digest is not the certificate's.  */
  r = rec (3, GQ_TLSA_SPKI, GQ_TLSA_SHA256, a, buf);
  r.selector = GQ_TLSA_CERT;
  CHECK_EQ (gq_tlsa_match (&r, sl (&a->cert)), 0);
  /* A certificate that cannot be read has no key to select; the whole of it
     still has a digest.  */
  {
    static const uint8_t junk[] = { 0x30, 0x03, 0x01, 0x01, 0x00 };

    r = rec (3, GQ_TLSA_SPKI, GQ_TLSA_SHA256, a, buf);
    CHECK_EQ (gq_tlsa_match (&r, (gq_slice) { junk, sizeof junk }), 0);
    CHECK_EQ (gq_tlsa_match (&r, (gq_slice) { NULL, 0 }), 0);
    CHECK_EQ (gq_tlsa_match (&r, (gq_slice) { junk, 3 }), 0);
    CHECK_EQ (gq_tlsa_match (NULL, sl (&a->cert)), 0);
  }
  /* DER has one way to write a length.  A certificate with the length of its
     outer SEQUENCE in three octets, one of them a useless zero, is not one,
     and has no key to select; its digest as a whole is another matter.  */
  {
    static uint8_t odd[4096];
    const uint8_t *d = a->cert.data;

    CHECK (a->cert.size > 4 && d[0] == 0x30 && d[1] == 0x82
           && a->cert.size + 1 <= sizeof odd);
    odd[0] = 0x30;
    odd[1] = 0x83;
    odd[2] = 0x00;
    memcpy (odd + 3, d + 2, a->cert.size - 2);
    r = rec (3, GQ_TLSA_SPKI, GQ_TLSA_SHA256, a, buf);
    CHECK_EQ (gq_tlsa_match (&r, (gq_slice) { odd, a->cert.size + 1 }), 0);
    CHECK_EQ (gq_tlsa_match (&r, sl (&a->cert)), 1);
  }
  /* An unusable record matches nothing.  */
  r = rec (3, GQ_TLSA_CERT, GQ_TLSA_SHA256, a, buf);
  r.data.len = 31;
  CHECK_EQ (gq_tlsa_match (&r, sl (&a->cert)), 0);
}

static enum gq_cert_error why_g;

static int
verify (const gq_tlsa *recs, size_t nr, const struct der *const *chain,
        size_t n, const gq_trust *trust, const char *name, size_t *matched)
{
  gq_slice c[4];
  size_t i;

  for (i = 0; i < n; i++)
    c[i] = sl (&chain[i]->cert);
  why_g = GQ_CERT_OK;
  return gq_dane_verify (recs, nr, c, n, trust, name, tst_now_s (), matched, &why_g);
}

static gq_trust *
trust_of (const struct der *anchor)
{
  gq_trust *t;

  CHECK_EQ (gq_trust_new (&t), GQ_OK);
  if (anchor)
    CHECK_EQ (gq_trust_add_der (t, anchor->cert.data, anchor->cert.size), GQ_OK);
  return t;
}

int
main (void)
{
  tst_start ();
  struct tst_cert ca, mid, leaf, other, expired, wrongname, tip;
  struct der dca, dmid, dleaf, dother, dexpired, dwrong, dtip;
  const struct der *just_leaf[1], *leaf_ca[2], *tip_mid[2], *tip_mid_ca[3];
  uint8_t b1[DIGEST_MAX], b2[DIGEST_MAX];
  gq_tlsa r[3];
  gq_trust *with_ca, *empty;
  size_t m;
  unsigned sel, mt;

  CHECK_EQ (gq_crypto_start (GQ_CRYPTO_DEFAULT), GQ_OK);
  CHECK_EQ (tst_make_cert (&ca, TST_ECDSA256, "Test CA", NULL, NULL, -3600,
                           86400, GNUTLS_DIG_SHA256), 0);
  CHECK_EQ (tst_make_cert (&mid, TST_ECDSA256, "Mid CA", NULL, &ca, -3600,
                           86400, GNUTLS_DIG_SHA256), 0);
  CHECK_EQ (tst_make_cert (&leaf, TST_ECDSA256, "example.test", "example.test",
                           &ca, -3600, 86400, GNUTLS_DIG_SHA256), 0);
  CHECK_EQ (tst_make_cert (&tip, TST_ECDSA256, "example.test", "example.test",
                           &mid, -3600, 86400, GNUTLS_DIG_SHA256), 0);
  CHECK_EQ (tst_make_cert (&other, TST_ECDSA256, "example.test", "example.test",
                           &ca, -3600, 86400, GNUTLS_DIG_SHA256), 0);
  CHECK_EQ (tst_make_cert (&expired, TST_ECDSA256, "example.test",
                           "example.test", &ca, -7200, -3600,
                           GNUTLS_DIG_SHA256), 0);
  CHECK_EQ (tst_make_cert (&wrongname, TST_ECDSA256, "other.test",
                           "other.test", &ca, -3600, 86400,
                           GNUTLS_DIG_SHA256), 0);
  der_of (&dca, &ca);
  der_of (&dmid, &mid);
  der_of (&dleaf, &leaf);
  der_of (&dtip, &tip);
  der_of (&dother, &other);
  der_of (&dexpired, &expired);
  der_of (&dwrong, &wrongname);
  with_ca = trust_of (&dca);
  empty = trust_of (NULL);
  just_leaf[0] = &dleaf;
  leaf_ca[0] = &dleaf;
  leaf_ca[1] = &dca;
  tip_mid[0] = &dtip;
  tip_mid[1] = &dmid;
  tip_mid_ca[0] = &dtip;
  tip_mid_ca[1] = &dmid;
  tip_mid_ca[2] = &dca;

  test_usable ();
  test_match (&dleaf, &dother);

  /* DANE-EE(3): the leaf, in every form, with nothing else to its name: no
     trust store, no name, a certificate that is expired or for another
     name, and a chain of nothing but it.  */
  for (sel = 0; sel < 2; sel++)
    for (mt = 0; mt < 3; mt++)
      {
        const struct der *ex[1] = { &dexpired }, *wr[1] = { &dwrong };

        r[0] = rec (3, sel, mt, &dleaf, b1);
        m = 99;
        CHECK_EQ (verify (r, 1, just_leaf, 1, NULL, NULL, &m), GQ_OK);
        CHECK_EQ (m, 0);
        CHECK_EQ (verify (r, 1, leaf_ca, 2, empty, "nowhere.test", NULL),
                  GQ_OK);
        r[0] = rec (3, sel, mt, &dexpired, b1);
        CHECK_EQ (verify (r, 1, ex, 1, NULL, "example.test", NULL), GQ_OK);
        r[0] = rec (3, sel, mt, &dwrong, b1);
        CHECK_EQ (verify (r, 1, wr, 1, NULL, "example.test", NULL), GQ_OK);
        /* Another certificate of the same CA, with another key: no.  */
        r[0] = rec (3, sel, mt, &dother, b1);
        CHECK_EQ (verify (r, 1, just_leaf, 1, with_ca, "example.test", NULL),
                  GQ_ERR_CERT);
        CHECK_EQ (why_g, GQ_CERT_DANE);
      }
  /* It is the leaf and only the leaf: the CA's own record does not do.  */
  r[0] = rec (3, GQ_TLSA_SPKI, GQ_TLSA_SHA256, &dca, b1);
  CHECK_EQ (verify (r, 1, leaf_ca, 2, with_ca, "example.test", NULL),
            GQ_ERR_CERT);
  CHECK_EQ (why_g, GQ_CERT_DANE);

  /* Records in order, one that is unusable and one that does not match
     before the one that does.  */
  r[0] = rec (3, GQ_TLSA_SPKI, GQ_TLSA_SHA256, &dother, b1);
  r[1] = rec (3, GQ_TLSA_SPKI, GQ_TLSA_SHA256, &dleaf, b2);
  r[1].data.len = 20;
  r[2] = rec (3, GQ_TLSA_CERT, GQ_TLSA_SHA256, &dleaf, b2);
  m = 99;
  CHECK_EQ (verify (r, 3, just_leaf, 1, NULL, NULL, &m), GQ_OK);
  CHECK_EQ (m, 2);
  CHECK_EQ (verify (r, 2, just_leaf, 1, NULL, NULL, &m), GQ_ERR_CERT);
  CHECK_EQ (why_g, GQ_CERT_DANE);

  /* PKIX-EE(1): the leaf matches, and the chain is good as without DANE.  */
  r[0] = rec (1, GQ_TLSA_SPKI, GQ_TLSA_SHA256, &dleaf, b1);
  CHECK_EQ (verify (r, 1, leaf_ca, 2, with_ca, "example.test", &m), GQ_OK);
  CHECK_EQ (m, 0);
  CHECK_EQ (verify (r, 1, leaf_ca, 2, with_ca, "other.test", NULL), GQ_ERR_CERT);
  CHECK_EQ (why_g, GQ_CERT_HOSTNAME);
  CHECK_EQ (verify (r, 1, leaf_ca, 2, empty, "example.test", NULL), GQ_ERR_CERT);
  CHECK_EQ (why_g, GQ_CERT_UNTRUSTED);
  CHECK_EQ (verify (r, 1, leaf_ca, 2, NULL, "example.test", NULL), GQ_ERR_CERT);
  CHECK_EQ (why_g, GQ_CERT_UNTRUSTED);
  r[0] = rec (1, GQ_TLSA_SPKI, GQ_TLSA_SHA256, &dother, b1);
  CHECK_EQ (verify (r, 1, leaf_ca, 2, with_ca, "example.test", NULL),
            GQ_ERR_CERT);
  CHECK_EQ (why_g, GQ_CERT_DANE);
  {
    const struct der *ex[2] = { &dexpired, &dca };

    r[0] = rec (1, GQ_TLSA_SPKI, GQ_TLSA_SHA256, &dexpired, b1);
    CHECK_EQ (verify (r, 1, ex, 2, with_ca, "example.test", NULL),
              GQ_ERR_CERT);
    CHECK_EQ (why_g, GQ_CERT_EXPIRED);
  }

  /* PKIX-TA(0): an issuer in the chain matches, and the chain is good.  */
  r[0] = rec (0, GQ_TLSA_CERT, GQ_TLSA_SHA256, &dca, b1);
  CHECK_EQ (verify (r, 1, leaf_ca, 2, with_ca, "example.test", &m), GQ_OK);
  CHECK_EQ (m, 0);
  CHECK_EQ (verify (r, 1, leaf_ca, 2, empty, "example.test", NULL), GQ_ERR_CERT);
  CHECK_EQ (why_g, GQ_CERT_UNTRUSTED);
  /* The intermediate as the record, with the root in the store.  */
  r[0] = rec (0, GQ_TLSA_SPKI, GQ_TLSA_SHA512, &dmid, b1);
  CHECK_EQ (verify (r, 1, tip_mid, 2, with_ca, "example.test", NULL), GQ_OK);
  CHECK_EQ (verify (r, 1, tip_mid_ca, 3, with_ca, "example.test", NULL), GQ_OK);
  /* The leaf does not count as an issuer, and a CA the server did not send
     cannot be matched.  */
  r[0] = rec (0, GQ_TLSA_CERT, GQ_TLSA_SHA256, &dleaf, b1);
  CHECK_EQ (verify (r, 1, leaf_ca, 2, with_ca, "example.test", NULL),
            GQ_ERR_CERT);
  CHECK_EQ (why_g, GQ_CERT_DANE);
  r[0] = rec (0, GQ_TLSA_CERT, GQ_TLSA_SHA256, &dca, b1);
  CHECK_EQ (verify (r, 1, tip_mid, 2, with_ca, "example.test", NULL),
            GQ_ERR_CERT);
  CHECK_EQ (why_g, GQ_CERT_DANE);

  /* DANE-TA(2): the anchor is a certificate of the chain, and the trust store
     has nothing to do with it.  */
  r[0] = rec (2, GQ_TLSA_CERT, GQ_TLSA_SHA256, &dmid, b1);
  CHECK_EQ (verify (r, 1, tip_mid, 2, NULL, "example.test", &m), GQ_OK);
  CHECK_EQ (m, 0);
  CHECK_EQ (verify (r, 1, tip_mid, 2, empty, "example.test", NULL), GQ_OK);
  CHECK_EQ (verify (r, 1, tip_mid_ca, 3, empty, "example.test", NULL), GQ_OK);
  /* The name is checked, and has to be given.  */
  CHECK_EQ (verify (r, 1, tip_mid, 2, NULL, "other.test", NULL), GQ_ERR_CERT);
  CHECK_EQ (why_g, GQ_CERT_HOSTNAME);
  CHECK_EQ (verify (r, 1, tip_mid, 2, NULL, NULL, NULL), GQ_ERR_CERT);
  CHECK_EQ (why_g, GQ_CERT_HOSTNAME);
  /* A digest of an anchor the server did not send: nothing to anchor on.  */
  r[0] = rec (2, GQ_TLSA_SPKI, GQ_TLSA_SHA256, &dca, b1);
  CHECK_EQ (verify (r, 1, tip_mid, 2, with_ca, "example.test", NULL),
            GQ_ERR_CERT);
  CHECK_EQ (why_g, GQ_CERT_DANE);
  /* The same with the root in the chain: now there is.  */
  CHECK_EQ (verify (r, 1, tip_mid_ca, 3, NULL, "example.test", NULL), GQ_OK);
  /* In full, in DNS only (RFC 7671 section 5.2.2): the chain is checked
     against the certificate of the record.  */
  r[0] = rec (2, GQ_TLSA_CERT, GQ_TLSA_FULL, &dca, b1);
  CHECK_EQ (verify (r, 1, tip_mid, 2, NULL, "example.test", NULL), GQ_OK);
  CHECK_EQ (verify (r, 1, leaf_ca, 2, NULL, "example.test", NULL), GQ_OK);
  CHECK_EQ (verify (r, 1, just_leaf, 1, NULL, "example.test", NULL), GQ_OK);
  /* ... and a chain that is not that CA's does not pass for it.  */
  {
    struct tst_cert alien, alien_leaf;
    struct der dalien, dalien_leaf;
    const struct der *ch[1];

    CHECK_EQ (tst_make_cert (&alien, TST_ECDSA256, "Alien CA", NULL, NULL,
                             -3600, 86400, GNUTLS_DIG_SHA256), 0);
    CHECK_EQ (tst_make_cert (&alien_leaf, TST_ECDSA256, "example.test",
                             "example.test", &alien, -3600, 86400,
                             GNUTLS_DIG_SHA256), 0);
    der_of (&dalien, &alien);
    der_of (&dalien_leaf, &alien_leaf);
    ch[0] = &dalien_leaf;
    CHECK_EQ (verify (r, 1, ch, 1, NULL, "example.test", NULL), GQ_ERR_CERT);
    CHECK_EQ (why_g, GQ_CERT_UNTRUSTED);
    der_free (&dalien);
    der_free (&dalien_leaf);
    tst_free_cert (&alien);
    tst_free_cert (&alien_leaf);
  }
  /* The leaf itself as the anchor, "2 0 0" of the server's own certificate.  */
  r[0] = rec (2, GQ_TLSA_CERT, GQ_TLSA_FULL, &dleaf, b1);
  CHECK_EQ (verify (r, 1, just_leaf, 1, NULL, "example.test", NULL), GQ_OK);
  /* Dates count here, unlike DANE-EE.  */
  {
    const struct der *ex[1] = { &dexpired };

    r[0] = rec (2, GQ_TLSA_CERT, GQ_TLSA_FULL, &dexpired, b1);
    CHECK_EQ (verify (r, 1, ex, 1, NULL, "example.test", NULL), GQ_ERR_CERT);
    CHECK_EQ (why_g, GQ_CERT_EXPIRED);
  }
  /* The CA's other leaf, signed by it, is as good as any: that is the point
     of publishing an anchor.  */
  r[0] = rec (2, GQ_TLSA_SPKI, GQ_TLSA_SHA256, &dca, b1);
  {
    const struct der *oc[2] = { &dother, &dca };

    CHECK_EQ (verify (r, 1, oc, 2, NULL, "example.test", NULL), GQ_OK);
  }

  /* Only the certificates up to the anchor are checked against it: what the
     server sent after it is nothing to the record.  */
  {
    const struct der *ex[3] = { &dtip, &dmid, &dexpired };

    r[0] = rec (2, GQ_TLSA_CERT, GQ_TLSA_SHA256, &dmid, b1);
    CHECK_EQ (verify (r, 1, ex, 3, NULL, "example.test", NULL), GQ_OK);
  }

  /* What a caller gets wrong.  */
  r[0] = rec (3, GQ_TLSA_CERT, GQ_TLSA_SHA256, &dleaf, b1);
  CHECK_EQ (gq_dane_verify (NULL, 1, &(gq_slice) { dleaf.cert.data,
                            dleaf.cert.size }, 1, NULL, NULL, tst_now_s (), NULL, NULL),
            GQ_ERR_INVAL);
  CHECK_EQ (gq_dane_verify (r, 0, &(gq_slice) { dleaf.cert.data,
                            dleaf.cert.size }, 1, NULL, NULL, tst_now_s (), NULL, NULL),
            GQ_ERR_INVAL);
  CHECK_EQ (gq_dane_verify (r, 1, NULL, 1, NULL, NULL, tst_now_s (), NULL, NULL),
            GQ_ERR_INVAL);
  CHECK_EQ (gq_dane_verify (r, 1, &(gq_slice) { dleaf.cert.data,
                            dleaf.cert.size }, 0, NULL, NULL, tst_now_s (), NULL, NULL),
            GQ_ERR_INVAL);
  CHECK_EQ (gq_dane_verify (r, 1, &(gq_slice) { dleaf.cert.data,
                            dleaf.cert.size }, 33, NULL, NULL, tst_now_s (), NULL, NULL),
            GQ_ERR_INVAL);

  gq_trust_free (with_ca);
  gq_trust_free (empty);
  der_free (&dca);
  der_free (&dmid);
  der_free (&dleaf);
  der_free (&dtip);
  der_free (&dother);
  der_free (&dexpired);
  der_free (&dwrong);
  tst_free_cert (&ca);
  tst_free_cert (&mid);
  tst_free_cert (&leaf);
  tst_free_cert (&tip);
  tst_free_cert (&other);
  tst_free_cert (&expired);
  tst_free_cert (&wrongname);
  TST_DONE ();
}

#endif
