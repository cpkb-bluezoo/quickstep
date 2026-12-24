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

/* HPKE (RFC 9180): the RFC's known-answer vectors for the two KEMs and two of
   the AEADs it gives them, then every supported combination against itself,
   and what is refused.  The RFC has no base mode vector for HKDF-SHA384 or
   AES-256-GCM that is supported here (its others use SHA-512 and P-521), so
   those are checked only against our own receiver and sender.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include "hpke.h"

#include <string.h>

#include <quickstep/status.h>
#include <quickstep/crypto.h>

#include "backend.h"
#include "tst-util.h"
#include "vectors-hpke.h"

/* ---- The RFC's vectors ---- */

/* Whether the profile running has no suite with AEAD: the FIPS one has no
   ChaCha20-Poly1305.  */
static int
no_aead (unsigned aead)
{
  return tst_fips () && aead == GQI_HPKE_AEAD_CHACHA20_POLY1305;
}

static void
test_vectors (void)
{
  size_t v, k;

  for (v = 0; v < sizeof hpke_vecs / sizeof hpke_vecs[0]; v++)
    {
      const struct hpke_vec *x = &hpke_vecs[v];
      gqi_hpke_ctx s, r;
      uint8_t enc[GQI_HPKE_PK_MAX];
      uint8_t buf[256];

      fprintf (stderr, "%s\n", x->name);
      if (no_aead (x->aead))
        {
          CHECK (!gqi_hpke_suite_ok (x->kem, x->kdf, x->aead));
          CHECK_EQ (gqi_hpke_setup_r (x->kem, x->kdf, x->aead,
                                      (const uint8_t *) x->enc, x->pk_len,
                                      (const uint8_t *) x->skR, x->sk_len,
                                      (const uint8_t *) x->pkR, x->pk_len,
                                      (const uint8_t *) x->info, x->info_len,
                                      &r), GQ_ERR_UNSUPPORTED);
          continue;
        }
      CHECK (gqi_hpke_suite_ok (x->kem, x->kdf, x->aead));
      CHECK_EQ (gqi_hpke_pk_len (x->kem), x->pk_len);
      CHECK_EQ (gqi_hpke_sk_len (x->kem), x->sk_len);

      /* The sender with the RFC's ephemeral key pair: the keys that come
         out are the RFC's.  The encapsulated key is the ephemeral public
         key itself, so only the schedule is in question.  */
      CHECK_EQ (gqi_hpke_setup_s_with (x->kem, x->kdf, x->aead,
                                       (const uint8_t *) x->pkE,
                                       (const uint8_t *) x->skE,
                                       (const uint8_t *) x->pkR, x->pk_len,
                                       (const uint8_t *) x->info, x->info_len,
                                       &s), GQ_OK);
      CHECK_EQ (s.key_len, x->key_len);
      CHECK (memcmp (s.key, x->key, x->key_len) == 0);
      CHECK (memcmp (s.base_nonce, x->base_nonce, GQ_AEAD_NONCE_LEN) == 0);

      /* The receiver, from the RFC's enc and its own key pair.  */
      CHECK_EQ (gqi_hpke_setup_r (x->kem, x->kdf, x->aead,
                                  (const uint8_t *) x->enc, x->pk_len,
                                  (const uint8_t *) x->skR, x->sk_len,
                                  (const uint8_t *) x->pkR, x->pk_len,
                                  (const uint8_t *) x->info, x->info_len,
                                  &r), GQ_OK);
      CHECK (memcmp (r.key, x->key, x->key_len) == 0);
      CHECK (memcmp (r.base_nonce, x->base_nonce, GQ_AEAD_NONCE_LEN) == 0);

      /* Each encryption the RFC lists, at its own sequence number.  */
      for (k = 0; k < x->n_enc; k++)
        {
          const struct hpke_enc *e = &x->encs[k];

          s.seq = e->seq;
          CHECK_EQ (gqi_hpke_seal (&s, e->aad, e->aad_len, e->pt, e->pt_len,
                                   buf, e->pt_len + GQ_AEAD_TAG_LEN), GQ_OK);
          CHECK_EQ (e->ct_len, e->pt_len + GQ_AEAD_TAG_LEN);
          CHECK (memcmp (buf, e->ct, e->ct_len) == 0);
          CHECK_EQ (s.seq, e->seq + 1);

          r.seq = e->seq;
          memset (buf, 0, sizeof buf);
          CHECK_EQ (gqi_hpke_open (&r, e->aad, e->aad_len, e->ct, e->ct_len,
                                   buf, e->pt_len), GQ_OK);
          CHECK (memcmp (buf, e->pt, e->pt_len) == 0);
          CHECK_EQ (r.seq, e->seq + 1);
        }

      /* With random ephemeral keys, the sender gets as far as the receiver
         does when it is given what the sender made.  */
      {
        uint8_t pk[GQI_HPKE_PK_MAX], sk[GQI_HPKE_SK_MAX];
        static const uint8_t pt[] = "ClientHelloInner";
        uint8_t ct[sizeof pt + GQ_AEAD_TAG_LEN], back[sizeof pt];

        CHECK_EQ (gqi_hpke_keypair (x->kem, pk, sk), GQ_OK);
        CHECK_EQ (gqi_hpke_setup_s (x->kem, x->kdf, x->aead, pk, x->pk_len,
                                    (const uint8_t *) x->info, x->info_len,
                                    enc, &s), GQ_OK);
        CHECK_EQ (gqi_hpke_setup_r (x->kem, x->kdf, x->aead, enc, x->pk_len,
                                    sk, x->sk_len, pk, x->pk_len,
                                    (const uint8_t *) x->info, x->info_len,
                                    &r), GQ_OK);
        CHECK_EQ (gqi_hpke_seal (&s, "aad", 3, pt, sizeof pt, ct, sizeof ct),
                  GQ_OK);
        CHECK_EQ (gqi_hpke_open (&r, "aad", 3, ct, sizeof ct, back,
                                 sizeof back), GQ_OK);
        CHECK (memcmp (back, pt, sizeof pt) == 0);
      }
      gqi_hpke_wipe (&s);
      gqi_hpke_wipe (&r);
    }
}

/* ---- Every combination, against itself ---- */

static void
test_combinations (void)
{
  static const unsigned kems[] = { GQI_HPKE_KEM_X25519, GQI_HPKE_KEM_P256 };
  static const unsigned kdfs[] = { GQI_HPKE_KDF_SHA256, GQI_HPKE_KDF_SHA384 };
  static const unsigned aeads[] = { GQI_HPKE_AEAD_AES_128_GCM,
                                    GQI_HPKE_AEAD_AES_256_GCM,
                                    GQI_HPKE_AEAD_CHACHA20_POLY1305 };
  static const uint8_t info[] = "tls ech\0config bytes";
  size_t a, b, c, i;

  for (a = 0; a < 2; a++)
    for (b = 0; b < 2; b++)
      for (c = 0; c < (no_aead (aeads[2]) ? 2 : 3); c++)
        {
          uint8_t pk[GQI_HPKE_PK_MAX], sk[GQI_HPKE_SK_MAX], enc[GQI_HPKE_PK_MAX];
          gqi_hpke_ctx s, r;
          uint8_t msg[300], ct[300 + GQ_AEAD_TAG_LEN], back[300];

          CHECK (gqi_hpke_suite_ok (kems[a], kdfs[b], aeads[c]));
          CHECK_EQ (gqi_hpke_keypair (kems[a], pk, sk), GQ_OK);
          CHECK_EQ (gqi_hpke_setup_s (kems[a], kdfs[b], aeads[c], pk,
                                      gqi_hpke_pk_len (kems[a]), info,
                                      sizeof info, enc, &s), GQ_OK);
          CHECK_EQ (gqi_hpke_setup_r (kems[a], kdfs[b], aeads[c], enc,
                                      gqi_hpke_pk_len (kems[a]), sk,
                                      gqi_hpke_sk_len (kems[a]), pk,
                                      gqi_hpke_pk_len (kems[a]), info,
                                      sizeof info, &r), GQ_OK);
          CHECK (memcmp (s.key, r.key, s.key_len) == 0);

          /* Several messages in a row, of different sizes (and none).  */
          for (i = 0; i < 5; i++)
            {
              size_t n = i * 70, j;

              for (j = 0; j < n; j++)
                msg[j] = (uint8_t) (j * 3 + i);
              CHECK_EQ (gqi_hpke_seal (&s, &i, sizeof i, msg, n, ct,
                                       n + GQ_AEAD_TAG_LEN), GQ_OK);
              CHECK_EQ (gqi_hpke_open (&r, &i, sizeof i, ct,
                                       n + GQ_AEAD_TAG_LEN, back, n), GQ_OK);
              CHECK (memcmp (back, msg, n) == 0);
            }

          /* A message that is altered, or sealed to other data, or out of
             order, is refused, and the receiver is where it was: the genuine
             one that follows opens.  */
          msg[0] = 7;
          CHECK_EQ (gqi_hpke_seal (&s, "x", 1, msg, 40, ct,
                                   40 + GQ_AEAD_TAG_LEN), GQ_OK);
          ct[5] ^= 1;
          CHECK_EQ (gqi_hpke_open (&r, "x", 1, ct, 40 + GQ_AEAD_TAG_LEN, back,
                                   40), GQ_ERR_CRYPTO);
          ct[5] ^= 1;
          CHECK_EQ (gqi_hpke_open (&r, "y", 1, ct, 40 + GQ_AEAD_TAG_LEN, back,
                                   40), GQ_ERR_CRYPTO);
          CHECK_EQ (gqi_hpke_open (&r, "x", 1, ct, 40 + GQ_AEAD_TAG_LEN, back,
                                   40), GQ_OK);
          CHECK (back[0] == 7);

          /* Opening with another info gives other keys.  */
          CHECK_EQ (gqi_hpke_setup_r (kems[a], kdfs[b], aeads[c], enc,
                                      gqi_hpke_pk_len (kems[a]), sk,
                                      gqi_hpke_sk_len (kems[a]), pk,
                                      gqi_hpke_pk_len (kems[a]), info,
                                      sizeof info - 1, &r), GQ_OK);
          CHECK (memcmp (s.key, r.key, s.key_len) != 0);
        }
}

/* ---- What is refused ---- */

static void
test_refusals (void)
{
  uint8_t pk[GQI_HPKE_PK_MAX], sk[GQI_HPKE_SK_MAX], enc[GQI_HPKE_PK_MAX];
  gqi_hpke_ctx s, r;
  uint8_t bad[GQI_HPKE_PK_MAX];
  uint8_t out[64];

  /* Suites that are not.  */
  CHECK (!gqi_hpke_suite_ok (0x0011, GQI_HPKE_KDF_SHA256,
                             GQI_HPKE_AEAD_AES_128_GCM));	/* P-384.  */
  CHECK (!gqi_hpke_suite_ok (GQI_HPKE_KEM_X25519, 0x0003,
                             GQI_HPKE_AEAD_AES_128_GCM));	/* SHA-512.  */
  CHECK (!gqi_hpke_suite_ok (GQI_HPKE_KEM_X25519, GQI_HPKE_KDF_SHA256,
                             0xffff));				/* Export-only.  */
  CHECK (!gqi_hpke_suite_ok (0, 0, 0));
  CHECK (gqi_hpke_suite_ok (GQI_HPKE_KEM_P256, GQI_HPKE_KDF_SHA256,
                            GQI_HPKE_AEAD_CHACHA20_POLY1305) == !tst_fips ());
  CHECK_EQ (gqi_hpke_pk_len (0x0011), 0);
  CHECK_EQ (gqi_hpke_sk_len (0), 0);
  CHECK_EQ (gqi_hpke_keypair (0x0011, pk, sk), GQ_ERR_UNSUPPORTED);
  CHECK_EQ (gqi_hpke_setup_s (0x0011, 1, 1, pk, 32, NULL, 0, enc, &s),
            GQ_ERR_UNSUPPORTED);
  CHECK_EQ (gqi_hpke_setup_s (GQI_HPKE_KEM_X25519, 3, 1, pk, 32, NULL, 0, enc,
                              &s), GQ_ERR_UNSUPPORTED);

  /* Keys of the wrong size.  */
  CHECK_EQ (gqi_hpke_keypair (GQI_HPKE_KEM_X25519, pk, sk), GQ_OK);
  CHECK_EQ (gqi_hpke_setup_s (GQI_HPKE_KEM_X25519, 1, 1, pk, 31, NULL, 0, enc,
                              &s), GQ_ERR_INVAL);
  CHECK_EQ (gqi_hpke_setup_s (GQI_HPKE_KEM_X25519, 1, 1, pk, 33, NULL, 0, enc,
                              &s), GQ_ERR_INVAL);
  CHECK_EQ (gqi_hpke_setup_r (GQI_HPKE_KEM_X25519, 1, 1, enc, 31, sk, 32, pk,
                              32, NULL, 0, &r), GQ_ERR_INVAL);
  CHECK_EQ (gqi_hpke_setup_r (GQI_HPKE_KEM_X25519, 1, 1, enc, 32, sk, 31, pk,
                              32, NULL, 0, &r), GQ_ERR_INVAL);
  CHECK_EQ (gqi_hpke_setup_r (GQI_HPKE_KEM_X25519, 1, 1, enc, 32, sk, 32, pk,
                              33, NULL, 0, &r), GQ_ERR_INVAL);

  /* X25519 points of low order give an all-zero result: refused, on either
     side.  (libgcrypt refuses them itself; the check in hpke.c is for a
     backend that does not.)  The points are those of RFC 7748 section 6 and
     libsodium's list.  */
  {
    static const uint8_t low[][32] = {
      { 0 },
      { 1 },
      { 0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3,
        0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32,
        0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00 },
      { 0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1,
        0x55, 0x9c, 0x83, 0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c,
        0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57 }
    };
    size_t k;

    for (k = 0; k < sizeof low / sizeof low[0]; k++)
      {
        CHECK_EQ (gqi_hpke_setup_s (GQI_HPKE_KEM_X25519, 1, 1, low[k], 32,
                                    NULL, 0, enc, &s), GQ_ERR_CRYPTO);
        CHECK_EQ (gqi_hpke_setup_r (GQI_HPKE_KEM_X25519, 1, 1, low[k], 32, sk,
                                    32, pk, 32, NULL, 0, &r), GQ_ERR_CRYPTO);
      }
  }

  /* A P-256 point that is not on the curve: refused (the invalid-curve
     attack), the key of the recipient and the key the sender sent.  */
  CHECK_EQ (gqi_hpke_keypair (GQI_HPKE_KEM_P256, pk, sk), GQ_OK);
  CHECK_EQ (pk[0], 4);
  memcpy (bad, pk, 65);
  bad[40] ^= 1;
  CHECK_EQ (gqi_hpke_setup_s (GQI_HPKE_KEM_P256, 1, 1, bad, 65, NULL, 0, enc,
                              &s), GQ_ERR_CRYPTO);
  CHECK_EQ (gqi_hpke_setup_r (GQI_HPKE_KEM_P256, 1, 1, bad, 65, sk, 32, pk,
                              65, NULL, 0, &r), GQ_ERR_CRYPTO);
  memset (bad, 0, sizeof bad);
  bad[0] = 4;				/* The origin is not on it either.  */
  CHECK_EQ (gqi_hpke_setup_s (GQI_HPKE_KEM_P256, 1, 1, bad, 65, NULL, 0, enc,
                              &s), GQ_ERR_CRYPTO);

  /* Sizes of what is sealed and opened.  */
  CHECK_EQ (gqi_hpke_setup_s (GQI_HPKE_KEM_P256, 1, 1, pk, 65, NULL, 0, enc,
                              &s), GQ_OK);
  CHECK_EQ (gqi_hpke_seal (&s, NULL, 0, "abc", 3, out, 3 + GQ_AEAD_TAG_LEN - 1),
            GQ_ERR_INVAL);
  CHECK_EQ (gqi_hpke_open (&s, NULL, 0, out, GQ_AEAD_TAG_LEN - 1, out, 0),
            GQ_ERR_INVAL);
  CHECK_EQ (gqi_hpke_open (&s, NULL, 0, out, 20, out, 3), GQ_ERR_INVAL);

  /* The sequence number is the end of the context: at its maximum, no more
     (a nonce is never used twice).  */
  s.seq = ~(uint64_t) 0;
  CHECK_EQ (gqi_hpke_seal (&s, NULL, 0, "abc", 3, out, 3 + GQ_AEAD_TAG_LEN),
            GQ_ERR_RANGE);
  CHECK_EQ (gqi_hpke_open (&s, NULL, 0, out, 3 + GQ_AEAD_TAG_LEN, out, 3),
            GQ_ERR_RANGE);

  /* A wiped context is not one that works.  */
  gqi_hpke_wipe (&s);
  CHECK_EQ (s.key_len, 0);
  CHECK_EQ (gqi_hpke_seal (&s, NULL, 0, "abc", 3, out, 3 + GQ_AEAD_TAG_LEN),
            GQ_ERR_INVAL);
}

int
main (void)
{
  CHECK_EQ (gq_crypto_start (GQ_CRYPTO_DEFAULT), GQ_OK);
  test_vectors ();
  test_combinations ();
  test_refusals ();
  TST_DONE ();
}
