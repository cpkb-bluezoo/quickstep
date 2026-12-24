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

/* The FIPS profile: libgcrypt in FIPS mode, and the library offering and
   accepting nothing its FIPS module refuses.  It starts the process in that
   mode, so it is a program of its own.

   With an X.509 backend the profile needs that backend in FIPS mode too, as
   its certificate checks are made by it (GnuTLS).  Where it is not, as in
   most builds, the profile is refused, and nothing is done to libgcrypt:
   that is what the first part tests, and the rest is skipped.  GQ_EXPECT_FIPS
   in the environment turns such a skip into a failure.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <stdlib.h>

#ifdef HAVE_X509
# include <gnutls/gnutls.h>
#endif

#include <quickstep/crypto.h>
#include <quickstep/kx.h>
#include <quickstep/policy.h>
#include <quickstep/sign.h>
#include <quickstep/status.h>

#include "tst-util.h"

static int
listed (const uint16_t *l, size_t n, unsigned v)
{
  size_t i;

  for (i = 0; i < n; i++)
    if (l[i] == v)
      return 1;
  return 0;
}

/* A key exchange of GROUP between the two ends gives both the same secret.  */
static void
exchange (unsigned group)
{
  gq_kx_key k;
  uint8_t sshare[GQ_KX_SHARE_MAX], s1[GQ_KX_SHARED_MAX], s2[GQ_KX_SHARED_MAX];
  size_t sl, n1, n2;

  CHECK_EQ (gq_kx_generate (group, &k), GQ_OK);
  CHECK_EQ (gq_kx_respond (group, k.share, k.share_len, sshare, sizeof sshare,
                           &sl, s1, sizeof s1, &n1), GQ_OK);
  CHECK_EQ (gq_kx_complete (&k, sshare, sl, s2, sizeof s2, &n2), GQ_OK);
  CHECK (n1 == n2 && n1 > 0 && memcmp (s1, s2, n1) == 0);
  gq_kx_key_wipe (&k);
}

int
main (void)
{
  uint8_t key[32] = { 1 }, nonce[12] = { 2 }, pt[40] = "a message that is in two blocks!", ct[56],
    back[40], buf[16];
  gq_kx_key kx;
  size_t n;
  const uint16_t *l;
  int r;

#if defined (HAVE_X509) && !defined (GQ_X509_AWSLC)
  if (!gnutls_fips140_mode_enabled ())
    {
      /* Refused, and libgcrypt left as it was: the application can still
         start the default profile.  */
      CHECK_EQ (gq_crypto_start (GQ_CRYPTO_FIPS), GQ_ERR_UNSUPPORTED);
#ifdef GQ_CRYPTO_GCRYPT
      CHECK_EQ (gq_crypto_active_profile (), GQ_CRYPTO_NONE);
      CHECK_EQ (gq_random (buf, sizeof buf), GQ_ERR_NOT_STARTED);
#else
      /* AWS-LC needs no start: it runs, in the profile of its build, which
         for a FIPS build is the FIPS one whatever GnuTLS does.  */
      CHECK (gq_crypto_active_profile () != GQ_CRYPTO_NONE);
      CHECK_EQ (gq_random (buf, sizeof buf), GQ_OK);
#endif
      CHECK_EQ (gq_crypto_start (GQ_CRYPTO_DEFAULT), GQ_OK);
      CHECK (gq_policy_allows_suite (GQ_TLS_1_3,
                                     GQ_TLS_CHACHA20_POLY1305_SHA256)
             == !tst_fips ());
      if (tst_failures)
        return 1;
      fprintf (stderr, "test-fips: GnuTLS is not in FIPS mode\n");
      return getenv ("GQ_EXPECT_FIPS") ? 1 : 77;
    }
#endif

#ifdef GQ_CRYPTO_GCRYPT
  CHECK_EQ (gq_random (buf, sizeof buf), GQ_ERR_NOT_STARTED);
#endif
  r = gq_crypto_start (GQ_CRYPTO_FIPS);
  if (r != GQ_OK)
    {
      /* Refused for what it is, and not for another reason.  */
      CHECK_EQ (r, GQ_ERR_UNSUPPORTED);
      fprintf (stderr, "test-fips: the crypto library has no FIPS mode (%d)\n",
               r);
      return getenv ("GQ_EXPECT_FIPS") || tst_failures ? 1 : 77;
    }
  CHECK_EQ (gq_crypto_active_profile (), GQ_CRYPTO_FIPS);
  CHECK_EQ (gq_random (buf, sizeof buf), GQ_OK);

  /* Asking for the default profile of a library that is in FIPS mode gives
     the FIPS one: what runs is whatever the crypto library runs.  */
  CHECK_EQ (gq_crypto_start (GQ_CRYPTO_DEFAULT), GQ_OK);
  CHECK_EQ (gq_crypto_active_profile (), GQ_CRYPTO_FIPS);

  /* Policy: AES-GCM only, no X25519 (alone or in the hybrid), no Ed25519.  */
  CHECK (gq_policy_allows_suite (GQ_TLS_1_3, GQ_TLS_AES_128_GCM_SHA256));
  CHECK (gq_policy_allows_suite (GQ_TLS_1_3, GQ_TLS_AES_256_GCM_SHA384));
  CHECK (!gq_policy_allows_suite (GQ_TLS_1_3,
                                  GQ_TLS_CHACHA20_POLY1305_SHA256));
  CHECK (gq_policy_allows_suite (GQ_TLS_1_2,
                                 GQ_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256));
  CHECK (!gq_policy_allows_suite (GQ_TLS_1_2,
                                  GQ_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305));
  CHECK (!gq_policy_allows_suite (GQ_TLS_1_2,
                                  GQ_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305));
  CHECK (!gq_policy_allows_group (GQ_GROUP_X25519));
  CHECK (!gq_policy_allows_group (GQ_GROUP_X25519_MLKEM768));
  CHECK (gq_policy_allows_group (GQ_GROUP_SECP256R1));
  CHECK (gq_policy_allows_group (GQ_GROUP_SECP384R1));
  CHECK (gq_policy_allows_group (GQ_GROUP_SECP256R1_MLKEM768));
  CHECK (gq_policy_allows_group (GQ_GROUP_MLKEM768));
  CHECK (!gq_policy_allows_group_for (GQ_TLS_1_2, GQ_GROUP_X25519));
  CHECK (gq_policy_allows_group_for (GQ_TLS_1_2, GQ_GROUP_SECP256R1));
  CHECK (!gq_policy_allows_sigscheme (GQ_TLS_1_3, GQ_SIG_ED25519));
  CHECK (!gq_policy_allows_sigscheme (GQ_TLS_1_2, GQ_SIG_ED25519));
  CHECK (gq_policy_allows_sigscheme (GQ_TLS_1_3, GQ_SIG_ECDSA_SECP256R1_SHA256));
  CHECK (gq_policy_allows_sigscheme (GQ_TLS_1_3, GQ_SIG_MLDSA65));

  /* The defaults a connection offers are the same lists.  */
  l = gq_policy_default_suites (GQ_TLS_1_3, &n);
  CHECK (n > 0 && !listed (l, n, GQ_TLS_CHACHA20_POLY1305_SHA256));
  l = gq_policy_default_suites (GQ_TLS_1_2, &n);
  CHECK (n > 0 && !listed (l, n, GQ_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305));
  l = gq_policy_default_groups (&n);
  CHECK (n > 0 && !listed (l, n, GQ_GROUP_X25519)
         && !listed (l, n, GQ_GROUP_X25519_MLKEM768)
         && listed (l, n, GQ_GROUP_SECP256R1_MLKEM768));
  l = gq_policy_supported_groups (&n);
  CHECK (n > 0 && !listed (l, n, GQ_GROUP_X25519)
         && !listed (l, n, GQ_GROUP_X25519_MLKEM768));
  l = gq_policy_default_groups_for (GQ_TLS_1_2, &n);
  CHECK (n > 0 && !listed (l, n, GQ_GROUP_X25519));
  l = gq_policy_default_sigschemes (&n);
  CHECK (n > 0 && !listed (l, n, GQ_SIG_ED25519));
  l = gq_policy_default_sigschemes_for (GQ_TLS_1_2, &n);
  CHECK (n > 0 && !listed (l, n, GQ_SIG_ED25519));

  /* The primitives: AES-GCM with a nonce the caller supplies, which is how
     a record is protected, works in libgcrypt's FIPS mode; ChaCha does not
     and is said not to, and not as a failed tag.  */
  CHECK_EQ (gq_aead_seal (GQ_AEAD_AES_128_GCM, key, 16, nonce, "aad", 3,
                          pt, sizeof pt, ct, sizeof pt + GQ_AEAD_TAG_LEN),
            GQ_OK);
  CHECK_EQ (gq_aead_open (GQ_AEAD_AES_128_GCM, key, 16, nonce, "aad", 3,
                          ct, sizeof pt + GQ_AEAD_TAG_LEN, back, sizeof back),
            GQ_OK);
  CHECK (memcmp (pt, back, sizeof pt) == 0);
  ct[3] ^= 1;
  CHECK_EQ (gq_aead_open (GQ_AEAD_AES_128_GCM, key, 16, nonce, "aad", 3,
                          ct, sizeof pt + GQ_AEAD_TAG_LEN, back, sizeof back),
            GQ_ERR_CRYPTO);
  /* A known answer (the AES-128-GCM test case 2 of the GCM specification:
     zero key, nonce and block), so that it is the nonce given that is used
     and not another that merely opens its own.  */
  {
    static const uint8_t zero[16], want[32] = {
      0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92,
      0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2, 0xfe, 0x78,
      0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd,
      0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57, 0xbd, 0xdf
    };
    uint8_t z12[12] = { 0 }, got[32];

    CHECK_EQ (gq_aead_seal (GQ_AEAD_AES_128_GCM, zero, 16, z12, NULL, 0,
                            zero, 16, got, sizeof got), GQ_OK);
    CHECK (memcmp (got, want, sizeof want) == 0);
  }
  CHECK_EQ (gq_aead_seal (GQ_AEAD_AES_256_GCM, key, 32, nonce, "aad", 3,
                          pt, sizeof pt, ct, sizeof pt + GQ_AEAD_TAG_LEN),
            GQ_OK);
  CHECK_EQ (gq_aead_seal (GQ_AEAD_CHACHA20_POLY1305, key, 32, nonce, "aad", 3,
                          pt, sizeof pt, ct, sizeof pt + GQ_AEAD_TAG_LEN),
            GQ_ERR_UNSUPPORTED);
  CHECK_EQ (gq_aead_open (GQ_AEAD_CHACHA20_POLY1305, key, 32, nonce, "aad", 3,
                          ct, sizeof pt + GQ_AEAD_TAG_LEN, back, sizeof back),
            GQ_ERR_UNSUPPORTED);

  /* Key exchange: the groups libgcrypt's module allows complete, the others
     are refused before they get there.  */
  exchange (GQ_GROUP_SECP256R1);
  exchange (GQ_GROUP_SECP384R1);
  exchange (GQ_GROUP_SECP256R1_MLKEM768);
  exchange (GQ_GROUP_SECP384R1_MLKEM1024);
  exchange (GQ_GROUP_MLKEM768);
  CHECK_EQ (gq_kx_generate (GQ_GROUP_X25519, &kx), GQ_ERR_UNSUPPORTED);
  CHECK_EQ (gq_kx_generate (GQ_GROUP_X25519_MLKEM768, &kx),
            GQ_ERR_UNSUPPORTED);

  /* Signatures: ML-DSA is libgcrypt's and stays; Ed25519 is not offered.
     (Without an X.509 backend there are no signatures at all.)  */
#ifdef HAVE_X509
  CHECK (gq_sigscheme_available (GQ_SIG_MLDSA65));
#endif
  CHECK (!gq_sigscheme_available (GQ_SIG_ED25519));

  return tst_failures ? 1 : 0;
}
