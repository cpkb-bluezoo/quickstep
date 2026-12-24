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
#include <quickstep/crypto.h>

#include "tst-util.h"
#include "tst-rndstats.h"

/* RFC 5869 appendix A.1.  */
static void
test_hkdf_rfc5869 (void)
{
  uint8_t ikm[22], salt[13], info[10], prk[32], okm[42];
  size_t nikm = tst_unhex ("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", ikm, sizeof ikm);
  size_t nsalt = tst_unhex ("000102030405060708090a0b0c", salt, sizeof salt);
  size_t ninfo = tst_unhex ("f0f1f2f3f4f5f6f7f8f9", info, sizeof info);

  CHECK_EQ (gq_hkdf_extract (GQ_HASH_SHA256, salt, nsalt, ikm, nikm,
                             prk, sizeof prk), GQ_OK);
  CHECK (tst_eq_hex (prk, sizeof prk,
    "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"));
  CHECK_EQ (gq_hkdf_expand (GQ_HASH_SHA256, prk, sizeof prk, info, ninfo,
                            okm, sizeof okm), GQ_OK);
  CHECK (tst_eq_hex (okm, sizeof okm,
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    "34007208d5b887185865"));

  /* Bounds.  */
  CHECK_EQ (gq_hkdf_expand (GQ_HASH_SHA256, prk, sizeof prk, info, ninfo,
                            okm, 255 * 32 + 1),
            GQ_ERR_INVAL);
}

/* RFC 9001 appendix A.2 and A.5: header protection masks.  */
static void
test_hp_masks (void)
{
  uint8_t hp[32], sample[16], mask[5];

  tst_unhex ("9f50449e04a0e810283a1e9933adedd2", hp, sizeof hp);
  tst_unhex ("d1b1c98dd7689fb8ec11d242b123dc9b", sample, sizeof sample);
  CHECK_EQ (gq_hp_mask (GQ_AEAD_AES_128_GCM, hp, 16, sample, mask), GQ_OK);
  CHECK (tst_eq_hex (mask, 5, "437b9aec36"));

  tst_unhex ("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4",
             hp, sizeof hp);
  tst_unhex ("5e5cd55c41f69080575d7999c25a5bfb", sample, sizeof sample);
  if (tst_fips ())
    CHECK_EQ (gq_hp_mask (GQ_AEAD_CHACHA20_POLY1305, hp, 32, sample, mask),
              GQ_ERR_UNSUPPORTED);
  else
    {
      CHECK_EQ (gq_hp_mask (GQ_AEAD_CHACHA20_POLY1305, hp, 32, sample, mask),
                GQ_OK);
      CHECK (tst_eq_hex (mask, 5, "aefefe7d03"));
    }
}

static void
test_aead (enum gq_aead alg)
{
  uint8_t key[32], nonce[12], aad[13], pt[100], ct[100 + 16], back[100];
  size_t kl = gq_aead_key_size (alg);
  size_t i;

  CHECK (kl == 16 || kl == 32);
  for (i = 0; i < sizeof key; i++)
    key[i] = (uint8_t) i;
  for (i = 0; i < sizeof nonce; i++)
    nonce[i] = (uint8_t) (0xa0 + i);
  for (i = 0; i < sizeof aad; i++)
    aad[i] = (uint8_t) (0x40 + i);
  for (i = 0; i < sizeof pt; i++)
    pt[i] = (uint8_t) (i * 7);

  CHECK_EQ (gq_aead_seal (alg, key, kl, nonce, aad, sizeof aad, pt,
                          sizeof pt, ct, sizeof ct), GQ_OK);
  CHECK (memcmp (ct, pt, sizeof pt) != 0);
  CHECK_EQ (gq_aead_open (alg, key, kl, nonce, aad, sizeof aad, ct,
                          sizeof ct, back, sizeof back), GQ_OK);
  CHECK (memcmp (back, pt, sizeof pt) == 0);

  /* In place.  */
  memcpy (back, pt, sizeof pt);
  CHECK_EQ (gq_aead_seal (alg, key, kl, nonce, aad, sizeof aad, back,
                          sizeof pt, ct, sizeof ct), GQ_OK);

  /* Any single-bit flip in ciphertext, tag or AAD must be rejected and
     must not leak plaintext.  */
  ct[3] ^= 1;
  memset (back, 0x55, sizeof back);
  CHECK_EQ (gq_aead_open (alg, key, kl, nonce, aad, sizeof aad, ct,
                          sizeof ct, back, sizeof back), GQ_ERR_CRYPTO);
  for (i = 0; i < sizeof back; i++)
    CHECK (back[i] == 0);
  ct[3] ^= 1;
  ct[sizeof ct - 1] ^= 0x80;
  CHECK_EQ (gq_aead_open (alg, key, kl, nonce, aad, sizeof aad, ct,
                          sizeof ct, back, sizeof back), GQ_ERR_CRYPTO);
  ct[sizeof ct - 1] ^= 0x80;
  aad[0] ^= 1;
  CHECK_EQ (gq_aead_open (alg, key, kl, nonce, aad, sizeof aad, ct,
                          sizeof ct, back, sizeof back), GQ_ERR_CRYPTO);
  aad[0] ^= 1;

  /* The same in place, as packets are opened: a forgery leaves no
     plaintext in the buffer it would have been written to.  */
  {
    uint8_t buf[100 + 16];

    memcpy (buf, pt, sizeof pt);
    CHECK_EQ (gq_aead_seal (alg, key, kl, nonce, aad, sizeof aad, buf,
                            sizeof pt, buf, sizeof buf), GQ_OK);
    CHECK (memcmp (buf, pt, sizeof pt) != 0);
    buf[sizeof buf - 3] ^= 0x10;		/* The tag.  */
    CHECK_EQ (gq_aead_open (alg, key, kl, nonce, aad, sizeof aad, buf,
                            sizeof buf, buf, sizeof pt), GQ_ERR_CRYPTO);
    for (i = 0; i < sizeof pt; i++)
      CHECK (buf[i] == 0);
    buf[sizeof buf - 3] ^= 0x10;
    memcpy (buf, pt, sizeof pt);
    CHECK_EQ (gq_aead_seal (alg, key, kl, nonce, aad, sizeof aad, buf,
                            sizeof pt, buf, sizeof buf), GQ_OK);
    CHECK_EQ (gq_aead_open (alg, key, kl, nonce, aad, sizeof aad, buf,
                            sizeof buf, buf, sizeof pt), GQ_OK);
    CHECK (memcmp (buf, pt, sizeof pt) == 0);
  }

  /* Empty plaintext, no AAD: tag only.  */
  CHECK_EQ (gq_aead_seal (alg, key, kl, nonce, NULL, 0, NULL, 0, ct, 16),
            GQ_OK);
  CHECK_EQ (gq_aead_open (alg, key, kl, nonce, NULL, 0, ct, 16, back, 0),
            GQ_OK);

  /* Wrong key size and short input.  */
  CHECK_EQ (gq_aead_seal (alg, key, kl - 1, nonce, NULL, 0, pt, 1, ct, 17),
            GQ_ERR_INVAL);
  CHECK_EQ (gq_aead_open (alg, key, kl, nonce, NULL, 0, ct, 15, back, 0),
            GQ_ERR_CRYPTO);
}

/* RFC 4231 test case 1: the SHA-384 key schedule has no RFC 8448 trace,
   so pin down its HMAC here.  */
static void
test_hmac_rfc4231 (void)
{
  uint8_t key[20], out[48];

  memset (key, 0x0b, sizeof key);
  CHECK_EQ (gq_hmac (GQ_HASH_SHA256, key, sizeof key, "Hi There", 8, out, 32),
            GQ_OK);
  CHECK (tst_eq_hex (out, 32,
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
  CHECK_EQ (gq_hmac (GQ_HASH_SHA384, key, sizeof key, "Hi There", 8, out, 48),
            GQ_OK);
  CHECK (tst_eq_hex (out, 48,
    "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c"
    "faea9ea9076ede7f4af152e8b2fa9cb6"));
}

/* RFC 6234 section 8.4: the short SHA-512 test messages.  */
static void
test_sha512_rfc6234 (void)
{
  uint8_t out[64];
  const char *two_blocks =
    "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
    "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";

  CHECK_EQ (gq_sha512 ("", 0, out), GQ_OK);
  CHECK (tst_eq_hex (out, 64,
    "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
    "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"));
  CHECK_EQ (gq_sha512 (NULL, 0, out), GQ_OK);
  CHECK (tst_eq_hex (out, 64,
    "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
    "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"));
  CHECK_EQ (gq_sha512 ("abc", 3, out), GQ_OK);
  CHECK (tst_eq_hex (out, 64,
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
    "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"));
  CHECK_EQ (gq_sha512 (two_blocks, strlen (two_blocks), out), GQ_OK);
  CHECK (tst_eq_hex (out, 64,
    "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
    "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"));

  CHECK_EQ (gq_sha512 ("abc", 3, NULL), GQ_ERR_INVAL);
  CHECK_EQ (gq_sha512 (NULL, 3, out), GQ_ERR_INVAL);
}

/* RFC 4493 section 4: the four AES-128-CMAC examples (an empty message, a
   partial block, a whole block, and more than one block).  */
static void
test_cmac_rfc4493 (void)
{
  static const char *const msg =
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710";
  static const struct { size_t len; const char *tag; } ex[] = {
    {  0, "bb1d6929e95937287fa37d129b756746" },
    { 16, "070a16b46b4d4144f79bdd9dd04a287c" },
    { 40, "dfa66747de9ae63030ca32611497c827" },
    { 64, "51f0bebf7e3b9d92fc49741779363cfe" }
  };
  uint8_t key[16], m[64], out[16];
  size_t i;

  tst_unhex ("2b7e151628aed2a6abf7158809cf4f3c", key, sizeof key);
  tst_unhex (msg, m, sizeof m);
  for (i = 0; i < sizeof ex / sizeof ex[0]; i++)
    {
      memset (out, 0, sizeof out);
      CHECK_EQ (gq_cmac_aes128 (key, m, ex[i].len, out), GQ_OK);
      CHECK (tst_eq_hex (out, sizeof out, ex[i].tag));
    }
  CHECK_EQ (gq_cmac_aes128 (key, NULL, 0, out), GQ_OK);
  CHECK (tst_eq_hex (out, sizeof out, ex[0].tag));

  CHECK_EQ (gq_cmac_aes128 (key, m, 16, NULL), GQ_ERR_INVAL);
  CHECK_EQ (gq_cmac_aes128 (NULL, m, 16, out), GQ_ERR_INVAL);
  CHECK_EQ (gq_cmac_aes128 (key, NULL, 16, out), GQ_ERR_INVAL);
}

static void
test_misc (void)
{
  uint8_t a[16], b[16], h[32];

  CHECK_EQ (gq_random (a, sizeof a), GQ_OK);
  CHECK_EQ (gq_random (b, sizeof b), GQ_OK);
  CHECK (memcmp (a, b, sizeof a) != 0);
  /* The same for keys that are kept.  */
  CHECK_EQ (gq_random_key (a, sizeof a), GQ_OK);
  CHECK_EQ (gq_random_key (b, sizeof b), GQ_OK);
  CHECK (memcmp (a, b, sizeof a) != 0);
  CHECK_EQ (gq_random_key (a, 0), GQ_OK);
  CHECK (gq_ct_equal (a, a, sizeof a));
  CHECK (!gq_ct_equal (a, b, sizeof a));

  /* SHA-256 of "abc" (FIPS 180-4).  */
  CHECK_EQ (gq_hash_compute (GQ_HASH_SHA256, "abc", 3, h, 32), GQ_OK);
  CHECK (tst_eq_hex (h, 32,
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
  CHECK_EQ (gq_hash_compute (GQ_HASH_SHA256, "abc", 3, h, 31), GQ_ERR_INVAL);
  CHECK_EQ (gq_hash_compute ((enum gq_hash) 99, "abc", 3, h, 32),
            GQ_ERR_UNSUPPORTED);
  CHECK_EQ (gq_aead_seal ((enum gq_aead) 99, a, 16, a, NULL, 0, NULL, 0,
                          b, 16), GQ_ERR_UNSUPPORTED);
}

/* HMAC and HKDF are done for every step of a handshake, and a handshake
   did dozens: each opened a libgcrypt MAC context, and with libgcrypt's own
   generator every open polls for entropy, a few microseconds that made the
   key schedule a large part of a handshake.  libgcrypt can do an HMAC in one
   call that opens its context without the poll.  So none of them polls.  */
static void
test_no_entropy_poll_per_hmac (void)
{
  uint8_t key[48], salt[16], out[48], prk[48], okm[200];
  unsigned long before, after;
  enum gq_hash algs[2] = { GQ_HASH_SHA256, GQ_HASH_SHA384 };
  int a, i;

  tst_catch_gcrypt_log ();
  memset (key, 0x0b, sizeof key);
  memset (salt, 0x5c, sizeof salt);
  CHECK_EQ (gq_hmac (GQ_HASH_SHA256, key, 32, "abc", 3, out, 32), GQ_OK);
  if (!tst_rnd_stat ("polls=", 1, &before))
    {
      fprintf (stderr, "note: no random statistics are kept here (libgcrypt "
               "in FIPS mode or with another generator, or another crypto "
               "backend); skipped\n");
      return;
    }
  for (a = 0; a < 2; a++)
    {
      size_t hl = gq_hash_size (algs[a]);

      for (i = 0; i < 100; i++)
        {
          CHECK_EQ (gq_hmac (algs[a], key, hl, "abc", 3, out, hl), GQ_OK);
          CHECK_EQ (gq_hkdf_extract (algs[a], salt, sizeof salt, key, hl, prk,
                                     hl), GQ_OK);
          CHECK_EQ (gq_hkdf_extract (algs[a], NULL, 0, key, hl, prk, hl),
                    GQ_OK);
          /* A few blocks, and none.  */
          CHECK_EQ (gq_hkdf_expand (algs[a], prk, hl, "info", 4, okm, 150),
                    GQ_OK);
          CHECK_EQ (gq_hkdf_expand (algs[a], prk, hl, NULL, 0, okm, 0),
                    GQ_OK);
          CHECK_EQ (gq_hkdf_expand_label (algs[a], prk, hl, "key", NULL, 0,
                                          okm, 16), GQ_OK);
          CHECK_EQ (gq_hkdf_expand_label (algs[a], prk, hl, "derived", okm,
                                          hl, out, hl), GQ_OK);
        }
    }
  CHECK (tst_rnd_stat ("polls=", 1, &after));
  CHECK_EQ (after, before);
}

int
main (void)
{
  CHECK_EQ (gq_crypto_start (GQ_CRYPTO_DEFAULT), GQ_OK);
  test_hkdf_rfc5869 ();
  test_hp_masks ();
  test_hmac_rfc4231 ();
  test_sha512_rfc6234 ();
  test_cmac_rfc4493 ();
  test_aead (GQ_AEAD_AES_128_GCM);
  test_aead (GQ_AEAD_AES_256_GCM);
  if (!tst_fips ())		/* test-fips checks that it is refused.  */
    test_aead (GQ_AEAD_CHACHA20_POLY1305);
  test_misc ();
  test_no_entropy_poll_per_hmac ();
  TST_DONE ();
}
