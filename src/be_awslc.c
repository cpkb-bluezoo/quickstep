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

/* The AWS-LC backend (backend.h): hashes, MACs, AEAD, header protection,
   key exchange, ML-KEM and random numbers.  Certificates, keys and
   signatures, ML-DSA among them, are be_awslc_x509.c.

   AWS-LC starts itself, safely from any number of threads, the first time it
   is used, so there is no start for an application to make and no race for
   the library to guard against: gqb_ready is always true.  What an
   application chooses is the build of AWS-LC it links, and the FIPS profile
   is the FIPS build of it, which gqb_start checks for.

   ML-DSA's internal functions (the ML-DSA group of backend.h) are made from
   what AWS-LC does have, as set out before them below.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/aead.h>
#include <openssl/aes.h>
#include <openssl/bn.h>
#include <openssl/chacha.h>
#include <openssl/cmac.h>
#include <openssl/crypto.h>
#include <openssl/curve25519.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/ecdh.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/nid.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <quickstep/status.h>
#include <quickstep/crypto.h>

#include "backend.h"

/* ------------------------------------------------------------------ */
/* The library                                                        */
/* ------------------------------------------------------------------ */

int
gqb_ready (void)
{
  return GQ_OK;
}

int
gqb_fips (void)
{
  return FIPS_mode () != 0;
}

/* The FIPS profile is the FIPS build of AWS-LC.  A build that is not it
   cannot be put into FIPS mode, so asking for the profile of it is refused,
   and nothing is changed.  */
int
gqb_start (int fips)
{
  CRYPTO_library_init ();
  return fips && !FIPS_mode () ? GQ_ERR_UNSUPPORTED : GQ_OK;
}

/* AWS-LC has the one source of random numbers, seeded and reseeded by
   itself, so there is no stronger level to ask for when the bytes are for a
   key that is kept.  */
int
gqb_random (void *buf, size_t len, int key)
{
  (void) key;
  return len == 0 || RAND_bytes (buf, len) == 1 ? GQ_OK : GQ_ERR_CRYPTO;
}

/* ------------------------------------------------------------------ */
/* Hashes and MACs                                                    */
/* ------------------------------------------------------------------ */

static const uint8_t no_bytes[1];

static const EVP_MD *
hash_md (enum gq_hash alg)
{
  return alg == GQ_HASH_SHA256 ? EVP_sha256 ()
       : alg == GQ_HASH_SHA384 ? EVP_sha384 () : NULL;
}

int
gqb_hash (enum gq_hash alg, const void *data, size_t len, uint8_t *out)
{
  if (data == NULL)
    data = no_bytes;
  if (alg == GQ_HASH_SHA256)
    SHA256 (data, len, out);
  else if (alg == GQ_HASH_SHA384)
    SHA384 (data, len, out);
  else
    return GQ_ERR_UNSUPPORTED;
  return GQ_OK;
}

int
gqb_sha512 (const void *data, size_t len, uint8_t out[64])
{
  SHA512 (data ? data : no_bytes, len, out);
  return GQ_OK;
}

/* HMAC under KEY of the PARTS, with the context on the stack: nothing is
   allocated and nothing is left behind.  */
int
gqb_hmac (enum gq_hash alg, const void *key, size_t keylen,
          const struct gqb_part *parts, int nparts, uint8_t *out)
{
  const EVP_MD *md = hash_md (alg);
  HMAC_CTX ctx;
  unsigned int n = 0;
  int i, ok;

  if (md == NULL)
    return GQ_ERR_UNSUPPORTED;
  if (nparts < 0)
    return GQ_ERR_INVAL;
  HMAC_CTX_init (&ctx);
  ok = HMAC_Init_ex (&ctx, key ? key : no_bytes, keylen, md, NULL);
  for (i = 0; ok && i < nparts; i++)
    if (parts[i].len > 0)
      ok = HMAC_Update (&ctx, parts[i].data, parts[i].len);
  ok = ok && HMAC_Final (&ctx, out, &n) && n == gq_hash_size (alg);
  HMAC_CTX_cleanup (&ctx);
  return ok ? GQ_OK : GQ_ERR_CRYPTO;
}

int
gqb_cmac_aes128 (const uint8_t key[16], const void *data, size_t len,
                 uint8_t out[16])
{
  CMAC_CTX *c = CMAC_CTX_new ();
  size_t n = 0;
  int ok;

  if (c == NULL)
    return GQ_ERR_NOMEM;
  ok = CMAC_Init (c, key, 16, EVP_aes_128_cbc (), NULL)
       && (len == 0 || CMAC_Update (c, data, len))
       && CMAC_Final (c, out, &n) && n == 16;
  CMAC_CTX_free (c);
  return ok ? GQ_OK : GQ_ERR_CRYPTO;
}

int
gqb_aes128_ecb (const uint8_t key[16], const uint8_t block[16],
                uint8_t out[16], int decrypt)
{
  AES_KEY k;
  int bad = decrypt ? AES_set_decrypt_key (key, 128, &k)
                    : AES_set_encrypt_key (key, 128, &k);

  if (bad)
    return GQ_ERR_CRYPTO;
  if (decrypt)
    AES_decrypt (block, out, &k);
  else
    AES_encrypt (block, out, &k);
  gq_wipe (&k, sizeof k);
  return GQ_OK;
}

/* ------------------------------------------------------------------ */
/* Incremental hash                                                   */
/* ------------------------------------------------------------------ */

/* SHA-256 and SHA-384 are run through their own contexts, which are plain
   structures: copying one is an assignment, and reading the digest of what
   has been written is done on a copy, with nothing allocated.  */
struct gqb_md
{
  enum gq_hash alg;
  union
  {
    SHA256_CTX s256;
    SHA512_CTX s512;		/* SHA-384 is SHA-512's state.  */
  } u;
};

static void
md_init (gqb_md *m)
{
  if (m->alg == GQ_HASH_SHA256)
    SHA256_Init (&m->u.s256);
  else
    SHA384_Init (&m->u.s512);
}

gqb_md *
gqb_md_new (enum gq_hash alg)
{
  gqb_md *m;

  if (alg != GQ_HASH_SHA256 && alg != GQ_HASH_SHA384)
    return NULL;
  m = calloc (1, sizeof *m);
  if (m == NULL)
    return NULL;
  m->alg = alg;
  md_init (m);
  return m;
}

gqb_md *
gqb_md_copy (const gqb_md *m)
{
  gqb_md *c = malloc (sizeof *c);

  if (c != NULL)
    *c = *m;
  return c;
}

void
gqb_md_write (gqb_md *m, const void *data, size_t len)
{
  if (len == 0)
    return;
  if (m->alg == GQ_HASH_SHA256)
    SHA256_Update (&m->u.s256, data, len);
  else
    SHA384_Update (&m->u.s512, data, len);
}

int
gqb_md_peek (const gqb_md *m, uint8_t *out)
{
  gqb_md c = *m;

  if (m->alg == GQ_HASH_SHA256)
    SHA256_Final (out, &c.u.s256);
  else
    SHA384_Final (out, &c.u.s512);
  return GQ_OK;
}

void
gqb_md_reset (gqb_md *m)
{
  md_init (m);
}

void
gqb_md_free (gqb_md *m)
{
  free (m);
}

/* ------------------------------------------------------------------ */
/* AEAD and header protection                                         */
/* ------------------------------------------------------------------ */

struct gqb_aead
{
  EVP_AEAD_CTX ctx;
};

struct gqb_hp
{
  enum gq_aead alg;
  AES_KEY aes;			/* The AES suites.  */
  uint8_t chacha_key[32];	/* ChaCha20-Poly1305's.  */
};

static const EVP_AEAD *
aead_of (enum gq_aead alg)
{
  switch (alg)
    {
    case GQ_AEAD_AES_128_GCM:       return EVP_aead_aes_128_gcm ();
    case GQ_AEAD_AES_256_GCM:       return EVP_aead_aes_256_gcm ();
    case GQ_AEAD_CHACHA20_POLY1305: return EVP_aead_chacha20_poly1305 ();
    default:                        return NULL;
    }
}

gqb_aead *
gqb_aead_new (enum gq_aead alg, const uint8_t *key, size_t keylen)
{
  const EVP_AEAD *e = aead_of (alg);
  gqb_aead *a;

  if (e == NULL)
    return NULL;
  a = calloc (1, sizeof *a);
  if (a == NULL)
    return NULL;
  EVP_AEAD_CTX_zero (&a->ctx);
  if (!EVP_AEAD_CTX_init (&a->ctx, e, key, keylen, GQ_AEAD_TAG_LEN, NULL))
    {
      free (a);
      return NULL;
    }
  return a;
}

void
gqb_aead_free (gqb_aead *a)
{
  if (a == NULL)
    return;
  EVP_AEAD_CTX_cleanup (&a->ctx);
  free (a);
}

int
gqb_aead_seal (gqb_aead *a, const uint8_t *nonce, const void *aad,
               size_t aadlen, const void *pt, size_t ptlen, uint8_t *out)
{
  size_t n = 0;

  if (!EVP_AEAD_CTX_seal (&a->ctx, out, &n, ptlen + GQ_AEAD_TAG_LEN, nonce,
                          GQ_AEAD_NONCE_LEN, pt ? pt : no_bytes, ptlen,
                          aad ? aad : no_bytes, aadlen)
      || n != ptlen + GQ_AEAD_TAG_LEN)
    return GQ_ERR_CRYPTO;
  return GQ_OK;
}

int
gqb_aead_open (gqb_aead *a, const uint8_t *nonce, const void *aad,
               size_t aadlen, const void *ct, size_t ctlen, uint8_t *out)
{
  size_t ptlen = ctlen - GQ_AEAD_TAG_LEN, n = 0;
  uint8_t none;

  if (!EVP_AEAD_CTX_open (&a->ctx, ptlen ? out : &none, &n, ptlen, nonce,
                          GQ_AEAD_NONCE_LEN, ct, ctlen,
                          aad ? aad : no_bytes, aadlen)
      || n != ptlen)
    return GQ_ERR_CRYPTO;
  return GQ_OK;
}

/* The header protection mask is AES in ECB mode for one block, or the
   ChaCha20 block function (RFC 9001 section 5.4.3).  */
gqb_hp *
gqb_hp_new (enum gq_aead alg, const uint8_t *hp_key, size_t keylen)
{
  gqb_hp *h;

  if (alg != GQ_AEAD_AES_128_GCM && alg != GQ_AEAD_AES_256_GCM
      && alg != GQ_AEAD_CHACHA20_POLY1305)
    return NULL;
  h = calloc (1, sizeof *h);
  if (h == NULL)
    return NULL;
  h->alg = alg;
  if (alg == GQ_AEAD_CHACHA20_POLY1305)
    {
      if (keylen != sizeof h->chacha_key)
        goto bad;
      memcpy (h->chacha_key, hp_key, keylen);
    }
  else if ((keylen != 16 && keylen != 32)
           || AES_set_encrypt_key (hp_key, (unsigned) (keylen * 8), &h->aes))
    goto bad;
  return h;

bad:
  gq_wipe (h, sizeof *h);
  free (h);
  return NULL;
}

void
gqb_hp_free (gqb_hp *h)
{
  if (h == NULL)
    return;
  gq_wipe (h, sizeof *h);
  free (h);
}

int
gqb_hp_mask (gqb_hp *h, const uint8_t sample[GQ_HP_SAMPLE_LEN],
             uint8_t mask[GQ_HP_MASK_LEN])
{
  if (h->alg == GQ_AEAD_CHACHA20_POLY1305)
    {
      /* The counter is the first four bytes of the sample, little endian,
         and the nonce the other twelve; the mask is that block's keystream
         applied to zeros.  */
      static const uint8_t zeros[GQ_HP_MASK_LEN];
      uint32_t counter = (uint32_t) sample[0] | (uint32_t) sample[1] << 8
                         | (uint32_t) sample[2] << 16
                         | (uint32_t) sample[3] << 24;

      CRYPTO_chacha_20 (mask, zeros, GQ_HP_MASK_LEN, h->chacha_key,
                        sample + 4, counter);
    }
  else
    {
      uint8_t block[16];

      AES_encrypt (sample, block, &h->aes);
      memcpy (mask, block, GQ_HP_MASK_LEN);
      gq_wipe (block, sizeof block);
    }
  return GQ_OK;
}

/* ------------------------------------------------------------------ */
/* Key exchange                                                       */
/* ------------------------------------------------------------------ */

static int
curve_nid (enum gqb_curve c)
{
  return c == GQB_CURVE_P256 ? NID_X9_62_prime256v1
       : c == GQB_CURVE_P384 ? NID_secp384r1 : 0;
}

/* The public key (an uncompressed point) and the scalar of a NIST curve, in
   bytes; the shared secret is as long as the scalar.  */
static size_t
nist_pub (enum gqb_curve c)
{
  return c == GQB_CURVE_P256 ? 65 : 97;
}

static size_t
nist_sec (enum gqb_curve c)
{
  return c == GQB_CURVE_P256 ? 32 : 48;
}

/* A new key pair of the NIST curve C, the key itself into *KEY.  */
static int
nist_generate (enum gqb_curve c, EC_KEY **key, uint8_t *pub)
{
  EC_KEY *k = EC_KEY_new_by_curve_name (curve_nid (c));

  *key = NULL;
  if (k == NULL)
    return GQ_ERR_NOMEM;
  if (!EC_KEY_generate_key (k)
      || EC_POINT_point2oct (EC_KEY_get0_group (k), EC_KEY_get0_public_key (k),
                             POINT_CONVERSION_UNCOMPRESSED, pub, nist_pub (c),
                             NULL) != nist_pub (c))
    {
      EC_KEY_free (k);
      return GQ_ERR_CRYPTO;
    }
  *key = k;
  return GQ_OK;
}

/* The shared secret of KEY and the point PEER, which is checked to be one
   of the curve as it is read.  */
static int
nist_shared (enum gqb_curve c, const EC_KEY *key, const uint8_t *peer,
             uint8_t *shared)
{
  const EC_GROUP *g = EC_KEY_get0_group (key);
  EC_POINT *p = EC_POINT_new (g);
  int ok;

  if (p == NULL)
    return GQ_ERR_NOMEM;
  ok = peer[0] == 0x04
       && EC_POINT_oct2point (g, p, peer, nist_pub (c), NULL)
       && ECDH_compute_key (shared, nist_sec (c), p, key, NULL)
          == (int) nist_sec (c);
  EC_POINT_free (p);
  return ok ? GQ_OK : GQ_ERR_CRYPTO;
}

int
gqb_ec_keypair (enum gqb_curve c, uint8_t *pub, uint8_t *sec)
{
  EC_KEY *k;
  int r;

  if (c == GQB_CURVE_X25519)
    {
      X25519_keypair (pub, sec);
      return GQ_OK;
    }
  if (curve_nid (c) == 0)
    return GQ_ERR_UNSUPPORTED;
  r = nist_generate (c, &k, pub);
  if (r != GQ_OK)
    return r;
  if (!BN_bn2bin_padded (sec, nist_sec (c), EC_KEY_get0_private_key (k)))
    r = GQ_ERR_CRYPTO;
  EC_KEY_free (k);
  return r;
}

int
gqb_ec_encap (enum gqb_curve c, const uint8_t *peer, uint8_t *pub,
              uint8_t *shared)
{
  EC_KEY *k;
  int r;

  if (c == GQB_CURVE_X25519)
    {
      uint8_t sec[32];

      X25519_keypair (pub, sec);
      /* An all-zero result, which X25519 reports as a failure, is
         written all the same, and rejected by the caller.  */
      (void) X25519 (shared, sec, peer);
      gq_wipe (sec, sizeof sec);
      return GQ_OK;
    }
  if (curve_nid (c) == 0)
    return GQ_ERR_UNSUPPORTED;
  r = nist_generate (c, &k, pub);
  if (r != GQ_OK)
    return r;
  r = nist_shared (c, k, peer, shared);
  EC_KEY_free (k);
  return r;
}

int
gqb_ec_decap (enum gqb_curve c, const uint8_t *sec, const uint8_t *peer,
              uint8_t *shared)
{
  EC_KEY *k;
  BIGNUM *d;
  int r;

  if (c == GQB_CURVE_X25519)
    {
      (void) X25519 (shared, sec, peer);
      return GQ_OK;
    }
  if (curve_nid (c) == 0)
    return GQ_ERR_UNSUPPORTED;
  k = EC_KEY_new_by_curve_name (curve_nid (c));
  d = BN_bin2bn (sec, nist_sec (c), NULL);
  if (k == NULL || d == NULL)
    r = GQ_ERR_NOMEM;
  else if (!EC_KEY_set_private_key (k, d))
    r = GQ_ERR_CRYPTO;
  else
    r = nist_shared (c, k, peer, shared);
  BN_clear_free (d);
  EC_KEY_free (k);
  return r;
}

int
gqb_ec_point_ok (enum gqb_curve c, const uint8_t *q)
{
  EC_GROUP *g;
  EC_POINT *p;
  int ok;

  if (c == GQB_CURVE_X25519)
    return 1;
  if (curve_nid (c) == 0 || q[0] != 0x04)
    return 0;
  g = EC_GROUP_new_by_curve_name (curve_nid (c));
  p = g ? EC_POINT_new (g) : NULL;
  /* Reading a point checks that both coordinates are less than the prime
     and that the point is on the curve.  */
  ok = p != NULL && EC_POINT_oct2point (g, p, q, nist_pub (c), NULL);
  EC_POINT_free (p);
  EC_GROUP_free (g);
  return ok;
}

/* ------------------------------------------------------------------ */
/* ML-KEM                                                             */
/* ------------------------------------------------------------------ */

struct kem
{
  int nid;
  size_t ek, dk, ct;
};

static const struct kem *
kem_of (enum gqb_kem k)
{
  static const struct kem k512 = { NID_MLKEM512, GQB_MLKEM512_EK,
                                   GQB_MLKEM512_DK, GQB_MLKEM512_CT };
  static const struct kem k768 = { NID_MLKEM768, GQB_MLKEM768_EK,
                                   GQB_MLKEM768_DK, GQB_MLKEM768_CT };
  static const struct kem k1024 = { NID_MLKEM1024, GQB_MLKEM1024_EK,
                                    GQB_MLKEM1024_DK, GQB_MLKEM1024_CT };

  return k == GQB_MLKEM512 ? &k512 : k == GQB_MLKEM768 ? &k768
         : k == GQB_MLKEM1024 ? &k1024 : NULL;
}

int
gqb_kem_keypair (enum gqb_kem kid, uint8_t *ek, uint8_t *dk)
{
  const struct kem *k = kem_of (kid);
  EVP_PKEY_CTX *c;
  EVP_PKEY *key = NULL;
  size_t ekl = k ? k->ek : 0, dkl = k ? k->dk : 0;
  int ok;

  if (k == NULL)
    return GQ_ERR_UNSUPPORTED;
  c = EVP_PKEY_CTX_new_id (EVP_PKEY_KEM, NULL);
  if (c == NULL)
    return GQ_ERR_NOMEM;
  ok = EVP_PKEY_CTX_kem_set_params (c, k->nid) && EVP_PKEY_keygen_init (c)
       && EVP_PKEY_keygen (c, &key)
       && EVP_PKEY_get_raw_public_key (key, ek, &ekl) && ekl == k->ek
       && EVP_PKEY_get_raw_private_key (key, dk, &dkl) && dkl == k->dk;
  EVP_PKEY_free (key);
  EVP_PKEY_CTX_free (c);
  return ok ? GQ_OK : GQ_ERR_CRYPTO;
}

int
gqb_kem_encap (enum gqb_kem kid, const uint8_t *ek, uint8_t *ct, uint8_t *ss)
{
  const struct kem *k = kem_of (kid);
  EVP_PKEY *key;
  EVP_PKEY_CTX *c;
  size_t ctl, ssl = GQB_MLKEM_SS;
  int ok;

  if (k == NULL)
    return GQ_ERR_UNSUPPORTED;
  ctl = k->ct;
  key = EVP_PKEY_kem_new_raw_public_key (k->nid, ek, k->ek);
  c = key ? EVP_PKEY_CTX_new (key, NULL) : NULL;
  ok = c && EVP_PKEY_encapsulate (c, ct, &ctl, ss, &ssl) && ctl == k->ct
       && ssl == GQB_MLKEM_SS;
  EVP_PKEY_CTX_free (c);
  EVP_PKEY_free (key);
  return ok ? GQ_OK : GQ_ERR_CRYPTO;
}

int
gqb_kem_decap (enum gqb_kem kid, const uint8_t *dk, const uint8_t *ct,
               uint8_t *ss)
{
  const struct kem *k = kem_of (kid);
  EVP_PKEY *key;
  EVP_PKEY_CTX *c;
  size_t ssl = GQB_MLKEM_SS;
  int ok;

  if (k == NULL)
    return GQ_ERR_UNSUPPORTED;
  key = EVP_PKEY_kem_new_raw_secret_key (k->nid, dk, k->dk);
  c = key ? EVP_PKEY_CTX_new (key, NULL) : NULL;
  ok = c && EVP_PKEY_decapsulate (c, ss, &ssl, ct, k->ct)
       && ssl == GQB_MLKEM_SS;
  EVP_PKEY_CTX_free (c);
  EVP_PKEY_free (key);
  return ok ? GQ_OK : GQ_ERR_CRYPTO;
}

/* ------------------------------------------------------------------ */
/* ML-DSA                                                             */
/* ------------------------------------------------------------------ */

/* The functions of FIPS 204 that backend.h names are internal ones (the
   caller has formed M', and gives the randomness), which AWS-LC's public
   interface does not have.  It has what they are made of:

   KeyGen_internal is a private key made from a seed; the key then gives the
   public key and the expanded private key of the standard.

   Sign_internal and Verify_internal of M' are the signature and the
   verification of "ExternalMu", the 64 bytes mu = SHAKE256 (tr || M') (FIPS
   204 algorithm 7 line 6), with tr = SHAKE256 (pk) the hash of the public
   key, which the expanded private key holds at offset 64.  They are the
   same operations: the library only does the hashing before them, here.

   What is not there is the randomness of a signature, which AWS-LC draws
   itself: the hedged signature is the one made, and one asked for with
   randomness of the caller's own, the deterministic one of the standard's
   tests, is refused (GQ_ERR_UNSUPPORTED).  */

struct dsa
{
  int nid;
  size_t pk, sk, sig;
};

static const struct dsa *
dsa_of (enum gqb_mldsa k)
{
  static const struct dsa d44 = { NID_MLDSA44, GQB_MLDSA44_PK,
                                  GQB_MLDSA44_SK, GQB_MLDSA44_SIG };
  static const struct dsa d65 = { NID_MLDSA65, GQB_MLDSA65_PK,
                                  GQB_MLDSA65_SK, GQB_MLDSA65_SIG };
  static const struct dsa d87 = { NID_MLDSA87, GQB_MLDSA87_PK,
                                  GQB_MLDSA87_SK, GQB_MLDSA87_SIG };

  return k == GQB_MLDSA44 ? &d44 : k == GQB_MLDSA65 ? &d65
         : k == GQB_MLDSA87 ? &d87 : NULL;
}

#define MLDSA_TR 64		/* The hash of the public key.  */
#define MLDSA_MU 64
#define MLDSA_TR_OFFSET 64	/* In the expanded private key: rho, K, tr.  */

/* SHAKE256 of the PARTS (A, B) into OUT, OUTLEN bytes.  */
static int
shake256 (const void *a, size_t alen, const void *b, size_t blen,
          uint8_t *out, size_t outlen)
{
  EVP_MD_CTX *c = EVP_MD_CTX_new ();
  int ok;

  if (c == NULL)
    return 0;
  ok = EVP_DigestInit_ex (c, EVP_shake256 (), NULL)
       && (alen == 0 || EVP_DigestUpdate (c, a, alen))
       && (blen == 0 || EVP_DigestUpdate (c, b, blen))
       && EVP_DigestFinalXOF (c, out, outlen);
  EVP_MD_CTX_free (c);
  return ok;
}

int
gqb_mldsa_usable (void)
{
  return 1;
}

int
gqb_mldsa_keygen (enum gqb_mldsa kid, const uint8_t seed[GQB_MLDSA_SEED],
                  uint8_t *pk, uint8_t *sk)
{
  const struct dsa *k = dsa_of (kid);
  EVP_PKEY *key;
  size_t pkl, skl;
  int ok;

  if (k == NULL)
    return GQ_ERR_UNSUPPORTED;
  pkl = k->pk;
  skl = k->sk;
  key = EVP_PKEY_pqdsa_new_raw_private_key (k->nid, seed, GQB_MLDSA_SEED);
  ok = key && EVP_PKEY_get_raw_public_key (key, pk, &pkl) && pkl == k->pk
       && EVP_PKEY_get_raw_private_key (key, sk, &skl) && skl == k->sk;
  EVP_PKEY_free (key);
  return ok ? GQ_OK : GQ_ERR_CRYPTO;
}

int
gqb_mldsa_sign (enum gqb_mldsa kid, const uint8_t *sk, const uint8_t *msg,
                size_t len, const uint8_t *rnd, uint8_t *sig)
{
  const struct dsa *k = dsa_of (kid);
  uint8_t mu[MLDSA_MU];
  EVP_PKEY *key;
  EVP_PKEY_CTX *c;
  size_t n;
  int ok;

  if (k == NULL || rnd != NULL)
    return GQ_ERR_UNSUPPORTED;
  if (!shake256 (sk + MLDSA_TR_OFFSET, MLDSA_TR, msg, len, mu, sizeof mu))
    return GQ_ERR_CRYPTO;
  n = k->sig;
  key = EVP_PKEY_pqdsa_new_raw_private_key (k->nid, sk, k->sk);
  c = key ? EVP_PKEY_CTX_new (key, NULL) : NULL;
  ok = c && EVP_PKEY_sign_init (c) && EVP_PKEY_sign (c, sig, &n, mu, sizeof mu)
       && n == k->sig;
  EVP_PKEY_CTX_free (c);
  EVP_PKEY_free (key);
  return ok ? GQ_OK : GQ_ERR_CRYPTO;
}

int
gqb_mldsa_verify (enum gqb_mldsa kid, const uint8_t *pk, const uint8_t *msg,
                  size_t len, const uint8_t *sig)
{
  const struct dsa *k = dsa_of (kid);
  uint8_t tr[MLDSA_TR], mu[MLDSA_MU];
  EVP_PKEY *key;
  EVP_PKEY_CTX *c;
  int ok;

  if (k == NULL)
    return GQ_ERR_UNSUPPORTED;
  if (!shake256 (pk, k->pk, NULL, 0, tr, sizeof tr)
      || !shake256 (tr, sizeof tr, msg, len, mu, sizeof mu))
    return GQ_ERR_CRYPTO;
  key = EVP_PKEY_pqdsa_new_raw_public_key (k->nid, pk, k->pk);
  c = key ? EVP_PKEY_CTX_new (key, NULL) : NULL;
  ok = c && EVP_PKEY_verify_init (c)
       && EVP_PKEY_verify (c, sig, k->sig, mu, sizeof mu) == 1;
  EVP_PKEY_CTX_free (c);
  EVP_PKEY_free (key);
  return ok ? GQ_OK : GQ_ERR_CRYPTO;
}
