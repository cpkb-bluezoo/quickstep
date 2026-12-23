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

/* The protocol glue over the backend's primitives (backend.h): checking of
   arguments, HKDF, and the cipher contexts' reference counts.  Nothing here
   names a cryptographic library.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <stdlib.h>
#include <string.h>

#include <quickstep/status.h>
#include <quickstep/crypto.h>

#include "backend.h"
#include "crypto_int.h"
#include "gettext.h"

/* Through a volatile pointer to memset, which a compiler cannot see through
   to drop the store as dead; and memset is fast, where a loop of volatile
   byte stores is not (a handshake wipes some 60 KiB, and it was 2% of one).  */
static void *(*volatile gq_memset) (void *, int, size_t) = memset;

void
gq_wipe (void *secret, size_t len)
{
  if (len > 0)
    gq_memset (secret, 0, len);
}

int
gq_ct_equal (const void *a, const void *b, size_t n)
{
  const uint8_t *x = a, *y = b;
  uint8_t diff = 0;
  size_t i;

  for (i = 0; i < n; i++)
    diff |= x[i] ^ y[i];
  return diff == 0;
}

#ifndef HAVE_X509
/* No X.509 backend, so nothing there to be in FIPS mode or not.  */
int
gqb_x509_fips (void)
{
  return 1;
}
#endif

int
gq_crypto_start (enum gq_crypto_profile profile)
{
  if (profile != GQ_CRYPTO_DEFAULT && profile != GQ_CRYPTO_FIPS)
    return GQ_ERR_INVAL;
  /* The certificate checks are the X.509 backend's, and a FIPS profile that
     checked them outside FIPS would only look like one.  This is asked
     before libgcrypt is touched, so a refusal leaves the choice open.  */
  if (profile == GQ_CRYPTO_FIPS && !gqb_x509_fips ())
    return GQ_ERR_UNSUPPORTED;
  return gqb_start (profile == GQ_CRYPTO_FIPS);
}

enum gq_crypto_profile
gq_crypto_active_profile (void)
{
  if (gqb_ready () != GQ_OK)
    return GQ_CRYPTO_NONE;
  return gqb_fips () ? GQ_CRYPTO_FIPS : GQ_CRYPTO_DEFAULT;
}

int
gq_random (void *buf, size_t len)
{
  int r = gqb_ready ();

  if (r != GQ_OK)
    return r;
  return gqb_random (buf, len, 0);
}

int
gq_random_key (void *buf, size_t len)
{
  int r = gqb_ready ();

  if (r != GQ_OK)
    return r;
  return gqb_random (buf, len, 1);
}

/* ------------------------------------------------------------------ */
/* Hashes and HMAC                                                    */
/* ------------------------------------------------------------------ */

size_t
gq_hash_size (enum gq_hash alg)
{
  switch (alg)
    {
    case GQ_HASH_SHA256: return 32;
    case GQ_HASH_SHA384: return 48;
    default:             return 0;
    }
}

int
gq_hash_compute (enum gq_hash alg, const void *data, size_t len,
                 uint8_t *out, size_t outlen)
{
  int r = gqb_ready ();

  if (r != GQ_OK)
    return r;
  if (gq_hash_size (alg) == 0)
    return GQ_ERR_UNSUPPORTED;
  if (outlen != gq_hash_size (alg) || (data == NULL && len > 0))
    return GQ_ERR_INVAL;
  return gqb_hash (alg, data, len, out);
}

int
gq_hmac (enum gq_hash alg, const void *key, size_t keylen,
         const void *data, size_t len, uint8_t *out, size_t outlen)
{
  struct gqb_part part;
  int r = gqb_ready ();

  if (r != GQ_OK)
    return r;
  if (gq_hash_size (alg) == 0)
    return GQ_ERR_UNSUPPORTED;
  if (outlen != gq_hash_size (alg) || (data == NULL && len > 0))
    return GQ_ERR_INVAL;

  part.data = data;
  part.len = len;
  return gqb_hmac (alg, key, keylen, &part, 1, out);
}

/* SHA-512 and AES-128-CMAC are primitives for callers.  SHA-512 is a function
   of its own and not an enum gq_hash value because the transcript and the
   key schedule read that enum as SHA-256 and SHA-384 only.  */
int
gq_sha512 (const void *data, size_t len, uint8_t out[64])
{
  int r = gqb_ready ();

  if (r != GQ_OK)
    return r;
  if (out == NULL || (data == NULL && len > 0))
    return GQ_ERR_INVAL;
  return gqb_sha512 (data, len, out);
}

int
gq_cmac_aes128 (const uint8_t key[16], const void *data, size_t len,
                uint8_t out[16])
{
  int r = gqb_ready ();

  if (r != GQ_OK)
    return r;
  if (key == NULL || out == NULL || (data == NULL && len > 0))
    return GQ_ERR_INVAL;
  r = gqb_cmac_aes128 (key, data, len, out);
  if (r != GQ_OK)
    gq_wipe (out, 16);
  return r;
}

/* ------------------------------------------------------------------ */
/* HKDF                                                               */
/* ------------------------------------------------------------------ */

int
gq_hkdf_extract (enum gq_hash alg, const void *salt, size_t saltlen,
                 const void *ikm, size_t ikmlen,
                 uint8_t *prk, size_t prklen)
{
  uint8_t zeros[64];
  size_t hl = gq_hash_size (alg);

  if (hl == 0)
    return GQ_ERR_UNSUPPORTED;
  if (saltlen == 0)
    {
      memset (zeros, 0, hl);
      salt = zeros;
      saltlen = hl;
    }
  return gq_hmac (alg, salt, saltlen, ikm, ikmlen, prk, prklen);
}

int
gq_hkdf_expand (enum gq_hash alg, const void *prk, size_t prklen,
                const void *info, size_t infolen,
                uint8_t *out, size_t outlen)
{
  uint8_t t[64];
  size_t hl = gq_hash_size (alg);
  size_t done = 0;
  uint8_t counter = 1;
  int r = gqb_ready ();

  if (r != GQ_OK)
    return r;
  if (hl == 0)
    return GQ_ERR_UNSUPPORTED;
  if (prklen < hl || (info == NULL && infolen > 0)
      || outlen > 255 * hl || (out == NULL && outlen > 0))
    return GQ_ERR_INVAL;

  /* T(n) = HMAC (PRK, T(n-1) | info | n).  */
  while (done < outlen && r == GQ_OK)
    {
      struct gqb_part parts[3];
      int n = 0;
      size_t take = outlen - done < hl ? outlen - done : hl;

      if (done > 0)
        {
          parts[n].data = t;
          parts[n++].len = hl;
        }
      if (infolen > 0)
        {
          parts[n].data = info;
          parts[n++].len = infolen;
        }
      parts[n].data = &counter;
      parts[n++].len = 1;
      r = gqb_hmac (alg, prk, prklen, parts, n, t);
      if (r == GQ_OK)
        {
          memcpy (out + done, t, take);
          done += take;
          counter++;
        }
    }
  gq_wipe (t, sizeof t);
  return r;
}

int
gq_hkdf_expand_label_v (enum gq_hash alg, int dtls, const void *secret,
                        size_t secretlen, const char *label,
                        const void *context, size_t contextlen, uint8_t *out,
                        size_t outlen)
{
  /* struct { uint16 length; opaque label<7..255>; opaque context<0..255>; } */
  uint8_t info[2 + 1 + 255 + 1 + 255];
  static const char tls_prefix[] = "tls13 ", dtls_prefix[] = "dtls13";
  const char *prefix = dtls ? dtls_prefix : tls_prefix;
  size_t plen = dtls ? sizeof dtls_prefix - 1 : sizeof tls_prefix - 1;
  size_t llen, off = 0;

  if (label == NULL || outlen > 0xffff || contextlen > 255
      || (context == NULL && contextlen > 0))
    return GQ_ERR_INVAL;
  llen = strlen (label);
  if (plen + llen > 255)
    return GQ_ERR_INVAL;

  info[off++] = (uint8_t) (outlen >> 8);
  info[off++] = (uint8_t) outlen;
  info[off++] = (uint8_t) (plen + llen);
  memcpy (info + off, prefix, plen);
  off += plen;
  memcpy (info + off, label, llen);
  off += llen;
  info[off++] = (uint8_t) contextlen;
  if (contextlen)
    memcpy (info + off, context, contextlen);
  off += contextlen;

  return gq_hkdf_expand (alg, secret, secretlen, info, off, out, outlen);
}

int
gq_hkdf_expand_label (enum gq_hash alg, const void *secret, size_t secretlen,
                      const char *label, const void *context,
                      size_t contextlen, uint8_t *out, size_t outlen)
{
  return gq_hkdf_expand_label_v (alg, 0, secret, secretlen, label, context,
                                 contextlen, out, outlen);
}

/* ------------------------------------------------------------------ */
/* AEAD and header protection                                         */
/* ------------------------------------------------------------------ */

size_t
gq_aead_key_size (enum gq_aead alg)
{
  switch (alg)
    {
    case GQ_AEAD_AES_128_GCM:		return 16;
    case GQ_AEAD_AES_256_GCM:		return 32;
    case GQ_AEAD_CHACHA20_POLY1305:	return 32;
    default:				return 0;
    }
}

enum gq_hash
gq_aead_hash (enum gq_aead alg)
{
  return alg == GQ_AEAD_AES_256_GCM ? GQ_HASH_SHA384 : GQ_HASH_SHA256;
}

/* ------------------------------------------------------------------ */
/* Contexts kept for the life of a key                                */
/* ------------------------------------------------------------------ */

struct gqi_cipher
{
  unsigned refs;
  enum gq_aead alg;
  size_t keylen;
  uint8_t key[32];		/* What the context's key was set from.  */
  gqb_aead *a;			/* One of these, not both.  */
  gqb_hp *hp;
};

/* ChaCha20-Poly1305 is not in libgcrypt's FIPS module, so in that profile it
   is refused here, as the policy refuses it, and not left to fail as a bad
   tag.  */
static int
refused (enum gq_aead alg)
{
  return alg == GQ_AEAD_CHACHA20_POLY1305 && gqb_fips ();
}

static gqi_cipher *
cipher_new (enum gq_aead alg, int hp, const uint8_t *key, size_t keylen)
{
  gqi_cipher *c;

  if (gqb_ready () != GQ_OK || refused (alg) || key == NULL
      || gq_aead_key_size (alg) == 0 || keylen != gq_aead_key_size (alg)
      || keylen > sizeof c->key)
    return NULL;
  c = calloc (1, sizeof *c);
  if (c == NULL)
    return NULL;
  if (hp)
    c->hp = gqb_hp_new (alg, key, keylen);
  else
    c->a = gqb_aead_new (alg, key, keylen);
  if (c->hp == NULL && c->a == NULL)
    {
      free (c);
      return NULL;
    }
  c->refs = 1;
  c->alg = alg;
  c->keylen = keylen;
  memcpy (c->key, key, keylen);
  return c;
}

gqi_cipher *
gqi_aead_new (enum gq_aead alg, const uint8_t *key, size_t keylen)
{
  return cipher_new (alg, 0, key, keylen);
}

gqi_cipher *
gqi_hp_new (enum gq_aead alg, const uint8_t *hp_key, size_t keylen)
{
  return cipher_new (alg, 1, hp_key, keylen);
}

gqi_cipher *
gqi_cipher_ref (gqi_cipher *c)
{
  if (c)
    c->refs++;
  return c;
}

void
gqi_cipher_unref (gqi_cipher *c)
{
  if (c == NULL || --c->refs > 0)
    return;
  gqb_aead_free (c->a);
  gqb_hp_free (c->hp);
  gq_wipe (c, sizeof *c);
  free (c);
}

int
gqi_cipher_is (const gqi_cipher *c, enum gq_aead alg, const uint8_t *key,
               size_t keylen)
{
  return c != NULL && c->alg == alg && c->keylen == keylen && key != NULL
         && gq_ct_equal (c->key, key, keylen);
}

int
gqi_aead_seal (gqi_cipher *c, const uint8_t *nonce, const void *aad,
               size_t aadlen, const void *pt, size_t ptlen, uint8_t *out,
               size_t outlen)
{
  if (c == NULL || c->a == NULL || nonce == NULL
      || (aad == NULL && aadlen > 0) || (pt == NULL && ptlen > 0)
      || outlen != ptlen + GQ_AEAD_TAG_LEN)
    return GQ_ERR_INVAL;
  return gqb_aead_seal (c->a, nonce, aad, aadlen, pt, ptlen, out);
}

int
gqi_aead_open (gqi_cipher *c, const uint8_t *nonce, const void *aad,
               size_t aadlen, const void *ct, size_t ctlen, uint8_t *out,
               size_t outlen)
{
  size_t ptlen;
  int r;

  if (c == NULL || c->a == NULL)
    return GQ_ERR_INVAL;
  if (ctlen < GQ_AEAD_TAG_LEN)
    return GQ_ERR_CRYPTO;
  ptlen = ctlen - GQ_AEAD_TAG_LEN;
  if (nonce == NULL || (aad == NULL && aadlen > 0) || ct == NULL
      || outlen != ptlen)
    return GQ_ERR_INVAL;
  r = gqb_aead_open (c->a, nonce, aad, aadlen, ct, ctlen, out);
  if (r != GQ_OK && ptlen > 0)
    gq_wipe (out, ptlen);
  return r;
}

int
gqi_hp_mask (gqi_cipher *c, const uint8_t sample[GQ_HP_SAMPLE_LEN],
             uint8_t mask[GQ_HP_MASK_LEN])
{
  if (c == NULL || c->hp == NULL)
    return GQ_ERR_INVAL;
  return gqb_hp_mask (c->hp, sample, mask);
}

/* The calls that take a key, and set up a context for one call.  */

int
gq_aead_seal (enum gq_aead alg, const uint8_t *key, size_t keylen,
              const uint8_t *nonce, const void *aad, size_t aadlen,
              const void *pt, size_t ptlen, uint8_t *out, size_t outlen)
{
  gqi_cipher *c;
  int r = gqb_ready ();

  if (r != GQ_OK)
    return r;
  if (gq_aead_key_size (alg) == 0 || refused (alg))
    return GQ_ERR_UNSUPPORTED;
  if (keylen != gq_aead_key_size (alg) || key == NULL || nonce == NULL
      || (aad == NULL && aadlen > 0) || (pt == NULL && ptlen > 0)
      || outlen != ptlen + GQ_AEAD_TAG_LEN)
    return GQ_ERR_INVAL;

  c = gqi_aead_new (alg, key, keylen);
  if (c == NULL)
    return GQ_ERR_CRYPTO;
  r = gqi_aead_seal (c, nonce, aad, aadlen, pt, ptlen, out, outlen);
  gqi_cipher_unref (c);
  return r;
}

int
gq_aead_open (enum gq_aead alg, const uint8_t *key, size_t keylen,
              const uint8_t *nonce, const void *aad, size_t aadlen,
              const void *ct, size_t ctlen, uint8_t *out, size_t outlen)
{
  gqi_cipher *c;
  size_t ptlen;
  int r = gqb_ready ();

  if (r != GQ_OK)
    return r;
  if (gq_aead_key_size (alg) == 0 || refused (alg))
    return GQ_ERR_UNSUPPORTED;
  if (ctlen < GQ_AEAD_TAG_LEN)
    return GQ_ERR_CRYPTO;
  ptlen = ctlen - GQ_AEAD_TAG_LEN;
  if (keylen != gq_aead_key_size (alg) || key == NULL || nonce == NULL
      || (aad == NULL && aadlen > 0) || ct == NULL || outlen != ptlen)
    return GQ_ERR_INVAL;

  c = gqi_aead_new (alg, key, keylen);
  if (c == NULL)
    return GQ_ERR_CRYPTO;
  r = gqi_aead_open (c, nonce, aad, aadlen, ct, ctlen, out, outlen);
  gqi_cipher_unref (c);
  return r;
}

int
gq_hp_mask (enum gq_aead alg, const uint8_t *hp_key, size_t keylen,
            const uint8_t sample[GQ_HP_SAMPLE_LEN],
            uint8_t mask[GQ_HP_MASK_LEN])
{
  gqi_cipher *c;
  int r = gqb_ready ();

  if (r != GQ_OK)
    return r;
  if (gq_aead_key_size (alg) == 0 || refused (alg))
    return GQ_ERR_UNSUPPORTED;
  if (keylen != gq_aead_key_size (alg) || hp_key == NULL)
    return GQ_ERR_INVAL;

  c = gqi_hp_new (alg, hp_key, keylen);
  if (c == NULL)
    return GQ_ERR_CRYPTO;
  r = gqi_hp_mask (c, sample, mask);
  gqi_cipher_unref (c);
  return r;
}

int
gqi_seal (gqi_cipher *ctx, enum gq_aead alg, const uint8_t *key,
          size_t keylen, const uint8_t *nonce, const void *aad, size_t aadlen,
          const void *pt, size_t ptlen, uint8_t *out, size_t outlen)
{
  if (ctx != NULL && ctx->a != NULL && gqi_cipher_is (ctx, alg, key, keylen))
    return gqi_aead_seal (ctx, nonce, aad, aadlen, pt, ptlen, out, outlen);
  return gq_aead_seal (alg, key, keylen, nonce, aad, aadlen, pt, ptlen, out,
                       outlen);
}

int
gqi_open (gqi_cipher *ctx, enum gq_aead alg, const uint8_t *key,
          size_t keylen, const uint8_t *nonce, const void *aad, size_t aadlen,
          const void *ct, size_t ctlen, uint8_t *out, size_t outlen)
{
  if (ctx != NULL && ctx->a != NULL && gqi_cipher_is (ctx, alg, key, keylen))
    return gqi_aead_open (ctx, nonce, aad, aadlen, ct, ctlen, out, outlen);
  return gq_aead_open (alg, key, keylen, nonce, aad, aadlen, ct, ctlen, out,
                       outlen);
}

int
gqi_mask (gqi_cipher *ctx, enum gq_aead alg, const uint8_t *hp_key,
          size_t keylen, const uint8_t sample[GQ_HP_SAMPLE_LEN],
          uint8_t mask[GQ_HP_MASK_LEN])
{
  if (ctx != NULL && ctx->hp != NULL
      && gqi_cipher_is (ctx, alg, hp_key, keylen))
    return gqi_hp_mask (ctx, sample, mask);
  return gq_hp_mask (alg, hp_key, keylen, sample, mask);
}

int
gq_aes128_ecb_encrypt (const uint8_t key[16], const uint8_t block[16],
                       uint8_t out[16])
{
  int r = gqb_ready ();

  if (r != GQ_OK)
    return r;
  if (key == NULL || block == NULL || out == NULL)
    return GQ_ERR_INVAL;
  return gqb_aes128_ecb (key, block, out, 0);
}

int
gq_aes128_ecb_decrypt (const uint8_t key[16], const uint8_t block[16],
                       uint8_t out[16])
{
  int r = gqb_ready ();

  if (r != GQ_OK)
    return r;
  if (key == NULL || block == NULL || out == NULL)
    return GQ_ERR_INVAL;
  return gqb_aes128_ecb (key, block, out, 1);
}
