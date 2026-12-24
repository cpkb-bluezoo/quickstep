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

/* HPKE: see hpke.h.  RFC 9180 section 4 (DHKEM), section 5.1 (the key
   schedule) and section 5.2 (the nonce).  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include "hpke.h"

#include <stdlib.h>
#include <string.h>

#include <quickstep/status.h>

#include "backend.h"

#define NH_MAX 48			/* HKDF-SHA384's hash.  */
#define NSECRET 32			/* The KEM's shared secret, SHA-256's.  */

static const char hpke_v1[] = "HPKE-v1";
#define HPKE_V1_LEN 7

/* ---- Suites ---- */

static int
curve_of (unsigned kem, enum gqb_curve *c)
{
  switch (kem)
    {
    case GQI_HPKE_KEM_X25519: *c = GQB_CURVE_X25519; return 1;
    case GQI_HPKE_KEM_P256: *c = GQB_CURVE_P256; return 1;
    default: return 0;
    }
}

static int
hash_of (unsigned kdf, enum gq_hash *h)
{
  switch (kdf)
    {
    case GQI_HPKE_KDF_SHA256: *h = GQ_HASH_SHA256; return 1;
    case GQI_HPKE_KDF_SHA384: *h = GQ_HASH_SHA384; return 1;
    default: return 0;
    }
}

static int
aead_of (unsigned aead, enum gq_aead *a)
{
  switch (aead)
    {
    case GQI_HPKE_AEAD_AES_128_GCM: *a = GQ_AEAD_AES_128_GCM; return 1;
    case GQI_HPKE_AEAD_AES_256_GCM: *a = GQ_AEAD_AES_256_GCM; return 1;
    case GQI_HPKE_AEAD_CHACHA20_POLY1305:
      *a = GQ_AEAD_CHACHA20_POLY1305;
      return 1;
    default: return 0;
    }
}

int
gqi_hpke_suite_ok (unsigned kem, unsigned kdf, unsigned aead)
{
  enum gqb_curve c;
  enum gq_hash h;
  enum gq_aead a;

  /* Refused here, so that a suite the FIPS profile has no cipher for is
     passed over, not chosen and then left to fail.  */
  return curve_of (kem, &c) && hash_of (kdf, &h) && aead_of (aead, &a)
    && !(a == GQ_AEAD_CHACHA20_POLY1305 && gqb_fips ());
}

size_t
gqi_hpke_pk_len (unsigned kem)
{
  switch (kem)
    {
    case GQI_HPKE_KEM_X25519: return 32;
    case GQI_HPKE_KEM_P256: return 65;
    default: return 0;
    }
}

size_t
gqi_hpke_sk_len (unsigned kem)
{
  return gqi_hpke_pk_len (kem) ? 32 : 0;
}

int
gqi_hpke_keypair (unsigned kem, uint8_t *pk, uint8_t *sk)
{
  enum gqb_curve c;

  if (!curve_of (kem, &c))
    return GQ_ERR_UNSUPPORTED;
  return gqb_ec_keypair (c, pk, sk) == GQ_OK ? GQ_OK : GQ_ERR_CRYPTO;
}

/* ---- The labeled KDF (RFC 9180 section 4) ---- */

static void
put16 (uint8_t *p, unsigned v)
{
  p[0] = (uint8_t) (v >> 8);
  p[1] = (uint8_t) v;
}

/* The suite identifier of the KEM, "KEM" and its number, or of the whole,
   "HPKE" and the three.  */
static size_t
suite_kem (unsigned kem, uint8_t *out)
{
  memcpy (out, "KEM", 3);
  put16 (out + 3, kem);
  return 5;
}

static size_t
suite_all (unsigned kem, unsigned kdf, unsigned aead, uint8_t *out)
{
  memcpy (out, "HPKE", 4);
  put16 (out + 4, kem);
  put16 (out + 6, kdf);
  put16 (out + 8, aead);
  return 10;
}

/* LabeledExtract (section 4): Extract (SALT, "HPKE-v1" || SUITE || LABEL ||
   IKM).  An empty SALT is the string of zeros the RFC asks for, which is
   what gq_hkdf_extract does with one.  */
static int
labeled_extract (enum gq_hash h, const uint8_t *salt, size_t salt_len,
                 const uint8_t *suite, size_t suite_len, const char *label,
                 const uint8_t *ikm, size_t ikm_len, uint8_t *prk)
{
  size_t ll = strlen (label), n = HPKE_V1_LEN + suite_len + ll + ikm_len;
  uint8_t *b = malloc (n);
  int r;

  if (b == NULL)
    return GQ_ERR_NOMEM;
  memcpy (b, hpke_v1, HPKE_V1_LEN);
  memcpy (b + HPKE_V1_LEN, suite, suite_len);
  memcpy (b + HPKE_V1_LEN + suite_len, label, ll);
  if (ikm_len)
    memcpy (b + HPKE_V1_LEN + suite_len + ll, ikm, ikm_len);
  r = gq_hkdf_extract (h, salt, salt_len, b, n, prk, gq_hash_size (h));
  gq_wipe (b, n);
  free (b);
  return r;
}

/* LabeledExpand (section 4): Expand (PRK, I2OSP (L, 2) || "HPKE-v1" || SUITE
   || LABEL || INFO, L).  */
static int
labeled_expand (enum gq_hash h, const uint8_t *prk, const uint8_t *suite,
                size_t suite_len, const char *label, const uint8_t *info,
                size_t info_len, uint8_t *out, size_t out_len)
{
  size_t ll = strlen (label), n = 2 + HPKE_V1_LEN + suite_len + ll + info_len;
  uint8_t *b = malloc (n);
  int r;

  if (b == NULL)
    return GQ_ERR_NOMEM;
  put16 (b, (unsigned) out_len);
  memcpy (b + 2, hpke_v1, HPKE_V1_LEN);
  memcpy (b + 2 + HPKE_V1_LEN, suite, suite_len);
  memcpy (b + 2 + HPKE_V1_LEN + suite_len, label, ll);
  if (info_len)
    memcpy (b + 2 + HPKE_V1_LEN + suite_len + ll, info, info_len);
  r = gq_hkdf_expand (h, prk, gq_hash_size (h), b, n, out, out_len);
  gq_wipe (b, n);
  free (b);
  return r;
}

/* ---- DHKEM (section 4.1) ---- */

/* DH (SK, PK) into OUT (32 bytes), refusing a point that is not the curve's
   and an X25519 result of all zeros, which a point of small order gives
   (RFC 9180 section 7.1.4).  */
static int
dh (unsigned kem, const uint8_t *sk, const uint8_t *pk, uint8_t *out)
{
  enum gqb_curve c;
  unsigned acc = 0;
  size_t i;

  if (!curve_of (kem, &c))
    return GQ_ERR_UNSUPPORTED;
  if (c == GQB_CURVE_P256 && !gqb_ec_point_ok (c, pk))
    return GQ_ERR_CRYPTO;
  if (gqb_ec_decap (c, sk, pk, out) != GQ_OK)
    return GQ_ERR_CRYPTO;
  /* libgcrypt refuses these points itself, so the test cannot reach this
     check with it; backend.h makes it the caller's, since another library
     may hand back the zeros.  */
  if (c == GQB_CURVE_X25519)
    {
      for (i = 0; i < 32; i++)
        acc |= out[i];
      if (acc == 0)
        return GQ_ERR_CRYPTO;
    }
  return GQ_OK;
}

/* ExtractAndExpand (section 4.1): the shared secret of DH and the KEM
   context, which is the two public keys.  Always HKDF-SHA256.  */
static int
extract_and_expand (unsigned kem, const uint8_t *dh_out, const uint8_t *ctx,
                    size_t ctx_len, uint8_t *shared)
{
  uint8_t suite[5], prk[32];
  size_t sl = suite_kem (kem, suite);
  int r;

  r = labeled_extract (GQ_HASH_SHA256, NULL, 0, suite, sl, "eae_prk", dh_out,
                       32, prk);
  if (r == GQ_OK)
    r = labeled_expand (GQ_HASH_SHA256, prk, suite, sl, "shared_secret", ctx,
                        ctx_len, shared, NSECRET);
  gq_wipe (prk, sizeof prk);
  return r;
}

/* ---- The key schedule (section 5.1), base mode ---- */

static int
key_schedule (unsigned kem, unsigned kdf, unsigned aead,
              const uint8_t *shared, const uint8_t *info, size_t info_len,
              gqi_hpke_ctx *ctx)
{
  uint8_t suite[10], ksc[1 + 2 * NH_MAX], secret[NH_MAX];
  enum gq_hash h;
  enum gq_aead a;
  size_t sl = suite_all (kem, kdf, aead, suite), nh, nk;
  int r;

  if (!hash_of (kdf, &h) || !aead_of (aead, &a))
    return GQ_ERR_UNSUPPORTED;
  nh = gq_hash_size (h);
  nk = gq_aead_key_size (a);
  /* key_schedule_context = mode || psk_id_hash || info_hash, the mode being
     0 and the psk and its id empty.  */
  ksc[0] = 0;
  r = labeled_extract (h, NULL, 0, suite, sl, "psk_id_hash", NULL, 0, ksc + 1);
  if (r == GQ_OK)
    r = labeled_extract (h, NULL, 0, suite, sl, "info_hash", info, info_len,
                         ksc + 1 + nh);
  if (r == GQ_OK)
    r = labeled_extract (h, shared, NSECRET, suite, sl, "secret", NULL, 0,
                         secret);
  if (r == GQ_OK)
    r = labeled_expand (h, secret, suite, sl, "key", ksc, 1 + 2 * nh,
                        ctx->key, nk);
  if (r == GQ_OK)
    r = labeled_expand (h, secret, suite, sl, "base_nonce", ksc, 1 + 2 * nh,
                        ctx->base_nonce, GQ_AEAD_NONCE_LEN);
  gq_wipe (secret, sizeof secret);
  if (r != GQ_OK)
    {
      gqi_hpke_wipe (ctx);
      return r;
    }
  ctx->aead = a;
  ctx->key_len = nk;
  ctx->seq = 0;
  return GQ_OK;
}

/* ---- Setup ---- */

int
gqi_hpke_setup_s_with (unsigned kem, unsigned kdf, unsigned aead,
                       const uint8_t *pke, const uint8_t *ske,
                       const uint8_t *pk, size_t pk_len,
                       const uint8_t *info, size_t info_len,
                       gqi_hpke_ctx *ctx)
{
  uint8_t d[32], kc[2 * GQI_HPKE_PK_MAX], shared[NSECRET];
  size_t npk = gqi_hpke_pk_len (kem);
  int r;

  memset (ctx, 0, sizeof *ctx);
  if (!gqi_hpke_suite_ok (kem, kdf, aead))
    return GQ_ERR_UNSUPPORTED;
  if (pk_len != npk)
    return GQ_ERR_INVAL;
  r = dh (kem, ske, pk, d);
  if (r != GQ_OK)
    return r;
  memcpy (kc, pke, npk);
  memcpy (kc + npk, pk, npk);
  r = extract_and_expand (kem, d, kc, 2 * npk, shared);
  gq_wipe (d, sizeof d);
  if (r == GQ_OK)
    r = key_schedule (kem, kdf, aead, shared, info, info_len, ctx);
  gq_wipe (shared, sizeof shared);
  return r;
}

int
gqi_hpke_setup_s (unsigned kem, unsigned kdf, unsigned aead,
                  const uint8_t *pk, size_t pk_len,
                  const uint8_t *info, size_t info_len,
                  uint8_t *enc, gqi_hpke_ctx *ctx)
{
  uint8_t ske[GQI_HPKE_SK_MAX];
  int r;

  memset (ctx, 0, sizeof *ctx);
  if (!gqi_hpke_suite_ok (kem, kdf, aead))
    return GQ_ERR_UNSUPPORTED;
  if (pk_len != gqi_hpke_pk_len (kem))
    return GQ_ERR_INVAL;
  r = gqi_hpke_keypair (kem, enc, ske);
  if (r == GQ_OK)
    r = gqi_hpke_setup_s_with (kem, kdf, aead, enc, ske, pk, pk_len, info,
                               info_len, ctx);
  gq_wipe (ske, sizeof ske);
  return r;
}

int
gqi_hpke_setup_r (unsigned kem, unsigned kdf, unsigned aead,
                  const uint8_t *enc, size_t enc_len,
                  const uint8_t *sk, size_t sk_len,
                  const uint8_t *pk, size_t pk_len,
                  const uint8_t *info, size_t info_len, gqi_hpke_ctx *ctx)
{
  uint8_t d[32], kc[2 * GQI_HPKE_PK_MAX], shared[NSECRET];
  size_t npk = gqi_hpke_pk_len (kem);
  int r;

  memset (ctx, 0, sizeof *ctx);
  if (!gqi_hpke_suite_ok (kem, kdf, aead))
    return GQ_ERR_UNSUPPORTED;
  if (enc_len != npk || pk_len != npk || sk_len != gqi_hpke_sk_len (kem))
    return GQ_ERR_INVAL;
  r = dh (kem, sk, enc, d);
  if (r != GQ_OK)
    return r;
  memcpy (kc, enc, npk);
  memcpy (kc + npk, pk, npk);
  r = extract_and_expand (kem, d, kc, 2 * npk, shared);
  gq_wipe (d, sizeof d);
  if (r == GQ_OK)
    r = key_schedule (kem, kdf, aead, shared, info, info_len, ctx);
  gq_wipe (shared, sizeof shared);
  return r;
}

/* ---- Seal and open (section 5.2) ---- */

/* The nonce of message SEQ: the base nonce with SEQ, big-endian, XORed into
   its end.  */
static void
nonce_of (const gqi_hpke_ctx *ctx, uint8_t *nonce)
{
  size_t i;

  memcpy (nonce, ctx->base_nonce, GQ_AEAD_NONCE_LEN);
  for (i = 0; i < 8; i++)
    nonce[GQ_AEAD_NONCE_LEN - 1 - i] ^= (uint8_t) (ctx->seq >> (8 * i));
}

int
gqi_hpke_seal (gqi_hpke_ctx *ctx, const void *aad, size_t aad_len,
               const void *pt, size_t pt_len, uint8_t *out, size_t out_len)
{
  uint8_t nonce[GQ_AEAD_NONCE_LEN];
  int r;

  if (ctx->key_len == 0 || out_len != pt_len + GQ_AEAD_TAG_LEN)
    return GQ_ERR_INVAL;
  if (ctx->seq == ~(uint64_t) 0)	/* A nonce is not used twice.  */
    return GQ_ERR_RANGE;
  nonce_of (ctx, nonce);
  r = gq_aead_seal (ctx->aead, ctx->key, ctx->key_len, nonce, aad, aad_len,
                    pt, pt_len, out, out_len);
  if (r != GQ_OK)
    return r;
  ctx->seq++;
  return GQ_OK;
}

int
gqi_hpke_open (gqi_hpke_ctx *ctx, const void *aad, size_t aad_len,
               const void *ct, size_t ct_len, uint8_t *out, size_t out_len)
{
  uint8_t nonce[GQ_AEAD_NONCE_LEN];
  int r;

  if (ctx->key_len == 0 || ct_len < GQ_AEAD_TAG_LEN
      || out_len != ct_len - GQ_AEAD_TAG_LEN)
    return GQ_ERR_INVAL;
  if (ctx->seq == ~(uint64_t) 0)
    return GQ_ERR_RANGE;
  nonce_of (ctx, nonce);
  r = gq_aead_open (ctx->aead, ctx->key, ctx->key_len, nonce, aad, aad_len,
                    ct, ct_len, out, out_len);
  if (r != GQ_OK)
    return r;				/* The sequence number stays.  */
  ctx->seq++;
  return GQ_OK;
}

void
gqi_hpke_wipe (gqi_hpke_ctx *ctx)
{
  gq_wipe (ctx, sizeof *ctx);
}
