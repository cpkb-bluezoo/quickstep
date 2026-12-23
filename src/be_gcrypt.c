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

/* The libgcrypt backend (backend.h): hashes, MACs, AEAD, header protection
   and random numbers.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <gcrypt.h>

#include <quickstep/status.h>
#include <quickstep/crypto.h>

#include "backend.h"

#define GQ_MIN_GCRYPT "1.12.0"

/* libgcrypt keeps what the library would otherwise have to: whether it is
   running, and whether in FIPS mode, are asked of it each time, so that no
   variable of ours can disagree with it, or be raced on.  */

int
gqb_ready (void)
{
  return gcry_control (GCRYCTL_INITIALIZATION_FINISHED_P)
    ? GQ_OK : GQ_ERR_NOT_STARTED;
}

int
gqb_fips (void)
{
  return gqb_ready () == GQ_OK && gcry_fips_mode_active ();
}

int
gqb_start (int fips)
{
  if (!gcry_control (GCRYCTL_INITIALIZATION_FINISHED_P))
    {
      /* FIPS mode can be asked for only before libgcrypt is initialised,
         and before the version check, which starts it.  */
      if (fips)
        gcry_control (GCRYCTL_FORCE_FIPS_MODE, 0);
      if (!gcry_check_version (GQ_MIN_GCRYPT))
        return GQ_ERR_CRYPTO;
      /* Try for a secure-memory pool before secrets are allocated.  If the
         platform cannot provide one (a container, an exhausted
         RLIMIT_MEMLOCK), libgcrypt falls back to ordinary memory, and would
         say so on stderr, which this library never writes to (status.h):
         the warning is turned off first.  An application that needs
         stronger guarantees, or wants the warning, initialises libgcrypt
         itself.  */
      gcry_control (GCRYCTL_DISABLE_SECMEM_WARN);
      (void) gcry_control (GCRYCTL_INIT_SECMEM, 32768, 0);
      if (gcry_control (GCRYCTL_INITIALIZATION_FINISHED, 0))
        return GQ_ERR_CRYPTO;
    }
  return fips && !gcry_fips_mode_active () ? GQ_ERR_UNSUPPORTED : GQ_OK;
}

int
gqb_random (void *buf, size_t len, int key)
{
  gcry_randomize (buf, len, key ? GCRY_VERY_STRONG_RANDOM : GCRY_STRONG_RANDOM);
  return GQ_OK;
}

/* ------------------------------------------------------------------ */
/* Hashes and MACs                                                    */
/* ------------------------------------------------------------------ */

static int
hash_algo (enum gq_hash alg)
{
  return alg == GQ_HASH_SHA256 ? GCRY_MD_SHA256
       : alg == GQ_HASH_SHA384 ? GCRY_MD_SHA384 : 0;
}

static const uint8_t no_bytes[1];

int
gqb_hash (enum gq_hash alg, const void *data, size_t len, uint8_t *out)
{
  if (hash_algo (alg) == 0)
    return GQ_ERR_UNSUPPORTED;
  gcry_md_hash_buffer (hash_algo (alg), out, data ? data : no_bytes, len);
  return GQ_OK;
}

int
gqb_sha512 (const void *data, size_t len, uint8_t out[64])
{
  if (gcry_md_test_algo (GCRY_MD_SHA512))
    return GQ_ERR_CRYPTO;
  gcry_md_hash_buffer (GCRY_MD_SHA512, out, data ? data : no_bytes, len);
  return GQ_OK;
}

/* HMAC is done in one call, from a list of buffers of which the first is the
   key, and not with a MAC context of our own.  libgcrypt opens the context it
   uses inside that call without polling for entropy, which a context opened
   through its MAC interface does: with libgcrypt's own random number
   generator the poll cost a few microseconds, a handshake did dozens of
   HMACs (every HKDF step is one or more), and the polls came to two fifths
   of its CPU time.  Nothing is kept between calls, so there is no state to
   share between threads and no key left behind.  */
static void
iov_set (gcry_buffer_t *b, const void *data, size_t len)
{
  memset (b, 0, sizeof *b);
  /* The field is not const, though libgcrypt only reads it.  An empty
     buffer still gets a real pointer: libgcrypt adds an offset to it.  */
  b->data = (void *) (uintptr_t) (len ? data : (const void *) no_bytes);
  b->len = len;
}

int
gqb_hmac (enum gq_hash alg, const void *key, size_t keylen,
          const struct gqb_part *parts, int nparts, uint8_t *out)
{
  gcry_buffer_t iov[1 + 4];
  int i;

  if (hash_algo (alg) == 0)
    return GQ_ERR_UNSUPPORTED;
  if (nparts < 0 || nparts > 4)
    return GQ_ERR_INVAL;
  iov_set (&iov[0], key, keylen);
  for (i = 0; i < nparts; i++)
    iov_set (&iov[1 + i], parts[i].data, parts[i].len);
  return gcry_md_hash_buffers (hash_algo (alg), GCRY_MD_FLAG_HMAC, out, iov,
                               1 + nparts) ? GQ_ERR_CRYPTO : GQ_OK;
}

int
gqb_cmac_aes128 (const uint8_t key[16], const void *data, size_t len,
                 uint8_t out[16])
{
  gcry_mac_hd_t h;
  size_t taglen = 16;
  int r = GQ_OK;

  if (gcry_mac_open (&h, GCRY_MAC_CMAC_AES, 0, NULL))
    return GQ_ERR_CRYPTO;
  if (gcry_mac_setkey (h, key, 16)
      || (len > 0 && gcry_mac_write (h, data, len))
      || gcry_mac_read (h, out, &taglen) || taglen != 16)
    r = GQ_ERR_CRYPTO;
  gcry_mac_close (h);
  return r;
}

int
gqb_aes128_ecb (const uint8_t key[16], const uint8_t block[16],
                uint8_t out[16], int decrypt)
{
  gcry_cipher_hd_t h;
  int r = GQ_OK;

  if (gcry_cipher_open (&h, GCRY_CIPHER_AES128, GCRY_CIPHER_MODE_ECB, 0))
    return GQ_ERR_CRYPTO;
  if (gcry_cipher_setkey (h, key, 16)
      || (decrypt ? gcry_cipher_decrypt (h, out, 16, block, 16)
                  : gcry_cipher_encrypt (h, out, 16, block, 16)))
    r = GQ_ERR_CRYPTO;
  gcry_cipher_close (h);
  return r;
}

/* ------------------------------------------------------------------ */
/* Incremental hash                                                   */
/* ------------------------------------------------------------------ */

struct gqb_md
{
  gcry_md_hd_t h;
  int algo;
  size_t size;
};

gqb_md *
gqb_md_new (enum gq_hash alg)
{
  gqb_md *m;

  if (hash_algo (alg) == 0)
    return NULL;
  m = calloc (1, sizeof *m);
  if (m == NULL)
    return NULL;
  m->algo = hash_algo (alg);
  m->size = gcry_md_get_algo_dlen (m->algo);
  if (gcry_md_open (&m->h, m->algo, 0))
    {
      free (m);
      return NULL;
    }
  return m;
}

gqb_md *
gqb_md_copy (const gqb_md *m)
{
  gqb_md *c = calloc (1, sizeof *c);

  if (c == NULL)
    return NULL;
  *c = *m;
  if (gcry_md_copy (&c->h, m->h))
    {
      free (c);
      return NULL;
    }
  return c;
}

void
gqb_md_write (gqb_md *m, const void *data, size_t len)
{
  gcry_md_write (m->h, data, len);
}

int
gqb_md_peek (const gqb_md *m, uint8_t *out)
{
  gcry_md_hd_t c;

  /* Reading finalizes a context, so read a copy.  */
  if (gcry_md_copy (&c, m->h))
    return GQ_ERR_NOMEM;
  memcpy (out, gcry_md_read (c, m->algo), m->size);
  gcry_md_close (c);
  return GQ_OK;
}

void
gqb_md_reset (gqb_md *m)
{
  gcry_md_reset (m->h);
}

void
gqb_md_free (gqb_md *m)
{
  if (m == NULL)
    return;
  gcry_md_close (m->h);
  free (m);
}

/* ------------------------------------------------------------------ */
/* AEAD and header protection                                         */
/* ------------------------------------------------------------------ */

struct gqb_aead
{
  gcry_cipher_hd_t h;
};

struct gqb_hp
{
  gcry_cipher_hd_t h;
  enum gq_aead alg;
};

gqb_aead *
gqb_aead_new (enum gq_aead alg, const uint8_t *key, size_t keylen)
{
  gqb_aead *a;
  int algo, mode;

  switch (alg)
    {
    case GQ_AEAD_AES_128_GCM:
      algo = GCRY_CIPHER_AES128;
      mode = GCRY_CIPHER_MODE_GCM;
      break;
    case GQ_AEAD_AES_256_GCM:
      algo = GCRY_CIPHER_AES256;
      mode = GCRY_CIPHER_MODE_GCM;
      break;
    case GQ_AEAD_CHACHA20_POLY1305:
      algo = GCRY_CIPHER_CHACHA20;
      mode = GCRY_CIPHER_MODE_POLY1305;
      break;
    default:
      return NULL;
    }
  a = calloc (1, sizeof *a);
  if (a == NULL)
    return NULL;
  if (gcry_cipher_open (&a->h, algo, mode, 0))
    {
      free (a);
      return NULL;
    }
  if (gcry_cipher_setkey (a->h, key, keylen))
    {
      gcry_cipher_close (a->h);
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
  gcry_cipher_close (a->h);
  free (a);
}

/* Give the context the nonce an encryption is to use.  The protocols make
   it (RFC 8446 section 5.3, RFC 9001 section 5.3: the static IV with the
   record or packet number), and libgcrypt's FIPS mode will not take such a
   nonce with gcry_cipher_setiv for encryption ("invalid state"): it wants to
   have made the IV itself.  The nonce is handed over to it as the fixed
   field of an IV it generates with nothing added, which it takes and which
   gives the same bytes; gcry_cipher_geniv then says what it will use.
   Decryption is not restricted, and uses gcry_cipher_setiv as before.  */
static int
seal_nonce (gqb_aead *a, const uint8_t *nonce)
{
  uint8_t used[GQ_AEAD_NONCE_LEN];

  if (!gcry_fips_mode_active ())
    return gcry_cipher_setiv (a->h, nonce, GQ_AEAD_NONCE_LEN) != 0;
  return gcry_cipher_setup_geniv (a->h, GCRY_CIPHER_GENIV_METHOD_CONCAT,
                                  nonce, GQ_AEAD_NONCE_LEN, used, 0)
    || gcry_cipher_geniv (a->h, used, sizeof used)
    || memcmp (used, nonce, sizeof used) != 0;
}

int
gqb_aead_seal (gqb_aead *a, const uint8_t *nonce, const void *aad,
               size_t aadlen, const void *pt, size_t ptlen, uint8_t *out)
{
  if (gcry_cipher_reset (a->h)
      || seal_nonce (a, nonce)
      || (aadlen > 0 && gcry_cipher_authenticate (a->h, aad, aadlen))
      || (ptlen > 0 && gcry_cipher_encrypt (a->h, out, ptlen, pt, ptlen))
      || gcry_cipher_gettag (a->h, out + ptlen, GQ_AEAD_TAG_LEN))
    return GQ_ERR_CRYPTO;
  return GQ_OK;
}

int
gqb_aead_open (gqb_aead *a, const uint8_t *nonce, const void *aad,
               size_t aadlen, const void *ct, size_t ctlen, uint8_t *out)
{
  size_t ptlen = ctlen - GQ_AEAD_TAG_LEN;

  if (gcry_cipher_reset (a->h)
      || gcry_cipher_setiv (a->h, nonce, GQ_AEAD_NONCE_LEN)
      || (aadlen > 0 && gcry_cipher_authenticate (a->h, aad, aadlen))
      || (ptlen > 0 && gcry_cipher_decrypt (a->h, out, ptlen, ct, ptlen))
      || gcry_cipher_checktag (a->h, (const uint8_t *) ct + ptlen,
                               GQ_AEAD_TAG_LEN))
    return GQ_ERR_CRYPTO;
  return GQ_OK;
}

/* The header protection mask is the ChaCha20 block function, or AES in ECB
   mode for one block.  */
gqb_hp *
gqb_hp_new (enum gq_aead alg, const uint8_t *hp_key, size_t keylen)
{
  gqb_hp *h;
  int algo, mode;

  switch (alg)
    {
    case GQ_AEAD_AES_128_GCM:
      algo = GCRY_CIPHER_AES128;
      mode = GCRY_CIPHER_MODE_ECB;
      break;
    case GQ_AEAD_AES_256_GCM:
      algo = GCRY_CIPHER_AES256;
      mode = GCRY_CIPHER_MODE_ECB;
      break;
    case GQ_AEAD_CHACHA20_POLY1305:
      algo = GCRY_CIPHER_CHACHA20;
      mode = GCRY_CIPHER_MODE_STREAM;
      break;
    default:
      return NULL;
    }
  h = calloc (1, sizeof *h);
  if (h == NULL)
    return NULL;
  h->alg = alg;
  if (gcry_cipher_open (&h->h, algo, mode, 0))
    {
      free (h);
      return NULL;
    }
  if (gcry_cipher_setkey (h->h, hp_key, keylen))
    {
      gcry_cipher_close (h->h);
      free (h);
      return NULL;
    }
  return h;
}

void
gqb_hp_free (gqb_hp *h)
{
  if (h == NULL)
    return;
  gcry_cipher_close (h->h);
  free (h);
}

int
gqb_hp_mask (gqb_hp *h, const uint8_t sample[GQ_HP_SAMPLE_LEN],
             uint8_t mask[GQ_HP_MASK_LEN])
{
  uint8_t block[GQ_HP_SAMPLE_LEN];

  if (h->alg == GQ_AEAD_CHACHA20_POLY1305)
    {
      /* Counter is the first four sample bytes (little endian) and the
         nonce the remaining twelve; libgcrypt's ChaCha20 accepts exactly
         that 16-byte layout through setiv.  Encrypting zeros yields the
         keystream.  */
      static const uint8_t zeros[GQ_HP_MASK_LEN];

      if (gcry_cipher_setiv (h->h, sample, GQ_HP_SAMPLE_LEN)
          || gcry_cipher_encrypt (h->h, mask, GQ_HP_MASK_LEN, zeros,
                                  GQ_HP_MASK_LEN))
        return GQ_ERR_CRYPTO;
      return GQ_OK;
    }
  if (gcry_cipher_encrypt (h->h, block, sizeof block, sample,
                           GQ_HP_SAMPLE_LEN))
    return GQ_ERR_CRYPTO;
  memcpy (mask, block, GQ_HP_MASK_LEN);
  gq_wipe (block, sizeof block);
  return GQ_OK;
}

/* ------------------------------------------------------------------ */
/* Key exchange                                                       */
/* ------------------------------------------------------------------ */

struct curve
{
  int algo;			/* gcry_kem algorithm, raw ECDH.  */
  const char *name;		/* libgcrypt's name for a NIST curve.  */
  size_t pub, sec, raw;		/* Public key, scalar and the KEM's raw output.  */
  size_t shared;		/* What the TLS secret keeps of it.  */
};

static const struct curve *
curve_of (enum gqb_curve c)
{
  static const struct curve x25519 = { GCRY_KEM_RAW_X25519, NULL, 32, 32,
                                       32, 32 };
  static const struct curve p256 = { GCRY_KEM_RAW_P256R1, "NIST P-256", 65,
                                     32, 65, 32 };
  static const struct curve p384 = { GCRY_KEM_RAW_P384R1, "NIST P-384", 97,
                                     48, 97, 48 };

  return c == GQB_CURVE_X25519 ? &x25519 : c == GQB_CURVE_P256 ? &p256
         : c == GQB_CURVE_P384 ? &p384 : NULL;
}

/* For the NIST curves libgcrypt returns the whole point (0x04 x y) as the
   raw result; TLS wants x alone (RFC 8446 section 7.4.2).  */
static int
curve_shared (const struct curve *k, const uint8_t *raw, uint8_t *shared)
{
  if (k->name != NULL)
    {
      if (raw[0] != 0x04)
        return GQ_ERR_CRYPTO;
      memcpy (shared, raw + 1, k->shared);
    }
  else
    memcpy (shared, raw, k->shared);
  return GQ_OK;
}

int
gqb_ec_keypair (enum gqb_curve c, uint8_t *pub, uint8_t *sec)
{
  const struct curve *k = curve_of (c);

  if (k == NULL)
    return GQ_ERR_UNSUPPORTED;
  return gcry_kem_keypair (k->algo, pub, k->pub, sec, k->sec)
         ? GQ_ERR_CRYPTO : GQ_OK;
}

int
gqb_ec_encap (enum gqb_curve c, const uint8_t *peer, uint8_t *pub,
              uint8_t *shared)
{
  const struct curve *k = curve_of (c);
  uint8_t raw[97];
  int r;

  if (k == NULL)
    return GQ_ERR_UNSUPPORTED;
  if (gcry_kem_encap (k->algo, peer, k->pub, pub, k->pub, raw, k->raw, NULL,
                      0))
    return GQ_ERR_CRYPTO;
  r = curve_shared (k, raw, shared);
  gq_wipe (raw, sizeof raw);
  return r;
}

int
gqb_ec_decap (enum gqb_curve c, const uint8_t *sec, const uint8_t *peer,
              uint8_t *shared)
{
  const struct curve *k = curve_of (c);
  uint8_t raw[97];
  int r;

  if (k == NULL)
    return GQ_ERR_UNSUPPORTED;
  if (gcry_kem_decap (k->algo, sec, k->sec, peer, k->pub, raw, k->raw, NULL,
                      0))
    return GQ_ERR_CRYPTO;
  r = curve_shared (k, raw, shared);
  gq_wipe (raw, sizeof raw);
  return r;
}

int
gqb_ec_point_ok (enum gqb_curve c, const uint8_t *q)
{
  const struct curve *k = curve_of (c);
  gcry_ctx_t ctx = NULL;
  gcry_mpi_t x = NULL, y = NULL, p = NULL;
  gcry_mpi_point_t pt = NULL;
  size_t half;
  int ok = 0;

  if (k == NULL || k->name == NULL)
    return k != NULL;
  half = (k->pub - 1) / 2;
  if (q[0] != 0x04 || gcry_mpi_ec_new (&ctx, NULL, k->name))
    return 0;
  if (gcry_mpi_scan (&x, GCRYMPI_FMT_USG, q + 1, half, NULL) == 0
      && gcry_mpi_scan (&y, GCRYMPI_FMT_USG, q + 1 + half, half, NULL) == 0)
    {
      p = gcry_mpi_ec_get_mpi ("p", ctx, 1);
      pt = gcry_mpi_point_new (0);
    }
  if (p != NULL && pt != NULL && gcry_mpi_cmp (x, p) < 0
      && gcry_mpi_cmp (y, p) < 0)
    {
      gcry_mpi_point_set (pt, x, y, GCRYMPI_CONST_ONE);
      ok = gcry_mpi_ec_curve_point (pt, ctx);
    }
  gcry_mpi_point_release (pt);
  gcry_mpi_release (x);
  gcry_mpi_release (y);
  gcry_mpi_release (p);
  gcry_ctx_release (ctx);
  return ok;
}

/* The sizes in backend.h are FIPS 203's; a libgcrypt that disagrees is a
   build error and not a handshake that fails.  */
typedef char mlkem_sizes_agree
  [(GQB_MLKEM512_EK == GCRY_KEM_MLKEM512_PUBKEY_LEN
    && GQB_MLKEM512_DK == GCRY_KEM_MLKEM512_SECKEY_LEN
    && GQB_MLKEM512_CT == GCRY_KEM_MLKEM512_CIPHER_LEN
    && GQB_MLKEM768_EK == GCRY_KEM_MLKEM768_PUBKEY_LEN
    && GQB_MLKEM768_DK == GCRY_KEM_MLKEM768_SECKEY_LEN
    && GQB_MLKEM768_CT == GCRY_KEM_MLKEM768_CIPHER_LEN
    && GQB_MLKEM1024_EK == GCRY_KEM_MLKEM1024_PUBKEY_LEN
    && GQB_MLKEM1024_DK == GCRY_KEM_MLKEM1024_SECKEY_LEN
    && GQB_MLKEM1024_CT == GCRY_KEM_MLKEM1024_CIPHER_LEN
    && GQB_MLKEM_SS == 32) ? 1 : -1];

struct kem
{
  int algo;
  size_t ek, dk, ct;
};

static const struct kem *
kem_of (enum gqb_kem k)
{
  static const struct kem k512 = { GCRY_KEM_MLKEM512, GQB_MLKEM512_EK,
                                   GQB_MLKEM512_DK, GQB_MLKEM512_CT };
  static const struct kem k768 = { GCRY_KEM_MLKEM768, GQB_MLKEM768_EK,
                                   GQB_MLKEM768_DK, GQB_MLKEM768_CT };
  static const struct kem k1024 = { GCRY_KEM_MLKEM1024, GQB_MLKEM1024_EK,
                                    GQB_MLKEM1024_DK, GQB_MLKEM1024_CT };

  return k == GQB_MLKEM512 ? &k512 : k == GQB_MLKEM768 ? &k768
         : k == GQB_MLKEM1024 ? &k1024 : NULL;
}

int
gqb_kem_keypair (enum gqb_kem kid, uint8_t *ek, uint8_t *dk)
{
  const struct kem *k = kem_of (kid);
  /* The coins of FIPS 203 (d and z).  Left to itself libgcrypt draws them at
     its strongest level, for a key that may be long lived, which makes it
     gather jitter entropy on every call: 2.4 milliseconds, more than the
     rest of a handshake.  This key lasts one handshake, like the elliptic
     curve key, which libgcrypt makes at the ordinary strong level, so draw
     them at that.  */
  uint8_t coins[2 * GCRY_KEM_MLKEM_RANDOM_LEN];
  int failed;

  if (k == NULL)
    return GQ_ERR_UNSUPPORTED;
  failed = gqb_random (coins, sizeof coins, 0) != GQ_OK
           || gcry_kem_genkey (k->algo, ek, k->ek, dk, k->dk, coins,
                               sizeof coins);
  gq_wipe (coins, sizeof coins);
  return failed ? GQ_ERR_CRYPTO : GQ_OK;
}

int
gqb_kem_encap (enum gqb_kem kid, const uint8_t *ek, uint8_t *ct, uint8_t *ss)
{
  const struct kem *k = kem_of (kid);

  if (k == NULL)
    return GQ_ERR_UNSUPPORTED;
  return gcry_kem_encap (k->algo, ek, k->ek, ct, k->ct, ss, GQB_MLKEM_SS,
                         NULL, 0) ? GQ_ERR_CRYPTO : GQ_OK;
}

int
gqb_kem_decap (enum gqb_kem kid, const uint8_t *dk, const uint8_t *ct,
               uint8_t *ss)
{
  const struct kem *k = kem_of (kid);

  if (k == NULL)
    return GQ_ERR_UNSUPPORTED;
  return gcry_kem_decap (k->algo, dk, k->dk, ct, k->ct, ss, GQB_MLKEM_SS,
                         NULL, 0) ? GQ_ERR_CRYPTO : GQ_OK;
}

/* ------------------------------------------------------------------ */
/* ML-DSA                                                             */
/* ------------------------------------------------------------------ */

/* How libgcrypt is driven (libgcrypt 1.12, cipher/pubkey-dilithium.c):

   Algorithm names are "dilithium2", "dilithium3" and "dilithium5" for
   ML-DSA-44, -65 and -87.

   Key generation: (genkey (NAME (S <seed>))) gives
   (key-data (public-key (NAME (p <pk>)))
             (private-key (NAME (p <pk>) (s <sk>) (S <seed>)))), the
   deterministic KeyGen_internal of FIPS 204; without the S item it draws a
   seed of its own.

   Signing: (data (raw) (flags no-prefix) (value <M'>) [(random-override
   <rnd>)]) with (private-key (NAME (s <sk>))) is ML-DSA.Sign_internal, the
   hedged one unless rnd is given.  Without the no-prefix flag libgcrypt
   forms M' itself from a (label <ctx>), but an empty label is refused (a
   zero-length atom reads back as absent, and an absent one is an error), and
   the empty context is the one TLS uses.  So the caller forms M' for every
   context, and it is always signed with no-prefix: one path, and the same
   bytes as libgcrypt makes with a label (the tests check the signatures
   against NIST's).

   Verifying: (sig-val (NAME (s <sig>))) and (public-key (NAME (p <pk>)))
   with the same data.  */

static const char *
mldsa_name (enum gqb_mldsa k)
{
  return k == GQB_MLDSA44 ? "dilithium2" : k == GQB_MLDSA65 ? "dilithium3"
         : k == GQB_MLDSA87 ? "dilithium5" : NULL;
}

static size_t
mldsa_sig_len (enum gqb_mldsa k)
{
  return k == GQB_MLDSA44 ? GQB_MLDSA44_SIG : k == GQB_MLDSA65
         ? GQB_MLDSA65_SIG : GQB_MLDSA87_SIG;
}

int
gqb_mldsa_usable (void)
{
  return gcry_pk_test_algo (GCRY_PK_MLDSA) == 0;
}

/* The bytes of the item TOKEN ("p", "s" or "S", all of one size) of the
   list NAME-list of KEY, copied to OUT.  */
static int
item_bytes (gcry_sexp_t list, const char *token, uint8_t *out, size_t want)
{
  gcry_mpi_t m = NULL;
  const void *d;
  unsigned int nbits = 0;
  int r = GQ_ERR_CRYPTO;

  if (gcry_sexp_extract_param (list, NULL, token, &m, NULL) != 0 || m == NULL)
    return GQ_ERR_CRYPTO;
  d = gcry_mpi_get_opaque (m, &nbits);
  if (d != NULL && (nbits + 7) / 8 == want)
    {
      memcpy (out, d, want);
      r = GQ_OK;
    }
  gcry_mpi_release (m);
  return r;
}

int
gqb_mldsa_keygen (enum gqb_mldsa k, const uint8_t seed[GQB_MLDSA_SEED],
                  uint8_t *pk, uint8_t *sk)
{
  const char *name = mldsa_name (k);
  gcry_sexp_t param = NULL, key = NULL, priv = NULL, body = NULL;
  size_t pklen, sklen;
  int r;

  if (name == NULL)
    return GQ_ERR_UNSUPPORTED;
  pklen = k == GQB_MLDSA44 ? GQB_MLDSA44_PK : k == GQB_MLDSA65
          ? GQB_MLDSA65_PK : GQB_MLDSA87_PK;
  sklen = k == GQB_MLDSA44 ? GQB_MLDSA44_SK : k == GQB_MLDSA65
          ? GQB_MLDSA65_SK : GQB_MLDSA87_SK;
  if (gcry_sexp_build (&param, NULL, "(genkey(%s(S%b)))", name,
                       (int) GQB_MLDSA_SEED, seed) != 0)
    return GQ_ERR_NOMEM;
  r = gcry_pk_genkey (&key, param) == 0 ? GQ_OK : GQ_ERR_CRYPTO;
  if (r == GQ_OK)
    {
      priv = gcry_sexp_find_token (key, "private-key", 0);
      body = priv ? gcry_sexp_nth (priv, 1) : NULL;
      if (body == NULL)
        r = GQ_ERR_CRYPTO;
    }
  if (r == GQ_OK)
    r = item_bytes (body, "/p", pk, pklen);
  if (r == GQ_OK)
    r = item_bytes (body, "/s", sk, sklen);
  gcry_sexp_release (body);
  gcry_sexp_release (priv);
  gcry_sexp_release (key);
  gcry_sexp_release (param);
  return r;
}

int
gqb_mldsa_sign (enum gqb_mldsa k, const uint8_t *sk, const uint8_t *msg,
                size_t len, const uint8_t *rnd, uint8_t *sig)
{
  const char *name = mldsa_name (k);
  gcry_sexp_t skey = NULL, data = NULL, res = NULL, body = NULL;
  size_t sklen, want;
  int r;

  if (name == NULL)
    return GQ_ERR_UNSUPPORTED;
  if (len > (size_t) INT_MAX)
    return GQ_ERR_INVAL;
  want = mldsa_sig_len (k);
  sklen = k == GQB_MLDSA44 ? GQB_MLDSA44_SK : k == GQB_MLDSA65
          ? GQB_MLDSA65_SK : GQB_MLDSA87_SK;
  if (gcry_sexp_build (&skey, NULL, "(private-key(%s(s%b)))", name,
                       (int) sklen, sk) != 0)
    return GQ_ERR_NOMEM;
  if ((rnd != NULL
       ? gcry_sexp_build (&data, NULL,
                          "(data(raw)(flags no-prefix)(value%b)"
                          "(random-override%b))", (int) len,
                          msg ? (const void *) msg : (const void *) "", 32, rnd)
       : gcry_sexp_build (&data, NULL,
                          "(data(raw)(flags no-prefix)(value%b))", (int) len,
                          msg ? (const void *) msg : (const void *) "")) != 0)
    {
      gcry_sexp_release (skey);
      return GQ_ERR_NOMEM;
    }
  r = gcry_pk_sign (&res, data, skey) == 0 ? GQ_OK : GQ_ERR_CRYPTO;
  if (r == GQ_OK)
    {
      body = gcry_sexp_nth (res, 1);
      r = body ? item_bytes (body, "/s", sig, want) : GQ_ERR_CRYPTO;
    }
  gcry_sexp_release (body);
  gcry_sexp_release (res);
  gcry_sexp_release (data);
  gcry_sexp_release (skey);
  return r;
}

int
gqb_mldsa_verify (enum gqb_mldsa k, const uint8_t *pk, const uint8_t *msg,
                  size_t len, const uint8_t *sig)
{
  const char *name = mldsa_name (k);
  gcry_sexp_t pkey = NULL, data = NULL, sv = NULL;
  size_t pklen;
  int r;

  if (name == NULL)
    return GQ_ERR_UNSUPPORTED;
  if (len > (size_t) INT_MAX)
    return GQ_ERR_INVAL;
  pklen = k == GQB_MLDSA44 ? GQB_MLDSA44_PK : k == GQB_MLDSA65
          ? GQB_MLDSA65_PK : GQB_MLDSA87_PK;
  if (gcry_sexp_build (&pkey, NULL, "(public-key(%s(p%b)))", name,
                       (int) pklen, pk) != 0)
    return GQ_ERR_NOMEM;
  if (gcry_sexp_build (&data, NULL, "(data(raw)(flags no-prefix)(value%b))",
                       (int) len, msg ? (const void *) msg : (const void *) "")
      != 0)
    {
      gcry_sexp_release (pkey);
      return GQ_ERR_NOMEM;
    }
  if (gcry_sexp_build (&sv, NULL, "(sig-val(%s(s%b)))", name,
                       (int) mldsa_sig_len (k), sig) != 0)
    {
      gcry_sexp_release (data);
      gcry_sexp_release (pkey);
      return GQ_ERR_NOMEM;
    }
  r = gcry_pk_verify (sv, data, pkey) == 0 ? GQ_OK : GQ_ERR_CRYPTO;
  gcry_sexp_release (sv);
  gcry_sexp_release (data);
  gcry_sexp_release (pkey);
  return r;
}
