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

#include <stdlib.h>
#include <string.h>

#include <gcrypt.h>

#include <quickstep/status.h>
#include <quickstep/crypto.h>

#include "backend.h"

#define GQ_MIN_GCRYPT "1.12.0"

int
gqb_init (void)
{
  if (gcry_control (GCRYCTL_INITIALIZATION_FINISHED_P))
    return GQ_OK;
  if (!gcry_check_version (GQ_MIN_GCRYPT))
    return GQ_ERR_CRYPTO;
  /* Try for a secure-memory pool before secrets are allocated.  If the
     platform cannot provide one (a container, an exhausted RLIMIT_MEMLOCK),
     libgcrypt falls back to ordinary memory, and would say so on stderr,
     which this library never writes to (status.h): the warning is turned
     off first.  An application that needs stronger guarantees, or wants the
     warning, initialises libgcrypt itself before the first call here.  */
  gcry_control (GCRYCTL_DISABLE_SECMEM_WARN);
  (void) gcry_control (GCRYCTL_INIT_SECMEM, 32768, 0);
  gcry_control (GCRYCTL_INITIALIZATION_FINISHED, 0);
  return GQ_OK;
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

int
gqb_aead_seal (gqb_aead *a, const uint8_t *nonce, const void *aad,
               size_t aadlen, const void *pt, size_t ptlen, uint8_t *out)
{
  if (gcry_cipher_reset (a->h)
      || gcry_cipher_setiv (a->h, nonce, GQ_AEAD_NONCE_LEN)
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
