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

/* The cryptographic backend: everything the library asks of the library
   that supplies its primitives.

   No other file includes a header of libgcrypt or GnuTLS.  The protocol
   code (crypto.c, transcript.c and everything above them) is written
   against this header, and one file, selected when the library is
   configured (--with-crypto), implements it: be_gcrypt.c for libgcrypt.
   A backend for another library supplies the same functions and nothing
   else changes.

   What stays outside a backend, because it is the same whichever library
   does the arithmetic: argument checking, HKDF and HKDF-Expand-Label, the
   transcript, the cipher contexts' reference counts, the wiping of secrets
   and the constant-time comparison.

   A backend can rely on its callers having checked their arguments: sizes
   are right, pointers are not NULL where a length above zero says they
   must not be, the algorithm is one the caller has already found a size
   for.  What it must do is say, with GQ_ERR_UNSUPPORTED, that it does not
   have an algorithm, and with GQ_ERR_CRYPTO or GQ_ERR_NOMEM that a call
   failed; it must not abort.  None of these functions is called from more
   than one thread on the same object at once.  Internal: not exported.  */

#ifndef QUICKSTEP_BACKEND_H
#define QUICKSTEP_BACKEND_H

#include <stddef.h>
#include <stdint.h>

#include <quickstep/crypto.h>

/* ---- Library ---- */

/* Make the library ready, once; later calls do nothing.  GQ_ERR_CRYPTO if it
   is too old or cannot start.  gq_crypto_init calls this; so does every
   other function here that needs the library, through its caller, so that
   a backend need not.  Not safe to run for the first time from two threads
   at once.  */
int gqb_init (void);

/* Fill BUF with random bytes: for nonces, connection IDs and the like, or,
   with KEY nonzero, for keys that are kept (a token, ticket or cookie key,
   the stateless reset key), where a backend should ask for its strongest
   source even if it has to wait for entropy.  */
int gqb_random (void *buf, size_t len, int key);

/* ---- Hashes, HMAC, CMAC ---- */

/* The digest of DATA, gq_hash_size (ALG) bytes, into OUT.  */
int gqb_hash (enum gq_hash alg, const void *data, size_t len, uint8_t *out);

/* SHA-512 of DATA into OUT (64 bytes); GQ_ERR_CRYPTO if the library lacks
   it (it is not in the FIPS list of every build).  */
int gqb_sha512 (const void *data, size_t len, uint8_t out[64]);

/* One buffer of the message of gqb_hmac.  */
struct gqb_part
{
  const void *data;
  size_t len;			/* May be zero, and DATA then NULL.  */
};

/* HMAC under KEY of the PARTS (NPARTS of them, in order, as if joined),
   gq_hash_size (ALG) bytes into OUT.  Done in one call without leaving a
   context open or a key behind: HKDF makes dozens of these in a handshake.  */
int gqb_hmac (enum gq_hash alg, const void *key, size_t keylen,
              const struct gqb_part *parts, int nparts, uint8_t *out);

/* AES-128-CMAC of DATA into OUT (16 bytes).  */
int gqb_cmac_aes128 (const uint8_t key[16], const void *data, size_t len,
                     uint8_t out[16]);

/* One block of AES-128 in ECB mode, encrypted or (DECRYPT nonzero)
   decrypted; BLOCK and OUT may coincide.  */
int gqb_aes128_ecb (const uint8_t key[16], const uint8_t block[16],
                    uint8_t out[16], int decrypt);

/* ---- Incremental hash (the handshake transcript) ---- */

typedef struct gqb_md gqb_md;

/* A new hash of ALG, or NULL.  */
gqb_md *gqb_md_new (enum gq_hash alg);

/* A copy of M with everything written to it so far, or NULL.  */
gqb_md *gqb_md_copy (const gqb_md *m);

void gqb_md_write (gqb_md *m, const void *data, size_t len);

/* The digest (gq_hash_size bytes) of what has been written, into OUT; M
   can be written to afterwards.  GQ_ERR_NOMEM if a copy cannot be made.  */
int gqb_md_peek (const gqb_md *m, uint8_t *out);

/* Forget everything written.  */
void gqb_md_reset (gqb_md *m);

void gqb_md_free (gqb_md *m);

/* ---- AEAD and header protection, with the key set once ---- */

typedef struct gqb_aead gqb_aead;
typedef struct gqb_hp gqb_hp;

/* A context for ALG's AEAD under KEY (gq_aead_key_size bytes), or for the
   header protection mask under HP_KEY; NULL if it cannot be made.  Making
   one is the expensive part (an allocation, a key schedule, and with some
   libraries an entropy poll): the library makes one per key and uses it for
   every packet.  Freeing wipes what the library kept of the key.  */
gqb_aead *gqb_aead_new (enum gq_aead alg, const uint8_t *key, size_t keylen);
gqb_hp *gqb_hp_new (enum gq_aead alg, const uint8_t *hp_key, size_t keylen);
void gqb_aead_free (gqb_aead *a);
void gqb_hp_free (gqb_hp *h);

/* Encrypt PTLEN bytes at PT into OUT as ciphertext and then the 16-byte
   tag (PTLEN + GQ_AEAD_TAG_LEN bytes); PT and OUT may coincide.  NONCE is
   GQ_AEAD_NONCE_LEN bytes.  */
int gqb_aead_seal (gqb_aead *a, const uint8_t *nonce, const void *aad,
                   size_t aadlen, const void *pt, size_t ptlen, uint8_t *out);

/* Verify and decrypt CT (CTLEN bytes, ciphertext and then tag, at least
   GQ_AEAD_TAG_LEN) into OUT (CTLEN - GQ_AEAD_TAG_LEN bytes); GQ_ERR_CRYPTO
   if the tag is wrong.  What OUT then holds is the caller's to wipe.  */
int gqb_aead_open (gqb_aead *a, const uint8_t *nonce, const void *aad,
                   size_t aadlen, const void *ct, size_t ctlen, uint8_t *out);

/* The header protection mask (RFC 9001 section 5.4.1) of the 16-byte
   SAMPLE into MASK (GQ_HP_MASK_LEN bytes).  */
int gqb_hp_mask (gqb_hp *h, const uint8_t sample[GQ_HP_SAMPLE_LEN],
                 uint8_t mask[GQ_HP_MASK_LEN]);

#endif /* QUICKSTEP_BACKEND_H */
