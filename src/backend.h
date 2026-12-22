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


/* ---- Key exchange ---- */

/* The curves of the key_share groups.  Sizes in bytes, which every backend
   agrees on because they are what goes on the wire: an X25519 key (public
   and secret) and its shared secret are 32; a NIST curve's public key is the
   uncompressed SEC1 point (0x04, x, y: 65 and 97), its secret the scalar
   (32 and 48) and its shared secret the x coordinate (32 and 48).  */
enum gqb_curve
{
  GQB_CURVE_X25519 = 1,
  GQB_CURVE_P256,
  GQB_CURVE_P384
};

/* A key pair.  The scalar of X25519 is the 32 bytes RFC 7748 clamps when it
   is used.  */
int gqb_ec_keypair (enum gqb_curve c, uint8_t *pub, uint8_t *sec);

/* The server's half: make an ephemeral key pair, write its public key to PUB
   and the shared secret with PEER to SHARED.  A NIST curve's PEER has been
   checked with gqb_ec_point_ok by the caller; an X25519 result of all zeros
   is rejected by the caller, not here.  GQ_ERR_CRYPTO if PEER is not
   acceptable.  */
int gqb_ec_encap (enum gqb_curve c, const uint8_t *peer, uint8_t *pub,
                  uint8_t *shared);

/* The client's half: the shared secret of the scalar SEC and PEER.  */
int gqb_ec_decap (enum gqb_curve c, const uint8_t *sec, const uint8_t *peer,
                  uint8_t *shared);

/* Is Q (the size of a public key of C) a point of the curve, in the
   uncompressed form with both coordinates less than the field's prime
   (RFC 8446 section 4.2.8.2)?  For a NIST curve only: X25519 takes every 32
   bytes.  Nonzero if so.  An unchecked point is an invalid-curve attack, so
   this is asked whatever library does the multiplication.  */
int gqb_ec_point_ok (enum gqb_curve c, const uint8_t *q);

/* ML-KEM (FIPS 203).  Sizes: the encapsulation key, the decapsulation key
   (the expanded form of 2400 bytes for ML-KEM-768, not the 64-byte seed),
   the ciphertext, and a shared secret of 32.  */
enum gqb_kem
{
  GQB_MLKEM512 = 1,
  GQB_MLKEM768,
  GQB_MLKEM1024
};

#define GQB_MLKEM512_EK 800
#define GQB_MLKEM512_DK 1632
#define GQB_MLKEM512_CT 768
#define GQB_MLKEM768_EK 1184
#define GQB_MLKEM768_DK 2400
#define GQB_MLKEM768_CT 1088
#define GQB_MLKEM1024_EK 1568
#define GQB_MLKEM1024_DK 3168
#define GQB_MLKEM1024_CT 1568
#define GQB_MLKEM_SS 32

/* A key pair.  The key lasts one handshake, like the elliptic curve key, so
   a backend draws its randomness at the ordinary strong level
   (gqb_random with KEY zero) and not at its strongest: with libgcrypt that
   is the difference between microseconds and a jitter entropy gathering of
   2.4 milliseconds a call.  */
int gqb_kem_keypair (enum gqb_kem k, uint8_t *ek, uint8_t *dk);

/* Encapsulate to EK: the ciphertext into CT and the secret into SS.  */
int gqb_kem_encap (enum gqb_kem k, const uint8_t *ek, uint8_t *ct,
                   uint8_t *ss);

/* Decapsulate CT with DK.  A forged ciphertext yields an unrelated secret
   (implicit rejection) and not an error.  */
int gqb_kem_decap (enum gqb_kem k, const uint8_t *dk, const uint8_t *ct,
                   uint8_t *ss);

#endif /* QUICKSTEP_BACKEND_H */
