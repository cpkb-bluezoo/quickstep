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

/* Thin cryptographic layer.

   Every primitive (hash, HMAC, AEAD, block/stream cipher for header
   protection, random) is delegated to libgcrypt.  This module adds only
   the protocol glue that TLS 1.3 defines on top of primitives:
   HKDF-Extract/Expand (RFC 5869) and HKDF-Expand-Label (RFC 8446
   section 7.1).  QUIC-specific derivation lives in protect.h.

   Only AEAD suites are offered.  There is deliberately no CBC, no RC4
   and no MD5/SHA-1 here.

   All functions return a gq_status.  Output buffers are exact-size; no
   function allocates.  Call gq_crypto_start once, before creating
   threads, or initialise libgcrypt yourself: nothing else in the library
   starts it, so no two threads can race to.  */

#ifndef QUICKSTEP_CRYPTO_H
#define QUICKSTEP_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The set of algorithms the library runs.  The default is everything its
   policy lists.  FIPS is what the crypto library's FIPS module accepts: it
   puts libgcrypt into FIPS mode, drops ChaCha20-Poly1305, X25519 (alone or in
   a hybrid) and Ed25519 from the policy, and, with an X.509 backend, needs
   that backend in FIPS mode too.  A library that is in FIPS mode, however it
   came to be (a system setting, or the application), always runs the FIPS
   profile whichever is asked for: the library does what the crypto library
   does.  */
enum gq_crypto_profile
{
  GQ_CRYPTO_NONE = 0,		/* Not running (gq_crypto_active_profile).  */
  GQ_CRYPTO_DEFAULT,
  GQ_CRYPTO_FIPS
};

/* Start the crypto library under PROFILE, or find it started and check that
   it runs it.  This is the one call that is not safe to make from two
   threads at once, and it is made once, before any other call that needs
   cryptography: until it, or the application's own initialisation of
   libgcrypt, has happened, every one of them returns GQ_ERR_NOT_STARTED
   and starts nothing.  Later calls do nothing and may come from any thread.

   It turns off libgcrypt's warning about insecure memory, since the library
   never writes to stderr, and asks for a 32 KiB secure-memory pool.  An
   application that wants to set libgcrypt up differently initialises it
   itself, and then needs no call to this at all; the profile is then
   whatever libgcrypt is in.

   GQ_ERR_INVAL for a PROFILE that is not DEFAULT or FIPS, GQ_ERR_CRYPTO if
   libgcrypt is too old or fails to start, and GQ_ERR_UNSUPPORTED if FIPS was
   asked for and cannot be had: the library is already running in another
   mode (it cannot be changed), or has no FIPS mode, or the X.509 backend is
   not in FIPS mode.  Nothing is started in the last case.  */
int gq_crypto_start (enum gq_crypto_profile profile);

/* The profile the library runs, GQ_CRYPTO_NONE if it is not started.  */
enum gq_crypto_profile gq_crypto_active_profile (void);

/* Fill BUF with LEN cryptographically strong random bytes.  */
int gq_random (void *buf, size_t len);

/* The same for keys that are kept: a token, ticket or cookie key, the
   stateless reset key.  libgcrypt asks its strongest level for long-term keys
   (it may wait for entropy, once); gq_random is for nonces, connection IDs
   and the like.  */
int gq_random_key (void *buf, size_t len);

/* Constant-time comparison of two N-byte buffers: 1 if equal, else 0.
   Use for every comparison involving a MAC, tag or token.  */
int gq_ct_equal (const void *a, const void *b, size_t n);

/* Overwrite SECRET with zeros in a way the compiler may not elide.  */
void gq_wipe (void *secret, size_t len);

/* ---- Hashes and HMAC ---- */

enum gq_hash
{
  GQ_HASH_SHA256 = 1,
  GQ_HASH_SHA384
};

/* Digest length in bytes, or 0 for an unknown algorithm.  */
size_t gq_hash_size (enum gq_hash alg);

/* Hash DATA into OUT, which must be exactly gq_hash_size (ALG) bytes.  */
int gq_hash_compute (enum gq_hash alg, const void *data, size_t len,
                     uint8_t *out, size_t outlen);

/* HMAC of DATA under KEY into OUT (exactly gq_hash_size (ALG) bytes).  */
int gq_hmac (enum gq_hash alg, const void *key, size_t keylen,
             const void *data, size_t len, uint8_t *out, size_t outlen);

/* SHA-512 of DATA into OUT (64 bytes), in one call.  This is a primitive for
   callers, such as SMB 3.1.1 pre-authentication integrity.  It is not an
   enum gq_hash value: no suite the library negotiates uses SHA-512, and the
   transcript and key schedule treat that enum as SHA-256 and SHA-384 only.
   Returns GQ_ERR_INVAL if OUT is NULL or DATA is NULL with LEN above zero,
   and GQ_ERR_CRYPTO if libgcrypt cannot compute it.  */
int gq_sha512 (const void *data, size_t len, uint8_t out[64]);

/* AES-128-CMAC (NIST SP 800-38B, RFC 4493) of DATA under the 16-byte KEY into
   OUT (the 16-byte tag), in one call.  This computes the tag; the caller
   compares it, with gq_ct_equal.  There is no AES-256-CMAC.  Returns
   GQ_ERR_INVAL if KEY or OUT is NULL or DATA is NULL with LEN above zero,
   and GQ_ERR_CRYPTO if libgcrypt fails.  */
int gq_cmac_aes128 (const uint8_t key[16], const void *data, size_t len,
                    uint8_t out[16]);

/* ---- HKDF ---- */

/* HKDF-Extract.  An empty SALT means a string of zeros as in RFC 5869.
   PRK must be exactly gq_hash_size (ALG) bytes.  */
int gq_hkdf_extract (enum gq_hash alg, const void *salt, size_t saltlen,
                     const void *ikm, size_t ikmlen,
                     uint8_t *prk, size_t prklen);

/* HKDF-Expand to exactly OUTLEN bytes (at most 255 hash lengths).  */
int gq_hkdf_expand (enum gq_hash alg, const void *prk, size_t prklen,
                    const void *info, size_t infolen,
                    uint8_t *out, size_t outlen);

/* HKDF-Expand-Label (RFC 8446 section 7.1).  LABEL is given without the
   "tls13 " prefix, which is added here.  CONTEXT may be empty.  The _v
   form takes DTLS nonzero to use the "dtls13" prefix of RFC 9147
   section 5.9 instead (note: no trailing space).  */
int gq_hkdf_expand_label (enum gq_hash alg,
                          const void *secret, size_t secretlen,
                          const char *label,
                          const void *context, size_t contextlen,
                          uint8_t *out, size_t outlen);
int gq_hkdf_expand_label_v (enum gq_hash alg, int dtls,
                            const void *secret, size_t secretlen,
                            const char *label,
                            const void *context, size_t contextlen,
                            uint8_t *out, size_t outlen);

/* ---- AEAD and header protection ---- */

enum gq_aead
{
  GQ_AEAD_AES_128_GCM = 1,
  GQ_AEAD_AES_256_GCM,
  GQ_AEAD_CHACHA20_POLY1305
};

#define GQ_AEAD_NONCE_LEN 12
#define GQ_AEAD_TAG_LEN 16
#define GQ_HP_SAMPLE_LEN 16
#define GQ_HP_MASK_LEN 5

size_t gq_aead_key_size (enum gq_aead alg);	/* 0 if unknown.  */

/* Hash used by the TLS 1.3 cipher suite that pairs with ALG
   (SHA-384 for AES-256-GCM, SHA-256 otherwise).  */
enum gq_hash gq_aead_hash (enum gq_aead alg);

/* Encrypt PT (PTLEN bytes) into OUT as ciphertext followed by the
   16-byte tag; OUTLEN must be PTLEN + GQ_AEAD_TAG_LEN.  PT and OUT may
   be the same buffer.  NONCE is 12 bytes.  */
int gq_aead_seal (enum gq_aead alg, const uint8_t *key, size_t keylen,
                  const uint8_t *nonce,
                  const void *aad, size_t aadlen,
                  const void *pt, size_t ptlen,
                  uint8_t *out, size_t outlen);

/* Verify and decrypt CT (ciphertext followed by tag, CTLEN bytes) into
   OUT, which must hold CTLEN - GQ_AEAD_TAG_LEN bytes.  On failure
   returns GQ_ERR_CRYPTO and OUT is zeroed.  CT and OUT may coincide.  */
int gq_aead_open (enum gq_aead alg, const uint8_t *key, size_t keylen,
                  const uint8_t *nonce,
                  const void *aad, size_t aadlen,
                  const void *ct, size_t ctlen,
                  uint8_t *out, size_t outlen);

/* QUIC header-protection mask (RFC 9001 section 5.4): MASK receives
   GQ_HP_MASK_LEN bytes from the 16-byte SAMPLE.  AES-GCM suites use
   AES-ECB, ChaCha20-Poly1305 uses the ChaCha20 block function.  */
int gq_hp_mask (enum gq_aead alg, const uint8_t *hp_key, size_t keylen,
                const uint8_t sample[GQ_HP_SAMPLE_LEN],
                uint8_t mask[GQ_HP_MASK_LEN]);

/* Single-block AES-128 ECB encryption and decryption: the primitives
   quiclb.h builds connection ID encryption on
   (draft-ietf-quic-load-balancers section 5.4).  BLOCK and OUT are 16
   bytes each and may coincide.  */
int gq_aes128_ecb_encrypt (const uint8_t key[16], const uint8_t block[16],
                           uint8_t out[16]);
int gq_aes128_ecb_decrypt (const uint8_t key[16], const uint8_t block[16],
                           uint8_t out[16]);

#ifdef __cplusplus
}
#endif

#endif /* QUICKSTEP_CRYPTO_H */
