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

/* HPKE (RFC 9180), base mode, which Encrypted Client Hello (RFC 9849) uses to
   seal a ClientHello.  The pieces come from the library's own HKDF, AEADs and
   key exchange, so nothing here depends on the crypto backend.

   Supported: the KEMs DHKEM(X25519, HKDF-SHA256) and DHKEM(P-256,
   HKDF-SHA256); the KDFs HKDF-SHA256 and HKDF-SHA384; the AEADs AES-128-GCM,
   AES-256-GCM and ChaCha20-Poly1305.  HKDF-SHA512 is not, for the library has
   no SHA-512.  Not done: the other modes (PSK, authenticated), the export
   interface and the export-only AEAD, none of which ECH uses.  */

#ifndef QUICKSTEP_HPKE_H
#define QUICKSTEP_HPKE_H

#include <stddef.h>
#include <stdint.h>

#include <quickstep/crypto.h>

/* The identifiers of RFC 9180 section 7.  */
enum gqi_hpke_kem
{
  GQI_HPKE_KEM_P256 = 0x0010,
  GQI_HPKE_KEM_X25519 = 0x0020
};
enum gqi_hpke_kdf
{
  GQI_HPKE_KDF_SHA256 = 0x0001,
  GQI_HPKE_KDF_SHA384 = 0x0002
};
enum gqi_hpke_aead
{
  GQI_HPKE_AEAD_AES_128_GCM = 0x0001,
  GQI_HPKE_AEAD_AES_256_GCM = 0x0002,
  GQI_HPKE_AEAD_CHACHA20_POLY1305 = 0x0003
};

#define GQI_HPKE_PK_MAX 65		/* An encoded public key (Npk) and the
					   encapsulated key (Nenc).  */
#define GQI_HPKE_SK_MAX 32		/* A private key (Nsk).  */

/* The state of one sender or receiver, after setup.  Seal or open each
   message in turn: the nonce is the base nonce with the message's number
   mixed in, so both ends have to keep to the same order.  KEY and BASE_NONCE
   are for the tests to look at.  */
typedef struct gqi_hpke_ctx
{
  enum gq_aead aead;
  uint8_t key[32];
  size_t key_len;
  uint8_t base_nonce[GQ_AEAD_NONCE_LEN];
  uint64_t seq;
} gqi_hpke_ctx;

/* Is this a combination that is supported, by the library and by the profile
   running (the FIPS one has no ChaCha20-Poly1305)?  */
int gqi_hpke_suite_ok (unsigned kem, unsigned kdf, unsigned aead);

/* The size of an encoded public key (and of the encapsulated key) of KEM,
   and of a private key, or 0 for a KEM that is not supported.  */
size_t gqi_hpke_pk_len (unsigned kem);
size_t gqi_hpke_sk_len (unsigned kem);

/* A new key pair for KEM: PK gets gqi_hpke_pk_len bytes and SK
   gqi_hpke_sk_len.  */
int gqi_hpke_keypair (unsigned kem, uint8_t *pk, uint8_t *sk);

/* SetupBaseS (RFC 9180 section 5.1.1): seal to the public key PK of the
   recipient, with INFO bound into the keys.  ENC (gqi_hpke_pk_len (KEM) bytes)
   is what the recipient needs, with the same INFO, to open.  GQ_ERR_UNSUPPORTED
   for a suite that is not supported, GQ_ERR_INVAL for a key of the wrong size,
   GQ_ERR_CRYPTO for one that is not a point of the curve or that gives a
   degenerate result.  */
int gqi_hpke_setup_s (unsigned kem, unsigned kdf, unsigned aead,
                      const uint8_t *pk, size_t pk_len,
                      const uint8_t *info, size_t info_len,
                      uint8_t *enc, gqi_hpke_ctx *ctx);

/* The same with the ephemeral key pair PKE, SKE given, for the known-answer
   tests, which have to use the RFC's.  Not for anything else: an ephemeral key
   used twice gives away the plaintext.  */
int gqi_hpke_setup_s_with (unsigned kem, unsigned kdf, unsigned aead,
                           const uint8_t *pke, const uint8_t *ske,
                           const uint8_t *pk, size_t pk_len,
                           const uint8_t *info, size_t info_len,
                           gqi_hpke_ctx *ctx);

/* SetupBaseR (RFC 9180 section 5.1.1): open what was sealed to the key pair
   PK, SK, which the caller keeps together, given the ENC the sender made.  */
int gqi_hpke_setup_r (unsigned kem, unsigned kdf, unsigned aead,
                      const uint8_t *enc, size_t enc_len,
                      const uint8_t *sk, size_t sk_len,
                      const uint8_t *pk, size_t pk_len,
                      const uint8_t *info, size_t info_len,
                      gqi_hpke_ctx *ctx);

/* Seal PT with AAD into OUT, which must be PT_LEN + GQ_AEAD_TAG_LEN bytes.  */
int gqi_hpke_seal (gqi_hpke_ctx *ctx, const void *aad, size_t aad_len,
                   const void *pt, size_t pt_len, uint8_t *out,
                   size_t out_len);

/* Open CT (with its tag) with AAD into OUT, which must be CT_LEN -
   GQ_AEAD_TAG_LEN bytes.  A message that does not open leaves the context
   where it was, so that the next one that is genuine can.  */
int gqi_hpke_open (gqi_hpke_ctx *ctx, const void *aad, size_t aad_len,
                   const void *ct, size_t ct_len, uint8_t *out,
                   size_t out_len);

/* Wipe CTX.  */
void gqi_hpke_wipe (gqi_hpke_ctx *ctx);

#endif /* QUICKSTEP_HPKE_H */
