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

/* The AWS-LC backend for X.509 keys and signatures, and for certificate path
   validation (backend.h).  AWS-LC has ML-DSA in its own key type, so the
   library does ML-DSA certificates and signatures through this file, with
   no help from the primitives (be_awslc.c).  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/bytestring.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/obj.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <quickstep/status.h>
#include <quickstep/policy.h>

#include "backend.h"

#define MIN_RSA_BITS 2048

static const uint8_t no_bytes[1];

struct gqb_pubkey
{
  EVP_PKEY *key;
};

struct gqb_privkey
{
  EVP_PKEY *key;
};

/* ------------------------------------------------------------------ */
/* Schemes and keys                                                   */
/* ------------------------------------------------------------------ */

/* The digest a scheme names, or NULL for those that take none (Ed25519 and
   ML-DSA sign the message itself).  */
static const EVP_MD *
scheme_md (unsigned scheme)
{
  switch (scheme)
    {
    case GQ_SIG_ECDSA_SECP256R1_SHA256:
    case GQ_SIG_RSA_PKCS1_SHA256:
    case GQ_SIG_RSA_PSS_RSAE_SHA256:
      return EVP_sha256 ();
    case GQ_SIG_ECDSA_SECP384R1_SHA384:
    case GQ_SIG_RSA_PKCS1_SHA384:
    case GQ_SIG_RSA_PSS_RSAE_SHA384:
      return EVP_sha384 ();
    case GQ_SIG_RSA_PKCS1_SHA512:
    case GQ_SIG_RSA_PSS_RSAE_SHA512:
      return EVP_sha512 ();
    default:
      return NULL;
    }
}

static int
is_pss (unsigned scheme)
{
  return scheme == GQ_SIG_RSA_PSS_RSAE_SHA256
         || scheme == GQ_SIG_RSA_PSS_RSAE_SHA384
         || scheme == GQ_SIG_RSA_PSS_RSAE_SHA512;
}

/* The curve of an EC key, as a NID, or 0.  */
static int
ec_curve (const EVP_PKEY *k)
{
  const EC_KEY *ec = EVP_PKEY_get0_EC_KEY (k);

  return ec ? EC_GROUP_get_curve_name (EC_KEY_get0_group (ec)) : 0;
}

/* Is K an ML-DSA key whose signatures are SIG_LEN bytes?  The size tells the
   three parameter sets apart, and every AWS-LC can be asked it: the FIPS 4.x
   branch has no function that names the set.  */
static int
is_mldsa (const EVP_PKEY *k, int sig_len)
{
  return EVP_PKEY_id (k) == EVP_PKEY_PQDSA && EVP_PKEY_size (k) == sig_len;
}

/* Does key K fit SCHEME?  The ECDSA schemes bind the curve (RFC 8446
   section 4.2.3), and an RSA key is at least 2048 bits.  */
static int
key_fits (const EVP_PKEY *k, unsigned scheme)
{
  int id = EVP_PKEY_id (k);

  switch (scheme)
    {
    case GQ_SIG_ECDSA_SECP256R1_SHA256:
      return id == EVP_PKEY_EC && ec_curve (k) == NID_X9_62_prime256v1;
    case GQ_SIG_ECDSA_SECP384R1_SHA384:
      return id == EVP_PKEY_EC && ec_curve (k) == NID_secp384r1;
    case GQ_SIG_RSA_PKCS1_SHA256:
    case GQ_SIG_RSA_PKCS1_SHA384:
    case GQ_SIG_RSA_PKCS1_SHA512:
    case GQ_SIG_RSA_PSS_RSAE_SHA256:
    case GQ_SIG_RSA_PSS_RSAE_SHA384:
    case GQ_SIG_RSA_PSS_RSAE_SHA512:
      return id == EVP_PKEY_RSA && EVP_PKEY_bits (k) >= MIN_RSA_BITS;
    case GQ_SIG_ED25519:
      return id == EVP_PKEY_ED25519;
    case GQ_SIG_MLDSA44:
      return is_mldsa (k, GQB_MLDSA44_SIG);
    case GQ_SIG_MLDSA65:
      return is_mldsa (k, GQB_MLDSA65_SIG);
    case GQ_SIG_MLDSA87:
      return is_mldsa (k, GQB_MLDSA87_SIG);
    default:
      return 0;
    }
}

/* Is K a key this library can hold at all?  */
static int
key_known (const EVP_PKEY *k)
{
  int id = EVP_PKEY_id (k);

  if (id == EVP_PKEY_RSA)
    return EVP_PKEY_bits (k) >= MIN_RSA_BITS;
  return id == EVP_PKEY_EC || id == EVP_PKEY_ED25519 || id == EVP_PKEY_PQDSA;
}

/* RSA-PSS as TLS 1.3 uses it: the hash of the scheme for the message and for
   the mask, and a salt as long as the hash.  */
static int
pss_setup (EVP_PKEY_CTX *pc, const EVP_MD *md)
{
  return EVP_PKEY_CTX_set_rsa_padding (pc, RSA_PKCS1_PSS_PADDING)
         && EVP_PKEY_CTX_set_rsa_pss_saltlen (pc, RSA_PSS_SALTLEN_DIGEST)
         && EVP_PKEY_CTX_set_rsa_mgf1_md (pc, md);
}

/* FIPS mode is AWS-LC's own, which is a property of the build.  */
int
gqb_x509_fips (void)
{
  return FIPS_mode () != 0;
}

/* AWS-LC has ML-DSA in its key type; configure has checked its names.  */
int
gqb_x509_mldsa_usable (void)
{
  return 1;
}

/* ------------------------------------------------------------------ */
/* Public keys and verification                                       */
/* ------------------------------------------------------------------ */

/* The certificate in DER, which must be all of DER.  */
static X509 *
cert_from_der (const void *der, size_t len)
{
  const uint8_t *p = der;
  X509 *x;

  if (len == 0 || len > LONG_MAX)
    return NULL;
  x = d2i_X509 (NULL, &p, (long) len);
  if (x != NULL && p != (const uint8_t *) der + len)
    {
      X509_free (x);
      return NULL;
    }
  return x;
}

int
gqb_pubkey_from_cert (gqb_pubkey **out, const uint8_t *der, size_t len)
{
  X509 *x = cert_from_der (der, len);
  gqb_pubkey *k;
  EVP_PKEY *pk;

  if (x == NULL)
    return GQ_ERR_CERT;
  pk = X509_get_pubkey (x);
  X509_free (x);
  if (pk == NULL)
    return GQ_ERR_CERT;
  /* An RSA key under 2048 bits is refused here, and any other kind is
     held and refused when a scheme is asked of it.  */
  if (EVP_PKEY_id (pk) == EVP_PKEY_RSA && EVP_PKEY_bits (pk) < MIN_RSA_BITS)
    {
      EVP_PKEY_free (pk);
      return GQ_ERR_CERT;
    }
  k = calloc (1, sizeof *k);
  if (k == NULL)
    {
      EVP_PKEY_free (pk);
      return GQ_ERR_NOMEM;
    }
  k->key = pk;
  *out = k;
  return GQ_OK;
}

void
gqb_pubkey_free (gqb_pubkey *k)
{
  if (k == NULL)
    return;
  EVP_PKEY_free (k->key);
  free (k);
}

int
gqb_pubkey_verify (const gqb_pubkey *k, unsigned scheme, const void *data,
                   size_t len, const uint8_t *sig, size_t sig_len)
{
  const EVP_MD *md = scheme_md (scheme);
  EVP_MD_CTX *mc;
  EVP_PKEY_CTX *pc = NULL;
  int ok;

  if (!key_fits (k->key, scheme))
    return GQ_ERR_CRYPTO;
  mc = EVP_MD_CTX_new ();
  if (mc == NULL)
    return GQ_ERR_NOMEM;
  ok = EVP_DigestVerifyInit (mc, &pc, md, NULL, k->key)
       && (!is_pss (scheme) || pss_setup (pc, md))
       && EVP_DigestVerify (mc, sig, sig_len, data ? data : no_bytes,
                            len) == 1;
  EVP_MD_CTX_free (mc);
  return ok ? GQ_OK : GQ_ERR_CRYPTO;
}

/* ------------------------------------------------------------------ */
/* Private keys and signing                                           */
/* ------------------------------------------------------------------ */

/* A key that is encrypted would ask the terminal for its password by
   default; it is refused instead.  */
static int
no_password (char *buf, int size, int rwflag, void *u)
{
  (void) buf; (void) size; (void) rwflag; (void) u;
  return 0;
}

int
gqb_privkey_from_pem (gqb_privkey **out, const void *pem, size_t len)
{
  BIO *bio;
  EVP_PKEY *pk;
  gqb_privkey *k;

  if (len == 0 || len > INT_MAX)
    return GQ_ERR_CERT;
  bio = BIO_new_mem_buf (pem, (ossl_ssize_t) len);
  if (bio == NULL)
    return GQ_ERR_NOMEM;
  pk = PEM_read_bio_PrivateKey (bio, NULL, no_password, NULL);
  BIO_free (bio);
  if (pk == NULL || !key_known (pk))
    {
      EVP_PKEY_free (pk);
      return GQ_ERR_CERT;
    }
  k = calloc (1, sizeof *k);
  if (k == NULL)
    {
      EVP_PKEY_free (pk);
      return GQ_ERR_NOMEM;
    }
  k->key = pk;
  *out = k;
  return GQ_OK;
}

void
gqb_privkey_free (gqb_privkey *k)
{
  if (k == NULL)
    return;
  EVP_PKEY_free (k->key);
  free (k);
}

int
gqb_privkey_supports (const gqb_privkey *k, unsigned scheme)
{
  return key_fits (k->key, scheme);
}

int
gqb_privkey_sign (const gqb_privkey *k, unsigned scheme, const void *data,
                  size_t len, uint8_t *sig, size_t cap, size_t *sig_len)
{
  const EVP_MD *md = scheme_md (scheme);
  EVP_MD_CTX *mc;
  EVP_PKEY_CTX *pc = NULL;
  uint8_t *buf = NULL;
  size_t max = 0, n = 0;
  int r = GQ_ERR_CRYPTO;

  if (!key_fits (k->key, scheme))
    return GQ_ERR_CRYPTO;
  mc = EVP_MD_CTX_new ();
  if (mc == NULL)
    return GQ_ERR_NOMEM;
  if (!EVP_DigestSignInit (mc, &pc, md, NULL, k->key)
      || (is_pss (scheme) && !pss_setup (pc, md))
      || !EVP_DigestSign (mc, NULL, &max, data ? data : no_bytes, len))
    goto out;
  /* The longest it can be may be more than this one is (a DER ECDSA
     signature is shorter by a byte or two as often as not), so it is made
     where there is room and measured against the caller's.  */
  buf = malloc (max ? max : 1);
  if (buf == NULL)
    {
      r = GQ_ERR_NOMEM;
      goto out;
    }
  n = max;
  if (!EVP_DigestSign (mc, buf, &n, data ? data : no_bytes, len))
    goto out;
  if (n > cap)
    r = GQ_ERR_BUFSIZE;
  else
    {
      memcpy (sig, buf, n);
      *sig_len = n;
      r = GQ_OK;
    }
out:
  free (buf);
  EVP_MD_CTX_free (mc);
  return r;
}

/* ------------------------------------------------------------------ */
/* Trust anchors and chain validation                                 */
/* ------------------------------------------------------------------ */

struct gqb_trust
{
  X509_STORE *store;
};

int
gqb_trust_new (gqb_trust **out)
{
  gqb_trust *t = calloc (1, sizeof *t);

  if (t == NULL)
    return GQ_ERR_NOMEM;
  t->store = X509_STORE_new ();
  if (t->store == NULL)
    {
      free (t);
      return GQ_ERR_NOMEM;
    }
  /* An anchor need not be self-signed (backend.h): a certificate in the
     store ends the chain whether or not it is a root.  */
  X509_STORE_set_flags (t->store, X509_V_FLAG_PARTIAL_CHAIN);
  *out = t;
  return GQ_OK;
}

void
gqb_trust_free (gqb_trust *t)
{
  if (t == NULL)
    return;
  X509_STORE_free (t->store);
  free (t);
}

static size_t
store_count (const gqb_trust *t)
{
  STACK_OF (X509_OBJECT) *objs = X509_STORE_get0_objects (t->store);

  return objs ? sk_X509_OBJECT_num (objs) : 0;
}

/* The operating system's CA certificates: the file AWS-LC is built to look
   for, then the places the common systems keep theirs.  The first that gives
   any is taken.  */
int
gqb_trust_add_system (gqb_trust *t, size_t *count)
{
  static const char *const files[] = {
    "/etc/ssl/certs/ca-certificates.crt",	/* Debian, Ubuntu, Alpine.  */
    "/etc/pki/tls/certs/ca-bundle.crt",		/* Fedora, RHEL.  */
    "/etc/ssl/cert.pem",			/* BSD, macOS, Alpine.  */
    NULL
  };
  size_t before = store_count (t), i;
  const char *def = X509_get_default_cert_file ();

  if (def != NULL)
    X509_STORE_load_locations (t->store, def, NULL);
  for (i = 0; files[i] != NULL && store_count (t) == before; i++)
    X509_STORE_load_locations (t->store, files[i], NULL);
  if (store_count (t) == before)
    return GQ_ERR_CERT;
  *count = store_count (t) - before;
  return GQ_OK;
}

int
gqb_trust_add_pem (gqb_trust *t, const void *pem, size_t len)
{
  BIO *bio;
  X509 *x;
  size_t n = 0;

  if (len == 0 || len > INT_MAX)
    return GQ_ERR_CERT;
  bio = BIO_new_mem_buf (pem, (ossl_ssize_t) len);
  if (bio == NULL)
    return GQ_ERR_NOMEM;
  while ((x = PEM_read_bio_X509 (bio, NULL, no_password, NULL)) != NULL)
    {
      if (X509_STORE_add_cert (t->store, x))
        n++;
      X509_free (x);
    }
  BIO_free (bio);
  ERR_clear_error ();		/* The end of the data is an error to PEM.  */
  return n > 0 ? GQ_OK : GQ_ERR_CERT;
}

int
gqb_trust_add_der (gqb_trust *t, const void *der, size_t len)
{
  X509 *x = cert_from_der (der, len);
  int ok;

  if (x == NULL)
    return GQ_ERR_CERT;
  ok = X509_STORE_add_cert (t->store, x);
  X509_free (x);
  return ok ? GQ_OK : GQ_ERR_CERT;
}

/* AWS-LC's reason for refusing a chain, as ours.  */
static enum gq_cert_error
map_error (int err)
{
  switch (err)
    {
    case X509_V_ERR_CERT_REVOKED:
      return GQ_CERT_REVOKED;
    case X509_V_ERR_CERT_HAS_EXPIRED:
    case X509_V_ERR_CERT_NOT_YET_VALID:
      return GQ_CERT_EXPIRED;
    case X509_V_ERR_HOSTNAME_MISMATCH:
    case X509_V_ERR_IP_ADDRESS_MISMATCH:
      return GQ_CERT_HOSTNAME;
    case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT:
    case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
    case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE:
    case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
    case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
    case X509_V_ERR_INVALID_CA:
    case X509_V_ERR_CERT_UNTRUSTED:
      return GQ_CERT_UNTRUSTED;
    default:
      return GQ_CERT_OTHER;
    }
}

/* The weak things backend.h forbids anywhere in a chain: a signature made
   with MD2, MD4, MD5 or SHA-1, and an RSA key under 2048 bits.  A signature
   is the issuer's own business, so the last certificate, which a trust anchor
   vouches for and need not be signed by anything, is not asked about its
   signature, only its key.  */
static int
chain_is_weak (STACK_OF (X509) *chain)
{
  size_t i, n = sk_X509_num (chain);

  for (i = 0; i < n; i++)
    {
      X509 *x = sk_X509_value (chain, i);
      EVP_PKEY *pk = X509_get0_pubkey (x);

      if (pk != NULL && EVP_PKEY_id (pk) == EVP_PKEY_RSA
          && EVP_PKEY_bits (pk) < MIN_RSA_BITS)
        return 1;
      if (i + 1 < n)
        {
          int md = NID_undef, pkn = NID_undef;

          if (OBJ_find_sigid_algs (X509_get_signature_nid (x), &md, &pkn)
              && (md == NID_md2 || md == NID_md4 || md == NID_md5
                  || md == NID_sha1 || md == NID_md5_sha1))
            return 1;
        }
    }
  return 0;
}

int
gqb_trust_verify (const gqb_trust *t, const gq_slice *chain, size_t n,
                  const char *hostname, enum gq_cert_purpose purpose,
                  uint64_t now_s, enum gq_cert_error *why)
{
  X509 **crts;
  STACK_OF (X509) *untrusted = NULL;
  X509_STORE_CTX *ctx = NULL;
  size_t i, parsed = 0;
  int r = GQ_ERR_CERT;
  enum gq_cert_error reason = GQ_CERT_OTHER;

  *why = GQ_CERT_OTHER;
  crts = calloc (n, sizeof *crts);
  if (crts == NULL)
    return GQ_ERR_NOMEM;
  for (i = 0; i < n; i++)
    {
      crts[i] = cert_from_der (chain[i].data, chain[i].len);
      if (crts[i] == NULL)
        {
          reason = GQ_CERT_MALFORMED;
          goto out;
        }
      parsed = i + 1;
    }
  if (now_s > (uint64_t) INT64_MAX)
    goto out;

  untrusted = sk_X509_new_null ();
  ctx = X509_STORE_CTX_new ();
  if (untrusted == NULL || ctx == NULL)
    {
      r = GQ_ERR_NOMEM;
      goto out;
    }
  for (i = 1; i < n; i++)
    if (!sk_X509_push (untrusted, crts[i]))
      {
        r = GQ_ERR_NOMEM;
        goto out;
      }
  if (!X509_STORE_CTX_init (ctx, t->store, crts[0], untrusted))
    {
      r = GQ_ERR_NOMEM;
      goto out;
    }
  /* The time is the caller's, for every certificate of the chain and for
     the anchor, and not the system clock (the library reads none).  */
  X509_STORE_CTX_set_time_posix (ctx, 0, (int64_t) now_s);
  X509_STORE_CTX_set_purpose (ctx, purpose == GQ_PURPOSE_CLIENT
                              ? X509_PURPOSE_SSL_CLIENT
                              : X509_PURPOSE_SSL_SERVER);
  if (hostname != NULL && purpose != GQ_PURPOSE_CLIENT)
    {
      X509_VERIFY_PARAM *vp = X509_STORE_CTX_get0_param (ctx);

      /* A server known by an address is matched with the certificate's
         iPAddress names, and one known by a name with its DNS names, which
         AWS-LC keeps apart: it takes the text as an address if it is one
         and otherwise says no, and then it is a name.  */
      if (!X509_VERIFY_PARAM_set1_ip_asc (vp, hostname))
        {
          ERR_clear_error ();
          if (!X509_VERIFY_PARAM_set1_host (vp, hostname, 0))
            {
              r = GQ_ERR_NOMEM;
              goto out;
            }
        }
    }

  if (X509_verify_cert (ctx) == 1)
    {
      uint32_t ku = X509_get_key_usage (crts[0]);

      /* An empty name is no name to check, to AWS-LC, and matches
         anything; to a caller who gave one it matches nothing.  */
      if (hostname != NULL && hostname[0] == '\0'
          && purpose != GQ_PURPOSE_CLIENT)
        reason = GQ_CERT_HOSTNAME;
      else if (chain_is_weak (X509_STORE_CTX_get0_chain (ctx)))
        reason = GQ_CERT_WEAK_ALGORITHM;
      else if (ku != UINT32_MAX && ku != 0
               && (ku & X509v3_KU_DIGITAL_SIGNATURE) == 0)
        reason = GQ_CERT_OTHER;	/* It may not sign.  */
      else
        {
          r = GQ_OK;
          reason = GQ_CERT_OK;
        }
    }
  else
    reason = map_error (X509_STORE_CTX_get_error (ctx));

out:
  X509_STORE_CTX_free (ctx);
  sk_X509_free (untrusted);
  for (i = 0; i < parsed; i++)
    X509_free (crts[i]);
  free (crts);
  *why = reason;
  return r;
}
