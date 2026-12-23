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

/* The GnuTLS backend for X.509 keys and signatures (backend.h).  Certificate
   path validation is here too.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <gnutls/gnutls.h>
#include <gnutls/abstract.h>
#include <gnutls/x509.h>

#include <quickstep/status.h>
#include <quickstep/policy.h>

#include "backend.h"

#define MIN_RSA_BITS 2048

struct gqb_pubkey
{
  gnutls_pubkey_t key;
  unsigned pk;
  unsigned bits;
};

struct gqb_privkey
{
  gnutls_privkey_t key;
  unsigned pk;
  unsigned bits;
};

/* Policy scheme to GnuTLS signature algorithm.  */
/* Older GnuTLS has no ML-DSA: its enumerators are missing (configure.ac).  */
#if HAVE_DECL_GNUTLS_PK_MLDSA65 && HAVE_DECL_GNUTLS_SIGN_MLDSA65
# define GQ_GNUTLS_MLDSA 1
#else
# define GQ_GNUTLS_MLDSA 0
#endif

static gnutls_sign_algorithm_t
sign_algo (unsigned scheme)
{
  switch (scheme)
    {
    case GQ_SIG_ECDSA_SECP256R1_SHA256: return GNUTLS_SIGN_ECDSA_SECP256R1_SHA256;
    case GQ_SIG_ECDSA_SECP384R1_SHA384: return GNUTLS_SIGN_ECDSA_SECP384R1_SHA384;
    case GQ_SIG_RSA_PKCS1_SHA256:       return GNUTLS_SIGN_RSA_SHA256;
    case GQ_SIG_RSA_PKCS1_SHA384:       return GNUTLS_SIGN_RSA_SHA384;
    case GQ_SIG_RSA_PKCS1_SHA512:       return GNUTLS_SIGN_RSA_SHA512;
    case GQ_SIG_RSA_PSS_RSAE_SHA256:    return GNUTLS_SIGN_RSA_PSS_RSAE_SHA256;
    case GQ_SIG_RSA_PSS_RSAE_SHA384:    return GNUTLS_SIGN_RSA_PSS_RSAE_SHA384;
    case GQ_SIG_RSA_PSS_RSAE_SHA512:    return GNUTLS_SIGN_RSA_PSS_RSAE_SHA512;
    case GQ_SIG_ED25519:                return GNUTLS_SIGN_EDDSA_ED25519;
#if GQ_GNUTLS_MLDSA
    case GQ_SIG_MLDSA44:                return GNUTLS_SIGN_MLDSA44;
    case GQ_SIG_MLDSA65:                return GNUTLS_SIGN_MLDSA65;
    case GQ_SIG_MLDSA87:                return GNUTLS_SIGN_MLDSA87;
#endif
    default:                            return GNUTLS_SIGN_UNKNOWN;
    }
}

/* Does a key of type PK / BITS fit SCHEME?  The ECDSA schemes bind the
   curve, so the key size must match (RFC 8446 section 4.2.3).  */
static int
key_fits (unsigned pk, unsigned bits, unsigned scheme)
{
  switch (scheme)
    {
    case GQ_SIG_ECDSA_SECP256R1_SHA256:
      return pk == GNUTLS_PK_ECDSA && bits == 256;
    case GQ_SIG_ECDSA_SECP384R1_SHA384:
      return pk == GNUTLS_PK_ECDSA && bits == 384;
    case GQ_SIG_RSA_PKCS1_SHA256:
    case GQ_SIG_RSA_PKCS1_SHA384:
    case GQ_SIG_RSA_PKCS1_SHA512:
    case GQ_SIG_RSA_PSS_RSAE_SHA256:
    case GQ_SIG_RSA_PSS_RSAE_SHA384:
    case GQ_SIG_RSA_PSS_RSAE_SHA512:
      return pk == GNUTLS_PK_RSA && bits >= MIN_RSA_BITS;
    case GQ_SIG_ED25519:
      return pk == GNUTLS_PK_EDDSA_ED25519;
#if GQ_GNUTLS_MLDSA
    case GQ_SIG_MLDSA44:
      return pk == GNUTLS_PK_MLDSA44;
    case GQ_SIG_MLDSA65:
      return pk == GNUTLS_PK_MLDSA65;
    case GQ_SIG_MLDSA87:
      return pk == GNUTLS_PK_MLDSA87;
#endif
    default:
      return 0;
    }
}

static int
is_mldsa (unsigned scheme)
{
  return scheme >= GQ_SIG_MLDSA44 && scheme <= GQ_SIG_MLDSA87;
}

static gnutls_datum_t
datum_of (const void *p, size_t n)
{
  gnutls_datum_t d;

  d.data = (unsigned char *) (uintptr_t) p;
  d.size = (unsigned) n;
  return d;
}

/* FIPS mode is GnuTLS's own: it is set by the system, or by GnuTLS's
   configuration, and this only reads it.  */
int
gqb_x509_fips (void)
{
  return gnutls_fips140_mode_enabled () != 0;
}

#if GQ_GNUTLS_MLDSA
/* Ask GnuTLS's backend for an ML-DSA-65 key; it fails if there is none.
   The answer is not kept, which would take a variable of the process: the
   caller asks only when libgcrypt cannot do ML-DSA, which the build floor
   rules out, so it costs a key generation in a case that does not arise.  */
int
gqb_x509_mldsa_usable (void)
{
  gnutls_x509_privkey_t k;
  int ok = 0;

  if (gnutls_x509_privkey_init (&k) >= 0)
    {
      ok = gnutls_x509_privkey_generate (k, GNUTLS_PK_MLDSA65, 0, 0) >= 0;
      gnutls_x509_privkey_deinit (k);
    }
  return ok;
}
#else
int
gqb_x509_mldsa_usable (void)
{
  return 0;
}
#endif

int
gqb_pubkey_from_cert (gqb_pubkey **out, const uint8_t *der, size_t len)
{
  gnutls_x509_crt_t crt;
  gnutls_datum_t d;
  gqb_pubkey *k;
  int r = GQ_ERR_CERT;

  k = calloc (1, sizeof *k);
  if (k == NULL)
    return GQ_ERR_NOMEM;
  d = datum_of (der, len);
  if (gnutls_x509_crt_init (&crt) < 0)
    {
      free (k);
      return GQ_ERR_NOMEM;
    }
  if (gnutls_x509_crt_import (crt, &d, GNUTLS_X509_FMT_DER) >= 0
      && gnutls_pubkey_init (&k->key) >= 0)
    {
      if (gnutls_pubkey_import_x509 (k->key, crt, 0) >= 0)
        {
          int pk = gnutls_pubkey_get_pk_algorithm (k->key, &k->bits);

          if (pk >= 0)
            {
              k->pk = (unsigned) pk;
              if (k->pk != GNUTLS_PK_RSA || k->bits >= MIN_RSA_BITS)
                r = GQ_OK;
            }
        }
      if (r != GQ_OK)
        gnutls_pubkey_deinit (k->key);
    }
  gnutls_x509_crt_deinit (crt);
  if (r != GQ_OK)
    {
      free (k);
      return r;
    }
  *out = k;
  return GQ_OK;
}

void
gqb_pubkey_free (gqb_pubkey *k)
{
  if (k == NULL)
    return;
  gnutls_pubkey_deinit (k->key);
  free (k);
}

int
gqb_pubkey_verify (const gqb_pubkey *k, unsigned scheme, const void *data,
                   size_t len, const uint8_t *sig, size_t sig_len)
{
  gnutls_datum_t d, s;
  int r;

  if (!key_fits (k->pk, k->bits, scheme))
    return GQ_ERR_CRYPTO;
  d = datum_of (data, len);
  s = datum_of (sig, sig_len);
  r = gnutls_pubkey_verify_data2 (k->key, sign_algo (scheme), 0, &d, &s);
  if (r >= 0)
    return GQ_OK;
  if (is_mldsa (scheme) && r == GNUTLS_E_UNSUPPORTED_SIGNATURE_ALGORITHM)
    return GQ_ERR_UNAVAILABLE;
  return GQ_ERR_CRYPTO;
}

int
gqb_privkey_from_pem (gqb_privkey **out, const void *pem, size_t len)
{
  gnutls_datum_t d;
  gqb_privkey *k;
  int pk;

  k = calloc (1, sizeof *k);
  if (k == NULL)
    return GQ_ERR_NOMEM;
  if (gnutls_privkey_init (&k->key) < 0)
    {
      free (k);
      return GQ_ERR_NOMEM;
    }
  d = datum_of (pem, len);
  if (gnutls_privkey_import_x509_raw (k->key, &d, GNUTLS_X509_FMT_PEM, NULL,
                                      0) < 0
      || (pk = gnutls_privkey_get_pk_algorithm (k->key, &k->bits)) < 0)
    {
      gnutls_privkey_deinit (k->key);
      free (k);
      return GQ_ERR_CERT;
    }
  k->pk = (unsigned) pk;
  if (k->pk == GNUTLS_PK_RSA && k->bits < MIN_RSA_BITS)
    {
      gnutls_privkey_deinit (k->key);
      free (k);
      return GQ_ERR_CERT;
    }
  *out = k;
  return GQ_OK;
}

void
gqb_privkey_free (gqb_privkey *k)
{
  if (k == NULL)
    return;
  gnutls_privkey_deinit (k->key);
  free (k);
}

int
gqb_privkey_supports (const gqb_privkey *k, unsigned scheme)
{
  return key_fits (k->pk, k->bits, scheme);
}

int
gqb_privkey_sign (const gqb_privkey *k, unsigned scheme, const void *data,
                  size_t len, uint8_t *sig, size_t cap, size_t *sig_len)
{
  gnutls_datum_t d, s = { NULL, 0 };
  int r;

  if (!key_fits (k->pk, k->bits, scheme))
    return GQ_ERR_CRYPTO;
  d = datum_of (data, len);
  r = gnutls_privkey_sign_data2 (k->key, sign_algo (scheme), 0, &d, &s);
  if (r < 0)
    return is_mldsa (scheme) ? GQ_ERR_UNAVAILABLE : GQ_ERR_CRYPTO;
  if (s.size > cap)
    r = GQ_ERR_BUFSIZE;
  else
    {
      memcpy (sig, s.data, s.size);
      *sig_len = s.size;
      r = GQ_OK;
    }
  gnutls_free (s.data);
  return r;
}

/* ------------------------------------------------------------------ */
/* Trust anchors and chain validation                                 */
/* ------------------------------------------------------------------ */

/* GnuTLS takes non-const pointers for input it never modifies.  */
static unsigned char *
unconst (const void *p)
{
  return (unsigned char *) (uintptr_t) p;
}

struct gqb_trust
{
  gnutls_x509_trust_list_t list;
};

int
gqb_trust_new (gqb_trust **out)
{
  gqb_trust *t;

  t = calloc (1, sizeof *t);
  if (t == NULL)
    return GQ_ERR_NOMEM;
  if (gnutls_x509_trust_list_init (&t->list, 0) < 0)
    {
      free (t);
      return GQ_ERR_NOMEM;
    }
  *out = t;
  return GQ_OK;
}

void
gqb_trust_free (gqb_trust *t)
{
  if (t == NULL)
    return;
  gnutls_x509_trust_list_deinit (t->list, 1);
  free (t);
}

int
gqb_trust_add_system (gqb_trust *t, size_t *count)
{
  int n = gnutls_x509_trust_list_add_system_trust (t->list, 0, 0);

  if (n < 0)
    return GQ_ERR_CERT;
  *count = (size_t) n;
  return GQ_OK;
}

int
gqb_trust_add_pem (gqb_trust *t, const void *pem, size_t len)
{
  gnutls_datum_t d;

  d.data = unconst (pem);
  d.size = (unsigned) len;
  return gnutls_x509_trust_list_add_trust_mem (t->list, &d, NULL,
                                               GNUTLS_X509_FMT_PEM, 0, 0)
    < 0 ? GQ_ERR_CERT : GQ_OK;
}

int
gqb_trust_add_der (gqb_trust *t, const void *der, size_t len)
{
  gnutls_datum_t d;

  d.data = unconst (der);
  d.size = (unsigned) len;
  return gnutls_x509_trust_list_add_trust_mem (t->list, &d, NULL,
                                               GNUTLS_X509_FMT_DER, 0, 0)
    < 1 ? GQ_ERR_CERT : GQ_OK;
}

/* Map GnuTLS verification status bits to our reasons, most specific
   first.  */
static enum gq_cert_error
map_status (unsigned int st)
{
  if (st & GNUTLS_CERT_REVOKED)
    return GQ_CERT_REVOKED;
  if (st & (GNUTLS_CERT_EXPIRED | GNUTLS_CERT_NOT_ACTIVATED))
    return GQ_CERT_EXPIRED;
  if (st & GNUTLS_CERT_UNEXPECTED_OWNER)
    return GQ_CERT_HOSTNAME;
  if (st & GNUTLS_CERT_INSECURE_ALGORITHM)
    return GQ_CERT_WEAK_ALGORITHM;
  if (st & (GNUTLS_CERT_SIGNER_NOT_FOUND | GNUTLS_CERT_SIGNER_NOT_CA))
    return GQ_CERT_UNTRUSTED;
  return GQ_CERT_OTHER;
}

/* Whether CRT is valid at NOW_S.  GnuTLS gives (time_t) -1 for a date it
   cannot read, which is not a date that can be trusted.  */
static int
valid_at (gnutls_x509_crt_t crt, uint64_t now_s)
{
  time_t nb = gnutls_x509_crt_get_activation_time (crt);
  time_t na = gnutls_x509_crt_get_expiration_time (crt);

  if (nb == (time_t) -1 || na == (time_t) -1)
    return 0;
  return nb >= 0 && na >= 0 && (uint64_t) nb <= now_s && now_s <= (uint64_t) na;
}

int
gqb_trust_verify (const gqb_trust *t, const gq_slice *chain, size_t n,
                  const char *hostname, enum gq_cert_purpose purpose,
                  uint64_t now_s, enum gq_cert_error *why)
{  gnutls_x509_crt_t *crts = NULL;
  gnutls_typed_vdata_st vdata[2];
  unsigned nv = 0, status = 0, i, imported = 0;
  int r = GQ_ERR_CERT;
  enum gq_cert_error reason = GQ_CERT_OTHER;

  crts = calloc (n, sizeof *crts);
  if (crts == NULL)
    {
      *why = GQ_CERT_OTHER;
      return GQ_ERR_NOMEM;
    }

  for (i = 0; i < n; i++)
    {
      gnutls_datum_t d;

      if (chain[i].len > (unsigned) -1
          || gnutls_x509_crt_init (&crts[i]) < 0)
        {
          reason = GQ_CERT_MALFORMED;
          goto out;
        }
      imported = i + 1;
      d.data = unconst (chain[i].data);
      d.size = (unsigned) chain[i].len;
      if (gnutls_x509_crt_import (crts[i], &d, GNUTLS_X509_FMT_DER) < 0)
        {
          reason = GQ_CERT_MALFORMED;
          goto out;
        }
    }

  vdata[nv].type = GNUTLS_DT_KEY_PURPOSE_OID;
  {
    const char *oid = purpose == GQ_PURPOSE_CLIENT ? GNUTLS_KP_TLS_WWW_CLIENT
                                                   : GNUTLS_KP_TLS_WWW_SERVER;

    vdata[nv].data = unconst (oid);
    vdata[nv].size = (unsigned) strlen (oid);
  }
  nv++;
  if (hostname != NULL && purpose != GQ_PURPOSE_CLIENT)
    {
      vdata[nv].type = GNUTLS_DT_DNS_HOSTNAME;
      vdata[nv].data = unconst (hostname);
      vdata[nv].size = (unsigned) strlen (hostname);
      nv++;
    }

  /* The MEDIUM profile (112-bit security) refuses SHA-1/MD5 signatures and
     RSA under 2048 bits anywhere in the chain.  GnuTLS's own checks of the
     time are off, for it would read the system's clock and this library
     reads none: the validity of each certificate, and of the anchor, is
     compared with NOW_S below, and a time outside it is fatal.  */
  if (gnutls_x509_trust_list_verify_crt2 (t->list, crts, (unsigned) n,
                                          vdata, nv,
                                          GNUTLS_PROFILE_TO_VFLAGS
                                          (GNUTLS_PROFILE_MEDIUM)
                                          | GNUTLS_VERIFY_DISABLE_TIME_CHECKS
                                          | GNUTLS_VERIFY_DISABLE_TRUSTED_TIME_CHECKS,
                                          &status, NULL) < 0)
    goto out;

  if (status == 0)
    {
      unsigned int ku = 0, ku_crit = 0;
      gnutls_x509_crt_t anchor = NULL;
      int expired = 0;

      for (i = 0; i < n && !expired; i++)
        expired = !valid_at (crts[i], now_s);
      /* The anchor the last certificate was signed by, if it is not itself
         the trusted one.  */
      if (!expired
          && gnutls_x509_trust_list_get_issuer (t->list, crts[n - 1], &anchor,
                                                GNUTLS_TL_GET_COPY) >= 0)
        {
          expired = !valid_at (anchor, now_s);
          gnutls_x509_crt_deinit (anchor);
        }
      if (expired)
        {
          reason = GQ_CERT_EXPIRED;
          goto out;
        }

      if (gnutls_x509_crt_get_key_usage (crts[0], &ku, &ku_crit) >= 0
          && ku != 0 && (ku & GNUTLS_KEY_DIGITAL_SIGNATURE) == 0)
        {
          reason = GQ_CERT_OTHER;
          goto out;
        }
      r = GQ_OK;
      reason = GQ_CERT_OK;
    }
  else
    reason = map_status (status);

out:
  for (i = 0; i < imported; i++)
    gnutls_x509_crt_deinit (crts[i]);
  free (crts);
  *why = reason;
  return r;
}
