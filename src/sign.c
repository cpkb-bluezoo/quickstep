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

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <quickstep/status.h>
#include <quickstep/policy.h>
#include <quickstep/sign.h>
#include <quickstep/crypto.h>

#include "backend.h"
#include "mldsa.h"

#ifdef HAVE_X509

/* ML-DSA: two implementations, one preferred.

   The ML-DSA of the cryptographic backend (mldsa.c, through backend.h) is
   used whenever it can do it: libgcrypt has had it since 1.12.0, which the
   build requires, so every build behaves the same, whatever X.509 library it
   was built with, and what runs is what the tests with the NIST vectors
   check.  A key or certificate of ML-DSA is then read by mldsa.c (the X.509
   library can parse the certificate, but may give no access to the key, and
   cannot import the private key without an ML-DSA backend of its own), and
   held as ML below.

   The X.509 library's own ML-DSA (GnuTLS with leancrypto behind it) is the
   fallback, for the case that the first cannot, and the tests exercise it by
   turning the preferred one off.  Keys and certificates it is given are those
   it reads.  Chains signed with ML-DSA are validated by the X.509 library
   (the trust store) and so need its backend, whichever implementation signs
   in the handshake.  */
struct ml_pub
{
  unsigned scheme;
  size_t len;
  uint8_t pk[GQI_MLDSA_PK_MAX];
};

struct gq_pubkey
{
  gqb_pubkey *key;
  struct ml_pub *ml;		/* The ML-DSA of mldsa.c, instead of KEY.  */
};

/* The most schemes an external key can list: every scheme of policy.h.  */
#define EXT_SCHEMES_MAX 16

struct gq_privkey
{
  gqb_privkey *key;
  struct gqi_mldsa_key *ml;	/* The ML-DSA of mldsa.c, instead of KEY.  */
  unsigned n_ext;		/* An external key (gq_privkey_external):  */
  unsigned ext[EXT_SCHEMES_MAX];	/* ...the schemes it can make.  */
};

/* A scheme some TLS generation allows (the callers, the engines, apply the
   per-version lists; this layer only refuses what no version permits).  */
static int
allowed_any (unsigned scheme)
{
  return gq_policy_allows_sigscheme (GQ_TLS_1_3, scheme)
    || gq_policy_allows_sigscheme (GQ_TLS_1_2, scheme);
}

static int
is_mldsa (unsigned scheme)
{
  return scheme >= GQ_SIG_MLDSA44 && scheme <= GQ_SIG_MLDSA87;
}

int
gqi_sigscheme_available (unsigned scheme, int native)
{
  if (!allowed_any (scheme))
    return 0;
  return is_mldsa (scheme)
    ? (native && gqi_mldsa_usable ()) || gqb_x509_mldsa_usable () : 1;
}

int
gq_sigscheme_available (unsigned scheme)
{
  return gqi_sigscheme_available (scheme, 1);
}

int
gq_pubkey_from_cert (gq_pubkey **out, const uint8_t *der, size_t len)
{
  return gqi_pubkey_from_cert (out, der, len, 1);
}

int
gqi_pubkey_from_cert (gq_pubkey **out, const uint8_t *der, size_t len,
                      int native)
{
  gq_pubkey *k;
  int use = native && gqi_mldsa_usable ();
  int r = GQ_ERR_CERT;
  unsigned ml_scheme;
  uint8_t ml_pk[GQI_MLDSA_PK_MAX];
  size_t ml_len;

  if (out == NULL || der == NULL || len == 0 || len > (unsigned) -1)
    return GQ_ERR_INVAL;

  /* A key of ML-DSA in the certificate is read here, from its
     SubjectPublicKeyInfo.  Anything else (including a certificate that cannot
     be walked) is for the X.509 library.  */
  r = gqi_mldsa_pk_from_cert (der, len, &ml_scheme, ml_pk, &ml_len);
  if (r == GQ_ERR_CERT && use)
    return GQ_ERR_CERT;
  if (r == GQ_OK && use)
    {
      k = calloc (1, sizeof *k);
      if (k == NULL)
        return GQ_ERR_NOMEM;
      k->ml = malloc (sizeof *k->ml);
      if (k->ml == NULL)
        {
          free (k);
          return GQ_ERR_NOMEM;
        }
      k->ml->scheme = ml_scheme;
      k->ml->len = ml_len;
      memcpy (k->ml->pk, ml_pk, ml_len);
      *out = k;
      return GQ_OK;
    }
  k = calloc (1, sizeof *k);
  if (k == NULL)
    return GQ_ERR_NOMEM;
  r = gqb_pubkey_from_cert (&k->key, der, len);
  if (r != GQ_OK)
    {
      free (k);
      return r;
    }
  *out = k;
  return GQ_OK;
}

void
gq_pubkey_free (gq_pubkey *k)
{
  if (k == NULL)
    return;
  if (k->ml)
    free (k->ml);
  else
    gqb_pubkey_free (k->key);
  free (k);
}

int
gq_pubkey_verify (const gq_pubkey *k, unsigned scheme, const void *data,
                  size_t len, const uint8_t *sig, size_t sig_len)
{
  int r;

  if (k == NULL || (data == NULL && len > 0) || sig == NULL
      || len > (unsigned) -1 || sig_len > (unsigned) -1)
    return GQ_ERR_INVAL;
  if (!allowed_any (scheme))
    return GQ_ERR_UNSUPPORTED;
  if (k->ml)
    {
      if (scheme != k->ml->scheme)
        return GQ_ERR_CRYPTO;
      r = gqi_mldsa_verify (scheme, k->ml->pk, k->ml->len, NULL, 0, data, len,
                            sig, sig_len);
      return r == GQ_OK ? GQ_OK
        : r == GQ_ERR_UNSUPPORTED ? GQ_ERR_UNAVAILABLE : GQ_ERR_CRYPTO;
    }
  return gqb_pubkey_verify (k->key, scheme, data, len, sig, sig_len);
}

int
gq_privkey_from_pem (gq_privkey **out, const void *pem, size_t len)
{
  return gqi_privkey_from_pem (out, pem, len, 1);
}

int
gqi_privkey_from_pem (gq_privkey **out, const void *pem, size_t len,
                      int native)
{
  gq_privkey *k;
  struct gqi_mldsa_key *ml;
  int r;

  if (out == NULL || pem == NULL || len == 0 || len > (unsigned) -1)
    return GQ_ERR_INVAL;
  k = calloc (1, sizeof *k);
  if (k == NULL)
    return GQ_ERR_NOMEM;

  /* A key of ML-DSA is read here (RFC 9881: the seed, the expanded key or
     both); another algorithm, or any other kind of text, is for the X.509
     library.  */
  ml = malloc (sizeof *ml);
  if (ml == NULL)
    {
      free (k);
      return GQ_ERR_NOMEM;
    }
  r = native ? gqi_mldsa_key_from_pem (pem, len, ml) : GQ_ERR_UNSUPPORTED;
  if (r == GQ_OK)
    {
      k->ml = ml;
      *out = k;
      return GQ_OK;
    }
  free (ml);
  if (r != GQ_ERR_UNSUPPORTED)
    {
      free (k);
      return r == GQ_ERR_NOMEM ? r : GQ_ERR_CERT;
    }
  r = gqb_privkey_from_pem (&k->key, pem, len);
  if (r != GQ_OK)
    {
      free (k);
      return r;
    }
  *out = k;
  return GQ_OK;
}

void
gq_privkey_free (gq_privkey *k)
{
  if (k == NULL)
    return;
  if (k->ml)
    {
      gq_wipe (k->ml, sizeof *k->ml);
      free (k->ml);
    }
  else if (k->n_ext == 0)
    gqb_privkey_free (k->key);
  free (k);
}

int
gq_privkey_external (gq_privkey **out, const unsigned *schemes, size_t n)
{
  gq_privkey *k;
  size_t i;

  if (out == NULL || schemes == NULL || n == 0 || n > EXT_SCHEMES_MAX)
    return GQ_ERR_INVAL;
  for (i = 0; i < n; i++)
    if (!allowed_any (schemes[i]))
      return GQ_ERR_UNSUPPORTED;
  k = calloc (1, sizeof *k);
  if (k == NULL)
    return GQ_ERR_NOMEM;
  for (i = 0; i < n; i++)
    k->ext[i] = schemes[i];
  k->n_ext = (unsigned) n;
  *out = k;
  return GQ_OK;
}

int
gq_privkey_is_external (const gq_privkey *k)
{
  return k != NULL && k->n_ext != 0;
}

int
gq_privkey_supports (const gq_privkey *k, unsigned scheme)
{
  if (k != NULL && k->n_ext)
    {
      unsigned i;

      for (i = 0; i < k->n_ext; i++)
        if (k->ext[i] == scheme)
          return allowed_any (scheme);
      return 0;
    }
  if (k != NULL && k->ml)
    return allowed_any (scheme) && scheme == k->ml->scheme;
  return k != NULL && allowed_any (scheme)
    && gqb_privkey_supports (k->key, scheme);
}

int
gq_privkey_sign (const gq_privkey *k, unsigned scheme, const void *data,
                 size_t len, uint8_t *sig, size_t cap, size_t *sig_len)
{
  int r;

  if (k == NULL || (data == NULL && len > 0) || sig == NULL
      || sig_len == NULL || len > (unsigned) -1 || k->n_ext)
    return GQ_ERR_INVAL;
  if (!allowed_any (scheme))
    return GQ_ERR_UNSUPPORTED;
  if (k->ml)
    {
      if (scheme != k->ml->scheme)
        return GQ_ERR_CRYPTO;
      r = gqi_mldsa_sign (scheme, k->ml->sk, NULL, 0, data, len, NULL, sig,
                          cap, sig_len);
      return r == GQ_OK || r == GQ_ERR_BUFSIZE ? r
        : r == GQ_ERR_UNSUPPORTED ? GQ_ERR_UNAVAILABLE : GQ_ERR_CRYPTO;
    }
  return gqb_privkey_sign (k->key, scheme, data, len, sig, cap, sig_len);
}

#else /* !HAVE_X509 */

int gq_sigscheme_available (unsigned s)
{ return !(s >= GQ_SIG_MLDSA44 && s <= GQ_SIG_MLDSA87) && 0; }
int gq_pubkey_from_cert (gq_pubkey **o, const uint8_t *d, size_t n)
{ (void) o; (void) d; (void) n; return GQ_ERR_UNAVAILABLE; }
int gqi_sigscheme_available (unsigned s, int native)
{ (void) s; (void) native; return 0; }
int gqi_pubkey_from_cert (gq_pubkey **o, const uint8_t *d, size_t n, int native)
{ (void) o; (void) d; (void) n; (void) native; return GQ_ERR_UNAVAILABLE; }
int gqi_privkey_from_pem (gq_privkey **o, const void *p, size_t n, int native)
{ (void) o; (void) p; (void) n; (void) native; return GQ_ERR_UNAVAILABLE; }
void gq_pubkey_free (gq_pubkey *k) { (void) k; }
int gq_pubkey_verify (const gq_pubkey *k, unsigned s, const void *d, size_t n,
                      const uint8_t *sig, size_t sl)
{ (void) k; (void) s; (void) d; (void) n; (void) sig; (void) sl;
  return GQ_ERR_UNAVAILABLE; }
int gq_privkey_from_pem (gq_privkey **o, const void *p, size_t n)
{ (void) o; (void) p; (void) n; return GQ_ERR_UNAVAILABLE; }
void gq_privkey_free (gq_privkey *k) { (void) k; }
int gq_privkey_supports (const gq_privkey *k, unsigned s)
{ (void) k; (void) s; return 0; }
int gq_privkey_sign (const gq_privkey *k, unsigned s, const void *d, size_t n,
                     uint8_t *sig, size_t c, size_t *sl)
{ (void) k; (void) s; (void) d; (void) n; (void) sig; (void) c; (void) sl;
  return GQ_ERR_UNAVAILABLE; }
int gq_privkey_external (gq_privkey **o, const unsigned *s, size_t n)
{ (void) o; (void) s; (void) n; return GQ_ERR_UNAVAILABLE; }
int gq_privkey_is_external (const gq_privkey *k)
{ (void) k; return 0; }

#endif
