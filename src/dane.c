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
#include <string.h>

#include <quickstep/crypto.h>
#include <quickstep/dane.h>
#include <quickstep/status.h>

#define MAX_CHAIN 32

/* ------------------------------------------------------------------ */
/* Selecting what a record is about                                   */
/* ------------------------------------------------------------------ */

/* One tag-length-value of [*PP, END): a single-byte tag and a definite,
   minimal length, as DER has.  *WHOLE is the element with its header, VAL
   its contents; *PP moves past it.  */
static int
tlv (const uint8_t **pp, const uint8_t *end, unsigned *tag, gq_slice *whole,
     gq_slice *val)
{
  const uint8_t *p = *pp, *start = *pp;
  size_t l, i, nb;

  if (end - p < 2 || (p[0] & 0x1f) == 0x1f)
    return 0;
  *tag = p[0];
  if (p[1] < 0x80)
    {
      l = p[1];
      p += 2;
    }
  else
    {
      nb = p[1] & 0x7fu;
      if (nb == 0 || nb > 3 || (size_t) (end - p) < 2 + nb)
        return 0;
      l = 0;
      for (i = 0; i < nb; i++)
        l = (l << 8) | p[2 + i];
      if (l < 0x80 || (nb > 1 && p[2] == 0))	/* Not minimal.  */
        return 0;
      p += 2 + nb;
    }
  if (l > (size_t) (end - p))
    return 0;
  *val = (gq_slice) { p, l };
  *pp = p + l;
  *whole = (gq_slice) { start, (size_t) (*pp - start) };
  return 1;
}

/* The SubjectPublicKeyInfo of CERT (RFC 5280 section 4.1):

     Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, ... }
     TBSCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber,
       signature, issuer, validity, subject, subjectPublicKeyInfo, ... }

   with its header, as a TLSA record with selector 1 has it.  */
static int
spki_of (gq_slice cert, gq_slice *spki)
{
  const uint8_t *p = cert.data, *end;
  gq_slice whole, v, tbs;
  unsigned tag;
  int k;

  if (cert.data == NULL || cert.len == 0)
    return 0;
  end = p + cert.len;
  if (!tlv (&p, end, &tag, &whole, &v) || tag != 0x30 || p != end)
    return 0;
  p = v.data;
  end = v.data + v.len;
  if (!tlv (&p, end, &tag, &whole, &tbs) || tag != 0x30)
    return 0;
  p = tbs.data;
  end = tbs.data + tbs.len;
  if (!tlv (&p, end, &tag, &whole, &v))
    return 0;
  if (tag == 0xa0)			/* The version.  */
    {
      if (!tlv (&p, end, &tag, &whole, &v))
        return 0;
    }
  /* v is the serial number.  Then the signature algorithm, the issuer, the
     validity and the subject, all of them sequences; then the key.  */
  if (tag != 0x02)
    return 0;
  for (k = 0; k < 4; k++)
    if (!tlv (&p, end, &tag, &whole, &v) || tag != 0x30)
      return 0;
  if (!tlv (&p, end, &tag, &whole, &v) || tag != 0x30)
    return 0;
  *spki = whole;
  return 1;
}

/* ------------------------------------------------------------------ */
/* Records                                                            */
/* ------------------------------------------------------------------ */

int
gq_tlsa_usable (const gq_tlsa *r)
{
  if (r == NULL || r->usage > GQ_TLSA_DANE_EE || r->selector > GQ_TLSA_SPKI
      || r->data.data == NULL)
    return 0;
  switch (r->matching)
    {
    case GQ_TLSA_FULL: return r->data.len != 0;
    case GQ_TLSA_SHA256: return r->data.len == 32;
    case GQ_TLSA_SHA512: return r->data.len == 64;
    default: return 0;
    }
}

int
gq_tlsa_match (const gq_tlsa *r, gq_slice cert)
{
  gq_slice sel;
  uint8_t d[64];

  if (!gq_tlsa_usable (r) || cert.data == NULL || cert.len == 0)
    return 0;
  if (r->selector == GQ_TLSA_SPKI)
    {
      if (!spki_of (cert, &sel))
        return 0;
    }
  else
    sel = cert;
  switch (r->matching)
    {
    case GQ_TLSA_FULL:
      return sel.len == r->data.len && memcmp (sel.data, r->data.data, sel.len) == 0;
    case GQ_TLSA_SHA256:
      return gq_hash_compute (GQ_HASH_SHA256, sel.data, sel.len, d, 32) == GQ_OK
             && memcmp (d, r->data.data, 32) == 0;
    default:
      return gq_sha512 (sel.data, sel.len, d) == GQ_OK
             && memcmp (d, r->data.data, 64) == 0;
    }
}

/* ------------------------------------------------------------------ */
/* Authenticating a chain                                             */
/* ------------------------------------------------------------------ */

struct ctx
{
  const gq_slice *chain;
  size_t n;
  const gq_trust *trust;
  const char *name;
  uint64_t now_s;
  enum gq_cert_error reason;	/* The first failure of a validation.  */
  int pkix;			/* -1 not yet tried, 0 failed, 1 good.  */
};

/* A failure of a validation, remembered if it is the first: it tells more
   than that nothing matched.  */
static void
note (struct ctx *x, enum gq_cert_error why)
{
  if (x->reason == GQ_CERT_DANE)
    x->reason = why;
}

/* Whether the chain is good as it would be without DANE.  */
static int
pkix_ok (struct ctx *x)
{
  enum gq_cert_error why = GQ_CERT_UNTRUSTED;

  if (x->pkix < 0)
    {
      x->pkix = x->trust != NULL
                && gq_trust_verify_chain (x->trust, x->chain, x->n, x->name, x->now_s,
                                          &why) == GQ_OK;
      if (!x->pkix)
        note (x, why);
    }
  return x->pkix;
}

/* Whether the N_CHAIN certificates from the leaf are good for the name with
   ANCHOR, a DER certificate, as the only trust anchor.  */
static int
anchored (struct ctx *x, gq_slice anchor, size_t n_chain)
{
  gq_trust *t;
  enum gq_cert_error why = GQ_CERT_OTHER;
  int ok;

  if (x->name == NULL)
    {
      note (x, GQ_CERT_HOSTNAME);
      return 0;
    }
  if (gq_trust_new (&t) != GQ_OK)
    {
      note (x, GQ_CERT_OTHER);
      return 0;
    }
  ok = gq_trust_add_der (t, anchor.data, anchor.len) == GQ_OK
       && gq_trust_verify_chain (t, x->chain, n_chain, x->name, x->now_s, &why) == GQ_OK;
  gq_trust_free (t);
  if (!ok)
    note (x, why);
  return ok;
}

/* Whether the DANE-TA(2) record R authenticates the chain: a certificate of
   it that the record names is the anchor of the certificates below it.  A
   record of the whole certificate need not have it in the chain.  */
static int
dane_ta_ok (struct ctx *x, const gq_tlsa *r)
{
  size_t k;
  int seen = 0;

  for (k = 0; k < x->n; k++)
    if (gq_tlsa_match (r, x->chain[k]))
      {
        seen = 1;
        if (anchored (x, x->chain[k], k + 1))
          return 1;
      }
  if (!seen && r->selector == GQ_TLSA_CERT && r->matching == GQ_TLSA_FULL)
    return anchored (x, r->data, x->n);
  return 0;
}

int
gq_dane_verify (const gq_tlsa *recs, size_t n_recs, const gq_slice *chain,
                size_t n, const gq_trust *trust, const char *name,
                uint64_t now_s, size_t *matched, enum gq_cert_error *why)
{
  struct ctx x;
  size_t i, k;
  int ok;

  if (recs == NULL || n_recs == 0 || chain == NULL || n == 0 || n > MAX_CHAIN)
    return GQ_ERR_INVAL;
  x.chain = chain;
  x.n = n;
  x.trust = trust;
  x.name = name;
  x.now_s = now_s;
  x.reason = GQ_CERT_DANE;
  x.pkix = -1;
  for (i = 0; i < n_recs; i++)
    {
      const gq_tlsa *r = &recs[i];

      if (!gq_tlsa_usable (r))
        continue;
      ok = 0;
      switch (r->usage)
        {
        case GQ_TLSA_DANE_EE:
          ok = gq_tlsa_match (r, chain[0]);
          break;
        case GQ_TLSA_PKIX_EE:
          ok = gq_tlsa_match (r, chain[0]) && pkix_ok (&x);
          break;
        case GQ_TLSA_PKIX_TA:
          for (k = 1; k < n && !ok; k++)
            ok = gq_tlsa_match (r, chain[k]) && pkix_ok (&x);
          break;
        default:
          ok = dane_ta_ok (&x, r);
          break;
        }
      if (ok)
        {
          if (matched)
            *matched = i;
          if (why)
            *why = GQ_CERT_OK;
          return GQ_OK;
        }
    }
  if (why)
    *why = x.reason;
  return GQ_ERR_CERT;
}
