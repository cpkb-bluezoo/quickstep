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
#include <quickstep/trust.h>

#include "backend.h"

#ifdef HAVE_X509

struct gq_trust
{
  gqb_trust *b;
};

int
gq_trust_new (gq_trust **out)
{
  gq_trust *t;
  int r;

  if (out == NULL)
    return GQ_ERR_INVAL;
  t = calloc (1, sizeof *t);
  if (t == NULL)
    return GQ_ERR_NOMEM;
  r = gqb_trust_new (&t->b);
  if (r != GQ_OK)
    {
      free (t);
      return r;
    }
  *out = t;
  return GQ_OK;
}

void
gq_trust_free (gq_trust *t)
{
  if (t == NULL)
    return;
  gqb_trust_free (t->b);
  free (t);
}

int
gq_trust_add_system (gq_trust *t, size_t *count)
{
  size_t n = 0;
  int r;

  if (t == NULL)
    return GQ_ERR_INVAL;
  r = gqb_trust_add_system (t->b, &n);
  if (r == GQ_OK && count)
    *count = n;
  return r;
}

int
gq_trust_add_pem_file (gq_trust *t, const char *path)
{
  if (t == NULL || path == NULL)
    return GQ_ERR_INVAL;
  return gqb_trust_add_pem_file (t->b, path);
}

int
gq_trust_add_pem (gq_trust *t, const void *pem, size_t len)
{
  if (t == NULL || pem == NULL || len > (unsigned) -1)
    return GQ_ERR_INVAL;
  return gqb_trust_add_pem (t->b, pem, len);
}

int
gq_trust_add_der (gq_trust *t, const void *der, size_t len)
{
  if (t == NULL || der == NULL || len == 0 || len > (unsigned) -1)
    return GQ_ERR_INVAL;
  return gqb_trust_add_der (t->b, der, len);
}

int
gq_trust_verify_chain_for (const gq_trust *t, const gq_slice *chain, size_t n,
                           const char *hostname, enum gq_cert_purpose purpose,
                           uint64_t now_s, enum gq_cert_error *why)
{
  enum gq_cert_error reason = GQ_CERT_OTHER;
  int r;

  if (why)
    *why = GQ_CERT_OTHER;
  if (t == NULL || chain == NULL || n == 0 || n > 32)
    return GQ_ERR_INVAL;
  r = gqb_trust_verify (t->b, chain, n, hostname, purpose, now_s, &reason);
  if (why)
    *why = reason;
  return r;
}

int
gq_trust_verify_chain (const gq_trust *t, const gq_slice *chain, size_t n,
                       const char *hostname, uint64_t now_s,
                       enum gq_cert_error *why)
{
  return gq_trust_verify_chain_for (t, chain, n, hostname, GQ_PURPOSE_SERVER,
                                    now_s, why);
}

#else /* !HAVE_X509 */

int
gq_trust_verify_chain_for (const gq_trust *t, const gq_slice *chain, size_t n,
                           const char *hostname, enum gq_cert_purpose purpose,
                           uint64_t now_s, enum gq_cert_error *why)
{
  (void) t; (void) chain; (void) n; (void) hostname; (void) purpose;
  (void) now_s;
  if (why)
    *why = GQ_CERT_OTHER;
  return GQ_ERR_UNAVAILABLE;
}

int gq_trust_new (gq_trust **out) { (void) out; return GQ_ERR_UNAVAILABLE; }
void gq_trust_free (gq_trust *t) { (void) t; }

int
gq_trust_add_system (gq_trust *t, size_t *count)
{
  (void) t; (void) count;
  return GQ_ERR_UNAVAILABLE;
}

int
gq_trust_add_pem_file (gq_trust *t, const char *path)
{
  (void) t; (void) path;
  return GQ_ERR_UNAVAILABLE;
}

int
gq_trust_add_pem (gq_trust *t, const void *pem, size_t len)
{
  (void) t; (void) pem; (void) len;
  return GQ_ERR_UNAVAILABLE;
}

int
gq_trust_add_der (gq_trust *t, const void *der, size_t len)
{
  (void) t; (void) der; (void) len;
  return GQ_ERR_UNAVAILABLE;
}

int
gq_trust_verify_chain (const gq_trust *t, const gq_slice *chain, size_t n,
                       const char *hostname, uint64_t now_s,
                       enum gq_cert_error *why)
{
  (void) t; (void) chain; (void) n; (void) hostname; (void) now_s;
  if (why)
    *why = GQ_CERT_OTHER;
  return GQ_ERR_UNAVAILABLE;
}

#endif
