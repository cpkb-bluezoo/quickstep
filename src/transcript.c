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

#include <stdlib.h>
#include <string.h>

#include <quickstep/status.h>
#include <quickstep/transcript.h>
#include <quickstep/tlsmsg.h>

#include "backend.h"

struct gq_transcript
{
  gqb_md *md;
  enum gq_hash alg;
};

int
gq_transcript_new (gq_transcript **out, enum gq_hash alg)
{
  gq_transcript *t;
  int r = gq_crypto_init ();

  if (r != GQ_OK)
    return r;
  if (out == NULL)
    return GQ_ERR_INVAL;
  if (gq_hash_size (alg) == 0)
    return GQ_ERR_UNSUPPORTED;
  t = calloc (1, sizeof *t);
  if (t == NULL)
    return GQ_ERR_NOMEM;
  t->alg = alg;
  t->md = gqb_md_new (alg);
  if (t->md == NULL)
    {
      free (t);
      return GQ_ERR_NOMEM;
    }
  *out = t;
  return GQ_OK;
}

void
gq_transcript_free (gq_transcript *t)
{
  if (t == NULL)
    return;
  gqb_md_free (t->md);
  free (t);
}

int
gq_transcript_update (gq_transcript *t, const void *data, size_t len)
{
  if (t == NULL || (data == NULL && len > 0))
    return GQ_ERR_INVAL;
  gqb_md_write (t->md, data, len);
  return GQ_OK;
}

int
gq_transcript_copy (const gq_transcript *t, gq_transcript **out)
{
  gq_transcript *c;

  if (t == NULL || out == NULL)
    return GQ_ERR_INVAL;
  c = calloc (1, sizeof *c);
  if (c == NULL)
    return GQ_ERR_NOMEM;
  c->alg = t->alg;
  c->md = gqb_md_copy (t->md);
  if (c->md == NULL)
    {
      free (c);
      return GQ_ERR_NOMEM;
    }
  *out = c;
  return GQ_OK;
}

int
gq_transcript_hash (const gq_transcript *t, uint8_t *out, size_t outlen)
{
  if (t == NULL || out == NULL || outlen != gq_hash_size (t->alg))
    return GQ_ERR_INVAL;
  return gqb_md_peek (t->md, out);
}

int
gq_transcript_hello_retry (gq_transcript *t)
{
  uint8_t msg[4 + 48];
  size_t hl;
  int r;

  if (t == NULL)
    return GQ_ERR_INVAL;
  hl = gq_hash_size (t->alg);
  msg[0] = GQ_HS_MESSAGE_HASH;
  msg[1] = 0;
  msg[2] = 0;
  msg[3] = (uint8_t) hl;
  r = gq_transcript_hash (t, msg + 4, hl);
  if (r != GQ_OK)
    return r;
  gqb_md_reset (t->md);
  gqb_md_write (t->md, msg, 4 + hl);
  return GQ_OK;
}
