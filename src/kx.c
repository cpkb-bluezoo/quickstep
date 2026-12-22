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

#include <string.h>

#include <quickstep/status.h>
#include <quickstep/crypto.h>
#include <quickstep/kx.h>

#include "backend.h"

#define TRY(expr) do { int r_ = (expr); if (r_ != GQ_OK) return r_; } while (0)

/* Description of a group as its classical and post-quantum halves.  The
   pure ML-KEM groups have no classical half: curve is 0 and its sizes
   are 0, which makes join and split below copy it as an empty part.  */
struct group
{
  uint16_t id;
  enum gqb_curve curve;		/* 0 if none.  */
  size_t ec_pub, ec_sec;	/* Point (or X25519 key) and scalar sizes.  */
  size_t ec_out;		/* Bytes of the classical shared secret.  */
  int is_x25519;
  enum gqb_kem kem;		/* 0 if none.  */
  size_t kem_pub, kem_sec, kem_ct;
  int pq_first;			/* Wire and secret order (RFC 10024).  */
};

#define MLKEM_SS GQB_MLKEM_SS

#define KEM512 GQB_MLKEM512, GQB_MLKEM512_EK, GQB_MLKEM512_DK, GQB_MLKEM512_CT
#define KEM768 GQB_MLKEM768, GQB_MLKEM768_EK, GQB_MLKEM768_DK, GQB_MLKEM768_CT
#define KEM1024 GQB_MLKEM1024, GQB_MLKEM1024_EK, GQB_MLKEM1024_DK, \
                GQB_MLKEM1024_CT

static const struct group groups[] = {
  { GQ_GROUP_X25519, GQB_CURVE_X25519, 32, 32, 32, 1,
    0, 0, 0, 0, 0 },
  { GQ_GROUP_SECP256R1, GQB_CURVE_P256, 65, 32, 32, 0,
    0, 0, 0, 0, 0 },
  { GQ_GROUP_SECP384R1, GQB_CURVE_P384, 97, 48, 48, 0,
    0, 0, 0, 0, 0 },
  { GQ_GROUP_X25519_MLKEM768, GQB_CURVE_X25519, 32, 32, 32, 1,
    KEM768, 1 },
  { GQ_GROUP_SECP256R1_MLKEM768, GQB_CURVE_P256, 65, 32, 32, 0,
    KEM768, 0 },
  { GQ_GROUP_SECP384R1_MLKEM1024, GQB_CURVE_P384, 97, 48, 48, 0,
    KEM1024, 0 },
  { GQ_GROUP_MLKEM512, 0, 0, 0, 0, 0, KEM512, 0 },
  { GQ_GROUP_MLKEM768, 0, 0, 0, 0, 0, KEM768, 0 },
  { GQ_GROUP_MLKEM1024, 0, 0, 0, 0, 0, KEM1024, 0 }
};

static const struct group *
find_group (unsigned id)
{
  size_t i;

  if (!gq_policy_allows_group (id))
    return NULL;
  for (i = 0; i < sizeof groups / sizeof groups[0]; i++)
    if (groups[i].id == id)
      return &groups[i];
  return NULL;
}

size_t
gq_kx_client_share_len (unsigned group)
{
  const struct group *g = find_group (group);

  return g ? g->ec_pub + g->kem_pub : 0;
}

size_t
gq_kx_server_share_len (unsigned group)
{
  const struct group *g = find_group (group);

  return g ? g->ec_pub + g->kem_ct : 0;
}

size_t
gq_kx_shared_len (unsigned group)
{
  const struct group *g = find_group (group);

  return g ? g->ec_out + (g->kem ? MLKEM_SS : 0) : 0;
}

void
gq_kx_key_wipe (gq_kx_key *key)
{
  gq_wipe (key, sizeof *key);
}

static int
all_zero (const uint8_t *p, size_t n)
{
  uint8_t acc = 0;

  while (n--)
    acc |= *p++;
  return acc == 0;
}

/* The classical shared secret as TLS wants it.  The all-zero result a
   low-order X25519 point produces is refused (RFC 7748 section 6.1, RFC 8446
   section 7.4.2).  Whether a NIST curve's point is on the curve is asked
   before the multiplication, whatever library does it, since an unchecked
   point is an invalid-curve attack; X25519 accepts every 32 bytes.  */
static int
ec_check_secret (const struct group *g, const uint8_t *ss)
{
  if (g->is_x25519 && all_zero (ss, 32))
    return GQ_ERR_CRYPTO;
  return GQ_OK;
}

/* Assemble two halves in the group's order.  */
static void
join (const struct group *g, uint8_t *dst, const uint8_t *ec, size_t ec_len,
      const uint8_t *pq, size_t pq_len)
{
  if (g->pq_first)
    {
      memcpy (dst, pq, pq_len);
      memcpy (dst + pq_len, ec, ec_len);
    }
  else
    {
      memcpy (dst, ec, ec_len);
      memcpy (dst + ec_len, pq, pq_len);
    }
}

/* Split a wire value into its halves, given the two sizes.  */
static void
split (const struct group *g, const uint8_t *src, size_t ec_len,
       size_t pq_len, const uint8_t **ec, const uint8_t **pq)
{
  if (g->pq_first)
    {
      *pq = src;
      *ec = src + pq_len;
    }
  else
    {
      *ec = src;
      *pq = src + ec_len;
    }
}

int
gq_kx_generate (unsigned group, gq_kx_key *key)
{
  const struct group *g = find_group (group);

  if (key == NULL)
    return GQ_ERR_INVAL;
  if (g == NULL)
    return GQ_ERR_UNSUPPORTED;
  TRY (gq_crypto_init ());

  {
    uint8_t ec_pub[97], pq_pub[GQB_MLKEM1024_EK];

    memset (key, 0, sizeof *key);
    key->group = g->id;
    if (g->curve && gqb_ec_keypair (g->curve, ec_pub, key->secret) != GQ_OK)
      return GQ_ERR_CRYPTO;
    if (g->kem)
      {
        if (gqb_kem_keypair (g->kem, pq_pub, key->secret + g->ec_sec)
            != GQ_OK)
          {
            gq_kx_key_wipe (key);
            return GQ_ERR_CRYPTO;
          }
        join (g, key->share, ec_pub, g->ec_pub, pq_pub, g->kem_pub);
      }
    else
      memcpy (key->share, ec_pub, g->ec_pub);
    key->share_len = g->ec_pub + g->kem_pub;
  }
  return GQ_OK;
}

int
gq_kx_classical_of (const gq_kx_key *hybrid, unsigned group, gq_kx_key *out)
{
  const struct group *h, *p;

  if (hybrid == NULL || out == NULL)
    return GQ_ERR_INVAL;
  h = find_group (hybrid->group);
  p = find_group (group);
  if (h == NULL || p == NULL || h->kem == 0 || h->curve == 0
      || p->kem != 0 || p->curve != h->curve)
    return GQ_ERR_UNSUPPORTED;
  memset (out, 0, sizeof *out);
  out->group = p->id;
  memcpy (out->share, hybrid->share + (h->pq_first ? h->kem_pub : 0),
          p->ec_pub);
  out->share_len = p->ec_pub;
  memcpy (out->secret, hybrid->secret, p->ec_sec);
  return GQ_OK;
}

int
gq_kx_respond (unsigned group, const uint8_t *client_share,
               size_t client_len, uint8_t *server_share, size_t cap,
               size_t *server_len, uint8_t *shared, size_t shared_cap,
               size_t *shared_len)
{
  const struct group *g = find_group (group);
  uint8_t ec_ct[97], ec_ss[48];
  uint8_t pq_ct[GQB_MLKEM1024_CT], pq_ss[MLKEM_SS];
  const uint8_t *ec_peer, *pq_peer = NULL;
  int r = GQ_OK;

  if (g == NULL)
    return GQ_ERR_UNSUPPORTED;
  if (client_share == NULL || server_share == NULL || shared == NULL
      || server_len == NULL || shared_len == NULL)
    return GQ_ERR_INVAL;
  if (client_len != g->ec_pub + g->kem_pub)
    return GQ_ERR_ENCODING;
  if (cap < g->ec_pub + g->kem_ct
      || shared_cap < g->ec_out + (g->kem ? MLKEM_SS : 0))
    return GQ_ERR_BUFSIZE;
  TRY (gq_crypto_init ());

  split (g, client_share, g->ec_pub, g->kem_pub, &ec_peer, &pq_peer);
  if (g->curve)
    {
      if (!gqb_ec_point_ok (g->curve, ec_peer))
        return GQ_ERR_CRYPTO;		/* Not a valid point.  */
      if (gqb_ec_encap (g->curve, ec_peer, ec_ct, ec_ss) != GQ_OK)
        return GQ_ERR_CRYPTO;		/* Not a valid point.  */
      r = ec_check_secret (g, ec_ss);
      if (r != GQ_OK)
        {
          gq_wipe (ec_ss, sizeof ec_ss);
          return r;
        }
    }

  if (g->kem)
    {
      if (gqb_kem_encap (g->kem, pq_peer, pq_ct, pq_ss) != GQ_OK)
        r = GQ_ERR_CRYPTO;
      else
        {
          join (g, server_share, ec_ct, g->ec_pub, pq_ct, g->kem_ct);
          join (g, shared, ec_ss, g->ec_out, pq_ss, MLKEM_SS);
        }
    }
  else
    {
      memcpy (server_share, ec_ct, g->ec_pub);
      memcpy (shared, ec_ss, g->ec_out);
    }
  if (r == GQ_OK)
    {
      *server_len = g->ec_pub + g->kem_ct;
      *shared_len = g->ec_out + (g->kem ? MLKEM_SS : 0);
    }
  gq_wipe (ec_ss, sizeof ec_ss);
  gq_wipe (pq_ss, sizeof pq_ss);
  return r;
}

int
gq_kx_complete (const gq_kx_key *key, const uint8_t *server_share,
                size_t server_len, uint8_t *shared, size_t shared_cap,
                size_t *shared_len)
{
  const struct group *g;
  uint8_t ec_ss[48], pq_ss[MLKEM_SS];
  const uint8_t *ec_peer, *pq_peer = NULL;
  int r = GQ_OK;

  if (key == NULL || server_share == NULL || shared == NULL
      || shared_len == NULL)
    return GQ_ERR_INVAL;
  g = find_group (key->group);
  if (g == NULL)
    return GQ_ERR_UNSUPPORTED;
  if (server_len != g->ec_pub + g->kem_ct)
    return GQ_ERR_ENCODING;
  if (shared_cap < g->ec_out + (g->kem ? MLKEM_SS : 0))
    return GQ_ERR_BUFSIZE;
  TRY (gq_crypto_init ());

  split (g, server_share, g->ec_pub, g->kem_ct, &ec_peer, &pq_peer);
  if (g->curve)
    {
      if (!gqb_ec_point_ok (g->curve, ec_peer))
        return GQ_ERR_CRYPTO;		/* Not a valid point.  */
      if (gqb_ec_decap (g->curve, key->secret, ec_peer, ec_ss) != GQ_OK)
        return GQ_ERR_CRYPTO;
      r = ec_check_secret (g, ec_ss);
      if (r != GQ_OK)
        {
          gq_wipe (ec_ss, sizeof ec_ss);
          return r;
        }
    }

  if (g->kem)
    {
      /* ML-KEM decapsulation never fails on a well-sized ciphertext:
         a forged one yields an unrelated secret (implicit rejection),
         which then fails the Finished check.  */
      if (gqb_kem_decap (g->kem, key->secret + g->ec_sec, pq_peer, pq_ss)
          != GQ_OK)
        r = GQ_ERR_CRYPTO;
      else
        join (g, shared, ec_ss, g->ec_out, pq_ss, MLKEM_SS);
    }
  else
    memcpy (shared, ec_ss, g->ec_out);
  if (r == GQ_OK)
    *shared_len = g->ec_out + (g->kem ? MLKEM_SS : 0);
  gq_wipe (ec_ss, sizeof ec_ss);
  gq_wipe (pq_ss, sizeof pq_ss);
  return r;
}
