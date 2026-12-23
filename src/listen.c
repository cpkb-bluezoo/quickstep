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
#include <quickstep/packet.h>
#include <quickstep/frame.h>
#include <quickstep/protect.h>
#include <quickstep/listen.h>

static void
set_cid (gq_cid *c, const uint8_t *d, size_t n)
{
  c->len = (uint8_t) n;
  memcpy (c->data, d, n);
}

/* Refuse a client whose Initial H came with a Retry token that is no good:
   a CONNECTION_CLOSE(INVALID_TOKEN) in an Initial packet.  The Initial keys
   come from the client's destination ID, so no connection is needed, and
   nothing is kept.  A second Retry would do nothing: a client takes no
   notice of one (RFC 9000 section 8.1.3).  */
static int
build_invalid_token (const gq_long_header *h, uint8_t *out, size_t cap,
                     size_t *len)
{
  static const char reason[] = "invalid token";
  gq_packet_keys keys;
  gq_frame f;
  uint8_t pl[32];
  size_t hl, pll = 0;
  int r;

  memset (&f, 0, sizeof f);
  f.type = GQ_FRAME_CONNECTION_CLOSE;
  f.u.connection_close.error = GQ_QERR_INVALID_TOKEN;
  f.u.connection_close.reason.data = (const uint8_t *) reason;
  f.u.connection_close.reason.len = sizeof reason - 1;
  if (gq_frame_write (&f, pl, sizeof pl, &pll) != GQ_OK)
    return GQ_ERR_BUFSIZE;
  /* Addressed to the client's own ID, from the ID it addressed us by.  */
  r = gq_long_header_build (GQ_PKT_INITIAL, h->version, h->scid.data,
                            h->scid.len, h->dcid.data, h->dcid.len, NULL, 0,
                            0, 1, pll, out, cap, &hl);
  if (r != GQ_OK)
    return r;
  if (hl + pll + GQ_AEAD_TAG_LEN > cap)
    return GQ_ERR_BUFSIZE;
  memcpy (out + hl, pl, pll);
  r = gq_packet_keys_initial (h->version, h->dcid.data, h->dcid.len, NULL,
                              &keys);
  if (r != GQ_OK)
    return r;
  r = gq_packet_seal (&keys, 0, out, hl - 1, 1, pll, cap, len);
  gq_packet_keys_wipe (&keys);
  return r;
}

int
gq_quic_admit (const gq_token_keys *keys, const gq_admit_config *cfg,
               const uint8_t *addr, size_t addr_len, const uint8_t *data,
               size_t len, uint64_t now_ns, uint8_t *out, size_t cap,
               size_t *reply_len, gq_conn_accept *acc)
{
  uint64_t now_s = now_ns / 1000000000u;
  gq_long_header h;
  gq_token_info info;
  uint32_t retry_life = cfg && cfg->retry_lifetime_s ? cfg->retry_lifetime_s
                                                       : 10;
  uint32_t new_life = cfg && cfg->new_token_lifetime_s
                      ? cfg->new_token_lifetime_s : 86400;
  uint8_t host[sizeof acc->addr];
  size_t host_len;
  int r, have_token = 0, bad_retry = 0;

  *reply_len = 0;
  memset (acc, 0, sizeof *acc);
  if (addr_len > sizeof acc->addr)
    return GQ_ERR_INVAL;
  host_len = cfg && cfg->host_of
             ? cfg->host_of (cfg->host_of_user, addr, addr_len, host) : 0;
  if (host_len == 0 || host_len > sizeof host)
    {
      memcpy (host, addr, addr_len);
      host_len = addr_len;
    }
  /* Without a key there are no tokens, so no Retry can be asked for and
     every client would be taken unvalidated: not what require_retry says.  */
  if (cfg && cfg->require_retry && keys == NULL)
    return GQ_ERR_INVAL;
  if (len < GQ_MIN_INITIAL_DATAGRAM || !(data[0] & 0x80))
    return GQ_ADMIT_DROP;
  r = gq_long_header_parse (data, len, &h);
  if (r == GQ_OK && cfg && cfg->n_versions)
    {
      size_t i;

      for (i = 0; i < cfg->n_versions; i++)
        if (cfg->versions[i] == h.version)
          break;
      if (i == cfg->n_versions && h.type != GQ_PKT_VERSION_NEGOTIATION)
        r = GQ_ERR_UNSUPPORTED;	/* Speaks it, but we are not offering it.  */
    }
  if (r == GQ_ERR_UNSUPPORTED)
    {
      /* Never answer a Version Negotiation packet with another.  */
      static const uint32_t both[2] = { GQ_VERSION_1, GQ_VERSION_2 };
      const uint32_t *ours = cfg && cfg->n_versions ? cfg->versions : both;
      size_t n_ours = cfg && cfg->n_versions ? cfg->n_versions : 2;
      uint8_t bits = 0;

      if (h.version == GQ_VERSION_NEGOTIATION)
        return GQ_ADMIT_DROP;
      gq_random (&bits, 1);
      if (gq_vn_build (h.scid.data, h.scid.len, h.dcid.data, h.dcid.len, ours,
                       n_ours, bits, out, cap, reply_len) != GQ_OK)
        return GQ_ADMIT_DROP;
      return GQ_ADMIT_REPLY;
    }
  if (r != GQ_OK || h.type != GQ_PKT_INITIAL || h.dcid.len < 8)
    return GQ_ADMIT_DROP;

  /* A Retry token is bound to the whole address, a NEW_TOKEN token to the
     host alone (when the caller can tell us what that is).  Which a token
     is cannot be seen before it is opened, so open it with each in turn
     and take it only if it is the kind that goes with that address.  */
  if (keys && h.token.len)
    {
      int k;

      for (k = 0; k < 2 && !have_token; k++)
        {
          const uint8_t *a = k ? host : addr;
          size_t al = k ? host_len : addr_len;

          if (k && (host_len == addr_len
                    && memcmp (host, addr, addr_len) == 0))
            break;		/* The same bytes, already tried.  */
          r = gq_token_check (keys, h.version, a, al, h.token.data, h.token.len, now_s,
                              retry_life, new_life, &info);
          if (r == GQ_ERR_RANGE && info.kind == GQ_TOKEN_RETRY && k == 0)
            bad_retry = 1;	/* Ours, but too late.  */
          if (r != GQ_OK)
            continue;
          if (info.kind == GQ_TOKEN_RETRY && k == 0)
            {
              /* The client must now address us by the ID we chose.  */
              if (h.dcid.len == info.scid.len
                  && memcmp (h.dcid.data, info.scid.data, h.dcid.len) == 0)
                {
                  acc->odcid = info.odcid;
                  acc->retry_scid = info.scid;
                  have_token = 1;
                }
              else
                bad_retry = 1;
            }
          else if (info.kind == GQ_TOKEN_NEW_TOKEN)
            have_token = 1;
        }
    }
  if (bad_retry && !have_token)
    {
      if (build_invalid_token (&h, out, cap, reply_len) != GQ_OK)
        {
          *reply_len = 0;
          return GQ_ADMIT_DROP;
        }
      return GQ_ADMIT_REPLY;
    }
  if (have_token)
    acc->validated = 1;
  else if (cfg && cfg->require_retry)
    {
      gq_cid odcid, scid;
      uint8_t token[GQ_TOKEN_MAX], bits = 0;
      size_t tl, n = cfg->retry_cid_len ? cfg->retry_cid_len : 8;

      if (n > GQ_MAX_CID_LEN)
        n = GQ_MAX_CID_LEN;
      set_cid (&odcid, h.dcid.data, h.dcid.len);
      scid.len = (uint8_t) n;
      if ((cfg->cid_gen ? cfg->cid_gen (cfg->cid_gen_user, scid.data, n)
                       : gq_random (scid.data, n)) != GQ_OK
          || gq_token_make (keys, GQ_TOKEN_RETRY, h.version, addr, addr_len, &odcid,
                            &scid, now_s, token, &tl) != GQ_OK)
        return GQ_ERR_CRYPTO;
      gq_random (&bits, 1);
      if (gq_retry_build (h.version, h.scid.data, h.scid.len, scid.data,
                          scid.len, token, tl, h.dcid.data, h.dcid.len, bits,
                          out, cap, reply_len) != GQ_OK)
        return GQ_ERR_BUFSIZE;
      return GQ_ADMIT_REPLY;
    }
  acc->token_keys = keys;
  memcpy (acc->addr, host, host_len);
  acc->addr_len = host_len;
  return GQ_ADMIT_ACCEPT;
}
