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
#include <quickstep/crypto.h>
#include <quickstep/packet.h>
#include <quickstep/endpoint.h>

#include "backend.h"
#include "qlog.h"
#include "timeconv.h"

#define MAX_REPLIES 16
#define MAX_ENTRY_CIDS 14
#define MAX_ENTRY_TOKENS 20
#define REPLY_MAX 1500
#define MAX_GRAVES 256

/* 0-RTT datagrams that came ahead of the Initial that makes their
   connection (RFC 9001 section 5.7): at most this many, each kept for this
   long.  */
#define MAX_EARLY 8
#define EARLY_LIFE_US 1000000u

struct entry
{
  gq_endpoint *ep;
  gq_conn *c;
  int woken, dead;
  unsigned timers;		/* Heap items naming this entry.  */
  uint64_t deadline;		/* Last scheduled; 0: none.  */
  uint64_t born;		/* ep->now when it was adopted.  */
  unsigned gen;
  size_t index;			/* In ep->conns.  */
  gq_cid cids[MAX_ENTRY_CIDS];	/* What is registered for it.  */
  size_t n_cids;
  gq_cid orig;			/* The ID the client invented, if registered.  */
  uint8_t toks[MAX_ENTRY_TOKENS][GQ_RESET_TOKEN_LEN];
  size_t n_toks;
};

struct slot
{
  uint8_t state;		/* 0 empty, 1 used, 2 deleted.  */
  uint8_t len;
  uint8_t cid[GQ_MAX_CID_LEN];
  struct entry *e;
};

struct table
{
  struct slot *tab;
  size_t cap, used, dead;
};

struct timer
{
  uint64_t at;
  struct entry *e;
  unsigned gen;
};

struct reply
{
  gq_path to;
  size_t len;
  uint8_t data[REPLY_MAX];
};

/* An ID of a connection that has gone, remembered for a while.  */
struct grave
{
  uint64_t until;		/* 0: unused.  */
  gq_cid cid;
};

/* A datagram held until its connection exists.  */
struct early
{
  uint8_t *d;
  size_t len;
  gq_path from;
  int ecn;
  uint64_t at;
  uint8_t dcid[GQ_MAX_CID_LEN];
  uint8_t dcid_len;
};

struct gq_endpoint
{
  gq_endpoint_config cfg;
  gq_endpoint_events ev;
  int serving, closed;
  size_t cid_len;
  gq_token_keys keys;
  gq_tls_server_config scfg;	/* The server's, with our tickets and 0-RTT.  */
  gq_ticket_keys *ticket_ring;
  gq_replay_cache *replay;
  uint64_t seed;
  /* Connection IDs, and the peers' stateless reset tokens (as keys of
     their own length).  */
  struct table cids, tokens;
  /* Connections.  */
  struct entry **conns;
  size_t n_conns, cap_conns;
  /* Connections with something to send, in turn.  */
  struct entry **wake;
  size_t wake_head, wake_n, wake_cap;
  /* Deadlines.  */
  struct timer *heap;
  size_t heap_n, heap_cap;
  /* Answers of our own.  */
  struct reply replies[MAX_REPLIES];
  size_t reply_head, reply_n;
  struct early early[MAX_EARLY];
  size_t n_early;
  /* Retry because of connections that never prove their address
     (retry_stale_limit): when they were last counted, and when there were
     last enough of them.  */
  int scanned, pressured;
  uint64_t scan_at, pressure_at;
  /* Stateless reset rate limit.  */
  uint64_t reset_window;
  unsigned resets_in_window;
  /* The IDs we issued to connections that are over, in a ring, and the
     latest time we were told.  */
  struct grave graves[MAX_GRAVES];
  size_t grave_next;
  uint64_t now;
  uint64_t qmask;		/* Events that are logged, 1 << qlog_event.  */
  uint64_t qlast;		/* The latest time reported.  */
  int listening_logged;
};

/* ---- Hashing and the ID table ---- */

static uint64_t
hash_cid (const gq_endpoint *ep, const uint8_t *cid, size_t len)
{
  uint64_t h = 1469598103934665603ULL ^ ep->seed;
  size_t i;

  for (i = 0; i < len; i++)
    {
      h ^= cid[i];
      h *= 1099511628211ULL;
    }
  h ^= h >> 33;
  h *= 0xff51afd7ed558ccdULL;
  h ^= h >> 33;
  return h;
}

static int
tab_grow (const gq_endpoint *ep, struct table *t)
{
  size_t ncap = t->cap ? t->cap * 2 : 64, i;
  struct slot *nt = calloc (ncap, sizeof *nt);

  if (nt == NULL)
    return GQ_ERR_NOMEM;
  for (i = 0; i < t->cap; i++)
    if (t->tab[i].state == 1)
      {
        size_t k = (size_t) hash_cid (ep, t->tab[i].cid, t->tab[i].len)
                   & (ncap - 1);

        while (nt[k].state)
          k = (k + 1) & (ncap - 1);
        nt[k] = t->tab[i];
      }
  free (t->tab);
  t->tab = nt;
  t->cap = ncap;
  t->dead = 0;
  return GQ_OK;
}

static struct slot *
tab_find (const gq_endpoint *ep, const struct table *t, const uint8_t *key,
          size_t len)
{
  size_t k;

  if (t->cap == 0)
    return NULL;
  k = (size_t) hash_cid (ep, key, len) & (t->cap - 1);
  while (t->tab[k].state)
    {
      if (t->tab[k].state == 1 && t->tab[k].len == len
          && memcmp (t->tab[k].cid, key, len) == 0)
        return &t->tab[k];
      k = (k + 1) & (t->cap - 1);
    }
  return NULL;
}

static struct entry *
lookup (const gq_endpoint *ep, const uint8_t *cid, size_t len)
{
  struct slot *s = tab_find (ep, &ep->cids, cid, len);

  return s ? s->e : NULL;
}

static int
tab_insert (const gq_endpoint *ep, struct table *t, struct entry *e,
            const uint8_t *key, size_t len)
{
  size_t k;

  if (tab_find (ep, t, key, len))
    return 0;			/* Taken (astronomically unlikely).  */
  if ((t->used + t->dead + 1) * 2 > t->cap && tab_grow (ep, t) != GQ_OK)
    return 0;
  k = (size_t) hash_cid (ep, key, len) & (t->cap - 1);
  while (t->tab[k].state == 1)
    k = (k + 1) & (t->cap - 1);
  if (t->tab[k].state == 2)
    t->dead--;
  t->tab[k].state = 1;
  t->tab[k].len = (uint8_t) len;
  memcpy (t->tab[k].cid, key, len);
  t->tab[k].e = e;
  t->used++;
  return 1;
}

static void
tab_remove (const gq_endpoint *ep, struct table *t, struct entry *e,
            const uint8_t *key, size_t len)
{
  struct slot *s = tab_find (ep, t, key, len);

  if (s == NULL || s->e != e)
    return;
  s->state = 2;
  t->used--;
  t->dead++;
}

static void
register_cid (gq_endpoint *ep, struct entry *e, const uint8_t *cid, size_t len)
{
  if (len == 0 || len > GQ_MAX_CID_LEN || e->n_cids >= MAX_ENTRY_CIDS)
    return;
  if (!tab_insert (ep, &ep->cids, e, cid, len))
    return;
  e->cids[e->n_cids].len = (uint8_t) len;
  memcpy (e->cids[e->n_cids].data, cid, len);
  e->n_cids++;
}

static void
unregister_cid (gq_endpoint *ep, struct entry *e, const uint8_t *cid,
                size_t len)
{
  size_t i;

  tab_remove (ep, &ep->cids, e, cid, len);
  for (i = 0; i < e->n_cids; i++)
    if (e->cids[i].len == len && memcmp (e->cids[i].data, cid, len) == 0)
      {
        e->cids[i] = e->cids[--e->n_cids];
        break;
      }
}

/* ---- Timers and the wake list ---- */

/* Restore the heap property below I.  */
static void
heap_down (gq_endpoint *ep, size_t i)
{
  struct timer v = ep->heap[i];

  while (1)
    {
      size_t l = 2 * i + 1, r = l + 1, m = i;
      uint64_t best = v.at;

      if (l < ep->heap_n && ep->heap[l].at < best)
        {
          m = l;
          best = ep->heap[l].at;
        }
      if (r < ep->heap_n && ep->heap[r].at < best)
        m = r;
      if (m == i)
        break;
      ep->heap[i] = ep->heap[m];
      i = m;
    }
  ep->heap[i] = v;
}

/* Drop the records that no longer stand for a deadline.  Each change of a
   connection's deadline leaves its old record where it is until it reaches
   the top, and packets move deadlines (the idle timeout, 30 seconds ahead,
   with every one): a peer that sends small packets fast would grow the heap
   by a record a packet, without bound short of the deadlines passing.  */
static void
heap_compact (gq_endpoint *ep)
{
  size_t i, k = 0;

  for (i = 0; i < ep->heap_n; i++)
    {
      struct timer t = ep->heap[i];
      struct entry *e = t.e;

      if (e->dead || t.gen != e->gen || e->deadline != t.at)
        {
          if (--e->timers == 0 && e->dead)
            free (e);
        }
      else
        ep->heap[k++] = t;
    }
  ep->heap_n = k;
  for (i = k / 2; i-- > 0;)
    heap_down (ep, i);
}

static void
heap_push (gq_endpoint *ep, uint64_t at, struct entry *e, unsigned gen)
{
  size_t i;

  /* At most one record per connection is current: clean out the rest before
     there are several times as many of them as connections.  What is left
     is below the limit, so the cost of this is a few operations a push.  */
  if (ep->heap_n >= 4 * ep->n_conns + 64)
    heap_compact (ep);
  if (ep->heap_n == ep->heap_cap)
    {
      size_t cap = ep->heap_cap ? ep->heap_cap * 2 : 64;
      struct timer *nh = realloc (ep->heap, cap * sizeof *nh);

      if (nh == NULL)
        return;
      ep->heap = nh;
      ep->heap_cap = cap;
    }
  i = ep->heap_n++;
  while (i > 0 && ep->heap[(i - 1) / 2].at > at)
    {
      ep->heap[i] = ep->heap[(i - 1) / 2];
      i = (i - 1) / 2;
    }
  ep->heap[i].at = at;
  ep->heap[i].e = e;
  ep->heap[i].gen = gen;
  e->timers++;
}

static void
heap_pop (gq_endpoint *ep)
{
  struct timer last;
  struct entry *gone;
  size_t i = 0;

  if (ep->heap_n == 0)
    return;
  gone = ep->heap[0].e;
  last = ep->heap[--ep->heap_n];
  while (1)
    {
      size_t l = 2 * i + 1, r = l + 1, m = i;
      uint64_t best = last.at;

      if (l < ep->heap_n && ep->heap[l].at < best)
        {
          m = l;
          best = ep->heap[l].at;
        }
      if (r < ep->heap_n && ep->heap[r].at < best)
        m = r;
      if (m == i)
        break;
      ep->heap[i] = ep->heap[m];
      i = m;
    }
  if (ep->heap_n)
    ep->heap[i] = last;
  /* A finished connection's entry lives until its timers have drained.  */
  if (--gone->timers == 0 && gone->dead)
    free (gone);
}

static void
reschedule (gq_endpoint *ep, struct entry *e)
{
  uint64_t d = GQ_NS_TO_US (gq_conn_timeout (e->c));

  if (d == e->deadline)
    return;
  e->deadline = d;
  e->gen++;
  if (d)
    heap_push (ep, d, e, e->gen);
}

static void
mark_woken (gq_endpoint *ep, struct entry *e)
{
  if (e->woken)
    return;
  if (ep->wake_head + ep->wake_n == ep->wake_cap)
    {
      if (ep->wake_head)
        {
          memmove (ep->wake, ep->wake + ep->wake_head,
                   ep->wake_n * sizeof *ep->wake);
          ep->wake_head = 0;
        }
      else
        {
          size_t cap = ep->wake_cap ? ep->wake_cap * 2 : 64;
          struct entry **nw = realloc (ep->wake, cap * sizeof *nw);

          if (nw == NULL)
            return;
          ep->wake = nw;
          ep->wake_cap = cap;
        }
    }
  ep->wake[ep->wake_head + ep->wake_n++] = e;
  e->woken = 1;
}

/* ---- Router hooks ---- */

static void
r_issued (void *user, gq_conn *c, const uint8_t *cid, size_t len)
{
  struct entry *e = user;

  (void) c;
  register_cid (e->ep, e, cid, len);
}

static void
r_retired (void *user, gq_conn *c, const uint8_t *cid, size_t len)
{
  struct entry *e = user;

  (void) c;
  unregister_cid (e->ep, e, cid, len);
}

static void
r_wake (void *user, gq_conn *c)
{
  struct entry *e = user;

  (void) c;
  mark_woken (e->ep, e);
}

static void
r_token (void *user, gq_conn *c, const uint8_t token[GQ_RESET_TOKEN_LEN])
{
  struct entry *e = user;

  (void) c;
  if (e->n_toks >= MAX_ENTRY_TOKENS)
    return;
  if (tab_insert (e->ep, &e->ep->tokens, e, token, GQ_RESET_TOKEN_LEN))
    memcpy (e->toks[e->n_toks++], token, GQ_RESET_TOKEN_LEN);
}

static void
reset_token (void *user, const uint8_t *cid, size_t len,
             uint8_t token[GQ_RESET_TOKEN_LEN])
{
  const gq_endpoint *ep = user;
  uint8_t mac[32];

  gq_hmac (GQ_HASH_SHA256, ep->cfg.reset_key, sizeof ep->cfg.reset_key, cid,
           len, mac, sizeof mac);
  memcpy (token, mac, GQ_RESET_TOKEN_LEN);
}

/* ---- Connections ---- */

/* How long a closed connection's IDs are remembered: as long as a peer might
   keep sending to it.  */
static uint64_t
grave_span (const gq_endpoint *ep)
{
  uint64_t ms = ep->cfg.conn.idle_timeout_ms;

  return (ms ? ms : 30000) * 1000;
}

static void
bury (gq_endpoint *ep, const gq_cid *c)
{
  struct grave *g = &ep->graves[ep->grave_next];

  ep->grave_next = (ep->grave_next + 1) % MAX_GRAVES;
  g->cid = *c;
  g->until = ep->now + grave_span (ep);
}

/* Is this the ID of a connection that has gone?  A client that keeps
   addressing Initial packets to the ID we chose is talking to it, not
   starting another (RFC 9000 section 7.2).  */
static int
buried (const gq_endpoint *ep, const uint8_t *cid, size_t len)
{
  size_t i;

  for (i = 0; i < MAX_GRAVES; i++)
    {
      const struct grave *g = &ep->graves[i];

      if (g->until > ep->now && g->cid.len == len
          && memcmp (g->cid.data, cid, len) == 0)
        return 1;
    }
  return 0;
}

static void
detach (gq_endpoint *ep, struct entry *e)
{
  size_t i;

  while (e->n_cids)
    {
      gq_cid c = e->cids[e->n_cids - 1];

      /* The client's own invention could be anyone's next.  */
      if (!(e->orig.len == c.len && memcmp (e->orig.data, c.data, c.len) == 0))
        bury (ep, &c);
      unregister_cid (ep, e, c.data, c.len);
    }
  while (e->n_toks)
    {
      e->n_toks--;
      tab_remove (ep, &ep->tokens, e, e->toks[e->n_toks], GQ_RESET_TOKEN_LEN);
    }
  for (i = ep->wake_head; i < ep->wake_head + ep->wake_n; i++)
    if (ep->wake[i] == e)
      {
        memmove (ep->wake + i, ep->wake + i + 1,
                 (ep->wake_head + ep->wake_n - i - 1) * sizeof *ep->wake);
        ep->wake_n--;
        break;
      }
  e->gen++;			/* Pending timers are stale now.  */
  ep->conns[e->index] = ep->conns[--ep->n_conns];
  ep->conns[e->index]->index = e->index;
}

static void
reap (gq_endpoint *ep, struct entry *e)
{
  gq_conn *c = e->c;

  detach (ep, e);
  if (ep->ev.done)
    ep->ev.done (ep->ev.user, c);
  gq_conn_free (c);
  /* Stale heap items may still name the entry: it is freed with the last.  */
  e->c = NULL;
  e->dead = 1;
  if (e->timers == 0)
    free (e);
}

static struct entry *
adopt (gq_endpoint *ep, gq_conn *c)
{
  struct entry *e;
  gq_conn_router r;
  gq_cid cids[MAX_ENTRY_CIDS];
  size_t i, n;

  if (ep->n_conns == ep->cap_conns)
    {
      size_t cap = ep->cap_conns ? ep->cap_conns * 2 : 64;
      struct entry **nc = realloc (ep->conns, cap * sizeof *nc);

      if (nc == NULL)
        return NULL;
      ep->conns = nc;
      ep->cap_conns = cap;
    }
  e = calloc (1, sizeof *e);
  if (e == NULL)
    return NULL;
  e->ep = ep;
  e->c = c;
  e->born = ep->now;
  e->index = ep->n_conns;
  ep->conns[ep->n_conns++] = e;
  memset (&r, 0, sizeof r);
  r.user = e;
  r.cid_issued = r_issued;
  r.cid_retired = r_retired;
  r.wake = r_wake;
  r.peer_token = r_token;
  gq_conn_set_router (c, &r);
  n = gq_conn_local_cids (c, cids, MAX_ENTRY_CIDS);
  for (i = 0; i < n; i++)
    register_cid (ep, e, cids[i].data, cids[i].len);
  mark_woken (ep, e);
  return e;
}

static void
conn_config (gq_endpoint *ep, const gq_conn_config *base,
             gq_conn_config *out)
{
  *out = base ? *base : ep->cfg.conn;
  out->cid_len = ep->cid_len;
  out->reset_token = reset_token;
  out->reset_user = ep;
}

/* ---- Public interface ---- */

int
gq_endpoint_new (gq_endpoint **out, const gq_endpoint_config *config,
                 const gq_endpoint_events *events)
{
  gq_endpoint *ep;

  if (out == NULL || config == NULL || events == NULL
      || (config->server && events->accept == NULL))
    return GQ_ERR_INVAL;
  *out = NULL;
  if (gqb_ready () != GQ_OK)
    return GQ_ERR_CRYPTO;
  ep = calloc (1, sizeof *ep);
  if (ep == NULL)
    return GQ_ERR_NOMEM;
  ep->cfg = *config;
  if (ep->cfg.conn.qlog)
    ep->qmask = qlog_mask_for (ep->cfg.conn.qlog_importance);
  ep->ev = *events;
  ep->serving = config->server != NULL;
  if (ep->cfg.max_connections == 0)
    ep->cfg.max_connections = 1024;
  if (ep->cfg.retry_above == 0)
    {
      /* Ask for proof of address once half the table is used, so that a
         flood from forged addresses cannot fill the rest.  A value above
         max_connections turns this off.  */
      ep->cfg.retry_above = ep->cfg.max_connections / 2;
      if (ep->cfg.retry_above == 0)
        ep->cfg.retry_above = 1;
    }
  if (ep->cfg.retry_stale_limit == 0)
    {
      ep->cfg.retry_stale_limit = ep->cfg.max_connections / 16;
      if (ep->cfg.retry_stale_limit < 4)
        ep->cfg.retry_stale_limit = 4;
    }
  if (ep->cfg.retry_stale_after_s == 0)
    ep->cfg.retry_stale_after_s = 3;
  if (ep->cfg.retry_hold_s == 0)
    ep->cfg.retry_hold_s = 60;
  if (ep->cfg.max_resets_per_second == 0)
    ep->cfg.max_resets_per_second = 100;
  if (ep->cfg.admit.n_versions == 0 && (ep->cfg.conn.n_versions
                                        || ep->cfg.conn.version))
    {
      /* Offer, in Version Negotiation, what the connections will serve.  */
      if (ep->cfg.conn.n_versions)
        {
          memcpy (ep->cfg.admit.versions, ep->cfg.conn.versions,
                  sizeof ep->cfg.admit.versions);
          ep->cfg.admit.n_versions = ep->cfg.conn.n_versions;
        }
      else
        {
          ep->cfg.admit.versions[0] = ep->cfg.conn.version;
          ep->cfg.admit.n_versions = 1;
        }
    }
  ep->cid_len = config->conn.cid_len ? config->conn.cid_len : 8;
  if (ep->cid_len > GQ_MAX_CID_LEN)
    ep->cid_len = GQ_MAX_CID_LEN;
  /* The ID a Retry makes the client use becomes the connection's first, and
     the datagrams that follow are routed by IDs of ep->cid_len bytes.  */
  if (ep->cfg.admit.retry_cid_len == 0)
    ep->cfg.admit.retry_cid_len = ep->cid_len;
  else if (ep->cfg.admit.retry_cid_len != ep->cid_len)
    {
      free (ep);
      return GQ_ERR_INVAL;
    }
  /* Reset and token keys are what a server's answers rest on.  A client
     sends neither Retry nor NEW_TOKEN, and its reset tokens guard no
     connection that matters, so it does not ask for the strongest
     randomness: libgcrypt seeds that from its jitter entropy source on the
     first request, about ten milliseconds of CPU, which a short lived
     client would pay every time.  */
  if (!config->have_reset_key)
    {
      if (config->server)
        gq_random_key (ep->cfg.reset_key, sizeof ep->cfg.reset_key);
      else
        gq_random (ep->cfg.reset_key, sizeof ep->cfg.reset_key);
    }
  gq_random (&ep->seed, sizeof ep->seed);
  if (config->server)
    {
      if (gq_token_keys_init (&ep->keys) != GQ_OK)
        {
          free (ep);
          return GQ_ERR_CRYPTO;
        }
    }
  else
    {
      memset (&ep->keys, 0, sizeof ep->keys);
      if (gq_random (ep->keys.key[0], GQ_TOKEN_KEY_LEN) != GQ_OK)
        {
          free (ep);
          return GQ_ERR_CRYPTO;
        }
    }
  if (config->server)
    {
      ep->scfg = *config->server;
      if (config->tickets && ep->scfg.ticket_keys == NULL)
        {
          if (gq_ticket_keys_new (&ep->ticket_ring) != GQ_OK)
            goto fail;
          ep->scfg.ticket_keys = ep->ticket_ring;
        }
      if (config->early_data && ep->scfg.ticket_keys)
        {
          if (ep->scfg.replay_check == NULL)
            {
              if (gq_replay_cache_new (&ep->replay,
                                       config->replay_capacity
                                       ? config->replay_capacity : 65536)
                  != GQ_OK)
                goto fail;
              ep->scfg.replay_check = gq_replay_cache_check;
              ep->scfg.replay_user = ep->replay;
            }
          if (ep->scfg.max_early_data == 0)
            ep->scfg.max_early_data = 0xffffffffU;
        }
    }
  *out = ep;
  return GQ_OK;
fail:
  gq_ticket_keys_free (ep->ticket_ring);
  gq_replay_cache_free (ep->replay);
  gq_token_keys_wipe (&ep->keys);
  free (ep);
  return GQ_ERR_NOMEM;
}

void
gq_endpoint_free (gq_endpoint *ep)
{
  if (ep == NULL)
    return;
  while (ep->n_conns)
    {
      struct entry *e = ep->conns[ep->n_conns - 1];
      gq_conn *c = e->c;

      detach (ep, e);
      gq_conn_free (c);
      e->dead = 1;
      if (e->timers == 0)
        free (e);
    }
  /* Entries are freed as the heap drains.  */
  while (ep->heap_n)
    heap_pop (ep);
  while (ep->n_early)
    free (ep->early[--ep->n_early].d);
  free (ep->conns);
  free (ep->wake);
  free (ep->heap);
  free (ep->cids.tab);
  free (ep->tokens.tab);
  gq_token_keys_wipe (&ep->keys);
  gq_ticket_keys_free (ep->ticket_ring);
  gq_replay_cache_free (ep->replay);
  memset (ep->cfg.reset_key, 0, sizeof ep->cfg.reset_key);
  free (ep);
}

int
gq_endpoint_connect (gq_endpoint *ep, uint64_t now_ns,
                     const gq_tls_config *tls, const gq_conn_config *conn,
                     const gq_path *path, const gq_conn_events *events,
                     gq_conn **out)
{
  gq_conn_config cc;
  gq_conn *c;
  struct entry *e;
  int r;

  if (ep->closed || ep->n_conns >= ep->cfg.max_connections)
    return GQ_ERR_RANGE;
  conn_config (ep, conn, &cc);
  if (path)
    cc.path = *path;
  r = gq_conn_client_new (&c, &cc, tls, events, now_ns);
  if (r != GQ_OK)
    return r;
  e = adopt (ep, c);
  if (e == NULL)
    {
      gq_conn_free (c);
      return GQ_ERR_NOMEM;
    }
  if (ep->ev.connection)
    ep->ev.connection (ep->ev.user, c);
  reschedule (ep, e);
  *out = c;
  return GQ_OK;
}

/* ---- Logging ----

   The events that belong to no connection: the endpoint reports them with
   no connection to the callback of the connection defaults.  */

#define EP_EVENT_BUF 1024

static int
ep_ql_on (const gq_endpoint *ep, int ev)
{
  return ep->cfg.conn.qlog != NULL && ((ep->qmask >> ev) & 1);
}

static void
ep_ql_emit (gq_endpoint *ep, int ev, const qkv *w)
{
  if (ep->now > ep->qlast)
    ep->qlast = ep->now;
  if (!w->err)
    ep->cfg.conn.qlog (ep->cfg.conn.qlog_user, NULL, ep->qlast,
                       qlog_event_name (ev), w->buf, w->len);
}

/* The endpoint begins to listen; reported with the first time it is given.  */
static void
ep_ql_listening (gq_endpoint *ep)
{
  char buf[EP_EVENT_BUF];
  qkv w;

  if (ep->listening_logged || !ep->serving)
    return;
  ep->listening_logged = 1;
  if (!ep_ql_on (ep, QE_SERVER_LISTENING))
    return;
  qkv_init (&w, buf, sizeof buf);
  if (ep->cfg.admit.require_retry)
    qkv_bool (&w, "retry_required", 1);
  ep_ql_emit (ep, QE_SERVER_LISTENING, &w);
}

/* A datagram that went to no connection, and why.  */
static void
ep_ql_unrouted (gq_endpoint *ep, size_t len, const char *trigger)
{
  char buf[EP_EVENT_BUF];
  qkv w;

  if (ep_ql_on (ep, QE_UDP_DATAGRAMS_RECEIVED))
    {
      qkv_init (&w, buf, sizeof buf);
      qkv_u64 (&w, "count", 1);
      qkv_push_i (&w, "raw", 0);
      qkv_u64 (&w, "length", len);
      qkv_pop (&w);
      ep_ql_emit (ep, QE_UDP_DATAGRAMS_RECEIVED, &w);
    }
  if (ep_ql_on (ep, QE_PACKET_DROPPED))
    {
      qkv_init (&w, buf, sizeof buf);
      qkv_push (&w, "raw");
      qkv_u64 (&w, "length", len);
      qkv_pop (&w);
      qkv_str (&w, "trigger", trigger);
      ep_ql_emit (ep, QE_PACKET_DROPPED, &w);
    }
}

/* A datagram of the endpoint's own went out: Version Negotiation, Retry or a
   stateless reset.  */
static void
ep_ql_reply_sent (gq_endpoint *ep, const uint8_t *d, size_t len)
{
  char buf[EP_EVENT_BUF];
  qkv w;
  qlog_hdr h;
  gq_long_header lh;
  uint32_t vn[32];
  size_t nvn = 0, i;

  if (ep_ql_on (ep, QE_PACKET_SENT))
    {
      memset (&h, 0, sizeof h);
      qkv_init (&w, buf, sizeof buf);
      if ((d[0] & 0x80) && gq_long_header_parse (d, len, &lh) == GQ_OK)
        {
          h.have_version = 1;
          h.version = lh.version;
          h.have_dcid = h.have_scid = 1;
          h.dcid = lh.dcid.data;
          h.dcid_len = lh.dcid.len;
          h.scid = lh.scid.data;
          h.scid_len = lh.scid.len;
          if (lh.type == GQ_PKT_VERSION_NEGOTIATION)
            {
              h.type = "version_negotiation";
              nvn = gq_vn_count (&lh);
              if (nvn > 32)
                nvn = 32;
              for (i = 0; i < nvn; i++)
                vn[i] = gq_vn_get (&lh, i);
            }
          else
            {
              h.type = "retry";
              h.have_token = 1;
              h.token = lh.token.data;
              h.token_len = lh.token.len;
            }
        }
      else
        h.type = "stateless_reset";
      qlog_header (&w, &h, 0);
      if (!strcmp (h.type, "stateless_reset") && len >= GQ_RESET_TOKEN_LEN
          && ep->cfg.conn.qlog_raw > 0)
        qkv_hex (&w, "stateless_reset_token", d + len - GQ_RESET_TOKEN_LEN,
                 GQ_RESET_TOKEN_LEN);
      if (nvn)
        {
          qkv_list (&w, "supported_versions");
          for (i = 0; i < nvn; i++)
            {
              uint8_t b[4] = { (uint8_t) (vn[i] >> 24), (uint8_t) (vn[i] >> 16),
                               (uint8_t) (vn[i] >> 8), (uint8_t) vn[i] };

              qkv_item_hex (&w, b, 4);
            }
          qkv_end_list (&w);
        }
      qkv_push (&w, "raw");
      qkv_u64 (&w, "length", len);
      qkv_pop (&w);
      ep_ql_emit (ep, QE_PACKET_SENT, &w);
    }
  if (ep_ql_on (ep, QE_UDP_DATAGRAMS_SENT))
    {
      qkv_init (&w, buf, sizeof buf);
      qkv_u64 (&w, "count", 1);
      qkv_push_i (&w, "raw", 0);
      qkv_u64 (&w, "length", len);
      qkv_pop (&w);
      ep_ql_emit (ep, QE_UDP_DATAGRAMS_SENT, &w);
    }
}

static int
queue_reply (gq_endpoint *ep, const gq_path *to, const uint8_t *d, size_t len)
{
  struct reply *r;

  if (ep->reply_n == MAX_REPLIES || len > REPLY_MAX)
    return 0;
  r = &ep->replies[(ep->reply_head + ep->reply_n++) % MAX_REPLIES];
  r->to = *to;
  r->len = len;
  memcpy (r->data, d, len);
  return 1;
}

static void conn_recv (gq_conn *c, uint64_t now, const gq_path *from, int ecn,
                       uint8_t *data, size_t len);

/* Let go of the early datagrams held longer than they are good for.  */
static void
early_expire (gq_endpoint *ep, uint64_t now)
{
  size_t i = 0;

  while (i < ep->n_early)
    if (now - ep->early[i].at > EARLY_LIFE_US)
      {
        free (ep->early[i].d);
        memmove (&ep->early[i], &ep->early[i + 1],
                 (ep->n_early - i - 1) * sizeof ep->early[0]);
        ep->n_early--;
      }
    else
      i++;
}

/* A 0-RTT packet for a connection that does not exist yet: the client's
   Initial may be on its way behind it.  Hold the datagram, within limits,
   for when it comes.  Returns 1 if held.  */
static int
early_hold (gq_endpoint *ep, uint64_t now, const gq_path *from, int ecn,
            const gq_long_header *h, const uint8_t *data, size_t len)
{
  struct early *x;
  int limit = ep->cfg.conn.max_buffered_packets;

  if (limit < 0 || from == NULL || from->remote.len == 0 || ep->closed
      || !ep->serving || !gq_version_supported (h->version)
      || h->dcid.len < 8 || h->dcid.len > GQ_MAX_CID_LEN
      || len > 2048 || ep->n_early >= MAX_EARLY)
    return 0;
  x = &ep->early[ep->n_early];
  x->d = malloc (len);
  if (x->d == NULL)
    return 0;
  memcpy (x->d, data, len);
  x->len = len;
  x->from = *from;
  x->ecn = ecn;
  x->at = now;
  x->dcid_len = (uint8_t) h->dcid.len;
  memcpy (x->dcid, h->dcid.data, h->dcid.len);
  ep->n_early++;
  return 1;
}

/* Give the connection E, just made by the Initial of ID, the datagrams that
   were held for it.  */
static void
early_release (gq_endpoint *ep, uint64_t now, struct entry *e,
               const uint8_t *id, size_t id_len)
{
  size_t i = 0;

  while (i < ep->n_early)
    {
      struct early x = ep->early[i];

      if (x.dcid_len != id_len || memcmp (x.dcid, id, id_len) != 0)
        {
          i++;
          continue;
        }
      memmove (&ep->early[i], &ep->early[i + 1],
               (ep->n_early - i - 1) * sizeof ep->early[0]);
      ep->n_early--;
      conn_recv (e->c, now, &x.from, x.ecn, x.d, x.len);
      free (x.d);
    }
}

/* Give a connection a datagram; ECN is the field of its IP header, or -1 if
   the application did not say.  */
static void
conn_recv (gq_conn *c, uint64_t now, const gq_path *from, int ecn,
           uint8_t *data, size_t len)
{
  if (ecn < 0)
    gq_conn_recv_path (c, GQ_US_TO_NS (now), from, data, len);
  else
    gq_conn_recv_ecn (c, GQ_US_TO_NS (now), from, ecn, data, len);
}

/* Whether connections that never prove their address are piling up: the
   unvalidated ones served for at least retry_stale_after_s seconds.  Real
   clients prove it a round trip after their first Initial, and forged ones
   never do, so these are what a flood of forged Initials leaves behind, and
   unlike the count of all connections they are not what load looks like.
   Counted when an Initial arrives, and at most once a second, so that a
   flood does not make each datagram cost a pass over the table.  Once there
   are enough, it holds until there have been fewer for retry_hold_s
   seconds, so that it does not come and go with the count.  */
static void
update_pressure (gq_endpoint *ep, uint64_t now)
{
  uint64_t age = (uint64_t) ep->cfg.retry_stale_after_s * 1000000;
  size_t i, stale = 0;

  if (ep->cfg.retry_stale_limit > ep->cfg.max_connections)
    return;			/* Off.  */
  if (ep->scanned && now - ep->scan_at < 1000000)
    return;
  ep->scanned = 1;
  ep->scan_at = now;
  for (i = 0; i < ep->n_conns; i++)
    {
      const struct entry *e = ep->conns[i];

      if (now - e->born >= age && !gq_conn_peer_validated (e->c))
        stale++;
    }
  if (stale >= ep->cfg.retry_stale_limit)
    {
      ep->pressured = 1;
      ep->pressure_at = now;
    }
  else if (ep->pressured
           && now - ep->pressure_at >= (uint64_t) ep->cfg.retry_hold_s * 1000000)
    ep->pressured = 0;
}

/* Datagram for a connection ID we do not know that looks like the start of a
   connection.  */
static int
admit (gq_endpoint *ep, uint64_t now, const gq_path *from, int ecn,
       uint8_t *data, size_t len)
{
  gq_admit_config ac = ep->cfg.admit;
  gq_conn_accept acc;
  uint8_t reply[REPLY_MAX];
  size_t rl = 0;
  int act;
  gq_conn_events cev;
  gq_conn_config cc;
  gq_conn *c;
  struct entry *e;
  gq_long_header h;

  if (!ep->serving || ep->closed || from == NULL || from->remote.len == 0)
    {
      ep_ql_unrouted (ep, len, "rejected");
      return GQ_OK;
    }
  update_pressure (ep, now);
  if (ep->pressured
      || (ep->cfg.retry_above && ep->n_conns >= ep->cfg.retry_above))
    ac.require_retry = 1;
  act = gq_quic_admit (&ep->keys, &ac, from->remote.data, from->remote.len,
                       data, len, GQ_US_TO_NS (now), reply, sizeof reply, &rl,
                       &acc);
  if (act == GQ_ADMIT_REPLY)
    queue_reply (ep, from, reply, rl);
  if (act != GQ_ADMIT_ACCEPT)
    {
      /* A reply is Version Negotiation for a version we do not speak, or
         a Retry we want the client to come back with; else it is junk.  */
      ep_ql_unrouted (ep, len,
                      act == GQ_ADMIT_REPLY
                      ? (rl >= 5 && reply[1] == 0 && reply[2] == 0
                         && reply[3] == 0 && reply[4] == 0
                         ? "unsupported" : "rejected")
                      : "invalid");
      return act < 0 ? act : GQ_OK;
    }
  if (ep->n_conns >= ep->cfg.max_connections)
    {
      ep_ql_unrouted (ep, len, "rejected");
      return GQ_OK;
    }
  memset (&cev, 0, sizeof cev);
  if (ep->ev.accept (ep->ev.user, from, &cev) != 0)
    {
      ep_ql_unrouted (ep, len, "rejected");
      return GQ_OK;
    }
  conn_config (ep, NULL, &cc);
  if (gq_conn_server_accept (&c, &cc, &ep->scfg, &cev, GQ_US_TO_NS (now),
                             &acc)
      != GQ_OK)
    return GQ_ERR_NOMEM;
  e = adopt (ep, c);
  if (e == NULL)
    {
      gq_conn_free (c);
      return GQ_ERR_NOMEM;
    }
  /* The client's first Initials name the ID it invented (or the one we gave
     in a Retry, which is ours already).  */
  if (gq_long_header_parse (data, len, &h) == GQ_OK
      && lookup (ep, h.dcid.data, h.dcid.len) != e)
    {
      register_cid (ep, e, h.dcid.data, h.dcid.len);
      if (e->n_cids && e->cids[e->n_cids - 1].len == h.dcid.len
          && memcmp (e->cids[e->n_cids - 1].data, h.dcid.data,
                     h.dcid.len) == 0)
        e->orig = e->cids[e->n_cids - 1];
    }
  if (ep->ev.connection)
    ep->ev.connection (ep->ev.user, c);
  conn_recv (c, now, from, ecn, data, len);
  {
    /* Nothing authenticated the sender of this datagram, and the packet in
       it may not even decrypt (anyone can send a 1200-byte "Initial", from
       any address).  A connection that has not accepted a single packet is
       not worth keeping, or those would fill the table for as long as the
       idle timeout and lock real clients out.  The client's own next
       Initial starts it afresh.  */
    gq_conn_stats st;

    gq_conn_get_stats (c, &st);
    if (st.packets_received == 0)
      {
        reap (ep, e);
        return GQ_OK;
      }
  }
  if (gq_long_header_parse (data, len, &h) == GQ_OK)
    early_release (ep, now, e, h.dcid.data, h.dcid.len);
  mark_woken (ep, e);
  reschedule (ep, e);
  return GQ_OK;
}

/* A short header packet for nobody: tell the peer to stop (RFC 9000 10.3).  */
static void
stateless_reset (gq_endpoint *ep, uint64_t now, const gq_path *from,
                 const uint8_t *data, size_t len)
{
  uint8_t token[GQ_RESET_TOKEN_LEN], out[REPLY_MAX];
  size_t n = 0;

  if (ep->cfg.no_stateless_reset || from == NULL || from->remote.len == 0
      || len < 1 + ep->cid_len)
    return;
  if (now - ep->reset_window >= 1000000)
    {
      ep->reset_window = now;
      ep->resets_in_window = 0;
    }
  if (ep->resets_in_window >= ep->cfg.max_resets_per_second)
    return;
  reset_token (ep, data + 1, ep->cid_len, token);
  if (gq_stateless_reset_build (len, token, out, sizeof out, &n) != GQ_OK)
    return;
  if (queue_reply (ep, from, out, n))
    ep->resets_in_window++;
}

/* ECN is a gq_ecn, or -1 if the application did not say.  */
static int
endpoint_recv (gq_endpoint *ep, uint64_t now_us, const gq_path *from, int ecn,
               uint8_t *data, size_t len)
{
  struct entry *e = NULL;

  ep->now = now_us;
  ep_ql_listening (ep);
  if (len == 0)
    return GQ_OK;
  if (data[0] & 0x80)
    {
      gq_long_header h;
      int r = gq_long_header_parse (data, len, &h);

      if (r == GQ_OK || r == GQ_ERR_UNSUPPORTED)
        e = lookup (ep, h.dcid.data, h.dcid.len);
      early_expire (ep, now_us);
      if (e == NULL && r == GQ_OK && buried (ep, h.dcid.data, h.dcid.len))
        {
          ep_ql_unrouted (ep, len, "connection_unknown");
          return GQ_OK;
        }
      if (e == NULL && r == GQ_OK && h.type == GQ_PKT_ZERO_RTT
          && early_hold (ep, now_us, from, ecn, &h, data, len))
        return GQ_OK;
      if (e == NULL)
        return admit (ep, now_us, from, ecn, data, len);
    }
  else
    {
      if (len < 1 + ep->cid_len)
        {
          ep_ql_unrouted (ep, len, "invalid");
          return GQ_OK;
        }
      e = lookup (ep, data + 1, ep->cid_len);
      if (e == NULL)
        {
          /* A reset from a peer we talk to?  Its token ends the datagram.  */
          if (len >= GQ_STATELESS_RESET_MIN_LEN)
            {
              struct slot *t = tab_find (ep, &ep->tokens, data + len
                                                          - GQ_RESET_TOKEN_LEN,
                                         GQ_RESET_TOKEN_LEN);

              if (t && gq_conn_stateless_reset (t->e->c, GQ_US_TO_NS (now_us),
                                                data + len
                                                - GQ_RESET_TOKEN_LEN))
                {
                  mark_woken (ep, t->e);
                  reschedule (ep, t->e);
                  return GQ_OK;
                }
            }
          ep_ql_unrouted (ep, len, "connection_unknown");
          stateless_reset (ep, now_us, from, data, len);
          return GQ_OK;
        }
    }
  conn_recv (e->c, now_us, from, ecn, data, len);
  mark_woken (ep, e);
  reschedule (ep, e);
  if (gq_conn_state (e->c) == GQ_CONN_DONE)
    reap (ep, e);
  return GQ_OK;
}

int
gq_endpoint_recv (gq_endpoint *ep, uint64_t now_ns, const gq_path *from,
                  uint8_t *data, size_t len)
{
  return endpoint_recv (ep, GQ_NS_TO_US (now_ns), from, -1, data, len);
}

int
gq_endpoint_recv_ecn (gq_endpoint *ep, uint64_t now_ns, const gq_path *from,
                      int ecn, uint8_t *data, size_t len)
{
  if (ecn < GQ_ECN_NOT_ECT || ecn > GQ_ECN_CE)
    return GQ_ERR_INVAL;
  return endpoint_recv (ep, GQ_NS_TO_US (now_ns), from, ecn, data, len);
}

/* ECN, if not NULL, is where the codepoint of the datagram goes, and the
   connections are asked through the call that may mark.  */
static int
endpoint_send (gq_endpoint *ep, uint64_t now_us, uint8_t *out, size_t cap,
               size_t *len, gq_path *to, int *ecn)
{
  *len = 0;
  if (ecn)
    *ecn = GQ_ECN_NOT_ECT;
  ep->now = now_us;
  ep_ql_listening (ep);
  if (ep->reply_n)
    {
      struct reply *r = &ep->replies[ep->reply_head];

      if (cap < r->len)
        return GQ_ERR_BUFSIZE;
      memcpy (out, r->data, r->len);
      *len = r->len;
      ep_ql_reply_sent (ep, r->data, r->len);
      if (to)
        *to = r->to;
      ep->reply_head = (ep->reply_head + 1) % MAX_REPLIES;
      ep->reply_n--;
      return GQ_OK;
    }
  while (ep->wake_n)
    {
      struct entry *e = ep->wake[ep->wake_head];
      uint64_t now_ns = GQ_US_TO_NS (now_us);
      int r = ecn ? gq_conn_send_ecn (e->c, now_ns, out, cap, len, to, ecn)
                  : gq_conn_send_path (e->c, now_ns, out, cap, len, to);

      if (r != GQ_OK)
        return r;
      if (*len)
        {
          /* Others get their turn: to the back of the line.  */
          ep->wake_head++;
          ep->wake_n--;
          e->woken = 0;
          mark_woken (ep, e);
          reschedule (ep, e);
          return GQ_OK;
        }
      ep->wake_head++;
      ep->wake_n--;
      e->woken = 0;
      if (ep->wake_n == 0)
        ep->wake_head = 0;
      reschedule (ep, e);
      if (gq_conn_state (e->c) == GQ_CONN_DONE)
        reap (ep, e);
    }
  return GQ_OK;
}

int
gq_endpoint_send (gq_endpoint *ep, uint64_t now_ns, uint8_t *out, size_t cap,
                  size_t *len, gq_path *to)
{
  return endpoint_send (ep, GQ_NS_TO_US (now_ns), out, cap, len, to, NULL);
}

int
gq_endpoint_send_ecn (gq_endpoint *ep, uint64_t now_ns, uint8_t *out,
                      size_t cap, size_t *len, gq_path *to, int *ecn)
{
  return endpoint_send (ep, GQ_NS_TO_US (now_ns), out, cap, len, to, ecn);
}

uint64_t
gq_endpoint_timeout (gq_endpoint *ep)
{
  while (ep->heap_n)
    {
      struct timer *t = &ep->heap[0];

      if (!t->e->dead && t->gen == t->e->gen && t->e->deadline == t->at)
        return GQ_US_TO_NS (t->at);
      heap_pop (ep);
    }
  return 0;
}

void
gq_endpoint_on_timeout (gq_endpoint *ep, uint64_t now_ns)
{
  uint64_t now_us = GQ_NS_TO_US (now_ns);

  ep->now = now_us;
  while (ep->heap_n)
    {
      struct timer t = ep->heap[0];
      struct entry *e = t.e;

      int stale = e->dead || t.gen != e->gen || e->deadline != t.at;

      if (t.at > now_us && !stale)
        break;
      /* Popping may free a finished connection's entry: decide first.  */
      heap_pop (ep);
      if (stale)
        continue;
      e->deadline = 0;
      gq_conn_on_timeout (e->c, now_ns);
      mark_woken (ep, e);
      reschedule (ep, e);
      if (gq_conn_state (e->c) == GQ_CONN_DONE)
        reap (ep, e);
    }
}

size_t
gq_endpoint_connections (const gq_endpoint *ep)
{
  return ep->n_conns;
}

int
gq_endpoint_retry_active (const gq_endpoint *ep)
{
  return ep->pressured;
}

void
gq_endpoint_close (gq_endpoint *ep, uint64_t now_ns, int application,
                   uint64_t error, const char *reason)
{
  size_t i;

  ep->closed = 1;
  for (i = 0; i < ep->n_conns; i++)
    {
      gq_conn_close (ep->conns[i]->c, now_ns, application, error, reason);
      mark_woken (ep, ep->conns[i]);
      reschedule (ep, ep->conns[i]);
    }
}

int
gq_endpoint_rotate_keys (gq_endpoint *ep)
{
  if (ep->ticket_ring)
    gq_ticket_keys_rotate (ep->ticket_ring);
  return gq_token_keys_rotate (&ep->keys);
}
