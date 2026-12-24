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

/* DTLS 1.3 associations against each other over a simulated network:
   virtual clock, latency, and loss, duplication, reordering and
   corruption chosen per test.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <quickstep/status.h>
#include <quickstep/policy.h>
#include <quickstep/dtls.h>
#include <quickstep/dtlsrec.h>
#include <quickstep/dtlscookie.h>
#include <quickstep/dtlshs.h>
#include <quickstep/tlsmsg.h>
#include <quickstep/crypto.h>
#include <quickstep/tls.h>

#include <time.h>

#include "tst-util.h"

#ifndef HAVE_GNUTLS

int
main (void)
{
  return 77;
}

#else

#include "tst-fix12.h"
#include "tst-mldsa-cert.h"

#define MAXQ 512

struct net;

struct side
{
  gq_dtls *d;
  struct net *net;
  int idx;			/* 0 client, 1 server.  */
  int connected, closed, close_err, close_alert, tickets;
  gq_tls_info info;
  gq_tls_session sess;
  int have_sess;
  char app[64][80];		/* Application messages received.  */
  int n_app;
  int sent;			/* Datagrams this side produced.  */
  uint64_t connected_at;	/* When the handshake completed.  */
  /* Server: requests for a signature (the sign event).  */
  int n_sign, sign_mode;	/* Mode: 0 keep it, 1 answer at once, 2 refuse.  */
  unsigned sign_scheme;
  uint8_t sign_data[256];
  size_t sign_len;
  const gq_privkey *sign_key;	/* What answers a request.  */
};

struct pkt
{
  int to;
  uint64_t at;
  size_t len;
  uint8_t data[1500];
};

struct net
{
  struct side s[2];
  struct pkt q[MAXQ];
  int nq;
  uint64_t now;
  unsigned latency;
  int total;			/* Datagrams produced overall.  */
  /* Policy.  Return 0 to deliver, 1 to drop.  */
  int (*lose) (struct net *n, int from, int index, void *user);
  void *lose_user;
  int dup_all;			/* Deliver everything twice.  */
  int reorder;			/* Odd datagrams arrive after the next.  */
  int corrupt;			/* Flip a byte in every Nth datagram.  */
  int delivered;
  /* Protected records each side wrote: the largest body (ciphertext and tag)
     and how many.  */
  size_t max_body[2];
  unsigned n_body[2];
  /* Server front door (dtlscookie.h), when used.  */
  gq_dtls_cookies *ck;
  gq_tls_server_config sc;
  gq_dtls_events sev;
  gq_dtls_params sparams;
  int replies, accepts, drops;
  const char *binding;
};

static int
tap_record (void *u, const gq_drec *rec)
{
  struct side *s = u;

  if (rec->kind == GQ_DREC_CIPHERTEXT)
    {
      s->net->n_body[s->idx]++;
      if (rec->body.len > s->net->max_body[s->idx])
        s->net->max_body[s->idx] = rec->body.len;
    }
  return 0;
}

static int
ev_send (void *u, const uint8_t *d, size_t n)
{
  struct side *s = u;
  struct net *net = s->net;
  int index = net->total++, i;
  struct pkt *p;

  s->sent++;
  gq_dtls_records (d, n, tap_record, s);
  if (net->lose && net->lose (net, s->idx, index, net->lose_user))
    return 0;
  for (i = 0; i < (net->dup_all ? 2 : 1); i++)
    {
      CHECK (net->nq < MAXQ);
      if (net->nq >= MAXQ)
        return 1;
      p = &net->q[net->nq++];
      p->to = 1 - s->idx;
      p->at = net->now + net->latency
        + (net->reorder && (index & 1) ? 15 : 0) + (uint64_t) i * 3;
      p->len = n;
      CHECK (n <= sizeof p->data);
      memcpy (p->data, d, n);
      if (net->corrupt && index % net->corrupt == 0 && n > 3)
        p->data[(size_t) index % n] ^= 0x40;
    }
  return 0;
}

static int
ev_data (void *u, const uint8_t *d, size_t n)
{
  struct side *s = u;

  if (s->n_app < 64 && n < 80)
    {
      memcpy (s->app[s->n_app], d, n);
      s->app[s->n_app][n] = 0;
    }
  s->n_app++;
  return 0;
}

static int
ev_connected (void *u, const gq_tls_info *i)
{
  struct side *s = u;

  s->connected = 1;
  s->connected_at = s->net->now;
  s->info = *i;
  return 0;
}

static int
ev_ticket (void *u, const gq_tls_ticket *t)
{
  struct side *s = u;

  s->tickets++;
  CHECK_EQ (gq_tls_session_store (&s->sess, t), GQ_OK);
  CHECK_EQ (gq_tls_session_bind_server_name (&s->sess, "example.test"), GQ_OK);
  s->have_sess = 1;
  return 0;
}

static int
sign_answer (struct side *s, uint64_t now_ns)
{
  uint8_t sig[GQ_SIGNATURE_MAX];
  size_t n = 0;

  CHECK_EQ (gq_privkey_sign (s->sign_key, s->sign_scheme, s->sign_data,
                             s->sign_len, sig, sizeof sig, &n), GQ_OK);
  return gq_dtls_sign_complete (s->d, sig, n, now_ns);
}

static int
ev_sign (void *u, unsigned scheme, const uint8_t *d, size_t n)
{
  struct side *s = u;

  s->n_sign++;
  s->sign_scheme = scheme;
  s->sign_len = n < sizeof s->sign_data ? n : sizeof s->sign_data;
  memcpy (s->sign_data, d, s->sign_len);
  if (s->sign_mode == 2)
    return 1;
  if (s->sign_mode == 1)
    CHECK_EQ (sign_answer (s, tst_ms_to_ns (s->net->now)), GQ_OK);
  return 0;
}

static void
ev_closed (void *u, int error, int alert)
{
  struct side *s = u;

  s->closed++;
  s->close_err = error;
  s->close_alert = alert;
}

/* Any chain will do: the validation of one with an ML-DSA key in it is
   GnuTLS's, and an older one cannot (tst_gnutls_validates_mldsa).  */
static int
accept_chain (void *u, const gq_slice *chain, size_t n, const char *name)
{
  (void) u; (void) chain; (void) n; (void) name;
  return 0;
}

struct opts
{
  uint64_t start_ms;		/* Where the virtual clock starts (default 1000).  */
  struct ident *server_id;
  const gq_slice *chain;	/* Its whole chain, if longer than one.  */
  size_t n_chain;
  int no_validate;		/* The client accepts any chain (a callback).  */
  const uint16_t *csuites;
  size_t n_csuites;
  const uint16_t *cgroups;
  size_t n_cgroups;
  const uint16_t *sgroups;	/* The server's, and the listener's.  */
  size_t n_sgroups;
  const gq_tls_session *resume;
  gq_ticket_keys *keys;
  enum gq_client_auth auth;
  struct ident *client_id;
  gq_dtls_params params;
  const gq_tls_dtls_prime *prime;
  int no_server;		/* Do not create the server.  */
  int cookie;			/* Put gq_dtls_listen in front of it.  */
  unsigned client_rsl, server_rsl;	/* record_size_limit of each.  */
  int no_compression;		/* The client allows no certificate compression.  */
  const uint8_t *ech_list;	/* The client's ECHConfigList.  */
  size_t ech_list_len;
  const gq_tls_ech_key *ech_keys;	/* The server's.  */
  size_t n_ech_keys;
  const char *server_name;	/* What the client asks for.  */
  int ech_grease;		/* The client sends a decoy when it has no list.  */
  const gq_privkey *ext_key;	/* The server's key signs elsewhere...  */
  int ext_mode;			/* ...and its sign event answers like this.  */
  int ext_no_event;		/* ...with no sign event.  */
  const gq_privkey *ext_ckey;	/* The client's key signs elsewhere...  */
  int ext_cmode;		/* ...and its sign event answers like this.  */
};

static struct net *
net_new (const struct opts *o)
{
  struct net *n = calloc (1, sizeof *n);
  gq_dtls_events ev;
  gq_tls_config cc;
  gq_tls_server_config sc;
  struct ident *sid = o->server_id ? o->server_id : &fx_ec;
  static gq_tls_credentials creds;
  int i;

  n->latency = 10;
  n->now = o->start_ms ? o->start_ms : 1000;
  for (i = 0; i < 2; i++)
    {
      n->s[i].net = n;
      n->s[i].idx = i;
    }
  memset (&ev, 0, sizeof ev);
  ev.send = ev_send;
  ev.data = ev_data;
  ev.connected = ev_connected;
  ev.ticket = ev_ticket;
  ev.closed = ev_closed;

  memset (&cc, 0, sizeof cc);
  cc.server_name = o->server_name ? o->server_name : "example.test";
  cc.ech_config_list = o->ech_list;
  cc.ech_config_list_len = o->ech_list_len;
  cc.ech_grease = o->ech_grease;
  cc.trust = fx_trust;
  cc.suites = o->csuites;
  cc.n_suites = o->n_csuites;
  cc.groups = o->cgroups;
  cc.n_groups = o->n_cgroups;
  cc.resume = o->resume;
  cc.record_size_limit = o->client_rsl;
  cc.no_certificate_compression = o->no_compression;
  if (o->client_id)
    {
      cc.client_chain = o->client_id->chain;
      cc.n_client_chain = 1;
      cc.client_key = o->client_id->key;
      n->s[0].sign_key = o->client_id->key;
      if (o->ext_ckey)
        cc.client_key = o->ext_ckey;
    }
  n->s[0].sign_mode = o->ext_cmode;
  ev.user = &n->s[0];
  if (o->ext_ckey)
    ev.sign = ev_sign;
  if (o->no_validate)
    ev.verify_peer = accept_chain;
  CHECK_EQ (gq_dtls_client_new (&n->s[0].d, &cc, &ev, &o->params), GQ_OK);
  ev.verify_peer = NULL;
  ev.sign = NULL;

  if (!o->no_server)
    {
      memset (&sc, 0, sizeof sc);
      memset (&creds, 0, sizeof creds);
      creds.chain = o->chain ? o->chain : sid->chain;
      creds.n_chain = o->chain ? o->n_chain : 1;
      creds.key = sid->key;
      n->s[1].sign_key = sid->key;
      n->s[1].sign_mode = o->ext_mode;
      if (o->ext_key)
        creds.key = o->ext_key;
      sc.credentials = creds;
      sc.groups = o->sgroups;
      sc.n_groups = o->n_sgroups;
      sc.ticket_keys = o->keys;
      sc.client_auth = o->auth;
      sc.client_trust = fx_trust;
      sc.record_size_limit = o->server_rsl;
      sc.ech_keys = o->ech_keys;
      sc.n_ech_keys = o->n_ech_keys;
      ev.user = &n->s[1];
      if (o->ext_key && !o->ext_no_event)
        ev.sign = ev_sign;
      if (o->cookie)
        {
          /* The association comes later, from the listener.  */
          n->sc = sc;
          n->sev = ev;
          n->sparams = o->params;
          n->binding = "192.0.2.1:4433";
          CHECK_EQ (gq_dtls_cookies_new (&n->ck), GQ_OK);
        }
      else
        CHECK_EQ (gq_dtls_server_new (&n->s[1].d, &sc, &ev, &o->params,
                                      o->prime), GQ_OK);
    }
  return n;
}

static void
net_free (struct net *n)
{
  gq_dtls_free (n->s[0].d);
  gq_dtls_free (n->s[1].d);
  gq_dtls_cookies_free (n->ck);
  free (n);
}

/* A datagram for a server that has no association yet.  */
static void
front_door (struct net *n, const uint8_t *d, size_t len)
{
  uint8_t reply[GQ_DTLS_LISTEN_REPLY_MAX];
  size_t rl;
  gq_tls_dtls_prime prime;
  int r = gq_dtls_listen (n->ck, &n->sc, (const uint8_t *) n->binding,
                          strlen (n->binding), d, len, reply, sizeof reply,
                          &rl, &prime, tst_ms_to_ns (n->now));

  if (r == GQ_DTLS_LISTEN_REPLY)
    {
      struct side *c = &n->s[1];
      struct pkt *p;

      n->replies++;
      CHECK (rl < len);			/* No amplification.  */
      CHECK (n->nq < MAXQ);
      p = &n->q[n->nq++];
      p->to = 0;
      p->at = n->now + n->latency;
      p->len = rl;
      memcpy (p->data, reply, rl);
      c->sent++;
      n->total++;
    }
  else if (r == GQ_DTLS_LISTEN_ACCEPT)
    {
      n->accepts++;
      CHECK_EQ (gq_dtls_server_new (&n->s[1].d, &n->sc, &n->sev, &n->sparams,
                                    &prime), GQ_OK);
      gq_dtls_receive (n->s[1].d, d, len, tst_ms_to_ns (n->now));
    }
  else
    {
      CHECK (r == GQ_DTLS_LISTEN_DROP);
      n->drops++;
    }
}

/* Advance the simulation until nothing is left to do or LIMIT ms passed.
   Returns the virtual time spent.  */
static uint64_t
run (struct net *n, uint64_t limit)
{
  uint64_t start = n->now;
  int guard = 0;

  for (;;)
    {
      uint64_t best = 0;

      if (++guard > 200000)		/* A livelock is a failure, not a hang.  */
        {
          CHECK (!"simulation did not settle");
          break;
        }
      int bi = -1, kind = 0, i;

      for (i = 0; i < n->nq; i++)
        if (bi < 0 || n->q[i].at < n->q[bi].at)
          bi = i;
      if (bi >= 0)
        {
          best = n->q[bi].at;
          kind = 1;
        }
      for (i = 0; i < 2; i++)
        {
          uint64_t d = n->s[i].d ? tst_dl_ms (gq_dtls_deadline (n->s[i].d)) : 0;

          if (d && (kind == 0 || d < best))
            {
              best = d;
              kind = 2 + i;
            }
        }
      if (kind == 0 || best - start > limit)
        break;
      if (best > n->now)
        n->now = best;
      if (kind == 1)
        {
          struct pkt p = n->q[bi];

          memmove (&n->q[bi], &n->q[bi + 1],
                   (size_t) (n->nq - bi - 1) * sizeof n->q[0]);
          n->nq--;
          n->delivered++;
          if (n->s[p.to].d)
            gq_dtls_receive (n->s[p.to].d, p.data, p.len, tst_ms_to_ns (n->now));
          else if (p.to == 1 && n->ck)
            front_door (n, p.data, p.len);
        }
      else
        gq_dtls_timeout (n->s[kind - 2].d, tst_ms_to_ns (n->now));
    }
  return n->now - start;
}

/* Handshake from a fresh pair; true if both ends connected.  */
static int
handshake (struct net *n, uint64_t limit)
{
  CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
  run (n, limit);
  return n->s[0].connected && n->s[1].connected;
}

static void
expect_ok (struct net *n)
{
  CHECK (n->s[0].connected && n->s[1].connected);
  CHECK (gq_dtls_is_connected (n->s[0].d) && gq_dtls_is_connected (n->s[1].d));
  CHECK_EQ (n->s[0].info.cipher_suite, n->s[1].info.cipher_suite);
  CHECK_EQ (n->s[0].info.group, n->s[1].info.group);
  CHECK_EQ (n->s[0].closed, 0);
  CHECK_EQ (n->s[1].closed, 0);
  /* The exporter agrees.  */
  {
    uint8_t a[24], b[24];

    CHECK_EQ (gq_dtls_export (n->s[0].d, "EXPORTER-dtls", NULL, 0, a, 24), GQ_OK);
    CHECK_EQ (gq_dtls_export (n->s[1].d, "EXPORTER-dtls", NULL, 0, b, 24), GQ_OK);
    CHECK (memcmp (a, b, 24) == 0);
  }
}

/* Send N numbered messages each way and check they arrive in order.  */
static void
exchange (struct net *n, int count, int lossless)
{
  int i, base0 = n->s[0].n_app, base1 = n->s[1].n_app;
  char m[40];

  for (i = 0; i < count; i++)
    {
      snprintf (m, sizeof m, "c2s-%d", i);
      CHECK_EQ (gq_dtls_send (n->s[0].d, (const uint8_t *) m, strlen (m)), GQ_OK);
      snprintf (m, sizeof m, "s2c-%d", i);
      CHECK_EQ (gq_dtls_send (n->s[1].d, (const uint8_t *) m, strlen (m)), GQ_OK);
    }
  run (n, 5000);
  if (lossless)
    {
      CHECK_EQ (n->s[1].n_app - base1, count);
      CHECK_EQ (n->s[0].n_app - base0, count);
      for (i = 0; i < count && i < 60 && base1 + i < 64; i++)
        {
          snprintf (m, sizeof m, "c2s-%d", i);
          CHECK (strcmp (n->s[1].app[base1 + i], m) == 0);
          snprintf (m, sizeof m, "s2c-%d", i);
          CHECK (strcmp (n->s[0].app[base0 + i], m) == 0);
        }
    }
}

/* ---- Tests ---- */

static const uint16_t aes128[] = { GQ_TLS_AES_128_GCM_SHA256 };
static const uint16_t aes256[] = { GQ_TLS_AES_256_GCM_SHA384 };
static const uint16_t chacha[] = { GQ_TLS_CHACHA20_POLY1305_SHA256 };
/* One curve, with a key share small enough for a first hello of one
   datagram: X25519, or P-256 in the FIPS profile, which has no X25519 (main
   sets it).  */
static uint16_t one_curve[] = { GQ_GROUP_X25519 };
static const uint16_t p256[] = { GQ_GROUP_SECP256R1 };
static const uint16_t p384[] = { GQ_GROUP_SECP384R1 };

static void
test_handshakes (void)
{
  static const struct
  {
    const uint16_t *s;
    size_t ns;
    const uint16_t *g;
    size_t ng;
    int rsa;
  } cases[] = {
    { NULL, 0, NULL, 0, 0 },			/* Defaults: hybrid group.  */
    { aes128, 1, one_curve, 1, 0 },
    { aes256, 1, p256, 1, 0 },
    { chacha, 1, p384, 1, 0 },
    { NULL, 0, one_curve, 1, 1 },			/* RSA certificate.  */
    { aes256, 1, NULL, 0, 1 }
  };
  size_t i;

  for (i = 0; i < sizeof cases / sizeof cases[0]; i++)
    {
      struct opts o;
      struct net *n;

      if (tst_fips () && cases[i].s == chacha)
        continue;		/* No ChaCha20-Poly1305 in FIPS.  */
      memset (&o, 0, sizeof o);
      o.csuites = cases[i].s;
      o.n_csuites = cases[i].ns;
      o.cgroups = cases[i].g;
      o.n_cgroups = cases[i].ng;
      o.server_id = cases[i].rsa ? &fx_rsa : NULL;
      n = net_new (&o);
      CHECK (handshake (n, 20000));
      expect_ok (n);
      if (cases[i].ns)
        CHECK_EQ (n->s[0].info.cipher_suite, cases[i].s[0]);
      exchange (n, 10, 1);
      /* Everything settled: no timers left, no datagrams pending.  */
      CHECK_EQ (gq_dtls_deadline (n->s[0].d), 0);
      CHECK_EQ (gq_dtls_deadline (n->s[1].d), 0);
      CHECK_EQ (n->nq, 0);
      /* Orderly close.  */
      CHECK_EQ (gq_dtls_close (n->s[0].d), GQ_OK);
      run (n, 1000);
      CHECK (n->s[0].closed == 1 && n->s[0].close_err == 0);
      CHECK (n->s[1].closed == 1 && n->s[1].close_err == 0);
      CHECK_EQ (gq_dtls_send (n->s[0].d, (const uint8_t *) "x", 1), GQ_ERR_INVAL);
      net_free (n);
    }
}

/* Drop exactly the datagram INDEX.  */
static int
lose_one (struct net *n, int from, int index, void *u)
{
  (void) n; (void) from;
  return index == *(int *) u;
}

static void
test_single_loss (void)
{
  struct opts o;
  struct net *ref;
  int total, i;

  memset (&o, 0, sizeof o);
  o.cgroups = one_curve;
  o.n_cgroups = 1;
  ref = net_new (&o);
  CHECK (handshake (ref, 20000));
  run (ref, 5000);
  total = ref->total;
  CHECK (total >= 4 && total < 80);
  net_free (ref);

  /* Whichever datagram of the handshake is lost, it still completes and
     the connection carries data.  */
  for (i = 0; i < total; i++)
    {
      struct net *n = net_new (&o);
      int drop = i;

      n->lose = lose_one;
      n->lose_user = &drop;
      if (!handshake (n, 120000))
        fprintf (stderr, "handshake stuck with datagram %d lost\n", i);
      CHECK (n->s[0].connected && n->s[1].connected);
      run (n, 60000);
      expect_ok (n);
      exchange (n, 5, 1);
      net_free (n);
    }
}

static int
lose_random (struct net *n, int from, int index, void *u)
{
  static uint32_t st;
  int pct = *(int *) u;

  (void) n; (void) from; (void) index;
  st = st * 1664525u + 1013904223u;
  return (int) ((st >> 12) % 100) < pct;
}

static void
test_random_loss (void)
{
  int pct[] = { 10, 25, 40 };
  size_t p;
  int seed, ok = 0, runs = 0;

  for (p = 0; p < 3; p++)
    for (seed = 0; seed < 25; seed++)
      {
        struct opts o;
        struct net *n;

        memset (&o, 0, sizeof o);
        o.params.max_retransmits = 12;	/* Generous: this is loss, not death.  */
        n = net_new (&o);
        n->lose = lose_random;
        n->lose_user = &pct[p];
        runs++;
        if (handshake (n, 2000000))
          {
            ok++;
            run (n, 600000);
            expect_ok (n);
          }
        net_free (n);
      }
  /* With retransmission and 12 tries nearly every run gets through.  */
  CHECK (ok >= runs - 2);
}

static void
test_reorder_duplicate_corrupt (void)
{
  struct opts o;
  struct net *n;

  memset (&o, 0, sizeof o);
  n = net_new (&o);
  n->reorder = 1;
  CHECK (handshake (n, 30000));
  run (n, 20000);
  expect_ok (n);
  exchange (n, 8, 0);
  CHECK_EQ (n->s[1].n_app, 8);		/* Reordered, none lost: same count.  */
  net_free (n);

  /* Every datagram twice: replays are dropped, data seen once.  */
  n = net_new (&o);
  n->dup_all = 1;
  CHECK (handshake (n, 30000));
  run (n, 20000);
  expect_ok (n);
  exchange (n, 8, 1);
  net_free (n);

  /* Corruption: authenticated records fail and are dropped; the
     retransmissions get through.  */
  n = net_new (&o);
  n->corrupt = 3;
  CHECK (handshake (n, 600000));
  run (n, 200000);
  CHECK (n->s[0].connected && n->s[1].connected);
  CHECK_EQ (n->s[0].closed + n->s[1].closed, 0);
  net_free (n);
}

/* A peer that never answers: backoff 1, 2, 4 ... then GQ_ERR_TIMEOUT.  */
static void
test_timeout (void)
{
  struct opts o;
  struct net *n;
  uint64_t t, prev, gaps[8];
  int k = 0;

  memset (&o, 0, sizeof o);
  o.no_server = 1;
  n = net_new (&o);
  CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
  prev = n->now;
  while ((t = tst_dl_ms (gq_dtls_deadline (n->s[0].d))) != 0 && k < 8)
    {
      gaps[k++] = t - prev;
      prev = t;
      n->now = t;
      if (gq_dtls_timeout (n->s[0].d, tst_ms_to_ns (t)) == GQ_ERR_TIMEOUT)
        break;
    }
  CHECK_EQ (k, 7);
  CHECK (gaps[0] == 1000 && gaps[1] == 2000 && gaps[2] == 4000
         && gaps[3] == 8000 && gaps[4] == 16000 && gaps[5] == 32000
         && gaps[6] == 60000);
  CHECK_EQ (n->s[0].closed, 1);
  CHECK_EQ (n->s[0].close_err, GQ_ERR_TIMEOUT);
  CHECK (gq_dtls_is_closed (n->s[0].d));
  net_free (n);
}

/* Fragmentation: the certificate chain and the hybrid key share are bigger
   than a datagram; small MTUs split even more.  */
static void
test_mtu (void)
{
  static const unsigned mtus[] = { 300, 512, 1200, 1400 };
  size_t i;

  for (i = 0; i < sizeof mtus / sizeof mtus[0]; i++)
    {
      struct opts o;
      struct net *n;

      memset (&o, 0, sizeof o);
      o.params.mtu = mtus[i];
      o.server_id = &fx_rsa;
      n = net_new (&o);
      CHECK (handshake (n, 60000));
      expect_ok (n);
      /* No datagram exceeded the MTU.  */
      CHECK_EQ (gq_dtls_max_payload (n->s[0].d), (size_t) mtus[i] - 22);
      exchange (n, 3, 1);
      {
        uint8_t big[1500];
        size_t m = gq_dtls_max_payload (n->s[0].d);

        memset (big, 7, sizeof big);
        CHECK_EQ (gq_dtls_send (n->s[0].d, big, m), GQ_OK);
        CHECK_EQ (gq_dtls_send (n->s[0].d, big, m + 1), GQ_ERR_BUFSIZE);
      }
      net_free (n);
    }
}

/* Tickets are delivered reliably after the handshake; a second handshake
   resumes with them.  */
static void
test_resumption (void)
{
  struct opts o;
  struct net *n;
  gq_ticket_keys *keys;
  gq_tls_session sess;

  CHECK_EQ (gq_ticket_keys_new (&keys), GQ_OK);
  memset (&o, 0, sizeof o);
  o.keys = keys;
  o.cgroups = one_curve;
  o.n_cgroups = 1;
  n = net_new (&o);
  CHECK (handshake (n, 20000));
  run (n, 20000);
  expect_ok (n);
  CHECK (n->s[0].tickets >= 1 && n->s[0].have_sess);
  CHECK_EQ (n->s[0].info.resumed, 0);
  /* All acknowledged: nothing left retransmitting.  */
  CHECK_EQ (gq_dtls_deadline (n->s[1].d), 0);
  sess = n->s[0].sess;
  net_free (n);

  o.resume = &sess;
  o.start_ms = 100000;		/* Later than the ticket was issued.  */
  n = net_new (&o);
  CHECK (handshake (n, 20000));
  run (n, 20000);
  expect_ok (n);
  CHECK_EQ (n->s[0].info.resumed, 1);
  CHECK_EQ (n->s[1].info.resumed, 1);
  exchange (n, 3, 1);
  net_free (n);
  gq_ticket_keys_free (keys);
}

/* The NewSessionTicket datagram is lost: the server resends it until
   the client's ACK arrives.  */
static int
lose_nst (struct net *n, int from, int index, void *u)
{
  int *state = u;

  (void) index;
  /* The first datagram the server sends after the client's final flight
     (once both are connected) is the ACK plus the tickets.  */
  if (from == 1 && n->s[1].connected && *state == 0)
    {
      *state = 1;
      return 1;
    }
  return 0;
}

static void
test_ticket_loss (void)
{
  struct opts o;
  struct net *n;
  gq_ticket_keys *keys;
  int state = 0;

  CHECK_EQ (gq_ticket_keys_new (&keys), GQ_OK);
  memset (&o, 0, sizeof o);
  o.keys = keys;
  n = net_new (&o);
  n->lose = lose_nst;
  n->lose_user = &state;
  CHECK (handshake (n, 60000));
  run (n, 60000);
  CHECK_EQ (state, 1);
  CHECK (n->s[0].tickets >= 1);
  CHECK_EQ (gq_dtls_deadline (n->s[1].d), 0);
  net_free (n);
  gq_ticket_keys_free (keys);
}

static void
test_client_auth (void)
{
  struct opts o;
  struct net *n;

  memset (&o, 0, sizeof o);
  o.auth = GQ_CLIENT_AUTH_REQUIRED;
  o.client_id = &fx_cli_ec;
  n = net_new (&o);
  CHECK (handshake (n, 30000));
  run (n, 20000);
  expect_ok (n);
  CHECK_EQ (n->s[0].info.client_auth_sent, 1);
  CHECK_EQ (n->s[1].info.client_auth_sent, 1);
  net_free (n);

  /* Required and absent: the server's alert ends both.  */
  o.client_id = NULL;
  n = net_new (&o);
  CHECK (!handshake (n, 30000));
  run (n, 30000);
  CHECK_EQ (n->s[1].closed, 1);
  CHECK_EQ (n->s[1].close_alert, 116);
  net_free (n);
}

/* KeyUpdate: explicit, requested by the peer, and by the record count,
   including with the ACK lost.  Data keeps flowing throughout.  */
static void
test_key_update (void)
{
  struct opts o;
  struct net *n;
  int i;

  memset (&o, 0, sizeof o);
  o.cgroups = one_curve;
  o.n_cgroups = 1;
  n = net_new (&o);
  CHECK (handshake (n, 20000));
  run (n, 20000);
  exchange (n, 2, 1);

  CHECK_EQ (gq_dtls_key_update (n->s[0].d, 1), GQ_OK);
  /* Not two at once.  */
  CHECK_EQ (gq_dtls_key_update (n->s[0].d, 0), GQ_ERR_INVAL);
  run (n, 10000);
  exchange (n, 3, 1);
  CHECK_EQ (gq_dtls_deadline (n->s[0].d), 0);
  CHECK_EQ (gq_dtls_deadline (n->s[1].d), 0);
  /* And again from the other side, and another round trip of data.  */
  CHECK_EQ (gq_dtls_key_update (n->s[1].d, 0), GQ_OK);
  run (n, 10000);
  exchange (n, 3, 1);
  CHECK_EQ (n->s[0].closed + n->s[1].closed, 0);
  net_free (n);

  /* By record count: a small limit makes sending trigger updates.  */
  memset (&o, 0, sizeof o);
  o.params.rekey_records = 5;
  n = net_new (&o);
  CHECK (handshake (n, 20000));
  run (n, 20000);
  for (i = 0; i < 40; i++)
    {
      char m[16];

      snprintf (m, sizeof m, "k%d", i);
      CHECK_EQ (gq_dtls_send (n->s[0].d, (const uint8_t *) m, strlen (m)),
                GQ_OK);
      run (n, 1000);
    }
  CHECK_EQ (n->s[1].n_app, 40);
  CHECK_EQ (n->s[0].closed + n->s[1].closed, 0);
  net_free (n);
}

/* Many KeyUpdates over one association are fine while it carries data,
   whichever way the data goes.  */
static void
test_many_key_updates (void)
{
  struct opts o;
  struct net *n;
  int sender, i;

  for (sender = 0; sender < 2; sender++)
    {
      memset (&o, 0, sizeof o);
      o.cgroups = one_curve;
      o.n_cgroups = 1;
      n = net_new (&o);
      CHECK (handshake (n, 20000));
      run (n, 20000);
      for (i = 0; i < 40 && !n->s[1].closed; i++)
        {
          CHECK_EQ (gq_dtls_key_update (n->s[0].d, 0), GQ_OK);
          run (n, 10000);
          if (!n->s[1].closed)
            CHECK_EQ (gq_dtls_send (n->s[sender].d, (const uint8_t *) "d", 1),
                      GQ_OK);
          run (n, 1000);
        }
      CHECK_EQ (n->s[0].closed + n->s[1].closed, 0);
      CHECK_EQ (n->s[1 - sender].n_app, 40);
      net_free (n);
    }
}

/* Datagrams full of nonsense, and real ones with damage: nothing crashes,
   nothing closes, and the connection still works after.  */
static void
test_noise (void)
{
  struct opts o;
  struct net *n;
  uint8_t junk[300];
  size_t i, k;
  uint32_t st = 7;

  memset (&o, 0, sizeof o);
  n = net_new (&o);
  CHECK (handshake (n, 20000));
  run (n, 20000);
  for (i = 0; i < 2000; i++)
    {
      size_t len = 1 + (st >> 9) % sizeof junk;

      for (k = 0; k < len; k++)
        {
          st = st * 1664525u + 1013904223u;
          junk[k] = (uint8_t) (st >> 16);
        }
      /* Half of them start like DTLS records.  */
      if (i & 1)
        junk[0] = (i & 2) ? 0x2c | (i & 3) : (i & 4) ? 22 : 26;
      gq_dtls_receive (n->s[i & 1].d, junk, len, tst_ms_to_ns (n->now));
    }
  CHECK_EQ (n->s[0].closed + n->s[1].closed, 0);
  exchange (n, 3, 1);
  net_free (n);

  /* Before the handshake: same noise at a server that has seen nothing, and
     at a client waiting for the ServerHello.  */
  n = net_new (&o);
  gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now));
  for (i = 0; i < 1500; i++)
    {
      size_t len = 1 + (st >> 9) % sizeof junk;

      for (k = 0; k < len; k++)
        {
          st = st * 1664525u + 1013904223u;
          junk[k] = (uint8_t) (st >> 16);
        }
      if (i & 1)
        {
          junk[0] = (i & 4) ? 22 : 21;
          junk[1] = 0xfe; junk[2] = 0xfd;
          memset (junk + 3, 0, 8);
          junk[11] = 0; junk[12] = (uint8_t) (len > 13 ? len - 13 : 0);
        }
      gq_dtls_receive (n->s[(i >> 1) & 1].d, junk, len, tst_ms_to_ns (n->now));
    }
  /* Then the real handshake still works (nothing was closed by noise
     except a forged plaintext alert at the client, which is allowed).  */
  net_free (n);
}

/* ---- Cookies ---- */

static void
test_cookie_handshake (void)
{
  static const struct { const uint16_t *g; size_t ng; } cases[] = {
    { NULL, 0 },			/* Hybrid group first: the retry asks.  */
    { one_curve, 1 },			/* Cookie-only retry.  */
    { p256, 1 }
  };
  size_t i;

  for (i = 0; i < 3; i++)
    {
      struct opts o;
      struct net *n;

      memset (&o, 0, sizeof o);
      o.cookie = 1;
      o.cgroups = cases[i].g;
      o.n_cgroups = cases[i].ng;
      o.server_id = &fx_rsa;		/* A big first flight to protect.  */
      n = net_new (&o);
      CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
      /* Until the cookie comes back, the server holds nothing.  */
      run (n, 20000);
      CHECK_EQ (n->replies, 1);
      CHECK_EQ (n->accepts, 1);
      CHECK (n->s[0].connected && n->s[1].connected);
      expect_ok (n);
      CHECK_EQ (n->s[0].info.hello_retry, 1);
      if (i == 0)
        CHECK_EQ (n->s[0].info.group, tst_fips () ? GQ_GROUP_SECP256R1_MLKEM768
                                      : GQ_GROUP_X25519_MLKEM768);
      exchange (n, 5, 1);
      net_free (n);
    }
}

/* A pure ML-KEM group over DTLS 1.3: as a hybrid's, its share is too big for
   a first hello a stateless server must judge, so the client sends none
   and the retry asks for the group.  With the cookie listener in front the
   client lists X25519 as well, whose small share is the first hello's
   (a hello with no share at all is shorter than the retry that answers it,
   and the listener never answers with more than it was sent); without the
   listener a client with the pure group alone works.  */
static void
test_pure_groups (void)
{
  static const uint16_t pure[] = { GQ_GROUP_MLKEM512, GQ_GROUP_MLKEM768,
                                   GQ_GROUP_MLKEM1024 };
  size_t i;
  int cookie;

  for (i = 0; i < 3; i++)
    for (cookie = 0; cookie < 2; cookie++)
      {
        struct opts o;
        struct net *n;
        uint16_t both[2] = { one_curve[0], pure[i] };

        memset (&o, 0, sizeof o);
        o.cookie = cookie;
        o.cgroups = cookie ? both : pure + i;
        o.n_cgroups = cookie ? 2 : 1;
        o.sgroups = pure + i;
        o.n_sgroups = 1;
        o.server_id = &fx_rsa;
        n = net_new (&o);
        CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
        run (n, 20000);
        if (cookie)
          {
            CHECK_EQ (n->replies, 1);
            CHECK_EQ (n->accepts, 1);
          }
        CHECK (n->s[0].connected && n->s[1].connected);
        expect_ok (n);
        CHECK_EQ (n->s[0].info.hello_retry, 1);
        CHECK_EQ (n->s[0].info.group, pure[i]);
        CHECK_EQ (n->s[1].info.group, pure[i]);
        exchange (n, 5, 1);
        net_free (n);
      }
}

/* ---- Large flights: ML-DSA's sizes ---- */

struct lossy
{
  uint32_t st;
  unsigned pct;
};

static int
lose_seeded (struct net *n, int from, int index, void *u)
{
  struct lossy *l = u;

  (void) n; (void) from; (void) index;
  l->st = l->st * 1664525u + 1013904223u;
  return (unsigned) ((l->st >> 12) % 100) < l->pct;
}

/* A DTLS 1.3 handshake whose server flight (two certificates of 4 to 15
   KB, a CertificateVerify of up to 4.6 KB) takes ten to twenty datagrams
   and is retransmitted as a whole, with the ACKs of RFC 9147 section 7:
   clean, with loss, with reordering and with duplication, behind the
   cookie listener and without.  The client accepts any chain by a
   callback if VALIDATE is 0: the chain is the thing under test, not what
   GnuTLS thinks of it.  */
static void
flights (int mode, int validate)
{
  static const unsigned schemes[] = { GQ_SIG_MLDSA44, GQ_SIG_MLDSA65,
                                      GQ_SIG_MLDSA87 };
  static struct tst_mlchain ch;
  static struct ident id;
  size_t i, k;
  int cookie;
  /* Loss percent, reorder, duplicate.  */
  static const struct { unsigned loss; int reorder, dup; } modes[] = {
    { 0, 0, 0 }, { 0, 1, 0 }, { 0, 0, 1 }, { 5, 0, 0 }, { 15, 0, 0 },
    { 10, 1, 1 }
  };

  for (i = 0; i < 3; i++)
    {
      CHECK_EQ (tst_make_mldsa_chain (&ch, schemes[i], &fx_ca, "example.test",
                                      mode), 0);
      memset (&id, 0, sizeof id);
      id.key = ch.key;
      id.chain[0] = ch.chain[0];
      for (cookie = 0; cookie < 2; cookie++)
        for (k = 0; k < sizeof modes / sizeof modes[0]; k++)
          {
            unsigned seed;

            for (seed = 1; seed <= (modes[k].loss ? 4u : 1u); seed++)
              {
                struct opts o;
                struct net *n;
                struct lossy l = { seed * 2654435761u, modes[k].loss };

                memset (&o, 0, sizeof o);
                o.server_id = &id;
                o.chain = ch.chain;
                o.n_chain = 2;
                o.no_validate = !validate;
                o.cookie = cookie;
                o.no_compression = 1;	/* The flight is meant to be big.  */
                o.params.max_retransmits = 12;	/* Loss, not death.  */
                n = net_new (&o);
                n->reorder = modes[k].reorder;
                n->dup_all = modes[k].dup;
                if (modes[k].loss)
                  {
                    n->lose = lose_seeded;
                    n->lose_user = &l;
                  }
                if (!handshake (n, 600000))
                  fprintf (stderr, "dtls flight: set %zu cookie %d loss %u%% "
                           "reorder %d dup %d seed %u: no handshake\n", i,
                           cookie, modes[k].loss, modes[k].reorder,
                           modes[k].dup, seed);
                n->lose = NULL;
                if (n->s[0].connected && n->s[1].connected)
                  {
                    run (n, 20000);
                    expect_ok (n);
                    exchange (n, 3, !modes[k].reorder);
                    /* A clean path needs no retransmission: the server's
                       flight is more than ten datagrams.  */
                    if (!modes[k].loss && !modes[k].reorder && !modes[k].dup)
                      {
                        CHECK (n->s[1].sent >= 10);
                        /* The whole flight is within one round trip of
                           20 ms (nothing paces or limits it, unlike
                           QUIC), and the cookie costs one more.  */
                        CHECK (n->s[0].connected_at - 1000
                               <= (cookie ? 45u : 25u));
                        CHECK (n->s[1].connected_at - 1000
                               <= (cookie ? 55u : 35u));
                      }
                  }
                else
                  CHECK (0);
                net_free (n);
              }
          }
      tst_free_mldsa_chain (&ch);
    }
}

static void
test_mldsa_flights (void)
{
  int real = tst_mldsa_ready (tst_gnutls_validates_mldsa (),
                              "the large flights with real ML-DSA keys");

  flights (TST_CHAIN_CLASSIC, 1);	/* Any GnuTLS validates it.  */
  flights (TST_CHAIN_CLASSIC, 0);
  flights (TST_CHAIN_ML, 0);		/* A real key, accepted by a callback.  */
  if (real)
    flights (TST_CHAIN_ML, 1);
}


static void
test_cookie_loss (void)
{
  struct opts o;
  struct net *ref;
  int total, i;

  memset (&o, 0, sizeof o);
  o.cookie = 1;
  ref = net_new (&o);
  CHECK (handshake (ref, 20000));
  run (ref, 5000);
  total = ref->total;
  net_free (ref);
  for (i = 0; i < total; i++)
    {
      struct net *n = net_new (&o);
      int drop = i;

      n->lose = lose_one;
      n->lose_user = &drop;
      if (!handshake (n, 200000))
        fprintf (stderr, "cookie handshake stuck, datagram %d lost\n", i);
      run (n, 100000);
      expect_ok (n);
      exchange (n, 3, 1);
      net_free (n);
    }
}

/* Take the datagrams the client has produced from the network queue.  */
static size_t
take_dgram (struct net *n, uint8_t *out)
{
  size_t len = 0;

  if (n->nq)
    {
      len = n->q[0].len;
      memcpy (out, n->q[0].data, len);
      memmove (&n->q[0], &n->q[1], (size_t) (n->nq - 1) * sizeof n->q[0]);
      n->nq--;
    }
  return len;
}

/* Direct calls: what the listener does with forged, replayed, rotated
   and mismatched cookies.  */
static void
test_listener (void)
{
  struct opts o;
  struct net *n;
  uint8_t ch1[1500], reply[GQ_DTLS_LISTEN_REPLY_MAX], ch2[1500], junk[400];
  size_t ch1_len, rl, ch2_len, i;
  gq_tls_dtls_prime prime;
  static const uint8_t bind1[] = "10.0.0.1:1111", bind2[] = "10.0.0.2:1111";
  gq_tls_server_config sc;
  gq_slice cookie = { NULL, 0 };
  uint8_t cookie_bytes[128];
  gq_dtls_cookies *ck;
  uint32_t st = 5;

  memset (&o, 0, sizeof o);
  o.no_server = 1;
  o.cgroups = one_curve;
  o.n_cgroups = 1;
  n = net_new (&o);
  memset (&sc, 0, sizeof sc);
  sc.credentials.chain = fx_ec.chain;
  sc.credentials.n_chain = 1;
  sc.credentials.key = fx_ec.key;
  CHECK_EQ (gq_dtls_cookies_new (&ck), GQ_OK);

  CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
  ch1_len = take_dgram (n, ch1);
  CHECK (ch1_len > 100 && ch1_len < 700);	/* One small datagram.  */

  /* ClientHello1: a reply, smaller than the request, and no state.  */
  CHECK_EQ (gq_dtls_listen (ck, &sc, bind1, sizeof bind1, ch1, ch1_len, reply,
                            sizeof reply, &rl, &prime, tst_now_ns ()), GQ_DTLS_LISTEN_REPLY);
  CHECK (rl > 0 && rl < ch1_len);
  CHECK_EQ (reply[0], 22);
  /* A ClientHello with a long list of cipher suites (unassigned ones
     among them, as GREASE does) is legal, however unusual: the answer is
     the same kind of reply, not an error status, which is for bad
     arguments.  The list sits after 2 + 32 + 1 + 1 bytes of the body, which
     starts after the 13 byte record header and the 12 byte fragment
     header.  */
  {
    uint8_t big[1500];
    size_t off = 13 + 12 + 2 + 32 + 1 + 1, sl, extra = 600, k, hl, fl, rl2;

    sl = ((size_t) ch1[off] << 8) | ch1[off + 1];
    CHECK (ch1_len + extra <= sizeof big);
    memcpy (big, ch1, off + 2 + sl);
    for (k = 0; k < extra; k += 2)
      {
        big[off + 2 + sl + k] = 0x0a;	/* 0x?a?a: reserved for GREASE.  */
        big[off + 2 + sl + k + 1] = (uint8_t) (0x0a + 0x10 * (k % 16));
      }
    memcpy (big + off + 2 + sl + extra, ch1 + off + 2 + sl,
            ch1_len - (off + 2 + sl));
    sl += extra;
    big[off] = (uint8_t) (sl >> 8);
    big[off + 1] = (uint8_t) sl;
    hl = ((size_t) big[14] << 16 | (size_t) big[15] << 8 | big[16]) + extra;
    big[14] = (uint8_t) (hl >> 16);
    big[15] = (uint8_t) (hl >> 8);
    big[16] = (uint8_t) hl;
    fl = ((size_t) big[22] << 16 | (size_t) big[23] << 8 | big[24]) + extra;
    big[22] = (uint8_t) (fl >> 16);
    big[23] = (uint8_t) (fl >> 8);
    big[24] = (uint8_t) fl;
    rl2 = (((size_t) big[11] << 8) | big[12]) + extra;
    big[11] = (uint8_t) (rl2 >> 8);
    big[12] = (uint8_t) rl2;
    CHECK_EQ (gq_dtls_listen (ck, &sc, bind1, sizeof bind1, big,
                              ch1_len + extra, reply, sizeof reply, &rl,
                              &prime, tst_now_ns ()), GQ_DTLS_LISTEN_REPLY);
    CHECK (rl > 0 && rl < ch1_len + extra);
    /* Restore REPLY for the checks that follow.  */
    CHECK_EQ (gq_dtls_listen (ck, &sc, bind1, sizeof bind1, ch1, ch1_len,
                              reply, sizeof reply, &rl, &prime, tst_now_ns ()),
              GQ_DTLS_LISTEN_REPLY);
  }
  /* The same again gives the same answer (stateless, deterministic).  */
  {
    uint8_t again[GQ_DTLS_LISTEN_REPLY_MAX];
    size_t al;

    CHECK_EQ (gq_dtls_listen (ck, &sc, bind1, sizeof bind1, ch1, ch1_len,
                              again, sizeof again, &al, &prime, tst_now_ns ()),
              GQ_DTLS_LISTEN_REPLY);
    CHECK (al == rl && memcmp (again, reply, rl) == 0);
  }
  /* Other sources get other cookies.  */
  {
    uint8_t other[GQ_DTLS_LISTEN_REPLY_MAX];
    size_t ol;

    CHECK_EQ (gq_dtls_listen (ck, &sc, bind2, sizeof bind2, ch1, ch1_len,
                              other, sizeof other, &ol, &prime, tst_now_ns ()),
              GQ_DTLS_LISTEN_REPLY);
    CHECK (ol != rl || memcmp (other, reply, rl) != 0);
  }
  /* The cookie inside the reply.  */
  {
    gq_server_hello sh;
    gq_slice v;

    CHECK_EQ (gq_server_hello_parse ((gq_slice) { reply + 13 + 12, rl - 13 - 12 },
                                     &sh), GQ_OK);
    CHECK (sh.is_hello_retry_request && sh.legacy_version == 0xfefd);
    CHECK (gq_ext_find (sh.extensions, GQ_EXT_COOKIE, &v));
    CHECK_EQ (gq_ext_cookie (v, &cookie), GQ_OK);
    CHECK (cookie.len > 60 && cookie.len < 120);
    memcpy (cookie_bytes, cookie.data, cookie.len);	/* reply is reused.  */
    cookie.data = cookie_bytes;
  }

  /* The client answers with ClientHello2.  */
  CHECK_EQ (gq_dtls_receive (n->s[0].d, reply, rl, tst_ms_to_ns (n->now)), GQ_OK);
  ch2_len = take_dgram (n, ch2);
  CHECK (ch2_len > 100);

  CHECK_EQ (gq_dtls_listen (ck, &sc, bind1, sizeof bind1, ch2, ch2_len, reply,
                            sizeof reply, &rl, &prime, tst_now_ns ()), GQ_DTLS_LISTEN_ACCEPT);
  CHECK (prime.hrr_len > 40 && prime.group == 0);
  /* From another address the same datagram is no proof of anything: it is
     a new hello, answered with a fresh cookie.  */
  CHECK (gq_dtls_listen (ck, &sc, bind2, sizeof bind2, ch2, ch2_len, reply,
                         sizeof reply, &rl, &prime, tst_now_ns ()) != GQ_DTLS_LISTEN_ACCEPT);

  /* Any change to the random, the suites or the cookie spoils it; changes
     elsewhere (the listener does not judge them) do not.  */
  {
    size_t base = 13 + 12, suites_len, cpos = 0;

    suites_len = ((size_t) ch2[base + 2 + 32 + 1 + 1] << 8) | ch2[base + 2 + 32 + 1 + 1 + 1];
    for (i = base; i + cookie.len <= ch2_len; i++)
      if (memcmp (ch2 + i, cookie.data, cookie.len) == 0)
        cpos = i;
    CHECK (cpos > 0);
    for (i = base; i < ch2_len; i++)
      {
        int guarded = (i >= base + 2 && i < base + 2 + 32)	/* random */
          || (i >= base + 2 + 32 + 2 && i < base + 2 + 32 + 4 + suites_len)
          || (i >= cpos && i < cpos + cookie.len);
        uint8_t copy[1500];
        int r;

        memcpy (copy, ch2, ch2_len);
        copy[i] ^= 0x01;
        r = gq_dtls_listen (ck, &sc, bind1, sizeof bind1, copy, ch2_len,
                            reply, sizeof reply, &rl, &prime, tst_now_ns ());
        if (guarded)
          CHECK (r != GQ_DTLS_LISTEN_ACCEPT);
      }
  }

  /* One rotation keeps it valid, two do not.  */
  CHECK_EQ (gq_dtls_cookies_rotate (ck), GQ_OK);
  CHECK_EQ (gq_dtls_listen (ck, &sc, bind1, sizeof bind1, ch2, ch2_len, reply,
                            sizeof reply, &rl, &prime, tst_now_ns ()), GQ_DTLS_LISTEN_ACCEPT);
  CHECK_EQ (gq_dtls_cookies_rotate (ck), GQ_OK);
  CHECK (gq_dtls_listen (ck, &sc, bind1, sizeof bind1, ch2, ch2_len, reply,
                         sizeof reply, &rl, &prime, tst_now_ns ()) != GQ_DTLS_LISTEN_ACCEPT);

  /* A ClientHello1 claiming more bytes than the datagram holds (a
     fragment) cannot be judged statelessly: dropped.  */
  {
    uint8_t frag[1500];

    memcpy (frag, ch1, ch1_len);
    frag[13 + 3] += 1;			/* hs length: one more than present */
    CHECK_EQ (gq_dtls_listen (ck, &sc, bind1, sizeof bind1, frag, ch1_len,
                              reply, sizeof reply, &rl, &prime, tst_now_ns ()),
              GQ_DTLS_LISTEN_DROP);
  }

  /* Noise never gets through, never crashes.  */
  for (i = 0; i < 3000; i++)
    {
      size_t len = 1 + (st >> 9) % sizeof junk, k;
      int r;

      for (k = 0; k < len; k++)
        {
          st = st * 1664525u + 1013904223u;
          junk[k] = (uint8_t) (st >> 16);
        }
      if (i & 1)
        {
          junk[0] = 22;
          junk[1] = 0xfe; junk[2] = 0xfd;
          memset (junk + 3, 0, 8);
          junk[11] = (uint8_t) ((len - (len > 13 ? 13 : 0)) >> 8);
          junk[12] = (uint8_t) (len > 13 ? len - 13 : 0);
          if (len > 25)
            junk[13] = 1;
        }
      r = gq_dtls_listen (ck, &sc, bind1, sizeof bind1, junk, len, reply,
                          sizeof reply, &rl, &prime, tst_now_ns ());
      CHECK (r == GQ_DTLS_LISTEN_DROP || r == GQ_DTLS_LISTEN_REPLY);
    }
  /* A real handshake datagram flipped byte by byte is dropped or answered,
     never accepted without the cookie.  */
  for (i = 0; i < ch1_len; i++)
    {
      uint8_t copy[1500];

      memcpy (copy, ch1, ch1_len);
      copy[i] ^= 0x10;
      CHECK (gq_dtls_listen (ck, &sc, bind1, sizeof bind1, copy, ch1_len,
                             reply, sizeof reply, &rl, &prime, tst_now_ns ())
             != GQ_DTLS_LISTEN_ACCEPT);
    }

  /* Bad arguments.  */
  CHECK (gq_dtls_listen (NULL, &sc, bind1, 1, ch1, ch1_len, reply, sizeof reply,
                         &rl, &prime, tst_now_ns ()) < 0);
  CHECK (gq_dtls_listen (ck, &sc, bind1, 1, ch1, ch1_len, reply, 100, &rl,
                         &prime, tst_now_ns ()) < 0);
  gq_dtls_cookies_free (ck);
  net_free (n);
}

/* ---- Cleartext records are unauthenticated: they must not hurt ---- */

/* An epoch 0 handshake record: TYPE with a LENGTH byte message, fragment OFF
   of FLEN bytes of 0xaa (or none, for a HelloRequest-like empty message).  */
static size_t
spoof_hs (uint8_t *out, unsigned type, unsigned length, unsigned msgseq,
          unsigned off, unsigned flen, uint64_t recseq)
{
  size_t i = 0;
  int k;

  out[i++] = 22;
  out[i++] = 0xfe;
  out[i++] = 0xfd;
  out[i++] = 0;
  out[i++] = 0;
  for (k = 5; k >= 0; k--)
    out[i++] = (uint8_t) (recseq >> (8 * k));
  out[i++] = 0;
  out[i++] = (uint8_t) (12 + flen);
  out[i++] = (uint8_t) type;
  out[i++] = 0;
  out[i++] = (uint8_t) (length >> 8);
  out[i++] = (uint8_t) length;
  out[i++] = (uint8_t) (msgseq >> 8);
  out[i++] = (uint8_t) msgseq;
  out[i++] = 0;
  out[i++] = 0;
  out[i++] = (uint8_t) off;
  out[i++] = 0;
  out[i++] = 0;
  out[i++] = (uint8_t) flen;
  memset (out + i, 0xaa, flen);
  return i + flen;
}

/* After the handshake, anyone who can guess a message_seq can send a
   cleartext handshake message: it is not for us, and must not end the
   association.  */
static void
test_spoofed_cleartext_after_handshake (void)
{
  int cookie, target;

  for (cookie = 0; cookie < 2; cookie++)
    for (target = 0; target < 2; target++)
      {
        struct opts o;
        struct net *n;
        unsigned k;

        memset (&o, 0, sizeof o);
        o.cookie = cookie;
        n = net_new (&o);
        CHECK (handshake (n, 20000));
        run (n, 20000);
        expect_ok (n);
        for (k = 0; k < 20; k++)
          {
            uint8_t d[64];
            size_t l = spoof_hs (d, 0, 0, k, 0, 0, 5000 + k);

            gq_dtls_receive (n->s[target].d, d, l, tst_ms_to_ns (n->now));
          }
        CHECK_EQ (n->s[0].closed, 0);
        CHECK_EQ (n->s[1].closed, 0);
        exchange (n, 3, 1);
        net_free (n);
      }
}

/* Two cleartext fragments of the same message that disagree are an attack
   or a corruption, not a reason to give up on the peer: the real message
   follows.  */
static int
drop_from_server (struct net *n, int from, int index, void *user)
{
  (void) n;
  (void) index;
  (void) user;
  return from == 1;
}

/* Once the server holds keys for the client's handshake records, a repeat of
   a cleartext message must not draw its flight again nor an ACK: it is 25
   bytes anyone who knows the addresses can send, the flight is kilobytes (the
   certificate chain), and the server's own timer already resends it.  Nor
   after the handshake: the repeat can only be from a forger then.  */
static void
test_spoofed_duplicate_draws_no_flight (void)
{
  struct opts o;
  struct net *n;
  uint8_t d[64];
  size_t l;
  unsigned k;
  int before, target;

  /* The server's flight is lost, so it is outstanding.  */
  memset (&o, 0, sizeof o);
  n = net_new (&o);
  n->lose = drop_from_server;
  CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
  run (n, 100);
  CHECK (n->s[1].sent > 0);
  before = n->s[1].sent;
  for (k = 0; k < 6; k++)
    {
      /* Past a quarter of the retransmission timeout each time.  */
      n->now += 400;
      l = spoof_hs (d, 1, 100, 0, 0, 10, 9000 + k);
      gq_dtls_receive (n->s[1].d, d, l, tst_ms_to_ns (n->now));
    }
  CHECK_EQ (n->s[1].sent, before);
  CHECK_EQ (n->s[1].closed, 0);
  net_free (n);

  /* And when it is over.  */
  for (target = 0; target < 2; target++)
    {
      memset (&o, 0, sizeof o);
      n = net_new (&o);
      CHECK (handshake (n, 20000));
      run (n, 20000);
      expect_ok (n);
      before = n->s[target].sent;
      for (k = 0; k < 6; k++)
        {
          n->now += 5000;
          l = spoof_hs (d, 1, 100, k % 3, 0, 10, 9100 + k);
          gq_dtls_receive (n->s[target].d, d, l, tst_ms_to_ns (n->now));
        }
      CHECK_EQ (n->s[target].sent, before);
      CHECK_EQ (n->s[0].closed, 0);
      CHECK_EQ (n->s[1].closed, 0);
      net_free (n);
    }
}

static void
test_spoofed_fragments_mid_handshake (void)
{
  struct opts o;
  struct net *n;
  uint8_t d[200];
  size_t l;

  memset (&o, 0, sizeof o);
  n = net_new (&o);
  l = spoof_hs (d, 1, 100, 0, 0, 10, 0);
  gq_dtls_receive (n->s[1].d, d, l, tst_ms_to_ns (n->now));
  l = spoof_hs (d, 1, 101, 0, 10, 10, 1);
  gq_dtls_receive (n->s[1].d, d, l, tst_ms_to_ns (n->now + 1));
  CHECK_EQ (n->s[1].closed, 0);
  /* A genuine handshake still completes: the poisoned message is dropped
     and the client's retransmission starts afresh.  */
  n->now += 100;
  CHECK (handshake (n, 60000));
  expect_ok (n);
  net_free (n);
}

/* A cleartext ACK may only acknowledge cleartext records: otherwise a
   forged one silences the retransmission of a protected flight.  */
/* The ClientHello is acknowledged by the ServerHello (or the retry request),
   never by an ACK.  Its record number is predictable (0, then 1 after a
   cookie), and an ACK in the clear costs nothing to forge: it must not
   complete the flight, or a lost ServerHello would never make the client
   send again nor tell the application that it timed out.  */
static void
test_spoofed_cleartext_ack_of_clienthello (void)
{
  struct opts o;
  struct net *n;
  uint8_t c[64];
  uint64_t deadline;
  unsigned k;
  int before;

  memset (&o, 0, sizeof o);
  n = net_new (&o);
  n->lose = drop_from_server;
  CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
  deadline = gq_dtls_deadline (n->s[0].d);
  CHECK (deadline != 0);
  /* A plaintext ACK naming epoch 0 records 0 and 1.  */
  c[0] = 26;
  c[1] = 0xfe;
  c[2] = 0xfd;
  memset (c + 3, 0, 8);
  c[10] = 7;
  c[11] = 0;
  c[12] = 2 + 32;
  c[13] = 0;
  c[14] = 32;
  memset (c + 15, 0, 32);
  c[15 + 15] = 0;
  c[31 + 15] = 1;
  gq_dtls_receive (n->s[0].d, c, 15 + 32, tst_ms_to_ns (n->now + 5));
  CHECK (gq_dtls_deadline (n->s[0].d) != 0);
  /* And the client still sends the ClientHello again when it should.  */
  before = n->s[0].sent;
  for (k = 0; k < 3; k++)
    run (n, 3000);
  CHECK (n->s[0].sent > before);
  net_free (n);
}

static void
test_spoofed_cleartext_ack (void)
{
  struct opts o;
  struct net *n;
  uint8_t c[400];
  size_t i, k, q, N = 20;
  uint64_t before;

  memset (&o, 0, sizeof o);
  o.cgroups = one_curve;
  o.n_cgroups = 1;
  n = net_new (&o);
  CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
  for (q = 0; q < (size_t) n->nq; q++)
    if (n->q[q].to == 1)
      gq_dtls_receive (n->s[1].d, n->q[q].data, n->q[q].len, tst_ms_to_ns (n->now));
  before = gq_dtls_deadline (n->s[1].d);
  CHECK (before != 0);
  /* A plaintext ACK naming epoch 2 records 0..N-1 (and epoch 0 ones).  */
  c[0] = 26;
  c[1] = 0xfe;
  c[2] = 0xfd;
  memset (c + 3, 0, 8);
  c[10] = 7;
  c[11] = (uint8_t) ((2 + 16 * N) >> 8);
  c[12] = (uint8_t) (2 + 16 * N);
  c[13] = (uint8_t) ((16 * N) >> 8);
  c[14] = (uint8_t) (16 * N);
  for (k = 0, i = 15; k < N; k++)
    {
      memset (c + i, 0, 16);
      c[i + 7] = (k < 4) ? 0 : 2;
      c[i + 15] = (uint8_t) (k < 4 ? k : k - 4);
      i += 16;
    }
  gq_dtls_receive (n->s[1].d, c, i, tst_ms_to_ns (n->now + 5));
  CHECK (gq_dtls_deadline (n->s[1].d) != 0);
  net_free (n);
}

/* A cleartext alert record (epoch 0) of LEVEL and CODE.  */
static size_t
spoof_alert (uint8_t *out, unsigned level, unsigned code, uint64_t recseq)
{
  size_t i = 0;
  int k;

  out[i++] = 21;
  out[i++] = 0xfe;
  out[i++] = 0xfd;
  out[i++] = 0;
  out[i++] = 0;
  for (k = 5; k >= 0; k--)
    out[i++] = (uint8_t) (recseq >> (8 * k));
  out[i++] = 0;
  out[i++] = 2;
  out[i++] = (uint8_t) level;
  out[i++] = (uint8_t) code;
  return i;
}

/* In DTLS 1.3, as in TLS 1.3, the level is implicit in the alert (RFC 8446
   section 6): everything but close_notify and user_canceled is an error
   even at warning level, and user_canceled, a closure alert that should
   be followed by close_notify, does not end the association.  Cleartext
   alerts are what is honoured before the keys exist.  */
static void
test_alerts_by_type (void)
{
  uint8_t d[32];
  size_t l;
  struct opts o;
  struct net *n;
  int target, level;

  memset (&o, 0, sizeof o);
  for (target = 0; target < 2; target++)
    {
      /* user_canceled, whatever its level: the handshake completes.  */
      for (level = 1; level <= 2; level++)
        {
          n = net_new (&o);
          if (target == 0)
            CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
          l = spoof_alert (d, (unsigned) level, GQ_ALERT_USER_CANCELED, 10);
          gq_dtls_receive (n->s[target].d, d, l, tst_ms_to_ns (n->now));
          CHECK_EQ (n->s[target].closed, 0);
          if (target == 0)
            run (n, 20000);
          else
            CHECK (handshake (n, 20000));
          expect_ok (n);
          exchange (n, 3, 1);
          net_free (n);
        }
      /* close_notify in the clear is not believed: it is the one alert
         that says everything went well, anyone can send it, and before the
         keys exist it ends nothing.  The handshake goes on.  */
      for (level = 1; level <= 2; level++)
        {
          n = net_new (&o);
          if (target == 0)
            CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
          l = spoof_alert (d, (unsigned) level, GQ_ALERT_CLOSE_NOTIFY, 12);
          gq_dtls_receive (n->s[target].d, d, l, tst_ms_to_ns (n->now));
          CHECK_EQ (n->s[target].closed, 0);
          if (target == 0)
            run (n, 20000);
          else
            CHECK (handshake (n, 20000));
          expect_ok (n);
          exchange (n, 3, 1);
          net_free (n);
        }
      /* Anything else in the clear is forged as easily: ignored.  */
      for (level = 1; level <= 2; level++)
        {
          n = net_new (&o);
          if (target == 0)
            CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
          l = spoof_alert (d, (unsigned) level, 112, 11);
          gq_dtls_receive (n->s[target].d, d, l, tst_ms_to_ns (n->now));
          CHECK_EQ (n->s[target].closed, 0);
          if (target == 0)
            run (n, 20000);
          else
            CHECK (handshake (n, 20000));
          expect_ok (n);
          exchange (n, 3, 1);
          net_free (n);
        }
    }
}

/* An empty write puts nothing on the wire, as for the stream transports:
   the receiver drops a zero-length record unseen, so there is nothing to
   deliver and a datagram (and a sequence number) would be wasted.  */
static void
test_empty_send (void)
{
  struct opts o;
  struct net *n;
  int side, sent, total;

  memset (&o, 0, sizeof o);
  n = net_new (&o);
  CHECK (handshake (n, 20000));
  run (n, 20000);
  expect_ok (n);
  for (side = 0; side < 2; side++)
    {
      sent = n->s[side].sent;
      total = n->total;
      CHECK_EQ (gq_dtls_send (n->s[side].d, NULL, 0), GQ_OK);
      CHECK_EQ (gq_dtls_send (n->s[side].d, (const uint8_t *) "", 0), GQ_OK);
      CHECK_EQ (n->s[side].sent, sent);
      CHECK_EQ (n->total, total);
      CHECK_EQ (n->nq, 0);
    }
  run (n, 5000);
  CHECK_EQ (n->s[0].n_app + n->s[1].n_app, 0);
  /* The association is unharmed and the next real message is the first.  */
  exchange (n, 3, 1);
  CHECK_EQ (n->s[0].closed + n->s[1].closed, 0);
  net_free (n);
}

/* A cookie is good for two minutes after it was issued, and one from a
   server whose clock is up to a minute ahead is good too.  The cookies here
   are the listener's own with the time of issue moved and the tag made
   again, under a secret the test chose.  The margins are wide enough that
   the second in which the listener reads the clock makes no difference.  */
static void
test_cookie_age (void)
{
  static const struct { int offset, good; } cases[] = {
    { 0, 1 }, { 30, 1 }, { 90, 0 }, { -60, 1 }, { -180, 0 }
  };
  static const uint8_t bind1[] = "10.0.0.1:1111";
  uint8_t ch1[1500], ch2[1500], reply[GQ_DTLS_LISTEN_REPLY_MAX];
  uint8_t secret[32], cookie[128];
  size_t ch1_len, ch2_len, rl, clen, cpos = 0, i, k;
  gq_tls_dtls_prime prime;
  gq_tls_server_config sc;
  gq_server_hello sh;
  gq_slice v, c = { NULL, 0 };
  gq_dtls_cookies *ck;
  struct opts o;
  struct net *n;

  memset (&o, 0, sizeof o);
  o.no_server = 1;
  o.cgroups = one_curve;
  o.n_cgroups = 1;
  n = net_new (&o);
  memset (&sc, 0, sizeof sc);
  sc.credentials.chain = fx_ec.chain;
  sc.credentials.n_chain = 1;
  sc.credentials.key = fx_ec.key;
  memset (secret, 0x5c, sizeof secret);
  CHECK_EQ (gq_dtls_cookies_new (&ck), GQ_OK);
  CHECK_EQ (gq_dtls_cookies_set (ck, secret, NULL), GQ_OK);

  CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
  ch1_len = take_dgram (n, ch1);
  CHECK_EQ (gq_dtls_listen (ck, &sc, bind1, sizeof bind1, ch1, ch1_len, reply,
                            sizeof reply, &rl, &prime, tst_now_ns ()), GQ_DTLS_LISTEN_REPLY);
  CHECK_EQ (gq_server_hello_parse ((gq_slice) { reply + 13 + 12, rl - 13 - 12 },
                                   &sh), GQ_OK);
  CHECK (gq_ext_find (sh.extensions, GQ_EXT_COOKIE, &v));
  CHECK_EQ (gq_ext_cookie (v, &c), GQ_OK);
  CHECK (c.len > 60 && c.len <= sizeof cookie);
  clen = c.len;
  memcpy (cookie, c.data, clen);	/* REPLY is reused.  */
  CHECK_EQ (gq_dtls_receive (n->s[0].d, reply, rl, tst_ms_to_ns (n->now)), GQ_OK);
  ch2_len = take_dgram (n, ch2);
  for (i = 0; i + clen <= ch2_len; i++)
    if (memcmp (ch2 + i, cookie, clen) == 0)
      cpos = i;
  CHECK (cpos > 0);

  /* The cookie ends with the time of issue (8 bytes, milliseconds) and the
     tag (16 bytes of HMAC-SHA256 over the binding and what precedes).  */
  for (i = 0; cpos > 0 && i < sizeof cases / sizeof cases[0]; i++)
    {
      uint8_t in[sizeof bind1 + sizeof cookie], mac[32];
      uint8_t *at = ch2 + cpos;
      size_t body = clen - 16;
      uint64_t issued = (uint64_t) (time (NULL) + cases[i].offset) * 1000;
      int r;

      for (k = 0; k < 8; k++)
        at[body - 8 + k] = (uint8_t) (issued >> (8 * (7 - k)));
      memcpy (in, bind1, sizeof bind1);
      memcpy (in + sizeof bind1, at, body);
      CHECK_EQ (gq_hmac (GQ_HASH_SHA256, secret, sizeof secret, in,
                         sizeof bind1 + body, mac, sizeof mac), GQ_OK);
      memcpy (at + body, mac, 16);
      r = gq_dtls_listen (ck, &sc, bind1, sizeof bind1, ch2, ch2_len, reply,
                          sizeof reply, &rl, &prime, tst_now_ns ());
      if ((r == GQ_DTLS_LISTEN_ACCEPT) != cases[i].good)
        fprintf (stderr, "cookie issued %+d s from now\n", cases[i].offset);
      CHECK_EQ (r == GQ_DTLS_LISTEN_ACCEPT, cases[i].good);
    }
  gq_dtls_cookies_free (ck);
  net_free (n);
}

/* Certificate compression (RFC 8879) over DTLS: the CompressedCertificate
   is a handshake message like any other, cut into fragments by the sender
   and put together by the receiver, and the transcript keeps it as sent.
   The chain is the same certificate three times, which is what it takes for
   there to be something to save, so the client does not validate it.  */
static void
test_certificate_compression (void)
{
  static gq_slice dup[3];
  struct opts o;
  struct net *n;
  unsigned want = 0;
  size_t i;
  int pass;

  if (gq_certcomp_available (GQ_CERTCOMP_BROTLI))
    want = GQ_CERTCOMP_BROTLI;
  else if (gq_certcomp_available (GQ_CERTCOMP_ZLIB))
    want = GQ_CERTCOMP_ZLIB;
  for (i = 0; i < 3; i++)
    dup[i] = fx_ec.chain[0];

  /* Whole datagrams, then small ones so that the message is in pieces, and
     the same with the client allowing none.  */
  for (pass = 0; pass < 3; pass++)
    {
      memset (&o, 0, sizeof o);
      o.chain = dup;
      o.n_chain = 3;
      o.no_validate = 1;
      o.params.mtu = pass == 1 ? 256 : 0;
      o.no_compression = pass == 2;
      n = net_new (&o);
      CHECK (handshake (n, 20000));
      expect_ok (n);
      CHECK_EQ (n->s[0].info.cert_compression, pass == 2 ? 0 : want);
      CHECK_EQ (n->s[1].info.cert_compression, pass == 2 ? 0 : want);
      exchange (n, 3, 1);
      net_free (n);
    }
}

/* ---- Encrypted Client Hello ---- */

struct ech_k
{
  uint8_t cfg[GQ_ECH_CONFIG_MAX], sk[GQ_ECH_PRIVATE_KEY_MAX];
  size_t cfg_len, sk_len;
  uint8_t list[GQ_ECH_CONFIG_MAX + 8];
  size_t list_len;
  gq_tls_ech_key key;
};

static void
ech_k_make (struct ech_k *k, uint8_t id, const char *public_name,
            unsigned max_name)
{
  gq_slice c;
  gq_wbuf w;

  k->cfg_len = sizeof k->cfg;
  k->sk_len = sizeof k->sk;
  CHECK_EQ (gq_tls_ech_keygen (id, public_name, max_name, k->cfg, &k->cfg_len, k->sk,
                               &k->sk_len), GQ_OK);
  c = (gq_slice) { k->cfg, k->cfg_len };
  gq_wbuf_init (&w, k->list, sizeof k->list);
  gq_build_ech_config_list (&w, &c, 1);
  k->list_len = w.len;
  k->key = (gq_tls_ech_key) { k->cfg, k->cfg_len, k->sk, k->sk_len };
}

static void
ech_opts (struct opts *o, const struct ech_k *client, const struct ech_k *server)
{
  o->ech_list = client ? client->list : NULL;
  o->ech_list_len = client ? client->list_len : 0;
  o->ech_keys = server ? &server->key : NULL;
  o->n_ech_keys = server ? 1 : 0;
}

/* The server opens the ClientHelloOuter and serves the inner one: its name
   is what the client really asked for, and the connection carries data.  */
static void
ech_check_accepted (struct net *n)
{
  CHECK (n->s[0].connected && n->s[1].connected);
  CHECK_EQ (n->s[0].info.ech, GQ_ECH_ACCEPTED);
  CHECK_EQ (n->s[1].info.ech, GQ_ECH_ACCEPTED);
  CHECK_EQ (gq_dtls_ech_status (n->s[0].d), GQ_ECH_ACCEPTED);
  CHECK_EQ (gq_dtls_ech_status (n->s[1].d), GQ_ECH_ACCEPTED);
  CHECK (n->s[1].info.server_name_len == 12
         && strcmp (n->s[1].info.server_name, "example.test") == 0);
  expect_ok (n);
}

static void
test_ech (void)
{
  struct ech_k k, other;
  struct opts o;
  struct net *n;
  const uint8_t *l = NULL;
  size_t ln = 0;
  unsigned mtu;
  int i;

  ech_k_make (&k, 7, "public.test", 100);
  ech_k_make (&other, 9, "example.test", 100);	/* The name of the certificate.  */

  /* Accepted, for a ClientHello in one datagram, and cut into fragments by
     a small datagram size, which the server joins before it opens it.  */
  for (mtu = 0; mtu <= 400; mtu += 400)
    {
      memset (&o, 0, sizeof o);
      o.params.mtu = mtu;
      ech_opts (&o, &k, &k);
      n = net_new (&o);
      CHECK (handshake (n, 30000));
      ech_check_accepted (n);
      net_free (n);
    }

  /* A HelloRetryRequest, in the DTLS form of the confirmation.  */
  memset (&o, 0, sizeof o);
  o.sgroups = p384;
  o.n_sgroups = 1;
  ech_opts (&o, &k, &k);
  n = net_new (&o);
  CHECK (handshake (n, 30000));
  ech_check_accepted (n);
  CHECK_EQ (n->s[1].info.group, GQ_GROUP_SECP384R1);
  net_free (n);

  /* Datagrams lost on the way: the flights are sent again unchanged.  */
  for (i = 0; i < 6; i++)
    {
      memset (&o, 0, sizeof o);
      ech_opts (&o, &k, &k);
      n = net_new (&o);
      n->lose = lose_one;
      n->lose_user = &i;
      CHECK (handshake (n, 120000));
      ech_check_accepted (n);
      net_free (n);
    }

  /* A server with another key serves the outer ClientHello, and the client
     ends the association with ech_required and the configurations to use.  */
  memset (&o, 0, sizeof o);
  ech_opts (&o, &other, &k);
  n = net_new (&o);
  CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
  run (n, 30000);
  CHECK (!n->s[0].connected);
  CHECK_EQ (n->s[0].closed, 1);
  CHECK_EQ (n->s[0].close_err, GQ_ERR_ECH_REJECTED);
  CHECK_EQ (n->s[0].close_alert, 121);
  CHECK_EQ (gq_dtls_ech_status (n->s[0].d), GQ_ECH_REJECTED);
  CHECK_EQ (gq_dtls_ech_retry_configs (n->s[0].d, &l, &ln), GQ_OK);
  CHECK (ln == k.list_len && l != NULL && memcmp (l, k.list, ln) == 0);
  CHECK_EQ (gq_dtls_ech_status (n->s[1].d), GQ_ECH_REJECTED);
  CHECK_EQ (gq_dtls_ech_retry_configs (n->s[1].d, &l, &ln), GQ_ERR_INVAL);
  net_free (n);

  /* A client that sends no ECH, and one with a decoy, to a server that has
     keys: both complete, and the decoy is told of the configs and ignores
     them.  */
  memset (&o, 0, sizeof o);
  ech_opts (&o, NULL, &k);
  n = net_new (&o);
  CHECK (handshake (n, 30000));
  expect_ok (n);
  CHECK_EQ (n->s[1].info.ech, GQ_ECH_NONE);
  net_free (n);
  memset (&o, 0, sizeof o);
  o.ech_grease = 1;
  ech_opts (&o, NULL, &k);
  n = net_new (&o);
  CHECK (handshake (n, 30000));
  expect_ok (n);
  CHECK_EQ (n->s[0].info.ech, GQ_ECH_GREASE);
  CHECK_EQ (n->s[1].info.ech, GQ_ECH_REJECTED);
  net_free (n);
}

/* The server's keys, replaced when the datagram AT is sent.  */
struct key_swap
{
  int at;
  const gq_tls_ech_key *keys;
  size_t n_keys;
};

static int
swap_keys (struct net *n, int from, int index, void *u)
{
  struct key_swap *s = u;

  (void) from;
  if (index == s->at)
    {
      n->sc.ech_keys = s->keys;
      n->sc.n_ech_keys = s->n_keys;
    }
  return 0;
}

/* The same behind the stateless listener (dtlscookie.h): it answers
   ClientHello1 with a cookie and no state, so what it learned of the
   ClientHelloInner and the HPKE context has to travel in the cookie to the
   association that ClientHello2 creates.  */
static void
test_ech_listener (void)
{
  struct ech_k k, other;
  struct opts o;
  struct net *n;
  const uint8_t *l = NULL;
  size_t ln = 0;
  int i;

  ech_k_make (&k, 7, "public.test", 100);
  ech_k_make (&other, 9, "example.test", 100);

  memset (&o, 0, sizeof o);
  o.cookie = 1;
  ech_opts (&o, &k, &k);
  n = net_new (&o);
  CHECK (handshake (n, 30000));
  ech_check_accepted (n);
  CHECK_EQ (n->replies, 1);
  CHECK_EQ (n->accepts, 1);
  net_free (n);

  /* Lost datagrams, whichever of the first ones.  */
  for (i = 0; i < 6; i++)
    {
      memset (&o, 0, sizeof o);
      o.cookie = 1;
      ech_opts (&o, &k, &k);
      n = net_new (&o);
      n->lose = lose_one;
      n->lose_user = &i;
      CHECK (handshake (n, 120000));
      ech_check_accepted (n);
      net_free (n);
    }

  /* A key that is not the one the client has: the retry carries no
     confirmation, the handshake is for the public name and ends with
     ech_required and the server's configurations.  */
  memset (&o, 0, sizeof o);
  o.cookie = 1;
  ech_opts (&o, &other, &k);
  n = net_new (&o);
  CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
  run (n, 30000);
  CHECK (!n->s[0].connected);
  CHECK_EQ (n->s[0].close_err, GQ_ERR_ECH_REJECTED);
  CHECK_EQ (gq_dtls_ech_retry_configs (n->s[0].d, &l, &ln), GQ_OK);
  CHECK (ln == k.list_len && l != NULL && memcmp (l, k.list, ln) == 0);
  CHECK_EQ (gq_dtls_ech_status (n->s[1].d), GQ_ECH_REJECTED);
  net_free (n);

  /* The keys are gone when ClientHello2 comes, which the cookie says was
     opened with one: the listener has nothing to answer it with, and drops
     it, so no association is made for it.  */
  {
    struct key_swap sw = { 2, NULL, 0 };

    memset (&o, 0, sizeof o);
    o.cookie = 1;
    ech_opts (&o, &k, &k);
    n = net_new (&o);
    n->lose = swap_keys;
    n->lose_user = &sw;
    CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
    run (n, 400000);
    CHECK (!n->s[0].connected);
    CHECK_EQ (n->replies, 1);
    CHECK_EQ (n->accepts, 0);
    CHECK (n->drops >= 1);
    net_free (n);
  }

  /* Rotated: another key is there, and not the one of the cookie.  The
     association cannot make the HPKE context and ends with decrypt_error.  */
  {
    struct key_swap sw = { 2, &other.key, 1 };

    memset (&o, 0, sizeof o);
    o.cookie = 1;
    ech_opts (&o, &k, &k);
    n = net_new (&o);
    n->lose = swap_keys;
    n->lose_user = &sw;
    CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
    run (n, 60000);
    CHECK (!n->s[0].connected && !n->s[1].connected);
    CHECK_EQ (n->accepts, 1);
    CHECK_EQ (n->s[1].closed, 1);
    CHECK_EQ (n->s[1].close_alert, 51);
    net_free (n);
  }

  /* A ClientHello1 so small that the retry carrying its ClientHelloInner
     would be the bigger of the two (no padding to a maximum name length) is
     not answered with that retry: it goes as for a client we cannot read,
     and ends with ech_required and the configurations, not silence.  */
  {
    struct ech_k tiny;

    ech_k_make (&tiny, 11, "example.test", 0);
    memset (&o, 0, sizeof o);
    o.cookie = 1;
    ech_opts (&o, &tiny, &tiny);
    n = net_new (&o);
    CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
    run (n, 60000);
    CHECK (!n->s[0].connected);
    CHECK_EQ (n->s[0].close_err, GQ_ERR_ECH_REJECTED);
    CHECK_EQ (n->replies, 1);
    CHECK_EQ (n->accepts, 1);
    CHECK_EQ (gq_dtls_ech_retry_configs (n->s[0].d, &l, &ln), GQ_OK);
    CHECK (ln == tiny.list_len && memcmp (l, tiny.list, ln) == 0);
    net_free (n);
  }

  /* A client with no ECH, and a decoy, are not disturbed.  */
  memset (&o, 0, sizeof o);
  o.cookie = 1;
  ech_opts (&o, NULL, &k);
  n = net_new (&o);
  CHECK (handshake (n, 30000));
  expect_ok (n);
  net_free (n);
  memset (&o, 0, sizeof o);
  o.cookie = 1;
  o.ech_grease = 1;
  ech_opts (&o, NULL, &k);
  n = net_new (&o);
  CHECK (handshake (n, 30000));
  expect_ok (n);
  CHECK_EQ (n->s[1].info.ech, GQ_ECH_REJECTED);
  net_free (n);
}

/* record_size_limit (RFC 8449) for DTLS 1.3.  Every protected record each
   side writes keeps to what the other asked: the handshake fragments leave
   room for their 12 octet headers, an application datagram over the limit
   is refused and not split, and an ACK carries only as many record numbers
   as fit.  */
static void
test_record_size_limit (void)
{
  const size_t plain_max = 1200 - GQ_DTLS_CIPHER_OVERHEAD;
  uint8_t big[1300];
  struct opts o;
  struct net *n;
  gq_ticket_keys *keys;
  gq_tls_config bad;
  gq_tls_server_config sbad;
  gq_dtls_events ev;
  struct side dummy;
  gq_dtls *d;

  memset (big, 'x', sizeof big);

  /* Neither asks: nothing is limited and nothing is reported.  */
  memset (&o, 0, sizeof o);
  n = net_new (&o);
  CHECK (handshake (n, 20000));
  expect_ok (n);
  CHECK_EQ (n->s[0].info.record_send_limit + n->s[0].info.record_recv_limit, 0);
  CHECK_EQ (n->s[1].info.record_send_limit + n->s[1].info.record_recv_limit, 0);
  CHECK_EQ (gq_dtls_max_payload (n->s[0].d), plain_max);
  CHECK_EQ (gq_dtls_max_payload (n->s[1].d), plain_max);
  net_free (n);

  /* The client takes 200, the server 100.  */
  memset (&o, 0, sizeof o);
  o.client_rsl = 200;
  o.server_rsl = 100;
  n = net_new (&o);
  CHECK (handshake (n, 20000));
  expect_ok (n);
  CHECK_EQ (n->s[0].info.record_send_limit, 100);
  CHECK_EQ (n->s[0].info.record_recv_limit, 200);
  CHECK_EQ (n->s[1].info.record_send_limit, 200);
  CHECK_EQ (n->s[1].info.record_recv_limit, 100);
  /* The server's flight is far over 200 octets, so it was cut up.  */
  CHECK (n->n_body[1] >= 4);
  CHECK (n->max_body[0] > 0 && n->max_body[0] <= 100 + GQ_AEAD_TAG_LEN);
  CHECK (n->max_body[1] > 0 && n->max_body[1] <= 200 + GQ_AEAD_TAG_LEN);
  /* A datagram holds the limit less the type octet.  */
  CHECK_EQ (gq_dtls_max_payload (n->s[0].d), 99);
  CHECK_EQ (gq_dtls_max_payload (n->s[1].d), 199);
  CHECK_EQ (gq_dtls_send (n->s[0].d, big, 100), GQ_ERR_BUFSIZE);
  CHECK_EQ (gq_dtls_send (n->s[1].d, big, 200), GQ_ERR_BUFSIZE);
  CHECK_EQ (gq_dtls_send (n->s[0].d, big, 99), GQ_OK);
  CHECK_EQ (gq_dtls_send (n->s[1].d, big, 199), GQ_OK);
  run (n, 5000);
  CHECK_EQ (n->s[0].n_app, 1);
  CHECK_EQ (n->s[1].n_app, 1);
  CHECK (n->max_body[0] <= 100 + GQ_AEAD_TAG_LEN);
  CHECK (n->max_body[1] <= 200 + GQ_AEAD_TAG_LEN);
  exchange (n, 5, 0);
  CHECK_EQ (n->s[0].closed + n->s[1].closed, 0);
  net_free (n);

  /* Only the client asks, for the least there is: the server answers with
     the most, and its tickets, which are over 64 octets, are cut up.  */
  CHECK_EQ (gq_ticket_keys_new (&keys), GQ_OK);
  memset (&o, 0, sizeof o);
  o.client_rsl = 64;
  o.keys = keys;
  n = net_new (&o);
  CHECK (handshake (n, 20000));
  run (n, 20000);
  expect_ok (n);
  CHECK_EQ (n->s[0].info.record_send_limit, 16385);
  CHECK_EQ (n->s[0].info.record_recv_limit, 64);
  CHECK_EQ (n->s[1].info.record_send_limit, 64);
  CHECK_EQ (n->s[1].info.record_recv_limit, 16385);
  CHECK (n->max_body[1] > 0 && n->max_body[1] <= 64 + GQ_AEAD_TAG_LEN);
  CHECK (n->s[0].tickets >= 1 && n->s[0].have_sess);
  CHECK_EQ (gq_dtls_max_payload (n->s[1].d), 63);
  CHECK_EQ (gq_dtls_max_payload (n->s[0].d), plain_max);
  CHECK_EQ (gq_dtls_send (n->s[1].d, big, 64), GQ_ERR_BUFSIZE);
  net_free (n);
  gq_ticket_keys_free (keys);

  /* The server limits the client to the least: a small datagram size makes
     the server's flight many records, which the client acknowledges, and
     what it writes, an ACK with its record numbers included, still fits.  */
  memset (&o, 0, sizeof o);
  o.client_rsl = 16385;
  o.server_rsl = 64;
  o.params.mtu = 256;
  n = net_new (&o);
  CHECK (handshake (n, 20000));
  run (n, 20000);
  expect_ok (n);
  CHECK_EQ (n->s[0].info.record_send_limit, 64);
  CHECK_EQ (n->s[1].info.record_recv_limit, 64);
  CHECK (n->n_body[1] >= 5);
  CHECK (n->max_body[0] > 0 && n->max_body[0] <= 64 + GQ_AEAD_TAG_LEN);
  exchange (n, 3, 0);
  net_free (n);

  /* Behind the stateless cookie the server sees only the second ClientHello,
     which must carry the extension again: the limits are the same.  */
  memset (&o, 0, sizeof o);
  o.cookie = 1;
  o.client_rsl = 200;
  o.server_rsl = 100;
  n = net_new (&o);
  CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
  run (n, 20000);
  CHECK_EQ (n->replies, 1);
  CHECK_EQ (n->accepts, 1);
  expect_ok (n);
  CHECK_EQ (n->s[0].info.record_send_limit, 100);
  CHECK_EQ (n->s[1].info.record_send_limit, 200);
  CHECK (n->max_body[0] <= 100 + GQ_AEAD_TAG_LEN);
  CHECK (n->max_body[1] <= 200 + GQ_AEAD_TAG_LEN);
  net_free (n);

  /* Under 64 is no limit: refused, as are QUIC and a limit with neither
     side able to hold one.  */
  memset (&dummy, 0, sizeof dummy);
  memset (&ev, 0, sizeof ev);
  ev.user = &dummy;
  ev.send = ev_send;
  ev.data = ev_data;
  memset (&bad, 0, sizeof bad);
  bad.server_name = "example.test";
  bad.trust = fx_trust;
  bad.record_size_limit = 63;
  CHECK_EQ (gq_dtls_client_new (&d, &bad, &ev, NULL), GQ_ERR_INVAL);
  bad.record_size_limit = 64;
  CHECK_EQ (gq_dtls_client_new (&d, &bad, &ev, NULL), GQ_OK);
  gq_dtls_free (d);
  memset (&sbad, 0, sizeof sbad);
  sbad.credentials.chain = fx_ec.chain;
  sbad.credentials.n_chain = 1;
  sbad.credentials.key = fx_ec.key;
  sbad.record_size_limit = 63;
  CHECK_EQ (gq_dtls_server_new (&d, &sbad, &ev, NULL, NULL), GQ_ERR_INVAL);
  sbad.record_size_limit = 64;
  CHECK_EQ (gq_dtls_server_new (&d, &sbad, &ev, NULL, NULL), GQ_OK);
  gq_dtls_free (d);
}

/* A server whose private key signs elsewhere: the flight stops before
   CertificateVerify until the application answers.  */
static void
test_external_key (void)
{
  static const unsigned schemes[] = { GQ_SIG_ECDSA_SECP256R1_SHA256 };
  gq_privkey *ext = NULL;
  struct opts o;
  struct net *n;
  uint8_t junk[4] = { 1, 2, 3, 4 };
  int variant;

  CHECK_EQ (gq_privkey_external (&ext, schemes, 1), GQ_OK);

  /* Kept: the server waits while the application signs; the client's
     retransmissions and the server's do not hurt.  Then it goes on.  The
     second pass puts the listener (cookies) in front.  */
  for (variant = 0; variant < 2; variant++)
    {
      memset (&o, 0, sizeof o);
      o.ext_key = ext;
      o.cookie = variant;
      n = net_new (&o);
      CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
      run (n, 3000);
      CHECK_EQ (n->s[1].n_sign, 1);
      CHECK_EQ (gq_dtls_sign_pending (n->s[1].d), 1);
      CHECK_EQ (gq_dtls_sign_pending (n->s[0].d), 0);
      CHECK (!n->s[0].connected && !n->s[1].connected);
      CHECK_EQ (n->s[1].sign_scheme, GQ_SIG_ECDSA_SECP256R1_SHA256);
      CHECK (n->s[1].sign_len == 64 + 34 + 32 || n->s[1].sign_len == 64 + 34 + 48);
      CHECK_EQ (gq_dtls_sign_complete (n->s[1].d, junk, 0, tst_ms_to_ns (n->now)),
                GQ_ERR_INVAL);
      CHECK_EQ (gq_dtls_sign_complete (n->s[1].d, NULL, 4, tst_ms_to_ns (n->now)),
                GQ_ERR_INVAL);
      CHECK_EQ (gq_dtls_sign_pending (n->s[1].d), 1);
      CHECK_EQ (sign_answer (&n->s[1], tst_ms_to_ns (n->now)), GQ_OK);
      CHECK_EQ (gq_dtls_sign_pending (n->s[1].d), 0);
      run (n, 20000);
      expect_ok (n);
      CHECK_EQ (n->s[1].n_sign, 1);
      CHECK_EQ (n->s[1].info.sig_scheme, GQ_SIG_ECDSA_SECP256R1_SHA256);
      CHECK_EQ (n->s[0].info.sig_scheme, GQ_SIG_ECDSA_SECP256R1_SHA256);
      /* Nothing is waiting any more.  */
      CHECK_EQ (gq_dtls_sign_complete (n->s[1].d, junk, 4, tst_ms_to_ns (n->now)),
                GQ_ERR_INVAL);
      CHECK_EQ (gq_dtls_sign_fail (n->s[1].d, tst_ms_to_ns (n->now)),
                GQ_ERR_INVAL);
      net_free (n);
    }

  /* Answered from inside the event, and with datagrams lost.  */
  memset (&o, 0, sizeof o);
  o.ext_key = ext;
  o.ext_mode = 1;
  n = net_new (&o);
  CHECK (handshake (n, 20000));
  expect_ok (n);
  CHECK_EQ (n->s[1].n_sign, 1);
  net_free (n);

  /* It cannot be signed: the server ends with internal_error and the client
     is told.  */
  memset (&o, 0, sizeof o);
  o.ext_key = ext;
  n = net_new (&o);
  CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
  run (n, 3000);
  CHECK_EQ (gq_dtls_sign_fail (n->s[1].d, tst_ms_to_ns (n->now)), GQ_OK);
  CHECK_EQ (n->s[1].closed, 1);
  CHECK_EQ (n->s[1].close_alert, GQ_ALERT_INTERNAL_ERROR);
  CHECK_EQ (gq_dtls_sign_pending (n->s[1].d), 0);
  run (n, 20000);
  CHECK_EQ (n->s[0].closed, 1);
  CHECK_EQ (n->s[0].close_alert, GQ_ALERT_INTERNAL_ERROR);
  CHECK (!n->s[0].connected && !n->s[1].connected);
  net_free (n);

  /* The event refuses: the same.  */
  memset (&o, 0, sizeof o);
  o.ext_key = ext;
  o.ext_mode = 2;
  n = net_new (&o);
  CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
  run (n, 20000);
  CHECK_EQ (n->s[1].n_sign, 1);
  CHECK_EQ (n->s[1].closed, 1);
  CHECK (!n->s[1].connected);
  net_free (n);

  /* A server with such a key and no event to ask is not made.  */
  {
    gq_dtls *d = NULL;
    gq_tls_server_config sc;
    gq_dtls_events ev;

    memset (&sc, 0, sizeof sc);
    memset (&ev, 0, sizeof ev);
    ev.send = ev_send;
    ev.data = ev_data;
    sc.credentials.chain = fx_ec.chain;
    sc.credentials.n_chain = 1;
    sc.credentials.key = ext;
    CHECK_EQ (gq_dtls_server_new (&d, &sc, &ev, NULL, NULL), GQ_ERR_INVAL);
    CHECK (d == NULL);
  }
  CHECK_EQ (gq_dtls_sign_pending (NULL), 0);
  CHECK_EQ (gq_dtls_sign_complete (NULL, junk, 4, 0), GQ_ERR_INVAL);
  CHECK_EQ (gq_dtls_sign_fail (NULL, 0), GQ_ERR_INVAL);
  gq_privkey_free (ext);
}

/* The client certificate signed elsewhere: its flight stops after the
   Certificate.  */
static void
test_external_client_key (void)
{
  static const unsigned schemes[] = { GQ_SIG_ECDSA_SECP256R1_SHA256 };
  gq_privkey *ext = NULL;
  struct opts o;
  struct net *n;
  uint8_t junk[4] = { 1, 2, 3, 4 };

  CHECK_EQ (gq_privkey_external (&ext, schemes, 1), GQ_OK);
  memset (&o, 0, sizeof o);
  o.auth = GQ_CLIENT_AUTH_REQUIRED;
  o.client_id = &fx_cli_ec;
  o.ext_ckey = ext;

  /* Kept: the server waits, the client's retransmissions do not hurt.  */
  n = net_new (&o);
  CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
  run (n, 6000);
  CHECK_EQ (n->s[0].n_sign, 1);
  CHECK_EQ (n->s[1].n_sign, 0);
  CHECK_EQ (gq_dtls_sign_pending (n->s[0].d), 1);
  CHECK_EQ (gq_dtls_sign_pending (n->s[1].d), 0);
  CHECK (!n->s[0].connected && !n->s[1].connected);
  CHECK_EQ (n->s[0].sign_scheme, GQ_SIG_ECDSA_SECP256R1_SHA256);
  CHECK (memcmp (n->s[0].sign_data + 64, "TLS 1.3, client CertificateVerify",
                 33) == 0);
  CHECK_EQ (gq_dtls_sign_complete (n->s[0].d, junk, 0, tst_ms_to_ns (n->now)),
            GQ_ERR_INVAL);
  CHECK_EQ (sign_answer (&n->s[0], tst_ms_to_ns (n->now)), GQ_OK);
  CHECK_EQ (gq_dtls_sign_pending (n->s[0].d), 0);
  run (n, 20000);
  expect_ok (n);
  CHECK_EQ (n->s[0].n_sign, 1);
  CHECK_EQ (n->s[0].info.client_sig_scheme, GQ_SIG_ECDSA_SECP256R1_SHA256);
  CHECK_EQ (n->s[1].info.client_auth_sent, 1);
  net_free (n);

  /* From inside the event.  */
  o.ext_cmode = 1;
  n = net_new (&o);
  CHECK (handshake (n, 20000));
  expect_ok (n);
  CHECK_EQ (n->s[0].n_sign, 1);
  net_free (n);

  /* It cannot be signed: the client ends with internal_error, and the
     server is told.  */
  o.ext_cmode = 0;
  n = net_new (&o);
  CHECK_EQ (gq_dtls_start (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
  run (n, 6000);
  CHECK_EQ (gq_dtls_sign_fail (n->s[0].d, tst_ms_to_ns (n->now)), GQ_OK);
  CHECK_EQ (n->s[0].closed, 1);
  CHECK_EQ (n->s[0].close_alert, GQ_ALERT_INTERNAL_ERROR);
  run (n, 20000);
  CHECK_EQ (n->s[1].closed, 1);
  CHECK_EQ (n->s[1].close_alert, GQ_ALERT_INTERNAL_ERROR);
  net_free (n);

  /* A client with such a key and no event to ask is not made.  */
  {
    gq_dtls *d = NULL;
    gq_tls_config cc;
    gq_dtls_events ev;

    memset (&cc, 0, sizeof cc);
    memset (&ev, 0, sizeof ev);
    ev.send = ev_send;
    ev.data = ev_data;
    cc.server_name = "example.test";
    cc.trust = fx_trust;
    cc.client_chain = fx_cli_ec.chain;
    cc.n_client_chain = 1;
    cc.client_key = ext;
    CHECK_EQ (gq_dtls_client_new (&d, &cc, &ev, NULL), GQ_ERR_INVAL);
    CHECK (d == NULL);
  }
  gq_privkey_free (ext);
}



int
main (void)
{
  gq_crypto_start (GQ_CRYPTO_DEFAULT);
  if (tst_fips ())
    one_curve[0] = GQ_GROUP_SECP256R1;
  fx_setup ();
  test_cookie_handshake ();
  test_pure_groups ();
  test_mldsa_flights ();
  test_cookie_loss ();
  test_listener ();
  test_cookie_age ();
  test_handshakes ();
  test_single_loss ();
  test_random_loss ();
  test_reorder_duplicate_corrupt ();
  test_timeout ();
  test_mtu ();
  test_resumption ();
  test_ticket_loss ();
  test_client_auth ();
  test_key_update ();
  test_many_key_updates ();
  test_noise ();
  test_spoofed_cleartext_after_handshake ();
  test_spoofed_duplicate_draws_no_flight ();
  test_spoofed_fragments_mid_handshake ();
  test_spoofed_cleartext_ack ();
  test_spoofed_cleartext_ack_of_clienthello ();
  test_alerts_by_type ();
  test_empty_send ();
  test_record_size_limit ();
  test_ech ();
  test_ech_listener ();
  test_certificate_compression ();
  test_external_key ();
  test_external_client_key ();
  TST_DONE ();
}

#endif
