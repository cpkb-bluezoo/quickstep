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

/* Sent-packet tracking, acknowledgement processing, RTT estimation, loss
   detection, probe timeouts and the congestion controller (RFC 9002
   sections 5 to 7).  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <stdlib.h>
#include <string.h>

#include "conn_int.h"

void
free_sent_frames (sent_pkt *p)
{
  free (p->frames);
  p->frames = NULL;
  p->nframes = 0;
}

/* ---- Congestion control (RFC 9002 section 7) ---- */

/* Start, or start again on a new path, from the initial window.  The send
   is taken to be window-limited until a send says otherwise.  */
void
cc_init (gq_conn *c)
{
  uint32_t size = c->pmtu_cur ? c->pmtu_cur : CC_MAX_DATAGRAM;

  uint64_t seed = 0;

  /* BBR draws the timing of its bandwidth probes from this; a connection that
     cannot get a random number gets the same sequence every time, which
     only costs the spread between connections.  */
  if (c->cfg.congestion_control == GQ_CC_BBR
      && gq_random (&seed, sizeof seed) != GQ_OK)
    seed = c->now;
  cong_init_seeded (&c->cc, c->cfg.congestion_control == GQ_CC_NEWRENO
                            ? GQ_CC_NEWRENO
                            : c->cfg.congestion_control == GQ_CC_BBR
                            ? GQ_CC_BBR : GQ_CC_CUBIC, size, seed);
  /* RFC 9002 section 7.7: bursts are limited to the initial window.  */
  pacer_init (&c->pace, c->cc.cwnd, size);
  c->send_blocked = 1;
  c->pace_deadline = c->pace_wait_us = 0;
  drate_init (&c->dr);
  memset (&c->rate_b, 0, sizeof c->rate_b);
  c->have_rs = 0;
  /* A new path starts the reports over.  */
  c->ql.cc_state = NULL;
  c->ql.met.valid = 0;
  if (c->ql.started)
    ql_recovery_parameters (c);
}

/* The pacing rate in bytes per microsecond, 0 while there is no round trip
   time (before that it would rest on the guessed one).  */
double
conn_pacing_rate (const gq_conn *c)
{
  if (!c->have_rtt)
    return 0;
  return cong_pacing_rate (&c->cc, c->srtt);
}

void
sp_sent_add (gq_conn *c, int sp, const sent_pkt *p)
{
  space *s = &c->sp[sp];

  if (s->n_sent == s->cap_sent)
    {
      size_t cap = s->cap_sent ? s->cap_sent * 2 : 32;
      sent_pkt *nv = realloc (s->sent, cap * sizeof *nv);

      if (nv == NULL)
        {
          free ((void *) p->frames);
          conn_fail (c, GQ_QERR_INTERNAL, "out of memory");
          return;
        }
      s->sent = nv;
      s->cap_sent = cap;
    }
  s->sent[s->n_sent++] = *p;
  if (p->in_flight)
    {
      s->sent[s->n_sent - 1].tx = drate_on_sent (&c->dr, p->time_us, p->size,
                                                 c->bytes_in_flight);
      cong_on_sent (&c->cc, p->time_us, p->size, c->bytes_in_flight,
                    drate_is_app_limited (&c->dr));
      pacer_on_sent (&c->pace, p->size, p->time_us, conn_pacing_rate (c),
                     c->bytes_in_flight == 0);
      c->bytes_in_flight += p->size;
    }
  if (p->ack_eliciting)
    {
      s->ae_in_flight++;
      s->last_ae_time = p->time_us;
      c->last_sent_ae = p->time_us;
    }
}

/* Remember that packet PN carried an ACK frame whose largest was LARGEST.  */
void
conn_note_ack_sent (gq_conn *c, int sp, uint64_t pn, uint64_t largest)
{
  space *s = &c->sp[sp];

  if (s->n_ack_sent == ACK_SENT_MAX)
    {
      memmove (&s->ack_sent[0], &s->ack_sent[1],
               (ACK_SENT_MAX - 1) * sizeof s->ack_sent[0]);
      s->n_ack_sent--;
    }
  s->ack_sent[s->n_ack_sent].pn = pn;
  s->ack_sent[s->n_ack_sent].largest = largest;
  s->n_ack_sent++;
}

/* The peer has acknowledged packets LO to HI: for each that carried an ACK
   frame, nothing it named needs acknowledging again.  */
static int
ack_of_ack (void *user, uint64_t lo, uint64_t hi)
{
  space *s = user;
  unsigned i = 0;

  while (i < s->n_ack_sent)
    {
      if (s->ack_sent[i].pn >= lo && s->ack_sent[i].pn <= hi)
        {
          uint64_t upto = s->ack_sent[i].largest + 1;

          gq_ranges_trim_below (&s->recv, upto);
          if (s->recv_floor < upto)
            s->recv_floor = upto;
          memmove (&s->ack_sent[i], &s->ack_sent[i + 1],
                   (s->n_ack_sent - i - 1) * sizeof s->ack_sent[0]);
          s->n_ack_sent--;
        }
      else
        i++;
    }
  return 0;
}

/* Forget everything outstanding in a space (keys were discarded).  */
void
sp_sent_clear (gq_conn *c, int sp)
{
  space *s = &c->sp[sp];
  size_t i;

  for (i = 0; i < s->n_sent; i++)
    {
      if (s->sent[i].in_flight)
        c->bytes_in_flight -= s->sent[i].size;
      free_sent_frames (&s->sent[i]);
    }
  s->n_sent = 0;
  s->ae_in_flight = 0;
}

/* Index of the first packet with number >= PN.  */
static size_t
sent_lower_bound (const space *s, uint64_t pn)
{
  size_t lo = 0, hi = s->n_sent;

  while (lo < hi)
    {
      size_t mid = lo + (hi - lo) / 2;

      if (s->sent[mid].pn < pn)
        lo = mid + 1;
      else
        hi = mid;
    }
  return lo;
}

/* What a lost packet carried goes back on the queues.  */
void
requeue_frames (gq_conn *c, int sp, sent_pkt *p)
{
  space *s = &c->sp[sp];
  uint32_t i;

  ql_marked_for_retransmit (c, p);

  for (i = 0; i < p->nframes; i++)
    {
      const sent_frame *f = &p->frames[i];
      stream *st;
      size_t k;

      switch (f->type)
        {
        case SF_CRYPTO:
          if (!s->discarded)
            gq_sstream_on_lost (&s->cs, f->a, f->len, 0);
          break;
        case SF_STREAM:
          st = stream_find (c, f->a);
          if (st && st->has_send)
            gq_sstream_on_lost (&st->s, f->b, f->len, f->fin);
          break;
        case SF_RESET_STREAM:
          st = stream_find (c, f->a);
          if (st && st->has_send)
            gq_sstream_reset_lost (&st->s);
          break;
        case SF_STOP_SENDING:
          st = stream_find (c, f->a);
          if (st && st->has_recv)
            gq_rstream_stop_lost (&st->r);
          break;
        case SF_MAX_DATA:
          if (f->a == c->max_data_sent)
            c->max_data_sent = 0;
          break;
        case SF_MAX_STREAM_DATA:
          st = stream_find (c, f->a);
          if (st && st->has_recv)
            gq_rstream_update_lost (&st->r, f->b);
          break;
        case SF_MAX_STREAMS:
          if (c->max_streams_local_sent[f->a ? 1 : 0] == f->b)
            c->max_streams_local_sent[f->a ? 1 : 0] = 0;
          break;
        case SF_DATA_BLOCKED:
          c->blocked_sent_at = 0;
          break;
        case SF_STREAMS_BLOCKED:
          /* Still blocked at that limit: say so again.  If it has been
             raised, the peer knows.  */
          if (c->max_streams_peer[f->a ? 1 : 0] == f->b)
            c->streams_blocked_pending[f->a ? 1 : 0] = 1;
          break;
        case SF_STREAM_DATA_BLOCKED:
          st = stream_find (c, f->a);
          if (st && st->has_send)
            st->s.blocked_at = 0;
          break;
        case SF_NEW_CID:
          for (k = 0; k < MAX_LCID; k++)
            if (c->l[k].used && c->l[k].seq == f->a && !c->l[k].announced)
              c->l[k].need_send = 1;
          break;
        case SF_RETIRE_CID:
          for (k = 0; k < MAX_PCID; k++)
            if (c->p[k].used && c->p[k].seq == f->a && c->p[k].retire == 2)
              c->p[k].retire = 1;
          break;
        case SF_HANDSHAKE_DONE:
          c->handshake_done_pending = 1;
          break;
        case SF_DATAGRAM:
          if (c->ev.datagram_lost)
            c->ev.datagram_lost (c->ev.user, f->a);
          break;
        case SF_NEW_TOKEN:
          if (c->token_keys)
            c->new_token_pending = 1;
          break;
        case SF_ACK_FREQUENCY:
          /* Asked again, with a new sequence number, unless a later frame
             has gone since (section 8.2).  */
          if (f->a + 1 == c->af_next_seq)
            c->af_pending = 1;
          break;
        default:
          break;
        }
    }
}

static void
frames_acked (gq_conn *c, int sp, const sent_pkt *p)
{
  space *s = &c->sp[sp];
  uint32_t i;

  for (i = 0; i < p->nframes; i++)
    {
      const sent_frame *f = &p->frames[i];
      stream *st;
      size_t k;

      switch (f->type)
        {
        case SF_CRYPTO:
          if (!s->discarded)
            gq_sstream_on_acked (&s->cs, f->a, f->len, 0);
          break;
        case SF_STREAM:
          st = stream_find (c, f->a);
          if (st && st->has_send)
            {
              gq_sstream_on_acked (&st->s, f->b, f->len, f->fin);
              stream_on_acked (c, f->a);
            }
          break;
        case SF_RESET_STREAM:
          st = stream_find (c, f->a);
          if (st && st->has_send)
            {
              gq_sstream_reset_acked (&st->s);
              stream_on_acked (c, f->a);
            }
          break;
        case SF_NEW_CID:
          for (k = 0; k < MAX_LCID; k++)
            if (c->l[k].used && c->l[k].seq == f->a)
              c->l[k].announced = 1;
          break;
        case SF_DATAGRAM:
          if (c->ev.datagram_acked)
            c->ev.datagram_acked (c->ev.user, f->a);
          break;
        case SF_RETIRE_CID:
          for (k = 0; k < MAX_PCID; k++)
            if (c->p[k].used && c->p[k].seq == f->a && c->p[k].retire)
              c->p[k].used = 0;
          break;
        case SF_HANDSHAKE_DONE:
          c->handshake_done_acked = 1;
          conn_maybe_confirm (c);
          break;
        case SF_ACK_FREQUENCY:
          /* The peer has it, so it is the delay the peer now applies; what
             is in flight is no longer more than that when this was the
             last frame sent.  */
          if (!c->af_have_acked || f->a > c->af_acked_seq)
            {
              c->af_have_acked = 1;
              c->af_acked_seq = f->a;
              c->peer_max_ack_delay_us = f->b;
              if (f->a + 1 == c->af_next_seq)
                c->af_inflight_us = 0;
            }
          break;
        default:
          break;
        }
    }
}

static void
update_rtt (gq_conn *c, uint64_t latest, uint64_t ack_delay)
{
  uint64_t adj, diff;

  c->latest_rtt = latest;
  if (!c->have_rtt)
    {
      c->min_rtt = latest;
      c->srtt = latest;
      c->rttvar = latest / 2;
      c->have_rtt = 1;
      c->first_rtt_us = c->now;
      return;
    }
  if (latest < c->min_rtt)
    c->min_rtt = latest;
  adj = latest;
  if (ack_delay <= latest - c->min_rtt)	/* latest >= min_rtt here.  */
    adj -= ack_delay;
  diff = c->srtt > adj ? c->srtt - adj : adj - c->srtt;
  c->rttvar = (3 * c->rttvar + diff) / 4;
  c->srtt = (7 * c->srtt + adj) / 8;
}

typedef struct ack_ctx
{
  gq_conn *c;
  space *s;
  sent_pkt *got;		/* Newly acknowledged, in descending order.  */
  size_t n, cap;
  int fail;
} ack_ctx;

static int
ack_range (void *user, uint64_t lo, uint64_t hi)
{
  ack_ctx *x = user;
  space *s = x->s;
  size_t i, j;

  gq_ranges_add (&s->acked_pns, lo, hi + 1, 1);
  i = j = sent_lower_bound (s, lo);

  while (j < s->n_sent && s->sent[j].pn <= hi)
    j++;
  if (j == i)
    return 0;
  if (x->n + (j - i) > x->cap)
    {
      size_t cap = x->cap ? x->cap * 2 : 16;
      sent_pkt *nv;

      while (cap < x->n + (j - i))
        cap *= 2;
      nv = realloc (x->got, cap * sizeof *nv);
      if (nv == NULL)
        {
          x->fail = 1;
          return 1;
        }
      x->got = nv;
      x->cap = cap;
    }
  memcpy (x->got + x->n, s->sent + i, (j - i) * sizeof *s->sent);
  x->n += j - i;
  memmove (s->sent + i, s->sent + j, (s->n_sent - j) * sizeof *s->sent);
  s->n_sent -= j - i;
  return 0;
}

void
process_ack (gq_conn *c, int sp, const gq_frame *f, uint64_t now)
{
  space *s = &c->sp[sp];
  ack_ctx x;
  size_t i;
  int have_largest = 0, ae = 0;
  uint64_t largest_time = 0;

  if (s->discarded)
    return;
  gq_ack_foreach (f, ack_of_ack, s);
  x.c = c;
  x.s = s;
  x.got = NULL;
  x.n = x.cap = 0;
  x.fail = 0;
  gq_ack_foreach (f, ack_range, &x);
  if (x.fail)
    conn_fail (c, GQ_QERR_INTERNAL, "out of memory");
  conn_ecn_on_ack (c, sp, f, x.got, x.n, now);
  if (x.n == 0)
    {
      free (x.got);
      return;
    }
  ql_packets_acked (c, sp, x.got, x.n);
  if (sp == SP_HANDSHAKE)
    c->hs_acked = 1;
  if (!s->have_acked || f->u.ack.largest > s->largest_acked)
    {
      s->largest_acked = f->u.ack.largest;
      s->have_acked = 1;
    }
  for (i = 0; i < x.n; i++)
    {
      if (x.got[i].pn == f->u.ack.largest)
        {
          have_largest = 1;
          largest_time = x.got[i].time_us;
        }
      if (x.got[i].ack_eliciting)
        ae = 1;
    }
  /* The acknowledgement of a packet sent before a move to another address
     measures the path left behind (RFC 9000 section 9.4).  */
  if (have_largest && ae
      && !(sp == SP_APP && f->u.ack.largest < c->path_first_pn))
    {
      uint64_t delay = 0;

      if (sp == SP_APP)
        {
          unsigned e = c->peer_ack_delay_exp > 20 ? 20 : c->peer_ack_delay_exp;

          /* Saturate: a delay too large to represent is no delay at all
             to subtract, not a small one that wrapped.  */
          delay = f->u.ack.delay > (UINT64_MAX >> e) ? UINT64_MAX
                                                      : f->u.ack.delay << e;
          if (c->handshake_confirmed && delay > conn_peer_ack_delay (c))
            delay = conn_peer_ack_delay (c);
        }
      update_rtt (c, now > largest_time ? now - largest_time : 0, delay);
      cong_on_rtt_sample (&c->cc, c->latest_rtt);
    }
  for (i = 0; i < x.n; i++)
    {
      sent_pkt *p = &x.got[i];

      if (p->pmtu_probe)
        conn_pmtu_acked (c, p->size, p->pmtu_probe);
      if (p->in_flight)
        {
          cong_on_ack (&c->cc, p->time_us, p->size, c->send_blocked, now,
                       c->srtt);
          drate_on_acked (&c->dr, &c->rate_b, &p->tx, p->time_us, p->size,
                          now);
        }
      /* Something sent among the lost got through: not persistent.  */
      if (c->pc_active && p->time_us >= c->pc_first_us)
        c->pc_active = 0;
      if (p->in_flight)
        c->bytes_in_flight -= p->size;
      if (p->ack_eliciting && s->ae_in_flight)
        s->ae_in_flight--;
      if (sp == SP_APP && p->pn >= c->w_first_pn && !c->w_phase_acked)
        c->w_phase_acked = 1;
      frames_acked (c, sp, p);
      free_sent_frames (p);
      if (c->state >= GQ_CONN_CLOSING)
        break;
    }
  for (; i < x.n; i++)
    free_sent_frames (&x.got[i]);
  free (x.got);
  if (drate_sample (&c->dr, &c->rate_b, c->have_rtt ? c->min_rtt : 0,
                    c->bytes_in_flight, &c->last_rs))
    {
      c->have_rs = 1;
      cong_on_rate_sample (&c->cc, &c->last_rs, now, c->bytes_in_flight);
    }
  /* The backoff holds until the server's address is known to be validated:
     a client cannot tell from an Initial acknowledgement (RFC 9002
     appendix A.7).  */
  if (c->role == GQ_ROLE_SERVER || c->handshake_confirmed || c->hs_acked)
    c->pto_count = 0;
  loss_detect (c, sp, now);
}

void
loss_detect (gq_conn *c, int sp, uint64_t now)
{
  space *s = &c->sp[sp];
  uint64_t base, delay, lost_before;
  uint64_t newest_lost = 0;
  int any_lost = 0;
  size_t i, j = 0;

  s->loss_time = 0;
  if (!s->have_acked || s->discarded)
    return;
  base = c->latest_rtt > c->srtt ? c->latest_rtt : c->srtt;
  delay = base + base / 8;
  if (delay < K_GRANULARITY)
    delay = K_GRANULARITY;
  lost_before = now > delay ? now - delay : 0;
  for (i = 0; i < s->n_sent; i++)
    {
      sent_pkt *p = &s->sent[i];

      if (p->pn > s->largest_acked)
        {
          s->sent[j++] = *p;
          continue;
        }
      if (p->pn + K_PACKET_THRESHOLD <= s->largest_acked
          || (now > delay && p->time_us <= lost_before))
        {
          if (p->pmtu_probe)
            {
              /* The path does not take that size, which says nothing of
                 congestion (RFC 9000 section 14.4).  */
              if (p->in_flight)
                c->bytes_in_flight -= p->size;
              if (p->ack_eliciting && s->ae_in_flight)
                s->ae_in_flight--;
              conn_pmtu_lost (c, p->size, p->pmtu_probe);
              ql_packet_lost (c, sp, p,
                              p->pn + K_PACKET_THRESHOLD <= s->largest_acked);
              free_sent_frames (p);
              continue;
            }
          if (p->in_flight)
            {
              c->bytes_in_flight -= p->size;
              drate_on_lost (&c->dr, p->size);
              cong_on_lost (&c->cc, p->size, &p->tx, now,
                            c->bytes_in_flight);
              any_lost = 1;
              newest_lost = p->time_us;
              /* Persistent congestion counts only what was sent once
                 there was a round trip sample (RFC 9002 section 7.6.2).
                 The run of losses is followed from one round of loss
                 detection to the next, until something sent in it gets
                 through (see process_ack).  */
              if (p->time_us > c->first_rtt_us)
                {
                  if (!c->pc_active || p->time_us < c->pc_first_us)
                    c->pc_first_us = p->time_us;
                  if (!c->pc_active || p->time_us > c->pc_last_us)
                    c->pc_last_us = p->time_us;
                  c->pc_active = 1;
                }
            }
          if (p->ack_eliciting && s->ae_in_flight)
            s->ae_in_flight--;
          c->st.packets_lost++;
          conn_ecn_lost (c, p);
          ql_packet_lost (c, sp, p,
                          p->pn + K_PACKET_THRESHOLD <= s->largest_acked);
          if (!p->requeued)
            requeue_frames (c, sp, p);
          free_sent_frames (p);
        }
      else
        {
          uint64_t t = p->time_us + delay;

          if (s->loss_time == 0 || t < s->loss_time)
            s->loss_time = t;
          s->sent[j++] = *p;
        }
    }
  s->n_sent = j;
  if (any_lost)
    {
      if (cong_on_congestion_event (&c->cc, newest_lost, now))
        {
          c->congestion_events++;
          ql_cc_state (c, "packet_loss");
        }
      if (c->pc_active && c->have_rtt && c->pc_last_us > c->pc_first_us
          && c->pc_last_us - c->pc_first_us
             >= K_PERSISTENT_CONGESTION_THRESHOLD * conn_pto_base (c, SP_APP))
        {
          cong_on_persistent (&c->cc, c->bytes_in_flight);
          c->pc_active = 0;
          ql_cc_state (c, "persistent_congestion");
        }
    }
}

uint64_t
pto_interval (const gq_conn *c, int sp)
{
  unsigned e = c->pto_count > 16 ? 16 : c->pto_count;

  return conn_pto_base (c, sp) << e;
}

/* The space a probe timeout applies to, or -1.  */
static int
pto_space (const gq_conn *c, uint64_t *when)
{
  int sp, best = -1;
  uint64_t t, bt = 0;
  int any = 0;
  uint64_t credit = 0;
  int limited = conn_path_budget (c, c->cur_path, &credit);

  if (limited && credit == 0)
    return -1;			/* Nothing may be sent anyway.  */
  /* 0-RTT data in flight does not count before the handshake is confirmed
     (RFC 9002 section 6.2.2.1): the client must keep probing the handshake.  */
  for (sp = 0; sp < N_SPACES; sp++)
    if (!c->sp[sp].discarded && c->sp[sp].ae_in_flight
        && (sp != SP_APP || c->handshake_confirmed)
        && !(sp == SP_HANDSHAKE && c->role == GQ_ROLE_SERVER
             && c->handshake_confirmed))
      any = 1;
  if (!any)
    {
      /* A client keeps probing until the server has validated it.  */
      if (c->role == GQ_ROLE_CLIENT && !c->handshake_confirmed)
        {
          sp = c->sp[SP_HANDSHAKE].have_wk && !c->sp[SP_HANDSHAKE].discarded
               ? SP_HANDSHAKE : SP_INITIAL;
          if (c->sp[sp].discarded)
            return -1;
          *when = c->last_sent_ae + pto_interval (c, sp);
          return sp;
        }
      return -1;
    }
  for (sp = 0; sp < N_SPACES; sp++)
    {
      const space *s = &c->sp[sp];

      if (s->discarded || s->ae_in_flight == 0)
        continue;
      if (sp == SP_APP && !c->handshake_confirmed)
        continue;
      if (sp == SP_HANDSHAKE && c->role == GQ_ROLE_SERVER
          && c->handshake_confirmed)
        continue;
      /* A probe needs credit for a packet: with less, there is no point in
         a timer (RFC 9002 section 6.2.2.1).  */
      if (limited && credit < conn_min_ae_datagram (c, sp))
        continue;
      t = s->last_ae_time + pto_interval (c, sp);
      if (best < 0 || t < bt)
        {
          best = sp;
          bt = t;
        }
    }
  if (best >= 0)
    *when = bt;
  return best;
}

uint64_t
conn_loss_deadline (const gq_conn *c)
{
  uint64_t t = 0, when;
  int sp;

  for (sp = 0; sp < N_SPACES; sp++)
    if (!c->sp[sp].discarded && c->sp[sp].loss_time
        && (t == 0 || c->sp[sp].loss_time < t))
      t = c->sp[sp].loss_time;
  if (t)
    return t;
  if (pto_space (c, &when) >= 0)
    return when;
  return 0;
}

void
on_loss_timeout (gq_conn *c, uint64_t now)
{
  uint64_t t = 0, when = 0;
  int sp, best = -1;
  space *s;
  size_t i;

  for (sp = 0; sp < N_SPACES; sp++)
    if (!c->sp[sp].discarded && c->sp[sp].loss_time
        && (best < 0 || c->sp[sp].loss_time < t))
      {
        best = sp;
        t = c->sp[sp].loss_time;
      }
  if (best >= 0)
    {
      if (now >= t)
        loss_detect (c, best, now);
      return;
    }
  sp = pto_space (c, &when);
  if (sp < 0 || now < when)
    return;
  c->pto_count++;
  conn_pmtu_on_pto (c);
  s = &c->sp[sp];
  s->probes = 2;
  /* An earlier space with crypto data waiting for room is probed too.  What
     was declared lost there goes out again only when the congestion window
     has room, and the window can be full of the later space's packets that
     the peer cannot read until that very data arrives: a server whose
     ServerHello lost its head has sent its Handshake flight to a client
     without keys, and nothing it sent is acknowledged.  The probe is not
     held by the window (RFC 9002 section 6.2.4), and gets the data across.  */
  for (i = 0; i < (size_t) sp; i++)
    if (!c->sp[i].discarded && c->sp[i].have_wk
        && !(i == SP_HANDSHAKE && c->role == GQ_ROLE_SERVER
             && c->handshake_confirmed)
        && gq_sstream_pending (&c->sp[i].cs, UINT64_MAX))
      c->sp[i].probes = 2;
  /* Retransmit what the oldest outstanding packet carried: it is the one
     most likely to be lost.  A PING probe carried nothing to retransmit,
     and must not be taken for the packet that did.  */
  for (i = 0; i < s->n_sent; i++)
    if (s->sent[i].ack_eliciting && !s->sent[i].requeued
        && s->sent[i].nframes)
      {
        requeue_frames (c, sp, &s->sent[i]);
        s->sent[i].requeued = 1;
        break;
      }
}

/* A probe in the Initial or Handshake space (RFC 9002 section 6.2.4) is
   to carry CRYPTO data still in flight, the oldest packet's, when none is
   waiting to go: a PING there is no use if the flight was lost, since a
   server with no state for the connection ignores it (and some close on an
   Initial with no CRYPTO frame).  Both probes of a PTO carry it, so the
   second repeats what the first sent.  What is acknowledged in the meantime
   is not sent (gq_sstream_on_lost).  */
/* The oldest ack-eliciting packet still outstanding in SP goes back on the
   queues, so the next datagram carries it.  A client's Initial probe is
   taken as loss of that flight (RFC 9002 section 6.2.4, applied at once).  */
void
conn_repeat_oldest (gq_conn *c, int sp)
{
  space *s = &c->sp[sp];
  size_t i;

  if (s->discarded || !s->have_wk)
    return;
  for (i = 0; i < s->n_sent; i++)
    if (s->sent[i].ack_eliciting && !s->sent[i].requeued
        && s->sent[i].nframes)
      {
        requeue_frames (c, sp, &s->sent[i]);
        s->sent[i].requeued = 1;
        return;
      }
}

void
conn_probe_crypto (gq_conn *c, int sp)
{
  space *s = &c->sp[sp];
  size_t i;
  uint32_t k;
  int found = 0;

  if (sp == SP_APP || s->discarded
      || gq_sstream_pending (&s->cs, UINT64_MAX))
    return;
  for (i = 0; i < s->n_sent && !found; i++)
    if (s->sent[i].ack_eliciting)
      for (k = 0; k < s->sent[i].nframes; k++)
        if (s->sent[i].frames[k].type == SF_CRYPTO)
          {
            gq_sstream_on_lost (&s->cs, s->sent[i].frames[k].a,
                                s->sent[i].frames[k].len, 0);
            found = 1;
          }
}

int
conn_can_send_ae (const gq_conn *c)
{
  return c->bytes_in_flight < c->cc.cwnd;
}

/* ---- 0-RTT outcome (client) ---- */

void
conn_early_accepted (gq_conn *c)
{
  const gq_transport_params *o = &c->resume_tp, *n = &c->peer_tp;

  c->early_accepted = 1;
  /* The server may not have tightened what it promised (RFC 9000 7.4.1).  */
  if (n->initial_max_data < o->initial_max_data
      || n->initial_max_stream_data_bidi_local
         < o->initial_max_stream_data_bidi_local
      || n->initial_max_stream_data_bidi_remote
         < o->initial_max_stream_data_bidi_remote
      || n->initial_max_stream_data_uni < o->initial_max_stream_data_uni
      || n->initial_max_streams_bidi < o->initial_max_streams_bidi
      || n->initial_max_streams_uni < o->initial_max_streams_uni
      || n->max_datagram_frame_size < o->max_datagram_frame_size)
    {
      conn_fail (c, GQ_QERR_PROTOCOL_VIOLATION, "0-RTT limits reduced");
      return;
    }
  if (c->ev.early_data_result)
    c->ev.early_data_result (c->ev.user, 1);
}

/* A Retry threw away everything sent before it, 0-RTT included.  The keys
   are unchanged, so the stream data goes out again as 0-RTT now, and the
   packets stop counting against the window.  It is not a loss.  */
void
conn_discard_early_sent (gq_conn *c)
{
  space *s = &c->sp[SP_APP];
  size_t i, j = 0;

  for (i = 0; i < s->n_sent; i++)
    {
      sent_pkt *p = &s->sent[i];

      if (!p->early)
        {
          s->sent[j++] = *p;
          continue;
        }
      if (p->in_flight)
        c->bytes_in_flight -= p->size;
      if (p->ack_eliciting && s->ae_in_flight)
        s->ae_in_flight--;
      requeue_frames (c, SP_APP, p);
      free_sent_frames (p);
    }
  s->n_sent = j;
}

/* Rejected: whatever went out as 0-RTT is void.  Stream data goes out again
   from the start as if never sent, under the limits the server really
   has.  */
void
conn_early_rejected (gq_conn *c)
{
  space *s = &c->sp[SP_APP];
  size_t i, j = 0;

  c->early_rejected = 1;
  c->early_accepted = 0;
  c->have_early_wk = 0;
  gq_packet_keys_wipe (&c->early_wk);
  for (i = 0; i < s->n_sent; i++)
    {
      sent_pkt *p = &s->sent[i];

      if (!p->early)
        {
          s->sent[j++] = *p;
          continue;
        }
      if (p->in_flight)
        c->bytes_in_flight -= p->size;
      if (p->ack_eliciting && s->ae_in_flight)
        s->ae_in_flight--;
      requeue_frames (c, SP_APP, p);
      free_sent_frames (p);
    }
  s->n_sent = j;
  for (i = 0; i < c->n_streams; i++)
    if (c->streams[i]->has_send)
      {
        gq_sstream_rewind (&c->streams[i]->s);
        c->streams[i]->s.max_data
          = stream_initial_send_credit (c, c->streams[i]->id);
      }
  c->data_sent = 0;
  c->blocked_sent_at = 0;
  if (c->ev.early_data_result)
    c->ev.early_data_result (c->ev.user, 0);
}
