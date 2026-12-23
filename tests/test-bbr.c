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

/* The BBRv3 controller (src/bbr.c) on its own, driven by rate samples made
   by hand: a path of 1 byte a microsecond (1 MB/s) and 40 ms, so a
   bandwidth-delay product of 40000 bytes, with datagrams of 1200 bytes.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include "bbr.h"

#include "tst-util.h"

#define MSS 1200u
#define RTT 40000u
#define BDP 40000u
#define MS 1000u

/* A sample of a full round trip at the path's rate.  */
static rate_sample
sample (uint64_t prior_delivered, uint64_t newly_acked, uint64_t rtt)
{
  rate_sample rs;

  memset (&rs, 0, sizeof rs);
  rs.have_rate = 1;
  rs.delivery_rate = 1.0;
  rs.delivered = BDP;
  rs.interval_us = RTT;
  rs.prior_delivered = prior_delivered;
  rs.tx_in_flight = BDP;
  rs.newly_acked = newly_acked;
  rs.in_flight = BDP;
  rs.rtt_us = rtt;
  return rs;
}

/* One round trip: a window goes out and its acknowledgement comes back at
   NOW.  */
static void
round_trip (bbr *b, uint64_t now, uint64_t rtt)
{
  rate_sample rs = sample (b->delivered, BDP, rtt);

  bbr_on_sent (b, now - rtt, BDP, 0, 0);
  bbr_on_acked (b, now - rtt);
  bbr_on_rate_sample (b, &rs, now, 0);
}

static int
probing (const bbr *b)
{
  return b->state == BBR_PROBE_BW_DOWN || b->state == BBR_PROBE_BW_CRUISE
         || b->state == BBR_PROBE_BW_REFILL || b->state == BBR_PROBE_BW_UP;
}

/* A controller that has seen enough flat round trips to leave Startup.  */
static uint64_t
settle (bbr *b, uint64_t seed)
{
  uint64_t now = 0;
  unsigned i;

  bbr_init (b, MSS, seed);
  for (i = 0; i < 12; i++)
    {
      now += RTT;
      round_trip (b, now, RTT);
    }
  return now;
}

static void
test_initial (void)
{
  bbr b;

  bbr_init (&b, MSS, 1);
  CHECK_EQ (b.state, BBR_STARTUP);
  CHECK_EQ (b.cwnd, 12000);
  CHECK (!b.full_bw_reached);
  /* Before a sample, the rate is the initial window at the gain, over the
     round trip it is told of.  */
  CHECK (bbr_pacing_rate (&b, 100000) > 2.77 * 12000 / 100000 * 0.99);
  CHECK (bbr_pacing_rate (&b, 100000) < 2.77 * 12000 / 100000 * 1.01);
}

/* A path that gives the same rate for three rounds has no more to give: out
   of Startup, through Drain, into ProbeBW.  The model has its bandwidth and
   its round trip.  */
static void
test_leaves_startup (void)
{
  bbr b;
  uint64_t now = settle (&b, 7);

  CHECK (b.full_bw_reached);
  CHECK (probing (&b));
  CHECK_EQ (b.min_rtt_us, RTT);
  CHECK (b.max_bw > 0.99 && b.max_bw < 1.01);
  /* A window of two bandwidth-delay products at most, plus what ack
     aggregation allows (a window acknowledged at once here, so all of it).  */
  CHECK_EQ (b.extra_acked, BDP);
  CHECK (b.cwnd <= 2 * BDP + b.extra_acked + 4 * MSS);
  CHECK (b.cwnd >= BDP);
  CHECK (bbr_pacing_rate (&b, RTT) > 0.85 && bbr_pacing_rate (&b, RTT) < 1.3);
  (void) now;
}

/* In Startup the window grows by what is acknowledged, as in slow start.  */
static void
test_startup_grows (void)
{
  bbr b;
  rate_sample rs;
  uint64_t before;

  bbr_init (&b, MSS, 1);
  before = b.cwnd;
  bbr_on_sent (&b, 0, 6000, 0, 0);
  rs = sample (0, 6000, RTT);
  rs.delivered = 6000;
  rs.tx_in_flight = 6000;
  bbr_on_rate_sample (&b, &rs, RTT, 0);
  CHECK_EQ (b.state, BBR_STARTUP);
  CHECK_EQ (b.cwnd, before + 6000);
}

/* A loss is no reason to cut the window in itself: the model decides.  The
   episode ends when something sent after it began is acknowledged.  */
static void
test_loss_does_not_cut (void)
{
  bbr b;
  tx_state tx;
  uint64_t now = settle (&b, 7), window = b.cwnd;

  memset (&tx, 0, sizeof tx);
  tx.in_flight = BDP;
  bbr_on_sent (&b, now, MSS, 0, 0);
  bbr_on_lost (&b, MSS, &tx, now, 0);
  CHECK (bbr_on_congestion_event (&b, now, now));
  CHECK_EQ (b.cwnd, window);
  CHECK (b.in_recovery);
  /* The same episode.  */
  CHECK (!bbr_on_congestion_event (&b, now, now + 1));
  bbr_on_acked (&b, now + 1);
  CHECK (!b.in_recovery);
}

static void
test_persistent (void)
{
  bbr b;

  settle (&b, 7);
  bbr_on_persistent (&b, 5000);
  CHECK_EQ (b.cwnd, 5000 + MSS);
}

/* The draft says nothing of ECN: a round with new CE marks lowers the
   short-term bounds as a lossy round does.  */
static void
test_ce_lowers_short_term (void)
{
  bbr b;
  uint64_t now = settle (&b, 7), window = b.cwnd;
  rate_sample rs;

  CHECK_EQ (b.inflight_shortterm, UINT64_MAX);
  bbr_on_ecn_ce (&b);
  /* The round ends with the acknowledgement of what was sent since.  */
  now += 600 * MS;
  rs = sample (b.delivered, MSS, RTT);
  bbr_on_rate_sample (&b, &rs, now, BDP);
  CHECK (b.inflight_shortterm < window);
  CHECK (b.bw_shortterm <= b.max_bw);
  /* No probe lost too much: the long-term bound is untouched.  */
  CHECK_EQ (b.inflight_longterm, UINT64_MAX);
}

/* ProbeBW takes its turns: down, cruise, a refill, a probe up that ends in
   down again.  Left alone for long enough it gets to the probe up.  */
static void
test_probe_cycle (void)
{
  bbr b;
  uint64_t now = settle (&b, 7);
  int saw[7] = { 0 };
  unsigned i;

  for (i = 0; i < 600; i++)
    {
      now += RTT;
      round_trip (&b, now, RTT);
      saw[b.state] = 1;
    }
  CHECK (saw[BBR_PROBE_BW_DOWN]);
  CHECK (saw[BBR_PROBE_BW_CRUISE]);
  CHECK (saw[BBR_PROBE_BW_REFILL]);
  CHECK (saw[BBR_PROBE_BW_UP]);
}

/* A probe that loses more than 2% of what was in flight has found the
   limit: the bound is set, and the probe ends.  */
static void
test_probe_loss_sets_bound (void)
{
  bbr b;
  uint64_t now = settle (&b, 7);
  tx_state tx;
  unsigned i;

  for (i = 0; i < 2000 && b.state != BBR_PROBE_BW_UP; i++)
    {
      now += RTT;
      round_trip (&b, now, RTT);
    }
  CHECK_EQ (b.state, BBR_PROBE_BW_UP);
  CHECK (b.check_probe_loss);
  CHECK_EQ (b.inflight_longterm, UINT64_MAX);
  memset (&tx, 0, sizeof tx);
  tx.in_flight = BDP;
  bbr_on_lost (&b, 5000, &tx, now, BDP);
  CHECK (b.inflight_longterm != UINT64_MAX);
  CHECK (b.inflight_longterm >= 20000);
  CHECK_EQ (b.state, BBR_PROBE_BW_DOWN);
  CHECK (b.prev_probe_too_high);
}

/* Ten seconds without a lower round trip time, and the controller drains the
   queue it may have made to see the real one: ProbeRTT, with a small window,
   for 200 ms and a round trip, and then back with the window it had.  */
static void
test_probe_rtt (void)
{
  bbr b;
  uint64_t now = settle (&b, 7), window = b.cwnd, entered = 0;
  unsigned i;
  int saw = 0;

  for (i = 0; i < 400; i++)
    {
      now += RTT;
      /* The round trip is a little longer than the minimum, so that the
         minimum is not renewed.  */
      round_trip (&b, now, RTT + 2 * MS);
      if (b.state == BBR_PROBE_RTT)
        {
          if (!saw)
            entered = now;
          saw = 1;
          CHECK (b.cwnd <= (BDP / 2 > 4 * MSS ? BDP / 2 : 4 * MSS) + 1);
        }
      else if (saw)
        break;
    }
  CHECK (saw);
  CHECK (entered >= 10000000);
  CHECK (b.state != BBR_PROBE_RTT);
  CHECK (probing (&b));
  CHECK (now - entered >= 200 * MS);
  CHECK (now - entered < 600 * MS);
  CHECK (b.cwnd >= window / 2);
}

/* The datagram size changed: the floor on the window follows.  */
static void
test_mss_change (void)
{
  bbr b;

  bbr_init (&b, MSS, 1);
  bbr_set_mss (&b, 1452);
  CHECK (b.cwnd >= 4 * 1452);
}

/* An idle sender that starts again is not probing or slowing.  */
static void
test_idle_restart (void)
{
  bbr b;
  uint64_t now = settle (&b, 7);

  while (!probing (&b))
    {
      now += RTT;
      round_trip (&b, now, RTT);
    }
  bbr_on_sent (&b, now + 5000 * MS, MSS, 0, 1);
  CHECK (b.idle_restart);
  CHECK (b.pacing_rate > 0);
}

int
main (void)
{
  tst_start ();
  test_initial ();
  test_leaves_startup ();
  test_startup_grows ();
  test_loss_does_not_cut ();
  test_persistent ();
  test_ce_lowers_short_term ();
  test_probe_cycle ();
  test_probe_loss_sets_bound ();
  test_probe_rtt ();
  test_mss_change ();
  test_idle_restart ();
  TST_DONE ();
}
