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

/* BBRv3 (draft-ietf-ccwg-bbr-07).  See bbr.h.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <math.h>
#include <string.h>

#include "bbr.h"

#define INF UINT64_MAX

#define STARTUP_PACING_GAIN 2.77
#define DRAIN_PACING_GAIN 0.5
#define DEFAULT_CWND_GAIN 2.0
#define PACING_MARGIN_PERCENT 1.0
#define LOSS_THRESH 0.02
#define BETA 0.7
#define HEADROOM 0.15
#define MIN_PIPE_CWND_PACKETS 4
#define STARTUP_FULL_LOSS_COUNT 6
#define EXTRA_ACKED_FILTER_LEN 10
#define MIN_RTT_FILTER_LEN_US UINT64_C (10000000)
#define PROBE_RTT_CWND_GAIN 0.5
#define PROBE_RTT_DURATION_US UINT64_C (200000)
/* The send quantum, in time at the pacing rate.  The draft suggests 1 ms; a
   caller's timer can be that late by itself, and credit not held is rate
   lost.  */
#define QUANTUM_US 2000.0
#define MAX_QUANTUM (64 * 1024)
/* RFC 9002 section 7.2: the floor on the initial window.  */
#define INITIAL_WINDOW_FLOOR 14720u

static uint64_t
umax (uint64_t a, uint64_t b)
{
  return a > b ? a : b;
}

static uint64_t
umin (uint64_t a, uint64_t b)
{
  return a < b ? a : b;
}

static double
dmax (double a, double b)
{
  return a > b ? a : b;
}

static uint64_t
usub (uint64_t a, uint64_t b)
{
  return a > b ? a - b : 0;
}

/* a + b, stopping at the largest value.  */
static uint64_t
uadd (uint64_t a, uint64_t b)
{
  return a > INF - b ? INF : a + b;
}

/* A pseudo-random number (xorshift): only the spread matters.  */
static uint64_t
rnd (bbr *b)
{
  b->random ^= b->random << 13;
  b->random ^= b->random >> 7;
  b->random ^= b->random << 17;
  return b->random;
}

static uint64_t
min_pipe_cwnd (const bbr *b)
{
  return MIN_PIPE_CWND_PACKETS * b->smss;
}

static int
in_probe_bw (const bbr *b)
{
  return b->state == BBR_PROBE_BW_DOWN || b->state == BBR_PROBE_BW_CRUISE
         || b->state == BBR_PROBE_BW_REFILL || b->state == BBR_PROBE_BW_UP;
}

void
bbr_init (bbr *b, uint32_t mss, uint64_t seed)
{
  uint64_t w = 2 * (uint64_t) mss;

  memset (b, 0, sizeof *b);
  if (mss == 0)
    mss = 1;
  if (w < INITIAL_WINDOW_FLOOR)
    w = INITIAL_WINDOW_FLOOR;
  if (w > 10 * (uint64_t) mss)
    w = 10 * (uint64_t) mss;
  b->smss = mss;
  b->initial_cwnd = b->cwnd = b->max_inflight = w;
  b->state = BBR_STARTUP;
  b->pacing_gain = STARTUP_PACING_GAIN;
  b->cwnd_gain = DEFAULT_CWND_GAIN;
  b->bw_shortterm = INFINITY;
  b->inflight_longterm = b->inflight_shortterm = INF;
  b->probe_up_acked_per_inc = INF;
  b->reno_rounds_bound = 63;
  b->probe_rtt_cwnd = INF;
  b->random = seed | 1;
}

/* ---- Round trips ---- */

static void
start_round (bbr *b)
{
  b->next_round_delivered = b->delivered;
}

static void
update_round (bbr *b, const rate_sample *rs)
{
  b->round_start = rs->prior_delivered >= b->next_round_delivered;
  if (b->round_start)
    {
      start_round (b);
      b->round_count++;
      b->rounds_since_probe_up++;
      b->cwnd_limited[1] = b->cwnd_limited[0];
      b->cwnd_limited[0] = 0;
    }
}

static int
is_cwnd_limited (const bbr *b)
{
  return b->cwnd_limited[0] || b->cwnd_limited[1];
}

/* ---- The path model ---- */

static void
update_max_bw (bbr *b, const rate_sample *rs)
{
  update_round (b, rs);
  if (!rs->have_rate)
    return;
  if (rs->delivery_rate > 0 && (rs->delivery_rate >= b->max_bw
                                || !rs->app_limited))
    {
      uint64_t cycle = b->cycle_count;
      unsigned slot = (unsigned) (cycle & 1), i;

      if (b->max_bw_cycle[slot] != cycle)
        {
          b->max_bw_cycle[slot] = cycle;
          b->max_bw_val[slot] = 0;
        }
      b->max_bw_val[slot] = dmax (b->max_bw_val[slot], rs->delivery_rate);
      b->max_bw = 0;
      for (i = 0; i < 2; i++)
        if (b->max_bw_cycle[i] + 1 >= cycle)
          b->max_bw = dmax (b->max_bw, b->max_bw_val[i]);
    }
}

static void
update_ack_aggregation (bbr *b, const rate_sample *rs, uint64_t now)
{
  uint64_t expected, extra, window;

  if (!b->have_ea_start)
    {
      b->extra_acked_interval_start = now;
      b->have_ea_start = 1;
    }
  expected = (uint64_t) (b->bw * (double) usub (now,
                                               b->extra_acked_interval_start));
  if (b->extra_acked_delivered <= expected)
    {
      b->extra_acked_delivered = 0;
      b->extra_acked_interval_start = now;
      expected = 0;
    }
  b->extra_acked_delivered += rs->newly_acked;
  extra = umin (usub (b->extra_acked_delivered, expected), b->cwnd);
  window = b->full_bw_reached ? EXTRA_ACKED_FILTER_LEN : 1;
  while (b->ea_n > 0 && b->ea_bytes[b->ea_n - 1] <= extra)
    b->ea_n--;
  /* Smaller than all that is kept: if there is no room it would only matter
     after they have expired, and costs a little accuracy then.  */
  if (b->ea_n < BBR_EXTRA_ACKED_MAX)
    {
      b->ea_round[b->ea_n] = b->round_count;
      b->ea_bytes[b->ea_n] = extra;
      b->ea_n++;
    }
  while (b->ea_n > 0 && b->ea_round[0] + window <= b->round_count)
    {
      memmove (b->ea_round, b->ea_round + 1,
               (b->ea_n - 1) * sizeof b->ea_round[0]);
      memmove (b->ea_bytes, b->ea_bytes + 1,
               (b->ea_n - 1) * sizeof b->ea_bytes[0]);
      b->ea_n--;
    }
  b->extra_acked = b->ea_n ? b->ea_bytes[0] : 0;
}

static void
reset_congestion_signals (bbr *b)
{
  b->loss_in_round = 0;
  b->loss_events_in_round = 0;
  b->bw_latest = 0;
  b->inflight_latest = 0;
}

static void
reset_short_term_model (bbr *b)
{
  b->bw_shortterm = INFINITY;
  b->inflight_shortterm = INF;
}

static void
update_latest_delivery_signals (bbr *b, const rate_sample *rs)
{
  b->loss_round_start = 0;
  b->bw_latest = dmax (b->bw_latest, rs->have_rate ? rs->delivery_rate : 0);
  b->inflight_latest = umax (b->inflight_latest, rs->delivered);
  if (rs->prior_delivered >= b->loss_round_delivered)
    {
      b->loss_round_delivered = b->delivered;
      b->loss_round_start = 1;
    }
}

static void
advance_latest_delivery_signals (bbr *b, const rate_sample *rs)
{
  if (b->loss_round_start)
    {
      b->bw_latest = rs->have_rate ? rs->delivery_rate : 0;
      b->inflight_latest = rs->delivered;
      b->loss_events_in_round = 0;
    }
}

static int
is_probing_bw (const bbr *b)
{
  return b->state == BBR_STARTUP || b->state == BBR_PROBE_BW_REFILL
         || b->state == BBR_PROBE_BW_UP;
}

static void
adapt_lower_bounds_from_congestion (bbr *b)
{
  if (is_probing_bw (b) || !b->loss_in_round)
    return;
  if (b->bw_shortterm == INFINITY)
    b->bw_shortterm = b->max_bw;
  if (b->inflight_shortterm == INF)
    b->inflight_shortterm = b->cwnd;
  b->bw_shortterm = dmax (b->bw_latest, BETA * b->bw_shortterm);
  b->inflight_shortterm = umax (b->inflight_latest,
                                (uint64_t) (BETA
                                            * (double) b->inflight_shortterm));
}

static void
update_congestion_signals (bbr *b, const rate_sample *rs)
{
  update_max_bw (b, rs);
  if (!b->loss_round_start)
    return;
  adapt_lower_bounds_from_congestion (b);
  b->loss_in_round = 0;
}

static void
note_loss (bbr *b)
{
  if (!b->loss_in_round)
    b->loss_round_delivered = b->delivered;
  b->loss_in_round = 1;
}

static void
bound_bw_for_model (bbr *b)
{
  b->bw = b->max_bw < b->bw_shortterm ? b->max_bw : b->bw_shortterm;
}

static int
is_inflight_too_high (const rate_sample *rs)
{
  return (double) rs->lost > (double) rs->tx_in_flight * LOSS_THRESH;
}

/* ---- Volumes ---- */

static uint64_t
bdp_multiple (const bbr *b, double gain)
{
  if (!b->have_min_rtt)
    return b->initial_cwnd;
  return (uint64_t) (gain * b->bw * (double) b->min_rtt_us);
}

/* The bytes that go out in one send quantum: at the pacing rate for a little
   while, never fewer than two datagrams nor more than 64 KiB.  */
static uint64_t
quantum (double rate, uint64_t smss)
{
  return umax (umin ((uint64_t) (rate * QUANTUM_US), MAX_QUANTUM), 2 * smss);
}

static uint64_t
quantization_budget (const bbr *b, uint64_t inflight)
{
  double rate = b->have_pacing_rate ? b->pacing_rate : 0;
  uint64_t cap = umax (umax (inflight, quantum (rate, b->smss)),
                       min_pipe_cwnd (b));

  return b->state == BBR_PROBE_BW_UP ? cap + 2 * b->smss : cap;
}

static uint64_t
inflight_at (const bbr *b, double gain)
{
  return quantization_budget (b, bdp_multiple (b, gain));
}

static uint64_t
target_inflight (const bbr *b)
{
  return umin (bdp_multiple (b, 1.0), b->cwnd);
}

static uint64_t
inflight_with_headroom (const bbr *b)
{
  uint64_t headroom;

  if (b->inflight_longterm == INF)
    return INF;
  headroom = umax (b->smss, (uint64_t) (HEADROOM
                                        * (double) b->inflight_longterm));
  return umax (usub (b->inflight_longterm, headroom), min_pipe_cwnd (b));
}

/* ---- Startup and Drain ---- */

static void
reset_full_bw (bbr *b)
{
  b->full_bw = 0;
  b->full_bw_count = 0;
  b->full_bw_now = 0;
}

static void
check_full_bw_reached (bbr *b, const rate_sample *rs)
{
  if (b->full_bw_now || !b->round_start || rs->app_limited || !rs->have_rate)
    return;
  if (rs->delivery_rate >= b->full_bw * 1.25)
    {
      reset_full_bw (b);
      b->full_bw = rs->delivery_rate;
      return;
    }
  b->full_bw_count++;
  b->full_bw_now = b->full_bw_count >= 3;
  if (b->full_bw_now)
    b->full_bw_reached = 1;
}

static void
enter_startup (bbr *b)
{
  b->state = BBR_STARTUP;
  b->pacing_gain = STARTUP_PACING_GAIN;
  b->cwnd_gain = DEFAULT_CWND_GAIN;
}

static void
check_startup_high_loss (bbr *b, const rate_sample *rs)
{
  if (b->full_bw_reached || !b->loss_round_start || !b->in_recovery
      || b->loss_events_in_round < STARTUP_FULL_LOSS_COUNT
      || !is_inflight_too_high (rs))
    return;
  b->full_bw_reached = 1;
  b->inflight_longterm = umax (bdp_multiple (b, 1.0), b->inflight_latest);
}

static void
check_startup_done (bbr *b, const rate_sample *rs)
{
  check_startup_high_loss (b, rs);
  if (b->state == BBR_STARTUP && b->full_bw_reached)
    {
      b->state = BBR_DRAIN;
      b->pacing_gain = DRAIN_PACING_GAIN;
      b->cwnd_gain = DEFAULT_CWND_GAIN;
      b->drain_start_round = b->round_count;
    }
}

/* ---- ProbeBW ---- */

static void
pick_probe_wait (bbr *b)
{
  b->rounds_since_probe_up = rnd (b) & 1;
  b->reno_rounds_bound = 62 + (rnd (b) & 1);
  b->bw_probe_wait_us = (2000 + rnd (b) % 1001) * 1000;
}

static void
start_probe_bw_down (bbr *b, uint64_t now)
{
  reset_congestion_signals (b);
  b->probe_up_acked_per_inc = INF;
  pick_probe_wait (b);
  b->cycle_stamp = now;
  b->have_cycle_stamp = 1;
  b->bw_probe_stopping = 1;
  start_round (b);
  b->state = BBR_PROBE_BW_DOWN;
  b->pacing_gain = 0.9;
  b->cwnd_gain = DEFAULT_CWND_GAIN;
}

static void
start_probe_bw_cruise (bbr *b)
{
  b->state = BBR_PROBE_BW_CRUISE;
  b->pacing_gain = 1.0;
  b->cwnd_gain = DEFAULT_CWND_GAIN;
}

static void
start_probe_bw_refill (bbr *b)
{
  reset_short_term_model (b);
  b->bw_probe_up_rounds = 0;
  b->bw_probe_up_acked = 0;
  b->prev_probe_precautionary = 0;
  b->bw_probe_stopping = 0;
  start_round (b);
  b->state = BBR_PROBE_BW_REFILL;
  b->pacing_gain = 1.0;
  b->cwnd_gain = DEFAULT_CWND_GAIN;
}

static void
raise_inflight_longterm_slope (bbr *b)
{
  uint64_t growth = UINT64_C (1) << b->bw_probe_up_rounds;

  if (b->bw_probe_up_rounds < 30)
    b->bw_probe_up_rounds++;
  b->probe_up_acked_per_inc = umax (b->cwnd / growth, b->smss);
}

static void
start_probe_bw_up (bbr *b, const rate_sample *rs)
{
  start_round (b);
  reset_full_bw (b);
  b->full_bw = rs->have_rate ? rs->delivery_rate : 0;
  b->state = BBR_PROBE_BW_UP;
  b->pacing_gain = 1.25;
  b->cwnd_gain = 2.25;
  raise_inflight_longterm_slope (b);
}

static int
is_time_to_probe_bw (bbr *b, uint64_t now)
{
  int elapsed = b->have_cycle_stamp
                && usub (now, b->cycle_stamp) > b->bw_probe_wait_us;
  uint64_t reno_rounds = umin (target_inflight (b) / b->smss,
                               b->reno_rounds_bound);

  if (elapsed || b->rounds_since_probe_up >= reno_rounds)
    {
      start_probe_bw_refill (b);
      return 1;
    }
  return 0;
}

static int
is_time_to_cruise (const bbr *b)
{
  return b->bytes_in_flight <= inflight_with_headroom (b)
         && b->bytes_in_flight <= inflight_at (b, 1.0);
}

static int
is_time_to_go_down (bbr *b, const rate_sample *rs)
{
  if (b->prev_probe_too_high && b->bytes_in_flight >= b->inflight_longterm)
    {
      b->prev_probe_precautionary = 1;
      return 1;
    }
  if (is_cwnd_limited (b) && b->cwnd >= b->inflight_longterm)
    {
      /* It is the bound that limits the rate, not the path.  */
      reset_full_bw (b);
      b->full_bw = rs->have_rate ? rs->delivery_rate : 0;
      return 0;
    }
  return b->full_bw_now;
}

static void
probe_inflight_longterm_upward (bbr *b, const rate_sample *rs)
{
  if (!is_cwnd_limited (b) || b->cwnd < b->inflight_longterm)
    return;
  b->bw_probe_up_acked += rs->newly_acked;
  if (b->bw_probe_up_acked >= b->probe_up_acked_per_inc)
    {
      uint64_t delta = b->bw_probe_up_acked / b->probe_up_acked_per_inc;

      b->bw_probe_up_acked -= delta * b->probe_up_acked_per_inc;
      b->inflight_longterm = uadd (b->inflight_longterm, delta * b->smss);
    }
  if (b->round_start)
    raise_inflight_longterm_slope (b);
}

/* Whether this decided a state transition.  */
static int
adapt_long_term_model (bbr *b, const rate_sample *rs)
{
  if (b->bw_probe_stopping && b->round_start)
    {
      /* The last of the samples from the bandwidth probe.  */
      b->check_probe_loss = 0;
      b->bw_probe_stopping = 0;
      if (in_probe_bw (b) && !rs->app_limited)
        b->cycle_count++;
      if (in_probe_bw (b) && b->prev_probe_precautionary
          && !b->prev_probe_too_high)
        {
          start_probe_bw_refill (b);
          return 1;
        }
    }
  if (!is_inflight_too_high (rs) && b->inflight_longterm != INF)
    {
      b->inflight_longterm = umax (b->inflight_longterm, rs->tx_in_flight);
      if (b->state == BBR_PROBE_BW_UP)
        probe_inflight_longterm_upward (b, rs);
    }
  return 0;
}

static void
update_probe_bw_cycle_phase (bbr *b, const rate_sample *rs, uint64_t now)
{
  if (!b->full_bw_reached || adapt_long_term_model (b, rs))
    return;
  switch (b->state)
    {
    case BBR_PROBE_BW_DOWN:
      if (!is_time_to_probe_bw (b, now) && is_time_to_cruise (b))
        start_probe_bw_cruise (b);
      break;
    case BBR_PROBE_BW_CRUISE:
      is_time_to_probe_bw (b, now);
      break;
    case BBR_PROBE_BW_REFILL:
      if (b->round_start)
        {
          b->check_probe_loss = 1;
          start_probe_bw_up (b, rs);
        }
      break;
    case BBR_PROBE_BW_UP:
      if (is_time_to_go_down (b, rs))
        {
          b->prev_probe_too_high = 0;
          start_probe_bw_down (b, now);
        }
      break;
    default:
      break;
    }
}

static void
check_drain_done (bbr *b, uint64_t now)
{
  if (b->state == BBR_DRAIN
      && (b->bytes_in_flight <= inflight_at (b, 1.0)
          || b->round_count > b->drain_start_round + 3))
    start_probe_bw_down (b, now);
}

/* A probe for bandwidth lost too much: TX_IN_FLIGHT is how much was in flight
   when the losses crossed the threshold.  */
static void
handle_inflight_too_high (bbr *b, uint64_t tx_in_flight, int app_limited,
                          uint64_t now)
{
  b->prev_probe_too_high = 1;
  b->check_probe_loss = 0;
  if (!app_limited)
    b->inflight_longterm = umax (tx_in_flight,
                                 (uint64_t) ((double) target_inflight (b)
                                             * BETA));
  if (b->state == BBR_PROBE_BW_UP)
    start_probe_bw_down (b, now);
}

/* ---- ProbeRTT ---- */

static void
save_cwnd (bbr *b)
{
  b->prior_cwnd = !b->in_recovery && b->state != BBR_PROBE_RTT
                  ? b->cwnd : umax (b->prior_cwnd, b->cwnd);
}

static void
restore_cwnd (bbr *b)
{
  b->cwnd = umax (b->cwnd, b->prior_cwnd);
}

static void
update_min_rtt (bbr *b, const rate_sample *rs, uint64_t now)
{
  b->min_rtt_expired = b->have_min_rtt
                       && usub (now, b->min_rtt_stamp) > MIN_RTT_FILTER_LEN_US;
  if (b->min_rtt_expired)
    b->probe_rtt_cwnd = bdp_multiple (b, PROBE_RTT_CWND_GAIN);
  if (rs->rtt_us > 0
      && (b->min_rtt_expired || !b->have_min_rtt
          || rs->rtt_us < b->min_rtt_us))
    {
      b->min_rtt_us = rs->rtt_us;
      b->min_rtt_stamp = now;
      b->have_min_rtt = 1;
    }
}

static uint64_t
probe_rtt_cwnd_now (const bbr *b)
{
  return umax (umin (bdp_multiple (b, PROBE_RTT_CWND_GAIN), b->probe_rtt_cwnd),
               min_pipe_cwnd (b));
}

static void
exit_probe_rtt (bbr *b, uint64_t now)
{
  reset_short_term_model (b);
  if (b->full_bw_reached)
    {
      start_probe_bw_down (b, now);
      start_probe_bw_cruise (b);
    }
  else
    enter_startup (b);
}

static void
check_probe_rtt_done (bbr *b, uint64_t now)
{
  if (b->have_probe_rtt_done && now > b->probe_rtt_done_stamp)
    {
      b->min_rtt_stamp = now;
      restore_cwnd (b);
      exit_probe_rtt (b, now);
    }
}

static void
handle_probe_rtt (bbr *b, uint64_t now)
{
  if (!b->have_probe_rtt_done)
    {
      if (b->bytes_in_flight <= probe_rtt_cwnd_now (b))
        {
          b->probe_rtt_done_stamp = now + PROBE_RTT_DURATION_US;
          b->have_probe_rtt_done = 1;
          b->probe_rtt_round_done = 0;
          start_round (b);
        }
    }
  else
    {
      b->probe_rtt_round_done |= b->round_start;
      if (b->probe_rtt_round_done)
        check_probe_rtt_done (b, now);
    }
}

static void
check_probe_rtt (bbr *b, const rate_sample *rs, uint64_t now)
{
  if (b->state != BBR_PROBE_RTT && b->min_rtt_expired && !b->idle_restart)
    {
      save_cwnd (b);
      b->state = BBR_PROBE_RTT;
      b->pacing_gain = 1.0;
      b->cwnd_gain = PROBE_RTT_CWND_GAIN;
      b->have_probe_rtt_done = 0;
      b->bw_probe_stopping = 1;
      start_round (b);
    }
  if (b->state == BBR_PROBE_RTT)
    handle_probe_rtt (b, now);
  if (rs->delivered > 0)
    b->idle_restart = 0;
}

/* ---- Control parameters ---- */

static double
init_pacing_rate (const bbr *b, uint64_t rtt_us)
{
  return STARTUP_PACING_GAIN * (double) b->initial_cwnd
         / (double) umax (rtt_us, 1000);
}

static void
set_pacing_rate_with_gain (bbr *b, double gain)
{
  double rate = gain * b->bw * (100.0 - PACING_MARGIN_PERCENT) / 100.0;

  if (rate > 0 && (b->full_bw_reached || !b->have_pacing_rate
                   || rate > b->pacing_rate))
    {
      b->pacing_rate = rate;
      b->have_pacing_rate = 1;
    }
}

static void
bound_cwnd_for_model (bbr *b)
{
  uint64_t cap = INF;

  if (in_probe_bw (b) && b->state != BBR_PROBE_BW_CRUISE)
    cap = b->inflight_longterm;
  else if (b->state == BBR_PROBE_RTT || b->state == BBR_PROBE_BW_CRUISE)
    cap = inflight_with_headroom (b);
  cap = umax (umin (cap, b->inflight_shortterm), min_pipe_cwnd (b));
  b->cwnd = umin (b->cwnd, cap);
}

static void
set_cwnd (bbr *b, const rate_sample *rs)
{
  uint64_t cap = uadd (bdp_multiple (b, b->cwnd_gain), b->extra_acked);

  b->max_inflight = quantization_budget (b, cap);
  if (b->full_bw_reached)
    b->cwnd = umin (uadd (b->cwnd, rs->newly_acked), b->max_inflight);
  else if (b->cwnd < b->max_inflight || b->delivered < b->initial_cwnd)
    b->cwnd = uadd (b->cwnd, rs->newly_acked);
  b->cwnd = umax (b->cwnd, min_pipe_cwnd (b));
  if (b->state == BBR_PROBE_RTT)
    b->cwnd = umin (b->cwnd, probe_rtt_cwnd_now (b));
  bound_cwnd_for_model (b);
}

/* ---- The events ---- */

void
bbr_on_sent (bbr *b, uint64_t now_us, uint32_t size,
             uint64_t in_flight_before, int app_limited)
{
  /* Restarting from idle: pace at the estimated rate, neither probing nor
     slowing.  */
  if (in_flight_before == 0 && app_limited)
    {
      b->idle_restart = 1;
      b->extra_acked_interval_start = now_us;
      b->have_ea_start = 1;
      if (in_probe_bw (b))
        set_pacing_rate_with_gain (b, 1.0);
      else if (b->state == BBR_PROBE_RTT)
        check_probe_rtt_done (b, now_us);
    }
  b->bytes_in_flight = in_flight_before + size;
  if (b->bytes_in_flight + b->smss > b->cwnd)
    b->cwnd_limited[0] = 1;
}

void
bbr_on_acked (bbr *b, uint64_t sent_us)
{
  if (b->in_recovery && sent_us > b->recovery_start)
    {
      b->in_recovery = 0;
      restore_cwnd (b);
    }
}

void
bbr_on_rate_sample (bbr *b, const rate_sample *rs, uint64_t now_us,
                    uint64_t in_flight)
{
  b->bytes_in_flight = in_flight;
  b->delivered += rs->newly_acked;
  if (!b->have_pacing_rate)
    {
      b->pacing_rate = init_pacing_rate (b, rs->rtt_us);
      b->have_pacing_rate = 1;
    }
  update_latest_delivery_signals (b, rs);
  update_congestion_signals (b, rs);
  update_ack_aggregation (b, rs, now_us);
  check_full_bw_reached (b, rs);
  check_startup_done (b, rs);
  check_drain_done (b, now_us);
  update_probe_bw_cycle_phase (b, rs, now_us);
  update_min_rtt (b, rs, now_us);
  check_probe_rtt (b, rs, now_us);
  advance_latest_delivery_signals (b, rs);
  bound_bw_for_model (b);
  set_pacing_rate_with_gain (b, b->pacing_gain);
  set_cwnd (b, rs);
}

void
bbr_on_lost (bbr *b, uint32_t size, const tx_state *tx, uint64_t now_us,
             uint64_t in_flight)
{
  uint64_t lost;

  b->bytes_in_flight = in_flight;
  b->lost += size;
  note_loss (b);
  b->loss_events_in_round++;
  if (!b->check_probe_loss)
    return;
  lost = usub (b->lost, tx->lost);
  if ((double) lost > (double) tx->in_flight * LOSS_THRESH)
    {
      /* How far into this packet the losses crossed the threshold.  */
      double before = (double) usub (tx->in_flight, size);
      double lost_before = (double) usub (lost, size);
      double prefix = (LOSS_THRESH * before - lost_before)
                      / (1.0 - LOSS_THRESH);

      handle_inflight_too_high (b, (uint64_t) (before + dmax (prefix, 0)),
                                tx->app_limited, now_us);
    }
}

int
bbr_on_congestion_event (bbr *b, uint64_t sent_us, uint64_t now_us)
{
  /* One recovery episode covers all that was in flight when it began.  */
  if (b->in_recovery && sent_us <= b->recovery_start)
    return 0;
  save_cwnd (b);
  b->in_recovery = 1;
  b->recovery_start = now_us;
  return 1;
}

void
bbr_on_ecn_ce (bbr *b)
{
  note_loss (b);
}

void
bbr_on_persistent (bbr *b, uint64_t in_flight)
{
  b->bytes_in_flight = in_flight;
  save_cwnd (b);
  b->cwnd = in_flight + b->smss;
}

void
bbr_set_mss (bbr *b, uint32_t mss)
{
  b->smss = mss ? mss : 1;
  b->cwnd = umax (b->cwnd, min_pipe_cwnd (b));
}

double
bbr_pacing_rate (const bbr *b, uint64_t srtt_us)
{
  double r = b->have_pacing_rate ? b->pacing_rate
                                 : init_pacing_rate (b, srtt_us);

  return dmax (r, 1e-6);
}

int
bbr_wants_app_limited (const bbr *b)
{
  return b->state == BBR_PROBE_RTT;
}
