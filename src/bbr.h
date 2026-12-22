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

/* BBRv3 as described by draft-ietf-ccwg-bbr-07 (Experimental), on its own
   like cc.h: it takes the time in microseconds from any origin and the bytes
   in flight as arguments, and knows nothing of packets.  Names follow the
   draft's pseudocode so that the two can be read side by side.  cc.c wraps
   it as one of the congestion controllers of a connection.

   Two departures from the draft:

   - It gives no response to ECN.  Here a round trip that sees new CE marks
     lowers the short-term bounds as a lossy round does, and does nothing
     else.
   - Loss recovery here never finds that a loss was spurious, so the state the
     draft saves in order to undo its response to one is not kept.

   Rates are in bytes per microsecond.  */

#ifndef QUICKSTEP_BBR_H
#define QUICKSTEP_BBR_H

#include <stdint.h>

#include "rate.h"

typedef enum bbr_state
{
  BBR_STARTUP,
  BBR_DRAIN,
  BBR_PROBE_BW_DOWN,
  BBR_PROBE_BW_CRUISE,
  BBR_PROBE_BW_REFILL,
  BBR_PROBE_BW_UP,
  BBR_PROBE_RTT
} bbr_state;

/* The most the filter of aggregated acknowledgements keeps.  */
#define BBR_EXTRA_ACKED_MAX 64

typedef struct bbr
{
  /* The connection state the draft calls C.  */
  uint64_t smss, initial_cwnd, cwnd, bytes_in_flight, delivered, lost;
  double pacing_rate;
  uint8_t have_pacing_rate;
  uint8_t cwnd_limited[2];	/* The window was used in full in this round
				   trip, or the last.  */

  bbr_state state;
  double pacing_gain, cwnd_gain;

  uint64_t round_count;
  uint8_t round_start;
  uint64_t next_round_delivered;
  uint8_t idle_restart;
  uint64_t drain_start_round;

  /* max_bw over this ProbeBW cycle and the last.  */
  uint64_t max_bw_cycle[2];
  double max_bw_val[2];
  uint64_t cycle_count;
  double max_bw, bw_shortterm, bw;
  uint64_t min_rtt_us, min_rtt_stamp;
  uint8_t have_min_rtt, min_rtt_expired;
  uint64_t extra_acked;
  /* Decreasing (round, bytes), the front being the windowed maximum.  */
  uint64_t ea_round[BBR_EXTRA_ACKED_MAX], ea_bytes[BBR_EXTRA_ACKED_MAX];
  unsigned ea_n;
  uint64_t extra_acked_interval_start;
  uint8_t have_ea_start;
  uint64_t extra_acked_delivered;
  uint64_t max_inflight, inflight_longterm, inflight_shortterm;

  double bw_latest;
  uint64_t inflight_latest;
  uint64_t loss_round_delivered;
  uint8_t loss_round_start, loss_in_round;
  unsigned loss_events_in_round;
  uint64_t recovery_start;	/* When the current loss recovery episode
				   began.  */
  uint8_t in_recovery;
  uint64_t prior_cwnd;

  uint8_t full_bw_reached, full_bw_now;
  double full_bw;
  unsigned full_bw_count;

  uint8_t bw_probe_stopping, check_probe_loss;
  uint64_t bw_probe_up_acked, probe_up_acked_per_inc;
  unsigned bw_probe_up_rounds;
  uint64_t rounds_since_probe_up, reno_rounds_bound;
  uint64_t bw_probe_wait_us, cycle_stamp;
  uint8_t have_cycle_stamp;
  uint8_t prev_probe_too_high, prev_probe_precautionary;

  uint64_t probe_rtt_done_stamp;
  uint8_t have_probe_rtt_done, probe_rtt_round_done;
  uint64_t probe_rtt_cwnd;

  uint64_t random;
} bbr;

/* A controller for a new path, its probe timing drawn from SEED.  */
void bbr_init (bbr *b, uint32_t mss, uint64_t seed);

/* A packet of SIZE bytes leaves at NOW_US with IN_FLIGHT_BEFORE bytes ahead
   of it.  APP_LIMITED: the sender had nothing more to send.  */
void bbr_on_sent (bbr *b, uint64_t now_us, uint32_t size,
                  uint64_t in_flight_before, int app_limited);

/* A packet sent at SENT_US was acknowledged.  */
void bbr_on_acked (bbr *b, uint64_t sent_us);

/* What one acknowledgement says about the path; IN_FLIGHT is what is left.  */
void bbr_on_rate_sample (bbr *b, const rate_sample *rs, uint64_t now_us,
                         uint64_t in_flight);

/* A packet of SIZE bytes recorded as *TX was declared lost, leaving
   IN_FLIGHT bytes.  */
void bbr_on_lost (bbr *b, uint32_t size, const tx_state *tx, uint64_t now_us,
                  uint64_t in_flight);

/* A loss, or a CE mark, of a packet sent at SENT_US.  Returns 1 if that
   began a new recovery episode.  */
int bbr_on_congestion_event (bbr *b, uint64_t sent_us, uint64_t now_us);

/* The draft's response to a retransmission timeout.  */
void bbr_on_persistent (bbr *b, uint64_t in_flight);

/* New CE marks count as a lossy round for the short-term bounds.  */
void bbr_on_ecn_ce (bbr *b);

void bbr_set_mss (bbr *b, uint32_t mss);

/* The pacing rate; SRTT_US is what to guess one from before there is a
   sample.  */
double bbr_pacing_rate (const bbr *b, uint64_t srtt_us);

/* Low rate samples taken while draining say nothing of the path.  */
int bbr_wants_app_limited (const bbr *b);

#endif /* QUICKSTEP_BBR_H */
