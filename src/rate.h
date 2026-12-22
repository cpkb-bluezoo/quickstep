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

/* Delivery rate sampling (draft-ietf-ccwg-bbr section 4.1, from
   draft-cheng-iccrg-delivery-rate-estimation): each packet records how much
   had been delivered when it left, and its acknowledgement says how much has
   been delivered since, and over how long.  Apart from the connection, like
   cc.h: it takes the time, in microseconds from any origin, and the bytes in
   flight as arguments.  Rates are in bytes per microsecond.  */

#ifndef QUICKSTEP_RATE_H
#define QUICKSTEP_RATE_H

#include <stdint.h>

/* What the sender's delivery record was when a packet left.  */
typedef struct tx_state
{
  uint64_t delivered;		/* Bytes delivered on the path by then.  */
  uint64_t delivered_time;	/* When that count was last advanced.  */
  uint64_t first_sent_time;	/* Send time of the first packet of the flight
				   being delivered then.  */
  uint64_t in_flight;		/* Bytes in flight once this packet was, itself
				   included.  */
  uint64_t lost;		/* Bytes declared lost on the path by then.  */
  uint8_t app_limited;		/* Sent while the application, not the path,
				   was limiting.  */
} tx_state;

/* What one acknowledgement says about the path.  */
typedef struct rate_sample
{
  double delivery_rate;		/* Meaningful if HAVE_RATE.  */
  uint8_t have_rate;		/* The interval is not shorter than the path
				   allows, so it says something.  */
  uint8_t app_limited;		/* The rate may be low for want of data.  */
  uint64_t delivered;		/* Bytes delivered over the interval.  */
  uint64_t interval_us;		/* The longer of the time the data took to send
				   and to be acknowledged.  */
  uint64_t prior_delivered;	/* The delivered count when the newest
				   acknowledged packet left.  */
  uint64_t tx_in_flight;	/* Bytes in flight when it left.  */
  uint64_t lost;		/* Bytes lost since it left.  */
  uint64_t newly_acked;		/* Bytes this acknowledgement newly delivered.  */
  uint64_t in_flight;		/* Bytes in flight now.  */
  uint64_t rtt_us;		/* The round trip of the newest acknowledged
				   packet, delays included.  */
} rate_sample;

/* The newest of the packets one ACK frame covers, and what they came to.  */
typedef struct rate_batch
{
  uint8_t have;
  tx_state tx;
  uint64_t time_sent;
  uint64_t bytes;
  uint64_t at;			/* When the frame arrived.  */
} rate_batch;

/* The delivery record of one path.  */
typedef struct drate
{
  uint64_t delivered, delivered_time, first_sent_time;
  uint64_t app_limited_until;	/* Packets sent before DELIVERED passes this
				   are application-limited.  0: none.  */
  uint64_t lost;
  uint8_t started;
} drate;

void drate_init (drate *d);

/* A packet of BYTES leaves at NOW_US, with IN_FLIGHT bytes ahead of it.
   Returns what to keep with it.  */
tx_state drate_on_sent (drate *d, uint64_t now_us, uint64_t bytes,
                        uint64_t in_flight);

/* There is nothing more to send: what is in flight, and what follows until it
   is delivered, does not show what the path can carry.  */
void drate_on_app_limited (drate *d, uint64_t in_flight);

/* Whether what is sent now counts as application-limited.  */
int drate_is_app_limited (const drate *d);

/* BYTES were declared lost.  */
void drate_on_lost (drate *d, uint64_t bytes);

/* A packet sent at TIME_SENT_US, recorded as *TX, and BYTES long, was
   acknowledged at NOW_US.  */
void drate_on_acked (drate *d, rate_batch *b, const tx_state *tx,
                     uint64_t time_sent_us, uint64_t bytes, uint64_t now_us);

/* The sample the packets of the frame give; 0 if it covered none.  An interval
   shorter than MIN_RTT_US cannot be a true one.  Starts a new batch.  */
int drate_sample (drate *d, rate_batch *b, uint64_t min_rtt_us,
                  uint64_t in_flight, rate_sample *rs);

#endif /* QUICKSTEP_RATE_H */
