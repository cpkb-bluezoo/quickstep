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

/* Delivery rate sampling.  See rate.h.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <string.h>

#include "rate.h"

static uint64_t
since (uint64_t later, uint64_t earlier)
{
  return later > earlier ? later - earlier : 0;
}

void
drate_init (drate *d)
{
  memset (d, 0, sizeof *d);
}

tx_state
drate_on_sent (drate *d, uint64_t now_us, uint64_t bytes, uint64_t in_flight)
{
  tx_state tx;

  /* From idle, the intervals start afresh.  */
  if (in_flight == 0 || !d->started)
    {
      d->started = 1;
      d->first_sent_time = now_us;
      d->delivered_time = now_us;
    }
  tx.delivered = d->delivered;
  tx.delivered_time = d->delivered_time;
  tx.first_sent_time = d->first_sent_time;
  tx.app_limited = d->app_limited_until > 0;
  tx.in_flight = in_flight + bytes;
  tx.lost = d->lost;
  return tx;
}

void
drate_on_app_limited (drate *d, uint64_t in_flight)
{
  d->app_limited_until = d->delivered + in_flight;
  if (d->app_limited_until == 0)
    d->app_limited_until = 1;
}

int
drate_is_app_limited (const drate *d)
{
  return d->app_limited_until > 0;
}

void
drate_on_lost (drate *d, uint64_t bytes)
{
  d->lost += bytes;
}

void
drate_on_acked (drate *d, rate_batch *b, const tx_state *tx,
                uint64_t time_sent_us, uint64_t bytes, uint64_t now_us)
{
  int newer;

  d->delivered += bytes;
  d->delivered_time = now_us;
  b->bytes += bytes;
  b->at = now_us;
  /* The newest: the latest delivered count when it left, and then the latest
     send time.  */
  newer = !b->have || tx->delivered > b->tx.delivered
          || (tx->delivered == b->tx.delivered
              && time_sent_us >= b->time_sent);
  if (newer)
    {
      b->have = 1;
      b->tx = *tx;
      b->time_sent = time_sent_us;
    }
}

int
drate_sample (drate *d, rate_batch *b, uint64_t min_rtt_us,
              uint64_t in_flight, rate_sample *rs)
{
  uint64_t send_elapsed, ack_elapsed, interval;

  if (d->delivered > d->app_limited_until)
    d->app_limited_until = 0;
  if (!b->have)
    {
      memset (b, 0, sizeof *b);
      return 0;
    }
  /* A late acknowledgement of an old packet does not move this back.  */
  if (b->time_sent > d->first_sent_time)
    d->first_sent_time = b->time_sent;
  send_elapsed = since (b->time_sent, b->tx.first_sent_time);
  ack_elapsed = since (d->delivered_time, b->tx.delivered_time);
  interval = send_elapsed > ack_elapsed ? send_elapsed : ack_elapsed;
  memset (rs, 0, sizeof *rs);
  rs->delivered = d->delivered - b->tx.delivered;
  rs->interval_us = interval;
  rs->have_rate = interval >= min_rtt_us && interval > 0;
  if (rs->have_rate)
    rs->delivery_rate = (double) rs->delivered / (double) interval;
  rs->prior_delivered = b->tx.delivered;
  rs->app_limited = b->tx.app_limited;
  rs->tx_in_flight = b->tx.in_flight;
  rs->lost = d->lost - b->tx.lost;
  rs->newly_acked = b->bytes;
  rs->in_flight = in_flight;
  rs->rtt_us = since (b->at, b->time_sent);
  memset (b, 0, sizeof *b);
  return 1;
}
