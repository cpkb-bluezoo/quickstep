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

/* Delivery rate sampling (src/rate.c) on its own.  Packets are 1000 bytes,
   the round trip 100 milliseconds, and times are in microseconds.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include "rate.h"

#include "tst-util.h"

#define RTT 100000u
#define MS 1000u

typedef struct sent
{
  tx_state tx;
  uint64_t at;
} sent;

static sent
send_one (drate *d, uint64_t at, uint64_t *in_flight)
{
  sent s;

  s.tx = drate_on_sent (d, at, 1000, *in_flight);
  s.at = at;
  *in_flight += 1000;
  return s;
}

static rate_sample
ack (drate *d, const sent *packets, size_t n, uint64_t at,
     uint64_t *in_flight)
{
  rate_batch b;
  rate_sample rs;
  size_t i;

  memset (&b, 0, sizeof b);
  for (i = 0; i < n; i++)
    {
      drate_on_acked (d, &b, &packets[i].tx, packets[i].at, 1000, at);
      *in_flight -= 1000;
    }
  CHECK (drate_sample (d, &b, RTT, *in_flight, &rs));
  return rs;
}

/* A flight a round trip long, sent and delivered at a steady rate, gives
   that rate.  */
static void
test_steady_flow (void)
{
  drate d;
  uint64_t in_flight = 0;
  sent all[64];
  size_t n = 0;
  rate_sample last;
  unsigned i;

  drate_init (&d);
  /* A packet every 10 ms, each acknowledged 100 ms later.  */
  for (i = 0; i < 10; i++)
    all[n++] = send_one (&d, 10 * MS * i, &in_flight);
  for (i = 0; i < 30; i++)
    {
      uint64_t now = RTT + 10 * MS * i;

      all[n++] = send_one (&d, now, &in_flight);
      last = ack (&d, &all[i], 1, now, &in_flight);
    }
  CHECK (last.have_rate);
  /* 1000 bytes every 10 ms: 0.1 byte per microsecond.  */
  CHECK (last.delivery_rate > 0.099 && last.delivery_rate < 0.101);
  CHECK (!last.app_limited);
  CHECK_EQ (last.newly_acked, 1000);
}

/* Samples from packets sent after the data ran out are marked, until all that
   was in flight then is delivered.  */
static void
test_app_limited (void)
{
  drate d;
  uint64_t in_flight = 0;
  sent first, second, third;

  drate_init (&d);
  first = send_one (&d, 0, &in_flight);
  drate_on_app_limited (&d, in_flight);
  CHECK (drate_is_app_limited (&d));
  second = send_one (&d, 50 * MS, &in_flight);
  CHECK (!ack (&d, &first, 1, 100 * MS, &in_flight).app_limited);
  CHECK (ack (&d, &second, 1, 150 * MS, &in_flight).app_limited);
  third = send_one (&d, 200 * MS, &in_flight);
  /* The mark did not outlive the flight.  */
  CHECK (!ack (&d, &third, 1, 300 * MS, &in_flight).app_limited);
  CHECK (!drate_is_app_limited (&d));
}

/* An acknowledgement of an earlier packet arriving after a later one's gives
   a sample over its own interval, and does not disturb the next.  */
static void
test_reordered_ack (void)
{
  drate d;
  uint64_t in_flight = 0;
  sent a, b, c, e;
  rate_sample rs;

  drate_init (&d);
  a = send_one (&d, 0, &in_flight);
  b = send_one (&d, 10 * MS, &in_flight);
  c = send_one (&d, 20 * MS, &in_flight);
  rs = ack (&d, &c, 1, 120 * MS, &in_flight);
  CHECK_EQ (rs.delivered, 1000);
  rs = ack (&d, &a, 1, 125 * MS, &in_flight);
  /* Delivered since the old packet left, over its own interval.  */
  CHECK_EQ (rs.delivered, 2000);
  CHECK_EQ (rs.interval_us, 125 * MS);
  /* Sent now, its send interval runs from the newest packet delivered.  */
  e = send_one (&d, 130 * MS, &in_flight);
  CHECK_EQ (e.tx.first_sent_time, c.at);
  rs = ack (&d, &b, 1, 135 * MS, &in_flight);
  (void) rs;
}

/* Within one acknowledgement the most recently sent packet is sampled,
   whatever the order they are processed in.  */
static void
test_newest_of_a_batch (void)
{
  drate d;
  uint64_t in_flight = 0;
  sent a, b, both[2];
  rate_sample rs;

  drate_init (&d);
  a = send_one (&d, 0, &in_flight);
  b = send_one (&d, 10 * MS, &in_flight);
  both[0] = b;
  both[1] = a;
  rs = ack (&d, both, 2, 110 * MS, &in_flight);
  CHECK_EQ (rs.tx_in_flight, 2000);
  CHECK_EQ (rs.delivered, 2000);
  CHECK_EQ (rs.newly_acked, 2000);
  CHECK_EQ (rs.rtt_us, 100 * MS);
}

/* Acknowledgements bunched into less than a round trip give no rate, and
   losses since a packet left are reported with its sample.  */
static void
test_short_interval (void)
{
  drate d;
  uint64_t in_flight = 0;
  sent a;
  rate_sample rs;

  drate_init (&d);
  a = send_one (&d, 0, &in_flight);
  drate_on_lost (&d, 3000);
  rs = ack (&d, &a, 1, 5 * MS, &in_flight);
  CHECK (!rs.have_rate);
  CHECK_EQ (rs.lost, 3000);
}

/* No packets, no sample, and the batch starts again.  */
static void
test_empty_batch (void)
{
  drate d;
  rate_batch b;
  rate_sample rs;

  drate_init (&d);
  memset (&b, 0, sizeof b);
  CHECK (!drate_sample (&d, &b, RTT, 0, &rs));
}

int
main (void)
{
  tst_start ();
  test_steady_flow ();
  test_app_limited ();
  test_reordered_ack ();
  test_newest_of_a_batch ();
  test_short_interval ();
  test_empty_batch ();
  TST_DONE ();
}
