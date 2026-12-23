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

#include <stdio.h>

#include <quickstep/status.h>
#include <quickstep/tparams.h>
#include <quickstep/packet.h>

#include "tst-util.h"

/* The parameters a client sent in the RFC 9001 appendix A.2 ClientHello.  */
#define RFC_CLIENT_TP \
  "0408ffffffffffffffff05048000ffff07048000ffff0801100104800075300901100f08" \
  "8394c8f03e51570806048000ffff"

static void
test_rfc_vector (void)
{
  uint8_t buf[128], out[128];
  size_t n = tst_unhex (RFC_CLIENT_TP, buf, sizeof buf), w;
  gq_transport_params tp;

  CHECK_EQ (n, 50);
  CHECK_EQ (gq_tp_decode (buf, n, GQ_ROLE_CLIENT, &tp), GQ_OK);
  CHECK (tp.initial_max_data == UINT64_C (0x3fffffffffffffff));
  CHECK_EQ (tp.initial_max_stream_data_bidi_local, 65535);
  CHECK_EQ (tp.initial_max_stream_data_bidi_remote, 65535);
  CHECK_EQ (tp.initial_max_stream_data_uni, 65535);
  CHECK_EQ (tp.initial_max_streams_bidi, 16);
  CHECK_EQ (tp.initial_max_streams_uni, 16);
  CHECK_EQ (tp.max_idle_timeout, 30000);
  CHECK (tst_eq_hex (tp.initial_source_connection_id.data,
                     tp.initial_source_connection_id.len, "8394c8f03e515708"));
  /* Absent parameters take RFC defaults.  */
  CHECK_EQ (tp.max_udp_payload_size, 65527);
  CHECK_EQ (tp.ack_delay_exponent, 3);
  CHECK_EQ (tp.max_ack_delay, 25);
  CHECK_EQ (tp.active_connection_id_limit, 2);
  CHECK (!gq_tp_has (&tp, GQ_TP_ACK_DELAY_EXPONENT));
  CHECK (gq_tp_has (&tp, GQ_TP_MAX_IDLE_TIMEOUT));

  /* Re-encoding gives the same parameters (ascending id order).  */
  CHECK_EQ (gq_tp_encode (&tp, GQ_ROLE_CLIENT, out, sizeof out, &w), GQ_OK);
  {
    gq_transport_params again;

    CHECK_EQ (gq_tp_decode (out, w, GQ_ROLE_CLIENT, &again), GQ_OK);
    CHECK (memcmp (&again, &tp, sizeof tp) == 0);
  }
  CHECK_EQ (out[0], 0x01);	/* max_idle_timeout is the lowest id.  */
}

static void
test_server_roundtrip (void)
{
  uint8_t buf[256];
  size_t w;
  gq_transport_params tp, back;

  gq_tp_defaults (&tp);
  tp.original_destination_connection_id.len = 8;
  memset (tp.original_destination_connection_id.data, 0x11, 8);
  gq_tp_set_present (&tp, GQ_TP_ORIGINAL_DESTINATION_CONNECTION_ID);
  tp.initial_source_connection_id.len = 4;
  memset (tp.initial_source_connection_id.data, 0x22, 4);
  gq_tp_set_present (&tp, GQ_TP_INITIAL_SOURCE_CONNECTION_ID);
  tp.retry_source_connection_id.len = 0;
  gq_tp_set_present (&tp, GQ_TP_RETRY_SOURCE_CONNECTION_ID);
  memset (tp.stateless_reset_token, 0x33, 16);
  gq_tp_set_present (&tp, GQ_TP_STATELESS_RESET_TOKEN);
  tp.max_idle_timeout = 60000;
  gq_tp_set_present (&tp, GQ_TP_MAX_IDLE_TIMEOUT);
  tp.max_udp_payload_size = 1452;
  gq_tp_set_present (&tp, GQ_TP_MAX_UDP_PAYLOAD_SIZE);
  tp.initial_max_data = 1 << 24;
  gq_tp_set_present (&tp, GQ_TP_INITIAL_MAX_DATA);
  tp.initial_max_streams_bidi = 100;
  gq_tp_set_present (&tp, GQ_TP_INITIAL_MAX_STREAMS_BIDI);
  tp.ack_delay_exponent = 5;
  gq_tp_set_present (&tp, GQ_TP_ACK_DELAY_EXPONENT);
  tp.max_ack_delay = 100;
  gq_tp_set_present (&tp, GQ_TP_MAX_ACK_DELAY);
  gq_tp_set_present (&tp, GQ_TP_DISABLE_ACTIVE_MIGRATION);
  tp.active_connection_id_limit = 8;
  gq_tp_set_present (&tp, GQ_TP_ACTIVE_CONNECTION_ID_LIMIT);
  tp.max_datagram_frame_size = 1200;
  gq_tp_set_present (&tp, GQ_TP_MAX_DATAGRAM_FRAME_SIZE);
  memset (tp.preferred_address.ipv4, 0x44, 4);
  tp.preferred_address.ipv4_port = 4433;
  memset (tp.preferred_address.ipv6, 0x55, 16);
  tp.preferred_address.ipv6_port = 4434;
  tp.preferred_address.cid.len = 6;
  memset (tp.preferred_address.cid.data, 0x66, 6);
  memset (tp.preferred_address.reset_token, 0x77, 16);
  gq_tp_set_present (&tp, GQ_TP_PREFERRED_ADDRESS);

  CHECK_EQ (gq_tp_encode (&tp, GQ_ROLE_SERVER, buf, sizeof buf, &w), GQ_OK);
  CHECK_EQ (gq_tp_decode (buf, w, GQ_ROLE_SERVER, &back), GQ_OK);
  CHECK (memcmp (&back, &tp, sizeof tp) == 0);
  CHECK (gq_tp_has (&back, GQ_TP_DISABLE_ACTIVE_MIGRATION));
  CHECK (gq_tp_has (&back, GQ_TP_MAX_DATAGRAM_FRAME_SIZE));

  /* The same block is refused if a client claims to have sent it.  */
  CHECK_EQ (gq_tp_decode (buf, w, GQ_ROLE_CLIENT, &back), GQ_ERR_ENCODING);
  CHECK_EQ (gq_tp_encode (&tp, GQ_ROLE_CLIENT, buf, sizeof buf, &w),
            GQ_ERR_INVAL);
  /* Output too small.  */
  CHECK_EQ (gq_tp_encode (&tp, GQ_ROLE_SERVER, buf, 10, &w), GQ_ERR_BUFSIZE);
}

static int
decode_hex (const char *hex, enum gq_role who)
{
  uint8_t b[128];
  size_t n = tst_unhex (hex, b, sizeof b);
  gq_transport_params tp;

  return gq_tp_decode (b, n, who, &tp);
}

static void
test_rejects (void)
{
  /* Valid single parameters first, to pin the encoding.  */
  CHECK_EQ (decode_hex ("0a0114", GQ_ROLE_CLIENT), GQ_OK);	/* exp 20 */
  CHECK_EQ (decode_hex ("", GQ_ROLE_CLIENT), GQ_OK);

  CHECK_EQ (decode_hex ("0a0115", GQ_ROLE_CLIENT), GQ_ERR_ENCODING);	/* 21 */
  CHECK_EQ (decode_hex ("0b024000", GQ_ROLE_CLIENT), GQ_OK);	/* 0 ... */
  CHECK_EQ (decode_hex ("0b0480004000", GQ_ROLE_CLIENT),
            GQ_ERR_ENCODING);					/* 2^14 */
  CHECK_EQ (decode_hex ("0b024000""0b024001", GQ_ROLE_CLIENT),
            GQ_ERR_ENCODING);					/* duplicate */
  CHECK_EQ (decode_hex ("0e0101", GQ_ROLE_CLIENT), GQ_ERR_ENCODING);	/* limit 1 */
  CHECK_EQ (decode_hex ("0e0102", GQ_ROLE_CLIENT), GQ_OK);
  CHECK_EQ (decode_hex ("030244b0", GQ_ROLE_CLIENT), GQ_OK);		/* 1200 */
  CHECK_EQ (decode_hex ("0302" "44af", GQ_ROLE_CLIENT), GQ_ERR_ENCODING);
  /* max_datagram_frame_size has no minimum (RFC 9221 section 3): 0, the
     default, says DATAGRAM frames are not supported.  */
  CHECK_EQ (decode_hex ("200100", GQ_ROLE_CLIENT), GQ_OK);
  CHECK_EQ (decode_hex ("200101", GQ_ROLE_CLIENT), GQ_OK);
  CHECK_EQ (decode_hex ("200107", GQ_ROLE_SERVER), GQ_OK);
  CHECK_EQ (decode_hex ("0c00", GQ_ROLE_CLIENT), GQ_OK);
  CHECK_EQ (decode_hex ("0c0100", GQ_ROLE_CLIENT), GQ_ERR_ENCODING);
  CHECK_EQ (decode_hex ("0f15" "000000000000000000000000000000000000000000",
                        GQ_ROLE_CLIENT), GQ_ERR_ENCODING);	/* 21-byte CID */
  /* Server-only parameters from a client.  */
  CHECK_EQ (decode_hex ("0000", GQ_ROLE_CLIENT), GQ_ERR_ENCODING);
  CHECK_EQ (decode_hex ("0000", GQ_ROLE_SERVER), GQ_OK);
  CHECK_EQ (decode_hex ("1000", GQ_ROLE_CLIENT), GQ_ERR_ENCODING);
  /* Reset token must be 16 bytes.  */
  CHECK_EQ (decode_hex ("020100", GQ_ROLE_SERVER), GQ_ERR_ENCODING);
  /* Streams limit above 2^60.  */
  CHECK_EQ (decode_hex ("0808d000000000000001", GQ_ROLE_CLIENT),
            GQ_ERR_ENCODING);
  /* Number with trailing junk in its value.  */
  CHECK_EQ (decode_hex ("0402" "0100", GQ_ROLE_CLIENT), GQ_ERR_ENCODING);
  /* Truncated records.  */
  CHECK_EQ (decode_hex ("04", GQ_ROLE_CLIENT), GQ_ERR_ENCODING);
  CHECK_EQ (decode_hex ("0408ffff", GQ_ROLE_CLIENT), GQ_ERR_ENCODING);
  /* Unknown and GREASE parameters are skipped, even duplicated.  */
  CHECK_EQ (decode_hex ("4a0a03aabbcc4a0a01ff", GQ_ROLE_CLIENT), GQ_OK);
  /* max_udp_payload_size: at most 65527 (RFC 9000 section 18.2).  */
  CHECK_EQ (decode_hex ("0304""8000fff7", GQ_ROLE_CLIENT), GQ_OK);
  CHECK_EQ (decode_hex ("0304""8000fff8", GQ_ROLE_CLIENT), GQ_ERR_ENCODING);
  CHECK_EQ (decode_hex ("0304""bfffffff", GQ_ROLE_CLIENT), GQ_ERR_ENCODING);
  /* Preferred address: 4 + 2 + 16 + 2 + 1 + the ID + 16 bytes, exactly.  */
  CHECK_EQ (decode_hex ("0d31"
                        "00000000" "0000" "00000000000000000000000000000000" "0000"
                        "08" "aaaaaaaaaaaaaaaa"
                        "00000000000000000000000000000000", GQ_ROLE_SERVER),
            GQ_OK);
  CHECK_EQ (decode_hex ("0d30"
                        "00000000" "0000" "00000000000000000000000000000000" "0000"
                        "08" "aaaaaaaaaaaaaaaa"
                        "000000000000000000000000000000", GQ_ROLE_SERVER),
            GQ_ERR_ENCODING);
  CHECK_EQ (decode_hex ("0d32"
                        "00000000" "0000" "00000000000000000000000000000000" "0000"
                        "08" "aaaaaaaaaaaaaaaa"
                        "0000000000000000000000000000000000", GQ_ROLE_SERVER),
            GQ_ERR_ENCODING);
  /* Preferred address with a zero-length CID.  */
  CHECK_EQ (decode_hex ("0d29"
                        "00000000" "0000" "00000000000000000000000000000000" "0000"
                        "00" "00000000000000000000000000000000", GQ_ROLE_SERVER),
            GQ_ERR_ENCODING);
}

static void
test_version_information (void)
{
  gq_transport_params tp, back;
  uint8_t buf[128];
  size_t n, i;
  /* Chosen 0x6b3343cf, available: v2, v1.  */
  static const uint8_t wire[] = { 0x11, 12, 0x6b, 0x33, 0x43, 0xcf, 0x6b,
                                  0x33, 0x43, 0xcf, 0, 0, 0, 1 };

  gq_tp_defaults (&tp);
  tp.chosen_version = GQ_VERSION_2;
  tp.available_versions[0] = GQ_VERSION_2;
  tp.available_versions[1] = GQ_VERSION_1;
  tp.n_available_versions = 2;
  gq_tp_set_present (&tp, GQ_TP_VERSION_INFORMATION);
  CHECK_EQ (gq_tp_encode (&tp, GQ_ROLE_CLIENT, buf, sizeof buf, &n), GQ_OK);
  CHECK (n == sizeof wire && !memcmp (buf, wire, n));
  CHECK_EQ (gq_tp_decode (buf, n, GQ_ROLE_SERVER, &back), GQ_OK);
  CHECK (gq_tp_has (&back, GQ_TP_VERSION_INFORMATION));
  CHECK (back.chosen_version == GQ_VERSION_2 && back.n_available_versions == 2);
  CHECK (back.available_versions[1] == GQ_VERSION_1);
  /* Either role may send it; a zero chosen version or a ragged length is
     refused, and so is a duplicate.  */
  CHECK_EQ (gq_tp_decode (buf, n, GQ_ROLE_CLIENT, &back), GQ_OK);
  for (i = 1; i < 4; i++)
    {
      uint8_t bad[32];

      memcpy (bad, wire, sizeof wire);
      bad[1] = (uint8_t) (12 - i);
      CHECK_EQ (gq_tp_decode (bad, sizeof wire - i, GQ_ROLE_CLIENT, &back),
                GQ_ERR_ENCODING);
    }
  /* The list is what the downgrade check of a client compares a Version
     Negotiation packet against: one cut short, silently, would make a
     forged packet look right.  So a list longer than we hold is refused, not
     truncated.  */
  {
    uint8_t big[8 + 4 * (GQ_TP_MAX_VERSIONS + 2)];
    size_t k, v;

    for (v = GQ_TP_MAX_VERSIONS; v <= GQ_TP_MAX_VERSIONS + 1; v++)
      {
        size_t body = 4 + 4 * v, h = 0;

        big[h++] = 0x11;
        if (body < 64)
          big[h++] = (uint8_t) body;
        else
          {
            big[h++] = (uint8_t) (0x40 | (body >> 8));
            big[h++] = (uint8_t) body;
          }
        memset (big + h, 0, body);
        big[h] = 0x6b; big[h + 1] = 0x33; big[h + 2] = 0x43;
        big[h + 3] = 0xcf;
        for (k = 0; k < v; k++)
          big[h + 4 + 4 * k + 3] = (uint8_t) (1 + k);
        CHECK_EQ (gq_tp_decode (big, h + body, GQ_ROLE_SERVER, &back),
                  v == GQ_TP_MAX_VERSIONS ? GQ_OK : GQ_ERR_ENCODING);
        if (v == GQ_TP_MAX_VERSIONS)
          CHECK_EQ (back.n_available_versions, GQ_TP_MAX_VERSIONS);
      }
  }
  {
    static const uint8_t zero[] = { 0x11, 4, 0, 0, 0, 0 };
    uint8_t dup[32];

    CHECK_EQ (gq_tp_decode (zero, sizeof zero, GQ_ROLE_CLIENT, &back),
              GQ_ERR_ENCODING);
    memcpy (dup, wire, sizeof wire);
    memcpy (dup + sizeof wire, wire, sizeof wire);
    CHECK_EQ (gq_tp_decode (dup, 2 * sizeof wire, GQ_ROLE_CLIENT, &back),
              GQ_ERR_ENCODING);
  }
}

/* min_ack_delay (draft-ietf-quic-ack-frequency-14, section 3): in
   microseconds, and not more than max_ack_delay, in milliseconds, whichever
   comes first on the wire.  */
static void
test_min_ack_delay (void)
{
  gq_transport_params tp, back;
  uint8_t b[64];
  size_t n;
  const char *id = "c0000000ff04de1b";
  char hex[128];

  /* 1000 microseconds, with the default max_ack_delay of 25 milliseconds.  */
  snprintf (hex, sizeof hex, "%s02" "43e8", id);
  CHECK_EQ (decode_hex (hex, GQ_ROLE_CLIENT), GQ_OK);
  /* 25000 is as much as 25 milliseconds, 25001 is more.  */
  snprintf (hex, sizeof hex, "%s04" "800061a8", id);
  CHECK_EQ (decode_hex (hex, GQ_ROLE_SERVER), GQ_OK);
  snprintf (hex, sizeof hex, "%s04" "800061a9", id);
  CHECK_EQ (decode_hex (hex, GQ_ROLE_SERVER), GQ_ERR_ENCODING);
  /* Against an explicit max_ack_delay, in either order.  */
  snprintf (hex, sizeof hex, "0b0101%s02" "43e8", id);	/* 1 ms; 1000 us */
  CHECK_EQ (decode_hex (hex, GQ_ROLE_CLIENT), GQ_OK);
  snprintf (hex, sizeof hex, "%s02" "43e9" "0b0101", id);	/* 1001 us */
  CHECK_EQ (decode_hex (hex, GQ_ROLE_CLIENT), GQ_ERR_ENCODING);
  /* Twice, or with a length that is not one varint.  */
  snprintf (hex, sizeof hex, "%s0100%s0100", id, id);
  CHECK_EQ (decode_hex (hex, GQ_ROLE_CLIENT), GQ_ERR_ENCODING);
  snprintf (hex, sizeof hex, "%s0240", id);
  CHECK_EQ (decode_hex (hex, GQ_ROLE_CLIENT), GQ_ERR_ENCODING);

  /* A round trip, after the parameters that come before it.  */
  gq_tp_defaults (&tp);
  tp.max_idle_timeout = 30000;
  gq_tp_set_present (&tp, GQ_TP_MAX_IDLE_TIMEOUT);
  tp.min_ack_delay = 2500;
  gq_tp_set_present (&tp, GQ_TP_MIN_ACK_DELAY);
  CHECK_EQ (gq_tp_encode (&tp, GQ_ROLE_CLIENT, b, sizeof b, &n), GQ_OK);
  CHECK_EQ (gq_tp_decode (b, n, GQ_ROLE_CLIENT, &back), GQ_OK);
  CHECK (gq_tp_has (&back, GQ_TP_MIN_ACK_DELAY));
  CHECK_EQ (back.min_ack_delay, 2500);
  CHECK_EQ (back.max_idle_timeout, 30000);
  /* Absent means absent, not zero.  */
  gq_tp_defaults (&tp);
  CHECK_EQ (gq_tp_encode (&tp, GQ_ROLE_CLIENT, b, sizeof b, &n), GQ_OK);
  CHECK_EQ (gq_tp_decode (b, n, GQ_ROLE_CLIENT, &back), GQ_OK);
  CHECK (!gq_tp_has (&back, GQ_TP_MIN_ACK_DELAY));
}

int
main (void)
{
  tst_start ();
  test_min_ack_delay ();
  test_rfc_vector ();
  test_server_roundtrip ();
  test_rejects ();
  test_version_information ();
  TST_DONE ();
}
