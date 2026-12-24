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

/* For the tests that feed a server the ClientHello of an RFC 8448 trace,
   whose one key share is for X25519: the FIPS profile has no X25519, so the
   server answers with a HelloRetryRequest and the trace goes no further.  */

#ifndef GQ_TST_RETRY_H
#define GQ_TST_RETRY_H

#include <quickstep/policy.h>
#include <quickstep/tlsmsg.h>

/* Whether the LEN bytes of MSG, a handshake message with its header, are a
   HelloRetryRequest that asks for a P-256 key share.  */
static inline int
tst_is_retry_for_p256 (const uint8_t *msg, size_t len)
{
  gq_server_hello sh;
  gq_slice v;
  uint16_t group;

  return len > 4
    && gq_server_hello_parse ((gq_slice) { msg + 4, len - 4 }, &sh) == GQ_OK
    && sh.is_hello_retry_request
    && gq_ext_find (sh.extensions, GQ_EXT_KEY_SHARE, &v)
    && gq_ext_u16 (v, &group) == GQ_OK && group == GQ_GROUP_SECP256R1;
}

#endif
