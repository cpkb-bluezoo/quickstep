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

/* Encrypted Client Hello (RFC 9849): which of a server's ECH configurations
   a client can use, and with which HPKE suite.  What the structures look like
   is in tlsmsg.h; what this adds is what this library supports.  */

#ifndef QUICKSTEP_ECHCONFIG_H
#define QUICKSTEP_ECHCONFIG_H

#include <stddef.h>
#include <stdint.h>

#include <quickstep/tlsmsg.h>

/* Is NAME a public_name a client may use (RFC 9849 section 6.1.7)?  A
   dot-separated sequence of labels of letters, digits and hyphens, none of
   them empty or over 63 octets or beginning or ending with a hyphen, not
   beginning or ending with a dot, and whose last label is not all digits and
   is not "0x" and hexadecimal digits, which would make it an IPv4 address.  */
int gqi_ech_public_name_ok (gq_slice name);

/* Can a client use CFG?  Its KEM is supported and its key is the size of
   that KEM's; at least one of its cipher suites is supported (see
   hpke.h); its public_name is acceptable; and it has no mandatory
   extension (type with the high bit set), for we understand none.  */
int gqi_ech_config_usable (const gq_ech_config *cfg);

/* The suite a client uses with CFG: of those CFG lists that are supported,
   the most preferred of ours, which are HKDF-SHA256 with AES-128-GCM,
   ChaCha20-Poly1305 and AES-256-GCM, then HKDF-SHA384 with those three.
   GQ_ERR_UNSUPPORTED if there is none.  */
int gqi_ech_choose_suite (const gq_ech_config *cfg, unsigned *kdf,
                          unsigned *aead);

/* The first usable config of LIST, an ECHConfigList as it came, with its
   suite.  GQ_ERR_ENCODING if the list is malformed and GQ_ERR_UNSUPPORTED if
   it has no config we can use (including an empty one).  */
int gqi_ech_select (gq_slice list, gq_ech_config *cfg, unsigned *kdf,
                    unsigned *aead);

#endif /* QUICKSTEP_ECHCONFIG_H */
