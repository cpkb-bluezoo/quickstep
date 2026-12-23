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

#include <quickstep/crypto.h>
#include <quickstep/tls.h>
#include <quickstep/tlsmsg.h>
#include <quickstep/transcript.h>

#include "hpke.h"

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

/* The eight octets that confirm that a server took the ClientHelloInner
   (RFC 9849 section 7.2), put in the ServerHello's random or an extension of
   the HelloRetryRequest: HKDF-Expand-Label of the HKDF-Extract (with a
   zero salt) of the ClientHelloInner's RANDOM, with LABEL, and of the hash
   of BASE, the transcript so far, then MSG, the server's message, whose
   eight octets at AT are taken as zeros.  BASE is not changed.  In DTLS the
   HKDF-Expand-Label is the one of RFC 9147 section 5.9 (a "dtls13" prefix).  */
int gqi_ech_confirm (enum gq_hash hash, int dtls, size_t hlen,
                     const uint8_t random[32],
                     const gq_transcript *base, gq_slice msg, size_t at,
                     const char *label, uint8_t out[8]);

/* The reverse of RFC 9849 section 5.1, for a server: from the outer
   ClientHello's body OUTER and the decrypted EncodedClientHelloInner ENCODED
   (a ClientHello without a message header and with an empty session ID,
   then zero padding), make the ClientHelloInner as a handshake message with
   its header, in memory from malloc, with the session ID of the outer one and
   the extensions that an ech_outer_extensions stood for put back.
   GQ_ERR_PROTOCOL (illegal_parameter) if padding is not zero, a referenced
   extension is not in the outer one, is referenced twice, is out of order or
   is encrypted_client_hello or ech_outer_extensions itself, or if
   ech_outer_extensions is in the outer ClientHello or twice in the
   encoded one; GQ_ERR_ENCODING if either is not a ClientHello.  */
int gqi_ech_inner_expand (gq_slice outer, gq_slice encoded, uint8_t **out,
                          size_t *out_len);

/* A ClientHelloInner has to be one: MSG, as a handshake message, has an
   extension of the inner form and offers no version below (TLS 1.3, or, in
   DTLS, whose versions count downwards, DTLS 1.3).  GQ_ERR_ENCODING if it is
   not a ClientHello, else GQ_ERR_PROTOCOL if it is not an inner one.  */
int gqi_ech_inner_ok (gq_slice msg, int dtls);

/* Open the ClientHelloOuter BODY, whose encrypted_client_hello extension
   (of the outer form) is E, with the HPKE context CTX, which has taken the
   messages before it: the payload is opened against the outer ClientHello
   with the payload zeroed (section 5.2) and expanded into INNER, as
   gqi_ech_inner_expand does.  GQ_ERR_CRYPTO if it does not open.  */
int gqi_ech_open (gqi_hpke_ctx *ctx, gq_slice body, const gq_ech_client_hello *e,
                  uint8_t **inner, size_t *inner_len);

/* A server's KEYS (N of them): those that E names, in turn, until one opens
   BODY: CTX is then its HPKE context, positioned after that message, and
   INNER the ClientHelloInner.  GQ_ERR_CRYPTO if none does (a client we
   cannot read, or a decoy), GQ_ERR_NOMEM.  */
int gqi_ech_server_open (const gq_tls_ech_key *keys, size_t n, gq_slice body,
                         const gq_ech_client_hello *e, gqi_hpke_ctx *ctx,
                         uint8_t **inner, size_t *inner_len);

/* The context a server's key with CONFIG_ID makes of ENC for the suite
   KDF and AEAD, before it has opened anything; then GQ_ERR_CRYPTO if no key
   has that id and suite, or ENC is not one for it.  */
int gqi_ech_server_context (const gq_tls_ech_key *keys, size_t n,
                            uint8_t config_id, unsigned kdf, unsigned aead,
                            const uint8_t *enc, size_t enc_len,
                            gqi_hpke_ctx *ctx);

#endif /* QUICKSTEP_ECHCONFIG_H */
