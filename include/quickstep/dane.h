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

/* DANE: authenticating a server by TLSA records (RFC 6698, updated by
   RFC 7671).

   The library does no DNS.  The application looks up the TLSA RRset of the
   service (_port._tcp.name), checks that the answer is DNSSEC-secure, which
   is the whole of the security of the scheme and is its job, not ours, and
   hands the records over.  gq_tls_config.tlsa does that for a TLS client,
   over TLS, DTLS 1.3 or QUIC; gq_dane_verify is the check itself, for an
   application with a verify_peer callback of its own.

   RFC 7671 section 4.1: if usable secure records are published,
   authentication MUST succeed.  So records given to a configuration replace
   the trust-store check, and no match is a failed handshake; whether to
   fall back to the trust store when the RRset is empty, or insecure, or has
   no usable record (gq_tlsa_usable), is the application's policy, and it
   makes it by giving no records.

   What each usage means here:

     DANE-EE(3)  the leaf matches a record.  Nothing else is checked: not the
                 host name, not the validity dates, no trust anchor
                 (RFC 7671 section 5.1).
     DANE-TA(2)  a certificate of the chain, or one in full in a "2 0 0"
                 record, is the trust anchor of the chain below it, which
                 must validate to it for the host name, with its dates.  The
                 trust store is not used.  A record that has only a digest,
                 or a bare key (selector 1), needs the anchor in the chain,
                 as section 5.2.2 says its publisher must arrange.
     PKIX-EE(1)  the leaf matches, and the chain is good as without DANE, for
                 the host name and the trust store.
     PKIX-TA(0)  a certificate above the leaf matches, and the chain is good
                 as without DANE.  Only certificates the server sent can
                 match, so a record for a root it left out never does.

   The record that authenticated the peer is reported, so that an application
   can log which usage did.  */

#ifndef QUICKSTEP_DANE_H
#define QUICKSTEP_DANE_H

#include <stddef.h>
#include <stdint.h>

#include <quickstep/frame.h>	/* gq_slice */
#include <quickstep/trust.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Certificate usage, selector and matching type: RFC 6698 section 2.1.  */
enum gq_tlsa_usage
{
  GQ_TLSA_PKIX_TA = 0,
  GQ_TLSA_PKIX_EE = 1,
  GQ_TLSA_DANE_TA = 2,
  GQ_TLSA_DANE_EE = 3
};

enum gq_tlsa_selector
{
  GQ_TLSA_CERT = 0,		/* The whole certificate.  */
  GQ_TLSA_SPKI = 1		/* Its SubjectPublicKeyInfo.  */
};

enum gq_tlsa_matching
{
  GQ_TLSA_FULL = 0,		/* The selected bytes themselves.  */
  GQ_TLSA_SHA256 = 1,
  GQ_TLSA_SHA512 = 2
};

/* One TLSA record, as its rdata has it.  DATA is the certificate
   association data, which has to stay valid as long as the record is used.  */
typedef struct gq_tlsa
{
  uint8_t usage;
  uint8_t selector;
  uint8_t matching;
  gq_slice data;
} gq_tlsa;

/* Whether R can be used: a usage, selector and matching type this library
   knows, and association data that is 32 octets for SHA-256, 64 for SHA-512,
   and not empty for the full form.  An unusable record (RFC 7672 section
   2.1.1 says the same) is skipped by gq_dane_verify; if none of an RRset is
   usable, the application decides what that means.  */
int gq_tlsa_usable (const gq_tlsa *r);

/* 1 if R matches CERT (a DER certificate), 0 if not, or if R is unusable or
   CERT cannot be read for a selector of SPKI.  */
int gq_tlsa_match (const gq_tlsa *r, gq_slice cert);

/* Authenticate CHAIN (N DER certificates, the leaf first, as the server sent
   them) against the N_RECS records, as above.  NOW_S is the time in seconds
   since the epoch that the validations are made at (trust.h).  TRUST and
   NAME are used for the usages that validate a chain: TRUST may be NULL when the records have
   none of PKIX-TA and PKIX-EE, NAME may not be NULL for a chain that is to
   validate, which is DANE-TA, PKIX-EE and PKIX-TA.

   The records are tried in order and the first that authenticates the chain
   ends it: GQ_OK, and *MATCHED (if not NULL) is its index.  Otherwise
   GQ_ERR_CERT and *WHY (if not NULL) is why: GQ_CERT_DANE if no record
   matched anything, and if one did and the chain failed the validation it
   asks for, that failure.  GQ_ERR_INVAL for no records, no chain or a chain
   of more than 32 certificates.  */
int gq_dane_verify (const gq_tlsa *recs, size_t n_recs, const gq_slice *chain,
                    size_t n, const gq_trust *trust, const char *name,
                    uint64_t now_s, size_t *matched,
                    enum gq_cert_error *why);

#ifdef __cplusplus
}
#endif

#endif /* QUICKSTEP_DANE_H */
