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

/* Trust anchors and certificate chain validation.

   This is the seam between quickstep and X.509.  The TLS engines see only
   this interface; the implementation behind it is currently GnuTLS
   (configure --with-x509=gnutls, the default; src/be_gnutls.c) and may later be replaced by an
   in-tree implementation without touching any caller.

   Validation policy is strict and not configurable from here: chains
   signed with MD5 or SHA-1, or containing RSA keys under 2048 bits, are
   rejected, the leaf must be usable for the stated purpose (TLS server or
   client authentication), validity dates are always checked, and when a
   host name is supplied it must match the certificate.

   What this does not do, and the application must know: the matching is
   GnuTLS's, which falls back to the subject common name of a certificate
   with no DNS subjectAltName and lets an IP address match a DNS name, so it
   is not RFC 9525 to the letter; validity is checked against the system
   clock, not the clock hooks of the engines; and revocation (CRL, OCSP) is
   never consulted.  An application with other needs checks the chain itself
   in a verify_peer callback.  */

#ifndef QUICKSTEP_TRUST_H
#define QUICKSTEP_TRUST_H

#include <stddef.h>

#include <quickstep/frame.h>	/* gq_slice */

#ifdef __cplusplus
extern "C" {
#endif

typedef struct gq_trust gq_trust;

/* Why a chain was rejected.  */
enum gq_cert_error
{
  GQ_CERT_OK = 0,
  GQ_CERT_UNTRUSTED,		/* No path to a trust anchor.  */
  GQ_CERT_EXPIRED,		/* Expired or not yet valid.  */
  GQ_CERT_HOSTNAME,		/* Name does not match.  */
  GQ_CERT_WEAK_ALGORITHM,	/* MD5/SHA-1/short key.  */
  GQ_CERT_REVOKED,
  GQ_CERT_MALFORMED,		/* Could not parse a certificate.  */
  GQ_CERT_OTHER,
  GQ_CERT_DANE			/* No TLSA record matched (dane.h).  */
};

/* Create an empty trust store (no anchors: everything is untrusted).
   Returns GQ_OK, GQ_ERR_NOMEM or GQ_ERR_UNAVAILABLE.  */
int gq_trust_new (gq_trust **out);

void gq_trust_free (gq_trust *trust);

/* Add the operating system's CA certificates.  On success *COUNT (if
   non-NULL) receives the number added.  */
int gq_trust_add_system (gq_trust *trust, size_t *count);

/* Add PEM-encoded CA certificates from a file or memory.  */
int gq_trust_add_pem_file (gq_trust *trust, const char *path);
int gq_trust_add_pem (gq_trust *trust, const void *pem, size_t len);

/* Add one DER-encoded certificate as a trust anchor.  It need not be self-
   signed: a chain that ends at it is accepted, as one ending at a root is
   (a DANE-TA(2) record names such an anchor, dane.h).  GQ_ERR_CERT if it
   cannot be read.  */
int gq_trust_add_der (gq_trust *trust, const void *der, size_t len);

/* What a certificate is being used to prove.  */
enum gq_cert_purpose
{
  GQ_PURPOSE_SERVER = 1,	/* TLS server authentication.  */
  GQ_PURPOSE_CLIENT		/* TLS client authentication.  */
};

/* As gq_trust_verify_chain, for an explicit PURPOSE.  Host name checking
   applies to servers only; HOSTNAME is ignored for GQ_PURPOSE_CLIENT.  */
int gq_trust_verify_chain_for (const gq_trust *trust, const gq_slice *chain,
                               size_t n, const char *hostname,
                               enum gq_cert_purpose purpose, uint64_t now_s,
                               enum gq_cert_error *why);

/* Validate CHAIN (N DER certificates, leaf first).  HOSTNAME may be NULL
   to skip name checking (for example for a client certificate, or where
   the caller pins by other means).  NOW_S is the time, in seconds since the
   epoch, that every certificate of the chain, and the anchor it ends at, has
   to be valid at: the library reads no clock of its own, so the caller says
   what time it is (a certificate not yet valid, or expired, at NOW_S is
   GQ_CERT_EXPIRED).  Returns GQ_OK if the chain is valid, GQ_ERR_CERT
   otherwise with *WHY (if non-NULL) set to the reason.  */
int gq_trust_verify_chain (const gq_trust *trust, const gq_slice *chain,
                           size_t n, const char *hostname, uint64_t now_s,
                           enum gq_cert_error *why);

#ifdef __cplusplus
}
#endif

#endif /* QUICKSTEP_TRUST_H */
