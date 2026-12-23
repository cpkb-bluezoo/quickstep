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

/* TLS 1.3 over a byte stream: the handshake engine (tls.h) joined to the
   record layer (record.h).

   Like everything else here it does no I/O.  The transport hands it the
   bytes it reads from the socket with gq_tlsconn_receive, and the
   connection calls back with the bytes to write.  All callbacks are
   invoked synchronously from inside the call that caused them.

   What it does for you:
     - fragments handshake messages and application data into records;
     - keeps the record layer's keys in step with the handshake (including
       the compatibility ChangeCipherSpec before the first encrypted
       record);
     - delivers decrypted application data;
     - answers a peer's close_notify with our own;
     - sends the right fatal alert when the engine or the record layer
       fails;
     - rekeys the sending direction before the AEAD record limit.

   Threading: one connection is used from one thread at a time.  */

#ifndef QUICKSTEP_TLSCONN_H
#define QUICKSTEP_TLSCONN_H

#include <stddef.h>
#include <stdint.h>

#include <quickstep/tls.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct gq_tlsconn_events
{
  void *user;
  /* Bytes to write to the transport.  Required.  Return nonzero on
     failure, which fails the connection.  */
  int (*write) (void *user, const uint8_t *data, size_t len);
  /* Decrypted application data.  Required.  */
  int (*data) (void *user, const uint8_t *data, size_t len);
  /* The handshake completed.  */
  int (*connected) (void *user, const gq_tls_info *info);
  /* A session ticket arrived.  */
  int (*ticket) (void *user, const gq_tls_ticket *ticket);
  /* Server: 0-RTT data from the client.  It arrives before the handshake
     is complete and can be replayed by an attacker, so the callback is
     separate from data.  If this is NULL the server accepts no early
     data at all.  */
  int (*early_data) (void *user, const uint8_t *data, size_t len);
  /* Client: the server accepted (1) or rejected (0) our early data.  On
     rejection, resend everything sent early once connected.  */
  void (*early_data_result) (void *user, int accepted);
  /* The connection ended.  ERROR is 0 for an orderly close_notify from the
     peer, otherwise a negative status; ALERT is the alert received or
     sent, or -1.  Called at most once.  */
  void (*closed) (void *user, int error, int alert);
  /* Rekey our sending keys after this many records (0: 2^22).  */
  uint64_t rekey_records;
  /* Client: certificate validation.  Optional.  If set it is called in
     place of the check against gq_tls_config.trust (which may then be
     NULL), with the server's chain (leaf first, N certificates) and the
     name the connection was configured with, NULL when no SNI was given.
     Return 0 to accept the chain; nonzero refuses it and fails the
     handshake with bad_certificate and GQ_ERR_CERT.  gq_tlsauto applies it
     to whichever protocol version the server selects.  It runs during the
     handshake and must not call back into the connection.  The chain is
     valid only for the duration of the call.  Accepting everything defeats
     the authentication of the server: use it for pinning, debugging and
     tests.  Not used by servers (the client certificate check is not
     replaceable here).  */
  int (*verify_peer) (void *user, const gq_slice *chain, size_t n,
                      const char *server_name);
  /* The signature for CertificateVerify, for credentials (a server's) or a
     client certificate whose private key is external (gq_privkey_external).  As gq_tls_sink.sign: sign
     DATA with SCHEME and give the result to gq_tlsconn_sign_complete, from
     this call or any later one, or to gq_tlsconn_sign_fail if it cannot be
     made.  DATA stays valid until then.  Return nonzero to fail the
     connection now.  Until it is answered the connection writes nothing more
     of its handshake and takes no handshake message from the peer.  Required
     of a connection whose key is external.  */
  int (*sign) (void *user, unsigned scheme, const uint8_t *data, size_t len);
} gq_tlsconn_events;

typedef struct gq_tlsconn gq_tlsconn;

/* Create a client connection.  CONFIG must not select QUIC.  Pointers in
   CONFIG follow the ownership rules of gq_tls.  */
int gq_tlsconn_client_new (gq_tlsconn **out, const gq_tls_config *config,
                           const gq_tlsconn_events *events);

/* Create a server connection.  It waits for the client's ClientHello;
   gq_tlsconn_start is a no-op.  CONFIG must not select QUIC.  */
int gq_tlsconn_server_new (gq_tlsconn **out,
                           const gq_tls_server_config *config,
                           const gq_tlsconn_events *events);
void gq_tlsconn_free (gq_tlsconn *c);

/* Send the ClientHello (clients only).  */
int gq_tlsconn_start (gq_tlsconn *c, uint64_t now_ns);

/* Feed bytes read from the transport.  All of them are consumed; a
   partial record is held internally.  Returns GQ_OK or a negative status
   after which the connection is closed.  */
int gq_tlsconn_receive (gq_tlsconn *c, const uint8_t *data, size_t len,
                        uint64_t now_ns);

/* Send application data (allowed once connected).  */
int gq_tlsconn_send (gq_tlsconn *c, const uint8_t *data, size_t len);

/* Client: send 0-RTT data.  Allowed after gq_tlsconn_start when the
   configuration offered early data with a session that permits it (the
   engine then installs the early write keys), and until the handshake
   completes.  The total is limited by the session's max_early_data
   (GQ_ERR_RANGE).  Returns GQ_ERR_INVAL if early data is not in play.  */
int gq_tlsconn_send_early (gq_tlsconn *c, const uint8_t *data, size_t len);

/* Ask for a key update of our sending keys, and optionally the peer's.  */
int gq_tlsconn_key_update (gq_tlsconn *c, int request_peer);

/* Send close_notify.  The connection can still receive until the peer's
   close_notify arrives.  */
int gq_tlsconn_close (gq_tlsconn *c);

/* The transport reached end of file: the peer will send nothing more.  If
   its close_notify came the connection is closed already and this returns
   GQ_OK.  Otherwise the data may have been cut short by whoever sits on the
   path (a FIN or a reset can be forged, and nothing in the TLS stream says
   it was meant), which RFC 8446 section 6.1 says must not be taken for the
   end: the connection is closed with GQ_ERR_PROTOCOL, reported through the
   closed event, and that is returned.  An application that sees end of file
   on its socket must call this before treating what it has read as
   complete.  */
int gq_tlsconn_eof (gq_tlsconn *c);

/* 1 while the connection waits for the signature the sign event
   asked for.  */
int gq_tlsconn_sign_pending (const gq_tlsconn *c);

/* The signature SIG (LEN bytes) that the sign event asked for.  The
   handshake goes on and what it writes is given to the write event before
   this returns; NOW_NS is the time as for gq_tlsconn_receive.  It may be
   called from inside the sign event.  GQ_ERR_INVAL if nothing is waiting or
   the signature is empty or longer than GQ_SIGNATURE_MAX (the connection
   goes on waiting); any other status is the failure of the connection,
   which has been reported through the closed event.  */
int gq_tlsconn_sign_complete (gq_tlsconn *c, const uint8_t *sig, size_t len,
                              uint64_t now_ns);

/* The signature cannot be made.  The connection ends with
   internal_error, reported through the closed event as GQ_ERR_HANDLER.
   GQ_OK, or GQ_ERR_INVAL if nothing is waiting.  */
int gq_tlsconn_sign_fail (gq_tlsconn *c);

int gq_tlsconn_is_connected (const gq_tlsconn *c);
int gq_tlsconn_is_closed (const gq_tlsconn *c);

/* Records protected in each direction since the last key change; mostly
   for tests.  */
uint64_t gq_tlsconn_write_seq (const gq_tlsconn *c);
uint64_t gq_tlsconn_read_seq (const gq_tlsconn *c);

#ifdef __cplusplus
}
#endif

#endif /* QUICKSTEP_TLSCONN_H */
