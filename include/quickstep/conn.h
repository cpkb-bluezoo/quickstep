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

/* QUIC connection (RFC 9000, RFC 9001, loss detection of RFC 9002).

   A gq_conn is one QUIC connection as a pure state machine.  It owns no
   socket, thread or timer; the caller moves datagrams and time:

     gq_conn_recv     a datagram arrived (from the peer's address);
     gq_conn_send     ask for the next datagram to transmit, until none;
     gq_conn_timeout  when to call gq_conn_on_timeout next;

   Time is supplied by the caller, as NOW_NS: nanoseconds since the Unix
   epoch, on a clock that does not go backwards, the same in every call and
   for every connection (the same time the TLS and DTLS engines take).  The
   library reads no clock of its own, so it behaves identically under a
   simulated one.  Every call that can change what to send or when takes the
   current time, and the times it hands back (gq_conn_timeout) are on the
   same clock.  It is also the time at which the peer's certificate must be
   valid and at which tokens are issued and checked.  A connection keeps
   microseconds inside, which is finer than anything it measures.

   What the connection does: the handshake (the TLS 1.3 engine in QUIC
   mode carried in CRYPTO frames over the Initial, Handshake and 1-RTT
   packet number spaces), packet protection and key updates, ACK
   generation, RTT estimation, loss detection and probe timeouts,
   retransmission of lost frames, connection ID management, flow control
   at both levels, streams, idle timeout, connection close and stateless
   reset detection, and the anti-amplification limit of a server.

   Events reach the application through gq_conn_events.  Callbacks run
   synchronously inside the call that caused them and must not call
   gq_conn_free; they may call the stream functions.

   Congestion control is CUBIC (RFC 9438) or NewReno (RFC 9002 section 7),
   chosen with gq_conn_config.congestion_control, with HyStart++ (RFC 9406)
   in slow start, and bulk stream data is paced over the round trip (RFC
   9002 section 7.7), which makes gq_conn_timeout return the time the pacer
   next has credit while data is being held back.

   ECN (RFC 9000 section 13.4, RFC 9002 section 7.1) is supported for an
   application that passes on the ECN field of the IP header of each datagram
   (gq_conn_recv_ecn) and sets it on those it sends (gq_conn_send_ecn): the
   connection marks 1-RTT packets ECT(0) when the path is found to keep the
   marks, counts the peer's, and takes an increase in its CE count as
   congestion.

   Version negotiation is both RFC 9000 section 6 (a client restarts after
   a Version Negotiation packet) and RFC 9368 (compatible negotiation
   between v1 and v2 during the handshake, with downgrade protection).

   Path validation and migration (RFC 9000 sections 8.2 and 9) work on
   opaque addresses the caller supplies (gq_conn_recv_path,
   gq_conn_send_path): a peer that moves is followed and validated, and a
   client can migrate or probe paths itself.  A server can offer a
   preferred address (gq_conn_config.preferred_address), which a client is
   told of (the preferred_address event) and takes up with
   gq_conn_migrate_preferred.

   Unreliable DATAGRAM frames (RFC 9221) are supported when enabled.

   Many connections behind one socket are handled by the endpoint layer
   (endpoint.h), which routes datagrams to them.

   0-RTT (RFC 9001 section 4.6) is supported for QUIC v1 and v2 sessions.

   There is no multipath.  */

#ifndef QUICKSTEP_CONN_H
#define QUICKSTEP_CONN_H

#include <stddef.h>
#include <stdint.h>

#include <quickstep/packet.h>
#include <quickstep/tls.h>
#include <quickstep/qlog.h>
#include <quickstep/tparams.h>
#include <quickstep/token.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Transport error codes (RFC 9000 section 20.1).  */
enum gq_transport_error
{
  GQ_QERR_NO_ERROR = 0x0,
  GQ_QERR_INTERNAL = 0x1,
  GQ_QERR_CONNECTION_REFUSED = 0x2,
  GQ_QERR_FLOW_CONTROL = 0x3,
  GQ_QERR_STREAM_LIMIT = 0x4,
  GQ_QERR_STREAM_STATE = 0x5,
  GQ_QERR_FINAL_SIZE = 0x6,
  GQ_QERR_FRAME_ENCODING = 0x7,
  GQ_QERR_TRANSPORT_PARAMETER = 0x8,
  GQ_QERR_CONNECTION_ID_LIMIT = 0x9,
  GQ_QERR_PROTOCOL_VIOLATION = 0xa,
  GQ_QERR_INVALID_TOKEN = 0xb,
  GQ_QERR_APPLICATION = 0xc,
  GQ_QERR_CRYPTO_BUFFER = 0xd,
  GQ_QERR_KEY_UPDATE = 0xe,
  GQ_QERR_AEAD_LIMIT = 0xf,
  GQ_QERR_NO_VIABLE_PATH = 0x10,
  GQ_QERR_VERSION_NEGOTIATION = 0x11,	/* RFC 9368.  */
  GQ_QERR_CRYPTO_BASE = 0x100	/* Plus the TLS alert.  */
};

/* Why a connection ended.  */
enum gq_close_source
{
  GQ_CLOSE_LOCAL = 1,		/* We closed it (gq_conn_close or an error).  */
  GQ_CLOSE_PEER,		/* The peer sent CONNECTION_CLOSE.  */
  GQ_CLOSE_IDLE,		/* The idle timeout expired.  */
  GQ_CLOSE_RESET		/* A stateless reset arrived.  */
};

/* A network path, as opaque bytes the caller chooses (normally the packed IP
   address and port).  The library never interprets them; it only compares
   them.  An empty address (len 0) means unspecified.  */
typedef struct gq_addr
{
  uint8_t len;
  uint8_t data[31];
} gq_addr;

typedef struct gq_path
{
  gq_addr local, remote;
} gq_path;

typedef struct gq_conn_close_info
{
  enum gq_close_source source;
  int application;		/* Error space: application or transport.  */
  uint64_t error;
  uint64_t frame_type;		/* Transport errors from the peer.  */
  const uint8_t *reason;	/* Valid during the callback only.  */
  size_t reason_len;
} gq_conn_close_info;

typedef struct gq_conn_events
{
  void *user;
  /* The handshake completed (for a server, the client's Finished was
     verified).  Streams may be opened from here on.  */
  void (*connected) (void *user, const gq_tls_info *info);
  /* The peer opened a stream (its first frame arrived).  Streams with a
     lower id of the same type are opened first, as the RFC requires.  */
  void (*stream_opened) (void *user, uint64_t id);
  /* Stream data in order, exactly once.  FIN marks the end and may come
     with no data.  Return nonzero to abort the connection.  */
  int (*stream_data) (void *user, uint64_t id, const uint8_t *data,
                      size_t len, int fin);
  /* The peer abandoned its sending side with RESET_STREAM.  */
  void (*stream_reset) (void *user, uint64_t id, uint64_t error);
  /* The peer asked us to stop sending (STOP_SENDING).  The sending side
     has been reset with the same error already.  */
  void (*stream_stopped) (void *user, uint64_t id, uint64_t error);
  /* Room appeared in a stream's send buffer after it had been full.  */
  void (*stream_writable) (void *user, uint64_t id);
  /* Both halves of the stream are finished and its state was released.  */
  void (*stream_closed) (void *user, uint64_t id);
  /* The peer allowed more streams (MAX_STREAMS) after gq_conn_stream_open
     had refused one with GQ_ERR_RANGE because it had used them all: COUNT
     streams of the kind (BIDI nonzero for bidirectional) can be opened now,
     which is gq_conn_streams_available.  Told once for each time the limit
     was hit, not for every increase, so a peer that raises it with every
     stream that closes does not call this for each one.  */
  void (*streams_available) (void *user, int bidi, uint64_t count);
  /* The connection ended (closing or draining).  Called at most once.  */
  void (*closed) (void *user, const gq_conn_close_info *info);
  /* Connection IDs we accept: for the endpoint's routing table.  The
     token is the stateless reset token bound to it.  */
  void (*cid_issued) (void *user, const uint8_t *cid, size_t len,
                      const uint8_t token[GQ_RESET_TOKEN_LEN]);
  void (*cid_retired) (void *user, const uint8_t *cid, size_t len);
  /* An unreliable datagram arrived (RFC 9221).  */
  void (*datagram) (void *user, const uint8_t *data, size_t len);
  /* Fate of a datagram queued with gq_conn_datagram_send, by the id it
     returned: the packet carrying it was acknowledged, or declared lost.
     Datagrams are never retransmitted; what to do is up to the
     application.  Those still queued when the connection ends are silently
     dropped.  */
  void (*datagram_acked) (void *user, uint64_t id);
  void (*datagram_lost) (void *user, uint64_t id);
  /* Path validation and migration (RFC 9000 sections 8.2 and 9).  A path
     was validated; a path failed validation; the connection now sends on
     PATH (the peer migrated, we did, or we fell back after a failed
     validation).  */
  void (*path_validated) (void *user, const gq_path *path);
  void (*path_failed) (void *user, const gq_path *path);
  /* Server: the client's packets have started to arrive from PATH, which
     is not the one it has been using.  Return 0 to refuse to follow it: no
     PATH_CHALLENGE goes there, a PATH_CHALLENGE from there is not answered,
     and the connection stays on the path it is on.  For a server that keeps
     lists of the addresses it serves, which a client may not escape by
     moving.  Asked again of the same address only after ten seconds.  NULL
     allows any.  */
  int (*path_allowed) (void *user, const gq_path *path);
  void (*migrated) (void *user, const gq_path *path);
  /* Client: the server offers an address to move to (RFC 9000 section
     9.6), told once, when the handshake is confirmed.  PA has the server's
     addresses; the library cannot turn them into the application's own
     kind of address.  To take it up, build the gq_path (the server's
     address of a family the local socket can reach, and the local address
     to send from) and call gq_conn_migrate_preferred; to decline, do
     nothing.  */
  void (*preferred_address) (void *user, const gq_preferred_address *pa);
  /* Client: the server accepted (1) or rejected (0) the early data.  On
     rejection everything sent early is sent again in 1-RTT packets by
     the library; an application whose early data depended on the server's
     settings must redo that itself.  */
  void (*early_data_result) (void *user, int accepted);
  /* Client: NEW_TOKEN from the server, to keep for a later connection, with
     the QUIC version of this connection (the one it ended with, after
     compatible negotiation).  A token is good only for connections of the
     version it came from (RFC 9369 section 5): keep it with VERSION, and
     start the next connection in that version (gq_conn_config.version) to
     present it.  */
  void (*new_token) (void *user, const uint8_t *token, size_t len,
                     uint32_t version);
  /* Client: session ticket for resumption, with the QUIC version of this
     connection.  A ticket is good only for connections of the version it
     came from (RFC 9369 section 5): offer it (gq_tls_config.resume) only
     on a connection that starts in that version; a server refuses it
     otherwise and the handshake runs in full.  */
  void (*ticket) (void *user, const gq_tls_ticket *ticket, uint32_t version);
  /* Client: certificate validation.  Optional.  If set it is called in
     place of the check against gq_tls_config.trust (which may then be
     NULL), with the server's chain (leaf first, N certificates) and the
     name the connection was configured with, NULL when no SNI was given.
     Return 0 to accept the chain; nonzero refuses it and closes the
     connection with a bad_certificate crypto error.  It runs during the
     handshake and must not call back into the connection.  The chain is
     valid only for the duration of the call.  Accepting everything defeats
     the authentication of the server: use it for pinning, debugging and
     tests.  Not used by servers.  */
  int (*verify_peer) (void *user, const gq_slice *chain, size_t n,
                      const char *server_name);
  /* The signature for CertificateVerify, for credentials (a server's) or a
     client certificate whose private key is external (gq_privkey_external): a
     hardware module or a key service that signs for the application.  Sign DATA (LEN bytes) with
     SCHEME and give the result to gq_conn_sign_complete, from this call or
     any later one, or say with gq_conn_sign_fail that it cannot be made.
     DATA stays valid until then.  Return nonzero to close the connection
     now.  The server's Initial and Handshake packets so far go out as usual
     and the rest of its flight waits; the connection takes in what the
     client sends, and its idle timer runs, so an answer that takes longer
     than the idle timeout finds the connection gone.  Required of a
     connection whose key is external.  */
  int (*sign) (void *user, unsigned scheme, const uint8_t *data, size_t len);
} gq_conn_events;

/* The congestion controller (gq_conn_config.congestion_control).  Both run
   slow start with HyStart++ (RFC 9406) and pace what they send (RFC 9002
   section 7.7).  */
enum gq_cc_algorithm
{
  GQ_CC_DEFAULT = 0,		/* GQ_CC_CUBIC.  */
  GQ_CC_CUBIC,			/* RFC 9438: 0.7 on loss, a cubic recovery.  */
  GQ_CC_NEWRENO,		/* RFC 9002 section 7: halve on loss.  */
  GQ_CC_BBR			/* BBRv3, draft-ietf-ccwg-bbr-07: a model of the
				   path's rate and delay, not a reaction to
				   loss.  */
};

/* Zero means the default in every field.  */
typedef struct gq_conn_config
{
  /* Versions (RFC 9369, RFC 9368).  VERSIONS lists those this endpoint
     is willing to use, most preferred first; empty means GQ_VERSION_2 and
     GQ_VERSION_1, newest first, or just VERSION if that is set.  A server
     serves any Initial whose version is listed and then follows the
     client's own order among the compatible versions both list (v1 and v2
     are compatible), switching the connection during the handshake if
     that is not the version the client started with.  A client starts in
     VERSION, or if that is zero in the oldest listed version, the one a
     server is most likely to parse (RFC 9368 section 2.5), offering the
     compatible others; it restarts after a Version Negotiation packet with
     the first listed version the server has, and accepts a compatible
     switch to a listed version.  */
  uint32_t version;
  uint32_t versions[GQ_TP_MAX_VERSIONS];
  size_t n_versions;
  uint64_t idle_timeout_ms;		/* 0: 30000.  */
  /* A client with a bidirectional stream open sends a PING once half the
     idle timeout has passed without hearing from the peer, so that a slow
     response, or a session that is quiet, is not cut off by the timeout
     (RFC 9000 section 10.1.2).  A server never does, so that a peer cannot
     hold its connections open by acknowledging.  Nonzero turns it off.  */
  int no_keepalive;
  /* The peer may ask, with ACK_FREQUENCY and IMMEDIATE_ACK frames
     (draft-ietf-quic-ack-frequency-14), for fewer acknowledgements than the
     one in two packets, within 25 milliseconds, that is the default.  The
     transport parameter min_ack_delay says how little delay the peer may
     ask for, in microseconds: 0 is 1000.  Nonzero no_ack_frequency leaves
     the parameter out, takes no notice of the frames, and sends none.  */
  uint64_t min_ack_delay_us;
  int no_ack_frequency;
  /* Keys are replaced (RFC 9001 section 6) after this many packets sent
     under them, before the limit on what one key may protect.  0: 2^22,
     which is also the most that is taken.  An endpoint that only
     acknowledges sends a PING so that the peer's answer lets it update.  */
  uint64_t key_update_packets;
  /* The round trip time assumed until one is measured, in microseconds
     (RFC 9002 section 6.2.2: 333 ms unless the endpoint knows better).  It
     sets how soon the first probes go out and how fast they back off, so a
     client that knows its path is short, or that must finish a handshake
     within a peer's own short timeout under heavy loss, can use less.  0:
     333000.  */
  uint64_t initial_rtt_us;
  /* Congestion control: a gq_cc_algorithm.  Any other value is taken as the
     default.  */
  int congestion_control;
  uint64_t initial_max_data;		/* 0: 1 MiB.  */
  uint64_t initial_max_stream_data;	/* Each stream type; 0: 256 KiB.  */
  /* Receive windows are tuned to the round trip (RFC 9000 section 4.2): the
     credit given a peer starts at initial_max_data and
     initial_max_stream_data, and each time it has to be raised again within
     two round trips of the last, the window was what held the peer back and
     is doubled, up to these.  Without that a transfer is held to one window
     per round trip however fast the path.  0: 16 MiB and 8 MiB.  A ceiling
     no larger than the initial value turns the tuning off; a window is never
     made smaller.  */
  uint64_t max_data_ceiling;
  uint64_t max_stream_data_ceiling;
  uint64_t initial_max_streams_bidi;	/* 0: 100.  */
  uint64_t initial_max_streams_uni;	/* 0: 100.  */
  size_t send_buffer;			/* Per stream; 0: 256 KiB.  */
  /* The largest datagram to send, which path MTU discovery tries to reach:
     datagrams start at 1200 bytes and, once the handshake is confirmed,
     probes find how much more the path takes, up to this and what the peer
     accepts.  0: 1452.  Within 1200 and 2048.  Receive buffers must hold it.  */
  size_t max_udp_payload;
  size_t cid_len;			/* Our connection IDs; 0: 8.  */
  unsigned active_cid_limit;		/* 0: 4 (2 to 8).  */
  int disable_active_migration;
  /* The latency spin bit (RFC 9000 section 17.4).  Zero, the default, is
     the RFC's behaviour: it is on for most connections and, as the RFC
     requires, off for a random one in every eight, and again drawn afresh
     when the connection moves to another path.  Nonzero turns it off for
     every connection; the bit is then sent as a random value in each
     packet, which reveals nothing, and what the peer sends is ignored.  */
  int disable_spin_bit;
  /* Packets that arrive before the keys to read them (RFC 9001 section
     5.7): a Handshake or 1-RTT packet ahead of the handshake data that
     brings its keys, a 0-RTT packet ahead of the Initial.  At most this many
     are held, per connection, and tried again when the keys come, instead of
     being dropped for the peer to send again.  0: 16.  Negative: none are
     held.  Each takes up to a datagram's worth of memory.  */
  int max_buffered_packets;
  /* Server (RFC 9000 section 9.6): an address clients may move to, named
     for each connection as it starts.  Called once, with CLIENT the path of
     the first Initial (its fields empty if the caller gave no path), to
     fill in OUT: in ipv4/ipv4_port and ipv6/ipv6_port the addresses and
     ports of the server, for either family or both; a family with no port
     or an address of zeros is not offered.  Return nonzero to offer them,
     0 to offer none; the connection chooses the connection ID and
     stateless reset token that go with them (sequence number 1).  NULL:
     none are offered.  The server must receive on, and send from, the
     addresses it names.  */
  int (*preferred_address) (void *user, const gq_path *client,
                            gq_preferred_address *out);
  void *preferred_address_user;
  /* Unreliable DATAGRAM frames (RFC 9221).  MAX_DATAGRAM_FRAME_SIZE is the
     largest frame we accept, advertised to the peer; 0 (the default)
     switches DATAGRAM off.  DATAGRAM_QUEUE bounds the bytes waiting to be
     sent (0: 64 KiB), whether or not we accept any.  */
  uint64_t max_datagram_frame_size;
  size_t datagram_queue;
  /* Client: a token from an earlier connection's NEW_TOKEN, sent in the
     first Initial (copied; at most 512 bytes).  The connection must start in
     the version the token was given for (VERSION above); a server takes no
     token of another version, and makes the client prove its address
     again.  */
  const uint8_t *token;
  size_t token_len;
  /* The path the connection starts on, if known: a client's is its socket
     and the server's address.  Otherwise the first datagram received
     defines it.  */
  gq_path path;
  /* Stateless reset tokens (RFC 9000 section 10.3): if set, called for each
     connection ID we issue to supply its token, so an endpoint can derive
     tokens from a key and answer for connections it no longer has.
     Otherwise tokens are random.  */
  void (*reset_token) (void *user, const uint8_t *cid, size_t len,
                       uint8_t token[GQ_RESET_TOKEN_LEN]);
  void *reset_user;
  /* Connection ID generation (draft-ietf-quic-load-balancers): if set,
     called instead of a random choice for every connection ID this
     connection mints (the first one and each NEW_CONNECTION_ID), to fill
     LEN bytes (always CID_LEN above) into OUT.  A nonzero return drops
     that ID (issuance stops; existing IDs are unaffected).  quiclb.h
     provides one (gq_quiclb_cid_gen) from a gq_quiclb_config, whose
     gq_quiclb_cid_len must then be CID_LEN.  Otherwise IDs are random.  */
  int (*cid_gen) (void *user, uint8_t *out, size_t len);
  void *cid_gen_user;
  /* 0-RTT, client (RFC 9001 section 4.6): the server's transport parameters
     from the connection that issued the session offered in
     gq_tls_config.resume, as returned by gq_conn_get_peer_params.  With them
     and gq_tls_config.early_data set, streams can be opened and written and
     datagrams sent before the handshake completes; the session must come
     from a connection of the version this one starts in, so pin
     VERSION (and list only it).  */
  const uint8_t *resume_params;
  size_t resume_params_len;
  /* Whether two addresses are those of one host, differing at most in the
     port, which the library cannot tell from their bytes.  A peer that
     turns up at another port of the same host (a NAT rebinding) is likely
     on the same path, so, as RFC 9000 section 9.4 says, its congestion
     controller and round trip time estimate are kept; they are reset for
     any other change.  Return nonzero for the same host.  Without it, any
     change resets them.  */
  int (*same_host) (void *user, const gq_addr *a, const gq_addr *b);
  void *same_host_user;
  /* Server: what the host part of an address is, as
     gq_admit_config.host_of says (listen.h), for the tokens a connection
     sends after the client's address changes: RFC 9000 section 9.3 has the
     server send new address validation tokens once it has verified a new
     client address, bound to that address, or to its host part if this is
     set.  Without it they are bound to the whole address.  */
  size_t (*host_of) (void *user, const uint8_t *addr, size_t len,
                     uint8_t *out);
  void *host_of_user;
  /* qlog (qlog.h): if set, called with each event of
     draft-ietf-quic-qlog-quic-events the connection produces, of the
     importance QLOG_IMPORTANCE (a gq_qlog_importance) and the ones before it:
     0, the default, is all of them.  The callback must not call the
     connection (but for what its CONN argument allows to read).  QLOG_RAW
     is how many bytes of the data of each CRYPTO, STREAM, DATAGRAM and
     NEW_TOKEN frame to include, as hex, in the events that carry frames; 0,
     the default, logs their lengths and none of the bytes, which can be
     secret or personal.  Nonzero also logs stateless reset tokens, which
     are secrets (whoever has one can end the connection).  */
  gq_qlog_fn qlog;
  void *qlog_user;
  int qlog_importance;
  size_t qlog_raw;
  /* How to write a path's addresses in qlog events: the library does not
     know what the bytes of a gq_addr mean.  Writes the address as text in
     IP (at most IPCAP bytes with the NUL) and its port, and returns 4 or 6
     for the family, or 0 if it cannot tell.  Without it events carry no
     addresses (the draft lets a stack that does not handle sockets leave
     them out).  */
  int (*qlog_addr) (void *user, const gq_addr *addr, char *ip, size_t ipcap,
                    uint16_t *port);
} gq_conn_config;

/* What the admission step (listen.h) learned about a client's first
   Initial, given to gq_conn_server_accept.  */
typedef struct gq_conn_accept
{
  int validated;		/* The client proved its address (a token).  */
  gq_cid odcid;			/* Original destination ID after a Retry
				   (len 0: no Retry happened).  */
  gq_cid retry_scid;		/* The ID the server chose in the Retry: it
				   becomes our first source ID.  */
  const gq_token_keys *token_keys;	/* Non-NULL: send NEW_TOKEN after the
				   handshake.  Must outlive the connection.  */
  uint8_t addr[64];		/* The client's address as bound to NEW_TOKEN
				   tokens: its host part (listen.h).  */
  size_t addr_len;
} gq_conn_accept;

typedef struct gq_conn gq_conn;

enum gq_conn_state
{
  GQ_CONN_HANDSHAKE = 1,
  GQ_CONN_ESTABLISHED,
  GQ_CONN_CLOSING,	/* We closed; answering the peer's packets.  */
  GQ_CONN_DRAINING,	/* The peer closed; silent.  */
  GQ_CONN_DONE		/* The closing period ended: free it.  */
};

/* Create a client.  The ClientHello is queued; call gq_conn_send.  TLS
   must have ALPN set; the connection sets the QUIC fields itself.  */
int gq_conn_client_new (gq_conn **out, const gq_conn_config *config,
                        const gq_tls_config *tls,
                        const gq_conn_events *events, uint64_t now_ns);

/* Create a server.  The first Initial datagram, passed to gq_conn_recv,
   fixes the connection IDs and Initial keys; the endpoint layer picks
   which connection gets which datagram.  */
int gq_conn_server_new (gq_conn **out, const gq_conn_config *config,
                        const gq_tls_server_config *tls,
                        const gq_conn_events *events, uint64_t now_ns);

/* As gq_conn_server_new, with the outcome of address validation: after a
   Retry the connection must use the ID the Retry chose, and it reports the
   original destination ID in its transport parameters.  */
int gq_conn_server_accept (gq_conn **out, const gq_conn_config *config,
                           const gq_tls_server_config *tls,
                           const gq_conn_events *events, uint64_t now_ns,
                           const gq_conn_accept *accept);

void gq_conn_free (gq_conn *c);

/* Process one UDP datagram, decrypting it IN PLACE.  Returns GQ_OK when
   it was handled (including when it was ignored, as invalid or
   undecryptable packets are); a negative status only for an internal
   failure.  A protocol violation by the peer closes the connection and
   is reported through the closed event, not the return value.  */
int gq_conn_recv (gq_conn *c, uint64_t now_ns, uint8_t *data, size_t len);

/* The same with the network path.  gq_conn_recv_path tells the connection
   where the datagram came from (FROM may be NULL: no path information,
   which disables migration handling).  gq_conn_send_path also reports where
   the datagram must go and from which local address (*TO, which may be
   NULL); most datagrams go to the current path, but probing datagrams
   (PATH_CHALLENGE, and PATH_RESPONSE to a challenge that arrived on another
   path) go elsewhere and must be sent there exactly.  */
int gq_conn_recv_path (gq_conn *c, uint64_t now_ns, const gq_path *from,
                       uint8_t *data, size_t len);

/* Explicit Congestion Notification (RFC 9000 section 13.4).  The library
   does not touch sockets, so the application passes on the ECN field of the
   IP header of each datagram it receives: one of gq_ecn.  */
enum gq_ecn
{
  GQ_ECN_NOT_ECT = 0,		/* Not ECN-capable transport.  */
  GQ_ECN_ECT1 = 1,		/* ECN-capable transport (1).  */
  GQ_ECN_ECT0 = 2,		/* ECN-capable transport (0).  */
  GQ_ECN_CE = 3			/* Congestion experienced.  */
};

/* As gq_conn_recv_path, with the ECN field of the datagram.  The packets in
   it are counted by codepoint for the ACK frames that go back to the peer
   (section 13.4.1), and one marked CE is acknowledged at once.  Returns
   GQ_ERR_INVAL if ECN is not one of gq_ecn.  gq_conn_recv and
   gq_conn_recv_path are this with GQ_ECN_NOT_ECT.  */
int gq_conn_recv_ecn (gq_conn *c, uint64_t now_ns, const gq_path *from,
                      int ecn, uint8_t *data, size_t len);

/* Where ECN validation (RFC 9000 section 13.4.2) has got to on the path the
   connection sends on.  */
enum gq_ecn_state
{
  GQ_ECN_OFF = 0,		/* Not begun: the application has not used
				   gq_conn_send_ecn, or no 1-RTT packet has
				   been sent in a call to it.  */
  GQ_ECN_TESTING,		/* The first packets are marked ECT(0).  */
  GQ_ECN_UNKNOWN,		/* Those are out; none marked until the peer's
				   counts say whether the path keeps the marks.  */
  GQ_ECN_CAPABLE,		/* Validated: packets are marked, and an
				   increase in the peer's CE count is
				   congestion.  */
  GQ_ECN_FAILED			/* The path loses, clears or misreports the
				   marks: not marked any more.  */
};
int gq_conn_send_path (gq_conn *c, uint64_t now_ns, uint8_t *out, size_t cap,
                       size_t *len, gq_path *to);

/* As gq_conn_send_path, and *ECN (a gq_ecn) is the ECN field to give the IP
   header of the datagram, which the application must set (IP_TOS or an
   ancillary message; the library does not touch sockets).  Calling this
   instead of gq_conn_send_path is what lets the connection mark packets
   ECT(0) and test whether the path allows it; the datagrams of
   gq_conn_send_path are never marked.  Only 1-RTT packets on the current
   path are, so a path that drops marked packets cannot break the
   handshake.  TO may be NULL.  */
int gq_conn_send_ecn (gq_conn *c, uint64_t now_ns, uint8_t *out, size_t cap,
                      size_t *len, gq_path *to, int *ecn);

/* The application's send of a datagram of SIZE bytes, built by one of the
   calls above, failed because it is larger than the local interface or
   route carries (EMSGSIZE).  The datagram is dropped as if the network had
   lost it, but is not waited for: a path MTU probe of that size is ruled out
   at once, and a datagram of a size the connection was using takes it back
   to 1200 bytes and searches again below SIZE, where otherwise the
   connection would wait for several timeouts to learn the same (RFC 8899
   section 4.4).  */
void gq_conn_send_too_big (gq_conn *c, uint64_t now_ns, size_t size);

/* The certificate chain the peer presented and that was accepted, leaf
   first, N certificates, in DER.  A client gets the server's; a server gets
   the client's, which exists only if the server asked for one (client_auth
   in its gq_tls_server_config) and the client sent it.  Valid until the
   connection is freed; from the connected event on.  GQ_ERR_UNAVAILABLE if
   there is none: the handshake is not done, the session was resumed (no
   certificates are exchanged), or the server did not ask and the client
   sent none.  */
int gq_conn_get_peer_chain (const gq_conn *c, const gq_slice **chain,
                            size_t *n);

/* The path the connection currently sends on; GQ_ERR_UNAVAILABLE if it is
   not known yet.  */
int gq_conn_get_path (const gq_conn *c, gq_path *path);

/* Start validating PATH without moving to it: a PATH_CHALLENGE goes out on
   it and the path_validated or path_failed event follows.  Returns GQ_OK,
   GQ_ERR_INVAL (handshake not confirmed, or the path is the current one),
   GQ_ERR_RANGE (no unused peer connection ID, or too many paths under
   validation).  Each new path needs a fresh peer connection ID so the
   paths cannot be linked (RFC 9000 section 9.5).  */
int gq_conn_probe_path (gq_conn *c, uint64_t now_ns, const gq_path *path);

/* Client: migrate to PATH (RFC 9000 section 9.2): validate it, then move
   there and retire the old connection ID; the migrated event reports it.
   An already validated path is used at once.  GQ_ERR_UNAVAILABLE if the
   server forbids active migration (disable_active_migration) or this is a
   server; other errors as gq_conn_probe_path.  */
int gq_conn_migrate (gq_conn *c, uint64_t now_ns, const gq_path *path);

/* Client: migrate to the preferred address the server offered (see the
   preferred_address event), PATH being that address as the application
   writes it.  As gq_conn_migrate: the path is validated, then used, and
   the old connection ID retired; the packets to it carry the connection ID
   the server offered with the address.  Unlike gq_conn_migrate it is
   allowed when the server set disable_active_migration (RFC 9000 section
   18.2).  GQ_ERR_UNAVAILABLE if this is a server or the server offered
   nothing usable (or it was used already); other errors as
   gq_conn_migrate.  */
int gq_conn_migrate_preferred (gq_conn *c, uint64_t now_ns,
                               const gq_path *path);

/* Produce the next datagram into OUT (capacity CAP, which must be at
   least 1200 bytes and the size of the datagrams in use now, which
   gq_conn_stats reports as max_datagram_size).  *LEN is 0 when there is
   nothing to send now.  Path MTU discovery sends a probe only when CAP holds
   it, so give the configured max_udp_payload.  */
int gq_conn_send (gq_conn *c, uint64_t now_ns, uint8_t *out, size_t cap,
                  size_t *len);

/* The time (nanoseconds, on the clock of the calls) at which
   gq_conn_on_timeout must be called, or 0 if no timer is armed.  Besides the loss, ACK, path and idle timers this includes the
   pacer's: when stream data is waiting for pacing credit, send again at or
   after that time (the call to gq_conn_on_timeout is harmless).  */
uint64_t gq_conn_timeout (const gq_conn *c);
void gq_conn_on_timeout (gq_conn *c, uint64_t now_ns);

/* Close the connection with CONNECTION_CLOSE.  APPLICATION selects the
   error space.  The connection lingers in the closing state (see
   gq_conn_state) so that stray packets get the close again.  */
int gq_conn_close (gq_conn *c, uint64_t now_ns, int application,
                   uint64_t error, const char *reason);

enum gq_conn_state gq_conn_state (const gq_conn *c);
int gq_conn_is_established (const gq_conn *c);

/* Version in use.  */
uint32_t gq_conn_version (const gq_conn *c);

/* Our first source connection ID, which a server endpoint routes by.
   Also: the Destination Connection ID of the first Initial (a server
   endpoint routes by it until the client switches).  */
const uint8_t *gq_conn_initial_dcid (const gq_conn *c, size_t *len);

/* The Destination Connection ID of the first Initial the client sent, which
   does not change over the connection (after a Retry gq_conn_initial_dcid
   names the server's choice instead).  This is what to name a qlog by.  A
   server only knows it once the first Initial has arrived.  */
const uint8_t *gq_conn_original_dcid (const gq_conn *c, size_t *len);

/* ---- 0-RTT ---- */

/* The server's transport parameters, encoded, as received: keep them with
   the session ticket and pass them as resume_params next time.  */
int gq_conn_get_peer_params (const gq_conn *c, uint8_t *out, size_t cap,
                             size_t *len);

/* Encrypted Client Hello (RFC 9849) on this connection, as gq_tls_ech_status
   and gq_tls_ech_retry_configs say of its TLS engine, which a connection that
   was closed because ECH was not accepted (a CONNECTION_CLOSE with
   CRYPTO_ERROR 121, ech_required) still has: the application is told here
   what to try next.  The configurations last as long as the connection.
   Set gq_tls_config.ech_config_list, or the server's keys, to use it.  */
int gq_conn_ech_status (const gq_conn *c);
int gq_conn_ech_retry_configs (const gq_conn *c, const uint8_t **list,
                               size_t *len);

/* Server: nonzero while the data being delivered arrived in a 0-RTT packet.
   Such data can be replayed by an attacker (RFC 8446 section 8): do only what
   is safe to do twice, or wait until the handshake completes.  */
int gq_conn_early_data_active (const gq_conn *c);

/* Client: 1 if the server accepted early data, 0 if it rejected it, -1 if not
   known yet or none was offered.  */
int gq_conn_early_data_accepted (const gq_conn *c);

/* Whether the peer has shown it can receive at its address: always for a
   client (the server's address is the one it chose); for a server once the
   peer has answered with a Handshake packet, or came with a valid token, or
   a packet of its was received on a path it has since validated.  A server
   that sends to an unvalidated peer is held to the anti-amplification
   limit.  */
int gq_conn_peer_validated (const gq_conn *c);

/* 1 while the connection waits for the signature the sign event
   asked for.  */
int gq_conn_sign_pending (const gq_conn *c);

/* The signature SIG (LEN bytes, at most GQ_SIGNATURE_MAX) that the
   sign event asked for.  The rest of the handshake flight is queued and goes
   out with the next packets gq_conn_send makes, so call that and
   gq_conn_timeout again afterwards as after any input.  NOW_NS is the time as
   for gq_conn_recv.  It may be called from inside the sign event.  GQ_ERR_INVAL
   if nothing is waiting (or the connection has ended) or the signature is
   empty or too long, in which case the connection goes on waiting; another
   status means the handshake failed and the connection is closing.  A
   signature that is wrong is found by the client, which closes the
   connection.  */
int gq_conn_sign_complete (gq_conn *c, const uint8_t *sig, size_t len,
                           uint64_t now_ns);

/* The signature cannot be made.  The connection closes with the
   crypto error for internal_error.  GQ_OK, or GQ_ERR_INVAL if nothing is
   waiting.  */
int gq_conn_sign_fail (gq_conn *c, uint64_t now_ns);

/* ---- Endpoint support ---- */

/* What an endpoint layer needs to route datagrams to this connection: the
   connection IDs it answers to (gq_conn_local_cids, then cid_issued and
   cid_retired as they change), and a note that the connection may have
   something to send, given after any call that can produce output (stream
   writes, datagrams, close, ...).  All optional.  */
typedef struct gq_conn_router
{
  void *user;
  void (*cid_issued) (void *user, gq_conn *conn, const uint8_t *cid,
                      size_t len);
  void (*cid_retired) (void *user, gq_conn *conn, const uint8_t *cid,
                       size_t len);
  void (*wake) (void *user, gq_conn *conn);
  /* The peer gave a stateless reset token for one of its connection IDs: a
     datagram ending in it, arriving for no known connection, is a reset for
     this one (see gq_conn_stateless_reset).  */
  void (*peer_token) (void *user, gq_conn *conn,
                      const uint8_t token[GQ_RESET_TOKEN_LEN]);
} gq_conn_router;

/* A datagram ending in TOKEN arrived for no connection, and the endpoint
   found that TOKEN was given for an ID of this one.  If the ID is one in use
   (RFC 9000 section 10.3.1: the tokens of IDs not used, or retired, are not
   looked for) it is a stateless reset: the connection ends (draining),
   reported through the closed event, and 1 is returned.  Otherwise nothing
   happens and 0 is returned.  */
int gq_conn_stateless_reset (gq_conn *c, uint64_t now_ns,
                             const uint8_t token[GQ_RESET_TOKEN_LEN]);

void gq_conn_set_router (gq_conn *c, const gq_conn_router *router);

/* The connection IDs currently accepted; returns how many were stored (at
   most MAX).  */
size_t gq_conn_local_cids (const gq_conn *c, gq_cid *out, size_t max);

/* Every connection ID this connection mints from now on comes from GEN, as
   gq_conn_config.cid_gen would (NULL for random ones), which is how a server
   behind a load balancer follows a change of QUIC-LB configuration
   (draft-ietf-quic-load-balancers section 3.1: IDs of the old config id stop
   being routable when the balancer drops it).  The length of what GEN makes
   must still be gq_conn_config.cid_len.

   REPLACE is how many IDs to issue at once under GEN to replace the ones the
   peer holds: 0 only switches (the IDs issued stay, and the new ones come
   as they are retired or migration needs them), otherwise that many are sent
   in NEW_CONNECTION_ID frames, at most as many as are active, as the peer's
   active_connection_id_limit allows and as the connection has room for, and
   retire_prior_to retires every older one, which the peer then returns with
   RETIRE_CONNECTION_ID, after which spares are issued up to its limit.
   GQ_CID_REPLACE_ALL is every active one.  For a keyed QUIC-LB configuration
   that is the thing to ask; plaintext IDs (no key) are linkable whatever is
   done, and 1 is enough.

   GQ_ERR_INVAL for a connection whose handshake is not confirmed (when
   REPLACE is not 0) or a NULL C.  If no ID could be made, with an error from
   GEN or no room (the peer retires the old ones slowly), nothing changes and
   that error is returned: GQ_ERR_RANGE for no room.  */
#define GQ_CID_REPLACE_ALL ((size_t) -1)
int gq_conn_set_cid_gen (gq_conn *c, int (*gen) (void *user, uint8_t *out,
                                                 size_t len),
                         void *user, size_t replace);

/* ---- Streams ---- */

/* Open a stream we initiate.  Returns GQ_OK and the id, or GQ_ERR_RANGE
   if the peer's stream limit has been reached (retry after more credit
   arrives: the stream_writable-like signal is gq_conn_streams_available).
   Requires an established connection.  */
int gq_conn_stream_open (gq_conn *c, int bidi, uint64_t *id);

/* Streams of this kind we may still open.  */
uint64_t gq_conn_streams_available (const gq_conn *c, int bidi);

/* Queue data on a stream we can send on.  Returns the bytes accepted
   (fewer than LEN when the send buffer is full; wait for stream_writable
   ) or a negative status.  */
long gq_conn_stream_write (gq_conn *c, uint64_t id, const uint8_t *data,
                           size_t len);

/* End the sending side cleanly (FIN).  */
int gq_conn_stream_finish (gq_conn *c, uint64_t id);

/* Abandon the sending side (RESET_STREAM) or ask the peer to stop
   sending (STOP_SENDING).  */
int gq_conn_stream_reset (gq_conn *c, uint64_t id, uint64_t error);
int gq_conn_stream_stop_sending (gq_conn *c, uint64_t id, uint64_t error);

/* Withhold the receive credit of one stream (flow control, RFC 9000
   section 4.1).  Data keeps arriving until the peer has used what it was
   granted, and is delivered as usual; the limit is not raised meanwhile, so the
   peer stops.  Other streams and the connection's own credit are not
   affected.  Clearing HOLD raises the limit again from what has been
   delivered.  An application that cannot take more of a stream uses this
   instead of buffering without bound.  */
int gq_conn_stream_hold (gq_conn *c, uint64_t id, int hold);

/* Room left in the send buffer of a stream: what gq_conn_stream_write takes
   now.  The buffer holds what has not been acknowledged, up to
   gq_conn_config.send_buffer, so a stream the peer's flow control has
   stopped fills it and stays full, which is the backpressure; room returns,
   with a stream_writable event, as the peer takes data.  It is 0 once the
   sending side has been finished or reset (STOP_SENDING included) or the
   connection is closing, where a write fails and the writer has been told
   by stream_stopped or closed.  How long to wait for room is the caller's
   to bound, with its own timer.  */
size_t gq_conn_stream_room (const gq_conn *c, uint64_t id);

/* ---- DATAGRAM (RFC 9221) ---- */

/* The largest datagram payload gq_conn_datagram_send accepts now: what the
   peer agreed to and what fits a packet.  0 if the peer does not accept
   datagrams.  */
size_t gq_conn_datagram_max (const gq_conn *c);

/* Queue an unreliable datagram; *ID (may be NULL) names it in the acked and
   lost events.  It goes out in the next packet with room, subject to
   congestion control, and is dropped rather than retransmitted.  Returns
   GQ_OK; GQ_ERR_UNAVAILABLE if the peer did not enable DATAGRAM (or the
   handshake is not done); GQ_ERR_RANGE if LEN exceeds
   gq_conn_datagram_max; GQ_ERR_BUFSIZE if the send queue is full.  */
int gq_conn_datagram_send (gq_conn *c, const uint8_t *data, size_t len,
                           uint64_t *id);

/* Ask for our sending keys to be replaced (RFC 9001 section 6).  The
   library also does this by itself before the AEAD limits.  Returns
   GQ_ERR_INVAL when an update is not allowed yet.  */
int gq_conn_update_keys (gq_conn *c, uint64_t now_ns);

/* Statistics, mostly for tests.  */
typedef struct gq_conn_stats
{
  uint64_t packets_sent, packets_received, packets_lost;
  uint64_t bytes_sent, bytes_received;
  uint64_t srtt_us, min_rtt_us, rttvar_us;
  uint64_t bytes_in_flight;
  uint64_t cwnd, ssthresh;		/* Congestion controller state.  */
  uint64_t congestion_events;
  uint64_t pacing_rate_bps;		/* Bits per second; 0: not paced yet.  */
  uint64_t key_updates;
  unsigned pto_count;
  uint64_t path_validations, path_failures, migrations;
  uint64_t datagrams_sent, datagrams_received, datagrams_dropped;
  /* Packets received with each ECN codepoint, in all packet number spaces.  */
  uint64_t ecn_ect0_received, ecn_ect1_received, ecn_ce_received;
  int ecn_state;			/* A gq_ecn_state.  */
  uint64_t ecn_marked_sent;		/* Packets sent marked ECT(0).  */
  /* Path MTU discovery: the size of the datagrams being sent, and whether
     the search for a larger one has ended.  */
  uint64_t max_datagram_size;
  int pmtu_done;
  /* Packets held for want of the keys to read them, in all.  */
  uint64_t packets_buffered;
} gq_conn_stats;

void gq_conn_get_stats (const gq_conn *c, gq_conn_stats *st);

#ifdef __cplusplus
}
#endif

#endif /* QUICKSTEP_CONN_H */
