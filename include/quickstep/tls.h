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

/* TLS 1.3 handshake engine (RFC 8446).

   The engine is a reactive state machine.  It owns no socket, thread or
   timer and performs no I/O.  The embedding transport feeds it the bytes
   it receives and the engine reports what to do through the callbacks of
   a gq_tls_sink, all invoked synchronously from inside gq_tls_start and
   gq_tls_feed:

     send     handshake bytes to transmit, tagged with the encryption
              level whose keys must protect them;
     secret   a traffic secret to install for one direction of a level;
     ...

   The same engine serves QUIC (RFC 9001: handshake data travels in CRYPTO
   frames, one stream per level, and packet keys are derived from the
   secrets with gq_packet_keys_derive), TLS over TCP (a record layer maps
   levels to keys, and gq_traffic_keys derives them) and, later, DTLS 1.3.
   Only this module knows the handshake; the transport never inspects a
   handshake message.

   Levels: bytes at GQ_LEVEL_INITIAL are unprotected (ClientHello,
   ServerHello), GQ_LEVEL_EARLY is 0-RTT, GQ_LEVEL_HANDSHAKE covers
   EncryptedExtensions to Finished, GQ_LEVEL_APPLICATION everything after
   (tickets, KeyUpdate).  The engine checks that each message arrives at
   the right level and that no message straddles a key change.

   Failure: when the handshake cannot continue the engine calls
   sink->alert with the TLS alert code to send (RFC 8446 section 6.2; in
   QUIC the CRYPTO_ERROR is 0x100 plus that code), returns a negative
   status from the call that detected it, and refuses all further input.

   Ownership: the configuration is copied shallowly.  Every pointer in it
   (trust store, key, strings, arrays) must outlive the engine.  Slices
   handed to callbacks are valid only during the callback.  */

#ifndef QUICKSTEP_TLS_H
#define QUICKSTEP_TLS_H

#include <stddef.h>
#include <stdint.h>

#include <quickstep/crypto.h>
#include <quickstep/frame.h>	/* gq_slice */
#include <quickstep/keysched.h>
#include <quickstep/kx.h>
#include <quickstep/replay.h>
#include <quickstep/sign.h>
#include <quickstep/tickets.h>
#include <quickstep/trust.h>
#include <quickstep/dane.h>

#ifdef __cplusplus
extern "C" {
#endif

enum gq_level
{
  GQ_LEVEL_INITIAL = 0,
  GQ_LEVEL_EARLY = 1,
  GQ_LEVEL_HANDSHAKE = 2,
  GQ_LEVEL_APPLICATION = 3
};

enum gq_dir
{
  GQ_DIR_READ = 1,		/* Protects data we receive.  */
  GQ_DIR_WRITE = 2		/* Protects data we send.  */
};

/* Alert levels (RFC 5246 section 7.2) as sent on the wire; TLS 1.3 sends
   them but ignores them on receipt.  */
#define GQ_ALERT_LEVEL_WARNING 1
#define GQ_ALERT_LEVEL_FATAL 2

/* TLS alert codes (RFC 8446 section 6.2) the engine may send.  */
enum gq_alert
{
  GQ_ALERT_CLOSE_NOTIFY = 0,
  GQ_ALERT_UNEXPECTED_MESSAGE = 10,
  GQ_ALERT_BAD_RECORD_MAC = 20,
  GQ_ALERT_RECORD_OVERFLOW = 22,
  GQ_ALERT_HANDSHAKE_FAILURE = 40,
  GQ_ALERT_BAD_CERTIFICATE = 42,
  GQ_ALERT_UNSUPPORTED_CERTIFICATE = 43,
  GQ_ALERT_CERTIFICATE_REVOKED = 44,
  GQ_ALERT_CERTIFICATE_EXPIRED = 45,
  GQ_ALERT_CERTIFICATE_UNKNOWN = 46,
  GQ_ALERT_ILLEGAL_PARAMETER = 47,
  GQ_ALERT_UNKNOWN_CA = 48,
  GQ_ALERT_DECODE_ERROR = 50,
  GQ_ALERT_DECRYPT_ERROR = 51,
  GQ_ALERT_PROTOCOL_VERSION = 70,
  GQ_ALERT_INSUFFICIENT_SECURITY = 71,
  GQ_ALERT_INTERNAL_ERROR = 80,
  GQ_ALERT_USER_CANCELED = 90,
  GQ_ALERT_NO_RENEGOTIATION = 100,	/* TLS 1.2 only.  */
  GQ_ALERT_MISSING_EXTENSION = 109,
  GQ_ALERT_UNSUPPORTED_EXTENSION = 110,
  GQ_ALERT_NO_APPLICATION_PROTOCOL = 120,
  GQ_ALERT_ECH_REQUIRED = 121		/* RFC 9849.  */
};

/* A traffic secret for one direction at one level.  */
typedef struct gq_tls_secret
{
  enum gq_level level;
  enum gq_dir dir;
  enum gq_aead aead;		/* Negotiated AEAD.  */
  enum gq_hash hash;		/* Its hash (secret length).  */
  size_t len;
  uint8_t secret[GQ_MAX_HASH_LEN];
} gq_tls_secret;

/* Certificate compression algorithms (RFC 8879).  zstd is defined by the
   RFC and not done here.  */
enum gq_cert_compression
{
  GQ_CERTCOMP_ZLIB = 1,
  GQ_CERTCOMP_BROTLI = 2,
  GQ_CERTCOMP_ZSTD = 3
};

/* Whether ALG (an enum gq_cert_compression) was built in, which is a choice
   made when the library was configured (--with-compression).  */
int gq_certcomp_available (unsigned alg);

/* Outcome of a completed handshake.  */
typedef struct gq_tls_info
{
  uint16_t cipher_suite;
  uint16_t group;		/* Key exchange group used.  */
  uint8_t alpn[255];		/* Selected protocol, alpn_len bytes.  */
  size_t alpn_len;
  int hello_retry;		/* A HelloRetryRequest happened.  */
  int resumed;			/* The session was resumed from a ticket (PSK),
				   so no certificates were exchanged.  */
  int client_auth_requested;	/* Server asked for a client certificate.  */
  int client_auth_sent;		/* ...and we sent one (client), or the peer
				   sent one that we verified (server).  */
  int early_data_accepted;	/* 0-RTT data was accepted (both roles).  */
  /* Server side: the host name the client asked for, if any.  */
  char server_name[256];
  size_t server_name_len;
  /* The SignatureScheme (policy.h) of the server's CertificateVerify, and of
     the client's: what signed the handshake on each side, which a test or a
     log wants to know when a peer offers several.  0 where there was no such
     message (a resumed session, a client that sent no certificate, TLS
     1.2).  */
  uint16_t sig_scheme;
  uint16_t client_sig_scheme;
  /* record_size_limit (RFC 8449), once both sides have sent it, else 0: the
     largest protected record we may send, which is the peer's limit, and the
     largest we accept, which is ours.  Each counts the content type octet
     and any padding with the content, so a record carries one octet less
     content than the limit.  */
  uint16_t record_send_limit;
  uint16_t record_recv_limit;
  /* Certificate compression (RFC 8879): the enum gq_cert_compression
     algorithm the server's Certificate was sent with, the same for both
     ends, or 0 if it was not compressed (or there was none: a resumed
     session).  */
  uint16_t cert_compression;
  /* Encrypted Client Hello (RFC 9849): an enum gq_ech_status.  A connection
     that completes has GQ_ECH_NONE, GQ_ECH_GREASE (we sent a decoy and the
     server took no notice) or GQ_ECH_ACCEPTED; a rejected one does not
     complete.  */
  int ech;
  /* DANE: 0 if no TLSA records took part, else the usage (enum
     gq_tlsa_usage) of the record that authenticated the server, plus one.  */
  int dane;
} gq_tls_info;

/* What came of Encrypted Client Hello, as gq_tls_ech_status says.  */
enum gq_ech_status
{
  GQ_ECH_NONE = 0,		/* Not offered.  */
  GQ_ECH_GREASE = 1,		/* A decoy extension was sent (ech_grease).  */
  GQ_ECH_ACCEPTED = 2,		/* The server answered the real ClientHello.  */
  GQ_ECH_REJECTED = 3,		/* It did not: the handshake was with the outer
				   ClientHello and has been abandoned.  */
  GQ_ECH_OFFERED = 4		/* Offered, no answer yet.  */
};

/* A session ticket received from the server, with the PSK derived for
   it, ready to be stored for a later resumption.  */
typedef struct gq_tls_ticket
{
  gq_slice ticket;
  uint32_t lifetime;		/* Seconds.  */
  uint32_t age_add;
  uint32_t max_early_data;	/* 0 if 0-RTT is not offered.  */
  uint64_t received_ms;		/* When it arrived, by the engine's clock.  */
  uint16_t cipher_suite;
  enum gq_hash hash;
  size_t psk_len;
  uint8_t psk[GQ_MAX_HASH_LEN];
  uint8_t alpn[255];		/* Protocol of the connection it came from:  */
  size_t alpn_len;		/* early data is only valid for the same one.  */
} gq_tls_ticket;

/* A session ready to be stored and offered again: everything in a
   gq_tls_ticket, but with the ticket bytes copied into fixed storage so
   the value can be kept after the callback returns.  It contains the
   resumption PSK, a secret; wipe it with gq_tls_session_wipe.  */
typedef struct gq_tls_session
{
  uint8_t ticket[GQ_TICKET_MAX];
  size_t ticket_len;
  uint16_t cipher_suite;
  enum gq_hash hash;
  uint8_t psk[GQ_MAX_HASH_LEN];
  size_t psk_len;
  uint32_t lifetime;
  uint32_t age_add;
  uint32_t max_early_data;
  uint64_t received_ms;
  uint8_t alpn[255];
  size_t alpn_len;
  uint8_t server_name[255];	/* Verified name when stored; resume only
				   when server_name matches.  */
  size_t server_name_len;
} gq_tls_session;

/* Copy TICKET (as delivered by the ticket callback) into S.  Returns
   GQ_ERR_BUFSIZE if the server's ticket is larger than GQ_TICKET_MAX.  */
int gq_tls_session_store (gq_tls_session *s, const gq_tls_ticket *ticket);
/* Record the name the client verified for this session (call after store).
   A session is offered only when this name equals the server_name of the
   configuration that resumes it, so a client that sets a server_name and
   does not call this never resumes.  NULL or "" records that no name was
   given.  */
int gq_tls_session_bind_server_name (gq_tls_session *s, const char *name);
void gq_tls_session_wipe (gq_tls_session *s);

/* Flat encoding for saving a session to disk or a database; the result
   is sensitive.  Decoding validates its input.  */
int gq_tls_session_serialize (const gq_tls_session *s, uint8_t *out,
                              size_t cap, size_t *out_len);
int gq_tls_session_deserialize (gq_tls_session *s, const uint8_t *data,
                                size_t len);

/* Callbacks.  All are optional except send and secret.  Return 0 to
   continue, nonzero to abort the handshake (the engine then fails with
   GQ_ERR_HANDLER and an internal_error alert).  */
typedef struct gq_tls_sink
{
  void *user;
  int (*send) (void *user, enum gq_level level, const uint8_t *data,
               size_t len);
  int (*secret) (void *user, const gq_tls_secret *secret);
  /* The peer's quic_transport_parameters (QUIC mode only).  */
  int (*peer_params) (void *user, const uint8_t *data, size_t len);
  /* Certificate validation.  If set, replaces the built-in check against
     the configured trust store; return 0 to accept the chain.  */
  int (*verify_peer) (void *user, const gq_slice *chain, size_t n,
                      const char *server_name);
  /* The chain the peer presented, once it has been accepted (by the trust
     store or by verify_peer): leaf first, N certificates.  Valid for the
     duration of the call, so copy what is kept.  Not called for a peer
     that sent none, nor for a resumed session.  */
  void (*peer_chain) (void *user, const gq_slice *chain, size_t n);
  int (*ticket) (void *user, const gq_tls_ticket *ticket);
  /* Client: the server accepted (1) or rejected (0) the early data we
     offered.  Called when it is known (EncryptedExtensions, or a
     HelloRetryRequest, which always rejects).  On rejection everything
     sent as early data must be sent again under the handshake keys.  */
  int (*early_data) (void *user, int accepted);
  int (*complete) (void *user, const gq_tls_info *info);
  /* The engine is about to fail with this alert (sending it is the
     transport's job).  */
  int (*alert) (void *user, unsigned code);
  /* The signature for CertificateVerify, which the engine cannot make
     because the private key of its credentials is external
     (gq_privkey_external): a server's, or a client's when it answers a
     CertificateRequest with a certificate.  Sign DATA (LEN bytes: the content of RFC 8446
     section 4.4.3) with SCHEME, and give the signature to the engine with
     gq_tls_sign_complete, from this call or from any later one, or say that
     it cannot be made with gq_tls_sign_fail.  DATA stays valid until then
     and is the engine's: do not change it.  Return nonzero to fail the
     handshake now.  The engine sends nothing more of its flight until it is
     answered, and meanwhile takes no handshake message from the peer.  An
     engine whose credentials (a server's) or client_key have an external
     key needs this callback.  */
  int (*sign) (void *user, unsigned scheme, const uint8_t *data, size_t len);
} gq_tls_sink;

/* Overridable crypto inputs.  Real deployments leave these NULL; tests
   and platforms with their own entropy source use them.

   There is no clock here, and the library reads none.  The engine is pushed
   everything it works from, the time included: gq_tls_start, gq_tls_feed and
   the calls of every engine built on them take NOW_NS, the time in
   nanoseconds since the Unix epoch on a clock that does not go backwards (a
   framework makes one from the wall time at its start and its monotonic
   clock since).  It decides whether a certificate is valid, how old a
   ticket is, and when a ticket expires.  A time that is not given (0) is a
   time before every certificate began, so nothing is trusted.  */
typedef struct gq_tls_hooks
{
  void *user;
  int (*random) (void *user, void *buf, size_t len);
  int (*kx_generate) (void *user, unsigned group, gq_kx_key *key);
} gq_tls_hooks;

typedef struct gq_tls_config
{
  /* Server name for SNI and host name verification.  Required with a trust
     store (see no_name_check).  */
  const char *server_name;
  /* Say, in so many words, that no host name is checked: the chain is only
     required to lead to a trust anchor, so a certificate for any name from
     any trusted CA is accepted.  Needed to use a trust store without
     server_name (for example connecting to an IP literal, which is no SNI),
     unless the application authenticates the peer in verify_peer.  */
  int no_name_check;
  /* DANE (dane.h): the server's TLSA records, N_TLSA of them, which the
     application got from a DNSSEC-secure answer for the service (the
     library does no DNS).  If there are any, they authenticate the server's
     chain in place of the trust store, which a client of them does not need
     (unless a record asks for PKIX validation, or Encrypted Client Hello is
     offered, whose public name is checked against it): a chain that none
     matches is bad_certificate, whatever a trust store would say (RFC 7671
     section 4.1).  The server_name is still required, as SNI, and the name
     DANE-TA, PKIX-EE and PKIX-TA records are checked against.  Not with
     also_tls12 (the TLS 1.2 engine does not do DANE) or a verify_peer
     callback, and at least one record has to be usable (gq_tlsa_usable),
     all of which gq_tls_client_new refuses with GQ_ERR_INVAL: whether
     records that are not usable mean no DANE is the application's call.
     The array and its data have to stay valid for the life of the engine.  */
  const gq_tlsa *tlsa;
  size_t n_tlsa;
  /* ALPN protocols in preference order.  Required for QUIC.  */
  const gq_slice *alpn;
  size_t n_alpn;
  /* Preferences; NULL selects the policy defaults.  Anything outside the
     policy is silently dropped.  The defaults leave out the pure ML-KEM
     groups: list them here to use them (see policy.h).  */
  const uint16_t *suites;
  size_t n_suites;
  const uint16_t *groups;
  size_t n_groups;
  const uint16_t *sigschemes;
  size_t n_sigschemes;
  /* Trust anchors, used unless sink->verify_peer is set.  */
  const gq_trust *trust;
  /* QUIC: our encoded transport parameters.  Setting this selects QUIC
     mode (no compatibility session ID, no KeyUpdate, ALPN mandatory).  */
  const uint8_t *transport_params;
  size_t transport_params_len;
  int quic;
  /* Client authentication: certificate chain (DER, leaf first) and key.
     Sent only if the server asks and the key fits an acceptable scheme.  */
  const gq_slice *client_chain;
  size_t n_client_chain;
  const gq_privkey *client_key;
  /* Offer this session for resumption.  Used only if it has not expired,
     its cipher suite is one we offer, and (after a HelloRetryRequest) the
     server still agrees on its hash; otherwise a full handshake runs.
     The server may decline: gq_tls_info.resumed says what happened.  */
  const gq_tls_session *resume;
  /* Offer 0-RTT data with the resumed session (if it allows any).  Early
     data can be replayed by an attacker, so send only what is safe to
     process twice.  The early write keys arrive through the sink's secret
     callback at GQ_LEVEL_EARLY; the amount is limited by the session's
     max_early_data.  */
  int early_data;
  /* TLS 1.3 client only, over a byte stream or datagrams (DTLS 1.3 also
     offers DTLS 1.2): also offer TLS 1.2 in this
     ClientHello (its suites, the version, and the extensions of the TLS 1.2
     profile), so a server that lacks TLS 1.3 can answer in TLS 1.2 within the
     same handshake.  Set by gq_tlsauto, which continues with a TLS 1.2
     engine if the server picks it; a bare engine would fail.  Refused with
     quic.  */
  int also_tls12;
  /* record_size_limit (RFC 8449), TLS 1.3 and DTLS 1.3: the largest
     protected record, as TLSInnerPlaintext (content, content type octet and
     padding), we are willing to receive, to be offered to the server.  The
     server answers with its own; each side then keeps the records it writes
     to the other's.  0 offers nothing (the default); otherwise 64 to 65535,
     where anything above 16385 is offered as 16385.  For a client that
     offers it the server's reply is optional.  Refused with quic and
     also_tls12.  */
  unsigned record_size_limit;
  /* Certificate compression (RFC 8879): by default a client offers the
     algorithms built in (gq_certcomp_available) and accepts a compressed
     Certificate from the server.  Set this to offer none.  */
  int no_certificate_compression;
  /* Encrypted Client Hello (RFC 9849), TLS 1.3 over a byte stream, QUIC or
     DTLS 1.3:
     the ECHConfigList the application got from DNS (an HTTPS or SVCB record)
     or from a server's retry_configs, in the wire form of section 4: a
     16-bit length and the configurations.  It must stay valid for the life of
     the engine.  The first configuration we can use (KEM, a cipher suite, a
     public name that is a host name) is taken, and the real ClientHello,
     with the server_name and the ALPN protocols, is sealed to its key, inside
     an outer one for its public name.  The inner ClientHello offers TLS 1.3
     alone, and neither resumption nor 0-RTT (a ticket is not offered while
     ECH is).  Refused together with also_tls12.
     
     A malformed list is GQ_ERR_ENCODING from gq_tls_client_new.  One with
     nothing we can use leaves us offering no ECH, unless ech_required is set
     (GQ_ERR_UNSUPPORTED) or ech_grease is (a decoy).
     
     If the server does not accept it, the handshake is carried on with the
     outer ClientHello and the certificate checked for the public name, and
     if that works the connection is ended with an ech_required alert and the
     status GQ_ERR_ECH_REJECTED: it never completes.  The configurations the
     server sent for a retry are in gq_tls_ech_retry_configs.  */
  const uint8_t *ech_config_list;
  size_t ech_config_list_len;
  /* Without a usable configuration, send a decoy encrypted_client_hello
     extension, so that connections with and without ECH look alike (RFC 9849
     section 6.2).  The server need take no notice of it and does not.  */
  int ech_grease;
  /* Refuse to run without a usable configuration in ech_config_list.  */
  int ech_required;
  /* DTLS (RFC 9147 for the 1.3 engine, RFC 6347 for the 1.2 engine of
     tls12.h): set by gq_dtls and gq_dtls12, not by applications.  For 1.3:
     version 0xfefc, the legacy_cookie field, no compatibility session ID,
     "dtls13" HKDF labels.  Refused together with quic and early_data.  */
  int dtls;
  /* Largest handshake message body accepted.  0 selects 65536.  */
  size_t max_message_len;
  gq_tls_hooks hooks;
  /* Key log: if set, called with one line (no newline) of the NSS key log
     format for each secret that Wireshark and similar tools need to decrypt
     a capture: CLIENT_EARLY_TRAFFIC_SECRET, CLIENT_HANDSHAKE_TRAFFIC_SECRET,
     SERVER_HANDSHAKE_TRAFFIC_SECRET, CLIENT_TRAFFIC_SECRET_0 and
     SERVER_TRAFFIC_SECRET_0, each followed by the ClientHello random and
     the secret in hex.  Later traffic secrets (key updates) are not logged;
     the tools derive them.  This writes secrets in the clear: it is for
     debugging and interoperability testing, never for production.  */
  void (*keylog) (void *user, const char *line);
  void *keylog_user;
} gq_tls_config;

/* Credentials a server presents: a DER chain (leaf first) and the private
   key for the leaf.  */
typedef struct gq_tls_credentials
{
  const gq_slice *chain;
  size_t n_chain;
  const gq_privkey *key;
} gq_tls_credentials;

enum gq_client_auth
{
  GQ_CLIENT_AUTH_NONE = 0,
  GQ_CLIENT_AUTH_OPTIONAL,	/* Ask; accept a client that sends nothing.  */
  GQ_CLIENT_AUTH_REQUIRED	/* Ask; refuse a client that sends nothing.  */
};

/* One ECH key of a server (see gq_tls_server_config.ech_keys): an ECHConfig,
   whole, from its version on, and the private key that goes with the public
   one it holds.  */
typedef struct gq_tls_ech_key
{
  const uint8_t *config;
  size_t config_len;
  const uint8_t *private_key;
  size_t private_key_len;
} gq_tls_ech_key;

/* The most gq_tls_ech_keygen writes.  */
#define GQ_ECH_CONFIG_MAX 384
#define GQ_ECH_PRIVATE_KEY_MAX 32

/* Make an ECH key for a server: a key pair for DHKEM(X25519), and an
   ECHConfig that offers it with HKDF-SHA256 and each of AES-128-GCM,
   AES-256-GCM and ChaCha20-Poly1305 (the last not in the FIPS profile).
   CONFIG_ID is what clients name it by; PUBLIC_NAME is the host name the
   outer ClientHello shows and a client checks the certificate for when ECH is
   not accepted (it has to be a host name, RFC 9849 section 6.1.7);
   MAX_NAME_LENGTH is the longest server name the server has, which clients
   pad to.  *CONFIG_LEN and *PRIVATE_KEY_LEN are
   the sizes of the buffers on entry and what was written on return.
   GQ_ERR_INVAL for a name that will not do, GQ_ERR_BUFSIZE for a buffer that
   is short.  To publish the config an ECHConfigList is needed, a vector of
   configs behind a two octet length.  */
int gq_tls_ech_keygen (uint8_t config_id, const char *public_name,
                       unsigned max_name_length, uint8_t *config,
                       size_t *config_len, uint8_t *private_key,
                       size_t *private_key_len);

typedef struct gq_tls_server_config
{
  /* Default credentials, used when select_credentials is NULL or when the
     client sent no server name and the callback returns them.  */
  gq_tls_credentials credentials;
  /* Choose credentials for a requested server name (NULL: none given).
     Return NULL to refuse (the client gets unrecognized_name).  */
  const gq_tls_credentials *(*select_credentials) (void *user,
                                                   const char *server_name);
  void *select_user;
  /* ALPN protocols in server preference order.  If set and the client
     offers ALPN with no overlap the handshake fails with
     no_application_protocol; if the client offers none, no protocol is
     selected (except in QUIC, where that is an error).  */
  const gq_slice *alpn;
  size_t n_alpn;
  /* Preferences in server order; NULL selects the policy defaults, which
     leave out the pure ML-KEM groups: list them to serve them.  */
  const uint16_t *suites;
  size_t n_suites;
  const uint16_t *groups;
  size_t n_groups;
  const uint16_t *sigschemes;
  size_t n_sigschemes;
  /* QUIC: our transport parameters; setting them selects QUIC mode.  */
  const uint8_t *transport_params;
  size_t transport_params_len;
  int quic;
  /* Client authentication.  Verification uses client_trust, or
     sink->verify_peer if set (called with a NULL server name).  */
  enum gq_client_auth client_auth;
  const gq_trust *client_trust;
  /* Require the client to echo a random cookie in its second ClientHello
     after a HelloRetryRequest.  */
  int hello_retry_cookie;
  /* record_size_limit (RFC 8449): the limit we answer a client that sends
     the extension with, as for gq_tls_config.record_size_limit; 0 answers
     with the largest, 16385.  A client that sends it is always obeyed,
     whether this is set or not.  We never offer it unasked.  Refused with
     quic.  */
  unsigned record_size_limit;
  /* Certificate compression (RFC 8879): by default a server compresses its
     Certificate for a client that offered an algorithm built in, when that
     makes the message smaller.  Set this to send it plain.  */
  int no_certificate_compression;
  /* Resumption.  With a key ring the server issues stateless tickets
     after each handshake (TICKETS per handshake, default 2) valid for
     TICKET_LIFETIME seconds (default 86400, at most 604800) and accepts
     them.  A ticket is honoured only if it decrypts, is unexpired, names
     a cipher suite the client offers and we allow, was issued for the
     same server name, and (when client certificates are required) came
     from an authenticated session.  */
  gq_ticket_keys *ticket_keys;
  uint32_t ticket_lifetime;
  unsigned n_tickets;
  /* 0-RTT.  MAX_EARLY_DATA (bytes; 0 disables) is advertised in tickets.
     Early data is accepted only if REPLAY_CHECK is set and returns nonzero
     for the ticket (see replay.h; gq_replay_cache_check fits), if the
     ticket is the first identity, the ALPN matches the original
     connection's, no HelloRetryRequest is needed, and the client's ticket
     age agrees with ours within EARLY_DATA_WINDOW_MS (default 10000).  */
  uint32_t max_early_data;
  uint32_t early_data_window_ms;
  int (*replay_check) (void *user, const uint8_t id_hash[32],
                       uint64_t expires_ms, uint64_t now_ms);
  void *replay_user;
  /* Optional external lookup: given a PSK identity, fill STATE and return
     0 to accept it (used for tickets kept in a database, or for tests).
     Tried when the key ring does not recognise the identity.  */
  int (*psk_lookup) (void *user, const uint8_t *identity, size_t len,
                     gq_session_state *state);
  void *psk_user;
  size_t max_message_len;
  /* TLS 1.2 server only: this endpoint also serves TLS 1.3, so the
     ServerHello random ends with the downgrade sentinel of RFC 8446
     section 4.1.3, which lets a TLS 1.3 client that was tricked into TLS 1.2
     notice.  Set by gq_tlsauto; leave zero otherwise.  */
  int tls13_sentinel;
  /* DTLS 1.3 server: as gq_tls_config.dtls.  Refused with quic; early
     data is off and hello_retry_cookie is ignored (the address-bound
     stateless cookie of dtlscookie.h is used instead).  */
  int dtls;
  gq_tls_hooks hooks;
  /* Encrypted Client Hello (RFC 9849), shared mode: the server is both the
     client-facing and the backend server.  Each key is an ECHConfig the
     server has published (or did and still decrypts for) and the private key
     for it; a client's ClientHelloOuter is tried against those whose
     config_id it names, and one that opens is the ClientHello the handshake
     goes on with.  Several at once let a key be rotated: the old one stays
     here until clients have the new.  The memory they point to must last as
     long as the engine.  gq_tls_ech_keygen makes one.  TLS 1.3 over a byte
     stream only: not with dtls.  */
  const struct gq_tls_ech_key *ech_keys;
  size_t n_ech_keys;
  /* What a client is told to use instead when it did not name a key we have
     (RFC 9849 section 7.1): an ECHConfigList, with its length.  NULL: one of
     the configurations of ech_keys, all of them in the order given.  */
  const uint8_t *ech_retry_configs;
  size_t ech_retry_configs_len;
  /* Key log, as gq_tls_config.keylog.  */
  void (*keylog) (void *user, const char *line);
  void *keylog_user;
} gq_tls_server_config;

/* What a DTLS server that answered ClientHello1 statelessly (with a
   cookie) needs to continue when ClientHello2 arrives; see dtlscookie.h.
   HRR is the exact HelloRetryRequest message that was sent.  */
#define GQ_DTLS_HRR_MAX 1024
#define GQ_ECH_ENC_MAX 65		/* The largest HPKE enc (P-256).  */
typedef struct gq_tls_dtls_prime
{
  uint16_t suite;			/* Selected in the HelloRetryRequest.  */
  uint16_t group;			/* Group it asked for, or 0.  */
  uint8_t ch1_hash[GQ_MAX_HASH_LEN];	/* Hash of ClientHello1, by suite.  */
  uint8_t hrr[GQ_DTLS_HRR_MAX];		/* The message as sent (TLS form).  */
  size_t hrr_len;
  /* Encrypted Client Hello (RFC 9849): if ClientHello1 was one the
     listener opened (with the keys of the gq_tls_server_config it was
     given), CH1_HASH is that of the ClientHelloInner, the HelloRetryRequest
     carries the confirmation, and what is needed to open ClientHello2 with
     the same HPKE context follows: the id of the configuration, the suite
     and the encapsulated key of ClientHello1.  The engine must have the same
     ech_keys.  */
  int ech;
  uint8_t ech_config_id;
  uint16_t ech_kdf, ech_aead;
  uint8_t ech_enc[GQ_ECH_ENC_MAX];
  size_t ech_enc_len;
} gq_tls_dtls_prime;


typedef struct gq_tls gq_tls;

/* Server, DTLS only, before the first gq_tls_feed: continue a handshake
   whose ClientHello1 and HelloRetryRequest were handled statelessly.  The
   transcript is restarted from message_hash (ClientHello1) and the
   retry, as if this engine had sent it.  ClientHello2 is then fed as the
   first message; it must pick the suite of the prime, and cannot cause a
   second retry.  */
int gq_tls_server_prime (gq_tls *tls, const gq_tls_dtls_prime *prime);

/* DTLS: tell the engine a KeyUpdate of ours is unacknowledged.  While set,
   an update_requested from the peer is ignored instead of answered
   (RFC 9147 section 8: never two KeyUpdates in flight).  */
void gq_tls_set_key_update_busy (gq_tls *tls, int busy);

/* Create a server engine.  It sends nothing until the ClientHello
   arrives through gq_tls_feed; gq_tls_start does not apply to servers.
   The sink's send and secret callbacks are required.  */
int gq_tls_server_new (gq_tls **out, const gq_tls_server_config *config,
                       const gq_tls_sink *sink);

/* Server: replace the ticket key ring.  QUIC does this from the
   peer_params callback (which runs before tickets are read) to select the
   ring bound to the QUIC version in use.  */
void gq_tls_server_set_ticket_keys (gq_tls *tls, gq_ticket_keys *keys);

/* Server: nonzero if the client offered 0-RTT data and this engine
   declined it.  The transport should then discard the undecryptable early
   records that follow (see gq_record_set_skip_budget).  */
int gq_tls_early_data_offered (const gq_tls *tls);

/* The record_size_limit in force (RFC 8449): 1 and the limits of
   gq_tls_info (what we may send, what we accept) once both sides have sent
   the extension, which is known from the server's hello flight on, or 0
   with both set to 0.  */
int gq_tls_record_limits (const gq_tls *tls, uint16_t *send_limit,
                          uint16_t *recv_limit);

/* Client: an enum gq_ech_status.  */
int gq_tls_ech_status (const gq_tls *tls);

/* Client: after the connection ended with GQ_ERR_ECH_REJECTED, the
   configurations the server offered for a retry, as an ECHConfigList to give
   a new engine as ech_config_list, which LIST and LEN are set to; LEN is 0 if
   the server sent none, which means it has ECH switched off (RFC 9849
   section 6.1.6), so that a connection without it may be tried.  The
   configurations are the engine's, and last as long as it does.  They can be
   believed only if the certificate was good for the public name, which is
   the only case in which this is GQ_OK: GQ_ERR_INVAL otherwise.  */
int gq_tls_ech_retry_configs (const gq_tls *tls, const uint8_t **list,
                              size_t *len);

/* Server: how many ciphertext bytes of declined 0-RTT may still arrive
   (the ticket limit plus record overhead).  */
size_t gq_tls_early_skip_bytes (const gq_tls *tls);

/* Either role: nonzero if 0-RTT data was accepted.  */
int gq_tls_early_data_accepted (const gq_tls *tls);

/* Create a client engine.  Nothing is sent until gq_tls_start.  */
int gq_tls_client_new (gq_tls **out, const gq_tls_config *config,
                       const gq_tls_sink *sink);
void gq_tls_free (gq_tls *tls);

/* Begin the handshake: builds the ClientHello and sends it at
   GQ_LEVEL_INITIAL.  */
int gq_tls_start (gq_tls *tls, uint64_t now_ns);

/* Feed handshake bytes received at LEVEL.  Consumes the whole buffer
   (partial messages are held internally, bounded by max_message_len), so
   *BUF and *LEN are advanced to the end.  Returns GQ_OK or a negative
   status after which the engine has failed.  NOW_NS is the time at which
   they were received.  */
int gq_tls_feed (gq_tls *tls, enum gq_level level, const uint8_t **buf,
                 size_t *len, uint64_t now_ns);

int gq_tls_is_complete (const gq_tls *tls);

/* 1 while the engine waits for the signature it asked the sink
   for, 0 otherwise.  */
int gq_tls_sign_pending (const gq_tls *tls);

/* The signature SIG (LEN bytes, at most GQ_SIGNATURE_MAX) that the
   sink was asked for.  The engine goes on with its flight, calling the sink
   as it does, and the time is NOW_NS as for gq_tls_feed.  It may be called
   from inside the sink's sign callback.  GQ_ERR_INVAL if nothing is waiting
   or the signature is empty or too long (the engine goes on waiting);
   a signature that is wrong is found by the peer, which ends the handshake
   with decrypt_error.  */
int gq_tls_sign_complete (gq_tls *tls, const uint8_t *sig, size_t len,
                          uint64_t now_ns);

/* The signature cannot be made.  The handshake fails with
   internal_error.  GQ_OK, or GQ_ERR_INVAL if nothing is waiting.  */
int gq_tls_sign_fail (gq_tls *tls);
int gq_tls_is_failed (const gq_tls *tls);

/* The alert the engine failed with, or -1.  */
int gq_tls_alert (const gq_tls *tls);

/* Request a key update of our sending keys (TLS over TCP only, RFC 8446
   section 4.6.3).  If REQUEST_PEER is nonzero the peer is asked to update
   its keys too.  The new write secret is delivered through the sink.  */
int gq_tls_key_update (gq_tls *tls, int request_peer);

/* Tell the engine that application data was received from the peer or sent
   to it.  The engine takes at most 16 KeyUpdates of the peer's with no such
   data between them, so that a peer cannot keep it deriving keys for
   nothing; the next one fails the connection with unexpected_message.  The
   connection layers (tlsconn.h, dtls.h) do this themselves: only an
   application that drives the engine with its own record layer calls it.  */
void gq_tls_application_data (gq_tls *tls);

/* Keying material exporter (RFC 8446 section 7.5, RFC 5705).  Valid once
   the handshake is complete.  */
int gq_tls_export (const gq_tls *tls, const char *label,
                   const uint8_t *context, size_t context_len,
                   uint8_t *out, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* QUICKSTEP_TLS_H */
