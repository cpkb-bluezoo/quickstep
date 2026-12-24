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

/* Encrypted Client Hello: see echconfig.h.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include "echconfig.h"

#include <stdlib.h>
#include <string.h>

#include <quickstep/crypto.h>
#include <quickstep/status.h>
#include <quickstep/tls.h>

#include "hpke.h"

/* ---- public_name (RFC 9849 section 6.1.7) ---- */

static int
is_ldh (unsigned char c)
{
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
         || (c >= '0' && c <= '9') || c == '-';
}

static int
is_hex (unsigned char c)
{
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
         || (c >= 'A' && c <= 'F');
}

int
gqi_ech_public_name_ok (gq_slice name)
{
  size_t i, start = 0, last = 0;

  if (name.len == 0 || name.len > 255)
    return 0;
  for (i = 0; i <= name.len; i++)
    {
      if (i < name.len && name.data[i] != '.')
        {
          if (!is_ldh (name.data[i]))
            return 0;
          continue;
        }
      /* A label ends here: one to 63 octets, with no hyphen at either end.  */
      if (i == start || i - start > 63 || name.data[start] == '-'
          || name.data[i - 1] == '-')
        return 0;
      last = start;
      start = i + 1;
    }
  /* The last label must not make the name an IPv4 address: all digits, or
     "0x" and any number of hexadecimal digits.  */
  {
    const uint8_t *l = name.data + last;
    size_t n = name.len - last, k;
    int digits = 1, hex = 0;

    for (k = 0; k < n; k++)
      if (l[k] < '0' || l[k] > '9')
        digits = 0;
    if (n >= 2 && l[0] == '0' && (l[1] == 'x' || l[1] == 'X'))
      {
        hex = 1;
        for (k = 2; k < n; k++)
          if (!is_hex (l[k]))
            hex = 0;
      }
    if (digits || hex)
      return 0;
  }
  return 1;
}

/* ---- Usable configurations ---- */

int
gqi_ech_config_usable (const gq_ech_config *cfg)
{
  gq_slice rest = cfg->extensions, v;
  unsigned type;
  size_t i;
  int any = 0;

  if (gqi_hpke_pk_len (cfg->kem_id) == 0
      || cfg->public_key.len != gqi_hpke_pk_len (cfg->kem_id))
    return 0;
  for (i = 0; i + 4 <= cfg->cipher_suites.len; i += 4)
    {
      const uint8_t *p = cfg->cipher_suites.data + i;

      if (gqi_hpke_suite_ok (cfg->kem_id, (unsigned) ((p[0] << 8) | p[1]),
                             (unsigned) ((p[2] << 8) | p[3])))
        any = 1;
    }
  if (!any || !gqi_ech_public_name_ok (cfg->public_name))
    return 0;
  /* A mandatory extension is one we must understand (section 4.2), and we
     understand none.  */
  while (gq_ext_next (&rest, &type, &v) == 1)
    if (type & 0x8000)
      return 0;
  return 1;
}

/* Our preference among the suites there are, most wanted first.  */
static const uint16_t preference[][2] = {
  { GQI_HPKE_KDF_SHA256, GQI_HPKE_AEAD_AES_128_GCM },
  { GQI_HPKE_KDF_SHA256, GQI_HPKE_AEAD_CHACHA20_POLY1305 },
  { GQI_HPKE_KDF_SHA256, GQI_HPKE_AEAD_AES_256_GCM },
  { GQI_HPKE_KDF_SHA384, GQI_HPKE_AEAD_AES_128_GCM },
  { GQI_HPKE_KDF_SHA384, GQI_HPKE_AEAD_CHACHA20_POLY1305 },
  { GQI_HPKE_KDF_SHA384, GQI_HPKE_AEAD_AES_256_GCM }
};

int
gqi_ech_choose_suite (const gq_ech_config *cfg, unsigned *kdf, unsigned *aead)
{
  size_t i;

  for (i = 0; i < sizeof preference / sizeof preference[0]; i++)
    if (gq_ech_config_has_suite (cfg, preference[i][0], preference[i][1])
        && gqi_hpke_suite_ok (cfg->kem_id, preference[i][0], preference[i][1]))
      {
        *kdf = preference[i][0];
        *aead = preference[i][1];
        return GQ_OK;
      }
  return GQ_ERR_UNSUPPORTED;
}

int
gqi_ech_select (gq_slice list, gq_ech_config *cfg, unsigned *kdf,
                unsigned *aead)
{
  gq_slice rest;
  gq_ech_config c;
  int r;

  r = gq_ech_list_parse (list, &rest);
  if (r != GQ_OK)
    return r;
  while ((r = gq_ech_list_next (&rest, &c)) == 1)
    if (gqi_ech_config_usable (&c) && gqi_ech_choose_suite (&c, kdf, aead) == GQ_OK)
      {
        *cfg = c;
        return GQ_OK;
      }
  return r < 0 ? r : GQ_ERR_UNSUPPORTED;
}

/* ---- The acceptance signal (RFC 9849 section 7.2) ---- */

int
gqi_ech_confirm (enum gq_hash hash, int dtls, size_t hlen,
                 const uint8_t random[32], const gq_transcript *base,
                 gq_slice msg, size_t at, const char *label, uint8_t out[8])
{
  gq_transcript *tmp = NULL;
  uint8_t th[GQ_MAX_HASH_LEN], prk[GQ_MAX_HASH_LEN];
  uint8_t *copy;
  int r;

  if (at + 8 > msg.len)
    return GQ_ERR_INVAL;
  copy = malloc (msg.len);
  if (copy == NULL)
    return GQ_ERR_NOMEM;
  memcpy (copy, msg.data, msg.len);
  memset (copy + at, 0, 8);
  r = gq_transcript_copy (base, &tmp);
  if (r == GQ_OK)
    r = gq_transcript_update (tmp, copy, msg.len);
  if (r == GQ_OK)
    r = gq_transcript_hash (tmp, th, hlen);
  gq_transcript_free (tmp);
  free (copy);
  if (r == GQ_OK)
    r = gq_hkdf_extract (hash, NULL, 0, random, 32, prk, hlen);
  if (r == GQ_OK)
    r = gq_hkdf_expand_label_v (hash, dtls, prk, hlen, label, th, hlen, out, 8);
  gq_wipe (prk, sizeof prk);
  return r;
}

/* ---- A server's side: the ClientHelloInner from the encoded one ---- */

#define EXT_ECH_OUTER_EXTENSIONS 0xfd00u

/* A DTLS ClientHello's legacy_version, which tells the layout (the parser
   goes by it too).  */
static int
gqi_ech_is_dtls (unsigned version)
{
  return version == 0xfefd || version == 0xfeff;
}

/* How long the ClientHello at the front of B is: it is followed by padding in
   an EncodedClientHelloInner, so its end has to be found, not assumed.  */
static int
client_hello_len (gq_slice b, size_t *n)
{
  size_t pos = 2 + 32, l;

  if (b.len < pos + 1)
    return GQ_ERR_ENCODING;
  pos += 1 + b.data[pos];				/* session ID */
  if (b.data[0] == 0xfe && (b.data[1] == 0xfd || b.data[1] == 0xff))
    {
      if (b.len < pos + 1)			/* DTLS: legacy_cookie */
        return GQ_ERR_ENCODING;
      pos += 1 + b.data[pos];
    }
  if (b.len < pos + 2)
    return GQ_ERR_ENCODING;
  l = ((size_t) b.data[pos] << 8) | b.data[pos + 1];	/* cipher suites */
  pos += 2 + l;
  if (b.len < pos + 1)
    return GQ_ERR_ENCODING;
  pos += 1 + b.data[pos];				/* compression */
  if (b.len < pos + 2)
    return GQ_ERR_ENCODING;
  l = ((size_t) b.data[pos] << 8) | b.data[pos + 1];	/* extensions */
  pos += 2 + l;
  if (pos > b.len)
    return GQ_ERR_ENCODING;
  *n = pos;
  return GQ_OK;
}

int
gqi_ech_inner_expand (gq_slice outer, gq_slice encoded, uint8_t **out,
                      size_t *out_len)
{
  gq_client_hello o, e;
  gq_slice cur, scan, v;
  unsigned type;
  size_t n, i, cap;
  uint8_t *buf;
  gq_wbuf w;
  int seen = 0, r;

  *out = NULL;
  /* What the parser says is kept: a malformed ClientHello is ENCODING and one
     with an extension twice, say, is PROTOCOL.  */
  r = gq_client_hello_parse (outer, &o);
  if (r != GQ_OK)
    return r;
  r = client_hello_len (encoded, &n);
  if (r != GQ_OK)
    return r;
  r = gq_client_hello_parse ((gq_slice) { encoded.data, n }, &e);
  if (r != GQ_OK)
    return r;
  /* What follows the ClientHello is padding, and all zeros.  */
  for (i = n; i < encoded.len; i++)
    if (encoded.data[i] != 0)
      return GQ_ERR_PROTOCOL;
  /* The session ID of the encoded one is empty: the outer one's is used.  */
  if (e.session_id.len != 0)
    return GQ_ERR_PROTOCOL;
  /* Both are TLS or both DTLS: the layouts are not the same.  */
  if (gqi_ech_is_dtls (e.legacy_version) != gqi_ech_is_dtls (o.legacy_version))
    return GQ_ERR_PROTOCOL;
  /* ech_outer_extensions is for the encoded ClientHello alone.  */
  scan = o.extensions;
  while ((r = gq_ext_next (&scan, &type, &v)) == 1)
    if (type == EXT_ECH_OUTER_EXTENSIONS)
      return GQ_ERR_PROTOCOL;
  if (r < 0)
    return GQ_ERR_ENCODING;

  cap = 4 + outer.len + encoded.len + 8;
  buf = malloc (cap);
  if (buf == NULL)
    return GQ_ERR_NOMEM;
  gq_wbuf_init (&w, buf, cap);
  gq_wbuf_hs_open (&w, GQ_HS_CLIENT_HELLO);
  gq_wbuf_u16 (&w, e.legacy_version);
  gq_wbuf_bytes (&w, e.random, 32);
  gq_wbuf_open (&w, 1);
  gq_wbuf_slice (&w, o.session_id);
  gq_wbuf_close (&w);
  if (gqi_ech_is_dtls (e.legacy_version))
    {
      gq_wbuf_open (&w, 1);			/* legacy_cookie */
      gq_wbuf_slice (&w, e.legacy_cookie);
      gq_wbuf_close (&w);
    }
  gq_wbuf_open (&w, 2);
  gq_wbuf_slice (&w, e.cipher_suites);
  gq_wbuf_close (&w);
  gq_wbuf_open (&w, 1);
  gq_wbuf_u8 (&w, 0);
  gq_wbuf_close (&w);
  gq_wbuf_open (&w, 2);

  cur = e.extensions;
  scan = o.extensions;			/* Only ever moves forward.  */
  for (;;)
    {
      const uint8_t *start = cur.data;

      r = gq_ext_next (&cur, &type, &v);
      if (r < 0)
        {
          free (buf);
          return GQ_ERR_ENCODING;
        }
      if (r == 0)
        break;
      if (type != EXT_ECH_OUTER_EXTENSIONS)
        {
          gq_wbuf_bytes (&w, start, (size_t) (cur.data - start));
          continue;
        }
      if (seen++)
        {
          free (buf);
          return GQ_ERR_PROTOCOL;
        }
      /* OuterExtensions<2..254>: an octet of length, then the types.  */
      if (v.len < 3 || v.len > 255 || v.data[0] != v.len - 1
          || (v.len - 1) % 2 != 0)
        {
          free (buf);
          return GQ_ERR_ENCODING;
        }
      for (i = 1; i < v.len; i += 2)
        {
          unsigned want = ((unsigned) v.data[i] << 8) | v.data[i + 1];

          if (want == GQ_EXT_ENCRYPTED_CLIENT_HELLO
              || want == EXT_ECH_OUTER_EXTENSIONS)
            {
              free (buf);
              return GQ_ERR_PROTOCOL;
            }
          /* The next one of the outer extensions of that type, further on
             than the last that was taken.  That one cannot be taken again,
             which is what forbids naming an extension twice (a ClientHello
             does not have one twice, so there is none further on).  */
          for (;;)
            {
              const uint8_t *os = scan.data;
              unsigned ot;
              gq_slice ov;

              r = gq_ext_next (&scan, &ot, &ov);
              if (r != 1)
                {
                  free (buf);
                  return r < 0 ? GQ_ERR_ENCODING : GQ_ERR_PROTOCOL;
                }
              if (ot == want)
                {
                  gq_wbuf_bytes (&w, os, (size_t) (scan.data - os));
                  break;
                }
            }
        }
    }
  gq_wbuf_close (&w);
  gq_wbuf_close (&w);
  if (gq_wbuf_status (&w) != GQ_OK)
    {
      free (buf);
      return GQ_ERR_ENCODING;
    }
  *out = buf;
  *out_len = w.len;
  return GQ_OK;
}

/* ---- A server's keys ---- */

int
gqi_ech_inner_ok (gq_slice msg, int dtls)
{
  gq_client_hello ch;
  gq_ech_client_hello e;
  gq_slice v, list;
  size_t i;

  if (msg.len < 4
      || gq_client_hello_parse ((gq_slice) { msg.data + 4, msg.len - 4 }, &ch)
         != GQ_OK)
    return GQ_ERR_ENCODING;
  if (!gq_ext_find (ch.extensions, GQ_EXT_ENCRYPTED_CLIENT_HELLO, &v)
      || gq_ech_client_hello_parse (v, &e) != GQ_OK || e.outer)
    return GQ_ERR_PROTOCOL;
  if (!gq_ext_find (ch.extensions, GQ_EXT_SUPPORTED_VERSIONS, &v)
      || gq_list_u16 (v, 1, &list) != GQ_OK)
    return GQ_ERR_PROTOCOL;
  for (i = 0; i < gq_u16_count (list); i++)
    if (dtls ? gq_u16_at (list, i) > 0xfefc	/* They count downwards.  */
        : gq_u16_at (list, i) < 0x0304)
      return GQ_ERR_PROTOCOL;
  return GQ_OK;
}

int
gqi_ech_open (gqi_hpke_ctx *ctx, gq_slice body, const gq_ech_client_hello *e,
              uint8_t **inner, size_t *inner_len)
{
  uint8_t *aad, *pt;
  size_t plain;
  int r;

  *inner = NULL;
  if (e->payload.len < 16)
    return GQ_ERR_CRYPTO;
  plain = e->payload.len - 16;
  aad = malloc (body.len);
  pt = malloc (plain ? plain : 1);
  if (aad == NULL || pt == NULL)
    {
      free (aad);
      free (pt);
      return GQ_ERR_NOMEM;
    }
  /* The associated data is the outer ClientHello with the payload zeroed
     (section 5.2).  */
  memcpy (aad, body.data, body.len);
  memset (aad + (size_t) (e->payload.data - body.data), 0, e->payload.len);
  r = gqi_hpke_open (ctx, aad, body.len, e->payload.data, e->payload.len, pt,
                     plain);
  free (aad);
  if (r != GQ_OK)
    {
      gq_wipe (pt, plain);
      free (pt);
      return GQ_ERR_CRYPTO;
    }
  r = gqi_ech_inner_expand (body, (gq_slice) { pt, plain }, inner, inner_len);
  gq_wipe (pt, plain);
  free (pt);
  return r;
}

/* The context of KEY for these parameters; GQ_ERR_CRYPTO if the key is not
   the one for them (so the next may be), GQ_ERR_NOMEM.  */
static int
key_context (const gq_tls_ech_key *k, uint8_t config_id, unsigned kdf,
             unsigned aead, const uint8_t *enc, size_t enc_len,
             gqi_hpke_ctx *ctx)
{
  gq_ech_config c;
  uint8_t *info;
  size_t pk_len;
  int r;

  if (gq_ech_config_parse ((gq_slice) { k->config, k->config_len }, &c)
      != GQ_OK
      || c.config_id != config_id || !gq_ech_config_has_suite (&c, kdf, aead))
    return GQ_ERR_CRYPTO;
  pk_len = gqi_hpke_pk_len (c.kem_id);
  if (enc_len != pk_len)
    return GQ_ERR_CRYPTO;
  info = malloc (8 + k->config_len);
  if (info == NULL)
    return GQ_ERR_NOMEM;
  memcpy (info, "tls ech", 8);			/* With the NUL.  */
  memcpy (info + 8, k->config, k->config_len);
  r = gqi_hpke_setup_r (c.kem_id, kdf, aead, enc, enc_len, k->private_key,
                        k->private_key_len, c.public_key.data, pk_len, info,
                        8 + k->config_len, ctx);
  free (info);
  return r == GQ_OK ? GQ_OK : GQ_ERR_CRYPTO;
}

int
gqi_ech_server_open (const gq_tls_ech_key *keys, size_t n, gq_slice body,
                     const gq_ech_client_hello *e, gqi_hpke_ctx *ctx,
                     uint8_t **inner, size_t *inner_len)
{
  size_t i;
  int r = GQ_ERR_CRYPTO;

  *inner = NULL;
  for (i = 0; i < n && r == GQ_ERR_CRYPTO; i++)
    {
      int sr = key_context (&keys[i], e->config_id, e->kdf_id, e->aead_id,
                            e->enc.data, e->enc.len, ctx);

      if (sr == GQ_ERR_NOMEM)
        return sr;
      if (sr != GQ_OK)
        continue;
      r = gqi_ech_open (ctx, body, e, inner, inner_len);
      if (r != GQ_OK)
        gqi_hpke_wipe (ctx);
    }
  return r;
}

int
gqi_ech_server_context (const gq_tls_ech_key *keys, size_t n,
                        uint8_t config_id, unsigned kdf, unsigned aead,
                        const uint8_t *enc, size_t enc_len, gqi_hpke_ctx *ctx)
{
  size_t i;

  for (i = 0; i < n; i++)
    {
      int r = key_context (&keys[i], config_id, kdf, aead, enc, enc_len, ctx);

      if (r != GQ_ERR_CRYPTO)
        return r;
    }
  return GQ_ERR_CRYPTO;
}

/* ---- A key for a server ---- */

int
gq_tls_ech_keygen (uint8_t config_id, const char *public_name,
                   unsigned max_name_length, uint8_t *config,
                   size_t *config_len, uint8_t *private_key,
                   size_t *private_key_len)
{
  /* HKDF-SHA256 with each of these that the profile running has.  */
  static const uint16_t aeads[] = {
    GQI_HPKE_AEAD_AES_128_GCM, GQI_HPKE_AEAD_CHACHA20_POLY1305,
    GQI_HPKE_AEAD_AES_256_GCM
  };
  uint16_t suites[2 * sizeof aeads / sizeof aeads[0]];
  size_t i, n_suites = 0;
  uint8_t pk[GQI_HPKE_PK_MAX], sk[GQI_HPKE_SK_MAX], buf[GQ_ECH_CONFIG_MAX];
  size_t n, sklen = gqi_hpke_sk_len (GQI_HPKE_KEM_X25519);
  gq_wbuf w;
  int r;

  if (public_name == NULL || config == NULL || config_len == NULL
      || private_key == NULL || private_key_len == NULL
      || max_name_length > 255)
    return GQ_ERR_INVAL;
  n = strlen (public_name);
  if (n == 0 || n > 255
      || !gqi_ech_public_name_ok ((gq_slice) { (const uint8_t *) public_name,
                                               n }))
    return GQ_ERR_INVAL;
  r = gqi_hpke_keypair (GQI_HPKE_KEM_X25519, pk, sk);
  if (r != GQ_OK)
    return r;
  for (i = 0; i < sizeof aeads / sizeof aeads[0]; i++)
    if (gqi_hpke_suite_ok (GQI_HPKE_KEM_X25519, GQI_HPKE_KDF_SHA256, aeads[i]))
      {
        suites[2 * n_suites] = GQI_HPKE_KDF_SHA256;
        suites[2 * n_suites + 1] = aeads[i];
        n_suites++;
      }
  gq_wbuf_init (&w, buf, sizeof buf);
  gq_build_ech_config (&w, config_id, GQI_HPKE_KEM_X25519,
                       (gq_slice) { pk, gqi_hpke_pk_len (GQI_HPKE_KEM_X25519) },
                       suites, n_suites,
                       max_name_length,
                       (gq_slice) { (const uint8_t *) public_name, n }, NULL, 0);
  r = gq_wbuf_status (&w);
  if (r == GQ_OK && (w.len > *config_len || sklen > *private_key_len))
    r = GQ_ERR_BUFSIZE;
  if (r == GQ_OK)
    {
      memcpy (config, buf, w.len);
      memcpy (private_key, sk, sklen);
      *config_len = w.len;
      *private_key_len = sklen;
    }
  gq_wipe (sk, sizeof sk);
  return r;
}
