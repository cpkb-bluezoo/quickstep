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

/* Which ECH configuration, and which HPKE suite, a client takes (RFC 9849
   section 6.1), and which public names it will use (section 6.1.7).  The
   structures themselves are test-tlsmsg's.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include "echconfig.h"

#include <string.h>

#include <quickstep/status.h>
#include <quickstep/crypto.h>
#include <quickstep/tls.h>
#include <quickstep/tlsmsg.h>
#include <quickstep/transcript.h>

#include "hpke.h"
#include "tst-util.h"

static gq_slice
nm (const char *s)
{
  gq_slice x;

  x.data = (const uint8_t *) s;
  x.len = strlen (s);
  return x;
}

static void
test_public_names (void)
{
  static const char *const good[] = {
    "a", "example.com", "ech.example.org", "a-b.example", "A.Example.COM",
    "xn--bcher-kva.example", "a.b.c.d.e", "1.example",
    "a.b1", "0abc", "example.123a", "ex-ample.com", "x.0xg", "x.0x1g"
  };
  static const char *const bad[] = {
    "", ".", "example.com.", ".example.com", "a..b", "a.b.", "-a.example",
    "a-.example", "a.-b", "a b.example", "exa_mple.com", "exa\xc3\xa9.com",
    "a/b", "a:b", "[::1]",
    /* Names that are IPv4 addresses, or would be read as one (section 6.1.7):
       a last label of digits, or 0x and then hexadecimal digits.  */
    "192.168.0.1", "1.2.3", "127", "1", "example.123", "a.b.0x", "a.b.0X",
    "a.0x7f", "a.0XaB09", "0x7f.1"
  };
  char label64[80], label63[80], name[300];
  size_t i;

  for (i = 0; i < sizeof good / sizeof good[0]; i++)
    {
      if (!gqi_ech_public_name_ok (nm (good[i])))
        fprintf (stderr, "refused: %s\n", good[i]);
      CHECK (gqi_ech_public_name_ok (nm (good[i])));
    }
  for (i = 0; i < sizeof bad / sizeof bad[0]; i++)
    {
      if (gqi_ech_public_name_ok (nm (bad[i])))
        fprintf (stderr, "accepted: %s\n", bad[i]);
      CHECK (!gqi_ech_public_name_ok (nm (bad[i])));
    }

  /* A label is 63 octets at most, and the name 255.  */
  memset (label63, 'a', 63); label63[63] = 0;
  memset (label64, 'a', 64); label64[64] = 0;
  CHECK (gqi_ech_public_name_ok (nm (label63)));
  CHECK (!gqi_ech_public_name_ok (nm (label64)));
  snprintf (name, sizeof name, "%s.%s", label63, label63);
  CHECK (gqi_ech_public_name_ok (nm (name)));
  snprintf (name, sizeof name, "x.%s", label64);
  CHECK (!gqi_ech_public_name_ok (nm (name)));
  /* A name with a NUL in it is not a name (it would end it for C).  */
  {
    static const uint8_t nul[] = { 'a', 0, 'b' };

    CHECK (!gqi_ech_public_name_ok ((gq_slice) { nul, 3 }));
  }
}

/* A config with KEM, a key of PK_LEN, the SUITES (pairs), the NAME and the
   given extension types, each with no data.  */
static gq_slice
mk (uint8_t *buf, size_t cap, unsigned id, unsigned kem, size_t pk_len,
    const uint16_t *suites, size_t n_suites, const char *name,
    const unsigned *ext_types, size_t n_ext)
{
  uint8_t pk[100];
  gq_ext e[4];
  gq_wbuf w;
  size_t i;

  memset (pk, 0x22, sizeof pk);
  for (i = 0; i < n_ext; i++)
    {
      e[i].type = (uint16_t) ext_types[i];
      e[i].value.data = pk;
      e[i].value.len = 0;
    }
  gq_wbuf_init (&w, buf, cap);
  gq_build_ech_config (&w, (uint8_t) id, kem, (gq_slice) { pk, pk_len },
                       suites, n_suites, 0, nm (name), e, n_ext);
  CHECK_EQ (gq_wbuf_status (&w), GQ_OK);
  return (gq_slice) { buf, w.len };
}

static void
test_usable (void)
{
  static const uint16_t good[] = { 1, 1 };
  static const uint16_t sha512[] = { 3, 1 };		/* HKDF-SHA512.  */
  static const uint16_t exportonly[] = { 1, 0xffff };
  static const uint16_t mixed[] = { 3, 1, 0x0002, 3 };
  static const uint16_t mixed_aes[] = { 3, 1, 0x0002, 2 };
  uint8_t b[300];
  gq_ech_config c;
  gq_slice s;
  unsigned optional[] = { 0x0001, 0x7fff }, mandatory[] = { 0x0001, 0x8001 };

  memset (&c, 0, sizeof c);
  s = mk (b, sizeof b, 1, 0x20, 32, good, 1, "a.example", NULL, 0);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK (gqi_ech_config_usable (&c));

  /* A KEM we do not have, or one for which the key is the wrong size.  */
  s = mk (b, sizeof b, 1, 0x0011, 49, good, 1, "a.example", NULL, 0); /* P-384.  */
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK (!gqi_ech_config_usable (&c));
  s = mk (b, sizeof b, 1, 0x20, 31, good, 1, "a.example", NULL, 0);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK (!gqi_ech_config_usable (&c));
  s = mk (b, sizeof b, 1, 0x20, 33, good, 1, "a.example", NULL, 0);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK (!gqi_ech_config_usable (&c));
  s = mk (b, sizeof b, 1, 0x10, 65, good, 1, "a.example", NULL, 0);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK (gqi_ech_config_usable (&c));
  s = mk (b, sizeof b, 1, 0x10, 32, good, 1, "a.example", NULL, 0);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK (!gqi_ech_config_usable (&c));

  /* Suites: one we have is enough, none is not.  */
  s = mk (b, sizeof b, 1, 0x20, 32, sha512, 1, "a.example", NULL, 0);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK (!gqi_ech_config_usable (&c));
  s = mk (b, sizeof b, 1, 0x20, 32, exportonly, 1, "a.example", NULL, 0);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK (!gqi_ech_config_usable (&c));
  s = mk (b, sizeof b, 1, 0x20, 32, mixed_aes, 2, "a.example", NULL, 0);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK (gqi_ech_config_usable (&c));
  /* The one of these we have is ChaCha20-Poly1305, which the FIPS profile
     does not.  */
  s = mk (b, sizeof b, 1, 0x20, 32, mixed, 2, "a.example", NULL, 0);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK (gqi_ech_config_usable (&c) == !tst_fips ());

  /* A public name that is not one, or looks like an address.  */
  s = mk (b, sizeof b, 1, 0x20, 32, good, 1, "10.0.0.1", NULL, 0);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK (!gqi_ech_config_usable (&c));
  s = mk (b, sizeof b, 1, 0x20, 32, good, 1, "bad name", NULL, 0);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK (!gqi_ech_config_usable (&c));

  /* Extensions: ones we do not know are all right unless they are
     mandatory, which is a type with its high bit set (section 4.2).  */
  s = mk (b, sizeof b, 1, 0x20, 32, good, 1, "a.example", optional, 2);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK (gqi_ech_config_usable (&c));
  s = mk (b, sizeof b, 1, 0x20, 32, good, 1, "a.example", mandatory, 2);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK (!gqi_ech_config_usable (&c));
}

static void
test_choose (void)
{
  uint8_t b[300];
  gq_ech_config c;
  gq_slice s;
  unsigned kdf, aead;
  /* What it lists, in what order, and what we pick (ours: SHA-256 with
     AES-128-GCM, ChaCha20-Poly1305, AES-256-GCM, then SHA-384 with the
     same three).  */
  static const uint16_t all[] = { 2, 3, 2, 2, 1, 3, 1, 2, 1, 1, 2, 1 };
  static const uint16_t no128[] = { 2, 1, 1, 2, 1, 3 };
  static const uint16_t only384[] = { 3, 1, 2, 2, 2, 1 };
  static const uint16_t aes256[] = { 2, 2, 1, 2 };
  static const uint16_t none[] = { 3, 1, 1, 0xffff };

  memset (&c, 0, sizeof c);
  s = mk (b, sizeof b, 1, 0x20, 32, all, 6, "a.example", NULL, 0);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK_EQ (gqi_ech_choose_suite (&c, &kdf, &aead), GQ_OK);
  CHECK_EQ (kdf, 1); CHECK_EQ (aead, 1);		/* Not what it lists first.  */
  s = mk (b, sizeof b, 1, 0x20, 32, no128, 3, "a.example", NULL, 0);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK_EQ (gqi_ech_choose_suite (&c, &kdf, &aead), GQ_OK);
  /* ChaCha20 before AES-256, where there is ChaCha20.  */
  CHECK_EQ (kdf, 1); CHECK_EQ (aead, tst_fips () ? 2 : 3);
  s = mk (b, sizeof b, 1, 0x20, 32, only384, 3, "a.example", NULL, 0);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK_EQ (gqi_ech_choose_suite (&c, &kdf, &aead), GQ_OK);
  CHECK_EQ (kdf, 2); CHECK_EQ (aead, 1);		/* The pair of SHA-512 skipped,
							   AES-128 before AES-256.  */
  s = mk (b, sizeof b, 1, 0x20, 32, aes256, 2, "a.example", NULL, 0);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK_EQ (gqi_ech_choose_suite (&c, &kdf, &aead), GQ_OK);
  CHECK_EQ (kdf, 1); CHECK_EQ (aead, 2);		/* SHA-256 before SHA-384.  */
  s = mk (b, sizeof b, 1, 0x20, 32, none, 2, "a.example", NULL, 0);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK_EQ (gqi_ech_choose_suite (&c, &kdf, &aead), GQ_ERR_UNSUPPORTED);
}

static gq_slice
list_of (uint8_t *out, size_t cap, const gq_slice *cfgs, size_t n)
{
  gq_wbuf w;

  gq_wbuf_init (&w, out, cap);
  gq_build_ech_config_list (&w, cfgs, n);
  CHECK_EQ (gq_wbuf_status (&w), GQ_OK);
  return (gq_slice) { out, w.len };
}

static void
test_select (void)
{
  static const uint16_t good[] = { 1, 1 };
  static const uint16_t chacha[] = { 1, 3 };
  static const uint16_t sha512[] = { 3, 1 };
  static const uint8_t foreign[] = { 0xfe, 0x0e, 0, 2, 9, 9 };
  uint8_t b1[300], b2[300], b3[300], b4[300], b5[300], l[1500];
  unsigned mand[] = { 0x8000 };
  gq_slice cfgs[4], list;
  gq_ech_config c;
  unsigned kdf = 0, aead = 0;

  memset (&c, 0, sizeof c);
  /* In the server's order of preference: a stranger, one with a KEM we
     lack, one with a mandatory extension, one with only SHA-512, one we can
     use (with ChaCha20, the only suite it lists), and one more that we could
     have used.  */
  cfgs[0] = (gq_slice) { foreign, sizeof foreign };
  cfgs[1] = mk (b1, sizeof b1, 1, 0x0011, 49, good, 1, "a.example", NULL, 0);
  list = list_of (l, sizeof l, cfgs, 2);
  CHECK_EQ (gqi_ech_select (list, &c, &kdf, &aead), GQ_ERR_UNSUPPORTED);

  cfgs[2] = mk (b2, sizeof b2, 2, 0x20, 32, good, 1, "a.example", mand, 1);
  cfgs[3] = mk (b3, sizeof b3, 3, 0x20, 32, sha512, 1, "a.example", NULL, 0);
  list = list_of (l, sizeof l, cfgs, 4);
  CHECK_EQ (gqi_ech_select (list, &c, &kdf, &aead), GQ_ERR_UNSUPPORTED);

  {
    gq_slice more[6];
    size_t i;

    for (i = 0; i < 4; i++)
      more[i] = cfgs[i];
    more[4] = mk (b4, sizeof b4, 4, 0x20, 32, chacha, 1, "c.example", NULL, 0);
    /* The FIPS profile has no ChaCha20, so it passes that one over and
       takes the next.  */
    more[5] = tst_fips ()
      ? mk (b5, sizeof b5, 5, 0x20, 32, good, 1, "d.example", NULL, 0)
      : more[4];
    list = list_of (l, sizeof l, more, 6);
    CHECK_EQ (gqi_ech_select (list, &c, &kdf, &aead), GQ_OK);
    i = tst_fips () ? 5 : 4;
    CHECK_EQ (c.config_id, i);
    CHECK_EQ (kdf, 1); CHECK_EQ (aead, tst_fips () ? 1 : 3);
    CHECK (memcmp (c.public_name.data,
                   tst_fips () ? "d.example" : "c.example", 9) == 0);
    /* The config is the bytes as they were, which HPKE takes as its info.  */
    CHECK_EQ (c.raw.len, more[i].len);
    CHECK (memcmp (c.raw.data, more[i].data, c.raw.len) == 0);
  }

  /* A malformed list is not the same as one with nothing in it.  */
  CHECK_EQ (gqi_ech_select ((gq_slice) { l, 3 }, &c, &kdf, &aead),
            GQ_ERR_ENCODING);
  {
    static const uint8_t empty[] = { 0, 0 };

    CHECK_EQ (gqi_ech_select ((gq_slice) { empty, 2 }, &c, &kdf, &aead),
              GQ_ERR_ENCODING);
  }
  /* The first one that works is the one taken, in the server's order.  */
  cfgs[0] = mk (b1, sizeof b1, 7, 0x20, 32, good, 1, "first.example", NULL, 0);
  cfgs[1] = mk (b2, sizeof b2, 8, 0x10, 65, good, 1, "second.example", NULL, 0);
  list = list_of (l, sizeof l, cfgs, 2);
  CHECK_EQ (gqi_ech_select (list, &c, &kdf, &aead), GQ_OK);
  CHECK_EQ (c.config_id, 7);
  CHECK_EQ (kdf, 1); CHECK_EQ (aead, 1);
}

/* ---- gq_tls_ech_keygen ---- */

static void
test_keygen (void)
{
  uint8_t cfg[GQ_ECH_CONFIG_MAX], sk[GQ_ECH_PRIVATE_KEY_MAX], list[GQ_ECH_CONFIG_MAX + 8];
  uint8_t cfg2[GQ_ECH_CONFIG_MAX], sk2[GQ_ECH_PRIVATE_KEY_MAX];
  size_t cl = sizeof cfg, sl = sizeof sk, cl2 = sizeof cfg2, sl2 = sizeof sk2;
  gq_ech_config c;
  gq_slice cfgs[1], l;
  gq_wbuf w;
  unsigned kdf, aead;
  uint8_t info[8 + GQ_ECH_CONFIG_MAX], enc[GQI_HPKE_PK_MAX], ct[32], pt[16];
  gqi_hpke_ctx s, r;
  size_t n;

  CHECK_EQ (gq_tls_ech_keygen (42, "public.example", 64, cfg, &cl, sk, &sl),
            GQ_OK);
  CHECK (cl > 0 && cl <= sizeof cfg);
  CHECK_EQ (sl, 32);
  CHECK_EQ (gq_ech_config_parse ((gq_slice) { cfg, cl }, &c), GQ_OK);
  CHECK_EQ (c.config_id, 42);
  CHECK_EQ (c.kem_id, 0x20);
  CHECK_EQ (c.max_name_len, 64);
  CHECK_EQ (c.public_name.len, strlen ("public.example"));
  CHECK (memcmp (c.public_name.data, "public.example", c.public_name.len) == 0);
  CHECK_EQ (c.public_key.len, 32);
  /* Every suite the library has with SHA-256: in the FIPS profile that is
     no ChaCha20-Poly1305.  */
  CHECK (gq_ech_config_has_suite (&c, GQI_HPKE_KDF_SHA256,
                                  GQI_HPKE_AEAD_AES_128_GCM));
  CHECK (gq_ech_config_has_suite (&c, GQI_HPKE_KDF_SHA256,
                                  GQI_HPKE_AEAD_AES_256_GCM));
  CHECK (gq_ech_config_has_suite (&c, GQI_HPKE_KDF_SHA256,
                                  GQI_HPKE_AEAD_CHACHA20_POLY1305)
         == !tst_fips ());
  CHECK (gqi_ech_config_usable (&c));
  /* A client takes it.  */
  cfgs[0] = (gq_slice) { cfg, cl };
  gq_wbuf_init (&w, list, sizeof list);
  gq_build_ech_config_list (&w, cfgs, 1);
  l = (gq_slice) { list, w.len };
  CHECK_EQ (gqi_ech_select (l, &c, &kdf, &aead), GQ_OK);
  CHECK_EQ (c.config_id, 42);
  /* The private key is the public key's: what a client seals to it, it opens.  */
  memcpy (info, "tls ech", 8);
  memcpy (info + 8, cfg, cl);
  CHECK_EQ (gqi_hpke_setup_s (0x20, kdf, aead, c.public_key.data, 32, info,
                              8 + cl, enc, &s), GQ_OK);
  CHECK_EQ (gqi_hpke_seal (&s, NULL, 0, (const uint8_t *) "hello ech", 9, ct,
                           9 + 16), GQ_OK);
  CHECK_EQ (gqi_hpke_setup_r (0x20, kdf, aead, enc, 32, sk, sl,
                              c.public_key.data, 32, info, 8 + cl, &r), GQ_OK);
  n = 9;
  CHECK_EQ (gqi_hpke_open (&r, NULL, 0, ct, 9 + 16, pt, n), GQ_OK);
  CHECK (memcmp (pt, "hello ech", 9) == 0);
  gqi_hpke_wipe (&s);
  gqi_hpke_wipe (&r);

  /* Two calls make two keys.  */
  CHECK_EQ (gq_tls_ech_keygen (42, "public.example", 64, cfg2, &cl2, sk2, &sl2),
            GQ_OK);
  CHECK (sl2 == sl && memcmp (sk, sk2, sl) != 0);

  /* Names and sizes that will not do.  */
  cl = sizeof cfg; sl = sizeof sk;
  CHECK_EQ (gq_tls_ech_keygen (1, "", 10, cfg, &cl, sk, &sl), GQ_ERR_INVAL);
  CHECK_EQ (gq_tls_ech_keygen (1, "1.2.3.4", 10, cfg, &cl, sk, &sl), GQ_ERR_INVAL);
  CHECK_EQ (gq_tls_ech_keygen (1, "a..b", 10, cfg, &cl, sk, &sl), GQ_ERR_INVAL);
  CHECK_EQ (gq_tls_ech_keygen (1, NULL, 10, cfg, &cl, sk, &sl), GQ_ERR_INVAL);
  CHECK_EQ (gq_tls_ech_keygen (1, "ok.example", 256, cfg, &cl, sk, &sl),
            GQ_ERR_INVAL);
  CHECK_EQ (gq_tls_ech_keygen (1, "ok.example", 255, cfg, &cl, sk, &sl), GQ_OK);
  cl = 10; sl = sizeof sk;
  CHECK_EQ (gq_tls_ech_keygen (1, "ok.example", 10, cfg, &cl, sk, &sl),
            GQ_ERR_BUFSIZE);
  cl = sizeof cfg; sl = 31;
  CHECK_EQ (gq_tls_ech_keygen (1, "ok.example", 10, cfg, &cl, sk, &sl),
            GQ_ERR_BUFSIZE);
}

/* ---- gqi_ech_inner_expand ---- */

struct xe
{
  unsigned type;
  const char *value;
  size_t len;
};

/* A ClientHello body with the extensions XS and the session ID SID.  */
static gq_slice
mk_ch_v (uint8_t *buf, size_t cap, unsigned version, const char *cookie,
         const char *sid, size_t sid_len, const struct xe *xs, size_t nx,
         uint8_t rnd)
{
  gq_wbuf w;
  size_t i;
  uint8_t random[32];

  memset (random, rnd, sizeof random);
  gq_wbuf_init (&w, buf, cap);
  gq_wbuf_u16 (&w, version);
  gq_wbuf_bytes (&w, random, 32);
  gq_wbuf_open (&w, 1);
  gq_wbuf_bytes (&w, sid, sid_len);
  gq_wbuf_close (&w);
  if (version == 0xfefd)		/* DTLS: legacy_cookie.  */
    {
      gq_wbuf_open (&w, 1);
      gq_wbuf_bytes (&w, cookie, strlen (cookie));
      gq_wbuf_close (&w);
    }
  gq_wbuf_open (&w, 2);
  gq_wbuf_u16 (&w, 0x1301);
  gq_wbuf_close (&w);
  gq_wbuf_open (&w, 1);
  gq_wbuf_u8 (&w, 0);
  gq_wbuf_close (&w);
  gq_wbuf_open (&w, 2);
  for (i = 0; i < nx; i++)
    {
      gq_wbuf_ext_open (&w, xs[i].type);
      gq_wbuf_bytes (&w, xs[i].value, xs[i].len);
      gq_wbuf_close (&w);
    }
  gq_wbuf_close (&w);
  return (gq_slice) { buf, w.len };
}

static gq_slice
mk_ch (uint8_t *buf, size_t cap, const char *sid, size_t sid_len,
       const struct xe *xs, size_t nx, uint8_t rnd)
{
  return mk_ch_v (buf, cap, 0x0303, "", sid, sid_len, xs, nx, rnd);
}

#define X(t, s) { (t), (s), sizeof (s) - 1 }

/* The ech_outer_extensions value: one octet of length, then the types.  */
static const char oe_10_13_51[] = "\x06\x00\x0a\x00\x0d\x00\x33";

static void
test_expand (void)
{
  uint8_t ob[2048], eb[2048], padded[2200];
  uint8_t *out = NULL;
  size_t out_len = 0, i;
  gq_slice outer, enc;
  gq_client_hello ch;
  gq_slice v;
  static const struct xe outer_x[] = {
    X (0, "\x00\x0e\x00\x00\x0bpublic.test"), X (10, "GROUPS"), X (13, "SIGS"),
    X (51, "KEYSHARE"), X (0xfe0d, "\x00OUTERECH")
  };
  static const struct xe good_x[] = {
    X (0, "\x00\x0c\x00\x00\x09real.test"), X (0xfd00, oe_10_13_51),
    X (0xfe0d, "\x01")
  };

  outer = mk_ch (ob, sizeof ob, "SESSIONID", 9, outer_x, 5, 0x11);
  enc = mk_ch (eb, sizeof eb, "", 0, good_x, 3, 0x22);

  CHECK_EQ (gqi_ech_inner_expand (outer, enc, &out, &out_len), GQ_OK);
  CHECK (out_len > 4 && out[0] == GQ_HS_CLIENT_HELLO);
  CHECK_EQ (((size_t) out[1] << 16 | (size_t) out[2] << 8 | out[3]) + 4, out_len);
  CHECK_EQ (gq_client_hello_parse ((gq_slice) { out + 4, out_len - 4 }, &ch),
            GQ_OK);
  /* The inner random, the outer session ID, and the extensions in place.  */
  CHECK (ch.random[0] == 0x22 && ch.random[31] == 0x22);
  CHECK_EQ (ch.session_id.len, 9);
  CHECK (memcmp (ch.session_id.data, "SESSIONID", 9) == 0);
  {
    gq_slice ex = ch.extensions;
    static const unsigned want[] = { 0, 10, 13, 51, 0xfe0d };
    static const char *const val[] = { NULL, "GROUPS", "SIGS", "KEYSHARE", "\x01" };
    unsigned type;

    for (i = 0; i < 5; i++)
      {
        CHECK_EQ (gq_ext_next (&ex, &type, &v), 1);
        CHECK_EQ (type, want[i]);
        if (val[i])
          CHECK (v.len == strlen (val[i]) && memcmp (v.data, val[i], v.len) == 0);
        else
          CHECK (v.len == 14 && memcmp (v.data + 5, "real.test", 9) == 0);
      }
    CHECK_EQ (gq_ext_next (&ex, &type, &v), 0);
  }
  free (out);

  /* Padding that is zero is dropped; any other octet is refused.  */
  memcpy (padded, eb, enc.len);
  memset (padded + enc.len, 0, 100);
  CHECK_EQ (gqi_ech_inner_expand (outer, (gq_slice) { padded, enc.len + 100 },
                                  &out, &out_len), GQ_OK);
  free (out);
  padded[enc.len + 57] = 1;
  out = NULL;
  CHECK_EQ (gqi_ech_inner_expand (outer, (gq_slice) { padded, enc.len + 100 },
                                  &out, &out_len), GQ_ERR_PROTOCOL);
  CHECK (out == NULL);

  /* The outer one may have other extensions in between, in the same order.  */
  {
    static const struct xe spread[] = {
      X (10, "GROUPS"), X (0, "\x00\x0e\x00\x00\x0bpublic.test"), X (13, "SIGS"),
      X (16, "ALPN"), X (51, "KEYSHARE"), X (0xfe0d, "\x00OUTERECH")
    };
    gq_slice o2 = mk_ch (padded, sizeof padded, "S", 1, spread, 6, 0x11);

    CHECK_EQ (gqi_ech_inner_expand (o2, enc, &out, &out_len), GQ_OK);
    free (out);
  }

  /* An encoded ClientHello with no ech_outer_extensions is copied as it is.  */
  {
    static const struct xe plain[] = { X (0, "\x00\x0c\x00\x00\x09real.test"),
                                       X (10, "OWN"), X (0xfe0d, "\x01") };
    gq_slice e2 = mk_ch (padded, sizeof padded, "", 0, plain, 3, 0x33);

    CHECK_EQ (gqi_ech_inner_expand (outer, e2, &out, &out_len), GQ_OK);
    CHECK_EQ (gq_client_hello_parse ((gq_slice) { out + 4, out_len - 4 }, &ch),
              GQ_OK);
    CHECK (gq_ext_find (ch.extensions, 10, &v) && v.len == 3
           && memcmp (v.data, "OWN", 3) == 0);
    free (out);
  }
}

/* What a server refuses (section 5.1): each a failure, and nothing leaked.  */
static int expand_case;

static void
expand_fails (gq_slice outer, const struct xe *xs, size_t n, int want,
              const char *sid, size_t sid_len)
{
  uint8_t eb[2048];
  uint8_t *out = NULL;
  size_t out_len = 0;
  gq_slice enc = mk_ch (eb, sizeof eb, sid, sid_len, xs, n, 0x22);

  int r = gqi_ech_inner_expand (outer, enc, &out, &out_len);

  expand_case++;
  if (r != want)
    fprintf (stderr, "expand_fails: case at index %d: got %d want %d\n", expand_case, r, want);
  CHECK_EQ (r, want);
  CHECK (out == NULL);
}

/* The same for DTLS 1.3, whose ClientHello has the legacy_cookie field:
   the end of the encoded one is found past it (padding follows), it is
   copied into the one made, and the outer and the encoded one have to be of
   the same layout.  */
static void
test_expand_dtls (void)
{
  uint8_t ob[2048], eb[2200], tb[2048];
  uint8_t *out = NULL;
  size_t out_len = 0;
  gq_slice outer, enc, tls_outer, tls_enc;
  gq_client_hello ch;
  static const struct xe outer_x[] = {
    X (0, "\x00\x0e\x00\x00\x0bpublic.test"), X (10, "GROUPS"), X (13, "SIGS"),
    X (51, "KEYSHARE"), X (0xfe0d, "\x00OUTERECH")
  };
  static const struct xe good_x[] = {
    X (0, "\x00\x0c\x00\x00\x09real.test"), X (0xfd00, oe_10_13_51),
    X (0xfe0d, "\x01")
  };

  outer = mk_ch_v (ob, sizeof ob, 0xfefd, "", "SESSIONID", 9, outer_x, 5, 0x11);
  enc = mk_ch_v (eb, sizeof eb, 0xfefd, "ck", "", 0, good_x, 3, 0x22);
  memset (eb + enc.len, 0, 40);			/* Padding.  */
  enc.len += 40;
  CHECK_EQ (gqi_ech_inner_expand (outer, enc, &out, &out_len), GQ_OK);
  CHECK_EQ (gq_client_hello_parse ((gq_slice) { out + 4, out_len - 4 }, &ch),
            GQ_OK);
  CHECK_EQ (ch.legacy_version, 0xfefd);
  CHECK (ch.random[0] == 0x22);
  CHECK_EQ (ch.session_id.len, 9);
  CHECK (ch.legacy_cookie.len == 2
         && memcmp (ch.legacy_cookie.data, "ck", 2) == 0);
  CHECK (gq_ext_find (ch.extensions, 10, &(gq_slice) { 0 }));
  free (out);

  /* Not the same layout: the one is not what the other would be read as.  */
  tls_outer = mk_ch (tb, sizeof tb, "SESSIONID", 9, outer_x, 5, 0x11);
  CHECK_EQ (gqi_ech_inner_expand (tls_outer, enc, &out, &out_len),
            GQ_ERR_PROTOCOL);
  CHECK (out == NULL);
  tls_enc = mk_ch (eb, sizeof eb, "", 0, good_x, 3, 0x22);
  CHECK_EQ (gqi_ech_inner_expand (outer, tls_enc, &out, &out_len),
            GQ_ERR_PROTOCOL);
  CHECK (out == NULL);
}

/* What makes a ClientHelloInner one (section 7.1), for TLS and for DTLS,
   whose versions count downwards.  */
static void
test_inner_ok (void)
{
  uint8_t b[512], m[520];
  gq_slice body;
  static const struct xe tls13[] = {
    X (43, "\x02\x03\x04"), X (0xfe0d, "\x01")
  };
  static const struct xe tls13_12[] = {
    X (43, "\x04\x03\x04\x03\x03"), X (0xfe0d, "\x01")
  };
  static const struct xe tls13_noech[] = { X (43, "\x02\x03\x04") };
  static const struct xe tls13_outer[] = {
    X (43, "\x02\x03\x04"),
    X (0xfe0d, "\x00\x00\x01\x00\x01\x07\x00\x01\x41\x00\x01\x42")
  };
  static const struct xe no_versions[] = { X (0xfe0d, "\x01") };
  static const struct xe dtls13[] = {
    X (43, "\x02\xfe\xfc"), X (0xfe0d, "\x01")
  };
  static const struct xe dtls13_12[] = {
    X (43, "\x04\xfe\xfc\xfe\xfd"), X (0xfe0d, "\x01")
  };
  static const struct { const struct xe *x; size_t n; unsigned ver; int dtls; int want; }
  cases[] = {
    { tls13, 2, 0x0303, 0, GQ_OK },
    { tls13_12, 2, 0x0303, 0, GQ_ERR_PROTOCOL },
    { tls13_noech, 1, 0x0303, 0, GQ_ERR_PROTOCOL },
    { tls13_outer, 2, 0x0303, 0, GQ_ERR_PROTOCOL },
    { no_versions, 1, 0x0303, 0, GQ_ERR_PROTOCOL },
    { dtls13, 2, 0xfefd, 1, GQ_OK },
    { dtls13_12, 2, 0xfefd, 1, GQ_ERR_PROTOCOL },
    /* Each rule refuses the old versions of its own protocol only: TLS 1.2
       is not an old DTLS version, nor DTLS 1.2 an old TLS one.  */
    { tls13_12, 2, 0x0303, 1, GQ_OK },
    { dtls13_12, 2, 0xfefd, 0, GQ_OK }
  };
  size_t i;

  for (i = 0; i < sizeof cases / sizeof cases[0]; i++)
    {
      body = mk_ch_v (b, sizeof b, cases[i].ver, "", "", 0, cases[i].x,
                      cases[i].n, 0x33);
      m[0] = GQ_HS_CLIENT_HELLO;
      m[1] = (uint8_t) (body.len >> 16);
      m[2] = (uint8_t) (body.len >> 8);
      m[3] = (uint8_t) body.len;
      memcpy (m + 4, body.data, body.len);
      if (gqi_ech_inner_ok ((gq_slice) { m, body.len + 4 }, cases[i].dtls)
          != cases[i].want)
        fprintf (stderr, "inner_ok case %zu\n", i);
      CHECK_EQ (gqi_ech_inner_ok ((gq_slice) { m, body.len + 4 },
                                  cases[i].dtls), cases[i].want);
    }
  CHECK_EQ (gqi_ech_inner_ok ((gq_slice) { m, 3 }, 0), GQ_ERR_ENCODING);
}

static void
test_expand_refused (void)
{
  uint8_t ob[2048], ob2[2048];
  gq_slice outer, outer_bad;
  static const struct xe outer_x[] = {
    X (0, "\x00\x0e\x00\x00\x0bpublic.test"), X (10, "GROUPS"), X (13, "SIGS"),
    X (51, "KEYSHARE"), X (0xfe0d, "\x00OUTERECH")
  };
  static const struct xe outer_with_oe[] = {
    X (10, "GROUPS"), X (0xfd00, oe_10_13_51), X (0xfe0d, "\x00OUTERECH")
  };
#define ENC1(v) { X (0xfd00, v), X (0xfe0d, "\x01") }

  outer = mk_ch (ob, sizeof ob, "S", 1, outer_x, 5, 0x11);

  {	/* A referenced extension that the outer one does not have.  */
    static const struct xe e[] = ENC1 ("\x04\x00\x0a\x00\x10");
    expand_fails (outer, e, 2, GQ_ERR_PROTOCOL, "", 0);
  }
  {	/* The same one twice.  */
    static const struct xe e[] = ENC1 ("\x04\x00\x0a\x00\x0a");
    expand_fails (outer, e, 2, GQ_ERR_PROTOCOL, "", 0);
  }
  {	/* In another order than the outer one has them.  */
    static const struct xe e[] = ENC1 ("\x04\x00\x0d\x00\x0a");
    expand_fails (outer, e, 2, GQ_ERR_PROTOCOL, "", 0);
  }
  {	/* encrypted_client_hello itself.  */
    static const struct xe e[] = ENC1 ("\x02\xfe\x0d");
    expand_fails (outer, e, 2, GQ_ERR_PROTOCOL, "", 0);
  }
  {	/* ech_outer_extensions itself.  */
    static const struct xe e[] = ENC1 ("\x02\xfd\x00");
    expand_fails (outer, e, 2, GQ_ERR_PROTOCOL, "", 0);
  }
  {	/* Twice in the encoded one.  */
    static const struct xe e[] = { X (0xfd00, "\x02\x00\x0a"),
                                   X (0xfd00, "\x02\x00\x0d"),
                                   X (0xfe0d, "\x01") };
    expand_fails (outer, e, 3, GQ_ERR_PROTOCOL, "", 0);
  }
  {	/* A session ID that was to be empty.  */
    static const struct xe e[] = { X (0xfe0d, "\x01") };
    expand_fails (outer, e, 1, GQ_ERR_PROTOCOL, "SID", 3);
  }
  /* In the outer one it is not allowed at all.  */
  outer_bad = mk_ch (ob2, sizeof ob2, "S", 1, outer_with_oe, 3, 0x11);
  {
    static const struct xe e[] = ENC1 ("\x02\x00\x0a");
    expand_fails (outer_bad, e, 2, GQ_ERR_PROTOCOL, "", 0);
  }
  {	/* A list that is not one: odd, empty, a length that is wrong.  */
    static const struct xe odd[] = ENC1 ("\x03\x00\x0a\x00");
    static const struct xe none[] = ENC1 ("\x00");
    static const struct xe lie[] = ENC1 ("\x04\x00\x0a");
    static const struct xe nolen[] = ENC1 ("");

    expand_fails (outer, odd, 2, GQ_ERR_ENCODING, "", 0);
    expand_fails (outer, none, 2, GQ_ERR_ENCODING, "", 0);
    expand_fails (outer, lie, 2, GQ_ERR_ENCODING, "", 0);
    expand_fails (outer, nolen, 2, GQ_ERR_ENCODING, "", 0);
  }
  {	/* Not a ClientHello at all.  */
    uint8_t *out = NULL;
    size_t out_len = 0;
    static const uint8_t junk[] = { 3, 3, 0, 0 };

    CHECK_EQ (gqi_ech_inner_expand (outer, (gq_slice) { junk, sizeof junk },
                                    &out, &out_len), GQ_ERR_ENCODING);
    CHECK_EQ (gqi_ech_inner_expand ((gq_slice) { junk, sizeof junk },
                                    outer, &out, &out_len), GQ_ERR_ENCODING);
    CHECK (out == NULL);
  }
}

/* The confirmation of a DTLS server is made with the DTLS form of
   HKDF-Expand-Label (a "dtls13 " prefix), and a TLS one with the TLS form:
   the same inputs give different octets, and each is the same every time.
   Both ends of our own association use one function, so only this tells that
   the form is the right one.  */
static void
test_confirm_dtls (void)
{
  static const uint8_t random[32] = { 1, 2, 3 };
  uint8_t msg[60], t1[8], t2[8], d1[8], d2[8];
  gq_transcript *tr;

  memset (msg, 0x5a, sizeof msg);
  CHECK_EQ (gq_transcript_new (&tr, GQ_HASH_SHA256), GQ_OK);
  CHECK_EQ (gq_transcript_update (tr, "base", 4), GQ_OK);
  CHECK_EQ (gqi_ech_confirm (GQ_HASH_SHA256, 0, 32, random, tr,
                             (gq_slice) { msg, sizeof msg }, 20,
                             "ech accept confirmation", t1), GQ_OK);
  CHECK_EQ (gqi_ech_confirm (GQ_HASH_SHA256, 0, 32, random, tr,
                             (gq_slice) { msg, sizeof msg }, 20,
                             "ech accept confirmation", t2), GQ_OK);
  CHECK_EQ (gqi_ech_confirm (GQ_HASH_SHA256, 1, 32, random, tr,
                             (gq_slice) { msg, sizeof msg }, 20,
                             "ech accept confirmation", d1), GQ_OK);
  CHECK_EQ (gqi_ech_confirm (GQ_HASH_SHA256, 1, 32, random, tr,
                             (gq_slice) { msg, sizeof msg }, 20,
                             "ech accept confirmation", d2), GQ_OK);
  CHECK (memcmp (t1, t2, 8) == 0);
  CHECK (memcmp (d1, d2, 8) == 0);
  CHECK (memcmp (t1, d1, 8) != 0);
  gq_transcript_free (tr);
}

int
main (void)
{
  CHECK_EQ (gq_crypto_start (GQ_CRYPTO_DEFAULT), GQ_OK);
  test_keygen ();
  test_expand ();
  test_expand_refused ();
  test_expand_dtls ();
  test_inner_ok ();
  test_confirm_dtls ();
  test_public_names ();
  test_usable ();
  test_choose ();
  test_select ();
  TST_DONE ();
}
