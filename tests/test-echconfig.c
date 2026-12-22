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
  s = mk (b, sizeof b, 1, 0x20, 32, mixed, 2, "a.example", NULL, 0);
  CHECK_EQ (gq_ech_config_parse (s, &c), GQ_OK);
  CHECK (gqi_ech_config_usable (&c));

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
  CHECK_EQ (kdf, 1); CHECK_EQ (aead, 3);		/* ChaCha20 before AES-256.  */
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
  uint8_t b1[300], b2[300], b3[300], b4[300], l[1500];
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
    more[5] = more[4];
    list = list_of (l, sizeof l, more, 6);
    CHECK_EQ (gqi_ech_select (list, &c, &kdf, &aead), GQ_OK);
    CHECK_EQ (c.config_id, 4);
    CHECK_EQ (kdf, 1); CHECK_EQ (aead, 3);
    CHECK (memcmp (c.public_name.data, "c.example", 9) == 0);
    /* The config is the bytes as they were, which HPKE takes as its info.  */
    CHECK_EQ (c.raw.len, more[4].len);
    CHECK (memcmp (c.raw.data, more[4].data, c.raw.len) == 0);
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

int
main (void)
{
  CHECK_EQ (gq_crypto_init (), GQ_OK);
  test_public_names ();
  test_usable ();
  test_choose ();
  test_select ();
  TST_DONE ();
}
