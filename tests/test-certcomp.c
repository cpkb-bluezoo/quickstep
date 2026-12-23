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

/* The certificate compression codecs (src/certcomp.c) on their own: what
   they make of whole streams, and above all what they refuse, since the
   input of the decompressors is the peer's.  Every algorithm built in is
   tried; with none the test has nothing to do.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include "certcomp.h"

#include <string.h>

#include <quickstep/status.h>

#include "tst-util.h"

#define CANARY 16

/* Something shaped like a chain: repeated structure with some noise.  */
static size_t
sample (uint8_t *out, size_t n)
{
  uint32_t x = 12345;
  size_t i;

  for (i = 0; i < n; i++)
    {
      x = x * 1103515245u + 12345u;
      out[i] = (i % 600) < 400 ? (uint8_t) (i % 600 % 37)
                               : (uint8_t) (x >> 16);
    }
  return n;
}

static void
test_roundtrip (uint16_t alg)
{
  uint8_t in[3000], c[4000], back[3000 + CANARY];
  size_t cn, i;

  sample (in, sizeof in);
  CHECK_EQ (gqi_certcomp_compress (alg, in, sizeof in, c, sizeof c, &cn),
            GQ_OK);
  CHECK (cn > 0 && cn < sizeof in);
  memset (back, 0xa5, sizeof back);
  CHECK_EQ (gqi_certcomp_decompress (alg, c, cn, back, sizeof in), GQ_OK);
  CHECK (memcmp (in, back, sizeof in) == 0);
  for (i = sizeof in; i < sizeof back; i++)
    CHECK_EQ (back[i], 0xa5);		/* Not a byte past what it said.  */

  /* The result must be smaller to be taken: a buffer that is not big enough
     is the answer, not a truncated stream.  */
  CHECK_EQ (gqi_certcomp_compress (alg, in, sizeof in, c, cn - 1, &cn),
            GQ_ERR_BUFSIZE);
}

/* What the peer says the length is must be the length, both ways.  */
static void
test_exact_length (uint16_t alg)
{
  uint8_t in[3000], c[4000], back[3000 + 8];
  size_t cn;

  sample (in, sizeof in);
  CHECK_EQ (gqi_certcomp_compress (alg, in, sizeof in, c, sizeof c, &cn),
            GQ_OK);
  CHECK_EQ (gqi_certcomp_decompress (alg, c, cn, back, sizeof in - 1),
            GQ_ERR_ENCODING);
  CHECK_EQ (gqi_certcomp_decompress (alg, c, cn, back, sizeof in + 1),
            GQ_ERR_ENCODING);
  CHECK_EQ (gqi_certcomp_decompress (alg, c, cn, back, 0), GQ_ERR_ENCODING);
}

static void
test_malformed (uint16_t alg)
{
  uint8_t in[3000], c[4100], back[3000 + CANARY];
  size_t cn, i;

  sample (in, sizeof in);
  CHECK_EQ (gqi_certcomp_compress (alg, in, sizeof in, c, 4000, &cn), GQ_OK);
  /* Cut short.  */
  CHECK_EQ (gqi_certcomp_decompress (alg, c, cn - 1, back, sizeof in),
            GQ_ERR_ENCODING);
  CHECK_EQ (gqi_certcomp_decompress (alg, c, 1, back, sizeof in),
            GQ_ERR_ENCODING);
  CHECK_EQ (gqi_certcomp_decompress (alg, c, 0, back, sizeof in),
            GQ_ERR_ENCODING);
  /* Something after the end of the stream is not part of the message.  */
  c[cn] = 0;
  c[cn + 1] = 1;
  CHECK_EQ (gqi_certcomp_decompress (alg, c, cn + 2, back, sizeof in),
            GQ_ERR_ENCODING);
  /* Noise.  */
  for (i = 0; i < 64; i++)
    c[i] = (uint8_t) (i * 31 + 7);
  CHECK_EQ (gqi_certcomp_decompress (alg, c, 64, back, sizeof in),
            GQ_ERR_ENCODING);
}

/* zlib has a checksum, so a flipped bit anywhere is seen.  (Brotli has none:
   a change inside the data can be another message of the same length, which
   is why the certificate is verified after, as if it had never been
   compressed.)  */
static void
test_checksum (void)
{
  uint8_t in[3000], c[4000], back[3000];
  size_t cn, i;

  sample (in, sizeof in);
  CHECK_EQ (gqi_certcomp_compress (GQ_CERTCOMP_ZLIB, in, sizeof in, c,
                                   sizeof c, &cn), GQ_OK);
  for (i = 2; i < cn; i += cn / 7 + 1)
    {
      c[i] ^= 0x10;
      CHECK_EQ (gqi_certcomp_decompress (GQ_CERTCOMP_ZLIB, c, cn, back,
                                         sizeof in), GQ_ERR_ENCODING);
      c[i] ^= 0x10;
    }
}

/* A message that says it is 100 bytes and is a megabyte of zeros: stopped at
   the 100, not after.  */
static void
test_bomb (uint16_t alg)
{
  static uint8_t zeros[1 << 20], c[8192];
  uint8_t back[100 + CANARY];
  size_t cn, i;

  CHECK_EQ (gqi_certcomp_compress (alg, zeros, sizeof zeros, c, sizeof c,
                                   &cn), GQ_OK);
  CHECK (cn < sizeof c);
  memset (back, 0xa5, sizeof back);
  CHECK_EQ (gqi_certcomp_decompress (alg, c, cn, back, 100), GQ_ERR_ENCODING);
  for (i = 100; i < sizeof back; i++)
    CHECK_EQ (back[i], 0xa5);
}

int
main (void)
{
  tst_start ();
  uint16_t algs[2];
  size_t n, i, want;
  uint8_t buf[16];
  size_t len;

#if !defined GQ_HAVE_ZLIB && !defined GQ_HAVE_BROTLI
  fprintf (stderr, "no certificate compression built in; skipped\n");
  return 77;
#endif
  n = gqi_certcomp_list (algs);
  /* Exactly what configure found.  */
  want = 0;
#ifdef GQ_HAVE_ZLIB
  want++;
#endif
#ifdef GQ_HAVE_BROTLI
  want++;
#endif
  CHECK_EQ (n, want);
  if (n == 0)
    return 1;
  /* Brotli first when both are there.  */
  if (n == 2)
    {
      CHECK_EQ (algs[0], GQ_CERTCOMP_BROTLI);
      CHECK_EQ (algs[1], GQ_CERTCOMP_ZLIB);
    }
  for (i = 0; i < n; i++)
    {
      test_roundtrip (algs[i]);
      test_exact_length (algs[i]);
      test_malformed (algs[i]);
      test_bomb (algs[i]);
    }
  for (i = 0; i < n; i++)
    if (algs[i] == GQ_CERTCOMP_ZLIB)
      test_checksum ();

  /* An algorithm that is not built in, or not an algorithm: never.  */
  for (i = 0; i < 4; i++)
    {
      static const uint16_t other[] = { 0, GQ_CERTCOMP_ZSTD, 4, 0xffff };
      size_t k;
      int built = 0;

      for (k = 0; k < n; k++)
        built |= algs[k] == other[i];
      CHECK (!built);
      CHECK_EQ (gqi_certcomp_compress (other[i], buf, sizeof buf, buf,
                                       sizeof buf, &len),
                GQ_ERR_UNSUPPORTED);
      CHECK_EQ (gqi_certcomp_decompress (other[i], buf, sizeof buf, buf,
                                         sizeof buf), GQ_ERR_UNSUPPORTED);
    }
  TST_DONE ();
}
