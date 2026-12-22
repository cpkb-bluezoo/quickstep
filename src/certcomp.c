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

/* Certificate compression: see certcomp.h.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include "certcomp.h"

#include <limits.h>
#include <string.h>

#include <quickstep/status.h>

#ifdef GQ_HAVE_ZLIB
# define ZLIB_CONST 1		/* next_in is a pointer to const.  */
# include <zlib.h>
#endif
#ifdef GQ_HAVE_BROTLI
# include <brotli/decode.h>
# include <brotli/encode.h>
#endif

/* The effort spent on a certificate chain.  A server may do this in every
   handshake, so it is the middle of each library's range and not the top:
   the last few percent cost many times as long.  */
#define ZLIB_LEVEL 6
#define BROTLI_QUALITY 5
/* A chain is at most a message long, 64 KiB by default; a window that size
   is all a decoder need keep.  */
#define BROTLI_WINDOW 16

size_t
gqi_certcomp_list (uint16_t out[2])
{
  size_t n = 0;

#ifdef GQ_HAVE_BROTLI
  out[n++] = GQ_CERTCOMP_BROTLI;
#endif
#ifdef GQ_HAVE_ZLIB
  out[n++] = GQ_CERTCOMP_ZLIB;
#endif
  (void) out;
  return n;
}

int
gq_certcomp_available (unsigned alg)
{
  uint16_t algs[2];
  size_t n = gqi_certcomp_list (algs), i;

  for (i = 0; i < n; i++)
    if (algs[i] == alg)
      return 1;
  return 0;
}

int
gqi_certcomp_compress (uint16_t alg, const uint8_t *in, size_t n,
                       uint8_t *out, size_t cap, size_t *out_len)
{
  (void) cap;			/* Unused when no library is built in.  */
  if (in == NULL || out == NULL || out_len == NULL || n == 0)
    return GQ_ERR_INVAL;
  switch (alg)
    {
#ifdef GQ_HAVE_BROTLI
    case GQ_CERTCOMP_BROTLI:
      {
        size_t m = cap;

        if (!BrotliEncoderCompress (BROTLI_QUALITY, BROTLI_WINDOW,
                                    BROTLI_MODE_GENERIC, n, in, &m, out))
          return GQ_ERR_BUFSIZE;	/* Or no room, which is the same.  */
        *out_len = m;
        return GQ_OK;
      }
#endif
#ifdef GQ_HAVE_ZLIB
    case GQ_CERTCOMP_ZLIB:
      {
        uLongf m = (uLongf) cap;
        int r;

        if (n > ULONG_MAX / 2 || cap > ULONG_MAX / 2)
          return GQ_ERR_RANGE;
        r = compress2 (out, &m, in, (uLong) n, ZLIB_LEVEL);
        if (r == Z_BUF_ERROR)
          return GQ_ERR_BUFSIZE;
        if (r != Z_OK)
          return GQ_ERR_CRYPTO;
        *out_len = m;
        return GQ_OK;
      }
#endif
    default:
      return GQ_ERR_UNSUPPORTED;
    }
}

int
gqi_certcomp_decompress (uint16_t alg, const uint8_t *in, size_t n,
                         uint8_t *out, size_t out_len)
{
  (void) n; (void) out_len;	/* Unused when no library is built in.  */
  if (in == NULL || out == NULL)
    return GQ_ERR_INVAL;
  switch (alg)
    {
#ifdef GQ_HAVE_BROTLI
    case GQ_CERTCOMP_BROTLI:
      {
        BrotliDecoderState *s;
        BrotliDecoderResult r;
        const uint8_t *next_in = in;
        uint8_t *next_out = out;
        size_t avail_in = n, avail_out = out_len, total = 0;
        int ok;

        if (n == 0 || out_len == 0)
          return GQ_ERR_ENCODING;
        s = BrotliDecoderCreateInstance (NULL, NULL, NULL);
        if (s == NULL)
          return GQ_ERR_NOMEM;
        /* The one-shot call takes bytes after the end of the stream without
           a word; this one says how much input is left.  The stream must end
           in the buffer, which is the length the peer gave, with all of the
           input used and all of the buffer filled.  */
        r = BrotliDecoderDecompressStream (s, &avail_in, &next_in,
                                           &avail_out, &next_out, &total);
        ok = r == BROTLI_DECODER_RESULT_SUCCESS && avail_in == 0
             && total == out_len;
        BrotliDecoderDestroyInstance (s);
        return ok ? GQ_OK : GQ_ERR_ENCODING;
      }
#endif
#ifdef GQ_HAVE_ZLIB
    case GQ_CERTCOMP_ZLIB:
      {
        z_stream z;
        int r, ok;

        if (n == 0 || out_len == 0 || n > UINT_MAX || out_len > UINT_MAX)
          return GQ_ERR_ENCODING;
        memset (&z, 0, sizeof z);
        if (inflateInit (&z) != Z_OK)
          return GQ_ERR_NOMEM;
        z.next_in = in;
        z.avail_in = (uInt) n;
        z.next_out = out;
        z.avail_out = (uInt) out_len;
        /* Z_FINISH wants the whole stream to end inside the buffer: a stream
           that would run past it is Z_BUF_ERROR, one that ends early is
           short, and input left unread is not part of the message.  */
        r = inflate (&z, Z_FINISH);
        ok = r == Z_STREAM_END && z.total_out == out_len && z.avail_in == 0;
        inflateEnd (&z);
        return ok ? GQ_OK : GQ_ERR_ENCODING;
      }
#endif
    default:
      return GQ_ERR_UNSUPPORTED;
    }
}
