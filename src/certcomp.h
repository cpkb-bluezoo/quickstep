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

/* Certificate compression algorithms (RFC 8879), other people's libraries
   behind one small interface.  Which are built in is decided by configure
   (--with-compression); with none, nothing here works and the extension is
   never offered.  Not public: the engine is the only user.

   Decompression is bounded by the caller: the output buffer is exactly the
   length the peer declared, and anything that does not fill it, or would
   overflow it, or leaves input unread, is refused.  A peer cannot make us
   allocate or write more than it said, whatever the compressed bytes are.  */

#ifndef QUICKSTEP_CERTCOMP_H
#define QUICKSTEP_CERTCOMP_H

#include <stddef.h>
#include <stdint.h>

#include <quickstep/tls.h>

/* Store in OUT (room for two) the algorithms built in, in the order we
   prefer them (Brotli, then zlib), and return how many.  */
size_t gqi_certcomp_list (uint16_t out[2]);

/* Compress N bytes of IN with ALG into OUT, which is CAP bytes: GQ_OK and
   *OUT_LEN, GQ_ERR_BUFSIZE if the result does not fit (so a caller that is
   only after a smaller message gives CAP as the largest it will take), or
   GQ_ERR_UNSUPPORTED for an algorithm not built in.  */
int gqi_certcomp_compress (uint16_t alg, const uint8_t *in, size_t n,
                           uint8_t *out, size_t cap, size_t *out_len);

/* Decompress N bytes of IN with ALG into OUT, which is exactly OUT_LEN
   bytes: GQ_OK only if the stream is whole, ends there, and has produced
   OUT_LEN bytes and no more, with no input left over.  GQ_ERR_ENCODING
   otherwise, GQ_ERR_UNSUPPORTED for an algorithm not built in.  */
int gqi_certcomp_decompress (uint16_t alg, const uint8_t *in, size_t n,
                             uint8_t *out, size_t out_len);

#endif /* QUICKSTEP_CERTCOMP_H */
