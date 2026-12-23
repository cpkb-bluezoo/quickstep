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

/* An application that starts libgcrypt itself, to set it up its own way,
   needs no call to gq_crypto_start: the library finds libgcrypt running.
   Asking for the FIPS profile then fails unless libgcrypt is in FIPS mode,
   which it cannot be put into any more.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <gcrypt.h>

#include <quickstep/crypto.h>
#include <quickstep/status.h>

#include "tst-util.h"

int
main (void)
{
  uint8_t buf[16];

  CHECK_EQ (gq_random (buf, sizeof buf), GQ_ERR_NOT_STARTED);

  if (!gcry_check_version ("1.12.0"))
    return 1;
  gcry_control (GCRYCTL_INITIALIZATION_FINISHED, 0);

  CHECK_EQ (gq_random (buf, sizeof buf), GQ_OK);
  CHECK_EQ (gq_crypto_active_profile (), GQ_CRYPTO_DEFAULT);
  CHECK_EQ (gq_crypto_start (GQ_CRYPTO_DEFAULT), GQ_OK);
  CHECK_EQ (gq_crypto_start (GQ_CRYPTO_FIPS), GQ_ERR_UNSUPPORTED);
  CHECK_EQ (gq_random (buf, sizeof buf), GQ_OK);

  return tst_failures ? 1 : 0;
}
