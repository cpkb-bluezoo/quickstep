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

/* The library does not start the crypto library behind the application's
   back: until the application calls gq_crypto_start, or has initialised
   libgcrypt itself (test-crypto-app), every call that needs it says so.
   This program is the first of those, so it must run before anything else
   in the process starts libgcrypt.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#if defined (HAVE_X509) && !defined (GQ_X509_AWSLC)
# include <gnutls/gnutls.h>
#endif

#include <quickstep/crypto.h>
#include <quickstep/kx.h>
#include <quickstep/policy.h>
#include <quickstep/status.h>

#include "tst-util.h"

int
main (void)
{
  uint8_t buf[32], out[32];
  gq_kx_key key;
  enum gq_crypto_profile running;
  int can_ask;
#ifndef GQ_CRYPTO_GCRYPT
  enum gq_crypto_profile early;
#endif

#ifdef GQ_CRYPTO_GCRYPT
  /* Not started: the calls that need a primitive refuse, and nothing
     starts it for them.  (AWS-LC needs no start, and starts itself safely
     from any thread: its calls work and its profile is that of its build.)  */
  CHECK_EQ (gq_random (buf, sizeof buf), GQ_ERR_NOT_STARTED);
  CHECK_EQ (gq_random_key (buf, sizeof buf), GQ_ERR_NOT_STARTED);
  CHECK_EQ (gq_hash_compute (GQ_HASH_SHA256, "a", 1, out, 32),
            GQ_ERR_NOT_STARTED);
  CHECK_EQ (gq_hmac (GQ_HASH_SHA256, "k", 1, "a", 1, out, 32),
            GQ_ERR_NOT_STARTED);
  CHECK_EQ (gq_kx_generate (GQ_GROUP_SECP256R1, &key), GQ_ERR_NOT_STARTED);
  CHECK_EQ (gq_random (buf, sizeof buf), GQ_ERR_NOT_STARTED);
  CHECK_EQ (gq_crypto_active_profile (), GQ_CRYPTO_NONE);
#else
  CHECK_EQ (gq_random (buf, sizeof buf), GQ_OK);
  CHECK_EQ (gq_hash_compute (GQ_HASH_SHA256, "a", 1, out, 32), GQ_OK);
  early = gq_crypto_active_profile ();
  CHECK (early != GQ_CRYPTO_NONE);
#endif

  /* A profile that does not exist is a mistake, started or not.  */
  CHECK_EQ (gq_crypto_start ((enum gq_crypto_profile) 99), GQ_ERR_INVAL);
  CHECK_EQ (gq_crypto_start (GQ_CRYPTO_NONE), GQ_ERR_INVAL);
#ifdef GQ_CRYPTO_GCRYPT
  CHECK_EQ (gq_random (buf, sizeof buf), GQ_ERR_NOT_STARTED);
#endif

  /* Started: it works, and starting again is harmless.  */
  CHECK_EQ (gq_crypto_start (GQ_CRYPTO_DEFAULT), GQ_OK);
  CHECK_EQ (gq_crypto_start (GQ_CRYPTO_DEFAULT), GQ_OK);
  /* The profile that runs is the one asked for, unless the crypto library is
     in FIPS mode already (a FIPS build of AWS-LC is), and then it is FIPS.  */
  running = gq_crypto_active_profile ();
  CHECK (running == GQ_CRYPTO_DEFAULT || running == GQ_CRYPTO_FIPS);
#ifndef GQ_CRYPTO_GCRYPT
  CHECK_EQ (running, early);
#endif
  CHECK_EQ (gq_random (buf, sizeof buf), GQ_OK);
  CHECK_EQ (gq_hash_compute (GQ_HASH_SHA256, "a", 1, out, 32), GQ_OK);
  CHECK_EQ (gq_kx_generate (GQ_GROUP_SECP256R1, &key), GQ_OK);
  gq_kx_key_wipe (&key);

  /* The default profile has everything the policy lists, and the FIPS one
     leaves these out.  */
  CHECK (gq_policy_allows_suite (GQ_TLS_1_3, GQ_TLS_CHACHA20_POLY1305_SHA256)
         == !tst_fips ());
  CHECK (gq_policy_allows_group (GQ_GROUP_X25519) == !tst_fips ());

  /* The profile cannot be changed once the library runs.  With GnuTLS's
     certificates the FIPS one needs GnuTLS in FIPS mode too, and asking for
     it is refused otherwise, whatever runs.  */
  can_ask = tst_fips ();
#if defined (HAVE_X509) && !defined (GQ_X509_AWSLC)
  can_ask = can_ask && gnutls_fips140_mode_enabled ();
#endif
  CHECK_EQ (gq_crypto_start (GQ_CRYPTO_FIPS),
            can_ask ? GQ_OK : GQ_ERR_UNSUPPORTED);
  CHECK_EQ (gq_crypto_active_profile (), running);
  CHECK_EQ (gq_random (buf, sizeof buf), GQ_OK);

  return tst_failures ? 1 : 0;
}
