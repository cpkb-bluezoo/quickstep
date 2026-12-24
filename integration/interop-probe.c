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

/* What this build can do, for the interop scripts to decide what to run.

     interop-probe mldsa-chain
     interop-probe mldsa-leaf CA.pem LEAF.pem

   The first exits 0 if the GnuTLS the library validates certificates with can
   check an ML-DSA signature, which is what a chain under an ML-DSA CA needs
   (ML-DSA signing itself is libgcrypt's).  The second exits 0 if it accepts
   LEAF, a certificate with an ML-DSA key, under the classical CA: that needs
   no ML-DSA, only a GnuTLS that knows the key algorithm, and an older one
   refuses it as a weak algorithm.  Both exit 1 if not, and 2 for a probe they
   do not know.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <stdio.h>
#include <string.h>

#ifdef HAVE_GNUTLS
# include <gnutls/gnutls.h>
# include <gnutls/x509.h>
#endif

#ifdef HAVE_GNUTLS
static int
load_cert (gnutls_x509_crt_t *crt, const char *path)
{
  gnutls_datum_t pem = { NULL, 0 };
  int ok;

  *crt = NULL;
  ok = gnutls_load_file (path, &pem) >= 0
    && gnutls_x509_crt_init (crt) >= 0
    && gnutls_x509_crt_import (*crt, &pem, GNUTLS_X509_FMT_PEM) >= 0;
  gnutls_free (pem.data);
  return ok;
}
#endif

/* With the profile the library verifies with (src/be_gnutls.c), but asking
   GnuTLS itself, so that a fault in the library cannot look like a GnuTLS
   that lacks the algorithm.  */
static int
mldsa_leaf (const char *ca_path, const char *leaf_path)
{
#ifdef HAVE_GNUTLS
  gnutls_x509_crt_t ca = NULL, leaf = NULL;
  gnutls_x509_trust_list_t list = NULL;
  unsigned status = 0;
  int ok;

  ok = load_cert (&ca, ca_path)
    && load_cert (&leaf, leaf_path)
    && gnutls_x509_trust_list_init (&list, 0) >= 0
    && gnutls_x509_trust_list_add_cas (list, &ca, 1, 0) == 1
    && gnutls_x509_trust_list_verify_crt2 (list, &leaf, 1, NULL, 0,
                                           GNUTLS_PROFILE_TO_VFLAGS
                                           (GNUTLS_PROFILE_MEDIUM),
                                           &status, NULL) >= 0
    && status == 0;
  /* The list does not own the CA.  */
  if (list != NULL)
    gnutls_x509_trust_list_deinit (list, 0);
  if (ca != NULL)
    gnutls_x509_crt_deinit (ca);
  if (leaf != NULL)
    gnutls_x509_crt_deinit (leaf);
  return ok ? 0 : 1;
#else
  (void) ca_path;
  (void) leaf_path;
  return 1;
#endif
}

int
main (int argc, char **argv)
{
  if (argc == 4 && strcmp (argv[1], "mldsa-leaf") == 0)
    return mldsa_leaf (argv[2], argv[3]);
  if (argc != 2 || strcmp (argv[1], "mldsa-chain") != 0)
    {
      fprintf (stderr, "usage: interop-probe mldsa-chain\n"
               "       interop-probe mldsa-leaf CA.pem LEAF.pem\n");
      return 2;
    }
#if defined HAVE_GNUTLS && HAVE_DECL_GNUTLS_PK_MLDSA65
  {
    /* The backend is there if it can make a key.  */
    gnutls_x509_privkey_t k;
    int ok = 0;

    if (gnutls_x509_privkey_init (&k) >= 0)
      {
        ok = gnutls_x509_privkey_generate (k, GNUTLS_PK_MLDSA65, 0, 0) >= 0;
        gnutls_x509_privkey_deinit (k);
      }
    return ok ? 0 : 1;
  }
#else
  return 1;
#endif
}
