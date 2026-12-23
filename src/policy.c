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

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <stddef.h>

#include <quickstep/policy.h>

#include "backend.h"

#define ARRAY_LEN(a) (sizeof (a) / sizeof (a)[0])

static const uint16_t suites13[] = {
  GQ_TLS_AES_256_GCM_SHA384,
  GQ_TLS_CHACHA20_POLY1305_SHA256,
  GQ_TLS_AES_128_GCM_SHA256
};

static const uint16_t suites12[] = {
  GQ_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
  GQ_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
  GQ_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
  GQ_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
  GQ_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
  GQ_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
};

/* What a TLS 1.3 / DTLS 1.3 endpoint offers and accepts when the
   application does not choose: hybrid post-quantum first, then classical.
   The pure ML-KEM groups are left out on purpose, see supported_groups.  */
static const uint16_t groups[] = {
  GQ_GROUP_X25519_MLKEM768,
  GQ_GROUP_SECP256R1_MLKEM768,
  GQ_GROUP_SECP384R1_MLKEM1024,
  GQ_GROUP_X25519,
  GQ_GROUP_SECP256R1,
  GQ_GROUP_SECP384R1
};

/* Every group the TLS 1.3 / DTLS 1.3 engines can do, in the policy's own
   order of preference: the hybrids, then the pure ML-KEM groups, then the
   classical ones.  The pure groups stand behind the hybrids because a
   hybrid also holds if ML-KEM were broken, and ahead of the classical
   ones because they resist a quantum computer.  Among the pure groups the
   middle parameter set comes first, as in the hybrids, then the largest,
   then the smallest.

   An application that must not rely on a classical component puts the
   pure groups it wants, and no classical one, in gq_tls_config.groups; a
   server serves its list in the order it is given.  The defaults above
   are this list without the pure groups, which a connection therefore
   uses only when asked to.  */
static const uint16_t supported_groups[] = {
  GQ_GROUP_X25519_MLKEM768,
  GQ_GROUP_SECP256R1_MLKEM768,
  GQ_GROUP_SECP384R1_MLKEM1024,
  GQ_GROUP_MLKEM768,
  GQ_GROUP_MLKEM1024,
  GQ_GROUP_MLKEM512,
  GQ_GROUP_X25519,
  GQ_GROUP_SECP256R1,
  GQ_GROUP_SECP384R1
};

static const uint16_t sigs[] = {
  GQ_SIG_MLDSA65,
  GQ_SIG_MLDSA87,
  GQ_SIG_MLDSA44,
  GQ_SIG_ED25519,
  GQ_SIG_ECDSA_SECP256R1_SHA256,
  GQ_SIG_ECDSA_SECP384R1_SHA384,
  GQ_SIG_RSA_PSS_RSAE_SHA256,
  GQ_SIG_RSA_PSS_RSAE_SHA384,
  GQ_SIG_RSA_PSS_RSAE_SHA512
};

/* TLS 1.2 / DTLS 1.2: ECDHE on secp256r1 or x25519 (RFC 8422), P-256
   first: the one curve every ECC peer has.  */
static const uint16_t groups12[] = {
  GQ_GROUP_SECP256R1,
  GQ_GROUP_X25519
};

/* TLS 1.2 / DTLS 1.2 signatures.  RSA-PSS is accepted from peers, but the
   engine signs RSA with PKCS#1 v1.5 (see tls12.c).  Ed25519 signs under the
   ECDHE_ECDSA suites (RFC 8422 section 5.1.3).  */
static const uint16_t sigs12[] = {
  GQ_SIG_ECDSA_SECP256R1_SHA256,
  GQ_SIG_ECDSA_SECP384R1_SHA384,
  GQ_SIG_ED25519,
  GQ_SIG_RSA_PSS_RSAE_SHA256,
  GQ_SIG_RSA_PSS_RSAE_SHA384,
  GQ_SIG_RSA_PSS_RSAE_SHA512,
  GQ_SIG_RSA_PKCS1_SHA256,
  GQ_SIG_RSA_PKCS1_SHA384,
  GQ_SIG_RSA_PKCS1_SHA512
};

/* The same lists as the crypto library's FIPS mode leaves them: no
   ChaCha20-Poly1305, which libgcrypt's FIPS module refuses, no X25519, alone
   or in the hybrid, and no Ed25519, which is not in the TLS guidance of NIST
   SP 800-52 either.  The ML-DSA schemes and the ML-KEM groups stay, as
   libgcrypt does them in FIPS mode.  Which set a call gets is asked of the
   crypto library each time (gqb_fips): the library keeps no flag.  */
static const uint16_t suites13_fips[] = {
  GQ_TLS_AES_256_GCM_SHA384,
  GQ_TLS_AES_128_GCM_SHA256
};

static const uint16_t suites12_fips[] = {
  GQ_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
  GQ_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
  GQ_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
  GQ_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
};

static const uint16_t groups_fips[] = {
  GQ_GROUP_SECP256R1_MLKEM768,
  GQ_GROUP_SECP384R1_MLKEM1024,
  GQ_GROUP_SECP256R1,
  GQ_GROUP_SECP384R1
};

static const uint16_t supported_groups_fips[] = {
  GQ_GROUP_SECP256R1_MLKEM768,
  GQ_GROUP_SECP384R1_MLKEM1024,
  GQ_GROUP_MLKEM768,
  GQ_GROUP_MLKEM1024,
  GQ_GROUP_MLKEM512,
  GQ_GROUP_SECP256R1,
  GQ_GROUP_SECP384R1
};

static const uint16_t sigs_fips[] = {
  GQ_SIG_MLDSA65,
  GQ_SIG_MLDSA87,
  GQ_SIG_MLDSA44,
  GQ_SIG_ECDSA_SECP256R1_SHA256,
  GQ_SIG_ECDSA_SECP384R1_SHA384,
  GQ_SIG_RSA_PSS_RSAE_SHA256,
  GQ_SIG_RSA_PSS_RSAE_SHA384,
  GQ_SIG_RSA_PSS_RSAE_SHA512
};

static const uint16_t groups12_fips[] = {
  GQ_GROUP_SECP256R1
};

static const uint16_t sigs12_fips[] = {
  GQ_SIG_ECDSA_SECP256R1_SHA256,
  GQ_SIG_ECDSA_SECP384R1_SHA384,
  GQ_SIG_RSA_PSS_RSAE_SHA256,
  GQ_SIG_RSA_PSS_RSAE_SHA384,
  GQ_SIG_RSA_PSS_RSAE_SHA512,
  GQ_SIG_RSA_PKCS1_SHA256,
  GQ_SIG_RSA_PKCS1_SHA384,
  GQ_SIG_RSA_PKCS1_SHA512
};

static int
is_13 (unsigned version)
{
  return version == GQ_TLS_1_3 || version == GQ_DTLS_1_3;
}

static int
in_list (const uint16_t *list, size_t n, unsigned v)
{
  size_t i;

  for (i = 0; i < n; i++)
    if (list[i] == v)
      return 1;
  return 0;
}

int
gq_policy_allows_version (unsigned version)
{
  return version == GQ_TLS_1_2 || version == GQ_TLS_1_3
    || version == GQ_DTLS_1_2 || version == GQ_DTLS_1_3;
}

const uint16_t *
gq_policy_default_suites (unsigned version, size_t *n)
{
  if (!gq_policy_allows_version (version))
    {
      *n = 0;
      return NULL;
    }
  if (is_13 (version))
    {
      if (gqb_fips ())
        {
          *n = ARRAY_LEN (suites13_fips);
          return suites13_fips;
        }
      *n = ARRAY_LEN (suites13);
      return suites13;
    }
  if (gqb_fips ())
    {
      *n = ARRAY_LEN (suites12_fips);
      return suites12_fips;
    }
  *n = ARRAY_LEN (suites12);
  return suites12;
}

int
gq_policy_allows_suite (unsigned version, unsigned suite)
{
  size_t n;
  const uint16_t *l = gq_policy_default_suites (version, &n);

  return l != NULL && in_list (l, n, suite);
}

const uint16_t *
gq_policy_default_groups_for (unsigned version, size_t *n)
{
  if (!gq_policy_allows_version (version))
    {
      *n = 0;
      return NULL;
    }
  if (is_13 (version))
    return gq_policy_default_groups (n);
  if (gqb_fips ())
    {
      *n = ARRAY_LEN (groups12_fips);
      return groups12_fips;
    }
  *n = ARRAY_LEN (groups12);
  return groups12;
}

int
gq_policy_allows_group_for (unsigned version, unsigned group)
{
  if (!gq_policy_allows_version (version))
    return 0;
  if (is_13 (version))
    return gq_policy_allows_group (group);
  if (gqb_fips ())
    return in_list (groups12_fips, ARRAY_LEN (groups12_fips), group);
  return in_list (groups12, ARRAY_LEN (groups12), group);
}

const uint16_t *
gq_policy_default_groups (size_t *n)
{
  if (gqb_fips ())
    {
      *n = ARRAY_LEN (groups_fips);
      return groups_fips;
    }
  *n = ARRAY_LEN (groups);
  return groups;
}

const uint16_t *
gq_policy_supported_groups (size_t *n)
{
  if (gqb_fips ())
    {
      *n = ARRAY_LEN (supported_groups_fips);
      return supported_groups_fips;
    }
  *n = ARRAY_LEN (supported_groups);
  return supported_groups;
}

int
gq_policy_allows_group (unsigned group)
{
  size_t n;
  const uint16_t *l = gq_policy_supported_groups (&n);

  return in_list (l, n, group);
}

const uint16_t *
gq_policy_default_sigschemes (size_t *n)
{
  if (gqb_fips ())
    {
      *n = ARRAY_LEN (sigs_fips);
      return sigs_fips;
    }
  *n = ARRAY_LEN (sigs);
  return sigs;
}

const uint16_t *
gq_policy_default_sigschemes_for (unsigned version, size_t *n)
{
  if (!gq_policy_allows_version (version))
    {
      *n = 0;
      return NULL;
    }
  if (is_13 (version))
    return gq_policy_default_sigschemes (n);
  if (gqb_fips ())
    {
      *n = ARRAY_LEN (sigs12_fips);
      return sigs12_fips;
    }
  *n = ARRAY_LEN (sigs12);
  return sigs12;
}

int
gq_policy_allows_sigscheme (unsigned version, unsigned scheme)
{
  size_t n;
  const uint16_t *l = gq_policy_default_sigschemes_for (version, &n);

  return l != NULL && in_list (l, n, scheme);
}
