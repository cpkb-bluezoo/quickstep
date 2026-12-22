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

#include <quickstep/status.h>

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
