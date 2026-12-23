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

/* The library never writes to stderr (status.h).  libgcrypt does, when it
   cannot lock its secure memory (a container, an exhausted
   RLIMIT_MEMLOCK), unless told not to.  This is here and not in the unit
   tests because it changes a resource limit of the process, redirects a file
   descriptor and needs a process in which libgcrypt is not yet
   initialised.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/resource.h>

#include <quickstep/status.h>
#include <quickstep/crypto.h>

#include "../tests/tst-util.h"

int
main (void)
{
  static char page[4096];
  struct rlimit rl = { 0, 0 };
  uint8_t key[32];
  FILE *capture;
  int saved, c;
  long len;

  if (setrlimit (RLIMIT_MEMLOCK, &rl) != 0)
    return 77;
  if (mlock (page, sizeof page) == 0)
    {
      printf ("SKIP: memory can still be locked (a privileged user)\n");
      return 77;
    }

  capture = tmpfile ();
  saved = dup (STDERR_FILENO);
  if (capture == NULL || saved < 0
      || dup2 (fileno (capture), STDERR_FILENO) < 0)
    return 99;
  /* No check may report while stderr is the capture file.  */
  c = gq_crypto_start (GQ_CRYPTO_DEFAULT);
  if (c == GQ_OK)
    c = gq_random_key (key, sizeof key);
  fflush (stderr);
  dup2 (saved, STDERR_FILENO);
  close (saved);

  CHECK_EQ (c, GQ_OK);
  fseek (capture, 0, SEEK_END);
  len = ftell (capture);
  CHECK_EQ (len, 0);
  if (len > 0)
    {
      rewind (capture);
      fprintf (stderr, "written to stderr:\n");
      while ((c = getc (capture)) != EOF)
        putc (c, stderr);
    }
  fclose (capture);
  TST_DONE ();
}
