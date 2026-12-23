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

/* The public calls take nanoseconds since the epoch; inside, a connection
   and an endpoint keep microseconds (an RTT is not measured finer than
   that, and the rate arithmetic stays well inside 64 bits).  A call converts
   on the way in, and a time handed back (the timers) on the way out.  Both
   leave 0, which means no time, alone.  */

#ifndef GQ_TIMECONV_H
#define GQ_TIMECONV_H

#define GQ_NS_TO_US(ns) ((ns) / 1000u)
#define GQ_US_TO_NS(us) ((us) * 1000u)

#endif /* GQ_TIMECONV_H */
