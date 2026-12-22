#!/usr/bin/env python3
# A UDP relay that changes the source port the server sees, as a NAT does
# when it rebinds a mapping: smoke.sh puts it between the client and the
# server for its "rebind" case.
#
#   rebind_relay.py LISTEN_PORT SERVER_PORT EVERY MAX
#
# Datagrams from the client to LISTEN_PORT are forwarded to SERVER_PORT from
# a socket of the relay's own; after every EVERY datagrams from the client
# (MAX times at most) that socket is replaced by a new one, so the server
# hears the client from another port.  What comes back on any of the sockets
# goes to the client.  "REBIND n port" is printed for each change, and the
# relay stops when it has heard nothing for 20 seconds.
#
# Copyright (C) 2026 Chris Burdess <dog@gnu.org>
#
# This file is part of quickstep.
#
# quickstep is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.

import select
import socket
import sys


def upstream():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    return s


def main():
    listen, server, every, limit = (int(a) for a in sys.argv[1:5])
    front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    front.bind(("127.0.0.1", listen))
    socks = [upstream()]
    client = None
    heard = 0
    rebinds = 0
    print("RELAY READY", flush=True)
    while True:
        ready, _, _ = select.select([front] + socks, [], [], 20)
        if not ready:
            return
        for s in ready:
            data, addr = s.recvfrom(65535)
            if s is front:
                client = addr
                heard += 1
                if heard % every == 0 and rebinds < limit:
                    socks.append(upstream())
                    rebinds += 1
                    print("REBIND %d %d" % (rebinds, socks[-1].getsockname()[1]),
                          flush=True)
                socks[-1].sendto(data, ("127.0.0.1", server))
            elif client is not None:
                front.sendto(data, client)


main()
