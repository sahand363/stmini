# Changelog

## v0.1.7 (2026-12-22)

- Rose theme: neutral dark/light backgrounds (as in Sahand Tunnel) with a rose accent (#f0789a dark, #c23d66 light) instead of the violet-tinted theme, which was hard on the eyes. Status colours unchanged. Logo recoloured.

## v0.1.6 (2026-12-22)

- Carrier ports are opened only on the remote node. The Iran (master) server always dials the node, so it now binds only the panel and the forwarded ports (TCP+UDP); before, it also bound 5 unused carrier ports per node. Example: 2 nodes with 5 + 3 ports = 9 ports on the Iran server instead of 19. `STMINI_MASTER_CARRIERS=1` restores the old behaviour.
- The remote node no longer dials the master; it only answers.
- Carrier port taken on the node: the node reports carrier ports it cannot bind; the master moves that method to a free port of the node's block (base+6..base+9) and pushes the change. The master re-checks every ~10 minutes and 10 s after every config change. The panel marks such a method "port busy on node" (Nodes and Transports tabs).
- The availability check for new carrier ports no longer looks at the Iran server (they are not used there).
- Installer: the master no longer opens 24101-24999 in UFW; the node install prints its exact carrier ports and says the inbound ports need not be public. The node's `stmini` menu shows its carrier ports.

## v0.1.5 (2026-12-21)

- After install (Iran master and remote node), the installer opens the SSH menu right away, like Sahand Tunnel. Set STMINI_NO_MENU=1 to skip it; updates never open it.
- Typing `stmini` in SSH opens the menu (same as `stmini menu`); it now finds /etc/stmini/config.json on its own, so it shows the real role, panel and status instead of "not configured".
- Menu header says STmini (it still said Sahand Tunnel). Master shows panel and node count; a remote node shows its master IP and forwarded ports. Domain & SSL is marked as not available in STmini.

## v0.1.4 (2026-12-21)

- Nodes tab: each node card is split into clear sections: Usage (live speed, today, this month, total, open connections), Carriers (with the warm-methods setting), and Ports as a table (port, method, method in use now, traffic used).
- Each node now has its own daily usage chart (upload and download, 7 or 30 days). `/api/v1/stats` returns the last 30 days per node.
- Traffic tab chart now has a Y axis with byte values, gridlines and a hover readout per day.
- Traffic counters can no longer be reset from the panel; the reset button and `/api/v1/traffic/reset` are removed. Counters are only cleared when a node is deleted.

## v0.1.3 (2026-12-21)

- QUIC carrier (08) is now obfuscated with a Salamander-style layer: every packet is salt(8) + packet XOR BLAKE2b-256(key, salt), key derived from the node's join token. Measured on a real Iran -> UK path: QUIC-looking packets 0/5 on every port, obfuscated packets 15/15, plain UDP ~100%. Both servers must run v0.1.3 for QUIC to connect.
- Forwarded UDP uses only the QUIC carrier (real UDP). The Noise and RAW fallbacks for UDP are removed, so blocked UDP between the servers shows up as failing UDP instead of silently riding TCP.

## v0.1.2 (2026-12-21)

- Fix: Hysteria2 and other QUIC-based inbounds (TUIC, QUIC transports) did not work through STmini. Three causes:
  - UDP datagrams larger than one QUIC DATAGRAM frame (about 1150 bytes) were dropped; QUIC-based protocols send 1200-1450 byte packets. Datagram fragmentation is now always on (up to 8 KB per datagram).
  - Replies on the shared QUIC data connection went to the last-used port's session table, so several UDP ports, or a listener resync, mixed up or lost replies. Session IDs are now unique across all ports and replies are routed by ID.
  - UDP could land on RAW or Noise, which relay only one reply per datagram from a new source port. UDP now always uses QUIC, and moves to Noise, then RAW, only while QUIC is failing (and back when it recovers). Port pins no longer change the UDP carrier.
- Changing a port's mode no longer rebinds the node's listeners.

## v0.1.1 (2026-12-21)

Carrier selection
- All five methods stay ready; each new connection uses the best live method (Auto), spread over the methods whose latency is close to the best one.
- Warm methods: the best N methods of a node (default 2, setting 1-5 per node) are checked every 3-5 minutes at random intervals, only when real traffic has not already proven them alive; the others every 20-40 minutes. 1 = one method at a time.
- Per-port mode on the master: Auto, Pin (one method only) or Pin + fallback (chosen method, then Auto).
- A carrier that cannot be dialed is retried on the next method for the same client connection, up to 3 methods.
- UDP of each forwarded port now works: it goes over one UDP-capable method (QUIC, RAW, Noise; a pinned one when set). In v0.1.0 UDP was not bound because WSS took the TCP port first.
- Fewer probes: the master skips its liveness probe when traffic or the monitor proved the method alive; the remote node skips its own while the master keeps reaching it.
- Forwarded ports can no longer be changed per method (shared by all, edited in Nodes).
- SAHAND-RAW is fallback-only in Auto (used when no other method is healthy, or when a port is pinned to it): in its UDP fallback mode (no iptables) long transfers broke in testing.
- A cold method that just failed is rechecked after 1-2 then 2-4 minutes instead of waiting 20-40 minutes.
- Measured idle overhead in a two-server test (warm = 2, no user traffic): about 3 KB per minute in both directions together, roughly 130 MB a month per node.

Panel
- New, lighter panel (JS 248 KB -> 180 KB): Nodes, Transports, Traffic.
- English (default) and Persian with right-to-left layout and the Vazirmatn font (bundled, OFL); the chosen language is saved on the server and also used on the login page.
- "Friend" renamed to standard terms: node / remote node, forwarded ports, install command.
- Per node: carrier health and latency, warm marker, open connections per carrier; per port: mode selector and the method the last connection used.
- Daily traffic chart and per-node totals in the Traffic tab; light/dark theme; log out button.
- API: `nodes` instead of `friends` in /api/v1/stats; new /api/v1/servers/portmode, /api/v1/servers/warm, /api/v1/settings/lang.

## v0.1.0 (2026-12-20)

First STmini release, built from the Sahand Tunnel engine.

- Only five transports, rotating automatically: 01 WSS, 08 QUIC, 10 Noise TCP Stealth, 24 SAHAND-RAW, 28 REALITY.
  All other Sahand Tunnel methods and their dependencies (gRPC, HTTP/2, WebTransport, DNS, GRE, Spoof, KCP...) were removed.
- Friends: each friend server gets its own port list; all five methods carry the same ports, so rotation moves the traffic.
- One-line install on the friend's server: the panel's "Copy Command" runs `install.sh join <master> <fingerprint> <stm1.token>`; no panel and no questions on that server.
- Port checks before saving (other friends, STmini/Sahand Tunnel carrier ranges, panel port, ports already in use) and a live OK/BUSY badge per port.
- Ports are edited only on the master; the friend's server receives them right away.
- Traffic per friend and per port: live up/down speed, today, this month, total, open connections; reset button.
- Server CPU/RAM/load and STmini's own CPU/RAM on the first screen.
- No clash with Sahand Tunnel: own binary (`/usr/local/bin/stmini`), service (`stmini`), folders (`/etc/stmini`, `/var/lib/stmini`), token prefix `stm1.`, panel cookie `stmini_session`, carrier ports 24101-24999 (below the Linux ephemeral range), panel 24100.
- Violet theme.
- Binary ~12 MB (Sahand Tunnel ~29 MB unstripped); about 18-20 MB RAM idle in tests.

Known limits in v0.1.0
- UDP traffic of friend ports is carried but not counted in traffic stats (TCP only).
- Friend-side checks of whether the inbound listens on each port are not shown yet.
- Join token does not expire automatically; delete the friend to revoke it.
- Domain/HTTPS for the panel is not included yet.
