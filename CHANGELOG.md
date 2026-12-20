# Changelog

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
