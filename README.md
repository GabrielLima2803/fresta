<div align="center">

# Fresta

English · [Português](README.pt-BR.md)

**Your firewall is on. Your database may be exposed anyway.**

A GNOME extension and a command-line tool that show which ports UFW or firewalld
is not protecting, and how to close each one.

[![CI](https://github.com/GabrielLima2803/fresta/actions/workflows/ci.yml/badge.svg)](https://github.com/GabrielLima2803/fresta/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/GabrielLima2803/fresta?color=green)](https://github.com/GabrielLima2803/fresta/releases/latest)
![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)
![GNOME 46 to 51](https://img.shields.io/badge/GNOME-46%20to%2051-4A86CF?logo=gnome&logoColor=white)
[![MIT license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

<img src="docs/demo.gif" alt="A Redis container is published to the network. The Fresta icon turns red, a notification says Docker went around the firewall, and the menu shows the fix. Once the container is recreated on 127.0.0.1, the icon turns green again." width="840">

<sub>The real extension on GNOME 48. The terminal is illustrative, and the scans came from real firewalld and Docker in an isolated lab.</sub>

[The problem](#the-problem) · [What it does](#what-it-does) · [Installation](#installation) · [Command line](#command-line) · [Threat model](#threat-model)

</div>

> _fresta_ (Portuguese): a narrow gap that something slips through unnoticed.

The interface is in Brazilian Portuguese only, for now.

## The problem

An active firewall does not mean a closed port. There are two common ways to be fooled.

### Docker goes around the firewall

With UFW on and blocking incoming connections, run:

```bash
docker run -d -p 5432:5432 -e POSTGRES_PASSWORD=dev postgres
```

The database is now reachable from the whole network. Docker redirects the traffic
in the `nat` table, before UFW's rules, as
[its own documentation says](https://docs.docker.com/engine/network/packet-filtering-firewalls/#docker-and-ufw).
`ufw status` shows nothing unusual.

This repository proves it with real UFW and Docker in isolated namespaces, without
touching your firewall: `make e2e` ([`test/e2e/bypass.sh`](test/e2e/bypass.sh)).

### The firewalld zone already allows almost everything

Fedora Workstation ships with firewalld on. But its default zone allows ports 1025 to
65535, which is exactly where databases and development servers live. Fresta reports
that this zone allows 64512 of the 65535 TCP ports.

With firewalld, Docker also goes around the zones unless you turn on
`StrictForwardPorts`. `make e2e-firewalld` proves both cases in an isolated container
([`test/e2e/firewalld.sh`](test/e2e/firewalld.sh)).

## What it does

- **Warns when Docker goes around the firewall**, port by port.
- **Reads the firewalld rules**, without root on desktops, and names the zone that
  allows each port.
- **Separates what only listens on Tailscale** from what is open on the local network.
- **Ranks by severity:** an exposed Redis is critical, a development server is medium.
- **Notifies only about what is new.** Ports you mark as trusted stop alerting.
- **Keeps a history:** when each port became exposed, when it stopped, and which
  container or process was behind it.
- **Hands you the fix** for `docker run`, Compose or `firewall-cmd`.
- **Does not ask for root or the `docker` group**, which is equivalent to root. Without
  access to the Docker API, it finds the ports in the arguments of `docker-proxy`.

| Icon   | Meaning                                                           |
| ------ | ----------------------------------------------------------------- |
| Green  | no exposed ports                                                  |
| Yellow | only trusted ports are exposed, or the analysis was incomplete    |
| Red    | there are exposed ports you have not approved (the number counts them) |

<p align="center">
  <img src="docs/menu.png" alt="Fresta menu with Redis exposed, its risk, the reason and a fix ready to copy" width="400">
</p>

## Installation

Download the [latest release](https://github.com/GabrielLima2803/fresta/releases/latest).
No root needed:

```bash
curl -LO https://github.com/GabrielLima2803/fresta/releases/latest/download/fresta-linux-amd64.tar.gz
tar xzf fresta-linux-amd64.tar.gz
./fresta-linux-amd64/install.sh
```

On ARM, replace `amd64` with `arm64`. The packages are built by GitHub Actions with a
provenance attestation, which you can check with the GitHub CLI:

```bash
gh attestation verify fresta-linux-amd64.tar.gz --repo GabrielLima2803/fresta
```

Log out, log back in and enable it:

```bash
gnome-extensions enable fresta@gabriellima2803.github.io
```

Tested on GNOME 46, 48, 50 and 51. Versions 47 and 49 should work but were not tested.

To build it yourself, with Go 1.26+ and `make`: clone the repository and run `make install`.

## Command line

The extension is only the interface. The command works on its own, servers included:

```bash
fresta scan                      # readable report
fresta scan --format json        # for other tools
fresta scan --fail-on high       # exits with code 1 on high or critical risk
fresta scan --record             # also saves what changed to the history
fresta history                   # shows when each port became exposed
fresta trust <id>                # stops alerting about a port
```

## Threat model

**It protects against** mistakes: the port you opened for a test and forgot, or the one
you thought the firewall covered.

**It does not protect against** an attacker who is already on the machine, and it
**does not block anything**: it only shows and suggests.

Main limitations:

- **Custom rules are not read.** If you already fixed Docker with the `DOCKER-USER` chain
  or [ufw-docker](https://github.com/chaifeng/ufw-docker), the alert stays. Mark the port
  as trusted.
- **UFW rules need root to read**, so Fresta says "subject to the rules", not "blocked".
- **firewalld on servers** only lets administrators read the rules. Without root, Fresta
  says it could not tell. Use `sudo fresta scan` there.
- **firewalld direct rules (`--direct`) are not read.** If one of them opens a port,
  Fresta may say "blocked" when it is not.
- **Plain nftables is not supported.**
- **The service name is a guess** based on the default port.
- **UDP ports only show up when published by Docker.**
- **The history depends on the scans.** The extension scans every 15 seconds, so a port
  that opens and closes in between is missed. It stays on your machine, in
  `~/.local/state/fresta/history.json`.

The [Portuguese version](README.pt-BR.md#modelo-de-ameaça) has the full list. To report a
vulnerability, see [SECURITY.md](SECURITY.md).

## How it works

```
/proc/net/tcp ─┐
Docker API ────┼─► fresta (Go, no dependencies) ─► JSON ─► extension (GJS)
ufw.conf ──────┤
firewalld ─────┘
```

The command collects and decides; the extension only displays. The structure and the code
rules are in [CONVENTIONS.md](CONVENTIONS.md) (in Portuguese).

## Similar projects

- [Ports View](https://github.com/ScriptSmith/ports-view): lists every listening port in
  the GNOME panel, separating local from exposed ones.
- [ufw-docker](https://github.com/chaifeng/ufw-docker): fixes the rules so UFW applies to
  containers too. A good next step after an alert.
- [OpenSnitch](https://github.com/evilsocket/opensnitch): a per-application firewall
  focused on outgoing connections.

## License

[MIT](LICENSE)
