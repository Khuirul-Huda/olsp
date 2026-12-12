# olsp: OpenLiteSpeed reverse proxy CLI with Let's Encrypt HTTPS

[![CI](https://github.com/Khuirul-Huda/olsp/actions/workflows/ci.yml/badge.svg)](https://github.com/Khuirul-Huda/olsp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Khuirul-Huda/olsp)](https://github.com/Khuirul-Huda/olsp/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

olsp sets up reverse proxies on [OpenLiteSpeed](https://openlitespeed.org) (OLS) from the
command line. One command puts a Node.js, Python, Go or Java app, or a Docker container,
behind OpenLiteSpeed on its own domain, issues a free Let's Encrypt SSL certificate with
Certbot, and enables HTTPS, without opening WebAdmin.

olsp edits OpenLiteSpeed's own configuration files, so everything it creates stays
visible and editable in WebAdmin. Every change is validated and applied as a transaction:
if any step fails, the configuration is restored exactly as it was.

olsp is a single static binary for Linux (x86_64 and aarch64), tested on Ubuntu, Debian,
AlmaLinux and Rocky Linux with OpenLiteSpeed 1.7.17 to 1.9.5. It has no daemon, no
database and no network ports of its own.

[Installation](#installation) • [Quick start](#quick-start) • [Usage](#usage) •
[Compatibility](#compatibility) • [FAQ](#faq) • [Limitations](#limitations) •
[Development](#development)

## Features

* **One-command onboarding.** `olsp add app.example.com 127.0.0.1:3000 --ssl` creates the
  virtual host, maps it on the HTTP and HTTPS listeners, issues a certificate and turns
  on the HTTP-to-HTTPS redirect.
* **Safe two-stage TLS.** The site is served over HTTP first. If Certbot fails (for
  example, DNS does not point at the server yet), the HTTP site stays up and olsp exits
  with code 5. Run `olsp ssl <domain>` later to finish.
* **Transactional edits.** olsp holds an exclusive lock, snapshots `httpd_config.conf`,
  writes files atomically, runs `openlitespeed -t`, and reloads gracefully. If a write,
  the config test or the reload fails, every touched file and directory is restored.
* **WebAdmin-compatible output.** olsp writes ordinary `virtualhost`, `listener` and
  `vhconf.conf` entries, keeps every untouched line byte-for-byte, and gives new files
  the same owner and permissions as the existing OpenLiteSpeed configuration.
* **Respects manual changes.** `olsp update` and `olsp ssl` regenerate `vhconf.conf`. If
  the file was changed outside olsp, they refuse to overwrite it unless you pass
  `--force`. Reformatting by WebAdmin does not count as a change.
* **Proxy tuning.** Connection limits, timeouts, response buffering, keep-alive, gzip,
  extra response headers, WebSocket proxying, and proxying a sub-path, with persistent
  defaults in `/etc/olsp/config.toml`.
* **Scriptable.** Every command supports `--dry-run` (unified diff plus planned commands)
  and `--json`, and failures map to [stable exit codes](#exit-codes).

## Use cases

* Serve a Node.js, Next.js, Python (Django, FastAPI, Flask), Go or Java app that listens
  on a local port at `https://app.example.com`.
* Publish a Docker container through OpenLiteSpeed with automatic HTTPS.
* Proxy to an app over a Unix domain socket (`uds:///run/app.sock`).
* Proxy WebSocket traffic for real-time apps on a dedicated path such as `/ws`.
* Add reverse proxies from scripts, CI/CD pipelines or configuration management with
  `--json` output and stable exit codes.
* Run several apps and domains (with aliases like `www.`) on one OpenLiteSpeed server.

## Installation

Download a release binary from the [releases page](https://github.com/Khuirul-Huda/olsp/releases)
and verify its checksum:

```bash
VERSION=v0.2.0
TARGET=x86_64-unknown-linux-musl   # or aarch64-unknown-linux-musl
curl -LO "https://github.com/Khuirul-Huda/olsp/releases/download/${VERSION}/olsp-${VERSION}-${TARGET}.tar.gz"
curl -LO "https://github.com/Khuirul-Huda/olsp/releases/download/${VERSION}/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS
tar -xzf "olsp-${VERSION}-${TARGET}.tar.gz"
sudo install -m 0755 "olsp-${VERSION}-${TARGET}/olsp" /usr/local/bin/olsp
```

To obtain certificates, olsp runs [Certbot](https://certbot.eff.org), which must be
installed separately (for example `apt install certbot`).

### Building from source

olsp requires a stable Rust toolchain. To build a static binary:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
# target/x86_64-unknown-linux-musl/release/olsp
```

## Quick start

All commands that read or change the server configuration must run as root.

```bash
# Prepare the server once: create the HTTP/HTTPS listeners if missing, install the
# Certbot renewal hook, and store a default contact email for Let's Encrypt.
sudo olsp init --email ops@example.com --create-listeners

# Proxy api.example.com to an app on port 3000 and enable HTTPS.
sudo olsp add api.example.com 127.0.0.1:3000 --alias www.api.example.com --ssl

# Check everything: OpenLiteSpeed, upstream reachability, certificates.
sudo olsp doctor
```

## Usage

| Command | Purpose |
|---|---|
| `olsp init` | Prepare the server: listeners, directories, Certbot renewal hook, default email |
| `olsp add <domain> <target>` | Create a reverse proxy virtual host (add `--ssl` for HTTPS) |
| `olsp ssl <domain>` | Issue or renew a certificate and enable HTTPS for an existing proxy |
| `olsp update <domain>` | Change the target, tuning, headers, WebSocket or redirect settings |
| `olsp rm <domain>` | Remove a proxy and its listener mappings (`--purge-ssl` also deletes the certificate) |
| `olsp ls` / `olsp show <domain>` | List proxies or show one in detail (`--raw` prints `vhconf.conf`) |
| `olsp doctor` | Run health checks; exits non-zero if any check fails |
| `olsp reload` | Validate the configuration and reload OpenLiteSpeed |
| `olsp config show\|set\|reset` | Manage persistent defaults in `/etc/olsp/config.toml` |

Run `olsp <command> --help` for every option.

### Targets

A target is `host:port`, `http://host:port`, `https://host:port` or a Unix socket
`uds:///absolute/path.sock`. IPv6 addresses use brackets, as in `[::1]:3000`. Targets
that point at OpenLiteSpeed's own ports on loopback (80, 443, 7080) are rejected, because
they would loop requests back into the server; `--allow-loopback-ols` overrides this.

### Examples

```bash
# Tune an existing proxy.
sudo olsp update api.example.com --max-conns 500 --timeout 120 --resp-buffer 1

# Add response headers and proxy WebSocket upgrades on /ws.
sudo olsp update api.example.com --header "set X-Frame-Options SAMEORIGIN" --ws true --ws-path /ws

# Issue the certificate with a DNS-01 plugin instead of the HTTP-01 webroot, for example
# for a host that is not reachable from the internet. `olsp ssl` reuses a valid existing
# certificate unless you pass --force-renew.
sudo olsp add internal.example.com 127.0.0.1:5000 --ssl \
  --certbot-arg=--dns-cloudflare \
  --certbot-arg=--dns-cloudflare-credentials=/root/.secrets/cloudflare.ini

# Preview a change without writing anything.
sudo olsp add staging.example.com 127.0.0.1:4000 --ssl --dry-run

# Change the defaults used by future `olsp add` commands.
sudo olsp config set --max-conns 250 --timeout 90 --certbot-arg=--key-type --certbot-arg=ecdsa
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | General error (I/O, unexpected state, failed reload) |
| 2 | Invalid input, domain collision, or a refused unsafe edit |
| 3 | Not running as root |
| 4 | `openlitespeed -t` failed; all changes were rolled back |
| 5 | Certbot failed; the HTTP site from the first stage stays live |

### Files

| Path | Purpose |
|---|---|
| `/usr/local/lsws/conf/httpd_config.conf` | Server configuration (listeners and virtual hosts) |
| `/usr/local/lsws/conf/vhosts/<domain>/vhconf.conf` | Per-proxy configuration written by olsp |
| `/etc/olsp/config.toml` | Persistent defaults (`olsp config`) |
| `/var/backups/olsp/` | Last 20 snapshots of `httpd_config.conf` |
| `/var/www/olsp-acme/` | Webroot for HTTP-01 challenges |
| `/etc/letsencrypt/renewal-hooks/deploy/olsp-reload.sh` | Reloads OpenLiteSpeed after certificate renewal |

Global flags and environment variables (`OLSP_LSWS_ROOT`, `OLSP_BACKUP_DIR`, ...) override
these locations; see `olsp --help`.

## Compatibility

olsp runs 20 end-to-end scenarios against real OpenLiteSpeed servers (see
[Scenarios](#scenarios)). Two matrices are tested: every OpenLiteSpeed version with an
official Docker image, and the Linux distributions OpenLiteSpeed supports, with
OpenLiteSpeed installed from LiteSpeed's own package repositories and a real Certbot.

### OpenLiteSpeed versions

Official [`litespeedtech/openlitespeed`](https://hub.docker.com/r/litespeedtech/openlitespeed)
images (Ubuntu 22.04, 24.04 and 26.04 bases).

| OpenLiteSpeed | Status | Notes |
|---|---|---|
| 1.9.0 – 1.9.5 | ✅ Supported | All scenarios pass |
| 1.8.1 – 1.8.5 | ✅ Supported | All scenarios pass |
| 1.7.17, 1.7.18 | ✅ Supported | All scenarios pass |
| 1.7.19 | ⛔ Not supported | `openlitespeed -t` crashes (signal 11) on every run, even with the default configuration. olsp cannot validate changes, so it refuses all of them and leaves the configuration untouched. Upgrade OpenLiteSpeed. |
| Earlier than 1.7.17 | Untested | No official image is available |

<details>
<summary>Results per scenario</summary>

| Target | S01 | S02 | S03 | S04 | S05 | S06 | S07 | S08 | S09a | S09b | S10 | S11 | S12 | S13 | S14 | S15 | S16 | S17 | S18 | S19 | Result | `-t` valid / broken |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1.7.17 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ➖ | **pass** | 0 / 0 |
| 1.7.18 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ➖ | **pass** | 0 / 0 |
| 1.7.19 | ❌ | ✅ | ✅ | ✅ | ❌ | ❌ | ✅ | ❌ | ❌ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ❌ | ➖ | unsupported | 139 / 139 |
| 1.8.1 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ➖ | **pass** | 0 / 0 |
| 1.8.2 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ➖ | **pass** | 0 / 0 |
| 1.8.3 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ➖ | **pass** | 0 / 0 |
| 1.8.4 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ➖ | **pass** | 0 / 0 |
| 1.8.5 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ➖ | **pass** | 0 / 0 |
| 1.9.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ➖ | **pass** | 0 / 0 |
| 1.9.1 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ➖ | **pass** | 0 / 0 |
| 1.9.2 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ➖ | **pass** | 0 / 0 |
| 1.9.3 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ➖ | **pass** | 0 / 0 |
| 1.9.4 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ➖ | **pass** | 0 / 0 |
| 1.9.5 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ➖ | **pass** | 0 / 0 |

The official images do not include Certbot, so S19 is skipped (➖) there; the other
TLS scenarios use a stand-in that issues self-signed certificates. The last column shows
the exit code of `openlitespeed -t` for the default configuration and for the same
configuration with a garbage block appended (see [Limitations](#limitations)); 139 means
the process crashed.

</details>

### Linux distributions

OpenLiteSpeed 1.9.5 installed from `rpms.litespeedtech.com` the way LiteSpeed's installer
does it (EPEL and CRB/PowerTools on RHEL-compatible systems, plus Remi on EL9), with the
distribution's Certbot. Package installs ship only a `:8088` listener, so each run starts
with `olsp init --create-listeners`, as on a fresh server.

| Distribution | Status | Certbot |
|---|---|---|
| Ubuntu 22.04, 24.04, 26.04 | ✅ Supported | Not in the official images (S19 skipped) |
| Debian 12, 13 | ✅ Supported | 2.x, real issuance and renewal tested |
| AlmaLinux 8, 9 | ✅ Supported | 1.22 (EL8), 3.x (EL9), real issuance and renewal tested |
| Rocky Linux 8, 9 | ✅ Supported | 1.22 (EL8), 3.x (EL9), real issuance and renewal tested |
| Debian 11, CentOS 7 | Untested | End of life |

<details>
<summary>Results per scenario</summary>

| Target | S01 | S02 | S03 | S04 | S05 | S06 | S07 | S08 | S09a | S09b | S10 | S11 | S12 | S13 | S14 | S15 | S16 | S17 | S18 | S19 | Result | `-t` valid / broken |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| debian12 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **pass** | 0 / 0 |
| debian13 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **pass** | 0 / 0 |
| alma8 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **pass** | 0 / 0 |
| alma9 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **pass** | 0 / 0 |
| rocky8 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **pass** | 0 / 0 |
| rocky9 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **pass** | 0 / 0 |

</details>

olsp itself is a static binary and does not depend on the distribution's C library.

**Not covered yet:** issuance against the production Let's Encrypt service (S19 uses
[Pebble](https://github.com/letsencrypt/pebble), Let's Encrypt's ACME test server, with
real HTTP-01 validation through OpenLiteSpeed); SELinux in enforcing mode (containers
cannot enable it); end-to-end runs on aarch64.

### Scenarios

| ID | What is verified |
|---|---|
| S01 | `add`, aliases, headers, `update`, `ls --json` and `rm`, with real requests through the proxy |
| S02 | Owner and mode of `httpd_config.conf` are preserved (they differ per distribution: 600, 640, 644) |
| S03 | Rollback when `openlitespeed -t` fails |
| S04 | Rollback when the reload fails |
| S05 | `rm` rollback when the backup directory is on another filesystem |
| S06 | 15 parallel `add` commands, and 5 racing commands for the same domain |
| S07 | `add` followed by `rm` restores `httpd_config.conf` byte-for-byte |
| S08 | `update` of a proxy created with `--allow-loopback-ols` |
| S09a | Two-stage TLS: HTTPS is proxied, HTTP redirects with 301, ACME challenges are exempt |
| S09b | A redirect disabled with `update` stays disabled after `ssl --force-renew` |
| S10 | A Certbot failure keeps the HTTP site live and exits with code 5 |
| S11 | An unknown HTTPS listener is rejected before Certbot runs |
| S12 | A hand-edited `vhconf.conf` is not overwritten without `--force` |
| S13 | `init --create-listeners` does not create a duplicate listener name |
| S14 | `doctor` results and exit codes |
| S15 | `http://` target with WebSocket enabled serves HTTP |
| S16 | Malformed domains, targets and headers are rejected without changes |
| S17 | A configuration that ends inside an unclosed block is not edited |
| S18 | A real WebSocket handshake succeeds for `host:port`, `http://` and `uds://` targets |
| S19 | Real Certbot: HTTP-01 issuance through OpenLiteSpeed, the certificate served on :443, `certbot renew` reloading OpenLiteSpeed through olsp's deploy hook, and `rm --purge-ssl` |

## FAQ

### How do I set up a reverse proxy on OpenLiteSpeed?

In WebAdmin you create a virtual host, add a "Web Server" external app pointing at your
backend, add a proxy context that uses it, and map the domain on a listener. olsp does
all of that in one step and validates the result:

```bash
sudo olsp add app.example.com 127.0.0.1:3000
```

### How do I get a Let's Encrypt SSL certificate on OpenLiteSpeed from the command line?

Install Certbot, then add `--ssl` when creating the proxy, or run `olsp ssl` for an
existing one. olsp uses the HTTP-01 webroot challenge, turns on the HTTP-to-HTTPS
redirect, and installs a Certbot deploy hook that reloads OpenLiteSpeed after each
renewal. DNS-01 plugins work through `--certbot-arg`.

```bash
sudo olsp add app.example.com 127.0.0.1:3000 --ssl --email ops@example.com
```

### Can I still use WebAdmin?

Yes. olsp writes standard `virtualhost`, `listener` and `vhconf.conf` entries that
WebAdmin can display and edit. If you edit an olsp-managed `vhconf.conf` by hand,
`olsp update` and `olsp ssl` refuse to overwrite it unless you pass `--force`.

### Does olsp support WebSocket proxying?

Yes. WebSocket upgrades on a path are proxied to the same backend, for `host:port`,
`http://` and Unix socket targets:

```bash
sudo olsp add app.example.com 127.0.0.1:3000 --ws --ws-path /ws   # new proxy
sudo olsp update app.example.com --ws true --ws-path /ws          # existing proxy
```

### How is olsp different from LiteSpeed's `ols-cli`?

[`ols-cli`](https://docs.openlitespeed.org/installation/cli/) installs OpenLiteSpeed and
manages PHP and WordPress sites. olsp manages reverse proxies to applications on a server
that already runs OpenLiteSpeed, with rollback-safe edits. The two can be used together.

### What happens if a change fails halfway?

olsp restores every file and directory it touched, so OpenLiteSpeed keeps running with the
previous configuration. The only intentional exception is certificate issuance: if
Certbot fails, the HTTP site from the first stage stays live (exit code 5) so you can
fix DNS and run `olsp ssl` later.

### Does olsp work with CyberPanel or other control panels?

It has not been tested with control panels that manage OpenLiteSpeed's configuration
themselves. Changes made by a panel may overwrite changes made by olsp, and the reverse.

## Limitations

* **`openlitespeed -t` is a weak validator.** In configuration-test mode, OpenLiteSpeed
  ignores fatal loading errors and derives its exit code only from what it logged:
  `0` if nothing, `1` if anything, `2` if a line contains `[ERROR]`
  (`src/main/lshttpdmain.cpp`). A valid configuration and one with garbage blocks
  therefore return the same code on every tested version. Conversely, an `[ERROR]` that
  has nothing to do with the configuration, such as a failed outbound TLS request behind
  an intercepting proxy, makes a valid configuration fail. olsp treats exit code 2 as
  fatal and rolls back; it cannot detect every broken configuration through `-t` alone,
  so run `olsp doctor` after changes.
* **`include` directives are not followed.** Listeners and virtual hosts defined in
  included files are invisible to olsp, including for collision checks.
* **One listener per port.** If port 80 or 443 has several listeners (for example
  separate IPv4 and IPv6 listeners), olsp maps domains on the first one only. Select
  another with `--http-listener` or `--https-listener`.
* **WebSocket upgrades to `https://` upstreams are not supported.** OpenLiteSpeed accepts
  `wss://` backends only since 1.8, so olsp rejects `--ws` with an `https://` target to
  stay compatible with 1.7.
* **No trailing comments.** OpenLiteSpeed treats `#` as a comment only at the start of a
  line, and `{` opens a block only at the end of a line. olsp follows the same grammar, so
  `listener HTTP { # comment` is not a listener for either of them.

## Development

```bash
cargo test                                               # unit, parser fuzzing, integration
bash tests/run-root-tests.sh                             # fault injection (runs the test binary with sudo)
bash tests/e2e/scenarios.sh                              # 20 scenarios against real OpenLiteSpeed (needs Docker)
bash tests/e2e/matrix.sh                                 # every OpenLiteSpeed version in tests/e2e/ols-versions.txt
bash tests/e2e/os-matrix.sh                              # every distribution in tests/e2e/os-images.txt
```

The end-to-end scenarios need a static binary in
`target/x86_64-unknown-linux-musl/release/olsp`, or set `OLSP_BIN`. Each matrix target
takes a few minutes; `JOBS` sets how many run in parallel. `os-matrix.sh` builds its
images from `tests/e2e/images/`; behind an HTTPS proxy, set `HTTPS_PROXY` and
`EXTRA_CA_FILE`. Both matrices can also be run from the Actions tab with the
[compatibility workflow](.github/workflows/compat.yml).

### Releasing

1. Set the version in `Cargo.toml` and commit.
2. Publish a GitHub release whose tag is that version with a `v` prefix, for example `v0.3.0`.

The [release workflow](.github/workflows/release.yml) then checks that the tag matches
`Cargo.toml`, runs the full test suite and the end-to-end scenarios, builds static
binaries for x86_64 and aarch64, uploads them with SHA-256 checksums, and writes release
notes if the release body is empty. Notes are grouped by pull request label (see
[`.github/release.yml`](.github/release.yml)); commits pushed directly to `main` are
listed individually.

## License

olsp is licensed under the [Apache License, Version 2.0](LICENSE).
