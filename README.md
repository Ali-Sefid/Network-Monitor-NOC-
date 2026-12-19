# 📡 Network Monitor

A full-stack network & host monitoring dashboard. A Python collector periodically checks
your targets (ICMP ping, HTTP endpoints, local CPU/memory), stores time-series samples,
raises threshold alerts, and a Next.js dashboard visualizes everything live.

A project that bridges **IT infrastructure** (networking, servers) with
**software engineering** (APIs, databases, async Python, modern frontend, Docker, CI).

![stack](https://img.shields.io/badge/Python-FastAPI-009688) ![stack](https://img.shields.io/badge/frontend-Next.js%2015-black) ![stack](https://img.shields.io/badge/db-SQLite-003B57) ![stack](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF)

---

## Screenshots

| Live dashboard | Topology map |
|---|---|
| ![Dashboard](docs/screenshots/01-dashboard.png) | ![Topology](docs/screenshots/02-topology.png) |

| Topology — live status + inspector | Subnet discovery |
|---|---|
| ![Topology status](docs/screenshots/03-topology-status.png) | ![Discovery](docs/screenshots/04-discovery.png) |

| Bandwidth — per-interface SNMP throughput |
|---|
| ![Bandwidth](docs/screenshots/05-bandwidth.png) |

| Deep scan — nmap ports / services / OS |
|---|
| ![Deep scan](docs/screenshots/06-deepscan.png) |

| CDP neighbors — Cisco Layer-2 adjacency |
|---|
| ![CDP neighbors](docs/screenshots/07-cdp.png) |

| LLDP neighbors — vendor-neutral Layer-2 adjacency |
|---|
| ![LLDP neighbors](docs/screenshots/08-lldp.png) |

---

## Features

- **Seven target types** — `ping` (reachability + latency), `http` (status + latency), `host` (CPU/RAM via `psutil`), `snmp` (device name/uptime/CPU/interfaces), `service` (TCP port reachability), `vmware` (read-only ESXi/vCenter host and VM inventory), and `ilo` (read-only HPE iLO Redfish health and hardware telemetry).
- **HPE iLO monitoring** — certificate inspection and SHA-256 pinning before credentials are sent, GET-only Redfish polling, hardware health/power/thermal/fan/firmware facts, and a simulated transport for fake-first testing. See [HPE iLO monitoring](#hpe-ilo-monitoring).
- **Time-series storage** in SQLite with automatic pruning of old samples.
- **Alert engine** — consecutive-failure "down" alerts and high-latency alerts, with automatic recovery/resolution.
- **Alerting that reaches you** — push alerts (and recoveries) to **Telegram, Slack, ntfy, email (SMTP), or a generic webhook**, plus browser desktop notifications. Configure and test each channel in-app; delivery is non-blocking and logged. See [Notifications](#notifications-alerting-that-reaches-you).
- **Uptime / SLA reporting** — hourly availability rollups kept for 90 days, per-target uptime %, downtime, outage counts, and SLA attainment over 6h/24h/7d/30d windows, with CSV export. See [Uptime & SLA](#uptime--sla-reporting).
- **War-room mode** — a full-screen wall display that auto-rotates a spotlight across targets with live KPIs, an alert ticker, and pause/fullscreen controls.
- **Subnet discovery** — ping-sweep a CIDR range to find live hosts, then promote them to monitored targets in one click. See [Subnet discovery](#subnet-discovery).
- **Deep-scan discovery (nmap)** — opt-in port / service / OS enrichment layered on the ping sweep: safe defaults (top ports, connect scan, polite timing, no aggressive scripts), an authorization gate, and a mock mode when nmap isn't installed. See [Deep-scan discovery](#deep-scan-discovery-nmap).
- **CDP neighbor discovery (Cisco)** — read a device's Cisco Discovery Protocol cache over read-only SNMP (CISCO-CDP-MIB) to see what each port is plugged into: local ↔ remote port, neighbor device/IP, platform, and decoded capabilities. Single-device, authorization-gated, with a mock topology. See [CDP neighbor discovery](#cdp-neighbor-discovery-cisco).
- **LLDP neighbor discovery (IEEE 802.1AB)** — the vendor-neutral counterpart to CDP: read a device's LLDP remote table over read-only SNMP (LLDP-MIB) for local ↔ remote port, neighbor name/mgmt IP, chassis id, and decoded capabilities across any vendor. Single-device, authorization-gated, with a multi-vendor mock topology. See [LLDP neighbor discovery](#lldp-neighbor-discovery-ieee-8021ab).
- **Interactive topology map** — drag, connect, and style your network on a live SVG canvas with four auto-layouts, per-device inspectors, and SVG/PNG/JSON export. See [Topology map](#topology-map).
- **Bandwidth & latency graphs** — per-interface in/out throughput derived from SNMP counter deltas (with wrap/reboot handling), plus latency min/avg/max and selectable time windows. See [Bandwidth & latency](#bandwidth--latency-graphs).
- **Live dashboard** — target cards, a 60-minute history chart, summary counters, and an alerts panel; polls every 5s.
- **Manage everything in-app** — add/edit/delete targets and tune collection, alerting & SLA settings live from the dashboard's **Manage** panel, no restart. The database is the source of truth; a TOML file only seeds the first run, so the same build adapts to any company/lab.
- **Workspace backup** — move targets, Discover history, and your topology to another computer through **Settings → Workspace backup**. See the [transfer steps](COMMANDS.md#9-back-up-or-restore-the-monitoring-database).
- **Docker Compose** one-command deployment and **GitHub Actions** CI (tests + typecheck + build).

## Architecture

```
┌─────────────┐   check every N seconds   ┌──────────────────────────────┐
│   Targets   │ <──────────────────────── │  FastAPI backend             │
│ router/switch│   ping / http / psutil   │                              │
│ web servers │ ────────────────────────> │  collector → alert engine    │
│ this host   │        samples            │       │                      │
└─────────────┘                           │       ▼                      │
                                          │   SQLite (samples, alerts)   │
                                          │       │                      │
                                          │       ▼                      │
                                          │   REST API  /api/*           │
                                          └──────────────┬───────────────┘
                                                         │ JSON (poll 5s)
                                                         ▼
                                          ┌──────────────────────────────┐
                                          │  Next.js dashboard (browser) │
                                          │  cards · chart · alerts      │
                                          └──────────────────────────────┘
```

The collector runs as a background `asyncio` task for the app's lifetime. Blocking work
(the `ping` subprocess, `psutil`) is moved off the event loop with `asyncio.to_thread`,
so API requests stay responsive while checks run.

---

## Quick start

Every command, how to stop it cleanly, and how to reclaim a port a killed run left
behind: **[COMMANDS.md](COMMANDS.md)**.

### Option A — One command from the repo root (recommended for development)

```bash
npm --prefix frontend install   # once, to populate frontend/node_modules
npm run dev
```

- Dashboard: http://localhost:3000
- API docs (Swagger): http://127.0.0.1:8000/docs

`scripts/dev.mjs` has no dependencies and starts both services in one terminal: uvicorn and
`next dev`, each line of output prefixed `[api]` or `[web]`. Editing a file under `backend/app/`
restarts the backend on its own, and `Ctrl+C` stops both. It refuses to start if port 3000 or
8000 is already taken and prints the process to kill, so the frontend never silently slips to
:3001. Other entry points: `npm run dev:backend`, `npm run dev:frontend`, `npm test`
(the backend pytest suite) and `npm run typecheck`.

> **Why the script restarts uvicorn instead of passing `--reload`:** on Windows uvicorn reloads
> by raising `CTRL_C_EVENT`, which only reaches processes attached to the same console. A child
> started by a wrapper has no console, so the event lands nowhere and the reloader blocks forever
> after the first edit — the server keeps serving stale code and never reloads again. The
> supervisor watches `backend/app/` and restarts the process instead. `npm run dev` still prints
> the uvicorn command it runs, and Option C below uses `--reload` directly, which is correct when
> uvicorn owns a real terminal.

### Option B — Docker (one command, no local toolchains)

Needs the Docker engine running (Docker Desktop started); `docker version` confirms it.

```bash
docker compose up --build
```

- Dashboard: http://localhost:3000
- API docs (Swagger): http://localhost:8000/docs

### Option C — Run locally, two terminals

**Backend** (Python 3.11+):

```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate   |   macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --reload-dir app --port 8000
```

**Frontend** (Node 20+), in a second terminal:

```bash
cd frontend
npm install
cp .env.example .env.local     # optional; defaults to http://localhost:8000
npm run dev
```

Open http://localhost:3000. Within a few seconds you'll see live samples.

> **Why `--reload-dir app`:** `watchfiles` is not installed, so uvicorn falls back to stat
> polling, which walks every watched directory on each cycle. Pointing the watch at `app/`
> instead of `backend/` keeps it off `.venv` and `data/`.

> **Windows note:** the ICMP collector uses the built-in `ping` command, so no admin
> rights or extra libraries are needed. On Debian/Ubuntu Docker images we install
> `iputils-ping` for the same reason.

---

## Configuration

There are two layers: **live in-app management** for day-to-day changes, and **file/env
defaults** used only to seed a brand-new database or set deployment defaults.

### In-app — the Manage panel (recommended)

Click **Manage** in the dashboard's top bar:

- **Targets tab** — add, edit (including rename), or delete targets. Pick `ping`, `http`,
  `host`, `snmp`, `service`, or `ilo`; `vmware` targets come from the Hypervisor
  inventory. SNMP supports `mock`/`pysnmp`, versions and read-only credentials. iLO supports
  certificate inspection/pinning and `mock`/`redfish`. Stored passwords and keys are write-only;
  leaving a secret field blank keeps its saved value. Delete offers a short-lived Restore action.
- **Settings tab** — collection interval, latency alert threshold, how many failed
  checks trigger a "down" alert, and the SLA availability target used by the Reports view.

Changes are written to SQLite and take effect on the **next collection cycle — no restart**.
The database is the source of truth at runtime, so one build adapts to any network: swap
"Cloudflare DNS" for your own resolver, point SNMP at your switches, etc. The same actions
are available over the REST API (see [API](#api)) for scripting.

### First-run seed — `backend/targets.toml`

On the **first launch only** (empty database), targets are seeded from this TOML file. After
that, manage them in-app; editing the file won't overwrite targets you've already saved.

```toml
[[targets]]
name = "Office router"
type = "ping"
address = "192.168.1.1"

[[targets]]
name = "Company website"
type = "http"
address = "https://your-company.example"

[[targets]]
name = "This machine"
type = "host"
address = "localhost"
```

Ideas for your own lab/company: default gateway, a managed switch's management IP, an
internal web/file server, or a domain controller.

### Defaults — environment variables (or `backend/.env`)

These set the initial values; the three alerting/collection knobs can also be changed live
in the **Settings** tab (stored in the DB, overriding the env default).

| Variable | Default | Meaning |
|---|---|---|
| `MONITOR_INTERVAL_SECONDS` | `15` | Seconds between collection cycles *(editable in-app)* |
| `MONITOR_HISTORY_MINUTES` | `360` | How long raw samples are kept (covers the 6h chart window) |
| `MONITOR_DOWN_AFTER_SAMPLES` | `3` | Consecutive failures before a "down" alert *(editable in-app)* |
| `MONITOR_LATENCY_THRESHOLD_MS` | `500` | Latency above this raises an alert *(editable in-app)* |
| `MONITOR_SLA_TARGET_PCT` | `99.9` | Availability goal used by the Reports view *(editable in-app)* |
| `MONITOR_UPTIME_RETENTION_DAYS` | `90` | How long hourly uptime rollups are kept |
| `MONITOR_SNMP_COMMUNITY` | `public` | Default SNMP read community (keep read-only!) |
| `MONITOR_SNMP_PORT` | `161` | Default SNMP UDP port |
| `MONITOR_NOTIFY_ON_RECOVERY` | `true` | Also push a message when a target recovers *(editable in-app)* |
| `MONITOR_ALERT_WEBHOOK_URL` | _(empty)_ | Generic webhook channel (POST JSON) |
| `MONITOR_TELEGRAM_BOT_TOKEN` | _(empty)_ | Telegram bot token from @BotFather |
| `MONITOR_TELEGRAM_CHAT_ID` | _(empty)_ | Telegram user/group chat id |
| `MONITOR_SLACK_WEBHOOK_URL` | _(empty)_ | Slack incoming-webhook URL |
| `MONITOR_NTFY_SERVER` | `https://ntfy.sh` | ntfy server (self-host or ntfy.sh) |
| `MONITOR_NTFY_TOPIC` | _(empty)_ | ntfy topic to publish to |
| `MONITOR_SMTP_HOST` | _(empty)_ | SMTP server host |
| `MONITOR_SMTP_PORT` | `587` | SMTP port |
| `MONITOR_SMTP_USERNAME` | _(empty)_ | SMTP username |
| `MONITOR_SMTP_PASSWORD` | _(empty)_ | SMTP password / app password |
| `MONITOR_SMTP_USE_TLS` | `true` | Use STARTTLS |
| `MONITOR_SMTP_TO` | _(empty)_ | Recipient address |
| `MONITOR_CORS_ORIGINS` | `http://localhost:3000,http://127.0.0.1:3000` | Allowed frontend origins |

> Channel secrets can be set via env **or** entered in the in-app **Notify** panel. A channel
> whose required env values are present auto-enables on first run. Secrets stored in the DB are
> **write-only**: the API never returns them in clear text, and leaving a secret field blank when
> saving keeps the stored value.

---

## SNMP polling (Feature 1)

SNMP (Simple Network Management Protocol) queries a device for health data identified by
**OIDs** (Object Identifiers) from standard **MIBs**. This project polls:

| Data | OID | MIB |
|---|---|---|
| System name | `1.3.6.1.2.1.1.5.0` | MIB-II |
| Description | `1.3.6.1.2.1.1.1.0` | MIB-II |
| Uptime (timeticks) | `1.3.6.1.2.1.1.3.0` | MIB-II |
| Interface name / status | `1.3.6.1.2.1.2.2.1.2` / `.8` | IF-MIB |
| Interface in/out bytes | `1.3.6.1.2.1.2.2.1.10` / `.16` | IF-MIB |
| CPU load (per core) | `1.3.6.1.2.1.25.3.3.1.2` | HOST-RESOURCES |

Interface bytes are **counters** (total since boot). Bandwidth = change in bytes ÷ change in
time between two polls — the counters are stored each poll and turned into live throughput
graphs by [Bandwidth & latency](#bandwidth--latency-graphs).

**Mock first.** A `transport = "mock"` target uses a simulated Cisco switch whose counters
increase each poll, so you can learn and test with no hardware. The default `targets.toml`
includes one.

**Real gear.** Install `pysnmp` (already in requirements), then add a target:

```toml
[[targets]]
name = "Office Switch"
type = "snmp"
address = "192.168.1.2"
transport = "pysnmp"
community = "public"   # use a READ-ONLY community; prefer SNMPv3 in production
port = 161
```

> ⚠️ Only poll devices you're authorized to monitor, and use a **read-only** community string.
> The real `pysnmp` client (`app/snmp.py`) targets pysnmp 7; validate it against your device.

SNMP samples store the extra device data (name, uptime, interfaces) in a JSON `extra` column;
the dashboard card shows uptime and how many ports are up.

---

## HPE iLO monitoring

The `ilo` target reads HPE iLO through **Redfish over HTTPS**. It uses an iLO account with
read-only access and never creates a Redfish session: polling sends Basic-auth credentials only
after TLS verification, then uses **GET requests only**. It cannot power off/on, reset hardware,
change BIOS/iLO settings, or invoke Redfish Actions.

### Add an iLO target

1. Open **Manage → Targets → Add target** and choose `ilo`.
2. Keep **Redfish (real iLO)**, enter the management hostname/IP and HTTPS port (normally `443`).
3. Click **Inspect certificate**. This performs a TLS handshake without receiving or sending
   iLO credentials. The inspected SHA-256 fingerprint is saved as the target's TLS pin.
4. Enter a read-only iLO username and password, then add the target. The password is write-only:
   API responses expose only `password_set`, and leaving the field blank on edit keeps it.
5. Watch the next collection cycle. The card shows power draw (or peak temperature), while the
   history panel charts temperature and power and lists identity, firmware, CPU/memory, fans and
   power capacity.

For a publicly trusted iLO certificate, clear the pin to use the system CA store instead. A
self-signed or private-CA certificate should be inspected and pinned. Redirects are bounded and
must stay on the same origin; cross-origin redirects and links outside `/redfish/v1/` are rejected.

**Fake first:** choose `mock` transport to exercise the complete target/card/chart/facts workflow
without network access. The fake models an HPE ProLiant and never uses the address or credentials.

**Status meaning:** `up` means the iLO management API is reachable. Server power state and
hardware health are separate facts; critical hardware health is shown prominently even while iLO
remains reachable. Missing optional thermal/power resources appear as warnings instead of hiding
all otherwise valid telemetry.

References: [HPE iLO 5 Redfish API](https://hewlettpackard.github.io/ilo-rest-api-docs/ilo5/)
and [HPE Redfish services](https://servermanagementportal.ext.hpe.com/docs/redfishservices/).

---

## Notifications (alerting that reaches you)

The alert engine decides *that* something happened; the notification layer decides *how you
hear about it*. Open **Notify** in the top bar to configure five independent, opt-in channels:

| Channel | What you need | How it reaches you |
|---|---|---|
| **Telegram** | bot token (@BotFather) + chat id | push message to a Telegram chat |
| **Slack** | incoming-webhook URL | post to a Slack channel |
| **ntfy** | a topic (server defaults to ntfy.sh) | push to the ntfy app on your phone — no account |
| **Email (SMTP)** | host, port, username, password, recipient | email via your mail server |
| **Generic webhook** | any URL | `POST` JSON `{text, message, kind, target, ts}` |

Each card has an enable switch, its settings, a status pill (Active / Ready / Setup needed),
and a **Send test** button that saves your edits and fires a one-off test message. The
**Delivery log** records every attempt with success/failure and the provider's response.

Design notes worth understanding:

- **Non-blocking delivery.** Alerts are detected on the asyncio collector, but sending happens
  on a small thread pool (`app/notifications.py`), so a slow SMTP/webhook call never stalls
  collection or the API. One failing channel never blocks the others.
- **Recovery notices.** When a target comes back up (or latency returns to normal) a recovery
  message is pushed too — toggle this with **Notify on recovery**.
- **Write-only secrets.** Tokens/passwords/webhook URLs are redacted in every API response
  (`bot_token_set: true` instead of the value). Saving with a blank secret keeps the stored one.
- **Desktop alerts.** A browser toggle fires native notifications for newly-active alerts while
  the tab is open (requires the browser's notification permission).
- **Master switch.** "Delivery enabled" turns all outbound channels off without losing config;
  alerts still record in the dashboard.

Quick Telegram setup: message **@BotFather** → `/newbot` → copy the token; message your new bot
once, then read your chat id from `https://api.telegram.org/bot<TOKEN>/getUpdates`. Enter both in
the Notify panel, enable Telegram, and **Send test**.

---

## Uptime & SLA reporting

Open **Reports** in the top bar. Raw samples are pruned after `history_minutes`, so they can't
answer "what was our availability last week?". Instead the collector folds each **completed hour**
into a tiny `uptime_rollup` row (samples, up-count, downtime seconds, outages, longest outage) kept
for `uptime_retention_days`. This is the classic time-series **downsampling** pattern: keep raw
points briefly, keep summaries long-term.

The report sums the hourly rollups plus the live partial hour to compute, per target and for the
fleet: uptime %, total downtime, outage count (up→down transitions), longest outage, and whether
the **SLA target** is met. Pick a 6h / 24h / 7d / 30d window, read the hourly heatmap, and
**Export CSV**. The SLA target itself is editable in **Manage → Settings**.

---

## Subnet discovery

Open **Discover** in the top bar, enter a CIDR range (e.g. `192.168.1.0/24`), and the backend
ping-sweeps it with bounded concurrency — one ICMP echo per host, rate-limited, using the same
system `ping` as the collector (no admin rights, no raw sockets).

- **Live progress** — the sweep runs as a background task; the UI polls once a second and shows
  a progress bar, elapsed time, and hosts found. Cancel mid-sweep at any time.
- **Results table** — IP, reverse-DNS hostname, latency, last-seen, and whether the host is
  already monitored. Filter, sort, hide monitored, and multi-select.
- **Promote to monitoring** — **Monitor** on a row (or **Add all new**) creates a `ping` target
  from the discovered host, so it immediately appears on the dashboard and topology map.
- **Export CSV** of the results; clear results with a confirm step.

> ⚠️ Only sweep networks you are authorized to scan. The backend caps ranges at 1024 addresses
> (a /22) and the sweep is deliberately gentle: one probe per host, adjustable concurrency and timeout.

Concepts worth stealing: CIDR math with Python's `ipaddress` module, a semaphore-bounded
`asyncio` worker pool, and a cancelable background job whose state is polled over REST.

---

## Deep-scan discovery (nmap)

A ping sweep only answers *"is this IP alive?"*. **Deep scan** layers [nmap](https://nmap.org)
on the same range to answer *"what is it?"* — open **ports**, running **services** (with
versions), and a best-effort **OS** guess. Each discovered host gains a *Services / OS* column
of port chips (`22 · ssh`, `445 · microsoft-ds`) and an OS badge, turning a list of live IPs
into a real inventory.

It is **opt-in**: open **Discover → Deep scan**, expand **Options**, tick *"I am authorized to
scan this network"*, then **Run deep scan**. The ping sweep stays the gentle default.

**Safe by design** (nmap is a dual-use tool):

- **Connect scan (`-sT`)** — completes the normal TCP handshake, so no raw sockets / admin
  rights are needed. The faster but privileged SYN scan (`-sS`) is deliberately not the default.
- **`--top-ports N`** (default 100, max 1000) — probe only the most-common ports, not all 65,535.
- **Polite timing (`-T2`)** — capped at `-T3`; never `-T4`/`-T5`.
- **No aggressive scripts** — `-sC`, `--script`, and `-A` are never added. Service detection
  (`-sV --version-light`) is on by default; OS detection (`-O`) is opt-in.
- **Scoped + capped** — reuses the ping sweep's CIDR validation and 1024-host limit.
- **Graceful fallback** — if the nmap binary is missing the UI says so and offers **mock mode**,
  which simulates a plausible inventory so the feature is demonstrable with no nmap installed.

Under the hood, `backend/app/nmap_scan.py` builds the safe command, runs nmap with `-oX -`
(structured **XML** to stdout), and parses it with `ElementTree` — far more reliable than
grepping text. The blocking subprocess runs in a thread with cancel + timeout support, and
results are upserted onto the discovered hosts (a later ping sweep never clobbers them).

Concepts worth stealing: turning a scanner's XML into typed records, choosing unprivileged
scan modes, bounding a dual-use tool with safe defaults, and computing enrichment on read.

---

## CDP neighbor discovery (Cisco)

Deep scan tells you what a host *is*; **CDP** tells you what it's *plugged into*. Cisco's
**CDP (Cisco Discovery Protocol)** is a Layer-2 protocol: neighbors periodically multicast
small advertisements (~every 60s) out of each interface, and each device keeps them in a
**CDP cache**. Because it runs at Layer 2 (multicast MAC `01:00:0C:CC:CC:CC`, not IP), you
can't "scan" for CDP across a subnet — instead you **read a device's cache over SNMP**.

Open **Discover → CDP neighbors**, enter the device's management IP and a read-only SNMP
community, tick the authorization box, then **Query CDP**. The backend walks the
**CISCO-CDP-MIB** `cdpCacheTable` and joins it to IF-MIB `ifDescr` so each row shows the
*local port name*, not just an interface index:

| Data | OID | MIB |
|---|---|---|
| CDP cache (indexed by local ifIndex + neighbor) | `1.3.6.1.4.1.9.9.23.1.2.1.1` | CISCO-CDP-MIB |
| Local port name (join) | `1.3.6.1.2.1.2.2.1.2` | IF-MIB |

Each neighbor row shows **local port ↔ remote port**, the neighbor's device id, management
IP, platform (e.g. `Cisco C9300`), software version, and decoded **capabilities** (Router,
Switch, Phone, Host…) from the CDP capabilities bitmask — a ready-made adjacency table for
drawing or verifying your physical topology.

**Read-only and safe by design:**

- **GET / walk only** — never an SNMP SET; CDP itself is never written or spoofed.
- **Single device** — the query targets one management IP; CIDR ranges are rejected, so it
  can't accidentally sweep a whole network.
- **Authorization gate** — the Query button stays disabled until you confirm you manage the device.
- **Mock mode** — a deterministic five-neighbor topology (edge router, two access switches,
  an IP phone, an AP) so the feature is demonstrable with no Cisco hardware.

Under the hood, `backend/app/cdp.py` walks seven `cdpCacheTable` columns plus `ifDescr` with
pysnmp 7, decodes the raw address octets (IPv4/IPv6) and the capabilities bitmask, and stores
rows in a `cdp_neighbors` table keyed by (device, local port, neighbor, remote port).

Concepts worth stealing: reading a Layer-2 protocol's cache over SNMP instead of packet
capture, joining two MIB tables on an index, and decoding bitmask capabilities.

---

## LLDP neighbor discovery (IEEE 802.1AB)

CDP only works between Cisco gear. **LLDP (Link Layer Discovery Protocol)** is the
**vendor-neutral IEEE 802.1AB** standard that does the same job across any mix of switches,
routers, APs, phones, and servers — Arista, Juniper, Cisco, Ubiquiti, Linux `lldpd`, and so
on. Like CDP it is Layer 2 (multicast MAC `01:80:C2:00:00:0E`, advertisements ~every 30s),
so you can't sweep for it across a subnet; you **read a device's LLDP remote table over SNMP**.

Open **Discover → LLDP neighbors**, enter the device's management IP and a read-only SNMP
community, tick the authorization box, then **Query LLDP**. The backend walks the standard
**LLDP-MIB** and joins three tables so each row is a full adjacency, not just raw indices:

| Data | OID | MIB |
|---|---|---|
| Remote neighbors (indexed by timeMark · localPortNum · remIndex) | `1.0.8802.1.1.2.1.4.1.1` | LLDP-MIB `lldpRemTable` |
| Local port name (join on localPortNum) | `1.0.8802.1.1.2.1.3.7.1.4` | LLDP-MIB `lldpLocPortTable` |
| Neighbor management IP (join on timeMark · localPortNum) | `1.0.8802.1.1.2.1.4.2.1.2` | LLDP-MIB `lldpRemManAddrTable` |

Each neighbor row shows **local port ↔ remote port**, the neighbor's system name, management
IP, **chassis id** (decoded from its subtype — MAC, network address, or text), and decoded
**capabilities** (Bridge, Router, WLAN AP, Telephone, Station…) from the LLDP capabilities
bitmask. The management IP lives in a *separate* table keyed by the first two index components,
so it's correlated back to each neighbor rather than read inline.

**Read-only and safe by design** (same guardrails as CDP):

- **GET / walk only** — never an SNMP SET; LLDP itself is never written or spoofed.
- **Single device** — the query targets one management IP; CIDR ranges are rejected.
- **Authorization gate** — the Query button stays disabled until you confirm you manage the device.
- **Mock mode** — a deterministic six-neighbor, multi-vendor topology (Arista core, Juniper
  distribution, Cisco edge router, Ubiquiti AP, Poly phone, Linux `lldpd` server) so the feature
  is demonstrable with no hardware and shows LLDP's vendor-neutral reach.

Under the hood, `backend/app/lldp.py` walks eight `lldpRemTable` columns plus the local-port
and management-address tables with pysnmp 7, decodes chassis/port ids by subtype (MAC, IPv4/IPv6
network address, or printable text) and the capabilities bitmask, and stores rows in an
`lldp_neighbors` table keyed by (device, local port, neighbor, remote port).

Concepts worth stealing: reading a standards-based Layer-2 protocol over SNMP, correlating a
management-address table by a *partial* index match, and decoding subtype-tagged identifiers
(the same field can be a MAC, an IP, or a hostname depending on a subtype byte).

---

## Topology map

Open **Topology** in the top bar for a full-screen, editable map of your network. The graph
(nodes + links) is stored as one JSON document in SQLite, so the database stays the source of
truth and every edit is live — no restart.

- **Auto-build** a starter map from your monitored targets (Internet cloud → core switch →
  devices), optionally including discovered hosts. Then drag, relabel, and reconnect to match
  reality.
- **Live health on the map** — bind any node to a monitored target and it inherits that
  target's up/down status and latency on every poll. Color the map by **device type** or
  **live status**.
- **Direct manipulation** — drag devices, drag the background to pan, scroll to zoom,
  **Connect** mode to draw links, click a device or link to edit it in the inspector
  (label, type, address, binding; link kind, speed, label).
- **Four layouts** — radial, tiered, grid, and a Fruchterman–Reingold force simulation —
  plus fit, shuffle, and reset.
- **Style controls** — node size, link width/curve, glow, label size, grid size, and toggles
  for labels, grid, and animated traffic flow along links.
- **Export** the current map as standalone **SVG**, **PNG**, or **JSON**.
- **Switch port inventory** combines the latest saved LLDP/CDP neighbor snapshots with
  SNMP interface status, device-reported speed, and timestamps where available. Open a
  port to record cabling or patch-panel notes.
- **Site handover report** downloads printable HTML with the saved map, device inventory,
  active and recent alerts, and changes against an optional baseline. Assign devices a
  **Site** in inventory to produce a site-specific report.

Concepts worth stealing: screen-space vs. world-space coordinates for pan/zoom
(`translate(x y) scale(k)`), pointer capture for smooth dragging, force-directed graph layout,
and keeping *live* fields out of persisted state (status is merged on read, never saved).

---

## Day-to-day operations

- **Pause monitoring:** select a target on the dashboard and choose **Pause monitoring**.
  Aurora stops scheduled checks for that target and preserves its history. Choose
  **Resume monitoring** to include it in polling again. A request already in progress
  can finish, and independently configured reporting locations use their own settings.

- **Virtual machines:** connecting ESXi or vCenter automatically adds discovered
  VMs inside their ESXi host cards and checks for new inventory every five minutes.
  Templates are skipped. Expand **Virtual machines** in a host card to see CPU,
  memory, and power state, then select a VM for its history and condition. **Edit VM monitor** lets
  you rename the dashboard entry or stop monitoring it. Use **Manage VMs** to read
  the inventory now or resume an excluded VM.

- **Discover → Sweep history:** expand a completed sweep, select an earlier complete
  sweep of the same addresses, and compare hosts under **New**, **Seen again**, and
  **Not seen this run**. A missing reply is a discovery observation.
- **Alerts → Maintenance:** schedule a window for one target or for all targets.
  Maintenance mutes browser and configured channel notifications. Collection, uptime
  accounting, and alert history continue. Use **Acknowledge** on an active alert to
  record who is handling it while keeping the incident open.
- **iLO health alerts:** by default, reported hardware warnings and reported thermal
  issues create alerts even while the management endpoint is reachable. For Redfish,
  thermal alerts also use the sensor thresholds supplied by the device when available.

## Multi-location monitoring

Configure targets on both the central NOC and the reporting machine. A reporter runs only
its local configured checks. The central dashboard shows the latest status and timing for
each location under **Monitoring locations** in the selected target. Reports older than
three minutes are marked stale. Central uptime and incident rules use the central checks.

1. Generate a separate random token for each location, for example with
   `python -c "import secrets; print(secrets.token_urlsafe(32))"`. In the central backend's
   `.env`, set `MONITOR_PROBE_TOKENS='{"Office":"<office-token>","Wi-Fi":"<wifi-token>"}'`
   and restart the backend.
2. If the reporter runs on another machine, expose only `POST /api/probe-observations`
   through an HTTPS reverse proxy on the authorized company network. Forward the original
   scheme from the trusted proxy so the backend sees HTTPS. Keep the dashboard and other
   API routes on their existing trusted network. Loopback HTTP also works for a local test.
3. On each reporting machine, configure its read-only targets in the local Aurora database.
   Use a separate TOML file like the one below. The key is the central target name and the
   value is its local name.

   ```toml
   server = "https://noc.example.internal"
   location = "Wi-Fi"

   [targets]
   "Core switch" = "Core switch from Wi-Fi"
   ```

4. Set `AURORA_PROBE_TOKEN` in the reporter process environment to that location's token.
   From `backend/`, run `python -m app.probe /path/to/probe.toml --once` using the project's
   Python environment. After receiving a report, omit `--once` to check every 30 seconds.
   Use `MONITOR_DB_PATH` when the reporter uses a different local database.

---

## Bandwidth & latency graphs

Select any target to open its metrics panel. For **SNMP** targets you get a per-interface
**throughput chart** (In / Out) above the CPU/memory chart; for **ping/http/service** targets
the latency chart gains **min / avg / max** stats. A **15m / 1h / 6h** window selector applies
to both.

Throughput is computed from the stored interface counters, not stored separately:

```
rate_bps = (counter_now - counter_prev) * 8 / (ts_now - ts_prev)
```

`backend/app/bandwidth.py` handles the two real-world wrinkles:

- **Counter wrap** — 32-bit `ifInOctets` rolls over at 2³²; a negative delta gets 2³² added back.
- **Reboot / reset** — a *decreasing* `sysUpTime` means the device rebooted and zeroed its
  counters, so that sample pair is skipped. (A manual `clear counters` without a reboot is
  indistinguishable from a wrap on 32-bit counters — a known limitation; real NMS use 64-bit
  `ifHC` counters.)

Rates are derived **on read** from whatever raw history is retained, so nothing extra is
persisted and the graph always matches the current retention window. The mock SNMP switch's
counters climb every poll, so you get a live throughput graph with no hardware.

Concepts worth stealing: turning counters into rates, counter-wrap arithmetic, reboot detection
via uptime, and computing derived metrics on read instead of storing them.

---

## Project structure

```
network-monitor/
├── backend/
│   ├── app/
│   │   ├── main.py         # FastAPI app + lifespan (starts/stops collector)
│   │   ├── config.py       # env-driven settings (pydantic-settings)
│   │   ├── collector.py    # ping / http / host / service checks
│   │   ├── discovery.py    # CIDR ping-sweep background job (bounded, cancelable)
│   │   ├── nmap_scan.py    # opt-in nmap deep scan (ports/services/OS, safe flags, mock mode)
│   │   ├── cdp.py          # read-only Cisco CDP cache over SNMP (CISCO-CDP-MIB, mock mode)
│   │   ├── lldp.py         # read-only LLDP remote table over SNMP (LLDP-MIB, mock mode)
│   │   ├── bandwidth.py    # SNMP counter deltas -> per-interface bps (wrap/reboot aware)
│   │   ├── topology.py     # topology graph model + auto-build from targets
│   │   ├── alerts.py       # threshold alert state machine + recovery
│   │   ├── notifications.py# multi-channel alert delivery (non-blocking)
│   │   ├── scheduler.py    # async background collection loop
│   │   ├── database.py     # SQLite schema + queries (the only DB-specific module)
│   │   ├── targets.py      # validate targets + first-run TOML seed
│   │   ├── runtime.py      # live settings (env defaults + DB overrides)
│   │   └── api.py          # REST endpoints (targets/settings/uptime/notifications)
│   ├── tests/              # pytest unit tests (no network needed)
│   ├── targets.toml        # what to monitor
│   └── Dockerfile
├── frontend/
│   ├── app/                # Next.js App Router (layout, page, styles)
│   ├── components/         # TargetCard, HistoryChart, BandwidthChart, AlertsPanel, TargetManager,
│   │                       # Notifications, UptimeReport, WarRoom, Discovery, Topology,
│   │                       # Icon, Toast
│   ├── lib/api.ts          # typed API client
│   ├── lib/topology.ts     # graph layouts, geometry, SVG/PNG export
│   └── Dockerfile
├── docs/screenshots/       # README screenshots (captured from the running app)
├── docker-compose.yml
└── .github/workflows/ci.yml
```

## API

| Endpoint | Description |
|---|---|
| `GET /api/health` | Liveness + current interval |
| `GET /api/targets` | Configured targets + latest sample |
| `POST /api/targets` | Add a target (201; 409 duplicate, 422 invalid) |
| `PUT /api/targets/{name}` | Update or rename a target |
| `DELETE /api/targets/{name}` | Delete a target and its samples/alerts (204) |
| `GET /api/targets/{name}/history?minutes=60` | Time-series samples |
| `GET /api/targets/{name}/bandwidth?minutes=60` | Per-interface in/out throughput (bps) from SNMP counters |
| `POST /api/targets/ilo/certificate` | Inspect an iLO TLS certificate without credentials; returns its SHA-256 pin |
| `GET /api/settings` | Current runtime settings (env defaults + DB overrides) |
| `PUT /api/settings` | Update collection/alerting/SLA knobs live |
| `GET /api/alerts` | Active + recent alerts |
| `GET /api/uptime?hours=24` | Uptime/SLA report (per-target + fleet, hourly series) |
| `GET /api/notifications` | Channel config (secrets redacted) + delivery log |
| `PUT /api/notifications` | Save channel config (write-only secrets) |
| `POST /api/notifications/test` | Send a test message to one channel `{channel}` |
| `POST /api/discovery` | Start a ping sweep `{cidr, concurrency, timeout}` |
| `GET /api/discovery` | Sweep progress + discovered hosts |
| `POST /api/discovery/cancel` | Cancel the running sweep |
| `DELETE /api/discovery/hosts` | Clear all discovered hosts (204) |
| `DELETE /api/discovery/hosts/{ip}` | Remove one discovered host (204) |
| `POST /api/discovery/deepscan` | Start an nmap deep scan `{cidr, top_ports, service_detection, os_detection, timing, mock}` |
| `GET /api/discovery/deepscan` | Deep-scan progress/state + whether nmap is installed |
| `POST /api/discovery/deepscan/cancel` | Cancel the running deep scan |
| `POST /api/discovery/cdp` | Query one device's CDP cache `{device, community, port, mock, timeout}` |
| `GET /api/discovery/cdp` | CDP query state + stored neighbors |
| `POST /api/discovery/cdp/cancel` | Cancel the running CDP query |
| `DELETE /api/discovery/cdp/neighbors` | Clear stored CDP neighbors (204) |
| `POST /api/discovery/lldp` | Query one device's LLDP remote table `{device, community, port, mock, timeout}` |
| `GET /api/discovery/lldp` | LLDP query state + stored neighbors |
| `POST /api/discovery/lldp/cancel` | Cancel the running LLDP query |
| `DELETE /api/discovery/lldp/neighbors` | Clear stored LLDP neighbors (204) |
| `GET /api/topology` | Topology graph with live status merged in |
| `PUT /api/topology` | Save the graph (live fields stripped) |
| `POST /api/topology/auto` | Auto-build from targets `{include_discovered}` |
| `DELETE /api/topology` | Clear the map |

Interactive docs at `/docs` (auto-generated by FastAPI).

## Tests

```bash
cd backend
pytest -q
```

Tests cover ping-output parsing (Windows + Linux formats) and the alert state machine
(down-after-threshold, recovery, latency alerts) using a temporary database — no network required.

---

## Scaling up (the "real production" path)

This project deliberately starts simple so you can run it anywhere. Each step below is
an isolated, well-documented upgrade — great resume talking points:

1. **TimescaleDB / Postgres instead of SQLite.** Only `backend/app/database.py` knows about
   the DB. Swap the connection + schema for Postgres/Timescale hypertables and the rest of
   the app is unchanged. This teaches time-series databases and migration design.
2. **SNMPv3 + traps.** SNMP polling is built in (see below). Next: add SNMPv3 (authenticated/encrypted)
   and SNMP trap reception for device-initiated alerts — directly relevant to your CCNA/server work.
3. **Notifications.** Built in — see [Notifications](#notifications-alerting-that-reaches-you).
   Next: per-channel routing rules (e.g. only page Telegram for "down", Slack for latency) and
   alert silencing/maintenance windows.
4. **Auth + multi-user.** Add API keys / OAuth and per-user target sets.
5. **Deploy.** Backend on a small VPS (Docker), frontend on Vercel — a live demo link on your resume.

## License

MIT — free to use, learn from, and build on.

### Hardware troubleshooting, location comparison and capacity forecasts

Select an iLO or VMware target on the dashboard and expand **Hardware event timeline**.
An on-demand read retrieves current ESXi host configuration events or up to the first
32 entries from each of four iLO Redfish system log services. For ESXi text logs or
exported Redfish Entries JSON, use **Import logs**. Imports stay in the browser.
The timeline shows the original message and suggests a manual check for recognized
power, storage, temperature and disk-space events. SNMP-only iLO targets support imports.

With remote probes configured, **Compare monitoring locations** shows each location's
status, route source IP, last check, last successful check, latency and failure reason.
Update the reporting probe to send source and failure details. The server's source
address reflects its current route. Remote addresses reflect the route at report time.

Under **Discover → Hypervisor → Datastores**, forecasts use up to seven days of
hourly inventory observations. Three observations spanning at least 24 hours are
required. The estimate divides current free space by the average net daily space
consumption over the displayed window. A capacity change starts a new window.

### Uplink alerts and device monitoring profiles

Open **Topology → Switch port inventory**, expand an interface reported by an SNMP
target, and choose **Add to watchlist**. Select WAN, LAN, PPPoE, VPN, Uplink,
Trunk, Management, or Other. A reported down link opens an alert that names the
target, interface and selected type. Missing interface status does not open a
link-down alert. Use **Watched interfaces only** to review watches on that device.

Enable **Also alert on high utilization** to evaluate inbound and outbound traffic
independently. Existing uplink watches keep this option enabled. By default a rate must
reach 85% of reported link speed for 600 seconds, or 100 Mbps when speed is
unavailable. Missing readings interrupt the duration calculation. Recovery and
maintenance use the existing alert and notification channels.

In **Manage → Targets → Device monitoring profiles**, name and save a set of
thresholds, tick one or more devices, then apply the profile. Reachability and
latency settings apply to those devices; uplink thresholds apply to their selected
ports. Editing a saved profile updates its assigned devices. **Use global defaults**
detaches the selected devices. Port monitoring can be stopped individually in the
inventory.

### Import a TCI fiber balance

For a dashboard and backend running locally on the same desktop, install Google
Chrome and run `.venv/bin/python -m pip install -r requirements-tci.txt` from
`backend/`. On Windows use `.venv\Scripts\python.exe`.

Open **Calendar → Internet subscription → Add entry** and choose **Connect TCI portal**.
Sign in in the separate Chrome window, open **My Services → Details** for the fiber
subscription, and click **Read TCI balance** in Aurora. Check the preview and choose
**Use these values** to fill the draft. **Save entry** persists the draft.

Aurora reads the displayed remaining GB and the Persian service end date. The temporary
browser session closes when you apply the values, leave the form, or reach its
ten-minute limit. Repeat the import to refresh the recorded balance.

For automatic updates, save a TCI entry with **Refresh from TCI daily** selected,
then edit the entry and choose **Connect TCI for daily refresh**. Sign in, open the
details and confirm the preview. Aurora uses a dedicated local Chrome profile per
entry. The collector must run locally on macOS, Windows, or Linux with Google Chrome
and the optional requirements installed. Chrome profile files and the portal session
stay next to the SQLite database under `tci-chrome/`.

Each refresh reads a single-service TCI account. If TCI expires the login, the last
balance stays visible and Aurora asks you to reconnect. If the portal is unavailable,
Aurora retries on its next daily cycle. Select **Show traffic on dashboard** to pin
the card and enter an optional plan allowance to fill the percentage ring.
