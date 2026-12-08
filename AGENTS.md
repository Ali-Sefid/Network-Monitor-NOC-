# AGENTS.md

Operating guide for AI agents (and humans) working on **Network Monitor — Aurora NOC**.
Read this file before changing code. It encodes the architecture, the commands that
actually work in this repo, the safety rules for touching real networks, and the
gotchas that have already cost debugging time. `README.md` is the user-facing
feature tour; this file is the working contract.

---

## 1. What this project is

A self-hosted network-operations dashboard:

- **Backend:** FastAPI + uvicorn (Python), SQLite (WAL) persistence, asyncio
  background collectors. Polls `ping` / `http` / `host` / `snmp` / `service` /
  `vmware` / `ilo` targets, raises alerts, pushes notifications, rolls up uptime/SLA.
- **Discovery:** gentle ICMP ping-sweep, opt-in nmap deep scan (ports/services/OS),
  read-only CDP (Cisco) and LLDP (802.1AB) neighbor queries over SNMP, and a
  topology map built from targets + imported neighbors.
- **Frontend:** Next.js 15 (App Router) + React 19 + TypeScript, recharts graphs,
  no CSS framework (hand-written `globals.css`, dark "aurora" theme).

Everything is local-first. There is no cloud dependency and no auth layer — the
trust boundary is "the operator is on their own LAN and authorized to scan it".

## 2. Repository map

```
.
├── AGENTS.md                  # this file
├── COMMANDS.md                # run/stop/taskkill reference for humans and agents
├── README.md                  # user-facing feature documentation + screenshots
├── package.json               # root dev entry: npm run dev / dev:backend / dev:frontend / test
├── scripts/dev.mjs            # zero-dependency supervisor for both dev servers (see §3)
├── docker-compose.yml         # optional containerised run (backend+frontend)
├── .github/workflows/ci.yml   # CI: backend pytest (py3.12), frontend typecheck+build (node22)
├── backend/
│   ├── app/                   # all backend logic (see §4)
│   ├── tests/                 # pytest suite, one file per module/feature (see §7)
│   ├── data/                  # SQLite DB lives here (gitignored) — NEVER commit or delete
│   ├── targets.toml           # FIRST-RUN seed only; DB is source of truth afterwards
│   ├── requirements.txt       # runtime + pytest deps
│   ├── pytest.ini             # pythonpath=. , testpaths=tests
│   └── Dockerfile
└── frontend/
    ├── app/                   # layout.tsx, page.tsx (dashboard shell), globals.css, icon.svg
    ├── components/            # one component per panel/feature (see §5)
    ├── lib/                   # api.ts (fetch client), cidr.ts (range validation), topology.ts,
    │                          # useBrowserNotifications.ts
    ├── package.json           # dev / build / start / lint / typecheck
    └── Dockerfile
```

## 3. Quick command reference

Run backend commands **from `backend/`**, frontend commands **from `frontend/`** — except the
root shortcuts below, which work from the repository root. Full reference, including how to
stop a run and free its port: **`COMMANDS.md`**.

| Task | Command | Notes |
|---|---|---|
| **Run the whole stack** | `npm run dev` (repo root) | uvicorn + `next dev` in one terminal, `[api]`/`[web]` prefixes, `Ctrl+C` kills both, `.py` edits under `backend/app/` restart the api. Refuses to start if 3000/8000 is taken. Needs `frontend/node_modules`. |
| Backend only | `npm run dev:backend` (root) | same supervisor, no frontend; `MONITOR_NO_RELOAD=1` disables the restart watcher |
| Frontend only | `npm run dev:frontend` (root) | spawns `next dev -p 3000` through node directly |
| Backend tests | `npm test` (root) | same as the `backend/` command below |
| Typecheck | `npm run typecheck` (root) | same as the `frontend/` command below |
| Backend deps | `python -m venv .venv && .venv/Scripts/pip install -r requirements.txt` | Windows path shown; POSIX: `.venv/bin/pip` |
| Run backend | `.venv/Scripts/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload --reload-dir app` | hot reload; **keep `--reload-dir app`** (see §9) |
| Backend health | `curl http://127.0.0.1:8000/api/health` | `{"status":"ok","interval_seconds":15}` |
| Backend tests | `.venv/Scripts/python -m pytest tests/ -q` | must stay green; no real network I/O |
| Frontend deps | `npm ci` (or `npm install`) | |
| Run frontend | `npm run dev` | port 3000 |
| Typecheck | `npm run typecheck` | `tsc --noEmit`; safe while dev runs |
| Prod build | `npm run build` | **STOP `next dev` first** (see §9) |
| Lint | **do not run** | `npm run lint` exists but there is **no ESLint config**; it fails/prompts. Not in CI. |

CI (`.github/workflows/ci.yml`) runs exactly: backend `pytest -q` on Python 3.12,
frontend `npm run typecheck` + `npm run build` on Node 22. Match that locally before
claiming done.

## 4. Backend module guide (`backend/app/`)

| Module | Responsibility |
|---|---|
| `main.py` | FastAPI app + lifespan: init DB, seed targets from TOML if empty, start `collection_loop`, clean shutdown of all background tasks. |
| `config.py` | `pydantic-settings`, env prefix `MONITOR_`, optional `.env`. All tunables + notification secrets live here. |
| `database.py` | SQLite schema + helpers (WAL). Tables: `targets`, `settings`, `samples`, `alerts`, `uptime_rollup`, `notification_log`, `scans`, `discovered_hosts`, `cdp_neighbors`, `lldp_neighbors`. |
| `targets.py` | Target validation/normalisation, TOML load. Types: `ping`, `http`, `host`, `snmp`, `service`, `vmware`, `ilo`. |
| `collector.py` | Per-type probe: ICMP ping, HTTP status, local CPU/mem (psutil), SNMP, TCP service, vSphere and iLO dispatch. Blocking work runs in threads. |
| `scheduler.py` | `collection_loop`: poll every `interval_seconds`, write samples, evaluate alerts, roll up uptime. |
| `alerts.py` | Down/latency/recovery alert state machine (`down_after_samples`, `latency_threshold_ms`). |
| `notifications.py` | Delivery channels: `telegram`, `slack`, `ntfy`, `email` (SMTP), `webhook`. Thread-pool delivery; secrets write-only (`_redact`). |
| `snmp.py` | SNMP client. `transport="mock"` (simulated) or `"pysnmp"` (real). v1/v2c/v3. `PysnmpClient.poll()` is **synchronous** (calls `asyncio.run` internally); the OID explorer `query()` is async. CPU from `hrProcessorLoad`, memory from the `hrStorageTable` RAM row. |
| `ilo.py` | HPE iLO Redfish client. HTTPS + Basic auth, system-CA verification or an explicit SHA-256 certificate pin; credentials are sent only after TLS verification. GET-only, bounded same-origin redirects, no Redfish sessions/actions. `transport="mock"` uses an in-process fake. Parses health, power state, firmware, CPU/memory inventory, temperatures, fans and power draw into sample `extra`; management reachability (`up`) is separate from hardware health/power. |
| `vmware.py` | vSphere client (pyvmomi, **read-only** `RetrieveContent`/property-collector calls; never a Reconfigure/Power task). Auto-detects standalone ESXi vs vCenter, fans a vCenter login out to every host, pins the appliance certificate (trust-on-first-use) and only sends credentials after the operator approves that pin. Stores one connection + the last inventory snapshot in `settings`; `poll_target()` reads the pinned endpoint by `moid` so a hand-edited target cannot redirect stored credentials. Inventory size is capped (`MAX_VMS=1024`, `MAX_HOSTS=64`) — refused, never truncated. `transport/mode="mock"` gives a simulated inventory for tests and demos. |
| `discovery.py` | Ping-sweep. Range/CIDR parsing (`parse_network`, `spec_label`, `spec_is_private`, `spec_contains`), authorization gate, `MAX_HOSTS=1024`, cancelable background task, sweep history archive. |
| `nmap_scan.py` | Opt-in deep scan. Safe command builder, batched execution (`HOSTS_PER_BATCH=8`) with per-batch persistence, XML parsing, mock mode, time budget. |
| `cdp.py` / `lldp.py` | Read-only SNMP neighbor-cache queries (GET/GETNEXT only). |
| `ranges.py` | Operator-owned saved discovery ranges (JSON in `settings`), optimistic concurrency via revision (`StaleRangesError`). |
| `topology.py` | Graph nodes/links; auto-layout; import CDP/LLDP neighbors. |
| `bandwidth.py` | Interface counter deltas → throughput; handles 32/64-bit counter wrap. |
| `runtime.py` | Env defaults overridden by DB-stored UI edits. Editable knobs: `interval_seconds`, `latency_threshold_ms`, `down_after_samples`, `sla_target_pct` — tune without restart. |
| `api.py` | Single `APIRouter(prefix="/api")` exposing everything (§6). Redacts secrets; maps `ValueError`→422, `RuntimeError`/`StaleRangesError`/duplicate-name→409, unknown target→404. |

**Concurrency model:** one sweep / one deep scan / one CDP / one LLDP at a time, each
an `asyncio.Task` with a cancel `Event`. Blocking subprocesses (ping, nmap, SNMP sync
poll, reverse DNS) go through `asyncio.to_thread` so the API stays responsive and the
UI can poll live progress. `asyncio.gather(..., return_exceptions=True)` keeps every
probe awaited so a straggler never mutates the next run.

## 5. Frontend guide (`frontend/`)

- `app/page.tsx` — dashboard shell: target cards, history panel (bandwidth + CPU/mem
  charts), polls targets/history; opens modals (Manage, Discover, Topology, Reports,
  War Room, Notifications).
- `components/TargetCard.tsx` — per-target gauge/status; SNMP failure chip.
- `components/TargetManager.tsx` — create/edit targets incl. SNMP v1/v2c/v3 and
  read-only iLO Redfish forms; iLO certificate inspection sends no credentials.
- `components/HistoryChart.tsx` — CPU/mem (host/snmp/vmware), iLO temperature/power,
  or latency area chart.
- `components/BandwidthChart.tsx` — per-interface throughput.
- `components/Discovery.tsx` — sweep + deep scan + CDP/LLDP + results table + history.
- `components/Hypervisor.tsx` — vSphere section inside Discover: connect form (with
  certificate-approval step), host capacity + datastores, VM inventory table with
  search, tick-to-promote, cancelable read + progress, Forget with Undo.
- `components/HypervisorFacts.tsx` — the `vmware` target's fact grid in the dashboard
  detail panel (host capacity vs. VM power/tools/pressure); renders the poll error
  block instead when the read failed.
- `components/IloFacts.tsx` — iLO identity, firmware, CPU/memory, thermal/fan/power
  facts plus poll errors, optional-resource warnings and critical-hardware-health
  messaging without falsely marking a reachable iLO as down.
- `components/SavedRanges.tsx` — editable/reorderable saved-range chips.
- `components/SweepHistory.tsx` — archived sweeps, rerun / load-settings / delete.
- `components/SnmpExplorer.tsx` — read-only OID GET/walk with typed values + copy.
- `components/Topology.tsx`, `WarRoom.tsx`, `UptimeReport.tsx`, `AlertsPanel.tsx`,
  `Notifications.tsx`, `Toast.tsx`, `Icon.tsx`.
- `lib/api.ts` — typed fetch client; `API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000"`.
- `lib/cidr.ts` — **mirror of backend `discovery.py` validation** (CIDR + start–end
  ranges, `MAX_HOSTS`, private-block table, `containsAddress`). Keep the two in sync.

Conventions: `"use client"` components; controlled inputs; toasts via `notify(...)`
(kinds info/success/error, optional Undo action); themed scrollbars; destructive
actions offer Undo; layout must not overflow at mobile widths (`.layout > * { min-width: 0 }`).

## 6. API surface (all under `/api`)

- `GET /health`
- Targets: `GET/POST /targets`, `PUT/DELETE /targets/{name}`, `POST /targets/{name}/restore`,
  `GET /targets/{name}/history`, `POST /targets/{name}/history/clear`, `GET /targets/{name}/bandwidth`,
  `POST /targets/{name}/snmp/query` (read-only OID explorer),
  `POST /targets/ilo/certificate` (credential-free TLS certificate inspection).
- Discovery: `GET /discovery` (live state + hosts + deep/cdp/lldp), `POST /discovery`,
  `POST /discovery/cancel`, `DELETE /discovery/hosts[/{ip}]`, `POST /discovery/hosts/restore`,
  `GET /discovery/scans[/{id}]`, `DELETE /discovery/scans[/{id}]`, `POST /discovery/scans/restore`.
- Deep scan: `GET/POST /discovery/deepscan`, `POST /discovery/deepscan/cancel`.
- CDP/LLDP: `GET/POST /discovery/cdp|lldp`, `.../cancel`, `DELETE .../neighbors`, `POST .../neighbors/restore`.
- Saved ranges: `GET/PUT /discovery/ranges` (PUT carries `base_rev`).
- Topology: `GET/PUT/DELETE /topology`, `POST /topology/auto`, `POST /topology/neighbors`,
  `GET/POST /topology/baselines`, `DELETE /topology/baselines/{id}`,
  `POST /topology/baselines/restore`, `GET /topology/baselines/{id}/compare`.
- Hypervisor (vSphere): `GET/DELETE /vmware` (state / forget endpoint + its targets),
  `POST /vmware/connect` (auto-detects ESXi vs vCenter; first contact returns the
  SHA-256 pin and logs in only when `approve` carries that exact pin back),
  `POST /vmware/refresh` + `POST /vmware/refresh/cancel`, `POST /vmware/vms/monitor`
  (promote ticks VMs to `vmware` targets), `POST /vmware/restore` (Undo).
- Alerts / uptime / settings / notifications: `GET /alerts`, `GET /uptime`, `GET/PUT /settings`,
  `GET/PUT /notifications`, `POST /notifications/test`.

Delete endpoints that clear a list return the removed rows so the UI can offer Undo
via the matching `.../restore` endpoint. Target delete uses a server-side tombstone
(`_deleted_targets`) restored by `POST /targets/{name}/restore` (credentials included).

## 7. Testing conventions

- One test file per module/feature under `backend/tests/`; `pytest.ini` sets
  `pythonpath=.` so `from app import ...` works.
- **No real network I/O in tests.** Mock `ping_host`, `_reverse_dns`, SNMP sessions,
  nmap subprocess. Use the `temp_db` fixture pattern (`monkeypatch.setattr(settings,
  "db_path", tmp_path/...)` + `db.init_db()`).
- Add a regression test for every bug fix; keep the whole suite green.
- pysnmp fakes: varbind "pages" are 4-tuples
  `(errorIndication, errorStatus, errorIndex, varBindsTuple)`; incoming `ObjectType`s
  must be `.resolve_with_mib(MibViewController)` before indexing or you get
  `SmiError: not fully initialized`. Remember `PysnmpClient.poll()` is sync.
- Frontend has **no test runner and no ESLint**; verification is `typecheck` + `build`
  + live browser (§8).

## 8. Verification workflow (required for UI/feature work)

1. Backend: `npm run dev` restarts the api on `backend/app/*.py` edits, but a reload can die on
   an import error and stay down — watch `[api]` or poll `/api/health` after each edit. Started
   the manual way (`uvicorn` without `--reload`), restart after every backend edit.
   Then run full pytest.
2. Frontend: `npm run typecheck`; for a production check stop dev then `npm run build`,
   then restart dev.
3. Browser: exercise the golden path **and** edge cases on desktop and mobile
   (a same-origin ~430px iframe works when no resize tool is available). Confirm
   **zero console errors**.
4. Prefer live DOM/structural assertions (curve counts, labels, toast text) over
   pixel screenshots when the browser surface is hidden.
5. **Clean up every test artifact you create** (test targets, discovered hosts,
   scans, saved ranges, alerts). Never delete the operator's real data; when in
   doubt move the DB aside rather than deleting it.
6. For live network checks use loopback (`127.0.0.1-127.0.0.3`) or mock mode, or an
   explicitly authorized company range — gently (§10).

## 9. Known hazards & gotchas

- **`uvicorn --reload` cannot reload from inside a wrapper on Windows.** Its restart raises
  `CTRL_C_EVENT`, which only reaches processes sharing a console; a child with piped stdio and
  no console never gets it, `BaseReload.restart()` blocks in `join()`, and the server keeps
  serving stale code while logging "Reloading…" once. That is why `scripts/dev.mjs` watches
  `backend/app/*.py` and restarts uvicorn itself. Use `--reload` only when uvicorn owns a real
  terminal — and then keep **`--reload-dir app`**: `watchfiles` is not installed, so `StatReload`
  stat-walks every watched directory each cycle and `backend/` would drag in `.venv` and `data/`.
- A `404 {"detail":"Not Found"}` (FastAPI default) usually means the running process predates
  the route → confirm the restart line appeared (`↻ [api] restarting…` under `npm run dev`),
  else restart; a reload can also die on an import error and stay down.
- **A force-killed supervisor orphans both servers.** `dev.mjs` tears down its trees on
  `Ctrl+C`/SIGTERM, but `taskkill /F` or an abrupt "stop background task" cannot be caught:
  `next-server` keeps `:3000` and uvicorn keeps `:8000`. The script then refuses to start and
  prints the PID; clear it with `taskkill //PID <pid> //F //T`.
- **Never `npm run build` while `next dev` is running.** Stop dev first; an orphan
  child can keep holding `:3000` → `netstat -ano | grep :3000` then
  `taskkill //PID <pid> //F //T` (Git Bash on Windows needs the doubled slash).
- **recharts 2.15 bug:** its memoized child scan drops graphical children wrapped in
  a Fragment when two charts render in the same pass. Keep `<Area>`/`<Line>` as
  **flat conditional siblings** (see `HistoryChart.tsx` / `BandwidthChart.tsx`).
- **pyvmomi is synchronous and verification is deliberately off** (`client_context()`:
  `CERT_NONE`, TLS 1.0 floor + legacy renegotiation so ESXi 6.x/7.0 still handshake —
  the SHA-256 pin the operator approved is the real check, so keep every credential
  send behind that pin comparison). All vSphere calls run via `asyncio.to_thread`;
  a mock read opens no TLS session at all, which is why `mode="mock"` reports
  `pin: "0"*64` instead of a fingerprint.
- **`next@15.1.6` carries CVE-2025-66478.** Known and deliberately accepted for now;
  do not "fix" it by upgrading without asking the operator.
- **No ESLint config** — `npm run lint` is a trap; skip it.
- SQLite WAL produces `*.db-wal` / `*.db-shm`; all gitignored. `backend/data/` is
  gitignored — the DB never belongs in git.
- Browser-automation clicks can take ~8s round-trip; toasts expire in ~4.2s, so
  capture them with an in-page MutationObserver or in-script polling, not a probe
  after the fact.
- React controlled inputs need the native value setter + `input`/`change` events to
  register in automation; state reads need a separate tick.

## 10. Safety & authorization rules (non-negotiable)

This tool touches real networks. Agents must preserve every guard:

- **Only scan authorized ranges.** Discovery/deep-scan refuse public space unless the
  operator ticks the explicit opt-in (`allow_public`). Keep that gate.
- **Host cap:** `MAX_HOSTS = 1024` for sweeps and deep scans; reject, never truncate.
- **Range specs:** CIDR, single IP, or inclusive `start-end` (full or last-octet
  shorthand). Private-space check covers *every* address in a range.
- **Gentle by default:** ping sweep = one ICMP echo/host, bounded concurrency
  (default 24, clamped 1–128), 1s timeout. nmap = `-sT` (connect), `--top-ports`
  (default 100), `-T3` max (`MAX_TIMING=3`), `--open`, `-n`, `--host-timeout` 60s,
  whole-job budget floored at 240s. `-Pn` is only used for hosts the sweep already
  proved alive. **Never** add `-sC`, `--script`, `-A`, `-T4`, `-T5`, or SYN scans.
- **SNMP is read-only:** GET / GETNEXT (walk) only. **Never SET.** CDP/LLDP and the OID
  explorer are opt-in and authorization-gated. Keep communities read-only.
- **iLO Redfish is read-only:** GET only, never POST/PUT/PATCH/DELETE, session creation,
  reset, power control, BIOS/iLO configuration or any Redfish Action. Verify HTTPS with
  the system CA or an explicit SHA-256 pin before sending Basic-auth credentials. Follow
  only bounded same-origin redirects and only links under `/redfish/v1/`; never forward
  credentials cross-origin. Ask for a read-only iLO account and validate mock/fakes first.
- **vSphere is read-only:** property-collector reads only — never a Power/Reconfigure
  task, and never the ESXi host's management settings. Ask for a **read-only vSphere
  role user**. The saved login is only ever sent to the endpoint whose certificate pin
  the operator approved (`approve` must echo that pin), so a renamed or hand-made
  `vmware` target cannot redirect the credential to another host.
- **Secrets never leak:** SNMP `community`, `v3_auth_key`, `v3_priv_key`, the vSphere/iLO
  `password` and notification secrets are write-only; API responses mask them to `""`
  plus a `*_set` boolean. Partial `PUT` merges stored credentials. Never echo secrets to
  the browser, logs, tests, or the repo. Use placeholder values in tests.
- **Destructive actions are reversible:** clears return snapshots + restore
  endpoints; target delete is tombstoned; saved-range saves use optimistic
  revisions so concurrent operators don't clobber each other.
- **Tests never touch the real network**; live checks use loopback/mock or an
  explicitly authorized range, and clean up afterwards.

## 11. Configuration

Env prefix `MONITOR_` (or `backend/.env`). Key settings (`config.py`):
`db_path`, `targets_file`, `interval_seconds` (15), `history_minutes` (360 — must cover
the dashboard's largest 6h chart window),
`down_after_samples` (3), `latency_threshold_ms` (500), `sla_target_pct` (99.9),
`uptime_retention_days` (90), `snmp_community` ("public"), `snmp_port` (161),
`cors_origins` ("http://localhost:3000,http://127.0.0.1:3000"), plus notification channel secrets
(webhook/Telegram/Slack/ntfy/SMTP) which belong in env/.env, never in git.

`backend/targets.toml` seeds targets **only on first run** (empty DB). Afterwards the
DB — edited via the in-app Manage panel — is the source of truth. Frontend backend
URL: `NEXT_PUBLIC_API_URL` (default `http://localhost:8000`).

## 12. Git & release workflow

- **Commit/push only when the operator explicitly asks.** Never proactively.
- Author/committer identity: **Ali-Sefid `<Ali-Sefid@users.noreply.github.com>`** set
  via per-command env vars (`GIT_AUTHOR_NAME=... GIT_COMMITTER_NAME=... git commit`).
  **Never modify `git config`.**
- No force-push, no `--amend` unless explicitly requested; prefer new commits.
- Stage specific files by name; review `git status`/diff for secrets before pushing.
- Descriptive commit messages focused on the *why*. CI runs on push to `main` and PRs.
- Remote: `origin` → `https://github.com/Ali-Sefid/Network-Monitor-NOC-.git`.

## 13. Open / deferred items

- `next@15.1.6` CVE-2025-66478 accepted (see §9); upgrade only on request.
- `collector.ping_host` passes `timeout * 1000` to `ping -W` on Darwin, but BSD/macOS
  `-W` units are documented inconsistently (seconds vs milliseconds). Harmless on the
  operator's Windows host and bounded by `subprocess.run(timeout + 2)`, so left alone
  until someone can verify it on macOS.

## 14. Definition of done

A change is done when: backend suite green; frontend typecheck + production build
clean; the feature verified live in-browser (desktop + mobile, clean console); test
artifacts cleaned up; safety guards (§10) intact; and nothing committed/pushed
unless asked. Low-severity findings are tracked for a follow-up pass, not ignored.
