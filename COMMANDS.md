# Commands — start, stop, and clean up the stack

Everything you type to run this project, what it actually launches, how to shut it
down, and how to reclaim a port a dead run left behind.

Paths below assume the repository root:

```
C:\Users\administrator\Documents\Qoder\2026-11-14\374dd39b\Network-Monitor-NOC-
```

The command examples use **Git Bash** (the shell this project is developed in). The
PowerShell/cmd.exe variants are noted where they differ — most notably `taskkill`.

---

## 1. Prerequisites (once per machine)

| Need | Check | Fix |
|---|---|---|
| Backend virtualenv | `ls backend/.venv/Scripts/python.exe` | `cd backend && python -m venv .venv && .venv/Scripts/pip install -r requirements.txt` |
| Frontend packages | `ls frontend/node_modules` | `npm --prefix frontend install` |
| Node 20+ | `node -v` | — |
| Python 3.11+ | `python --version` | — |

`npm run dev` tells you which of these is missing instead of failing silently:

```
✗ no virtualenv at backend\.venv
  cd backend && python -m venv .venv && .venv\Scripts\pip install -r requirements.txt
```

---

## 2. The commands

All five run **from the repository root**.

| Command | What it does | Exits when |
|---|---|---|
| `npm run dev` | Starts the backend **and** the frontend in one terminal, with `[api]` / `[web]` prefixes, and restarts the backend whenever a `.py` file under `backend/app/` changes. | You press `Ctrl+C`, or either service dies. |
| `npm run dev:backend` | Backend only — uvicorn on `127.0.0.1:8000`, same restart-on-edit watcher. | `Ctrl+C`. |
| `npm run dev:frontend` | Frontend only — `next dev` on port `3000`. Nothing talks to the API unless the backend is up somewhere. | `Ctrl+C`. |
| `npm test` | Runs the backend pytest suite (`579 tests`, ~42s) in `backend/`. Starts **no** servers; exits with pytest's exit code. | The suite finishes. |
| `npm run typecheck` | `tsc --noEmit` in `frontend/`. Safe to run while `npm run dev` is running. | The check finishes. |

Under the hood each dev command launches exactly:

```bash
# backend
backend/.venv/Scripts/python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000

# frontend
node frontend/node_modules/next/dist/bin/next dev --port 3000
```

`next` is spawned through Node directly rather than via `npm run dev`, because Node 21+
refuses to launch a `.cmd` shim without a shell (`spawn EINVAL`). The port is passed
explicitly so the server cannot quietly move.

### Endpoints

| URL | What |
|---|---|
| http://localhost:3000 | Dashboard (Next.js dev server) |
| http://127.0.0.1:8000/docs | Swagger / OpenAPI |
| http://127.0.0.1:8000/api/health | `{"status":"ok","interval_seconds":15}` |

The API binds to loopback only. The dashboard calls it directly — there is no Next.js
proxy, so `http://localhost:3000/api/...` returning 404 is expected, not a bug.

---

## 3. What a normal start looks like

```
> network-monitor-noc@0.1.0 dev
> node scripts/dev.mjs

→ backend  …\backend\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
→ frontend node.exe next dev --port 3000

  dashboard http://localhost:3000   api http://127.0.0.1:8000/docs
  Ctrl+C stops both; edits under backend/app restart the api on their own.
  Keep next dev and `npm run build` apart.

[api] INFO:     Uvicorn running on http://127.0.0.1:8000 (Press CTRL+C to quit)
[api] INFO:     Started server process [9164]
[api] 2026-11-26 09:24:11,512 scheduler INFO Collector started (…)
[api] INFO:     Application startup complete.
[web]    ▲ Next.js 15.1.6
[web]    - Local:        http://localhost:3000
[web]  ✓ Ready in 3.2s
[api] INFO:     127.0.0.1:3780 - "GET /api/targets HTTP/1.1" 200 OK
```

Both services answer within about 3 seconds of the command starting.

---

## 4. Hot reload (backend)

Saving any `.py` file under `backend/app/` produces:

```
↻ [api] restarting after a backend edit
→ backend  …python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
[api] INFO:     Started server process [8360]        ← new PID, ~1-2s
```

Behaviour worth knowing:

- **Only `.py` files** count. Editing `backend/data/`, `.txt`, `.toml`, or a file under
  `backend/tests/` restarts nothing. `__pycache__` writes are ignored.
- Rapid saves are **coalesced** into a single restart (200 ms debounce).
- The restart is a **hard kill** of the old process tree, then a wait of up to 6 s for
  port 8000 to be released, then a fresh start. Anything in flight — a ping sweep, a
  deep scan, a CDP query — is interrupted. On boot the backend closes sweeps left
  `running` and marks them `interrupted by a backend restart`, so the archive stays
  honest. Don't save mid-sweep if you need that sweep's result.
- **Frontend edits** never restart anything: `next dev` hot-swaps React components on
  its own.
- `MONITOR_NO_RELOAD=1 npm run dev` disables this watcher and hands `--reload` to
  uvicorn instead. Under a wrapper that flag does not actually reload (see §7), so use
  it only when you intend to restart by hand.

Verify a reload really happened by checking the PID, not the log wording:

```bash
netstat -ano | grep LISTENING | grep ":8000 "     # the last column must change
```

---

## 5. Stopping

**`Ctrl+C` in the terminal running `npm run dev`** — the correct way. The supervisor
catches it and kills both process trees (`taskkill /T /F` on Windows, the process group
on macOS/Linux), so ports 3000 and 8000 are released and the next start is clean.

If one side dies on its own, the other is stopped too:

```
✗ [api] exited (1) — stopping the rest
```

That is deliberate — a dashboard with no API silently shows empty panels. Typical cause
is a Python syntax or import error; the traceback is in the `[api]` lines just above.

**Confirm it is actually down:**

```bash
curl -s -o /dev/null -w "api=%{http_code}\n" http://127.0.0.1:8000/api/health
curl -s -o /dev/null -w "web=%{http_code}\n" http://localhost:3000/
netstat -ano | grep LISTENING | grep -E ":3000 |:8000 " || echo "ports free"
```

`000` from curl and no `netstat` lines = fully stopped. (Send one URL per `curl` call —
`-o /dev/null` only silences the first, so the rest of the page lands on your terminal.)

**Closing the terminal window, or pressing "stop" on a background task in an IDE, is a
forced kill.** It cannot be caught, so both servers survive and keep holding their
ports. Clean up as in §6 before starting again.

---

## 6. Port cleanup and `taskkill`

### Windows — Git Bash

```bash
netstat -ano | grep LISTENING | grep ":3000 "        # last column is the PID
taskkill //PID <pid> //F //T
```

The doubled slashes are required in Git Bash: MSYS rewrites a single `/PID` into a
Windows path before `taskkill` sees it.

### Windows — PowerShell or cmd.exe

```powershell
netstat -ano | Select-String ":3000.*LISTENING"
taskkill /PID <pid> /F /T
```

Flag meanings: `/F` force, `/T` the whole tree (the `next-server` child of `node`, or the
uvicorn worker under a reloader), `/PID` target by process id.

`npm run dev` prints this command for you, with the PID already filled in:

```
✗ port 8000 is already taken by PID 14488.
  the backend is probably still running — stop it first: taskkill //PID 14488 //F //T
```

Do **not** use `taskkill //IM python.exe //F` or `//IM node.exe //F` — that also kills
your editor, its language servers and every other Node process on the machine. Target
the PID.

### macOS / Linux

```bash
lsof -ti tcp:3000                 # who holds it
kill $(lsof -ti tcp:3000)         # graceful
kill -9 $(lsof -ti tcp:3000)      # only if it ignores SIGTERM
```

---

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `✗ port 3000 is already taken by PID n` | A previous run was force-killed and `next-server` survived. | §6 — kill that PID, then re-run. |
| Dashboard opens but every panel is empty | Backend not running, or it died on an import error. | `curl http://127.0.0.1:8000/api/health`; read the `[api]` traceback. |
| A new endpoint returns `{"detail":"Not Found"}` | The running process predates the route — the reload never happened. | Check the PID on :8000 changed; restart. |
| `uvicorn --reload` prints `Reloading...` but nothing changes | On Windows uvicorn reloads by raising `CTRL_C_EVENT`, which only reaches processes sharing a console. A piped child has none, so `BaseReload.restart()` blocks forever and the old worker keeps serving stale code. | Run the server through `npm run dev` (the supervisor restarts it), or run `uvicorn --reload` in its own terminal. |
| `npm run dev` says `frontend/node_modules is missing` | Dependencies were never installed. | `npm --prefix frontend install` |
| Charts break or the page 404s its own chunks after a build | `npm run build` ran while `next dev` was live and clobbered `.next`. | Stop dev, delete `.next`, restart dev. Never build while dev runs. |
| `npm run lint` opens an interactive wizard | There is no ESLint config in this repo. | Don't run it. Use `npm run typecheck`. |
| Want the containers instead | The Docker engine is not running. | Start Docker Desktop, confirm with `docker info`, then `docker compose up --build`. |

---

## 8. Commands run from subdirectories

These are the underlying tools the root shortcuts wrap — use them when you need
something the shortcuts don't offer.

```bash
# from backend/
.venv/Scripts/python.exe -m pytest tests/ -q
.venv/Scripts/python.exe -m pytest tests/test_discovery.py -q      # one file
.venv/Scripts/python.exe -m pytest tests/ -k health -q             # by keyword
.venv/Scripts/python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 \
    --reload --reload-dir app        # hot reload when uvicorn owns the terminal
curl http://127.0.0.1:8000/api/health

# frontend/
npm run typecheck
npm run build        # stop next dev first
npm run start        # serve the production build on :3000
```

`backend/data/monitor.db` (SQLite, WAL) is the operator's real data — it is gitignored
and must never be deleted or committed. Backend restarts do not touch it.

## 9. Back up or restore the monitoring database

For a transfer between computers, open **Settings → Workspace backup** and click
**Save workspace backup**. Open the same panel on the destination computer to
find its backup folder. Copy the saved `.db` file there, click **Refresh files**,
then select it and click **Prepare restore → Confirm restore**. Restart the backend
and refresh the dashboard. The restored workspace is a separate database. Use
**Use original workspace** and restart to switch back.

The file includes targets, monitoring history, Discover records and saved ranges,
topology devices and links, baselines, and database settings. It also contains
saved credentials. Transfer it privately and use a trusted backup. Browser-only
preferences (including topology display styling), the TCI Chrome profile, and
`.env` settings stay on their original computer. Save any pending topology edits
before creating a snapshot.

For a command-line backup, run these commands from `backend/`. On Windows, use `.venv/Scripts/python.exe`
in place of `.venv/bin/python`.

```bash
mkdir -p "$PWD/data/backups"
.venv/bin/python -m app.backup backup "$PWD/data/backups/aurora-backup.db"
.venv/bin/python -m app.backup restore "$PWD/data/backups/aurora-backup.db" "$PWD/data/restored.db"
```

The backup uses SQLite's online backup API, so monitoring can keep running.
It captures committed data, including targets, samples, alerts, uptime records,
topology, inventory, baselines, discovery history, and database-stored settings.
It reads the configured `MONITOR_DB_PATH` by default. To back up a different
database, pass `--db /absolute/path/to/monitor.db`.

Both commands check the result and publish it as a single SQLite file. Choose a
new destination in an existing directory on a filesystem that supports hard
links. The restore leaves the currently running instance pointed at its original
database. To switch, stop the backend and start it with the restored path:

```bash
MONITOR_DB_PATH="$PWD/data/restored.db" .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

The backup contains credentials and notification settings saved through the
dashboard. Keep copies in private storage and restore only files you trust.
Environment settings in `.env` and `targets.toml` are separate files. Restarting
with a restored database resumes the saved monitoring configuration.
