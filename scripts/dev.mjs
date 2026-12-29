#!/usr/bin/env node
/**
 * One-command local run: uvicorn (hot reload) + next dev, with prefixed output and a
 * process-tree kill on exit. A stopped dev task used to leave a child holding :3000, so
 * the next run silently took :3001. Ctrl+C tears both trees down here; a forced kill
 * (SIGKILL / taskkill /F) cannot be caught, so a re-run refuses to start on a port that
 * is still held and prints the exact taskkill command instead of drifting to another port.
 *
 *   node scripts/dev.mjs            start backend + frontend
 *   node scripts/dev.mjs backend    backend only
 *   node scripts/dev.mjs frontend   frontend only
 *   node scripts/dev.mjs test       backend pytest suite
 *
 * No dependencies: npm scripts on Windows run through cmd.exe, where `&` does not
 * background anything, so the orchestration lives in Node rather than a shell one-liner.
 */
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, watch } from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BACKEND = path.join(ROOT, 'backend');
const FRONTEND = path.join(ROOT, 'frontend');
const WIN = process.platform === 'win32';
const API_PORT = 8000;
const WEB_PORT = 3000;

const children = new Set();
let shuttingDown = false;
// Declared with the shutdown state above: killAll() runs from signal handlers and must not
// touch these before their own definitions are evaluated.
let apiChild = null;
let apiReloadTimer = null;
let stopApiWatch = null;

function die(message) {
  console.error(`\x1b[31m✗ ${message}\x1b[0m`);
  killAll();
  process.exit(1); // synchronous: callers must not continue into the next spawn
}

/** POSIX keeps each child in its own process group; Windows needs taskkill /T for the tree. */
function killTree(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  if (WIN) {
    spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
  } else {
    try {
      process.kill(-child.pid, 'SIGTERM');
    } catch {
      child.kill('SIGTERM');
    }
  }
}

function killAll() {
  shuttingDown = true;
  clearTimeout(apiReloadTimer);
  if (stopApiWatch) stopApiWatch();
  for (const child of children) killTree(child);
}

function shutdown(code) {
  if (shuttingDown) return;
  killAll();
  // Give taskkill/SIGTERM a moment so a reload-restart does not orphan a worker.
  setTimeout(() => process.exit(code), 250);
}

for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => shutdown(0));
// A throw between the two spawns would otherwise leave the backend holding :8000.
for (const event of ['uncaughtException', 'unhandledRejection']) {
  process.on(event, (err) => {
    console.error(`\x1b[31m✗ ${err?.stack ?? err}\x1b[0m`);
    shutdown(1);
  });
}

function run(label, command, args, cwd) {
  const child = spawn(command, args, {
    cwd,
    env: process.env,
    stdio: ['ignore', 'pipe', 'pipe'],
    detached: !WIN,
    windowsHide: true,
  });
  children.add(child);

  const paint = (stream) => {
    let rest = '';
    return (chunk) => {
      const lines = (rest + chunk.toString()).split(/\r?\n/);
      rest = lines.pop() ?? '';
      for (const line of lines) {
        if (line.trim()) stream.write(`${label} ${line}\n`);
      }
    };
  };
  child.stdout.on('data', paint(process.stdout));
  child.stderr.on('data', paint(process.stderr));

  child.on('error', (e) => {
    console.error(`\x1b[31m✗ ${label} could not start: ${e.message}\x1b[0m`);
    shutdown(1);
  });
  child.on('exit', (code, signal) => {
    children.delete(child);
    if (shuttingDown) return;
    // A half stack is worse than a stopped one: the dashboard would silently show no data.
    console.error(`\x1b[31m✗ ${label} exited (${signal ?? code}) — stopping the rest\x1b[0m`);
    shutdown(code ?? 1);
  });
  return child;
}

function venvPython() {
  const p = WIN
    ? path.join(BACKEND, '.venv', 'Scripts', 'python.exe')
    : path.join(BACKEND, '.venv', 'bin', 'python');
  if (!existsSync(p)) {
    die(
      `no virtualenv at backend${WIN ? '\\.venv' : '/.venv'}\n` +
        `  cd backend && python -m venv .venv && ${
          WIN ? '.venv\\Scripts\\pip' : '.venv/bin/pip'
        } install -r requirements.txt`,
    );
  }
  return p;
}

// Node >=21 refuses to spawn a .cmd/.bat file without a shell (CVE-2024-27980 hardening),
// so next is launched through this same node binary instead of through `npm run dev`.
function nextDev() {
  const bin = path.join(FRONTEND, 'node_modules', 'next', 'dist', 'bin', 'next');
  if (!existsSync(bin)) {
    die('frontend/node_modules/next is missing — run: npm --prefix frontend install');
  }
  return { command: process.execPath, args: [bin, 'dev', '--port', String(WEB_PORT)] };
}

/** Fail loudly instead of letting next dev fall through to the next free port. */
function portFree(port) {
  return new Promise((resolve) => {
    const socket = net.connect({ host: '127.0.0.1', port });
    const done = (free) => {
      socket.destroy();
      resolve(free);
    };
    socket.setTimeout(600);
    socket.on('connect', () => done(false));
    socket.on('timeout', () => done(true));
    socket.on('error', () => done(true));
  });
}

async function requirePort(port, name) {
  if (await portFree(port)) return;
  const probe = WIN
    ? spawnSync('netstat', ['-ano'], { encoding: 'utf8' }).stdout
    : spawnSync('sh', ['-c', `lsof -ti tcp:${port}`], { encoding: 'utf8' }).stdout;
  const pid = (probe || '')
    .split(/\r?\n/)
    .find((line) => line.includes(`:${port}`) && /LISTENING/i.test(line))
    ?.trim()
    .split(/\s+/)
    .pop();
  die(
    `port ${port} is already taken${pid ? ` by PID ${pid}` : ''}.\n` +
      `  ${name} is probably still running — stop it first: ` +
      `${WIN ? `taskkill //PID ${pid ?? '<pid>'} //F //T` : `kill ${pid ?? '<pid>'}`}`,
  );
}

/** A restart has to wait for the old worker to release the port, or uvicorn exits on bind. */
async function waitPortFree(port, tries) {
  for (let i = 0; i < tries; i += 1) {
    if (await portFree(port)) return true;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return false;
}

// uvicorn's own --reload restarts the worker on Windows by raising CTRL_C_EVENT, which only
// reaches processes attached to the same console. Piped under this supervisor the child has no
// console, the event lands nowhere, BaseReload.join() blocks and hot reload dies silently after
// the first edit. So the supervisor watches app/ and restarts the process itself; --reload stays
// for running uvicorn directly in a terminal (README option C).
const RELOAD_ON_EDIT = process.env.MONITOR_NO_RELOAD !== '1';

function backendCmd(selfReload) {
  const python = venvPython();
  const args = [
    '-m', 'uvicorn', 'app.main:app',
    '--host', '127.0.0.1', '--port', String(API_PORT),
  ];
  if (!selfReload) {
    // watchfiles is absent, so --reload is stat polling — pinned to app/ so the walk never
    // drags through .venv/ or data/ (both live in backend/).
    args.push('--reload', '--reload-dir', 'app');
  }
  return { command: python, args };
}

function startBackend(selfReload) {
  const { command, args } = backendCmd(selfReload);
  console.log(`\x1b[36m→\x1b[0m backend  ${command} ${args.join(' ')}`);
  apiChild = run('[api]', command, args, BACKEND);
}

async function restartBackend() {
  if (shuttingDown || !apiChild) return;
  const old = apiChild;
  apiChild = null;
  old.removeAllListeners('exit'); // a planned restart is not a crash
  console.log(`\x1b[36m↻\x1b[0m [api] restarting after a backend edit`);
  killTree(old);
  await waitPortFree(API_PORT, 60);
  startBackend(true);
}

function watchBackendSources() {
  let watcher;
  try {
    watcher = watch(path.join(BACKEND, 'app'), { recursive: true }, (_event, file) => {
      if (!file || !/\.py$/i.test(file)) return;
      clearTimeout(apiReloadTimer);
      apiReloadTimer = setTimeout(() => {
        restartBackend().catch((e) => console.error(`\x1b[31m✗ backend restart failed: ${e.message}\x1b[0m`));
      }, 200); // one save often fires several events; coalesce them into a single restart
    });
  } catch {
    return false; // no recursive watch here (old Linux) → fall back to uvicorn --reload
  }
  stopApiWatch = () => watcher.close();
  return true;
}

const mode = (process.argv[2] || 'both').toLowerCase();

if (mode === 'test') {
  const python = venvPython();
  const child = spawn(python, ['-m', 'pytest', 'tests/', '-q'], {
    cwd: BACKEND,
    stdio: 'inherit',
    env: process.env,
  });
  child.on('exit', (code) => process.exit(code ?? 1));
} else if (mode === 'backend' || mode === 'both') {
  await requirePort(API_PORT, 'the backend');
  const selfWatch = RELOAD_ON_EDIT && watchBackendSources();
  if (!selfWatch && RELOAD_ON_EDIT) {
    console.log('\x1b[33m!\x1b[0m app/ is not watchable from here — falling back to uvicorn --reload');
  }
  startBackend(selfWatch);
}

if (mode === 'frontend' || mode === 'both') {
  await requirePort(WEB_PORT, 'the frontend');
  if (!existsSync(path.join(FRONTEND, 'node_modules'))) {
    die('frontend/node_modules is missing — run: npm --prefix frontend install');
  }
  const { command, args } = nextDev();
  console.log(`\x1b[36m→\x1b[0m frontend ${path.basename(command)} ${args.map((a) => path.basename(a)).join(' ')}`);
  run('[web]', command, args, FRONTEND);
}

if (mode === 'both') {
  console.log(
    `\n  dashboard http://localhost:${WEB_PORT}   health http://localhost:${WEB_PORT}/api/health\n` +
      '  Ctrl+C stops both; edits under backend/app restart the api on their own.\n' +
      '  Keep next dev and `npm run build` apart.\n',
  );
} else if (mode !== 'test' && mode !== 'backend' && mode !== 'frontend') {
  die(`unknown mode "${mode}" — use: both | backend | frontend | test`);
}
