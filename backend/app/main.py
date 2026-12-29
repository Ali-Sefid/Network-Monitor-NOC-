"""FastAPI application entrypoint.

The lifespan context starts the background collector when the server boots
and stops it cleanly on shutdown.
"""
import asyncio
import logging
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from . import auth, auth_api
from . import tci_browser, tci_refresh
from . import database as db
from . import cdp
from . import discovery
from . import lldp
from . import nmap_scan
from . import notifications
from . import vmware
from . import workspace_backup
from .api import router
from .config import settings
from .scheduler import collection_loop
from .targets import load_targets

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    original = settings.db_path
    app.state.accounts = auth.Accounts(auth.account_path(original))
    app.state.accounts.initialize()
    workspaces = workspace_backup.WorkspaceBackups(Path(original))
    app.state.workspace_backups = workspaces
    settings.db_path = str(workspaces.active)
    try:
        async with _monitor_lifespan(restored=workspaces.active != workspaces.original):
            yield
    finally:
        settings.db_path = original


@asynccontextmanager
async def _monitor_lifespan(*, restored: bool):
    db.init_db()
    # TOML is only a first-run seed; afterwards the DB (edited in-app) is the source of truth.
    if not restored:
        db.seed_targets_if_empty(load_targets())
    else:
        # A copied sweep has its recorded results, but no worker to finish it.
        with db.get_conn() as conn:
            conn.execute(
                "UPDATE scans SET status='cancelled', finished_at=?, error=? WHERE status='running'",
                (time.time(), "Interrupted by workspace transfer."),
            )
    await asyncio.to_thread(vmware.enroll_saved_inventory)
    stop = asyncio.Event()
    task = asyncio.create_task(collection_loop(stop))
    refresh_task = asyncio.create_task(tci_refresh.refresh_loop())
    try:
        yield
    finally:
        stop.set()
        refresh_task.cancel()
        await asyncio.gather(refresh_task, return_exceptions=True)
        # Every step gets its own guard: one failure here used to skip the rest, leaving a
        # sweep that never reached its finally block — an archive row stuck at 'running'
        # and a Discover panel no Cancel can unlock.
        for step in (lambda: task, discovery.shutdown, nmap_scan.shutdown, cdp.shutdown,
                     lldp.shutdown, vmware.shutdown, tci_browser.portal.close):
            try:
                await step()
            except Exception:
                log.exception("Background shutdown step failed")
        try:
            # Off the loop, because draining the queue waits on up to 8s of HTTP per send.
            await asyncio.to_thread(notifications.shutdown)
        except Exception:
            log.exception("Notification queue drain failed")


app = FastAPI(title="Network Monitor", version="0.1.0", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.cors_origins.split(",")],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(router, dependencies=[Depends(auth_api.require_monitor_access)])
app.include_router(workspace_backup.router, dependencies=[Depends(auth_api.require_admin)])
app.include_router(auth_api.router)


@app.exception_handler(RequestValidationError)
async def validate_request(request: Request, exc: RequestValidationError):
    if request.url.path == "/api/auth/setup":
        return JSONResponse({"detail": "Enter the setup code and a password of 12–256 characters."}, status_code=422)
    if request.url.path.startswith("/api/auth/"):
        return JSONResponse({"detail": "Check the username, password length, and account role."}, status_code=422)
    return await request_validation_exception_handler(request, exc)
