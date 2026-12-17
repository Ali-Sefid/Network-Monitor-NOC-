"""FastAPI application entrypoint.

The lifespan context starts the background collector when the server boots
and stops it cleanly on shutdown.
"""
import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import tci_browser, tci_refresh
from . import database as db
from . import cdp
from . import discovery
from . import lldp
from . import nmap_scan
from . import notifications
from . import vmware
from .api import router
from .config import settings
from .scheduler import collection_loop
from .targets import load_targets

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    # TOML is only a first-run seed; afterwards the DB (edited in-app) is the source of truth.
    db.seed_targets_if_empty(load_targets())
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


app = FastAPI(title="Network Monitor", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.cors_origins.split(",")],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(router)
