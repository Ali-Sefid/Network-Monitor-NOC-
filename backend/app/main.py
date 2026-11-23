"""FastAPI application entrypoint.

The lifespan context starts the background collector when the server boots
and stops it cleanly on shutdown.
"""
import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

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


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    # TOML is only a first-run seed; afterwards the DB (edited in-app) is the source of truth.
    db.seed_targets_if_empty(load_targets())
    stop = asyncio.Event()
    task = asyncio.create_task(collection_loop(stop))
    try:
        yield
    finally:
        stop.set()
        await task
        await discovery.shutdown()
        await nmap_scan.shutdown()
        await cdp.shutdown()
        await lldp.shutdown()
        await vmware.shutdown()
        notifications.shutdown()


app = FastAPI(title="Network Monitor", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.cors_origins.split(",")],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(router)