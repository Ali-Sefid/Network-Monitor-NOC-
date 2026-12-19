"""Local workspace snapshots and restart-based activation."""
from datetime import datetime, timezone
from pathlib import Path
import re
import sqlite3
from tempfile import NamedTemporaryFile
from threading import Lock
from urllib.parse import urlsplit
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from .backup import copy_database
from .config import settings


router = APIRouter(prefix="/api/workspace-backups")
RESTORED_NAME = re.compile(r"[0-9a-f]{32}\.db")


class WorkspaceBackups:
    def __init__(self, original: Path):
        self.original = original.absolute()
        self.folder = self.original.with_name(self.original.name + ".workspaces")
        self.inbox = self.folder / "backups"
        self.restored = self.folder / "restored"
        self.selection = self.folder / "active"
        self.lock = Lock()
        self.active = self.selected()

    def selected(self) -> Path:
        try:
            name = self.selection.read_text(encoding="ascii").strip()
        except FileNotFoundError:
            return self.original
        if not RESTORED_NAME.fullmatch(name):
            raise ValueError("Invalid workspace selection.")
        selected = self.restored / name
        if selected.is_symlink() or not selected.is_file():
            raise ValueError("The selected workspace database is missing.")
        return selected

    def status(self) -> dict:
        selected = self.selected()
        return {
            "folder": str(self.inbox),
            "backups": sorted(
                (path.name for path in self.inbox.glob("*.db") if path.is_file() and not path.is_symlink()),
                reverse=True,
            ),
            "restored_workspace": self.active != self.original,
            "restart_required": selected != self.active,
            "original_selected": selected == self.original,
        }

    def create(self) -> str:
        self.inbox.mkdir(mode=0o700, parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%SZ")
        name = f"aurora-{stamp}-{uuid4().hex[:8]}.db"
        copy_database(self.active, self.inbox / name)
        return name

    def stage(self, filename: str) -> None:
        if Path(filename).name != filename or "/" in filename or "\\" in filename or not filename.endswith(".db"):
            raise ValueError("Select a .db file from the workspace backup folder.")
        source = self.inbox / filename
        if source.is_symlink() or not source.is_file():
            raise ValueError("The selected backup is no longer in the workspace backup folder.")
        with self.lock:
            self.restored.mkdir(mode=0o700, parents=True, exist_ok=True)
            name = f"{uuid4().hex}.db"
            destination = self.restored / name
            copy_database(source, destination)
            temporary = None
            try:
                with NamedTemporaryFile(mode="w", encoding="ascii", dir=self.folder, delete=False) as pointer:
                    temporary = Path(pointer.name)
                    pointer.write(name + "\n")
                temporary.replace(self.selection)
            except OSError:
                destination.unlink(missing_ok=True)
                raise
            finally:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)

    def select_original(self) -> None:
        with self.lock:
            self.selection.unlink(missing_ok=True)


def _local_workspaces(request: Request) -> WorkspaceBackups:
    loopback = {"localhost", "127.0.0.1", "::1"}
    origin = request.headers.get("origin", "")
    allowed = {value.strip() for value in settings.cors_origins.split(",")}
    if (request.client is None or request.client.host not in {"127.0.0.1", "::1"}
            or request.url.hostname not in loopback
            or origin not in allowed or urlsplit(origin).hostname not in loopback):
        raise HTTPException(403, "Open Aurora on this computer to manage workspace backups.")
    return request.app.state.workspace_backups


class RestoreSelection(BaseModel):
    filename: str = Field(min_length=1, max_length=255)


@router.get("")
def workspace_status(request: Request):
    workspaces = _local_workspaces(request)
    workspaces.inbox.mkdir(mode=0o700, parents=True, exist_ok=True)
    return workspaces.status()


@router.post("", status_code=201)
def create_workspace_backup(request: Request):
    workspaces = _local_workspaces(request)
    try:
        return {"filename": workspaces.create(), **workspaces.status()}
    except (OSError, sqlite3.Error, ValueError):
        raise HTTPException(409, "Could not save a verified workspace backup.") from None


@router.post("/restore")
def restore_workspace(request: Request, payload: RestoreSelection):
    workspaces = _local_workspaces(request)
    try:
        workspaces.stage(payload.filename)
        return workspaces.status()
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    except (OSError, sqlite3.Error):
        raise HTTPException(409, "Could not restore a valid Aurora workspace from this file.") from None


@router.post("/original")
def select_original_workspace(request: Request):
    workspaces = _local_workspaces(request)
    workspaces.select_original()
    return workspaces.status()
