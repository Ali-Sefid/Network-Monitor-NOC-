"""Authentication and authorization for the browser and monitoring API."""

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, SecretStr

from .auth import Accounts, AuthConflict, AuthError, LoginLimited, Role, SESSION_SECONDS
from .config import settings


router = APIRouter(prefix="/api/auth")
COOKIE = "aurora_session"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
ADMIN_ONLY = ("/api/settings", "/api/notifications", "/api/workspace-backups", "/api/calendar/tci")
OPERATOR_ACTIONS = {
    ("POST", "/api/discovery"),
    ("POST", "/api/discovery/cancel"),
    ("POST", "/api/discovery/neighbors"),
    ("POST", "/api/discovery/deepscan"),
    ("POST", "/api/discovery/deepscan/cancel"),
    ("PUT", "/api/topology"),
}


def _accounts(request: Request) -> Accounts:
    return request.app.state.accounts


def _same_origin(request: Request) -> None:
    allowed = {origin.strip() for origin in settings.cors_origins.split(",") if origin.strip()}
    if request.headers.get("origin") not in allowed or request.headers.get("sec-fetch-site") not in (None, "same-origin"):
        raise HTTPException(403, "Use Aurora’s dashboard to make this change.")


def current_user(request: Request) -> dict:
    user = _accounts(request).session_user(request.cookies.get(COOKIE))
    if not user:
        raise HTTPException(401, "Sign in to Aurora NOC.")
    if request.method not in SAFE_METHODS:
        _same_origin(request)
    return user


def require_admin(user: dict = Depends(current_user)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(403, "An administrator account is required.")
    return user


def require_monitor_access(request: Request) -> None:
    path = request.scope["path"]
    method = request.method
    if (method, path) in {("GET", "/api/health"), ("POST", "/api/probe-observations")}:
        return  # The health check is public; probe reports use their own bearer token.
    user = current_user(request)
    if user["role"] == "admin":
        return
    if any(path == prefix or path.startswith(prefix + "/") for prefix in ADMIN_ONLY):
        raise HTTPException(403, "An administrator account is required.")
    if method in SAFE_METHODS:
        return
    if user["role"] == "operator" and (
        (method, path) in OPERATOR_ACTIONS
        or (method == "POST" and path.startswith("/api/alerts/") and path.endswith("/acknowledge"))
    ):
        return
    raise HTTPException(403, "Your account cannot make this change.")


class Login(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: SecretStr = Field(min_length=1, max_length=256)


class NewUser(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: SecretStr = Field(min_length=12, max_length=256)
    role: Role


class UserAccess(BaseModel):
    role: Role
    enabled: bool


class PasswordReset(BaseModel):
    password: SecretStr = Field(min_length=12, max_length=256)


class PasswordChange(PasswordReset):
    current_password: SecretStr = Field(min_length=1, max_length=256)


class FirstSetup(PasswordReset):
    code: SecretStr = Field(min_length=1, max_length=64)


def _secure_cookie(request: Request) -> bool:
    return settings.auth_secure_cookies or request.url.scheme == "https"


def _translate(exc: Exception, *, default: int = 422) -> HTTPException:
    if isinstance(exc, LoginLimited):
        return HTTPException(429, str(exc), headers={"Retry-After": "60"})
    if isinstance(exc, AuthConflict):
        return HTTPException(409, str(exc))
    if isinstance(exc, LookupError):
        return HTTPException(404, str(exc))
    return HTTPException(default, str(exc))


def _set_session(request: Request, response: Response, token: str) -> None:
    response.set_cookie(COOKIE, token, max_age=SESSION_SECONDS, httponly=True,
                        secure=_secure_cookie(request), samesite="strict", path="/api")
    response.headers["Cache-Control"] = "no-store"


@router.get("/setup")
def setup_status(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    return {"required": _accounts(request).setup_code() is not None}


@router.post("/setup", status_code=201)
def first_setup(payload: FirstSetup, request: Request, response: Response):
    _same_origin(request)
    try:
        user, token = _accounts(request).setup(payload.code.get_secret_value().strip(),
                                               payload.password.get_secret_value())
    except AuthError as exc:
        raise _translate(exc) from None
    _set_session(request, response, token)
    return user


@router.post("/login")
def login(payload: Login, request: Request, response: Response):
    _same_origin(request)
    try:
        user, token = _accounts(request).login(payload.username, payload.password.get_secret_value(),
                                               request.cookies.get(COOKIE))
    except AuthError as exc:
        raise _translate(exc, default=401) from None
    _set_session(request, response, token)
    return user


@router.get("/session")
def session(response: Response, user: dict = Depends(current_user)):
    response.headers["Cache-Control"] = "no-store"
    return user


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response):
    _same_origin(request)
    _accounts(request).logout(request.cookies.get(COOKIE))
    response.delete_cookie(COOKIE, httponly=True, secure=_secure_cookie(request), samesite="strict", path="/api")


@router.put("/password", status_code=204)
def change_password(payload: PasswordChange, request: Request, response: Response, user: dict = Depends(current_user)):
    try:
        _accounts(request).change_password(user["id"], payload.current_password.get_secret_value(),
                                           payload.password.get_secret_value())
    except AuthError as exc:
        raise _translate(exc) from None
    response.delete_cookie(COOKIE, httponly=True, secure=_secure_cookie(request), samesite="strict", path="/api")


@router.get("/users", dependencies=[Depends(require_admin)])
def list_users(request: Request):
    return _accounts(request).users()


@router.post("/users", status_code=201, dependencies=[Depends(require_admin)])
def create_user(payload: NewUser, request: Request):
    try:
        return _accounts(request).create(payload.username, payload.password.get_secret_value(), payload.role)
    except AuthError as exc:
        raise _translate(exc) from None


@router.put("/users/{user_id}")
def update_user(user_id: int, payload: UserAccess, request: Request, admin: dict = Depends(require_admin)):
    try:
        return _accounts(request).update(admin["id"], user_id, payload.role, payload.enabled)
    except (AuthError, LookupError) as exc:
        raise _translate(exc) from None


@router.put("/users/{user_id}/password", status_code=204)
def reset_user_password(user_id: int, payload: PasswordReset, request: Request, admin: dict = Depends(require_admin)):
    if user_id == admin["id"]:
        raise HTTPException(409, "Change your own password from Profile.")
    try:
        _accounts(request).reset_password(user_id, payload.password.get_secret_value())
    except (AuthError, LookupError) as exc:
        raise _translate(exc) from None
