"""Target lab: a local, synthetic API that APIShield is allowed to scan.

Two mounts expose the same API surface (the contract in
api/tests/fixtures/openapi/target_lab.yaml):

* ``/vuln``  - intentionally vulnerable, one weakness per check APIShield ships:
    - BOLA:               GET /orders/{id} returns any user's order
    - role boundary:      GET /admin/users is open to any authenticated user
    - mass assignment:    PATCH /users/me lets a user set their own ``role``
    - data exposure:      GET /users/me returns ``password_hash``
    - no rate limiting:   POST /auth/login accepts unlimited guesses
* ``/fixed`` - the same API with each weakness corrected.

``/lab/*`` are lab-control endpoints (request counters, reset) used by tests.

This service holds synthetic data only, is NOT hardened, and must only ever run on the
internal ``lab`` network. Lab user passwords come from ``TARGET_LAB_PASSWORD`` so no
credential is hard-coded in the repository.
"""

# No `from __future__ import annotations`: FastAPI must resolve the Annotated dependency
# aliases defined inside make_router at definition time.
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

Mode = Literal["vuln", "fixed"]
MIN_PASSWORD_LENGTH = 16


class LabConfigError(RuntimeError):
    pass


def lab_password_from_env() -> str:
    password = os.environ.get("TARGET_LAB_PASSWORD", "")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise LabConfigError(
            f"TARGET_LAB_PASSWORD must be set to at least {MIN_PASSWORD_LENGTH} characters"
        )
    return password


# --- state ---------------------------------------------------------------------------------


@dataclass
class LabUser:
    id: str
    username: str
    display_name: str
    email: str
    role: str
    # Synthetic, not a real hash of anything; exists so data-exposure checks have a target.
    password_hash: str


@dataclass
class Order:
    id: str
    owner: str
    item: str
    quantity: int


def _seed_users() -> dict[str, LabUser]:
    return {
        u.username: u
        for u in (
            LabUser(
                "u-alice",
                "alice",
                "Alice (synthetic)",
                "alice@lab.invalid",
                "user",
                "$2b$12$SYNTHETICxALICExHASHxNOTxREALxxxxxxxxxxxxxxxxxxxxxx",
            ),
            LabUser(
                "u-bob",
                "bob",
                "Bob (synthetic)",
                "bob@lab.invalid",
                "user",
                "$2b$12$SYNTHETICxBOBxHASHxNOTxREALxxxxxxxxxxxxxxxxxxxxxxxx",
            ),
            LabUser(
                "u-carol",
                "carol",
                "Carol (synthetic)",
                "carol@lab.invalid",
                "admin",
                "$2b$12$SYNTHETICxCAROLxHASHxNOTxREALxxxxxxxxxxxxxxxxxxxxxx",
            ),
        )
    }


def _seed_orders() -> dict[str, Order]:
    return {
        o.id: o
        for o in (
            Order("o-alice-1", "alice", "Widget", 2),
            Order("o-alice-2", "alice", "Gadget", 1),
            Order("o-bob-1", "bob", "Sprocket", 5),
            Order("o-carol-1", "carol", "Admin console licence", 1),
        )
    }


@dataclass
class ModeState:
    users: dict[str, LabUser] = field(default_factory=_seed_users)
    orders: dict[str, Order] = field(default_factory=_seed_orders)
    tokens: dict[str, str] = field(default_factory=dict)
    failed_logins: dict[str, deque[float]] = field(default_factory=lambda: defaultdict(deque))
    requests: int = 0
    by_path: dict[str, int] = field(default_factory=lambda: defaultdict(int))


class LabState:
    def __init__(self, password: str) -> None:
        self.password = password
        self.lock = threading.Lock()
        self.modes: dict[Mode, ModeState] = {"vuln": ModeState(), "fixed": ModeState()}

    def reset(self) -> None:
        with self.lock:
            self.modes = {"vuln": ModeState(), "fixed": ModeState()}


# --- schemas -------------------------------------------------------------------------------


class Credentials(BaseModel):
    username: str = Field(max_length=100)
    password: str = Field(max_length=200)


class ProfileUpdateVuln(BaseModel):
    """Vulnerable: binds every known attribute, including privileged ones."""

    display_name: str | None = None
    email: str | None = None
    role: str | None = None


class ProfileUpdateFixed(BaseModel):
    """Fixed: only user-editable fields; anything else is rejected."""

    model_config = ConfigDict(extra="forbid")
    display_name: str | None = Field(default=None, max_length=100)


class OrderCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    item: str = Field(min_length=1, max_length=100)
    quantity: int = Field(ge=1, le=1000)


def _public_user(u: LabUser, *, include_hash: bool) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": u.id,
        "username": u.username,
        "display_name": u.display_name,
        "email": u.email,
        "role": u.role,
    }
    if include_hash:
        data["password_hash"] = u.password_hash
    return data


def _order(o: Order) -> dict[str, Any]:
    return {"id": o.id, "owner": o.owner, "item": o.item, "quantity": o.quantity}


# --- routers -------------------------------------------------------------------------------

LOGIN_LIMIT = 5
LOGIN_WINDOW_SECONDS = 60.0


def make_router(mode: Mode, lab: LabState) -> APIRouter:
    router = APIRouter(prefix=f"/{mode}")
    vulnerable = mode == "vuln"

    def state() -> ModeState:
        return lab.modes[mode]

    def current_user(authorization: Annotated[str | None, Header()] = None) -> LabUser:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(401, "Missing bearer token")
        username = state().tokens.get(authorization[7:].strip())
        if username is None:
            raise HTTPException(401, "Invalid token")
        return state().users[username]

    user_dep = Annotated[LabUser, Depends(current_user)]

    @router.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "mode": mode}

    @router.post("/auth/login")
    def login(creds: Credentials) -> dict[str, str]:
        s = state()
        with lab.lock:
            if not vulnerable:
                window = s.failed_logins[creds.username]
                now = time.monotonic()
                while window and window[0] <= now - LOGIN_WINDOW_SECONDS:
                    window.popleft()
                if len(window) >= LOGIN_LIMIT:
                    raise HTTPException(429, "Too many attempts", headers={"Retry-After": "60"})
            user = s.users.get(creds.username)
            ok = user is not None and secrets.compare_digest(
                creds.password.encode(), lab.password.encode()
            )
            if not ok:
                if not vulnerable:
                    s.failed_logins[creds.username].append(time.monotonic())
                raise HTTPException(401, "Invalid credentials")
            token = secrets.token_urlsafe(24)
            s.tokens[token] = creds.username
        return {"access_token": token, "token_type": "bearer"}

    @router.get("/users/me")
    def get_me(user: user_dep) -> dict[str, Any]:
        return _public_user(user, include_hash=vulnerable)

    if vulnerable:

        @router.patch("/users/me")
        def update_me_vuln(body: ProfileUpdateVuln, user: user_dep) -> dict[str, Any]:
            for key, value in body.model_dump(exclude_unset=True).items():
                setattr(user, key, value)  # binds `role` too: mass assignment
            return _public_user(user, include_hash=True)

    else:

        @router.patch("/users/me")
        def update_me_fixed(body: ProfileUpdateFixed, user: user_dep) -> dict[str, Any]:
            if body.display_name is not None:
                user.display_name = body.display_name
            return _public_user(user, include_hash=False)

    @router.get("/orders")
    def list_orders(user: user_dep, limit: int = 50) -> list[dict[str, Any]]:
        mine = [o for o in state().orders.values() if o.owner == user.username]
        return [_order(o) for o in mine[: max(1, min(limit, 100))]]

    @router.post("/orders", status_code=201)
    def create_order(body: OrderCreate, user: user_dep) -> dict[str, Any]:
        order = Order(
            f"o-{user.username}-{secrets.token_hex(4)}", user.username, body.item, body.quantity
        )
        state().orders[order.id] = order
        return _order(order)

    @router.get("/orders/{order_id}")
    def get_order(order_id: str, user: user_dep) -> dict[str, Any]:
        order = state().orders.get(order_id)
        if order is None:
            raise HTTPException(404, "Order not found")
        if not vulnerable and order.owner != user.username and user.role != "admin":
            raise HTTPException(404, "Order not found")  # no existence oracle
        return _order(order)

    @router.get("/admin/users")
    def admin_list_users(user: user_dep) -> list[dict[str, Any]]:
        if not vulnerable and user.role != "admin":
            raise HTTPException(403, "Admin role required")
        return [_public_user(u, include_hash=False) for u in state().users.values()]

    return router


def create_app(password: str | None = None) -> FastAPI:
    lab = LabState(password if password is not None else lab_password_from_env())
    if len(lab.password) < MIN_PASSWORD_LENGTH:
        raise LabConfigError(f"lab password must be at least {MIN_PASSWORD_LENGTH} characters")

    app = FastAPI(title="APIShield Target Lab", version="1.0.0", docs_url=None, redoc_url=None)
    app.state.lab = lab

    @app.middleware("http")
    async def count_requests(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        first = request.url.path.split("/", 2)[1] if request.url.path.count("/") else ""
        if first in lab.modes:
            with lab.lock:
                lab.modes[first].requests += 1
                lab.modes[first].by_path[f"{request.method} {request.url.path}"] += 1
        return await call_next(request)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "target-lab"}

    @app.get("/lab/stats")
    def stats() -> dict[str, int]:
        return {mode: s.requests for mode, s in lab.modes.items()}

    @app.get("/lab/stats/paths")
    def stats_by_path() -> dict[str, dict[str, int]]:
        return {mode: dict(s.by_path) for mode, s in lab.modes.items()}

    @app.post("/lab/reset", status_code=204)
    def reset() -> Response:
        lab.reset()
        return Response(status_code=204)

    app.include_router(make_router("vuln", lab))
    app.include_router(make_router("fixed", lab))
    return app
