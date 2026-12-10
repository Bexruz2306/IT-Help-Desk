"""FastAPI ilovasi. So'rov quvuri (middleware):
  sessiya (B1–B3) -> foydalanuvchini yuklash (+impersonation) -> CSRF (T11) -> deny by default (C2) -> marshrut
React frontend /api/* ga murojaat qiladi; production'da frontend/dist ham shu serverdan beriladi."""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from .audit import Audit
from .auth_service import AuthService
from .authz.rbac import Rbac, is_public
from .config import Config, build_config
from .db import Database
from .errors import ApiError
from .mailer import Mailer
from .security.crypto import random_token, safe_equal
from .security.proxy import forwarded_client_ip, verify_netlify_signature
from .security.session import SessionStore
from .security.throttle import Throttle

log = logging.getLogger("helpdesk")
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
}

ALLOWED_ORIGINS = [
    "https://it-helpdesk-bexruz.netlify.app",
    "https://api.77-216-186-171.sslip.io",
]


@dataclass
class Ctx:
    cfg: Config
    db: Database
    audit: Audit
    sessions: SessionStore
    throttle: Throttle
    mailer: Mailer
    rbac: Rbac
    auth: AuthService
    deps: dict = field(default_factory=dict)


def get_csrf(session) -> str:
    t = session.get("csrf")
    if not t:
        t = random_token(32)
        session.set("csrf", t)
    return t


class SecurityMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, ctx: Ctx):
        super().__init__(app)
        self.ctx = ctx

    async def dispatch(self, request: Request, call_next):
        ctx = self.ctx
        path = request.url.path
        if not path.startswith("/api"):
            resp = await call_next(request)  # frontend statik fayllari
            resp.headers.update(SECURITY_HEADERS)
            return resp

        # CORS preflight (OPTIONS) so'rovlarini o'tkazib yuboramiz
        if request.method == "OPTIONS":
            return await call_next(request)

        # Netlify proksi rejimi: faqat Netlify orqali imzolangan so'rovlar kelganda ishlaydi
        secret = ctx.cfg.netlify_proxy_secret
        if secret and path != "/api/health" and request.headers.get("x-nf-sign"):
            if not verify_netlify_signature(request.headers.get("x-nf-sign"), secret):
                return JSONResponse(
                    {"error": "forbidden", "message": "Backendga faqat sayt orqali murojaat qilish mumkin."},
                    status_code=403,
                    headers=SECURITY_HEADERS,
                )
            ip = forwarded_client_ip(request.headers)
            if ip:
                request.scope["client"] = (ip, 0)

        sess = ctx.sessions.load(request)
        request.state.session = sess
        ctx.rbac.load_user(request)

        resp = self._csrf_check(request) or self._auth_check(request, path)
        if resp is None:
            resp = await call_next(request)
        ctx.sessions.commit(request.state.session, request, resp)
        resp.headers.update(SECURITY_HEADERS)
        resp.headers["Cache-Control"] = "no-store"
        return resp


    def _csrf_check(self, request: Request):
        """T11: Origin tekshiruvi + sinxronlashtiruvchi token (X-CSRF-Token sarlavhasi)."""
        if request.method not in UNSAFE:
            return None
        origin = request.headers.get("origin")
        allowed = {self.ctx.cfg.origin, *ALLOWED_ORIGINS}
        if origin and origin != "null" and origin not in allowed:
            return self._csrf_reject(request, "origin_mismatch", {"origin": origin})
        expected = request.state.session.get("csrf")
        sent = request.headers.get("x-csrf-token")
        if not expected or not sent or not safe_equal(sent, expected):
            return self._csrf_reject(request, "token_mismatch", {})
        return None

    def _csrf_reject(self, request, reason, details):
        self.ctx.audit.log(
            request, "csrf.rejected", "denied", details={"reason": reason, "path": request.url.path, **details}
        )
        return JSONResponse(
            {"error": "csrf", "message": "Xavfsizlik tokeni noto'g'ri yoki eskirgan (CSRF). Sahifani yangilang."},
            status_code=403,
        )

    def _auth_check(self, request: Request, path: str):
        """Deny by default: ommaviy ro'yxatda bo'lmagan har qanday /api yo'l — faqat autentifikatsiyadan o'tganlar uchun."""
        if is_public(path) or request.state.user:
            return None
        err = self.ctx.rbac.unauthenticated(request)
        return JSONResponse(err.body(), status_code=err.status)


def create_app(cfg: Config | None = None, db: Database | None = None, deps: dict | None = None) -> FastAPI:
    cfg = cfg or build_config()
    db = db or Database(cfg.db_file)
    audit = Audit(db)
    ctx = Ctx(
        cfg=cfg,
        db=db,
        audit=audit,
        sessions=SessionStore(db, cfg, audit),
        throttle=Throttle(db, cfg),
        mailer=(deps or {}).get("mailer") or Mailer(cfg),
        rbac=Rbac(db, audit, cfg),
        auth=AuthService(db, cfg, audit),
        deps=deps or {},
    )

    app = FastAPI(
        title="IT Help Desk API",
        version="2.0.0",
        docs_url="/api/docs" if cfg.env != "production" else None,
        openapi_url="/api/openapi.json" if cfg.env != "production" else None,
        redoc_url=None,
    )
    app.state.ctx = ctx

    @app.exception_handler(ApiError)
    async def api_error(request: Request, exc: ApiError):
        return JSONResponse(exc.body(), status_code=exc.status)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        fields = sorted({str(e["loc"][-1]) for e in exc.errors()})
        return JSONResponse(
            {"error": "validation", "message": "Ma'lumotlar noto'g'ri: " + ", ".join(fields), "fields": fields},
            status_code=400,
        )

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        log.exception("Ichki xatolik")
        audit.log(request, "app.error", "failure", details={"path": request.url.path, "message": str(exc)[:200]})
        return JSONResponse({"error": "server", "message": "Ichki xatolik yuz berdi."}, status_code=500)

    from .routers import account, admin, auth, google, tickets

    for mod in (auth, google, account, tickets, admin):
        app.include_router(mod.build(ctx), prefix="/api")

    # Middleware tartibi muhim: eng oxirida qo'shilgani eng tashqi (birinchi) qatlam bo'ladi
    app.add_middleware(SecurityMiddleware, ctx=ctx)
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=[
            "api.77-216-186-171.sslip.io",
            "*.api.77-216-186-171.sslip.io",
            "127.0.0.1",
            "localhost",
        ],
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=ALLOWED_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )


    # Production: React build (frontend/dist) shu serverdan beriladi — bitta origin, CORS kerak emas
    dist = Path(cfg.frontend_dist)
    if dist.is_dir():
        index = dist / "index.html"

        @app.get("/{full_path:path}", include_in_schema=False)
        async def spa(full_path: str):
            f = (dist / full_path).resolve()
            if full_path and f.is_file() and dist.resolve() in f.parents:
                return FileResponse(f)
            return FileResponse(index)

    @app.on_event("startup")
    async def _purge():
        async def loop():
            while True:
                await asyncio.sleep(300)
                ctx.sessions.purge_expired()  # B3: muddati o'tgan sessiyalarni tozalash

        if cfg.env != "test":
            asyncio.get_event_loop().create_task(loop())

    return app
