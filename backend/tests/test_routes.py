"""C2 — "deny by default": har bir /api marshrut yo ommaviy ro'yxatda, yo require_permission bilan
himoyalangan bo'lishi shart. Yangi marshrut himoyasiz qo'shilsa, bu test yiqiladi."""
from __future__ import annotations

import re

from fastapi.routing import APIRoute

from app.authz.rbac import is_public


def guarded(route: APIRoute) -> bool:
    def walk(dep):
        if getattr(dep.call, "__authz__", None):
            return True
        return any(walk(d) for d in dep.dependencies)

    return walk(route.dependant)


class R:
    def __init__(self, path, route):
        self.path, self.methods, self.dependant = path, route.methods, route.dependant


def collect(routes, prefix=""):
    """Ulangan routerlarni ham ochib, barcha APIRoute larni to'liq yo'li bilan yig'adi."""
    out = []
    for r in routes:
        if isinstance(r, APIRoute):
            out.append(R(prefix + r.path, r))
        elif hasattr(r, "original_router"):  # FastAPI >= 0.16x: include_router lazy o'rami
            ic = getattr(r, "include_context", None)
            p = getattr(ic, "prefix", None) or (ic.get("prefix") if isinstance(ic, dict) else "") or ""
            out += collect(r.original_router.routes, prefix + p)
    return out


def api_routes(env):
    return [r for r in collect(env.app.routes) if r.path.startswith("/api")]


def test_marshrutlar_topildi(env):
    assert len(api_routes(env)) > 35


def test_har_bir_himoyalangan_marshrutda_authz_bor(env):
    unguarded = [(sorted(r.methods), r.path) for r in api_routes(env) if not is_public(r.path) and not guarded(r)]
    assert unguarded == []


def test_autentifikatsiyasiz_401(env):
    c = env.client()
    for r in api_routes(env):
        if "GET" in r.methods and not is_public(r.path):
            path = re.sub(r"\{[^}]+\}", "1", r.path)
            assert c.get(path).status_code == 401, r.path


def test_nomalum_api_yol_401(env):
    assert env.client().get("/api/maxfiy-yol").status_code == 401
