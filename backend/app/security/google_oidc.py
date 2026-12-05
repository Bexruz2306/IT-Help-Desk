"""A4–A6: Google OAuth 2.0 / OpenID Connect — Authorization Code + PKCE (o'z kodimizda).

 2-qadam  create_auth_request(): state, nonce, code_verifier; brauzer Google'ga yo'naltiriladi
 5-qadam  callback'da state sessiyadagi qiymat bilan solishtiriladi (routers/google.py)
 6-qadam  exchange_code(): code + code_verifier token endpointiga yuboriladi
 8-qadam  verify_id_token(): imzo (JWKS, RS256), iss, aud, azp, exp, iat, nonce, email_verified
"""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlencode

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .crypto import b64url_decode, random_token, safe_equal, sha256_b64url

AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
JWKS_URI = "https://www.googleapis.com/oauth2/v3/certs"
ISSUERS = {"https://accounts.google.com", "accounts.google.com"}
CLOCK_SKEW = 60


class IdTokenError(Exception):
    def __init__(self, reason: str):
        super().__init__(f"id_token rad etildi: {reason}")
        self.reason = reason


class OAuthError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def create_pkce_pair() -> dict:
    """PKCE (RFC 7636): verifier = 43 belgili tasodifiy qator, challenge = BASE64URL(SHA256(verifier))."""
    verifier = random_token(32)
    return {"verifier": verifier, "challenge": sha256_b64url(verifier), "method": "S256"}


def create_auth_request(client_id: str, redirect_uri: str) -> dict:
    state = random_token(32)  # CSRF'ga qarshi (A6)
    nonce = random_token(32)  # id_token replay'ga qarshi
    pkce = create_pkce_pair()
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "nonce": nonce,
        "code_challenge": pkce["challenge"],
        "code_challenge_method": pkce["method"],
        "prompt": "select_account",
    }
    return {"url": f"{AUTH_ENDPOINT}?{urlencode(params)}", "state": state, "nonce": nonce, "code_verifier": pkce["verifier"]}


async def exchange_code(*, code: str, code_verifier: str, client_id: str, client_secret: str, redirect_uri: str) -> dict:
    """Authorization code'ni tokenlarga almashtirish (server -> Google, client_secret faqat serverda)."""
    async with httpx.AsyncClient(timeout=10) as client:
        res = await client.post(
            TOKEN_ENDPOINT,
            data={
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": code_verifier,
                "client_id": client_id,
                "client_secret": client_secret,
                "redirect_uri": redirect_uri,
            },
            headers={"accept": "application/json"},
        )
    try:
        body = res.json()
    except ValueError:
        body = {}
    if res.status_code != 200 or "id_token" not in body:
        raise OAuthError(body.get("error") or f"http_{res.status_code}")
    return body


class JwksClient:
    """Google ochiq kalitlari (JWKS) keshi. Noma'lum kid kelsa (kalit rotatsiyasi) qayta yuklanadi."""

    def __init__(self, uri: str = JWKS_URI, min_refresh_s: int = 60):
        self.uri = uri
        self.keys: dict[str, dict] = {}
        self.expires_at = 0.0
        self.last_fetch = 0.0
        self.min_refresh_s = min_refresh_s

    async def _refresh(self) -> None:
        self.last_fetch = time.time()
        async with httpx.AsyncClient(timeout=10) as client:
            res = await client.get(self.uri)
        res.raise_for_status()
        self.keys = {k["kid"]: k for k in res.json()["keys"]}
        m = re.search(r"max-age=(\d+)", res.headers.get("cache-control", ""))
        self.expires_at = time.time() + (int(m.group(1)) if m else 3600)

    async def get_key(self, kid: str) -> dict | None:
        if time.time() > self.expires_at:
            await self._refresh()
        if kid not in self.keys and time.time() - self.last_fetch > self.min_refresh_s:
            await self._refresh()
        return self.keys.get(kid)


def _decode_segment(seg: str) -> dict:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", seg):
        raise IdTokenError("malformed")
    try:
        return json.loads(b64url_decode(seg))
    except ValueError:
        raise IdTokenError("malformed") from None


def _rsa_public_key(jwk: dict) -> rsa.RSAPublicKey:
    n = int.from_bytes(b64url_decode(jwk["n"]), "big")
    e = int.from_bytes(b64url_decode(jwk["e"]), "big")
    return rsa.RSAPublicNumbers(e, n).public_key()


async def verify_id_token(id_token, *, client_id: str, nonce: str, jwks, now: float | None = None) -> dict:
    """id_token'ni to'liq tekshirish. Har qanday shart bajarilmasa IdTokenError."""
    if not isinstance(id_token, str):
        raise IdTokenError("missing")
    parts = id_token.split(".")
    if len(parts) != 3:
        raise IdTokenError("malformed")
    h, p, s = parts
    header = _decode_segment(h)

    # Algoritm qat'iy belgilangan: "none", HS256 va boshqalar rad etiladi (alg confusion'ga qarshi)
    if header.get("alg") != "RS256":
        raise IdTokenError("alg_not_allowed")
    if not isinstance(header.get("kid"), str):
        raise IdTokenError("kid_missing")

    # 1) Imzo — Google JWKS dagi ochiq kalit bilan
    jwk = await jwks.get_key(header["kid"])
    if not jwk or jwk.get("kty") != "RSA":
        raise IdTokenError("unknown_kid")
    try:
        _rsa_public_key(jwk).verify(b64url_decode(s), f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256())
    except (InvalidSignature, ValueError):
        raise IdTokenError("bad_signature") from None

    c = _decode_segment(p)
    now_s = int(time.time() if now is None else now)

    # 2) iss — token Google tomonidan berilgan
    if c.get("iss") not in ISSUERS:
        raise IdTokenError("bad_iss")
    # 3) aud — token aynan bizning ilova uchun
    aud = c.get("aud")
    auds = aud if isinstance(aud, list) else [aud]
    if client_id not in auds:
        raise IdTokenError("bad_aud")
    if (len(auds) > 1 or "azp" in c) and c.get("azp") != client_id:
        raise IdTokenError("bad_azp")
    # 4) exp / iat
    if not isinstance(c.get("exp"), (int, float)) or c["exp"] + CLOCK_SKEW < now_s:
        raise IdTokenError("expired")
    if not isinstance(c.get("iat"), (int, float)) or c["iat"] - CLOCK_SKEW > now_s:
        raise IdTokenError("iat_in_future")
    # 5) nonce — aynan shu login so'rovi uchun (replay'ga qarshi)
    if not nonce or not safe_equal(str(c.get("nonce", "")), nonce):
        raise IdTokenError("bad_nonce")
    # 6) email_verified — tasdiqlanmagan email bilan kirish/bog'lash taqiqlanadi (A7)
    if c.get("email_verified") not in (True, "true"):
        raise IdTokenError("email_not_verified")
    if not isinstance(c.get("sub"), str) or not c["sub"]:
        raise IdTokenError("sub_missing")
    if not isinstance(c.get("email"), str) or "@" not in c["email"]:
        raise IdTokenError("email_missing")

    return {"sub": c["sub"], "email": c["email"].lower(), "name": c.get("name") or c["email"], "hd": c.get("hd")}
