"""利用者の確認：固定のデモトークン、模擬 SSO の初回ログイン、セッション。"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time

from fastapi import Depends, Header, HTTPException

from store import connect

TEAMS = ("team-blue", "team-green")
USERNAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}@example\.invalid")
DEMO_TOKENS = {
    "member-a@example.invalid": os.environ["LAB_MEMBER_A_TOKEN"],
    "member-b@example.invalid": os.environ["LAB_MEMBER_B_TOKEN"],
    "operator@example.invalid": os.environ["LAB_OPERATOR_TOKEN"],
}
IDP_KEY = os.environ["LAB_IDP_KEY"]
_secrets = [*DEMO_TOKENS.values(), IDP_KEY]
if not all(_secrets) or len(set(_secrets)) != len(_secrets):
    raise RuntimeError("the demo tokens and LAB_IDP_KEY must be set to different, non-empty values")


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def read_assertion(assertion: str) -> dict:
    """模擬 IdP の署名（HMAC-SHA256）と期限を確かめて、利用者の情報を返す。"""
    body, _, signature = assertion.partition(".")
    expected = hmac.new(IDP_KEY.encode(), body.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected.encode(), signature.encode()):
        raise HTTPException(401, "invalid_assertion")
    try:
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        username, team, expires = claims["sub"], claims["team"], int(claims["exp"])
    except (ValueError, KeyError, TypeError):
        raise HTTPException(401, "invalid_assertion") from None
    if expires < time.time() or not isinstance(username, str) or not USERNAME.fullmatch(username) or team not in TEAMS:
        raise HTTPException(401, "invalid_assertion")
    return {"username": username, "team": team}


def create_user(conn, username, team, role, active):
    conn.execute(
        "INSERT INTO users (username, team, role, active) VALUES (%s, %s, %s, %s) ON CONFLICT (username) DO NOTHING",
        (username, team, role, active),
    )


def sso_login(assertion: str) -> dict:
    claims = read_assertion(assertion)
    with connect() as conn:
        user = conn.execute("SELECT * FROM users WHERE username = %s", (claims["username"],)).fetchone()
        if user is None:
            # SSO で初めて来た利用者は、ここで登録する
            create_user(conn, claims["username"], claims["team"], "member", True)
            user = conn.execute("SELECT * FROM users WHERE username = %s", (claims["username"],)).fetchone()
    if not user["active"]:
        raise HTTPException(403, "account_inactive")
    token = secrets.token_urlsafe(32)
    with connect() as conn:
        conn.execute(
            "INSERT INTO sessions (token_hash, username, expires_at) VALUES (%s, %s, now() + interval '1 hour')",
            (_hash(token), user["username"]),
        )
    return {"token": token, "username": user["username"], "team": user["team"]}


def current_user(authorization: str | None = Header(default=None)) -> dict:
    scheme, _, token = (authorization or "").partition(" ")
    if scheme != "Bearer" or not token:
        raise HTTPException(401, "authentication_required")
    username = None
    for name, demo_token in DEMO_TOKENS.items():
        if hmac.compare_digest(demo_token.encode(), token.encode()):
            username = name
    with connect() as conn:
        if username is None:
            session = conn.execute(
                "SELECT username FROM sessions WHERE token_hash = %s AND expires_at > now()", (_hash(token),)
            ).fetchone()
            if session is None:
                raise HTTPException(401, "authentication_required")
            username = session["username"]
        user = conn.execute("SELECT * FROM users WHERE username = %s", (username,)).fetchone()
    if not user["active"]:
        raise HTTPException(403, "account_inactive")
    return user


def operator(user: dict = Depends(current_user)) -> dict:
    if user["role"] != "operator":
        raise HTTPException(403, "operator_only")
    return user
