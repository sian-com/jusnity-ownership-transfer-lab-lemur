"""架空の証明書台帳（教材用の最小の実装）。"""
import secrets

from fastapi import Depends, FastAPI, HTTPException
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field

from audit import record_key_read
from directory import APPROVED_DIRECTORIES, fetch_directory
from identity import TEAMS, current_user, operator, sso_login
from store import connect

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
CERT_COLUMNS = "id, name, creator, owner_team"  # 鍵は GET /api/certificates/{id}/key だけで返す
MAX_ID = 2**31 - 1


class Assertion(BaseModel):
    assertion: str = Field(max_length=4000)


class NewCertificate(BaseModel):
    name: str = Field(min_length=1, max_length=200)


class NewOwner(BaseModel):
    team: str


class NewAuthority(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    directory_url: str = Field(min_length=1, max_length=500)


class AuthorityChange(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    directory_url: str | None = Field(default=None, min_length=1, max_length=500)


@app.get("/ready")
def ready():
    with connect() as conn:
        conn.execute("SELECT 1 FROM certificates LIMIT 1")
    return {"service": "jusnity-cert-ledger-lab", "component": "portal", "seed": "cert-ledger-v1"}


# ---- 利用者 ----
@app.post("/api/sso/callback")
def sso_callback(body: Assertion):
    return sso_login(body.assertion)


@app.get("/api/me")
def me(user: dict = Depends(current_user)):
    return {"username": user["username"], "team": user["team"], "role": user["role"]}


@app.get("/api/users")
def list_users(_: dict = Depends(operator)):
    with connect() as conn:
        return {"users": conn.execute("SELECT username, team, role, active FROM users ORDER BY created_at, username").fetchall()}


def set_active(username: str, active: bool) -> dict:
    with connect() as conn:
        row = conn.execute(
            "UPDATE users SET active = %s WHERE username = %s RETURNING username, team, role, active", (active, username)
        ).fetchone()
    if row is None:
        raise HTTPException(404, "not_found")
    return row


@app.post("/api/users/{username}/activate")
def activate(username: str, _: dict = Depends(operator)):
    return set_active(username, True)


@app.post("/api/users/{username}/deactivate")
def deactivate(username: str, _: dict = Depends(operator)):
    return set_active(username, False)


# ---- 証明書 ----
def find_certificate(conn, cert_id: int, lock: bool = False) -> dict:
    row = None
    if 0 < cert_id <= MAX_ID:
        row = conn.execute("SELECT * FROM certificates WHERE id = %s" + (" FOR UPDATE" if lock else ""), (cert_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "not_found")
    return row


@app.get("/api/certificates")
def list_certificates(user: dict = Depends(current_user)):
    with connect() as conn:
        rows = conn.execute(
            f"SELECT {CERT_COLUMNS} FROM certificates WHERE owner_team = %s OR creator = %s ORDER BY id",
            (user["team"], user["username"]),
        ).fetchall()
    return {"certificates": rows}


@app.post("/api/certificates", status_code=201)
def create_certificate(body: NewCertificate, user: dict = Depends(current_user)):
    if user["role"] != "member":
        raise HTTPException(403, "member_only")
    with connect() as conn:
        return conn.execute(
            f"INSERT INTO certificates (name, creator, owner_team, key_material) VALUES (%s, %s, %s, %s) RETURNING {CERT_COLUMNS}",
            (body.name, user["username"], user["team"], "demo-key-material-" + secrets.token_hex(16)),
        ).fetchone()


@app.put("/api/certificates/{cert_id}/owner")
def transfer_certificate(cert_id: int, body: NewOwner, user: dict = Depends(current_user)):
    """所有チームを移す。できるのは、今の所有チームの人と運用者。"""
    if body.team not in TEAMS:
        raise HTTPException(422, "unknown_team")
    with connect() as conn:
        cert = find_certificate(conn, cert_id, lock=True)
        if user["team"] != cert["owner_team"] and user["role"] != "operator":
            raise HTTPException(403, "not_allowed")
        return conn.execute(
            f"UPDATE certificates SET owner_team = %s WHERE id = %s RETURNING {CERT_COLUMNS}", (body.team, cert_id)
        ).fetchone()


@app.get("/api/certificates/{cert_id}/key")
def read_key(cert_id: int, user: dict = Depends(current_user)):
    with connect() as conn:
        cert = find_certificate(conn, cert_id)
        # 作成者はそのまま通し、それ以外の人は所有チームを確かめる
        if user["username"] != cert["creator"]:
            if user["team"] != cert["owner_team"]:
                raise HTTPException(403, "not_allowed")
        record_key_read(conn, user, cert, "allowed")
    return {"id": cert["id"], "key_material": cert["key_material"]}


# ---- 発行元 ----
@app.get("/api/directories")
def list_directories(_: dict = Depends(current_user)):
    return {"directories": APPROVED_DIRECTORIES}


@app.get("/api/authorities")
def list_authorities(user: dict = Depends(current_user)):
    with connect() as conn:
        return {"authorities": conn.execute("SELECT * FROM authorities WHERE owner_team = %s ORDER BY id", (user["team"],)).fetchall()}


@app.post("/api/authorities", status_code=201)
def create_authority(body: NewAuthority, user: dict = Depends(current_user)):
    if user["role"] != "member":
        raise HTTPException(403, "member_only")
    document = fetch_directory(body.directory_url)
    with connect() as conn:
        return conn.execute(
            "INSERT INTO authorities (name, owner_team, directory_url, directory) VALUES (%s, %s, %s, %s) RETURNING *",
            (body.name, user["team"], body.directory_url, Jsonb(document)),
        ).fetchone()


@app.put("/api/authorities/{authority_id}")
def update_authority(authority_id: int, body: AuthorityChange, user: dict = Depends(current_user)):
    with connect() as conn:
        row = None
        if 0 < authority_id <= MAX_ID:
            row = conn.execute(
                "SELECT * FROM authorities WHERE id = %s AND owner_team = %s FOR UPDATE", (authority_id, user["team"])
            ).fetchone()
        if row is None:
            raise HTTPException(404, "not_found")
        name, url, document = body.name or row["name"], row["directory_url"], row["directory"]
        if body.directory_url is not None:
            url, document = body.directory_url, fetch_directory(body.directory_url)
        return conn.execute(
            "UPDATE authorities SET name = %s, directory_url = %s, directory = %s WHERE id = %s RETURNING *",
            (name, url, Jsonb(document), authority_id),
        ).fetchone()


# ---- 監査の記録 ----
@app.get("/api/audit")
def list_audit(cert_id: int, _: dict = Depends(operator)):
    with connect() as conn:
        rows = conn.execute(
            "SELECT id, at, actor, action, cert_id, result, creator, current_owner FROM audit_log WHERE cert_id = %s ORDER BY id",
            (cert_id,),
        ).fetchall()
    return {"entries": rows}
