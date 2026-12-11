"""利用者向けのデモアプリ（教材用・架空データのみ）。

公開の入口（ゲートウェイ）の裏で動き、ログイン API を提供する。
受け取ったリクエストは request_logs テーブルに記録され、内部ログ閲覧画面（console.py）から読まれる。
"""
import hashlib
import hmac
import json
import os
import re
from typing import Optional

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-logdesk-lab"
VARIANT = "hardened-solution"

app = FastAPI(title="Demo Match App (lab)", docs_url=None, redoc_url=None, openapi_url=None)


def get_conn() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def client_ip(request: Request) -> str:
    return request.headers.get("x-real-ip") or (request.client.host if request.client else "")


# 形式に合うときだけ一部を残す。パスワードを ID 欄に打ち間違えた場合などは "***" だけにする。
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})")
PHONE_RE = re.compile(r"0\d{1,4}-?\d{1,4}-?(\d{4})")


def mask_login_id(login_id: str) -> str:
    """ログイン ID は誰の操作かを追える程度に残し、全体は書かない。"""
    login_id = login_id.strip()
    m = EMAIL_RE.fullmatch(login_id)
    if m and len(login_id) <= 254:
        return login_id[:1] + "***@" + m.group(1)
    m = PHONE_RE.fullmatch(login_id)
    if m and len(re.sub(r"\D", "", login_id)) in (10, 11):
        return "***-****-" + m.group(1)
    return "***"


def sanitize_body(raw_body: str) -> str:
    """ログに書く本文を作る。許可した項目だけを残し、パスワードは値を書かない（OWASP Logging Cheat Sheet）。"""
    if not raw_body:
        return ""
    try:
        payload = json.loads(raw_body)
    except ValueError:
        payload = None
    if not isinstance(payload, dict):
        return json.dumps({"body": "[UNPARSEABLE_REDACTED]"}, ensure_ascii=False)
    safe = {}
    if "login_id" in payload:
        safe["login_id"] = mask_login_id(str(payload.get("login_id", "")))
    if "password" in payload:
        safe["password"] = "[REDACTED]"
    dropped = len([k for k in payload if k not in ("login_id", "password")])
    if dropped:
        safe["dropped_fields"] = dropped
    return json.dumps(safe, ensure_ascii=False)


def write_request_log(conn: psycopg.Connection, request: Request, status_code: int, raw_body: str) -> None:
    # 修正版：本文はそのまま書かず、マスク・除外した形だけを記録する。イベント（パス・ステータス）自体は残す。
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO request_logs (method, path, status_code, client_ip, request_body, user_agent)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (
                request.method,
                request.url.path,
                status_code,
                client_ip(request),
                sanitize_body(raw_body),
                request.headers.get("user-agent", "")[:200],
            ),
        )
    conn.commit()


def find_user(conn: psycopg.Connection, login_id: str) -> Optional[dict]:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT user_id, display_name, salt, password_sha256
            FROM lab_users
            WHERE login_email = %s OR login_phone = %s
            """,
            (login_id, login_id),
        )
        return cur.fetchone()


def password_matches(user: dict, password: str) -> bool:
    digest = hashlib.sha256((user["salt"] + password).encode("utf-8")).hexdigest()
    return hmac.compare_digest(digest, user["password_sha256"])


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_users")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "users_seeded": cnt}


@app.get("/", response_class=HTMLResponse)
def index():
    return (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>Demo Match App (lab)</title></head>"
        "<body><h1>Demo Match App（教材用）</h1>"
        "<p>架空データだけで動く学習用アプリです。ログインは POST /api/login に JSON で送ります。</p>"
        "</body></html>"
    )


@app.post("/api/login")
async def login(request: Request):
    raw_body = (await request.body()).decode("utf-8", "replace")
    try:
        payload = json.loads(raw_body)
    except ValueError:
        payload = None

    login_id = str(payload.get("login_id", "")) if isinstance(payload, dict) else ""
    password = str(payload.get("password", "")) if isinstance(payload, dict) else ""

    with get_conn() as conn:
        if not login_id or not password:
            write_request_log(conn, request, 400, raw_body)
            return JSONResponse(status_code=400, content={"detail": "invalid_request"})

        user = find_user(conn, login_id)
        ok = user is not None and password_matches(user, password)
        write_request_log(conn, request, 200 if ok else 401, raw_body)

    if not ok:
        return JSONResponse(status_code=401, content={"detail": "invalid_credentials"})
    return {"result": "ok", "display_name": user["display_name"]}
