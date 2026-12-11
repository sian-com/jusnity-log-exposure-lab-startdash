"""内部ログ閲覧画面（教材用・架空データのみ）。

運用担当者がアプリのリクエストログ（request_logs）を確認・一括出力するための社内向け画面。
運用担当者の台帳（console_staff）と操作記録の表（console_access_audit）は用意されているが、
この版ではどの画面からも使われていない（教材用の脆弱な実装）。
"""
import hashlib
import json
import os
from datetime import date, datetime
from typing import Optional

import psycopg
from fastapi import FastAPI, Query
from fastapi.responses import Response
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-logdesk-console-lab"
VARIANT = "vulnerable-main"
LOG_COLUMNS = "log_id, logged_at, method, path, status_code, client_ip, request_body, user_agent"

app = FastAPI(title="Internal Log Console (lab)", docs_url=None, redoc_url=None, openapi_url=None)


def get_conn() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def json_default(obj):
    if isinstance(obj, (date, datetime)):
        return obj.isoformat()
    raise TypeError(f"Not serializable: {type(obj)}")


def lookup_staff(conn: psycopg.Connection, authorization: Optional[str]) -> Optional[dict]:
    """Authorization: Bearer <token> から運用担当者を引く（この版ではどこからも呼ばれていない）。"""
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with conn.cursor() as cur:
        cur.execute(
            "SELECT staff_id, staff_name, staff_role, is_active FROM console_staff WHERE api_token_sha256 = %s",
            (token_hash,),
        )
        return cur.fetchone()


@app.get("/console/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM request_logs")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "log_rows": cnt}


@app.get("/console/logs")
def list_logs(limit: int = Query(default=20, ge=1, le=100)):
    # 認証・権限確認・操作記録のいずれも無い
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(f"SELECT {LOG_COLUMNS} FROM request_logs ORDER BY log_id DESC LIMIT %s", (limit,))
        rows = cur.fetchall()
    body = json.dumps({"count": len(rows), "items": rows}, ensure_ascii=False, default=json_default)
    return Response(content=body, media_type="application/json")


@app.get("/console/logs/export")
def export_logs():
    # 全件を NDJSON で一括出力する。誰が何件持ち出したかは残らない
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(f"SELECT {LOG_COLUMNS} FROM request_logs ORDER BY log_id")
        rows = cur.fetchall()
    body = "".join(json.dumps(r, ensure_ascii=False, default=json_default) + "\n" for r in rows)
    return Response(content=body, media_type="application/x-ndjson")
