"""内部ログ閲覧画面（教材用・架空データのみ）。

運用担当者がアプリのリクエストログ（request_logs）を確認・一括出力するための社内向け画面。
修正版：
  - 既定で拒否し、console_staff のトークン・役割（log_reader）・有効フラグを確認してから応答する。
  - 許可・拒否のすべてを console_access_audit に記録し、一定件数以上の取り出しには bulk_alert を立てる。
  - 公開の入口や利用者向けアプリからは届かない内部ネットワークに置く（docker-compose.yml）。
"""
import hashlib
import json
import logging
import os
from datetime import date, datetime
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, Query
from fastapi.responses import Response
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-logdesk-console-lab"
VARIANT = "hardened-solution"
LOG_COLUMNS = "log_id, logged_at, method, path, status_code, client_ip, request_body, user_agent"
ALLOWED_ROLE = "log_reader"
BULK_ALERT_ROWS = int(os.environ.get("BULK_ALERT_ROWS", "5"))
NO_STORE = {"Cache-Control": "no-store"}

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("lab_console")
app = FastAPI(title="Internal Log Console (lab)", docs_url=None, redoc_url=None, openapi_url=None)


def get_conn() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def json_default(obj):
    if isinstance(obj, (date, datetime)):
        return obj.isoformat()
    raise TypeError(f"Not serializable: {type(obj)}")


def json_response(status_code: int, data, headers: Optional[dict] = None) -> Response:
    return Response(
        content=json.dumps(data, ensure_ascii=False, default=json_default),
        status_code=status_code,
        media_type="application/json",
        headers={**NO_STORE, **(headers or {})},
    )


def lookup_staff(conn: psycopg.Connection, authorization: Optional[str]) -> Optional[dict]:
    """Authorization: Bearer <token> から運用担当者を引く。トークンは SHA-256 で照合する。"""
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


def record_audit(
    conn: psycopg.Connection,
    actor_staff_id: Optional[int],
    action: str,
    decision: str,
    returned_rows: int,
) -> None:
    """操作記録。ログ本文・トークン・パスワードは書かない。"""
    bulk_alert = returned_rows >= BULK_ALERT_ROWS
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO console_access_audit (actor_staff_id, action, decision, returned_rows, bulk_alert)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (actor_staff_id, action, decision, returned_rows, bulk_alert),
        )
    conn.commit()
    if bulk_alert:
        logger.warning("BULK_LOG_ACCESS_ALERT staff_id=%s action=%s rows=%s", actor_staff_id, action, returned_rows)


def authorize(conn: psycopg.Connection, authorization: Optional[str], action: str) -> tuple[Optional[dict], Optional[Response]]:
    """既定で拒否。有効な log_reader だけを通し、拒否も操作記録に残す。"""
    staff = lookup_staff(conn, authorization)
    if staff is None:
        record_audit(conn, None, action, "denied_unauthenticated", 0)
        return None, json_response(401, {"detail": "authentication_required"}, {"WWW-Authenticate": "Bearer"})
    if not staff["is_active"]:
        record_audit(conn, staff["staff_id"], action, "denied_inactive", 0)
        return None, json_response(403, {"detail": "forbidden"})
    if staff["staff_role"] != ALLOWED_ROLE:
        record_audit(conn, staff["staff_id"], action, "denied_forbidden", 0)
        return None, json_response(403, {"detail": "forbidden"})
    return staff, None


@app.get("/console/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM request_logs")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "log_rows": cnt}


@app.get("/console/logs")
def list_logs(
    limit: int = Query(default=20, ge=1, le=100),
    authorization: Optional[str] = Header(default=None),
):
    with get_conn() as conn:
        staff, denied = authorize(conn, authorization, "view_logs")
        if denied is not None:
            return denied
        with conn.cursor() as cur:
            cur.execute(f"SELECT {LOG_COLUMNS} FROM request_logs ORDER BY log_id DESC LIMIT %s", (limit,))
            rows = cur.fetchall()
        record_audit(conn, staff["staff_id"], "view_logs", "allowed", len(rows))
    return json_response(200, {"count": len(rows), "items": rows})


@app.get("/console/logs/export")
def export_logs(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        staff, denied = authorize(conn, authorization, "export_logs")
        if denied is not None:
            return denied
        with conn.cursor() as cur:
            cur.execute(f"SELECT {LOG_COLUMNS} FROM request_logs ORDER BY log_id")
            rows = cur.fetchall()
        record_audit(conn, staff["staff_id"], "export_logs", "allowed", len(rows))
    body = "".join(json.dumps(r, ensure_ascii=False, default=json_default) + "\n" for r in rows)
    return Response(content=body, media_type="application/x-ndjson", headers=NO_STORE)
