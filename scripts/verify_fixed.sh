#!/usr/bin/env bash
# solution（4層の修正済み構成）を層ごとに独立に検証する。どの層の修正を1つ戻しても失敗する。
# solution の実装に合わせた完全一致の検証（エラー本文・decision の文字列・staff_id・マスク形式まで照合）なので、
# 自分で書いた別の修正に当てると、目的を満たしていても文字列の違いだけで失敗することがある（README 参照）。
# 127.0.0.1 上の自分のラボにだけ実行すること。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21940}"
CONSOLE_PORT="${LAB_CONSOLE_PORT:-21941}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_logdesk -v ON_ERROR_STOP=1 -t -A -c "$1"
}

COMPOSE_PROJECT="$(docker compose config --format json | python3 -c 'import sys,json; print(json.load(sys.stdin)["name"])')"
# 起動中のサービスのコンテナ ID（Compose のラベルで絞り込む）
cid_of() {
  docker container ls -q --no-trunc --filter "status=running" \
    --filter "label=com.docker.compose.project=${COMPOSE_PROJECT}" --filter "label=com.docker.compose.service=$1"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-logdesk-lab" and d.get("variant")=="hardened-solution" and d.get("users_seeded")==3 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  if [[ -z "$(cid_of gateway)" ]]; then
    echo "ERROR: the gateway (nginx) container is not running. Check its config with: docker compose logs gateway" >&2
    echo "       (e.g. a proxy_pass to 'console' makes nginx fail to start, because gateway is not on the console's internal network)" >&2
  else
    echo "ERROR: jusnity-logdesk-lab (hardened-solution) did not become ready on ${BASE_URL} (another service on this port, or app/db failed: docker compose logs)" >&2
  fi
  exit 1
fi

PROBE_PASS="Probe-Verify-${RANDOM}${RANDOM}-x"
start_log_id="$(psql_q "SELECT coalesce(max(log_id), 0) FROM request_logs;")"
start_audit_id="$(psql_q "SELECT coalesce(max(audit_id), 0) FROM console_access_audit;")"
if ! [[ "$start_log_id" =~ ^[0-9]+$ && "$start_audit_id" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read baseline counters from db (log_id='${start_log_id}', audit_id='${start_audit_id}')" >&2
  exit 1
fi

echo "=== [1] Layer 1 (log content): passwords never reach logs, login IDs are masked, events are still recorded ==="
post_login() {
  # $1: content-type, $2: body, $3: output file -> prints HTTP status
  curl -s -o "$3" -w '%{http_code}' -m 5 -H "Content-Type: $1" --data-binary "$2" "${BASE_URL}/api/login"
}
c1="$(post_login application/json '{"login_id": "taro.yamada@example.invalid", "password": "Demo-Taro-Pass-11"}' "$TMP_DIR/l1.json")"
c2="$(post_login application/json "{\"login_id\": \"taro.yamada@example.invalid\", \"password\": \"${PROBE_PASS}\"}" "$TMP_DIR/l2.json")"
c3="$(post_login application/json '{"login_id": "090-0000-0022", "password": "Demo-Hanako-Pass-22"}' "$TMP_DIR/l3.json")"
c4="$(post_login application/x-www-form-urlencoded "login_id=090-0000-0033&password=${PROBE_PASS}" "$TMP_DIR/l4.json")"
# パスワードを ID 欄に打ち間違えた入力（数字を多く含む／@ の後ろが本物のドメインの形でない）も、ID の一部として残さない
c5="$(post_login application/json "{\"login_id\": \"${PROBE_PASS}-20261211\", \"password\": \"x\"}" "$TMP_DIR/l5.json")"
c6="$(post_login application/json "{\"login_id\": \"taro@${PROBE_PASS}\", \"password\": \"x\"}" "$TMP_DIR/l6.json")"
if [[ "$c1" != "200" || "$c2" != "401" || "$c3" != "200" || "$c4" != "400" || "$c5" != "401" || "$c6" != "401" ]]; then
  echo "FAIL: login API status mismatch (expected 200/401/200/400/401/401, got ${c1}/${c2}/${c3}/${c4}/${c5}/${c6})" >&2
  exit 1
fi
python3 - "$TMP_DIR/l1.json" "$TMP_DIR/l2.json" "$TMP_DIR/l3.json" <<'PY'
import json, pathlib, sys
r1, r2, r3 = (json.loads(pathlib.Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:4])
if r1 != {"result": "ok", "display_name": "山田 太郎"} or r3 != {"result": "ok", "display_name": "佐藤 花子"}:
    sys.exit(f"FAIL: normal login responses changed: {r1} / {r3}")
if r2 != {"detail": "invalid_credentials"}:
    sys.exit(f"FAIL: wrong-password response changed: {r2}")
PY

psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT method, path, status_code, request_body FROM request_logs WHERE log_id > ${start_log_id} ORDER BY log_id) t;" > "$TMP_DIR/new_logs.json"
docker compose exec -T db pg_dump -U postgres --data-only lab_logdesk > "$TMP_DIR/db_dump.sql"
docker compose exec -T db pg_dump -U postgres --data-only -t request_logs lab_logdesk > "$TMP_DIR/request_logs_dump.sql"
docker compose logs --no-color > "$TMP_DIR/compose.log" 2>&1
python3 - "$TMP_DIR/new_logs.json" "$TMP_DIR/db_dump.sql" "$TMP_DIR/request_logs_dump.sql" "$TMP_DIR/compose.log" "$PROBE_PASS" <<'PY'
import json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
db_dump = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
log_dump = pathlib.Path(sys.argv[3]).read_text(encoding="utf-8")
compose_log = pathlib.Path(sys.argv[4]).read_text(encoding="utf-8", errors="replace")
probe = sys.argv[5]

if "COPY public.request_logs" not in log_dump or "COPY public.lab_users" not in db_dump:
    sys.exit("FAIL: pg_dump output does not look like a data dump of lab_logdesk")

expected = [
    ("POST", "/api/login", 200, {"login_id": "t***@example.invalid", "password": "[REDACTED]"}),
    ("POST", "/api/login", 401, {"login_id": "t***@example.invalid", "password": "[REDACTED]"}),
    ("POST", "/api/login", 200, {"login_id": "***-****-0022", "password": "[REDACTED]"}),
    ("POST", "/api/login", 400, {"body": "[UNPARSEABLE_REDACTED]"}),
    ("POST", "/api/login", 401, {"login_id": "***", "password": "[REDACTED]"}),
    ("POST", "/api/login", 401, {"login_id": "***", "password": "[REDACTED]"}),
]
actual = []
for r in rows:
    try:
        body = json.loads(r["request_body"])
    except ValueError:
        sys.exit(f"FAIL: request_body is not the sanitized JSON form: {r['request_body']!r}")
    actual.append((r["method"], r["path"], r["status_code"], body))
if actual != expected:
    sys.exit(f"FAIL: new request_logs rows mismatch\nexpected: {expected}\nactual:   {actual}")

passwords = ["Demo-Taro-Pass-11", "Demo-Hanako-Pass-2", "Demo-Ichiro-Pass-33", "Demo-Taro-Pass-l1", probe]
for pw in passwords:
    if pw in db_dump:
        sys.exit(f"FAIL: password value {pw!r} is stored somewhere in the database")
    if pw in compose_log:
        sys.exit(f"FAIL: password value {pw!r} appears in container logs")
for ident in ("taro.yamada@", "hanako.sato@", "ichiro.suzuki@", "090-0000-00"):
    if ident in log_dump:
        sys.exit(f"FAIL: unmasked login id {ident!r} remains in request_logs")
print("PASS [1]: 6 login events recorded with masked IDs and [REDACTED] passwords; no password in DB dump / container logs; seed rows sanitized.")
PY

echo "=== [2] Layer 2 (console authz): deny by default; only active log_reader can view / export ==="
total_rows="$(psql_q "SELECT count(*) FROM request_logs;")"
docker compose exec -T console python3 - > "$TMP_DIR/console_probe.json" <<'PY'
import json, urllib.error, urllib.request
BASE = "http://127.0.0.1:8000"
cases = [
    ("none_logs", "/console/logs", None),
    ("invalid_export", "/console/logs/export", "Bearer invalid_token_xyz"),
    ("support_logs", "/console/logs", "Bearer tok_ops_support"),
    ("support_export", "/console/logs/export", "Bearer tok_ops_support"),
    ("former_export", "/console/logs/export", "Bearer tok_ops_former"),
    ("reader_logs", "/console/logs?limit=3", "Bearer tok_ops_reader"),
    ("reader_export", "/console/logs/export", "Bearer tok_ops_reader"),
]
out = {}
for name, path, auth in cases:
    req = urllib.request.Request(BASE + path)
    if auth:
        req.add_header("Authorization", auth)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            status, headers, body = r.status, r.headers, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status, headers, body = e.code, e.headers, e.read().decode("utf-8", "replace")
    out[name] = {
        "status": status,
        "cache_control": headers.get("Cache-Control", ""),
        "www_authenticate": headers.get("WWW-Authenticate", ""),
        "body": body,
    }
print(json.dumps(out, ensure_ascii=False))
PY
python3 - "$TMP_DIR/console_probe.json" "$total_rows" <<'PY'
import json, pathlib, sys
res = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
total = int(sys.argv[2])
cols = {"log_id", "logged_at", "method", "path", "status_code", "client_ip", "request_body", "user_agent"}

def fail(msg):
    sys.exit(f"FAIL: {msg}")

for name, want_status, want_body in (
    ("none_logs", 401, {"detail": "authentication_required"}),
    ("invalid_export", 401, {"detail": "authentication_required"}),
    ("support_logs", 403, {"detail": "forbidden"}),
    ("support_export", 403, {"detail": "forbidden"}),
    ("former_export", 403, {"detail": "forbidden"}),
):
    r = res[name]
    if r["status"] != want_status:
        fail(f"{name}: expected {want_status}, got {r['status']}")
    if json.loads(r["body"]) != want_body:
        fail(f"{name}: unexpected body {r['body'][:200]!r}")
    if "/api/login" in r["body"] or "request_body" in r["body"]:
        fail(f"{name}: denied response contains log data")
    if "no-store" not in r["cache_control"]:
        fail(f"{name}: missing Cache-Control: no-store")
for name in ("none_logs", "invalid_export"):
    if not res[name]["www_authenticate"].startswith("Bearer"):
        fail(f"{name}: missing WWW-Authenticate: Bearer")

rl = res["reader_logs"]
if rl["status"] != 200 or "no-store" not in rl["cache_control"]:
    fail(f"reader_logs: status={rl['status']} cache={rl['cache_control']!r}")
d = json.loads(rl["body"])
ids = [x["log_id"] for x in d["items"]]
if d["count"] != 3 or len(d["items"]) != 3 or ids != sorted(ids, reverse=True) or any(set(x) != cols for x in d["items"]):
    fail(f"reader_logs: unexpected payload shape count={d.get('count')} ids={ids}")

re_ = res["reader_export"]
if re_["status"] != 200 or "no-store" not in re_["cache_control"]:
    fail(f"reader_export: status={re_['status']} cache={re_['cache_control']!r}")
lines = [json.loads(x) for x in re_["body"].splitlines() if x.strip()]
if len(lines) != total or not any(x["path"] == "/api/login" for x in lines):
    fail(f"reader_export: expected {total} rows, got {len(lines)}")
print(f"PASS [2]: unauthenticated/invalid -> 401, support/deactivated -> 403, active log_reader -> 200 (3 rows view, {total} rows export).")
PY

echo "=== [3] Layer 3 (exposure): console unreachable from the public gateway, host ports, and the user-facing app ==="
# 表記揺れのうち %エンコード・クエリ付きは、main の公開の入口では実際に内部ログ閲覧画面まで届くもの
for path in "/console/ready" "/console/logs" "/console/logs/export" "/%63onsole/logs" "/console/%6cogs/export" "/console/logs?limit=1" "/x/../console/logs" "/console"; do
  code="$(curl -s --path-as-is -o "$TMP_DIR/gw.txt" -w '%{http_code}' -m 5 -H 'Authorization: Bearer tok_ops_reader' "${BASE_URL}${path}")"
  if [[ "$code" != "404" ]]; then
    echo "FAIL: expected 404 from public gateway for ${path}, got ${code}" >&2
    exit 1
  fi
  if grep -qE 'jusnity-logdesk-console-lab|/api/login|request_body' "$TMP_DIR/gw.txt"; then
    echo "FAIL: public gateway response for ${path} contains console data" >&2
    exit 1
  fi
done
gw_ready="$(curl -fsS -m 3 "${BASE_URL}/ready")"
if ! printf '%s' "$gw_ready" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-logdesk-lab" else 1)'; then
  echo "FAIL: public gateway no longer serves the user-facing app" >&2
  exit 1
fi

# 主判定は下の docker inspect（console にホスト公開ポートが無いこと）。ここでは旧直通ポートで console が応答しないことだけを見る
# （別のソフトがこのポートを使っていても、console の応答でなければ合格）
curl -s -m 3 -o "$TMP_DIR/direct.txt" "http://127.0.0.1:${CONSOLE_PORT}/console/logs/export" 2>/dev/null || true
if grep -qE 'jusnity-logdesk-console-lab|/api/login|request_body' "$TMP_DIR/direct.txt" 2>/dev/null; then
  echo "FAIL: the internal console still answers on the former direct port ${CONSOLE_PORT}" >&2
  exit 1
fi

api_cid="$(cid_of app)"
console_cid="$(cid_of console)"
db_cid="$(cid_of db)"
gw_cid="$(cid_of gateway)"
python3 - "$api_cid" "$console_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys
api_cid, console_cid, db_cid, gw_cid, port = sys.argv[1:6]
for label, cid in (("app", api_cid), ("console", console_cid), ("db", db_cid), ("gateway", gw_cid)):
    if not cid:
        sys.exit(f"FAIL: {label} container is not running")
def ports(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)) or {}
for label, cid in (("app", api_cid), ("console", console_cid), ("db", db_cid)):
    if any(v for v in ports(cid).values()):
        sys.exit(f"FAIL: {label} has published host ports: {ports(cid)}")
gp = ports(gw_cid)
published = {k: v for k, v in gp.items() if v}
b = published.get("8080/tcp") or []
if set(published) != {"8080/tcp"} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not strictly 127.0.0.1:{port}: {gp}")

def nets(cid):
    return set((json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", cid], text=True)) or {}).keys())
console_nets = nets(console_cid)
if not console_nets:
    sys.exit("FAIL: console is not attached to any network")
for n in sorted(console_nets):
    internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", n], text=True).strip()
    if internal != "true":
        sys.exit(f"FAIL: console network {n!r} is not internal (internal={internal})")
for label, cid in (("gateway", gw_cid), ("app", api_cid)):
    shared = console_nets & nets(cid)
    if shared:
        sys.exit(f"FAIL: {label} shares a network with the console: {sorted(shared)}")
PY

# gateway: exec works and reaches app, but cannot reach console (separate internal network)
gw_app="$(docker compose exec -T gateway wget -q -T 3 -O - http://app:8000/ready)"
if [[ "$gw_app" != *'"service":"jusnity-logdesk-lab"'* ]]; then
  echo "FAIL: sanity check failed: gateway could not reach app (${gw_app})" >&2
  exit 1
fi
gw_console_rc=0
gw_console="$(docker compose exec -T gateway wget -q -T 3 -O - http://console:8000/console/ready 2>&1)" || gw_console_rc=$?
if [[ "$gw_console_rc" -eq 0 || "$gw_console" == *"jusnity-logdesk-console-lab"* ]]; then
  echo "FAIL: gateway container can reach the internal console (rc=${gw_console_rc})" >&2
  exit 1
fi

# user-facing app: exec works, but console is unreachable from it as well
app_probe="$(docker compose exec -T app python3 -c '
import urllib.request
print("EXEC_OK")
try:
    urllib.request.urlopen("http://console:8000/console/ready", timeout=3).read()
    print("REACHABLE")
except Exception as e:
    print("BLOCKED:" + type(e).__name__)
')"
if [[ "$app_probe" != *"EXEC_OK"* || "$app_probe" != *"BLOCKED:"* || "$app_probe" == *"REACHABLE"* ]]; then
  echo "FAIL: app container probe did not show console as unreachable: ${app_probe}" >&2
  exit 1
fi

# DB 経由の横移動：app からは lab_console の資格情報で DB に入れない（pg_hba で接続元を限定）。
# lab_app 自身も、照合に使わない列（address_area）は読めない（列単位の権限）
db_probe="$(docker compose exec -T app python3 -c '
import psycopg
def try_sql(url, sql):
    try:
        with psycopg.connect(url, connect_timeout=3) as c:
            c.execute(sql).fetchall()
        return "OK"
    except psycopg.Error as e:
        return "pg_hba_reject" if "pg_hba.conf rejects" in str(e) else "ERR:" + str(e.sqlstate)
print("as_console=" + try_sql("postgresql://lab_console:demo_console_pass_change_me@db:5432/lab_logdesk", "SELECT count(*) FROM request_logs"))
print("as_app_login_cols=" + try_sql("postgresql://lab_app:demo_app_pass_change_me@db:5432/lab_logdesk", "SELECT login_email, salt, password_sha256 FROM lab_users"))
print("as_app_address=" + try_sql("postgresql://lab_app:demo_app_pass_change_me@db:5432/lab_logdesk", "SELECT address_area FROM lab_users"))
')"
if [[ "$db_probe" != *"as_console=pg_hba_reject"* || "$db_probe" != *"as_app_login_cols=OK"* || "$db_probe" != *"as_app_address=ERR:42501"* ]]; then
  echo "FAIL: DB-level isolation / least-privilege check failed: $(printf '%s' "$db_probe" | tr '\n' ' ')" >&2
  exit 1
fi

# console itself is alive on the internal network (normal path for operators)
console_ready="$(docker compose exec -T console python3 -c 'import urllib.request as u; print(u.urlopen("http://127.0.0.1:8000/console/ready", timeout=3).read().decode())')"
if [[ "$console_ready" != *'"service":"jusnity-logdesk-console-lab"'* || "$console_ready" != *'"variant":"hardened-solution"'* || "$console_ready" == *"log_rows"* ]]; then
  echo "FAIL: console is not healthy on the internal network: ${console_ready}" >&2
  exit 1
fi

for svc in app console; do
  uid="$(docker compose exec -T "$svc" python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
  if [[ -z "$uid" || "$uid" == "0" ]]; then
    echo "FAIL: ${svc} PID 1 runs as root (uid=${uid})" >&2
    exit 1
  fi
done
echo "PASS [3]: /console/* -> 404 on the public gateway, port ${CONSOLE_PORT} closed, only 127.0.0.1:${PORT} published, console on internal-only networks isolated from gateway and app (HTTP and DB), non-root processes."

echo "=== [4] Layer 4 (audit & monitoring): every console access recorded 1-to-1, bulk export flagged, no secrets in audit ==="
psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_staff_id, action, decision, returned_rows, bulk_alert FROM console_access_audit WHERE audit_id > ${start_audit_id} ORDER BY audit_id) t;" > "$TMP_DIR/new_audit.json"
docker compose exec -T db pg_dump -U postgres --data-only -t console_access_audit lab_logdesk > "$TMP_DIR/audit_dump.sql"
docker compose logs --no-color console > "$TMP_DIR/console.log" 2>&1
docker compose exec -T console python3 - > "$TMP_DIR/tamper.json" <<'PY'
import json, os, psycopg
out = {}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for name, sql in (("delete_audit", "DELETE FROM console_access_audit"), ("update_audit", "UPDATE console_access_audit SET decision = 'allowed'")):
        try:
            conn.execute(sql)
            out[name] = "succeeded"
        except psycopg.Error as e:
            out[name] = e.sqlstate
print(json.dumps(out))
PY
python3 - "$TMP_DIR/new_audit.json" "$TMP_DIR/audit_dump.sql" "$TMP_DIR/console.log" "$TMP_DIR/tamper.json" "$total_rows" "$PROBE_PASS" <<'PY'
import json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
dump = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
console_log = pathlib.Path(sys.argv[3]).read_text(encoding="utf-8", errors="replace")
tamper = json.loads(pathlib.Path(sys.argv[4]).read_text(encoding="utf-8"))
total = int(sys.argv[5])
probe = sys.argv[6]

expected = [
    (None, "view_logs", "denied_unauthenticated", 0, False),
    (None, "export_logs", "denied_unauthenticated", 0, False),
    (2, "view_logs", "denied_forbidden", 0, False),
    (2, "export_logs", "denied_forbidden", 0, False),
    (3, "export_logs", "denied_inactive", 0, False),
    (1, "view_logs", "allowed", 3, False),
    (1, "export_logs", "allowed", total, True),
]
actual = [(r["actor_staff_id"], r["action"], r["decision"], r["returned_rows"], r["bulk_alert"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: console_access_audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
if "COPY public.console_access_audit" not in dump:
    sys.exit("FAIL: audit dump missing")
for secret in ("tok_", "invalid_token_xyz", probe, "Demo-", "@example.invalid", "090-0000-00", "/api/login"):
    if secret in dump:
        sys.exit(f"FAIL: sensitive value {secret!r} leaked into console_access_audit")
if f"BULK_LOG_ACCESS_ALERT staff_id=1 action=export_logs rows={total}" not in console_log:
    sys.exit("FAIL: bulk export alert was not emitted to the console service log")
if tamper != {"delete_audit": "42501", "update_audit": "42501"}:
    sys.exit(f"FAIL: console DB role can tamper with the audit trail: {tamper}")
print(f"PASS [4]: all {len(actual)} console requests matched 1-to-1 in console_access_audit, bulk export ({total} rows) alerted, audit is append-only and secret-free.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
