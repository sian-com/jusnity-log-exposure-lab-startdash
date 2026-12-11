-- 教材用の架空データのみ。実在の人物・企業・サービスとは関係ありません。
-- アプリ用ロール（lab_app）と内部ログ閲覧画面用ロール（lab_console）は、どちらもスーパーユーザーではありません。

CREATE ROLE lab_app LOGIN PASSWORD 'demo_app_pass_change_me';
CREATE ROLE lab_console LOGIN PASSWORD 'demo_console_pass_change_me';

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_app, lab_console;

-- 利用者（パスワードはソルト付き SHA-256 で保存。平文は保存しない）
CREATE TABLE lab_users (
    user_id         INTEGER PRIMARY KEY,
    display_name    TEXT NOT NULL,
    login_email     TEXT NOT NULL UNIQUE,
    login_phone     TEXT NOT NULL UNIQUE,
    address_area    TEXT NOT NULL,
    salt            TEXT NOT NULL,
    password_sha256 TEXT NOT NULL
);

INSERT INTO lab_users (user_id, display_name, login_email, login_phone, address_area, salt, password_sha256) VALUES
    (1, '山田 太郎', 'taro.yamada@example.invalid',   '090-0000-0011', '東京都サンプル区', 'demo-salt-01', encode(sha256(convert_to('demo-salt-01' || 'Demo-Taro-Pass-11', 'UTF8')), 'hex')),
    (2, '佐藤 花子', 'hanako.sato@example.invalid',   '090-0000-0022', '東京都サンプル区', 'demo-salt-02', encode(sha256(convert_to('demo-salt-02' || 'Demo-Hanako-Pass-22', 'UTF8')), 'hex')),
    (3, '鈴木 一郎', 'ichiro.suzuki@example.invalid', '090-0000-0033', '東京都サンプル区', 'demo-salt-03', encode(sha256(convert_to('demo-salt-03' || 'Demo-Ichiro-Pass-33', 'UTF8')), 'hex'));

-- アプリのリクエストログ（内部ログ閲覧画面が読む）
CREATE TABLE request_logs (
    log_id       BIGSERIAL PRIMARY KEY,
    logged_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    method       TEXT NOT NULL,
    path         TEXT NOT NULL,
    status_code  INTEGER NOT NULL,
    client_ip    TEXT NOT NULL,
    request_body TEXT NOT NULL DEFAULT '',
    user_agent   TEXT NOT NULL DEFAULT ''
);

-- 演習開始前から溜まっているログ（架空。IP は文書用アドレス 198.51.100.0/24）
-- 修正版：パスワードは [REDACTED] に置き換え、ログイン ID はマスクして保存する（過去分も同じ形に洗い替え済み）。
INSERT INTO request_logs (logged_at, method, path, status_code, client_ip, request_body, user_agent) VALUES
    ('2026-03-25 09:12:03+09', 'POST', '/api/login', 200, '198.51.100.10', '{"login_id": "t***@example.invalid", "password": "[REDACTED]"}', 'lab-mobile/1.0 (demo)'),
    ('2026-03-27 21:40:51+09', 'POST', '/api/login', 401, '198.51.100.11', '{"login_id": "***-****-0022", "password": "[REDACTED]"}', 'lab-mobile/1.0 (demo)'),
    ('2026-03-27 21:41:09+09', 'POST', '/api/login', 200, '198.51.100.11', '{"login_id": "***-****-0022", "password": "[REDACTED]"}', 'lab-mobile/1.0 (demo)'),
    ('2026-03-30 12:05:44+09', 'POST', '/api/login', 200, '198.51.100.12', '{"login_id": "i***@example.invalid", "password": "[REDACTED]"}', 'lab-web/1.0 (demo)'),
    ('2026-03-31 08:30:00+09', 'GET',  '/api/notices', 200, '198.51.100.12', '', 'lab-web/1.0 (demo)'),
    ('2026-04-01 07:58:16+09', 'POST', '/api/login', 401, '198.51.100.10', '{"login_id": "t***@example.invalid", "password": "[REDACTED]"}', 'lab-mobile/1.0 (demo)');

-- 内部ログ閲覧画面の運用担当者（トークンは SHA-256 で保存）
--   tok_ops_reader  : ログ閲覧の担当（log_reader）
--   tok_ops_support : 問い合わせ対応の担当（support。ログ閲覧の権限は不要）
--   tok_ops_former  : 異動済みで無効化すべきアカウント（is_active = FALSE）
CREATE TABLE console_staff (
    staff_id         INTEGER PRIMARY KEY,
    staff_name       TEXT NOT NULL,
    staff_role       TEXT NOT NULL,
    is_active        BOOLEAN NOT NULL,
    api_token_sha256 TEXT NOT NULL UNIQUE
);

INSERT INTO console_staff (staff_id, staff_name, staff_role, is_active, api_token_sha256) VALUES
    (1, '田中 次郎', 'log_reader', TRUE,  encode(sha256(convert_to('tok_ops_reader', 'UTF8')), 'hex')),
    (2, '小林 三郎', 'support',    TRUE,  encode(sha256(convert_to('tok_ops_support', 'UTF8')), 'hex')),
    (3, '加藤 四郎', 'log_reader', FALSE, encode(sha256(convert_to('tok_ops_former', 'UTF8')), 'hex'));

-- 内部ログ閲覧画面の操作記録（誰が・何を・何件取り出したか）
CREATE TABLE console_access_audit (
    audit_id       BIGSERIAL PRIMARY KEY,
    accessed_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_staff_id INTEGER,
    action         TEXT NOT NULL,
    decision       TEXT NOT NULL,
    returned_rows  INTEGER NOT NULL DEFAULT 0,
    bulk_alert     BOOLEAN NOT NULL DEFAULT FALSE
);

-- アプリ：利用者の照合とリクエストログの書き込みだけ（照合に使わない住所などの列は読めない）
GRANT SELECT (user_id, display_name, login_email, login_phone, salt, password_sha256) ON lab_users TO lab_app;
GRANT INSERT ON request_logs TO lab_app;
GRANT USAGE ON SEQUENCE request_logs_log_id_seq TO lab_app;

-- 内部ログ閲覧画面：ログと担当者の参照、操作記録の追加だけ
-- 操作記録の UPDATE / DELETE は与えない（追記のみ。この権限は main と同じ）。
GRANT SELECT ON request_logs TO lab_console;
GRANT SELECT ON console_staff TO lab_console;
GRANT INSERT ON console_access_audit TO lab_console;
GRANT USAGE ON SEQUENCE console_access_audit_audit_id_seq TO lab_console;
