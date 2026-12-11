-- 教材用の架空データのみ。実在の人物・口座・認証情報ではありません。
-- パスワードは「salt:password」の SHA-256 で保存しています（教材用の簡略化。本番では Argon2id / bcrypt 等の専用方式を使ってください）。

CREATE TABLE lab_accounts (
    account_id      integer PRIMARY KEY,
    login_id        text UNIQUE NOT NULL,
    password_salt   text NOT NULL,
    password_sha256 text NOT NULL,
    display_name    text NOT NULL,
    name_kana       text NOT NULL,
    email           text NOT NULL,
    phone           text NOT NULL,
    bank_name       text NOT NULL,
    branch_name     text NOT NULL,
    account_number  text NOT NULL,
    money_balance   integer NOT NULL DEFAULT 0,
    updated_at      timestamptz NOT NULL DEFAULT now()
);

INSERT INTO lab_accounts
    (account_id, login_id, password_salt, password_sha256, display_name, name_kana, email, phone,
     bank_name, branch_name, account_number, money_balance)
VALUES
    (1, 'taro', 'lab-salt-01', encode(sha256(convert_to('lab-salt-01:demo-pass-taro', 'UTF8')), 'hex'),
     '山田 太郎', 'ヤマダ タロウ', 'taro.yamada@example.invalid', '090-0000-0011',
     'サンプル銀行', 'サンプル区支店', '0000011', 12800),
    (2, 'hanako', 'lab-salt-02', encode(sha256(convert_to('lab-salt-02:demo-pass-hanako', 'UTF8')), 'hex'),
     '佐藤 花子', 'サトウ ハナコ', 'hanako.sato@example.invalid', '090-0000-0022',
     'サンプル銀行', '東京都サンプル区中央支店', '0000022', 5400),
    (3, 'ichiro', 'lab-salt-03', encode(sha256(convert_to('lab-salt-03:demo-pass-ichiro', 'UTF8')), 'hex'),
     '鈴木 一郎', 'スズキ イチロウ', 'ichiro.suzuki@example.invalid', '090-0000-0033',
     'サンプル信用金庫', '東京都サンプル区北支店', '0000033', 300);

-- サーバー側のセッションストア。トークンそのものは保存せず SHA-256 だけを持つ。
CREATE TABLE lab_sessions (
    session_id   bigserial PRIMARY KEY,
    token_hash   text UNIQUE NOT NULL,
    account_id   integer NOT NULL REFERENCES lab_accounts(account_id),
    device_id    text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    revoked_at   timestamptz
);

-- セキュリティ上の出来事（重要操作・セッション異常）を残すための表。
-- 氏名・メールアドレス・口座番号・トークンなどの値そのものは書かない前提の列だけを持つ。
CREATE TABLE security_events (
    event_id    bigserial PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    account_id  integer,
    session_id  bigint,
    event_type  text NOT NULL,
    target      text NOT NULL,
    decision    text NOT NULL
);

CREATE TABLE lab_campaigns (
    campaign_id integer PRIMARY KEY,
    title       text NOT NULL,
    period      text NOT NULL
);

INSERT INTO lab_campaigns (campaign_id, title, period) VALUES
    (1, 'サンプルポイント交換 レート優遇', '2026-12-01〜2026-12-31'),
    (2, 'サンプル区 地域応援キャンペーン', '2026-12-10〜2027-01-10');

-- アプリ接続ロール（スーパーユーザーではない）。
CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_app;

GRANT SELECT ON lab_campaigns TO lab_app;
GRANT SELECT ON lab_accounts TO lab_app;
GRANT UPDATE (email, bank_name, branch_name, account_number, updated_at) ON lab_accounts TO lab_app;
GRANT SELECT, INSERT ON lab_sessions TO lab_app;
GRANT UPDATE (last_seen_at, expires_at, revoked_at) ON lab_sessions TO lab_app;
GRANT USAGE ON SEQUENCE lab_sessions_session_id_seq TO lab_app;
GRANT INSERT ON security_events TO lab_app;
GRANT USAGE ON SEQUENCE security_events_event_id_seq TO lab_app;
