"""教材用ポイント口座ポータル（架空データ・ローカル演習専用）。

solution ブランチは、main の「キャッシュ設定の誤りで画面と接続情報が入れ替わる」構成に対し、
応答ヘッダー（no-store）・重要操作の再認証・セッションの端末照合と記録を加えた修正版。
（ゲートウェイ側のキャッシュ設定の修正は gateway/nginx.conf）
"""

import hashlib
import hmac
import os
import re
import secrets
from html import escape

import psycopg
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-session-portal-lab"
VARIANT = "hardened-solution"

SESSION_COOKIE = "lab_session"
DEVICE_COOKIE = "lab_device"
SESSION_MAX_AGE = 1800
DEVICE_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")

# [層2] ログイン後の個人ページ・個人 API・ログイン応答は、どのキャッシュにも保存させない。
PERSONAL_CACHE_CONTROL = "no-store"
PUBLIC_CACHE_CONTROL = "public, max-age=30"

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def password_ok(account: dict, password) -> bool:
    if not isinstance(password, str) or not password:
        return False
    calc = hashlib.sha256(f"{account['password_salt']}:{password}".encode("utf-8")).hexdigest()
    return hmac.compare_digest(calc.encode("ascii"), account["password_sha256"].encode("ascii"))


def personal_headers(resp):
    resp.headers["Cache-Control"] = PERSONAL_CACHE_CONTROL
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Vary"] = "Cookie"
    return resp


def record_event(conn, account_id, session_id, event_type: str, target: str, decision: str):
    """[層4] security_events に記録する。氏名・メール・口座番号・トークン・端末IDの値は書かない。"""
    conn.execute(
        "INSERT INTO security_events (account_id, session_id, event_type, target, decision)"
        " VALUES (%s, %s, %s, %s, %s)",
        (account_id, session_id, event_type, target, decision),
    )


def device_mismatch(row: dict, request: Request) -> bool:
    presented = request.cookies.get(DEVICE_COOKIE, "")
    if not DEVICE_RE.fullmatch(presented):
        return True
    return not hmac.compare_digest(presented.encode("ascii"), row["device_id"].encode("ascii"))


def renew_session_cookie(resp, token: str):
    # アクセスのたびに有効期限を延ばすため、同じトークンの Cookie を再発行する
    resp.set_cookie(SESSION_COOKIE, token, max_age=SESSION_MAX_AGE, httponly=True, samesite="lax", path="/")
    return resp


def load_account(conn, account_id: int) -> dict | None:
    return conn.execute(
        "SELECT account_id, login_id, password_salt, password_sha256, display_name, name_kana, email, phone,"
        " bank_name, branch_name, account_number, money_balance FROM lab_accounts WHERE account_id = %s",
        (account_id,),
    ).fetchone()


ANOMALY = "anomaly"


def load_session(conn, request: Request):
    """Cookie のトークンからセッションを引く。

    戻り値は (session_row, token)、(None, None)（未ログイン）、(ANOMALY, None)（端末の食い違いで無効化）。
    """
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None, None
    row = conn.execute(
        "SELECT session_id, account_id, device_id FROM lab_sessions"
        " WHERE token_hash = %s AND revoked_at IS NULL AND expires_at > now()",
        (token_hash(token),),
    ).fetchone()
    if not row:
        return None, None
    # [層4] ログイン時に記録した端末IDと、今回のリクエストの端末IDを照合する。
    # 食い違ったら、そのセッションを無効化して記録する（別の端末に Cookie が渡った疑い）。
    if device_mismatch(row, request):
        conn.execute("UPDATE lab_sessions SET revoked_at = now() WHERE session_id = %s", (row["session_id"],))
        record_event(conn, row["account_id"], row["session_id"], "session_device_mismatch", "session", "denied_revoked")
        return ANOMALY, None
    conn.execute(
        "UPDATE lab_sessions SET last_seen_at = now(), expires_at = now() + interval '30 minutes'"
        " WHERE session_id = %s",
        (row["session_id"],),
    )
    return row, token


def public_profile(acc: dict) -> dict:
    return {
        "account_id": acc["account_id"],
        "display_name": acc["display_name"],
        "name_kana": acc["name_kana"],
        "email": acc["email"],
        "phone": acc["phone"],
        "bank": {
            "bank_name": acc["bank_name"],
            "branch_name": acc["branch_name"],
            "account_number": acc["account_number"],
        },
        "money_balance": acc["money_balance"],
    }


def unauthenticated_json():
    return personal_headers(JSONResponse({"detail": "authentication_required"}, status_code=401))


def anomaly_json():
    resp = JSONResponse({"detail": "session_anomaly_detected"}, status_code=401)
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return personal_headers(resp)


def require_reauth(conn, sess: dict, current_password, target: str) -> bool:
    """[層3] 重要操作の前に、本人のパスワードで再確認する。拒否はここで記録する。
    許可の記録は、変更の UPDATE と同じトランザクションの中で UPDATE の後に書く（apply_sensitive_change）。"""
    account = load_account(conn, sess["account_id"])
    if not account or not password_ok(account, current_password):
        record_event(conn, sess["account_id"], sess["session_id"], "sensitive_change", target, "denied_reauth")
        return False
    return True


def apply_sensitive_change(conn, sess: dict, target: str, sql: str, params: tuple):
    """[層3・層4] 変更と「許可」の記録を1つのトランザクションにまとめる（どちらかだけが残らない）。"""
    with conn.transaction():
        conn.execute(sql, params)
        record_event(conn, sess["account_id"], sess["session_id"], "sensitive_change", target, "allowed")


def reauth_required_json():
    return personal_headers(JSONResponse({"detail": "reauthentication_required"}, status_code=403))


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    """[層2] 入力検証エラー（422）にも no-store を付け、送られた値（input・ctx）は応答に含めない。"""
    errors = [{"loc": [str(x) for x in e.get("loc", ())], "msg": e.get("msg", ""), "type": e.get("type", "")}
              for e in exc.errors()]
    return personal_headers(JSONResponse({"detail": errors}, status_code=422))


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_accounts").fetchone()["n"]
    resp = JSONResponse({"service": SERVICE_ID, "variant": VARIANT, "accounts_seeded": n})
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/", response_class=HTMLResponse)
def top():
    html = (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>Lab Point Portal</title></head><body>"
        "<h1>Lab Point Portal（教材用・架空）</h1>"
        "<p><a href='/campaigns'>キャンペーン一覧</a> ／ <a href='/mypage'>マイページ</a></p>"
        "</body></html>"
    )
    resp = HTMLResponse(html)
    resp.headers["Cache-Control"] = PUBLIC_CACHE_CONTROL
    return resp


@app.get("/campaigns")
def campaigns():
    with db() as conn:
        rows = conn.execute("SELECT campaign_id, title, period FROM lab_campaigns ORDER BY campaign_id").fetchall()
    resp = JSONResponse({"items": rows})
    resp.headers["Cache-Control"] = PUBLIC_CACHE_CONTROL
    return resp


class LoginIn(BaseModel):
    login_id: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


@app.post("/auth/login")
def login(body: LoginIn, request: Request):
    with db() as conn:
        acc = conn.execute(
            "SELECT account_id, password_salt, password_sha256, display_name FROM lab_accounts WHERE login_id = %s",
            (body.login_id,),
        ).fetchone()
        if not acc or not password_ok(acc, body.password):
            return personal_headers(JSONResponse({"detail": "invalid_credentials"}, status_code=401))
        device = request.cookies.get(DEVICE_COOKIE, "")
        if not DEVICE_RE.fullmatch(device):
            device = secrets.token_urlsafe(18)
        token = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO lab_sessions (token_hash, account_id, device_id, expires_at)"
            " VALUES (%s, %s, %s, now() + interval '30 minutes')",
            (token_hash(token), acc["account_id"], device),
        )
    resp = JSONResponse({"ok": True, "display_name": acc["display_name"]})
    resp.set_cookie(DEVICE_COOKIE, device, max_age=31536000, httponly=True, samesite="lax", path="/")
    renew_session_cookie(resp, token)
    return personal_headers(resp)


@app.post("/auth/logout")
def logout(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        with db() as conn:
            conn.execute("UPDATE lab_sessions SET revoked_at = now() WHERE token_hash = %s", (token_hash(token),))
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return personal_headers(resp)


@app.get("/mypage", response_class=HTMLResponse)
def mypage(request: Request):
    with db() as conn:
        sess, token = load_session(conn, request)
        if sess == ANOMALY:
            resp = HTMLResponse("<p>セッションの異常を検知したため、ログアウトしました。</p>", status_code=401)
            resp.delete_cookie(SESSION_COOKIE, path="/")
            return personal_headers(resp)
        if not sess:
            return personal_headers(HTMLResponse("<p>ログインしてください。</p>", status_code=401))
        acc = load_account(conn, sess["account_id"])
    p = public_profile(acc)
    rows = [
        ("氏名", p["display_name"]),
        ("カナ", p["name_kana"]),
        ("メールアドレス", p["email"]),
        ("電話番号", p["phone"]),
        ("振込先口座", f"{p['bank']['bank_name']} {p['bank']['branch_name']} 普通 {p['bank']['account_number']}"),
        ("残高", f"{p['money_balance']} pt"),
    ]
    body = "".join(f"<tr><th>{escape(k)}</th><td>{escape(str(v))}</td></tr>" for k, v in rows)
    html = (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>マイページ</title></head><body>"
        f"<h1>マイページ</h1><table id='profile' data-account-id='{p['account_id']}'>{body}</table>"
        "</body></html>"
    )
    resp = HTMLResponse(html)
    renew_session_cookie(resp, token)
    return personal_headers(resp)


@app.get("/api/me")
def api_me(request: Request):
    with db() as conn:
        sess, token = load_session(conn, request)
        if sess == ANOMALY:
            return anomaly_json()
        if not sess:
            return unauthenticated_json()
        acc = load_account(conn, sess["account_id"])
    resp = JSONResponse({"account": public_profile(acc)})
    renew_session_cookie(resp, token)
    return personal_headers(resp)


class BankIn(BaseModel):
    bank_name: str = Field(min_length=1, max_length=40)
    branch_name: str = Field(min_length=1, max_length=40)
    account_number: str = Field(pattern=r"^[0-9]{7}$")
    # [層3] サーバー側で照合する（無い・誤りなら変更しない）
    current_password: str | None = Field(default=None, max_length=128)


class EmailIn(BaseModel):
    email: str = Field(pattern=r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,120}$")
    current_password: str | None = Field(default=None, max_length=128)


@app.post("/api/me/bank")
def update_bank(body: BankIn, request: Request):
    with db() as conn:
        sess, _ = load_session(conn, request)
        if sess == ANOMALY:
            return anomaly_json()
        if not sess:
            return unauthenticated_json()
        if not require_reauth(conn, sess, body.current_password, "bank_account"):
            return reauth_required_json()
        apply_sensitive_change(
            conn, sess, "bank_account",
            "UPDATE lab_accounts SET bank_name = %s, branch_name = %s, account_number = %s, updated_at = now()"
            " WHERE account_id = %s",
            (body.bank_name, body.branch_name, body.account_number, sess["account_id"]),
        )
    return personal_headers(JSONResponse({"ok": True, "updated": "bank_account"}))


@app.post("/api/me/email")
def update_email(body: EmailIn, request: Request):
    with db() as conn:
        sess, _ = load_session(conn, request)
        if sess == ANOMALY:
            return anomaly_json()
        if not sess:
            return unauthenticated_json()
        if not require_reauth(conn, sess, body.current_password, "email"):
            return reauth_required_json()
        apply_sensitive_change(
            conn, sess, "email",
            "UPDATE lab_accounts SET email = %s, updated_at = now() WHERE account_id = %s",
            (body.email, sess["account_id"]),
        )
    return personal_headers(JSONResponse({"ok": True, "updated": "email"}))
