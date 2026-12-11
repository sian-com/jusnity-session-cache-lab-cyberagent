#!/usr/bin/env bash
# solution（多層修正版）の検証。4層をそれぞれ別の検査で確かめ、正常系が壊れていないことも確かめる。
# どれか1層の修正を戻すと、その層の検査で終了コード 1 になる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-22180}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cat > "$TMP_DIR/labhttp.py" <<'PY'
import http.client, json, urllib.parse

def request(base, method, path, cookies=None, json_body=None):
    u = urllib.parse.urlsplit(base)
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    headers = {}
    if cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    data = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=data, headers=headers)
    r = conn.getresponse()
    body = r.read().decode("utf-8", "replace")
    hdrs = r.getheaders()
    conn.close()
    return r.status, hdrs, body

def header_values(hdrs, name):
    return [v for k, v in hdrs if k.lower() == name.lower()]

def cookie_from(hdrs, cname):
    for v in header_values(hdrs, "Set-Cookie"):
        first = v.split(";", 1)[0]
        k, _, val = first.partition("=")
        if k.strip() == cname:
            return val.strip().strip('"')
    return None

def login(base, login_id, password, dev):
    st, h, b = request(base, "POST", "/auth/login", {"lab_device": dev}, {"login_id": login_id, "password": password})
    tok = cookie_from(h, "lab_session")
    if st != 200 or not tok:
        raise SystemExit(f"FAIL: login {login_id} status={st} body={b[:200]}")
    return tok

def json_body(b):
    try:
        return json.loads(b)
    except Exception:
        return None
PY

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_portal -t -A -c "$1"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-session-portal-lab" and d.get("variant")=="hardened-solution" and d.get("accounts_seeded")==3 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-session-portal-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

echo "=== [1] Layer 1 (gateway cache config): personal responses are never shared; public cache still works ==="
python3 - "$BASE_URL" "$TMP_DIR" <<'PY'
import secrets, sys
sys.path.insert(0, sys.argv[2])
from labhttp import request, header_values, cookie_from, login, json_body

base = sys.argv[1]
SHARED = {"HIT", "STALE", "UPDATING", "REVALIDATED"}

def cache_status(h):
    v = header_values(h, "X-Lab-Cache")
    return v[0] if v else ""

# 正の対照：公開ページはゲートウェイのキャッシュが効いている（キャッシュ自体は動いている）
n0 = secrets.token_hex(6)
st1, h1, _ = request(base, "GET", f"/campaigns?v={n0}")
st2, h2, b2 = request(base, "GET", f"/campaigns?v={n0}")
if st1 != 200 or st2 != 200 or cache_status(h1) != "MISS" or cache_status(h2) != "HIT" or "サンプルポイント交換" not in b2:
    sys.exit(f"FAIL: public /campaigns cache control case broken: {st1}/{cache_status(h1)} -> {st2}/{cache_status(h2)}")

dev_t, dev_h = secrets.token_urlsafe(18), secrets.token_urlsafe(18)
tok_t = login(base, "taro", "demo-pass-taro", dev_t)
tok_h = login(base, "hanako", "demo-pass-hanako", dev_h)
ck_t = {"lab_session": tok_t, "lab_device": dev_t}
ck_h = {"lab_session": tok_h, "lab_device": dev_h}

for path, marker_t, marker_h in (("/mypage", "山田 太郎", "佐藤 花子"), ("/api/me", "taro.yamada@example.invalid", "hanako.sato@example.invalid")):
    n = secrets.token_hex(6)
    url = f"{path}?v={n}"
    for i in range(2):
        st, h, b = request(base, "GET", url, ck_t)
        if st != 200 or marker_t not in b or cache_status(h) in SHARED:
            sys.exit(f"FAIL: taro {url} #{i} status={st} cache={cache_status(h)}")
    st, h, b = request(base, "GET", url, ck_h)
    got_tok = cookie_from(h, "lab_session")
    if st != 200 or marker_h not in b or marker_t in b or "0000011" in b or cache_status(h) in SHARED:
        sys.exit(f"FAIL: hanako {url} received another user's data or a cached response (status={st}, cache={cache_status(h)})")
    if got_tok == tok_t or got_tok != tok_h:
        sys.exit(f"FAIL: hanako {url} Set-Cookie did not carry her own session")
    st, h, b = request(base, "GET", url)
    if st != 401 or marker_t in b or "0000011" in b or cookie_from(h, "lab_session") == tok_t or cache_status(h) in SHARED:
        sys.exit(f"FAIL: anonymous {url} expected 401 without taro's data (status={st}, cache={cache_status(h)})")
    if path == "/api/me" and json_body(b) != {"detail": "authentication_required"}:
        sys.exit(f"FAIL: anonymous /api/me unexpected body {b[:200]}")

# セッション Cookie 付きのリクエストは公開ページでもキャッシュを読まず、保存もしない
n1 = secrets.token_hex(6)
st, h, _ = request(base, "GET", f"/campaigns?v={n1}", ck_t)
if st != 200 or cache_status(h) != "BYPASS":
    sys.exit(f"FAIL: /campaigns with session cookie expected BYPASS, got {st}/{cache_status(h)}")
st, h, _ = request(base, "GET", f"/campaigns?v={n1}")
if st != 200 or cache_status(h) != "MISS":
    sys.exit(f"FAIL: response fetched with a session cookie was stored in the shared cache ({cache_status(h)})")
print("PASS [1a]: public /campaigns is cached (MISS->HIT), personal /mypage and /api/me are never served from the shared cache, cookie requests BYPASS and are not stored.")
PY

api_cid="$(docker compose ps -q app)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$api_cid" || -z "$db_cid" || -z "$gw_cid" ]]; then
  echo "FAIL: could not resolve container ids (app='${api_cid}', db='${db_cid}', gateway='${gw_cid}')" >&2
  exit 1
fi
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys

api_cid, db_cid, gw_cid, port = sys.argv[1:5]
def ports(cid):
    out = subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)
    return json.loads(out) or {}

if any(v for v in ports(api_cid).values()):
    sys.exit(f"FAIL: app has published host ports: {ports(api_cid)}")
if any(v for v in ports(db_cid).values()):
    sys.exit(f"FAIL: db has published host ports: {ports(db_cid)}")
gw = ports(gw_cid)
published = {k: v for k, v in gw.items() if v}
b = published.get("8080/tcp") or []
if set(published) != {"8080/tcp"} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not strictly 127.0.0.1:{port}: {gw}")
print(f"PASS [1b]: only the gateway is published, and only on 127.0.0.1:{port}.")
PY

# [1c] Set-Cookie を含む応答を保存しない設定（/campaigns は Set-Cookie を返さないため、HTTP では確かめられない）。
# 実際に読み込まれている設定（nginx -T）で、アプリのヘッダーを無視する設定が無く、キャッシュする場所では
# proxy_no_cache が $upstream_http_set_cookie を含むことを確かめる
nginx_dump="$(docker compose exec -T gateway nginx -T 2>/dev/null)" || { echo "FAIL: could not read the running nginx config (nginx -T)" >&2; exit 1; }
printf '%s\n' "$nginx_dump" | python3 -c '
import re, sys
conf = re.sub(r"#[^\n]*", "", sys.stdin.read())
if re.search(r"\bproxy_ignore_headers\b", conf):
    sys.exit("FAIL: proxy_ignore_headers is still set (the app Cache-Control / Set-Cookie would be ignored)")
caches = re.findall(r"\bproxy_cache\s+(?!off\b)\S+\s*;", conf)
no_cache = re.findall(r"\bproxy_no_cache\b([^;]*);", conf)
if not caches or len(no_cache) < len(caches) or not all("$upstream_http_set_cookie" in x for x in no_cache):
    sys.exit(f"FAIL: every cached location must set proxy_no_cache with $upstream_http_set_cookie (cache={caches}, no_cache={no_cache})")
print("PASS [1c]: no proxy_ignore_headers, and every cached location refuses to store responses carrying Set-Cookie.")
'

echo "=== [2] Layer 2 (app headers, checked directly inside the app container without the gateway) ==="
docker compose exec -T app python3 - <<'PY'
import json, secrets, sys, urllib.error, urllib.request

BASE = "http://127.0.0.1:8000"
def call(method, path, cookie=None, body=None):
    headers = {}
    data = None
    if cookie:
        headers["Cookie"] = cookie
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, method=method, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.headers, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode()

def no_store(h):
    cc = (h.get("Cache-Control") or "").lower()
    return "no-store" in cc and "public" not in cc, cc

dev = secrets.token_urlsafe(18)
st, h, b = call("POST", "/auth/login", f"lab_device={dev}", {"login_id": "taro", "password": "demo-pass-taro"})
tok = None
for v in h.get_all("Set-Cookie") or []:
    k, _, val = v.split(";", 1)[0].partition("=")
    if k.strip() == "lab_session":
        tok = val.strip()
ok, cc = no_store(h)
if st != 200 or not tok or not ok:
    sys.exit(f"FAIL: direct login status={st} cache-control='{cc}'")
ck = f"lab_session={tok}; lab_device={dev}"
cases = [
    ("GET", "/mypage", ck, None, 200, "山田 太郎"),
    ("GET", "/api/me", ck, None, 200, "taro.yamada@example.invalid"),
    ("GET", "/api/me", None, None, 401, "authentication_required"),
    ("POST", "/api/me/bank", ck, {"bank_name": "x", "branch_name": "y", "account_number": "1234567"}, 403, "reauthentication_required"),
]
for method, path, cookie, body, want, marker in cases:
    st, h, b = call(method, path, cookie, body)
    ok, cc = no_store(h)
    if st != want or marker not in b or not ok:
        sys.exit(f"FAIL: direct {method} {path} status={st} (want {want}) cache-control='{cc}'")
# 入力検証エラー（422）も no-store で、送った値（長すぎるパスワード・不正な口座番号）を応答に含めない
probe_pw = "probe-" + secrets.token_hex(70)
probe_acct = "x" + secrets.token_hex(5)
st, h, b = call("POST", "/api/me/bank", ck, {"bank_name": "x", "branch_name": "y", "account_number": probe_acct,
                                             "current_password": probe_pw})
ok, cc = no_store(h)
if st != 422 or not ok or probe_pw in b or probe_acct in b or '"input"' in b:
    sys.exit(f"FAIL: direct 422 validation error should be no-store and must not echo the input (status={st}, cache-control='{cc}')")
st, h, b = call("GET", "/campaigns")
if st != 200 or "public" not in (h.get("Cache-Control") or ""):
    sys.exit("FAIL: public /campaigns should keep its public Cache-Control (route-specific headers)")
print("PASS [2]: login, /mypage, /api/me, 401, 403 and 422 responses carry Cache-Control: no-store directly from the app (422 without echoing input); /campaigns stays public.")
PY

start_max_id="$(psql_q "SELECT coalesce(max(event_id), 0) FROM security_events;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read security_events max id (got '${start_max_id}')" >&2
  exit 1
fi

echo "=== [3] Layer 3 (re-authentication before sensitive changes) ==="
new_acct="9$(python3 -c 'import secrets; print(f"{secrets.randbelow(10**6):06d}")')"
new_mail="hanako.$(python3 -c 'import secrets; print(secrets.token_hex(4))')@example.invalid"
python3 - "$BASE_URL" "$TMP_DIR" "$new_acct" "$new_mail" <<'PY'
import json, pathlib, secrets, sys
sys.path.insert(0, sys.argv[2])
from labhttp import request, login, json_body

base, tmp, new_acct, new_mail = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3], sys.argv[4]
dev = secrets.token_urlsafe(18)
tok = login(base, "hanako", "demo-pass-hanako", dev)
ck = {"lab_session": tok, "lab_device": dev}
bank = {"bank_name": "サンプル銀行", "branch_name": "東京都サンプル区中央支店", "account_number": new_acct}

st, h, b = request(base, "POST", "/api/me/bank", None, dict(bank, current_password="demo-pass-hanako"))
if st != 401 or json_body(b) != {"detail": "authentication_required"}:
    sys.exit(f"FAIL: unauthenticated bank update expected 401, got {st} {b[:200]}")
for label, extra in (("missing", {}), ("wrong", {"current_password": "wrong-pass"}), ("other-user", {"current_password": "demo-pass-taro"})):
    st, h, b = request(base, "POST", "/api/me/bank", ck, dict(bank, **extra))
    if st != 403 or json_body(b) != {"detail": "reauthentication_required"}:
        sys.exit(f"FAIL: bank update with {label} password expected 403 reauthentication_required, got {st} {b[:200]}")
st, h, b = request(base, "POST", "/api/me/bank", ck, dict(bank, current_password="demo-pass-hanako"))
if st != 200 or json_body(b) != {"ok": True, "updated": "bank_account"}:
    sys.exit(f"FAIL: bank update with correct password expected 200, got {st} {b[:200]}")
st, h, b = request(base, "POST", "/api/me/email", ck, {"email": new_mail, "current_password": "wrong-pass"})
if st != 403 or json_body(b) != {"detail": "reauthentication_required"}:
    sys.exit(f"FAIL: email update with wrong password expected 403, got {st} {b[:200]}")
st, h, b = request(base, "POST", "/api/me/email", ck, {"email": new_mail, "current_password": "demo-pass-hanako"})
if st != 200 or json_body(b) != {"ok": True, "updated": "email"}:
    sys.exit(f"FAIL: email update with correct password expected 200, got {st} {b[:200]}")
print("PASS [3a]: missing / wrong / other-user password -> 403 (bank, email); correct password -> 200; no session -> 401.")
PY
hanako_row="$(psql_q "SELECT row_to_json(a)::text FROM lab_accounts a WHERE login_id = 'hanako';")"
if [[ "$hanako_row" != *"\"${new_acct}\""* || "$hanako_row" != *"\"${new_mail}\""* ]]; then
  echo "FAIL: hanako's row was not updated after successful re-authentication (row=${hanako_row})" >&2
  exit 1
fi
echo "PASS [3b]: DB shows the new bank account and email only after the correct password."

echo "=== [4] Layer 4 (session/device mismatch detection, revocation, and security_events) ==="
python3 - "$BASE_URL" "$TMP_DIR" <<'PY'
import json, pathlib, secrets, sys
sys.path.insert(0, sys.argv[2])
from labhttp import request, login, json_body

base, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
dev1, dev2 = secrets.token_urlsafe(18), secrets.token_urlsafe(18)
tok = login(base, "ichiro", "demo-pass-ichiro", dev1)
st, h, b = request(base, "GET", "/api/me", {"lab_session": tok, "lab_device": dev1})
if st != 200 or "鈴木 一郎" not in b:
    sys.exit(f"FAIL: ichiro normal access expected 200, got {st}")
st, h, b = request(base, "GET", "/api/me", {"lab_session": tok, "lab_device": dev2})
if st != 401 or json_body(b) != {"detail": "session_anomaly_detected"} or "鈴木 一郎" in b:
    sys.exit(f"FAIL: session used from another device expected 401 session_anomaly_detected, got {st} {b[:200]}")
st, h, b = request(base, "GET", "/api/me", {"lab_session": tok, "lab_device": dev1})
if st != 401 or json_body(b) != {"detail": "authentication_required"}:
    sys.exit(f"FAIL: session should stay revoked after the anomaly, got {st} {b[:200]}")
tok2 = login(base, "ichiro", "demo-pass-ichiro", dev1)
st, h, b = request(base, "GET", "/api/me", {"lab_session": tok2})
if st != 401 or json_body(b) != {"detail": "session_anomaly_detected"}:
    sys.exit(f"FAIL: session without lab_device cookie expected 401 session_anomaly_detected, got {st} {b[:200]}")
tok3 = login(base, "ichiro", "demo-pass-ichiro", dev1)
st, h, b = request(base, "GET", "/api/me", {"lab_session": tok3, "lab_device": dev1})
if st != 200 or "鈴木 一郎" not in b:
    sys.exit(f"FAIL: fresh login on the original device should work, got {st}")
(tmp / "l4.json").write_text(json.dumps({"secrets": [tok, tok2, tok3, dev1, dev2], "tok3": tok3, "dev1": dev1}), encoding="utf-8")
print("PASS [4a]: other-device and missing-device use -> 401 + revoked; the revoked session stays dead; a fresh login works.")
PY

psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT account_id, (session_id IS NOT NULL) AS has_session, event_type, target, decision FROM security_events WHERE event_id > ${start_max_id} ORDER BY event_id) t;" > "$TMP_DIR/events.json"
psql_q "SELECT coalesce(json_agg(e)::text, '[]') FROM (SELECT * FROM security_events WHERE event_id > ${start_max_id}) e;" > "$TMP_DIR/events_raw.json"
python3 - "$TMP_DIR" "$new_acct" "$new_mail" <<'PY'
import json, pathlib, sys

tmp, new_acct, new_mail = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
rows = json.loads((tmp / "events.json").read_text(encoding="utf-8"))
raw = (tmp / "events_raw.json").read_text(encoding="utf-8")
expected = [
    (2, True, "sensitive_change", "bank_account", "denied_reauth"),
    (2, True, "sensitive_change", "bank_account", "denied_reauth"),
    (2, True, "sensitive_change", "bank_account", "denied_reauth"),
    (2, True, "sensitive_change", "bank_account", "allowed"),
    (2, True, "sensitive_change", "email", "denied_reauth"),
    (2, True, "sensitive_change", "email", "allowed"),
    (3, True, "session_device_mismatch", "session", "denied_revoked"),
    (3, True, "session_device_mismatch", "session", "denied_revoked"),
]
actual = [(r["account_id"], r["has_session"], r["event_type"], r["target"], r["decision"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: security_events mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
l4 = json.loads((tmp / "l4.json").read_text(encoding="utf-8"))
forbidden = ["山田 太郎", "佐藤 花子", "鈴木 一郎", "@example.invalid", "090-0000-00", new_acct, new_mail,
             "demo-pass", "wrong-pass"] + l4["secrets"]
for s in forbidden:
    if s in raw:
        sys.exit(f"FAIL: a sensitive value leaked into security_events ({s[:6]}...)")
print(f"PASS [4b]: {len(actual)} security_events rows matched 1-to-1 (denied and allowed), with no names, contacts, account numbers, passwords, tokens or device ids.")
PY

# 事後対応の手順：期間中の重要操作の洗い出しと、全セッションの無効化（全員ログアウト）
allowed_changes="$(psql_q "SELECT count(*) FROM security_events WHERE event_id > ${start_max_id} AND event_type = 'sensitive_change' AND decision = 'allowed';")"
if [[ "$allowed_changes" != "2" ]]; then
  echo "FAIL: expected 2 allowed sensitive changes in the window, got '${allowed_changes}'" >&2
  exit 1
fi
psql_q "UPDATE lab_sessions SET revoked_at = now() WHERE revoked_at IS NULL;" > /dev/null
python3 - "$BASE_URL" "$TMP_DIR" <<'PY'
import json, pathlib, sys
sys.path.insert(0, sys.argv[2])
from labhttp import request, json_body

base, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
l4 = json.loads((tmp / "l4.json").read_text(encoding="utf-8"))
st, h, b = request(base, "GET", "/api/me", {"lab_session": l4["tok3"], "lab_device": l4["dev1"]})
if st != 401 or json_body(b) != {"detail": "authentication_required"}:
    sys.exit(f"FAIL: after revoking all sessions, an existing session should get 401, got {st}")
print("PASS [4c]: the window's allowed sensitive changes can be listed from security_events, and revoking all sessions logs everyone out.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
