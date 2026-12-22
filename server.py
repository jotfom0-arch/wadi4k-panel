#!/usr/bin/env python3
"""WADI 4K / WAD GO activation panel.

Two ways in, both hiding the server link from the customer:
1. Device method: admin adds servers (name + URL) and customers
   (device address + key); the app POSTs address + key to
   /api/activate and receives that device's playlist config.
2. Username/password method: admin only keeps the server list
   (name + URL). The customer types username + password in the app;
   the app POSTs them to /api/login, the panel tries each server
   link until one accepts the account, and returns that server
   (its panel name is what the playlist card shows). Credentials
   are never stored or logged by /api/login.

No third-party dependencies: Python 3 standard library + SQLite.
Set ADMIN_TOKEN in the environment before any real deployment.

App updates: GET /api/app-version (public, no token) returns the
latest published app version from environment variables, set by
the owner in Railway: APP_LATEST_VERSION (e.g. 3.6),
APP_LATEST_CODE (e.g. 137), APP_APK_URL (https APK download link),
optional APP_UPDATE_NOTES. Unset/invalid -> 404 not configured.
"""
import json
import os
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

PORT = int(os.environ.get("PORT", "8080"))
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
DB_PATH = os.environ.get("DB_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "data.db"))

ADMIN_HTML = r"""<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WADI 4K — لوحة التفعيل</title>
<style>
body{background:#0b0903;color:#f5eeda;font-family:system-ui,sans-serif;margin:0;padding:20px}
h1{color:#d4af37} .card{background:#171204;border:1px solid #8a6d1f;border-radius:14px;padding:16px;margin:14px 0}
input,select,button{padding:10px;border-radius:9px;border:1px solid #8a6d1f;margin:4px;background:#241a05;color:#f5eeda}
button{background:#d4af37;color:#171204;font-weight:700;cursor:pointer}
li{margin:8px 0} .del{background:#5a1a1a;color:#fff} small{color:#cbbd8f}
table{width:100%;border-collapse:collapse}th,td{padding:10px;border-bottom:1px solid #8a6d1f;text-align:right}th{color:#d4af37}
label{display:block;margin-top:10px}.full{width:92%}
.bigbtn{min-height:48px;padding:12px 18px;font-size:16px}
.chgbox{background:#241a05;border:1px solid #d4af37;border-radius:12px;padding:12px;margin:10px 0}
.chgbox select{width:96%;min-height:52px;font-size:17px}
.chgbox button{min-height:52px;padding:12px 20px;font-size:16px}
.cancel{background:#3a2c08;color:#f5eeda}
</style></head><body>
<h1>WADI 4K — لوحة التفعيل</h1>
<div class="card"><b>رمز الدخول (Admin Token)</b><br>
<input id="token" type="password" placeholder="ADMIN_TOKEN" style="width:260px">
<button onclick="saveToken()">دخول</button> <small id="msg"></small></div>

<div class="card"><h2>1) DNS</h2>
<small>كل سيرفر عندو الاسم (Title) والرابط (DNS) ديالو. الزبون كيدخل غير اسم المستخدم وكلمة السر في التطبيق، والبانيل كيجرب الروابط حتى يلقى السيرفر الصحيح، والاسم اللي هنا هو اللي كيطلع في بطاقة الاشتراك. إلا زدتي سيرفر بنفس الاسم، الرابط ديالو كيتبدل.</small><br>
<input id="sname" placeholder="Title">
<input id="surl" placeholder="DNS http://server.example:80" style="width:300px" dir="ltr">
<button onclick="addServer()">زيد السيرفر</button>
<table><thead><tr><th>Title</th><th>DNS</th><th></th></tr></thead><tbody id="servers"></tbody></table></div>

<div class="card"><h2>2) Add User</h2>
<label>DNS</label><select id="cserver" class="full"></select>
<label>MAC Address (will auto format)</label><input id="caddr" class="full" placeholder="aa:bb:cc:dd:ee:ff" dir="ltr" oninput="fmtMac(this)">
<label>Username</label><input id="cuser" class="full" dir="ltr">
<label>Password</label><input id="cpass" class="full" dir="ltr">
<label>Parental Pin</label><input id="cpin" class="full" value="0000" dir="ltr" inputmode="numeric">
<details><summary>اختياري: اسم الزبون / مفتاح الجهاز / تاريخ الانتهاء</summary>
<input id="cname" placeholder="اسم الزبون">
<input id="ckey" placeholder="مفتاح الجهاز" dir="ltr">
<input id="cexp" type="date"></details>
<button onclick="addCustomer()">Submit</button>
<ul id="customers"></ul></div>

<div class="card"><h2>3) جرب الدخول باسم المستخدم وكلمة السر (بحال التطبيق)</h2>
<input id="luser" placeholder="اسم المستخدم" dir="ltr">
<input id="lpass" placeholder="كلمة السر" dir="ltr" type="password">
<button onclick="testLogin()">جرب</button>
<pre id="lout" dir="ltr" style="white-space:pre-wrap"></pre></div>

<div class="card"><h2>4) جرب التفعيل بعنوان الجهاز (بحال التطبيق)</h2>
<input id="taddr" placeholder="عنوان الجهاز" dir="ltr">
<input id="tkey" placeholder="مفتاح الجهاز" dir="ltr">
<button onclick="testActivate()">جرب</button>
<pre id="tout" dir="ltr" style="white-space:pre-wrap"></pre></div>

<script>
const $=id=>document.getElementById(id);
let allServers=[];
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function tok(){return sessionStorage.getItem('wadi_token')||''}
function saveToken(){sessionStorage.setItem('wadi_token',$('token').value);load()}
async function api(path,opts={}){opts.headers={...(opts.headers||{}),'Content-Type':'application/json','Authorization':'Bearer '+tok()};
 const r=await fetch(path,opts); const j=await r.json().catch(()=>({}));
 if(!r.ok) throw new Error(j.error||r.status); return j}
async function load(){try{
 const s=await api('/api/servers'); const c=await api('/api/customers');
 allServers=s.servers;
 $('msg').textContent='متصل ✓';
 $('servers').innerHTML=s.servers.map(x=>`<tr><td>${x.name}</td><td dir="ltr">${x.url}</td>
   <td><button class="del" onclick="delServer(${x.id})">حذف</button></td></tr>`).join('');
 $('cserver').innerHTML=s.servers.map(x=>`<option value="${x.id}">${x.name}</option>`).join('');
 $('customers').innerHTML=c.customers.map(x=>`<li>${esc(x.name)} — <span dir="ltr">${esc(x.device_address)}</span> / ${esc(x.device_key)}
   — السيرفر: <b>${esc(x.server_name||'—')}</b> — PIN: ${esc(x.parental_pin||'0000')} — ينتهي: ${esc(x.expires_at||'—')}<br>
   <button class="bigbtn" onclick="showChangeServer(${x.id},${x.server_id||0})">تغيير السيرفر</button>
   <button class="del bigbtn" onclick="delCustomer(${x.id})">حذف</button>
   <div id="chg-${x.id}"></div></li>`).join('');
}catch(e){$('msg').textContent='خطأ: '+e.message}}
async function addServer(){try{await api('/api/servers',{method:'POST',body:JSON.stringify({name:$('sname').value,url:$('surl').value})});$('msg').textContent='تزاد السيرفر ✓';load()}catch(e){$('msg').textContent='ما تزادش: تأكد من الاسم والرابط ('+e.message+')'}}
async function delServer(id){await api('/api/servers/'+id,{method:'DELETE'});load()}
function fmtMac(el){const h=el.value.replace(/[^0-9a-fA-F]/g,'').slice(0,12);
 el.value=h.match(/.{1,2}/g)?.join(':')||''}
async function addCustomer(){await api('/api/customers',{method:'POST',body:JSON.stringify({
 name:$('cname').value,device_address:$('caddr').value,device_key:$('ckey').value,
 server_id:+$('cserver').value,username:$('cuser').value,password:$('cpass').value,
 parental_pin:$('cpin').value||'0000',expires_at:$('cexp').value})});load()}
async function delCustomer(id){await api('/api/customers/'+id,{method:'DELETE'});load()}
function showChangeServer(id,currentId){
 const box=$('chg-'+id);
 if(box.innerHTML){box.innerHTML='';return}
 if(!allServers.length){box.innerHTML='<div class="chgbox">ما كاين حتى سيرفر في البانل. زيد سيرفر أولاً.</div>';return}
 box.innerHTML=`<div class="chgbox"><b>اختار السيرفر الجديد لهاد الزبون:</b><br>
  <select id="chgsel-${id}">${allServers.map(sv=>`<option value="${sv.id}"${sv.id===currentId?' selected':''}>${esc(sv.name)}${sv.id===currentId?' (الحالي)':''}</option>`).join('')}</select><br>
  <button onclick="saveChangeServer(${id})">حفظ السيرفر</button>
  <button class="cancel" onclick="document.getElementById('chg-${id}').innerHTML=''">إلغاء</button></div>`;
 box.scrollIntoView({behavior:'smooth',block:'center'});
}
async function saveChangeServer(id){
 try{
  const r=await api('/api/customers/'+id+'/server',{method:'POST',
   body:JSON.stringify({server_id:+$('chgsel-'+id).value})});
  $('msg').textContent='تبدل السيرفر ✓ دابا: '+(r.server_name||'');
  load();
 }catch(e){$('msg').textContent='ما تبدلش السيرفر: '+e.message}
}
async function testLogin(){const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer '+tok()},
 body:JSON.stringify({username:$('luser').value,password:$('lpass').value})});
 const j=await r.json().catch(()=>({}));
 if(j.playlist){j.playlist={server_name:j.playlist.server_name,expires_at:j.playlist.expires_at}}
 $('lout').textContent=JSON.stringify(j,null,2)}
async function testActivate(){const r=await fetch('/api/activate',{method:'POST',headers:{'Content-Type':'application/json'},
 body:JSON.stringify({device_address:$('taddr').value,device_key:$('tkey').value})});
 $('tout').textContent=JSON.stringify(await r.json(),null,2)}
if(tok())load();
</script></body></html>"""


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("""CREATE TABLE IF NOT EXISTS servers(
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, url TEXT NOT NULL)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS customers(
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
        device_address TEXT NOT NULL UNIQUE, device_key TEXT NOT NULL,
        server_id INTEGER NOT NULL REFERENCES servers(id),
        username TEXT NOT NULL, password TEXT NOT NULL,
        expires_at TEXT, active INTEGER NOT NULL DEFAULT 1,
        parental_pin TEXT NOT NULL DEFAULT '0000')""")
    cols = [r[1] for r in conn.execute("PRAGMA table_info(customers)")]
    if "parental_pin" not in cols:
        conn.execute("ALTER TABLE customers ADD COLUMN parental_pin "
                     "TEXT NOT NULL DEFAULT '0000'")
    conn.commit()
    return conn


def norm_address(value):
    """Normalize a device/MAC address: 'AA-BB-CC..' -> 'aa:bb:cc:..'"""
    parts = re.split(r"[:\-\s]+", str(value or "").strip().lower())
    parts = [p.zfill(2) for p in parts if p]
    if len(parts) != 6 or any(not re.fullmatch(r"[0-9a-f]{2}", p) for p in parts):
        return None
    return ":".join(parts)


# --- username/password login: try every panel server link -----------
_login_hits = {}
_login_lock = threading.Lock()

def login_rate_limited(ip, limit=20, window=60):
    """Basic brake so /api/login cannot be used to guess passwords
    across all the owner's servers at speed."""
    now = time.time()
    with _login_lock:
        hits = [t for t in _login_hits.get(ip, []) if now - t < window]
        hits.append(now)
        _login_hits[ip] = hits
        return len(hits) > limit


def parse_exp_ms(raw):
    """Xtream exp_date: epoch s/ms or a date string -> epoch ms."""
    if raw is None:
        return None
    text = str(raw).strip()
    if not text or text in ("0", "null"):
        return None
    try:
        num = float(text)
        if num > 1e11:
            return int(num)
        if num > 1e9:
            return int(num * 1000)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y"):
        try:
            from datetime import datetime, timezone
            return int(datetime.strptime(text, fmt)
                       .replace(tzinfo=timezone.utc).timestamp() * 1000)
        except ValueError:
            continue
    return None


def normalize_server_url(raw):
    """Accept the shapes an Xtream host is handed over in and store
    one clean base link: 'host:8080', 'http://host:8080/',
    'http://host:8080/c', or a full get.php / player_api.php link
    (query dropped — credentials in a pasted link are never kept).
    A real path prefix is kept. None when there is no usable host."""
    text = str(raw or "").strip()
    if not text or any(c.isspace() for c in text):
        return None
    if "://" not in text:
        text = "http://" + text
    try:
        parts = urlparse(text)
        port = parts.port  # raises on a malformed port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    host = parts.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host + (f":{port}" if port else "")
    path = parts.path.rstrip("/")
    for suffix in ("/player_api.php", "/panel_api.php", "/get.php",
                   "/xmltv.php", "/c"):
        if path.lower().endswith(suffix):
            path = path[: -len(suffix)].rstrip("/")
            break
    return f"{parts.scheme}://{netloc}{path}"


def classify_user_info(ui, now_ms=None):
    """One server's user_info -> 'active' | 'expired' | 'invalid' |
    'blocked'. Mirrors the app: a status the server calls Expired
    counts at once; a date-only expiry stays valid through that
    day. Banned/disabled is NOT wrong credentials — the account
    exists but is blocked, so it must never be reported as an
    incorrect username/password. Trial accounts are active."""
    now_ms = now_ms or int(time.time() * 1000)
    status = str(ui.get("status") or "").strip()
    low = status.lower()
    exp_ms = parse_exp_ms(ui.get("exp_date"))
    if "expir" in low:
        return "expired"
    if exp_ms is not None and exp_ms <= now_ms:
        if status and low not in ("active", "trial"):
            return "expired"
        if exp_ms < now_ms - 24 * 3600 * 1000:
            return "expired"
    if str(ui.get("auth")).strip().lower() not in ("1", "true"):
        return "invalid"
    if low in ("banned", "disabled", "suspended", "blocked"):
        return "blocked"
    if status and low not in ("active", "trial"):
        return "invalid"
    return "active"


def probe_server(server, username, password, timeout=3):
    """Ask one Xtream server about this account. Returns
    (state, server, exp_raw); state adds 'unreachable' when the
    server gave no user_info at all (wrong/dead link). Mirrors the
    app's own direct check — same User-Agent, player_api.php first
    then panel_api.php — because some hosts answer the app but
    block or 404 a different-looking probe, and that used to turn
    a correct account into 'incorrect username or password'."""
    base = normalize_server_url(server["url"]) or server["url"].rstrip("/")
    query = urllib.parse.urlencode({"username": username,
                                    "password": password})
    for endpoint in ("player_api.php", "panel_api.php"):
        try:
            req = urllib.request.Request(
                f"{base}/{endpoint}?{query}",
                headers={"User-Agent": "WADGO/2.0",
                         "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read(65536).decode("utf-8", "replace")
            data = json.loads(body)
            ui = data.get("user_info") or (data.get("data") or {}).get("user_info")
            if isinstance(ui, dict):
                return classify_user_info(ui), server, ui.get("exp_date")
        except Exception:
            pass
    return "unreachable", server, None


def find_server(servers, username, password):
    """Try all server links in parallel. An active account wins;
    else an expired one (true message). 'invalid' (incorrect
    username or password) is only returned when EVERY server
    answered and rejected the account: if any server gave no
    answer, the correct host may be that silent one, so the true
    message is 'playlist is not working', never incorrect
    credentials."""
    if not servers:
        return "unreachable", None, None
    with ThreadPoolExecutor(max_workers=min(8, len(servers))) as pool:
        results = list(pool.map(
            lambda sv: probe_server(sv, username, password), servers))
    for wanted in ("active", "expired"):
        for state, server, exp_raw in results:
            if state == wanted:
                return state, server, exp_raw
    if all(state == "invalid" for state, _, _ in results):
        state, server, exp_raw = results[0]
        return state, server, exp_raw
    return "unreachable", None, None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        try:
            return json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return {}

    def is_admin(self):
        return bool(ADMIN_TOKEN) and self.headers.get("Authorization") == f"Bearer {ADMIN_TOKEN}"

    def do_OPTIONS(self):
        self.send_json(204, {})

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            body = ADMIN_HTML.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/health":
            return self.send_json(200, {"ok": True, "service": "wadi4k-panel"})
        if path == "/api/app-version":
            # Public update manifest read by the app's
            # تحديث الآن card. Owner sets the env vars in Railway
            # when publishing a new APK; nothing is hardcoded.
            version = os.environ.get("APP_LATEST_VERSION", "").strip()
            apk_url = os.environ.get("APP_APK_URL", "").strip()
            try:
                code = int(os.environ.get("APP_LATEST_CODE", "0"))
            except ValueError:
                code = 0
            if not version or code <= 0 or not apk_url.startswith("https://"):
                return self.send_json(404, {"ok": False,
                                            "error": "no update published"})
            return self.send_json(200, {
                "ok": True,
                "versionName": version,
                "versionCode": code,
                "apkUrl": apk_url,
                "notes": os.environ.get("APP_UPDATE_NOTES", "").strip(),
            })
        if not self.is_admin():
            return self.send_json(401, {"error": "unauthorized"})
        conn = db()
        if path == "/api/servers":
            rows = [dict(r) for r in conn.execute("SELECT * FROM servers ORDER BY id")]
            return self.send_json(200, {"servers": rows})
        if path == "/api/customers":
            rows = [dict(r) for r in conn.execute(
                """SELECT c.id,c.name,c.device_address,c.device_key,c.username,
                          c.expires_at,c.active,c.parental_pin,c.server_id,
                          s.name AS server_name
                   FROM customers c LEFT JOIN servers s ON s.id=c.server_id ORDER BY c.id""")]
            return self.send_json(200, {"customers": rows})
        return self.send_json(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        data = self.read_json()
        conn = db()

        if path == "/api/login":
            username = str(data.get("username") or "").strip()
            password = str(data.get("password") or "")
            if not username or not password:
                return self.send_json(400, {"ok": False,
                    "error": "username and password required"})
            # Behind the hosting proxy every request shares one
            # socket IP, so key the brake on the forwarded client
            # IP; the owner's own test-login (admin token) is exempt.
            client_ip = (self.headers.get("X-Forwarded-For") or
                         self.client_address[0]).split(",")[0].strip()
            if not self.is_admin() and login_rate_limited(client_ip):
                return self.send_json(429, {"ok": False,
                    "error": "too many attempts, wait a minute"})
            servers = [dict(r) for r in conn.execute(
                "SELECT * FROM servers ORDER BY id")]
            # If this username belongs to a customer whose server
            # the admin assigned (or changed) in the panel, try
            # that server first, so «تغيير السيرفر» takes effect
            # for username/password login too, not only MAC
            # activation. Other servers remain a fallback.
            assigned = [r["server_id"] for r in conn.execute(
                "SELECT server_id FROM customers WHERE username=?",
                (username,))]
            if assigned:
                servers.sort(key=lambda sv: 0 if sv["id"] in assigned else 1)
            state, server, exp_raw = find_server(servers, username, password)
            if state == "active":
                return self.send_json(200, {"ok": True, "playlist": {
                    "type": "xtream",
                    "name": server["name"],
                    "server_name": server["name"],
                    "server": normalize_server_url(server["url"]) or server["url"],
                    "username": username,
                    "password": password,
                    "expires_at": str(exp_raw) if exp_raw else None,
                }})
            if state == "expired":
                return self.send_json(403, {"ok": False,
                    "error": "subscription expired",
                    "server_name": server["name"]})
            if state == "invalid":
                return self.send_json(404, {"ok": False,
                    "error": "incorrect username or password"})
            return self.send_json(502, {"ok": False,
                "error": "playlist is not working"})

        if path == "/api/activate":
            address = norm_address(data.get("device_address"))
            key = str(data.get("device_key") or "").strip()
            if not address or not key:
                return self.send_json(400, {"ok": False, "error": "device address and key required"})
            row = conn.execute(
                """SELECT c.*, s.name AS server_name, s.url AS server_url
                   FROM customers c JOIN servers s ON s.id=c.server_id
                   WHERE c.device_address=?
                     AND (c.device_key='' OR c.device_key=?)""",
                (address, key)).fetchone()
            if not row:
                return self.send_json(404, {"ok": False, "error": "device not activated"})
            if not row["active"]:
                return self.send_json(403, {"ok": False, "error": "subscription disabled"})
            if row["expires_at"] and row["expires_at"] < date.today().isoformat():
                return self.send_json(403, {"ok": False, "error": "subscription expired",
                                            "expires_at": row["expires_at"]})
            return self.send_json(200, {"ok": True, "playlist": {
                "type": "xtream",
                "name": row["name"],
                "customer_name": row["name"],
                "playlist_name": row["name"],
                "server_name": row["server_name"],
                "server": row["server_url"],
                "username": row["username"],
                "password": row["password"],
                "expires_at": row["expires_at"],
                "parental_pin": row["parental_pin"] or "0000",
            }})

        if not self.is_admin():
            return self.send_json(401, {"error": "unauthorized"})

        if path == "/api/servers":
            name = str(data.get("name") or "").strip()
            url = normalize_server_url(data.get("url"))
            if not name or not url:
                return self.send_json(400, {"error": "valid server name and server link required"})
            row = conn.execute("SELECT id FROM servers WHERE name=?",
                               (name,)).fetchone()
            if row:
                conn.execute("UPDATE servers SET url=? WHERE id=?",
                             (url, row["id"]))
                conn.commit()
                return self.send_json(200, {"ok": True, "id": row["id"],
                                            "updated": True})
            cur = conn.execute("INSERT INTO servers(name,url) VALUES(?,?)", (name, url))
            conn.commit()
            return self.send_json(201, {"ok": True, "id": cur.lastrowid})

        if path == "/api/customers":
            address = norm_address(data.get("device_address"))
            name = str(data.get("name") or "").strip()
            key = str(data.get("device_key") or "").strip()
            username = str(data.get("username") or "").strip()
            password = str(data.get("password") or "")
            if not address:
                return self.send_json(400, {"error": "invalid device address"})
            if not (username and password and data.get("server_id")):
                return self.send_json(400, {"error": "DNS, MAC, username and password required"})
            pin = str(data.get("parental_pin") or "0000").strip() or "0000"
            cur = conn.execute(
                """INSERT INTO customers(name,device_address,device_key,server_id,username,password,expires_at,parental_pin)
                   VALUES(?,?,?,?,?,?,?,?)
                   ON CONFLICT(device_address) DO UPDATE SET
                     name=excluded.name, device_key=excluded.device_key,
                     server_id=excluded.server_id, username=excluded.username,
                     password=excluded.password, expires_at=excluded.expires_at,
                     parental_pin=excluded.parental_pin, active=1""",
                (name or username, address, key, int(data["server_id"]), username,
                 password, str(data.get("expires_at") or "") or None, pin))
            conn.commit()
            return self.send_json(201, {"ok": True, "id": cur.lastrowid})

        m = re.fullmatch(r"/api/customers/(\d+)/server", path)
        if m:
            # «تغيير السيرفر»: move one customer to another panel
            # server. Only server_id changes — username, password,
            # MAC/device key, PIN and expiry stay exactly as they
            # were. /api/activate reads the customer's current
            # server_id, and /api/login tries the assigned server
            # first, so the change takes effect on the customer's
            # next activation/login/connect with no app update.
            customer_id = int(m.group(1))
            try:
                server_id = int(data.get("server_id"))
            except (TypeError, ValueError):
                return self.send_json(400, {"error": "server_id required"})
            customer = conn.execute(
                "SELECT id FROM customers WHERE id=?",
                (customer_id,)).fetchone()
            if not customer:
                return self.send_json(404, {"error": "customer not found"})
            server = conn.execute(
                "SELECT id,name FROM servers WHERE id=?",
                (server_id,)).fetchone()
            if not server:
                return self.send_json(404, {"error": "server not found"})
            conn.execute(
                "UPDATE customers SET server_id=? WHERE id=?",
                (server_id, customer_id))
            conn.commit()
            return self.send_json(200, {"ok": True,
                                        "customer_id": customer_id,
                                        "server_id": server_id,
                                        "server_name": server["name"]})

        return self.send_json(404, {"error": "not found"})

    def do_DELETE(self):
        if not self.is_admin():
            return self.send_json(401, {"error": "unauthorized"})
        path = urlparse(self.path).path
        conn = db()
        m = re.fullmatch(r"/api/(servers|customers)/(\d+)", path)
        if not m:
            return self.send_json(404, {"error": "not found"})
        conn.execute(f"DELETE FROM {m.group(1)} WHERE id=?", (int(m.group(2)),))
        conn.commit()
        return self.send_json(200, {"ok": True})


if __name__ == "__main__":
    db().close()
    print(f"WADI 4K panel on http://0.0.0.0:{PORT}  (admin token from ADMIN_TOKEN env)")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
