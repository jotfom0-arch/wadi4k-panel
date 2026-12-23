#!/usr/bin/env python3
"""WADI 4K / WAD GO activation panel.

Two ways in, both hiding the server link from the customer:
1. Device method: admin adds servers (name + URL) and customers
   (device address + key); the app POSTs address + key to
   /api/activate and receives that device's playlist config.
2. Username/password method: admin only keeps the server list
   (name + URL). The customer types username + password in the app;
   the app POSTs only the username to /api/login-servers, receives
   the named server links, and probes them itself from the device
   (like other players) until one accepts the account — some hosts
   refuse the panel's datacenter IP but answer the customer's
   phone. The accepting server's panel name is what the playlist
   card shows; links are never shown in the app UI. The legacy
   /api/login (panel-side probing) stays for older app versions.
   Credentials are never stored or logged by either endpoint.

No third-party dependencies: Python 3 standard library + SQLite.
Set ADMIN_TOKEN in the environment before any real deployment.

App updates: GET /api/app-version (public, no token) returns the
latest published app version from environment variables, set by
the owner in Railway: APP_LATEST_VERSION (e.g. 3.6),
APP_LATEST_CODE (e.g. 137), APP_APK_URL (https APK download link),
optional APP_UPDATE_NOTES. Unset/invalid -> 404 not configured.

Hardening:
- Per-IP in-memory rate limits on /api/login and /api/activate
  (generous, so a match-night peak is not blocked) and a strict
  limit on failed admin-token attempts. 429 + Retry-After.
- Customer passwords are encrypted at rest when PANEL_SECRET_KEY
  is set (owner-generated, never in code/chat). Stdlib-only
  authenticated encryption: ChaCha20 stream cipher with separate
  HKDF-derived encryption/MAC keys, random 96-bit nonce per value,
  HMAC-SHA256 encrypt-then-MAC, stored as enc:v1:<b64 nonce+ct+tag>.
  Existing plaintext rows are migrated in place at startup.
  If encrypted rows exist but the key is missing/wrong, the panel
  fails closed with a clear error instead of serving garbage.
  Without the key and with only plaintext rows it keeps working
  (so adding the key is a safe, separate step), but new passwords
  then stay plaintext until the key is set — set it before real use.
- Match-night load: the listen backlog holds 512 pending
  connections, and schema creation + password migration run once
  at startup instead of on every request.
- Admin-only GET /api/backup downloads a consistent SQLite copy;
  automatic copies land in <db dir>/backups (on Railway: the
  /data volume), keeping the newest PANEL_BACKUP_KEEP (default 7),
  every PANEL_BACKUP_INTERVAL_HOURS (default 24).
"""
import base64
import gzip
import hashlib
import hmac
import json
import os
import secrets
import struct
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as FuturesTimeout
from datetime import date, datetime, timezone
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
<small>كل سيرفر عندو الاسم (Title) والرابط (DNS) ديالو. الزبون كيدخل غير اسم المستخدم وكلمة السر في التطبيق، والتطبيق كيجرب الروابط بنفسو من الهاتف حتى يلقى السيرفر الصحيح، والاسم اللي هنا هو اللي كيطلع في بطاقة الاشتراك بلا ما يبان الرابط. إلا زدتي سيرفر بنفس الاسم، الرابط ديالو كيتبدل.</small><br>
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

<div class="card"><h2>النسخة الاحتياطية</h2>
<small>نسخة من قاعدة البيانات (السيرفرات والزبناء). كلمات السر مشفرة إلا كان PANEL_SECRET_KEY مضبوط. كاينة حتى نسخ تلقائية يومية في مجلد backups.</small><br>
<button class="bigbtn" onclick="downloadBackup()">نزل نسخة احتياطية</button></div>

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
async function downloadBackup(){
 const r=await fetch('/api/backup',{headers:{'Authorization':'Bearer '+tok()}});
 if(!r.ok){$('msg').textContent='ما تنزلتش النسخة: '+r.status;return}
 const blob=await r.blob(); const a=document.createElement('a');
 a.href=URL.createObjectURL(blob); a.download='wadi4k-panel-backup.db'; a.click();
 URL.revokeObjectURL(a.href); $('msg').textContent='تنزلت النسخة الاحتياطية ✓'}
if(tok())load();
</script></body></html>"""


# --- password encryption at rest (stdlib only) ---------------------
class PanelConfigError(RuntimeError):
    pass


def _panel_secret():
    return os.environ.get("PANEL_SECRET_KEY", "").strip()


def _derive_keys(secret):
    master = hashlib.sha256(
        b"wadi4k-panel-secret-v1\0" + secret.encode()).digest()
    enc = hmac.new(master, b"enc", hashlib.sha256).digest()
    mac = hmac.new(master, b"mac", hashlib.sha256).digest()
    return enc, mac


def _chacha20_block(key, counter, nonce):
    consts = b"expand 32-byte k"
    state = list(struct.unpack("<4I", consts) + struct.unpack("<8I", key)
                 + (counter,) + struct.unpack("<3I", nonce))

    def qr(x, a, b, c, d):
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] ^= x[a]
        x[d] = ((x[d] << 16) | (x[d] >> 16)) & 0xFFFFFFFF
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] ^= x[c]
        x[b] = ((x[b] << 12) | (x[b] >> 20)) & 0xFFFFFFFF
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] ^= x[a]
        x[d] = ((x[d] << 8) | (x[d] >> 24)) & 0xFFFFFFFF
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] ^= x[c]
        x[b] = ((x[b] << 7) | (x[b] >> 25)) & 0xFFFFFFFF

    work = state[:]
    for _ in range(10):
        qr(work, 0, 4, 8, 12); qr(work, 1, 5, 9, 13)
        qr(work, 2, 6, 10, 14); qr(work, 3, 7, 11, 15)
        qr(work, 0, 5, 10, 15); qr(work, 1, 6, 11, 12)
        qr(work, 2, 7, 8, 13); qr(work, 3, 4, 9, 14)
    return struct.pack("<16I", *[((w + st) & 0xFFFFFFFF)
                                  for w, st in zip(work, state)])


def _chacha20_xor(key, nonce, data):
    out = bytearray()
    counter = 1
    for i in range(0, len(data), 64):
        block = _chacha20_block(key, counter, nonce)
        chunk = data[i:i + 64]
        out += bytes(a ^ b for a, b in zip(chunk, block))
        counter += 1
    return bytes(out)


ENC_PREFIX = "enc:v1:"


def encrypt_password(plain):
    secret = _panel_secret()
    if not secret or plain.startswith(ENC_PREFIX):
        return plain
    enc_key, mac_key = _derive_keys(secret)
    nonce = secrets.token_bytes(12)
    ct = _chacha20_xor(enc_key, nonce, plain.encode())
    tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
    return ENC_PREFIX + base64.b64encode(nonce + ct + tag).decode()


def decrypt_password(stored):
    if not stored.startswith(ENC_PREFIX):
        return stored
    secret = _panel_secret()
    if not secret:
        raise PanelConfigError(
            "PANEL_SECRET_KEY is missing but encrypted customer "
            "passwords exist. Set the original PANEL_SECRET_KEY in "
            "Railway variables and redeploy; nothing was changed.")
    try:
        raw = base64.b64decode(stored[len(ENC_PREFIX):], validate=True)
        nonce, ct, tag = raw[:12], raw[12:-32], raw[-32:]
    except Exception:
        raise PanelConfigError("stored encrypted password is corrupt")
    enc_key, mac_key = _derive_keys(secret)
    expected = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise PanelConfigError(
            "PANEL_SECRET_KEY does not match the encrypted customer "
            "passwords. Restore the original key; nothing was changed.")
    return _chacha20_xor(enc_key, nonce, ct).decode()


def _migrate_passwords(conn):
    rows = conn.execute("SELECT id,password FROM customers").fetchall()
    encrypted = [r for r in rows if str(r[1]).startswith(ENC_PREFIX)]
    if encrypted:
        # Fail closed, clearly, before serving anything.
        decrypt_password(encrypted[0][1])
    if not _panel_secret():
        return
    for row_id, password in rows:
        if not str(password).startswith(ENC_PREFIX):
            conn.execute("UPDATE customers SET password=? WHERE id=?",
                         (encrypt_password(str(password)), row_id))
    conn.commit()


# --- per-IP rate limiting (in memory) ------------------------------
_rate_hits = {}
_rate_lock = threading.Lock()
# Generous for real customers (shared NAT / match peak), strict
# only where guessing is the threat: failed admin tokens.
RATE_LIMITS = {
    "login": (120, 60),       # 120 / minute / IP
    "activate": (120, 60),    # 120 / minute / IP
    "admin_fail": (10, 300),  # 10 failed / 5 minutes / IP
}


def rate_check(bucket, ip):
    """Return Retry-After seconds if limited, else 0. Records hit."""
    limit, window = RATE_LIMITS[bucket]
    now = time.time()
    with _rate_lock:
        hits = [t for t in _rate_hits.get((bucket, ip), [])
                if now - t < window]
        if len(hits) >= limit:
            _rate_hits[(bucket, ip)] = hits
            return max(1, int(window - (now - hits[0])) + 1)
        hits.append(now)
        _rate_hits[(bucket, ip)] = hits
        return 0


def rate_peek(bucket, ip):
    """Retry-After if already limited, without recording a hit."""
    limit, window = RATE_LIMITS[bucket]
    now = time.time()
    with _rate_lock:
        hits = [t for t in _rate_hits.get((bucket, ip), [])
                if now - t < window]
        if len(hits) >= limit:
            return max(1, int(window - (now - hits[0])) + 1)
        return 0


# --- backups --------------------------------------------------------
def backup_dir():
    return os.path.join(os.path.dirname(os.path.abspath(DB_PATH)),
                        "backups")


def make_backup():
    """Consistent SQLite copy via the backup API; prune old ones."""
    os.makedirs(backup_dir(), exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    dest_path = os.path.join(backup_dir(), f"panel-{stamp}.db")
    src = sqlite3.connect(DB_PATH)
    try:
        dest = sqlite3.connect(dest_path)
        try:
            src.backup(dest)
        finally:
            dest.close()
    finally:
        src.close()
    try:
        keep = max(1, int(os.environ.get("PANEL_BACKUP_KEEP", "7")))
    except ValueError:
        keep = 7
    files = sorted(f for f in os.listdir(backup_dir())
                   if f.startswith("panel-") and f.endswith(".db"))
    for old in files[:-keep]:
        try:
            os.remove(os.path.join(backup_dir(), old))
        except OSError:
            pass
    return dest_path


def _backup_loop():
    try:
        hours = float(os.environ.get("PANEL_BACKUP_INTERVAL_HOURS", "24"))
    except ValueError:
        hours = 24
    while True:
        time.sleep(max(60, hours * 3600))
        try:
            make_backup()
        except Exception:
            pass


_db_init_lock = threading.Lock()
_db_initialized_key = None
_db_init_error = None


def _connect_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _initialize_db(conn):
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
    _migrate_passwords(conn)


def db():
    """Open a request connection.

    Schema creation and password migration are startup work, not
    per-request work: doing them on every login/activate made a
    match-night burst serialize on SQLite (and re-read every
    customer password). They now run exactly once per DB path +
    secret configuration, guarded so concurrent first requests
    cannot initialize twice. A configuration error is remembered
    and re-raised, preserving the fail-closed behaviour until the
    panel is redeployed with the corrected environment.
    """
    global _db_initialized_key, _db_init_error
    secret = _panel_secret()
    key = (os.path.abspath(DB_PATH),
           hashlib.sha256(secret.encode()).digest() if secret else None)
    if _db_initialized_key != key:
        with _db_init_lock:
            if _db_initialized_key != key:
                conn = _connect_db()
                try:
                    _initialize_db(conn)
                except Exception as exc:
                    _db_init_error = exc
                    _db_initialized_key = key
                    conn.close()
                    raise
                _db_init_error = None
                _db_initialized_key = key
                conn.close()
    if _db_init_error is not None:
        raise _db_init_error
    return _connect_db()


def norm_address(value):
    """Normalize a device/MAC address: 'AA-BB-CC..' -> 'aa:bb:cc:..'"""
    parts = re.split(r"[:\-\s]+", str(value or "").strip().lower())
    parts = [p.zfill(2) for p in parts if p]
    if len(parts) != 6 or any(not re.fullmatch(r"[0-9a-f]{2}", p) for p in parts):
        return None
    return ":".join(parts)


# --- username/password login: try every panel server link -----------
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


def classify_user_info(ui, now_ms=None, username=None):
    """One server's user_info -> 'active' | 'expired' | 'invalid' |
    'blocked'. A server that says auth=1 has accepted the account,
    whatever label it puts in status (Active/Trial/Premium/...):
    only expired/blocked override that. Some panels omit auth but
    echo the exact username with an active status — that is also
    an acceptance. auth=0 is always a rejection, even when the
    panel echoes the username back."""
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
    if low in ("banned", "disabled", "suspended", "blocked"):
        return "blocked"
    auth = str(ui.get("auth")).strip().lower()
    if auth in ("1", "true", "1.0"):
        return "active"
    if auth in ("0", "false", "0.0"):
        return "invalid"
    returned = str(ui.get("username") or "").strip()
    if (username and returned.lower() == username.strip().lower()
            and low in ("", "active", "trial", "enabled", "ok")):
        return "active"
    return "invalid"


def _parse_xtream_body(raw, content_encoding=""):
    """JSON from a panel reply the way the app reads it: gzip
    bodies decompressed, BOM / stray bytes before the JSON cut
    away. Returns the dict or None."""
    if "gzip" in (content_encoding or "").lower():
        try:
            raw = gzip.decompress(raw)
        except Exception:
            pass
    body = raw.decode("utf-8", "replace").strip().lstrip("\ufeff").strip()
    start = min([i for i in (body.find("{"), body.find("[")) if i >= 0],
                default=-1)
    if start < 0:
        return None
    try:
        data = json.loads(body[start:])
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def probe_server(server, username, password, timeout=12, budget=26):
    """Ask one Xtream server about this account. Returns
    (state, server, exp_raw); state adds 'unreachable' when the
    server gave no user_info at all. The host is known-good in
    other players, so the probe must look like the app's own
    direct check and be patient: same User-Agent, %20 encoding
    (not +), gzip/BOM-tolerant parsing, JSON read even on an
    HTTP error status, one retry on a transient failure, and a
    second try with a browser-like User-Agent when the first is
    refused (some hosts block unknown agents). Per-attempt
    timeout and total budget keep the whole /api/login answer
    inside the app's 35s timeout."""
    base = normalize_server_url(server["url"]) or server["url"].rstrip("/")
    query = urllib.parse.urlencode(
        {"username": username, "password": password},
        quote_via=urllib.parse.quote)
    deadline = time.time() + budget
    attempts = [
        ("player_api.php", "Wadi4K/3.15 (Android)"),
        ("player_api.php",
         "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 "
         "(KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36"),
        ("panel_api.php", "Wadi4K/3.15 (Android)"),
    ]
    answered = False
    for endpoint, ua in attempts:
        remaining = deadline - time.time()
        if remaining <= 1:
            break
        try:
            req = urllib.request.Request(
                f"{base}/{endpoint}?{query}",
                headers={"User-Agent": ua,
                         "Accept": "application/json",
                         "Accept-Encoding": "gzip"})
            with urllib.request.urlopen(
                    req, timeout=min(timeout, remaining)) as resp:
                raw = resp.read(262144)
                enc = resp.headers.get("Content-Encoding", "")
            data = _parse_xtream_body(raw, enc)
        except urllib.error.HTTPError as exc:
            # Host answered with an error status; some panels put
            # the user_info JSON in that body anyway.
            answered = True
            try:
                data = _parse_xtream_body(
                    exc.read(262144),
                    exc.headers.get("Content-Encoding", "")
                    if exc.headers else "")
            except Exception:
                data = None
            if data is None:
                continue
        except Exception:
            # Timeout / DNS / connection failure: retry once with
            # the next attempt shape while budget remains, instead
            # of giving up on a slow-but-working host.
            continue
        if isinstance(data, dict):
            ui = data.get("user_info") or \
                (data.get("data") or {}).get("user_info")
            if isinstance(ui, dict) and ui:
                return (classify_user_info(ui, username=username),
                        server, ui.get("exp_date"))
            answered = True
    return "unreachable", server, None


def find_server(servers, username, password, deadline=28):
    """Try all server links in parallel and answer as soon as one
    accepts the account — dead/slow hosts must never hold a correct
    login hostage. 'invalid' (incorrect username or password) only
    when EVERY server answered and rejected; any silent server
    means the true message is 'playlist is not working'. Overall
    deadline bounds the answer well inside the app's timeout."""
    if not servers:
        return "unreachable", None, None
    results = []
    pool = ThreadPoolExecutor(max_workers=min(32, len(servers)))
    futures = [pool.submit(probe_server, sv, username, password)
               for sv in servers]
    try:
        for fut in as_completed(futures, timeout=deadline):
            state, server, exp_raw = fut.result()
            if state == "active":
                return state, server, exp_raw
            results.append((state, server, exp_raw))
    except FuturesTimeout:
        pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    for wanted in ("expired",):
        for state, server, exp_raw in results:
            if state == wanted:
                return state, server, exp_raw
    if len(results) == len(servers) and all(
            state == "invalid" for state, _, _ in results):
        state, server, exp_raw = results[0]
        return state, server, exp_raw
    return "unreachable", None, None

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, code, obj, extra_headers=None):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        for k, v in (extra_headers or {}).items():
            self.send_header(k, str(v))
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
        token = os.environ.get("ADMIN_TOKEN", "")
        return bool(token) and hmac.compare_digest(
            self.headers.get("Authorization") or "", f"Bearer {token}")

    def client_ip(self):
        return (self.headers.get("X-Forwarded-For") or
                self.client_address[0]).split(",")[0].strip()

    def admin_guard(self):
        """True if admin; else sends 401/429 and returns False.
        Failed token attempts are strictly rate limited per IP."""
        retry = rate_peek("admin_fail", self.client_ip())
        if retry:
            self.send_json(429, {"ok": False,
                "error": "too many failed attempts, wait and retry",
                "error_ar": "محاولات فاشلة كثيرة، تسنى وعاود"},
                {"Retry-After": retry})
            return False
        if self.is_admin():
            return True
        rate_check("admin_fail", self.client_ip())
        self.send_json(401, {"error": "unauthorized"})
        return False

    def rate_reply(self, bucket):
        retry = rate_check(bucket, self.client_ip())
        if retry:
            self.send_json(429, {"ok": False,
                "error": "too many attempts, wait and retry",
                "error_ar": "محاولات كثيرة، تسنى شوية وعاود"},
                {"Retry-After": retry})
            return True
        return False

    def do_OPTIONS(self):
        self.send_json(204, {})

    def do_GET(self):
        try:
            self._do_GET()
        except PanelConfigError as exc:
            self.send_json(500, {"ok": False, "error": str(exc)})

    def _do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            body = ADMIN_HTML.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/health":
            return self.send_json(200, {"ok": True, "service": "wadi4k-panel",
                                        "panel_version": "2026-12-23-load-fix",
                                        "login_mode": "client-probe"})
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
        if not self.admin_guard():
            return
        if path == "/api/backup":
            # Admin-only download of a consistent DB copy. Passwords
            # inside are encrypted when PANEL_SECRET_KEY is set.
            db().close()
            backup_path = make_backup()
            with open(backup_path, "rb") as fh:
                body = fh.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition",
                f'attachment; filename="{os.path.basename(backup_path)}"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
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
        try:
            self._do_POST()
        except PanelConfigError as exc:
            self.send_json(500, {"ok": False, "error": str(exc)})

    def _do_POST(self):
        path = urlparse(self.path).path
        data = self.read_json()
        conn = db()

        if path == "/api/login-servers":
            # Client-probe login (app v3.16+): the panel only hands
            # over its named server links, assigned server first;
            # the app probes them from the customer's own IP, so a
            # host that blocks this panel's datacenter IP still
            # answers the phone like it answers other players.
            # Only the username is sent (for assigned ordering);
            # the password never reaches the panel in this flow.
            username = str(data.get("username") or "").strip()
            if not username:
                return self.send_json(400, {"ok": False,
                    "error": "username required"})
            if not self.is_admin() and self.rate_reply("login"):
                return
            servers = [dict(r) for r in conn.execute(
                "SELECT * FROM servers ORDER BY id")]
            assigned = [r["server_id"] for r in conn.execute(
                "SELECT server_id FROM customers WHERE username=?",
                (username,))]
            if assigned:
                servers.sort(key=lambda sv: 0 if sv["id"] in assigned else 1)
            return self.send_json(200, {"ok": True, "servers": [
                {"name": sv["name"],
                 "url": normalize_server_url(sv["url"]) or sv["url"]}
                for sv in servers]})

        if path == "/api/login":
            username = str(data.get("username") or "").strip()
            password = str(data.get("password") or "").strip()
            if not username or not password:
                return self.send_json(400, {"ok": False,
                    "error": "username and password required"})
            # Behind the hosting proxy every request shares one
            # socket IP, so key the brake on the forwarded client
            # IP; the owner's own test-login (admin token) is exempt.
            if not self.is_admin() and self.rate_reply("login"):
                return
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
            if self.rate_reply("activate"):
                return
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
                "password": decrypt_password(row["password"]),
                "expires_at": row["expires_at"],
                "parental_pin": row["parental_pin"] or "0000",
            }})

        if not self.admin_guard():
            return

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
                 encrypt_password(password), str(data.get("expires_at") or "") or None, pin))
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
        try:
            self._do_DELETE()
        except PanelConfigError as exc:
            self.send_json(500, {"ok": False, "error": str(exc)})

    def _do_DELETE(self):
        if not self.admin_guard():
            return
        path = urlparse(self.path).path
        conn = db()
        m = re.fullmatch(r"/api/(servers|customers)/(\d+)", path)
        if not m:
            return self.send_json(404, {"error": "not found"})
        conn.execute(f"DELETE FROM {m.group(1)} WHERE id=?", (int(m.group(2)),))
        conn.commit()
        return self.send_json(200, {"ok": True})


class PanelHTTPServer(ThreadingHTTPServer):
    """Threaded panel server sized for a match-night burst.

    ThreadingHTTPServer inherits socketserver's default listen
    backlog of only 5 pending connections; when hundreds of
    customers enter in the same second, the excess connections
    were reset before a handler thread could accept them. A
    512-deep backlog queues the burst instead of dropping it.
    """
    daemon_threads = True
    request_queue_size = 512


if __name__ == "__main__":
    try:
        db().close()
    except PanelConfigError as exc:
        # Stay up so the error is visible (500 with the reason on
        # DB endpoints) instead of a silent crash loop.
        print(f"PANEL CONFIG ERROR: {exc}")
    threading.Thread(target=_backup_loop, daemon=True).start()
    print(f"WADI 4K panel on http://0.0.0.0:{PORT}  (admin token from ADMIN_TOKEN env)")
    PanelHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
