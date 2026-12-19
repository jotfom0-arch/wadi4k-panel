#!/usr/bin/env python3
"""WADI 4K activation panel prototype.

Admin adds servers + customers (device address + device key).
The app POSTs device address + key to /api/activate and receives the
playlist config (server URL + username + password) for that device.

No third-party dependencies: Python 3 standard library + SQLite.
Set ADMIN_TOKEN in the environment before any real deployment.
"""
import json
import os
import re
import sqlite3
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
</style></head><body>
<h1>WADI 4K — لوحة التفعيل</h1>
<div class="card"><b>رمز الدخول (Admin Token)</b><br>
<input id="token" type="password" placeholder="ADMIN_TOKEN" style="width:260px">
<button onclick="saveToken()">دخول</button> <small id="msg"></small></div>

<div class="card"><h2>1) زيد سيرفر</h2>
<input id="sname" placeholder="اسم السيرفر (مثال: Dino)">
<input id="surl" placeholder="http://server.example:80" style="width:300px" dir="ltr">
<button onclick="addServer()">زيد السيرفر</button>
<ul id="servers"></ul></div>

<div class="card"><h2>2) زيد زبون بعنوان ومفتاح الجهاز</h2>
<input id="cname" placeholder="اسم الزبون">
<input id="caddr" placeholder="عنوان الجهاز aa:bb:cc:dd:ee:ff" dir="ltr">
<input id="ckey" placeholder="مفتاح الجهاز" dir="ltr">
<select id="cserver"></select>
<input id="cuser" placeholder="اسم المستخدم" dir="ltr">
<input id="cpass" placeholder="كلمة السر" dir="ltr">
<input id="cexp" type="date">
<button onclick="addCustomer()">زيد الزبون</button>
<ul id="customers"></ul></div>

<div class="card"><h2>3) جرب التفعيل (بحال التطبيق)</h2>
<input id="taddr" placeholder="عنوان الجهاز" dir="ltr">
<input id="tkey" placeholder="مفتاح الجهاز" dir="ltr">
<button onclick="testActivate()">جرب</button>
<pre id="tout" dir="ltr" style="white-space:pre-wrap"></pre></div>

<script>
const $=id=>document.getElementById(id);
function tok(){return sessionStorage.getItem('wadi_token')||''}
function saveToken(){sessionStorage.setItem('wadi_token',$('token').value);load()}
async function api(path,opts={}){opts.headers={...(opts.headers||{}),'Content-Type':'application/json','Authorization':'Bearer '+tok()};
 const r=await fetch(path,opts); const j=await r.json().catch(()=>({}));
 if(!r.ok) throw new Error(j.error||r.status); return j}
async function load(){try{
 const s=await api('/api/servers'); const c=await api('/api/customers');
 $('msg').textContent='متصل ✓';
 $('servers').innerHTML=s.servers.map(x=>`<li>${x.name} — <span dir="ltr">${x.url}</span>
   <button class="del" onclick="delServer(${x.id})">حذف</button></li>`).join('');
 $('cserver').innerHTML=s.servers.map(x=>`<option value="${x.id}">${x.name}</option>`).join('');
 $('customers').innerHTML=c.customers.map(x=>`<li>${x.name} — <span dir="ltr">${x.device_address}</span> / ${x.device_key}
   — ${x.server_name||''} — ينتهي: ${x.expires_at||'—'}
   <button class="del" onclick="delCustomer(${x.id})">حذف</button></li>`).join('');
}catch(e){$('msg').textContent='خطأ: '+e.message}}
async function addServer(){try{await api('/api/servers',{method:'POST',body:JSON.stringify({name:$('sname').value,url:$('surl').value})});$('msg').textContent='تزاد السيرفر ✓';load()}catch(e){alert('خطأ: '+e.message)}}
async function delServer(id){if(!confirm('متأكد تحذف؟'))return;try{await api('/api/servers/'+id,{method:'DELETE'});load()}catch(e){alert('خطأ: '+e.message)}}
async function addCustomer(){try{await api('/api/customers',{method:'POST',body:JSON.stringify({
 name:$('cname').value,device_address:$('caddr').value,device_key:$('ckey').value,
 server_id:+$('cserver').value,username:$('cuser').value,password:$('cpass').value,expires_at:$('cexp').value})});$('msg').textContent='تزاد الاشتراك ✓';load()}catch(e){alert('خطأ: '+e.message)}}
async function delCustomer(id){if(!confirm('متأكد تحذف الاشتراك؟'))return;try{await api('/api/customers/'+id,{method:'DELETE'});$('msg').textContent='تحذف ✓';load()}catch(e){alert('خطأ: '+e.message)}}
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
        expires_at TEXT, active INTEGER NOT NULL DEFAULT 1)""")
    conn.commit()
    return conn


def norm_address(value):
    """Normalize a device/MAC address: 'AA-BB-CC..' -> 'aa:bb:cc:..'"""
    parts = re.split(r"[:\-\s]+", str(value or "").strip().lower())
    parts = [p.zfill(2) for p in parts if p]
    if len(parts) != 6 or any(not re.fullmatch(r"[0-9a-f]{2}", p) for p in parts):
        return None
    return ":".join(parts)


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
        if not self.is_admin():
            return self.send_json(401, {"error": "unauthorized"})
        conn = db()
        if path == "/api/servers":
            rows = [dict(r) for r in conn.execute("SELECT * FROM servers ORDER BY id")]
            return self.send_json(200, {"servers": rows})
        if path == "/api/customers":
            rows = [dict(r) for r in conn.execute(
                """SELECT c.id,c.name,c.device_address,c.device_key,c.username,
                          c.expires_at,c.active,s.name AS server_name
                   FROM customers c LEFT JOIN servers s ON s.id=c.server_id ORDER BY c.id""")]
            return self.send_json(200, {"customers": rows})
        return self.send_json(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        data = self.read_json()
        conn = db()

        if path == "/api/activate":
            address = norm_address(data.get("device_address"))
            key = str(data.get("device_key") or "").strip()
            if not address or not key:
                return self.send_json(400, {"ok": False, "error": "device address and key required"})
            row = conn.execute(
                """SELECT c.*, s.name AS server_name, s.url AS server_url
                   FROM customers c JOIN servers s ON s.id=c.server_id
                   WHERE c.device_address=? AND c.device_key=?""",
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
            }})

        if not self.is_admin():
            return self.send_json(401, {"error": "unauthorized"})

        if path == "/api/servers":
            name = str(data.get("name") or "").strip()
            url = str(data.get("url") or "").strip().rstrip("/")
            if not name or not re.match(r"^https?://[^\s/]+(:\d+)?$", url):
                return self.send_json(400, {"error": "valid server name and http(s) URL required"})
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
            if not (name and key and username and password and data.get("server_id")):
                return self.send_json(400, {"error": "name, key, server, username and password required"})
            try:
                cur = conn.execute(
                    """INSERT INTO customers(name,device_address,device_key,server_id,username,password,expires_at)
                       VALUES(?,?,?,?,?,?,?)""",
                    (name, address, key, int(data["server_id"]), username, password,
                     str(data.get("expires_at") or "") or None))
                conn.commit()
            except sqlite3.IntegrityError:
                conn.execute(
                    """UPDATE customers SET name=?,device_key=?,server_id=?,username=?,password=?,expires_at=?,active=1
                       WHERE device_address=?""",
                    (name, key, int(data["server_id"]), username, password,
                     str(data.get("expires_at") or "") or None, address))
                conn.commit()
                return self.send_json(200, {"ok": True, "updated": True})
            return self.send_json(201, {"ok": True, "id": cur.lastrowid})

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
