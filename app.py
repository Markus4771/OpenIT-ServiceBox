from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlsplit
from pathlib import Path
import argparse
import getpass
import hashlib
import hmac
import html
import json
import os
import platform
import re
import secrets
import shutil
import sqlite3
import time
from contextlib import contextmanager

VERSION = Path(__file__).with_name("VERSION").read_text().strip()
STATE = Path(os.environ.get("OPENIT_STATE", "/var/lib/openit-servicebox"))
ROLES = ("admin", "technician")
ITERATIONS = 600000

@contextmanager
def db():
    conn = sqlite3.connect(STATE / "servicebox.sqlite3", timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            yield conn
    finally:
        conn.close()

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY, role TEXT NOT NULL CHECK(role IN ('admin','technician')),
            salt TEXT NOT NULL, digest TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY, username TEXT NOT NULL, expires INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS login_attempts (ip TEXT PRIMARY KEY, count INTEGER, until INTEGER);
        """)

def password_digest(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), ITERATIONS).hex()

def create_user(username, role, password):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,48}", username) or role not in ROLES:
        raise ValueError("Ungültiger Benutzername oder Rolle")
    if not 12 <= len(password) <= 256:
        raise ValueError("Passwort muss 12–256 Zeichen enthalten")
    salt = secrets.token_hex(16)
    with db() as c:
        c.execute("INSERT INTO users VALUES (?,?,?,?)", (username, role, salt, password_digest(password, salt)))

def authenticate(username, password):
    with db() as c:
        user = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    salt = user["salt"] if user else "00"*16
    digest = password_digest(password, salt)
    return bool(user and hmac.compare_digest(digest, user["digest"]))

def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()

def new_session(username):
    token = secrets.token_urlsafe(32)
    with db() as c:
        c.execute("DELETE FROM sessions WHERE expires<=?", (int(time.time()),))
        c.execute("INSERT INTO sessions VALUES (?,?,?)", (token_hash(token), username, int(time.time())+28800))
    return token

def session_user(token):
    if not token or len(token)>128:
        return None
    with db() as c:
        return c.execute("SELECT users.username,users.role FROM sessions JOIN users USING(username) WHERE token=? AND expires>?", (token_hash(token), int(time.time()))).fetchone()

def revoke(token):
    with db() as c:
        c.execute("DELETE FROM sessions WHERE token=?", (token_hash(token),))

def allow_attempt(ip):
    now = int(time.time())
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        c.execute("DELETE FROM login_attempts WHERE until<=?", (now,))
        row = c.execute("SELECT count FROM login_attempts WHERE ip=?", (ip,)).fetchone()
        if row and row["count"]>=8:
            return False
        c.execute("INSERT INTO login_attempts VALUES (?,?,?) ON CONFLICT(ip) DO UPDATE SET count=count+1", (ip, 1, now+300))
    return True

def bind_address():
    with db() as c:
        row = c.execute("SELECT value FROM settings WHERE key='bind'").fetchone()
        admin = c.execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1").fetchone()
    return "0.0.0.0" if row and row["value"]=="0.0.0.0" and admin else "127.0.0.1"

def set_bind(address):
    with db() as c:
        if address=="0.0.0.0" and not c.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
            raise ValueError("Zuerst Administrator anlegen")
        c.execute("INSERT OR REPLACE INTO settings VALUES ('bind',?)", (address,))

def system_info():
    mem = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, value = line.split(":", 1)
        if key in ("MemTotal", "MemAvailable"):
            mem[key] = int(value.split()[0]) // 1024
    disk = shutil.disk_usage("/")
    return {"version": VERSION, "hostname": platform.node(), "architecture": platform.machine(),
            "cpu_count": os.cpu_count(), "ram_total_mib": mem.get("MemTotal"),
            "ram_available_mib": mem.get("MemAvailable"), "disk_free_gib": round(disk.free / 1024**3, 1)}

def interfaces():
    result = []
    for p in sorted(Path("/sys/class/net").iterdir()):
        try:
            result.append((p.name, (p/"operstate").read_text().strip(), (p/"address").read_text().strip()))
        except OSError:
            continue
    return result

def esc(value):
    return html.escape(str(value))

CSS = """*{box-sizing:border-box}body{margin:0;font:16px system-ui;background:#f1f5f9;color:#17233b}
nav{background:#14263f;color:white;padding:22px;display:flex;gap:22px;align-items:center;flex-wrap:wrap}
nav a{color:white;text-decoration:none}main{max-width:1000px;margin:32px auto;padding:0 20px}
section{background:white;border:1px solid #dce4ec;border-radius:12px;padding:24px;margin:20px 0}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:12px;border-bottom:1px solid #e3e8ef}
input,button{padding:10px;font:inherit;border:1px solid #9aa8bb;border-radius:6px}
button{background:#225899;color:white;cursor:pointer}label{display:block;margin:14px 0}
small{color:#54657b}.login{max-width:440px;margin:60px auto}.login input{width:100%}"""

def page(title, content, user=None, csrf=""):
    nav = "<nav><strong>OpenIT-ServiceBox</strong>"
    if user:
        nav += '<a href="/">Dashboard</a><a href="/network">Netzwerk</a><a href="/modules">Module</a>'
        if user["role"]=="admin":
            nav += '<a href="/users">Benutzer</a>'
        nav += '<span>'+esc(user["username"])+'</span><form method="post" action="/logout"><input type="hidden" name="csrf" value="'+esc(csrf)+'"><button>Abmelden</button></form>'
    return ('<!doctype html><html lang="de"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+esc(title)+' – OpenIT-ServiceBox</title><style>'+CSS+'</style>'+nav+'</nav><main>'+content+'</main></html>').encode()

def table(rows):
    return "<table>"+"".join("<tr>"+"".join("<td>"+esc(v)+"</td>" for v in row)+"</tr>" for row in rows)+"</table>"

class Handler(BaseHTTPRequestHandler):
    def cookie(self, name):
        try:
            cookies = SimpleCookie(self.headers.get("Cookie", ""))
            return cookies[name].value if name in cookies else ""
        except (ValueError, KeyError):
            return ""

    def respond(self, status, body=b"", content_type="text/html; charset=utf-8", headers=()):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header("Referrer-Policy", "no-referrer")
        for key,value in headers:
            self.send_header(key,value)
        self.end_headers()
        self.wfile.write(body)

    def redirect(self, target, headers=()):
        self.respond(303, headers=(("Location",target),)+tuple(headers))

    def login_page(self, message="", status=200):
        nonce = secrets.token_urlsafe(24)
        form = '<section class="login"><h1>Anmeldung</h1><p>'+esc(message)+'</p><form method="post" action="/login"><input type="hidden" name="csrf" value="'+nonce+'"><label>Benutzername<input name="username" autocomplete="username" required maxlength="48"></label><label>Passwort<input type="password" name="password" autocomplete="current-password" required maxlength="256"></label><button>Anmelden</button></form></section>'
        self.respond(status,page("Anmeldung",form),headers=(("Set-Cookie","osb_login="+nonce+"; Path=/; HttpOnly; SameSite=Strict; Max-Age=600"),))

    def do_GET(self):
        path = urlsplit(self.path).path
        if path=="/health":
            self.respond(200,json.dumps({"status":"ok","version":VERSION}).encode(),"application/json")
            return
        token = self.cookie("osb_session")
        user = session_user(token)
        if not user:
            if path=="/login":
                self.login_page()
            else:
                self.redirect("/login")
            return
        if path=="/login":
            self.redirect("/")
            return
        if path=="/":
            labels = ("Version","Hostname","Architektur","CPU-Kerne","RAM gesamt (MiB)","RAM verfügbar (MiB)","Freier Speicher (GiB)")
            content = "<h1>Dashboard</h1><section><h2>Systemübersicht</h2>"+table(zip(labels,system_info().values()))+"</section>"
        elif path=="/network":
            content = "<h1>Netzwerkschnittstellen</h1><section>"+table([("Schnittstelle","Status","MAC-Adresse")]+interfaces())+"</section>"
        elif path=="/modules":
            modules = ["PXE-Boot","ISO-Verwaltung","Netzwerkdiagnose","USB-Virenscanner","Datenträgerdiagnose","Backup","Zabbix-Agent","Netlock RMM"]
            content = "<h1>Module</h1><section>"+table((m,"Geplant") for m in modules)+"</section>"
        elif path=="/users":
            if user["role"]!="admin":
                self.respond(403,b"Forbidden","text/plain")
                return
            with db() as c:
                rows = c.execute("SELECT username, role FROM users ORDER BY username").fetchall()
            content = "<h1>Benutzer</h1><section>"+table((r["username"],r["role"]) for r in rows)+"<p>Konten werden derzeit per Serverkonsole verwaltet.</p></section>"
        else:
            self.respond(404,b"Not found","text/plain")
            return
        self.respond(200,page("Verwaltung",content,user,token_hash(token)))

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length","0"))
            if not 0<size<=8192 or self.headers.get_content_type()!="application/x-www-form-urlencoded":
                raise ValueError()
            form = parse_qs(self.rfile.read(size).decode("utf-8"), max_num_fields=10)
            value = lambda key: form.get(key,[""])[0]
        except (ValueError,UnicodeError):
            self.respond(400,b"Bad request","text/plain")
            return
        if self.path=="/login":
            nonce = self.cookie("osb_login")
            if not nonce or not hmac.compare_digest(nonce,value("csrf")):
                self.respond(403,b"Forbidden","text/plain")
                return
            if not allow_attempt(self.client_address[0]):
                self.login_page("Zu viele Anmeldeversuche. Bitte später erneut versuchen.",429)
                return
            username,password = value("username"),value("password")
            if len(username)>48 or len(password)>256 or not authenticate(username,password):
                self.login_page("Anmeldung fehlgeschlagen.",401)
                return
            token = new_session(username)
            self.redirect("/",(("Set-Cookie","osb_session="+token+"; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800"),("Set-Cookie","osb_login=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict")))
        elif self.path=="/logout":
            token = self.cookie("osb_session")
            if not session_user(token) or not hmac.compare_digest(token_hash(token),value("csrf")):
                self.respond(403,b"Forbidden","text/plain")
                return
            revoke(token)
            self.redirect("/login",(("Set-Cookie","osb_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"),))
        else:
            self.respond(404,b"Not found","text/plain")

def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command")
    add = sub.add_parser("create-user")
    add.add_argument("username")
    add.add_argument("--role",choices=ROLES,default="technician")
    bind = sub.add_parser("set-bind")
    bind.add_argument("address",choices=["127.0.0.1","0.0.0.0"])
    args = parser.parse_args()
    init_db()
    if args.command=="create-user":
        password = getpass.getpass("Neues Passwort: ")
        if password!=getpass.getpass("Passwort wiederholen: "):
            parser.error("Passwörter stimmen nicht überein")
        try:
            create_user(args.username,args.role,password)
        except (ValueError,sqlite3.IntegrityError) as exc:
            parser.error(str(exc))
        print("Benutzer angelegt.")
    elif args.command=="set-bind":
        try:
            set_bind(args.address)
        except ValueError as exc:
            parser.error(str(exc))
        print("Bind-Adresse gespeichert. Dienst neu starten.")
    else:
        ThreadingHTTPServer((bind_address(),8080),Handler).serve_forever()

if __name__=="__main__":
    main()
