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
import subprocess
import logging
import socket
import ipaddress
import stat
import threading
import tempfile
import urllib.request
from contextlib import contextmanager

VERSION = Path(__file__).with_name("VERSION").read_text().strip()
STATE = Path(os.environ.get("OPENIT_STATE", "/var/lib/openit-servicebox"))
ROLES = ("admin", "technician")
ITERATIONS = 600000
NETWORK_ROLES = {"none":"Nicht zugeordnet","management":"Management","customer":"Kundennetzwerk","pxe":"PXE-Service-Netzwerk","wlan":"WLAN"}
MODULES = {
    "pxe": ("PXE-Boot", ("dnsmasq","ipxe")),
    "iso": ("ISO-Verwaltung", ()),
    "network": ("Netzwerkdiagnose", ("nmap","iperf3","tcpdump","lldpd")),
    "usb": ("USB-Virenscanner", ("clamav","clamav-freshclam","yara")),
    "storage": ("Datenträgerdiagnose", ("smartmontools","nvme-cli","testdisk","gddrescue")),
    "backup": ("Backup", ("rsync","borgbackup")),
    "zabbix": ("Zabbix-Agent", ("zabbix-agent2",)),
    "netlock": ("Netlock RMM", ()),
    "windows": ("Windows-Service", ()),
    "telephony": ("Telefoniediagnose", ()),
    "reports": ("Serviceberichte", ()),
}


@contextmanager
def db():
    conn = sqlite3.connect(STATE / "servicebox.sqlite3", timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            yield conn
    finally:
        conn.close()

def clonezilla_network_args(args):
    """Use only the fixed, internally generated iPXE expressions."""
    params = [p for p in args.split() if not p.startswith(("ip=", "live-netdev="))]
    params.extend(("live-netdev=eth0", "ip=eth0:${net0/ip}:${net0/netmask}::"))
    return " ".join(params)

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
        CREATE TABLE IF NOT EXISTS boot_entries (id INTEGER PRIMARY KEY, title TEXT NOT NULL, kernel TEXT NOT NULL, initrd TEXT NOT NULL, args TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS network_roles (interface TEXT PRIMARY KEY, mac TEXT NOT NULL, role TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS module_preferences (name TEXT PRIMARY KEY, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)));
        CREATE TABLE IF NOT EXISTS rescue_jobs (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, state TEXT NOT NULL, received INTEGER NOT NULL DEFAULT 0, total INTEGER NOT NULL DEFAULT 0, message TEXT NOT NULL, created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS antivirus_jobs (id INTEGER PRIMARY KEY, created INTEGER NOT NULL, actor TEXT NOT NULL, state TEXT NOT NULL, message TEXT NOT NULL DEFAULT '', finished INTEGER);
        CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, created INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL);
        """)
        for row in c.execute("SELECT id,kernel,initrd,args FROM boot_entries WHERE title LIKE 'Clonezilla Live %'").fetchall():
            if re.fullmatch(r"clonezilla-[0-9a-f]{16}-vmlinuz",row["kernel"]) and row["initrd"] == row["kernel"].replace("-vmlinuz","-initrd.img"):
                args = clonezilla_network_args(row["args"])
                if args != row["args"]:
                    c.execute("UPDATE boot_entries SET args=? WHERE id=?",(args,row["id"]))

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

def audit(actor, action, target):
    with db() as c:
        c.execute("INSERT INTO audit(created,actor,action,target) VALUES (?,?,?,?)",(int(time.time()),actor,action,target))
        c.execute("DELETE FROM audit WHERE id NOT IN (SELECT id FROM audit ORDER BY id DESC LIMIT 1000)")
    logging.info("%s %s %s",actor,action,target)

def module_preferences():
    with db() as c:
        saved = dict(c.execute("SELECT name,enabled FROM module_preferences").fetchall())
    return {key: bool(saved.get(key,0)) for key in MODULES}

def set_module(key, enabled, actor):
    if key not in MODULES or enabled not in (0,1):
        raise ValueError("Ungültiges Modul")
    with db() as c:
        c.execute("INSERT OR REPLACE INTO module_preferences VALUES (?,?)",(key,enabled))
    audit(actor,"Modul vorgemerkt" if enabled else "Modul deaktiviert",key)

def installed_packages():
    names = sorted({p for _, packages in MODULES.values() for p in packages} | set(SAFE_PACKAGES))
    try:
        result = subprocess.run(["/usr/bin/dpkg-query","-W","-f=${Package}\t${Status}\t${Version}\n",*names],
                                capture_output=True,text=True,timeout=5,check=False)
        return {parts[0]:parts[2] for line in result.stdout.splitlines()
                if len(parts:=line.split("\t"))==3 and parts[1]=="install ok installed"}
    except (OSError,subprocess.TimeoutExpired):
        return None

def ip_addresses():
    try:
        result = subprocess.run(["/usr/sbin/ip","-j","address","show"],capture_output=True,text=True,timeout=5,check=True)
        return {item["ifname"]: ", ".join(str(x["local"])+"/"+str(x["prefixlen"]) for x in item.get("addr_info",[]) if x.get("local")) for item in json.loads(result.stdout)}
    except (OSError,ValueError,KeyError,subprocess.SubprocessError):
        return {}

def route_info():
    routes = []
    for family in ("-4","-6"):
        try:
            result = subprocess.run(["/usr/sbin/ip","-j",family,"route","show","default"],capture_output=True,text=True,timeout=5,check=True)
            routes.extend((family[1:],str(r.get("gateway","Direkt")),str(r.get("dev","")),str(r.get("metric",""))) for r in json.loads(result.stdout))
        except (OSError,ValueError,TypeError,subprocess.SubprocessError):
            continue
    return routes

def dns_servers():
    try:
        return [line.split()[1] for line in Path("/etc/resolv.conf").read_text().splitlines() if line.split()[:1]==["nameserver"] and len(line.split())>=2]
    except OSError:
        return []

def interface_speed(name):
    try:
        speed = int((Path("/sys/class/net")/name/"speed").read_text().strip())
        return str(speed)+" Mbit/s" if speed>0 else "Unbekannt"
    except (OSError,ValueError):
        return "Unbekannt"

def network_roles():
    with db() as c:
        return {r["interface"]:(r["mac"],r["role"]) for r in c.execute("SELECT * FROM network_roles")}

def set_network_role(name, role, actor):
    available = {n:mac for n,_,mac in interfaces() if n!="lo"}
    if name not in available or role not in NETWORK_ROLES:
        raise ValueError("Ungültige Schnittstelle oder Rolle")
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        if role=="pxe" and c.execute("SELECT 1 FROM network_roles WHERE role='pxe' AND interface<>?",(name,)).fetchone():
            raise ValueError("Nur eine PXE-Schnittstelle zulässig")
        if role=="none":
            c.execute("DELETE FROM network_roles WHERE interface=?",(name,))
        else:
            c.execute("INSERT OR REPLACE INTO network_roles VALUES (?,?,?)",(name,available[name],role))
    audit(actor,"Netzwerkrolle gespeichert",name+": "+role)

def pxe_precheck(rows, roles, routes):
    selected = [(name,status,mac) for name,status,mac in rows if roles.get(name)==(mac,"pxe")]
    if len(selected)!=1:
        return "Keine eindeutige PXE-Schnittstelle mit passender MAC-Adresse."
    name,status,mac = selected[0]
    if any(r[2]==name for r in routes):
        return "Warnung: PXE-Schnittstelle trägt eine Standardroute. Nicht als isoliert behandeln."
    if status!="up":
        return "PXE-Schnittstelle ist nicht aktiv."
    return "Rolle gespeichert. Netzisolation und vorhandene DHCP-Server sind nicht geprüft; DHCP bleibt gesperrt."

def network_page(user, token):
    rows = interfaces()
    addresses = ip_addresses()
    roles = network_roles()
    routes = route_info()
    output = []
    for name,status,mac in rows:
        saved = roles.get(name)
        role = saved[1] if saved and saved[0]==mac else "none"
        label = NETWORK_ROLES.get(role,"Nicht zugeordnet")
        if saved and saved[0]!=mac:
            label += " (MAC geändert)"
        action = esc(label)
        if user["role"]=="admin" and name!="lo":
            options = "".join('<option value="'+key+'"'+(" selected" if key==role else "")+'>'+esc(title)+'</option>' for key,title in NETWORK_ROLES.items())
            action += '<form method="post" action="/network">'+hidden_csrf(token)+'<input type="hidden" name="interface" value="'+esc(name)+'"><select name="role">'+options+'</select><button>Speichern</button></form>'
        output.append("<tr>"+"".join("<td>"+esc(x)+"</td>" for x in (name,status,mac,addresses.get(name,"Nicht verfügbar"),interface_speed(name)))+"<td>"+action+"</td></tr>")
    return ("<h1>Netzwerkverwaltung</h1><section><h2>Schnittstellen</h2><p>Rollen sind nur Vormerkungen. IP-Adressen und Dienste werden nicht geändert.</p>"
            "<table><tr><th>Schnittstelle</th><th>Status</th><th>MAC</th><th>IPv4 / IPv6</th><th>Link</th><th>Rolle</th></tr>"+"".join(output)+"</table></section>"
            "<section><h2>Standardrouten</h2>"+table([("IP-Version","Gateway","Schnittstelle","Metrik")]+routes)+("<p>Keine Route erkannt oder Abfrage nicht verfügbar.</p>" if not routes else "")+
            "<h2>DNS-Resolver</h2><p>"+esc(", ".join(dns_servers()) or "Nicht verfügbar")+" (aus /etc/resolv.conf; ggf. lokaler Stub)</p></section>"
            "<section><h2>PXE-Sicherheitsprüfung</h2><p>"+esc(pxe_precheck(rows,roles,routes))+"</p><p>DHCP-Erkennung noch nicht implementiert. Diese Prüfung ist keine Freigabe zur DHCP-Aktivierung.</p></section>")

PXE_UNITS = ("openit-boot.service","openit-tftp.service","openit-pxe.service")
SYSTEM_SERVICES = (*PXE_UNITS,"openit-servicebox.service","dnsmasq.service","tftpd-hpa.service","nginx.service","clamav-daemon.service","clamav-freshclam.service","lldpd.service","smbd.service","zabbix-agent2.service","ssh.service")

def read_command(args, timeout=5):
    try:
        return subprocess.run(args,capture_output=True,text=True,timeout=timeout,check=False)
    except (OSError,subprocess.SubprocessError):
        return None

def service_inventory():
    rows = []
    for unit in SYSTEM_SERVICES:
        result = read_command(["/usr/bin/systemctl","show","--property=LoadState,ActiveState,SubState,UnitFileState","--",unit])
        properties = dict(line.split("=",1) for line in result.stdout.splitlines() if "=" in line) if result and result.returncode==0 else {}
        rows.append((unit,properties.get("LoadState","Unbekannt"),properties.get("ActiveState","Unbekannt"),properties.get("SubState","Unbekannt"),properties.get("UnitFileState","Unbekannt")))
    return rows

def cpu_usage():
    def sample():
        values = [int(x) for x in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
        return sum(values),values[3]+values[4]
    try:
        total1,idle1 = sample()
        time.sleep(0.2)
        total2,idle2 = sample()
        return round(100*(1-(idle2-idle1)/(total2-total1)),1) if total2>total1 else None
    except (OSError,ValueError,IndexError):
        return None

def os_details():
    try:
        data = dict(line.split("=",1) for line in Path("/etc/os-release").read_text().splitlines() if "=" in line and not line.startswith("#"))
        os_name = data.get("PRETTY_NAME","Unbekannt").strip('"')
    except OSError:
        os_name = "Unbekannt"
    model = ""
    for path in ("/proc/device-tree/model","/sys/class/dmi/id/product_name"):
        try:
            model = Path(path).read_bytes().decode("utf-8",errors="replace").strip("\x00\n ")
            if model:
                break
        except OSError:
            pass
    virt = read_command(["/usr/bin/systemd-detect-virt"])
    virtualization = virt.stdout.strip() if virt and virt.stdout.strip() else "Unbekannt"
    return [("Betriebssystem",os_name),("Kernel",platform.release()),("Architektur",platform.machine()),("Hardwaremodell",model or "Unbekannt"),("Virtualisierung",virtualization),("Laufzeit",uptime())]

def block_devices():
    result = read_command(["/usr/bin/lsblk","-J","-b","-o","NAME,TYPE,SIZE,FSTYPE,MOUNTPOINT"])
    if not result or result.returncode!=0:
        return None
    try:
        data = json.loads(result.stdout)
        rows = []
        def visit(dev,depth=0):
            rows.append(("  "*depth+str(dev.get("name","")),dev.get("type") or "",str(round(int(dev.get("size") or 0)/1024**3,2))+" GiB",dev.get("fstype") or "",dev.get("mountpoint") or ""))
            for child in dev.get("children",[]):
                visit(child,depth+1)
        for dev in data["blockdevices"]:
            visit(dev)
        return rows
    except (ValueError,TypeError,KeyError):
        return None

def pending_updates():
    result = read_command(["/usr/bin/apt","list","--upgradable"],timeout=10)
    if not result or result.returncode!=0:
        return None
    return [line for line in result.stdout.splitlines() if "/" in line and "[upgradable" in line]

def service_log():
    result = read_command(["/usr/bin/journalctl","--no-pager","-q","-u","openit-servicebox.service","-n","50","-o","short-iso"],timeout=5)
    if not result or result.returncode!=0:
        return "Journal nicht lesbar."
    return result.stdout.strip() or "Keine lesbaren Einträge; der Dienstbenutzer hat möglicherweise keinen Journalzugriff."

def system_checks():
    checks = []
    try:
        with db() as c:
            ok = c.execute("PRAGMA quick_check(1)").fetchone()[0]=="ok"
        checks.append(("SQLite","OK" if ok else "Fehler"))
    except sqlite3.Error:
        checks.append(("SQLite","Fehler"))
    checks.append(("Datenspeicher","Schreibbar" if os.access(STATE,os.W_OK) else "Nicht schreibbar"))
    checks.append(("Freier Systemspeicher",str(round(shutil.disk_usage("/").free/1024**3,1))+" GiB"))
    for path in ("/usr/sbin/ip","/usr/bin/systemctl","/usr/bin/dpkg-query","/usr/bin/lsblk"):
        checks.append((path,"Vorhanden" if os.access(path,os.X_OK) else "Fehlt"))
    return checks

def hardware_disk_inventory():
    result = read_command(["/usr/bin/lsblk","-J","-b","-d","-o","NAME,TYPE,SIZE,TRAN,MODEL,SERIAL"])
    if not result or result.returncode:
        return []
    try:
        return [row for row in json.loads(result.stdout)["blockdevices"] if row.get("type")=="disk"]
    except (ValueError,TypeError,KeyError):
        return []

def smart_result_html(result):
    data = result.get("smart") or {}
    status = data.get("smart_status",{}).get("passed")
    health = "Bestanden" if status is True else "WARNUNG – SMART nicht bestanden" if status is False else "Nicht verfügbar"
    rows = [("SMART-Gesamtstatus",health),("Diagnoseverfahren",result.get("transport","auto"))]
    for key,label in (("model_name","Modell"),("serial_number","Seriennummer"),("firmware_version","Firmware")):
        if key in data:
            rows.append((label,data[key]))
    nvme = data.get("nvme_smart_health_information_log") or {}
    temp = data.get("temperature",{}).get("current",nvme.get("temperature"))
    hours = data.get("power_on_time",{}).get("hours",nvme.get("power_on_hours"))
    for label,value,unit in (("Temperatur",temp," °C"),("Betriebsstunden",hours," h"),("NVMe-Verbrauch",nvme.get("percentage_used")," %"),("NVMe-Medienfehler",nvme.get("media_errors"),""),("NVMe-kritische Warnung",nvme.get("critical_warning"),"")):
        if value is not None:
            rows.append((label,str(value)+unit))
    labels = {5:"Neu zugewiesene Sektoren",197:"Schwebende Sektoren",198:"Nicht korrigierbare Sektoren"}
    for attr in data.get("ata_smart_attributes",{}).get("table",[]):
        if attr.get("id") in labels:
            rows.append((labels[attr["id"]],attr.get("raw",{}).get("string","Unbekannt")))
    return table(rows)+"<details><summary>Technische Diagnoseausgabe</summary><pre>"+esc(result.get("message",""))+"</pre></details>"

def memory_metrics():
    try:
        values = {line.split(":")[0]:int(line.split()[1])*1024 for line in Path("/proc/meminfo").read_text().splitlines() if line.startswith(("MemTotal:","MemAvailable:"))}
        total = values["MemTotal"]
        used = max(0,min(total,total-values["MemAvailable"]))
        return used,total
    except (OSError,ValueError,KeyError,IndexError):
        return None

def metric_card(label,value,detail="",percent=None):
    content = '<div class="metric">'+esc(label)+'<strong>'+esc(value)+'</strong><small>'+esc(detail)+'</small>'
    if percent is not None:
        content += '<progress max="100" value="'+str(max(0,min(100,percent)))+'"></progress>'
    return content+"</div>"

def hardware_dashboard():
    cpu = cpu_usage()
    mem = memory_metrics()
    disk = shutil.disk_usage("/")
    cards = metric_card("CPU-Auslastung",str(cpu)+" %" if cpu is not None else "Nicht verfügbar",str(os.cpu_count() or "?")+" logische CPUs · Kurzzeitmessung",cpu)
    if mem and mem[1]>0:
        used,total = mem
        pct = round(100*used/total,1)
        cards += metric_card("Arbeitsspeicher",str(pct)+" %",f"{used/1024**3:.1f} von {total/1024**3:.1f} GiB",pct)
    else:
        cards += metric_card("Arbeitsspeicher","Nicht verfügbar")
    pct = round(100*disk.used/disk.total,1) if disk.total else 0
    cards += metric_card("Systemdateisystem",str(pct)+" %",f"{disk.free/1024**3:.1f} GiB verfügbar",pct)
    details = dict(os_details())
    cards += metric_card("Virtualisierung",details.get("Virtualisierung","Unbekannt"),details.get("Hardwaremodell",""))
    return '<div class="metrics">'+cards+'</div><p>Momentaufnahme beim Seitenaufruf. In virtuellen Maschinen sind physische Sensoren und SMART-Daten des Hosts gegebenenfalls nicht sichtbar.</p>'

def hardware_page(user,token):
    content = "<h1>Hardwarediagnose</h1>"+hardware_dashboard()+"<section><h2>ServiceBox – Hardware</h2>"+table(os_details())+"</section>"
    for title,command in (("CPU",["/usr/bin/lscpu"]),("Arbeitsspeicher",["/usr/bin/free","-h"]),("Temperaturen",["/usr/bin/sensors"])):
        result = read_command(command)
        content += "<section><details><summary>"+title+" – technische Details</summary><pre>"+esc(result.stdout[:16000] if result and result.returncode==0 else "Nicht verfügbar; Werkzeug oder Sensor fehlt.")+"</pre></details></section>"
    disks = block_devices()
    inventory = hardware_disk_inventory()
    if inventory:
        content += "<section><h2>Datenträger und USB-Anschlüsse</h2>"+table([("Gerät","Anschluss","Modell","Seriennummer","Kapazität")]+[(r.get("name",""),r.get("tran") or "Unbekannt",r.get("model") or "Unbekannt",r.get("serial") or "Unbekannt",str(round(int(r.get("size") or 0)/1024**3,2))+" GiB") for r in inventory])+"<p>USB-Geräte werden beim Seitenaufruf neu erkannt. SMART über USB hängt vom Bridge-Chipsatz ab.</p></section>"
    content += "<section><h2>Lokale Datenträger</h2><p>Nur ServiceBox-Datenträger, nicht die PXE-Clients. SMART-Abfragen starten keine Selbsttests.</p>"
    if disks is not None:
        content += table([("Gerät","Typ","Größe","Dateisystem","Mountpoint")]+disks)
        if user["role"]=="admin":
            for name,kind,*_ in disks:
                if kind!="disk" or not re.fullmatch(r"(?:sd[a-z]+|hd[a-z]+|vd[a-z]+|nvme[0-9]+n[0-9]+|mmcblk[0-9]+)",name):
                    continue
                actions = [("smart-read","SMART lesen")]
                if re.fullmatch(r"nvme[0-9]+n[0-9]+",name):
                    actions.append(("nvme-read","NVMe-Gesundheit lesen"))
                for action,label in actions:
                    content += '<form method="post" action="/hardware">'+hidden_csrf(token)+'<input type="hidden" name="target" value="'+esc(name)+'"><button name="action" value="'+action+'">'+esc(name+" – "+label)+'</button></form>'
    content += "</section><section><h2>Kundenhardware per PXE</h2><p>Memtest86+ prüft den Arbeitsspeicher des gestarteten Clients. SystemRescue bietet weitere lokale Diagnosewerkzeuge.</p><a href='/pxe'>PXE-Bootverwaltung</a></section>"
    return content

def antivirus_status():
    packages = installed_packages() or {}
    result = read_command(["/usr/bin/clamscan","--version"],timeout=10)
    version = result.stdout.strip() if result and result.returncode==0 else "Nicht verfügbar"
    rows = [("ClamAV",packages.get("clamav","Nicht installiert")),("FreshClam",packages.get("clamav-freshclam","Nicht installiert")),("Scanner / Datenbankversion",version)]
    for name in ("main.cvd","main.cld","daily.cvd","daily.cld","bytecode.cvd","bytecode.cld"):
        try:
            modified = Path("/var/lib/clamav",name).stat().st_mtime
            rows.append((name+" – Datei geändert",time.strftime("%d.%m.%Y %H:%M",time.localtime(modified))))
        except OSError:
            pass
    return rows

AV_LOCK = threading.Lock()
AV_PROCESS = None
AV_CANCEL = threading.Event()

def antivirus_inbox():
    path = STATE/"scan-inbox"
    path.mkdir(mode=0o700,exist_ok=True)
    if path.is_symlink() or not path.is_dir() or path.resolve().parent!=STATE.resolve():
        raise ValueError("Prüfbereich ungültig")
    return path

def antivirus_job_state(job,state,message,finished=None):
    with db() as c:
        c.execute("UPDATE antivirus_jobs SET state=?,message=?,finished=? WHERE id=?",(state,message[-24000:],finished,job))

def antivirus_summary(message):
    result = {}
    for key,label in (("files","Scanned files"),("infected","Infected files"),("errors","Total errors"),("signatures","Known viruses")):
        match = re.search(r"(?m)^\s*"+label+r":\s*(\d+)\s*$",message)
        if match:
            result[key] = int(match.group(1))
    return result

def antivirus_final_state(code,message):
    summary = antivirus_summary(message)
    if code not in (0,1) or summary.get("errors",0)>0:
        return "error"
    if code==1:
        return "infected"
    if summary.get("files")==0:
        return "empty"
    if summary.get("files") is None or summary.get("infected")!=0:
        return "error"
    return "done"

def antivirus_scan(job,actor,inbox):
    global AV_PROCESS
    state,message = "error","Scan nicht abgeschlossen"
    try:
        # Fixed path, unprivileged user, no removal/move/copy, no symlink traversal.
        # Limit the retained output, rather than buffering arbitrary scanner output in RAM.
        with tempfile.TemporaryFile(mode="w+b") as output:
            AV_PROCESS = subprocess.Popen(["/usr/bin/clamscan","--recursive=yes","--follow-dir-symlinks=0","--follow-file-symlinks=0","--cross-fs=no","--infected","--stdout",str(inbox)],stdout=output,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C"})
            started = time.monotonic()
            while AV_PROCESS.poll() is None:
                if AV_CANCEL.wait(0.5) or time.monotonic()-started>7200 or output.seek(0,os.SEEK_END)>8*1024**2:
                    AV_PROCESS.terminate()
                    try:
                        AV_PROCESS.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        AV_PROCESS.kill()
                        AV_PROCESS.wait()
                    state = "cancelled" if AV_CANCEL.is_set() else "error"
                    message = "Abgebrochen" if state=="cancelled" else "Zeit- oder Protokolllimit erreicht"
                    break
            else:
                code = AV_PROCESS.returncode
                output.seek(max(0,output.seek(0,os.SEEK_END)-24000))
                message = output.read(24000).decode("utf-8",errors="replace")
                # Even exit 0 is not a guarantee of absence of malware.
                state = antivirus_final_state(code,message)
                if AV_CANCEL.is_set():
                    state = "cancelled"
                message = "Exitcode: "+str(code)+"\n"+message
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        message = str(exc)
    finally:
        AV_PROCESS = None
        try:
            antivirus_job_state(job,state,message,int(time.time()))
            audit(actor,"Virenscan "+state,str(job))
        finally:
            AV_LOCK.release()

def start_antivirus_scan(actor):
    inbox = antivirus_inbox()
    if not os.access("/usr/bin/clamscan",os.X_OK):
        raise ValueError("ClamAV nicht installiert")
    if not AV_LOCK.acquire(blocking=False):
        raise ValueError("Ein Virenscan läuft bereits")
    try:
        AV_CANCEL.clear()
        with db() as c:
            c.execute("UPDATE antivirus_jobs SET state='error',message='Dienstunterbrechung',finished=? WHERE state='running'",(int(time.time()),))
            job = c.execute("INSERT INTO antivirus_jobs(created,actor,state) VALUES (?,?,'running')",(int(time.time()),actor)).lastrowid
        threading.Thread(target=antivirus_scan,args=(job,actor,inbox),daemon=True).start()
    except Exception:
        AV_LOCK.release()
        raise

ANTIVIRUS_STATUS_JS = """
let avPending = false;
async function refreshAntivirus() {
    const panel = document.getElementById('antivirus-status');
    if (!panel || avPending || panel.contains(document.activeElement)) return;
    avPending = true;
    try {
        const response = await fetch('/antivirus-status', {cache:'no-store'});
        if (!response.ok || response.redirected) return;
        const html = await response.text();
        if (panel.contains(document.activeElement)) return;
        const opened = new Set(Array.from(panel.querySelectorAll('details[open]')).map(x=>x.id));
        if (panel.innerHTML !== html) {
            panel.innerHTML = html;
            panel.querySelectorAll('details').forEach(x=>{if(opened.has(x.id)) x.open=true;});
        }
    } catch (error) {
        // Keep the last known state; manual refresh remains available.
    } finally { avPending = false; }
}
setInterval(refreshAntivirus, 2000);
"""

def antivirus_jobs_html(user,token,fragment=False):
    content = "<h2>Lokaler Prüfbereich – ClamAV</h2><p>Nur separat bereitgestellte Dateien in "+esc(STATE/"scan-inbox")+". Kein USB-Mount, keine Löschung oder Quarantäne. Scanumfang und Ausschlüsse beachten; keine Garantie der Schadsoftwarefreiheit.</p>"
    if user["role"]=="admin":
        action = "cancel" if AV_LOCK.locked() else "scan"
        content += '<form method="post" action="/antivirus">'+hidden_csrf(token)+'<button name="action" value="'+action+'">'+("Abbrechen" if action=="cancel" else "Prüfbereich scannen")+'</button></form>'
    content += '<p><a href="/antivirus">Status aktualisieren</a></p>'
    with db() as c:
        rows = c.execute("SELECT * FROM antivirus_jobs ORDER BY id DESC LIMIT 20").fetchall()
    for index,row in enumerate(rows):
        state = row["state"]
        summary = antivirus_summary(row["message"])
        if state=="running" and not AV_LOCK.locked():
            state = "error"
        if state=="done" and summary.get("files")==0:
            state = "empty"
        label = {"running":"Scan läuft","done":"Keine gemeldeten Funde","infected":"Funde gemeldet","error":"Fehler / unterbrochen","cancelled":"Abgebrochen","empty":"Keine Dateien geprüft"}.get(state,state)
        color = {"infected":"#a61b29","done":"#166534","empty":"#92400e","error":"#a61b29"}.get(state,"#334155")
        elapsed = max(0,(row["finished"] or int(time.time()))-row["created"])
        content += '<article style="border-top:1px solid #dce4ec;padding:12px 0"><strong style="color:'+color+'">Auftrag '+str(row["id"])+" · "+esc(label)+"</strong><p>"+esc(time.strftime("%d.%m.%Y %H:%M",time.localtime(row["created"])))+" · Laufzeit: "+str(elapsed)+" s</p>"
        if state=="running":
            content += "<progress></progress><p>Scanner arbeitet; Gesamtfortschritt noch nicht messbar.</p>"
        else:
            metrics = [("Geprüfte Dateien",summary.get("files","Unbekannt")),("Gemeldete Funde",summary.get("infected","Unbekannt")),("Gemeldete Fehler",summary.get("errors","Nicht angegeben"))]
            content += '<div class="metrics">'+''.join(metric_card(title,value) for title,value in metrics)+'</div>'
        findings = [line for line in row["message"].splitlines() if line.endswith(" FOUND")]
        if findings:
            content += "<h3>Gemeldete Funde (aus gespeichertem Protokoll)</h3>"+table([("Datei / Signatur",)]+[(line,) for line in findings[:100]])
            content += "<p>Nur Anzeige; Protokoll kann gekürzt sein. Keine Bereinigungsfreigabe.</p>"
        content += '<details id="av-job-'+str(row["id"])+'"><summary>Technisches Scanprotokoll</summary><pre>'+esc(row["message"])+"</pre></details></article>"
    if fragment:
        return content
    return '<section><div id="antivirus-status">'+content+'</div><script src="/antivirus-status.js" defer></script></section>'

def antivirus_page(user,token):
    content = "<h1>Virenscanner</h1><section><h2>ClamAV und Signaturen</h2>"+table(antivirus_status())+"<p>Dateizeitstempel sind kein Nachweis aktueller Signaturen. Nach Einrichtung sind lokale Scans auch offline möglich.</p>"
    content += "<p>Einrichtung auf der Serverkonsole: <code>sudo apt install clamav clamav-freshclam</code></p>"
    if user["role"]=="admin":
        for action,label in (("start","FreshClam starten"),("restart","FreshClam neu starten"),("stop","FreshClam stoppen")):
            content += '<form method="post" action="/service-action">'+hidden_csrf(token)+'<input type="hidden" name="unit" value="clamav-freshclam.service"><button name="action" value="'+action+'">'+label+'</button></form>'
    content += "</section><section><h2>USB-Datenträger</h2><p>Inventar beim Seitenaufruf. Kein automatischer Mount und noch kein Scan von Kundendatenträgern.</p>"
    inventory = [r for r in hardware_disk_inventory() if r.get("tran")=="usb"]
    content += table([("Gerät","Modell","Seriennummer","Kapazität")]+[(r.get("name",""),r.get("model") or "Unbekannt",r.get("serial") or "Unbekannt",str(round(int(r.get("size") or 0)/1024**3,2))+" GiB") for r in inventory]) if inventory else "<p>Keine USB-Datenträger erkannt.</p>"
    return content+"</section>"+antivirus_jobs_html(user,token)+"<section><h2>Live-Virenscanner über PXE</h2><p>Geplant. Noch keine bootfähige Scanner-Umgebung.</p></section>"

def system_page(user, token=""):
    cpu = cpu_usage()
    disks = block_devices()
    updates = pending_updates()
    content = "<h1>Systemverwaltung</h1><section><h2>Systeminformationen</h2>"+table(os_details()+[("CPU-Auslastung (Kurzzeitmessung)",str(cpu)+" %" if cpu is not None else "Unbekannt")])+"</section>"
    content += "<section><h2>Dienstübersicht</h2><p>Nur Statusabfrage. Keine Dienste werden gestartet, gestoppt oder installiert.</p>"+table([("Dienst","Ladestatus","Aktiv","Detail","Autostart")]+service_inventory())+"</section>"
    content += "<section><h2>Datenträger</h2>"+(table([("Gerät","Typ","Größe","Dateisystem","Mountpoint")]+disks) if disks is not None else "<p>Abfrage nicht verfügbar.</p>")+"</section>"
    content += "<section><h2>Verfügbare Paketupdates</h2><p>Aus dem lokalen APT-Paketindex; keine automatische Aktualisierung.</p>"+("<p>Abfrage nicht verfügbar.</p>" if updates is None else "<p>"+str(len(updates))+" Paket(e)</p><pre>"+esc("\n".join(updates[:100]))+"</pre>")+"</section>"
    content += "<section><h2>Selbsttest</h2>"+table(system_checks())+"</section>"
    if user["role"]=="admin":
        content += '<section><h2>Freigegebene Dienstaktionen</h2><p>Nur FreshClam, sofern bereits installiert. Kein DHCP, TFTP oder SSH.</p>'
        for action,label in (("start","Starten"),("stop","Stoppen"),("restart","Neu starten")):
            content += '<form method="post" action="/service-action">'+hidden_csrf(token)+'<input type="hidden" name="unit" value="clamav-freshclam.service"><input type="hidden" name="action" value="'+action+'"><button>FreshClam '+label+'</button></form>'
        content += "</section>"
        content += "<section><h2>ServiceBox-Journal</h2><pre>"+esc(service_log())+"</pre><p>Nur lesbare Einträge des eigenen Dienstes. Vollständiges Journal bleibt der Serverkonsole vorbehalten.</p></section>"
    return content

# Privileged operations use a separate root service with a fixed allowlist.
SAFE_PACKAGES = ("nmap","smartmontools","nvme-cli","testdisk","gddrescue","yara","rsync","borgbackup","ipxe","tcpdump")
HELPER_SOCKET = "/run/openit-helper/control.sock"
def helper_request(action, target):
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
            s.settimeout(180)
            s.connect(HELPER_SOCKET)
            s.sendall((json.dumps({"action":action,"target":target})+"\n").encode())
            with s.makefile("rb") as stream:
                return json.loads(stream.readline(131072))
    except (OSError,ValueError):
        return {"ok":False,"message":"Helper nicht erreichbar oder Zeitlimit überschritten."}

def software_page(user, token):
    packages = installed_packages()
    rows = []
    for name in SAFE_PACKAGES:
        status = "Unbekannt" if packages is None else packages.get(name,"Nicht installiert")
        action = ""
        if user["role"]=="admin":
            action = '<form method="post" action="/software">'+hidden_csrf(token)+'<input type="hidden" name="package" value="'+name+'"><button>Installieren / aktualisieren</button></form>'
        rows.append("<tr><td>"+name+"</td><td>"+esc(status)+"</td><td>"+action+"</td></tr>")
    return "<h1>Softwarecenter</h1><section><p>Nur freigegebene Pakete aus den konfigurierten Debian-Quellen. DHCP, TFTP, Samba und andere Netzwerkdienste bleiben von der automatischen Installation ausgeschlossen.</p><table><tr><th>Paket</th><th>Version</th><th>Aktion</th></tr>"+"".join(rows)+"</table></section>"

UPLOAD_LOCK = threading.RLock()
MAX_BOOT_FILE = 16 * 1024**3
MIN_FREE = 2 * 1024**3

def valid_boot_name(name):
    return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",name)) and name.lower()!="menu.ipxe"

def import_boot_stream(name,stream,size,expected=""):
    if not valid_boot_name(name) or not 0<size<=MAX_BOOT_FILE:
        raise ValueError("Dateiname oder Dateigroesse ungueltig")
    if expected and not re.fullmatch(r"[a-fA-F0-9]{64}",expected):
        raise ValueError("SHA256 ungueltig")
    root = boot_root()
    if not UPLOAD_LOCK.acquire(blocking=False):
        raise ValueError("Ein Upload laeuft bereits")
    tmp = None
    try:
        if (root/name).exists() or (root/name).is_symlink():
            raise ValueError("Datei existiert bereits")
        if shutil.disk_usage(root).free-size<MIN_FREE:
            raise ValueError("Nicht genug Speicherplatz (2 GiB Reserve)")
        digest = hashlib.sha256()
        with tempfile.NamedTemporaryFile(dir=root,prefix=".upload-",delete=False) as out:
            tmp = Path(out.name)
            remaining = size
            while remaining:
                chunk = stream.read(min(1024*1024,remaining))
                if not chunk:
                    raise ValueError("Upload unvollstaendig")
                out.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
            out.flush()
            os.fsync(out.fileno())
        actual = digest.hexdigest()
        if expected and not hmac.compare_digest(expected.lower(),actual):
            raise ValueError("SHA256 stimmt nicht ueberein")
        os.link(tmp,root/name)
        return actual
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
        UPLOAD_LOCK.release()

def boot_checksum(name):
    with UPLOAD_LOCK:
        with boot_file(name).open("rb") as stream:
            return hashlib.file_digest(stream,"sha256").hexdigest()

def delete_boot_file(name,actor):
    if not valid_boot_name(name) or (name in MEMTEST_FILES and memtest_enabled()):
        raise ValueError("Datei geschuetzt oder ungueltig")
    with UPLOAD_LOCK:
        with db() as c:
            c.execute("BEGIN IMMEDIATE")
            if c.execute("SELECT 1 FROM boot_entries WHERE kernel=? OR initrd=? OR instr(args,?)>0",(name,name,name)).fetchone():
                raise ValueError("Datei wird von einem Bootprofil verwendet")
            if any(name in systemrescue_required(row["kernel"]) for row in c.execute("SELECT kernel FROM boot_entries")):
                raise ValueError("Datei wird von einem SystemRescue-Bootprofil verwendet")
            boot_file(name).unlink()
    audit(actor,"Bootdatei geloescht",name)

def delete_boot_profile(entry,actor):
    with db() as c:
        result = c.execute("DELETE FROM boot_entries WHERE id=? AND enabled=0",(entry,))
        if result.rowcount!=1:
            raise ValueError("Profil fehlt oder ist aktiv")
    audit(actor,"Bootprofil geloescht",str(entry))

def validate_boot_network(address):
    ip = ipaddress.IPv4Address(address)
    if not any(ip in ipaddress.IPv4Network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")):
        raise ValueError("Private IPv4-Adresse erforderlich")
    selected = [(name,mac) for name,status,mac in interfaces() if status=="up" and network_roles().get(name)==(mac,"pxe")]
    if len(selected)!=1:
        raise ValueError("Genau eine aktive PXE-Schnittstelle erforderlich")
    name,mac = selected[0]
    def ip_json(*args):
        return json.loads(subprocess.run(["/usr/sbin/ip","-j",*args],capture_output=True,text=True,timeout=5,check=True).stdout)
    for family in ("-4","-6"):
        if any(r.get("dev")==name for r in ip_json(family,"route","show","default")):
            raise ValueError("PXE-Schnittstelle hat eine Standardroute")
    rows = ip_json("-4","address","show")
    matches = [ipaddress.IPv4Interface(str(x["local"])+"/"+str(x["prefixlen"])) for r in rows if r["ifname"]==name for x in r.get("addr_info",[]) if x.get("local")==str(ip)]
    if len(matches)!=1 or not 16<=matches[0].network.prefixlen<=30:
        raise ValueError("Adresse muss auf PXE-Schnittstelle liegen (/16 bis /30)")
    network = matches[0].network
    for r in rows:
        if r["ifname"]!=name:
            for x in r.get("addr_info",[]):
                if x.get("family")=="inet" and network.overlaps(ipaddress.IPv4Interface(str(x["local"])+"/"+str(x["prefixlen"])).network):
                    raise ValueError("PXE-Netz überschneidet sich mit anderer Schnittstelle")
    return network

class BootHTTPHandler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(30)

    def do_GET(self):
        try:
            network = validate_boot_network(self.server.server_address[0])
            if network!=self.server.boot_network or ipaddress.IPv4Address(self.client_address[0]) not in network:
                self.send_error(403)
                return
        except (ValueError,OSError,subprocess.SubprocessError,KeyError):
            self.send_error(503)
            return
        path = urlsplit(self.path).path
        if path=="/menu.ipxe":
            body = boot_menu().encode()
            self.send_response(200)
            self.send_header("Content-Type","text/plain")
            self.send_header("Content-Length",str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        name = systemrescue_http_name(path) or path.removeprefix("/")
        try:
            if not valid_boot_name(name):
                raise ValueError()
            p = boot_file(name)
            with p.open("rb") as stream:
                size = os.fstat(stream.fileno()).st_size
                self.send_response(200)
                self.send_header("Content-Type","application/octet-stream")
                self.send_header("Content-Length",str(size))
                self.end_headers()
                shutil.copyfileobj(stream,self.wfile,1024*1024)
        except (ValueError,FileNotFoundError):
            self.send_error(404)
        except (BrokenPipeError,ConnectionResetError,TimeoutError):
            pass

BOOT_LOADERS = ("undionly.kpxe","ipxe.efi","ipxe-arm64.efi")

def loader_inventory():
    rows = []
    for name in BOOT_LOADERS:
        try:
            p = boot_file(name)
            with p.open("rb") as stream:
                header = stream.read(4096)
            # Basic format screening, not proof of authenticity or bootability.
            if name.endswith(".efi"):
                offset = int.from_bytes(header[60:64],"little")
                machine = 0xaa64 if name=="ipxe-arm64.efi" else 0x8664
                valid = (len(header)>=64 and header[:2]==b"MZ" and offset>=64
                         and header[offset:offset+4]==b"PE\x00\x00"
                         and header[offset+4:offset+6]==machine.to_bytes(2,"little"))
            else:
                valid = len(header)>=512
            rows.append((name,"Formatvorprüfung OK" if valid else "Format ungeprüft/abweichend",p.stat().st_size))
        except (ValueError,OSError):
            rows.append((name,"Fehlt",0))
    return rows

def boot_plan(address):
    network = validate_boot_network(address)
    # Configuration preview only: no files written, no daemons started.
    address = str(ipaddress.IPv4Address(address))
    role = network_roles()
    name = next(n for n,s,m in interfaces() if s=="up" and role.get(n)==(m,"pxe"))
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}",name):
        raise ValueError("Schnittstellenname nicht unterstützt")
    return "\n".join([
        "# TFTP-only preview; no DHCP range or DNS listener",
        "port=0","interface="+name,"except-interface=lo","listen-address="+address,"bind-interfaces",
        "enable-tftp="+name,"tftp-root=/srv/openit-servicebox/tftp",
        "# DHCP must be configured separately by an authorized administrator.",
        "# BIOS x86: undionly.kpxe",
        "# UEFI x86-64: ipxe.efi",
        "# UEFI ARM64: ipxe-arm64.efi (if supported by firmware)",
        "# Already running iPXE: http://"+address+":8081/menu.ipxe",
        "# Test subnet: "+str(network),""])

def dhcp_plan(address,mode,start="",end=""):
    network = validate_boot_network(address)
    ip = ipaddress.IPv4Address(address)
    if mode not in ("dhcp","proxy"):
        raise ValueError("Unbekannter DHCP-Modus")
    lines = boot_plan(address).splitlines()
    lines[0] = "# Vorschau: nur isoliertes Testnetz; NICHT automatisch aktivieren"
    if mode=="dhcp":
        first,last = ipaddress.IPv4Address(start),ipaddress.IPv4Address(end)
        if not (network.network_address < first <= last < network.broadcast_address):
            raise ValueError("DHCP-Bereich ausserhalb nutzbarer Adressen")
        if first<=ip<=last or int(last)-int(first)>1023:
            raise ValueError("DHCP-Bereich enthaelt Serveradresse oder ist zu gross")
        lines.extend(["dhcp-range="+str(first)+","+str(last)+","+str(network.netmask)+",1h",
                      "dhcp-option=3","dhcp-option=6"])
    else:
        if start or end:
            raise ValueError("ProxyDHCP vergibt keine IP-Adressen")
        lines.append("dhcp-range="+str(network.network_address)+",proxy")
    lines.extend(["dhcp-match=set:ipxe,175",
                  "dhcp-match=set:bios,option:client-arch,0",
                  "dhcp-match=set:efi64,option:client-arch,7",
                  "dhcp-match=set:efi64,option:client-arch,9",
                  "dhcp-match=set:efiarm,option:client-arch,11"])
    url = "http://"+str(ip)+":8081/menu.ipxe"
    if mode=="dhcp":
        lines.extend(["dhcp-boot=tag:ipxe,"+url,
                      "dhcp-boot=tag:!ipxe,tag:bios,undionly.kpxe",
                      "dhcp-boot=tag:!ipxe,tag:efi64,ipxe.efi",
                      "dhcp-boot=tag:!ipxe,tag:efiarm,ipxe-arm64.efi"])
    else:
        lines.extend(["pxe-service=tag:!ipxe,X86PC,OpenIT-BIOS,undionly.kpxe",
                      "pxe-service=tag:!ipxe,BC_EFI,OpenIT-UEFI,ipxe.efi",
                      "pxe-service=tag:!ipxe,X86-64_EFI,OpenIT-UEFI,ipxe.efi",
                      "pxe-service=tag:!ipxe,ARM64_EFI,OpenIT-ARM64,ipxe-arm64.efi",
                      "# ProxyDHCP: iPXE-Menue per eingebettetem Skript oder manuellem chain: "+url])
    lines.extend(["log-dhcp","# Vor Einsatz: dnsmasq --test, Dateirechte und Netzisolation pruefen.",""])
    return "\n".join(lines)

def dhcp_local_status():
    result = read_command(["/usr/bin/ss","-H","-lun"])
    if result is None or result.returncode:
        return "Lokale UDP-Portprüfung nicht verfügbar."
    ports = []
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields)>=5 and fields[3].rsplit(":",1)[-1] in ("67","69","4011"):
            ports.append(fields[3])
    return "Lokale Listener: "+(", ".join(ports) if ports else "keine auf UDP 67/69/4011 erkannt")+". Externe DHCP-Server werden damit nicht erkannt."

def serve_boot(address):
    network = validate_boot_network(address)
    with ThreadingHTTPServer((address,8081),BootHTTPHandler) as server:
        server.boot_network = network
        print("Boot-HTTP aktiv: http://"+address+":8081/menu.ipxe",flush=True)
        server.serve_forever()

def boot_root():
    return STATE / "boot-library"

def boot_file(name):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",name) or name in (".",".."):
        raise ValueError("Ungültiger Dateiname")
    p = boot_root()/name
    if p.is_symlink() or not p.is_file():
        raise ValueError("Datei nicht vorhanden")
    return p

def boot_entries():
    with db() as c:
        return c.execute("SELECT * FROM boot_entries ORDER BY id").fetchall()

def add_boot_entry(title,kernel,initrd,args,actor):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,79}",title):
        raise ValueError("Ungültiger Titel")
    if len(args)>512 or not re.fullmatch(r"[A-Za-z0-9 /.,_:=+@%-]*",args):
        raise ValueError("Ungültige Kernelparameter")
    if not kernel or any(name and name.lower().endswith((".iso",".ipxe")) for name in (kernel,initrd)):
        raise ValueError("Kernel erforderlich; ISO ist kein Kernel")
    with UPLOAD_LOCK, db() as c:
        for name in (kernel,initrd):
            if name:
                boot_file(name)
        c.execute("INSERT INTO boot_entries(title,kernel,initrd,args) VALUES (?,?,?,?)",(title,kernel,initrd,args))
    audit(actor,"Bootprofil angelegt",title)

def toggle_boot_entry(entry,enabled,actor):
    if enabled not in (0,1):
        raise ValueError("Ungültiger Status")
    with db() as c:
        row = c.execute("SELECT * FROM boot_entries WHERE id=?",(entry,)).fetchone()
        if not row:
            raise ValueError("Profil fehlt")
        if enabled:
            boot_file(row["kernel"])
            if row["initrd"]:
                boot_file(row["initrd"])
            if row["kernel"].startswith(("clonezilla-","gparted-")):
                boot_file(row["kernel"].removesuffix("-vmlinuz")+"-filesystem.squashfs")
            for name in systemrescue_required(row["kernel"]):
                boot_file(name)
        c.execute("UPDATE boot_entries SET enabled=? WHERE id=?",(enabled,entry))
    audit(actor,"Bootprofil geändert",str(entry))

def clonezilla_import(iso,expected,address,actor):
    return debian_live_import("clonezilla",iso,expected,address,actor)

def debian_live_import(kind,iso,expected,address,actor):
    titles = {"clonezilla":"Clonezilla Live","gparted":"GParted Live"}
    if kind not in titles:
        raise ValueError("Unbekanntes Rettungssystem")
    title = titles[kind]
    if not valid_boot_name(iso) or not iso.lower().endswith(".iso"):
        raise ValueError(title+"-ISO auswählen")
    if not re.fullmatch(r"[a-fA-F0-9]{64}",expected):
        raise ValueError("Offizielle SHA256-Prüfsumme erforderlich")
    validate_boot_network(address)
    address = str(ipaddress.IPv4Address(address))
    digest = expected.lower()
    prefix = kind+"-"+digest[:16]
    names = [prefix+"-vmlinuz",prefix+"-initrd.img",prefix+"-filesystem.squashfs"]
    paths = ("/live/vmlinuz","/live/initrd.img","/live/filesystem.squashfs")
    if not UPLOAD_LOCK.acquire(blocking=False):
        raise ValueError("Dateiverarbeitung läuft bereits")
    published = []
    try:
        source = boot_file(iso)
        with source.open("rb") as stream:
            actual = hashlib.file_digest(stream,"sha256").hexdigest()
        if not hmac.compare_digest(actual,digest):
            raise ValueError("SHA256 der ISO stimmt nicht überein")
        if any((boot_root()/n).exists() or (boot_root()/n).is_symlink() for n in names):
            raise ValueError("Bootdateien bereits vorhanden")
        if shutil.disk_usage(boot_root()).free < source.stat().st_size*2+MIN_FREE:
            raise ValueError("Zu wenig Speicherplatz für Extraktion")
        with tempfile.TemporaryDirectory(prefix="."+kind+"-",dir=boot_root()) as tmp:
            for path,name in zip(paths,names):
                target = Path(tmp)/name
                result = subprocess.run(["/usr/bin/xorriso","-osirrox","on","-indev",str(source),"-extract",path,str(target)],capture_output=True,text=True,timeout=600)
                if result.returncode or target.is_symlink() or not target.is_file() or not target.stat().st_size:
                    raise ValueError("ISO-Extraktion fehlgeschlagen: "+path+" "+result.stderr[-1000:])
            with (Path(tmp)/names[2]).open("rb") as stream:
                if stream.read(4)!=b"hsqs":
                    raise ValueError("Kein SquashFS-Dateisystem erkannt")
            for name in names:
                os.link(Path(tmp)/name,boot_root()/name)
                published.append(boot_root()/name)
            args = "boot=live username=user union=overlay config components noswap edd=on nomodeset ocs_live_run=ocs-live-general ocs_live_batch=no net.ifnames=0 nosplash noprompt fetch=http://"+address+":8081/"+names[2]
            if kind == "gparted":
                args = "boot=live config components union=overlay username=user noswap noeject net.ifnames=0 fetch=http://"+address+":8081/"+names[2]
            args = clonezilla_network_args(args)
            with db() as c:
                c.execute("INSERT INTO boot_entries(title,kernel,initrd,args,enabled) VALUES (?,?,?,?,0)",(title+" "+digest[:8],names[0],names[1],args))
    except Exception:
        for path in published:
            path.unlink(missing_ok=True)
        raise
    finally:
        UPLOAD_LOCK.release()
    audit(actor,title+" importiert",iso)

def systemrescue_import(iso,expected,address,actor):
    if not valid_boot_name(iso) or not iso.lower().endswith(".iso"):
        raise ValueError("SystemRescue-ISO auswählen")
    if not re.fullmatch(r"[a-fA-F0-9]{64}",expected):
        raise ValueError("Offizielle SHA256-Prüfsumme erforderlich")
    validate_boot_network(address)
    address = str(ipaddress.IPv4Address(address))
    digest = expected.lower()
    prefix = "systemrescue-"+digest[:16]
    names = [prefix+s for s in ("-vmlinuz","-initrd.img","-airootfs.sfs","-airootfs.sha512")]
    paths = ("/sysresccd/boot/x86_64/vmlinuz","/sysresccd/boot/x86_64/sysresccd.img","/sysresccd/x86_64/airootfs.sfs","/sysresccd/x86_64/airootfs.sha512")
    if not UPLOAD_LOCK.acquire(blocking=False):
        raise ValueError("Dateiverarbeitung läuft bereits")
    published = []
    try:
        source = boot_file(iso)
        with source.open("rb") as stream:
            if not hmac.compare_digest(hashlib.file_digest(stream,"sha256").hexdigest(),digest):
                raise ValueError("SHA256 der ISO stimmt nicht überein")
        if any((boot_root()/n).exists() or (boot_root()/n).is_symlink() for n in names):
            raise ValueError("Bootdateien bereits vorhanden")
        if shutil.disk_usage(boot_root()).free < source.stat().st_size*2+MIN_FREE:
            raise ValueError("Zu wenig Speicherplatz für Extraktion")
        with tempfile.TemporaryDirectory(prefix=".systemrescue-",dir=boot_root()) as tmp:
            for path,name in zip(paths,names):
                target = Path(tmp)/name
                result = subprocess.run(["/usr/bin/xorriso","-osirrox","on","-indev",str(source),"-extract",path,str(target)],capture_output=True,text=True,timeout=600)
                if result.returncode or target.is_symlink() or not target.is_file() or not target.stat().st_size:
                    raise ValueError("ISO-Extraktion fehlgeschlagen: "+path+" "+result.stderr[-1000:])
            checksum = Path(tmp)/names[3]
            if checksum.stat().st_size>4096:
                raise ValueError("Ungültige SHA512-Datei")
            match = re.fullmatch(r"([a-fA-F0-9]{128})[ \t]+\*?airootfs\.sfs\s*",checksum.read_text(encoding="ascii"))
            if not match:
                raise ValueError("Ungültige SHA512-Datei")
            with (Path(tmp)/names[2]).open("rb") as stream:
                if stream.read(4)!=b"hsqs":
                    raise ValueError("Kein SquashFS-Dateisystem erkannt")
                stream.seek(0)
                if not hmac.compare_digest(hashlib.file_digest(stream,"sha512").hexdigest(),match.group(1).lower()):
                    raise ValueError("SHA512 des Live-Dateisystems stimmt nicht überein")
            for name in names:
                os.link(Path(tmp)/name,boot_root()/name)
                published.append(boot_root()/name)
            args = "archisobasedir="+prefix+" ip=dhcp BOOTIF=01-${net0/mac:hexhyp} archiso_http_srv=http://"+address+":8081/ checksum nomdlvm setkmap=de"
            with db() as c:
                c.execute("INSERT INTO boot_entries(title,kernel,initrd,args,enabled) VALUES (?,?,?,?,0)",("SystemRescue "+digest[:8],names[0],names[1],args))
    except Exception:
        for path in published:
            path.unlink(missing_ok=True)
        raise
    finally:
        UPLOAD_LOCK.release()
    audit(actor,"SystemRescue importiert",iso)

def systemrescue_http_name(path):
    match = re.fullmatch(r"/(systemrescue-[0-9a-f]{16})/x86_64/(airootfs\.sfs|airootfs\.sha512)",path)
    return match.group(1)+"-"+match.group(2) if match else None

def systemrescue_required(kernel):
    if re.fullmatch(r"systemrescue-[0-9a-f]{16}-vmlinuz",kernel):
        prefix = kernel.removesuffix("-vmlinuz")
        return (prefix+"-airootfs.sfs",prefix+"-airootfs.sha512")
    return ()

def rescue_catalog_version(row):
    for kind,(title,version,name,url,digest) in RESCUE_DOWNLOADS.items():
        if row["kernel"]==kind+"-"+digest[:16]+"-vmlinuz":
            return title+" "+version
    return row["title"]

def boot_menu_timeout():
    with db() as c:
        row = c.execute("SELECT value FROM settings WHERE key='pxe_menu_timeout'").fetchone()
    try:
        seconds = int(row[0]) if row else 15
        return seconds if 5<=seconds<=120 else 15
    except (ValueError,TypeError):
        return 15

def set_boot_menu_timeout(seconds,actor):
    if not 5<=seconds<=120:
        raise ValueError("Wartezeit muss zwischen 5 und 120 Sekunden liegen")
    with db() as c:
        c.execute("INSERT INTO settings(key,value) VALUES ('pxe_menu_timeout',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(str(seconds),))
    audit(actor,"PXE-Menü Wartezeit geändert",str(seconds))

MEMTEST_FILES = ("memtest86plus-x64.bin","memtest86plus-x64.efi")

def memtest_available():
    available = []
    for name in MEMTEST_FILES:
        try:
            boot_file(name)
            available.append(name)
        except (ValueError,OSError):
            pass
    return available

def memtest_enabled():
    with db() as c:
        row = c.execute("SELECT value FROM settings WHERE key='memtest_enabled'").fetchone()
    return bool(row and row[0]=="1")

def set_memtest(enabled,actor):
    if enabled not in (0,1) or (enabled and not memtest_available()):
        raise ValueError("Memtest-Bootdateien fehlen oder Status ungültig")
    with db() as c:
        c.execute("INSERT INTO settings(key,value) VALUES ('memtest_enabled',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(str(enabled),))
    audit(actor,"Memtest PXE-Status geändert",str(enabled))

def memtest_panel(user,token):
    files = memtest_available()
    content = "<section><h2>Hardwarediagnose – Memtest86+</h2><p>"+esc(", ".join(files) or "Keine Bootdateien vorhanden")+"</p><p>AMD64-Clients; BIOS/UEFI je nach vorhandener Datei. Secure Boot und Praxistest offen.</p><p>PXE: "+("aktiv" if memtest_enabled() else "inaktiv")+"</p>"
    if user["role"]=="admin":
        if files or memtest_enabled():
            content += '<form method="post" action="/pxe">'+hidden_csrf(token)+'<input type="hidden" name="operation" value="memtest-toggle"><button name="enabled" value="'+str(int(not memtest_enabled()))+'">'+("Deaktivieren" if memtest_enabled() else "Aktivieren")+'</button></form>'
        content += "<p>Install/Update versucht die Bootdateien aus dem Debian-APT-Paket zu extrahieren, ohne das Paket zu installieren oder GRUB zu ändern. Fehlende Dateien: siehe README.</p>"
    return content+"</section>"

def boot_menu():
    entries = []
    for row in boot_entries():
        if not row["enabled"]:
            continue
        try:
            boot_file(row["kernel"])
            if row["initrd"]:
                boot_file(row["initrd"])
            if row["kernel"].startswith(("clonezilla-","gparted-")):
                boot_file(row["kernel"].removesuffix("-vmlinuz")+"-filesystem.squashfs")
            for name in systemrescue_required(row["kernel"]):
                boot_file(name)
        except ValueError:
            continue
        entries.append(row)
    lines = ["#!ipxe","menu OpenIT-ServiceBox","item exit Boot verlassen"]
    categories = (
        ("Backup und Wiederherstellung","clonezilla-"),
        ("Partitionierung","gparted-"),
        ("Rettung und Diagnose","systemrescue-"),
        ("Weitere Bootprofile",None),
    )
    for label,prefix in categories:
        group = [row for row in entries if (row["kernel"].startswith(prefix) if prefix else not row["kernel"].startswith(("clonezilla-","gparted-","systemrescue-")))]
        if not group:
            continue
        lines.append("item --gap -- --- "+label+" ---")
        for row in group:
            lines.append("item entry"+str(row["id"])+" "+rescue_catalog_version(row))
            if row["kernel"].startswith("systemrescue-"):
                lines.append("item gui"+str(row["id"])+" "+rescue_catalog_version(row)+" (grafisch)")
    memfiles = memtest_available() if memtest_enabled() else []
    if memfiles:
        lines += ["item --gap -- --- Hardwarediagnose ---","item memtest Memtest86+ (x86-64)"]
    lines += ["choose --default exit --timeout "+str(boot_menu_timeout()*1000)+" selected || exit","goto ${selected}",":exit","exit"]
    for row in entries:
        lines += [":entry"+str(row["id"]),"kernel "+row["kernel"]+" "+row["args"]+" || exit"]
        if row["initrd"]:
            lines.append("initrd "+row["initrd"]+" || exit")
        lines += ["boot || exit","exit"]
        if row["kernel"].startswith("systemrescue-"):
            lines += [":gui"+str(row["id"]),"kernel "+row["kernel"]+" "+row["args"]+" dostartx || exit"]
            if row["initrd"]:
                lines.append("initrd "+row["initrd"]+" || exit")
            lines += ["boot || exit","exit"]
    if memfiles:
        lines += [":memtest","iseq ${platform} efi && goto memtest_efi || goto memtest_bios",":memtest_efi"]
        lines += ["chain memtest86plus-x64.efi || exit"] if MEMTEST_FILES[1] in memfiles else ["echo UEFI-Datei fehlt","sleep 3","exit"]
        lines += [":memtest_bios"]
        lines += ["kernel memtest86plus-x64.bin || exit","boot || exit"] if MEMTEST_FILES[0] in memfiles else ["echo BIOS-Datei fehlt","sleep 3","exit"]
        lines += ["exit"]
    return "\n".join(lines)+"\n"

def boot_library():
    root = boot_root()
    if not root.is_dir():
        return []
    result = []
    for p in sorted(root.iterdir()):
        try:
            boot_file(p.name)
            result.append((p.name,round(p.stat().st_size/1024**2,2),"ISO-Archiv" if p.suffix.lower()==".iso" else "Bootdatei"))
        except (OSError,ValueError):
            continue
    return result

UPLOAD_JS = """
document.getElementById('uploadbutton').addEventListener('click', function () {
    const file = document.getElementById('bootfile').files[0];
    const status = document.getElementById('uploadstatus');
    const button = this;
    if (!file) { status.textContent = 'Bitte Datei auswählen.'; return; }
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(file.name)) {
        status.textContent = 'Bitte Dateinamen ohne Leerzeichen oder Sonderzeichen verwenden.'; return;
    }
    const xhr = new XMLHttpRequest();
    xhr.open('POST','/boot-upload');
    xhr.setRequestHeader('Content-Type','application/octet-stream');
    xhr.setRequestHeader('X-CSRF-Token',document.getElementById('uploadcsrf').value);
    xhr.setRequestHeader('X-Boot-Filename',file.name);
    xhr.setRequestHeader('X-Boot-SHA256',document.getElementById('expected').value.trim());
    xhr.upload.onprogress = e => { if(e.lengthComputable) document.getElementById('uploadprogress').value = 100*e.loaded/e.total; };
    xhr.onload = () => { status.textContent = (xhr.status===200?'Erfolgreich. Seite neu laden. ':'Fehler: ')+xhr.responseText; button.disabled=false; };
    xhr.onerror = () => { status.textContent='Verbindung unterbrochen.'; button.disabled=false; };
    button.disabled=true;
    status.textContent='Upload läuft ...';
    xhr.send(file);
});
"""

def pxe_result(unit,action,result):
    ok = bool(result.get("ok"))
    message = (result.get("message") or "").strip() or ("Aktion erfolgreich." if ok else "Aktion fehlgeschlagen.")
    heading = "Protokoll" if action=="journal" and ok else ("Aktion erfolgreich" if ok else "Aktion fehlgeschlagen")
    return '<section role="status"><h2 style="color:'+("#166534" if ok else "#991b1b")+'">'+heading+'</h2><p>'+esc(unit)+'</p><pre>'+esc(message)+'</pre><a href="/pxe">PXE-Verwaltung aktualisieren</a></section>'

PXE_LABELS = {"openit-boot.service":"HTTP-Bootserver","openit-tftp.service":"Separater TFTP-Server","openit-pxe.service":"DHCP- und TFTP-Server"}

def lease_view(result):
    content = "<section><h2>DHCP-Clientübersicht</h2><p>"+esc(result.get("message","Keine Daten"))+"</p>"
    if result.get("ok"):
        rows = [("IP-Adresse","MAC-Adresse","Hostname","Lease gültig bis")]
        for item in result.get("leases",[]):
            expires = item["expires"]
            rows.append((item["ip"],item["mac"],item["host"] or "–",time.strftime("%d.%m.%Y %H:%M:%S",time.localtime(expires)) if expires else "Unbegrenzt"))
        content += table(rows) if len(rows)>1 else "<p>Keine aktiven Leases gefunden.</p>"
    return content+"</section>"

RESCUE_CATALOG = (
    ("Clonezilla Live","https://clonezilla.org/clonezilla-live.php","Datenträger-Backup und Wiederherstellung","Kernel, Initrd und filesystem.squashfs"),
    ("SystemRescue","https://www.system-rescue.org/","Linux-Diagnose und Datenrettung","Distributionsspezifische Bootdateien"),
    ("GParted Live","https://gparted.org/livecd.php","Partitionierung","Kernel, Initrd und Live-Dateisystem"),
)

# Version-pinned vendor downloads; hashes obtained from official checksum files.
RESCUE_DOWNLOADS = {
    "clonezilla": ("Clonezilla Live", "3.3.5-7", "clonezilla-live-3.3.5-7-amd64.iso", "https://downloads.sourceforge.net/project/clonezilla/clonezilla_live_stable/3.3.5-7/clonezilla-live-3.3.5-7-amd64.iso", "4e45d76586bfdfa41490141d5f416cfe8d84b9f655a572acd40001b24f123573"),
    "gparted": ("GParted Live", "1.8.1-6", "gparted-live-1.8.1-6-amd64.iso", "https://downloads.sourceforge.net/project/gparted/gparted-live-stable/1.8.1-6/gparted-live-1.8.1-6-amd64.iso", "d789c38779f0d6f7026c12f44c2c52a04f66e28a1aea7d51f3045ad1bbf28411"),
    "systemrescue": ("SystemRescue", "13.03", "systemrescue-13.03-amd64.iso", "https://fastly-cdn.system-rescue.org/releases/13.03/systemrescue-13.03-amd64.iso", "b71b98ba6b92145524cb1a72206b9888a59861ad6fb05d127faf618ca0136891"),
}
RESCUE_JOB_LOCK = threading.Lock()

class RescueRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlsplit(newurl)
        host = parsed.hostname or ""
        if parsed.scheme != "https" or parsed.username or parsed.password or parsed.port not in (None,443) or not (host in ("fastly-cdn.system-rescue.org","downloads.sourceforge.net") or host.endswith(".dl.sourceforge.net")):
            raise ValueError("Nicht freigegebene Download-Weiterleitung")
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def rescue_pxe_address():
    addresses = json.loads(subprocess.run(["/usr/sbin/ip","-j","-4","address","show"],capture_output=True,text=True,timeout=5,check=True).stdout)
    roles = network_roles()
    selected = {name for name,status,mac in interfaces() if status=="up" and roles.get(name)==(mac,"pxe")}
    candidates = [a["local"] for r in addresses if r["ifname"] in selected for a in r.get("addr_info",[]) if a.get("family")=="inet"]
    if len(candidates)!=1:
        raise ValueError("Genau eine IPv4-Adresse auf der PXE-Schnittstelle erforderlich")
    validate_boot_network(candidates[0])
    return candidates[0]

def rescue_job_update(job,state,message,received=None,total=None):
    with db() as c:
        c.execute("UPDATE rescue_jobs SET state=?,message=?,received=coalesce(?,received),total=coalesce(?,total) WHERE id=?",(state,message,received,total,job))

def rescue_download(job,kind,address,actor):
    title,version,name,url,digest = RESCUE_DOWNLOADS[kind]
    try:
        # Keep upload/import serialized, including the verified ISO between both steps.
        with UPLOAD_LOCK:
            root = boot_root()
            root.mkdir(mode=0o700,exist_ok=True)
            if (root/name).exists():
                if boot_checksum(name)!=digest:
                    raise ValueError("Vorhandene ISO hat falsche SHA256; bitte manuell prüfen")
            else:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),RescueRedirect())
                with opener.open(urllib.request.Request(url,headers={"User-Agent":"OpenIT-ServiceBox/0.2.12"}),timeout=30) as response:
                    size = int(response.headers.get("Content-Length","0"))
                    if not 0<size<=MAX_BOOT_FILE:
                        raise ValueError("Ungültige oder unbekannte Downloadgröße")
                    if shutil.disk_usage(root).free < size*3+MIN_FREE:
                        raise ValueError("Nicht genug Speicherplatz für ISO und Extraktion")
                    rescue_job_update(job,"download","ISO wird heruntergeladen",0,size)
                    class Progress:
                        received = 0
                        last = 0
                        started = time.monotonic()
                        def read(self,n):
                            if time.monotonic()-self.started > 7200:
                                raise TimeoutError("Download-Zeitlimit überschritten")
                            data = response.read(n)
                            self.received += len(data)
                            if self.received-self.last>=8*1024**2 or not data or self.received==size:
                                rescue_job_update(job,"download","ISO wird heruntergeladen",self.received,size)
                                self.last = self.received
                            return data
                    import_boot_stream(name,Progress(),size,digest)
            rescue_job_update(job,"import","SHA256 geprüft; Bootdateien werden extrahiert")
            validate_boot_network(address)
            if kind=="systemrescue":
                systemrescue_import(name,digest,address,actor)
            else:
                debian_live_import(kind,name,digest,address,actor)
        rescue_job_update(job,"done","Installiert; Bootprofil unter Bootprofile aktivieren")
        audit(actor,"Rettungssystem automatisch installiert",name)
    except Exception as exc:
        rescue_job_update(job,"error",str(exc)[:500])
        audit(actor,"Rettungssystem Installation fehlgeschlagen",name)
    finally:
        RESCUE_JOB_LOCK.release()

def rescue_asset_names(kernel):
    match = re.fullmatch(r"(clonezilla|gparted|systemrescue)-[0-9a-f]{16}-vmlinuz",kernel)
    if not match:
        raise ValueError("Kein verwaltetes Rettungssystem")
    prefix = kernel.removesuffix("-vmlinuz")
    kind = match.group(1)
    names = (kernel,prefix+"-initrd.img")
    names += systemrescue_required(kernel) if kind=="systemrescue" else (prefix+"-filesystem.squashfs",)
    return kind,names

def rescue_storage(row):
    kind,names = rescue_asset_names(row["kernel"])
    available = RESCUE_DOWNLOADS.get(kind)
    if available and row["kernel"]==kind+"-"+available[4][:16]+"-vmlinuz":
        names += (available[2],)
    total = 0
    for name in names:
        try:
            total += boot_file(name).stat().st_size
        except (ValueError,OSError):
            pass
    return total

def rescue_file_referenced(name,rows):
    for row in rows:
        if name in (row["kernel"],row["initrd"]) or name in row["args"]:
            return True
        try:
            if name in rescue_asset_names(row["kernel"])[1]:
                return True
        except ValueError:
            pass
    return False

def uninstall_rescue(entry,actor,remove_iso=False):
    # Only known generated names; never glob or delete arbitrary uploaded files.
    if not RESCUE_JOB_LOCK.acquire(blocking=False):
        raise ValueError("Ein Installationsauftrag läuft bereits")
    moved = []
    staging = None
    try:
        with UPLOAD_LOCK:
            try:
                with db() as c:
                    c.execute("BEGIN IMMEDIATE")
                    row = c.execute("SELECT * FROM boot_entries WHERE id=?",(entry,)).fetchone()
                    if not row or row["enabled"]:
                        raise ValueError("Rettungsprofil fehlt oder ist noch aktiv")
                    kind,names = rescue_asset_names(row["kernel"])
                    if row["initrd"]!=names[1]:
                        raise ValueError("Abweichendes Initrd; Expertenmodus verwenden")
                    others = c.execute("SELECT * FROM boot_entries WHERE id<>?",(entry,)).fetchall()
                    available = RESCUE_DOWNLOADS.get(kind)
                    if remove_iso:
                        if not available or row["kernel"]!=kind+"-"+available[4][:16]+"-vmlinuz":
                            raise ValueError("ISO-Zuordnung unbekannt; ISO separat löschen")
                        iso = available[2]
                        if (boot_root()/iso).exists():
                            if boot_checksum(iso)!=available[4]:
                                raise ValueError("ISO-Prüfsumme abweichend; ISO separat prüfen")
                            names += (iso,)
                    staging = Path(tempfile.mkdtemp(prefix=".remove-rescue-",dir=boot_root()))
                    for name in names:
                        if rescue_file_referenced(name,others):
                            continue
                        path = boot_root()/name
                        if not path.exists() and not path.is_symlink():
                            continue
                        path = boot_file(name)
                        target = staging/name
                        path.rename(target)
                        moved.append((path,target))
                    c.execute("DELETE FROM boot_entries WHERE id=?",(entry,))
            except Exception:
                for path,target in reversed(moved):
                    target.rename(path)
                if staging is not None:
                    staging.rmdir()
                raise
            if staging is not None:
                shutil.rmtree(staging)
        audit(actor,"Rettungssystem entfernt",str(entry))
    finally:
        RESCUE_JOB_LOCK.release()

def rescue_profiles(kind):
    if kind not in ("clonezilla","gparted","systemrescue"):
        return []
    result = []
    for row in boot_entries():
        if not re.fullmatch(kind+r"-[0-9a-f]{16}-vmlinuz",row["kernel"]):
            continue
        prefix = row["kernel"].removesuffix("-vmlinuz")
        required = (row["kernel"],prefix+"-initrd.img")
        required += systemrescue_required(row["kernel"]) if kind=="systemrescue" else (prefix+"-filesystem.squashfs",)
        try:
            if row["initrd"]!=required[1]:
                continue
            for name in required:
                boot_file(name)
        except (ValueError,OSError):
            continue
        result.append(row)
    return result

def rescue_installed(kind):
    digest = RESCUE_DOWNLOADS[kind][4]
    return any(row["kernel"]==kind+"-"+digest[:16]+"-vmlinuz" for row in rescue_profiles(kind))

def start_rescue_job(kind,actor):
    if kind not in RESCUE_DOWNLOADS:
        raise ValueError("Rettungssystem nicht freigegeben")
    if rescue_installed(kind):
        raise ValueError("Diese Version ist bereits installiert")
    address = rescue_pxe_address()
    if not RESCUE_JOB_LOCK.acquire(blocking=False):
        raise ValueError("Ein Installationsauftrag läuft bereits")
    try:
        if rescue_installed(kind):
            raise ValueError("Diese Version ist bereits installiert")
        with db() as c:
            c.execute("UPDATE rescue_jobs SET state='error',message='Vorheriger Auftrag unterbrochen' WHERE state IN ('download','import','queued')")
            job = c.execute("INSERT INTO rescue_jobs(kind,state,message,created) VALUES (?,'queued','Auftrag gestartet',?)",(kind,int(time.time()))).lastrowid
        threading.Thread(target=rescue_download,args=(job,kind,address,actor),daemon=True).start()
    except Exception:
        RESCUE_JOB_LOCK.release()
        raise

RESCUE_STATES = {"queued":"Auftrag gestartet","download":"Download läuft","import":"Bootdateien werden verarbeitet","done":"Abgeschlossen","error":"Fehler"}

def rescue_download_panel(user,token,fragment=False):
    content = ""
    with db() as c:
        jobs = c.execute("SELECT * FROM rescue_jobs ORDER BY id DESC LIMIT 10").fetchall()
    busy = RESCUE_JOB_LOCK.locked()
    admin = user and user["role"]=="admin"
    for kind,title in (("clonezilla","Clonezilla Live"),("gparted","GParted Live"),("systemrescue","SystemRescue")):
        profiles = rescue_profiles(kind)
        available = RESCUE_DOWNLOADS.get(kind)
        content += '<div class="pxe-service"><div><h3>'+esc(title)+'</h3>'
        ram = {"clonezilla":"4 GiB","gparted":"4 GiB","systemrescue":"8 GiB (HTTP-PXE im Praxistest)"}[kind]
        content += "<p>Empfohlener Client-RAM: "+esc(ram)+"</p>"
        if profiles:
            content += "<p>Installierte Bootprofile: "+str(len(profiles))+"</p>"
        for row in profiles:
            content += "<p>"+esc(rescue_catalog_version(row))+" · "+("PXE aktiv" if row["enabled"] else "PXE inaktiv")+" · "+str(round(rescue_storage(row)/1024**3,2))+" GiB (Bootdateien und bekannte ISO)</p>"
            if admin:
                common = '<form method="post" action="/pxe">'+hidden_csrf(token)+'<input type="hidden" name="id" value="'+str(row["id"])+'">'
                content += common+'<input type="hidden" name="operation" value="toggle"><button name="enabled" value="'+str(1-int(row["enabled"]))+'">'+("Deaktivieren" if row["enabled"] else "Aktivieren")+'</button></form>'
                if not row["enabled"]:
                    content += common+'<input type="hidden" name="operation" value="rescue-remove-profile"><label><input type="checkbox" name="confirm" value="yes" required> Profil entfernen (ISO und Bootdateien bleiben erhalten)</label><button>Profil entfernen</button></form>'
                    content += common+'<input type="hidden" name="operation" value="rescue-uninstall"><label><input type="checkbox" name="confirm" value="yes" required> PXE-Clients ausgeschaltet; Profil und ungenutzte Bootdateien entfernen</label>'
                    if available and row["kernel"]==kind+"-"+available[4][:16]+"-vmlinuz":
                        content += '<label><input type="checkbox" name="remove_iso" value="yes"> Zugehörige geprüfte ISO ebenfalls löschen</label>'
                    content += '<button'+(" disabled" if busy else "")+'>Deinstallieren</button></form>'
        if available:
            content += "<p>Katalogversion: "+esc(available[1])+" · AMD64</p>"
            if rescue_installed(kind):
                content += "<p><strong>Installiert</strong></p>"
            elif admin:
                content += '<form method="post" action="/pxe">'+hidden_csrf(token)+'<input type="hidden" name="operation" value="rescue-install"><input type="hidden" name="kind" value="'+kind+'"><button'+(" disabled" if busy else "")+'>Installieren</button></form>'
        else:
            content += "<p>Manueller Import im Expertenbereich.</p>"
        content += "</div></div>"
    if admin:
        content += '<form method="post" action="/pxe">'+hidden_csrf(token)+'<input type="hidden" name="operation" value="rescue-timeout"><label>PXE-Menü Wartezeit (Sekunden) <input type="number" name="seconds" min="5" max="120" value="'+str(boot_menu_timeout())+'" required></label><button>Speichern</button></form>'
    content += '<h3>Installationsaufträge</h3><p><a href="/pxe">Status aktualisieren</a></p>'
    for row in jobs:
        state = row["state"]
        if state in ("queued","download","import") and not busy:
            state = "error"
            message = "Auftrag unterbrochen; Installation erneut starten"
        else:
            message = row["message"]
        content += "<p>"+esc(RESCUE_DOWNLOADS.get(row["kind"],(row["kind"],))[0])+" · "+esc(RESCUE_STATES.get(state,state))+" · "+esc(message)
        if row["total"] and state=="download":
            pct = max(0,min(100,round(100*row["received"]/row["total"],1)))
            content += ' · '+str(pct)+' % <progress max="100" value="'+str(pct)+'"></progress>'
        elif state in ("queued","import"):
            content += ' <progress></progress>'
        content += "</p>"
    if fragment:
        return content
    return '<section><h2>Rettungssysteme automatisch installieren</h2><p>Lokale AMD64-Bootprofile; Internet nur für Downloads. Aktivierung separat.</p><div id="rescue-status">'+content+'</div><script src="/rescue-status.js" defer></script></section>'

RESCUE_STATUS_JS = """
let rescuePending = false;
async function refreshRescue() {
    const panel = document.getElementById('rescue-status');
    if (!panel || rescuePending || panel.contains(document.activeElement)) return;
    rescuePending = true;
    try {
        const response = await fetch('/rescue-status', {cache:'no-store'});
        if (response.ok && !response.redirected && !panel.contains(document.activeElement)) {
            const html = await response.text();
            if (!panel.contains(document.activeElement)) panel.innerHTML = html;
        }
    } catch (error) {
        // Keep the last known state if the connection is unavailable.
    } finally { rescuePending = false; }
}
setInterval(refreshRescue, 3000);
"""

def rescue_catalog(user=None,token=''):
    content = "<section><h2>Rettungssystemkatalog</h2><p>Vorbereitung: Originaldateien und Herstellerprüfsummen beziehen. ISO-Upload allein macht ein System nicht bootfähig. Clonezilla und GParted: lokaler ISO-Import mit SHA256. SystemRescue: ArchISO-Import mit SHA256/SHA512. Automatische Installation für ausgewählte feste Versionen verfügbar; manueller Import als Expertenmodus.</p>"
    for name,url,task,files in RESCUE_CATALOG:
        content += '<h3>'+esc(name)+'</h3><p>'+esc(task)+' · '+esc(files)+'</p><p><a href="'+esc(url)+'" rel="noopener noreferrer" target="_blank">Herstellerseite</a> · Status: '+esc({"Clonezilla Live":"BIOS/UEFI praktisch bestätigt","GParted Live":"Installation und PXE praktisch bestätigt","SystemRescue":"PXE-Konsole mit 8 GiB praktisch bestätigt"}.get(name,"Integration offen"))+'</p>'
    if user and user["role"]=="admin":
        options = "".join('<option value="'+esc(name)+'">'+esc(name)+'</option>' for name,_,typ in boot_library() if typ=="ISO-Archiv")
        content += '<h3>Clonezilla Live importieren (AMD64-Client)</h3><p>ISO über Dateiverwaltung hochladen, offizielle SHA256 separat prüfen. Import kann mehrere Minuten dauern. Profil zunächst inaktiv; keine automatische Datenträgeraktion.</p><form method="post" action="/pxe">'+hidden_csrf(token)+'<input type="hidden" name="operation" value="clonezilla-import"><label>ISO <select name="iso" required>'+options+'</select></label><label>SHA256 <input name="expected" required minlength="64" maxlength="64"></label><label>PXE-IP <input name="address" required></label><button>Clonezilla importieren</button></form>'
        content += '<h3>GParted Live importieren (AMD64-Client)</h3><p>ISO über Dateiverwaltung hochladen, offizielle SHA256 separat prüfen. Import kann mehrere Minuten dauern. Profil zunächst inaktiv; keine automatische Datenträgeraktion.</p><form method="post" action="/pxe">'+hidden_csrf(token)+'<input type="hidden" name="operation" value="gparted-import"><label>ISO <select name="iso" required>'+options+'</select></label><label>SHA256 <input name="expected" required minlength="64" maxlength="64"></label><label>PXE-IP <input name="address" required></label><button>GParted importieren</button></form>'
        content += '<h3>SystemRescue importieren (AMD64-Client)</h3><p>ISO über Dateiverwaltung hochladen, offizielle SHA256 separat prüfen. Import kann mehrere Minuten dauern. Profil zunächst inaktiv; keine automatische Datenträgeraktion.</p><form method="post" action="/pxe">'+hidden_csrf(token)+'<input type="hidden" name="operation" value="systemrescue-import"><label>ISO <select name="iso" required>'+options+'</select></label><label>SHA256 <input name="expected" required minlength="64" maxlength="64"></label><label>PXE-IP <input name="address" required></label><button>SystemRescue importieren</button></form>'
    return content+"</section>"

def config_result(result):
    content = "<section><h2>PXE-Konfiguration</h2><p>"+esc(result.get("message",""))+"</p>"
    for key,label in (("pxe","Aktive PXE-Konfigurationsdatei"),("tftp","TFTP-Konfigurationsdatei"),("config","Geprüfter Entwurf")):
        if result.get(key):
            content += "<h3>"+label+"</h3><pre>"+esc(result[key])+"</pre>"
    if result.get("draft"):
        content += "<h3>Gespeicherter Entwurf</h3><pre>"+esc(result["draft"].get("config",""))+"</pre>"
    return content+"<p>Lokale Übernahme erst nach Stoppen der PXE-/TFTP-Dienste und Prüfung der Isolation.</p></section>"

def pxe_controls(user,token):
    rows = {r[0]:r for r in service_inventory() if r[0] in PXE_UNITS}
    content = "<section><h2>PXE-Dienstverwaltung</h2><p>Start/Neustart benötigen die lokale root-Freigabe und die Bestätigung der tatsächlichen Netzisolation. Stoppen ist ohne Freigabe möglich.</p>"
    for unit in PXE_UNITS:
        row = rows.get(unit,(unit,"Unbekannt","Unbekannt","Unbekannt","Unbekannt"))
        state = row[2]
        color = "#166534" if state=="active" else "#991b1b" if state=="failed" else "#54657b"
        content += '<div class="pxe-service"><div><strong>'+esc(PXE_LABELS[unit])+'</strong> <span style="color:'+color+'">'+esc({"active":"Aktiv","inactive":"Inaktiv","failed":"Fehler"}.get(state,state))+'</span><br><small>'+esc(unit)+' · Autostart: '+esc(row[4])+'</small></div>'
        if user["role"]=="admin":
            common = '<form class="pxe-actions" method="post" action="/pxe">'+hidden_csrf(token)+'<input type="hidden" name="operation" value="service"><input type="hidden" name="unit" value="'+unit+'">'
            content += common+'<label><input type="checkbox" name="confirm" value="yes" required> Netzisolation geprüft (Start/Neustart)</label>'
            if state!="active":
                content += '<button name="action" value="start">Starten</button>'
            else:
                content += '<button name="action" value="restart">Neu starten</button>'
            content += '</form>'+common
            if state!="inactive":
                content += '<button name="action" value="stop">Stoppen</button>'
            content += '<button name="action" value="journal">Protokoll</button></form>'
        content += "</div>"
    if user["role"]=="admin":
        content += '<h3>DHCP-Clients</h3><form method="post" action="/pxe">'+hidden_csrf(token)+'<input type="hidden" name="operation" value="leases"><button>DHCP-Leases anzeigen</button></form>'
        content += '<h3>Konfigurationsverwaltung</h3><form method="post" action="/pxe">'+hidden_csrf(token)+'<label>PXE-IP <input name="address" required placeholder="192.168.77.1"></label><label>Modus <select name="mode"><option value="tftp">TFTP</option><option value="dhcp">DHCP</option><option value="proxy">ProxyDHCP</option></select></label><label>Pool von <input name="start"></label><label>Pool bis <input name="end"></label><button name="operation" value="plan">Vorschau erstellen</button> <button name="operation" value="stage-config">Entwurf speichern und prüfen</button></form><form method="post" action="/pxe">'+hidden_csrf(token)+'<input type="hidden" name="operation" value="config-view"><button>Konfigurationen anzeigen</button></form><p>Entwürfe ändern keine laufenden Dienste. Übernahme nur lokal als root.</p>'
    return content+"</section>"

def pxe_page(user,token):
    rows = interfaces()
    roles = network_roles()
    files = boot_library()
    content = "<h1>PXE-Boot</h1><section><h2>Sicherheit</h2><p>"+esc(pxe_precheck(rows,roles,route_info()))+"</p><p>DHCP/TFTP nur nach lokaler Freigabe starten. Separater HTTP-Bootdienst auf Port 8081. Netzwerkprüfung ist kein Beweis der physischen Isolation.</p></section>"
    content += pxe_controls(user,token)
    content += rescue_download_panel(user,token)
    content += memtest_panel(user,token)
    content += "<details><summary>Expertenmodus – manueller ISO-Import</summary>"+rescue_catalog(user,token)+"</details>"
    content += "<section><h2>HTTP-Bootdienst</h2><p>Nur im tatsächlich isolierten Testnetz starten; kein automatischer Start. Beispiel mit statischer PXE-Adresse:</p><pre>sudo -u openit-servicebox python3 /opt/openit-servicebox/current/app.py serve-boot 192.168.77.1 --isolated-test-network</pre><p>iPXE: chain http://192.168.77.1:8081/menu.ipxe</p><p>Menü wird bei jedem Abruf aktuell erzeugt. Alle Bibliotheksdateien sind im freigegebenen Netz ohne Anmeldung abrufbar. Keine Kundendaten ablegen.</p></section>"
    content += "<section><h2>Lokale Boot- und ISO-Bibliothek</h2><p>Import per Serverkonsole in "+esc(boot_root())+". ISO-Dateien werden inventarisiert, nicht automatisch bootfähig gemacht.</p>"+table([("Datei","MiB","Typ")]+files)+"</section>"
    content += "<section><h2>BIOS- und UEFI-Bootdateien</h2><p>iPXE-Binaries aus vertrauenswürdiger Quelle importieren. Formatprüfung ersetzt keine Herstellerprüfsumme. ARM64-Server kann auch x86-Clients bedienen.</p>"+table([("Datei","Status","Bytes")]+loader_inventory())+"<p>TFTP-Konfigurationsvorschau (keine Aktivierung):</p><pre>sudo -u openit-servicebox python3 /opt/openit-servicebox/current/app.py boot-plan 192.168.77.1</pre></section>"
    content += "<section><h2>DHCP und ProxyDHCP</h2><p>"+esc(dhcp_local_status())+"</p><p>Nur Konfigurationsvorschau. DHCP niemals im ungesicherten Kundennetz starten. Beispiel:</p><pre>sudo -u openit-servicebox python3 /opt/openit-servicebox/current/app.py dhcp-plan 192.168.77.1 dhcp --start 192.168.77.100 --end 192.168.77.150\nsudo -u openit-servicebox python3 /opt/openit-servicebox/current/app.py dhcp-plan 192.168.77.1 proxy</pre><p>ProxyDHCP benötigt einen vorhandenen DHCP-Server. Kein automatischer Dienststart.</p></section>"
    usage = shutil.disk_usage(boot_root())
    content += "<section><h2>Dateiverwaltung</h2><p>Freier Speicher: "+str(round(usage.free/1024**3,1))+" GiB. Uploadlimit 16 GiB, Mindestreserve 2 GiB.</p>"
    if user["role"]=="admin":
        content += '<p>Browserupload (Datei wird ohne Ausführung gespeichert):</p><input type="file" id="bootfile"><label>Erwartete SHA256 (optional) <input id="expected" maxlength="64"></label><button id="uploadbutton" type="button">Hochladen</button><progress id="uploadprogress" max="100" value="0"></progress><p id="uploadstatus"></p><input type="hidden" id="uploadcsrf" value="'+esc(token_hash(token))+'"><script src="/boot-upload.js" defer></script>'
        for name,_,_ in files:
            if name=="menu.ipxe":
                continue
            content += '<form method="post" action="/pxe">'+hidden_csrf(token)+'<input type="hidden" name="operation" value="checksum"><input type="hidden" name="name" value="'+esc(name)+'"><button>SHA256 berechnen</button> '+esc(name)+'</form>'
            content += '<form method="post" action="/pxe">'+hidden_csrf(token)+'<input type="hidden" name="operation" value="delete-file"><input type="hidden" name="name" value="'+esc(name)+'"><label><input type="checkbox" name="confirm" value="yes" required> '+esc(name)+' endgültig löschen</label><button>Löschen</button></form>'
    content += "</section>"
    content += "<section><h2>Bootprofile</h2><table><tr><th>Titel</th><th>Kernel</th><th>Initrd</th><th>Parameter</th><th>Status</th></tr>"
    for row in boot_entries():
        action = "Aktiv" if row["enabled"] else "Inaktiv"
        if user["role"]=="admin":
            action += '<form method="post" action="/pxe">'+hidden_csrf(token)+'<input type="hidden" name="operation" value="toggle"><input type="hidden" name="id" value="'+str(row["id"])+'"><input type="hidden" name="enabled" value="'+("0" if row["enabled"] else "1")+'"><button>Umschalten</button></form>'
        if user["role"]=="admin" and not row["enabled"]:
            action += '<form method="post" action="/pxe">'+hidden_csrf(token)+'<input type="hidden" name="operation" value="delete-profile"><input type="hidden" name="id" value="'+str(row["id"])+'"><button>Profil löschen</button></form>'
        content += "<tr>"+"".join("<td>"+esc(row[key])+"</td>" for key in ("title","kernel","initrd","args"))+"<td>"+action+"</td></tr>"
    content += "</table>"
    if user["role"]=="admin":
        options = "".join('<option value="'+esc(name)+'">'+esc(name)+'</option>' for name,_,typ in files if typ!="ISO-Archiv" and not name.lower().endswith(".ipxe"))
        content += '<h3>Profil hinzufügen</h3><form method="post" action="/pxe">'+hidden_csrf(token)+'<input type="hidden" name="operation" value="add"><label>Titel <input name="title" required maxlength="80"></label><label>Kernel <select name="kernel" required>'+options+'</select></label><label>Initrd <select name="initrd"><option value="">Keine</option>'+options+'</select></label><label>Kernelparameter <input name="args" maxlength="512"></label><button>Profil speichern</button></form>'
    return content+"</section><section><h2>iPXE-Menü (Vorschau)</h2><pre>"+esc(boot_menu())+"</pre><p>Manueller Export über die Serverkonsole: app.py export-boot-menu. BIOS-PXE-Boot im Testnetz bestätigt; UEFI noch offen.</p></section>"

def uptime():
    seconds = int(float(Path("/proc/uptime").read_text().split()[0]))
    return f"{seconds//86400} T {seconds%86400//3600} Std {seconds%3600//60} Min"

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
nav a{color:white;text-decoration:none;padding:8px;border-radius:6px}nav a:hover{background:#294260}main{max-width:1200px;margin:32px auto;padding:0 20px}
body.auth nav{position:fixed;inset:0 auto 0 0;width:230px;display:flex;flex-direction:column;align-items:stretch;gap:12px}
body.auth main{margin:0 0 0 230px;padding:30px}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:16px}
.metric{background:white;border:1px solid #dce4ec;border-radius:12px;padding:20px}.metric strong{display:block;font-size:26px;margin:8px 0}
progress{width:100%;height:12px;accent-color:#225899}
@media(max-width:700px){body.auth nav{position:static;width:auto;flex-direction:row;flex-wrap:wrap}body.auth main{margin:0;padding:16px}table{font-size:13px}th,td{padding:6px}}
section{background:white;border:1px solid #dce4ec;border-radius:12px;padding:24px;margin:20px 0}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:12px;border-bottom:1px solid #e3e8ef}
input,button{padding:10px;font:inherit;border:1px solid #9aa8bb;border-radius:6px}
button{background:#225899;color:white;cursor:pointer}label{display:block;margin:14px 0}
.pxe-service{border-top:1px solid #dce4ec;padding:14px 0;display:flex;flex-wrap:wrap;gap:12px;align-items:center}.pxe-service>div{flex:1;min-width:220px}.pxe-actions{display:flex;flex-wrap:wrap;gap:8px;align-items:center}.pxe-actions label{margin:0}.pxe-actions button{padding:7px 12px}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:13px}small{color:#54657b}.login{max-width:440px;margin:60px auto}.login input{width:100%}"""

def page(title, content, user=None, csrf=""):
    nav = "<nav><strong>OpenIT-ServiceBox</strong>"
    if user:
        nav += '<a href="/">Dashboard</a><a href="/network">Netzwerk</a><a href="/modules">Module</a><a href="/system">System</a><a href="/hardware">Hardwarediagnose</a><a href="/antivirus">Virenscanner</a><a href="/software">Software</a><a href="/pxe">PXE-Boot</a>'
        if user["role"]=="admin":
            nav += '<a href="/users">Benutzer</a><a href="/logs">Aktivitätsprotokoll</a>'
        nav += '<span>'+esc(user["username"])+'</span><form method="post" action="/logout"><input type="hidden" name="csrf" value="'+esc(csrf)+'"><button>Abmelden</button></form>'
    return ('<!doctype html><html lang="de"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+esc(title)+' – OpenIT-ServiceBox</title><style>'+CSS+'</style><body class="'+("auth" if user else "")+'">'+nav+'</nav><main>'+content+'</main></body></html>').encode()

def table(rows):
    return "<table>"+"".join("<tr>"+"".join("<td>"+esc(v)+"</td>" for v in row)+"</tr>" for row in rows)+"</table>"

def hidden_csrf(token):
    return '<input type="hidden" name="csrf" value="'+esc(token_hash(token))+'">'

def module_page(user, token):
    prefs = module_preferences()
    packages = installed_packages()
    rows = []
    for key,(title,names) in MODULES.items():
        status = "Vorgemerkt" if prefs[key] else "Deaktiviert"
        components = ", ".join(p+": "+(packages.get(p,"nicht installiert") if packages is not None else "unbekannt") for p in names) or "Noch kein Paket definiert"
        action = ""
        if user["role"]=="admin":
            action = '<form method="post" action="/modules">'+hidden_csrf(token)+'<input type="hidden" name="module" value="'+key+'"><input type="hidden" name="enabled" value="'+("0" if prefs[key] else "1")+'"><button>'+("Deaktivieren" if prefs[key] else "Vormerken")+'</button></form>'
        rows.append("<tr><td>"+esc(title)+"</td><td>"+status+"</td><td>"+esc(components)+"</td><td>"+action+"</td></tr>")
    return "<h1>Modulverwaltung</h1><section><p>Vormerken speichert die gewünschte Modulkonfiguration. Es installiert oder startet noch keine Dienste. Alle Diagnosefunktionen sind in Entwicklung.</p><table><tr><th>Modul</th><th>Auswahl</th><th>Systempakete</th><th>Aktion</th></tr>"+"".join(rows)+"</table></section>"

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
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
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
        if path=="/antivirus-status.js":
            self.respond(200,ANTIVIRUS_STATUS_JS.encode(),"application/javascript; charset=utf-8")
            return
        if path=="/antivirus-status":
            self.respond(200,antivirus_jobs_html(user,token,fragment=True).encode(),"text/html; charset=utf-8")
            return
        if path=="/rescue-status.js":
            self.respond(200,RESCUE_STATUS_JS.encode(),"application/javascript; charset=utf-8")
            return
        if path=="/rescue-status":
            self.respond(200,rescue_download_panel(user,token,fragment=True).encode(),"text/html; charset=utf-8")
            return
        if path=="/boot-upload.js":
            self.respond(200,UPLOAD_JS.encode(),"application/javascript; charset=utf-8")
            return
        if path=="/login":
            self.redirect("/")
            return
        if path=="/":
            labels = ("Version","Hostname","Architektur","CPU-Kerne","RAM gesamt (MiB)","RAM verfügbar (MiB)","Freier Speicher (GiB)")
            info = system_info()
            ram = round(100*(1-info["ram_available_mib"]/max(1,info["ram_total_mib"])))
            disk = shutil.disk_usage("/")
            disk_pct = round(100*disk.used/disk.total)
            metrics = [("CPU-Kerne",info["cpu_count"],None),("RAM belegt",str(ram)+" %",ram),("Speicher belegt",str(disk_pct)+" %",disk_pct),("Laufzeit",uptime(),None)]
            cards = "".join('<div class="metric">'+esc(label)+'<strong>'+esc(val)+'</strong>'+('<progress max="100" value="'+str(pct)+'"></progress>' if pct is not None else '')+'</div>' for label,val,pct in metrics)
            content = '<h1>Dashboard</h1><div class="metrics">'+cards+'</div><section><h2>Systemübersicht</h2>'+table(zip(labels,info.values()))+"</section>"
        elif path=="/software":
            content = software_page(user,token)
        elif path=="/pxe":
            content = pxe_page(user,token)
        elif path=="/antivirus":
            content = antivirus_page(user,token)
        elif path=="/hardware":
            content = hardware_page(user,token)
        elif path=="/system":
            content = system_page(user,token)
        elif path=="/network":
            content = network_page(user,token)
        elif path=="/modules":
            content = module_page(user,token)
        elif path=="/users":
            if user["role"]!="admin":
                self.respond(403,b"Forbidden","text/plain")
                return
            with db() as c:
                rows = c.execute("SELECT username, role FROM users ORDER BY username").fetchall()
            form = '<form method="post" action="/users">'+hidden_csrf(token)+'<label>Benutzername <input name="username" required maxlength="48"></label><label>Rolle <select name="role"><option value="technician">Techniker</option><option value="admin">Administrator</option></select></label><label>Passwort <input type="password" name="password" required minlength="12" maxlength="256" autocomplete="new-password"></label><button>Benutzer anlegen</button></form>'
            content = "<h1>Benutzer</h1><section>"+table((r["username"],r["role"]) for r in rows)+"</section><section><h2>Benutzer anlegen</h2>"+form+"</section>"
        elif path=="/logs":
            if user["role"]!="admin":
                self.respond(403,b"Forbidden","text/plain")
                return
            with db() as c:
                rows = c.execute("SELECT created,actor,action,target FROM audit ORDER BY id DESC LIMIT 100").fetchall()
            content = "<h1>Aktivitätsprotokoll</h1><section>"+table([("Zeit","Benutzer","Aktion","Ziel")]+[(time.strftime("%Y-%m-%d %H:%M:%S",time.localtime(r[0])),*r[1:]) for r in rows])+"</section>"
        else:
            self.respond(404,b"Not found","text/plain")
            return
        self.respond(200,page("Verwaltung",content,user,token_hash(token)))

    def do_POST(self):
        if self.path=="/boot-upload":
            token = self.cookie("osb_session")
            user = session_user(token)
            if not user or user["role"]!="admin" or not hmac.compare_digest(token_hash(token),self.headers.get("X-CSRF-Token","")):
                self.respond(403,b"Forbidden","text/plain")
                return
            try:
                if self.headers.get("Transfer-Encoding") or self.headers.get_content_type()!="application/octet-stream":
                    raise ValueError("Ungültiges Uploadformat")
                self.connection.settimeout(60)
                name = self.headers.get("X-Boot-Filename","")
                digest = import_boot_stream(name,self.rfile,int(self.headers.get("Content-Length","0")),self.headers.get("X-Boot-SHA256",""))
                audit(user["username"],"Bootdatei importiert",name)
                self.respond(200,("SHA256: "+digest).encode(),"text/plain; charset=utf-8")
            except (ValueError,OSError) as exc:
                self.respond(400,str(exc).encode(),"text/plain; charset=utf-8")
            return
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
        elif self.path in ("/modules","/users","/network","/software","/service-action","/pxe","/hardware","/antivirus"):
            token = self.cookie("osb_session")
            user = session_user(token)
            if not user or user["role"]!="admin" or not hmac.compare_digest(token_hash(token),value("csrf")):
                self.respond(403,b"Forbidden","text/plain")
                return
            try:
                if self.path=="/antivirus":
                    if value("action")=="scan":
                        start_antivirus_scan(user["username"])
                    elif value("action")=="cancel" and AV_LOCK.locked():
                        AV_CANCEL.set()
                    else:
                        raise ValueError("Ungültige Scanaktion")
                elif self.path=="/hardware":
                    action,target = value("action"),value("target")
                    if action not in ("smart-read","nvme-read"):
                        raise ValueError("Nicht freigegeben")
                    result = helper_request(action,target)
                    audit(user["username"],action,target)
                    self.respond(200 if result.get("ok") else 400,page("Hardwarediagnose","<section><h2>Diagnoseergebnis – "+esc(target)+"</h2>"+(smart_result_html(result) if action=="smart-read" else "<pre>"+esc(result.get("message",""))+"</pre>")+"</section>"+hardware_page(user,token),user,token_hash(token)))
                    return
                elif self.path=="/modules":
                    set_module(value("module"),int(value("enabled")),user["username"])
                elif self.path in ("/software","/service-action"):
                    action = "install" if self.path=="/software" else value("action")
                    target = value("package") if self.path=="/software" else value("unit")
                    if (self.path=="/software" and target not in SAFE_PACKAGES) or (self.path=="/service-action" and (target!="clamav-freshclam.service" or action not in ("start","stop","restart"))):
                        raise ValueError("Nicht freigegeben")
                    result = helper_request(action,target)
                    audit(user["username"],action+(" OK" if result.get("ok") else " Fehler"),target)
                    self.respond(200 if result.get("ok") else 503,page("Ergebnis","<section><h1>Ergebnis</h1><pre>"+esc(result.get("message","Unbekannt"))+"</pre><a href=\"/software\">Softwarecenter</a> · <a href=\"/system\">System</a></section>",user,token_hash(token)))
                    return
                elif self.path=="/pxe":
                    if value("operation")=="service":
                        unit,action = value("unit"),value("action")
                        if unit not in PXE_UNITS or action not in ("start","stop","restart","journal") or (action in ("start","restart") and value("confirm")!="yes"):
                            raise ValueError("Nicht freigegeben")
                        result = helper_request(action,unit)
                        audit(user["username"],action+(" OK" if result.get("ok") else " Fehler"),unit)
                        self.respond(200 if result.get("ok") else 503,page("PXE-Ergebnis",pxe_result(unit,action,result)+pxe_page(user,token),user,token_hash(token)))
                        return
                    elif value("operation")=="leases":
                        result = helper_request("leases","openit-pxe.service")
                        self.respond(200 if result.get("ok") else 503,page("DHCP-Leases",lease_view(result)+pxe_page(user,token),user,token_hash(token)))
                        return
                    elif value("operation") in ("stage-config","config-view"):
                        operation = value("operation")
                        target = json.dumps({"address":value("address"),"mode":value("mode"),"first":value("start"),"last":value("end")}) if operation=="stage-config" else "openit-pxe.service"
                        result = helper_request(operation,target)
                        audit(user["username"],operation+(" OK" if result.get("ok") else " Fehler"),"PXE")
                        self.respond(200 if result.get("ok") else 503,page("PXE-Konfiguration",config_result(result)+pxe_page(user,token),user,token_hash(token)))
                        return
                    elif value("operation")=="plan":
                        mode = value("mode")
                        if mode=="tftp":
                            plan = boot_plan(value("address"))
                        else:
                            plan = dhcp_plan(value("address"),mode,value("start"),value("end"))
                        self.respond(200,page("PXE-Vorschau","<section><h1>Konfigurationsvorschau</h1><pre>"+esc(plan)+"</pre><a href=\"/pxe\">Zurück</a></section>",user,token_hash(token)))
                        return
                    elif value("operation")=="rescue-install":
                        try:
                            start_rescue_job(value("kind"),user["username"])
                        except (ValueError,OSError,subprocess.SubprocessError) as exc:
                            self.respond(400,page("Installation",pxe_result("Rettungssystem","install",{"ok":False,"message":str(exc)})+pxe_page(user,token),user,token_hash(token)))
                            return
                    elif value("operation")=="clonezilla-import":
                        try:
                            clonezilla_import(value("iso"),value("expected"),value("address"),user["username"])
                            result = {"ok":True,"message":"Clonezilla importiert; Bootprofil zunächst inaktiv. Unter Bootprofile aktivieren."}
                        except (ValueError,OSError,subprocess.SubprocessError) as exc:
                            result = {"ok":False,"message":str(exc)}
                        self.respond(200 if result["ok"] else 400,page("Clonezilla",pxe_result("Clonezilla Live","import",result)+pxe_page(user,token),user,token_hash(token)))
                        return
                    elif value("operation")=="gparted-import":
                        try:
                            debian_live_import("gparted",value("iso"),value("expected"),value("address"),user["username"])
                            result = {"ok":True,"message":"GParted importiert; Bootprofil zunächst inaktiv. Unter Bootprofile aktivieren."}
                        except (ValueError,OSError,subprocess.SubprocessError) as exc:
                            result = {"ok":False,"message":str(exc)}
                        self.respond(200 if result["ok"] else 400,page("GParted",pxe_result("GParted Live","import",result)+pxe_page(user,token),user,token_hash(token)))
                        return
                    elif value("operation")=="systemrescue-import":
                        try:
                            systemrescue_import(value("iso"),value("expected"),value("address"),user["username"])
                            result = {"ok":True,"message":"SystemRescue importiert; Bootprofil zunächst inaktiv. Unter Bootprofile aktivieren."}
                        except (ValueError,OSError,subprocess.SubprocessError) as exc:
                            result = {"ok":False,"message":str(exc)}
                        self.respond(200 if result["ok"] else 400,page("SystemRescue",pxe_result("SystemRescue","import",result)+pxe_page(user,token),user,token_hash(token)))
                        return
                    elif value("operation")=="add":
                        add_boot_entry(value("title"),value("kernel"),value("initrd"),value("args"),user["username"])
                    elif value("operation")=="checksum":
                        digest = boot_checksum(value("name"))
                        self.respond(200,page("SHA256","<section><h1>SHA256</h1><p>"+esc(value("name"))+"</p><pre>"+digest+"</pre><a href=\"/pxe\">Zurück</a></section>",user,token_hash(token)))
                        return
                    elif value("operation")=="delete-file" and value("confirm")=="yes":
                        delete_boot_file(value("name"),user["username"])
                    elif value("operation")=="memtest-toggle":
                        set_memtest(int(value("enabled")),user["username"])
                    elif value("operation")=="rescue-timeout":
                        set_boot_menu_timeout(int(value("seconds")),user["username"])
                    elif value("operation")=="rescue-uninstall" and value("confirm")=="yes":
                        uninstall_rescue(int(value("id")),user["username"],value("remove_iso")=="yes")
                    elif value("operation")=="rescue-remove-profile" and value("confirm")=="yes":
                        entry = int(value("id"))
                        if not any(row["id"]==entry for kind in ("clonezilla","gparted","systemrescue") for row in rescue_profiles(kind)):
                            raise ValueError("Kein Rettungsprofil")
                        delete_boot_profile(entry,user["username"])
                    elif value("operation")=="delete-profile":
                        delete_boot_profile(int(value("id")),user["username"])
                    elif value("operation")=="toggle":
                        toggle_boot_entry(int(value("id")),int(value("enabled")),user["username"])
                    else:
                        raise ValueError("Ungültige Aktion")
                elif self.path=="/network":
                    set_network_role(value("interface"),value("role"),user["username"])
                else:
                    create_user(value("username"),value("role"),value("password"))
                    audit(user["username"],"Benutzer angelegt",value("username"))
            except (ValueError,sqlite3.IntegrityError,OSError):
                self.respond(400,page("Fehler","<section><h1>Ungültige Eingabe oder Benutzer bereits vorhanden</h1><a href='"+self.path+"'>Zurück</a></section>",user,token_hash(token)))
                return
            self.redirect(self.path)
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
    sub.add_parser("export-boot-menu")
    plan = sub.add_parser("boot-plan")
    plan.add_argument("address")
    dhcp = sub.add_parser("dhcp-plan")
    dhcp.add_argument("address")
    dhcp.add_argument("mode",choices=["dhcp","proxy"])
    dhcp.add_argument("--start",default="")
    dhcp.add_argument("--end",default="")
    boot = sub.add_parser("serve-boot")
    boot.add_argument("address")
    boot.add_argument("--isolated-test-network",action="store_true",required=True)
    args = parser.parse_args()
    init_db()
    boot_root().mkdir(mode=0o700,exist_ok=True)
    if args.command=="dhcp-plan":
        try:
            print(dhcp_plan(args.address,args.mode,args.start,args.end),end="")
        except (ValueError,OSError,subprocess.SubprocessError,KeyError,StopIteration) as exc:
            parser.error(str(exc))
        return
    if args.command=="boot-plan":
        try:
            print(boot_plan(args.address),end="")
        except (ValueError,OSError,subprocess.SubprocessError,KeyError,StopIteration) as exc:
            parser.error(str(exc))
        return
    if args.command=="serve-boot":
        try:
            serve_boot(args.address)
        except (ValueError,OSError,subprocess.SubprocessError,KeyError) as exc:
            parser.error(str(exc))
        return
    if args.command=="export-boot-menu":
        print(boot_menu(),end="")
        return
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
