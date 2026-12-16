"""Root-only, local Unix socket broker. No arbitrary commands or paths."""
import json
import re
import stat
import time
import hashlib
import ipaddress
import sys
from pathlib import Path
import os
import pwd
import socket
import struct
import subprocess
import threading
import socketserver

PACKAGES = frozenset(("nmap","smartmontools","nvme-cli","testdisk","gddrescue","yara","rsync","borgbackup","ipxe","tcpdump"))
UNIT = "clamav-freshclam.service"
PXE_UNITS = ("openit-boot.service","openit-tftp.service","openit-pxe.service")
APPROVAL_DIR = Path("/etc/openit-servicebox")
APP = "/opt/openit-servicebox/current/app.py"
LOCK = threading.Lock()
ENV = {"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C","DEBIAN_FRONTEND":"noninteractive"}

def checked(args):
    result = subprocess.run(args,env=ENV,capture_output=True,text=True,timeout=15,check=True)
    return result.stdout

def error_detail(exc):
    if isinstance(exc,subprocess.CalledProcessError):
        return ("Befehl fehlgeschlagen: "+str(exc.returncode)+"; "+((exc.stderr or exc.stdout or "").strip()))[-2000:]
    return (str(exc) or type(exc).__name__)[-2000:]

def root_file(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Konfigurationsdatei fehlt oder ist ein Symlink")
    st = path.stat()
    if st.st_uid!=0 or st.st_mode & 0o022 or st.st_size>65536:
        raise ValueError("Konfiguration muss root gehören und vor fremdem Schreibzugriff geschützt sein")
    return path.read_bytes()

def pxe_fingerprint(unit,address):
    if unit not in PXE_UNITS:
        raise ValueError("Nicht freigegeben")
    address = str(ipaddress.IPv4Address(address))
    # Revalidate the configured role, address, overlap and default routes as the web service user.
    plan = checked(["/usr/sbin/runuser","-u","openit-servicebox","--","/usr/bin/python3",APP,"boot-plan",address])
    required = [line for line in plan.splitlines() if line.startswith(("interface=","listen-address=","enable-tftp=","tftp-root="))]
    if len(required)!=4:
        raise ValueError("Netzprüfung unvollständig")
    parts = [checked(["/usr/bin/systemctl","cat","--",unit]).encode()]
    if unit=="openit-boot.service":
        # Support the old manually configured unit and the new environment-file unit.
        unit_text = parts[0].decode()
        if "EnvironmentFile=/etc/openit-servicebox/boot.env" in unit_text:
            data = root_file(APPROVAL_DIR/"boot.env")
            if data.decode().strip()!="BOOT_ADDRESS="+address:
                raise ValueError("boot.env passt nicht zur Adresse")
            parts.append(data)
        elif "serve-boot "+address+" --isolated-test-network" not in unit_text:
            raise ValueError("HTTP-Unit passt nicht zur Adresse")
    else:
        path = APPROVAL_DIR/("pxe.conf" if unit=="openit-pxe.service" else "tftp.conf")
        data = root_file(path)
        lines = [line.strip() for line in data.decode().splitlines() if line.strip() and not line.lstrip().startswith("#")]
        for item in ["port=0","bind-interfaces",*required]:
            if item not in lines:
                raise ValueError("Konfiguration passt nicht zur Netzprüfung: "+item)
        # Reject includes, wildcard/multiple bindings and noncanonical binding overrides.
        for line in lines:
            if line.startswith(("conf-file","conf-dir","conf-script","bind-dynamic","no-interface","auth-server")):
                raise ValueError("Nicht unterstützte dnsmasq-Konfiguration")
            for key in ("interface=","listen-address=","enable-tftp=","tftp-root=","port="):
                if line.startswith(key) and line not in ["port=0",*required]:
                    raise ValueError("Zusätzliche Bindung nicht zugelassen")
        if unit=="openit-tftp.service" and any(line.startswith(("dhcp-","pxe-","enable-ra")) for line in lines):
            raise ValueError("TFTP-only darf kein DHCP enthalten")
        checked(["/usr/sbin/dnsmasq","--test","--conf-file="+str(path)])
        parts.append(data)
    return hashlib.sha256(b"\x00".join(parts)).hexdigest()

def approval_path(unit):
    if unit not in PXE_UNITS:
        raise ValueError("Nicht freigegeben")
    return APPROVAL_DIR/(unit+".approved")

def approve_pxe(unit,address):
    if os.geteuid()!=0:
        raise ValueError("Nur root")
    address = str(ipaddress.IPv4Address(address))
    digest = pxe_fingerprint(unit,address)
    path = approval_path(unit)
    # This file is in a root-managed configuration directory.
    fd = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w") as stream:
        json.dump({"address":address,"digest":digest},stream)
    print("Freigabe gespeichert für "+unit+"; kein Dienst gestartet.")

def verify_pxe(unit):
    data = json.loads(root_file(approval_path(unit)))
    if pxe_fingerprint(unit,data["address"])!=data["digest"]:
        raise ValueError("Konfiguration geändert: erneute lokale Freigabe erforderlich")
    if unit in PXE_UNITS[1:]:
        other = PXE_UNITS[2] if unit==PXE_UNITS[1] else PXE_UNITS[1]
        state = checked(["/usr/bin/systemctl","show","--property=ActiveState","--value","--",other]).strip()
        if state not in ("inactive","failed"):
            raise ValueError("Anderen TFTP/PXE-Dienst zuerst stoppen")
    if unit==PXE_UNITS[2]:
        checked(["/usr/bin/systemctl","is-active","--",PXE_UNITS[0]])

# Read-only, fixed dnsmasq default lease file. Never follow a symlink.
LEASE_FILE = Path("/var/lib/misc/dnsmasq.leases")

def parse_leases(raw,network,now):
    rows = []
    for line in raw.splitlines():
        fields = line.split()
        if len(fields)!=5:
            continue
        expiry,mac,address,host,_ = fields
        try:
            ip = ipaddress.IPv4Address(address)
            expires = int(expiry)
            if ip not in network or expires<0 or (expires and expires<=now):
                continue
        except ValueError:
            continue
        if not re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}",mac):
            continue
        rows.append({"ip":str(ip),"mac":mac.lower(),"host":host[:128] if host!="*" else "","expires":expires})
        if len(rows)>=256:
            break
    return rows

def pxe_leases():
    # The approved network is authoritative, not arbitrary input from the web.
    data = json.loads(root_file(approval_path("openit-pxe.service")))
    if pxe_fingerprint("openit-pxe.service",data["address"])!=data["digest"]:
        raise ValueError("PXE-Freigabe ist nicht mehr gültig")
    plan = checked(["/usr/sbin/runuser","-u","openit-servicebox","--","/usr/bin/python3",APP,"boot-plan",data["address"]])
    prefix = "# Test subnet: "
    network = ipaddress.IPv4Network(next(line[len(prefix):] for line in plan.splitlines() if line.startswith(prefix)))
    config = root_file(APPROVAL_DIR/"pxe.conf").decode()
    if any(line.strip().startswith("dhcp-leasefile") for line in config.splitlines()):
        raise ValueError("Abweichende Lease-Datei wird noch nicht unterstützt")
    try:
        fd = os.open(LEASE_FILE,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        return {"ok":True,"message":"Keine Lease-Datei vorhanden.","leases":[]}
    with os.fdopen(fd,"rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size>1048576:
            raise ValueError("Lease-Datei ungültig oder zu groß")
        raw = stream.read(1048577)
    if len(raw)>1048576:
        raise ValueError("Lease-Datei zu groß")
    return {"ok":True,"message":"DHCP-Leases im freigegebenen PXE-Netz (keine Live-Erreichbarkeitsprüfung).","leases":parse_leases(raw.decode(errors="replace"),network,int(time.time()))[:64]}

CONFIG_MODES = ("tftp","dhcp","proxy")
STAGE = APPROVAL_DIR/"pxe-draft.json"

def generate_config(address,mode,first="",last=""):
    address = str(ipaddress.IPv4Address(address))
    if mode not in CONFIG_MODES:
        raise ValueError("Unbekannter Modus")
    args = ["/usr/sbin/runuser","-u","openit-servicebox","--","/usr/bin/python3",APP]
    if mode=="tftp":
        if first or last:
            raise ValueError("TFTP benötigt keinen DHCP-Pool")
        args += ["boot-plan",address]
    elif mode=="proxy":
        if first or last:
            raise ValueError("ProxyDHCP benötigt keinen DHCP-Pool")
        args += ["dhcp-plan",address,mode]
    else:
        first,last = str(ipaddress.IPv4Address(first)),str(ipaddress.IPv4Address(last))
        args += ["dhcp-plan",address,mode,"--start",first,"--end",last]
    return checked(args)+"log-facility=-\n"

def atomic_root_write(path,data,mode=0o600):
    import tempfile
    fd,name = tempfile.mkstemp(prefix=".openit-",dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as stream:
            os.fchmod(stream.fileno(),mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name,path)
    finally:
        if os.path.exists(name):
            os.unlink(name)

def test_config(content):
    import tempfile
    with tempfile.NamedTemporaryFile(dir=APPROVAL_DIR,mode="w",encoding="utf-8") as stream:
        stream.write(content)
        stream.flush()
        checked(["/usr/sbin/dnsmasq","--test","--conf-file="+stream.name])

def stage_config(target):
    # Fixed four fields; no raw dnsmasq input from the web.
    data = json.loads(target)
    if not isinstance(data,dict) or set(data)!={"address","mode","first","last"} or not all(isinstance(v,str) and len(v)<=64 for v in data.values()):
        raise ValueError("Ungültige Eingabe")
    text = generate_config(**data)
    test_config(text)
    draft = dict(data,config=text)
    atomic_root_write(STAGE,json.dumps(draft).encode())
    return {"ok":True,"message":"Entwurf gespeichert und Syntax geprüft. Laufende Dienste unverändert. Lokale Übernahme erforderlich.","config":text}

def config_view():
    result = {"ok":True,"message":"Aktuelle Dateien und gespeicherter Entwurf (nicht automatisch aktiv)."}
    for key,name in (("tftp","tftp.conf"),("pxe","pxe.conf")):
        try:
            result[key] = root_file(APPROVAL_DIR/name).decode()[:12000]
        except FileNotFoundError:
            result[key] = ""
        except ValueError:
            result[key] = ""
    if STAGE.exists():
        draft = json.loads(root_file(STAGE))
        result["draft"] = {key:draft[key] for key in ("address","mode","first","last")}
        result["draft"]["config"] = draft["config"][:12000]
    return result

def require_stopped():
    for unit in PXE_UNITS[1:]:
        state = checked(["/usr/bin/systemctl","show","--property=ActiveState","--value","--",unit]).strip()
        if state not in ("inactive","failed"):
            raise ValueError("PXE und TFTP zuerst stoppen")

def apply_draft():
    if os.geteuid()!=0:
        raise ValueError("Nur root")
    require_stopped()
    draft = json.loads(root_file(STAGE))
    data = {key:draft[key] for key in ("address","mode","first","last")}
    content = generate_config(**data)
    if content!=draft["config"]:
        raise ValueError("Netz oder Entwurf geändert: neu erzeugen")
    test_config(content)
    name = "tftp.conf" if data["mode"]=="tftp" else "pxe.conf"
    path = APPROVAL_DIR/name
    backup = APPROVAL_DIR/(name+".previous")
    if path.exists():
        atomic_root_write(backup,root_file(path))
    atomic_root_write(path,content.encode())
    approval_path("openit-tftp.service" if name=="tftp.conf" else "openit-pxe.service").unlink(missing_ok=True)
    print("Konfiguration übernommen; vorherige Datei gesichert, Freigabe zurückgesetzt. Kein Dienst gestartet.")

def restore_config(name):
    if os.geteuid()!=0 or name not in ("tftp.conf","pxe.conf"):
        raise ValueError("Nicht freigegeben")
    require_stopped()
    content = root_file(APPROVAL_DIR/(name+".previous"))
    test_config(content.decode())
    atomic_root_write(APPROVAL_DIR/name,content)
    approval_path("openit-tftp.service" if name=="tftp.conf" else "openit-pxe.service").unlink(missing_ok=True)
    print("Vorherige Konfiguration wiederhergestellt. Erneute lokale Freigabe erforderlich. Kein Start.")

def command(action,target):
    if action=="install" and target in PACKAGES:
        return ["/usr/bin/apt-get","-y","--no-install-recommends","--no-remove","install",target]
    if action in ("start","stop","restart") and target==UNIT:
        return ["/usr/bin/systemctl",action,"--",UNIT]
    if target in PXE_UNITS and action in ("start","stop","restart"):
        return ["/usr/bin/systemctl",action,"--",target]
    if target in PXE_UNITS and action=="journal":
        return ["/usr/bin/journalctl","--no-pager","-q","-n","50","-o","short-iso","-u",target]
    raise ValueError("Nicht freigegeben")

SMART_TYPES = re.compile(r"(?:ata|scsi|sat(?:,12|,16)?|sntasmedia|sntjmicron|sntrealtek|usbjmicron|usbprolific|usbsunplus)")

def smart_detect_type(device):
    # Scan output is data, never a command. Accept only the exact requested device
    # and explicitly supported transport types, not arbitrary scan arguments.
    result = subprocess.run(["/usr/sbin/smartctl","--scan-open"],env=ENV,capture_output=True,text=True,timeout=25)
    for line in result.stdout.splitlines():
        fields = line.split("#",1)[0].split()
        if len(fields)==3 and fields[0]==str(device) and fields[1]=="-d" and SMART_TYPES.fullmatch(fields[2]):
            return fields[2]
    return None

def hardware_health(action,target):
    # No partitions, device-mapper, arbitrary paths or user-supplied options.
    if not re.fullmatch(r"(?:sd[a-z]+|hd[a-z]+|vd[a-z]+|nvme[0-9]+n[0-9]+|mmcblk[0-9]+)",target):
        raise ValueError("Datenträger nicht freigegeben")
    sysdev = Path("/sys/class/block")/target
    device = Path("/dev")/target
    if not sysdev.exists() or (sysdev/"partition").exists() or device.is_symlink() or not stat.S_ISBLK(device.stat().st_mode):
        raise ValueError("Kein erkannter lokaler Datenträger")
    if action=="smart-read":
        usb = any(re.fullmatch(r"usb[0-9]+",part) for part in sysdev.resolve().parts)
        dtype = smart_detect_type(device) if usb else None
        args = ["/usr/sbin/smartctl","-j","-i","-H","-A"]
        if dtype:
            args += ["-d",dtype]
        if not usb:
            args += ["-n","standby"]
        args += [str(device)]
    elif action=="nvme-read" and re.fullmatch(r"nvme[0-9]+n[0-9]+",target):
        args = ["/usr/sbin/nvme","smart-log",str(device)]
    else:
        raise ValueError("Diagnose nicht freigegeben")
    result = subprocess.run(args,env=ENV,capture_output=True,text=True,timeout=25)
    response = {"ok":result.returncode==0,"message":("Exitcode: "+str(result.returncode)+"\n"+result.stdout+"\n"+result.stderr)[-16000:]}
    if action=="smart-read":
        try:
            data = json.loads(result.stdout)
            if isinstance(data,dict):
                response["smart"] = {key:data[key] for key in ("model_name","serial_number","firmware_version","device","smart_status","temperature","power_on_time","nvme_smart_health_information_log","ata_smart_attributes") if key in data}
                # SMART failure flags describe the drive, not necessarily a failed query.
                response["ok"] = not bool(result.returncode & 7) and bool(response["smart"])
                response["transport"] = dtype or "auto"
        except (ValueError,TypeError):
            pass
    return response

def execute(action,target):
    if action in ("smart-read","nvme-read"):
        if not LOCK.acquire(blocking=False):
            return {"ok":False,"message":"Eine andere Aktion läuft bereits."}
        try:
            return hardware_health(action,target)
        except (ValueError,OSError,subprocess.SubprocessError) as exc:
            return {"ok":False,"message":error_detail(exc)}
        finally:
            LOCK.release()
    if action in ("stage-config","config-view"):
        if action=="config-view" and target!="openit-pxe.service":
            raise ValueError("Nicht freigegeben")
        if not LOCK.acquire(blocking=False):
            return {"ok":False,"message":"Eine andere Aktion läuft bereits."}
        try:
            return stage_config(target) if action=="stage-config" else config_view()
        except (ValueError,OSError,KeyError,subprocess.SubprocessError) as exc:
            return {"ok":False,"message":error_detail(exc)}
        finally:
            LOCK.release()
    if action=="leases" and target=="openit-pxe.service":
        try:
            return pxe_leases()
        except (ValueError,OSError,KeyError,StopIteration,subprocess.SubprocessError) as exc:
            return {"ok":False,"message":error_detail(exc)}
    args = command(action,target)
    if not LOCK.acquire(blocking=False):
        return {"ok":False,"message":"Eine andere Aktion läuft bereits."}
    try:
        if target in PXE_UNITS and action in ("start","restart"):
            try:
                verify_pxe(target)
            except (ValueError,OSError,KeyError,subprocess.SubprocessError) as exc:
                detail = error_detail(exc)
                print("PXE-Prüfung fehlgeschlagen: "+target+" "+detail,flush=True)
                return {"ok":False,"message":"PXE-Freigabe oder Netzprüfung fehlgeschlagen: "+detail}
        # Refuse packages with a service-start path until isolated installation is implemented.
        # rsync and smartmontools can ship systemd services; leave their installation manual.
        if action=="install" and target in ("rsync","smartmontools","borgbackup"):
            return {"ok":False,"message":"Paket vorerst nur manuell installierbar (Dienstabhängigkeiten)."}
        if action=="install":
            plan = subprocess.run(["/usr/bin/apt-get","-s","--no-install-recommends","--no-remove","install",target],env=ENV,capture_output=True,text=True,timeout=25)
            if plan.returncode or any(line.startswith("Remv ") for line in plan.stdout.splitlines()):
                return {"ok":False,"message":"APT-Vorabprüfung fehlgeschlagen."}
            # Fail closed for unexpected dependencies, upgrades of non-allowlisted packages,
            # or package plans that have not yet been reviewed.
            changes = [line.split()[1].split(":")[0] for line in plan.stdout.splitlines() if line.startswith("Inst ")]
            if any(p not in PACKAGES for p in changes):
                return {"ok":False,"message":"Nicht freigegebene Abhängigkeiten: "+", ".join(sorted(set(changes)-PACKAGES))+". Bitte lokal prüfen/installieren."}
            if any(p in ("rsync","smartmontools","borgbackup") for p in changes):
                return {"ok":False,"message":"Dienstabhängigkeit nicht freigegeben."}
        result = subprocess.run(args,env=ENV,capture_output=True,text=True,timeout=120)
        message = (result.stdout+"\n"+result.stderr).strip()[-6000:]
        if target in PXE_UNITS and action in ("start","stop","restart"):
            state_result = subprocess.run(["/usr/bin/systemctl","show","--property=ActiveState","--value","--",target],env=ENV,capture_output=True,text=True,timeout=10)
            state = state_result.stdout.strip() or "unbekannt"
            ok = result.returncode==0 and state_result.returncode==0 and state==("inactive" if action=="stop" else "active")
            message = ("Dienstaktion erfolgreich" if ok else "Dienstaktion fehlgeschlagen oder Zielzustand nicht erreicht")+": "+target+"; Status: "+state+("\n"+message if message else "")
            print(message,flush=True)
            return {"ok":ok,"message":message}
        if not message:
            message = "Keine Protokolleinträge vorhanden." if action=="journal" and result.returncode==0 else ("Aktion erfolgreich." if result.returncode==0 else "Aktion fehlgeschlagen.")
        return {"ok":result.returncode==0,"message":message}
    except (OSError,subprocess.TimeoutExpired) as exc:
        print("Systemaktion fehlgeschlagen: "+target+" "+error_detail(exc),flush=True)
        return {"ok":False,"message":"Systemaktion fehlgeschlagen: "+error_detail(exc)}
    finally:
        LOCK.release()

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        _,uid,_ = struct.unpack("3i",self.request.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize("3i")))
        if uid!=pwd.getpwnam("openit-servicebox").pw_uid:
            return
        try:
            raw = self.rfile.readline(4097)
            if len(raw)>4096:
                raise ValueError()
            data = json.loads(raw)
            if not isinstance(data,dict) or set(data)!={"action","target"} or not all(isinstance(v,str) for v in data.values()):
                raise ValueError()
            response = execute(data["action"],data["target"])
        except (ValueError,OSError,TypeError):
            response = {"ok":False,"message":"Ungültige oder nicht freigegebene Anfrage."}
        self.wfile.write((json.dumps(response)+"\n").encode())

if __name__=="__main__":
    if len(sys.argv)>1:
        if len(sys.argv)==4 and sys.argv[1]=="approve-pxe":
            try:
                approve_pxe(sys.argv[2],sys.argv[3])
            except (ValueError,OSError,subprocess.SubprocessError) as exc:
                sys.exit(str(exc))
            sys.exit(0)
        if len(sys.argv)==3 and sys.argv[1]=="check-pxe" and os.geteuid()==0:
            try:
                verify_pxe(sys.argv[2])
                print("PXE-Freigabe und Netzprüfung OK; kein Dienst gestartet.")
            except (ValueError,OSError,KeyError,subprocess.SubprocessError) as exc:
                sys.exit(error_detail(exc))
            sys.exit(0)
        if os.geteuid()==0 and ((len(sys.argv)==2 and sys.argv[1]=="apply-draft") or (len(sys.argv)==3 and sys.argv[1]=="restore-config")):
            try:
                apply_draft() if sys.argv[1]=="apply-draft" else restore_config(sys.argv[2])
            except (ValueError,OSError,KeyError,subprocess.SubprocessError) as exc:
                sys.exit(error_detail(exc))
            sys.exit(0)
        sys.exit("Verwendung: approve-pxe DIENST ADRESSE | check-pxe DIENST | apply-draft | restore-config DATEINAME")
    path = "/run/openit-helper/control.sock"
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    with socketserver.ThreadingUnixStreamServer(path,Handler) as server:
        os.chown(path,0,pwd.getpwnam("openit-servicebox").pw_gid)
        os.chmod(path,0o660)
        server.serve_forever()
