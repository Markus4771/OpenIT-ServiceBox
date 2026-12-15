"""Root-only, local Unix socket broker. No arbitrary commands or paths."""
import json
import os
import pwd
import socket
import struct
import subprocess
import threading
import socketserver

PACKAGES = frozenset(("nmap","smartmontools","nvme-cli","testdisk","gddrescue","yara","rsync","borgbackup","ipxe","tcpdump"))
UNIT = "clamav-freshclam.service"
LOCK = threading.Lock()
ENV = {"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C","DEBIAN_FRONTEND":"noninteractive"}

def command(action,target):
    if action=="install" and target in PACKAGES:
        return ["/usr/bin/apt-get","-y","--no-install-recommends","--no-remove","install",target]
    if action in ("start","stop","restart") and target==UNIT:
        return ["/usr/bin/systemctl",action,"--",UNIT]
    raise ValueError("Nicht freigegeben")

def execute(action,target):
    args = command(action,target)
    if not LOCK.acquire(blocking=False):
        return {"ok":False,"message":"Eine andere Aktion läuft bereits."}
    try:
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
        return {"ok":result.returncode==0,"message":(result.stdout+"\n"+result.stderr)[-12000:]}
    except (OSError,subprocess.TimeoutExpired):
        return {"ok":False,"message":"Systemaktion fehlgeschlagen oder Zeitlimit erreicht; Paketstatus lokal prüfen."}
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
    path = "/run/openit-helper/control.sock"
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    with socketserver.ThreadingUnixStreamServer(path,Handler) as server:
        os.chown(path,0,pwd.getpwnam("openit-servicebox").pw_gid)
        os.chmod(path,0o660)
        server.serve_forever()
