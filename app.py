from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import html
import json
import os
import platform
import shutil
from pathlib import Path

VERSION = Path(__file__).with_name("VERSION").read_text().strip()

def system_info():
    mem = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, value = line.split(":", 1)
        if key in ("MemTotal", "MemAvailable"):
            mem[key] = int(value.split()[0]) // 1024
    disk = shutil.disk_usage("/")
    return {"version": VERSION, "hostname": platform.node(),
            "architecture": platform.machine(), "cpu_count": os.cpu_count(),
            "ram_total_mib": mem.get("MemTotal"), "ram_available_mib": mem.get("MemAvailable"),
            "disk_free_gib": round(disk.free / 1024**3, 1)}

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            body = json.dumps({"status": "ok", "version": VERSION}).encode()
            self.respond(200, "application/json", body)
        elif self.path == "/":
            rows = "".join("<tr><th>"+html.escape(k)+"</th><td>"+html.escape(str(v))+"</td></tr>" for k,v in system_info().items())
            page = '<!doctype html><html lang="de"><meta charset="utf-8"><title>OpenIT-ServiceBox</title><style>body{font:16px system-ui;max-width:800px;margin:3rem auto;padding:1rem}th,td{text-align:left;padding:.6rem;border-bottom:1px solid #ccc}</style><h1>OpenIT-ServiceBox</h1><p>Lokaler Entwicklungsprototyp – Diagnosemodule geplant.</p><table>'+rows+'</table></html>'
            self.respond(200, "text/html; charset=utf-8", page.encode())
        else:
            self.respond(404, "text/plain", b"Not found")

    def respond(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8080), Handler).serve_forever()
