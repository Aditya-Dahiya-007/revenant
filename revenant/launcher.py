"""Landing launcher.

When the kit is started, this shows one simple page that asks which tool to use:

  * Revenant  - recover deleted browser history (the main tool).
  * CDR_Tech  - sanitise files on their own (Content Disarm & Reconstruction).

Both run locally. The Revenant interface is started straight away in the background; CDR_Tech
is a separate app that is started on demand the first time it is chosen. Picking a tool just
sends the browser to that tool's own local address.
"""

import os
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import TOOL_NAME, __version__
from .cdr_bridge import cdr_dir
from .webui import Handler as RevenantHandler

_CDR = {"proc": None, "port": 5001}


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _port_open(port):
    try:
        with socket.create_connection(("127.0.0.1", port), 0.3):
            return True
    except OSError:
        return False


def _start_revenant(out_dir, usb, all_users):
    """Start the Revenant web UI on its own port in the background; return the port."""
    port = _free_port()
    server = ThreadingHTTPServer(("127.0.0.1", port), RevenantHandler)
    server.app = {"out_dir": os.path.abspath(out_dir), "usb": usb,
                  "all_users": all_users, "profiles": []}
    os.makedirs(server.app["out_dir"], exist_ok=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return port


def _start_cdr():
    """Start CDR_Tech's Flask app on demand; return its port, or None if unavailable."""
    d = cdr_dir()
    if not d or not os.path.isfile(os.path.join(d, "app.py")):
        return None
    if _CDR["proc"] and _CDR["proc"].poll() is None:
        return _CDR["port"]
    if _port_open(_CDR["port"]):                     # already running (started elsewhere)
        return _CDR["port"]
    # Import the app and run it without the reloader so no stray child process is left behind.
    code = ("import app; app.app.run(host='127.0.0.1', port=%d, debug=False, use_reloader=False)"
            % _CDR["port"])
    try:
        _CDR["proc"] = subprocess.Popen([sys.executable, "-c", code], cwd=d,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        return None
    for _ in range(80):                              # wait up to ~8s for it to bind
        if _port_open(_CDR["port"]):
            return _CDR["port"]
        if _CDR["proc"].poll() is not None:          # it exited (e.g. a missing dependency)
            return None
        time.sleep(0.1)
    return _CDR["port"] if _port_open(_CDR["port"]) else None


class LaunchHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _html(self, body):
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, url):
        self.send_response(302)
        self.send_header("Location", url)
        self.end_headers()

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            return self._html(LANDING.replace("__CDR__", "1" if self.server.cdr_available else "0"))
        if self.path == "/go/revenant":
            return self._redirect(f"http://127.0.0.1:{self.server.rev_port}/")
        if self.path == "/go/cdr":
            port = _start_cdr()
            if not port:
                return self._html(CDR_MISSING)
            return self._redirect(f"http://127.0.0.1:{port}/")
        self.send_response(404)
        self.end_headers()


def run_launcher(out_dir="cases", host="127.0.0.1", port=0, open_browser=True, usb=False,
                 all_users=False):
    out_dir = os.path.abspath(out_dir)
    rev_port = _start_revenant(out_dir, usb, all_users)
    server = ThreadingHTTPServer((host, port), LaunchHandler)
    server.rev_port = rev_port
    server.cdr_available = bool(cdr_dir())
    real_port = server.server_address[1]
    url = f"http://{host}:{real_port}/"
    print(f"\n{TOOL_NAME} {__version__} - launcher")
    print("=" * 56)
    print(f"Open this address in a browser if it does not open by itself:\n    {url}")
    print(f"Recovered cases are saved to:\n    {out_dir}")
    print("\nChoose Revenant (recover history) or CDR_Tech (sanitise files) on the page.")
    print("Leave this window open while you work. Close it (or press Ctrl+C) to quit.")
    print("=" * 56 + "\n")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if _CDR["proc"] and _CDR["proc"].poll() is None:
            _CDR["proc"].terminate()
        print("Launcher closed.")


LANDING = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Choose a tool</title>
<style>
:root{--ink:#1c1d21;--muted:#6b6d76;--line:#e4e4e7;--bg:#f4f4f5;--panel:#fff;--accent:#263243;}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
  font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
header{background:var(--accent);color:#fff;padding:22px 28px}
header h1{margin:0;font-size:20px;font-weight:600}
header .sub{color:#c4cdda;font-size:12.5px;margin-top:4px}
main{max-width:760px;margin:0 auto;padding:36px 20px 60px}
.lead{color:var(--muted);margin:0 0 22px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:18px}
@media(max-width:620px){.grid{grid-template-columns:1fr}}
.tool{display:block;background:var(--panel);border:1px solid var(--line);border-radius:12px;
  padding:22px 22px 20px;text-decoration:none;color:inherit;transition:border-color .15s,box-shadow .15s}
.tool:hover{border-color:#b9c3d2;box-shadow:0 2px 10px rgba(30,40,60,.07)}
.tool h2{margin:0 0 6px;font-size:17px}
.tool p{margin:0;color:var(--muted);font-size:13.5px}
.tool .go{display:inline-block;margin-top:16px;background:var(--accent);color:#fff;
  padding:8px 16px;border-radius:8px;font-size:14px;font-weight:500}
.tool.off{opacity:.55;pointer-events:none}
.tag{display:inline-block;font-size:11px;color:var(--muted);border:1px solid var(--line);
  border-radius:999px;padding:1px 9px;margin-left:8px;vertical-align:middle}
footer{max-width:760px;margin:0 auto;padding:0 20px 40px;color:var(--muted);font-size:12px}
</style></head>
<body>
<header><h1>Revenant &amp; CDR_Tech</h1>
  <div class="sub">Offline forensic toolkit &middot; choose a tool to begin</div></header>
<main>
  <p class="lead">Both tools run only on this computer. Nothing is uploaded.</p>
  <div class="grid">
    <a class="tool" href="/go/revenant">
      <h2>Revenant</h2>
      <p>Recover deleted browsing history, tabs and cached files from Chrome, Brave, Edge and
      Chromium. Recovered files can be opened safely through CDR_Tech.</p>
      <span class="go">Open Revenant &rarr;</span>
    </a>
    <a class="tool" id="cdrtool" href="/go/cdr">
      <h2>CDR_Tech <span class="tag">standalone</span></h2>
      <p>Sanitise a file on its own: upload a PDF, Office document, image or archive and get back
      a clean copy with macros, scripts and hidden payloads removed.</p>
      <span class="go" id="cdrgo">Open CDR_Tech &rarr;</span>
    </a>
  </div>
</main>
<footer id="foot">Running locally.</footer>
<script>
if("__CDR__"==="0"){
  const t=document.getElementById("cdrtool"); t.classList.add("off"); t.removeAttribute("href");
  document.getElementById("cdrgo").textContent="Not installed";
}
</script>
</body></html>"""

CDR_MISSING = r"""<!doctype html><html><head><meta charset="utf-8"><title>CDR_Tech not found</title>
<style>body{font:15px -apple-system,Segoe UI,Arial;margin:0;background:#f4f4f5;color:#1c1d21}
main{max-width:620px;margin:60px auto;padding:0 20px}a{color:#1849a9}</style></head>
<body><main><h2>CDR_Tech could not be started</h2>
<p>The <code>cdr_tech</code> folder was not found next to Revenant, or it could not start.
Make sure the <code>cdr_tech</code> folder sits beside the <code>revenant</code> package, then
try again.</p><p><a href="/">&larr; Back</a></p></main></body></html>"""
