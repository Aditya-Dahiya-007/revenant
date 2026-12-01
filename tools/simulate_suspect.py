"""Create a realistic "suspect" Chrome profile for testing and live demos.

Starts a small local web server for a fictional case, drives a real Google Chrome
(separate throwaway profile, headless by default) to browse it, then deletes the
incriminating history the way a suspect would, and writes ground_truth.json listing
exactly what was visited and what was deleted.

Case "Operation Paper Trail": an engineer is suspected of leaking confidential design
files to a competitor, then trying to cover their tracks.

    python3 tools/simulate_suspect.py --out demo_suspect --mode delete-entries
    python3 tools/simulate_suspect.py --out demo_suspect2 --mode clear-history --show

Modes
  delete-entries  remove only the incriminating entries from chrome://history
  clear-history   "Clear browsing data" > Browsing history (cache kept)
  clear-all       "Clear browsing data" > Browsing history + Cached images and files

Requires Google Chrome. Uses only the Python standard library.
All sites are *.localhost addresses served by this script; nothing leaves the machine.
"""

import argparse
import gzip
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote_plus

import base64
import struct
from urllib.parse import urlsplit


class MiniWebSocket:
    """Just enough of RFC 6455 to talk to Chrome's DevTools endpoint on localhost."""

    def __init__(self, url, timeout=30):
        u = urlsplit(url)
        self.sock = socket.create_connection((u.hostname, u.port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (f"GET {u.path} HTTP/1.1\r\nHost: {u.hostname}:{u.port}\r\nUpgrade: websocket\r\n"
               f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
        self.sock.sendall(req.encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("DevTools closed the connection")
            resp += chunk
        if b" 101 " not in resp.split(b"\r\n", 1)[0]:
            raise ConnectionError(resp.split(b"\r\n", 1)[0].decode())
        self.buf = resp.split(b"\r\n\r\n", 1)[1]

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("DevTools closed the connection")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def send(self, text):
        data = text.encode()
        head = bytes([0x81])
        n = len(data)
        if n < 126:
            head += bytes([0x80 | n])
        elif n < 65536:
            head += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            head += bytes([0x80 | 127]) + struct.pack(">Q", n)
        mask = os.urandom(4)
        self.sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def recv(self):
        message = b""
        while True:
            b0, b1 = self._read(2)
            n = b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            mask = self._read(4) if b1 & 0x80 else None
            payload = self._read(n)
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            op = b0 & 0x0F
            if op == 8:
                raise ConnectionError("DevTools closed the connection")
            if op in (9, 10):      # ping / pong
                continue
            message += payload
            if b0 & 0x80:          # FIN
                return message.decode("utf-8", "replace")

CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

# (host, path, title, how the suspect got there, incriminating?)
SCENARIO = [
    ("news.localhost", "/", "Morning Brief - Daily News", "typed", False),
    ("mail.localhost", "/inbox", "Inbox (3) - CorpMail", "typed", False),
    ("wiki.localhost", "/projects/orion", "Project Orion - Internal Wiki (CONFIDENTIAL)", "link", False),
    ("search.localhost", "/search?q=" + quote_plus("how to send large files anonymously"),
     "how to send large files anonymously - Search", "typed", True),
    ("filedrop.localhost", "/upload", "FileDrop - Send large files anonymously", "link", True),
    ("filedrop.localhost", "/transfer/complete?id=7Q2X9", "FileDrop - Transfer complete (2.4 GB)", "link", True),
    ("weather.localhost", "/delhi", "Delhi Weather - 7 day forecast", "typed", False),
    ("rivalcorp.localhost", "/careers/senior-hardware-engineer",
     "RivalCorp Careers - Senior Hardware Engineer", "typed", True),
    ("paste.localhost", "/p/8f2k1", "QuickPaste #8f2k1 - orion-specs-mirror", "link", True),
    ("vpn.localhost", "/best-no-log-vpn-2026", "Best No-Log VPNs of 2026", "link", True),
    ("search.localhost", "/search?q=" + quote_plus("how to permanently delete chrome history"),
     "how to permanently delete chrome history - Search", "typed", True),
    ("privacy.localhost", "/guides/erase-browsing-traces", "How to Erase Your Browsing Traces", "link", True),
    ("mail.localhost", "/inbox/compose", "New message - CorpMail", "link", False),
]
GZIP_HOSTS = {"filedrop.localhost", "rivalcorp.localhost"}  # exercise compressed cache bodies


def make_handler():
    pages = {(h, p): t for h, p, t, _, _ in SCENARIO}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            host = (self.headers.get("Host") or "").split(":")[0]
            title = pages.get((host, self.path))
            if title is None:
                self.send_response(404)
                self.end_headers()
                return
            body = (f"<!doctype html><html><head><meta charset='utf-8'><title>{title}</title></head>"
                    f"<body><h1>{title}</h1><p>Simulated page for the Revenant demo.</p>"
                    f"<p>{'lorem ipsum ' * 40}</p></body></html>").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "max-age=3600")
            if host in GZIP_HOSTS:
                body = gzip.compress(body)
                self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    return Handler


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class CDP:
    def __init__(self, ws_url):
        self.ws = MiniWebSocket(ws_url)
        self.i = 0

    def call(self, method, **params):
        self.i += 1
        self.ws.send(json.dumps({"id": self.i, "method": method, "params": params}))
        while True:
            m = json.loads(self.ws.recv())
            if m.get("id") == self.i:
                if "error" in m:
                    raise RuntimeError(f"{method}: {m['error']}")
                return m.get("result", {})

    def evaluate(self, expr):
        r = self.call("Runtime.evaluate", expression=expr, awaitPromise=True, returnByValue=True)
        if r.get("exceptionDetails"):
            raise RuntimeError(r["exceptionDetails"].get("text", "JS error"))
        return r.get("result", {}).get("value")


def wait_json(port, path, tries=60):
    for _ in range(tries):
        try:
            return json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=2))
        except OSError:
            time.sleep(0.25)
    raise SystemExit("Chrome did not start its debugging port")


DELETE_JS = """(async () => {
  const m = await import('chrome://history/history.js');
  const h = m.BrowserProxyImpl.getInstance().handler;
  const r = await h.queryHistory('', 500, null, true, true, []);
  const all = r.results.value || r.results;
  const targets = new Set(%s);
  const items = all.filter(x => targets.has(x.url)).map(x => ({url: x.url, timestamps: [x.time]}));
  await h.removeVisits(items);
  return items.length;
})()"""

CLEAR_JS = """(async () => {
  const m = await import('chrome://settings/lazy_load.js');
  await m.ClearBrowsingDataBrowserProxyImpl.getInstance()
        .clearBrowsingData(%s, %d);
  return 'cleared';
})()"""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, help="folder to create the suspect Chrome data in")
    ap.add_argument("--mode", choices=["delete-entries", "clear-history", "clear-all"],
                    default="delete-entries",
                    help="clear-all = clear history AND cached images/files")
    ap.add_argument("--time-range", choices=["last-hour", "all-time"], default="all-time",
                    help="time range used by the clear modes")
    ap.add_argument("--profile-directory", default="Default",
                    help="profile folder to use; run again with another name to add a second profile")
    ap.add_argument("--cache-backend", choices=["default", "blockfile"], default="default",
                    help="blockfile = force the cache format Chrome uses on Windows")
    ap.add_argument("--show", action="store_true", help="show the Chrome window instead of headless")
    ap.add_argument("--chrome", default=CHROME)
    a = ap.parse_args()

    out = os.path.abspath(a.out)
    user_data = os.path.join(out, "chrome-user-data")
    if os.path.exists(os.path.join(user_data, a.profile_directory)):
        sys.exit(f"{os.path.join(user_data, a.profile_directory)} already exists; choose a new folder")
    os.makedirs(user_data, exist_ok=True)

    web_port = free_port()
    server = ThreadingHTTPServer(("127.0.0.1", web_port), make_handler())
    threading.Thread(target=server.serve_forever, daemon=True).start()

    dbg = free_port()
    args = [a.chrome, f"--user-data-dir={user_data}", f"--remote-debugging-port={dbg}",
            "--no-first-run", "--no-default-browser-check", "--disable-sync", "--use-mock-keychain",
            "--password-store=basic", f"--profile-directory={a.profile_directory}", "about:blank"]
    if a.cache_backend == "blockfile":
        args.insert(1, "--enable-features=DiskCacheBackendExperiment:backend/blockfile")
    if not a.show:
        args.insert(1, "--headless=new")
    print(f"Starting Chrome ({'visible' if a.show else 'headless'}) with a throwaway profile ...")
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_json(dbg, "/json/version")
        page = next(t for t in wait_json(dbg, "/json") if t["type"] == "page")
        cdp = CDP(page["webSocketDebuggerUrl"])
        cdp.call("Page.enable")

        visited = []
        for host, path, title, how, bad in SCENARIO:
            url = f"http://{host}:{web_port}{path}"
            cdp.call("Page.navigate", url=url, transitionType=how)
            time.sleep(1.2)
            visited.append({"url": url, "title": title, "transition": how.upper(),
                            "incriminating": bad, "time_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
            print(f"  visited {'!' if bad else ' '} {url}")
        cdp.call("Page.navigate", url="about:blank")
        time.sleep(3)

        if a.mode == "delete-entries":
            targets = [v["url"] for v in visited if v["incriminating"]]
            cdp.call("Page.navigate", url="chrome://history")
            time.sleep(2)
            n = cdp.evaluate(DELETE_JS % json.dumps(targets))
            deleted = targets
            print(f"Deleted {n} incriminating history entries via chrome://history")
        else:
            cdp.call("Page.navigate", url="chrome://settings/clearBrowserData")
            time.sleep(2)
            types = ["browser.clear_data.browsing_history"]
            if a.mode == "clear-all":
                types.append("browser.clear_data.cache")
            period = 0 if a.time_range == "last-hour" else 4   # Chrome TimePeriod enum
            cdp.evaluate(CLEAR_JS % (json.dumps(types), period))
            deleted = [v["url"] for v in visited]
            print("Cleared all browsing history" + (" and the cache" if a.mode == "clear-all" else " (cache kept)"))
        cdp.call("Page.navigate", url="about:blank")
        time.sleep(4)  # let Chrome flush its databases

        browser = CDP(wait_json(dbg, "/json/version")["webSocketDebuggerUrl"])
        try:
            browser.call("Browser.close")
        except Exception:
            pass
        proc.wait(timeout=20)
    finally:
        if proc.poll() is None:
            proc.terminate()
        server.shutdown()

    truth = {"scenario": "Operation Paper Trail", "mode": a.mode, "cache_backend": a.cache_backend,
             "time_range": a.time_range,
             "visited": visited, "deleted": sorted(set(deleted)),
             "profile": os.path.join(user_data, a.profile_directory)}
    name = "ground_truth.json" if a.profile_directory == "Default" else \
        f"ground_truth_{a.profile_directory.replace(' ', '_')}.json"
    with open(os.path.join(out, name), "w") as f:
        json.dump(truth, f, indent=2)
    print(f"\nSuspect profile : {truth['profile']}")
    print(f"Ground truth    : {os.path.join(out, name)}")


if __name__ == "__main__":
    main()
