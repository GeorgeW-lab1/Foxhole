import hashlib, hmac, json, secrets, subprocess, sys, time
from http.server import BaseHTTPRequestHandler

class Gate:
    def __init__(self, cfg, fw, clock=time.monotonic):
        self.key = bytes.fromhex(cfg["secret"])
        self.origin = f"chrome-extension://{cfg['extension_id']}"
        self.ttl, self.fw, self.clock = int(cfg["ttl"]), fw, clock
        self.nonces, self.until = {}, 0
    def challenge(self):
        now = self.clock()
        self.nonces = {n: t for n, t in self.nonces.items() if t > now}
        if len(self.nonces) >= 32: self.nonces.pop(next(iter(self.nonces)))
        nonce = secrets.token_hex(32)
        self.nonces[nonce] = now + 30
        return nonce
    def act(self, action, nonce, mac):
        expiry = self.nonces.pop(nonce, 0)  # single use
        want = hmac.new(self.key, f"{action}|{nonce}|{self.origin}".encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want.encode(), str(mac).encode()) or expiry <= self.clock():
            return False
        if action == "unlock":
            self.fw.unlock(self.ttl); self.until = self.clock() + self.ttl
        else:
            self.fw.lock(); self.until = 0
        return True
    def remaining(self): return max(0, round(self.until - self.clock()))

def make_handler(gate, port):
    class Handler(BaseHTTPRequestHandler):
        timeout = 5
        def reply(self, code, body):
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        def do_POST(self):
            # Host check stops DNS rebinding; Origin check admits only our extension
            if self.headers.get("Host") != f"127.0.0.1:{port}" or self.headers.get("Origin") != gate.origin:
                return self.reply(403, {"error": "forbidden"})
            try:
                size = int(self.headers.get("Content-Length", 0))
                if not 0 <= size <= 1024: raise ValueError
                body = json.loads(self.rfile.read(size) or b"{}")
                if self.path == "/challenge": return self.reply(200, {"nonce": gate.challenge()})
                if self.path == "/status": return self.reply(200, {"remaining": gate.remaining()})
                if self.path in ("/unlock", "/lock"):
                    ok = gate.act(self.path[1:], str(body["nonce"]), body["mac"])
                    return self.reply(200 if ok else 401, {"remaining": gate.remaining()})
                self.reply(404, {"error": "not found"})
            except (ValueError, KeyError, TypeError):
                self.reply(400, {"error": "bad request"})
            except subprocess.CalledProcessError as e:
                print(e.stderr, file=sys.stderr)
                self.reply(500, {"error": "firewall update failed"})
        def log_message(self, *a): pass
    return Handler
