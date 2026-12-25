"""wggate: all traffic -> WireGuard -> 127.0.0.1 relay, which forwards only while HMAC-unlocked."""
import ctypes, ipaddress, json, os, re, secrets, select, shutil, signal, socket, struct, subprocess, sys, threading, time
from http.server import ThreadingHTTPServer
from pathlib import Path
from gate import Gate, make_handler

HOME = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "wggate-relay"
CONFIG, CONF = HOME / "config.json", HOME / "wg0.conf"
WG = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "WireGuard" / "wireguard.exe"
RELAY_PORT = 47822
# Two halves instead of /0: same coverage, and WireGuard adds no firewall kill-switch
ROUTES = "0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1"

def ps(script):
    return subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                           "$ErrorActionPreference='Stop'; " + script],
                          check=True, capture_output=True, text=True).stdout.strip()

def pin(sock):
    """Send on the physical adapter, so the relay's packets don't loop back into the tunnel."""
    v6 = sock.family == socket.AF_INET6
    index = int(ps(f"Get-NetRoute -DestinationPrefix '{'::/0' if v6 else '0.0.0.0/0'}' | "
                   "Sort-Object {$_.RouteMetric + $_.InterfaceMetric} | "
                   "Select-Object -First 1 -ExpandProperty ifIndex"))
    # IP_UNICAST_IF / IPV6_UNICAST_IF are both 31; IPv4 wants network byte order
    sock.setsockopt(socket.IPPROTO_IPV6 if v6 else socket.IPPROTO_IP, 31,
                    struct.pack("=I" if v6 else "!I", index))

class Relay:
    def __init__(self, server, port=RELAY_PORT, pin=pin):
        self.server, self.pin, self.up, self.client = server, pin, None, None
        self.allowed = lambda: False
        self.mutex = threading.RLock()
        self.local = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.local.bind(("127.0.0.1", port))
    def unlock(self, ttl):
        family = socket.AF_INET6 if ":" in self.server[0] else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        try:
            self.pin(sock)  # looked up on every unlock, so changing Wi-Fi works
            sock.bind(("::" if family == socket.AF_INET6 else "0.0.0.0", 0))
        except Exception:
            sock.close()
            raise
        with self.mutex:
            self.lock()
            self.up = sock
    def lock(self):
        with self.mutex:
            if self.up: self.up.close()
            self.up = None
    def step(self, wait=0.2):
        socks = [s for s in (self.local, self.up) if s]
        try:
            ready = select.select(socks, [], [], wait)[0]
        except (OSError, ValueError):
            return  # socket closed by a concurrent lock
        for sock in ready:
            with self.mutex:
                try:
                    data, addr = sock.recvfrom(65535)
                    if sock is self.local:
                        self.client = addr
                        if self.up and self.allowed(): self.up.sendto(data, self.server)
                    elif sock is self.up and addr[:2] == self.server and self.client and self.allowed():
                        self.local.sendto(data, self.client)
                except OSError:
                    pass  # dropped datagram; WireGuard retransmits

def rewrite(text):
    """Point the peer at the relay. Returns (new config, real server address)."""
    pattern = r"(?im)^[ \t]*Endpoint[ \t]*=[ \t]*\[?([0-9a-f.:]+?)\]?:(\d+)[ \t\r]*$"
    found = re.findall(pattern, text)
    if len(found) != 1: raise ValueError("Need exactly one Endpoint, written as IP:port")
    if not re.search(r"(?im)^\s*DNS\s*=", text): raise ValueError("Add a DNS = line to avoid DNS leaks")
    text = re.sub(pattern, f"Endpoint = 127.0.0.1:{RELAY_PORT}", text)
    text, n = re.subn(r"(?im)^[ \t]*AllowedIPs[ \t]*=.*$", f"AllowedIPs = {ROUTES}", text)
    if n != 1: raise ValueError("Need exactly one AllowedIPs line")
    return text, (str(ipaddress.ip_address(found[0][0])), int(found[0][1]))

def tunnel_down():
    ps("if (Get-Service 'WireGuardTunnel$wg0' -ErrorAction SilentlyContinue) {"
       f" Start-Process '{WG}' -ArgumentList '/uninstalltunnelservice wg0' -Wait;"
       " for ($i=0; $i -lt 50 -and (Get-Service 'WireGuardTunnel$wg0' -ErrorAction SilentlyContinue); $i++)"
       " { Start-Sleep -Milliseconds 200 } }")

def init(ext_id, source):
    if not re.fullmatch("[a-p]{32}", ext_id): sys.exit("Extension ID must be 32 letters a-p.")
    text, server = rewrite(Path(source).read_text())
    HOME.mkdir(exist_ok=True)
    subprocess.run(["icacls", str(HOME), "/inheritance:r", "/grant:r",
                    "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"], check=True)
    CONF.write_text(text)
    cfg = {"extension_id": ext_id, "secret": secrets.token_hex(32), "ttl": 900,
           "port": 47821, "server": server}
    CONFIG.write_text(json.dumps(cfg, indent=2))
    print(f"Paste this secret into the extension:\n{cfg['secret']}")

def main():
    if not ctypes.windll.shell32.IsUserAnAdmin(): sys.exit("Run from an Administrator terminal.")
    if len(sys.argv) == 4 and sys.argv[1] == "--init": return init(*sys.argv[2:])
    if sys.argv[1:] == ["--restore"]: return tunnel_down()
    cfg = json.loads(CONFIG.read_text())
    relay = Relay(tuple(cfg["server"]))  # also fails if another copy is running
    gate = Gate(cfg, relay)
    relay.allowed = lambda: gate.until > gate.clock()  # checked for every datagram
    server = ThreadingHTTPServer(("127.0.0.1", cfg["port"]), make_handler(gate, cfg["port"]))

    @ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint)
    def on_close(event):  # window closed, logoff, shutdown
        if event in (2, 5, 6):
            tunnel_down()
            return 1
        return 0

    def stop(*_): raise KeyboardInterrupt
    signal.signal(signal.SIGBREAK, stop)
    ctypes.windll.kernel32.SetConsoleCtrlHandler(on_close, 1)
    try:
        tunnel_down()  # clear a tunnel left by a crash
        ps(f"Start-Process '{WG}' -ArgumentList '/installtunnelservice \"{CONF}\"' -Wait")
        threading.Thread(target=server.serve_forever, daemon=True).start()
        print("Locked. Press Ctrl+C to restore normal routing.")
        while True: relay.step()
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        relay.lock()
        tunnel_down()
        server.server_close()
        print("Tunnel removed. Original routing restored.")

if __name__ == "__main__":
    main()
