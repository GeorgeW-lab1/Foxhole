"""All traffic -> Wintun (tun2socks) -> SOCKS5 on 127.0.0.1, which connects out only while HMAC-unlocked."""
import ctypes, ipaddress, json, os, re, secrets, select, signal, socket, socketserver, struct, subprocess, sys, threading, time
from http.server import ThreadingHTTPServer
from pathlib import Path
import psutil
from gate import Gate, make_handler

HOME = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "wggate-local"
CONFIG = HOME / "config.json"
HERE = Path(__file__).resolve().parent
TUN = HERE / "tun2socks-windows-amd64.exe"
SOCKS_PORT = 47822
interface = {}  # physical adapter index per address family

def ps(script):
    return subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                           "$ErrorActionPreference='Stop'; " + script],
                          check=True, capture_output=True, text=True).stdout.strip()

def find_interfaces():
    for family, prefix in ((socket.AF_INET, "0.0.0.0/0"), (socket.AF_INET6, "::/0")):
        found = ps(f"Get-NetRoute -DestinationPrefix '{prefix}' -ErrorAction SilentlyContinue | "
                   "Sort-Object {$_.RouteMetric + $_.InterfaceMetric} | "
                   "Select-Object -First 1 -ExpandProperty ifIndex; exit 0")
        if found: interface[family] = int(found)

def outbound(family, kind):
    """A socket pinned to the physical adapter, so it does not loop back into the TUN."""
    sock = socket.socket(family, kind)
    v6 = family == socket.AF_INET6
    try:
        sock.setsockopt(socket.IPPROTO_IPV6 if v6 else socket.IPPROTO_IP, 31,  # *_UNICAST_IF
                        struct.pack("=I" if v6 else "!I", interface[family]))
    except (OSError, KeyError):
        sock.close()
        raise OSError("no physical route")
    return sock

def read(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk: raise OSError("closed")
        data += chunk
    return data

def address(kind, take):
    if kind not in (1, 4): raise OSError("unsupported address")
    host = str(ipaddress.ip_address(take(4 if kind == 1 else 16)))
    return host, struct.unpack("!H", take(2))[0]

def family_of(host): return socket.AF_INET6 if ":" in host else socket.AF_INET

TUN_IPS = {"192.168.123.1", "fd00:123::1"}
DNS = ("1.1.1.1", 53)
grants = {}  # program path -> expiry
caller = threading.local()  # program making the current API request

def active(app): return grants.get(app, 0) > time.monotonic()

def any_active(): return any(active(app) for app in list(grants))

def program(match):
    """The single program owning all matching TCP connections, else None (deny)."""
    try:
        apps = {psutil.Process(c.pid).exe().lower() for c in psutil.net_connections("tcp")
                if c.status == "ESTABLISHED" and c.pid and c.laddr and c.raddr and match(c)}
    except (psutil.Error, OSError):
        return None
    return apps.pop() if len(apps) == 1 else None

def owner(target):
    return program(lambda c: c.laddr.ip in TUN_IPS and
                   (str(ipaddress.ip_address(c.raddr.ip)), c.raddr.port) == target)

class AppGate(Gate):
    def remaining(self): return max(0, round(grants.get(caller.app, 0) - time.monotonic()))

def app_handler(base, port):
    class Handler(base):
        def do_POST(self):
            source = self.client_address[1]
            caller.app = program(lambda c: c.laddr.port == source and c.raddr.port == port)
            if caller.app is None: return self.reply(403, {"error": "unknown program"})
            super().do_POST()
    return Handler

OK = b"\x05\x00\x00\x01\x7f\x00\x00\x01"

class Socks(socketserver.BaseRequestHandler):
    def handle(self):
        c = self.request
        try:
            c.settimeout(10)
            read(c, read(c, 2)[1]); c.sendall(b"\x05\x00")
            _, command, _, kind = read(c, 4)
            target = address(kind, lambda n: read(c, n))
            if command == 3: return self.udp(c)
            app = owner(target) if command == 1 else None
            if not active(app):
                return c.sendall(b"\x05\x02\x00\x01" + bytes(6))
            with outbound(family_of(target[0]), socket.SOCK_STREAM) as remote:
                remote.settimeout(10)
                remote.connect(target)
                c.sendall(OK + bytes(2))
                peers = {c: remote, remote: c}
                while active(app):  # expiry cuts open connections
                    for s in select.select(list(peers), [], [], 0.5)[0]:
                        data = s.recv(65536)
                        if not data: return
                        peers[s].sendall(data)
        except (OSError, ValueError):
            pass

    def udp(self, control):
        local = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        remotes, client = {}, None
        try:
            local.bind(("127.0.0.1", 0))
            control.sendall(OK + struct.pack("!H", local.getsockname()[1]))
            while True:
                for s in select.select([control, local, *remotes.values()], [], [], 0.5)[0]:
                    if s is control: return  # flow closed
                    try:
                        data, source = s.recvfrom(65535)
                        if not any_active(): continue
                        if s is local:
                            client = source
                            if data[2]: continue  # fragments unsupported
                            end = 4 + (4 if data[3] == 1 else 16) + 2
                            rest = iter([data[4:end - 2], data[end - 2:end]])
                            target = address(data[3], lambda n: next(rest))
                            if target != DNS: continue  # other UDP cannot be tied to a program
                            family = family_of(target[0])
                            if family not in remotes: remotes[family] = outbound(family, socket.SOCK_DGRAM)
                            remotes[family].sendto(data[end:], target)
                        else:
                            ip = ipaddress.ip_address(source[0])
                            head = bytes([0, 0, 0, 1 if ip.version == 4 else 4]) + ip.packed
                            local.sendto(head + struct.pack("!H", source[1]) + data, client)
                    except (OSError, IndexError):
                        pass
        finally:
            for s in [local, *remotes.values()]: s.close()

class Proxy(socketserver.ThreadingTCPServer):
    daemon_threads = True

class Access:
    def unlock(self, ttl):
        find_interfaces()
        grants[caller.app] = time.monotonic() + ttl
        log(f"Allowed: {caller.app}")
    def lock(self): grants.pop(caller.app, None)

LOG = HERE / "wggate.log"

def log(message):
    print(message, flush=True)
    with LOG.open("a", encoding="utf-8") as f: f.write(f"{time.ctime()}  {message}\n")

def net(args, required=True):
    for attempt in range(10):  # a new adapter can take a few seconds to accept settings
        done = subprocess.run("netsh interface " + args, capture_output=True, text=True, errors="replace")
        if done.returncode == 0: return
        time.sleep(1)
    message = f"netsh interface {args} failed: {(done.stdout + done.stderr).strip()}"
    if required: raise RuntimeError(message)
    log("Skipped (IPv6): " + message)

def route_all(tun):
    for _ in range(60):
        if tun.poll() is not None:
            raise RuntimeError(f"tun2socks exited with code {tun.returncode}; its message is in {LOG}")
        if ps("[bool](Get-NetAdapter -Name wintun -ErrorAction SilentlyContinue); exit 0") == "True": break
        time.sleep(0.5)
    else:
        raise RuntimeError("The wintun adapter did not appear")
    net("ipv4 set address name=wintun source=static address=192.168.123.1 mask=255.255.255.0")
    net("ipv4 set dnsservers name=wintun static address=1.1.1.1 register=none validate=no")
    for prefix in ("0.0.0.0/1", "128.0.0.0/1"):
        net(f"ipv4 add route {prefix} wintun metric=1 store=active")
    net("ipv6 add address wintun fd00:123::1 store=active", False)
    for prefix in ("::/1", "8000::/1"):
        net(f"ipv6 add route {prefix} wintun metric=1 store=active", False)

def restore():
    subprocess.run(["taskkill", "/F", "/IM", TUN.name], capture_output=True)

def init(ext_id):
    if not re.fullmatch("[a-p]{32}", ext_id): sys.exit("Extension ID must be 32 letters a-p.")
    HOME.mkdir(exist_ok=True)
    subprocess.run(["icacls", str(HOME), "/inheritance:r", "/grant:r",
                    "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"], check=True)
    cfg = {"extension_id": ext_id, "secret": secrets.token_hex(32), "ttl": 900, "port": 47821}
    CONFIG.write_text(json.dumps(cfg, indent=2))
    print(f"Paste this secret into the extension:\n{cfg['secret']}")

def main():
    if not ctypes.windll.shell32.IsUserAnAdmin(): sys.exit("Run from an Administrator terminal.")
    if len(sys.argv) == 3 and sys.argv[1] == "--init": return init(sys.argv[2])
    if sys.argv[1:] == ["--restore"]: return restore()
    if not TUN.exists() or not (HERE / "wintun.dll").exists():
        sys.exit(f"Put {TUN.name} and wintun.dll in {HERE}")
    cfg = json.loads(CONFIG.read_text())
    restore()
    gate = AppGate(cfg, Access())
    proxy = Proxy(("127.0.0.1", SOCKS_PORT), Socks)
    api = ThreadingHTTPServer(("127.0.0.1", cfg["port"]), app_handler(make_handler(gate, cfg["port"]), cfg["port"]))
    for server in (proxy, api): threading.Thread(target=server.serve_forever, daemon=True).start()

    @ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint)
    def on_close(event):
        if event in (2, 5, 6):
            restore()
            return 1
        return 0

    def stop(*_): raise KeyboardInterrupt
    signal.signal(signal.SIGBREAK, stop)
    ctypes.windll.kernel32.SetConsoleCtrlHandler(on_close, 1)
    tun = None
    try:
        find_interfaces()
        output = LOG.open("a")
        tun = subprocess.Popen([str(TUN), "--device", "wintun", "--proxy", f"socks5://127.0.0.1:{SOCKS_PORT}",
                                "--loglevel", "warn"], cwd=HERE,
                               stdout=output, stderr=subprocess.STDOUT)
        route_all(tun)
        log("Locked. Press Ctrl+C to restore normal routing.")
        while tun.poll() is None: time.sleep(1)
        raise RuntimeError(f"tun2socks stopped (code {tun.returncode}). The gate is no longer in effect.")
    except KeyboardInterrupt:
        pass
    finally:
        if tun:
            tun.kill()  # Windows removes the adapter and its routes with the process
            tun.wait()

if __name__ == "__main__":
    try:
        main()
    except BaseException as e:
        import traceback
        if not isinstance(e, KeyboardInterrupt):
            detail = getattr(e, "stderr", None) or ""
            log(f"STOPPED: {traceback.format_exc()}{detail}")
            input(f"The gate is NOT running. Details are in {LOG}. Press Enter to close.")
