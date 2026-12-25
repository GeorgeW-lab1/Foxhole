
"""
Cryptographically Authorised Virtual Network Perimeters
George Wagenknecht

Localhost authentication demonstration.

Install:
    pip install psutil

Run:
    python perimeter_auth.py
"""

import json
import time
import hmac
import hashlib
import secrets
import threading

from pathlib import Path
from collections import deque

from http.server import (
    BaseHTTPRequestHandler,
    ThreadingHTTPServer
)

import psutil


HOST = "127.0.0.1"
PORT = 8765

BASE = f"http://{HOST}:{PORT}"

CHALLENGE_TTL = 30
SESSION_TTL = 300

MAX_CHALLENGES = 128
MAX_SESSIONS = 128

KEY = secrets.token_hex(32)

EXTENSION = Path("chrome_sha256_auth")

LOCK = threading.RLock()

CHALLENGES = {}
SESSIONS = {}

HISTORY = deque(maxlen=100)

STATS = {
    "accepted": 0,
    "rejected": 0,
    "protected_requests": 0,
    "denied_requests": 0
}


def record(event):

    HISTORY.appendleft({
        "time": time.strftime("%H:%M:%S"),
        "event": event
    })

    print(time.strftime("%H:%M:%S"), event)


def cleanup():

    now = time.monotonic()

    for table in (CHALLENGES, SESSIONS):

        expired = [
            key for key, expiry in table.items()
            if expiry <= now
        ]

        for key in expired:
            del table[key]


def issue_challenge():

    with LOCK:

        cleanup()

        if len(CHALLENGES) >= MAX_CHALLENGES:
            return None

        challenge = secrets.token_hex(32)

        CHALLENGES[challenge] = (
            time.monotonic() + CHALLENGE_TTL
        )

        record("CHALLENGE ISSUED")

        return challenge


def authenticate(challenge, tag):

    with LOCK:

        cleanup()

        expiry = CHALLENGES.pop(
            challenge, None
        )

        expected = hmac.new(
            KEY.encode(),
            (
                "perimeter-auth-v1:" + challenge
            ).encode(),
            hashlib.sha256
        ).hexdigest()

        valid = (
            expiry is not None
            and expiry > time.monotonic()
            and hmac.compare_digest(expected, tag)
        )

        if not valid:

            STATS["rejected"] += 1

            record("AUTHENTICATION REJECTED")

            return None

        if len(SESSIONS) >= MAX_SESSIONS:

            record("SESSION CAPACITY REACHED")

            return None

        token = secrets.token_urlsafe(32)

        SESSIONS[token] = (
            time.monotonic() + SESSION_TTL
        )

        STATS["accepted"] += 1

        record("AUTHENTICATION ACCEPTED")

        return token


def verify_session(token):

    with LOCK:

        cleanup()

        return token in SESSIONS


def network_statistics():

    counters = psutil.net_io_counters()

    return {
        "bytes_received": counters.bytes_recv,
        "bytes_sent": counters.bytes_sent,
        "packets_received": counters.packets_recv,
        "packets_sent": counters.packets_sent,
        "receive_errors": counters.errin,
        "send_errors": counters.errout
    }


# ==========================================
# CHROME EXTENSION GENERATOR
# ==========================================

def create_extension():

    EXTENSION.mkdir(exist_ok=True)

    manifest = {
        "manifest_version": 3,
        "name": "CryptoPerimeter SHA256",
        "version": "1.0",
        "description":
            "Local HMAC-SHA256 authentication",
        "permissions": ["storage"],
        "host_permissions": [
            "http://127.0.0.1:8765/*"
        ],
        "action": {
            "default_popup": "popup.html"
        }
    }

    (EXTENSION / "manifest.json").write_text(
        json.dumps(manifest, indent=4),
        encoding="utf-8"
    )

    (EXTENSION / "popup.html").write_text(
        POPUP_HTML,
        encoding="utf-8"
    )

    (EXTENSION / "popup.js").write_text(
        POPUP_JS,
        encoding="utf-8"
    )

    print("Extension directory:")
    print(EXTENSION.resolve())


POPUP_HTML = """
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<style>

body {
    width: 340px;
    background: #101820;
    color: #eeeeee;
    font-family: monospace;
    padding: 15px;
}

h2 {
    color: #5ce1b9;
}

input, button {
    box-sizing: border-box;
    width: 100%;
    padding: 10px;
    margin: 5px 0;
    background: #192632;
    color: white;
    border: 1px solid #5ce1b9;
}

pre {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
}

</style>
</head>

<body>

<h2>CryptoPerimeter</h2>

<p>HMAC-SHA-256 Authorisation</p>

<input id="secret"
       type="password"
       placeholder="Controller pairing secret">

<button id="authenticate">
    Authenticate
</button>

<button id="request">
    Send Protected Request
</button>

<button id="logout">
    End Local Session
</button>

<pre id="status">Not authenticated</pre>

<script src="popup.js"></script>

</body>
</html>
"""


POPUP_JS = r"""
const BASE = "http://127.0.0.1:8765";

const status = document.getElementById("status");

async function signChallenge(secret, challenge) {

    const encoder = new TextEncoder();

    const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(secret),
        {
            name: "HMAC",
            hash: "SHA-256"
        },
        false,
        ["sign"]
    );

    const signature = await crypto.subtle.sign(
        "HMAC",
        key,
        encoder.encode(
            "perimeter-auth-v1:" + challenge
        )
    );

    return Array.from(
        new Uint8Array(signature)
    ).map(
        b => b.toString(16).padStart(2, "0")
    ).join("");
}


async function authenticate() {

    try {

        const input = document.getElementById(
            "secret"
        );

        const secret = input.value.trim();

        if (!secret) {
            throw new Error("Enter pairing secret");
        }

        status.textContent = "Requesting challenge...";

        const challengeResponse = await fetch(
            BASE + "/challenge",
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: "{}"
            }
        );

        if (!challengeResponse.ok) {
            throw new Error("Challenge unavailable");
        }

        const challengeData =
            await challengeResponse.json();

        const challenge = challengeData.challenge;

        const tag = await signChallenge(
            secret,
            challenge
        );

        const response = await fetch(
            BASE + "/authenticate",
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    challenge,
                    tag
                })
            }
        );

        const result = await response.json();

        input.value = "";

        if (!response.ok) {

            await chrome.storage.session.remove(
                "session"
            );

            throw new Error(
                result.error || "Rejected"
            );
        }

        await chrome.storage.session.set({
            session: result.session
        });

        status.textContent =
            "AUTHORISED\n" +
            "Algorithm: HMAC-SHA-256\n" +
            "Session lifetime: " +
            result.expires_in + " seconds";

    } catch (error) {

        status.textContent =
            "ERROR: " + error.message;
    }
}


async function protectedRequest() {

    try {

        const data = await chrome.storage.session.get(
            "session"
        );

        if (!data.session) {
            throw new Error("Authenticate first");
        }

        const response = await fetch(
            BASE + "/protected",
            {
                headers: {
                    "Authorization":
                        "Bearer " + data.session
                }
            }
        );

        const result = await response.json();

        if (!response.ok) {
            throw new Error(
                result.error || "Request rejected"
            );
        }

        status.textContent = JSON.stringify(
            result, null, 2
        );

    } catch (error) {

        status.textContent =
            "ERROR: " + error.message;
    }
}


async function logout() {

    const data = await chrome.storage.session.get(
        "session"
    );

    try {

        if (data.session) {

            await fetch(BASE + "/logout", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "Authorization":
                        "Bearer " + data.session
                },
                body: "{}"
            });
        }

    } finally {

        await chrome.storage.session.remove(
            "session"
        );

        status.textContent =
            "Local session cleared";
    }
}


document.getElementById(
    "authenticate"
).onclick = authenticate;

document.getElementById(
    "request"
).onclick = protectedRequest;

document.getElementById(
    "logout"
).onclick = logout;
"""


# ==========================================
# LOCAL DASHBOARD
# ==========================================

DASHBOARD = """
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">

<title>CryptoPerimeter</title>

<style>

body {
    background: #101820;
    color: #eeeeee;
    font-family: Consolas, monospace;
    padding: 24px;
}

h1, h2 {
    color: #5ce1b9;
}

.grid {
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(200px, 1fr));
    gap: 12px;
}

.metric {
    background: #192632;
    padding: 18px;
    border-radius: 6px;
}

.value {
    font-size: 26px;
    color: #5ce1b9;
    margin-top: 8px;
}

pre {
    background: #192632;
    padding: 18px;
    white-space: pre-wrap;
}

</style>
</head>

<body>

<h1>CRYPTOGRAPHIC NETWORK PERIMETER</h1>

<p>George Wagenknecht</p>

<p>Real localhost authentication events.</p>

<h2>Authentication statistics</h2>

<div class="grid" id="auth"></div>

<h2>Windows network statistics</h2>

<div class="grid" id="network"></div>

<h2>Event history</h2>

<pre id="history"></pre>

<script>

function display(id, data) {

    const root = document.getElementById(id);

    root.replaceChildren();

    for (const [key, value] of Object.entries(data)) {

        const box = document.createElement("div");

        box.className = "metric";

        const label = document.createElement("div");

        label.textContent = key.toUpperCase();

        const number = document.createElement("div");

        number.className = "value";

        number.textContent =
            Number(value).toLocaleString();

        box.append(label, number);

        root.appendChild(box);
    }
}

async function refresh() {

    try {

        const response = await fetch("/status", {
            cache: "no-store"
        });

        const data = await response.json();

        display("auth", data.authentication);

        display("network", data.network);

        document.getElementById(
            "history"
        ).textContent = data.history.map(
            e => e.time + " | " + e.event
        ).join("\\n");

    } catch (error) {

        document.getElementById(
            "history"
        ).textContent = error.message;

    } finally {

        setTimeout(refresh, 1000);
    }
}

refresh();

</script>
</body>
</html>
"""


# ==========================================
# HTTP CONTROLLER
# ==========================================

class Handler(BaseHTTPRequestHandler):

    def setup(self):

        super().setup()

        self.connection.settimeout(5)

    def respond(self, body, mime, code=200):

        self.send_response(code)

        self.send_header("Content-Type", mime)

        self.send_header(
            "Content-Length",
            str(len(body))
        )

        self.send_header(
            "Cache-Control",
            "no-store"
        )

        self.send_header(
            "X-Content-Type-Options",
            "nosniff"
        )

        self.send_header(
            "X-Frame-Options",
            "DENY"
        )

        self.end_headers()

        self.wfile.write(body)

    def send_json(self, data, code=200):

        self.respond(
            json.dumps(data).encode(),
            "application/json",
            code
        )

    def valid_host(self):

        return (
            self.headers.get("Host")
            == f"{HOST}:{PORT}"
        )

    def read_json(self):

        if self.headers.get_content_type() != \
                "application/json":

            raise ValueError("Expected JSON")

        size = int(
            self.headers.get("Content-Length", "0")
        )

        if not 0 < size <= 4096:
            raise ValueError("Invalid request size")

        data = json.loads(
            self.rfile.read(size)
        )

        if not isinstance(data, dict):
            raise ValueError("Expected JSON object")

        return data

    def session_token(self):

        value = self.headers.get(
            "Authorization", ""
        )

        if not value.startswith("Bearer "):
            return ""

        return value[7:]

    def do_POST(self):

        if not self.valid_host():

            self.send_json(
                {"error": "Invalid host"}, 403
            )

            return

        try:

            data = self.read_json()

        except (ValueError, OSError):

            self.send_json(
                {"error": "Invalid request"}, 400
            )

            return

        if self.path == "/challenge":

            challenge = issue_challenge()

            if challenge is None:

                self.send_json(
                    {"error": "Capacity reached"},
                    429
                )

                return

            self.send_json({
                "challenge": challenge,
                "expires_in": CHALLENGE_TTL
            })

        elif self.path == "/authenticate":

            challenge = data.get("challenge", "")
            tag = data.get("tag", "")

            if (
                not isinstance(challenge, str)
                or not isinstance(tag, str)
                or len(challenge) != 64
                or len(tag) != 64
                or any(c not in "0123456789abcdef"
                       for c in challenge + tag)
            ):

                self.send_json(
                    {"error": "Invalid credentials"},
                    400
                )

                return

            token = authenticate(challenge, tag)

            if token is None:

                self.send_json(
                    {"error": "Authentication failed"},
                    401
                )

                return

            self.send_json({
                "authorised": True,
                "session": token,
                "expires_in": SESSION_TTL
            })

        elif self.path == "/logout":

            with LOCK:

                SESSIONS.pop(
                    self.session_token(), None
                )

                record("SESSION LOGOUT REQUEST")

            self.send_json({"logged_out": True})

        else:

            self.send_json(
                {"error": "Not found"}, 404
            )

    def do_GET(self):

        if not self.valid_host():

            self.send_json(
                {"error": "Invalid host"}, 403
            )

            return

        if self.path == "/":

            self.respond(
                DASHBOARD.encode(),
                "text/html; charset=utf-8"
            )

        elif self.path == "/status":

            with LOCK:

                cleanup()

                authentication = {
                    **STATS,
                    "active_sessions": len(SESSIONS),
                    "pending_challenges":
                        len(CHALLENGES)
                }

                history = list(HISTORY)

            self.send_json({
                "authentication": authentication,
                "network": network_statistics(),
                "history": history
            })

        elif self.path == "/protected":

            token = self.session_token()

            if not verify_session(token):

                with LOCK:

                    STATS["denied_requests"] += 1

                    record("PROTECTED REQUEST DENIED")

                self.send_json(
                    {"error": "Unauthorised"}, 401
                )

                return

            with LOCK:

                STATS["protected_requests"] += 1

                record("PROTECTED REQUEST ACCEPTED")

            self.send_json({
                "authorised": True,
                "message":
                    "Protected localhost request accepted",
                "algorithm": "HMAC-SHA-256",
                "network": network_statistics()
            })

        else:

            self.send_json(
                {"error": "Not found"}, 404
            )

    def log_message(self, *args):

        pass


# ==========================================
# MAIN
# ==========================================

def main():

    create_extension()

    server = ThreadingHTTPServer(
        (HOST, PORT),
        Handler
    )

    server.daemon_threads = True

    print("=" * 65)

    print("CRYPTOGRAPHIC NETWORK PERIMETER")
    print("George Wagenknecht")

    print("=" * 65)

    print("Dashboard:", BASE)

    print("Pairing secret:")
    print(KEY)

    print("Challenge TTL:", CHALLENGE_TTL)
    print("Session TTL:", SESSION_TTL)

    print("Synthetic events: DISABLED")
    print("External forwarding: DISABLED")

    print("=" * 65)

    try:

        server.serve_forever()

    except KeyboardInterrupt:

        print("\nStopping controller...")

    finally:

        server.server_close()


if __name__ == "__main__":
    main()
