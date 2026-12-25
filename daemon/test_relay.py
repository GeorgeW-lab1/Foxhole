import socket, unittest
from wggate import Relay, rewrite, ROUTES

def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0)); s.settimeout(0.3)
    return s

class RelayTest(unittest.TestCase):
    def test_deny_allow_expire(self):
        server, client = udp(), udp()
        relay = Relay(server.getsockname(), port=0, pin=lambda s: None)
        allowed = False
        relay.allowed = lambda: allowed
        def send(data):
            client.sendto(data, relay.local.getsockname()); relay.step(1)
        relay.unlock(60)
        send(b"denied")
        with self.assertRaises(socket.timeout): server.recv(100)
        allowed = True
        send(b"out")
        data, addr = server.recvfrom(100)
        self.assertEqual(data, b"out")
        server.sendto(b"back", ("127.0.0.1", addr[1])); relay.step(1)
        self.assertEqual(client.recv(100), b"back")
        allowed = False
        server.sendto(b"late", ("127.0.0.1", addr[1])); relay.step(1)
        with self.assertRaises(socket.timeout): client.recv(100)
        relay.lock()
        for s in (server, client, relay.local): s.close()
    def test_rewrite(self):
        text, server = rewrite("DNS = 10.0.0.1\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.5:51820\n")
        self.assertEqual(server, ("203.0.113.5", 51820))
        self.assertIn("127.0.0.1:47822", text)
        self.assertIn(ROUTES, text)

if __name__ == "__main__":
    unittest.main()
