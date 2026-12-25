import socket, struct, threading, unittest
from unittest import mock
import wggate

class ProxyTest(unittest.TestCase):
    def test_deny_allow_expire(self):
        echo = socket.create_server(("127.0.0.1", 0))
        def serve():
            c = echo.accept()[0]
            while data := c.recv(100): c.sendall(data)
        threading.Thread(target=serve, daemon=True).start()
        proxy = wggate.Proxy(("127.0.0.1", 0), wggate.Socks)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        def connect():
            c = socket.create_connection(proxy.server_address, 3)
            c.sendall(b"\x05\x01\x00"); wggate.read(c, 2)
            c.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", echo.getsockname()[1]))
            return c, wggate.read(c, 10)[1]
        with mock.patch.object(wggate, "outbound", socket.socket):
            c, code = connect(); c.close()
            self.assertEqual(code, 2)
            open_ = [True]
            proxy.allowed = lambda: open_[0]
            c, code = connect()
            self.assertEqual(code, 0)
            c.sendall(b"hi")
            self.assertEqual(c.recv(2), b"hi")
            open_[0] = False
            self.assertEqual(c.recv(2), b"")
            c.close()
        proxy.shutdown(); proxy.server_close(); echo.close()

if __name__ == "__main__":
    unittest.main()
