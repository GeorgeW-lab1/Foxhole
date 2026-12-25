import hashlib, hmac, unittest
from gate import Gate

class FW:
    open = False
    def unlock(self, ttl): self.open = True
    def lock(self): self.open = False

class GateTest(unittest.TestCase):
    def setUp(self):
        self.now, self.fw = 0, FW()
        self.g = Gate({"secret": "11" * 32, "extension_id": "a" * 32, "ttl": 60}, self.fw, lambda: self.now)
    def mac(self, action, n):
        return hmac.new(self.g.key, f"{action}|{n}|{self.g.origin}".encode(), hashlib.sha256).hexdigest()
    def test_unlock_replay_and_expiry(self):
        n = self.g.challenge()
        self.assertTrue(self.g.act("unlock", n, self.mac("unlock", n)))
        self.assertFalse(self.g.act("unlock", n, self.mac("unlock", n)))
        self.now = 61
        self.assertEqual(self.g.remaining(), 0)
    def test_bad_mac_wrong_action_stale(self):
        for mac_action, delay in (("lock", 0), ("unlock", 31)):
            n = self.g.challenge(); self.now += delay
            self.assertFalse(self.g.act("unlock", n, self.mac(mac_action, n)))
        self.assertFalse(self.g.act("unlock", self.g.challenge(), "é"))
        self.assertFalse(self.fw.open)

if __name__ == "__main__":
    unittest.main()
