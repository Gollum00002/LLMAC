
# v2.9.2 regression pins: L2/L3/L5/L6/L9/L10/M15 + 8.3 preset + 8.4 clipboard/window
import os, sys, json, time, socket, shutil, tempfile, threading, subprocess, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from helpers import TestHost
from core import screen as S
import llmac as L
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

class FakeBackend:
    name = "fake"
    def __init__(self):
        self.events = []
        self.own_window_ids = set()
        self.focused = 1234
        self.activated = []
    def window_at(self, x, y): return 1234
    def focused_window(self): return self.focused
    def mouse_move(self, x, y): self.events.append(("move", x, y))
    def key(self, keysym, modifiers=()): self.events.append(("key", keysym, tuple(modifiers)))
    def type_text(self, text, delay_ms=0): self.events.append(("text", text))
    def window_activate(self, wid): self.activated.append(wid)

def _auto_host():
    host = TestHost(settings=S.full_auto_settings())
    host.ctx.input = FakeBackend()
    return host

class TestLowFixes(unittest.TestCase):
    def test_L10_atomic_cap(self):
        d = S.DriveSessions()
        d.open("a", 5, 10)
        passed = []
        def worker():
            for _ in range(10):
                sess, reason = d.authorize_and_count("a")
                if sess is not None:
                    passed.append(sess["events"])
        ts = [threading.Thread(target=worker) for _ in range(8)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(sorted(passed), [1, 2, 3, 4, 5])
        self.assertEqual(d.active(), [])

    def test_L2_run75_continues(self):
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump([["health"], ["health"]], f); f.close()
        calls = []
        orig = L._call_with_inbox_notice
        def fake(func, args):
            calls.append(1)
            return 75 if len(calls) == 1 else 0
        L._call_with_inbox_notice = fake
        try:
            args = L.build_parser().parse_args(["run", "--file", f.name])
            rc = L.cmd_run(args)
        finally:
            L._call_with_inbox_notice = orig
            os.unlink(f.name)
        self.assertEqual(rc, 0)
        self.assertEqual(len(calls), 2)

    def test_L3_verify_quotes_spaces(self):
        lf = tempfile.NamedTemporaryFile("w", delete=False); lf.write("x"); lf.close()
        posts = []
        class Stub:
            retry_seconds = 0
            def post(self, path, payload, timeout=None):
                posts.append((path, payload))
                if path == "/stat":
                    return {"sha256": None, "sha256_skipped": "big"}, 200
                return {"stdout": "deadbeef  /a b/c.txt"}, 200
        orig = L._client_from_args
        L._client_from_args = lambda args: Stub()
        try:
            args = L.build_parser().parse_args(
                ["verify", "--local", lf.name, "--remote", "/a b/c.txt"])
            L.cmd_verify(args)
        finally:
            L._client_from_args = orig
            os.unlink(lf.name)
        cmd = posts[1][1]["command"]
        self.assertEqual(cmd, "sha256sum '/a b/c.txt'")

    def test_L5_port_structured_error(self):
        r = subprocess.run([sys.executable, "llmac.py", "info"], cwd=ROOT,
                           capture_output=True, text=True,
                           env=dict(os.environ, LLMAC_PORT="abc"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("ERROR: invalid port", r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_L6_corrupt_gzip_contract(self):
        class Resp:
            status = 200
            def getheader(self, k, default=None):
                return "gzip" if k == "Content-Encoding" else None
            def read(self): return b"not-gzip"
        class Conn:
            sock = None
            def request(self, *a, **k): pass
            def getresponse(self): return Resp()
            def close(self): pass
        c = L.Client("h", 1, "k", tls=False)
        c._conn = Conn()
        res, st = c._attempt("GET", "/x", None, {}, raw=False)
        self.assertIsNone(res); self.assertEqual(st, 0)

    def test_M15_kernel_peek(self):
        c = L.Client("h", 1, "k", tls=False)
        a, b = socket.socketpair()
        try:
            self.assertIsNone(c._tap_readable_bytes(b))
            a.sendall(b"PUSH"); time.sleep(0.05)
            self.assertEqual(c._tap_readable_bytes(b), 1)
            self.assertEqual(b.recv(4), b"PUSH")
            a.close(); time.sleep(0.05)
            self.assertEqual(c._tap_readable_bytes(b), 0)
        finally:
            b.close()

    def test_L9_missing_dir_fails_closed(self):
        td = tempfile.mkdtemp()
        r = subprocess.run([sys.executable, "host.py", "--headless",
                            "--dir", "/nonexistent-llmac-xyz",
                            "--data-dir", td], cwd=ROOT,
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2)
        self.assertIn("WARNING: --dir", r.stderr)
        self.assertIn("none of the --dir paths exist", r.stderr)

class TestPresetAndChannels(unittest.TestCase):
    def test_83_preset_bundle(self):
        b = S.full_auto_settings()
        self.assertTrue(b["screen_shots_enabled"])
        self.assertTrue(b["screen_observe_enabled"])
        self.assertTrue(b["screen_input_enabled"])
        self.assertEqual(b["screen_shots_approval"], "always")
        self.assertEqual(b["screen_observe_approval"], "always")
        self.assertEqual(b["screen_input_approval"], "always")
        self.assertTrue(b["screen_input_auto_renew"])

    def test_83_input_auto_no_prompt(self):
        host = _auto_host(); self.addCleanup(host.stop)
        r, code = host.post("/input/mouse", {"action": "move", "x": 1, "y": 2})
        self.assertEqual(code, 200)
        self.assertTrue(r.get("ok"))
        self.assertEqual(r["drive"]["events_used"], 1)

    def test_84_clipboard_get_set_paste(self):
        host = _auto_host(); self.addCleanup(host.stop)
        og, os_ = S.clipboard_get, S.clipboard_set
        S.clipboard_get = lambda: {"text": "hello", "bytes": 5, "truncated": False}
        S.clipboard_set = lambda t: {"ok": True, "bytes": len(t)}
        try:
            r, code = host.post("/clipboard", {"action": "get"})
            self.assertEqual(code, 200); self.assertEqual(r["text"], "hello")
            r, code = host.post("/clipboard", {"action": "set", "text": "hi"})
            self.assertEqual(code, 200); self.assertTrue(r["ok"])
            r, code = host.post("/clipboard", {"action": "paste", "text": "yo"})
            self.assertEqual(code, 200)
            self.assertIn(("key", "v", ("ctrl",)), host.ctx.input.events)
            r, code = host.post("/clipboard", {"action": "set"})
            self.assertEqual(code, 400)
            self.assertEqual(r["error"], "clipboard_text_required")
        finally:
            S.clipboard_get, S.clipboard_set = og, os_

    def test_84_clipboard_off_and_own_window(self):
        host = TestHost(); self.addCleanup(host.stop)
        host.ctx.input = FakeBackend()
        r, code = host.post("/clipboard", {"action": "get"})
        self.assertEqual(code, 403)
        self.assertEqual(r["error"], "screen_input_disabled")
        host2 = _auto_host(); self.addCleanup(host2.stop)
        host2.ctx.input.own_window_ids.add(1234)
        r, code = host2.post("/clipboard", {"action": "paste"})
        self.assertEqual(code, 403)
        self.assertEqual(r["error"], "own_window_refusal")

    def test_84_window_activate(self):
        host = _auto_host(); self.addCleanup(host.stop)
        ow = S.window_list
        S.window_list = lambda *a, **k: [{"id": 777, "title": "Editor"}]
        try:
            r, code = host.post("/window/activate", {"id": 777})
            self.assertEqual(code, 200)
            self.assertEqual(host.ctx.input.activated, [777])
            r, code = host.post("/window/activate", {"id": 999})
            self.assertEqual(code, 400)
            self.assertEqual(r["error"], "window_not_found")
            host.ctx.input.own_window_ids.add(777)
            r, code = host.post("/window/activate", {"id": 777})
            self.assertEqual(code, 403)
            self.assertEqual(r["error"], "own_window_refusal")
        finally:
            S.window_list = ow

if __name__ == "__main__":
    unittest.main()
