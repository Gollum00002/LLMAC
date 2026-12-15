"""v2.9.0 — screen-channel correctness + full-auto vision/input fixes."""
import os
import sys
import tempfile
import unittest
from unittest import mock

_THIS = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_THIS)
for _p in (_PARENT, _THIS):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from helpers import TestHost
from core import screen as screen_mod
from core.screen import (shot_filename, unique_path, crop_rect, parse_xrandr,
                         X11InputBackend, HeadlessScreenService,
                         make_screen_service, ScreenError)

try:
    from PIL import Image
    HAVE_PIL = True
except ImportError:
    HAVE_PIL = False


class TestPureFixes(unittest.TestCase):

    def test_shot_filename_all(self):
        import datetime as _dt
        when = _dt.datetime(2026, 1, 2, 3, 4, 5)
        self.assertEqual(shot_filename("all", when, "png"),
                         "screen-20260102-030405-all.png")
        self.assertEqual(shot_filename(2, when, "png"),
                         "screen-20260102-030405-2.png")

    def test_unique_path(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "screen-x-0.png")
            self.assertEqual(unique_path(p), p)
            with open(p, "wb") as fh:
                fh.write(b"a")
            self.assertEqual(unique_path(p), os.path.join(d, "screen-x-0-1.png"))
            with open(os.path.join(d, "screen-x-0-1.png"), "wb") as fh:
                fh.write(b"b")
            self.assertEqual(unique_path(p), os.path.join(d, "screen-x-0-2.png"))

    def test_crop_rect_origin(self):
        s = {"x": -1920, "y": 0, "width": 1920, "height": 1080, "scale": 1.0}
        self.assertEqual(crop_rect(s, origin=(-1920, 0)), (0, 0, 1920, 1080))
        p = {"x": 0, "y": 0, "width": 2560, "height": 1440, "scale": 1.0}
        self.assertEqual(crop_rect(p, origin=(-1920, 0)), (1920, 0, 2560, 1440))
        self.assertEqual(crop_rect(p), (0, 0, 2560, 1440))

    def test_parse_xrandr(self):
        text = (
            "Screen 0: minimum 8 x 8, current 4480 x 1440\n"
            "DP-1 connected primary 2560x1440+1920+0 (normal) 597mm x 336mm\n"
            "HDMI-0 connected 1920x1080+0+0 (normal) 509mm x 286mm\n"
            "DP-2 disconnected (normal)\n")
        screens = parse_xrandr(text)
        self.assertEqual(len(screens), 2)
        self.assertEqual(screens[0]["name"], "DP-1")
        self.assertTrue(screens[0]["primary"])
        self.assertEqual((screens[0]["x"], screens[0]["width"]), (1920, 2560))
        self.assertEqual(screens[1]["x"], 0)

    def test_keycode_shift_fix(self):
        b = X11InputBackend.__new__(X11InputBackend)
        b._kc_cache = {}

        class FakeXK:
            def string_to_keysym(self, name):
                return {"a": 0x61, "A": 0x41, "1": 0x31,
                        "Return": 0xFF0D}.get(name, 0)

        class FakeD:
            def keysym_to_keycode(self, ks):
                return {0x61: 38, 0x41: 38, 0x31: 10, 0xFF0D: 36}.get(ks, 0)

            def get_keyboard_mapping(self, code, n):
                return {38: [(0x61, 0x41, 0, 0)],
                        10: [(0x31, 0x21, 0, 0)],
                        36: [(0xFF0D, 0, 0, 0)]}[code]

        b._XK = FakeXK()
        b._d = FakeD()
        self.assertEqual(b._keycode_for("a"), (38, False))
        self.assertEqual(b._keycode_for("A"), (38, True))
        self.assertEqual(b._keycode_for("1"), (10, False))
        self.assertEqual(b._keycode_for("Return"), (36, False))
        self.assertEqual(b._keycode_for("a"), (38, False))

    def test_headless_factory_no_display(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(make_screen_service())

    def test_headless_bad_mode(self):
        svc = HeadlessScreenService("bogus")
        with self.assertRaises(ScreenError):
            svc.list_screens()


class _FakeInput:
    name = "fake"

    def __init__(self):
        self.events = []
        self.own_window_ids = set()

    def window_at(self, x, y):
        return None

    def focused_window(self):
        return None

    def mouse_move(self, x, y):
        self.events.append(("move", x, y))

    def mouse_click(self, button, x, y):
        self.events.append(("click", button, x, y))

    def mouse_doubleclick(self, button, x, y):
        self.events.append(("doubleclick", button, x, y))

    def mouse_drag(self, button, fx, fy, tx, ty, steps=1, duration_ms=0):
        self.events.append(("drag", button, fx, fy, tx, ty, steps, duration_ms))

    def mouse_scroll(self, x, y, dx, dy):
        self.events.append(("scroll", x, y, dx, dy))

    def key(self, keysym, modifiers):
        self.events.append(("key", keysym, tuple(modifiers)))

    def type_text(self, text, delay_ms=0):
        self.events.append(("text", text, delay_ms))


class _FakeScreen:
    name = "fake"

    def __init__(self, root):
        self.root = root
        self.screens = [{"index": 0, "name": "S0", "x": 0, "y": 0,
                         "width": 800, "height": 600, "primary": True,
                         "scale": 1.0, "available": True}]

    def list_screens(self):
        return [dict(s) for s in self.screens]

    def capture(self, targets, fmt, quality, max_width, out_dir, when=None):
        import hashlib
        os.makedirs(out_dir, exist_ok=True)
        files = []
        for t in targets:
            data = b"FAKE-" + bytes([65 + t["index"]]) * 8
            path = os.path.join(out_dir, shot_filename(t["index"], when, "png"))
            with open(path, "wb") as fh:
                fh.write(data)
            files.append({"path": path, "screen": t["index"],
                          "geometry": [t["x"], t["y"], t["width"], t["height"]],
                          "format": "png", "width": t["width"],
                          "height": t["height"], "bytes": len(data),
                          "sha256": hashlib.sha256(data).hexdigest()})
        return files


def _host(**settings):
    h = TestHost(settings=settings or None)
    h.ctx.screen = _FakeScreen(h.root)
    h.ctx.input = _FakeInput()
    h.settings["screen_shot_dir"] = os.path.join(h.root, "shots")
    return h


class TestApiFixes(unittest.TestCase):

    def test_observe_always_mode_no_approval(self):
        h = _host(screen_observe_enabled=True,
                  screen_observe_approval="always")
        try:
            with mock.patch.object(screen_mod, "ocr_words",
                                   return_value=([], "hello")), \
                 mock.patch.object(screen_mod, "window_list",
                                   return_value=([], None)):
                r, st = h.post("/screen/observe", {"target": "primary"})
            self.assertEqual(st, 200, r)
            self.assertEqual(h.ctx.approvals.pending(), [])
        finally:
            h.stop()

    def test_observe_per_shot_prompts(self):
        h = _host(screen_observe_enabled=True)
        try:
            with mock.patch.object(screen_mod, "ocr_words",
                                   return_value=([], "hi")), \
                 mock.patch.object(screen_mod, "window_list",
                                   return_value=([], None)):
                import threading
                box = {}

                def run():
                    box["r"] = h.post("/screen/observe", {"target": "primary"})
                t = threading.Thread(target=run, daemon=True)
                t.start()
                self.assertTrue(h.wait_for(
                    lambda: h.ctx.approvals.pending(), timeout=5))
                pend = h.ctx.approvals.pending()
                h.ctx.approvals.decide(pend[0]["id"], True, "test")
                t.join(timeout=10)
            self.assertEqual(box["r"][1], 200, box["r"])
        finally:
            h.stop()

    def test_modifiers_string_rejected(self):
        h = _host(screen_input_enabled=True, screen_input_approval="always")
        try:
            r, st = h.post("/input/key",
                           {"keysym": "a", "modifiers": "ctrl"})
            self.assertEqual(st, 400, r)
            self.assertEqual(r["error"], "input_modifiers_invalid")
        finally:
            h.stop()

    def test_disarm_persists_under_always(self):
        h = _host(screen_input_enabled=True, screen_input_approval="always")
        try:
            r, st = h.post("/input/mouse",
                           {"action": "move", "x": 1, "y": 1})
            self.assertEqual(st, 200, r)
            h.ctx.input_disarmed = True
            r, st = h.post("/input/mouse",
                           {"action": "move", "x": 2, "y": 2})
            self.assertEqual(st, 403, r)
            self.assertEqual(r["error"], "drive_disarmed")
            h.ctx.input_disarmed = False
            r, st = h.post("/input/mouse",
                           {"action": "move", "x": 3, "y": 3})
            self.assertEqual(st, 200, r)
        finally:
            h.stop()

    def test_drag_steps_and_text_delay_passthrough(self):
        h = _host(screen_input_enabled=True, screen_input_approval="always")
        try:
            r, st = h.post("/input/mouse",
                           {"action": "drag", "from_x": 0, "from_y": 0,
                            "to_x": 100, "to_y": 100,
                            "steps": 7, "duration_ms": 50})
            self.assertEqual(st, 200, r)
            drag = [e for e in h.ctx.input.events if e[0] == "drag"][0]
            self.assertEqual(drag[-2:], (7, 50))
            r, st = h.post("/input/text", {"text": "hi", "delay_ms": 12})
            self.assertEqual(st, 200, r)
            txt = [e for e in h.ctx.input.events if e[0] == "text"][0]
            self.assertEqual(txt[-1], 12)
        finally:
            h.stop()

    def test_drag_bad_steps_rejected(self):
        h = _host(screen_input_enabled=True, screen_input_approval="always")
        try:
            r, st = h.post("/input/mouse",
                           {"action": "drag", "from_x": 0, "from_y": 0,
                            "to_x": 1, "to_y": 1, "steps": -3})
            self.assertEqual(st, 400, r)
            self.assertEqual(r["error"], "input_drag_param_invalid")
        finally:
            h.stop()

    @unittest.skipUnless(HAVE_PIL, "Pillow not installed")
    def test_shot_inline_image(self):
        class RealScreen(_FakeScreen):
            def capture(self, targets, fmt, quality, max_width, out_dir,
                        when=None):
                import hashlib
                os.makedirs(out_dir, exist_ok=True)
                files = []
                for t in targets:
                    img = Image.new("RGB", (t["width"], t["height"]),
                                    (200, 30, 30))
                    path = os.path.join(out_dir,
                                        shot_filename(t["index"], when, "png"))
                    img.save(path, "PNG")
                    with open(path, "rb") as fh:
                        data = fh.read()
                    files.append({"path": path, "screen": t["index"],
                                  "geometry": [t["x"], t["y"],
                                               t["width"], t["height"]],
                                  "format": "png", "width": t["width"],
                                  "height": t["height"], "bytes": len(data),
                                  "sha256": hashlib.sha256(data).hexdigest()})
                return files

        h = _host(screen_shots_enabled=True, screen_shots_approval="always")
        h.ctx.screen = RealScreen(h.root)
        try:
            r, st = h.post("/screen/shot",
                           {"target": "primary", "inline": True,
                            "inline_max_width": 100})
            self.assertEqual(st, 200, r)
            self.assertIn("image_b64", r)
            self.assertEqual(r["image_width"], 100)
            import base64
            data = base64.b64decode(r["image_b64"])
            self.assertTrue(data.startswith(b"\x89PNG"))
        finally:
            h.stop()


if __name__ == "__main__":
    unittest.main()
