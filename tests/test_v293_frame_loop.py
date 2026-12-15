"""v2.9.3 — act-with-next-frame (8.2) + Spectacle off the GUI thread (H5).

Pins: registry cap/isolation, stale-409 (and NO injection on stale),
mapping math, the full observe->act->verify loop, then shot/observe with
a fake screen service, then fail-closed consent, spectacle_png
success/failure/timeout (+ headless wiring), the GUI off-thread structure,
and the client flags/contracts.
"""
import base64
import contextlib
import io
import os
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

_THIS = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_THIS)
for _p in (_PARENT, _THIS):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from helpers import TestHost
from core import screen as screen_mod
from core.api import OpBlocked
from core.frames import (FrameRegistry, check_expected_frame,
                         map_frame_coords, FRAME_CAP)
from core.screen import HeadlessScreenService, ScreenError, spectacle_png
import llmac as L
from PIL import Image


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
        self.events.append(("drag", button, fx, fy, tx, ty))

    def mouse_scroll(self, x, y, dx, dy):
        self.events.append(("scroll", x, y, dx, dy))

    def key(self, keysym, modifiers):
        self.events.append(("key", keysym, tuple(modifiers)))

    def type_text(self, text, delay_ms=0):
        self.events.append(("text", text, delay_ms))


class _FakeScreen:
    """Real PNGs (PIL) so _inline_image works; configurable DPI/geometry."""
    name = "fake"

    def __init__(self, root, scale=1.0, two=False):
        self.root = root
        self.screens = [{"index": 0, "name": "S0", "x": 0, "y": 0,
                         "width": 800, "height": 600, "primary": True,
                         "scale": scale, "available": True}]
        if two:
            self.screens.append({"index": 1, "name": "S1", "x": 800, "y": 0,
                                 "width": 800, "height": 600,
                                 "primary": False, "scale": scale,
                                 "available": True})

    def list_screens(self):
        return [dict(s) for s in self.screens]

    def capture(self, targets, fmt, quality, max_width, out_dir, when=None):
        import hashlib
        from core.screen import shot_filename
        os.makedirs(out_dir, exist_ok=True)
        files = []
        for t in targets:
            s = float(t.get("scale") or 1.0)
            pw, ph = round(t["width"] * s), round(t["height"] * s)
            img = Image.new("RGB", (pw, ph), (120, 30, 30))
            if max_width and img.width > int(max_width):
                h = max(1, round(img.height * int(max_width) / img.width))
                img = img.resize((int(max_width), h))
            path = os.path.join(out_dir, shot_filename(t["index"], when, "png"))
            img.save(path, format="PNG")
            with open(path, "rb") as fh:
                data = fh.read()
            files.append({"path": path, "screen": t["index"],
                          "geometry": [t["x"], t["y"], t["width"], t["height"]],
                          "format": "png", "width": img.width,
                          "height": img.height, "bytes": len(data),
                          "sha256": hashlib.sha256(data).hexdigest()})
        return files


def _host(settings=None, scale=1.0, two=False):
    base = {"screen_input_enabled": True, "screen_input_approval": "always"}
    base.update(settings or {})
    h = TestHost(settings=base)
    h.ctx.screen = _FakeScreen(h.root, scale=scale, two=two)
    h.ctx.input = _FakeInput()
    h.settings["screen_shot_dir"] = os.path.join(h.root, "shots")
    return h


def _png_b64(w=4, h=4):
    buf = io.BytesIO()
    Image.new("RGB", (w, h), (9, 9, 9)).save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode()


class TestFrameRegistry(unittest.TestCase):

    def test_registry_cap_and_isolation(self):
        reg = FrameRegistry()
        ids = [reg.add("a", {"n": i}) for i in range(10)]
        self.assertEqual(len(ids), 10)
        self.assertEqual(reg.latest("a")["id"], ids[-1])
        self.assertIsNone(reg.get("a", ids[0]))   # aged out
        self.assertIsNone(reg.get("a", ids[1]))
        self.assertEqual(reg.get("a", ids[2])["n"], 2)  # oldest kept
        self.assertEqual(reg.get("a", ids[-1])["n"], 9)
        b_ids = [reg.add("b", {"n": i}) for i in range(3)]
        self.assertEqual(reg.latest("b")["id"], b_ids[-1])
        self.assertEqual(reg.latest("a")["id"], ids[-1])  # untouched
        self.assertIsNone(reg.get("a", b_ids[0]))         # per-agent
        self.assertIsNone(reg.latest("nobody"))
        self.assertEqual(FRAME_CAP, 8)


class TestMapping(unittest.TestCase):

    def _ctx(self):
        reg = FrameRegistry()
        fid = reg.add("a", {"geometry": [100, 50, 800, 600],
                            "scale": 1.25, "k": 2.0,
                            "width": 400, "height": 300})
        return types.SimpleNamespace(screen_frames=reg), fid

    def test_mapping_math(self):
        ctx, fid = self._ctx()
        p = {"frame": fid, "x": 400, "y": 300,
             "from_x": 0, "from_y": 0, "to_x": 800, "to_y": 600,
             "dx": 3, "dy": -2}
        map_frame_coords(ctx, {"name": "a"}, p)
        # k=2, scale=1.25, origin=(100,50): g = origin + px*2/1.25
        self.assertEqual((p["x"], p["y"]), (740, 530))
        self.assertEqual((p["from_x"], p["from_y"]), (100, 50))
        self.assertEqual((p["to_x"], p["to_y"]), (1380, 1010))
        self.assertEqual((p["dx"], p["dy"]), (3, -2))  # deltas untouched

    def test_mapping_unknown_frame_404(self):
        ctx, _ = self._ctx()
        with self.assertRaises(OpBlocked) as cm:
            map_frame_coords(ctx, {"name": "a"}, {"frame": "f999", "x": 1})
        self.assertEqual(cm.exception.status, 404)
        self.assertEqual(cm.exception.body["error"], "frame_unknown")

    def test_mapping_non_numeric_passthrough(self):
        ctx, fid = self._ctx()
        p = {"frame": fid, "x": "bad", "y": True}
        map_frame_coords(ctx, {"name": "a"}, p)
        self.assertEqual(p["x"], "bad")   # the action contract refuses it
        self.assertIs(p["y"], True)

    def test_stale_guard_unit(self):
        ctx, fid = self._ctx()
        check_expected_frame(ctx, {"name": "a"}, {"expected_frame": fid})
        with self.assertRaises(OpBlocked) as cm:
            check_expected_frame(ctx, {"name": "a"},
                                 {"expected_frame": "f0"})
        self.assertEqual(cm.exception.status, 409)
        self.assertEqual(cm.exception.body["error"], "frame_stale")
        self.assertEqual(cm.exception.body["current_frame"], fid)
        with self.assertRaises(OpBlocked) as cm:
            check_expected_frame(ctx, {"name": "nobody"},
                                 {"expected_frame": fid})
        self.assertIsNone(cm.exception.body["current_frame"])


class TestThenLoop(unittest.TestCase):

    def test_then_shot_and_full_loop(self):
        h = _host({"screen_shots_approval": "always"})
        try:
            r, st = h.post("/input/mouse",
                           {"action": "click", "x": 10, "y": 20,
                            "then": "shot", "then_max_width": 400})
            self.assertEqual(st, 200, r)
            fr = r["frame"]
            self.assertEqual(fr["coord_space"], "frame_pixels")
            self.assertEqual((fr["width"], fr["height"]), (400, 300))
            self.assertEqual(fr["k"], 2.0)      # 800 phys / 400 inline
            self.assertEqual(fr["geometry"], [0, 0, 800, 600])
            self.assertEqual(fr["screen"], 0)
            img = Image.open(io.BytesIO(base64.b64decode(fr["image_b64"])))
            self.assertEqual(img.size, (400, 300))
            name = h.agents[0]["name"]
            self.assertEqual(h.ctx.screen_frames.latest(name)["id"], fr["id"])
            # act on the frame: (200,150) frame-px -> (400,300) global
            r2, st2 = h.post("/input/mouse",
                             {"action": "click", "frame": fr["id"],
                              "expected_frame": fr["id"], "x": 200, "y": 150})
            self.assertEqual(st2, 200, r2)
            self.assertEqual(h.ctx.input.events[-1], ("click", "left", 400, 300))
            # a NEW frame makes the old one stale -> 409, NO injection
            r3, st3 = h.post("/input/mouse",
                             {"action": "move", "x": 1, "y": 2, "then": "shot"})
            self.assertEqual(st3, 200, r3)
            n_events = len(h.ctx.input.events)
            r4, st4 = h.post("/input/mouse",
                             {"action": "click", "x": 5, "y": 5,
                              "expected_frame": fr["id"]})
            self.assertEqual(st4, 409, r4)
            self.assertEqual(r4["error"], "frame_stale")
            self.assertEqual(r4["current_frame"], r3["frame"]["id"])
            self.assertEqual(len(h.ctx.input.events), n_events)
        finally:
            h.stop()

    def test_stale_with_no_frames_409(self):
        h = _host()
        try:
            r, st = h.post("/input/mouse",
                           {"action": "click", "x": 5, "y": 5,
                            "expected_frame": "f1"})
            self.assertEqual(st, 409, r)
            self.assertIsNone(r["current_frame"])
            self.assertEqual(h.ctx.input.events, [])
        finally:
            h.stop()

    def test_then_observe_words_in_frame_pixels(self):
        h = _host({"screen_observe_enabled": True,
                   "screen_observe_approval": "always"}, scale=1.5)
        try:
            words = [{"text": "OK", "conf": 90.0,
                      "x": 100, "y": 50, "w": 40, "h": 20}]
            with mock.patch.object(screen_mod, "ocr_words",
                                   return_value=(words, "OK")):
                r, st = h.post("/input/key",
                               {"keysym": "Return", "then": "observe"})
            self.assertEqual(st, 200, r)
            fr = r["frame"]
            self.assertNotIn("image_b64", fr)
            self.assertEqual(fr["text"], "OK")
            self.assertEqual(fr["k"], 1.0)
            self.assertEqual((fr["width"], fr["height"]), (1200, 900))
            w = fr["words"][0]
            # global (100,50) -> frame px (150,75) at scale 1.5, k=1
            self.assertEqual((w["x"], w["y"], w["w"], w["h"]),
                             (150, 75, 60, 30))
        finally:
            h.stop()

    def test_then_fail_closed_per_shot(self):
        h = _host()   # shots approval defaults to per_shot
        try:
            r, st = h.post("/input/mouse",
                           {"action": "click", "x": 10, "y": 20,
                            "then": "shot"})
            self.assertEqual(st, 403, r)
            self.assertEqual(r["error"], "then_requires_auto_approval")
            self.assertIn("Full auto", r["message"])
            self.assertIn("already injected", r["message"])
            # the input DID run; only the capture refused
            self.assertEqual(h.ctx.input.events, [("click", "left", 10, 20)])
            self.assertIsNone(h.ctx.screen_frames.latest(h.agents[0]["name"]))
        finally:
            h.stop()

    def test_then_session_grant_allows(self):
        h = _host()
        try:
            h.ctx.screen_session_grants.setdefault("screen_shot", set()).add(
                h.agents[0]["name"])
            r, st = h.post("/input/mouse",
                           {"action": "move", "x": 1, "y": 2, "then": "shot"})
            self.assertEqual(st, 200, r)
            self.assertIn("frame", r)
        finally:
            h.stop()

    def test_then_observe_disabled(self):
        h = _host()   # observe OFF by default
        try:
            r, st = h.post("/input/text", {"text": "hi", "then": "observe"})
            self.assertEqual(st, 403, r)
            self.assertEqual(r["error"], "screen_observe_disabled")
        finally:
            h.stop()

    def test_then_invalid_and_single_screen(self):
        h = _host({"screen_shots_approval": "always"}, two=True)
        try:
            r, st = h.post("/input/mouse",
                           {"action": "move", "x": 1, "y": 2, "then": "bogus"})
            self.assertEqual(st, 400, r)
            self.assertEqual(r["error"], "then_invalid")
            r, st = h.post("/input/mouse",
                           {"action": "move", "x": 1, "y": 2,
                            "then": "shot", "target": "all"})
            self.assertEqual(st, 400, r)
            self.assertEqual(r["error"], "then_single_screen")
        finally:
            h.stop()


class TestSpectaclePng(unittest.TestCase):

    def test_success(self):
        seen = {}

        def run(cmd, **kw):
            seen["tmp"] = cmd[-1]
            with open(cmd[-1], "wb") as fh:
                fh.write(b"\x89PNG-fake")
            return subprocess.CompletedProcess(cmd, 0, b"", b"")

        with mock.patch("subprocess.run", side_effect=run):
            tmp = spectacle_png()
        self.assertEqual(tmp, seen["tmp"])
        with open(tmp, "rb") as fh:
            self.assertEqual(fh.read(), b"\x89PNG-fake")
        os.unlink(tmp)

    def test_rc_failure_cleans_up(self):
        seen = {}

        def run(cmd, **kw):
            seen["tmp"] = cmd[-1]
            return subprocess.CompletedProcess(cmd, 1, b"", b"boom")

        with mock.patch("subprocess.run", side_effect=run):
            with self.assertRaises(ScreenError) as cm:
                spectacle_png()
        self.assertEqual(cm.exception.error, "screen_capture_unsupported")
        self.assertEqual(cm.exception.status, 403)
        self.assertIn("boom", cm.exception.message)
        self.assertFalse(os.path.exists(seen["tmp"]))

    def test_empty_file_cleans_up(self):
        seen = {}

        def run(cmd, **kw):
            seen["tmp"] = cmd[-1]   # rc 0 but no bytes written
            return subprocess.CompletedProcess(cmd, 0, b"", b"")

        with mock.patch("subprocess.run", side_effect=run):
            with self.assertRaises(ScreenError) as cm:
                spectacle_png()
        self.assertEqual(cm.exception.error, "screen_capture_unsupported")
        self.assertFalse(os.path.exists(seen["tmp"]))

    def test_timeout_named_504_cleans_up(self):
        seen = {}

        def run(cmd, **kw):
            seen["tmp"] = cmd[-1]
            raise subprocess.TimeoutExpired(cmd, 60)

        with mock.patch("subprocess.run", side_effect=run):
            with self.assertRaises(ScreenError) as cm:
                spectacle_png()
        self.assertEqual(cm.exception.error, "shot_timeout")
        self.assertEqual(cm.exception.status, 504)
        self.assertFalse(os.path.exists(seen["tmp"]))

    def test_headless_shares_spectacle_png(self):
        svc = HeadlessScreenService("wayland-kde")
        fd, tmp = tempfile.mkstemp(suffix=".png")
        os.close(fd)
        Image.new("RGB", (16, 9), (1, 2, 3)).save(tmp, format="PNG")
        with mock.patch.object(screen_mod, "spectacle_png",
                               return_value=tmp):
            img = svc._full_image()
        self.assertEqual(img.size, (16, 9))
        self.assertFalse(os.path.exists(tmp))   # finally-cleanup kept
        err = ScreenError("shot_timeout", "slow", status=504)
        with mock.patch.object(screen_mod, "spectacle_png", side_effect=err):
            with self.assertRaises(ScreenError) as cm:
                svc._full_image()
        self.assertEqual(cm.exception.error, "shot_timeout")

    def test_gui_offthread_structure(self):
        # Qt is not importable in the headless CI — pin the STRUCTURE that
        # kills the inversion: subprocess on the caller thread, only the
        # crop hops the bridge, shared post-processing.
        with open(os.path.join(_PARENT, "gui.py"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn("def _crop_spectacle(self, payload, tmp):", src)
        self.assertIn("def _finish_pairs(self, payload, pairs, merged):", src)
        import re
        self.assertRegex(
            src, r"tmp = spectacle_png\(\)[\s\S]{0,500}?"
                 r"_caller\.call\(\s*lambda: self\._crop_spectacle\(payload, tmp\)\)")
        self.assertRegex(
            src, r"def _grab_spectacle\(self, targets\):[\s\S]{0,400}?spectacle_png\(\)")


class TestClientFlags(unittest.TestCase):

    def test_parser_flags(self):
        a = L.build_parser().parse_args(
            ["input", "mouse", "--action", "click", "--x", "1", "--y", "2",
             "--then", "shot", "--frame", "f1", "--expect-frame", "f1",
             "--frame-to", "/tmp/x.png"])
        self.assertEqual(a.then, "shot")
        self.assertEqual(a.frame, "f1")
        self.assertEqual(a.expected_frame, "f1")
        self.assertEqual(a.frame_to, "/tmp/x.png")

    def test_loud_contracts_rc2(self):
        cases = [
            ["input", "clipboard", "--then", "shot"],
            ["input", "window", "--id", "5", "--expect-frame", "f1"],
            ["input", "mouse", "--action", "click", "--x", "1", "--y", "2",
             "--frame-to", "/tmp/x.png"],                    # no --then
            ["input", "key", "--keysym", "a", "--frame", "f1"],
        ]
        for argv in cases:
            a = L.build_parser().parse_args(argv)
            with contextlib.redirect_stderr(io.StringIO()):
                rc = L.cmd_input(a)
            self.assertEqual(rc, 2, argv)

    def test_cmd_input_payload_and_frame_tail(self):
        captured = {}

        class FakeClient:
            def post(self, endpoint, payload, timeout=None):
                captured["endpoint"] = endpoint
                captured["payload"] = payload
                return ({"ok": True,
                         "drive": {"events_used": 1, "events_cap": 200,
                                   "expires_in_s": 600},
                         "frame": {"id": "f7", "screen": 0,
                                   "geometry": [0, 0, 800, 600],
                                   "width": 400, "height": 300, "k": 2.0,
                                   "coord_space": "frame_pixels",
                                   "image_b64": _png_b64(),
                                   "image_width": 4, "image_height": 4}}, 200)

        with tempfile.TemporaryDirectory() as d:
            to = os.path.join(d, "frame.png")
            a = L.build_parser().parse_args(
                ["input", "mouse", "--action", "click", "--x", "200",
                 "--y", "150", "--then", "shot", "--frame", "f6",
                 "--expect-frame", "f6", "--frame-to", to])
            with mock.patch.object(L, "_client_from_args",
                                   return_value=FakeClient()), \
                 contextlib.redirect_stdout(io.StringIO()):
                rc = L.cmd_input(a)
            self.assertEqual(rc, 0)
            self.assertEqual(captured["endpoint"], "/input/mouse")
            self.assertEqual(captured["payload"]["then"], "shot")
            self.assertEqual(captured["payload"]["frame"], "f6")
            self.assertEqual(captured["payload"]["expected_frame"], "f6")
            self.assertTrue(os.path.isfile(to))
            with Image.open(to) as img:
                self.assertEqual(img.size, (4, 4))

    def test_cmd_input_observe_frame_tail(self):
        class FakeClient:
            def post(self, endpoint, payload, timeout=None):
                return ({"ok": True,
                         "drive": {"events_used": 1, "events_cap": 200,
                                   "expires_in_s": 600},
                         "frame": {"id": "f8", "screen": 0,
                                   "geometry": [0, 0, 800, 600],
                                   "width": 800, "height": 600, "k": 1.0,
                                   "coord_space": "frame_pixels",
                                   "words": [{"text": "OK", "conf": 90.0,
                                              "x": 10, "y": 20,
                                              "w": 30, "h": 12}],
                                   "text": "OK"}}, 200)

        a = L.build_parser().parse_args(
            ["input", "key", "--keysym", "Return", "--then", "observe"])
        out = io.StringIO()
        with mock.patch.object(L, "_client_from_args",
                               return_value=FakeClient()), \
             contextlib.redirect_stdout(out):
            rc = L.cmd_input(a)
        self.assertEqual(rc, 0)
        self.assertIn("frame f8", out.getvalue())
        self.assertIn("'OK'", out.getvalue())


if __name__ == "__main__":
    unittest.main()
