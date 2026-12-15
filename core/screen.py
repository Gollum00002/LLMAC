"""v2.7.0 (ASK-016/017) — the Screen Channel: pure logic + backends.

Qt-free by design (the core/transcript.py pattern): the helpers,
keysym tables, the drive-session state machine and the service
PROTOCOLS live here so the test suite imports them directly on any
platform. The Qt-backed capture service (QtScreenService) lives in
gui.py and executes on the GUI main thread through a queued bridge —
the HTTP handler never touches Qt. The X11/XTest input backend
(python-xlib) is constructed lazily and runs on the SERVER thread.

Reach map (pinned by live recon, 2026-10-29 — agent.md tip 20):
  CAPTURE sees the whole desktop on KDE Wayland (spectacle -b -n -f,
  merged full-resolution PNG, per-screen crop by QScreen geometry x
  scale) and natively per screen on X11/Windows (QScreen.grabWindow).
  Other Wayland compositors refuse cleanly: screen_capture_unsupported.
  INPUT reaches X11/XWayland clients (games, Steam, Proton) via XTest;
  native Wayland windows are NOT reachable in v1 — the libei/portal
  route is documented future work, and ops that need it refuse loudly,
  never silently no-op. Windows SendInput is interface-compatible
  future work (the InputBackend protocol is the forward-compat).
"""
from __future__ import annotations

import os
import threading
import time
from datetime import datetime

# ---------------------------------------------------------------------------
# Errors (api.py converts these to OpBlocked(status, body))
# ---------------------------------------------------------------------------


class ScreenError(Exception):
    """A named refusal. error is the wire code, message the remedy."""

    def __init__(self, error: str, message: str, status: int = 400,
                 **extra):
        super().__init__(message)
        self.error = error
        self.message = message
        self.status = status
        self.extra = extra


# ---------------------------------------------------------------------------
# Pure helpers: naming, validation, coordinate math
# ---------------------------------------------------------------------------

def shot_filename(index, when=None, ext: str = "png") -> str:
    """screen-YYYYmmdd-HHMMSS-<index>.<ext> — deterministic evidence
    names. `index` may be a screen index OR the literal 'all' for the
    merged full-desktop evidence file. `when` is a datetime (None=now)."""
    stamp = (when or datetime.now()).strftime("%Y%m%d-%H%M%S")
    tag = "all" if str(index) == "all" else str(int(index))
    return f"screen-{stamp}-{tag}.{ext}"


def unique_path(path: str) -> str:
    """Collision-safe evidence path: append -1, -2, ... before the
    extension if `path` exists, so two shots of the same screen within
    one second never silently overwrite each other."""
    if not os.path.exists(path):
        return path
    base, ext = os.path.splitext(path)
    i = 1
    while os.path.exists(f"{base}-{i}{ext}"):
        i += 1
    return f"{base}-{i}{ext}"


def validate_shot_target(target, screens: list) -> list:
    """Resolve the MANDATORY shot target to the screen list to capture.

    Accepted: a screen index (int or numeric string), 'primary', 'all'.
    Refuses: shot_target_required (missing), screen_not_found (unknown
    index/wording — the message names what was sent)."""
    if target is None or (isinstance(target, str) and not target.strip()):
        raise ScreenError(
            "shot_target_required",
            "target is mandatory: a screen index, 'primary' or 'all' "
            "(multiple monitors are first-class — pick the one you want).")
    if isinstance(target, bool):
        raise ScreenError(
            "screen_not_found",
            f"unknown screen target {target!r} — use an index, 'primary' "
            f"or 'all'.")
    if isinstance(target, int):
        idx = target
    elif isinstance(target, str):
        word = target.strip().lower()
        if word == "all":
            return list(screens)
        if word == "primary":
            for s in screens:
                if s.get("primary"):
                    return [s]
            raise ScreenError(
                "screen_not_found",
                "no primary screen in the current screen list.")
        try:
            idx = int(word)
        except ValueError:
            raise ScreenError(
                "screen_not_found",
                f"unknown screen target {target!r} — use an index, "
                f"'primary' or 'all'.") from None
    else:
        raise ScreenError(
            "screen_not_found",
            f"unknown screen target {target!r} — use an index, 'primary' "
            f"or 'all'.")
    for s in screens:
        if s.get("index") == idx:
            return [s]
    have = ", ".join(str(s.get("index")) for s in screens) or "none"
    raise ScreenError(
        "screen_not_found",
        f"no screen with index {idx} (screen list has: {have}).")


def validate_format(fmt) -> str:
    """png (default) or jpg, case-insensitive; anything else refuses
    shot_format_invalid — loud contracts beat silent fallbacks."""
    if fmt is None or fmt == "":
        return "png"
    f = str(fmt).strip().lower()
    if f in ("png", "jpg"):
        return f
    raise ScreenError(
        "shot_format_invalid",
        f"format must be 'png' or 'jpg' (got {fmt!r}).")


def validate_max_width(v, cap: int = 20000) -> int | None:
    """Optional downscale width (aspect kept). None passes through; a
    non-int or out-of-range value refuses max_width_invalid."""
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, int):
        raise ScreenError(
            "max_width_invalid",
            f"max_width must be an integer 1..{cap} (got {v!r}).")
    if not (1 <= v <= cap):
        raise ScreenError(
            "max_width_invalid",
            f"max_width must be an integer 1..{cap} (got {v}).")
    return v


def crop_rect(screen: dict, origin=(0, 0)) -> tuple:
    """The screen's rect in the MERGED full-desktop capture, physical
    pixels. `origin` is the top-left of the union of ALL screens in
    global logical coords — the merged image's origin. It MUST be
    subtracted: a monitor left of / above the primary has negative global
    coords, and clamping those to 0 (the old behaviour) grabbed the wrong
    screen's pixels. Uniform scale is exact; mixed-DPI is best-effort."""
    s = float(screen.get("scale") or 1.0)
    ox, oy = origin
    return (round((float(screen.get("x", 0)) - ox) * s),
            round((float(screen.get("y", 0)) - oy) * s),
            round(float(screen.get("width", 0)) * s),
            round(float(screen.get("height", 0)) * s))


def to_global(screen: dict, px: int, py: int) -> tuple:
    """Local PHYSICAL pixels (an OCR box inside one screen's crop) to
    GLOBAL logical coordinates — the single space screen.list reports,
    observe's word boxes use and input ops target, so a vision read
    feeds an injection directly."""
    s = float(screen.get("scale") or 1.0)
    return (round(float(screen.get("x", 0)) + px / s),
            round(float(screen.get("y", 0)) + py / s))


# ---------------------------------------------------------------------------
# Keysym tables (X11) — pinned by test
# ---------------------------------------------------------------------------

MODIFIER_KEYSYMS = {
    "ctrl": "Control_L",
    "shift": "Shift_L",
    "alt": "Alt_L",
    "meta": "Meta_L",
}

SPECIAL_KEYSYMS = {
    # friendly alias -> canonical X11 keysym name
    "enter": "Return", "return": "Return",
    "tab": "Tab",
    "space": "space", "spc": "space",
    "esc": "Escape", "escape": "Escape",
    "backspace": "BackSpace", "bs": "BackSpace",
    "del": "Delete", "delete": "Delete",
    "ins": "Insert", "insert": "Insert",
    "home": "Home", "end": "End",
    "pgup": "Prior", "pgdn": "Next",
    "left": "Left", "right": "Right", "up": "Up", "down": "Down",
    "f1": "F1", "f2": "F2", "f3": "F3", "f4": "F4", "f5": "F5",
    "f6": "F6", "f7": "F7", "f8": "F8", "f9": "F9", "f10": "F10",
    "f11": "F11", "f12": "F12",
}

# Every printable ASCII char maps to its own X11 keysym (Latin-1 range
# is identity); newline and tab map to their key keysyms.
TEXT_KEYSYMS = {chr(c): chr(c) for c in range(0x20, 0x7F)}
TEXT_KEYSYMS["\n"] = "Return"
TEXT_KEYSYMS["\t"] = "Tab"

_SPECIAL_NAMES = frozenset(SPECIAL_KEYSYMS.values())


def keysym_valid(name) -> bool:
    """True when /input/key can map it: a printable ASCII char, or a
    canonical special keysym name (Return, F5, space, ...)."""
    if not isinstance(name, str) or not name:
        return False
    if len(name) == 1:
        return name in TEXT_KEYSYMS
    return name in _SPECIAL_NAMES


def validate_text(text: str) -> str:
    """input/text contract: keysym-mappable characters only. The FIRST
    unmappable character is named (value + position) in the refusal —
    honest and testable, no mojibake ever reaches the keyboard."""
    if not isinstance(text, str) or text == "":
        raise ScreenError(
            "input_text_required",
            "text is required and must be a non-empty string.")
    for i, ch in enumerate(text):
        if ch not in TEXT_KEYSYMS:
            raise ScreenError(
                "input_text_unsupported",
                f"character at position {i} ({ch!r}, "
                f"U+{ord(ch):04X}) has no X11 keysym mapping — input "
                f"text supports printable ASCII, newline and tab only; "
                f"special keys go through input key --keysym.")
    return text


# ---------------------------------------------------------------------------
# Drive sessions — bounded drive mode, the pure state machine
# ---------------------------------------------------------------------------


class DriveSessions:
    """One drive session per agent, opened by an APPROVED input op,
    bounded by an event cap and a time cap (both enforced server-side
    before every op). A violation CLOSES the session; the next input
    op then needs a fresh approval. The GUI shows the disarm banner
    while `active()` is non-empty and kills everything with close_all()
    (banner click / any physical input on X11 sessions)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._sessions: dict = {}

    def open(self, agent: str, max_events: int, max_minutes: float) -> dict:
        now = time.monotonic()
        sess = {
            "agent": agent,
            "started": now,
            "expires": now + max(0.0, float(max_minutes)) * 60.0,
            "events": 0,
            "max_events": max(1, int(max_events)),
            "max_minutes": float(max_minutes),
        }
        with self._lock:
            self._sessions[agent] = sess
        return dict(sess)

    def authorize(self, agent: str) -> tuple:
        """(session, None) when an op may run under the live session.
        (None, reason) otherwise: 'no_session', or the violated cap
        ('events' / 'time') — in which case the session is CLOSED."""
        with self._lock:
            sess = self._sessions.get(agent)
            if sess is None:
                return None, "no_session"
            now = time.monotonic()
            if now >= sess["expires"]:
                del self._sessions[agent]
                return None, "time"
            if sess["events"] + 1 > sess["max_events"]:
                del self._sessions[agent]
                return None, "events"
            return dict(sess), None

    def count(self, agent: str) -> int:
        """Record one more executed event; returns the new count."""
        with self._lock:
            sess = self._sessions.get(agent)
            if sess is None:
                return 0
            sess["events"] += 1
            return sess["events"]

    def authorize_and_count(self, agent: str) -> tuple:
        """L10: authorize AND reserve the event in ONE lock section.

        authorize() + count() as separate critical sections let two
        concurrent input ops both pass at events == cap-1 and exceed the
        cap by one. This reserves the slot atomically; the returned
        session dict already carries the incremented count. A failed
        check reserves nothing (and closes the session on a cap hit,
        exactly like authorize())."""
        with self._lock:
            sess = self._sessions.get(agent)
            if sess is None:
                return None, "no_session"
            now = time.monotonic()
            if now >= sess["expires"]:
                del self._sessions[agent]
                return None, "time"
            if sess["events"] + 1 > sess["max_events"]:
                del self._sessions[agent]
                return None, "events"
            sess["events"] += 1
            return dict(sess), None

    def active(self) -> list:
        with self._lock:
            return [dict(s) for s in self._sessions.values()]

    def close(self, agent: str) -> bool:
        with self._lock:
            return self._sessions.pop(agent, None) is not None

    def close_all(self) -> int:
        with self._lock:
            n = len(self._sessions)
            self._sessions.clear()
        return n


# ---------------------------------------------------------------------------
# Service protocols (gui.py implements capture; the X11 backend here)
# ---------------------------------------------------------------------------


class ScreenService:
    """Protocol: list_screens() -> [{index, name, x, y, width, height,
    primary, scale, available}]; capture(targets, fmt, quality,
    max_width, out_dir, when) -> file records
    [{path, screen, geometry, format, width, height, bytes, sha256}].
    The Qt implementation lives in gui.py and runs on the GUI main
    thread; a headless host leaves ctx.screen None."""

    name = "abstract"

    def list_screens(self) -> list:
        raise ScreenError("screen_unavailable",
                          "no screen service on this host (headless).",
                          status=403)

    def capture(self, targets, fmt, quality, max_width, out_dir,
                when=None) -> list:
        raise ScreenError("screen_unavailable",
                          "no screen service on this host (headless).",
                          status=403)


class InputBackend:
    """Protocol: window resolution (the own-window hit test) + XTest
    injection. `own_window_ids` is the set the host GUI registers (X11
    sessions) — the self-approval loop dies by construction because a
    hit on any of those ids refuses BEFORE anything is injected."""

    name = "abstract"

    def __init__(self):
        self.own_window_ids: set = set()

    def is_own_window(self, wid) -> bool:
        """True when wid belongs to LLMAC itself. Base check: the
        registered id set; the X11 backend also matches _NET_WM_PID so
        EVERY own window (dialogs, banner) is covered by construction."""
        return wid in self.own_window_ids

    def window_at(self, x, y):
        raise ScreenError("screen_unavailable", "no input backend.",
                          status=403)

    def focused_window(self):
        raise ScreenError("screen_unavailable", "no input backend.",
                          status=403)

    def mouse_move(self, x, y):
        raise ScreenError("screen_unavailable", "no input backend.",
                          status=403)

    def mouse_click(self, button, x, y):
        raise ScreenError("screen_unavailable", "no input backend.",
                          status=403)

    def mouse_doubleclick(self, button, x, y):
        raise ScreenError("screen_unavailable", "no input backend.",
                          status=403)

    def mouse_drag(self, button, from_x, from_y, to_x, to_y,
                   steps=1, duration_ms=0):
        raise ScreenError("screen_unavailable", "no input backend.",
                          status=403)

    def mouse_scroll(self, x, y, dx, dy):
        raise ScreenError("screen_unavailable", "no input backend.",
                          status=403)

    def key(self, keysym, modifiers=()):
        raise ScreenError("screen_unavailable", "no input backend.",
                          status=403)

    def type_text(self, text, delay_ms=0):
        raise ScreenError("screen_unavailable", "no input backend.",
                          status=403)

    def window_activate(self, wid):
        raise ScreenError("screen_unavailable", "no input backend.",
                          status=403)


# ---------------------------------------------------------------------------
# OCR + window list (lazy optional deps — venv-only installs)
# ---------------------------------------------------------------------------


def ocr_words(image_path: str, screen: dict) -> tuple:
    """OCR one captured screen: tesseract words with confidence and
    boxes in GLOBAL logical coordinates (to_global), plus a plain-text
    digest — the read path for text-channel agents. Lazy imports:
    pytesseract + Pillow are venv-only optionals; a host without them
    refuses screen_unavailable naming the missing module."""
    try:
        import pytesseract
        from PIL import Image
    except ImportError as e:
        raise ScreenError(
            "screen_unavailable",
            f"observe needs pytesseract + Pillow in the host venv "
            f"(missing module: {e.name}); install them with "
            f".venv/bin/pip install pytesseract Pillow.",
            status=403) from None
    try:
        img = Image.open(image_path)
    except OSError as e:
        raise ScreenError(
            "observe_failed",
            f"could not open the shot for OCR: {e}", status=500) from None
    try:
        data = pytesseract.image_to_data(
            img, output_type=pytesseract.Output.DICT)
    except pytesseract.TesseractNotFoundError:
        raise ScreenError(
            "screen_unavailable",
            "observe needs the tesseract BINARY on PATH (the Python "
            "package alone is not enough); install it, e.g. "
            "`apt install tesseract-ocr`.", status=403) from None
    scale = float(screen.get("scale") or 1.0)
    words: list = []
    texts: list = []
    n = len(data.get("text", []))
    for i in range(n):
        txt = str(data["text"][i]).strip()
        try:
            conf = float(data["conf"][i])
        except (TypeError, ValueError):
            conf = -1.0
        if not txt or conf < 0:
            continue
        gx, gy = to_global(screen, data["left"][i], data["top"][i])
        words.append({
            "text": txt, "conf": round(conf, 1), "x": gx, "y": gy,
            "w": round(float(data["width"][i]) / scale),
            "h": round(float(data["height"][i]) / scale)})
        texts.append(txt)
    return words, " ".join(texts)


def window_list(display_name=None) -> list:
    """The X client tree via _NET_CLIENT_LIST: XWayland clients on this
    host (games, Steam, Proton) with titles, absolute geometry,
    visibility and focus. Wayland-native windows are NOT in this tree —
    documented reach map, not a silent gap. Raises ScreenError
    (windows_unavailable) when X or python-xlib is unreachable."""
    try:
        from Xlib import X, display as _xdisplay
    except ImportError as e:
        raise ScreenError(
            "windows_unavailable",
            f"the window list needs python-xlib in the host venv "
            f"(missing module: {e.name}).") from None
    try:
        d = _xdisplay.Display(display_name)
    except Exception as e:
        raise ScreenError(
            "windows_unavailable",
            f"no X display for the window tree ({e}).") from None
    out: list = []
    try:
        root = d.screen().root
        prop = root.get_full_property(
            d.get_atom("_NET_CLIENT_LIST"), X.AnyPropertyType)
        if not prop or not prop.value:
            return out
        focus_id = None
        try:
            focus_id = d.get_input_focus().focus.id
        except Exception:
            pass
        for wid in prop.value:
            try:
                w = d.create_resource_object("window", int(wid))
                title = w.get_wm_name() or ""
                try:
                    nm = w.get_full_property(
                        d.get_atom("_NET_WM_NAME"), X.AnyPropertyType)
                    if nm and nm.value:
                        title = nm.value.decode("utf-8", "replace")
                except Exception:
                    pass
                g = w.get_geometry()
                tr = root.translate_coords(int(wid), 0, 0)
                mapped = True
                try:
                    mapped = w.get_attributes().map_state == X.IsViewable
                except Exception:
                    pass
                out.append({
                    "id": int(wid), "title": title,
                    "x": int(tr.dest_x), "y": int(tr.dest_y),
                    "width": int(g.width), "height": int(g.height),
                    "visible": bool(mapped),
                    "focused": focus_id == int(wid)})
            except Exception:
                continue     # a window died mid-list — skip it, keep going
    finally:
        try:
            d.close()
        except Exception:
            pass
    return out


# ---------------------------------------------------------------------------
# X11 / XTest input backend (server thread, no Qt)
# ---------------------------------------------------------------------------

_BUTTON_NUM = {"left": 1, "middle": 2, "right": 3}
_SCROLL_CAP = 200          # max scroll units injected per op


class X11InputBackend(InputBackend):
    """XTest fake-input via python-xlib + window resolution by tree
    walk. Constructed from the SERVER thread (make_input_backend); the
    Display is used only from request threads (llmac serializes input
    ops behind the drive session + request semaphore)."""

    name = "x11-xtest"

    def __init__(self, display_name=None):
        super().__init__()
        from Xlib import X, XK, display as _xdisplay
        from Xlib.ext import xtest
        self._X = X
        self._XK = XK
        self._xtest = xtest
        self._d = _xdisplay.Display(display_name)
        self._root = self._d.screen().root
        self._kc_cache: dict = {}

    # -- window resolution (the own-window hit test) --------------------

    def window_at(self, x, y):
        """Deepest child of the root whose rect contains (x, y),
        topmost-first (children are returned bottom-to-top). Approximate
        under compositors — v1 documented; the refusal set is what
        matters, not perfect z-order."""
        try:
            win = self._root
            while True:
                try:
                    children = win.query_tree().children
                except Exception:
                    return win.id
                hit = None
                for c in reversed(children):
                    try:
                        tr = self._root.translate_coords(c.id, 0, 0)
                        g = c.get_geometry()
                        if (tr.dest_x <= x < tr.dest_x + g.width
                                and tr.dest_y <= y < tr.dest_y + g.height):
                            hit = c
                            break
                    except Exception:
                        continue
                if hit is None:
                    return win.id
                win = hit
        except Exception:
            return None

    def focused_window(self):
        try:
            return int(self._d.get_input_focus().focus.id)
        except Exception:
            return None

    def window_pid(self, wid):
        """_NET_WM_PID of a window, or None — lets the own-window guard
        recognise EVERY LLMAC window by process, not just registered ids."""
        try:
            w = self._d.create_resource_object("window", int(wid))
            atom = self._d.intern_atom("_NET_WM_PID")
            prop = w.get_full_property(atom, self._X.AnyPropertyType)
            if prop and prop.value:
                return int(prop.value[0])
        except Exception:
            pass
        return None

    def is_own_window(self, wid) -> bool:
        if wid in self.own_window_ids:
            return True
        return self.window_pid(wid) == os.getpid()

    # -- injection ---------------------------------------------------------

    def _flush(self):
        try:
            self._d.flush()
        except Exception:
            pass

    def _motion(self, x, y):
        self._xtest.fake_input(self._d, self._X.MotionNotify,
                               x=int(round(x)), y=int(round(y)))
        self._flush()

    def _button(self, num: int, pressed: bool):
        ev = (self._X.ButtonPress if pressed
              else self._X.ButtonRelease)
        self._xtest.fake_input(self._d, ev, detail=num)
        self._flush()

    def _click_button(self, button: str):
        num = _BUTTON_NUM.get(button, 1)
        self._button(num, True)
        self._button(num, False)

    def _keycode_for(self, keysym_name: str):
        """(keycode, needs_shift), cached. SHIFT FIX: get_keyboard_mapping
        (code, 1) returns a LIST OF PER-KEYCODE TUPLES [(g0, g1, ...)], so
        the unshifted symbol is syms[0][0]. The old `ks not in syms[:1]`
        compared an int against a list containing a TUPLE — always True —
        so EVERY key was injected with Shift held (a->A, 1->!, F5->Shift+F5).
        Shift is needed only when the keysym is NOT the group-0 symbol."""
        cached = self._kc_cache.get(keysym_name)
        if cached is not None:
            return cached
        ks = self._XK.string_to_keysym(keysym_name)
        if not ks:
            result = (None, False)
        else:
            code = self._d.keysym_to_keycode(ks)
            if not code:
                result = (None, False)
            else:
                try:
                    syms = self._d.get_keyboard_mapping(code, 1) or []
                except Exception:
                    syms = []
                group = syms[0] if syms else ()
                result = (int(code), bool(group) and ks not in group[:1])
        self._kc_cache[keysym_name] = result
        return result

    def _press_key(self, code: int):
        self._xtest.fake_input(self._d, self._X.KeyPress, detail=code)

    def _release_key(self, code: int):
        self._xtest.fake_input(self._d, self._X.KeyRelease, detail=code)

    def mouse_move(self, x, y):
        self._motion(x, y)

    def mouse_click(self, button, x, y):
        self._motion(x, y)
        self._click_button(button)

    def mouse_doubleclick(self, button, x, y):
        self._motion(x, y)
        self._click_button(button)
        time.sleep(0.05)
        self._click_button(button)

    def mouse_drag(self, button, from_x, from_y, to_x, to_y,
                   steps=1, duration_ms=0):
        """Press at source, walk `steps` interpolated motions to target
        (a single teleport is not a drag to many apps/games), release.
        `duration_ms` spreads motion over time with a settle after press."""
        num = _BUTTON_NUM.get(button, 1)
        steps = max(1, int(steps))
        delay = max(0.0, float(duration_ms)) / 1000.0 / steps
        self._motion(from_x, from_y)
        self._button(num, True)
        if delay:
            time.sleep(delay)
        for i in range(1, steps + 1):
            t = i / steps
            self._motion(from_x + (to_x - from_x) * t,
                         from_y + (to_y - from_y) * t)
            if delay:
                time.sleep(delay)
        self._button(num, False)

    def mouse_scroll(self, x, y, dx, dy):
        self._motion(x, y)
        units = {"up": min(int(abs(dy)), _SCROLL_CAP) if dy > 0 else 0,
                 "down": min(int(abs(dy)), _SCROLL_CAP) if dy < 0 else 0,
                 "right": min(int(abs(dx)), _SCROLL_CAP) if dx > 0 else 0,
                 "left": min(int(abs(dx)), _SCROLL_CAP) if dx < 0 else 0}
        buttons = {"up": 4, "down": 5, "right": 6, "left": 7}
        for direction, n in units.items():
            for _ in range(n):
                self._button(buttons[direction], True)
                self._button(buttons[direction], False)

    def key(self, keysym, modifiers=()):
        code, shift = self._keycode_for(keysym)
        if code is None:
            raise ScreenError(
                "input_keysym_unknown",
                f"keysym {keysym!r} has no keycode on this keyboard.")
        mod_codes = []
        for m in modifiers:
            mc, _ = self._keycode_for(MODIFIER_KEYSYMS[m])
            if mc:
                mod_codes.append(mc)
        if shift:
            sc, _ = self._keycode_for("Shift_L")
            if sc:
                mod_codes.append(sc)
        seen = set()
        mod_codes = [c for c in mod_codes
                     if not (c in seen or seen.add(c))]
        for c in mod_codes:
            self._press_key(c)
        self._press_key(code)
        self._release_key(code)
        for c in reversed(mod_codes):
            self._release_key(c)
        self._flush()

    def type_text(self, text, delay_ms=0):
        """Type a string; `delay_ms` pauses between characters — games and
        some UIs drop keystrokes injected in the same tick."""
        delay = max(0.0, float(delay_ms)) / 1000.0
        for ch in text:
            self.key(TEXT_KEYSYMS[ch], ())
            if delay:
                time.sleep(delay)


    def window_activate(self, wid):
        """8.4: focus/raise a window by id via the EWMH _NET_ACTIVE_WINDOW
        client message (the sanctioned route) + a configure(Above) hint.
        Refuses window_not_found for a dead id."""
        X = self._X
        try:
            w = self._d.create_resource_object("window", int(wid))
            w.get_geometry()          # existence probe
        except Exception:
            raise ScreenError("window_not_found",
                              f"window {wid} does not exist (anymore) - "
                              f"re-list windows and retry.",
                              status=400) from None
        try:
            from Xlib.protocol import event
            atom = self._d.get_atom("_NET_ACTIVE_WINDOW")
            ev = event.ClientMessage(
                window=int(wid), client_type=atom,
                data=(32, [2, X.CurrentTime, 0, 0, 0]))
            self._root.send_event(
                ev, event_mask=(X.SubstructureNotifyMask
                                | X.SubstructureRedirectMask))
            try:
                w.configure(stack_mode=X.Above)
            except Exception:
                pass
            self._d.flush()
        except Exception as e:
            raise ScreenError("window_activate_failed",
                              f"could not activate window {wid}: {e}",
                              status=500) from None


# ---------------------------------------------------------------------------
# v2.9.2 (8.3): one coherent full-auto preset - the scattered switches
# collapsed into one settings bundle the GUI applies atomically.
# ---------------------------------------------------------------------------

FULL_AUTO_KEYS = {
    "screen_shots_enabled": True,
    "screen_observe_enabled": True,
    "screen_input_enabled": True,
    "screen_shots_approval": "always",
    "screen_observe_approval": "always",
    "screen_input_approval": "always",
    "screen_input_auto_renew": True,
}


def full_auto_settings() -> dict:
    """The Full auto (drive) preset as a pure settings dict: shots +
    observe + input ON, all three approval modes 'always', auto-renew
    armed so a long run renews at cap boundaries instead of dying. The
    guarantees that survive full auto are unchanged: the disarm banner,
    the forced [INPUT CONTROL] inbox notices, the WARN op-log, the caps.
    """
    return dict(FULL_AUTO_KEYS)


# ---------------------------------------------------------------------------
# v2.9.2 (8.4): clipboard as a first-class channel - layout-proof text,
# immune to Caps Lock / AltGr (neutralizes most of M11 for real workloads).
# wl-copy/wl-paste on Wayland, xclip on X11; a missing tool refuses loudly.
# ---------------------------------------------------------------------------

CLIPBOARD_MAX_BYTES = 1024 * 1024   # 1 MB cap both directions


def _clipboard_tools():
    import shutil
    if (os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy")
            and shutil.which("wl-paste")):
        return (["wl-paste", "--no-newline"], ["wl-copy"])
    if shutil.which("xclip"):
        return (["xclip", "-selection", "clipboard", "-o"],
                ["xclip", "-selection", "clipboard", "-i"])
    raise ScreenError(
        "clipboard_unavailable",
        "No clipboard tool on this host - install xclip (X11) or "
        "wl-clipboard (Wayland) in the host environment.", status=403)


def clipboard_get() -> dict:
    import subprocess
    get_cmd, _ = _clipboard_tools()
    try:
        cp = subprocess.run(get_cmd, capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise ScreenError("clipboard_failed",
                          f"clipboard read failed: {e}",
                          status=500) from None
    if cp.returncode != 0:
        raise ScreenError("clipboard_failed",
                          f"clipboard read rc={cp.returncode}: "
                          f"{cp.stderr.decode('utf-8', 'replace')[:200]}",
                          status=500)
    data = cp.stdout[:CLIPBOARD_MAX_BYTES]
    return {"text": data.decode("utf-8", "replace"),
            "bytes": len(cp.stdout),
            "truncated": len(cp.stdout) > CLIPBOARD_MAX_BYTES}


def clipboard_set(text) -> dict:
    import subprocess
    if not isinstance(text, str) or text == "":
        raise ScreenError("clipboard_text_required",
                          "text is required and must be a non-empty "
                          "string.")
    data = text.encode("utf-8")
    if len(data) > CLIPBOARD_MAX_BYTES:
        raise ScreenError("clipboard_text_too_large",
                          f"text is {len(data)} B - the clipboard channel "
                          f"caps at {CLIPBOARD_MAX_BYTES} B.")
    _, set_cmd = _clipboard_tools()
    try:
        cp = subprocess.run(set_cmd, input=data, capture_output=True,
                            timeout=10)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise ScreenError("clipboard_failed",
                          f"clipboard write failed: {e}",
                          status=500) from None
    if cp.returncode != 0:
        raise ScreenError("clipboard_failed",
                          f"clipboard write rc={cp.returncode}: "
                          f"{cp.stderr.decode('utf-8', 'replace')[:200]}",
                          status=500)
    return {"ok": True, "bytes": len(data)}


def make_input_backend(display_name=None):
    """Best-effort X11/XTest backend; None when no X display is
    reachable (native Wayland without XWayland, headless host, missing
    python-xlib). Ops then refuse screen_unavailable naming it — never
    a silent no-op."""
    try:
        return X11InputBackend(display_name)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# XI2 raw-input disarm listener (X11 sessions — best-effort)
# ---------------------------------------------------------------------------


def xi2_disarm_listener(on_physical_input, display_name=None):
    """Daemon thread listening for XI2 RAW key/button/motion events on
    the root window and calling on_physical_input() on the FIRST one.
    Raw events come from hardware slaves only — XTest-injected events
    produce none — so ANY physical input disarms the drive session
    while injected input never trips it. Returns the Thread, or None
    when XI2 is unavailable (non-X11 session / old server / no
    python-xlib): the banner click + the caps remain the breakout,
    stated in agent.md, not hidden."""
    try:
        from Xlib import display as _xdisplay
        from Xlib.ext import xinput
        d = _xdisplay.Display(display_name)
        root = d.screen().root
        mask = (xinput.RawKeyPressMask | xinput.RawButtonPressMask
                | xinput.RawMotionMask)
        root.select_events([(xinput.AllMasterDevices, mask)])
    except Exception:
        return None

    def _run():
        # PERSISTENT listener: the old one-shot read exited after the FIRST
        # physical input and was never restarted, so later drive sessions
        # silently lost the physical-input disarm. Keep reading for the
        # life of the process; reconnect on a dropped X connection.
        nonlocal d
        while True:
            try:
                d.next_event()
                on_physical_input()
            except Exception:
                try:
                    d.close()
                except Exception:
                    pass
                time.sleep(1.0)
                try:
                    d = _xdisplay.Display(display_name)
                    d.screen().root.select_events(
                        [(xinput.AllMasterDevices, mask)])
                except Exception:
                    return

    t = threading.Thread(target=_run, daemon=True,
                         name="llmac-xi2-disarm")
    t.start()
    return t


# ---------------------------------------------------------------------------
# Headless capture service (v2.9.0) — vision WITHOUT the GUI
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# v2.9.3 (H5): the Spectacle subprocess, OFF the GUI thread. Qt-free and
# unit-testable: the GUI service runs this on the calling (server) thread
# and hops only the fast crop/encode to the GUI main thread, so a 60 s
# capture can no longer starve the banner/approval ring (or be discarded
# by a shorter bridge timeout). The headless service shares it.
# ---------------------------------------------------------------------------

def spectacle_png(timeout: float = 60.0) -> str:
    """Merged full-desktop PNG via `spectacle -b -n -f -o <tmp>`. Returns
    the tmp path (the caller owns cleanup). Named refusals: rc != 0 or an
    empty file -> screen_capture_unsupported (403); timeout -> shot_timeout
    (504). The tmp file is removed on every failure path."""
    import subprocess
    import tempfile
    fd, tmp = tempfile.mkstemp(suffix=".png", prefix="llmac-shot-")
    os.close(fd)
    try:
        try:
            cp = subprocess.run(["spectacle", "-b", "-n", "-f", "-o", tmp],
                                capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise ScreenError(
                "shot_timeout",
                f"Spectacle did not finish within {timeout:g}s — the "
                "desktop may be locked or the compositor busy; retry.",
                status=504) from None
        if cp.returncode != 0 or not os.path.getsize(tmp):
            raise ScreenError(
                "screen_capture_unsupported",
                f"Spectacle failed (rc={cp.returncode}): "
                f"{cp.stderr.decode('utf-8', 'replace')[:200]}",
                status=403)
        return tmp
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def parse_xrandr(text: str) -> list:
    """Parse `xrandr --query` connected-output lines into screen dicts
    (global logical coords, scale 1.0). Pure + unit-tested."""
    import re
    out = []
    pat = re.compile(
        r"^(\S+)\s+connected\s+(primary\s+)?(\d+)x(\d+)\+(-?\d+)\+(-?\d+)")
    for line in text.splitlines():
        m = pat.match(line)
        if not m:
            continue
        name, primary, w, h, x, y = m.groups()
        out.append({"index": len(out), "name": name,
                    "x": int(x), "y": int(y),
                    "width": int(w), "height": int(h),
                    "primary": bool(primary), "scale": 1.0,
                    "available": True})
    return out


class HeadlessScreenService(ScreenService):
    """ScreenService with no Qt. mode='x11' (python-xlib GetImage) or
    'wayland-kde' (spectacle CLI). list_screens via xrandr / kscreen-doctor."""

    name = "headless"

    def __init__(self, mode: str, display_name=None):
        self.mode = mode
        self._display_name = display_name
        self._all_screens = None

    def _screens_x11(self):
        import subprocess
        try:
            cp = subprocess.run(["xrandr", "--query"],
                                capture_output=True, timeout=10)
            screens = parse_xrandr(cp.stdout.decode("utf-8", "replace"))
            if screens:
                return screens
        except Exception:
            pass
        try:
            from Xlib import display as _xd
            d = _xd.Display(self._display_name)
            g = d.screen().root.get_geometry()
            d.close()
            return [{"index": 0, "name": "root", "x": 0, "y": 0,
                     "width": g.width, "height": g.height,
                     "primary": True, "scale": 1.0, "available": True}]
        except Exception as e:
            raise ScreenError("screen_unavailable",
                              f"X11 screen enumeration failed: {e}",
                              status=403) from None

    def _screens_wayland_kde(self):
        import subprocess
        try:
            cp = subprocess.run(["kscreen-doctor", "-o"],
                                capture_output=True, timeout=10)
            text = cp.stdout.decode("utf-8", "replace")
        except Exception as e:
            raise ScreenError("screen_unavailable",
                              f"kscreen-doctor unavailable: {e}",
                              status=403) from None
        import re
        out = []
        for b in re.split(r"(?im)^Output:", text)[1:]:
            gm = re.search(r"Geometry:\s*(-?\d+),(-?\d+)\s+(\d+)x(\d+)", b)
            if not gm:
                continue
            x, y, w, h = map(int, gm.groups())
            sm = re.search(r"Scale:\s*([\d.]+)", b)
            nm = re.search(r"^\s*\d+\s+(\S+)", b)
            out.append({"index": len(out),
                        "name": nm.group(1) if nm else f"out{len(out)}",
                        "x": x, "y": y, "width": w, "height": h,
                        "primary": bool(re.search(r"Primary:\s*yes", b, re.I)),
                        "scale": float(sm.group(1)) if sm else 1.0,
                        "available": True})
        if not out:
            raise ScreenError("screen_unavailable",
                              "could not parse kscreen-doctor outputs on "
                              "this KDE version; use the GUI host for "
                              "capture.", status=403)
        return out

    def list_screens(self) -> list:
        if self.mode == "x11":
            self._all_screens = self._screens_x11()
        elif self.mode == "wayland-kde":
            self._all_screens = self._screens_wayland_kde()
        else:
            raise ScreenError("screen_capture_unsupported",
                              f"headless mode {self.mode!r} has no capture "
                              f"path.", status=403)
        return [dict(s) for s in self._all_screens]

    def _full_image(self):
        from PIL import Image
        if self.mode == "x11":
            from Xlib import X, display as _xd
            d = _xd.Display(self._display_name)
            try:
                root = d.screen().root
                g = root.get_geometry()
                raw = root.get_image(0, 0, g.width, g.height,
                                     X.ZPixmap, 0xffffffff)
                mode = "BGRX" if g.depth == 24 else "BGRA"
                return Image.frombytes("RGB", (g.width, g.height),
                                       raw.data, "raw", mode)
            finally:
                d.close()
        # v2.9.3 (H5): shared with the GUI path — one Spectacle
        # invocation, one set of named refusals (incl. shot_timeout 504).
        tmp = spectacle_png()
        try:
            return Image.open(tmp).convert("RGB")
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    def capture(self, targets, fmt, quality, max_width, out_dir, when=None):
        try:
            from PIL import Image
        except ImportError:
            raise ScreenError("observe_deps_missing",
                              "headless capture needs Pillow (pip install "
                              "Pillow).", status=403) from None
        if self._all_screens is None:
            self.list_screens()
        full = self._full_image()
        ox = min(s["x"] for s in self._all_screens)
        oy = min(s["y"] for s in self._all_screens)
        os.makedirs(out_dir, exist_ok=True)
        when = when or datetime.now()
        import io
        import hashlib

        def encode(img):
            buf = io.BytesIO()
            if fmt == "jpg":
                img.save(buf, format="JPEG", quality=int(quality))
            else:
                img.save(buf, format="PNG")
            return buf.getvalue()

        def scaled(img):
            if max_width and img.width > int(max_width):
                h = max(1, round(img.height * int(max_width) / img.width))
                return img.resize((int(max_width), h))
            return img

        files = []
        for t in targets:
            x, y, w, h = crop_rect(t, origin=(ox, oy))
            x = max(0, x); y = max(0, y)
            w = max(1, min(w, full.width - x))
            h = max(1, min(h, full.height - y))
            img = scaled(full.crop((x, y, x + w, y + h)))
            data = encode(img)
            path = unique_path(os.path.join(out_dir,
                               shot_filename(t["index"], when, fmt)))
            with open(path, "wb") as f:
                f.write(data)
            files.append({"path": path, "screen": t["index"],
                          "geometry": [t["x"], t["y"], t["width"], t["height"]],
                          "format": fmt, "width": img.width,
                          "height": img.height, "bytes": len(data),
                          "sha256": hashlib.sha256(data).hexdigest()})
        if len(targets) > 1:
            m = scaled(full)
            data = encode(m)
            path = unique_path(os.path.join(out_dir,
                               shot_filename("all", when, fmt)))
            with open(path, "wb") as f:
                f.write(data)
            files.append({"path": path, "screen": "all",
                          "geometry": [0, 0, m.width, m.height],
                          "format": fmt, "width": m.width,
                          "height": m.height, "bytes": len(data),
                          "sha256": hashlib.sha256(data).hexdigest()})
        return files


def make_screen_service(display_name=None):
    """Best-effort HEADLESS capture service; None when no path is
    reachable. The GUI host installs QtScreenService instead. X11 needs
    python-xlib; KDE Wayland needs the spectacle CLI; others refuse."""
    import shutil
    wayland = os.environ.get("WAYLAND_DISPLAY")
    desktop = (os.environ.get("XDG_CURRENT_DESKTOP", "") + " "
               + os.environ.get("XDG_SESSION_DESKTOP", "")).lower()
    if wayland and "kde" in desktop and shutil.which("spectacle"):
        return HeadlessScreenService("wayland-kde", display_name)
    if os.environ.get("DISPLAY") or display_name:
        try:
            import Xlib  # noqa: F401
            return HeadlessScreenService("x11", display_name)
        except Exception:
            return None
    return None
