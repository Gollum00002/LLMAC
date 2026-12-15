"""v2.9.3 (8.2): act-with-next-frame — the observe -> act -> verify loop in
ONE round trip, with a staleness guard mirroring expected_version.

A `then` capture after an input op registers a FRAME: the returned image's
pixel space plus everything needed to map a point in it back to the global
logical space input ops target (k = phys_w / image_w; g = origin + px*k /
scale). The next input op can carry:

  * frame: <id>           — coordinates are FRAME PIXELS of that image
  * expected_frame: <id>  — refuse 409 frame_stale unless it is still the
                            LATEST frame for this agent (the screen moved
                            under you -> re-capture, do not click blind)
  * then: shot | observe  — capture the next frame in the same response

Consent stays honest: `then` never prompts (a prompt AFTER the injection
would be consent theater), so it is FAIL-CLOSED — the matching capture
class must be enabled AND pre-approved ('always', or a live until-restart
session grant), else a loud 403 naming the Full auto (drive) preset. The
refusal says plainly that the input itself already ran.

Memory-only: frames die with the process, like the grants they ride on.
The api-facing helpers import core.api lazily (api imports this module at
load time — the cycle is broken by deferring the reverse edge to call time).
"""
from __future__ import annotations

import threading
import time

from . import screen as screen_channel
from .screen import ScreenError

FRAME_CAP = 8


class FrameRegistry:
    """Per-agent ring of the last FRAME_CAP frames. Thread-safe: request
    threads add/read; the GUI never touches it."""

    def __init__(self, cap: int = FRAME_CAP):
        self._cap = max(1, int(cap))
        self._lock = threading.Lock()
        self._by_agent: dict = {}
        self._seq = 0

    def add(self, agent: str, frame: dict) -> str:
        with self._lock:
            self._seq += 1
            fid = f"f{self._seq}"
            rec = dict(frame)
            rec["id"] = fid
            rec.setdefault("ts", time.time())
            ring = self._by_agent.setdefault(agent, [])
            ring.append(rec)
            del ring[:-self._cap]
            return fid

    def latest(self, agent: str):
        with self._lock:
            ring = self._by_agent.get(agent) or []
            return dict(ring[-1]) if ring else None

    def get(self, agent: str, fid: str):
        with self._lock:
            for rec in reversed(self._by_agent.get(agent) or []):
                if rec["id"] == fid:
                    return dict(rec)
        return None


_COORD_FIELDS = ("x", "y", "from_x", "from_y", "to_x", "to_y")


def check_expected_frame(ctx, agent: dict, p: dict) -> None:
    """409 frame_stale unless expected_frame is the agent's LATEST frame
    (the expected_version pattern: acting on a stale view is a conflict,
    not a permission error). No frame ever captured -> stale too. Runs
    BEFORE injection, so a stale frame never moves the mouse."""
    expected = p.get("expected_frame")
    if not expected:
        return
    from .api import OpBlocked
    latest = ctx.screen_frames.latest(agent["name"])
    current = latest["id"] if latest else None
    if expected != current:
        raise OpBlocked(409, {
            "error": "frame_stale",
            "message": "The screen changed since the frame you targeted "
                       "(or no frame is registered yet). Re-capture with "
                       "'then' and retry with the new frame id.",
            "current_frame": current,
        })


def map_frame_coords(ctx, agent: dict, p: dict) -> None:
    """frame: <id> — translate every numeric coordinate field from FRAME
    PIXELS to the global logical space the backends speak:
    k = phys_w / image_w; g = origin + px * k / scale. Non-numeric values
    pass through untouched so the per-action contract refuses them with
    its own loud error. Scroll deltas (dx/dy) are logical units, not
    pixels — deliberately untouched."""
    fid = p.get("frame")
    if not fid:
        return
    from .api import OpBlocked
    fr = ctx.screen_frames.get(agent["name"], fid)
    if fr is None:
        raise OpBlocked(404, {
            "error": "frame_unknown",
            "message": f"Unknown frame {fid!r} — it aged out of the "
                       f"{FRAME_CAP}-frame ring, belongs to another "
                       "agent, or the host restarted. Re-capture with "
                       "'then'.",
            "frame": fid,
        })
    k = float(fr["k"])
    scale = float(fr.get("scale") or 1.0)
    ox, oy = float(fr["geometry"][0]), float(fr["geometry"][1])
    for f in _COORD_FIELDS:
        v = p.get(f)
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            continue
        origin = oy if (f == "y" or f.endswith("_y")) else ox
        p[f] = round(origin + v * k / scale)


def then_frame(ctx, agent: dict, p: dict) -> dict:
    """The 'then' tail of an input op: capture the NEXT frame, register
    it, return it. Fail-closed on consent (module docstring). Single
    screen only — a frame is ONE image with ONE pixel space; target
    defaults to 'primary'. shot: full-res capture + inline downscale
    (then_max_width, default 1280) — k reflects the INLINE image the
    agent actually sees. observe: full-res OCR truth; word boxes are
    converted from global logical into the same frame-pixel space."""
    from . import api as _api
    mode = p.get("then")
    if mode not in ("shot", "observe"):
        raise _api.OpBlocked(400, {
            "error": "then_invalid",
            "message": f"then must be 'shot' or 'observe' (got {mode!r}). "
                       "NOTE: the input itself was already injected; "
                       "only the follow-up capture was refused."})
    op = "screen_shot" if mode == "shot" else "screen_observe"
    enabled_key = ("screen_shots_enabled" if mode == "shot"
                   else "screen_observe_enabled")
    if not ctx.settings.get(enabled_key, mode == "shot"):
        raise _api.OpBlocked(403, {
            "error": ("screen_shots_disabled" if mode == "shot"
                      else "screen_observe_disabled"),
            "message": f"then:{mode} needs {enabled_key} — flip it in the "
                       "GUI Security tab (Screen access). NOTE: the input "
                       "itself was already injected; only the follow-up "
                       "capture was refused."})
    mode_key = _api._SCREEN_APPROVAL_MODE_KEYS[op]
    approval = str(ctx.settings.get(mode_key, "per_shot") or "per_shot")
    granted = (approval == "always"
               or agent["name"] in (ctx.screen_session_grants.get(op) or ()))
    if not granted:
        ctx.op_log("WARN", f"THEN REFUSED ({mode}) for {agent['name']}: "
                           f"{op} not pre-approved (mode={approval!r})",
                   agent=agent)
        raise _api.OpBlocked(403, {
            "error": "then_requires_auto_approval",
            "message": f"then:{mode} captures without a fresh prompt, so "
                       f"{op} must be pre-approved: set {mode_key} to "
                       "'always' (or 'session' + one approval) — the Full "
                       "auto (drive) preset does all of it in one click. "
                       "NOTE: the input itself was already injected; only "
                       "the follow-up capture was refused."})
    tp = {"target": p.get("target") if p.get("target") is not None
          else "primary"}
    screens, targets = _api._shot_targets(ctx, tp)
    if len(targets) != 1:
        raise _api.OpBlocked(400, {
            "error": "then_single_screen",
            "message": "then frames are per-screen (one image, one pixel "
                       "space) — pass target as a screen index or "
                       "'primary', not 'all'."})
    t = targets[0]
    out_dir = _api._shot_dir(ctx)
    try:
        files = ctx.screen.capture(targets, "png", _api.SHOT_JPG_QUALITY,
                                   None, out_dir, None)
    except ScreenError as e:
        raise _api.OpBlocked(e.status, {"error": e.error,
                                        "message": e.message}) from None
    f = files[0]
    scale = float(t.get("scale") or 1.0)
    geom = [t["x"], t["y"], t["width"], t["height"]]
    if mode == "shot":
        mw = p.get("then_max_width", 1280)
        if (isinstance(mw, bool) or not isinstance(mw, int)
                or not (1 <= mw <= _api.MAX_SHOT_WIDTH)):
            raise _api.OpBlocked(400, {
                "error": "then_max_width_invalid",
                "message": f"then_max_width must be an integer "
                           f"1..{_api.MAX_SHOT_WIDTH}."})
        inline = _api._inline_image(f["path"], mw)
        iw, ih = inline["image_width"], inline["image_height"]
        k = round(float(f["width"]) / iw, 6)
        payload = dict(inline)
    else:
        scr = next((s for s in screens if s.get("index") == t["index"]), t)
        try:
            words, text = screen_channel.ocr_words(f["path"], scr)
        except ScreenError as e:
            raise _api.OpBlocked(e.status, {"error": e.error,
                                            "message": e.message}) from None
        iw, ih = int(f["width"]), int(f["height"])
        k = round(float(f["width"]) / iw, 6)   # 1.0 — OCR truth is full-res
        # ocr_words speaks GLOBAL logical; the frame contract is frame
        # pixels — convert back so both 'then' modes share one space.
        ox, oy = float(geom[0]), float(geom[1])
        words = [{**w,
                  "x": round((w["x"] - ox) * scale / k),
                  "y": round((w["y"] - oy) * scale / k),
                  "w": round(w["w"] * scale / k),
                  "h": round(w["h"] * scale / k)} for w in words]
        payload = {"words": words, "text": text}
    frame = {"screen": t["index"], "geometry": geom, "scale": scale,
             "phys_w": int(f["width"]), "phys_h": int(f["height"]),
             "width": iw, "height": ih, "k": k, "path": f["path"]}
    fid = ctx.screen_frames.add(agent["name"], frame)
    ctx.op_log("WARN", f"THEN {mode} frame={fid} screen={t['index']} "
                       f"{iw}x{ih} k={k} agent={agent['name']}", agent=agent)
    ctx.audit(agent=agent["name"], op=op, via="then", frame=fid,
              target=str(tp["target"]))
    ctx.sessions.record(agent["name"], op,
                        f"then:{mode} frame {fid} -> {out_dir}", kind="read")
    return {"id": fid, "screen": t["index"], "geometry": geom,
            "width": iw, "height": ih, "coord_space": "frame_pixels",
            "k": k, **payload}
