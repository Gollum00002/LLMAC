#!/usr/bin/env python3
"""Re-apply the v2.9.1 review-queue fixes to a pristine v2.9.0-wip tree.
Run from the LLMAC project root:  python3 tools/apply_review_fixes.py
Each edit asserts exactly one match (fails loudly if the tree drifted).
"""
import os
def rd(p): return open(p, encoding="utf-8").read()
def wr(p, s): open(p, "w", encoding="utf-8").write(s)
def patch(p, o, n):
    s = rd(p); assert s.count(o) == 1, f"{p}: {s.count(o)} matches"; wr(p, s.replace(o, n))
def apply_all():
    patch("core/api.py","""    def _prune_failures(self, ip: str) -> None:
        now = time.monotonic()
        stamps = [t for t in self._failures.get(ip, []) if now - t < _AUTH_WINDOW]
        if stamps:
            self._failures[ip] = stamps
        else:
            self._failures.pop(ip, None)""","""    def _prune_failures(self, ip: str | None = None) -> None:
        # L13: prune EXPIRED entries for EVERY IP, not just the requester.
        now = time.monotonic()
        for k in list(self._failures):
            stamps = [t for t in self._failures[k] if now - t < _AUTH_WINDOW]
            if stamps:
                self._failures[k] = stamps
            else:
                self._failures.pop(k, None)""")
    patch("core/api.py","""    if _policy_gates_write(ctx):
        maybe_gate(ctx, agent, "edit", f"edit {path}",
                   f"{len(ops)} op(s)", path=path)

    new_text, changes, diff = apply_edits_atomic(text, ops)""","""    if _policy_gates_write(ctx):
        maybe_gate(ctx, agent, "edit", f"edit {path}",
                   f"{len(ops)} op(s)", path=path)
        # M2: re-read AFTER the approval wait; refuse loudly if file moved.
        if not os.path.isfile(path):
            raise OpBlocked(409, {"error": "edit_stale_snapshot",
                "message": "The file was removed while the edit waited for "
                           "approval. Re-read and re-issue the edit.",
                "current_version": "0-0"})
        fresh_version = file_version(path)
        with open(path, "r", encoding="utf-8") as f:
            fresh_text = f.read()
        if fresh_text != text or (expected and fresh_version != expected):
            raise OpBlocked(409, {"error": "edit_stale_snapshot",
                "message": "The file changed while the edit waited for "
                           "approval. Re-read it and re-issue the edit "
                           "against the new content.",
                "current_version": fresh_version})
        text = fresh_text

    new_text, changes, diff = apply_edits_atomic(text, ops)""")
    patch("core/api.py","""                   f"{len(data)}B {path}", str(p.get("note", "")), path=path)

    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)""","""                   f"{len(data)}B {path}", str(p.get("note", "")), path=path)
        # M2: re-check the version token AFTER the approval wait too.
        if expected:
            current = file_version(path) if os.path.exists(path) else "0-0"
            if current != expected:
                raise OpBlocked(409, {"error": "version_conflict",
                    "message": "File changed while the write waited for "
                               "approval. Re-read and retry with the new "
                               "version token.",
                    "current_version": current})

    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)""")
    patch("core/api.py","        self.share_queue: list = []","""        self.share_queue: list = []
        # M5: serialize sandbox rebuilds (read-copy-update race).
        self.roots_lock = threading.Lock()""")
    patch("core/api.py","""    ctx.sandbox = Sandbox(list(ctx.sandbox.roots) + [real],
                          protected=ctx.sandbox.protected)
    scope = agent.get("roots")""","""    with ctx.roots_lock:
        if real not in ctx.sandbox.roots:
            ctx.sandbox = Sandbox(list(ctx.sandbox.roots) + [real],
                                  protected=ctx.sandbox.protected)
    scope = agent.get("roots")""")
    patch("core/api.py","""    events = ctx.events.wait(since, wait)
    return {
        "events": events,
        "last_seq": ctx.events.latest_seq(),
    }""","""    # M1: per-agent visibility; untagged host events stay global.
    events = ctx.events.wait(since, wait, viewer=agent["name"])
    last = max((e["seq"] for e in events), default=since)
    return {
        "events": events,
        "last_seq": last,
    }""")
    patch("core/api.py","    MAX_SEARCH_RESULTS, OP_RING_CAP, OVERVIEW_BUDGET_DEFAULT,","    MAX_SEARCH_RESULTS, SEARCH_TIME_BUDGET_S, OP_RING_CAP, OVERVIEW_BUDGET_DEFAULT,")
    patch("core/api.py","""        if query:
            res = searchmod.content_search(
                base, query, regex=regex, glob=name_pattern or None,
                max_results=max_results, context=context,
                include_hidden=include_hidden,
                protected=ctx.sandbox.protected)""","""        if query:
            if regex:
                res = searchmod.content_search_budgeted(
                    base, query, glob=name_pattern or None,
                    max_results=max_results, context=context,
                    include_hidden=include_hidden,
                    protected=ctx.sandbox.protected,
                    time_budget_s=SEARCH_TIME_BUDGET_S)
            else:
                res = searchmod.content_search(
                    base, query, regex=False, glob=name_pattern or None,
                    max_results=max_results, context=context,
                    include_hidden=include_hidden,
                    protected=ctx.sandbox.protected,
                    time_budget_s=SEARCH_TIME_BUDGET_S)""")
    patch("core/api.py","""        if "error" in res:
            raise OpBlocked(400, res)
        results["matches"].extend(res.get("matches", []))""","""        if "error" in res:
            _st = 408 if res.get("error") == "regex_time_budget_exceeded" else 400
            raise OpBlocked(_st, res)
        results["matches"].extend(res.get("matches", []))
        if res.get("time_budget_exceeded"):
            results["time_budget_exceeded"] = True""")
    patch("core/constants.py","MAX_SEARCH_FILES = 3000                   # files walked per search","""MAX_SEARCH_FILES = 3000                   # files walked per search
# M7: wall-clock budget for a regex content scan (killable child interpreter).
SEARCH_TIME_BUDGET_S = 10.0""")
    patch("core/constants.py",'LLMAC_VERSION = "2.9.0"','LLMAC_VERSION = "2.9.1"')
    patch("core/events.py","""    def wait(self, since: int, timeout: float = 25.0) -> list:
        \"\"\"Return events with seq > since, waiting up to `timeout` seconds.\"\"\"
        import time as _time
        deadline = _time.monotonic() + max(0.0, min(timeout, 120.0))
        with self._cond:
            while True:
                events = [e for e in self._events if e["seq"] > since]
                if events:
                    return events
                remaining = deadline - _time.monotonic()
                if remaining <= 0:
                    return []
                self._cond.wait(remaining)""","""    def wait(self, since: int, timeout: float = 25.0,
             viewer: str | None = None) -> list:
        \"\"\"Return events with seq > since, waiting up to `timeout` seconds.

        M1: events tagged with a DIFFERENT agent (data["agent"]) are invisible
        to `viewer`; untagged host events stay global. viewer=None (the GUI)
        sees everything. Invisible events do not end the wait early.
        \"\"\"
        import time as _time
        deadline = _time.monotonic() + max(0.0, min(timeout, 120.0))

        def _visible(e):
            if viewer is None:
                return True
            owner = (e.get("data") or {}).get("agent")
            return owner in (None, "", viewer)

        with self._cond:
            while True:
                events = [e for e in self._events
                          if e["seq"] > since and _visible(e)]
                if events:
                    return events
                remaining = deadline - _time.monotonic()
                if remaining <= 0:
                    return []
                self._cond.wait(remaining)""")
    patch("core/state.py","""            if os.path.exists(self.state_path):
                try:
                    os.replace(self.state_path, self.backup_path)
                except OSError:
                    pass""","""            if os.path.exists(self.state_path):
                # L11: only rotate into .bak when the current file is valid
                # JSON; quarantine corrupt bytes so they cannot clobber the
                # last GOOD backup.
                current_ok = False
                try:
                    with open(self.state_path, "r", encoding="utf-8") as f:
                        json.load(f)
                    current_ok = True
                except (OSError, json.JSONDecodeError, UnicodeDecodeError):
                    current_ok = False
                try:
                    if current_ok:
                        os.replace(self.state_path, self.backup_path)
                    else:
                        stamp = datetime.now(timezone.utc).strftime(
                            "%Y%m%dT%H%M%S%f")
                        os.replace(self.state_path,
                                   self.state_path + f".corrupt-{stamp}")
                except OSError:
                    pass""")
    patch("core/sessions.py","""def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")""","""def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _synchronized(fn):
    # M6: guard every AgentSession mutation/read with its own reentrant lock.
    def wrapper(self, *a, **k):
        with self._lock:
            return fn(self, *a, **k)
    return wrapper""")
    patch("core/sessions.py","""    def __init__(self, agent: str):
        self.agent = agent
        self.started_at = _now()""","""    def __init__(self, agent: str):
        self.agent = agent
        # M6: per-session lock (the registry lock only guards the map).
        self._lock = threading.RLock()
        self.started_at = _now()""")
    for sig in ["    def record(self, op: str, detail: str = \"\", path: str = \"\",",
"    def record_exec(self, command: str, rc, truncated: bool = False) -> None:",
"    def add_note(self, text: str) -> None:","    def unseen_notes(self) -> int:",
"    def mark_notes_seen(self) -> None:","    def add_inbox(self, text: str) -> dict:",
"    def read_inbox(self, mark: bool = True) -> dict:","    def unread_count(self) -> int:",
"    def digest(self, all_notes: bool = False) -> dict:"]:
        patch("core/sessions.py", sig, "    @_synchronized\n"+sig)
    patch("core/sessions.py","""        s = self.get(agent)
        items = ([{"kind": "note", **n} for n in s.notes]
                 + [{"kind": "message", **m} for m in s.inbox])
        items.sort(key=lambda x: (x["ts"], x.get("seq", 0)))
        return items[-limit:]""","""        s = self.get(agent)
        with s._lock:
            items = ([{"kind": "note", **n} for n in s.notes]
                     + [{"kind": "message", **m} for m in s.inbox])
            items.sort(key=lambda x: (x["ts"], x.get("seq", 0)))
            return items[-limit:]""")
    patch("gui.py","""        banner = getattr(self, "_drive_banner", None)
        if banner is not None and banner.isVisible():
            if threading.current_thread() is threading.main_thread():
                banner.hide()
            else:
                try:
                    self._mt_caller.call(banner.hide)
                except Exception:
                    pass""","""        # L12: isVisible()/hide() are GUI-thread-only; marshal the whole
        # banner update to the main thread (inline when already there).
        def _hide_banner():
            banner = getattr(self, "_drive_banner", None)
            if banner is not None and banner.isVisible():
                banner.hide()
        try:
            self._mt_caller.call(_hide_banner)
        except Exception:
            pass""")
    patch("gui.py","""        if self.ctx is not None:
            n = self.ctx.procs.stop_all()
            if n:
                self._log(f"Stopped {n} background process(es).")
        # v2.8.3: bounded stop — never freeze the GUI thread on shutdown().""","""        if self.ctx is not None:
            n = self.ctx.procs.stop_all()
            if n:
                self._log(f"Stopped {n} background process(es).")
            # M13: drive state dies with the server (ctx reused across
            # stop/start, so sessions/grants would otherwise auto-resume).
            closed = self.ctx.screen_drive.close_all()
            self.ctx.screen_session_grants.pop("screen_input", None)
            if closed:
                self._log(f"Closed {closed} drive session(s) on server "
                          f"stop.", "WARN")
            banner = getattr(self, "_drive_banner", None)
            if banner is not None and banner.isVisible():
                banner.hide()
        # v2.8.3: bounded stop — never freeze the GUI thread on shutdown().""")
    patch("gui.py","""    def _on_screen_input_toggled(self, on: bool) -> None:
        self._save_screen_setting("screen_input_enabled", bool(on))
        self.screen_input_warn.setVisible(bool(on))
        # re-enabling input re-arms a previous human disarm
        if self.ctx is not None:
            self.ctx.input_disarmed = False
        if on:""","""    def _on_screen_input_toggled(self, on: bool) -> None:
        self._save_screen_setting("screen_input_enabled", bool(on))
        self.screen_input_warn.setVisible(bool(on))
        if self.ctx is not None:
            # re-enabling input re-arms a previous human disarm
            self.ctx.input_disarmed = False
            if not on:
                # M13: OFF kills every live drive session + revokes the
                # until-restart input grant (no silent resume on re-enable).
                closed = self.ctx.screen_drive.close_all()
                self.ctx.screen_session_grants.pop("screen_input", None)
                banner = getattr(self, "_drive_banner", None)
                if banner is not None and banner.isVisible():
                    banner.hide()
                if closed:
                    self._log(f"Input disabled — closed {closed} drive "
                              f"session(s) and revoked the input grant.",
                              "WARN")
        if on:""")
    patch("llmac.py",'    VERSION = "2.9.0"   # standalone release-file fallback — keep in sync','    VERSION = "2.9.1"   # standalone release-file fallback — keep in sync')
    patch("llmac.py","""        if resp.get("more") and resp.get("next_offset"):
            print(f"[hit cap reached — more may exist; continue with "
                  f"--find-{fd.get('kind')} '{fd.get('pattern_hex', '')}' "
                  f"--offset {resp['next_offset']}]", file=sys.stderr)""","""        if resp.get("more") and resp.get("next_offset"):
            # M16: continue with --find-hex on the SAME byte pattern.
            print(f"[hit cap reached — more may exist; continue with "
                  f"--find-hex '{fd.get('pattern_hex', '')}' "
                  f"--offset {resp['next_offset']}]", file=sys.stderr)""")
    patch("llmac.py","""        if args.max_width is not None:
            return _err("observe_max_width_unsupported: observe refuses "
                        "max_width — OCR truth needs full resolution", 2)
        payload = _screen_target_payload(args)""","""        if args.max_width is not None:
            return _err("observe_max_width_unsupported: observe refuses "
                        "max_width — OCR truth needs full resolution", 2)
        if args.format is not None:
            return _err("observe_format_unsupported: observe returns OCR "
                        "text, not an image — --format belongs to 'screen "
                        "shot'", 2)
        if getattr(args, "max_words", None) is not None and args.max_words < 1:
            return _err("observe_max_words_invalid: --max-words must be >= 1",
                        2)
        if getattr(args, "min_conf", None) is not None and not (
                0.0 <= args.min_conf <= 100.0):
            return _err("observe_min_conf_invalid: --min-conf must be 0-100",
                        2)
        payload = _screen_target_payload(args)""")
    patch("llmac.py","""        if args.action:
            return _err("action_needs_mouse: --action belongs to "
                        "'input mouse'", 2)
        payload = {"text": args.text}""","""        if args.action:
            return _err("action_needs_mouse: --action belongs to "
                        "'input mouse'", 2)
        if args.modifiers:
            return _err("modifiers_need_key: --modifiers belongs to 'input "
                        "key' (text is typed literally; use 'input key "
                        "--keysym ... --modifiers ...' for chords)", 2)
        if args.keysym:
            return _err("keysym_needs_key: --keysym belongs to 'input key'",
                        2)
        payload = {"text": args.text}""")
    patch("llmac.py","""    if resp.get("binary"):
        data = base64.b64decode(resp["content_b64"])
        out = args.to if args.to else None
        if out:
            os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)""","""    if resp.get("binary"):
        data = base64.b64decode(resp["content_b64"])
        out = args.to if args.to else None
        if out == "-":          # explicit '-' = stdout (W6 for binary too)
            out = None
        if out:
            os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)""")
    patch("llmac.py","""            to = getattr(args, "to", None)
            if to:
                with open(to, "wb") as fh:
                    fh.write(data)
                print(f"--- inline image {resp.get('image_width')}"
                      f"x{resp.get('image_height')} ({len(data)} B) "
                      f"written to {to}")
            else:""","""            to = getattr(args, "to", None)
            if to and to != "-":
                os.makedirs(os.path.dirname(os.path.abspath(to)),
                            exist_ok=True)
                with open(to, "wb") as fh:
                    fh.write(data)
                print(f"--- inline image {resp.get('image_width')}"
                      f"x{resp.get('image_height')} ({len(data)} B) "
                      f"written to {to}")
            elif to == "-":
                try:
                    sys.stdout.buffer.write(data)
                except BrokenPipeError:
                    pass
            else:""")
    patch("llmac.py","""def cmd_download(args) -> int:
    \"\"\"Download a remote file to a local path (binary-safe).\"\"\"
    args.to = args.to or "-"
    return cmd_read(args)""","""def cmd_download(args) -> int:
    \"\"\"Download a remote file to a local path (binary-safe).

    M14: a download is a TRANSFER, not a read. It pages past the host's
    per-call cap (MAX_READ_BYTES) until the whole file lands, and '-'
    streams raw bytes to stdout instead of creating a file named '-'.
    --offset/--limit request a partial slice; --lines keeps line rendering.
    \"\"\"
    args.to = args.to or "-"
    if getattr(args, "lines", None):
        return cmd_read(args)
    c = _client_from_args(args)
    to = args.to
    offset = int(getattr(args, "offset", None) or 0)
    limit = getattr(args, "limit", None)
    limit = int(limit) if limit is not None else None
    chunk_size = 4 * 1024 * 1024
    fh = None
    wrote = 0
    version = None
    size = None
    try:
        if to != "-":
            os.makedirs(os.path.dirname(os.path.abspath(to)), exist_ok=True)
            fh = open(to, "wb")
        while True:
            want = chunk_size
            if limit is not None:
                remaining = limit - wrote
                if remaining <= 0:
                    break
                want = min(want, remaining)
            payload = {"path": args.path, "raw": True,
                       "offset": offset, "max_bytes": want}
            resp, status = c.post("/read", payload)
            if status == 0:
                return _err(resp.get("message", "connection failed"), 3)
            if "error" in resp:
                return _err_from_resp(resp)
            if resp.get("content_b64") is not None:
                chunk = base64.b64decode(resp["content_b64"])
            else:
                chunk = (resp.get("content") or "").encode("utf-8")
            if version is None:
                version = resp.get("version")
                size = resp.get("size")
            elif resp.get("version") != version:
                return _err("download_file_changed: the file changed on the "
                            "host mid-transfer; the partial output is not a "
                            "consistent snapshot — re-run the download", 3)
            if chunk:
                if fh is not None:
                    fh.write(chunk)
                else:
                    sys.stdout.buffer.write(chunk)
                wrote += len(chunk)
            if resp.get("truncated") and resp.get("next_offset"):
                offset = resp["next_offset"]
                continue
            break
    finally:
        if fh is not None:
            fh.close()
    if to != "-":
        print(f"wrote {wrote} B -> {to}"
              + (f" (of {size} B)" if size is not None and wrote != size
                 else ""))
    return 0""")
    patch("core/search.py","""import fnmatch
import os
import re""","""import fnmatch
import os
import re
import time""")
    patch("core/search.py","""                   context: int = 0, include_hidden: bool = False,
                   protected: list = ()) -> dict:
    \"\"\"grep-like search. Returns {matches, files_scanned, truncated}.\"\"\"""","""                   context: int = 0, include_hidden: bool = False,
                   protected: list = (), time_budget_s: float = None) -> dict:
    \"\"\"grep-like search. Returns {matches, files_scanned, truncated}.

    M7: time_budget_s bounds the scan wall-clock (checked per file/line);
    on expiry it returns partial hits with time_budget_exceeded=True.
    \"\"\"""")
    patch("core/search.py","""    if not query:
        return {"error": "missing query"}

    for dir_path, _dirs, files, over in _walk(root, include_hidden,
                                             protected=protected):
        if over:
            truncated = True
            break
        for name in files:""","""    if not query:
        return {"error": "missing query"}
    deadline = (time.monotonic() + time_budget_s) if time_budget_s else None

    def _budget_hit():
        return {"matches": matches, "files_scanned": files_scanned,
                "truncated": True, "time_budget_exceeded": True,
                "hint": f"Search stopped at its {time_budget_s:g}s time "
                        f"budget; narrow the path or simplify the pattern."}

    for dir_path, _dirs, files, over in _walk(root, include_hidden,
                                             protected=protected):
        if deadline and time.monotonic() > deadline:
            return _budget_hit()
        if over:
            truncated = True
            break
        for name in files:""")
    patch("core/search.py","""            files_scanned += 1
            for i, line in enumerate(lines, start=1):
                hit = (rx.search(line) if regex else (query in line))""","""            files_scanned += 1
            for i, line in enumerate(lines, start=1):
                if deadline and time.monotonic() > deadline:
                    return _budget_hit()
                hit = (rx.search(line) if regex else (query in line))""")
    wr("core/search.py", rd("core/search.py") + '\n\ndef content_search_budgeted(root: str, query: str, glob=None,\n                            max_results: int = 50, context: int = 0,\n                            include_hidden: bool = False, protected=(),\n                            time_budget_s: float = 10.0) -> dict:\n    """M7: REGEX content scan under a hard, KILLABLE time budget.\n\n    Python\'s re cannot be interrupted mid-match, so a catastrophic pattern\n    on one long line can hang a request thread forever. The scan runs in a\n    short-lived child interpreter that we kill on timeout; the in-process\n    deadline bounds the cooperative case. Falls back to an in-process\n    deadline-bounded scan if the child cannot be started.\n    """\n    import json as _json\n    import subprocess\n    import sys\n    pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))\n    child = (\n        "import sys,json\\n"\n        "sys.path.insert(0, sys.argv[1])\\n"\n        "from core.search import content_search\\n"\n        "a=json.load(sys.stdin)\\n"\n        "r=content_search(a[\'root\'],a[\'query\'],regex=True,glob=a.get(\'glob\'),"\n        "max_results=a[\'max_results\'],context=a[\'context\'],"\n        "include_hidden=a[\'include_hidden\'],protected=a[\'protected\'],"\n        "time_budget_s=a[\'time_budget_s\'])\\n"\n        "sys.stdout.write(json.dumps(r))\\n"\n    )\n    args = {"root": root, "query": query, "glob": glob,\n            "max_results": max_results, "context": context,\n            "include_hidden": include_hidden, "protected": list(protected),\n            "time_budget_s": time_budget_s}\n    try:\n        proc = subprocess.run([sys.executable, "-c", child, pkg_parent],\n                              input=_json.dumps(args).encode(),\n                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,\n                              timeout=max(1.0, time_budget_s) + 3.0)\n    except subprocess.TimeoutExpired:\n        return {"error": "regex_time_budget_exceeded",\n                "message": f"The regex scan exceeded its {time_budget_s:g}s "\n                           f"time budget and was stopped. Simplify the "\n                           f"pattern (avoid nested quantifiers like (a+)+) "\n                           f"or narrow the path.",\n                "time_budget_exceeded": True}\n    except OSError:\n        proc = None\n    if proc is not None and proc.returncode == 0:\n        try:\n            return _json.loads(proc.stdout.decode() or "{}")\n        except ValueError:\n            pass\n    return content_search(root, query, regex=True, glob=glob,\n                          max_results=max_results, context=context,\n                          include_hidden=include_hidden, protected=protected,\n                          time_budget_s=time_budget_s)\n')


if __name__ == "__main__":
    apply_all()
    print("v2.9.1 review fixes applied.")
