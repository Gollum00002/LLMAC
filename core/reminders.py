"""v2.9.4 — operator reminders: standing notes re-delivered through the Inbox.

Long tasks make agents drift: they forget "use web search when needed" or
"only speak English" a few hundred tool calls in. A reminder is a note the
HUMAN writes once, with a duration; every time the duration elapses the host
re-delivers it to the agent through the existing user->agent inbox, tagged
``reminder`` so both sides can tell it from an ordinary message.

Design rules (each one is pinned by tests/test_v294_reminders.py):

* HUMAN-ONLY write path. There is no HTTP route that creates, edits or
  removes a reminder: the GUI owns the AppContext and calls this module
  in-process (same trust model as the human's chat messages). An agent can
  never schedule, silence or rewrite its own reminders.
* No background thread. ``tick()`` is cheap (<= REMINDER_MAX_COUNT entries)
  and is called (a) on every authenticated API response, which is exactly
  when an agent that needs reminding is active, and (b) by the GUI's 1 s
  poll so the thread updates promptly. A reminder is therefore delivered
  *on the agent's next operation* after it falls due, never pushed.
* No pile-up. If the previous delivery of a reminder is still
  UNACKNOWLEDGED by that agent (v2.9.5: acknowledged, not merely read), a
  due reminder is coalesced (the clock restarts, nothing is added). An
  agent that is idle for three hours does not wake up to 18 copies.
* Scope is one agent or ``"*"`` (every agent session, including ones that
  first appear later). Each (reminder, agent) pair keeps its own clock.
* ``repeat=False`` means "once per agent": it fires one time for each agent
  it applies to, then stays listed as done until the human removes it.
* Persisted to ``<data_dir>/reminders.json`` (atomic replace). The data dir
  is a protected tree, unreadable through the API. Due times are wall-clock
  epoch seconds, so a reminder that fell due while the host was down fires
  once at the next tick (coalescing keeps that to one message).
"""
from __future__ import annotations

import json
import os
import threading
import time
import uuid

REMINDER_MIN_S = 10                 # floor: a 1 s reminder is a flood
REMINDER_MAX_S = 30 * 86400         # 30 days
REMINDER_MAX_COUNT = 50
REMINDER_TEXT_CAP = 3500            # + ~300-char header must fit the 4000 inbox cap
ALL_AGENTS = "*"
REMINDER_FILE = "reminders.json"
REMINDER_TAG = "reminder"


class ReminderError(ValueError):
    """Bad input to add()/update — the message is user-presentable."""


def format_interval(seconds: float) -> str:
    """90 -> '1 min 30 s'; 3600 -> '1 h'; 5400 -> '1 h 30 min'."""
    s = int(round(seconds))
    if s < 60:
        return f"{s} s"
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    d, h = divmod(h, 24)
    parts = []
    if d:
        parts.append(f"{d} d")
    if h:
        parts.append(f"{h} h")
    if m:
        parts.append(f"{m} min")
    if sec and not d and not h:
        parts.append(f"{sec} s")
    return " ".join(parts)


def render_message(rem: dict, n: int = 1) -> str:
    """The text that lands in the agent's inbox. The [REMINDER ...] header
    is in the TEXT as well as the structured tag so an older client that
    only prints text still shows it. It carries the delivery number (so
    a repeat never looks byte-identical to the last one) and the exact
    acknowledgement commands."""
    if rem.get("repeat", True):
        cadence = f"repeats every {format_interval(rem['interval_s'])}"
    else:
        cadence = "one-time"
    head = (f"[REMINDER #{n} from the operator — standing instruction, "
            f"{cadence}. NOT a new task. Acknowledge it: "
            f"`python3 llmac.py session ack` (yes, following it) or "
            f"`session ack --no --note \"why not\"`.]")
    return f"{head}\n{rem['text']}"


class ReminderRegistry:
    def __init__(self, data_dir: str | None = None, clock=time.time):
        self._lock = threading.RLock()
        self._clock = clock
        self._path = (os.path.join(data_dir, REMINDER_FILE)
                      if data_dir else None)
        self._items: list = []
        # (reminder id, agent) -> (session uid, inbox seq) of its last
        # delivery; memory only. The uid makes a `session reset` (seqs
        # restart at 1) unable to alias an old delivery.
        self._pending: dict = {}
        self._load()

    # ---- persistence ---------------------------------------------------

    def _load(self) -> None:
        if not self._path or not os.path.isfile(self._path):
            return
        try:
            with open(self._path, "r", encoding="utf-8") as f:
                data = json.load(f)
            items = data.get("reminders", []) if isinstance(data, dict) else []
            clean = [self._sanitize(i) for i in items if isinstance(i, dict)]
            self._items = [c for c in clean if c][:REMINDER_MAX_COUNT]
        except (OSError, ValueError):
            # Corrupt file: keep it for inspection, start empty.
            try:
                os.replace(self._path, self._path + ".bad")
            except OSError:
                pass
            self._items = []

    @staticmethod
    def _sanitize(i: dict):
        try:
            text = str(i["text"]).strip()
            interval = float(i["interval_s"])
        except (KeyError, TypeError, ValueError):
            return None
        if not text or not (REMINDER_MIN_S <= interval <= REMINDER_MAX_S):
            return None
        due = i.get("due") if isinstance(i.get("due"), dict) else {}
        done = i.get("done_agents")
        return {
            "id": str(i.get("id") or uuid.uuid4().hex[:8]),
            "text": text[:REMINDER_TEXT_CAP],
            "agent": str(i.get("agent") or ALL_AGENTS),
            "interval_s": interval,
            "repeat": bool(i.get("repeat", True)),
            "enabled": bool(i.get("enabled", True)),
            "created": float(i.get("created") or 0.0),
            "due": {str(k): float(v) for k, v in due.items()
                    if isinstance(v, (int, float))},
            "done_agents": ([str(a) for a in done]
                            if isinstance(done, list) else []),
            "fired": int(i.get("fired") or 0),
            "coalesced": int(i.get("coalesced") or 0),
            "last_fired": i.get("last_fired"),
        }

    def _save(self) -> None:
        """Atomic write; failure to persist must never break delivery."""
        if not self._path:
            return
        tmp = self._path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"schema": 1, "reminders": self._items}, f,
                          ensure_ascii=False, indent=1)
            os.replace(tmp, self._path)
        except OSError:
            pass

    # ---- human-side mutation (in-process only; no HTTP route) ----------

    def add(self, text: str, interval_s: float, agent: str = ALL_AGENTS,
            repeat: bool = True) -> dict:
        text = (text or "").strip()
        if not text:
            raise ReminderError("The reminder text is empty.")
        if len(text) > REMINDER_TEXT_CAP:
            raise ReminderError(
                f"Reminder text is {len(text)} characters; the limit is "
                f"{REMINDER_TEXT_CAP}.")
        try:
            interval_s = float(interval_s)
        except (TypeError, ValueError):
            raise ReminderError("The duration is not a number.")
        if interval_s < REMINDER_MIN_S:
            raise ReminderError(
                f"Minimum duration is {REMINDER_MIN_S} seconds.")
        if interval_s > REMINDER_MAX_S:
            raise ReminderError("Maximum duration is 30 days.")
        agent = (agent or ALL_AGENTS).strip() or ALL_AGENTS
        with self._lock:
            if len(self._items) >= REMINDER_MAX_COUNT:
                raise ReminderError(
                    f"At most {REMINDER_MAX_COUNT} reminders — remove one first.")
            now = self._clock()
            rem = {
                "id": uuid.uuid4().hex[:8],
                "text": text,
                "agent": agent,
                "interval_s": interval_s,
                "repeat": bool(repeat),
                "enabled": True,
                "created": now,
                "due": ({} if agent == ALL_AGENTS
                        else {agent: now + interval_s}),
                "done_agents": [],
                "fired": 0,
                "coalesced": 0,
                "last_fired": None,
            }
            self._items.append(rem)
            self._save()
            return dict(rem)

    def remove(self, rid: str) -> bool:
        with self._lock:
            n = len(self._items)
            self._items = [r for r in self._items if r["id"] != rid]
            self._pending = {k: v for k, v in self._pending.items()
                             if k[0] != rid}
            changed = len(self._items) != n
            if changed:
                self._save()
            return changed

    def set_enabled(self, rid: str, enabled: bool) -> bool:
        """Pause / resume. Resuming restarts every clock from now, so a
        long pause does not release a burst."""
        with self._lock:
            for r in self._items:
                if r["id"] == rid:
                    r["enabled"] = bool(enabled)
                    if enabled:
                        now = self._clock()
                        r["due"] = {a: now + r["interval_s"]
                                    for a in r["due"]}
                    self._save()
                    return True
            return False

    def snapshot(self) -> list:
        """Copies, each with a computed ``status`` and ``next_in`` (s until
        the soonest clock, or None)."""
        now = self._clock()
        out = []
        with self._lock:
            for r in self._items:
                c = dict(r)
                c["due"] = dict(r["due"])
                c["done_agents"] = list(r["done_agents"])
                dues = list(r["due"].values())
                c["next_in"] = (max(0.0, min(dues) - now)
                                if dues and r["enabled"] else None)
                if not r["enabled"]:
                    c["status"] = "paused"
                elif (not r["repeat"] and r["agent"] != ALL_AGENTS
                      and r["agent"] in r["done_agents"]):
                    c["status"] = "done"
                else:
                    c["status"] = "active"
                out.append(c)
        return out

    # ---- delivery ------------------------------------------------------

    def _deliver(self, rem: dict, agent: str, sessions, events) -> bool:
        """Put one reminder into one agent's inbox, unless its previous
        delivery is still unread. True if a message was added."""
        sess = sessions.get(agent)
        key = (rem["id"], agent)
        last = self._pending.get(key)
        if (last is not None and last[0] == sess.uid
                and sess.reminder_unacked(last[1])):
            rem["coalesced"] += 1
            return False
        msg = sess.add_inbox(render_message(rem, rem["fired"] + 1),
                             tag=REMINDER_TAG, rule=rem["text"])
        self._pending[key] = (sess.uid, msg["seq"])
        rem["fired"] += 1
        rem["last_fired"] = self._clock()
        if events is not None:
            events.emit("message", {"agent": agent, "seq": msg["seq"],
                                    "text": rem["text"][:150],
                                    "tag": REMINDER_TAG})
        return True

    def tick(self, sessions, events=None) -> int:
        """Deliver everything that is due. Returns messages added."""
        added = 0
        dirty = False
        with self._lock:
            if not self._items:
                return 0
            now = self._clock()
            known = sessions.names()
            for rem in self._items:
                if not rem["enabled"]:
                    continue
                iv = rem["interval_s"]
                targets = (known if rem["agent"] == ALL_AGENTS
                           else ([rem["agent"]] if rem["agent"] in known
                                 else []))
                for agent in targets:
                    if agent in rem["done_agents"]:
                        continue
                    due = rem["due"].get(agent)
                    if due is None:             # first sight of this agent
                        rem["due"][agent] = now + iv
                        dirty = True
                        continue
                    if due > now + iv * 2:       # wall clock moved back
                        rem["due"][agent] = now + iv
                        dirty = True
                        continue
                    if now < due:
                        continue
                    if self._deliver(rem, agent, sessions, events):
                        added += 1
                    dirty = True
                    if rem["repeat"]:
                        rem["due"][agent] = now + iv
                    else:
                        rem["due"].pop(agent, None)
                        rem["done_agents"].append(agent)
            if dirty:
                self._save()
        return added

    def fire_now(self, rid: str, sessions, events=None) -> int:
        """'Send now' from the GUI: deliver to the scoped agent(s)
        immediately (same coalescing), without disturbing the clocks."""
        added = 0
        with self._lock:
            for rem in self._items:
                if rem["id"] != rid:
                    continue
                known = sessions.names()
                targets = (known if rem["agent"] == ALL_AGENTS
                           else ([rem["agent"]] if rem["agent"] in known
                                 else []))
                for agent in targets:
                    if self._deliver(rem, agent, sessions, events):
                        added += 1
                self._save()
                break
        return added
