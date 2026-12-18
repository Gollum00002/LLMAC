"""Server-side per-agent session memory.

The harness feature that chat-based agents need most: the host remembers
what the agent has done (reads, writes, edits, execs), so after context
pruning the agent can re-anchor with a single cheap ``session status`` call
instead of re-reading files.

The registry records ops automatically from the API layer. The agent can
add free-form notes ("the plan", "where I left off") which are included in
the digest.

v2.5.0 — the human channel: each agent also has a user->agent INBOX
(the GUI chat pane writes it; `session inbox` reads it between work
units). Notes stay agent->record; inbox messages are the reverse
direction. Both merge into the per-agent transcript the GUI renders.
"""
from __future__ import annotations

import threading
import uuid
from datetime import datetime, timezone

from .constants import (SESSION_INBOX_CAP, SESSION_NOTES_CAP,
                       SESSION_OPS_CAP)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _synchronized(fn):
    # M6: guard every AgentSession mutation/read with its own reentrant lock.
    def wrapper(self, *a, **k):
        with self._lock:
            return fn(self, *a, **k)
    return wrapper


class AgentSession:
    def __init__(self, agent: str):
        self.agent = agent
        # v2.9.5: identity of THIS session object. `session reset` builds a
        # new one with restarted seqs; anything remembering (uid, seq)
        # can tell it from the old one.
        self.uid = uuid.uuid4().hex
        # v2.9.5: obligations. `replied_seq` = highest inbox seq the agent
        # had READ when it last posted a note (a note is the reply);
        # `owed_ops` = gated ops made since an obligation first appeared
        # (drives the host-enforced gate; reset when nothing is owed).
        self.replied_seq = 0
        self.owed_ops = 0
        # M6: per-session lock (the registry lock only guards the map).
        self._lock = threading.RLock()
        self.started_at = _now()
        self.last_seen = self.started_at
        self.ops: list = []          # capped log of {ts, op, detail}
        self.notes: list = []        # capped [{ts, text}]
        self.files: dict = {}        # path -> {"reads": n, "writes": n, "last": ts}
        self.execs: list = []        # recent exec summaries (capped 100)
        # v2.5.0 (ASK-001): the user->agent inbox — the human channel.
        # Messages persist for the GUI transcript (capped, drop-oldest);
        # `inbox_seen` is a watermark: the agent's read consumes NEW
        # messages (seq > seen) without erasing the thread history.
        self.inbox: list = []        # capped [{seq, ts, text}]
        self._inbox_seq = 0          # monotonic per-agent message counter
        self.inbox_seen = 0           # highest seq the agent has consumed
        self.last_inbox_ts = None     # persists after consumption (sidebar)
        # v2.8.5: agent->human unseen counter for the GUI Inbox tab
        # badge. `_note_seq` counts every note ever added (the capped
        # list can drop old ones); `notes_seen_by_human` is the
        # watermark the GUI advances when the human has the thread open.
        self._note_seq = 0
        self.notes_seen_by_human = 0

    @_synchronized
    def record(self, op: str, detail: str = "", path: str = "",
               kind: str = "") -> None:
        self.last_seen = _now()
        if len(self.ops) >= SESSION_OPS_CAP:
            del self.ops[: len(self.ops) - SESSION_OPS_CAP + 1]
        self.ops.append({"ts": self.last_seen, "op": op, "detail": detail[:200]})
        if path:
            entry = self.files.setdefault(
                path, {"reads": 0, "writes": 0, "last": ""})
            field = "reads" if kind == "read" else (
                "writes" if kind in ("write", "edit") else None)
            if field:
                entry[field] += 1
            entry["last"] = self.last_seen
            # Cap the per-file map to avoid unbounded growth.
            if len(self.files) > 2000:
                oldest = sorted(self.files.items(),
                                key=lambda kv: kv[1]["last"])[:500]
                for k, _ in oldest:
                    del self.files[k]

    @_synchronized
    def record_exec(self, command: str, rc, truncated: bool = False) -> None:
        self.execs.append({
            "ts": _now(), "command": command[:300],
            "rc": rc, "truncated": truncated,
        })
        if len(self.execs) > 100:
            del self.execs[: len(self.execs) - 100]

    @_synchronized
    def add_note(self, text: str, reply: bool = False) -> None:
        """``reply=True`` only from the agent's own `session note` route:
        a note the agent writes AFTER reading the inbox answers everything
        it has read. Host-generated notes ([INPUT CONTROL] ...) never
        count as a reply."""
        if reply:
            self.replied_seq = max(self.replied_seq, self.inbox_seen)
        if len(self.notes) >= SESSION_NOTES_CAP:
            del self.notes[: len(self.notes) - SESSION_NOTES_CAP + 1]
        self._note_seq += 1
        self.notes.append({"seq": self._note_seq, "ts": _now(),
                           "text": text[:4000]})

    @_synchronized
    def unseen_notes(self) -> int:
        """Agent->human messages the human has not seen yet."""
        return max(0, self._note_seq - self.notes_seen_by_human)

    @_synchronized
    def mark_notes_seen(self) -> None:
        self.notes_seen_by_human = self._note_seq

    # ---- v2.5.0 (ASK-001): user->agent inbox --------------------------

    @_synchronized
    def add_inbox(self, text: str, tag: str | None = None,
                  rule: str | None = None) -> dict:
        """Store one human->agent message; returns the stored dict.
        v2.9.4: ``tag`` marks a host-generated message ("reminder");
        ordinary human messages carry no tag. (Not named ``kind`` — the
        transcript merge already uses ``kind`` for note/message.)"""
        self._inbox_seq += 1
        if len(self.inbox) >= SESSION_INBOX_CAP:
            del self.inbox[: len(self.inbox) - SESSION_INBOX_CAP + 1]
        msg = {"seq": self._inbox_seq, "ts": _now(), "text": text[:4000]}
        if tag:
            msg["tag"] = tag
        if rule is not None:        # v2.9.5: the bare reminder text
            msg["rule"] = rule[:600]
        self.inbox.append(msg)
        self.last_inbox_ts = msg["ts"]
        return msg

    @_synchronized
    def read_inbox(self, mark: bool = True) -> dict:
        """New (unconsumed) messages: seq > inbox_seen. mark=True consumes
        them for the agent's CLI view; the transcript list is untouched
        (the GUI thread keeps its history). mark=False only peeks — the
        unread banner keeps counting."""
        msgs = [m for m in self.inbox if m["seq"] > self.inbox_seen]
        if mark:
            self.inbox_seen = self._inbox_seq
        return {"messages": msgs,
                "unread": max(0, self._inbox_seq - self.inbox_seen)}

    @_synchronized
    def unread_count(self) -> int:
        # Counts every un-consumed send, including ones the cap already
        # dropped from the transcript — the next mark absorbs them.
        # v2.9.5: HUMAN messages only. A reminder is not "read" — it is
        # acknowledged — so it has its own count (pending_reminders).
        return max(0, self._inbox_seq - self.inbox_seen
                   - self.unread_reminders())

    @_synchronized
    def awaiting_reply(self) -> int:
        """v2.9.5: human messages not yet answered (unread OR read but no
        `session note` since). Reminders never count here."""
        return sum(1 for m in self.inbox
                   if m["seq"] > self.replied_seq and not m.get("tag"))

    @_synchronized
    def pending_reminders(self) -> list:
        """v2.9.5: delivered reminders the agent has not acknowledged."""
        return [m for m in self.inbox
                if m.get("tag") == "reminder" and "ack" not in m]

    @_synchronized
    def reminder_unacked(self, seq: int) -> bool:
        return any(m["seq"] == seq and "ack" not in m for m in self.inbox
                   if m.get("tag") == "reminder")

    @_synchronized
    def ack(self, verdict: str, note: str = "", seq: int | None = None):
        """Acknowledge pending reminders (all, or just `seq`). Returns the
        list of acknowledged seqs, or None when `seq` names no pending
        reminder."""
        targets = [m for m in self.pending_reminders()
                   if seq is None or m["seq"] == seq]
        if seq is not None and not targets:
            return None
        ts = _now()
        for m in targets:
            m["ack"] = {"verdict": verdict, "note": note[:300], "ts": ts}
        return [m["seq"] for m in targets]

    @_synchronized
    def bump_owed_ops(self) -> int:
        """Count one gated op against an outstanding obligation."""
        self.owed_ops += 1
        return self.owed_ops

    @_synchronized
    def clear_owed_ops(self) -> None:
        self.owed_ops = 0

    @_synchronized
    def unread_reminders(self) -> int:
        """v2.9.4: how many of the unread inbox messages are reminders
        (counted from the retained list; a cap-dropped one is still in
        unread_count but cannot be classified, so this never over-counts)."""
        return sum(1 for m in self.inbox
                   if m["seq"] > self.inbox_seen and m.get("tag") == "reminder")

    @_synchronized
    def digest(self, all_notes: bool = False) -> dict:
        """A compact, context-cheap summary of the session."""
        top_files = sorted(
            self.files.items(),
            key=lambda kv: (kv[1]["reads"] + kv[1]["writes"]),
            reverse=True,
        )[:20]
        n_execs = len(self.execs)
        failed = [e for e in self.execs if e["rc"] not in (0, None)]
        return {
            "agent": self.agent,
            "started_at": self.started_at,
            "last_seen": self.last_seen,
            "op_count": len(self.ops),
            "files_touched": len(self.files),
            "top_files": [
                {"path": p, **stats} for p, stats in top_files
            ],
            "exec_count": n_execs,
            "exec_failed_count": len(failed),
            "recent_execs": self.execs[-5:],
            "notes": self.notes if all_notes else self.notes[-10:],
            "recent_ops": self.ops[-15:],
            # v2.5.0 (ASK-001): inbox state — the unread banner data.
            "unread": self.unread_count(),
            "owed_replies": self.awaiting_reply(),
            "reminders_pending": len(self.pending_reminders()),
            "last_inbox_ts": self.last_inbox_ts,
        }


class SessionRegistry:
    """Thread-safe collection of per-agent sessions."""

    def __init__(self):
        self._lock = threading.Lock()
        self._sessions: dict = {}

    def get(self, agent: str) -> AgentSession:
        with self._lock:
            s = self._sessions.get(agent)
            if s is None:
                s = AgentSession(agent)
                self._sessions[agent] = s
            return s

    def record(self, agent: str, op: str, detail: str = "", path: str = "",
               kind: str = "") -> None:
        self.get(agent).record(op, detail, path, kind)

    def reset(self, agent: str) -> None:
        with self._lock:
            self._sessions[agent] = AgentSession(agent)

    def note(self, agent: str, text: str, reply: bool = False) -> None:
        self.get(agent).add_note(text, reply=reply)

    def digest(self, agent: str, all_notes: bool = False) -> dict:
        return self.get(agent).digest(all_notes=all_notes)

    # ---- v2.5.0 (ASK-001/002): the human channel -----------------------

    def names(self) -> list:
        """v2.9.4: every known agent session name (reminder scoping)."""
        with self._lock:
            return list(self._sessions)

    def inbox(self, agent: str, text: str, events=None) -> dict:
        """Store a user->agent message. The GUI (in-process owner of the
        AppContext) passes ctx.events so live /events pollers see the
        'message' event immediately; the agent gets it on its next
        `session inbox` poll between work units (agent.md convention)."""
        msg = self.get(agent).add_inbox(text)
        if events is not None:
            events.emit("message", {"agent": agent, "seq": msg["seq"],
                                    "text": text[:150]})
        return msg

    def read_inbox(self, agent: str, mark: bool = True) -> dict:
        return self.get(agent).read_inbox(mark=mark)

    def agents_snapshot(self) -> list:
        """Sidebar data for the multi-session GUI (ASK-002): every known
        agent session with live/dormant + unread badge inputs."""
        with self._lock:
            return [{
                "agent": s.agent,
                "started_at": s.started_at,
                "last_seen": s.last_seen,
                "op_count": len(s.ops),
                "note_count": len(s.notes),
                "unread": s.unread_count(),
                "owed_replies": s.awaiting_reply(),
                "reminders_pending": len(s.pending_reminders()),
                "unseen_notes": s.unseen_notes(),
                "last_inbox_ts": s.last_inbox_ts,
            } for s in self._sessions.values()]

    def unseen_total(self) -> int:
        """Agent messages the human has not seen, across all agents —
        the Inbox tab badge."""
        with self._lock:
            return sum(s.unseen_notes() for s in self._sessions.values())

    def mark_seen(self, agent: str) -> None:
        self.get(agent).mark_notes_seen()

    def thread(self, agent: str, limit: int = 200) -> list:
        """The merged transcript the GUI chat pane renders: agent notes +
        user inbox messages, ts-ordered, newest last."""
        s = self.get(agent)
        with s._lock:
            items = ([{"kind": "note", **n} for n in s.notes]
                     + [{"kind": "message", **m} for m in s.inbox])
            items.sort(key=lambda x: (x["ts"], x.get("seq", 0)))
            return items[-limit:]
