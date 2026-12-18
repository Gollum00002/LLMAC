"""v2.9.4 — operator reminders re-delivered through the Inbox.

Contract pinned here:
  * a reminder fires after its duration, into the agent's inbox, tagged
    "reminder", and the text itself carries a [REMINDER ...] header;
  * it is delivered on the agent's NEXT OPERATION (tick on every
    authenticated response), with a reminder-aware unread header;
  * an unread previous copy coalesces a due reminder (no pile-up);
  * repeat / once-per-agent, per-agent vs all-agents scope, pause/resume;
  * persistence in the protected data dir, corrupt file tolerated;
  * HUMAN-ONLY: no HTTP route creates/edits/removes reminders;
  * the CLI notice and `session inbox` flag reminders; transcript too.
"""
import json
import os
import subprocess
import sys
import unittest
import urllib.request

_THIS = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_THIS)
for _p in (_PARENT, _THIS):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from helpers import TestHost, make_tree
from core.reminders import (ALL_AGENTS, REMINDER_MAX_COUNT, REMINDER_MIN_S,
                            ReminderError, ReminderRegistry, format_interval,
                            render_message)
from core.sessions import SessionRegistry
from core.transcript import transcript_markdown, transcript_html

CLI = os.path.join(_PARENT, "llmac.py")


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


def fresh(agents=("a",), data_dir=None):
    clock = Clock()
    sessions = SessionRegistry()
    for a in agents:
        sessions.get(a)
    return ReminderRegistry(data_dir, clock=clock), sessions, clock


class TestRegistryBasics(unittest.TestCase):

    def test_fires_after_duration_not_before(self):
        reg, ses, clock = fresh()
        reg.add("rule", 60, agent="a")
        clock.advance(59)
        self.assertEqual(reg.tick(ses), 0)
        clock.advance(1)
        self.assertEqual(reg.tick(ses), 1)
        out = ses.read_inbox("a")
        self.assertEqual(len(out["messages"]), 1)
        m = out["messages"][0]
        self.assertEqual(m["tag"], "reminder")
        self.assertIn("[REMINDER", m["text"])
        self.assertIn("rule", m["text"])

    def test_multiline_note_survives_intact(self):
        reg, ses, clock = fresh()
        note = ("Make sure to use webfetch/websearch when required\n\n"
                "Only speak english")
        reg.add(note, 30, agent="a")
        clock.advance(30)
        reg.tick(ses)
        self.assertTrue(
            ses.read_inbox("a")["messages"][0]["text"].endswith(note))

    def test_repeat_refires_each_interval(self):
        reg, ses, clock = fresh()
        reg.add("r", 60, agent="a", repeat=True)
        for _ in range(3):
            clock.advance(60)
            self.assertEqual(reg.tick(ses), 1)
            ses.read_inbox("a")                 # agent consumes each
        self.assertEqual(reg.snapshot()[0]["fired"], 3)

    def test_once_fires_a_single_time(self):
        reg, ses, clock = fresh()
        reg.add("r", 60, agent="a", repeat=False)
        clock.advance(60)
        self.assertEqual(reg.tick(ses), 1)
        ses.read_inbox("a")
        clock.advance(600)
        self.assertEqual(reg.tick(ses), 0)
        self.assertEqual(reg.snapshot()[0]["status"], "done")
        self.assertIn("one-time", render_message(reg.snapshot()[0]))

    def test_validation(self):
        reg, _, _ = fresh()
        with self.assertRaises(ReminderError):
            reg.add("   ", 60)
        with self.assertRaises(ReminderError):
            reg.add("x", REMINDER_MIN_S - 1)
        with self.assertRaises(ReminderError):
            reg.add("x", 31 * 86400)
        with self.assertRaises(ReminderError):
            reg.add("x" * 5000, 60)
        for i in range(REMINDER_MAX_COUNT):
            reg.add(f"r{i}", 60)
        with self.assertRaises(ReminderError):
            reg.add("one too many", 60)

    def test_format_interval(self):
        self.assertEqual(format_interval(45), "45 s")
        self.assertEqual(format_interval(600), "10 min")
        self.assertEqual(format_interval(5400), "1 h 30 min")


class TestNoPileUp(unittest.TestCase):

    def test_unread_copy_coalesces(self):
        reg, ses, clock = fresh()
        reg.add("r", 60, agent="a")
        for _ in range(6):                    # agent idle for 6 intervals
            clock.advance(60)
            reg.tick(ses)
        self.assertEqual(len(ses.read_inbox("a", mark=False)["messages"]), 1)
        self.assertEqual(reg.snapshot()[0]["coalesced"], 5)

    def test_after_reading_next_due_delivers_again(self):
        reg, ses, clock = fresh()
        reg.add("r", 60, agent="a")
        clock.advance(60)
        reg.tick(ses)
        ses.read_inbox("a")
        clock.advance(60)
        self.assertEqual(reg.tick(ses), 1)

    def test_peek_does_not_clear_so_still_coalesces(self):
        reg, ses, clock = fresh()
        reg.add("r", 60, agent="a")
        clock.advance(60)
        reg.tick(ses)
        ses.read_inbox("a", mark=False)       # --peek
        clock.advance(60)
        self.assertEqual(reg.tick(ses), 0)

    def test_distinct_reminders_do_not_coalesce_each_other(self):
        reg, ses, clock = fresh()
        reg.add("one", 60, agent="a")
        reg.add("two", 60, agent="a")
        clock.advance(60)
        self.assertEqual(reg.tick(ses), 2)


class TestScope(unittest.TestCase):

    def test_specific_agent_only(self):
        reg, ses, clock = fresh(("a", "b"))
        reg.add("r", 60, agent="a")
        clock.advance(60)
        reg.tick(ses)
        self.assertEqual(len(ses.read_inbox("a")["messages"]), 1)
        self.assertEqual(len(ses.read_inbox("b")["messages"]), 0)

    def test_all_agents_each_with_own_clock(self):
        reg, ses, clock = fresh(("a",))
        reg.add("r", 60, agent=ALL_AGENTS)
        reg.tick(ses)                          # a first seen at t0
        clock.advance(30)
        ses.get("b")                           # b appears 30 s later
        reg.tick(ses)                          # b first seen at t0+30
        clock.advance(30)                      # a due now, b not
        reg.tick(ses)
        self.assertEqual(len(ses.read_inbox("a")["messages"]), 1)
        self.assertEqual(len(ses.read_inbox("b")["messages"]), 0)
        clock.advance(30)                      # b due now
        reg.tick(ses)
        self.assertEqual(len(ses.read_inbox("b")["messages"]), 1)

    def test_unknown_agent_creates_no_phantom_session(self):
        reg, ses, clock = fresh(("a",))
        reg.add("r", 60, agent="ghost")
        clock.advance(600)
        reg.tick(ses)
        self.assertNotIn("ghost", ses.names())

    def test_all_agents_once_fires_per_agent_once(self):
        reg, ses, clock = fresh(("a", "b"))
        reg.add("r", 60, agent=ALL_AGENTS, repeat=False)
        reg.tick(ses)
        clock.advance(60)
        self.assertEqual(reg.tick(ses), 2)
        clock.advance(600)
        self.assertEqual(reg.tick(ses), 0)


class TestPauseSendNow(unittest.TestCase):

    def test_paused_never_fires_and_resume_restarts_clock(self):
        reg, ses, clock = fresh()
        r = reg.add("r", 60, agent="a")
        reg.set_enabled(r["id"], False)
        clock.advance(10_000)
        self.assertEqual(reg.tick(ses), 0)
        self.assertEqual(reg.snapshot()[0]["status"], "paused")
        reg.set_enabled(r["id"], True)         # no burst on resume
        self.assertEqual(reg.tick(ses), 0)
        clock.advance(60)
        self.assertEqual(reg.tick(ses), 1)

    def test_send_now_delivers_and_respects_coalescing(self):
        reg, ses, clock = fresh()
        r = reg.add("r", 3600, agent="a")
        self.assertEqual(reg.fire_now(r["id"], ses), 1)
        self.assertEqual(reg.fire_now(r["id"], ses), 0)   # still unread
        ses.read_inbox("a")
        self.assertEqual(reg.fire_now(r["id"], ses), 1)

    def test_remove(self):
        reg, ses, clock = fresh()
        r = reg.add("r", 60, agent="a")
        self.assertTrue(reg.remove(r["id"]))
        self.assertFalse(reg.remove(r["id"]))
        clock.advance(600)
        self.assertEqual(reg.tick(ses), 0)


class TestPersistence(unittest.TestCase):

    def setUp(self):
        import tempfile
        self.d = tempfile.mkdtemp(prefix="llmac-rem-")
        self.addCleanup(__import__("shutil").rmtree, self.d, True)

    def test_survives_restart_and_overdue_fires_once(self):
        reg, ses, clock = fresh(data_dir=self.d)
        reg.add("keep me", 60, agent="a")
        clock.advance(10_000)                  # host was "down" a long time
        reg2 = ReminderRegistry(self.d, clock=clock)
        self.assertEqual(reg2.snapshot()[0]["text"], "keep me")
        self.assertEqual(reg2.tick(ses), 1)
        self.assertEqual(reg2.tick(ses), 0)    # one message, not a burst

    def test_corrupt_file_is_tolerated_and_kept(self):
        with open(os.path.join(self.d, "reminders.json"), "w") as f:
            f.write("{not json")
        reg = ReminderRegistry(self.d)
        self.assertEqual(reg.snapshot(), [])
        self.assertTrue(os.path.exists(
            os.path.join(self.d, "reminders.json.bad")))

    def test_hostile_entries_are_dropped(self):
        with open(os.path.join(self.d, "reminders.json"), "w") as f:
            json.dump({"reminders": [
                {"text": "", "interval_s": 60},
                {"text": "x", "interval_s": 1},
                {"text": "x", "interval_s": "nan-ish"},
                {"text": "ok", "interval_s": 60, "agent": "a"}]}, f)
        self.assertEqual([r["text"] for r in
                          ReminderRegistry(self.d).snapshot()], ["ok"])

    def test_clock_moved_back_does_not_freeze_reminder(self):
        reg, ses, clock = fresh()
        reg.add("r", 60, agent="a")
        clock.advance(-86_400)                 # wall clock jumped back
        reg.tick(ses)                          # re-anchors
        clock.advance(60)
        self.assertEqual(reg.tick(ses), 1)


class TestSessionsAndTranscript(unittest.TestCase):

    def test_tag_does_not_clobber_thread_kind(self):
        ses = SessionRegistry()
        ses.get("a").add_inbox("hi", tag="reminder")
        item = ses.thread("a")[0]
        self.assertEqual(item["kind"], "message")
        self.assertEqual(item["tag"], "reminder")

    def test_plain_messages_have_no_tag(self):
        ses = SessionRegistry()
        self.assertNotIn("tag", ses.inbox("a", "hello"))

    def test_unread_reminder_count(self):
        ses = SessionRegistry()
        s = ses.get("a")
        s.add_inbox("human")
        s.add_inbox("rem", tag="reminder")
        self.assertEqual(s.unread_count(), 2)
        self.assertEqual(s.unread_reminders(), 1)
        s.read_inbox()
        self.assertEqual(s.unread_reminders(), 0)

    def test_export_labels_reminders_not_you(self):
        items = [{"kind": "message", "ts": "2026-12-18T10:00:00",
                  "text": "do x", "tag": "reminder"},
                 {"kind": "message", "ts": "2026-12-18T10:01:00",
                  "text": "hi"}]
        md = transcript_markdown("a", items, "now")
        self.assertIn("REMINDER:**", md)
        self.assertIn("YOU:**", md)
        self.assertIn("#f0b429", transcript_html("a", items, "now"))


class _HostBase(unittest.TestCase):
    def setUp(self):
        self.host = TestHost()
        self.addCleanup(self.host.stop)
        make_tree(self.host.root, {"f.txt": "hello\n"})
        self.f = os.path.join(self.host.root, "f.txt")
        self.clock = Clock()
        self.host.ctx.reminders._clock = self.clock
        self.host.ctx.sessions.get("default")

    def hdr(self, path="/session/status", payload=None):
        r = urllib.request.Request(
            self.host.base + path, data=json.dumps(payload or {}).encode(),
            method="POST",
            headers={"Authorization": f"Bearer {self.host.key}",
                     "Content-Type": "application/json"})
        with urllib.request.urlopen(r, timeout=30) as resp:
            return (resp.headers.get("X-LLMAC-Unread"),
                    resp.headers.get("X-LLMAC-Unread-Reminders"),
                    json.loads(resp.read().decode()))


class TestEnforcedDelivery(_HostBase):

    def test_delivered_on_next_operation_with_header(self):
        self.host.ctx.reminders.add("rule", 60, agent="default")
        un, rem, _ = self.hdr()
        self.assertEqual((un, rem), ("0", None))
        self.clock.advance(60)
        un, rem, _ = self.hdr()
        self.assertEqual((un, rem), ("1", "1"))
        un, rem, _ = self.hdr()                # repeats until read
        self.assertEqual((un, rem), ("1", "1"))

    def test_inbox_route_returns_tag_and_clears(self):
        self.host.ctx.reminders.add("rule", 60, agent="default")
        self.clock.advance(60)
        out, st = self.host.post("/session/inbox", {})
        self.assertEqual(st, 200)
        self.assertEqual(out["messages"][0]["tag"], "reminder")
        self.assertEqual(out["unread"], 0)

    def test_human_message_alone_has_no_reminder_header(self):
        self.host.ctx.sessions.inbox("default", "hello")
        un, rem, _ = self.hdr()
        self.assertEqual((un, rem), ("1", None))


class TestHumanOnly(_HostBase):

    def test_no_http_route_touches_reminders(self):
        from core.api import GET_ROUTES, POST_ROUTES
        for path in list(GET_ROUTES) + list(POST_ROUTES):
            self.assertNotIn("remind", path.lower(), path)

    def test_inbox_route_cannot_write_a_reminder(self):
        out, st = self.host.post("/session/inbox",
                                 {"text": "x", "tag": "reminder"})
        self.assertEqual(st, 400)
        self.assertEqual(self.host.ctx.reminders.snapshot(), [])

    def test_reminders_file_is_inside_the_protected_data_dir(self):
        self.host.ctx.reminders.add("secret rule", 60, agent="default")
        self.assertTrue(os.path.isfile(
            os.path.join(self.host.data_dir, "reminders.json")))
        out, st = self.host.post(
            "/read", {"path": os.path.join(self.host.data_dir,
                                           "reminders.json")})
        self.assertNotEqual(st, 200)


class TestCliNotice(_HostBase):

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, CLI, "--plain", "--host", "127.0.0.1",
             "--port", str(self.host.port), "--key", self.host.key, *args],
            capture_output=True, text=True, timeout=90)

    def test_notice_names_reminders_and_inbox_flags_them(self):
        self.host.ctx.reminders.add("Only speak english", 60,
                                    agent="default")
        self.clock.advance(60)
        r = self.run_cli("read", "--path", self.f)
        self.assertEqual(r.returncode, 0)
        self.assertIn("hello", r.stdout)
        self.assertIn("1 message waiting to be addressed in Inbox "
                      "(1 REMINDER from the operator)", r.stdout)
        self.assertIn("need no reply", r.stdout)
        r = self.run_cli("session", "inbox")
        self.assertIn("[REMINDER]", r.stdout)
        self.assertIn("Only speak english", r.stdout)
        self.assertIn("--- unread: 0", r.stdout)

    def test_plain_message_notice_is_unchanged(self):
        self.host.ctx.sessions.inbox("default", "hi")
        r = self.run_cli("read", "--path", self.f)
        self.assertIn("1 message waiting to be addressed in Inbox.",
                      r.stdout)
        self.assertNotIn("REMINDER", r.stdout)


if __name__ == "__main__":
    unittest.main()
