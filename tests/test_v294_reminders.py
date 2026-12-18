"""v2.9.4 — operator reminders re-delivered through the Inbox.

Contract pinned here:
  * a reminder fires after its duration, into the agent's inbox, tagged
    "reminder", and the text itself carries a [REMINDER ...] header;
  * it is delivered on the agent's NEXT OPERATION (tick on every
    authenticated response), with a reminder-aware unread header;
  * an UNACKNOWLEDGED previous copy coalesces a due reminder (no pile-up);
    reading does not release it, `session ack` does;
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
            ses.get("a").ack("yes")             # agent acknowledges each
        self.assertEqual(reg.snapshot()[0]["fired"], 3)

    def test_once_fires_a_single_time(self):
        reg, ses, clock = fresh()
        reg.add("r", 60, agent="a", repeat=False)
        clock.advance(60)
        self.assertEqual(reg.tick(ses), 1)
        ses.get("a").ack("yes")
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

    def test_unacked_copy_coalesces(self):
        reg, ses, clock = fresh()
        reg.add("r", 60, agent="a")
        for _ in range(6):                    # agent idle for 6 intervals
            clock.advance(60)
            reg.tick(ses)
        self.assertEqual(len(ses.read_inbox("a", mark=False)["messages"]), 1)
        self.assertEqual(reg.snapshot()[0]["coalesced"], 5)

    def test_reading_does_not_release_only_ack_does(self):
        reg, ses, clock = fresh()
        reg.add("r", 60, agent="a")
        clock.advance(60)
        reg.tick(ses)
        ses.read_inbox("a")                   # read, NOT acknowledged
        clock.advance(60)
        self.assertEqual(reg.tick(ses), 0)
        ses.get("a").ack("yes")
        clock.advance(60)
        self.assertEqual(reg.tick(ses), 1)

    def test_repeat_is_never_byte_identical(self):
        reg, ses, clock = fresh()
        reg.add("r", 60, agent="a")
        texts = []
        for _ in range(3):
            clock.advance(60)
            reg.tick(ses)
            texts.append(ses.read_inbox("a")["messages"][0]["text"])
            ses.get("a").ack("yes")
        self.assertEqual(len(set(texts)), 3)
        self.assertIn("#1", texts[0])
        self.assertIn("#3", texts[2])

    def test_session_reset_cannot_alias_an_old_delivery(self):
        reg, ses, clock = fresh()
        reg.add("r", 60, agent="a")
        clock.advance(60)
        reg.tick(ses)
        ses.reset("a")                        # fresh session, seqs restart
        clock.advance(60)
        self.assertEqual(reg.tick(ses), 1)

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
        self.assertEqual(reg.fire_now(r["id"], ses), 0)   # unacked
        ses.read_inbox("a")
        self.assertEqual(reg.fire_now(r["id"], ses), 0)   # read != acked
        ses.get("a").ack("yes")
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

    def test_unread_is_human_only_reminders_counted_separately(self):
        s = SessionRegistry().get("a")
        s.add_inbox("human")
        s.add_inbox("rem", tag="reminder", rule="rem")
        self.assertEqual(s.unread_count(), 1)
        self.assertEqual(s.unread_reminders(), 1)
        self.assertEqual(len(s.pending_reminders()), 1)
        s.read_inbox()
        self.assertEqual((s.unread_count(), s.unread_reminders()), (0, 0))
        self.assertEqual(len(s.pending_reminders()), 1)   # still owed

    def test_reply_obligation_lifecycle(self):
        s = SessionRegistry().get("a")
        s.add_inbox("do the thing")
        self.assertEqual(s.awaiting_reply(), 1)          # unread
        s.read_inbox()
        self.assertEqual(s.awaiting_reply(), 1)          # read, unanswered
        s.add_note("host-generated", reply=False)
        self.assertEqual(s.awaiting_reply(), 1)          # not a reply
        s.add_note("done", reply=True)
        self.assertEqual(s.awaiting_reply(), 0)          # answered
        s.add_inbox("another")
        self.assertEqual(s.awaiting_reply(), 1)          # new one is owed

    def test_note_without_reading_is_not_a_reply(self):
        s = SessionRegistry().get("a")
        s.add_inbox("hi")
        s.add_note("blind note", reply=True)
        self.assertEqual(s.awaiting_reply(), 1)

    def test_reminders_never_owe_a_reply(self):
        s = SessionRegistry().get("a")
        s.add_inbox("rem", tag="reminder")
        self.assertEqual(s.awaiting_reply(), 0)

    def test_ack_all_one_and_unknown(self):
        s = SessionRegistry().get("a")
        m1 = s.add_inbox("r1", tag="reminder")
        m2 = s.add_inbox("r2", tag="reminder")
        h = s.add_inbox("human")
        self.assertIsNone(s.ack("yes", seq=h["seq"]))    # not a reminder
        self.assertEqual(s.ack("no", "busy", seq=m1["seq"]), [m1["seq"]])
        self.assertEqual(s.inbox[0]["ack"]["verdict"], "no")
        self.assertEqual(s.inbox[0]["ack"]["note"], "busy")
        self.assertEqual(s.ack("yes"), [m2["seq"]])
        self.assertEqual(s.ack("yes"), [])               # idempotent

    def test_export_labels_reminders_and_acks(self):
        items = [{"kind": "message", "ts": "2026-12-18T10:00:00",
                  "text": "do x", "tag": "reminder",
                  "ack": {"verdict": "no", "note": "blocked",
                          "ts": "2026-12-18T10:00:05"}},
                 {"kind": "message", "ts": "2026-12-18T10:01:00",
                  "text": "hi"}]
        md = transcript_markdown("a", items, "now")
        self.assertIn("REMINDER:**", md)
        self.assertIn("YOU:**", md)
        self.assertIn("NO — not following it — blocked", md)
        self.assertIn("#f0b429", transcript_html("a", items, "now"))


class _HostBase(unittest.TestCase):
    GATE = None            # override: ack_gate_ops for this host

    def setUp(self):
        settings = {} if self.GATE is None else {"ack_gate_ops": self.GATE}
        self.host = TestHost(settings=settings)
        self.addCleanup(self.host.stop)
        make_tree(self.host.root, {"f.txt": "hello\n"})
        self.f = os.path.join(self.host.root, "f.txt")
        self.clock = Clock()
        self.host.ctx.reminders._clock = self.clock
        self.sess = self.host.ctx.sessions.get("default")

    def raw(self, path="/info", payload=None, method="POST"):
        """(status, headers, body) — HTTPError included."""
        r = urllib.request.Request(
            self.host.base + path,
            data=(json.dumps(payload or {}).encode()
                  if method == "POST" else None),
            method=method,
            headers={"Authorization": f"Bearer {self.host.key}",
                     "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r, timeout=30) as resp:
                return (resp.status, resp.headers,
                        json.loads(resp.read().decode()))
        except urllib.error.HTTPError as e:
            return e.code, e.headers, json.loads(e.read().decode())

    def op(self):
        """One ordinary, gated operation."""
        return self.raw("/grants", method="GET")


class TestSeparateSignaturesOnTheWire(_HostBase):

    def test_human_message_headers(self):
        self.host.ctx.sessions.inbox("default", "hello")
        st, h, _ = self.op()
        self.assertEqual(st, 200)
        self.assertEqual(h["X-LLMAC-Unread"], "1")
        self.assertEqual(h["X-LLMAC-Owed-Replies"], "1")
        self.assertEqual(h["X-LLMAC-Reminders-Pending"], "0")
        self.assertIsNone(h.get("X-LLMAC-Reminder-Rules"))

    def test_reminder_headers_carry_the_rule_and_stay_until_ack(self):
        import base64
        self.host.ctx.reminders.add("Only speak english", 60,
                                    agent="default")
        self.clock.advance(60)
        st, h, _ = self.op()
        self.assertEqual(h["X-LLMAC-Unread"], "0")        # not a human msg
        self.assertEqual(h["X-LLMAC-Owed-Replies"], "0")
        self.assertEqual(h["X-LLMAC-Reminders-Pending"], "1")
        rules = json.loads(base64.b64decode(h["X-LLMAC-Reminder-Rules"]))
        self.assertEqual(rules, ["Only speak english"])
        self.host.post("/session/inbox", {})              # reading...
        _, h, _ = self.op()
        self.assertEqual(h["X-LLMAC-Reminders-Pending"], "1")   # ...no
        out, st = self.host.post("/session/ack", {})
        self.assertEqual((st, out["acked"], out["remaining"]),
                         (200, [1], 0))
        _, h, _ = self.op()
        self.assertEqual(h["X-LLMAC-Reminders-Pending"], "0")

    def test_inbox_route_returns_tag(self):
        self.host.ctx.reminders.add("rule", 60, agent="default")
        self.clock.advance(60)
        out, st = self.host.post("/session/inbox", {})
        self.assertEqual(out["messages"][0]["tag"], "reminder")


class TestAckRoute(_HostBase):

    def test_validation(self):
        out, st = self.host.post("/session/ack", {"verdict": "maybe"})
        self.assertEqual((st, out["error"]), (400, "bad_field"))
        out, st = self.host.post("/session/ack", {"verdict": "no"})
        self.assertEqual((st, out["error"]), (400, "note_required"))
        out, st = self.host.post("/session/ack", {"seq": 99})
        self.assertEqual((st, out["error"]), (404, "no_such_reminder"))
        out, st = self.host.post("/session/ack", {"seq": True})
        self.assertEqual(st, 400)

    def test_nothing_pending_is_a_clean_noop(self):
        out, st = self.host.post("/session/ack", {})
        self.assertEqual((st, out["acked"]), (200, []))

    def test_no_verdict_is_recorded_for_the_human(self):
        self.host.ctx.reminders.add("rule", 60, agent="default")
        self.clock.advance(60)
        self.op()
        out, st = self.host.post("/session/ack",
                                 {"verdict": "no", "note": "task conflicts"})
        self.assertEqual(st, 200)
        item = [i for i in self.host.ctx.sessions.thread("default")
                if i.get("tag") == "reminder"][0]
        self.assertEqual(item["ack"]["verdict"], "no")
        self.assertEqual(item["ack"]["note"], "task conflicts")


class TestReplyGate(_HostBase):
    GATE = 2

    def refused(self, resp):
        return resp[0] == 428 and resp[2]["error"] == "reply_required"

    def test_human_message_gates_after_grace_and_note_after_read_clears(self):
        self.host.ctx.sessions.inbox("default", "please stop")
        self.assertEqual(self.op()[0], 200)            # grace 1
        self.assertEqual(self.op()[0], 200)            # grace 2
        r = self.op()
        self.assertTrue(self.refused(r))               # refused
        self.assertIn("session note", r[2]["message"])
        self.assertEqual(self.host.post("/session/inbox", {})[1], 200)
        self.assertTrue(self.refused(self.op()))       # read != replied
        out, st = self.host.post("/session/note", {"text": "stopped"})
        self.assertEqual(st, 200)
        self.assertEqual(self.op()[0], 200)            # gate released

    def test_unacked_reminder_gates_and_ack_releases(self):
        self.host.ctx.reminders.add("rule", 60, agent="default")
        self.clock.advance(60)
        self.op()                                      # delivered; grace 1
        self.op()
        r = self.op()
        self.assertTrue(self.refused(r))
        self.assertIn("session ack", r[2]["message"])
        self.assertEqual(self.host.post("/session/ack", {})[1], 200)
        self.assertEqual(self.op()[0], 200)

    def test_exempt_paths_stay_open_while_refused(self):
        self.host.ctx.sessions.inbox("default", "hi")
        for _ in range(4):
            self.op()
        for path in ("/session/inbox", "/session/status", "/session/log"):
            self.assertEqual(self.host.post(path, {})[1], 200, path)
        self.assertEqual(self.host.get("/info")[1], 200)

    def test_session_reset_is_not_an_escape_hatch(self):
        self.host.ctx.sessions.inbox("default", "hi")
        for _ in range(4):
            self.op()
        out, st = self.host.post("/session/reset", {})
        self.assertEqual((st, out["error"]), (428, "reply_required"))

    def test_host_generated_note_does_not_release(self):
        self.host.ctx.sessions.inbox("default", "hi")
        self.host.post("/session/inbox", {})
        self.host.ctx.sessions.note("default", "[INPUT CONTROL] ...")
        self.assertEqual(self.sess.awaiting_reply(), 1)

    def test_gate_left_header_counts_down(self):
        self.host.ctx.sessions.inbox("default", "hi")
        lefts = [self.op()[1]["X-LLMAC-Gate-Left"] for _ in range(2)]
        self.assertEqual(lefts, ["1", "0"])

    def test_nothing_owed_never_gates(self):
        for _ in range(10):
            self.assertEqual(self.op()[0], 200)


class TestGateOff(_HostBase):
    GATE = 0

    def test_zero_means_text_only_never_refuses(self):
        self.host.ctx.sessions.inbox("default", "hi")
        for _ in range(12):
            self.assertEqual(self.op()[0], 200)
        self.assertNotIn("X-LLMAC-Gate-Left", self.op()[1])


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

    def test_ack_cannot_create_or_change_reminders(self):
        self.host.post("/session/ack", {"text": "evil", "interval_s": 10})
        self.assertEqual(self.host.ctx.reminders.snapshot(), [])

    def test_reminders_file_is_inside_the_protected_data_dir(self):
        self.host.ctx.reminders.add("secret rule", 60, agent="default")
        self.assertTrue(os.path.isfile(
            os.path.join(self.host.data_dir, "reminders.json")))
        out, st = self.host.post(
            "/read", {"path": os.path.join(self.host.data_dir,
                                           "reminders.json")})
        self.assertNotEqual(st, 200)


class TestCliSignatures(_HostBase):

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, CLI, "--plain", "--host", "127.0.0.1",
             "--port", str(self.host.port), "--key", self.host.key, *args],
            capture_output=True, text=True, timeout=90)

    def test_human_and_reminder_blocks_are_visually_distinct(self):
        self.host.ctx.sessions.inbox("default", "hi there")
        self.host.ctx.reminders.add("Only speak english", 60,
                                    agent="default")
        self.clock.advance(60)
        r = self.run_cli("read", "--path", self.f)
        self.assertEqual(r.returncode, 0)
        self.assertIn("hello", r.stdout)                  # real result first
        out = r.stdout
        self.assertIn("#" * 62, out)
        self.assertIn("~" * 62, out)
        self.assertIn("1 message waiting to be addressed in Inbox.", out)
        self.assertIn("HUMAN MESSAGE — YOU MUST READ AND REPLY", out)
        self.assertIn("[REMINDER — ACKNOWLEDGE] 1 standing rule", out)
        self.assertIn("* Only speak english", out)        # rule is IN VIEW
        self.assertIn("session ack", out)
        self.assertLess(out.index("#" * 62), out.index("~" * 62))

    def test_reply_owed_after_read_until_note(self):
        self.host.ctx.sessions.inbox("default", "hi there")
        r = self.run_cli("session", "inbox")
        self.assertIn("operator MESSAGE: reply with", r.stdout)
        self.assertIn("[REPLY OWED]", r.stdout)           # still nagging
        r = self.run_cli("session", "note", "--text", "on it")
        self.assertNotIn("REPLY OWED", r.stdout)
        r = self.run_cli("read", "--path", self.f)
        self.assertNotIn("HUMAN MESSAGE", r.stdout)

    def test_ack_flow_and_flags(self):
        self.host.ctx.reminders.add("Only speak english", 60,
                                    agent="default")
        self.clock.advance(60)
        r = self.run_cli("session", "inbox")
        self.assertIn("[REMINDER]", r.stdout)
        self.assertIn("[REMINDER — ACKNOWLEDGE]", r.stdout)
        r = self.run_cli("session", "ack", "--no")
        self.assertEqual(r.returncode, 2)                 # note required
        r = self.run_cli("session", "ack", "--yes", "--no", "--note", "x")
        self.assertEqual(r.returncode, 2)
        r = self.run_cli("session", "ack")
        self.assertEqual(r.returncode, 0)
        self.assertIn("acknowledged 1 reminder(s): yes; 0 pending",
                      r.stdout)
        self.assertNotIn("ACKNOWLEDGE]", r.stdout)        # trailer gone

    def test_json_field_carries_both_without_brackets(self):
        self.host.ctx.sessions.inbox("default", "hi")
        self.host.ctx.reminders.add("rule one", 60, agent="default")
        self.clock.advance(60)
        r = self.run_cli("info")
        doc = json.loads(r.stdout)
        n = doc["inbox_notice"]
        self.assertEqual((n["owed_replies"], n["reminders_pending"]), (1, 1))
        self.assertEqual(n["reminder_rules"], ["rule one"])
        self.assertNotIn("[INBOX]", r.stdout)

    def test_refusal_names_the_exact_commands(self):
        self.host.ctx.settings["ack_gate_ops"] = 1
        self.host.ctx.sessions.inbox("default", "hi")
        self.run_cli("read", "--path", self.f)
        r = self.run_cli("read", "--path", self.f)
        self.assertNotEqual(r.returncode, 0)
        blob = r.stdout + r.stderr
        self.assertIn("reply_required", blob)
        self.assertIn("session note", blob)

    def test_plain_message_notice_still_has_classic_sentence(self):
        self.host.ctx.sessions.inbox("default", "hi")
        r = self.run_cli("read", "--path", self.f)
        self.assertIn("1 message waiting to be addressed in Inbox.",
                      r.stdout)
        self.assertNotIn("REMINDER", r.stdout)


if __name__ == "__main__":
    unittest.main()
