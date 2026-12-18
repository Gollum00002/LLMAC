"""v2.9.4 — the Inbox tab's Reminders card, driven offscreen.
Skipped when PyQt6 is not installed (the registry itself is covered,
Qt-free, in test_v294_reminders.py)."""
import os
import random
import sys
import tempfile
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
_PARENT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _PARENT)

try:
    from PyQt6.QtWidgets import QApplication, QMessageBox
    from PyQt6.QtCore import Qt
    import gui
    HAVE_QT = True
except Exception:                                   # pragma: no cover
    HAVE_QT = False


@unittest.skipUnless(HAVE_QT, "PyQt6 not available")
class TestReminderCard(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="llmac-gui-")
        self.addCleanup(__import__("shutil").rmtree, self.d, True)
        self.w = gui.HostWindow(data_dir=self.d, app=self.app)
        self.w.settings["tls"] = False
        self.w.port_edit.setText(str(random.randint(20000, 40000)))
        self.w._start_server()
        self.addCleanup(self.w._stop_server)
        self.t = [1_000_000.0]
        self.w.ctx.reminders._clock = lambda: self.t[0]
        self.w.ctx.sessions.get("default")
        self.w._poll_chat()
        self.w.chat_agent_list.setCurrentRow(0)
        self.msgs = []
        for kind in ("warning", "information"):
            setattr(QMessageBox, kind, staticmethod(
                lambda *a, **k: self.msgs.append(a[2])))

    def add(self, text, amount=10, unit=0):
        self.w.rem_text.setPlainText(text)
        self.w.rem_amount.setValue(amount)
        self.w.rem_unit.setCurrentIndex(unit)
        self.w._reminder_add()

    def test_validation_messages_and_add(self):
        self.add("")
        self.add("x", amount=5, unit=0)
        self.assertEqual(len(self.msgs), 2)
        self.assertEqual(self.w.rem_list.count(), 0)
        self.add("Only speak english", 10, 0)
        self.assertEqual(self.w.rem_list.count(), 1)
        self.assertIn("every 10 s", self.w.rem_list.item(0).text())
        self.assertEqual(self.w.rem_text.toPlainText(), "")

    def test_fires_into_thread_as_reminder_not_you(self):
        self.add("Only speak english", 10, 0)
        self.t[0] += 10
        self.w._poll_chat()
        s = self.w.ctx.sessions.get("default")
        self.assertEqual((s.unread_count(), len(s.pending_reminders())),
                         (0, 1))
        self.w._refresh_chat_thread()
        self.assertIn("REMINDER", self.w.chat_view.toPlainText())
        self.assertNotIn("YOU", self.w.chat_view.toPlainText())

    def test_pause_resume_send_now_remove(self):
        self.add("r", 10, 0)
        self.w.rem_list.setCurrentRow(0)
        self.w._reminder_toggle()
        self.assertIn("PAUSED", self.w.rem_list.item(0).text())
        self.assertEqual(self.w.rem_pause_btn.text(), "Resume")
        self.w._reminder_toggle()
        self.w._reminder_send_now()
        self.assertEqual(
            len(self.w.ctx.sessions.get("default").pending_reminders()), 1)
        self.w._reminder_remove()
        self.assertEqual(self.w.rem_list.count(), 0)
        self.assertEqual(self.w.ctx.reminders.snapshot(), [])

    def test_thread_shows_awaiting_then_ack_verdict(self):
        self.add("Only speak english", 10, 0)
        self.t[0] += 10
        self.w._poll_chat()
        self.w._chat_agent = "default"
        self.w._refresh_chat_thread()
        self.assertIn("awaiting acknowledgement",
                      self.w.chat_view.toPlainText())
        self.w.ctx.sessions.get("default").ack("no", "task conflicts")
        self.w._refresh_chat_thread()
        txt = self.w.chat_view.toPlainText()
        self.assertIn("NO — not following it — task conflicts", txt)
        self.assertNotIn("awaiting acknowledgement", txt)

    def test_gate_spinner_persists_to_live_settings(self):
        self.assertEqual(self.w.ack_gate_spin.value(), 8)    # default
        self.w.ack_gate_spin.setValue(3)
        self.assertEqual(self.w.ctx.settings["ack_gate_ops"], 3)
        self.w.ack_gate_spin.setValue(0)
        self.assertEqual(self.w.ctx.settings["ack_gate_ops"], 0)

    def test_all_agents_target_needs_no_selection(self):
        self.w._chat_agent = None
        self.w.rem_target.setCurrentIndex(1)
        self.add("global", 10, 0)
        self.assertEqual(self.w.rem_list.count(), 1)
        self.assertIn("All agents", self.w.rem_list.item(0).text())


if __name__ == "__main__":
    unittest.main()
