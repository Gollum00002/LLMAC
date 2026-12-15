"""v2.9.3 section 8.6 evidence-dir pins. [A3] tools/apply_86.py has run.
OpBlocked payload lives at .body (verified). Real Sandbox via TestHost;
_shot_dir_base mocked only where the race/propagation requires it."""
import os, sys, unittest
from unittest import mock
_THIS = os.path.dirname(os.path.abspath(__file__)); _PARENT = os.path.dirname(_THIS)
for _p in (_PARENT, _THIS):
    if _p not in sys.path: sys.path.insert(0, _p)
from helpers import TestHost
import core.api as api
from core.api import OpBlocked

def _code(exc): return exc.body["error"]          # NOT args[1]

class TestEvidenceDir86(unittest.TestCase):
    def setUp(self):
        self.h = TestHost(); self.addCleanup(self.h.stop)
        self.root = os.path.realpath(self.h.root)
        self.ctx = self.h.ctx
    def _set(self, d): self.h.settings["screen_shot_dir"] = d

    def test_symlink_leaf_refused_before_base(self):
        real = os.path.join(self.root, "real"); os.mkdir(real)
        link = os.path.join(self.root, "link"); os.symlink(real, link)
        self._set(link)
        with mock.patch.object(api, "_shot_dir_base") as base:
            with self.assertRaises(OpBlocked) as cm: api._shot_dir(self.ctx)
        self.assertEqual(_code(cm.exception), "shot_dir_symlink")
        base.assert_not_called()

    def test_base_refusal_propagates_verbatim(self):
        self._set(self.root)
        sentinel = OpBlocked(403, {"error": "base_code_whatever"})
        with mock.patch.object(api, "_shot_dir_base", side_effect=sentinel):
            with self.assertRaises(OpBlocked) as cm: api._shot_dir(self.ctx)
        self.assertIs(cm.exception, sentinel)

    def test_not_a_directory_refused(self):
        f = os.path.join(self.root, "file"); open(f, "w").close()
        self._set(self.root)
        with mock.patch.object(api, "_shot_dir_base", return_value=f):
            with self.assertRaises(OpBlocked) as cm: api._shot_dir(self.ctx)
        self.assertEqual(_code(cm.exception), "shot_dir_not_dir")

    def test_escape_after_makedirs_refused(self):
        d = os.path.join(self.root, "shots"); self._set(d)
        def fake_base(ctx):
            os.makedirs(d, exist_ok=True)
            assert ctx.sandbox.is_path_allowed(d)   # call 1: True
            return d
        with mock.patch.object(self.ctx.sandbox, "is_path_allowed", side_effect=[True, False]), \
             mock.patch.object(api, "_shot_dir_base", side_effect=fake_base):
            with self.assertRaises(OpBlocked) as cm: api._shot_dir(self.ctx)
        self.assertEqual(_code(cm.exception), "shot_dir_outside_roots")

    def test_returns_resolved_path_parent_symlink_allowed(self):
        parent = os.path.join(self.root, "parent"); os.mkdir(parent)
        plink = os.path.join(self.root, "plink"); os.symlink(parent, plink)
        d = os.path.join(plink, "shots"); os.mkdir(d); self._set(d)
        with mock.patch.object(api, "_shot_dir_base", return_value=d):
            out = api._shot_dir(self.ctx)
        self.assertEqual(out, os.path.realpath(d))

    def test_happy_path_real_dir(self):
        d = os.path.join(self.root, "shots"); os.mkdir(d); self._set(d)
        self.assertEqual(api._shot_dir(self.ctx), d)

    def test_base_returned_symlink_leaf_refused_86a(self):
        real = os.path.join(self.root, "real"); os.mkdir(real)
        link = os.path.join(self.root, "link"); os.symlink(real, link)
        self._set(self.root)
        with mock.patch.object(api, "_shot_dir_base", return_value=link):
            with self.assertRaises(OpBlocked) as cm: api._shot_dir(self.ctx)
        self.assertEqual(_code(cm.exception), "shot_dir_symlink")

if __name__ == "__main__": unittest.main()
