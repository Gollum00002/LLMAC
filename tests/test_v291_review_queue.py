
import os, sys, time, json, tempfile, threading, subprocess, unittest
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from helpers import TestHost
from core.state import StateStore, make_default_agent
from core.events import EventBus
from core.sessions import SessionRegistry
from core import search as searchmod
import core.api as api
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LL = os.path.join(ROOT, "llmac.py")
def run_cli(host, args):
    cmd = [sys.executable, LL, "--plain", "--host", "127.0.0.1",
           "--port", str(host.port), "--key", host.key] + args
    return subprocess.run(cmd, capture_output=True, cwd=ROOT, timeout=60)
class TestCoreFixes(unittest.TestCase):
    def test_L13_prune_all_ips(self):
        reg = api.AuthRegistry([{"name":"a","key":"llmac_good"}])
        now = time.monotonic()
        reg._failures = {f"10.0.0.{i}":[now-api._AUTH_WINDOW-1] for i in range(40)}
        reg._failures["9.9.9.9"] = [now]
        with self.assertRaises(api.AuthError):
            reg.authenticate("bad", "9.9.9.9")
        self.assertEqual(set(reg._failures), {"9.9.9.9"})
    def test_L11_backup_preserved(self):
        d = tempfile.mkdtemp(); st = StateStore(d)
        good = {"schema_version":2,"agents":[{"name":"a","key":"k"}],"roots":[],"settings":{}}
        st.save(good); st.save(good)
        open(st.state_path,"w").write("{corrupt")
        st.save(good)
        self.assertTrue(os.path.exists(st.backup_path))
        json.load(open(st.backup_path))
        self.assertTrue(any(x.startswith("state.json.corrupt-") for x in os.listdir(d)))
    def test_M6_sessions_concurrent(self):
        reg = SessionRegistry(); errs=[]
        def worker():
            try:
                for i in range(200):
                    reg.record("a","read",f"p{i}",f"/x/{i}","read")
                    reg.note("a",f"n{i}"); reg.inbox("a",f"m{i}")
                    reg.digest("a"); reg.thread("a"); reg.read_inbox("a",mark=False)
            except Exception as e:
                errs.append(e)
        ts=[threading.Thread(target=worker) for _ in range(6)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(errs, [])
    def test_M1_eventbus_viewer(self):
        bus=EventBus()
        bus.emit("note",{"agent":"A"}); bus.emit("note",{"agent":"B"}); bus.emit("proc_exit",{"id":1})
        evA=bus.wait(0,0.05,viewer="A")
        self.assertIn({"agent":"A"},[e["data"] for e in evA])
        self.assertNotIn({"agent":"B"},[e["data"] for e in evA])
        self.assertTrue(any(e["type"]=="proc_exit" for e in evA))
        self.assertEqual(len(bus.wait(0,0.05)),3)
    def test_M1_http_two_agents(self):
        agents=[make_default_agent("kA_long_key_123","A"),make_default_agent("kB_long_key_456","B")]
        host=TestHost(agents=agents)
        try:
            host.post("/session/note",{"text":"secretB"},key="kB_long_key_456")
            respA,_=host.get("/events?since=0&wait=0",key="kA_long_key_123")
            self.assertTrue(all(e["data"].get("agent")!="B" for e in respA["events"]))
            respB,_=host.get("/events?since=0&wait=0",key="kB_long_key_456")
            self.assertTrue(any(e["type"]=="note" for e in respB["events"]))
        finally:
            host.stop()
    def test_M2_edit_stale_snapshot(self):
        host=TestHost()
        try:
            p=os.path.join(host.root,"f.txt"); open(p,"w").write("alpha\n")
            agent=host.agents[0]; og,opw=api.maybe_gate,api._policy_gates_write
            def fake_gate(ctx,ag,op,summary,detail="",**k): open(p,"w").write("CHANGED\n")
            api.maybe_gate=fake_gate; api._policy_gates_write=lambda ctx:True
            try:
                with self.assertRaises(api.OpBlocked) as cm:
                    api.h_edit(None,host.ctx,agent,{"path":p,"ops":[{"op":"replace","find":"alpha","replace":"beta"}]})
                e=cm.exception
                body=getattr(e,"body",None) or getattr(e,"payload",None) or (e.args[1] if len(e.args)>1 else {})
                self.assertEqual(body.get("error"),"edit_stale_snapshot")
            finally:
                api.maybe_gate,api._policy_gates_write=og,opw
        finally:
            host.stop()
    def test_M5_share_rebuild_race(self):
        host=TestHost()
        try:
            dirs=[]
            for i in range(12):
                d=os.path.join(host.root,f"share{i}"); os.makedirs(d); dirs.append(os.path.realpath(d))
            agent=host.agents[0]
            with ThreadPoolExecutor(max_workers=8) as ex:
                list(ex.map(lambda d: api._auto_approve_share(host.ctx,agent,d,"t"), dirs))
            for d in dirs: self.assertIn(d, host.ctx.sandbox.roots)
        finally:
            host.stop()
    def test_M7_inprocess_deadline(self):
        host=TestHost()
        try:
            open(os.path.join(host.root,"a.txt"),"w").write("alpha\n")
            self.assertIn("matches", searchmod.content_search(host.root,"alpha",time_budget_s=5.0))
            self.assertTrue(searchmod.content_search(host.root,"alpha",time_budget_s=1e-9).get("time_budget_exceeded"))
        finally:
            host.stop()
class TestSlow(unittest.TestCase):
    def test_M7_regex_kill(self):
        host=TestHost()
        try:
            open(os.path.join(host.root,"evil.txt"),"w").write("a"*40+"\n")
            r=searchmod.content_search_budgeted(host.root, r"(a+)+b", time_budget_s=0.3)
            self.assertEqual(r.get("error"),"regex_time_budget_exceeded")
        finally:
            host.stop()
    def test_M14_download_paging(self):
        host=TestHost()
        try:
            data=os.urandom(6*1024*1024); p=os.path.join(host.root,"big.bin"); open(p,"wb").write(data)
            out=os.path.join(host.tmp,"dl.bin")
            r=run_cli(host,["download","--path",p,"--to",out])
            self.assertEqual(r.returncode,0,r.stderr)
            self.assertEqual(open(out,"rb").read(),data)
            self.assertEqual(run_cli(host,["download","--path",p,"--to","-"]).stdout,data)
        finally:
            host.stop()
    def test_M16_continuation_hex(self):
        host=TestHost()
        try:
            p=os.path.join(host.root,"b.bin"); open(p,"wb").write(b"\x00NEEDLE\x00"*5)
            r=run_cli(host,["read","--path",p,"--hex","--find-text","NEEDLE","--max-hits","2"])
            err=r.stderr.decode()
            self.assertIn("--find-hex",err); self.assertNotIn("--find-text",err); self.assertIn("4e4545444c45",err)
        finally:
            host.stop()
    def test_L4_observe_format(self):
        host=TestHost()
        try:
            r=run_cli(host,["screen","observe","--target","primary","--format","png"])
            self.assertEqual(r.returncode,2); self.assertIn(b"observe_format_unsupported",r.stderr)
        finally:
            host.stop()
    def test_L4_text_modifiers(self):
        host=TestHost()
        try:
            r=run_cli(host,["input","text","--text","hi","--modifiers","ctrl"])
            self.assertEqual(r.returncode,2); self.assertIn(b"modifiers_need_key",r.stderr)
        finally:
            host.stop()
    def test_LA_binary_dash(self):
        host=TestHost()
        try:
            data=b"\x00\x01\x02BINARY\xff"*10; p=os.path.join(host.root,"x.bin"); open(p,"wb").write(data)
            self.assertEqual(run_cli(host,["read","--path",p,"--to","-"]).stdout,data)
        finally:
            host.stop()
if __name__=="__main__":
    unittest.main()
