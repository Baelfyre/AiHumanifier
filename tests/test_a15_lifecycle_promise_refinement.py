"""Bounded lifecycle and module promise contract regression."""
import unittest
from tests.test_a15_contextual_decisions import _inv
from aihumanifier.unified import run_unified_audit
from aihumanifier.reporting_v02 import validate_v02_report


class A15LifecyclePromiseRefinementTests(unittest.TestCase):
    def check(self, code, rule, expected):
        report = run_unified_audit(_inv({"src/sample.js": code.encode()}))
        validate_v02_report(report)
        validate_v02_report(report, imported=True)
        hits = [o for o in report["observations"] if o["rule_id"] == rule]
        self.assertEqual(len(hits), expected)
        self.assertTrue(all(o["disposition"] == "advisory" for o in hits))
        self.assertEqual(report["assessment"]["total_penalty"], "0.000000")
        return hits

    def test_listener_identity(self):
        for cleanup in ('el.removeEventListener("click", b);',
                        'el.removeEventListener("mouseout", a);',
                        'other.removeEventListener("click", a);',
                        'el.removeEventListener("click", a, true);',
                        'const removeEventListener = 1;',
                        'el.removeEventListener("click", a());'):
            with self.subTest(cleanup=cleanup):
                self.check('function f(el, other, a, b){el.addEventListener("click", a);'+cleanup+'}', "JS-LIF-001", 1)
        for cleanup in ('el.removeEventListener("click", a);',
                        'return ()=>el.removeEventListener("click", a);',
                        'el.removeEventListener("click", a, {capture:false});'):
            with self.subTest(cleanup=cleanup):
                self.check('function f(el, a){el.addEventListener("click", a);'+cleanup+'}', "JS-LIF-001", 0)

    def test_timer_handle_matching(self):
        for code, count in (
            ('function f(cb){const x=setInterval(cb,100);clearInterval(x);}',0),
            ('function f(cb,y){const x=setInterval(cb,100);clearInterval(y);}',1),
            ('function f(cb){return setInterval(cb,100);}',0),
            ('function f(cb){setTimeout(cb,100);}',0),
            ('el.addEventListener("click", cb);',0)):
            with self.subTest(code=code):
                self.check(code,"JS-LIF-001",count)

    def test_stream_handle_matching(self):
        for code,count in (
            ('function f(fs,p){const s=fs.createReadStream(p);s.destroy();}',0),
            ('function f(fs,p,t){const s=fs.createReadStream(p);t.destroy();}',1),
            ('function f(fs,p){const s=fs.createReadStream(p);return s;}',0),
            ('function f(fs,p){const fd=fs.openSync(p);fs.closeSync(fd);}',0)):
            with self.subTest(code=code):
                self.check(code,"JS-LIF-001",count)

    def test_self_cleanup_and_static_events(self):
        for code, count in (
            ('function f(cb){el.addEventListener(\x60click\x60,cb);return ()=>el.removeEventListener("click",cb);}',0),
            ('function f(cb){el.addEventListener(\x60click\x60,cb);return ()=>el.removeEventListener("other",cb);}',1),
            ('function f(){const id=setInterval(()=>clearInterval(id),100);}',0),
            ('function f(other){const id=setInterval(()=>clearInterval(other),100);}',1),
            ('function f(){const id=setInterval(()=>{},100);const unused=()=>clearInterval(id);}',1),
            ('function f(){const once=()=>removeEventListener("click",once);addEventListener("click",once);}',0),
            ('function f(){const once=()=>removeEventListener("other",once);addEventListener("click",once);}',1),
            ('function f(cb){addEventListener("click",cb);removeEventListener("click",cb);}',0),
            ('function f(cb){addEventListener("click",cb);other.removeEventListener("click",cb);}',1)):
            with self.subTest(code=code):
                self.check(code,"JS-LIF-001",count)

    def test_module_promises(self):
        for code,count in (
            ('p.then(cb);',1),
            ('async function work(){return 1;} work();',1),
            ('const work=async()=>1; work();',1),
            ('new Promise(resolve=>resolve(1));',1),
            ('try{p.then(cb);}catch(e){}',1),
            ('p.then(cb).catch(handle);',0),
            ('p.then(cb,handle);',0),
            ('void p.then(cb);',0),
            ('const p2=p.then(cb);',0),
            ('Promise.reject(err);',0),
            ('function f(p){p.then(cb);}',1),
            ('function outer(){async function inner(){} } inner();',0)):
            with self.subTest(code=code):
                hits=self.check(code,"JS-COR-002",count)
                if code.startswith('p.then(cb);'):
                    self.assertEqual(hits[0]["scope_identity"],"module")


if __name__ == "__main__":
    unittest.main()
