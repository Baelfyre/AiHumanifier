import unittest
from aihumanifier.context_qualification import qualify_context
from aihumanifier.inventory import inventory_git
from aihumanifier.errors import ScopeError,InputError
from tests.helpers import make_repository,make_request

class ContextQualificationTests(unittest.TestCase):
    def test_scoped_metrics_and_rejections(self):
        temp,root,commit=make_repository({"src/a.js":"function helper(x) { return x + 1; }\nfunction target(x) { return helper(x); }\n","outside.js":"const ignored = 3;"})
        self.addCleanup(temp.cleanup)
        request=make_request(root,commit,include=["src"])
        config={"mode":"in_memory_metrics_only","path":"src/a.js","start_byte":36,"byte_budget":4096}
        config["start_byte"]=len("function helper(x) { return x + 1; }\n".encode())
        request["synthetic_render_qualification"]=config
        def inv(): return inventory_git(root,commit,authorization=request,allowed_roots=[root])
        inventory=inv()
        metrics=qualify_context(inventory,request,root,commit)
        self.assertEqual(metrics["selected_blocks"],2)
        self.assertEqual(metrics["count_kind"],"estimated")
        self.assertFalse(metrics["model_delivery"])
        self.assertEqual(metrics,qualify_context(inventory,request,root,commit))
        config["byte_budget"]=1
        with self.assertRaises(ScopeError): qualify_context(inventory,request,root,commit)
        with self.assertRaises(InputError): qualify_context(inv(),request,root,commit)
        config["path"]="outside.js"
        with self.assertRaises(ScopeError): qualify_context(inv(),request,root,commit)

    def test_cli_metrics_only(self):
        import json, os, subprocess, sys
        temp,root,commit=make_repository({"src/a.js":"function helper(x) { return x + 1; }\nfunction target(x) { return helper(x); }\n"})
        self.addCleanup(temp.cleanup)
        request=make_request(root,commit,include=["src"])
        request["synthetic_render_qualification"]={"mode":"in_memory_metrics_only","path":"src/a.js","start_byte":len("function helper(x) { return x + 1; }\n".encode()),"byte_budget":4096}
        request_path=root.parent/"run"/"request.json"
        request_path.write_text(json.dumps(request))
        args=[sys.executable,"-m","aihumanifier","audit","--root",str(root),"--commit",commit,"--allowed-root",str(root),"--request",str(request_path)]
        denied=subprocess.run(args,capture_output=True,text=True)
        self.assertNotEqual(denied.returncode,0)
        result=subprocess.run(args+["--asbe"],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        output=(root.parent/"run"/"report.json").read_text()
        self.assertNotIn("function target",output)
        self.assertNotIn("return helper",output)
        self.assertEqual(json.loads(output)["asbe"]["context_qualification"]["selected_blocks"],2)
        self.assertFalse((root.parent/"run"/"scratch").exists())
