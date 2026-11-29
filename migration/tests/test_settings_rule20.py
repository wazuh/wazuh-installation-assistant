"""Follow-up: the settings converter inside the flow (rules 21 and 22) and rule 20 (saved objects rolled back by
attribute)."""
import contextlib
import filecmp
import io
import json
import os
import re
import shutil
import stat
import tempfile
import unittest
import urllib.parse
from unittest import mock

import helpers

SRC = helpers.SRC
FX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "settings")
CONV = os.path.join(SRC, "converter")
STOCK = os.path.join(CONV, "refs", "stock-4.14.10-ubuntu24")
BASE = os.path.join(CONV, "refs", "base-5.0.0-aio")
SS = helpers.load(os.path.join(SRC, "settings_stage.py"), "settings_stage")
H = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_f2")


def quiet(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        r = fn(*a, **k)
    return r, buf.getvalue()


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="settings-")
        self.v4 = os.path.join(self.t, "v4")
        shutil.copytree(os.path.join(FX, "e1x-aio"), self.v4)
        os.unlink(os.path.join(self.v4, "decisions.json"))
        self.groups = os.path.join(self.t, "groups4")
        shutil.copytree(os.path.join(FX, "groups"), self.groups)
        self.dec = os.path.join(self.t, "decisions.json")
        self.answers = json.load(open(os.path.join(FX, "e1x-aio", "decisions.json")))

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def plan(self, base=BASE):
        return quiet(SS.main, ["plan", "--v4", self.v4, "--stock", STOCK, "--base", base, "--decisions", self.dec,
                               "--work", os.path.join(self.t, "work"), "--groups", self.groups])


class PlanAndDecisions(_Tmp):
    def test_open_questions_become_entries_and_stop_the_run(self):
        rc, out = self.plan()
        self.assertEqual(rc, 3, out)
        d = json.load(open(self.dec))
        # C4's 5 exercise questions; the four options of the removed syslog_output section are one question (F7)
        sec = "ossec.conf:/ossec_config[3]/syslog_output[1]"
        self.assertEqual(sorted(d["settings"]), sorted([i for i in self.answers if not i.startswith(sec + "/")] + [sec]))
        self.assertEqual(sorted(d["settings"][sec]["covers"]), sorted(i for i in self.answers if i.startswith(sec + "/")))
        # F9: the removed section has one possible answer, applied by the tool; every other entry is open
        self.assertEqual((d["settings"][sec]["action"], d["settings"][sec]["decided_by"]), ("omit", "tool"))
        self.assertTrue(all(e["action"] is None for k, e in d["settings"].items() if k != sec))
        self.assertIn("DECISIONS NEEDED", out)

    def test_answers_are_kept_and_the_plan_passes(self):
        self.plan()
        d = json.load(open(self.dec))
        d["settings"].update(self.answers)
        json.dump(d, open(self.dec, "w"))
        rc, out = self.plan()
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.load(open(self.dec))["settings"]["local_internal_options.conf:/line[21]/monitord.day_wait"]["action"], "replace")

    def test_an_answer_this_run_does_not_need_is_not_passed_to_the_converter(self):
        """The converter refuses unused decision ids; the flow keeps answers for questions another base raised."""
        d = {"settings": dict(self.answers, **{"ossec.conf:/ossec_config[9]/cluster[1]/key[1]": {"action": "omit", "reason": "x"}})}
        json.dump(d, open(self.dec, "w"))
        rc, out = self.plan()
        self.assertEqual(rc, 0, out)
        # without the filtering: the converter alone refuses the same file
        os.makedirs(os.path.join(self.t, "raw"))
        json.dump(d["settings"], open(os.path.join(self.t, "raw", "d.json"), "w"))
        rc2, txt = SS._run(SS.manager_args(self.v4, STOCK, BASE) + ["--decisions", os.path.join(self.t, "raw", "d.json"), "--out", os.path.join(self.t, "raw", "o")])
        self.assertEqual(rc2, 1)
        self.assertIn("Unused decision ids", txt)

    def test_convert_refuses_while_open_and_writes_the_merged_files_when_answered(self):
        out = os.path.join(self.t, "cand")
        rc, txt = quiet(SS.main, ["convert", "--v4", self.v4, "--stock", STOCK, "--base", BASE, "--decisions", self.dec, "--out", out])
        self.assertEqual(rc, 3)
        self.assertFalse(os.path.exists(out))
        d = json.load(open(self.dec))
        d["settings"].update(self.answers)
        json.dump(d, open(self.dec, "w"))
        rc, txt = quiet(SS.main, ["convert", "--v4", self.v4, "--stock", STOCK, "--base", BASE, "--decisions", self.dec, "--out", out])
        self.assertEqual(rc, 0, txt)
        self.assertIn("wazuh_modules.manager_task_log_day_wait=10", open(os.path.join(out, "wazuh-manager-internal-options.conf")).read())
        key = lambda p: re.search(r"<key>([^<]*)</key>", open(p).read()).group(1)     # rule 21: the installed key stays
        self.assertEqual(key(os.path.join(out, "wazuh-manager.conf")), key(os.path.join(BASE, "wazuh-manager.conf")))


class StageCheckRestore(_Tmp):
    def _installed(self):
        inst = os.path.join(self.t, "installed")
        os.makedirs(inst)
        targets = {}
        for name in ("wazuh-manager.conf", "wazuh-manager-internal-options.conf", "api.yaml"):
            shutil.copy(os.path.join(BASE, name), os.path.join(inst, name))
            os.chmod(os.path.join(inst, name), 0o640)
            targets[name] = os.path.join(inst, name)
        cand = os.path.join(self.t, "cand")
        os.makedirs(cand)
        for name in targets:
            open(os.path.join(cand, name), "w").write("converted " + name + "\n")
        return inst, cand, targets

    def apply(self, cand, targets, check="true", validate=None):
        argv = ["apply", "--candidate", cand, "--saved", os.path.join(self.t, "saved"), "--targets", json.dumps(targets), "--check-cmd", check]
        if validate:
            argv += ["--validate-cmd", validate]
        return quiet(SS.main, argv)

    def test_a_failed_check_puts_the_saved_files_back_rule_22(self):
        inst, cand, targets = self._installed()
        rc, out = self.apply(cand, targets, check="false")
        self.assertEqual(rc, 1)
        self.assertIn("CHECK FAILED", out)
        for name, p in targets.items():
            self.assertTrue(filecmp.cmp(p, os.path.join(BASE, name), shallow=False), name)
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o640)

    def test_a_passing_check_leaves_the_converted_files_with_the_installed_mode(self):
        inst, cand, targets = self._installed()
        rc, out = self.apply(cand, targets)
        self.assertEqual(rc, 0, out)
        for name, p in targets.items():
            self.assertEqual(open(p).read(), "converted " + name + "\n")
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o640)

    def test_the_first_saved_copy_is_kept_on_a_rerun(self):
        inst, cand, targets = self._installed()
        self.apply(cand, targets)                 # staged; a kill before the restart, then the rerun
        rc, out = self.apply(cand, targets, check="false")
        self.assertIn("already saved", out)
        self.assertTrue(filecmp.cmp(targets["api.yaml"], os.path.join(BASE, "api.yaml"), shallow=False))

    def test_a_candidate_that_does_not_validate_is_never_staged(self):
        inst, cand, targets = self._installed()
        rc, out = self.apply(cand, targets, validate="false")
        self.assertEqual(rc, 1)
        self.assertTrue(filecmp.cmp(targets["wazuh-manager.conf"], os.path.join(BASE, "wazuh-manager.conf"), shallow=False))


class GroupPasses(_Tmp):
    def run_groups(self, phase, versions=None, dry=False):
        shared = os.path.join(self.t, "shared")
        for g in os.listdir(self.groups):
            os.makedirs(os.path.join(shared, g), exist_ok=True)
        argv = ["groups", "--phase", phase, "--groups", self.groups, "--decisions", self.dec, "--work", os.path.join(self.t, "w-" + phase),
                "--shared", shared] + (["--versions", json.dumps(versions)] if versions else []) + (["--dry-run"] if dry else [])
        uploads = []
        with mock.patch.object(SS, "upload_group_conf", lambda g, data: uploads.append((g, data)) or (200, {"error": 0})):
            rc, out = quiet(SS.main, argv)
        return rc, out, uploads, shared

    def test_pre_upgrade_removes_what_4x_refuses_and_carries_named_files(self):
        rc, out, uploads, shared = self.run_groups("pre-upgrade")
        self.assertEqual(rc, 0, out)
        up = dict(uploads)
        self.assertNotIn(b"prefilter_cmd", up["c4-audit"])                 # a 4.x agent refuses its whole configuration with it
        self.assertIn(b"system_audit", up["c4-audit"])                     # kept for 4.x agents until they upgrade
        self.assertNotIn("default", up)                                    # default's agent.conf is the identity import's
        self.assertTrue(os.path.exists(os.path.join(shared, "c4-audit", "c4_audit_rcl.txt")))
        self.assertTrue(os.path.exists(os.path.join(shared, "default", "rootkit_files.txt")))

    def test_post_upgrade_only_for_groups_whose_agents_all_run_5x(self):
        _, _, _, shared = self.run_groups("pre-upgrade")
        versions = {"acme-web": {"002": "Wazuh v4.14.10"}, "c4-audit": {"001": "Wazuh v5.0.0", "002": "Wazuh v5.0.0"},
                    "default": {"001": "Wazuh v5.0.0"}}
        rc, out, uploads, shared = self.run_groups("post-upgrade", versions)
        self.assertEqual(rc, 0, out)
        up = dict(uploads)
        self.assertNotIn("acme-web", up)
        self.assertIn("agents below 5.0: ['002']", out)
        self.assertNotIn(b"system_audit", up["c4-audit"])
        self.assertFalse(os.path.exists(os.path.join(shared, "default", "rootkit_files.txt")))   # listed for deletion

    def test_major_version(self):
        self.assertEqual([SS.major(v) for v in ("Wazuh v5.0.0", "v4.14.10", None, "")], [5, 4, None, None])








class _FakeDashboard:
    """Saved objects as OpenSearch Dashboards keeps them: _find, _import (no overwrite: conflicts), GET, PUT (attributes
    merged, nested objects too), plus the history alias and the field list the dashboard step asks for."""

    def __init__(self):
        self.objs, self.calls = {}, []

    def http(self, method, url, user=None, password=None, token=None, body=None, headers=None, timeout=120):
        u = urllib.parse.urlparse(url)
        self.calls.append((method, u.path + ("?" + u.query if u.query else "")))
        if u.path.startswith("/_cat/aliases"):
            return 200, json.dumps([{"alias": "wazuh-findings-v5-legacy-4x", "index": "wazuh-legacy-4x-alerts-2026.11"}]).encode()
        if u.path == "/api/saved_objects/_find":
            return 200, json.dumps({"saved_objects": [dict(o, id=i[1], type=i[0]) for i, o in self.objs.items()]}).encode()
        if u.path == "/api/saved_objects/_import":
            payload = body.decode().split("\r\n\r\n", 1)[1].rsplit("\r\n--", 1)[0]
            over = "overwrite=true" in u.query
            errors = []
            for line in payload.splitlines():
                if line.strip():
                    o = json.loads(line)
                    k = (o["type"], o["id"])
                    if k in self.objs and not over:
                        errors.append({"id": o["id"], "error": {"type": "conflict"}})
                    else:
                        self.objs[k] = {"attributes": o["attributes"]}
            return 200, json.dumps({"success": not errors, "errors": errors}).encode()
        if u.path.startswith("/api/index_patterns/_fields_for_wildcard"):
            return 200, json.dumps({"fields": [{"name": "a"}]}).encode()
        m = re.match(r"^/api/saved_objects/([^/]+)/(.+)$", u.path)
        if m:
            k = (m.group(1), urllib.parse.unquote(m.group(2)))
            if k not in self.objs:
                return 404, b"{}"
            if method == "GET":
                return 200, json.dumps(self.objs[k]).encode()
            if method == "PUT":
                def merge(a, b):
                    for x, y in b.items():
                        if isinstance(y, dict) and isinstance(a.get(x), dict):
                            merge(a[x], y)
                        else:
                            a[x] = y
                merge(self.objs[k]["attributes"], json.loads(body)["attributes"] if isinstance(body, (bytes, str)) else body["attributes"])
                return 200, b"{}"
        return 404, b"{}"


NDJSON = [
    {"type": "index-pattern", "id": "wazuh-alerts-*", "attributes": {"title": "wazuh-alerts-*", "timeFieldName": "timestamp", "fields": "[]"}},
    {"type": "search", "id": "s1", "attributes": {"title": "high", "columns": ["rule.level"], "sort": [["timestamp", "desc"]],
                                                   "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "rule.level >= 10", "language": "kuery"}})}}},
]




if __name__ == "__main__":
    unittest.main()
