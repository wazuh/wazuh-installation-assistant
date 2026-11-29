"""OF1: offline fixes to the merged tool after the end-to-end runs and the design decisions of 2026-11-24."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

import helpers

SRC = helpers.SRC
MIGRATE = os.path.join(SRC, 'migrate.sh')

IS = helpers.load(os.path.join(SRC, "identity_stage.py"), "of1_identity_stage")


def quiet(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        r = fn(*a, **k)
    return r, buf.getvalue()


def write(p, content):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb" if isinstance(content, bytes) else "w") as f:
        f.write(content)
    return p


# ------------------------------------------------------------------------------------------------ 1. E2-deb G2
class IdentityRestartThroughTheUnitG2(unittest.TestCase):
    """The identity stage restarts the manager with systemctl, so its daemons live in wazuh-manager.service."""

    def restart(self, mod, env):
        t = tempfile.mkdtemp()
        try:
            b = os.path.join(t, "bin")
            os.makedirs(b)
            write(os.path.join(b, "systemctl"), "#!/bin/sh\nexit 0\n")
            os.chmod(os.path.join(b, "systemctl"), 0o755)
            ran = []

            def fake_run(cmd, **k):
                ran.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, "", "")

            def up(*a, **k):
                raise urllib.error.HTTPError("https://localhost:55000/", 401, "unauthorized", {}, None)
            e = dict(os.environ, PATH=b + ":" + os.environ["PATH"], **env)
            with mock.patch.dict(os.environ, e, clear=True), mock.patch.object(mod.subprocess, "run", fake_run), \
                    mock.patch.object(mod.urllib.request, "urlopen", up), mock.patch.object(mod, "log", lambda m: None):
                st = mod.State(os.path.join(t, "st"))
                mod.restart_manager(st, "test")
            return ran
        finally:
            shutil.rmtree(t, ignore_errors=True)

    def test_the_stage_restarts_through_the_unit(self):
        ran = self.restart(IS, {"MIG_ASSUME_SYSTEMD": "1"})
        self.assertEqual(ran[0][1:], ["restart", "wazuh-manager"], ran)
        self.assertTrue(ran[0][0].endswith("systemctl"), ran)


    def test_without_systemd_the_control_script_stays(self):
        with mock.patch.object(IS.shutil, "which", lambda n: None):
            self.assertEqual(IS.restart_cmd(), [IS.CONTROL, "restart"])


# ------------------------------------------------------------------------------------------------ 2. E2-deb G4


# ------------------------------------------------------------------------------------------------ 3. E2-deb G5
SS = helpers.load(os.path.join(SRC, "settings_stage.py"), "of1_settings_stage")




# ------------------------------------------------------------------------------------------------ 4. E2-deb G6
FX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "settings")
STOCK = os.path.join(SRC, "converter", "refs", "stock-4.14.10-ubuntu24")
BASE = os.path.join(SRC, "converter", "refs", "base-5.0.0-aio")
DAY_WAIT = "local_internal_options.conf:/line[21]/monitord.day_wait"


class DecisionsCarryTheirQuestionG6(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="of1-settings-")
        self.v4 = os.path.join(self.t, "v4")
        shutil.copytree(os.path.join(FX, "e1x-aio"), self.v4)
        self.answers = json.load(open(os.path.join(self.v4, "decisions.json")))
        os.unlink(os.path.join(self.v4, "decisions.json"))
        self.dec = os.path.join(self.t, "decisions.json")
        del SS.REFUSED[:]

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def plan(self, mod):
        return quiet(mod.main, ["plan", "--v4", self.v4, "--stock", STOCK, "--base", BASE, "--decisions", self.dec,
                                "--work", os.path.join(self.t, "work")])

    def test_an_open_entry_carries_what_is_asked_the_range_and_each_answer(self):
        rc, out = self.plan(SS)
        self.assertEqual(rc, 3, out)
        q = json.load(open(self.dec))["settings"][DAY_WAIT]["question"]
        self.assertIn("would stop", q["asks"])
        self.assertEqual(q["allowed"], "an integer from 1 to 600 (the 5.x build's range table)")
        self.assertEqual(sorted(q["answers"]), ["keep", "omit", "replace"])
        self.assertIn("open: settings / %s: Read by" % DAY_WAIT, out)


    def answer_keep(self):
        a = dict(self.answers)
        a[DAY_WAIT] = {"action": "keep", "reason": "we want 4.x's value"}      # 4.x's value is out of 5.0's range
        json.dump({"settings": a}, open(self.dec, "w"))

    def test_a_refused_answer_says_why_points_at_the_entry_and_reopens_it(self):
        self.answer_keep()
        rc, out = self.plan(SS)
        self.assertEqual(rc, 3, out)
        self.assertIn("REFUSED ANSWER in %s: settings / %s: the converter refused this answer: Decision value does not satisfy" % (self.dec, DAY_WAIT), out)
        e = json.load(open(self.dec))["settings"][DAY_WAIT]
        self.assertIsNone(e["action"])
        self.assertEqual(e["refused"]["answer"]["action"], "keep")
        self.assertIn("range", e["question"]["asks"])
        others = [k for k in self.answers if k != DAY_WAIT]
        self.assertTrue(all(json.load(open(self.dec))["settings"][k]["action"] for k in others))   # the other answers stand


    def test_an_answer_without_a_reason_is_taken(self):
        # F9 (design point 4): a reason is optional; before, this answer was refused by name
        a = dict(self.answers)
        a[DAY_WAIT] = {"action": "replace", "value": "10", "reason": " "}
        json.dump({"settings": a}, open(self.dec, "w"))
        rc, out = self.plan(SS)
        self.assertNotIn("every answer needs a non-empty", out)
        self.assertEqual(json.load(open(self.dec))["settings"][DAY_WAIT]["action"], "replace")


# ------------------------------------------------------------------------------------------------ 5. E2-deb G7


# ------------------------------------------------------------------------------------------------ 6. E2-deb G9
H = helpers.load(os.path.join(SRC, "mig_helper.py"), "of1_mig_helper")


class DefaultGroupPassWithNeverConnectedG9(unittest.TestCase):
    AGENTS = [{"id": "000", "group": []}, {"id": "001", "status": "never_connected", "group": ["default"]},
              {"id": "002", "version": "Wazuh v5.0.0", "status": "active", "group": ["default", "acme-linux"]}]

    def groups(self, mod_ss, mod_h):
        t = tempfile.mkdtemp(prefix="of1-groups-")
        try:
            g = os.path.join(t, "groups4")
            shutil.copytree(os.path.join(FX, "groups"), g)
            v = json.dumps(mod_h.group_versions_of(self.AGENTS))
            rc, out = quiet(mod_ss.main, ["groups", "--phase", "post-upgrade", "--groups", g, "--decisions", os.path.join(t, "d.json"),
                                          "--work", os.path.join(t, "w"), "--shared", os.path.join(t, "shared"), "--versions", v, "--dry-run"])
            return rc, out, json.loads(out.strip().splitlines()[-1])
        finally:
            shutil.rmtree(t, ignore_errors=True)

    def test_default_gets_its_pass_when_only_never_connected_agents_are_below_5(self):
        rc, out, res = self.groups(SS, H)
        self.assertIn("default", [x["group"] for x in res["applied"]], out)
        self.assertNotIn("default", res["left"])
        self.assertIn("never-connected agent(s) ['001'] do not hold the post-upgrade pass back", out)


    def test_an_agent_that_reported_4x_still_holds_the_group(self):
        self.AGENTS = self.AGENTS + [{"id": "003", "version": "Wazuh v4.14.10", "status": "disconnected", "group": ["default"]}]
        rc, out, res = self.groups(SS, H)
        self.assertIn("default", res["left"], out)

    def test_the_api_query_asks_for_the_status(self):
        self.assertIn("select=id,version,group,status", open(os.path.join(SRC, "mig_helper.py")).read())


# ------------------------------------------------------------------------------------------------ 7. decision 3


# ------------------------------------------------------------------------------------------------ 8. decision 5b
def ism(pid, patterns, states, default="hot"):
    return {"_id": pid, "policy": {"policy_id": pid, "default_state": default, "states": states,
                                   "ism_template": [{"index_patterns": patterns}] if patterns else None}}


HOT_DELETE = lambda age: [{"name": "hot", "actions": [], "transitions": [{"state_name": "delete", "conditions": {"min_index_age": age}}]},
                          {"name": "delete", "actions": [{"delete": {}}], "transitions": []}]




# ------------------------------------------------------------------------------------------------ 9. decision 5a


# ------------------------------------------------------------------------------------------------ 10. decision 10
HL = helpers.load(os.path.join(SRC, "history_load.py"), "of1_history_load", extra_path=SRC)


class FakeIndexer:
    """The indexer as the loader sees it: _nodes/stats/breaker answers from a script of parent-breaker use, _bulk refuses
    as scripted (a whole-request circuit_breaking_exception, then one document refused inside a batch), else creates."""

    def __init__(self, breaker_use, bulk_script, clock):
        self.use, self.script, self.clock = list(breaker_use), list(bulk_script), clock
        self.log, self.created = [], set()

    def __call__(self, method, path, body=None, timeout=600):
        if path.startswith("/_nodes/stats/breaker"):
            u = self.use.pop(0) if len(self.use) > 1 else self.use[0]
            self.log.append(("breaker", self.clock.t, u))
            return 200, {"nodes": {"n1": {"name": "node-1", "breakers": {"parent": {"limit_size_in_bytes": 1000, "estimated_size_in_bytes": int(u * 1000)}}}}}
        if "/_bulk" in path:
            lines = body.split(b"\n")
            acts = [json.loads(l) for l in lines[0::2] if l.strip()]
            step = self.script.pop(0) if self.script else "ok"
            self.log.append(("bulk", self.clock.t, step, len(acts)))
            if step == "cbe":
                return 429, {"error": {"type": "circuit_breaking_exception", "reason": "[parent] Data too large"}, "status": 429}
            items = []
            for i, x in enumerate(acts):
                if step == "item429" and i == 0:
                    items.append({"create": {"status": 429, "_id": x["create"]["_id"], "error": {"type": "circuit_breaking_exception"}}})
                else:
                    self.created.add(x["create"]["_id"])
                    items.append({"create": {"status": 201, "_id": x["create"]["_id"], "_index": x["create"]["_index"]}})
            return 200, {"errors": step != "ok", "items": items}
        return 404, {}


class _Clock:
    def __init__(self):
        self.t, self.sleeps = 0.0, []

    def sleep(self, s):
        self.sleeps.append(s)
        self.t += s

    def now(self):
        return self.t


class _LoaderBundle(unittest.TestCase):
    """A one-file history bundle (5 alerts of one day) and a load through a fake indexer."""
    DOC = {"timestamp": "2026-01-02T03:04:05.000+0000", "rule": {"id": "5501", "level": 3, "description": "x", "groups": ["pam"]},
           "agent": {"id": "001", "name": "a"}, "manager": {"name": "m"}, "full_log": "hello", "location": "/var/log/auth.log"}

    def setUp(self):
        import gzip
        self.t = tempfile.mkdtemp(prefix="of1-loader-")
        os.makedirs(os.path.join(self.t, "data"))
        with gzip.open(os.path.join(self.t, "data", "f1.ndjson.gz"), "wb") as f:
            for i in range(5):
                f.write(json.dumps({"_id": "d%d" % i}).encode() + b"\n" + json.dumps(dict(self.DOC, id=str(i))).encode() + b"\n")
        self.f = {"index": "wazuh-alerts-4.x-2026.01.02", "file": "data/f1.ndjson.gz", "docs": 5}
        write(os.path.join(self.t, "manifest.json"), json.dumps({"indices": {self.f["index"]: {"docs_expected": 5, "complete": True, "files": [self.f]}}}))

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def load(self, mod, use, script, **kw):
        clock = _Clock()
        fake = FakeIndexer(use, script, clock)
        a = mock.Mock(cluster_name="wazuh", agent_ids="carried", agent_registry=None, bulk_docs=2, bulk_bytes=1 << 20, **kw)
        b = mod.Bundle(self.t)
        rej = {"lock": __import__("threading").Lock(), "f": io.StringIO()}
        p = [mock.patch.object(getattr(mod, "hm", mod), "Api", lambda a_: fake), mock.patch.object(mod.time, "sleep", clock.sleep),
             mock.patch.object(mod, "load_registry", lambda a_: {})]
        if hasattr(mod, "SLEEP"):
            p += [mock.patch.object(mod, "SLEEP", clock.sleep), mock.patch.object(mod, "CLOCK", clock.now)]
        with contextlib.ExitStack() as st:
            for x in p:
                st.enter_context(x)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                try:
                    stats = mod.load_file(a, b, self.f, mod._NoState(), rej)
                except RuntimeError as e:
                    stats = e
        return stats, fake, clock, buf.getvalue()



class LoaderBacksOffBeforeTheBreakerDecision10(_LoaderBundle):
    def test_the_load_pauses_while_the_parent_breaker_is_high(self):
        stats, fake, clock, out = self.load(HL, [0.97, 0.99, 0.60], [], breaker_max=0.85, breaker_wait_max=1800)
        first_bulk = next(e for e in fake.log if e[0] == "bulk")
        self.assertEqual([e[2] for e in fake.log if e[0] == "breaker"][:3], [0.97, 0.99, 0.60])
        self.assertGreaterEqual(first_bulk[1], 6.0)            # 2 s + 4 s of pause before anything was sent
        self.assertIn("parent at 97.0 % of its limit on node-1", out)
        self.assertEqual(len(fake.created), 5)
        self.assertEqual(stats["paused_s"], 6.0)


    def test_a_circuit_breaking_exception_is_retried_with_backoff(self):
        stats, fake, clock, out = self.load(HL, [0.10], ["cbe", "cbe", "item429"], breaker_max=0.85, breaker_wait_max=1800)
        self.assertNotIsInstance(stats, Exception, out)
        self.assertEqual(len(fake.created), 5)
        self.assertEqual(stats["refused_batches"], 2)
        self.assertEqual(stats["retried"], 1)
        self.assertEqual(clock.sleeps[:3], [1.0, 2.0, 4.0])      # doubling backoff, then the item retry


    def test_pressure_that_never_ends_stops_the_load_resumable(self):
        stats, fake, clock, out = self.load(HL, [0.99], [], breaker_max=0.85, breaker_wait_max=120)
        self.assertIsInstance(stats, RuntimeError)
        self.assertIn("resumes with the same command", str(stats))
        self.assertFalse(fake.created)

    def test_an_unreadable_breaker_does_not_stop_the_load(self):
        class NoStats(FakeIndexer):
            def __call__(self, method, path, body=None, timeout=600):
                if path.startswith("/_nodes/stats"):
                    return 403, {"error": "no permissions"}
                return super().__call__(method, path, body, timeout)
        with mock.patch(__name__ + ".FakeIndexer", NoStats):
            stats, fake, clock, out = self.load(HL, [0.10], [], breaker_max=0.85, breaker_wait_max=1800)
        self.assertEqual(len(fake.created), 5, (stats, out))
        self.assertIn("cannot read _nodes/stats/breaker (HTTP 403)", out)


# ------------------------------------------------------------------------------------------------ 11. decision 9


class ScrollingIndexer(FakeIndexer):
    """A restored 4.x daily copy on the 5.0 indexer, served by scroll pages of two."""

    def __init__(self, docs, clock):
        FakeIndexer.__init__(self, [0.1], [], clock)
        self.docs, self.pos, self.bodies, self.cleared = docs, 0, [], False

    def page(self):
        h = self.docs[self.pos:self.pos + 2]
        self.pos += 2
        return 200, {"_scroll_id": "s1", "hits": {"hits": [{"_id": i, "_source": d} for i, d in h]}}

    def __call__(self, method, path, body=None, timeout=600):
        if "/_search?scroll=" in path:
            return self.page()
        if path == "/_search/scroll":
            return (200, {}) if method == "DELETE" and not setattr(self, "cleared", True) else self.page()
        if "/_bulk" in path:
            self.bodies.append(body)
        return super().__call__(method, path, body, timeout)




def types_ns(**k):
    import types
    return types.SimpleNamespace(**k)


# ------------------------------------------------------------------------------------------------ 12. latest 4.14.x only


if __name__ == "__main__":
    unittest.main()
