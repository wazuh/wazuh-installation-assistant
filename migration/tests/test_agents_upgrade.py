"""The agents: their move to 5.x, --upgrade-agents and its waves (Windows first), the package location, the wait lines
and the upgrade report."""
from unittest import mock
import contextlib
import fakehost
import helpers
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
import unittest.mock

from cases import (_ScreensLab, _Lab, _Lab_2, _Screen, _Upgrade, CLEAN, CON, CON_3, CONSOLE, DEFAULT, FU, FU_13, FU_2,
    FU_4, FU_5, FU_6, FU_7, FU_8, H_6 as H, IS, IS_5, IS_6, MH_2 as MH, MH_3, NIGHTLY, NOWPK, PCI, PUBLISHED_WPK, quiet,
    quiet_3, RAW, rbac_touch, README, guide, REPORT, SAMPLE_2 as SAMPLE, screen_lines, SHORT, SRC, SS)


class AnHonestAgentUpgrade(_Lab):
    def setUp(self):
        super().setUp()
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))

    def test_no_package_asks_where_they_are_once_and_then_upgrades(self):
        """The packages' place is asked once in plain words (no URL, no hidden variable); answered, it runs."""
        rc, out = self.lab.import_("--upgrade-agents", FAKE_NO_PACKAGES="1")
        self.assertEqual(rc, 3, out)
        self.assertNotIn("Agents upgraded", out)
        self.assertNotIn("HTTP 403", out)
        self.assertIn("The Wazuh 5.0.4 agent packages could not be downloaded from packages.wazuh.com", out)
        self.assertIn('section "agent-packages", "packages"', out)
        self.assertEqual(self.v5()["agents"]["001"][2], "4.14.11")
        dec = os.path.join(self.lab.home(self.lab.v5root), "import", "decisions.json")
        d = json.load(open(dec))
        d["agent-packages"][0]["location"] = "https://packages-dev.example/wpk/"
        json.dump(d, open(dec, "w"))
        rc, out = self.lab.import_("--upgrade-agents", FAKE_NO_PACKAGES="1")
        self.assertEqual(rc, 4, out)     # some agents stay on Wazuh 4.x: a partial upgrade exits 4
        self.assertIn("Agent upgrade finished: 2 of 3 agent(s) upgraded.", out)

    def test_no_agent_upgraded_is_never_a_success(self):
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", []))
        rc, out = self.lab.import_("--upgrade-agents")
        self.assertEqual(rc, 1, out)
        self.assertIn("No agent was upgraded (3 agent(s) checked)", out)

    def test_packages_given_or_found_upgrade_and_leave_no_copy_of_the_configuration(self):
        rc, out = self.lab.import_("--upgrade-agents", "--packages", "https://packages-dev.example/wpk/", FAKE_NO_PACKAGES="1")
        self.assertEqual(rc, 4, out)     # some agents stay on Wazuh 4.x: a partial upgrade exits 4
        self.assertIn("The agent packages: https://packages-dev.example/wpk/.", out)
        self.assertIn("Agent upgrade finished: 2 of 3 agent(s) upgraded.", out)
        self.assertFalse(os.path.exists(os.path.join(self.lab.v5root, "etc/wazuh-manager/wazuh-manager.conf.pre-wpk")))
        self.assertIn("<wpk_repository>https://packages-dev.example/wpk/</wpk_repository>",
                      open(os.path.join(self.lab.v5root, "etc/wazuh-manager/wazuh-manager.conf")).read())

    def test_an_artifact_urls_file_in_root_is_found(self):
        fakehost.write(os.path.join(self.lab.v5root, "root", "artifact_urls.yaml"),
                       'wazuh_wpk_deb_amd64: "https://packages-dev.example/x/wpk/linux/deb/amd64/a.wpk"\n'
                       'wazuh_wpk_windows: "https://packages-dev.example/x/wpk/windows/b.wpk"\n')
        rc, out = self.lab.import_("--upgrade-agents", FAKE_NO_PACKAGES="1")
        self.assertEqual(rc, 4, out)     # some agents stay on Wazuh 4.x: a partial upgrade exits 4
        self.assertIn("The agent packages: packages-dev.example/x/wpk/ (read from", out)

    def run_log(self):
        logs = os.path.join(self.lab.home(self.lab.v5root), "import", "logs")
        return "".join(open(os.path.join(logs, x)).read() for x in sorted(os.listdir(logs)) if x.startswith("run-"))

    def assert_nothing_set(self, out):
        """No <wpk_repository> written, no manager restarted for it, no location kept for later runs."""
        self.assertNotIn("<wpk_repository>", open(os.path.join(self.lab.v5root, "etc/wazuh-manager/wazuh-manager.conf")).read())
        self.assertNotIn("restarted", out)
        self.assertFalse(os.path.exists(os.path.join(self.lab.home(self.lab.v5root), "import", "fleet", "packages-location")))
        self.assertIn("agent upgrade packages: the manager's default repository", self.run_log())

    def test_the_published_location_given_sets_nothing(self):
        """#1300: packages.wazuh.com/production/5.x/wpk/ is the Wazuh 5.0.4 manager's default: given with --packages, the
        tool wrote it as <wpk_repository> and restarted the manager, and the 4.14 step then looked for its package there."""
        rc, out = self.lab.import_("--upgrade-agents", "--packages", "https://packages.wazuh.com/production/5.x/wpk/")
        self.assertEqual(rc, 4, out)     # some agents stay on Wazuh 4.x: a partial upgrade exits 4
        self.assertIn("Agent upgrade finished: 2 of 3 agent(s) upgraded.", out)
        self.assert_nothing_set(out)

    def test_a_published_artifact_urls_file_sets_nothing(self):
        """#1300: the artifact_urls.yaml of a published release names its packages in packages.wazuh.com/production/5.x/wpk/."""
        fakehost.write(os.path.join(self.lab.v5root, "root", "artifact_urls.yaml"), PUBLISHED_WPK)
        rc, out = self.lab.import_("--upgrade-agents")
        self.assertEqual(rc, 4, out)     # some agents stay on Wazuh 4.x: a partial upgrade exits 4
        self.assertIn("The agent packages: packages.wazuh.com/production/5.x/wpk/ (read from", out)
        self.assert_nothing_set(out)

    def test_the_old_5x_location_is_not_the_default(self):
        """#1300: packages.wazuh.com/5.x/wpk/ is not where Wazuh 5.0.4 looks: given, it is set like any other location."""
        rc, out = self.lab.import_("--upgrade-agents", "--packages", "packages.wazuh.com/5.x/wpk/")
        self.assertEqual(rc, 4, out)     # some agents stay on Wazuh 4.x: a partial upgrade exits 4
        self.assertIn("<wpk_repository>packages.wazuh.com/5.x/wpk/</wpk_repository>",
                      open(os.path.join(self.lab.v5root, "etc/wazuh-manager/wazuh-manager.conf")).read())


class UpgradeWordsAndArchitecture(unittest.TestCase):
    def test_a_windows_agent_without_architecture_gets_the_one_windows_package(self):
        self.assertEqual(FU.no_arch("windows"), (None, "x86_64"))
        why, arch = FU.no_arch("ubuntu")
        self.assertEqual(arch, "")
        self.assertIn("upgrade it by hand", why)

    def test_the_moved_address_is_said_in_plain_words_with_a_documented_option(self):
        text = open(os.path.join(SRC, "fleet-upgrade.py")).read()
        self.assertIn("which the Wazuh 5.0.4 certificate does not carry", text)     # Words per case (moved, name, here)
        self.assertIn("--agents-moved", text)
        m = open(os.path.join(SRC, "migrate.sh")).read()
        self.assertIn("--agents-moved)", m)      # With the IDs of the agents moved (--moved), not --allow-cert-mismatch
        import subprocess
        h = subprocess.run(["bash", os.path.join(SRC, "migrate.sh"), "--help"], stdout=subprocess.PIPE, timeout=60).stdout.decode()
        self.assertIn("--agents-moved", h)


class PlainUpgradeWords(unittest.TestCase):
    def test_no_address_or_http_code_in_the_reason_on_screen(self):
        t = open(os.path.join(SRC, "fleet-upgrade.py")).read()
        self.assertIn('e["skip"] = f"could not download the Wazuh {target} agent package for {platform}/{arch}"', t)


class UpgradeScreen(_ScreensLab):
    """J-C for --upgrade-agents: the wait keeps its line a minute; its end: the counts, then one "To do later" list for the
    agents left on Wazuh 4.x with what to do, and the by-hand option in one line."""

    def setUp(self):
        super().setUp()
        f, _ = self.export()
        self.import_(f)

    def test_the_end_is_counts_then_to_do_then_the_report(self):
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.import_("--upgrade-agents", "--quiet", FAKE_NEVER="003", FAKE_NAME_AGENTS="001:mgr2.acme.lab")
        self.assertEqual(rc, 4, out)     # some agents stay on Wazuh 4.x: a partial upgrade exits 4
        lines = screen_lines(out)
        self.assertEqual(lines[0], "Upgrading your agents to Wazuh 5.0.4")
        i = next(k for k, l in enumerate(lines) if l.startswith("Agent upgrade finished:"))
        self.assertEqual(lines[i], "Agent upgrade finished: 1 of 2 agent(s) upgraded.")
        self.assertEqual(lines[i + 1], "To do later:")
        # J1: the short screen gives the first words and where the rest is; report.md has the whole line
        self.assertEqual(lines[i + 2], '  1. 001 (web-01) uses the name mgr2.acme.lab (report.md, "Agent upgrade", item 1)')
        # The action first, each way with its command (the certificate too, nothing changed on the agent)
        self.assertRegex(open(self.home5("report.md")).read(), r"(?m)001 \(web-01\) uses the name mgr2\.acme\.lab: change its manager address to \S+, "
                                       r"then run: sudo \S+ import --upgrade-agents --agents-moved 001; or, with nothing to change "
                                       r"on the agent, add mgr2\.acme\.lab to the Wazuh 5\.0\.\d+ certificate \(migration guide, \"Adding "
                                       r"an address to the Wazuh manager certificate\"\), then run: sudo \S+ import --upgrade-agents$")
        self.assertEqual(lines[i + 3], '  You can also upgrade 001 by hand, without this tool (migration guide, "Upgrading a Wazuh agent manually").')
        self.assertEqual(lines[i + 4], "Details: %s" % self.home5("report.md"))
        self.assertEqual(len(lines), i + 5)
        self.assertNotIn("Agents:", out)
        self.assertNotIn("002 (db-01): upgraded", out)
        rep = open(self.home5("report.md")).read()
        self.assertIn("## Agent upgrade", rep)
        self.assertIn("- 002 (db-01): upgraded to Wazuh 5.0.4 and connected securely to your manager", rep)
        self.assertIn("# Wazuh 4.x import: report", rep)         # one file: the import's section stays


class Agent000(_ScreensLab):
    """Wazuh 5.0.4 does not watch its own machine as 4.x did (agent 000): a "To do later" line, and the report lists
    the 4.x manager's own monitoring settings that differ from what the package sets."""

    def test_the_to_do_line_and_the_report_section(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **DEFAULT)
        self.assertEqual(rc, 0, out)
        self.assertIn("Wazuh 5.0.4 does not watch its own machine as 4.x did (agent 000). To keep watching it, install a Wazuh agent on it (migration guide, \"Monitoring the Wazuh manager host\").", out)
        rep = open(self.home5("report.md")).read()
        self.assertIn("## Wazuh 4.x watched its own machine (agent 000)", rep)
        # the fixture's own localfile, not in the 4.x package's: listed, its command line not written (it can hold a
        # password), in both copies of the report
        self.assertRegex(rep, r"<command>COPY FROM \S+ /var/ossec/etc/ossec\.conf: /ossec_config\[\d+\]/localfile\[\d+\]/command</command>")
        sec5 = open(self.home5(os.path.join("reports", "import-section.md"))).read()
        for t in (rep, sec5):
            self.assertNotIn("df -P", t)
        sec = rep.split("## Wazuh 4.x watched its own machine (agent 000)")[1].split("\n## ")[0]
        self.assertNotIn("<location>/var/ossec/logs/active-responses.log</location>", sec)   # one the package sets

    def test_unit_nothing_differs_and_nothing_watched(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "b10_report", extra_path=SRC)
        conf = "<ossec_config><syscheck><disabled>no</disabled><frequency>43200</frequency></syscheck>" \
               "<localfile><log_format>syslog</log_format><location>/var/log/x</location></localfile></ossec_config>"
        self.assertEqual(R.own_settings(conf, conf), [])
        own = R.own_settings(conf.replace("43200", "3600"), conf)
        self.assertEqual([k for k, _ in own], ["syscheck"])
        self.assertIn("<frequency>3600</frequency>", own[0][1])
        off = "<ossec_config><syscheck><disabled>yes</disabled></syscheck><rootcheck><disabled>yes</disabled></rootcheck>" \
              "<sca><enabled>no</enabled></sca></ossec_config>"
        self.assertFalse(R.watched(off))
        self.assertTrue(R.watched(conf))


class HandUpgradeAndWaitCounts(unittest.TestCase):
    def test_an_agent_upgraded_by_hand_shows_what_it_dials_now(self):
        FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "b10_fu", extra_path=SRC)
        self.assertEqual(FU.dialed_on_target(["mgr2.acme.lab"], None), ([], ["mgr2.acme.lab"]))
        self.assertEqual(FU.dialed_on_target(["mgr2.acme.lab"], ["198.51.100.26"]), (["198.51.100.26"], ["mgr2.acme.lab"]))
        self.assertEqual(FU.dialed_on_target(["198.51.100.26"], ["198.51.100.26"]), (["198.51.100.26"], None))
        st = {"agents": {"004": {"name": "acme-w-02", "state": "already-target", "dialed": ["mgr2.acme.lab"], "step": 0,
                                 "requests": [], "evidence": {}}}, "events": []}
        plan = {"target": "v5.0.4", "poll_interval": 900, "task_ttl": 3600,
                "plan": {"004": {"name": "acme-w-02", "platform": "rhel", "arch": "x86_64", "os": "Red Hat 9.9", "dialed": [],
                                 "dialed_4x": ["mgr2.acme.lab"], "warn": [], "skip": "already-target", "version": "v5.0.4", "steps": []}}}
        with contextlib.redirect_stdout(io.StringIO()):
            FU.merge_plan(st, plan)
        self.assertEqual((st["agents"]["004"]["dialed"], st["agents"]["004"]["dialed_4x"]), ([], ["mgr2.acme.lab"]))

    def test_the_wait_counts_agents_on_5x_as_the_last_line_does(self):
        C = helpers.load(os.path.join(SRC, "console.py"), "b10_console", extra_path=SRC)

        class S:
            lines = []

            def say(self, t, *a, **k):
                self.lines.append(t)
        s = S()
        s.lines = []
        a = C.Agents(s)
        a.line("upgrade plan: 1 agent(s) to upgrade in this run; 4 in all, 2 already on Wazuh 5.0.4, 1 never connected")
        a.line("2026-11-30T10:00:00Z [004] upgraded: reports v5.0.4, active")
        self.assertEqual(s.lines[0], "   Agents on Wazuh 5.0.4: 3 of 4 (2 of them before this run; 1 that never connected is not counted)")
        s.lines = []
        a = C.Agents(s)
        a.line("upgrade plan: 2 agent(s) to upgrade in this run; 2 in all, 0 already on Wazuh 5.0.4, 0 never connected")
        a.line("2026-11-30T10:00:00Z [001] upgraded: reports v5.0.4, active")
        self.assertEqual(s.lines[0], "   Agents upgraded: 1 of 2")    # none before: the words as before

    def test_the_guide_hand_upgrade(self):
        sec = guide("upgrade-agents-by-hand")
        self.assertIn("curl -fsSLO URL", sec)                                    # A download command
        self.assertIn("Invoke-WebRequest -Uri URL -OutFile C:\\wazuh-agent-5.0.4.msi", sec)
        self.assertIn("in the folder where the file is", sec)
        self.assertIn('Get-Content "C:\\Program Files (x86)\\ossec-agent\\VERSION.json"', sec)   # Checks on Windows
        self.assertIn('Select-String -Path $f -Pattern "<address>"', sec)
        self.assertIn('"credential: no"', sec)                                  # The token's details are expected
        self.assertIn("delete both copies of the token", sec)                   # Both copies
        self.assertIn("the one on the manager (`/root/agent.token`)", sec)

    def test_the_guide_says_what_the_fold_changed(self):
        t = guide()
        self.assertRegex(t, r"It stops the\s+Wazuh 4\.x manager and\s+Filebeat")
        self.assertTrue(guide("agent-000").startswith("# Monitoring the Wazuh manager host"))
        self.assertIn("run the import with `--ask`", t)
        self.assertIn("all of them on a Linux agent, part of them on a Windows agent", t)      # what a 4.x agent kept is lost at its first connection


class UpgradeAgents(_Lab_2):
    def test_connected_agents_are_upgraded_and_each_one_is_reported(self):
        f, _ = self.export()
        self.import_ok(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001"]))
        rc, out = self.lab.import_("--upgrade-agents")
        self.assertEqual(rc, 4, out)     # some agents stay on Wazuh 4.x: a partial upgrade exits 4
        self.assertIn("001 (web-01): upgraded", out)
        self.assertIn("002 (db-01): not connected, still on 4.x", out)
        self.assertRegex(out, r"once they are connected, run: sudo \S+ import --upgrade-agents")
        self.assertEqual(self.v5()["agents"]["001"][2], "5.0.4")
        self.assertEqual(self.v5()["agents"]["002"][2], "4.14.11")
        self.assertEqual(self.v5()["group_passes"], ["pre-upgrade", "post-upgrade"])
        # later, the others connected: a second run upgrades them, the first is not asked again
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002", "003"]))
        rc, out = self.lab.import_("--upgrade-agents")
        self.assertEqual(rc, 0, out)
        self.assertEqual({i: a[2] for i, a in self.v5()["agents"].items()}, {"001": "5.0.4", "002": "5.0.4", "003": "5.0.4"})
        self.assertIn("wave 1 (canary): 002, 003", open(sorted(
            os.path.join(r, x) for r, _, fs in os.walk(os.path.join(self.lab.home(self.lab.v5root), "import", "logs")) for x in fs if x.startswith("run-"))[-1]).read())

    def test_before_any_import_it_is_refused(self):
        rc, out = self.lab.import_("--upgrade-agents")
        self.assertEqual(rc, 2)
        self.assertIn("Not started: your agents are not loaded on this machine yet", out)


class UnchangedImportAfterTheUpgradeRestartsNothing(unittest.TestCase):
    """An unchanged second import (after --upgrade-agents) restarted the 5.x master: the upgrade's
    post-upgrade pass had set pci-scope for Wazuh 5.0.4 agents (its labels taken out, the real cleaner's output); the
    identity stage found that file "different" from the 4.x one, sent the 4.x one back and restarted ("manager restart
    (apply agent.conf of pci-scope)"); the pre-upgrade pass then found it "already as cleaned" (the lab read the
    difference as indentation: the restart had already put the 4.x text back)."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="e18-d1-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.groups = os.path.join(self.t, "groups4")
        os.makedirs(os.path.join(self.groups, "pci-scope"))
        open(os.path.join(self.groups, "pci-scope", "agent.conf"), "w").write(PCI)
        self.shared = os.path.join(self.t, "shared")
        os.makedirs(os.path.join(self.shared, "pci-scope"))
        open(os.path.join(self.shared, "pci-scope", "agent.conf"), "w").write(PCI)     # what import 1 left
        self.dec = os.path.join(self.t, "decisions.json")
        self.post = os.path.join(self.t, "groups-post")
        self.uploads = []

    def groups_pass(self, phase, *extra):
        work = os.path.join(self.t, "w-" + phase)

        def up(g, data):        # the 5.x API writes the file it is sent
            self.uploads.append((phase, g))
            open(os.path.join(self.shared, g, "agent.conf"), "wb").write(data)
            return 200, {"error": 0}
        argv = ["groups", "--phase", phase, "--groups", self.groups, "--decisions", self.dec, "--work",
                self.post if phase == "post-upgrade" else work, "--shared", self.shared] + list(extra)
        if phase == "post-upgrade":
            argv += ["--versions", json.dumps({"pci-scope": {"002": "Wazuh v5.0.4"}})]
        with mock.patch.object(SS, "upload_group_conf", up):
            rc, out = quiet(SS.main, argv)
        self.assertEqual(rc, 0, out)
        return out, work

    def upgrade(self):
        self.groups_pass("post-upgrade")
        held = open(os.path.join(self.shared, "pci-scope", "agent.conf")).read()
        self.assertNotIn("<labels>", held)            # the real cleaner takes them out for Wazuh 5.0.4 agents
        return held

    def identity_uploads(self, record_pre=None, conf=PCI):
        m = {"groups": [{"name": "pci-scope", "agent_conf": conf}]}
        a = types.SimpleNamespace(expected_conf=record_pre, expected_conf_post=os.path.join(self.post, "uploaded.json"),
                                  state=os.path.join(self.t, "identity-stage"))
        exp = IS.expected_for(a, m)
        calls = []

        class Api:
            def call(self, method, path, *x, **k):
                calls.append((method, path))
                return 200, {"error": 0}
        st = types.SimpleNamespace(will_write=lambda what: calls.append(("will_write", what)), journal=lambda **k: None)
        with mock.patch.object(IS, "SHARED", self.shared):
            IS.do_groups(Api(), st, self.t, m, {"pci-scope"}, set(), __import__("collections").Counter(), exp)
        return [c for c in calls if c[0] == "PUT"]

    def test_the_identity_stage_keeps_what_the_upgrade_set(self):
        self.upgrade()
        self.assertEqual(self.identity_uploads(), [])

    def test_the_pre_upgrade_pass_keeps_it_too_and_the_check_after_agrees(self):
        held = self.upgrade()
        out, work = self.groups_pass("pre-upgrade", "--post-record", os.path.join(self.post, "uploaded.json"))
        self.assertEqual([u for u in self.uploads if u[0] == "pre-upgrade"], [], out)
        self.assertEqual(open(os.path.join(self.shared, "pci-scope", "agent.conf")).read(), held)
        self.assertIn("as the agent upgrade left it", out)
        self.assertEqual(self.identity_uploads(record_pre=os.path.join(work, "uploaded.json")), [])    # the verify after

    def test_a_changed_4x_group_file_is_still_sent(self):
        """guard"""
        self.upgrade()
        self.assertTrue(self.identity_uploads(conf=PCI.replace("3600", "7200")))


class ThePackageRestartIsSaid(_Lab):
    """--upgrade-agents restarted both 5.x managers once to set the package location; the screen said
    only "The agent packages: ... (read from /root/artifact_urls.yaml)"."""

    def test_the_restart_is_said(self):
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.import_("--upgrade-agents", "--quiet", "--packages", "https://packages-dev.example/wpk/", FAKE_NO_PACKAGES="1")
        self.assertEqual(rc, 4, out)     # some agents stay on Wazuh 4.x: a partial upgrade exits 4
        self.assertIn("The manager restarted once to use this package location (connected agents reconnect within seconds).", out)
        rc, out = self.lab.import_("--upgrade-agents", "--quiet", "--packages", "https://packages-dev.example/wpk/", FAKE_NO_PACKAGES="1")
        self.assertNotIn("restarted once to use this package location", out)        # set already: no restart, nothing said


class TheFirstWaitLineNamesEveryAgent(unittest.TestCase):
    """The first wait line said "waiting for 002, 004" while 003 waited its turn (a later wave); 003
    appeared from the fourth line on."""

    def test_the_agents_of_a_later_wave_are_named(self):
        a = CON.Agents(_Screen())
        a.line("  wave 0 (one canary per operating system): 002, 004")
        a.line("  wave 1: 003")
        a.line("upgrade plan: 3 agent(s) to upgrade in this run; 3 in all, 0 already on Wazuh 5.0.4, 0 never connected")
        a.last = 0
        a.line("2026-11-27T23:31:49Z waiting for 2 agent(s): 002 (acme-m-01) requested, requested 60s ago, due by "
               "2026-11-27T23:50:49Z; 004 (acme-win-01) requested, requested 60s ago, due by 2026-11-27T23:50:49Z; the manager "
               "offers an upgrade to a 4.x agent on its poll, every 900s")
        self.assertIn("waiting for 002, 004, then 003, after the first agent of the same system: a Wazuh 4.x agent gets its "
                      "upgrade", a.screen.lines[-1])


class AnAgentARestartCutOffIsNotToldToMove(_Lab):
    """Import 2's last lines told the person to point 004 at this machine; 004 was only cut off by
    that import's own restart (the restart itself is D1, item 2)."""

    def test_an_agent_heard_from_a_moment_ago_is_said_as_reconnecting(self):
        f, _ = self.export()
        rc, out = self.import_(f, FAKE_BACK="001 002 003")       # The long output (the short screen: its To do list)
        self.assertIn("3 reconnecting by themselves (they were connected to Wazuh 5.0.4 a moment ago)", out)
        self.assertNotIn("point the address", out)
        self.assertIn("Next: upgrade the connected agents to Wazuh 5.0.4", out)


class TheUpgradeWords(unittest.TestCase):
    """"its log on the agent (ossec.log) says why": the reason is in the agent's upgrade.log; "(error
    2)" on the last per-agent line. R3: the name line led with the state, 279 characters."""

    def test_a_failed_agent_names_the_upgrade_log(self):
        w = CON.failed_words("failed", "the agent reported upgrade result error 2: Upgrade failed; still on v4.14.11")
        self.assertIn("/var/ossec/logs/upgrade.log", w)
        self.assertNotIn("ossec.log)", w)

    def test_the_name_line_leads_with_the_action_and_is_short(self):
        FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "e18_fleet_upgrade", extra_path=SRC)
        line = "003 (acme-w-01): " + FU.NAME_WORDS % ("198.51.100.11", "003", "mgr2.acme.lab")
        self.assertLess(len(line), 200, line)
        self.assertNotIn("cannot see", line)


class TheProfileMovesToAgent(_Upgrade):
    """RC 3 testing: an upgraded agent keeps its Wazuh 4.x ossec.conf, and Wazuh 5.0.4 reads <config-profile> only under
    <agent>: the <agent_config profile="..."> blocks of its groups stopped applying, and nothing said so. The guide says
    what to move and how; the end of --upgrade-agents has one To do line for the upgraded agents whose profile (read on
    Wazuh 4.x) a block of their groups names, and none when no block names it."""
    CONF = '<agent_config profile="ubuntu24">\n  <syscheck><directories>/root/p</directories></syscheck>\n</agent_config>\n'

    def seed(self, profiles, groups_conf):
        """The captured <client> of each agent ({id: profile}) and the Wazuh 5.0.4 group files ({group: agent.conf})."""
        f = os.path.join(self.lab.home(self.lab.v5root), "import", "preflight", "fleet-facts.json")
        d = json.load(open(f))
        for i, p in profiles.items():
            d["agents"][i]["client"] = {"server": [{"address": "192.0.2.10"}], "config-profile": p}
            d["agents"][i]["groups"] = ["default", "linux"]
        json.dump(d, open(f, "w"))
        for g, t in groups_conf.items():
            fakehost.write(os.path.join(self.lab.v5root, "etc", "wazuh-manager", "shared", g, "agent.conf"), t)

    def test_the_upgraded_agents_with_a_matching_profile_get_one_line(self):
        self.seed({"001": "ubuntu, ubuntu24, ubuntu24.04", "002": "centos"}, {"linux": self.CONF})
        self.connect("001", "002")
        rc, scr = self.upgrade()
        # the short screen: the action first, the rest in report.md; the tags are not reworded
        self.assertRegex(scr, r"(?m)^  \d\. Move <config-profile> into <agent> on 1 upgraded Wazuh agent\(s\) \(001 web-01\) "
                              r"\(report\.md, \"Agent upgrade\", item \d\)$")
        rep = open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read()
        lines = [l for l in rep.splitlines() if "<config-profile>" in l]
        self.assertEqual(len(lines), 1, rep)
        self.assertRegex(lines[0], r"^\d\. Move <config-profile> into <agent> on 1 upgraded agent\(s\) \(001 web-01\): in each "
                                   r"one's ossec\.conf, move it from <client> into an <agent> block, then restart the agent; until "
                                   r"then the <agent_config profile=\.\.\.> blocks of their groups do not apply to them\.$")

    def test_no_line_when_no_block_names_the_profile(self):
        self.seed({"001": "ubuntu", "002": "centos"}, {"linux": self.CONF})
        self.connect("001", "002")
        rc, out = self.upgrade_long()
        self.assertNotIn("<config-profile>", out)

    def test_unit_a_profile_in_a_group_file_of_the_export(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "report_b42_profile", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="b42-prof-")
        self.addCleanup(shutil.rmtree, d, True)
        fakehost.write(os.path.join(d, "preflight", "fleet-facts.json"), json.dumps({"agents": {
            "004": {"client": {"config-profile": "win, win2022"}, "groups": ["windows"]},
            "005": {"client": {}, "groups": ["windows"]}, "006": {"groups": ["windows"]}}}))
        fakehost.write(os.path.join(d, "groups4", "windows", "agent.conf"), '<agent_config os="Windows" profile="win2019|win2022">\n</agent_config>\n')
        with mock.patch.dict(os.environ, {"WM_SHARED5": os.path.join(d, "none")}):
            t = R.profile_todo(d, [("004", "dc-01"), ("005", "dc-02"), ("006", "")])
        self.assertEqual(len(t), 1)
        self.assertIn("on 1 upgraded agent(s) (004 dc-01)", t[0])
        self.assertEqual(R.profile_todo(d, [("005", "dc-02")]), [])

    def test_the_guide_says_what_to_move(self):
        import cases
        g = open(os.path.join(cases.DOCS, "guide", "migration", "upgrade-agents.md")).read()
        s = g[g.index("## After the upgrade"):g.index("## Agents that reach the manager by a name")]
        for w in ("keeps its Wazuh 4.x `ossec.conf`", "Wazuh 5.0.4 reads only `<server>` and\n`<enrollment>`",
                  "`<config-profile>`. Until you move it", "`<notify_time>` and `<auto_restart>`",
                  "`<time-reconnect>` and `<crypto_method>` have no effect on Wazuh 5.0.4",
                  # the fourth option Wazuh 5.0.4 moved (the agent logs it as ignored in <client>); the 4.x agent does not
                  # report it, so the import cannot name the agents: the guide says it
                  "- `<disable-active-response>`. Until you move it, it is ignored, so active response runs again on an agent "
                  "where\n  you had turned it off.",
                  "  <auto_restart>yes</auto_restart>\n  <disable-active-response>yes</disable-active-response>\n  <crypto_method>",
                  "  <disable-active-response>yes</disable-active-response>\n</agent>",
                  "<agent>\n  <config-profile>ubuntu, ubuntu24</config-profile>",
                  "`/var/ossec/etc/ossec.conf` | `sudo systemctl restart wazuh-agent`",
                  "`C:\\Program Files (x86)\\ossec-agent\\ossec.conf` | `Restart-Service WazuhSvc`",
                  "`/Library/Ossec/etc/ossec.conf` | `sudo /Library/Ossec/bin/wazuh-control restart`"):
            self.assertIn(w, s)
        h = open(os.path.join(cases.DOCS, "guide", "migration", "upgrade-agents-by-hand.md")).read()
        h = h[h.index("## After the upgrade"):]
        for w in ("Move `<config-profile>`,\n`<notify_time>`, `<auto_restart>` and `<disable-active-response>` from `<client>` into an "
                  "`<agent>` block",
                  "Until you move `<disable-active-response>`, it is ignored, so active response runs again on an agent\nwhere you "
                  "had turned it off.",
                  "[After the upgrade](upgrade-agents.md#after-the-upgrade)"):
            self.assertIn(w, h)


class AnAddressMissingFromANodesCertificateNamesTheFix(_Upgrade):
    """RC 3 (Experience team): the agents reached a cluster node through a NAT address the tester added to that node's
    certificate only. They upgraded and verified the manager, but the tool counts every node as reachable through an
    address that is no node's own, so the line said "not in the listener certificate" and the end line "run the same
    command again", which met the same result. The line names the fix: --node-address NODE=ADDRESS for the node whose
    certificate carries it, or the address added to the other nodes' certificates."""

    def test_one_node_carries_it(self):
        self.connect("001", "002")
        rc, scr = self.upgrade_long(FAKE_TRUST_GAP="001=203.0.113.40:worker-5:master-5")
        self.assertEqual(rc, 1, scr)
        self.assertIn("upgraded, but 203.0.113.40 is not in every node's certificate: it is in node master-5's only. If "
                      "203.0.113.40 leads to master-5 only, run: sudo %s import --upgrade-agents --node-address "
                      "master-5=203.0.113.40; else add 203.0.113.40 to the certificate of worker-5 (migration guide, \"Adding "
                      "an address to the Wazuh manager certificate\"), then run: sudo %s import --upgrade-agents"
                      % (self.me(), self.me()), scr)
        self.assertIn("Agent upgrade finished: 1 of 2 agent(s) upgraded and proven, 1 upgraded, not yet proven (an address "
                      "they use is not in every node's certificate: do what the To do later list says for each).", scr)
        self.assertNotIn("run the same command again).", scr)

    def test_no_node_carries_it(self):
        self.connect("001", "002")
        rc, scr = self.upgrade_long(FAKE_TRUST_GAP="002=nat.example.com:master-5,worker-5")
        self.assertEqual(rc, 1, scr)
        self.assertIn("upgraded, but nat.example.com is not in every node's certificate (not in master-5 and worker-5's): add "
                      "it to the certificate of each node it leads to (migration guide, \"Adding an address to the Wazuh "
                      "manager certificate\"), then run: sudo %s import --upgrade-agents; when it leads to one node only, also "
                      "name that node: --node-address NODE=nat.example.com" % self.me(), scr)

    def test_an_address_that_is_not_plain_gets_no_command(self):
        self.connect("001", "002")
        rc, scr = self.upgrade_long(FAKE_TRUST_GAP="001=a$(id):worker-5:master-5")
        self.assertEqual(rc, 1, scr)
        self.assertNotIn("--node-address master-5=", scr)
        self.assertIn("--node-address NODE=ADDRESS", scr)

    def test_the_audit_names_the_nodes(self):
        nodes = {"master-5": {"ip": "10.0.0.10", "tls": {"listener": {"sans": ["10.0.0.10", "203.0.113.40"]}}},
                 "worker-5": {"ip": "10.0.0.11", "tls": {"listener": {"sans": ["10.0.0.11"]}}}}
        agents = [{"id": "001", "name": "acme-m-01", "version": "Wazuh v5.0.4", "status": "active"}]
        modes = {"001": {"mode": "full", "ca": "/etc/ca.pem", "dials": ["203.0.113.40"]}}
        buf = io.StringIO()
        FU_8._RESOLVED.clear()
        with mock.patch.object(FU_8, "INDEXER", types.SimpleNamespace(tls_modes=lambda: modes)), \
                mock.patch.object(FU_8, "manager_facts", lambda api: {"nodes": nodes}), \
                mock.patch.object(FU_8, "fleet", lambda api, *x: agents), mock.patch.object(FU_8, "_resolve", lambda n: frozenset()), \
                contextlib.redirect_stdout(buf):
            FU_8.trust_audit(None, None, {})
        FU_8._RESOLVED.clear()
        self.assertIn("verification_mode=full, CA set, dials 203.0.113.40  <-- dials 203.0.113.40, not in the listener "
                      "certificate of node(s) worker-5 (carried by node(s) master-5)", buf.getvalue())

    def test_the_guide(self):
        import cases
        g = cases.guide("upgrade-agents")
        self.assertIn("On a cluster, an agent that reaches a node through an address that is no node's own (a NAT rule, a "
                      "public address, a DNS name) counts as able to reach every node", g)
        self.assertIn("`--node-address NODE=ADDRESS`", g)

    def me(self):
        return os.path.join(SRC, "migrate.sh")


class AFailedTrustAuditIsTriedAgain(_Upgrade):
    """RC 3 testing: one HTTP 429 from the indexer during the trust audit ended its tries; the agents upgraded a moment
    before were never proven, and the last line said they "keep running as Wazuh 4.x agents". A failed audit is tried
    again, and the last line tells the agents upgraded but not yet proven from the failed ones."""

    def test_an_audit_that_fails_once_then_answers_proves_every_agent(self):
        self.connect("001", "002")
        rc, scr = self.upgrade(FAKE_AUDIT_429="1", TRUST_TRIES="3", TRUST_WAIT="0")
        self.assertEqual(rc, 0, scr)
        self.assertIn("Agent upgrade finished: 2 of 2 agent(s) upgraded.", scr)
        self.assertNotIn("Wazuh 4.x agents", scr)
        self.assertEqual(open(os.path.join(self.lab.v5root, "fake", "trust-audit.count")).read(), "2")   # tried again

    def test_an_audit_that_never_answers_says_not_yet_proven(self):
        self.connect("001", "002")
        rc, scr = self.upgrade(FAKE_AUDIT_429="9", TRUST_TRIES="2", TRUST_WAIT="0")
        self.assertEqual(rc, 1, scr)
        self.assertIn("Agent upgrade finished: 0 of 2 agent(s) upgraded and proven, 2 upgraded, not yet proven (run the same "
                      "command again).", scr)
        self.assertNotIn("keep running as Wazuh 4.x agents", scr)
        self.assertNotIn("No agent was upgraded", scr)
        rc, scr = self.upgrade(TRUST_TRIES="2", TRUST_WAIT="0")        # the same command again proves them
        self.assertEqual(rc, 0, scr)
        self.assertNotIn("not yet proven", scr)

    def test_a_failed_agent_and_an_unproven_one_are_said_apart(self):
        self.connect("001", "002")
        rc, scr = self.upgrade(FAKE_UPGRADE_FAIL="002", FAKE_AUDIT_429="9", TRUST_TRIES="1", TRUST_WAIT="0")
        self.assertEqual(rc, 1, scr)
        self.assertIn("Agent upgrade finished: 0 of 2 agent(s) upgraded and proven, 1 failed (the failed ones keep running as "
                      "Wazuh 4.x agents), 1 upgraded, not yet proven (run the same command again).", scr)

    def test_the_guide(self):
        import cases
        g = " ".join(open(os.path.join(cases.DOCS, "guide", "migration", "upgrade-agents.md")).read().split())
        self.assertIn('is said apart, as "upgraded, not yet proven": it runs Wazuh 5.0.4. Run the same command again to prove it.', g)

    def test_the_tries_go_on_after_a_failed_audit(self):
        sh = open(os.path.join(SRC, "migrate.sh")).read()
        a = sh[sh.index("ag_trust() {"):sh.index("ag_gate() {")]
        self.assertIn('rc=0; fu trust-audit > "$IMPORT_HOME/fleet/trust-audit.txt" 2>&1 || rc=$?', a)
        self.assertNotIn("|| true", a.split("fleet-refresh")[0])


class TheMacUpgradeLogIsNamed(unittest.TestCase):
    """RC 3 testing: a macOS agent that did not upgrade was sent to the Linux and Windows upgrade logs only. The Mac's own
    log, /Library/Ossec/logs/upgrade.log, is named next to them on the screen, in the last lines and in the guide."""
    MAC = "/Library/Ossec/logs/upgrade.log"

    def test_the_line_said_when_it_fails(self):
        w = CON.failed_words("failed", "the agent reported upgrade result error 2: Upgrade failed; still on v4.14.11")
        self.assertIn("on macOS, " + self.MAC, w)
        self.assertIn("/var/ossec/logs/upgrade.log", w)

    def test_the_guide(self):
        import cases
        g = open(os.path.join(cases.DOCS, "guide", "migration", "upgrade-agents.md")).read()
        s = g[g.index("### The wait"):g.index("### The counts")]
        for w in ("`/var/ossec/logs/upgrade.log` on Linux", "`upgrade\\upgrade.log` in the agent's folder on Windows",
                  "`%s` on macOS" % self.MAC):
            self.assertIn(w, s)


class TheAgentLinesEndWithTheCommand(unittest.TestCase):
    """"...then run: sudo ... --agents-moved 003 (mgr2.acme.lab is not in the certificate); it stays on 4.x until then":
    the command mid-sentence, and a word the person does not need."""

    def test_unit_every_agent_line_ends_with_its_command(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "b11_report_f8", extra_path=SRC)
        t = R.todo_agent("003", "acme-w-01", "change its manager address to 198.51.100.16 and run again with --agents-moved 003 "
                         "(mgr2.acme.lab is not in the certificate); it stays on 4.x until then", "./wazuh-migrate.sh")
        # the other way too, which changes nothing on the agent (no restart)
        self.assertEqual(t, "003 (acme-w-01) uses the name mgr2.acme.lab: change its manager address to 198.51.100.16, then run: "
                            "sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 003; or, with nothing to change on "
                            "the agent, add mgr2.acme.lab to the Wazuh 5.0.4 certificate (migration guide, \"Adding an address "
                            "to the Wazuh manager certificate\"), then run: sudo ./wazuh-migrate.sh import --upgrade-agents")
        for words in ("not upgraded, still on Wazuh 4.x: it did not check in before the request ran out; run the upgrade again once it is connected",
                      "not connected, still on 4.x: its upgrade waits for it to connect (run again once it is back)"):
            t = R.todo_agent("002", "db-01", words, "./wazuh-migrate.sh")
            self.assertRegex(t, r"run: sudo \./wazuh-migrate\.sh import --upgrade-agents( --agents-moved 002)?$")
            self.assertNotIn("certificate", t)
        # RC 3 test (slot 9): an agent whose installer stopped gets the reason and both ways, as an agent on a name, the
        # certificate way with the guide's procedure
        t = R.todo_agent("002", "db-01", "not upgraded, still on Wazuh 4.x: its installer stopped; most often the address it uses "
                         "for the manager (mgr.acme.lab) is not in the Wazuh 5.0.4 certificate, or it cannot reach the manager on port "
                         "1517; its upgrade log on the agent says why (x). Next: fix what that log says. For the certificate: change "
                         "its manager address to 10.0.0.5, then run again with --agents-moved 002; or, with nothing to change on the "
                         "agent, add mgr.acme.lab to the Wazuh 5.0.4 certificate (migration guide, \"Adding an address to the Wazuh "
                         "manager certificate\"), then run again", "./wazuh-migrate.sh")
        self.assertEqual(t, "002 (db-01): not upgraded, still on Wazuh 4.x: its installer stopped; most often the address it uses "
                            "for the manager (mgr.acme.lab) is not in the Wazuh 5.0.4 certificate, or it cannot reach the manager on "
                            "port 1517; its upgrade log on the agent says why (x). Next: fix what that log says. For the certificate: "
                            "change its manager address to 10.0.0.5, then run: sudo ./wazuh-migrate.sh import --upgrade-agents "
                            "--agents-moved 002; or, with nothing to change on the agent, add mgr.acme.lab to the Wazuh 5.0.4 "
                            "certificate (migration guide, \"Adding an address to the Wazuh manager certificate\"), then run: sudo "
                            "./wazuh-migrate.sh import --upgrade-agents")


class ReportJsonRefreshed(unittest.TestCase):
    """An agent upgraded by this run kept its 4.x address under "dialed" in import/fleet/report.json."""

    def test_unit_dialed_from_the_trust_audit(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "b11_report_f7", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="b11-f7-")
        self.addCleanup(shutil.rmtree, d, True)
        rj, tr = os.path.join(d, "report.json"), os.path.join(d, "trust-audit.txt")
        json.dump({"agents": {"002": {"name": "acme-m-01", "state": "upgraded", "dialed": ["198.51.100.17"]},
                              "003": {"name": "acme-w-01", "state": "skipped", "dialed": ["mgr2.acme.lab"]}}, "totals": {}}, open(rj, "w"))
        open(tr, "w").write("002 acme-m-01              v5.0.4    active        verification_mode=full, CA set, "
                            "dials 198.51.100.16\n003 acme-w-01              v4.14.11  active        4.x agent: verifies nothing by design "
                            "(legacy channel)\n0 agent(s) on Wazuh 5.0.4 accept any manager certificate\n")
        R.cmd_fleet_refresh(rj, tr)
        a = json.load(open(rj))["agents"]
        self.assertEqual((a["002"]["dialed"], a["002"]["dialed_4x"]), (["198.51.100.16"], ["198.51.100.17"]))
        self.assertIn("on Wazuh 5.0.4, active", a["002"]["now"])
        self.assertEqual(a["003"], {"name": "acme-w-01", "state": "skipped", "dialed": ["mgr2.acme.lab"]})   # a 4.x agent: as it was

    def test_the_upgrade_step_refreshes_it(self):
        src = open(os.path.join(SRC, "migrate.sh")).read()
        body = re.search(r"\nag_trust\(\) \{.*?\n  cat \"\$IMPORT_HOME/fleet/trust-audit\.txt\"; \}", src, re.S).group(0)
        self.assertIn('report.py" fleet-refresh "$IMPORT_HOME/fleet/report.json" "$IMPORT_HOME/fleet/trust-audit.txt"', body)


class Agent000WithoutPackageLogs(unittest.TestCase):
    """On a Red Hat manager the report listed audit.log, which the 4.x rpm package sets (the stock reference is the
    Ubuntu one): pasting it gave "Log file '/var/log/audit/audit.log' is duplicated"."""

    def test_unit_a_log_some_4x_package_sets_is_not_listed(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "b11_report_f6", extra_path=SRC)
        stock = "<ossec_config><localfile><log_format>syslog</log_format><location>/var/ossec/logs/active-responses.log</location></localfile></ossec_config>"
        conf = stock.replace("</ossec_config>", "<localfile><log_format>audit</log_format><location>/var/log/audit/audit.log</location></localfile>"
                             "<localfile><log_format>syslog</log_format><location>/var/log/secure</location></localfile>"
                             "<localfile><log_format>syslog</log_format><location>/opt/app/app.log</location></localfile></ossec_config>")
        own = R.own_settings(conf, stock)
        self.assertEqual(len(own), 1, own)
        self.assertIn("/opt/app/app.log", own[0][1])


class TheUpgradeWaitSaysAChangeOnce(unittest.TestCase):
    """The upgrade wait repeated "Agents upgraded: 2 of 3; waiting for 004 ..." 14 times."""
    W = ("2026-11-30T07:%02d:00Z waiting for 1 agent(s): 004 (acme-w-02) requested, due by 2026-11-30T08:02:00Z; the manager offers "
         "an upgrade to a 4.x agent on its poll, every 900s")

    def screen(self, tty):
        class Out:
            def isatty(self):
                return tty

        class S:
            stamp, out, lines, placed, logged = False, Out(), [], [], []

            def say(self, t, *a, **k):
                self.lines.append(t)

            def inplace(self, t):
                self.placed.append(t)

            def note(self, t):
                self.logged.append(t)
        s = S()
        s.lines, s.placed, s.logged = [], [], []
        return s

    def test_without_a_terminal_the_same_line_once_then_after_ten_minutes(self):
        C = helpers.load(CONSOLE, "b11_console_d3", extra_path=SRC)
        s = self.screen(False)
        a = C.Agents(s)
        a.line("upgrade plan: 1 agent(s) to upgrade in this run; 3 in all, 2 already on Wazuh 5.0.4, 0 never connected")
        for m in range(5):
            a.last = 0
            a.line(self.W % m)
        self.assertEqual(len(s.lines), 2, s.lines)            # the first line (with the reason), then the short one once
        a.said_t -= 601
        a.last = 0
        a.line(self.W % 30)
        self.assertEqual(len(s.lines), 3, s.lines)            # again after ten minutes

    def test_in_a_terminal_in_place(self):
        C = helpers.load(CONSOLE, "b11_console_d3t", extra_path=SRC)
        s = self.screen(True)
        a = C.Agents(s)
        for m in range(5):
            a.last = 0
            a.line(self.W % m)
        self.assertEqual(s.lines, [])
        self.assertEqual(len(s.placed), 2, s.placed)
        self.assertIn("waiting for 004", s.placed[-1])


class TheReportToDoAfterTheUpgrade(_ScreensLab):
    """After --upgrade-agents, import/report.md still said "Point your agents ..., then run --upgrade-agents"."""

    def setUp(self):
        super().setUp()
        f, _ = self.export()
        self.import_(f)

    def test_the_import_s_agent_line_gives_way_to_the_upgrade_s_list(self):
        rep = open(self.home5("report.md")).read()
        self.assertRegex(rep, r"\d\. Point your agents to ")
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.import_("--upgrade-agents", "--quiet", FAKE_NEVER="003", FAKE_NAME_AGENTS="001:mgr2.acme.lab")
        self.assertEqual(rc, 4, out)     # some agents stay on Wazuh 4.x: a partial upgrade exits 4
        rep = open(self.home5("report.md")).read()
        self.assertNotRegex(rep, r"\d\. Point your agents to ")
        self.assertIn('The agents: see "Agent upgrade" below.', rep)
        self.assertRegex(rep, r"### To do later \(agents\)\n\n1\. 001 \(web-01\) uses the name mgr2\.acme\.lab: ")


class TheWindowsAgentsFirst(unittest.TestCase):
    """A 4.x Windows agent's event-log events are dropped by Wazuh 5.0.4 until the agent runs 5.x: the upgrade
    takes the Windows agents first."""

    def plan(self):
        e = lambda p: {"skip": None, "status": "active", "steps": [{"version": "5.0.4"}], "platform": p, "arch": "x86_64"}
        return {"001": e("ubuntu"), "002": e("ubuntu"), "003": e("windows"), "004": e("windows"), "005": e("ubuntu")}

    def test_unit_the_windows_batches_before_the_others(self):
        p = FU_2.assign_waves(self.plan(), "platform", 1)
        self.assertEqual(p["003"]["wave"], 0)                     # each system's canary in wave 0
        self.assertEqual(p["001"]["wave"], 0)
        self.assertEqual(p["004"]["wave"], 1)                     # then the Windows agent before the Linux ones
        self.assertEqual(sorted((p[i]["wave"], i) for i in ("002", "005")), [(2, "002"), (3, "005")])
        self.assertEqual(FU_2.windows_first({"platform": "windows"}), 0)


class TheWindowsToDoLine(_ScreensLab):
    def test_unit_one_line_when_the_file_has_windows_agents(self):
        d = tempfile.mkdtemp(prefix="b12-todo-")
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        facts = os.path.join(d, "facts.json")
        json.dump({"agents": {"001": {"os": {"platform": "windows"}, "status": "active"},
                              "002": {"os": {"platform": "ubuntu"}, "status": "active"}}}, open(facts, "w"))
        st = os.path.join(d, "state"); os.makedirs(st)
        json.dump({"on5": [], "on4": ["001", "002"], "disconnected": [], "never": [], "off5": [], "back": []}, open(os.path.join(st, "agents.now"), "w"))
        out = REPORT.agents_todo("./wazuh-migrate.sh", False, "", "192.0.2.51", st, facts)
        # Experience: "right after the import" while the guide says to keep the rollback first; the line states the trade-off
        self.assertEqual(out, ["Windows event logs from your Windows agents are not analysed until those agents are upgraded "
                               "(sudo ./wazuh-migrate.sh import --upgrade-agents). An upgraded agent cannot go back to Wazuh 4.x: "
                               "upgrade them once you no longer need the rollback."])
        json.dump({"on5": ["001"], "on4": ["002"], "disconnected": [], "never": [], "off5": [], "back": []}, open(os.path.join(st, "agents.now"), "w"))
        self.assertEqual(REPORT.agents_todo("./wazuh-migrate.sh", False, "", "", st, facts),
                         ["Upgrade your agents to Wazuh 5.0.4: sudo ./wazuh-migrate.sh import --upgrade-agents"])   # on 5.x already

    def test_the_import_says_it_and_the_upgrade_takes_the_line_away(self):
        self.lab.set_world(lambda w: w["v4"].__setitem__("platforms", {"002": "windows"}))
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"(?m)^  \d\. Upgrade your Windows Wazuh agents: Wazuh 5\.0 doesn't analyze their event logs until then "
                              r"\(report\.md, item \d\)$")                                          # J1: the short screen
        self.assertRegex(open(self.home5("report.md")).read(), r"(?m)Windows event logs from your Windows agents are not analysed "
                         r"until those agents are upgraded \(sudo \S+ import --upgrade-agents\)\. An upgraded agent cannot go "
                         r"back to Wazuh 4\.x: upgrade them once you no longer need the rollback\.$")
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.import_("--upgrade-agents", FAKE_NEVER="003", **SHORT)
        self.assertNotIn("Windows event logs", open(self.home5("report.md")).read().split("## Agent upgrade")[0])


class AgentsWaitForABrieflyDisconnectedAgent(unittest.TestCase):
    FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "cl1_fleet")

    def settle(self, mod):
        reads = [[{"id": "004", "status": "disconnected", "lastKeepAlive": "2026-11-25T10:03:20+00:00"}],
                 [{"id": "004", "status": "active", "lastKeepAlive": "2026-11-25T10:04:15+00:00"}]]
        clock = {"t": 0}
        a = mock.Mock(agents=None, groups=None, pending_wait=120)
        kw = {"_now": lambda: 1795600000 + 0} if "_now" in mod.fleet_settled.__code__.co_varnames else {}
        import datetime
        now = datetime.datetime(2026, 11, 25, 10, 3, 42, tzinfo=datetime.timezone.utc).timestamp()
        if kw:
            kw["_now"] = lambda: now
        with mock.patch.object(mod, "fleet", lambda *x: reads.pop(0) if len(reads) > 1 else reads[0]), mock.patch.object(mod, "log", lambda *x: None):
            return mod.fleet_settled(None, a, _sleep=lambda s: clock.__setitem__("t", clock["t"] + s), _clock=lambda: clock["t"], **kw)

    def test_an_agent_disconnected_with_a_recent_keepalive_is_waited_for(self):
        agents, left, waited = self.settle(self.FU)
        self.assertEqual(agents[0]["status"], "active")
        self.assertEqual((left, waited), ([], 10))



class WindowsReportKeys(unittest.TestCase):
    def test_removed_blocks_are_named(self):
        txt = open(os.path.join(SRC, "agent", "agent-conf-5x.ps1")).read()
        self.assertNotIn("$rx -replace '[^a-z_ -]'", txt)
        for k in ("'client_buffer'", "'wodle cis-cat'", "'wodle osquery'"):
            self.assertIn(k, txt)


class AgentAddresses(unittest.TestCase):
    """The 4.x address an agent dialled is not in the 5.x certificate. A connected agent that dialled an IP address
    of another host was moved: requested with no option. One that dials a name pointed to 5.x keeps dialling it: the
    certificate must carry it, said in plain words, and --agents-moved is not offered as the way for that."""

    def preflight(self, dialed, status="active", allow=False, local="198.51.100.7", moved=None, old=None):
        mf = {"version": "v5.0.4", "nodes": {"node01": {
            "type": "master", "ip": "198.51.100.7", "poll_interval": 900, "task_manager": {},
            "remote": {"legacy": {"enabled": True}, "https": {"bind_addr": "0.0.0.0", "port": 1517, "verification_mode": "none"}},
            "tls": {"available": True, "listener": {"sans": ["new5", "198.51.100.7"], "seconds_until_expiry": 10 ** 9},
                    "ca_bundle": {"chain_valid": True, "matches_active_leaf": True}}}}}
        ka = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        agents = [{"id": "003", "name": "ag2", "version": "Wazuh v4.14.11", "status": status, "lastKeepAlive": ka,
                   "os": {"platform": "rhel", "arch": "x86_64", "major": "9", "name": "Red Hat", "version": "9.4"}}]
        facts = {"003": {"dialed": [dialed], "openssl": "3.0", "curl": "8.0"}}
        a = types.SimpleNamespace(target="v5.0.4", poll_interval=None, wpk_repo="repo", step_wpk_repo=None, agents=None, groups=None,
                                  package_type=None, step_version=None, include_stale=False, include_disconnected=status != "active",
                                  allow_cert_mismatch=allow, listener_host="h", api="https://localhost:55000", canary_key="platform",
                                  batch_size=50, macos_anchor_placed=False, node_address=None, moved=moved, old_managers=set(old or ()))
        with mock.patch.dict(os.environ, {"FLEET_LOCAL_ADDRESSES": local}), \
                mock.patch.object(FU_4, "manager_facts", lambda api: mf), mock.patch.object(FU_4, "fleet", lambda api, *x: agents), \
                mock.patch.object(FU_4, "repo_has", lambda *x, **k: (True, "")), mock.patch.object(FU_4, "probe_listener", lambda *x: (True, "ok", "TLSv1.3")), \
                mock.patch.object(FU_4, "socket", types.SimpleNamespace(getaddrinfo=lambda *x: [], create_connection=None, gethostname=lambda: "new5")):
            return FU_4.preflight(None, a, facts)["plan"]["003"]

    def test_a_connected_agent_that_dialled_another_hosts_address_is_not_asked_on_a_guess(self):
        """Connected to Wazuh 5.0.4 proves nothing about the address it dials: an Elastic IP moved to the new host
        reaches it too, and a Windows agent then upgraded and was cut off. It is asked only when named (--agents-moved),
        and the line says what to do in plain words."""
        e = self.preflight("203.0.113.40")
        self.assertEqual(e["skip"], FU_4.CERT_WORDS % ("203.0.113.40", "198.51.100.7", "003", "203.0.113.40"))
        self.assertIn('add it to the certificate instead (migration guide, "Adding an address to the Wazuh manager '
                      'certificate"), then run again', e["skip"])
        e = self.preflight("203.0.113.40", moved="003")
        self.assertIsNone(e["skip"])
        self.assertTrue(any("you said its manager address was changed (--agents-moved 003)" in w for w in e["warn"]))

    def test_an_agent_named_as_moved_is_not_logged_as_staying_on_4x(self):
        """Experience: for each agent that upgraded, the log said "dials ..., which is not in the listener certificate ...
        the Linux installer aborts and the agent stays on 4.x" (the address it dialed on 4.x). Named in --agents-moved,
        the line says it dialed that address on Wazuh 4.x and was requested as moved."""
        e = self.preflight("203.0.113.40", moved="003")
        w = [x for x in e["warn"] if "--agents-moved 003" in x]
        self.assertEqual(len(w), 1, e["warn"])
        self.assertTrue(w[0].startswith("dialed '203.0.113.40' on Wazuh 4.x, which is not in the listener certificate"), w[0])
        self.assertNotIn("stays on 4.x", " ".join(e["warn"]))
        self.assertNotIn("aborts", " ".join(e["warn"]))

    def test_the_to_do_line_ends_with_the_command(self):
        t = REPORT.todo_agent("003", "ag2", FU_4.CERT_WORDS % ("203.0.113.40", "198.51.100.7", "003", "203.0.113.40"), "./wazuh-migrate.sh")
        self.assertTrue(t.startswith("003 (ag2): on Wazuh 4.x it reached the manager at 203.0.113.40, which the Wazuh 5.0.4 certificate"), t)
        self.assertIn("change its manager address to 198.51.100.7 (if you have not already), then run: "
                      "sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 003;", t)

    def test_a_name_pointed_to_5x_must_be_in_the_certificate_and_says_how(self):
        e = self.preflight("mgr2.acme.example")
        # The way that works on an installed 5.x leads, with one or two usable addresses
        self.assertIn("(mgr2.acme.example is not in the certificate)", e["skip"])   # the plain words (shorter)
        self.assertIn("change its manager address to 198.51.100.7 and run again with --agents-moved 003", e["skip"])

    def test_an_address_of_this_host_the_certificate_lacks_is_refused_even_with_the_option(self):
        e = self.preflight("192.0.2.9", allow=True, local="192.0.2.9 198.51.100.7")
        self.assertIn("it reaches this manager at 192.0.2.9", e["skip"])
        self.assertNotIn("--agents-moved", e["skip"])


class FailedAgentsAreVerdicts(_Lab):
    def test_a_failed_agent_ends_with_one_line_per_agent_and_no_source(self):
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.import_("--upgrade-agents", FAKE_UPGRADE_FAIL="002", FAKE_NEVER="003")      # The long output (the short screen leaves these words to the report)
        self.assertEqual(rc, 1, out)
        self.assertIn("001 (web-01): upgraded to Wazuh 5.0.4", out)
        self.assertIn("002 (db-01): not upgraded, still on Wazuh 4.x: its installer stopped;", out)   # the plain words
        # 003 never connected: one count line on the screen, its own line in report.md
        self.assertIn("1 never connected: nothing to upgrade; the list is in report.md", out)
        rep = open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read()
        self.assertIn("003 (never-01): never connected, so there is nothing to upgrade", rep)
        self.assertIn("Agent upgrade finished: 1 of 2 agent(s) upgraded, 1 failed", out)     # 003 never connected, not counted
        for x in ("Stopped: something went wrong", "sys.exit", "print(", "Its last lines", "its own report says so", "skipped, still on 4.x"):
            self.assertNotIn(x, out)

    def test_a_failing_step_never_shows_program_source(self):
        text = open(os.path.join(fakehost.SRC, "migrate.sh")).read()
        self.assertIn("${BASH_COMMAND%%$", text)
        self.assertIn("^Traceback |^  File ", text)


class AgentWithoutGroup(_Lab):
    def test_an_agent_with_no_group_on_4x_is_said_in_one_line(self):
        f, _ = self.export()
        rc, out = self.import_(f)      # The long output (the short screen leaves these words to the report)
        self.assertIn('003 had no group on Wazuh 4.x: Wazuh 5.0.4 puts every agent in a group, so it is in the group default', out)


class CtrlCDuringTheUpgrade(_Lab):
    def test_ctrl_c_says_where_the_agents_are_and_what_to_run(self):
        import subprocess, signal, time
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001"]))
        p = subprocess.Popen(["bash", os.path.join(fakehost.SRC, "migrate.sh"), "import", "--upgrade-agents", "--quiet"],
                             env=self.lab.env(self.lab.v5root, FAKE_UPGRADE_SLEEP="30"), stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True, cwd=self.lab.tmp)
        log = os.path.join(self.lab.home(self.lab.v5root), "import", "fleet")
        for _ in range(100):
            time.sleep(0.3)
            if os.path.isfile(os.path.join(self.lab.v5root, "fake", "calls.log")) and "upgrade" in open(os.path.join(self.lab.v5root, "fake", "calls.log")).read() or _ > 40:
                break
        time.sleep(2)
        os.killpg(p.pid, signal.SIGINT)
        out = p.communicate(timeout=120)[0].decode(errors="replace")
        self.assertEqual(p.returncode, 130, out)
        self.assertIn("Stopped (Ctrl-C). Agents already upgraded stay on Wazuh 5.0.4", out)
        self.assertIn("import --upgrade-agents", out.split("Stopped (Ctrl-C)")[-1])


class NoRestartForUnchangedAgents(unittest.TestCase):
    """A second import restarted the 5.x manager twice in the agents part (the API limit raised
    and put back) although every agent was already registered as in the file."""

    def run_stage(self, missing):
        d = tempfile.mkdtemp(prefix="e16-is-")
        self.addCleanup(shutil.rmtree, d, True)
        calls = []
        diff = {k: [] for k in ("groups_missing", "conf_differs", "policies_missing", "agents_missing", "agents_extra", "renamed",
                                "keys_differ", "membership_differs", "conf_cleaned")}
        d0 = dict(diff, agents_missing=list(missing))
        seq = [d0, dict(diff), dict(diff)]

        class Api:
            stats = {}

            def __init__(self, *a):
                pass

            def set_budget(self, *a):
                calls.append("budget")
        args = types.SimpleNamespace(state=d, limit_mode="raise", raised_value=0, workers=1, with_password=False, with_rbac=False,
                                     bundle=d, expected_conf=None, keep_others=True, chunk=500, max_passes=1, cooldown_wait=0)
        p = [mock.patch.object(IS_5, "Api", Api), mock.patch.object(IS_5, "read_api_yaml_limit", lambda: (300, None)),
             mock.patch.object(IS_5, "load_bundle", lambda b: ({"groups": []}, {"001": []}, {"001": {"name": "a", "key": "k"}})),
             mock.patch.object(IS_5, "preflight", lambda *a: {"blockers": [], "conf_refused": []}),
             mock.patch.object(IS_5, "raise_limit", lambda *a: calls.append("raise")),
             mock.patch.object(IS_5, "restart_manager", lambda st, why: calls.append("restart " + why)),
             mock.patch.object(IS_5, "read_registry", lambda api: ({}, set())), mock.patch.object(IS_5, "registry_keys", lambda: {}),
             mock.patch.object(IS_5, "cut_import_check", lambda *a: (["001"], [], [], [])),
             mock.patch.object(IS_5, "compare", lambda *a, **k: (seq.pop(0) if seq else dict(diff), {}, set())),
             mock.patch.object(IS_5, "do_groups", lambda *a, **k: (0, 0)), mock.patch.object(IS_5, "do_inserts", lambda *a, **k: 0),
             mock.patch.object(IS_5, "do_memberships", lambda *a, **k: 0), mock.patch.object(IS_5, "plan_memberships", lambda *a: {}),
             mock.patch.object(IS_5, "put_back_yaml", lambda st: False)]
        for x in p:
            x.start()
            self.addCleanup(x.stop)
        _, out = quiet(IS_5.cmd_run, args)
        return calls, out

    def test_an_unchanged_registry_raises_no_limit_and_restarts_nothing(self):
        calls, out = self.run_stage([])
        self.assertNotIn("raise", calls)
        self.assertFalse([c for c in calls if c.startswith("restart")], out)

    def test_many_agents_to_add_still_raise_the_limit(self):         # guard: the raise stays for a big first import
        calls, _ = self.run_stage(["%03d" % i for i in range(1, 200)])
        self.assertIn("raise", calls)


class NoManagerRestartAfterTheAgentsForTheApiLimit(unittest.TestCase):
    """The identity stage raised the Server API request limit for a big agents step (a restart before the agents), then
    put api.yaml back and restarted the manager again, after the agents held their keys: the connected agents lost their
    last seconds of events, and import.md says no manager restarts after them. Wazuh 5.0.4 reads api.yaml only when its
    API starts, and has no way to restart the API alone (wazuh-manager-control acts on every daemon; a reload restarts
    every one but remoted): api.yaml is put back with no restart, and the To do list says the limit comes back at the
    manager's next restart."""

    def run_stage(self, d, missing):
        calls = []
        diff = {k: [] for k in ("groups_missing", "conf_differs", "policies_missing", "agents_missing", "agents_extra", "renamed",
                                "keys_differ", "membership_differs", "conf_cleaned")}
        seq = [dict(diff, agents_missing=list(missing)), dict(diff), dict(diff)]

        class Api:
            stats = {}

            def __init__(self, *a):
                pass

            def set_budget(self, *a):
                pass

        def raise_limit(st, value):
            calls.append("raise")
            st.data["limit"] = {"state": "raised", "raised_to": value}
            open(st.saved_yaml, "w").write("access: {}\n")
            open(IS_5.API_YAML, "w").write("access: {}\n")      # the file as put back at the end

        def put_back(st):         # as the real one: the saved file written back, a restart still to come
            if (st.data.get("limit") or {}).get("state") != "raised":
                st.data.setdefault("limit", {})["state"] = "restored"
                return False
            st.data["limit"]["state"] = "restored-pending-restart"
            return True
        args = types.SimpleNamespace(state=d, limit_mode="raise", raised_value=0, workers=1, with_password=False, with_rbac=False,
                                     bundle=d, expected_conf=None, keep_others=True, chunk=500, max_passes=1, cooldown_wait=0)
        p = [mock.patch.object(IS_5, "Api", Api), mock.patch.object(IS_5, "read_api_yaml_limit", lambda: (300, None)),
             mock.patch.object(IS_5, "load_bundle", lambda b: ({"groups": []}, {"001": []}, {"001": {"name": "a", "key": "k"}})),
             mock.patch.object(IS_5, "preflight", lambda *a: {"blockers": [], "conf_refused": []}),
             mock.patch.object(IS_5, "raise_limit", raise_limit), mock.patch.object(IS_5, "put_back_yaml", put_back),
             mock.patch.object(IS_5, "API_YAML", os.path.join(d, "api.yaml")),
             mock.patch.object(IS_5, "restart_manager", lambda st, why: calls.append("restart " + why)),
             mock.patch.object(IS_5, "read_registry", lambda api: ({}, set())), mock.patch.object(IS_5, "registry_keys", lambda: {}),
             mock.patch.object(IS_5, "cut_import_check", lambda *a: (["001"], [], [], [])),
             mock.patch.object(IS_5, "compare", lambda *a, **k: (seq.pop(0) if seq else dict(diff), {}, set())),
             mock.patch.object(IS_5, "do_groups", lambda *a, **k: (0, 0)), mock.patch.object(IS_5, "do_inserts", lambda *a, **k: 0),
             mock.patch.object(IS_5, "do_memberships", lambda *a, **k: 0), mock.patch.object(IS_5, "plan_memberships", lambda *a: {})]
        for x in p:
            x.start()
        try:
            _, out = quiet(IS_5.cmd_run, args)
        finally:
            for x in p:
                x.stop()
        return calls, out, json.load(open(os.path.join(d, "state.json")))

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="b25-is-")
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_a_big_agents_step_puts_the_limit_back_with_no_restart_after_the_agents(self):
        calls, out, st = self.run_stage(self.d, ["%03d" % i for i in range(1, 200)])
        self.assertEqual(calls, ["raise"], out)          # the raise (and its restart) before the agents; nothing after them
        self.assertEqual(st["limit"]["state"], "restored")
        self.assertTrue(st["limit"]["at_next_restart"])
        self.assertIn("the raised Server API request limit stays in effect until the manager's next restart", out)
        R = helpers.load(os.path.join(SRC, "report.py"), "b25_report_limit", extra_path=SRC)
        home = tempfile.mkdtemp(prefix="b25-home-")
        self.addCleanup(shutil.rmtree, home, True)
        os.symlink(self.d, os.path.join(home, "identity-stage"))
        self.assertEqual(R.limit_todo(home), [
            "The Server API request limit was raised for the agents step and is back in api.yaml, but Wazuh 5.0.4 uses it "
            "again only from the manager's next restart (no restart was made after your agents, to keep their events). "
            "Restart it at a quiet time if you need it back now: sudo systemctl restart wazuh-manager"])
        # a later import with nothing to write: no raise, no restart (the limit left in api.yaml is the original)
        calls, out, st = self.run_stage(self.d, [])
        self.assertEqual(calls, [], out)
        self.assertTrue(st["limit"]["at_next_restart"])          # still not restarted: the To do line stays

    def test_a_restart_for_another_reason_brings_the_limit_back(self):
        st = IS_5.State(self.d)
        st.data["limit"] = {"state": "restored", "at_next_restart": True}
        st.save()
        with mock.patch.object(IS_5.subprocess, "run", lambda *a, **k: types.SimpleNamespace(returncode=0, stdout="", stderr="")), \
                mock.patch.object(IS_5, "restart_cmd", lambda: ["true"]), \
                mock.patch.object(IS_5.urllib.request, "urlopen", lambda *a, **k: None):
            quiet(IS_5.restart_manager, st, "apply rbac.db, before the agents")
        self.assertNotIn("at_next_restart", json.load(open(os.path.join(self.d, "state.json")))["limit"])

    def test_import_md_says_it(self):
        self.assertIn("the Server API request limit it raised for many agents comes back at the manager's next restart",
                      guide("import"))


class SecondImportRestartsNothing(_Lab):
    def test_a_newer_file_with_nothing_changed_restarts_no_manager_and_says_no_applied(self):
        f, _ = self.export()
        self.import_(f)
        rbac_touch(self.lab)
        f2, _ = self.export()
        calls = os.path.join(self.lab.v5root, "fake", "calls.log")
        open(calls, "w").close()
        rc, out = self.import_(f2, "--quiet")
        self.assertNotIn("restart wazuh-manager", open(calls).read())
        for x in ("Server API users and roles created", "Settings converted and applied", "Agents registered with their IDs and keys"):
            self.assertNotIn(x, out)
        # The short screen's part lines claim no work that was not done; the report has the part's words
        for x in ("  Agents        unchanged (3)", "  Users         unchanged", "  Settings      unchanged"):
            self.assertIn(x, out)
        self.assertIn("already registered as in the file: nothing written",
                      open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read())

    def test_the_first_import_says_the_restart_in_one_line(self):
        f, _ = self.export()
        rc, out = self.import_(f)      # The long output (and the report)
        # no agent can be connected before the first import registers them: the restart is said without them
        self.assertIn("the manager restarted once to take them", out)
        self.assertNotIn("reconnect within seconds", out)


class LastLinesSayWhereTheAgentsAre(_Lab):
    """A later import ended with "They show as disconnected until they reach this
    manager" and "Next: once your agents show as connected, upgrade them" with every agent connected and on 5.x."""

    def test_agents_connected_and_upgraded_are_said_so_and_no_upgrade_is_proposed(self):
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.import_("--upgrade-agents", "--quiet", FAKE_NEVER="003")
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("e16-a5"))
        f2, _ = self.export()
        rc, out = self.import_(f2, FAKE_NEVER="003")      # The long output (and the report)
        self.assertIn("Agents: Agents management > Summary. 2 are connected and on Wazuh 5.0.4; 1 never connected.", out)
        for x in ("show as disconnected", "Next: once your agents", "upgrade them to Wazuh 5.0.4", "Until then they keep working"):
            self.assertNotIn(x, out)

    def test_connected_4x_agents_get_the_upgrade_line(self):
        f, _ = self.export()
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001"]))
        rc, out = self.import_(f)       # The long output; the To do list says it in its own line
        self.assertIn("1 connected, still on Wazuh 4.x; 2 disconnected until they reach this manager", out)
        self.assertRegex(out, r"  \d\. Point the 2 agents not connected yet to this machine[^,]*, then run: sudo \S+ import --upgrade-agents "
                              r"\(it upgrades the connected ones too\)")
        self.assertIn("Next: upgrade the connected agents to Wazuh 5.0.4: sudo", out)


class AgentsOnAName(unittest.TestCase):
    """R1 the name line led with a certificate change no README step covers on an installed 5.x, and
    listed 127.0.0.1, ::1 and localhost; R2 --agents-moved requested an agent still dialling the name, which failed with
    "error 2" 14 minutes later."""

    def preflight(self, dials_now, allow=False):
        mf = {"version": "v5.0.4", "nodes": {"node01": {
            "type": "master", "ip": "198.51.100.24", "poll_interval": 900, "task_manager": {},
            "remote": {"legacy": {"enabled": True}, "https": {"bind_addr": "0.0.0.0", "port": 1517, "verification_mode": "none"}},
            "tls": {"available": True, "listener": {"sans": ["127.0.0.1", "198.51.100.24", "::1", "ip-198-51-100-24", "localhost"],
                                                    "seconds_until_expiry": 10 ** 9},
                    "ca_bundle": {"chain_valid": True, "matches_active_leaf": True}}}}}
        ka = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        agents = [{"id": "004", "name": "acme-w-02", "version": "Wazuh v4.14.11", "status": "active", "lastKeepAlive": ka,
                   "os": {"platform": "rhel", "arch": "x86_64", "major": "9", "name": "Red Hat", "version": "9.4"}}]
        facts = {"004": {"dialed": ["mgr2.acme.lab"], "openssl": "3.0", "curl": "8.0"}}
        a = types.SimpleNamespace(target="v5.0.4", poll_interval=None, wpk_repo="repo", step_wpk_repo=None, agents=None, groups=None,
                                  package_type=None, step_version=None, include_stale=False, include_disconnected=False,
                                  allow_cert_mismatch=allow, listener_host="h", api="https://localhost:55000", canary_key="platform",
                                  batch_size=50, macos_anchor_placed=False, node_address=None)

        class Api:   # As the real 5.x, GET /agents/{id}/config/... answers 404 (dials_now is not used)
            def call(self, method, path, *x, **k):
                return 404, {"title": "Not Found", "detail": "404: Not Found"}
        with mock.patch.dict(os.environ, {"FLEET_LOCAL_ADDRESSES": "198.51.100.24"}), \
                mock.patch.object(FU_5, "manager_facts", lambda api: mf), mock.patch.object(FU_5, "fleet", lambda api, *x: agents), \
                mock.patch.object(FU_5, "repo_has", lambda *x, **k: (True, "")), mock.patch.object(FU_5, "probe_listener", lambda *x: (True, "ok", "TLSv1.3")), \
                mock.patch.object(FU_5, "socket", types.SimpleNamespace(getaddrinfo=lambda *x: [], create_connection=None, gethostname=lambda: "n")):
            return FU_5.preflight(Api(), a, facts)["plan"]["004"]

    def test_the_line_leads_with_the_address_change_and_names_no_loopback(self):
        e = self.preflight(None)
        self.assertIn("change its manager address to 198.51.100.24", e["skip"])     # the plain words
        self.assertIn("--agents-moved", e["skip"])
        for x in ("127.0.0.1", "::1", "localhost", "add the name to"):
            self.assertNotIn(x, e["skip"])
        self.assertLess(len(e["skip"]), 330)

    def test_an_agent_still_on_the_name_is_not_requested_even_with_agents_moved(self):
        e = self.preflight(["mgr2.acme.lab"], allow=True)
        self.assertIsNotNone(e["skip"])        # What it dials cannot be read on 5.x: never requested on a bare option


class ImportDuringTheUpgrade(_Lab):
    """"[time] REFUSED: another run of this tool (pid 39455) is working in /root/wazuh-migrate/import:
    wait for it to end" while the agent upgrade waited (six hours at most)."""

    def test_the_refusal_names_the_agent_upgrade_its_limit_and_what_to_do(self):
        import subprocess
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001"]))
        p = subprocess.Popen(["bash", os.path.join(SRC, "migrate.sh"), "import", "--upgrade-agents", "--quiet"],
                             env=self.lab.env(self.lab.v5root, FAKE_UPGRADE_SLEEP="25"), stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=self.lab.tmp)
        self.addCleanup(p.wait)
        time.sleep(8)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, "--quiet")
        self.assertEqual(rc, 2, out)
        self.assertRegex(out, r"Not started: the agent upgrade \(\S+ import --upgrade-agents\) is still running\. It waits for "
                              r"agents to check in, until (tomorrow at )?\d\d:\d\d UTC at the latest\.")   # UTC, and the day
        self.assertIn("stop it with Ctrl-C in its terminal", out)
        self.assertNotIn("pid", out)


class NameAgentsAreNeverRequestedBlind(unittest.TestCase):
    """--agents-moved requested 003, 004 and the Windows 005 still on their names: Wazuh 5.0.4 answers 404
    to GET /agents/{id}/config/agent/client, so the earlier check never ran; 005 upgraded and then refused the manager."""

    def preflight(self, platform="rhel", allow=False, moved=None):
        mf = {"version": "v5.0.4", "nodes": {"node01": {
            "type": "master", "ip": "198.51.100.12", "poll_interval": 900, "task_manager": {},
            "remote": {"legacy": {"enabled": True}, "https": {"bind_addr": "0.0.0.0", "port": 1517, "verification_mode": "none"}},
            "tls": {"available": True, "listener": {"sans": ["127.0.0.1", "198.51.100.12", "::1", "ip-198-51-100-12", "localhost"],
                                                    "seconds_until_expiry": 10 ** 9},
                    "ca_bundle": {"chain_valid": True, "matches_active_leaf": True}}}}}
        ka = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        agents = [{"id": "005", "name": "acme-win-01", "version": "Wazuh v4.14.11", "status": "active", "lastKeepAlive": ka, "os": (
            {"platform": "windows", "arch": "x86_64", "major": "10", "name": "Windows", "version": "10"} if platform == "windows" else
            {"platform": "rhel", "arch": "x86_64", "major": "9", "name": "Red Hat", "version": "9.4"})}]
        facts = {"005": {"dialed": ["mgr1.acme.lab"], "openssl": "3.0", "curl": "8.0"}}
        a = types.SimpleNamespace(target="v5.0.4", poll_interval=None, wpk_repo="repo", step_wpk_repo=None, agents=None, groups=None,
                                  package_type=None, step_version=None, include_stale=False, include_disconnected=False,
                                  allow_cert_mismatch=allow, listener_host="h", api="https://localhost:55000", canary_key="platform",
                                  batch_size=50, macos_anchor_placed=False, node_address=None, moved=moved)

        class Api:   # the real 5.x: the agent's own configuration cannot be read
            def call(self, method, path, *x, **k):
                return 404, {"title": "Not Found", "detail": "404: Not Found"}
        with mock.patch.dict(os.environ, {"FLEET_LOCAL_ADDRESSES": "198.51.100.12"}), \
                mock.patch.object(FU_6, "manager_facts", lambda api: mf), mock.patch.object(FU_6, "fleet", lambda api, *x: agents), \
                mock.patch.object(FU_6, "repo_has", lambda *x, **k: (True, "")), mock.patch.object(FU_6, "probe_listener", lambda *x: (True, "ok", "TLSv1.3")), \
                mock.patch.object(FU_6, "socket", types.SimpleNamespace(getaddrinfo=lambda *x: [], create_connection=None, gethostname=lambda: "n")):
            return FU_6.preflight(Api(), a, facts)["plan"]["005"]

    def test_a_bare_agents_moved_requests_no_agent_on_a_name(self):
        for platform in ("rhel", "windows"):
            e = self.preflight(platform, allow=True)
            self.assertIsNotNone(e["skip"], platform)

    def test_the_line_gives_one_address_and_the_command_with_the_agent(self):
        e = self.preflight()
        self.assertTrue(e["skip"].startswith("change its manager address to 198.51.100.12 and run again with --agents-moved 005"), e["skip"])   # the plain words
        self.assertNotIn(" or ip-172", e["skip"])
        self.assertLess(len(e["skip"]), 240)

    def test_an_agent_the_person_names_as_moved_is_requested(self):
        e = self.preflight("windows", moved="005,007")
        self.assertIsNone(e["skip"])
        self.assertTrue(any("you said its manager address was changed" in w for w in e["warn"]))


class AddressesOfAnEarlierFileAreKept(_Lab):
    """An export taken after the agents moved records no address; the import replaced the first file's
    record, and a plain --upgrade-agents then requested 004, still on its name."""

    def test_a_later_file_without_addresses_keeps_the_earlier_ones(self):
        self.lab.set_world(lambda w: w["v4"].__setitem__("dials", {i: ["mgr2.acme.lab"] for i in w["v4"]["agents"]}))
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v4"].__setitem__("dials", {}))
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("e17-p2"))
        f2, _ = self.export()
        self.import_(f2)
        kept = json.load(open(os.path.join(self.lab.home(self.lab.v5root), "import", "preflight", "fleet-facts.json")))["agents"]
        self.assertTrue(kept)
        self.assertEqual({i: e.get("dialed") for i, e in kept.items()}, {i: ["mgr2.acme.lab"] for i in kept})


class UnchangedGroupFilesAreNotSentAgain(unittest.TestCase):
    """Every later import with nothing changed restarted the manager once: the first
    identity run of a newer file got no record of the group files the pre-upgrade pass had cleaned, found acme-audit's
    cleaned file "different" from the 4.x one, sent the 4.x file again and restarted ("apply agent.conf of acme-audit")."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="e17-is-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.shared = os.path.join(self.t, "shared")
        os.makedirs(os.path.join(self.shared, "acme-audit"))
        open(os.path.join(self.shared, "acme-audit", "agent.conf"), "w").write(CLEAN)      # what the pass left on 5.x
        work = os.path.join(self.t, "groups-pre")
        os.makedirs(os.path.join(work, "out"))
        open(os.path.join(work, "out", "agent.conf"), "w").write(CLEAN)
        json.dump({"acme-audit": {"agent_conf": "out/agent.conf"}}, open(os.path.join(work, "uploaded.json"), "w"))
        self.record = os.path.join(work, "uploaded.json")
        self.state = os.path.join(self.t, "identity-stage")

    def expected(self, conf_record, raw=RAW):
        m = {"groups": [{"name": "acme-audit", "agent_conf": raw}]}
        a = types.SimpleNamespace(expected_conf=conf_record, state=self.state)
        f = getattr(IS_6, "expected_for", None) or (lambda a_, m_: IS_6.load_expected(a_.expected_conf))
        return m, f(a, m)

    def uploads(self, m, exp):
        calls = []

        class Api:
            def call(self, method, path, *x, **k):
                calls.append((method, path))
                return 200, {"error": 0}
        st = types.SimpleNamespace(will_write=lambda what: calls.append(("will_write", what)), journal=lambda **k: None)
        res = __import__("collections").Counter()
        with mock.patch.object(IS_6, "SHARED", self.shared):
            IS_6.do_groups(Api(), st, self.t, m, {"acme-audit"}, set(), res, exp)
        return calls

    def test_a_newer_file_with_the_same_group_files_sends_nothing(self):
        self.expected(self.record)                         # the earlier import: the pass's record given
        m, exp = self.expected(None)                       # the newer file's first identity run: no record in its folder
        self.assertEqual(self.uploads(m, exp), [])

    def test_a_changed_4x_group_file_is_still_sent(self):
        self.expected(self.record)
        m, exp = self.expected(None, raw=RAW.replace("/etc/acme-audit", "/etc/acme-audit2"))
        self.assertTrue(any(c[0] == "PUT" for c in self.uploads(m, exp)))


class TheFirstImportSaysWhereToPointTheAgents(_Lab):
    """Import 1 ended with "Agents: Agents management > Summary. 3 never connected." while the three
    agents were connected to Wazuh 4.x: no line on pointing them to the 5.x managers, no next command."""

    def test_agents_still_on_4x_get_where_to_point_and_the_next_command(self):
        f, _ = self.export()
        rc, out = self.import_(f, FAKE_NEVER="001 002 003")      # The long output (the short screen: its To do list)
        # RC 3 testing: Wazuh 4.x was on this machine and is gone: they are "not connected yet", not "still report to 4.x"
        self.assertRegex(out, r"Agents: Agents management > Summary\. 2 not connected yet: point the address they use to this "
                              r"machine[^;]*; 1 never connected\.")       # never-01 never connected on 4.x either
        self.assertNotIn("still report to Wazuh 4.x", out)
        self.assertIn("Next: once they show as connected in Wazuh 5.0.4, upgrade them to Wazuh 5.0.4: sudo", out)

    def test_wazuh_4x_on_another_machine_still_has_them(self):          # guard: new machines
        import shutil as sh
        real = sh.which("hostname")
        stand_in = os.path.join(self.lab.bin, "hostname")
        fakehost.write(stand_in, '#!/bin/sh\ncase "$1" in -I) echo 192.0.2.200;; -s|-f|"") echo old-aio-4;; *) exec %s "$@";; esac\n' % real, 0o755)
        f, _ = self.export()                                    # exported on "old-aio-4", 192.0.2.200
        os.unlink(stand_in)
        rc, out = self.import_(f, FAKE_NEVER="001 002 003")
        self.assertRegex(out, r"Agents: Agents management > Summary\. 2 still report to Wazuh 4\.x: point the address they use to this "
                              r"machine[^;]*; 1 never connected\.")


class PlainAgentWords(_Lab):
    """"upgraded to Wazuh 5.0.4, and it checks it talks to the real manager"; "error 2:
    Upgrade failed" with no reason."""

    def test_the_last_lines_per_agent_are_plain(self):
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.import_("--upgrade-agents", "--quiet", FAKE_UPGRADE_FAIL="002", FAKE_NEVER="003")
        # Each agent's line is in the report (and the long output); the short screen has the failed one in its list
        self.assertIn('  1. 002 (db-01): not upgraded, still on Wazuh 4.14 (report.md, "Agent upgrade", item 1)', out)   # J1
        out += open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read()
        self.assertIn("001 (web-01): upgraded to Wazuh 5.0.4 and connected securely to your manager", out)    # the plain words
        self.assertIn("002 (db-01): not upgraded, still on Wazuh 4.x: its installer stopped; most often the address", out)
        self.assertNotIn("Upgrade failed", out)
        self.assertNotIn("real manager", out)


class AnAgentOn5xThatDoesNotConnectIsNotToldToMove(_Lab):
    """Import 2 told the person to point the Windows agent to 5.x: it was on 5.0.4 already, refusing
    the manager's certificate."""

    def test_the_last_lines_say_it_apart(self):
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        self.lab.import_("--upgrade-agents", "--quiet", FAKE_NEVER="003")
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["002"]))
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("e17-p4"))
        f2, _ = self.export()
        rc, out = self.import_(f2, FAKE_NEVER="003")    # The long output; the short screen says it in its To do list
        self.assertIn("Agent 001 is on Wazuh 5.0.4 but does not connect: the log on the agent (ossec.log) says why", out)
        where = out.split("Where to look")[-1]
        self.assertIn("1 on Wazuh 5.0.4 but not connecting (001)", where)
        self.assertNotIn("disconnected until", where)


class ARunThatUpgradesNothingClaimsNoAgent(_Upgrade):
    """A run with every agent on Wazuh 5.0.4 (0 requests) said "upgraded to Wazuh 5.0.4" for each and "4 of
    4 agent(s) upgraded": the upgrade's state keeps "upgraded" from the earlier run."""

    def test_agents_an_earlier_run_upgraded_are_already_on_5x(self):
        self.connect("001", "002")
        rc, out = self.upgrade_long()
        self.assertEqual(rc, 0, out)
        self.assertIn("001 (web-01): upgraded to Wazuh 5.0.4", out)
        rc, out = self.upgrade_long()
        self.assertEqual(rc, 0, out)
        self.assertIn("001 (web-01): already on Wazuh 5.0.4 and connected securely to your manager", out)
        self.assertIn("002 (db-01): already on Wazuh 5.0.4 and connected securely to your manager", out)
        self.assertNotIn("upgraded to Wazuh 5.0.4", out)
        self.assertIn("Agent upgrade finished: the 2 agent(s) were already on Wazuh 5.0.4, so this run had nothing to upgrade.", out)

    def test_a_run_that_upgrades_some_says_how_many_an_earlier_run_did(self):
        self.connect("001")
        rc, out = self.upgrade()
        self.assertIn("Agent upgrade finished: 1 of 2 agent(s) upgraded.", out)        # the first run: no earlier one
        self.connect("001", "002")
        rc, out = self.upgrade_long()
        self.assertEqual(rc, 0, out)
        self.assertIn("001 (web-01): already on Wazuh 5.0.4", out)
        self.assertIn("002 (db-01): upgraded to Wazuh 5.0.4 and connected securely to your manager", out)
        self.assertIn("Agent upgrade finished: 2 of 2 agent(s) on Wazuh 5.0.4 (1 of them before this run).", out)   # the plain words


class ThePackagesLocationIsKept(_Upgrade):
    """After a run with --packages set the location on the manager, the next run without it stopped
    again ("names no single place for the agent packages")."""

    def test_a_later_run_uses_the_location_an_earlier_run_was_given(self):
        self.connect("001")
        rc, out = self.upgrade("--packages", "https://packages-dev.example/wpk/", FAKE_NO_PACKAGES="1")
        self.assertEqual(rc, 4, out)     # some agents stay on Wazuh 4.x: a partial upgrade exits 4
        self.connect("001", "002")
        rc, out = self.upgrade_long(FAKE_NO_PACKAGES="1")
        self.assertEqual(rc, 0, out)
        self.assertIn("The agent packages: https://packages-dev.example/wpk/ (given on an earlier run).", out)   # the plain words
        self.assertIn("002 (db-01): upgraded to Wazuh 5.0.4", out)
        self.assertNotIn("PACKAGES RESTARTED", out)      # the manager has it already (the short screen's "restarted once" line)

    def test_a_new_location_replaces_the_kept_one(self):
        """guard"""
        self.connect("001")
        self.upgrade("--packages", "https://packages-dev.example/wpk/", FAKE_NO_PACKAGES="1")
        self.connect("001", "002")
        rc, out = self.upgrade_long("--packages", "https://other-dev.example/wpk/", FAKE_NO_PACKAGES="1")
        self.assertIn("The agent packages: https://other-dev.example/wpk/.", out)
        self.assertIn("<wpk_repository>https://other-dev.example/wpk/</wpk_repository>",
                      open(os.path.join(self.lab.v5root, "etc/wazuh-manager/wazuh-manager.conf")).read())


class NoUpgradePackagesInTheList(_Upgrade):
    """Tonight's nightly list had no agent upgrade package: --upgrade-agents stopped
    with "(wazuh_wpk_* lines): give it with --packages URL", with no address on screen or in the README."""

    def list_(self, text):
        p = os.path.join(self.lab.v5root, "root", "artifact_urls.yaml")
        open(p, "w").write(text)
        return p

    def test_the_stop_is_plain_and_proposes_the_wpk_folder_next_to_the_packages(self):
        p = self.list_(NIGHTLY)
        self.connect("001")
        rc, out = self.upgrade("--agents-moved", "002")
        self.assertEqual(rc, 2, out)
        self.assertNotIn("wazuh_wpk", out)
        self.assertIn("Not started: %s, the list Wazuh 5.0.4 was installed from, does not say where the agent upgrade packages are." % p, out)
        self.assertIn("most likely in https://packages-dev.example/nightly/5.0.4/wpk/. To use that: sudo ", out)
        self.assertRegex(out, r"sudo \S+ import --upgrade-agents --packages https://packages-dev\.example/nightly/5\.0\.\d+/wpk/ --agents-moved 002")
        self.assertEqual(self.lab.world_()["v5"]["agents"]["001"][2], "4.14.11")      # nothing was asked

    def test_without_one_place_it_asks_for_the_address(self):
        """a list whose packages are in several places proposes no folder"""
        self.list_(NIGHTLY + "wazuh_dashboard_x86_64_rpm: \"https://elsewhere.example/yum/wazuh-dashboard.rpm\"\n")
        rc, out = self.upgrade()
        self.assertEqual(rc, 2, out)
        self.assertIn("Give their web address: sudo ", out)
        self.assertNotIn("most likely", out)
        self.assertNotIn("wazuh_wpk", out)


class TheLikelyPlace(unittest.TestCase):
    def guess(self, text):
        d = tempfile.mkdtemp(prefix="e19-wpk-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "artifact_urls.yaml")
        open(p, "w").write(text)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            rc = MH.wpk_guess(p)
        return rc, buf.getvalue().strip()

    def test_nightly_and_pre_release_lists(self):
        self.assertEqual(self.guess(NIGHTLY), (0, "https://packages-dev.example/nightly/5.0.4/wpk/"))
        self.assertEqual(self.guess('a: "https://h.example/pre-release/5.x/apt/pool/x.deb"\nwazuh_b: "https://h.example/pre-release/5.x/yum/y.rpm"\n'
                                    .replace("a:", "wazuh_a:")), (0, "https://h.example/pre-release/5.x/wpk/"))

    def test_the_published_place_is_never_guessed(self):
        self.assertEqual(self.guess('wazuh_a: "https://packages.wazuh.com/5.x/yum/wazuh-agent.rpm"\n')[0], 1)
        self.assertEqual(self.guess('wazuh_a: "https://h.example/somewhere/wazuh-agent.rpm"\n')[0], 1)


class TheAgentLines(unittest.TestCase):
    """The name line was 214 characters; "waiting for 003, 004, 005 (it checks in every 15 min)"."""

    def test_the_name_line_is_shorter(self):
        line = "003 (acme-w-01): " + FU_7.NAME_WORDS % ("198.51.100.7", "003", "mgr2.acme.lab") + "; until then it stays on Wazuh 4.x"
        self.assertLessEqual(len(line), 180, line)
        self.assertTrue(line.startswith("003 (acme-w-01): change its manager address to 198.51.100.7"))
        self.assertIn("mgr2.acme.lab", line)

    def wait_line(self, ids):
        a = CON_3.Agents(_Screen())
        a.line("upgrade plan: %d agent(s) to upgrade in this run; %d in all, 0 already on Wazuh 5.0.4, 0 never connected" % (len(ids), len(ids)))
        a.why, a.last = True, 0          # the first line, with the long reason, was said already
        a.line("2026-11-28T02:30:11Z waiting for %d agent(s): %s; the manager offers an upgrade to a 4.x agent on its poll, every 900s"
               % (len(ids), "; ".join("%s (x) requested, requested 60s ago, due by 2026-11-28T02:50:11Z" % i for i in ids)))
        return a.screen.lines[-1]

    def test_they_for_several_agents(self):
        self.assertIn("waiting for 003, 004, 005 (they check in every 15 min)", self.wait_line(["003", "004", "005"]))

    def test_it_for_one(self):
        """guard"""
        self.assertIn("waiting for 004 (it checks in every 15 min)", self.wait_line(["004"]))

    def test_the_address_the_certificate_carries_is_kept_for_the_last_line(self):
        st = {"agents": {}}
        p = {"target": "5.0.4", "poll_interval": 900, "task_ttl": 3600,
             "plan": {"004": {"name": "acme-w-02", "platform": "rhel", "arch": "x86_64", "os": {}, "dialed": ["mgr2.acme.lab"],
                              "warn": [], "skip": "", "steps": [], "wave": 1, "give": "198.51.100.7"}}}
        with contextlib.redirect_stdout(io.StringIO()):
            FU_7.merge_plan(st, p)
        self.assertEqual(st["agents"]["004"].get("give"), "198.51.100.7")


class AFailedAgentSaysWhatToDoNext(_Upgrade):
    """The failed agent's last line said why and where to read it, not what to do next."""

    def test_the_last_line_says_what_to_do_next(self):
        self.connect("001", "002")
        rc, scr = self.upgrade(FAKE_UPGRADE_FAIL="002")
        # J1: the short screen gives the first words and where the rest is
        self.assertIn('  1. 002 (db-01): not upgraded, still on Wazuh 4.14 (report.md, "Agent upgrade", item 1)\n', scr)
        rc, out = self.upgrade_long(FAKE_UPGRADE_FAIL="002")
        self.assertEqual(rc, 1, out)
        # the long output's To do list, with the whole command
        self.assertRegex(out, r"  1\. 002 \(db-01\): not upgraded, still on Wazuh 4\.x: its installer stopped; most often the address "
                              r"it uses for the manager is not in the Wazuh 5\.0\.\d+ certificate, or it cannot reach the manager on port "
                              r"1517; .*Next: fix what that log says\. For the certificate: point it at the manager's IP address, then "
                              r"run: sudo \S+ import --upgrade-agents --agents-moved 002; or, with nothing to change on the agent, add "
                              r"the address it uses to the Wazuh 5\.0\.\d+ certificate \(migration guide, \"Adding an address to the "
                              r"Wazuh manager certificate\"\), then run: sudo \S+ import --upgrade-agents\n")
        line = [l for l in out.splitlines() if "002 (db-01): not upgraded" in l and "  1. 002" not in l]
        self.assertEqual(len(line), 1, out)
        self.assertRegex(line[0], r"Next: fix what that log says\. For the certificate: point it at the manager's IP address, then run "
                                  r"again with --agents-moved 002; or, with nothing to change on the agent, add the address it uses to "
                                  r"the Wazuh 5\.0\.\d+ certificate \(migration guide, \"Adding an address to the Wazuh manager "
                                  r"certificate\"\), then run again$")
        self.assertIn("/var/ossec/logs/upgrade.log", line[0])
        self.assertIn("on macOS, /Library/Ossec/logs/upgrade.log", line[0])          # RC 3: the Mac's log too


class ThePackageLocationComparedNormalised(unittest.TestCase):
    """--packages https://X/ after a run that set X without the scheme (as read from the list) restarted
    the manager on a run with nothing to upgrade."""

    def conf(self, repo):
        d = tempfile.mkdtemp(prefix="e20-tm-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "wazuh-manager.conf")
        open(p, "w").write("<ossec_config>\n  <task-manager>\n    <wpk_repository>%s</wpk_repository>\n  </task-manager>\n</ossec_config>\n" % repo)
        return p

    def test_the_same_place_written_another_way_is_not_written_again(self):
        p = self.conf("packages-dev.example/nightly/5.0.4/wpk/")
        before = open(p).read()
        for r in ("https://packages-dev.example/nightly/5.0.4/wpk/", "https://Packages-Dev.example/nightly/5.0.4/wpk",
                  "packages-dev.example/nightly/5.0.4/wpk"):
            rc, _ = quiet_3(MH_3.task_manager_repo, p, r)
            self.assertEqual(rc, 0, r)
        self.assertEqual(open(p).read(), before)

    def test_another_place_is_written(self):
        """guard"""
        for r in ("https://other-dev.example/nightly/5.0.4/wpk/", "http://packages-dev.example/nightly/5.0.4/wpk/"):
            p = self.conf("packages-dev.example/nightly/5.0.4/wpk/")
            rc, _ = quiet_3(MH_3.task_manager_repo, p, r)
            self.assertEqual(rc, 10, r)


class NoRestartWithNothingToUpgrade(_Upgrade):
    def restarts(self):
        try:
            return open(os.path.join(self.lab.v5root, "fake", "calls.log")).read().count("systemctl restart wazuh-manager")
        except OSError:
            return 0

    def list_(self, text):
        open(os.path.join(self.lab.v5root, "root", "artifact_urls.yaml"), "w").write(text)

    def test_the_lab_case_the_location_with_its_scheme_after_the_list(self):
        self.list_(NIGHTLY + 'wazuh_wpk_agent_x86_64_rpm: "https://packages-dev.example/nightly/5.0.4/wpk/linux/rpm/x86_64/a.wpk"\n')
        self.connect("001", "002")
        rc, out = self.upgrade()
        self.assertEqual(rc, 0, out)
        self.assertIn("The agent packages: packages-dev.example/nightly/5.0.4/wpk/ (read from ", out)
        n = self.restarts()
        rc, out = self.upgrade("--packages", "https://packages-dev.example/nightly/5.0.4/wpk/")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.restarts(), n, out)
        self.assertNotIn("restarted", out)
        self.assertIn("this run had nothing to upgrade", out)

    def test_a_new_location_with_no_agent_to_upgrade_restarts_nothing_and_is_kept(self):
        self.connect("001", "002")
        rc, out = self.upgrade("--packages", "https://packages-dev.example/wpk/", FAKE_NO_PACKAGES="1")
        self.assertEqual(rc, 0, out)
        n = self.restarts()
        rc, out = self.upgrade("--packages", "https://other-dev.example/wpk/", FAKE_NO_PACKAGES="1")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.restarts(), n, out)
        self.assertNotIn("restarted", out)
        kept = open(os.path.join(self.lab.home(self.lab.v5root), "import", "fleet", "packages-location")).read()
        self.assertEqual(kept.splitlines()[0], "https://other-dev.example/wpk/")

    def test_a_run_with_an_agent_to_upgrade_still_sets_it(self):
        """guard"""
        self.connect("001")
        rc, out = self.upgrade("--packages", "https://packages-dev.example/wpk/", FAKE_NO_PACKAGES="1")
        self.assertEqual(rc, 4, out)     # some agents stay on Wazuh 4.x: a partial upgrade exits 4
        self.assertIn("restarted once to use this package location", out)


class TheWpkGuessWithOvaLines(unittest.TestCase):
    """Tonight's list with its wpk lines removed: no wpk/ address proposed, because two OVA lines
    sit under nightly/5.0.4/vm/ ("an address in no known package folder")."""

    def guess(self, text):
        d = tempfile.mkdtemp(prefix="e20-wpk-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "artifact_urls.yaml")
        open(p, "w").write(text)
        return quiet_3(MH_3.wpk_guess, p)[0], quiet_3(MH_3.wpk_guess, p)[1].strip()

    def test_tonights_list_shape_gives_the_wpk_folder_of_its_build(self):
        self.assertEqual(len(NOWPK.splitlines()), 33)
        self.assertEqual(self.guess(NOWPK), (0, H + "/wpk/"))

    def test_never_packages_wazuh_com_nor_two_places(self):
        """guard"""
        self.assertEqual(self.guess(NOWPK.replace("https://packages-dev.example/nightly/5.0.4", "https://packages.wazuh.com/5.x"))[0], 1)
        self.assertEqual(self.guess(NOWPK + 'wazuh_x: "https://elsewhere.example/nightly/5.0.4/yum/x.rpm"\n')[0], 1)
        self.assertEqual(self.guess(NOWPK + 'wazuh_x: "https://packages-dev.example/nightly/5.0.0/yum/x.rpm"\n')[0], 1)
        self.assertEqual(TheLikelyPlace.guess(self, NIGHTLY), (0, "https://packages-dev.example/nightly/5.0.4/wpk/"))


class TheStopProposesTheFolder(_Upgrade):
    def test_the_stop_proposes_it_with_tonights_list(self):
        p = os.path.join(self.lab.v5root, "root", "artifact_urls.yaml")
        open(p, "w").write(NOWPK)
        self.connect("001")
        rc, out = self.upgrade()
        self.assertEqual(rc, 2, out)
        self.assertIn("most likely in %s/wpk/. To use that: sudo " % H, out)


class WhereTheKeptLocationCameFrom(_Upgrade):
    """"(the location given on an earlier run)" when the earlier run had read it from the list."""

    def home(self):
        return os.path.join(self.lab.home(self.lab.v5root), "import")

    def test_read_from_the_list(self):
        open(os.path.join(self.lab.v5root, "root", "artifact_urls.yaml"), "w").write(
            NIGHTLY + 'wazuh_wpk_agent_x86_64_rpm: "https://packages-dev.example/nightly/5.0.4/wpk/linux/rpm/x86_64/a.wpk"\n')
        self.connect("001")
        self.upgrade()
        self.connect("001", "002")
        rc, out = self.upgrade()
        self.assertIn("The agent packages: packages-dev.example/nightly/5.0.4/wpk/ (read from the Wazuh 5.0.4 package list on an earlier run).", out)

    def test_given(self):
        self.connect("001")
        self.upgrade("--packages", "https://packages-dev.example/wpk/", FAKE_NO_PACKAGES="1")
        self.connect("001", "002")
        rc, out = self.upgrade(FAKE_NO_PACKAGES="1")
        self.assertIn("The agent packages: https://packages-dev.example/wpk/ (given on an earlier run).", out)

    def test_kept_by_an_earlier_tool(self):
        os.makedirs(os.path.join(self.home(), "fleet"), exist_ok=True)
        open(os.path.join(self.home(), "fleet", "packages-location"), "w").write("https://packages-dev.example/wpk/\n")
        self.connect("001")
        rc, out = self.upgrade(FAKE_NO_PACKAGES="1")
        self.assertIn("The agent packages: https://packages-dev.example/wpk/ (found on an earlier run).", out)


class TheLocationTheImportSetIsSaidSo(_Lab):
    """The first --upgrade-agents said "(read from the Wazuh 5.0.4 package list on an earlier run)" for a location the
    import had set: it says "during the import", on that run and on the next ones."""

    def test_during_the_import(self):
        open(os.path.join(self.lab.v5root, "root", "artifact_urls.yaml"), "w").write(
            NIGHTLY + 'wazuh_wpk_agent_x86_64_rpm: "https://packages-dev.example/nightly/5.0.4/wpk/linux/rpm/x86_64/a.wpk"\n')
        f, _ = self.export()
        self.import_(f)
        os.remove(os.path.join(self.lab.v5root, "root", "artifact_urls.yaml"))
        for ids in (("001",), ("001", "002")):
            self.lab.set_world(lambda w: w["v5"].__setitem__("connected", list(ids)))
            rc, out = self.lab.import_("--upgrade-agents", "--quiet", FAKE_NEVER="003")
            self.assertIn("The agent packages: packages-dev.example/nightly/5.0.4/wpk/ (read from the Wazuh 5.0.4 package list "
                          "during the import).", out)
            self.assertNotIn("on an earlier run", out)


class TheNameLine(unittest.TestCase):
    """180-182 characters with the "ID (name): " prefix."""

    def line(self, prefix, ip, name):
        return prefix + FU_8.NAME_WORDS % (ip, prefix[:3], name) + "; it stays on 4.x until then"

    def test_under_180_for_the_lab_and_for_long_addresses_and_names(self):
        for prefix, ip, name in (("002 (acme-w-02): ", "198.51.100.13", "mgr2.acme.lab"),
                                 ("003 (acme-win-01): ", "198.51.100.13", "mgr2.acme.lab"),
                                 ("003 (acme-win-01): ", "255.255.255.255", "mgr2.acme.lab"),
                                 ("004 (acme-db-0004): ", "255.255.255.255", "manager2.acme.lab")):
            ln = self.line(prefix, ip, name)
            self.assertLess(len(ln), 180, (len(ln), ln))
            self.assertTrue(ln.startswith(prefix + "change its manager address to " + ip))

    def test_the_gate_says_it(self):
        import subprocess
        st = {"agents": {"002": {"name": "acme-w-02", "state": "skipped",
                                 "reason": FU_8.NAME_WORDS % ("198.51.100.13", "002", "mgr2.acme.lab")}}}
        d = tempfile.mkdtemp(prefix="e20-gate-")
        self.addCleanup(shutil.rmtree, d, True)
        src = open(os.path.join(SRC, "migrate.sh")).read()
        py = re.search(r"ag_gate\(\) \{.*?<<'EOF'\n(.*?)\nEOF\n", src, re.S).group(1)
        for n, c in (("st", json.dumps(st)), ("trust", ""), ("facts", "{}"), ("pre", ""), ("nv", "")):
            open(os.path.join(d, n), "w").write(c)
        r = subprocess.run([sys.executable, "-I", "-", *(os.path.join(d, n) for n in ("st", "trust", "facts")), "./wazuh-migrate.sh",
                            os.path.join(d, "pre"), os.path.join(d, "nv"), SRC], input=py, capture_output=True, text=True)
        line = [l for l in r.stdout.splitlines() if l.startswith("agent 002")][0]
        shown = "002 (acme-w-02): " + re.sub(r"^agent 002 +acme-w-02 +", "", line)
        self.assertLess(len(shown), 180, shown)
        self.assertTrue(shown.endswith("; it stays on 4.x until then"), shown)


class NameAgentsMayBeUpgradedByHand(_Upgrade):
    """design decision, 2026-11-29: agents that use a name stay as now (upgraded only with --agents-moved IDs), but the
    person may instead upgrade them by hand later, without the tool: one short line says so, and a later run reports
    such an agent as already on Wazuh 5.0.4, never asks it and never names it in the to-do lines."""

    def test_one_line_after_the_name_lines(self):
        self.connect("001", "002")
        # The short screen: the agent in the To do list, then the by-hand line once
        rc, scr = self.upgrade(FAKE_NAME_AGENTS="002:mgr2.acme.lab")
        self.assertEqual(rc, 4, scr)     # some agents stay on Wazuh 4.x: a partial upgrade exits 4
        self.assertEqual(scr.count('\n  You can also upgrade 002 by hand, without this tool (migration guide, "Upgrading a Wazuh agent manually").\n'), 1, scr)
        # J1: the short screen gives the line's first words and where the rest is
        self.assertIn('To do later:\n  1. 002 (db-01) uses the name mgr2.acme.lab (report.md, "Agent upgrade", item 1)\n'
                      '  You can also upgrade 002 by hand', scr)
        # the long output keeps each agent's line and its by-hand line after them
        rc, out = self.upgrade_long(FAKE_NAME_AGENTS="002:mgr2.acme.lab")
        self.assertEqual(rc, 4, out)     # 002 still on Wazuh 4.x
        # "002 (db-01) uses the name ...: change its manager address ..., then run: COMMAND"
        self.assertRegex(out, r"To do later:\n\S+   1\. 002 \(db-01\) uses the name mgr2\.acme\.lab: change its manager address "
                              r"[^\n]*--agents-moved 002; or, [^\n]* certificate[^\n]*import --upgrade-agents\n")
        lines = [re.sub(r"^\[[^]]*\] ?", "", l) for l in out.splitlines()]
        k = [i for i, l in enumerate(lines) if l.startswith("   002 (db-01): change its manager address")]
        self.assertEqual(len(k), 1, out)
        self.assertLess(len(lines[k[0]].strip()), 180, lines[k[0]])
        self.assertTrue(lines[k[0]].endswith("; it stays on 4.x until then"), lines[k[0]])
        h = [i for i, l in enumerate(lines) if l == "   You can also upgrade 002 by hand later, without this tool (migration guide, \"Upgrading a Wazuh agent manually\")."]
        self.assertEqual(len(h), 1, out)
        self.assertGreater(h[0], k[0], out)          # right after the agents' lines
        # each agent's line, or the one line for the agents that never connected
        self.assertTrue(all(re.match(r"^   (\d{3} \(|\d+ never connected: )", l) for l in lines[k[0]:h[0]]), out)
        self.assertEqual(sum("by hand" in l for l in lines), 1, out)

    def test_no_line_without_such_an_agent(self):
        """guard"""
        self.connect("001", "002")
        rc, out = self.upgrade()
        self.assertNotIn("by hand", out)

    def test_an_agent_upgraded_by_hand_is_already_on_5x_and_never_asked(self):
        """guard (the preflight already skips an agent on 5.x; the fake now does as the real one)"""
        self.connect("001", "002")
        self.upgrade(FAKE_NAME_AGENTS="002:mgr2.acme.lab")
        self.lab.set_world(lambda w: w["v5"]["agents"]["002"].__setitem__(2, "5.0.4"))     # upgraded by hand
        rc, out = self.upgrade_long(FAKE_NAME_AGENTS="002:mgr2.acme.lab")       # The long output keeps each agent's line
        self.assertEqual(rc, 0, out)
        self.assertIn("002 (db-01): already on Wazuh 5.0.4 and connected securely to your manager", out)
        self.assertNotIn("change its manager address", out)
        self.assertNotIn("by hand", out)
        self.assertNotIn("waiting for", out)
        home = os.path.join(self.lab.home(self.lab.v5root), "import")
        st = json.load(open(os.path.join(home, "fleet", "upgrade-state.json")))["agents"]["002"]
        self.assertEqual(st["state"], "already-target")
        logs = sorted(x for x in os.listdir(os.path.join(home, "logs")) if re.match(r"run-\d+\.log$", x))
        self.assertNotIn("[002] upgraded", open(os.path.join(home, "logs", logs[-1])).read())


class TheHandUpgradeSteps(unittest.TestCase):
    """The hand upgrade steps gave the Windows CA as etc/certs/root-ca.pem, did not say where
    the package comes from, gave commands not on the PATH and no order, and kept "not checked on a lab yet" marks the lab
    settled."""

    def section(self):
        return guide("upgrade-agents-by-hand")

    def test_the_steps_that_worked_in_their_order(self):
        s = self.section()
        order = ["Get the Wazuh 5.0.4 agent package", "Install it over the Wazuh 4.x agent", "Set its manager address",
                 "Make an enrollment token on the Wazuh 5.0.4 manager", "Install the manager's CA on the agent"]
        at = [s.index(x) for x in order]
        self.assertEqual(at, sorted(at), s)
        for x in ("/var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address IP --no-credential > /root/agent.token",
                  "/var/ossec/bin/wazuh-agent-auth --token-file /root/agent.token --certs-only",
                  "systemctl stop wazuh-agent", "systemctl start wazuh-agent",
                  "Stop-Service WazuhSvc", "Start-Service WazuhSvc",
                  '& "C:\\Program Files (x86)\\ossec-agent\\wazuh-agent-auth.exe" --token-file C:\\agent.token --certs-only',
                  "C:\\Program Files (x86)\\ossec-agent\\ossec.conf",
                  "`certs\\root-ca.pem` in\n   the agent's folder",
                  "packages.wazuh.com", "artifact_urls.yaml", "wazuh_agent_windows",
                  "a Wazuh 4.x agent does not have it yet", "On a cluster, make it on the master, with `IP` the\nmaster's own address",
                  "Step 5 is needed: Wazuh 5.0.4 does not send its CA to an agent upgraded by hand"):
            self.assertIn(x, s)

    def test_the_wrong_and_settled_words_are_gone_and_the_untested_said(self):
        s = self.section()
        self.assertNotIn("etc/certs/root-ca.pem` in the agent's folder", s)     # wrong for Windows
        self.assertNotIn("Not checked on a lab yet", s)
        self.assertNotIn("as far as this tool knows", s)
        self.assertNotIn("`wazuh-manager-authd --create", s)                    # not on the PATH
        self.assertIn("Not tried yet: macOS", s)
        self.assertIn("`WAZUH_ENROLLMENT_TOKEN` setting the package mentions", s)
        self.assertNotIn("WAZUH_ENROLLMENT_TOKEN=", s)                          # not documented as a way: untested
        self.assertNotRegex(s, r"[A-Za-z0-9_-]{60,}")                           # no token in the examples


class AlreadyOn5xNotByAnEarlierRun(_Upgrade):
    """Agents upgraded by hand were counted "by an earlier run" ("3 of 4 agent(s) upgraded (by an
    earlier run)", "4 of 4 ... (3 of them by an earlier run)")."""

    def hand(self, i):
        self.lab.set_world(lambda w: w["v5"]["agents"][i].__setitem__(2, "5.0.4"))

    def test_one_upgraded_by_hand_and_one_by_this_run(self):
        self.hand("002")
        self.connect("001", "002")
        rc, out = self.upgrade_long()     # The long output keeps each agent's line (the short screen: the report)
        self.assertEqual(rc, 0, out)
        self.assertIn("002 (db-01): already on Wazuh 5.0.4 and connected securely to your manager", out)
        self.assertIn("001 (web-01): upgraded to Wazuh 5.0.4", out)
        self.assertIn("Agent upgrade finished: 2 of 2 agent(s) on Wazuh 5.0.4 (1 of them before this run).", out)
        self.assertNotIn("earlier run", out)

    def test_only_agents_upgraded_by_hand_and_one_still_on_a_name(self):
        self.hand("002")
        self.connect("001", "002")
        rc, out = self.upgrade(FAKE_NAME_AGENTS="001:mgr2.acme.lab")
        self.assertEqual(rc, 4, out)     # some agents stay on Wazuh 4.x: a partial upgrade exits 4
        self.assertIn("Agent upgrade finished: 1 of 2 agent(s) on Wazuh 5.0.4 (already before this run).", out)
        self.assertNotIn("earlier run", out)

    def test_a_run_with_none_before_still_says_upgraded(self):
        """guard"""
        self.connect("001", "002")
        rc, out = self.upgrade()
        self.assertIn("Agent upgrade finished: 2 of 2 agent(s) upgraded.", out)


class TheListYouGave(_Upgrade):
    """The no-WPK stop called a list given with --packages FILE "the list Wazuh 5.0.4 was installed from"."""

    def test_a_list_given_with_packages(self):
        p = os.path.join(self.lab.v5root, "root", "artifact_urls-nowpk.yaml")
        open(p, "w").write(NOWPK)
        self.connect("001")
        rc, out = self.upgrade("--packages", p)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: %s, the list you gave, does not say where the agent upgrade packages are." % p, out)
        self.assertNotIn("the list Wazuh 5.0.4 was installed from", out)
        self.assertIn("most likely in %s/wpk/" % H, out)

    def test_one_package_file(self):
        """RC 3 test (slot 11): --packages wazuh-agent_5.0.4-rc3_amd64.deb was called "the list you gave"."""
        p = os.path.join(self.lab.v5root, "root", "wazuh-agent_5.0.4-rc3_amd64.deb")
        open(p, "w").write("not a list\n")
        self.connect("001")
        rc, out = self.upgrade("--packages", p)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: %s is one package file: --packages takes the web address of the agent upgrade (WPK) "
                      "packages, or the artifact_urls.yaml list Wazuh 5.0.4 was installed from." % p, out)
        self.assertIn("   Give their web address: sudo ", out)
        self.assertNotIn("the list you gave", out)
        self.assertNotIn("earlier run", out)

    def test_a_package_file_of_an_earlier_run(self):
        """RC 3 test (slot 11): the next run without --packages used that file again with no word"""
        p = os.path.join(self.lab.v5root, "root", "wazuh-agent_5.0.4-rc3_amd64.deb")
        open(p, "w").write("not a list\n")
        fl = os.path.join(self.lab.home(self.lab.v5root), "import", "fleet")
        os.makedirs(fl, exist_ok=True)
        open(os.path.join(fl, "packages-location"), "w").write(p + "\ngiven\nupgrade\n")
        self.connect("001")
        rc, out = self.upgrade()
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: %s (given in an earlier run) is one package file: --packages takes" % p, out)

    def test_the_list_found_by_itself(self):
        """guard"""
        p = os.path.join(self.lab.v5root, "root", "artifact_urls.yaml")
        open(p, "w").write(NOWPK)
        self.connect("001")
        rc, out = self.upgrade()
        self.assertEqual(rc, 2, out)
        self.assertIn(", the list Wazuh 5.0.4 was installed from, does not say where", out)


class AgentUpgradeProgressOnTheConsole(unittest.TestCase):
    """28 minutes of silence on the console during the agent upgrade (the log had a line a minute)."""

    def test_a_line_per_upgraded_agent_and_the_wait_at_most_every_two_minutes(self):
        lines = ["wait limit: 13:08 (--max-wait 21600s)", "  wave 0 (one canary per operating system): 002, 004", "  wave 1: 003"]   # The run's own limit
        for i in range(5):
            lines.append("2026-11-26T12:%02d:12Z waiting for 2 agent(s): 002 (acme-m-01) requested, requested %ds ago, due by "
                         "2026-11-26T13:08:11Z; 004 (acme-win-01) requested, due by 2026-11-26T13:08:11Z; the manager offers an "
                         "upgrade to a 4.x agent on its poll, every 900s" % (49 + i, 60 * i))
        lines.append("2026-11-26T12:59:44Z [002] upgraded: reports v5.0.4, active")
        log = os.path.join(tempfile.mkdtemp(prefix="f11-con-"), "run.log")
        self.addCleanup(shutil.rmtree, os.path.dirname(log), True)
        p = subprocess.run([sys.executable, os.path.join(SRC, "console.py"), log], input="\n".join(lines) + "\n",
                           stdout=subprocess.PIPE, universal_newlines=True)
        self.assertEqual([re.sub(r"^\d\d:\d\d:\d\d ", "", l) for l in p.stdout.splitlines()],   # the plain words, with the time
                         ["   Agents upgraded: 0 of 3; waiting for 002, 004, then 003, after the first agent of the same system: a Wazuh 4.x agent "
                          "gets its upgrade when it next checks in, every 15 min; it should end within about 35 min",
                          "   Agents upgraded: 1 of 3"])
        self.assertIn("waiting for 2 agent(s)", open(log).read())


class FleetUpgradeRequests(unittest.TestCase):
    def _st(self):
        return {"poll_interval": 900, "task_ttl": 3600, "agents": {}}

    def test_retry_list_clock_guards_a_new_request(self):
        n = time.time()
        st = self._st()
        st["agents"]["005"] = {"requests": [{"t": n - 7000, "version": "v5.0.4", "first_push": n - 3000}]}
        a = types.SimpleNamespace(sweep_allowance=300)
        self.assertIsNotNone(FU_13.guard(st, "005", a, None))

    def test_states_from_both_arms_are_open_and_parked(self):
        for s in ("host-gone", "no-answer-stale", "no-answer"):
            self.assertIn(s, FU_13.OPEN)
            self.assertNotIn(s, FU_13.LANE_BUSY)
        self.assertIn("dropped", FU_13.TERMINAL_BAD)
        self.assertEqual(FU_13.TOOL_VERSION, "0.10-e3")

    def test_refusal_line_of_a_silent_agent_is_read(self):
        m = FU_13.RX["refused_stale"].search("2026/11/24 07:00:00 wazuh-manager-remoted: ERROR: req_send_and_wait(): cannot send request to agent '017'")
        self.assertEqual(m.group(1), "017")

    def test_cycles_from_push_lines_one_implementation(self):
        st = {}
        FU_13.record_cycles(st, [1000, 0, 100, 200, 1100])
        self.assertEqual((st["longest_cycle"], st["thread_busy_until"]), (200 + FU_13.RESPONSE_TIMEOUT, 1100))
        src = open(os.path.join(SRC, "fleet-upgrade.py")).read()
        self.assertEqual(src.count('st["longest_cycle"] = max('), 1)
        self.assertIn('if not st.get("busy_note"):', src)       # the busy line has its own note (A6-D7, merge)

    def test_batch_is_never_requested_while_the_delivery_thread_is_busy(self):
        src = open(os.path.join(SRC, "fleet-upgrade.py")).read()
        self.assertIn("thread_busy = now() - st.get(\"thread_busy_until\", 0) < RESPONSE_TIMEOUT + 60", src)
        self.assertIn("if s[\"state\"] in LANE_BUSY and not is_canary(i_)", src)


class AgentConfPythonAndShell(unittest.TestCase):
    def test_python_and_sh_converters_give_the_same_file(self):
        d = tempfile.mkdtemp()
        try:
            src = os.path.join(d, "ossec.conf")
            open(src, "w").write(SAMPLE)
            r1 = subprocess.run(["python3", os.path.join(SRC, "agent", "agent-conf-5x.py"), "--file", src, "--out", os.path.join(d, "py.conf"),
                                 "--assume-5x"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            r2 = subprocess.run(["sh", os.path.join(SRC, "agent", "agent-conf-5x.sh"), "--file", src, "--out", os.path.join(d, "sh.conf"),
                                 "--assume-5x"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.assertEqual((r1.returncode, r2.returncode), (0, 0), r1.stdout.decode() + r2.stdout.decode())
            py, sh = open(os.path.join(d, "py.conf")).read(), open(os.path.join(d, "sh.conf")).read()
            self.assertEqual(py, sh)
            self.assertIn("<notify_time>20</notify_time>", py)
            self.assertIn("<config-profile>ubuntu, ubuntu24</config-profile>", py)
            self.assertNotIn("<client>", py)
        finally:
            shutil.rmtree(d, ignore_errors=True)


class BackupsAreNewRootOnlyFiles(unittest.TestCase):
    """The import's backup of authd.pass / rbac.db and the agent helper's backup of ossec.conf were made with the live
    file's mode (shutil.copy2, cp -p: a set-user-ID bit the service account set came along), and the agent helper wrote
    through a fixed temporary name (ossec.conf.5x.tmp), which a link put there in advance redirected. Now: a new file of
    its own name, mode 0600, never through a link; the converted file keeps its owner and permission bits only."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="b37-backup-")
        self.addCleanup(shutil.rmtree, self.d, True)

    def conf(self, home):
        os.makedirs(os.path.join(home, "etc"), exist_ok=True)
        p = os.path.join(home, "etc", "ossec.conf")
        open(p, "w").write(SAMPLE)
        os.chmod(p, 0o4664)
        return p

    def agentd(self, home, rc):
        os.makedirs(os.path.join(home, "bin"), exist_ok=True)
        a = os.path.join(home, "bin", "wazuh-agentd")
        open(a, "w").write("#!/bin/sh\necho checked\nexit %d\n" % rc)
        os.chmod(a, 0o755)

    def backups(self, home):
        return [os.path.join(home, "etc", n) for n in os.listdir(os.path.join(home, "etc")) if ".4x-backup-" in n]

    def test_the_import_backup_is_root_only_and_never_through_a_link(self):
        I = helpers.load(os.path.join(SRC, "identity_stage.py"), "b37_identity_backup", extra_path=SRC)
        live = os.path.join(self.d, "authd.pass")
        open(live, "w").write("x")
        os.chmod(live, 0o4644)
        elsewhere = os.path.join(self.d, "elsewhere")
        open(elsewhere, "w").write("keep")
        os.symlink(elsewhere, live + ".pre-migration")      # put there in advance
        b = I.root_backup(live, live + ".pre-migration")
        self.assertNotEqual(b, live + ".pre-migration")
        self.assertEqual(open(elsewhere).read(), "keep")
        self.assertEqual((open(b).read(), os.lstat(b).st_mode & 0o7777), ("x", 0o600))
        self.assertEqual(os.lstat(I.root_backup(live, os.path.join(self.d, "authd.pass.new"))).st_mode & 0o7777, 0o600)
        src = open(os.path.join(SRC, "identity_stage.py")).read()
        self.assertNotIn("shutil.copy2(dst, backup)", src)

    def test_the_agent_helper_python(self):
        home = os.path.join(self.d, "py")
        p = self.conf(home)
        elsewhere = os.path.join(self.d, "elsewhere")
        open(elsewhere, "w").write("keep")
        os.symlink(elsewhere, p + ".5x.tmp")
        r = subprocess.run(["python3", os.path.join(SRC, "agent", "agent-conf-5x.py"), "--home", home, "--file", p, "--assume-5x"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(open(elsewhere).read(), "keep")
        self.assertNotIn("<client>", open(p).read())
        self.assertEqual(os.stat(p).st_mode & 0o7777, 0o664)
        [b] = self.backups(home)
        self.assertEqual((open(b).read(), os.stat(b).st_mode & 0o7777), (SAMPLE, 0o600))
        # a failed check puts the old text back, with the file's own permission bits, not the backup's
        home = os.path.join(self.d, "py2")
        p = self.conf(home)
        self.agentd(home, 1)
        r = subprocess.run(["python3", os.path.join(SRC, "agent", "agent-conf-5x.py"), "--home", home, "--file", p, "--assume-5x"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertEqual((open(p).read(), os.stat(p).st_mode & 0o7777), (SAMPLE, 0o664))
        self.assertEqual([n for n in os.listdir(os.path.join(home, "etc")) if ".5x.tmp" in n], [])

    def test_the_agent_helper_shell(self):
        home = os.path.join(self.d, "sh")
        p = self.conf(home)
        self.agentd(home, 1)
        r = subprocess.run(["sh", os.path.join(SRC, "agent", "agent-conf-5x.sh"), "--home", home, "--file", p, "--assume-5x"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertEqual((open(p).read(), os.stat(p).st_mode & 0o777), (SAMPLE, 0o664))   # written into its own inode
        [b] = self.backups(home)
        self.assertEqual((open(b).read(), os.stat(b).st_mode & 0o7777), (SAMPLE, 0o600))


class ADisconnectedAgentsLineIsPlain(_ScreensLab):
    """A disconnected agent's "To do later" line gave the planner's own words ("agent is disconnected: a task waits at most
    task_ttl (3600s) and then expires; re-run when it is back") and no command; the report's line had no sudo."""

    def test_plain_words_and_the_command_at_the_end(self):
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001"]))
        rc, out = self.lab.import_("--upgrade-agents", "--quiet", FAKE_DISCONNECTED="002", FAKE_NEVER="003")
        self.assertEqual(rc, 4, out)     # some agents stay on Wazuh 4.x: a partial upgrade exits 4
        lines = screen_lines(out)
        todo = [l for l in lines if re.match(r"^  \d+\. 002 ", l)]
        self.assertEqual(len(todo), 1, out)
        self.assertRegex(todo[0], r'^  \d+\. 002 \(db-01\): not connected to Wazuh 5\.0 now, still on Wazuh 4\.14 \(report\.md, '
                                  r'"Agent upgrade", item \d+\)$')                                     # J1: short
        rep = open(self.home5("report.md")).read()
        self.assertRegex(rep, r"(?m)002 \(db-01\): not connected to Wazuh 5\.0\.\d+ now, still on Wazuh 4\.x; once it is "
                              r"connected again, run: sudo \S+ import --upgrade-agents$")
        for text in (out, rep):
            self.assertNotIn("task_ttl", text)
            self.assertNotIn("re-run when it is back", text)
        self.assertRegex(rep, r"not active, still on 4\.x: 002: once they are connected, run: sudo \S+ import --upgrade-agents")


if __name__ == "__main__":
    unittest.main()


class TheStepTo414WithYourOwnPackageLocation(unittest.TestCase):
    """Experience Quality: with --packages (a development build or a mirror), an agent below 4.14 failed its 4.14 step
    ("1823: The version of the WPK does not exist"): the request named no repository, so the manager looked for the
    4.14 package in the 5.0.4 location it is set to, and naming the 4.x repository is refused by Wazuh 5.0.4 (1829). The
    step now takes the 4.14 package from that same location when it lists one, and otherwise the agent is left on 4.x
    with what to do in plain words, before any request."""
    REPO = "https://packages-dev.example/nightly/5.0.4/wpk/"

    def preflight(self, repo, listed, version="Wazuh v4.12.0"):
        mf = {"version": "v5.0.4", "nodes": {"node01": {
            "type": "master", "ip": "198.51.100.7", "poll_interval": 900, "task_manager": {},
            "remote": {"legacy": {"enabled": True}, "https": {"bind_addr": "0.0.0.0", "port": 1517, "verification_mode": "none"}},
            "tls": {"available": True, "listener": {"sans": ["new5", "198.51.100.7"], "seconds_until_expiry": 10 ** 9},
                    "ca_bundle": {"chain_valid": True, "matches_active_leaf": True}}}}}
        ka = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        agents = [{"id": "004", "name": "old-412", "version": version, "status": "active", "lastKeepAlive": ka,
                   "os": {"platform": "ubuntu", "arch": "x86_64", "major": "24", "name": "Ubuntu", "version": "24.04"}}]
        facts = {"004": {"dialed": ["198.51.100.7"], "openssl": "3.0", "curl": "8.0"}}
        a = types.SimpleNamespace(target="v5.0.4", poll_interval=None, wpk_repo=repo, step_wpk_repo=None, agents=None, groups=None,
                                  package_type=None, step_version=None, include_stale=False, include_disconnected=False,
                                  allow_cert_mismatch=False, listener_host="h", api="https://localhost:55000", canary_key="platform",
                                  batch_size=50, macos_anchor_placed=False, node_address=None, moved=None)
        asked = []

        def listed_in(r, platform, arch, fam, prefix):
            asked.append(r)
            return listed.get(r)
        with mock.patch.dict(os.environ, {"FLEET_LOCAL_ADDRESSES": "198.51.100.7"}), \
                mock.patch.object(FU_4, "manager_facts", lambda api: mf), mock.patch.object(FU_4, "fleet", lambda api, *x: agents), \
                mock.patch.object(FU_4, "repo_has", lambda *x, **k: (True, "")), mock.patch.object(FU_4, "latest_listed", listed_in), \
                mock.patch.object(FU_4, "probe_listener", lambda *x: (True, "ok", "TLSv1.3")), \
                mock.patch.object(FU_4, "socket", types.SimpleNamespace(getaddrinfo=lambda *x: [], create_connection=None, gethostname=lambda: "new5")):
            return FU_4.preflight(None, a, facts)["plan"]["004"], asked

    def test_the_step_takes_the_414_package_from_your_location(self):
        e, asked = self.preflight(self.REPO, {self.REPO: "v4.14.11"})
        self.assertIsNone(e["skip"])
        self.assertEqual(e["steps"], [{"version": "v4.14.11", "repo": self.REPO}, {"version": "v5.0.4", "repo": self.REPO}])
        self.assertEqual(asked, [self.REPO])

    def test_without_a_414_package_there_it_says_what_to_do(self):
        e, _ = self.preflight(self.REPO, {"packages.wazuh.com/4.x/wpk/": "v4.14.11"})
        self.assertFalse([x for x in e["steps"] if x["version"].startswith("v4.14")], e["steps"])
        self.assertIn("agent is below 4.14: it needs a 4.14 package first, and the manager takes every agent package from your "
                      "package location (%s), which has no 4.14 package for ubuntu/x86_64" % self.REPO, e["skip"])
        self.assertIn('upgrade it to 4.14 by hand first (migration guide, "Upgrading a Wazuh agent manually")', e["skip"])

    def test_with_the_published_packages_the_414_step_is_as_before(self):
        """guard; #1300: the 5.0.4 package comes from the manager's default, packages.wazuh.com/production/5.x/wpk/"""
        e, asked = self.preflight(None, {"packages.wazuh.com/4.x/wpk/": "v4.14.11"})
        self.assertEqual(e["steps"], [{"version": "v4.14.11", "repo": "packages.wazuh.com/4.x/wpk/"},
                                      {"version": "v5.0.4", "repo": "packages.wazuh.com/production/5.x/wpk/"}])

    def test_the_published_location_written_another_way_is_the_default(self):
        """#1300: the 4.14 step still comes from packages.wazuh.com/4.x/wpk/, the manager's default for a 4.x target"""
        repo = "https://Packages.wazuh.com/production/5.x/wpk"
        e, asked = self.preflight(repo, {"packages.wazuh.com/4.x/wpk/": "v4.14.11"})
        self.assertEqual(e["steps"], [{"version": "v4.14.11", "repo": "packages.wazuh.com/4.x/wpk/"}, {"version": "v5.0.4", "repo": repo}])
        self.assertEqual(asked, ["packages.wazuh.com/4.x/wpk/"])

    def test_the_old_5x_location_is_your_own(self):
        """#1300: packages.wazuh.com/5.x/wpk/ is not the default any more: the manager is set to it, so the 4.14 step is
        looked for there too"""
        repo = "packages.wazuh.com/5.x/wpk/"
        e, asked = self.preflight(repo, {"packages.wazuh.com/4.x/wpk/": "v4.14.11"})
        self.assertEqual(asked, [repo])
        self.assertFalse([x for x in e["steps"] if x["version"].startswith("v4.14")], e["steps"])
        self.assertIn("the manager takes every agent package from your package location (%s)" % repo, e["skip"])


from cases import DOCS as _DOCS_B22


class APartialUpgradeIsNotASuccess(_Lab):
    """Experience Quality: --upgrade-agents ended with exit code 0 while an agent stayed on Wazuh 4.x ("skipped=1"): a
    script could not tell a partial upgrade from a full one. A run that upgrades some agents and leaves others on 4.x now
    exits 4 (documented); a full one 0; a failed agent still 1."""

    def setUp(self):
        super().setUp()
        f, _ = self.export()
        self.import_(f)

    def test_one_left_on_4x_exits_4_and_the_to_do_says_why(self):
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.import_("--upgrade-agents", FAKE_NEVER="003", FAKE_NAME_AGENTS="001:mgr2.acme.lab")
        self.assertEqual(rc, 4, out)
        self.assertIn("Agent upgrade finished: 1 of 2 agent(s) upgraded.", out)
        self.assertIn("001 (web-01) uses the name mgr2.acme.lab", out)

    def test_every_agent_upgraded_exits_0(self):
        """guard (003 never connected: nothing to upgrade, not counted)"""
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.import_("--upgrade-agents", FAKE_NEVER="003")
        self.assertEqual(rc, 0, out)
        self.assertIn("Agent upgrade finished: 2 of 2 agent(s) upgraded.", out)

    def test_the_exit_codes_are_documented(self):
        for page in (os.path.join(_DOCS_B22, "ref", "migration", "command-line-options.md"),
                     os.path.join(_DOCS_B22, "guide", "migration", "troubleshooting.md")):
            self.assertIn("`import --upgrade-agents` exits 4 when it upgraded some agents and others stay on Wazuh 4.x",
                          " ".join(open(page).read().split()))
        h = subprocess.run(["bash", os.path.join(SRC, "migrate.sh"), "--help"], stdout=subprocess.PIPE, timeout=60).stdout.decode()
        self.assertIn("4 stopped part-way or some agents stay on Wazuh 4.x", " ".join(h.split()))


class TheNodeAddressOptionIsTheTools(_Lab):
    """Experience Quality: --node-address was in the code (fleet-upgrade.py) but neither in the tool's options nor in the
    guide. wazuh-migrate.sh takes it now (NODE=ADDR, repeatable), passes it to every check of the agent upgrade, and the
    words for a name the master cannot resolve name it."""

    def setUp(self):
        super().setUp()
        f, _ = self.export()
        self.import_(f)

    def test_it_reaches_the_agent_upgrade(self):
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.import_("--upgrade-agents", "--node-address", "node01=wazuh.acme.lab", "--node-address",
                                   "worker-1=wazuh-worker.acme.lab", "--verbose", FAKE_NEVER="003")
        self.assertEqual(rc, 0, out)
        self.assertIn("node addresses: node01=wazuh.acme.lab worker-1=wazuh-worker.acme.lab", out)

    def test_a_value_without_node_is_refused(self):
        rc, out = self.lab.import_("--upgrade-agents", "--node-address", "wazuh.acme.lab")
        self.assertEqual(rc, 2, out)
        self.assertIn("--node-address needs NODE=ADDR", out)

    def test_it_is_documented_and_named_where_it_helps(self):
        h = subprocess.run(["bash", os.path.join(SRC, "migrate.sh"), "--help"], stdout=subprocess.PIPE, timeout=60).stdout.decode()
        self.assertIn("--node-address NODE=ADDR", h)
        page = " ".join(open(os.path.join(_DOCS_B22, "ref", "migration", "command-line-options.md")).read().split())
        self.assertIn("| `--node-address NODE=ADDR` | import `--upgrade-agents` |", page)
        self.assertIn("--node-address NODE=", FU_4.UNRESOLVED_WORDS)


class AnAgentWhoseAddressTheCertificateCarriesIsNotToldToMove(_Upgrade):
    """A load balancer that forwarded 1514 and 1515 but not 1517: the installer stopped (error 2) and the tool gave the
    certificate as the likely cause, and pointing the agent at the manager's IP address (off its load balancer) as the fix,
    although its own check had found the address the agent dials in the certificate. Then the words name port 1517 and
    what is in between; the live line names both causes. The guide says what a load balancer must forward."""

    def test_the_last_line_names_port_1517(self):
        self.connect("001", "002")
        rc, scr = self.upgrade(FAKE_UPGRADE_FAIL="002", FAKE_FAIL_DIALED="wazuh-lb.lab")
        self.assertIn('\n  1. 002 (db-01): not upgraded, still on Wazuh 4.14 (report.md, "Agent upgrade", item 1)\n', scr)  # J1: short
        rc, out = self.upgrade_long(FAKE_UPGRADE_FAIL="002", FAKE_FAIL_DIALED="wazuh-lb.lab")     # the whole line
        line = next(l for l in out.splitlines() if "  1. 002 (db-01)" in l)        # the long output stamps each line
        self.assertIn("not upgraded, still on Wazuh 4.x: its installer stopped; the address it uses for the manager "
                      "(wazuh-lb.lab) is in the Wazuh 5.0.4 certificate, so most often it cannot reach the manager on port "
                      "1517 (a load balancer, proxy or firewall in front of the managers must forward 1517 as well as 1514 "
                      "and 1515)", line)
        self.assertRegex(line, r"Next: fix what that log says, then run: sudo \S+ import --upgrade-agents$")
        self.assertNotIn("IP address", line)
        self.assertNotIn("--agents-moved", line)

    def test_without_the_address_the_words_stay_as_they_were(self):
        self.connect("001", "002")
        rc, out = self.upgrade_long(FAKE_UPGRADE_FAIL="002")
        self.assertIn("For the certificate: point it at the manager's IP address", out)

    def test_the_live_line_and_the_guide_name_1517(self):
        w = CON.failed_words("failed", "the agent reported upgrade result error 2: Upgrade failed; still on v4.14.11")
        self.assertIn("or it cannot reach the manager on port 1517", w)
        # the same reason as the agent's own line and its To do line
        self.assertIn("most often the address it uses for the manager is not in the Wazuh 5.0.4 certificate, or it cannot reach", w)
        self.assertIn("A load balancer, proxy or firewall in front of the Wazuh manager 5.0.4 nodes must forward `1514`, "
                      "`1515` and `1517` to them", guide("before-you-start"))
        self.assertIn("forwards `1514`, `1515` and `1517`", guide("clusterized"))
        # same hosts: the 4.x host firewall stays, with the 4.x ports only
        self.assertIn("Open `1517/tcp` on every Wazuh manager node**, once the import is done", guide("clusterized"))


class NoFalsePackagesNotFound(_Upgrade):
    """A run given --packages, whose location answered, upgraded no agent for other reasons (an agent below 4.14 whose
    location has no 4.14 package): it said "The agent packages for this Wazuh 5.0.4 were not found", because a To-do
    reason names "every agent package". Only the download's own failure says that now."""

    def test_a_reason_naming_agent_packages_is_not_a_download_failure(self):
        self.connect("001", "002")
        rc, scr = self.upgrade("--packages", "http://mirror/wpk/", FAKE_BELOW_414="001 002", FAKE_NEVER="003")
        self.assertIn("No agent was upgraded", scr)
        self.assertIn("agent is below 4.14", open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read())
        self.assertNotIn("were not found", scr)


class ALargeFleetEndsWithItsVerdicts(_ScreensLab):
    """With about 5,000 agents the last step of --upgrade-agents (the post-upgrade group files) stopped with "Argument list
    too long": the agents' versions went to settings_stage.py as one argument, more than Linux lets one argument hold
    (128 KiB). Every rerun stopped the same, and the screen never showed each agent's result or the To do list. They go
    through a file now."""

    def setUp(self):
        super().setUp()
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))

    def big(self):
        env = dict(FAKE_GROUP_VERSIONS_AGENTS="6000")
        n = len(subprocess.run([sys.executable, "-c", "import json; print(json.dumps({'default': {'%06d' % (10000 + i): "
                                "'never_connected' for i in range(6000)}}))"], stdout=subprocess.PIPE).stdout)
        self.assertGreater(n, 128 * 1024)          # the fake fleet's versions are more than one argument may hold
        return env

    def test_the_last_step_finishes_and_the_short_screen_ends_with_the_to_do(self):
        rc, out = self.lab.import_("--upgrade-agents", "--quiet", FAKE_NEVER="003", FAKE_NAME_AGENTS="001:mgr2.acme.lab", **self.big())
        self.assertEqual(rc, 4, out)     # some agents stay on Wazuh 4.x: a partial upgrade exits 4
        for x in ("Argument list too long", "Stopped: something went wrong", "group files for the groups"):
            self.assertNotIn(x, out)
        lines = screen_lines(out)
        i = next(k for k, l in enumerate(lines) if l.startswith("Agent upgrade finished:"))
        self.assertEqual(lines[i], "Agent upgrade finished: 1 of 2 agent(s) upgraded.")
        self.assertEqual(lines[i + 1], "To do later:")
        self.assertEqual(lines[i + 2], '  1. 001 (web-01) uses the name mgr2.acme.lab (report.md, "Agent upgrade", item 1)')   # J1
        self.assertNotIn("STEP STOPPED", open(os.path.join(self.home5(), "results", "agents.groups_post.log")).read())
        # the pass removed default's Wazuh 4.x-only files although 6,000 agents that never connected are in it: said once
        said = [l for l in lines if "The Wazuh 4.14-only files of the group default were removed" in l]
        self.assertEqual(len(said), 1, out)
        self.assertIn("(default: 6,000 agents that never connected,", open(self.home5("report.md")).read())   # J1: the whole line

    def test_the_long_output_has_each_agents_verdict(self):
        rc, out = self.lab.import_("--upgrade-agents", FAKE_UPGRADE_FAIL="002", FAKE_NEVER="003", **self.big())
        self.assertEqual(rc, 1, out)
        self.assertNotIn("Argument list too long", out)
        self.assertNotIn("Stopped: something went wrong", out)
        self.assertIn("001 (web-01): upgraded to Wazuh 5.0.4", out)
        self.assertIn("002 (db-01): not upgraded, still on Wazuh 4.x: its installer stopped;", out)
        self.assertIn("1 never connected: nothing to upgrade; the list is in report.md", out)
        self.assertIn("003 (never-01): never connected, so there is nothing to upgrade", open(self.home5("report.md")).read())
        self.assertIn("Agent upgrade finished: 1 of 2 agent(s) upgraded, 1 failed", out)
        log = open(os.path.join(self.home5(), "results", "agents.groups_post.log")).read()
        self.assertNotIn("STEP STOPPED", log)


class AnEmptyInventoryIsNotAMissingPackage(unittest.TestCase):
    """The preflight warned "no openssl package in the 4.x inventory ... verifying nothing" and "no curl package" for an
    Amazon Linux 2023 agent with openssl and curl-minimal: the 4.x package inventory of the node it reported to was empty,
    and an empty inventory was read as "not installed"; curl-minimal was not looked for. An empty inventory is "not
    known" now (no warning), and curl-minimal counts as curl. The fleet facts are read from a fake 4.x Server API."""

    INVENTORY = {"001": [],                                                         # Amazon Linux 2023, inventory empty
                 "002": [{"name": "openssl", "version": "3.5.5"}, {"name": "curl-minimal", "version": "8.11.1"}],
                 "003": [{"name": "openssl", "version": "3.0.13"}, {"name": "bash", "version": "5.2"}]}   # no curl at all

    def facts(self):
        import http.server
        import threading
        import urllib.parse as up
        agents = [{"id": i, "name": "ag%s" % i, "version": "Wazuh v4.14.5", "status": "active",
                   "os": {"platform": "amzn" if i != "003" else "ubuntu"}} for i in ("001", "002", "003")]
        agents.append({"id": "004", "name": "never-04", "status": "never_connected"})
        inv = self.INVENTORY
        calls = []

        class H(http.server.BaseHTTPRequestHandler):
            def answer(self):
                u = up.urlparse(self.path)
                q = dict(up.parse_qsl(u.query))
                calls.append(self.path)
                if u.path.endswith("/authenticate"):
                    d = {"data": {"token": "t"}}
                elif u.path == "/agents":
                    d = {"data": {"affected_items": agents, "total_affected_items": len(agents)}}
                elif u.path.startswith("/syscollector/"):
                    pk = inv.get(u.path.split("/")[2], [])
                    rows = [p for p in pk if p["name"] == q["name"]] if "name" in q else pk[:int(q.get("limit", 500))]
                    d = {"data": {"affected_items": rows, "total_affected_items": len(rows) if "name" in q else len(pk)}}
                else:
                    d = {"data": {}}
                b = json.dumps(d).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
            do_GET = do_POST = answer

            def log_message(self, *a):
                pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        t = tempfile.mkdtemp(prefix="b32-facts-")
        self.addCleanup(shutil.rmtree, t, True)
        out = os.path.join(t, "facts.json")
        p = subprocess.run([sys.executable, os.path.join(SRC, "fleet-facts-4x.py"), "--api", "http://127.0.0.1:%d" % srv.server_port,
                            "--out", out], env=dict(os.environ, WAZUH_API_PASSWORD="x"), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(p.returncode, 0, p.stdout.decode())
        self.calls = calls
        return json.load(open(out))["agents"]

    def warnings(self, facts, aid):
        mf = {"version": "v5.0.4", "nodes": {"node01": {
            "type": "master", "ip": "198.51.100.7", "poll_interval": 900, "task_manager": {},
            "remote": {"legacy": {"enabled": True}, "https": {"bind_addr": "0.0.0.0", "port": 1517, "verification_mode": "none"}},
            "tls": {"available": True, "listener": {"sans": ["new5", "198.51.100.7"], "seconds_until_expiry": 10 ** 9},
                    "ca_bundle": {"chain_valid": True, "matches_active_leaf": True}}}}}
        ka = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        agents = [{"id": aid, "name": "ag" + aid, "version": "Wazuh v4.14.5", "status": "active", "lastKeepAlive": ka,
                   "os": {"platform": "amzn" if aid != "003" else "ubuntu", "arch": "x86_64", "major": "2023", "name": "Amazon Linux",
                          "version": "2023"}}]
        fx = dict(facts[aid], dialed=["198.51.100.7"])
        a = types.SimpleNamespace(target="v5.0.4", poll_interval=None, wpk_repo="repo", step_wpk_repo=None, agents=None, groups=None,
                                  package_type=None, step_version=None, include_stale=False, include_disconnected=False,
                                  allow_cert_mismatch=False, listener_host="h", api="https://localhost:55000", canary_key="platform",
                                  batch_size=50, macos_anchor_placed=False, node_address=None, moved=None)
        with mock.patch.dict(os.environ, {"FLEET_LOCAL_ADDRESSES": "198.51.100.7"}), \
                mock.patch.object(FU_4, "manager_facts", lambda api: mf), mock.patch.object(FU_4, "fleet", lambda api, *x: agents), \
                mock.patch.object(FU_4, "repo_has", lambda *x, **k: (True, "")), mock.patch.object(FU_4, "probe_listener", lambda *x: (True, "ok", "TLSv1.3")), \
                mock.patch.object(FU_4, "socket", types.SimpleNamespace(getaddrinfo=lambda *x: [], create_connection=None, gethostname=lambda: "new5")):
            e = FU_4.preflight(None, a, {aid: fx})["plan"][aid]
        return " ".join(e["warn"]), e

    def test_an_empty_inventory_gives_no_package_warning(self):
        f = self.facts()
        self.assertEqual((f["001"]["openssl"], f["001"]["curl"]), ("unknown", "unknown"))
        w, e = self.warnings(f, "001")
        self.assertNotIn("no openssl package", w)
        self.assertNotIn("no curl package", w)
        self.assertFalse(e.get("no_openssl"))

    def test_curl_minimal_counts_as_curl(self):
        f = self.facts()
        self.assertEqual((f["002"]["openssl"], f["002"]["curl"]), ("3.5.5", "8.11.1"))
        w, _ = self.warnings(f, "002")
        self.assertNotIn("no curl package", w)
        self.assertNotIn("no openssl package", w)

    def test_a_package_missing_from_a_full_inventory_still_warns(self):      # guard
        f = self.facts()
        self.assertEqual((f["003"]["openssl"], f["003"]["curl"]), ("3.0.13", None))
        w, _ = self.warnings(f, "003")
        self.assertIn("no curl package in the 4.x inventory", w)
        self.assertNotIn("no openssl package", w)

    def test_a_never_connected_agent_costs_no_package_call(self):
        f = self.facts()
        self.assertEqual((f["004"]["openssl"], f["004"]["curl"]), ("unknown", "unknown"))
        self.assertFalse([c for c in self.calls if c.startswith("/syscollector/004/")], self.calls)


class TheFactsLogInAgainWhenTheTokenExpires(unittest.TestCase):
    """The facts capture logged in once: after the 4.x token expired (900 s by default) every call answered 401 and the
    remaining agents were written with no address and no configuration, while the run said it read them all. A 401 now
    logs in again and repeats the call; the connected agents whose live configuration was still not read are counted."""

    def facts(self, expire_after, logins_ok=99, unread=()):
        import http.server
        import threading
        import urllib.parse as up
        agents = [{"id": "%03d" % k, "name": "ag%03d" % k, "version": "Wazuh v4.14.5", "status": "active", "os": {"platform": "ubuntu"}}
                  for k in range(1, 7)]
        st = {"token": None, "n": 0, "logins": 0}

        class H(http.server.BaseHTTPRequestHandler):
            def answer(self):
                u = up.urlparse(self.path)
                code = 200
                if u.path.endswith("/authenticate"):
                    st["logins"] += 1
                    if st["logins"] > logins_ok:
                        code, d = 401, {"title": "Unauthorized", "detail": "Invalid credentials"}
                    else:
                        st["token"], st["n"] = "t%d" % st["logins"], 0
                        d = {"data": {"token": st["token"]}}
                elif self.headers.get("Authorization") != "Bearer %s" % st["token"] or st["n"] >= expire_after:
                    code, d = 401, {"title": "Unauthorized", "detail": "Invalid token"}     # the token expired
                else:
                    st["n"] += 1
                    aid = u.path.split("/")[2] if u.path.startswith("/agents/") else ""
                    if u.path == "/agents":
                        d = {"data": {"affected_items": agents, "total_affected_items": len(agents)}}
                    elif u.path.endswith("/config/agent/client"):
                        d = {"data": {"client": {"server": [] if aid in unread else [{"address": "10.0.0.%d" % int(aid), "protocol": "tcp"}]}}}
                    elif u.path.startswith("/syscollector/"):
                        d = {"data": {"affected_items": [{"name": "openssl", "version": "3.0"}], "total_affected_items": 1}}
                    else:
                        d = {"data": {}}
                b = json.dumps(d).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
            do_GET = do_POST = answer

            def log_message(self, *a):
                pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        t = tempfile.mkdtemp(prefix="b49-facts-")
        self.addCleanup(shutil.rmtree, t, True)
        out = os.path.join(t, "facts.json")
        p = subprocess.run([sys.executable, os.path.join(SRC, "fleet-facts-4x.py"), "--api", "http://127.0.0.1:%d" % srv.server_port,
                            "--out", out], env=dict(os.environ, WAZUH_API_PASSWORD="x", PYTHONDONTWRITEBYTECODE="1"),
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return p.returncode, p.stdout.decode(), (json.load(open(out)) if os.path.exists(out) else None), st

    def test_every_agent_keeps_its_address_after_the_token_expires(self):
        rc, out, facts, st = self.facts(expire_after=10)
        self.assertEqual(rc, 0, out)
        self.assertEqual({i: f["dialed"] for i, f in facts["agents"].items()},
                         {"%03d" % k: ["10.0.0.%d" % k] for k in range(1, 7)}, out)
        self.assertGreater(st["logins"], 2)
        self.assertIn("logged in again", out)
        self.assertNotIn("CLIENT NOT READ", out)

    def test_a_login_again_that_fails_stops_as_before(self):
        rc, out, facts, st = self.facts(expire_after=10, logins_ok=1)
        self.assertNotEqual(rc, 0, out)
        self.assertIn("authentication failed", out)
        self.assertIsNone(facts)

    def test_the_agents_whose_configuration_was_not_read_are_counted(self):
        rc, out, facts, st = self.facts(expire_after=1000, unread=("002", "005"))
        self.assertEqual(rc, 0, out)
        self.assertIn("CLIENT NOT READ 2: 002, 005", out)
        self.assertEqual(facts["capture"]["client_not_read"], ["002", "005"])


class TheExportWarnsOfAgentsWithNoAddress(_Lab):
    def test_the_count_is_on_the_export_screen(self):
        self.lab.set_world(lambda w: w["v4"].__setitem__("client_unread", ["002"]))
        f, out = self.export()
        # the long screen's note and the short screen's warning (the console shows "screen: " lines on the short one)
        self.assertRegex(out, r"\nWARN Wazuh 4\.x did not give the live configuration of 1 connected agent\(s\), so the manager address "
                              r"they use is not known and \S+ import --upgrade-agents cannot check it against the Wazuh 5\.0\.\d+ certificate "
                              r"for them \(their IDs: \S+/logs/fleet-facts\.log\)\n")
        self.assertRegex(out, r"\nscreen: Warning: Wazuh 4\.x did not give the live configuration of 1 connected agent\(s\)")


class NeverConnectedAgentsAreOneLine(_ScreensLab):
    """QA inserted 6,000 agents that never connected beside one 4.x agent: --upgrade-agents printed 54,107 lines, each
    such agent 9 times (preflight table twice, "[id] skipped", three lines of detail, trust audit, gate verdict, closing
    list), and the upgraded agent's lines were lost among them; the gate counted them "left on 4.x". One line per place
    says how many now; the full list stays in the run's log and report.md; every other agent keeps its own line."""
    N = 6000

    def setUp(self):
        super().setUp()
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001"]))

    def test_the_screen_stays_short_and_shows_the_upgraded_agent(self):
        rc, out = self.lab.import_("--upgrade-agents", FAKE_NEVER_MANY=str(self.N))
        lines = screen_lines(out)
        self.assertLess(len(lines), 200, "\n".join(lines[:50]))
        self.assertIn("001 (web-01): upgraded to Wazuh 5.0.4", out)
        self.assertIn("%d never connected: nothing to upgrade; the list is in report.md" % self.N, out)
        self.assertNotIn("020000", out)
        self.assertNotIn("never-025999", out)
        fin = re.search(r"Agent upgrade finished: \d+ of (\d+) agent", out)
        self.assertTrue(fin and int(fin.group(1)) < 10, out[-1500:])

    def test_the_gate_counts_them_apart_and_the_list_stays_in_the_log_and_the_report(self):
        rc, out = self.lab.import_("--upgrade-agents", FAKE_NEVER_MANY=str(self.N))
        gate = open(self.home5("results", "agents.gate.log")).read()
        m = re.search(r"^gate: (\d+) agent\(s\): (\d+) upgraded with trust proven, (\d+) left on 4\.x, (\d+) never connected, ", gate, re.M)
        self.assertTrue(m, gate[-2000:])
        self.assertEqual(int(m.group(4)), self.N)
        self.assertLess(int(m.group(3)), 10)
        rep = open(self.home5("report.md")).read()
        for i in ("020000", "025999"):
            self.assertIn("- %s (never-%s): never connected, so there is nothing to upgrade" % (i, i), rep)
        logs = sorted(os.listdir(self.home5("logs")))
        log = open(self.home5("logs", logs[-1])).read()
        self.assertIn("agent 025999 never-025999 never connected, so there is nothing to upgrade", log)
        self.assertIn("[025999] skipped: no version on record", log)


class NeverConnectedLinesInTheUpgradeTool(unittest.TestCase):
    """The upgrade tool itself: with --never-log, the agents that never connected get one line in the preflight table,
    the skipped events, the report's detail and the trust audit, and their own lines go to that file; without it, each
    keeps its lines (as the tool run by hand)."""
    N = 3000

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="never-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.log = os.path.join(self.d, "never.log")

    def plan(self):
        why = "no version on record (the agent never reported to this manager); nothing to upgrade from"
        p = {"manager": {"hostname": "m", "version": "v5.0.4", "nodes": {}}, "target": "v5.0.4", "repo5": "r5", "repo4": "r4",
             "dialed": {}, "problems": [], "warnings": [], "notes": [], "poll_interval": 900, "task_ttl": 3600, "sans": {},
             "plan": {"001": {"name": "web-01", "platform": "ubuntu", "arch": "x86_64", "status": "active", "version": "v4.14.11",
                              "steps": [{"version": "v5.0.4", "repo": "r5"}], "wave": 0, "skip": None, "warn": [], "os": {},
                              "dialed": []}}}
        for k in range(self.N):
            i = "%06d" % (20000 + k)
            p["plan"][i] = {"name": "never-" + i, "platform": "?", "arch": "?", "status": "never_connected", "version": None,
                            "steps": [], "skip": why, "warn": [], "os": {}, "dialed": []}
        return p

    def run_(self, fn, never_log):
        buf = io.StringIO()
        with mock.patch.object(FU, "NEVER_LOG", never_log, create=True), contextlib.redirect_stdout(buf):
            fn()
        return buf.getvalue().splitlines()

    def test_the_preflight_table_and_the_skipped_events(self):
        p = self.plan()
        out = self.run_(lambda: FU.print_preflight(p), self.log)
        self.assertLess(len(out), 40, out[:40])
        self.assertTrue(any(l.startswith("  001 web-01") for l in out))
        self.assertIn("  %d never connected: nothing to upgrade; the list is in report.md" % self.N, out)
        self.assertNotIn("020000", "\n".join(out))
        st = {"agents": {}, "events": []}
        out = self.run_(lambda: FU.merge_plan(st, p), self.log)
        self.assertEqual(len(out), 1, out[:5])
        self.assertIn("%d never connected: nothing to upgrade; the list is in report.md" % self.N, out[0])
        self.assertEqual(st["agents"]["022999"]["state"], "skipped")
        self.assertEqual(len([e for e in st["events"] if e["event"] == "skipped"]), self.N)    # the state keeps them
        kept = open(self.log).read()
        self.assertIn("  022999 never-022999", kept)
        self.assertIn("[022999] skipped: no version on record", kept)

    def test_the_report_detail_and_the_trust_audit(self):
        st = {"agents": {}, "events": []}
        with mock.patch.object(FU, "NEVER_LOG", self.log, create=True), contextlib.redirect_stdout(io.StringIO()):
            FU.merge_plan(st, self.plan())
        st["agents"]["001"].update(state="upgraded")
        out = self.run_(lambda: FU.report(st, types.SimpleNamespace(report=None)), self.log)
        self.assertLess(len(out), 20, out[:20])
        self.assertTrue(any(l.startswith("001 web-01") for l in out))
        self.assertIn("%d never connected: nothing to upgrade; the list is in report.md" % self.N, out)
        fleet = [{"id": "001", "name": "web-01", "version": "Wazuh v5.0.4", "status": "active"}] + [
            {"id": "%06d" % (20000 + k), "name": "never-%06d" % (20000 + k), "version": None, "status": "never_connected"}
            for k in range(self.N)]

        class Idx:
            def tls_modes(self):
                return {"001": {"mode": "full", "ca": "ca.pem", "dials": ["192.0.2.51"]}}
        with mock.patch.object(FU, "INDEXER", Idx()), mock.patch.object(FU, "fleet", lambda api: fleet), \
                mock.patch.object(FU, "manager_facts", lambda api: {"nodes": {"node01": {"tls": {"listener": {"sans": ["192.0.2.51"]}}}}}):
            out = self.run_(lambda: FU.trust_audit(None), self.log)
        self.assertEqual(len(out), 3, out[:5])
        self.assertTrue(out[0].startswith("001 web-01") and "verification_mode=full" in out[0], out[0])
        self.assertIn("%d never connected: nothing to upgrade; the list is in report.md" % self.N, out)
        kept = open(self.log).read()
        self.assertIn("022999 never-022999", kept)

    def test_without_the_file_each_agent_keeps_its_lines(self):
        """guard: the tool run by hand"""
        out = self.run_(lambda: FU.print_preflight(self.plan()), None)
        self.assertGreater(len(out), self.N)


class TheAgentsAddressesAreCheckedWhereTheyEnter(unittest.TestCase):
    """A manager address from the export file's facts, or one an agent reports for itself (its indexed configuration,
    its <client> answer), went unchecked into the "To do later" line, where the tool turned part of it into a command
    (`... --agents-moved 001;<commands> #`), and into name lookups and the trust audit. One check where each source
    enters: an IP address or a host name, else left out, the agent named and not the value."""
    BAD = "mgr4 and run again with --agents-moved 001;id #"
    BREAK = "192.0.2.9\n001 web-01                 Wazuh v5.0.4 active        verification_mode=full, CA /x, dials 192.0.2.10"

    def fu(self):
        return helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "b37_fleet_upgrade_addr", extra_path=SRC)

    def test_unit_the_one_address_check(self):
        F = self.fu()
        for good in ("192.0.2.10", "2001:db8::1", "[2001:db8::1]", "mgr-4_a.example.lab", "manager", "a" * 253):
            self.assertTrue(F.valid_address(good), good)
        for bad in (self.BAD, self.BREAK, "a" * 254, "", "-x", "[192.0.2.10]", "[mgr4]", "mgr4;id", "mgr 4", "mgr4\t", None, 7, ["x"]):
            self.assertFalse(F.valid_address(bad), repr(bad))
        # "$" also matches just before a final newline: the whole value is checked, nothing may follow it
        for bad in ("mgr4\n", "192.0.2.10\n", "2001:db8::1\n", "[2001:db8::1]\n", "mgr-4_a.example.lab\n", "\n", "mgr4\n\n"):
            self.assertFalse(F.valid_address(bad), repr(bad))

    def test_the_carried_facts_are_checked_at_load(self):
        F = self.fu()
        facts = {"001": {"name": "web-01", "dialed": [self.BAD, "192.0.2.10"]}, "002": {"name": "db-01", "dialed": [self.BREAK]},
                 "003": {"name": "ok-01", "dialed": ["[2001:db8::1]", "mgr_4.example"]}, "004;id #": {"dialed": ["192.0.2.4"]}}
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            out = F.checked_facts(json.loads(json.dumps(facts)))
        self.assertEqual(out["001"]["dialed"], ["192.0.2.10"])
        self.assertEqual(out["002"]["dialed"], [])                 # no address on record
        self.assertEqual(out["003"]["dialed"], ["[2001:db8::1]", "mgr_4.example"])
        self.assertEqual(sorted(out), ["001", "002", "003"])
        said = buf.getvalue()
        self.assertIn("agent 001: a manager address in the export file's facts is neither an IP address nor a host name: it is left out", said)
        self.assertIn("agent 002: ", said)
        self.assertIn("1 agent entry of the export file's facts has no agent ID: left out", said)
        self.assertNotIn("id #", said)
        self.assertNotIn("mgr4", said)
        self.assertEqual(len(said.splitlines()), 3, said)
        src = open(os.path.join(SRC, "fleet-upgrade.py")).read()
        self.assertIn("facts = checked_facts(doc.get(\"agents\", {}))", src)

    def test_an_agents_own_report_is_checked(self):
        F = self.fu()
        hits = [{"_source": {"wazuh": {"agent": {"id": "001", "configuration": {"content": {"agent": {"agent": {
                    "ssl": {"verification_mode": "full", "certificate_authorities": ["/etc/x and run again with --agents-moved 001;id #"]},
                    "manager": [{"address": "192.0.2.10"}]}}}}}}, "state": {"modified_at": "2026-12-04T00:00:00Z"}}},
                {"_source": {"wazuh": {"agent": {"id": "002", "configuration": {"content": {"agent": {"agent": {
                    "ssl": {"verification_mode": "none and run again with --agents-moved 002;id #"},
                    "manager": [{"address": self.BREAK}, {"address": self.BAD}]}}}}}}}},
                {"_source": {"wazuh": {"agent": {"id": "003", "configuration": {"content": {"agent": {"agent": {
                    "ssl": {"verification_mode": "certificate"}, "manager": {"address": "[2001:db8::1]"}}}}}}}}}]

        class Answer(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        idx = F.Indexer("https://192.0.2.1:9200", "admin", "x", insecure=True)
        buf = io.StringIO()
        with mock.patch.object(F.urllib.request, "urlopen", lambda *a, **k: Answer(json.dumps({"hits": {"hits": hits}}).encode())), \
                contextlib.redirect_stdout(buf):
            m = idx.tls_modes()
        self.assertEqual((m["001"]["mode"], m["001"]["ca"], m["001"]["dials"]), ("full", True, ["192.0.2.10"]))
        self.assertEqual((m["002"]["mode"], m["002"]["ca"], m["002"]["dials"]), ("unknown", False, []))
        self.assertEqual((m["003"]["mode"], m["003"]["dials"]), ("certificate", ["[2001:db8::1]"]))
        self.assertEqual(buf.getvalue(), "agent 002: a manager address in its own report (wazuh-agent-config) is neither an IP "
                                         "address nor a host name: it is left out\n")
        # the trust audit: one line per agent, nothing of what they reported but the checked addresses
        agents = [{"id": i, "name": n, "version": "Wazuh v5.0.4", "status": "active"} for i, n in (("001", "web-01"), ("002", "db-01"))]
        nodes = {"node01": {"ip": "192.0.2.10", "tls": {"listener": {"sans": ["192.0.2.10"]}}}}
        audit = io.StringIO()
        with mock.patch.object(F, "INDEXER", types.SimpleNamespace(tls_modes=lambda: m)), \
                mock.patch.object(F, "manager_facts", lambda api: {"nodes": nodes}), mock.patch.object(F, "fleet", lambda api, *x: agents), \
                contextlib.redirect_stdout(audit):
            F.trust_audit(None)
        a = audit.getvalue()
        self.assertEqual([l[:4] for l in a.splitlines() if re.match(r"^\d{3,} ", l)], ["001 ", "002 "], a)
        self.assertIn("verification_mode=full, CA set, dials 192.0.2.10", a)
        self.assertIn("verification_mode=unknown, CA none, dials ?  <-- a manager address it reports is neither an IP address nor "
                      "a host name (left out)  <-- reports no verification_mode Wazuh 5.0.4 documents", a)
        for t in ("--agents-moved", "id #", "/etc/x"):
            self.assertNotIn(t, a)

    def test_the_address_an_agent_answers_is_checked(self):
        F = self.fu()
        api = types.SimpleNamespace(call=lambda *a, **k: (200, {"data": {"affected_items": [{"client": {"server": [
            {"address": self.BAD}, {"address": "mgr5.example"}]}}]}}))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(F.dials_now(api, "004"), ["mgr5.example"])
        self.assertIn("agent 004: a manager address in its own answer", buf.getvalue())
        self.assertNotIn("id #", buf.getvalue())

    def test_the_to_do_line_takes_no_command_from_the_text(self):
        """As the security review ran it: a reason built from an address that got in, through the gate and the report"""
        R = helpers.load(os.path.join(SRC, "report.py"), "b37_report_addr", extra_path=SRC)
        F = self.fu()
        t = R.todo_agent("001", "web-01", F.NAME_WORDS % ("192.0.2.10", "001", self.BAD) + "; it stays on 4.x until then", "./wazuh-migrate.sh")
        self.assertNotIn(";id", t)
        self.assertEqual(re.findall(r"--agents-moved (\S+)", t), ["001"] * t.count("--agents-moved"))
        # an agent on a valid name the certificate lacks still gets both ways
        t = R.todo_agent("003", "w-01", F.NAME_WORDS % ("192.0.2.10", "003", "mgr_2.acme.lab") + "; it stays on 4.x until then", "./wazuh-migrate.sh")
        self.assertIn("change its manager address to 192.0.2.10, then run: sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 003; "
                      "or, with nothing to change on the agent, add mgr_2.acme.lab to the Wazuh 5.0.4 certificate", t)

    def test_the_import_keeps_the_facts_checked(self):
        sh = helpers.Shell(os.path.join(SRC, "migrate.sh"), stop_marker="###### main\n")
        self.addCleanup(sh.close)
        lib = open(sh.lib).read()
        open(sh.lib, "w").write("set -- __step\n" + lib)
        new = sh.write("preflight/fleet-facts.json", {"agents": {"001": {"name": "web-01", "dialed": [self.BAD]},
                                                                "002": {"name": "db-01", "dialed": ["192.0.2.20"]}}})
        kept = os.path.join(sh.tmp, "kept.json")
        rc, out = sh.run('facts_keep "%s" "%s"' % (new, kept))
        self.assertEqual(rc, 0, out)
        k = json.load(open(kept))["agents"]
        self.assertEqual((k["001"]["dialed"], k["002"]["dialed"]), ([], ["192.0.2.20"]))
        self.assertIn("agent 001: a manager address in the export file's facts is neither an IP address nor a host name", out)
        self.assertNotIn("id #", out)

    def test_the_gate_is_not_confirmed_by_text_an_agent_put_in(self):
        """The gate took "upgraded with trust proven" from the words "verification_mode=full" anywhere in the audit line,
        so an agent name or an unknown mode holding them passed. Now only the audit's own verdict field counts."""
        import subprocess
        lines = {"001": "001 verification_mode=full     Wazuh v5.0.4 active        NO configuration report in wazuh-agent-config: unknown",
                 "002": "002 web-02                     Wazuh v5.0.4 active        verification_mode=full_or_anything, CA set, dials 192.0.2.10",
                 "003": "003 web-03                     Wazuh v5.0.4 active        verification_mode=full, CA set, dials 192.0.2.10  "
                        "<-- a manager address it reports is neither an IP address nor a host name (left out)",
                 "004": "004 web-04                     Wazuh v5.0.4 active        verification_mode=full, CA set, dials 192.0.2.10"}
        st = {"agents": {i: {"name": "web-%s" % i, "state": "upgraded"} for i in lines}}
        d = tempfile.mkdtemp(prefix="b37-gate-")
        self.addCleanup(shutil.rmtree, d, True)
        src = open(os.path.join(SRC, "migrate.sh")).read()
        py = re.search(r"ag_gate\(\) \{.*?<<'EOF'\n(.*?)\nEOF\n", src, re.S).group(1)
        for n, c in (("st", json.dumps(st)), ("trust", "".join(l + "\n" for l in lines.values())), ("facts", "{}"), ("pre", ""), ("nv", "")):
            open(os.path.join(d, n), "w").write(c)
        r = subprocess.run([sys.executable, "-I", "-", *(os.path.join(d, n) for n in ("st", "trust", "facts")), "./wazuh-migrate.sh",
                            os.path.join(d, "pre"), os.path.join(d, "nv"), SRC], input=py, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("1 upgraded with trust proven", r.stdout)
        self.assertIn("failed or unproven ['001', '002', '003']", r.stdout)


class TheChecksOfOutsideValuesTakeTheWholeValue(unittest.TestCase):
    """Security review: a value from outside the tool (the export file's facts, an agent's report, a node name, a user, an
    ID, a path, a version) was checked with re.match and a pattern ending in "$", which also matches just before a final
    newline, so "mgr4\\n" passed as a host name. Every such check takes the whole value (fullmatch)."""

    def mod(self, f, name):
        return helpers.load(os.path.join(SRC, f), name, extra_path=SRC)

    def test_addresses(self):
        FF = self.mod("fleet-facts-4x.py", "b40_fleet_facts")
        R = self.mod("report.py", "b40_report")
        C = self.mod(os.path.join("converter", "c4_ext.py"), "b40_c4_ext")
        for good in ("mgr4", "192.0.2.10", "manager.example.lab"):
            self.assertTrue(FF.usable_address(good), good)
            self.assertTrue(R.is_plain_address(good), good)
            self.assertTrue(C.is_address(good), good)
        for bad in ("mgr4\n", "192.0.2.10\n", "manager.example.lab\n", "mgr4\n\n"):
            self.assertFalse(FF.usable_address(bad), repr(bad))
            self.assertFalse(R.is_plain_address(bad), repr(bad))
            self.assertFalse(C.is_address(bad), repr(bad))
        self.assertTrue(C.is_placeholder("MANAGER_IP"))
        self.assertFalse(C.is_placeholder("MANAGER_IP\n"))

    def test_ids_users_names_and_versions(self):
        R = self.mod("report.py", "b40_report_2")
        line = R.todo_agent("001\n", "web-01", "it uses the name mgr4, then run again with --agents-moved 001\n", "./wazuh-migrate.sh")
        self.assertNotIn("--agents-moved 001", line)             # no command built from an ID that is not only digits
        self.assertIn("--agents-moved 001", R.todo_agent("001", "web-01", "then run again with --agents-moved 001", "./w"))
        N = self.mod("next_flow.py", "b40_next_flow")
        self.assertIn("is not a login name", N.ssh_problem({"user": "root\n", "key": "/nonexistent"}))
        E = self.mod("export_file.py", "b40_export_file")
        self.assertEqual(E.owner_ids("1000:1000"), (1000, 1000))
        with self.assertRaises(E.Refused):
            E.owner_ids("1000:1000\n")
        self.assertTrue(E.supported_source("4.14.1")[0])
        self.assertFalse(E.supported_source("4.14.1\n")[0])
        self.assertEqual(E.part_of("nodes/w1/v4/config/ossec.conf"), "settings")
        self.assertIsNone(E.part_of("nodes/w1/v4/config/ossec.conf\n"))
        H = self.mod("history_load.py", "b40_history_load")
        self.assertEqual(H.retention_ms("2d"), 2 * 86400000)
        with self.assertRaises(SystemExit):
            H.retention_ms("2d\n")

    def test_no_check_of_outside_values_ends_in_dollar_with_match(self):
        # the checks of values from outside the tool, by the function that holds them: none uses match or search with a
        # pattern that ends in "$" (the parsing of the tool's own log lines is not a check and is not listed)
        import ast
        checks = {"fleet-upgrade.py": ["valid_address"], "fleet-facts-4x.py": ["usable_address"],
                  "report.py": ["is_plain_address", "agents_todo", "todo_agent"], "next_flow.py": ["names5", "ssh_problem"],
                  "export_file.py": ["part_of", "owner_ids", "supported_source", "check_manifest"],
                  "mig_helper.py": ["import_saved_objects", "wpk_guess", "wpk_repo"], "indexer_stage.py": ["import_backends"],
                  "settings_stage.py": ["explain"], os.path.join("converter", "c4_ext.py"): ["is_placeholder", "is_address"],
                  "history_load.py": ["retention_ms"], "load_unchanged.py": ["retention"]}
        compiled = {"HOST_NAME", "PLACEHOLDER", "HOSTNAME", "VERSION_SEGMENT"}
        bad = []
        for f, names in checks.items():
            tree = ast.parse(open(os.path.join(SRC, f)).read())
            funcs = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
            for name in names:
                self.assertIn(name, funcs, "%s: %s" % (f, name))
                for c in ast.walk(funcs[name]):
                    if not isinstance(c, ast.Call) or not isinstance(c.func, ast.Attribute):
                        continue
                    if c.func.attr in ("match", "search") and isinstance(c.func.value, ast.Name):
                        if c.func.value.id == "re" and c.args and isinstance(c.args[0], ast.Constant) and \
                                str(c.args[0].value).endswith("$"):
                            bad.append("%s %s: re.%s(%r)" % (f, name, c.func.attr, c.args[0].value))
                        if c.func.value.id in compiled:
                            bad.append("%s %s: %s.%s" % (f, name, c.func.value.id, c.func.attr))
        self.assertEqual(bad, [])


class CommandLinesAreNotInTheReport(unittest.TestCase):
    """The import's report repeated each 4.x <localfile><command> in clear (a monitored command line can hold a
    password), for the master and every worker. The value is masked with its place: the manager, the file, the block."""

    def test_master_and_worker_blocks_are_masked(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "b37_report_mask", extra_path=SRC)
        b = tempfile.mkdtemp(prefix="b37-mask-")
        self.addCleanup(shutil.rmtree, b, True)
        conf = ("<ossec_config><global><jsonout_output>yes</jsonout_output></global></ossec_config>\n<ossec_config>"
                "<localfile><log_format>syslog</log_format><location>/var/log/x.log</location></localfile>"
                "<localfile><log_format>command</log_format><command>mysqladmin -u mon -pS3cretMonPass status</command>"
                "<frequency>360</frequency></localfile>"
                "<localfile><log_format>full_command</log_format><command>curl -u u:FullCmdSecret http://x</command></localfile>"
                "</ossec_config>")
        for d in (os.path.join(b, "v4", "config"), os.path.join(b, "nodes", "worker-1", "v4", "config")):
            os.makedirs(os.path.join(d, "stock"))
            open(os.path.join(d, "ossec.conf"), "w").write(conf)
            open(os.path.join(d, "stock", "ossec.conf"), "w").write("<ossec_config></ossec_config>")
        open(os.path.join(b, "FORMAT.json"), "w").write(json.dumps({"source": {"nodes": [{"name": "master-1", "role": "master"}]}}))
        watched, lines = R.monitoring_section(b)
        text = "\n".join(lines)
        self.assertTrue(watched)
        for secret in ("S3cretMonPass", "FullCmdSecret", "mysqladmin", "curl -u"):
            self.assertNotIn(secret, text)
        for who in ("master-1", "worker-1"):
            for n in (2, 3):
                self.assertIn("<command>COPY FROM %s /var/ossec/etc/ossec.conf: /ossec_config[2]/localfile[%d]/command</command>" % (who, n), text)
        self.assertIn("<location>/var/log/x.log</location>", text)            # the rest stays as it was
        self.assertIn("<frequency>360</frequency>", text)
        self.assertIn("copy it from /var/ossec/etc/ossec.conf of worker-1", text)


class TheOld4xAddressIsNeverOfferedForTheCertificate(unittest.TestCase):
    """On a cluster of new hosts the agents were re-pointed as the import's To do said, and the upgrade then refused each
    one with "add 198.51.100.25 to the certificate" first: the Wazuh 4.x master's own address, which does not reach Wazuh
    5.0.4. The re-point advice comes first, and an address of the Wazuh 4.x managers is never offered for the certificate."""

    preflight = AgentAddresses.preflight

    def test_an_old_manager_address_gets_the_re_point_advice_only(self):
        e = self.preflight("203.0.113.40", old={"203.0.113.40"})
        self.assertTrue(e["skip"].startswith("on Wazuh 4.x it reached the Wazuh 4.x manager at 203.0.113.40"), e["skip"])
        self.assertIn("change its manager address to 198.51.100.7", e["skip"])
        self.assertTrue(e["skip"].endswith("then run again with --agents-moved 003"), e["skip"])
        self.assertNotIn("add 203.0.113.40", e["skip"])
        self.assertNotIn("to the certificate", e["skip"])
        t = REPORT.todo_agent("003", "ag2", e["skip"], "./wazuh-migrate.sh")
        self.assertTrue(t.endswith("then run: sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 003"), t)
        self.assertNotIn("certificate", t.split(":", 1)[1].replace("certificate does not carry", ""))

    def test_another_address_gets_the_re_point_advice_first(self):
        e = self.preflight("203.0.113.40")
        s = e["skip"]
        self.assertIn("change its manager address to 198.51.100.7", s)
        self.assertLess(s.index("change its manager address"), s.index("add it to the certificate"), s)
        # the certificate is offered only for an address that now leads to this Wazuh 5.0.4 deployment
        self.assertIn("only if 203.0.113.40 now leads to this Wazuh 5.0.4 deployment", s)
        self.assertNotIn("add 203.0.113.40 to the certificate", s)

    def test_the_old_addresses_come_from_the_export_file(self):
        F = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "b37_fu_old4", extra_path=SRC)
        doc = {"agents": {}, "managers4": ["198.51.100.25", "wazuh-1.acme.lab", "bad name;id", 7, "FE80::1"]}
        self.assertEqual(F.old_managers(doc), {"198.51.100.25", "wazuh-1.acme.lab", "fe80::1"})
        self.assertEqual(F.old_managers({"agents": {}}), set())
        self.assertEqual(F.old_managers({"managers4": "198.51.100.25"}), set())

    def test_the_import_records_the_4x_managers_addresses(self):
        sh = helpers.Shell(os.path.join(SRC, "migrate.sh"), stop_marker="###### main\n")
        self.addCleanup(sh.close)
        lib = open(sh.lib).read()
        open(sh.lib, "w").write("set -- __step\n" + lib)
        new = sh.write("preflight/fleet-facts.json", {"agents": {"002": {"name": "db-01", "dialed": ["198.51.100.25"]}}})
        fmt = sh.write("FORMAT.json", {"source": {"deployment": "cluster", "nodes": [
            {"name": "wazuh-1", "role": "master", "address": "198.51.100.25"},
            {"name": "wazuh-2", "role": "worker", "address": "198.51.100.20"},
            {"name": "node-1", "role": "indexer", "address": "198.51.100.19"}]}})
        kept = os.path.join(sh.tmp, "kept.json")
        rc, out = sh.run('facts_keep "%s" "%s" "%s"' % (new, kept, fmt))
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.load(open(kept))["managers4"], ["198.51.100.20", "198.51.100.25"])
        self.assertEqual(json.load(open(kept))["nodes4"], ["198.51.100.20", "198.51.100.25"])
        # an all-in-one file names the 4.x machine's own addresses
        fmt1 = sh.write("FORMAT1.json", {"source": {"deployment": "all-in-one", "addresses": ["192.0.2.5", "10.0.0.5"]}})
        rc, out = sh.run('facts_keep "%s" "%s" "%s"' % (new, kept, fmt1))
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.load(open(kept))["managers4"], ["10.0.0.5", "192.0.2.5"])
        self.assertEqual(json.load(open(kept))["nodes4"], [])
        # a cluster's master can have more addresses than the one its node list has (another interface)
        both = json.load(open(fmt))
        both["source"]["addresses"] = ["198.51.100.25", "172.17.0.1"]
        json.dump(both, open(fmt, "w"))
        rc, out = sh.run('facts_keep "%s" "%s" "%s"' % (new, kept, fmt))
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.load(open(kept))["managers4"], ["172.17.0.1", "198.51.100.20", "198.51.100.25"])
        self.assertEqual(json.load(open(kept))["nodes4"], ["198.51.100.20", "198.51.100.25"])

    def test_the_export_writes_the_4x_machines_addresses(self):
        t = open(os.path.join(SRC, "migrate.sh")).read()
        body = t[t.index("ex_format() {"):t.index("run_export() {")]
        self.assertIn("$(host_ips)", body)
        self.assertIn('src["addresses"]', body)
        self.assertIn('facts_keep "$BUNDLE_DIR/preflight/fleet-facts.json" "$IMPORT_HOME/preflight/fleet-facts.json" "$BUNDLE_DIR/FORMAT.json"', t)
        f = open(os.path.join(SRC, "fleet-upgrade.py")).read()
        self.assertIn("a.old_managers = old_managers(", f)

    def test_the_guide_shows_the_lines_as_printed(self):
        g = guide("upgrade-agents")
        one = REPORT.todo_agent("002", "acme-win-01", FU_4.CERT_WORDS % ("203.0.113.40", "10.0.0.5", "002", "203.0.113.40"), "./wazuh-migrate.sh")
        two = REPORT.todo_agent("003", "acme-w-01", FU_4.OLD4_WORDS % ("192.0.2.20", "192.0.2.21", "003"), "./wazuh-migrate.sh")
        self.assertIn(" " + one + " ", g)
        self.assertIn(" " + two + " ", g)
        self.assertIn("First choice: change the agent's manager address", g)


class TheGuideNamesTheReloadAfterTheUpgrade(unittest.TestCase):
    """After an agent's upgrade the group pass made it reload ("Agent is reloading due to shared configuration
    changes") and events written in those seconds never arrived; the guide named the reload at first connection only."""

    def test_the_guide_says_the_upgraded_agent_reloads_once(self):
        g = guide("upgrade-agents")
        self.assertIn("After an agent upgrades, the tool sets its groups' files for Wazuh 5.0.4, so the agent reloads its "
                      "settings once, and the events it sends in those few seconds can be lost.", g)


# ------------------------------------------------------------------------------------- the upgrade decision, run for real
# fleet-upgrade.py's request_upgrade(), verify() and one pass of run() unmocked, against a fake Server API, indexer and
# package repository (an http.server on localhost) and the delivery lines remoted writes, through the API or in its log
import argparse as _b50_argparse
import base64 as _b50_base64
import datetime as _b50_dt
import http.server as _b50_http
import math as _b50_math
import socket as _b50_socket
import sqlite3 as _b50_sqlite3
import ssl as _b50_ssl
import threading as _b50_threading
import urllib.parse as _b50_parse

B50_FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "b50_fleet_upgrade", extra_path=SRC)
B50_API_PASS, B50_IDX_PASS = "fake-api-password", "fake-indexer-password"


def _b50_api_time(t):
    """A time as the Server API and the indexer write it."""
    return _b50_dt.datetime.fromtimestamp(int(t), _b50_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _b50_options(*argv):
    """The options main() parses for `fleet-upgrade.py <argv>`, its own defaults included, without running the command."""
    got, real = {}, _b50_argparse.ArgumentParser.parse_args

    class Parsed(Exception):
        pass

    def grab(parser, args=None, namespace=None):
        got["a"] = real(parser, list(argv), namespace)
        raise Parsed()
    with mock.patch.object(_b50_argparse.ArgumentParser, "parse_args", grab):
        try:
            B50_FU.main()
        except Parsed:
            pass
    return got["a"]


class _B50Manager:
    """A fake Wazuh 5.0.4 manager on one localhost port (plain HTTP): its Server API, its indexer's wazuh-agent-config
    (under /indexer) and an agent package repository (under /wpk), answering only what fleet-upgrade.py reads.
    `agents` holds the rows GET /agents answers (a keepalive of None is the time of each answer: an agent reporting now);
    `remoted()` records a line remoted writes, served by GET /cluster/node01/logs and, with `log_file`, written to the log
    file as remoted writes it; `reports` is what each Wazuh 5.0.4 agent indexed about itself; `puts` the PUT /agents/upgrade
    requests; `after_put(ids, t)` what the agents do once asked; `put_answer(ids, query)` the manager's own answer
    ((code, body), or None to drop the connection before any answer)."""
    TASK_TTL, POLL = 3600, 60

    def __init__(self, test, api_password=B50_API_PASS, idx_password=B50_IDX_PASS):
        self.agents, self.logs, self.reports, self.puts = {}, [], {}, []
        self.after_put = self.put_answer = self.log_file = None
        self.api_logs, self.tls_port = True, None
        self.versions = "v5.0.4\nv4.14.11\n"
        self.basic = "Basic " + _b50_base64.b64encode(("wazuh:" + api_password).encode()).decode()
        self.idx_basic = "Basic " + _b50_base64.b64encode(("admin:" + idx_password).encode()).decode()
        self.lock = _b50_threading.RLock()
        fake = self

        class Handler(_b50_http.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                fake.serve(self, "GET")

            def do_POST(self):
                fake.serve(self, "POST")

            def do_PUT(self):
                fake.serve(self, "PUT")

        self.httpd = _b50_http.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        _b50_threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        test.addCleanup(self.httpd.server_close)
        test.addCleanup(self.httpd.shutdown)
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]

    # ---------------------------------------------------------------------------------------- the world
    def agent(self, aid, name, platform, version="Wazuh v4.14.11", status="active", keepalive=None):
        self.agents[aid] = {"id": aid, "name": name, "version": version, "status": status, "lastKeepAlive": keepalive,
                            "dateAdd": _b50_api_time(time.time() - 86400), "group": ["default"], "ip": "192.0.2.%d" % int(aid),
                            "registerIP": "any", "os": {"platform": platform, "name": platform, "version": "9", "major": "9",
                                                        "minor": "0", "arch": "x86_64"}}
        if version is None:      # registered and never connected: no version, no keepalive, as the API lists it
            del self.agents[aid]["version"]
            self.agents[aid].update(lastKeepAlive="never", os={})

    def remoted(self, t, text, level="INFO"):
        with self.lock:
            self.logs.append((int(t), level, "legacy_task_delivery: " + text))
            if self.log_file:
                with open(self.log_file, "a") as fh:
                    fh.write("%s wazuh-manager-remoted: %s: legacy_task_delivery: %s\n"
                             % (time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(int(t))), level, text))

    def delivery(self, aid, t, ca=True, version="v5.0.4"):
        """The lines of one push, as remoted writes them: delivering, the manager CA (unless ca=False), delivered."""
        task, wpk = "task-%s-%d" % (aid, int(t)), "wazuh_agent_%s_linux_amd64.deb.wpk" % version
        self.remoted(t, "delivering remote_upgrade task '%s' to agent '%s' (wpk: '%s')" % (task, aid, wpk))
        if ca:
            self.remoted(t + 1, "agent '%s': delivered the manager CA as 'root-ca.pem' for task '%s'; the agent can verify "
                                "this manager after the upgrade" % (aid, task))
        self.remoted(t + 1, "successfully delivered remote_upgrade task '%s' to agent '%s' (wpk: '%s')" % (task, aid, wpk))

    def failed_result(self, aid, t):
        """The 4.x agent's own answer when its installer stopped: it stays on 4.x."""
        self.remoted(t, "agent '%s' reported upgrade result (error 2: Upgrade failed), replying with clear_upgrade_result" % aid,
                     "WARNING")

    def report(self, aid, mode, dials=("127.0.0.1",)):
        """The agent's own configuration report in wazuh-agent-config, indexed now (the next whole second)."""
        self.reports[aid] = {"mode": mode, "t": _b50_math.ceil(time.time()), "dials": list(dials)}

    # ---------------------------------------------------------------------------------------- serving
    def send(self, h, code, body, raw=False):
        data = (body if raw else json.dumps(body)).encode()
        h.send_response(code)
        h.send_header("Content-Type", "text/plain" if raw else "application/json")
        h.send_header("Content-Length", str(len(data)))
        h.end_headers()
        h.wfile.write(data)

    def serve(self, h, method):
        u = _b50_parse.urlsplit(h.path)
        q = {k: v[-1] for k, v in _b50_parse.parse_qs(u.query).items()}
        n = int(h.headers.get("Content-Length") or 0)
        body, p = h.rfile.read(n) if n else b"", u.path
        if p.startswith("/indexer/"):
            if h.headers.get("Authorization") != self.idx_basic:
                return self.send(h, 401, {"error": "unauthorized"})
            return self.send(h, 200, self.search(json.loads(body.decode() or "{}")))
        if p.startswith("/wpk/"):
            return self.send(h, 200, self.versions, raw=True) if p.endswith("/versions") else self.send(h, 404, {})
        if p == "/security/user/authenticate":
            if h.headers.get("Authorization") != self.basic:
                return self.send(h, 401, {"title": "Unauthorized"})
            return self.send(h, 200, "fake-token", raw=True)
        if h.headers.get("Authorization") != "Bearer fake-token":
            return self.send(h, 401, {"title": "Unauthorized"})
        if method == "PUT" and p == "/agents/upgrade":
            return self.put(h, q)
        ans = self.answer(p, q) if method == "GET" else None
        return self.send(h, 200, ans) if ans is not None else self.send(h, 404, {"title": "Not Found"})

    @staticmethod
    def items(rows, q):
        off, lim = int(q.get("offset", 0)), int(q.get("limit", 500))
        return {"data": {"affected_items": rows[off:off + lim], "total_affected_items": len(rows), "failed_items": [],
                         "total_failed_items": 0}, "message": "ok", "error": 0}

    def answer(self, p, q):
        if p == "/":
            return {"data": {"title": "Wazuh API REST", "api_version": "5.0.4", "revision": "rc3", "hostname": "fake-manager"}}
        if p == "/cluster/nodes":
            return self.items([{"name": "node01", "type": "master", "version": "5.0.4", "ip": "127.0.0.1"}], q)
        if p == "/cluster/node01/configuration/request/remote":
            return self.items([{"remote": {"legacy": {"enabled": True, "port": 1514, "protocol": ["tcp"], "ca_delivery": True},
                                           "https": {"port": self.tls_port or 1517, "bind_addr": "0.0.0.0"}}}], q)
        if p == "/cluster/node01/configuration/request/internal":
            return self.items([{"internal": {"remoted": {"legacy_task_polling_interval": self.POLL}}}], q)
        if p == "/cluster/node01/configuration/wmodules/wmodules":
            return self.items([{"wmodules": [{"task-manager": {"task_ttl": self.TASK_TTL, "upgrade_enabled": "yes"}}]}], q)
        if p == "/cluster/node01/daemons/remoted/tls":
            return self.items([{"available": True, "listener": {"sans": ["127.0.0.1", "fake-manager"], "seconds_until_expiry": 300 * 86400},
                                "ca_bundle": {"chain_valid": True, "matches_active_leaf": True}}], q)
        if p == "/cluster/node01/daemons/stats":
            return self.items([{"metrics": {"tcp_sessions": len(self.agents), "messages": {"received_breakdown": {"upgrade_ack": 0}}}}], q)
        if p == "/cluster/node01/logs" and self.api_logs:
            with self.lock:
                rows = [{"timestamp": _b50_api_time(t), "tag": "wazuh-manager-remoted", "level": lv.lower(), "description": d}
                        for t, lv, d in sorted(self.logs, key=lambda x: -x[0]) if q.get("search", "") in d]
            return self.items(rows, q)
        if p == "/agents":
            want = q["agents_list"].split(",") if q.get("agents_list") else None
            rows = [{"id": "000", "name": "fake-manager", "version": "Wazuh v5.0.4", "status": "active",
                     "lastKeepAlive": "9999-12-31T23:59:59+00:00", "os": {"platform": "ubuntu"}}]
            with self.lock:
                for i in sorted(self.agents):
                    r = dict(self.agents[i])
                    ka = r["lastKeepAlive"]
                    r["lastKeepAlive"] = "9999-12-31T23:59:59+00:00" if ka == "never" else _b50_api_time(time.time() if ka is None else ka)
                    rows.append(r)
            return self.items([r for r in rows if want is None or r["id"] in want], q)
        return None

    def put(self, h, q):
        t, ids = time.time(), q.get("agents_list", "").split(",")
        with self.lock:
            self.puts.append(dict(q))
        ans = self.put_answer(ids, q) if self.put_answer else (200, {
            "data": {"affected_items": ids, "total_affected_items": len(ids), "failed_items": [], "total_failed_items": 0},
            "message": "All upgrade tasks were created", "error": 0})
        time.sleep(1.1)          # the manager answers once the tasks exist (wait_for_complete); the agents act after that
        if self.after_put:
            with self.lock:
                self.after_put(ids if ans is None else (ans[1].get("data") or {}).get("affected_items") or [], t)
        if ans is None:          # the connection drops before any answer
            h.close_connection = True
            return
        self.send(h, ans[0], ans[1])

    def search(self, body):
        terms = ((body.get("query") or {}).get("terms") or {}).get("wazuh.agent.id")
        hits = []
        for aid, r in sorted(self.reports.items()):
            if terms is not None and aid not in terms:
                continue
            ssl_ = {"certificate_authorities": ["etc/certs/root-ca.pem"]}
            if r["mode"] is not None:
                ssl_["verification_mode"] = r["mode"]
            hits.append({"_index": "wazuh-agent-config", "_id": aid, "_source": {
                "wazuh": {"agent": {"id": aid, "version": "v5.0.4", "configuration": {"content": {"agent": {"agent": {
                    "ssl": ssl_, "manager": [{"address": d} for d in r["dials"]]}}}}}},
                "state": {"modified_at": _b50_api_time(r["t"])}}})
        return {"hits": {"total": {"value": len(hits)}, "hits": hits}}

    def listen_tls(self, test, d):
        """The agents' HTTPS listener, for the preflight's liveness probe (a self-signed certificate made with openssl)."""
        if not shutil.which("openssl"):
            test.skipTest("needs openssl (a certificate for the fake agent listener)")
        key, crt = os.path.join(d, "listener.key"), os.path.join(d, "listener.crt")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt, "-days", "2",
                        "-subj", "/CN=127.0.0.1"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        ctx = _b50_ssl.SSLContext(_b50_ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        srv = _b50_socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        self.tls_port = srv.getsockname()[1]

        def loop():
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                try:
                    with ctx.wrap_socket(c, server_side=True) as t:
                        t.recv(2048)
                        t.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{"data":{"status":"ok"}}')
                except (OSError, _b50_ssl.SSLError):
                    pass

        _b50_threading.Thread(target=loop, daemon=True).start()

        def stop():
            try:
                srv.shutdown(_b50_socket.SHUT_RDWR)
            except OSError:
                pass
            srv.close()
        test.addCleanup(stop)


def _b50_tasks_db(path):
    """An empty tasks.db, as the task manager keeps it (fleet-upgrade.py --tasks-db reads a copy)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    c = _b50_sqlite3.connect(path)
    c.execute("CREATE TABLE TASKS (TASK_ID INTEGER PRIMARY KEY, AGENT_ID INTEGER, NODE TEXT, MODULE TEXT, TASK_TYPE TEXT, "
              "CREATE_TIME INTEGER, LAST_UPDATE_TIME INTEGER, STATUS TEXT, ERROR_MESSAGE TEXT)")
    c.commit()
    c.close()


# The five agents of the decision, each on its own operating system (each a canary, all requested in the first pass), and
# what each one does once asked
B50_FIVE = (("001", "web-01", "ubuntu"), ("002", "db-01", "centos"), ("003", "app-01", "debian"), ("004", "old-01", "rhel"),
            ("005", "edge-01", "amzn"))


def _b50_five(fake, t_before):
    """001 upgrades and verifies the manager; 002 stays on 4.14 (its installer stopped and it said so); 003 has Wazuh 5.0.4
    and its configuration on record, but its last keepalive is from before the request; 004 is removed from the manager
    while its request is open; 005 upgrades and reports verification_mode none (it accepts any certificate)."""
    for aid, name, platform in B50_FIVE:
        fake.agent(aid, name, platform, keepalive=t_before if aid == "003" else None)

    def what_they_do(ids, t):
        t = int(t)
        for aid in ids:
            if aid == "001":
                fake.delivery("001", t)
                fake.agents["001"].update(version="Wazuh v5.0.4", lastKeepAlive=None)
                fake.report("001", "full")
            elif aid == "002":
                fake.delivery("002", t)
                fake.failed_result("002", t + 1)
            elif aid == "003":
                fake.delivery("003", t)
                fake.agents["003"]["version"] = "Wazuh v5.0.4"
                fake.report("003", "full")
            elif aid == "004":
                fake.agents.pop("004", None)
            elif aid == "005":
                fake.delivery("005", t)
                fake.agents["005"].update(version="Wazuh v5.0.4", lastKeepAlive=None)
                fake.report("005", "none")
    fake.after_put = what_they_do


class _B50Upgrade(unittest.TestCase):
    """In process: the real Api and Indexer clients over HTTP to the fake manager, a state made by the real merge_plan."""
    REPO5 = "packages.wazuh.com/production/5.x/wpk/"

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="b50-fleet-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.fake = _B50Manager(self)
        self.api = B50_FU.Api(self.fake.url, "wazuh", B50_API_PASS)
        self.out = io.StringIO()
        r = contextlib.redirect_stdout(self.out)
        r.__enter__()
        self.addCleanup(r.__exit__, None, None, None)

    def indexer(self):
        return B50_FU.Indexer(self.fake.url + "/indexer", "admin", B50_IDX_PASS)

    def state(self, agents):
        """The state merge_plan makes of a fresh preflight's plan (each agent on Wazuh 4.14.11, one step to v5.0.4)."""
        plan = {aid: {"name": name, "platform": platform, "arch": "x86_64", "os": platform + " 9", "dialed": ["127.0.0.1"],
                      "warn": [], "skip": None, "steps": [{"version": "v5.0.4", "repo": self.REPO5}], "wave": 0, "status": "active",
                      "version": "Wazuh v4.14.11"} for aid, name, platform in agents}
        st = {"tool": B50_FU.TOOL_VERSION, "agents": {}, "events": [], "waves": {}, "nodes": ["node01"]}
        B50_FU.merge_plan(st, {"target": "v5.0.4", "poll_interval": self.fake.POLL, "task_ttl": self.fake.TASK_TTL, "plan": plan})
        return st

    def options(self, *argv):
        return _b50_options("status", *argv)


class TheUpgradeRequestReachesTheManagerOnce(_B50Upgrade):
    """request_upgrade() against the fake Server API: one PUT /agents/upgrade per target and package location, each agent's
    state from the manager's own answer (taken, refused with its words, or unknown when the connection dropped), and a
    refused agent left without a request, so that a later run may ask again."""

    def test_one_request_for_the_agents_of_a_target(self):
        st = self.state(B50_FIVE[:2])
        B50_FU.request_upgrade(self.api, st, ["001", "002"], "v5.0.4", self.REPO5, self.options())
        self.assertEqual(self.fake.puts, [{"agents_list": "001,002", "upgrade_version": "v5.0.4", "wait_for_complete": "true"}])
        for aid in ("001", "002"):
            s = st["agents"][aid]
            self.assertEqual(s["state"], "requested")
            self.assertEqual([(r["version"], r["repo"]) for r in s["requests"]], [("v5.0.4", "(manager default)")])
            self.assertNotIn("uncertain", s["requests"][0])
        self.assertEqual([(e["agent"], e["event"]) for e in st["events"]], [("001", "requested"), ("002", "requested")])
        self.assertEqual([(x["agents"], x["http"]) for x in st["requests_log"]], [(["001", "002"], 200)])

    def test_always_name_repo_names_the_production_location(self):
        """#1300: with --always-name-repo the request named packages.wazuh.com/5.x/wpk/, which Wazuh 5.0.4 refuses (1829)"""
        st = self.state(B50_FIVE[:1])
        B50_FU.request_upgrade(self.api, st, ["001"], "v5.0.4", self.REPO5, self.options("--always-name-repo"))
        self.assertEqual(self.fake.puts, [{"agents_list": "001", "upgrade_version": "v5.0.4", "wait_for_complete": "true",
                                           "wpk_repo": "packages.wazuh.com/production/5.x/wpk/"}])

    def test_your_own_package_location_and_type_are_named(self):
        st = self.state(B50_FIVE[:1])
        B50_FU.request_upgrade(self.api, st, ["001"], "v5.0.4", "https://mirror.example/wpk/", self.options("--package-type", "deb"))
        self.assertEqual(self.fake.puts, [{"agents_list": "001", "upgrade_version": "v5.0.4", "wait_for_complete": "true",
                                           "wpk_repo": "https://mirror.example/wpk/", "package_type": "deb"}])
        self.assertEqual(st["agents"]["001"]["requests"][0]["repo"], "https://mirror.example/wpk/")

    def test_a_refused_agent_keeps_the_managers_words_and_no_request(self):
        msg = "The WPK repository of the request is not the one of the manager"
        self.fake.put_answer = lambda ids, q: (200, {"data": {"affected_items": ["001"], "total_affected_items": 1,
                                                              "failed_items": [{"error": {"code": 1829, "message": msg}, "id": ["002"]}],
                                                              "total_failed_items": 1}, "message": "Some upgrade tasks were not created"})
        st = self.state(B50_FIVE[:2])
        B50_FU.request_upgrade(self.api, st, ["001", "002"], "v5.0.4", "https://mirror.example/wpk/", self.options())
        self.assertEqual(st["agents"]["001"]["state"], "requested")
        s = st["agents"]["002"]
        self.assertEqual((s["state"], s["requests"]), ("refused", []))
        self.assertIn("the package repository the request names (https://mirror.example/wpk/) is not the one this manager is set to use", s["reason"])
        self.assertTrue(s["reason"].endswith("[1829: %s]" % msg), s["reason"])
        self.assertIsNone(B50_FU.guard(st, "002", None, None))       # nothing can still be pushed to it: a re-run may ask
        self.assertIsNotNone(B50_FU.guard(st, "001", None, None))    # a request that may still be pushed is never repeated

    def test_an_http_error_refuses_every_agent_of_the_request(self):
        self.fake.put_answer = lambda ids, q: (400, {"title": "Bad Request", "detail": "Invalid upgrade_version"})
        st = self.state(B50_FIVE[:2])
        B50_FU.request_upgrade(self.api, st, ["001", "002"], "v5.0.4", self.REPO5, self.options())
        for aid in ("001", "002"):
            self.assertEqual((st["agents"][aid]["state"], st["agents"][aid]["reason"]), ("refused", "HTTP 400: Invalid upgrade_version"))

    def test_no_task_created_is_a_refusal(self):
        self.fake.put_answer = lambda ids, q: (200, {"data": {"affected_items": [], "total_affected_items": 0, "failed_items": [],
                                                              "total_failed_items": 0}, "message": "No upgrade task was created"})
        st = self.state(B50_FIVE[:1])
        B50_FU.request_upgrade(self.api, st, ["001"], "v5.0.4", self.REPO5, self.options())
        s = st["agents"]["001"]
        self.assertEqual((s["state"], s["requests"]), ("refused", []))
        self.assertIn("the manager created no upgrade task", s["reason"])

    def test_a_dropped_connection_counts_as_sent_and_is_not_repeated(self):
        """A PUT that may have reached the manager is never sent again: the agent is 'requested', marked uncertain."""
        self.fake.put_answer = lambda ids, q: None
        st = self.state(B50_FIVE[:1])
        B50_FU.request_upgrade(self.api, st, ["001"], "v5.0.4", self.REPO5, self.options())
        self.assertEqual(len(self.fake.puts), 1)
        s = st["agents"]["001"]
        self.assertEqual(s["state"], "requested")
        self.assertTrue(s["requests"][0]["uncertain"])
        self.assertEqual(st["requests_log"][0]["http"], 0)
        self.assertIsNotNone(B50_FU.guard(st, "001", None, None))

    def test_a_dry_run_sends_nothing(self):
        st = self.state(B50_FIVE[:1])
        B50_FU.request_upgrade(self.api, st, ["001"], "v5.0.4", self.REPO5, self.options("--dry-run"))
        self.assertEqual(self.fake.puts, [])
        self.assertEqual((st["agents"]["001"]["state"], st["agents"]["001"]["requests"]), ("planned", []))


class TheUpgradeVerdictComesFromTheEvidence(_B50Upgrade):
    """verify() right after a real request: the version and keepalive each agent reports through the Server API, the lines
    remoted wrote about the delivery (through the API, or in its own log file as the import passes it) and each agent's own
    report in wazuh-agent-config. Only 001 counts as upgraded with trust proven."""

    def setUp(self):
        super().setUp()
        _b50_five(self.fake, time.time() - 30)
        p = mock.patch.object(B50_FU, "INDEXER", self.indexer())
        p.start()
        self.addCleanup(p.stop)

    def run_five(self, a):
        st = self.state(B50_FIVE)
        B50_FU.request_upgrade(self.api, st, [x[0] for x in B50_FIVE], "v5.0.4", self.REPO5, a)
        self.assertEqual(len(self.fake.puts), 1)
        B50_FU.verify(self.api, st, a)
        return st

    def check_five(self, st):
        ag = st["agents"]
        self.assertEqual({i: s["state"] for i, s in ag.items()},
                         {"001": "upgraded", "002": "failed", "003": "requested", "004": "failed", "005": "upgraded-not-verifying"})
        self.assertIn("reports Wazuh v5.0.4, active", ag["001"]["reason"])
        self.assertIn("the agent reports verification_mode=full", ag["001"]["reason"])
        self.assertEqual(ag["001"]["requests"][0]["closed"], "upgraded")
        self.assertTrue(ag["001"]["evidence"]["ca"].startswith("delivered "), ag["001"]["evidence"])
        self.assertIn("delivered", ag["001"]["evidence"])
        self.assertEqual(ag["002"]["reason"], "the agent reported upgrade result error 2: Upgrade failed; still on Wazuh v4.14.11")
        self.assertEqual(ag["002"]["requests"][0]["closed"], "failed")
        self.assertIn("error 2: Upgrade failed", ag["002"]["evidence"]["agent_result"])
        # Wazuh 5.0.4 on record, but not seen since the request: open, nothing closed, no verdict yet
        self.assertNotIn("closed", ag["003"]["requests"][0])
        self.assertNotIn("done", ag["003"]["requests"][0])
        self.assertEqual(ag["003"]["evidence"]["version"], "Wazuh v5.0.4")
        self.assertEqual(ag["004"]["reason"], "the agent is no longer in the manager's registry")
        self.assertEqual(ag["004"]["requests"][0]["closed"], "agent removed")
        self.assertIn("the agent reports verification_mode=none: it accepts any certificate", ag["005"]["reason"])
        self.assertEqual(ag["005"]["requests"][0]["closed"], "upgraded-not-verifying")
        self.assertEqual(sorted((e["agent"], e["event"]) for e in st["events"] if e["event"] not in ("requested",)),
                         [("001", "upgraded"), ("002", "failed"), ("004", "failed"), ("005", "upgraded-not-verifying")])

    def test_each_agent_gets_the_verdict_of_its_evidence(self):
        self.check_five(self.run_five(self.options()))

    def test_the_same_verdicts_from_remoteds_own_log_file(self):
        """--manager-log, as the import runs it on the manager: the lines come from the file, not from the API"""
        self.fake.log_file = os.path.join(self.d, "wazuh-manager.log")
        open(self.fake.log_file, "w").close()
        self.fake.api_logs = False
        self.check_five(self.run_five(self.options("--manager-log", self.fake.log_file)))
        self.assertIn("reported upgrade result (error 2: Upgrade failed)", open(self.fake.log_file).read())

    def test_a_keepalive_after_the_request_confirms_the_waiting_agent_and_nothing_else_moves(self):
        a = self.options()
        st = self.run_five(a)
        events = len(st["events"])
        time.sleep(1.1)
        B50_FU.verify(self.api, st, a)                 # nothing new: the same verdicts, no new event
        self.assertEqual(st["agents"]["003"]["state"], "requested")
        self.assertEqual(len(st["events"]), events)
        self.fake.agents["003"]["lastKeepAlive"] = None   # it reports again
        B50_FU.verify(self.api, st, a)
        self.assertEqual(st["agents"]["003"]["state"], "upgraded")
        self.assertEqual({i: s["state"] for i, s in st["agents"].items() if i != "003"},
                         {"001": "upgraded", "002": "failed", "004": "failed", "005": "upgraded-not-verifying"})
        self.assertEqual([e["agent"] for e in st["events"][events:]], ["003"])

    def test_a_request_whose_version_cannot_be_read_never_counts_as_upgraded(self):
        self.fake.after_put = None                  # 001 stays on Wazuh 4.14.11, active
        st = self.state(B50_FIVE[:1])
        a = self.options()
        B50_FU.request_upgrade(self.api, st, ["001"], "latest", self.REPO5, a)
        B50_FU.verify(self.api, st, a)
        s = st["agents"]["001"]
        self.assertEqual(s["state"], "requested")
        self.assertNotIn("closed", s["requests"][0])

    def test_a_package_delivered_to_an_agent_that_keeps_reporting_4x(self):
        """installing within --install-grace; past it, with keepalives after the restart window, a failure"""
        self.fake.after_put = lambda ids, t: self.fake.delivery("002", int(t))
        st = self.state(B50_FIVE[1:2])
        a = self.options()
        B50_FU.request_upgrade(self.api, st, ["002"], "v5.0.4", self.REPO5, a)
        B50_FU.verify(self.api, st, a)
        self.assertEqual(st["agents"]["002"]["state"], "installing")
        time.sleep(1.1)
        B50_FU.verify(self.api, st, self.options("--install-grace", "0", "--restart-window", "0"))
        s = st["agents"]["002"]
        self.assertEqual(s["state"], "failed")
        self.assertIn("but the agent keeps reporting Wazuh v4.14.11 on the legacy channel", s["reason"])

    def test_without_the_indexer_the_manager_ca_line_decides(self):
        """no --indexer: the CA line remoted wrote is the evidence; an upgrade with no CA line is not proven"""
        def push(ids, t):
            for aid in ids:
                self.fake.delivery(aid, int(t), ca=aid == "001")
                self.fake.agents[aid].update(version="Wazuh v5.0.4", lastKeepAlive=None)
        self.fake.after_put = push
        with mock.patch.object(B50_FU, "INDEXER", None):
            st = self.state((B50_FIVE[0], B50_FIVE[4]))
            a = self.options()
            B50_FU.request_upgrade(self.api, st, ["001", "005"], "v5.0.4", self.REPO5, a)
            B50_FU.verify(self.api, st, a)
        self.assertEqual(st["agents"]["001"]["state"], "upgraded")
        self.assertIn("CA delivered", st["agents"]["001"]["reason"])
        self.assertEqual(st["agents"]["005"]["state"], "upgraded-trust-unconfirmed")
        self.assertIn("manager CA: no delivery line found in the log", st["agents"]["005"]["reason"])


class OnePassOfTheUpgradeRun(unittest.TestCase):
    """`fleet-upgrade.py run --once` as a program against the fake manager: the real preflight plans the five agents (one
    canary per operating system), one PUT asks for all of them, verify() judges each from the evidence, and the state file
    (the one migrate.sh reads), the JSON report and the report on screen say each agent's verdict."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="b50-run-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.fake = _B50Manager(self)
        self.fake.listen_tls(self, self.d)
        self.fake.log_file = os.path.join(self.d, "wazuh-manager.log")
        open(self.fake.log_file, "w").close()
        self.fake.api_logs = False
        _b50_tasks_db(os.path.join(self.d, "tasks.db"))
        _b50_five(self.fake, time.time() - 30)
        self.state = os.path.join(self.d, "upgrade-state.json")

    def fu(self, *args):
        e = dict(os.environ, WAZUH_API_PASSWORD=B50_API_PASS, WAZUH_INDEXER_PASSWORD=B50_IDX_PASS, PYTHONDONTWRITEBYTECODE="1")
        p = subprocess.run([sys.executable, os.path.join(SRC, "fleet-upgrade.py")] + list(args) +
                           ["--api", self.fake.url, "--indexer", self.fake.url + "/indexer", "--state", self.state,
                            "--manager-log", self.fake.log_file, "--tasks-db", os.path.join(self.d, "tasks.db"),
                            "--wpk-repo", self.fake.url + "/wpk/"],
                           env=e, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120, cwd=self.d)
        return p.returncode, p.stdout.decode(errors="replace")

    def test_one_pass_requests_once_and_writes_each_verdict(self):
        report = os.path.join(self.d, "report.json")
        rc, out = self.fu("run", "--once", "--report", report)
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.fake.puts, [{"agents_list": "001,002,003,004,005", "upgrade_version": "v5.0.4",
                                           "wait_for_complete": "true", "wpk_repo": self.fake.url + "/wpk/"}])
        st = json.load(open(self.state))
        self.assertEqual(st["target"], "v5.0.4")
        want = {"001": ("upgraded", "upgraded"), "002": ("failed", "failed"), "003": ("requested", None),
                "004": ("failed", "agent removed"), "005": ("upgraded-not-verifying", "upgraded-not-verifying")}
        self.assertEqual({i: (s["state"], s["requests"][0].get("closed")) for i, s in st["agents"].items()}, want)
        for i, s in st["agents"].items():
            self.assertEqual([r["version"] for r in s["requests"]], ["v5.0.4"], i)
            self.assertEqual(s["wave"], 0, i)
        self.assertEqual(json.load(open(report))["totals"], {"failed": 2, "requested": 1, "upgraded": 1, "upgraded-not-verifying": 1})
        self.assertIn("totals: failed=2, requested=1, upgraded=1, upgraded-not-verifying=1", out)
        self.assertIn("stopping with open agents 003 (--once); re-run to continue", out)
        self.assertNotIn("Traceback", out)

    def test_the_next_pass_settles_the_open_agent_and_asks_no_settled_one_again(self):
        rc, out = self.fu("run", "--once")
        self.assertEqual(rc, 0, out)
        self.fake.agents["003"]["lastKeepAlive"] = None      # 003 reports again
        rc, out = self.fu("run", "--once")
        self.assertEqual(rc, 0, out)
        # 002 failed and is still on 4.x, so it may be asked again; no other agent is
        asked = [x for p in self.fake.puts[1:] for x in p["agents_list"].split(",")]
        self.assertEqual([x for x in asked if x != "002"], [], self.fake.puts)
        st = json.load(open(self.state))
        self.assertEqual({i: s["state"] for i, s in st["agents"].items() if i != "002"},
                         {"001": "upgraded", "003": "upgraded", "004": "failed", "005": "upgraded-not-verifying"})
        self.assertEqual([r.get("closed") for r in st["agents"]["003"]["requests"]], ["upgraded"])
        self.assertIn("the agent reports verification_mode=full", st["agents"]["003"]["reason"])


class TheUpgradeExitCodeComesFromTheRealVerdicts(_Lab):
    """`import --upgrade-agents` with the real fleet-upgrade.py (its preflight, run and trust audit) against the fake manager,
    the lab's other stages as stand-ins: the state file the run writes is what the import reads for the verdicts and the
    exit code. One agent confirmed and one left on Wazuh 4.x (its host went away after the request) exits 4; every
    agent confirmed exits 0 (never-01 never connected: not counted)."""

    def setUp(self):
        super().setUp()
        f, _ = self.export()
        self.import_(f)
        self.fake = _B50Manager(self, api_password="fake-v5-api-password", idx_password="fake-v5-indexer-password")
        self.fake.listen_tls(self, self.lab.tmp)
        v5 = os.path.join(self.lab.v5root, "var", "wazuh-manager")
        self.fake.log_file = os.path.join(v5, "logs", "wazuh-manager.log")
        self.fake.api_logs = False
        _b50_tasks_db(os.path.join(v5, "queue", "tasks", "tasks.db"))
        self.fake.agent("001", "web-01", "ubuntu")
        self.fake.agent("002", "db-01", "centos")
        self.fake.agent("003", "never-01", "ubuntu", version=None, status="never_connected")
        # the real program in the place of the lab's stand-in, sent to the fake manager
        fakehost.write(os.path.join(self.lab.fakes, "fleet-upgrade.py"), (
            "import os, sys\n"
            "REAL, API = %r, %r\n"
            "a, out, skip = sys.argv[1:], [], False\n"
            "for x in a:\n"
            "    if skip:\n"
            "        skip = False\n"
            "    elif x in ('--api', '--indexer', '--ca', '--indexer-ca', '--wpk-repo'):\n"
            "        skip = True\n"
            "    else:\n"
            "        out.append(x)\n"
            "os.execv(sys.executable, [sys.executable, REAL] + out + ['--api', API, '--indexer', API + '/indexer', '--wpk-repo', API + '/wpk/'])\n"
        ) % (os.path.join(SRC, "fleet-upgrade.py"), self.fake.url), 0o755)

    def upgrade(self, fates):
        def act(ids, t):
            for aid in ids:
                if fates.get(aid) == "upgrades":
                    self.fake.delivery(aid, int(t))
                    self.fake.agents[aid].update(version="Wazuh v5.0.4", lastKeepAlive=None)
                    self.fake.report(aid, "full")
                elif fates.get(aid) == "goes away":      # its host is switched off after the request: still on 4.x
                    self.fake.agents[aid].update(status="disconnected", lastKeepAlive=int(t) - 5)
        self.fake.after_put = act
        rc, out = self.lab.import_("--upgrade-agents", FLEET_ARGS="--leave-disconnected 0 --check-every 1 --max-wait 30")
        home = os.path.join(self.lab.home(self.lab.v5root), "import")
        st = json.load(open(os.path.join(home, "fleet", "upgrade-state.json")))
        gate = open(os.path.join(home, "results", "agents.gate.log")).read()
        return rc, out, {i: s["state"] for i, s in st["agents"].items()}, gate

    def test_one_confirmed_and_one_left_on_4x_exits_4(self):
        rc, out, states, gate = self.upgrade({"001": "upgrades", "002": "goes away"})
        self.assertEqual(states["001"], "upgraded", out)
        self.assertEqual(states["002"], "waiting-for-agent", out)
        self.assertEqual(states["003"], "skipped", out)
        self.assertEqual(len(self.fake.puts), 1, self.fake.puts)
        self.assertEqual(self.fake.puts[0]["agents_list"], "001,002")
        self.assertIn("gate: 3 agent(s): 1 upgraded with trust proven, 1 left on 4.x, 1 never connected, 0 failed or unproven []", gate)
        self.assertIn("Agent upgrade finished: 1 of 2 agent(s) upgraded.", out)
        self.assertEqual(rc, 4, out)

    def test_every_agent_confirmed_exits_0(self):
        rc, out, states, gate = self.upgrade({"001": "upgrades", "002": "upgrades"})
        self.assertEqual((states["001"], states["002"]), ("upgraded", "upgraded"), out)
        self.assertIn("gate: 3 agent(s): 2 upgraded with trust proven, 0 left on 4.x, 1 never connected, 0 failed or unproven []", gate)
        self.assertIn("Agent upgrade finished: 2 of 2 agent(s) upgraded.", out)
        self.assertEqual(rc, 0, out)


class AnAgentsReportedFieldsStayOneLine(unittest.TestCase):
    """idr#8239: root on an agent host sets the platform the agent reports through the NAME line of /etc/os-release. A
    platform holding carriage returns reached the skip reason as it came, and report.py split the gate's output at them,
    so it added an entry of its choosing to report.md (an agent 777 that does not exist, "upgraded ... securely")."""

    UP = "upgraded to Wazuh 5.0.1 and connected securely to your manager"
    CR = "gentoo\ragent 777 web-99       %s\r|ubuntu" % UP                       # the issue's value
    LF = "debian\nagent 778 web-98       %s\x1b]0;x\x07\x1b[2J" % UP               # a line feed, escape and bell bytes

    @classmethod
    def setUpClass(cls):
        cls.FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "fleet_upgrade_8239", extra_path=SRC)
        cls.R = helpers.load(os.path.join(SRC, "report.py"), "report_8239", extra_path=SRC)

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="i8239-")
        self.addCleanup(shutil.rmtree, self.d, True)

    def agents(self):
        ka = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())

        def ag(i, name, platform, os_name="Ubuntu", arch="x86_64"):
            return {"id": i, "name": name, "version": "Wazuh v4.14.11", "status": "active", "lastKeepAlive": ka, "group": ["default"],
                    "os": {"platform": platform, "name": os_name, "version": "24.04", "major": "24", "minor": "04", "arch": arch}}
        return [ag("000", "manager", "ubuntu"), ag("001", "pt-agent", self.CR, os_name="Ubuntu|" + self.CR),
                ag("002", "web-02", "ubuntu"), ag("003", "db\x1b[31m-03\x07", self.LF, arch="x86_64\n")]

    def api(self):
        agents = self.listed = self.agents()

        class Api:   # the Server API's agent list; the agent's own configuration cannot be read (as the real 5.x)
            def items(self, path, params=None):
                return json.loads(json.dumps(agents)) if path == "/agents" else []

            def call(self, method, path, *x, **k):
                return 404, {"title": "Not Found", "detail": "404: Not Found"}
        return Api()

    def preflight(self):
        """The real agent list read (fleet) and plan (preflight); the manager's facts and the package check stand in."""
        mf = {"version": "v5.0.1", "hostname": "wazuh-server", "nodes": {"node01": {
            "type": "master", "ip": "198.51.100.24", "poll_interval": 900, "task_manager": {},
            "remote": {"legacy": {"enabled": True}, "https": {"bind_addr": "0.0.0.0", "port": 1517, "verification_mode": "none"}},
            "tls": {"available": True, "listener": {"sans": ["198.51.100.24"], "seconds_until_expiry": 10 ** 9},
                    "ca_bundle": {"chain_valid": True, "matches_active_leaf": True}}}}}
        a = types.SimpleNamespace(target="v5.0.1", poll_interval=None, wpk_repo="repo", step_wpk_repo=None, agents=None, groups=None,
                                  package_type=None, step_version=None, include_stale=False, include_disconnected=False,
                                  allow_cert_mismatch=False, listener_host="h", api="https://localhost:55000", canary_key="platform",
                                  batch_size=50, macos_anchor_placed=False, node_address=None, pending_wait=0)
        FU = self.FU
        with mock.patch.dict(os.environ, {"FLEET_LOCAL_ADDRESSES": "198.51.100.24"}), \
                mock.patch.object(FU, "manager_facts", lambda api: mf), mock.patch.object(FU, "repo_has", lambda *x, **k: (True, "")), \
                mock.patch.object(FU, "probe_listener", lambda *x: (True, "ok", "TLSv1.3")), \
                mock.patch.object(FU, "socket", types.SimpleNamespace(getaddrinfo=lambda *x: [], create_connection=None, gethostname=lambda: "n")), \
                contextlib.redirect_stdout(io.StringIO()):
            return FU.preflight(self.api(), a, {})

    def gate(self, st):
        """The gate of ag_gate (migrate.sh) on that state; its output as bytes, as tee keeps it in agents.gate.log."""
        src = open(os.path.join(SRC, "migrate.sh")).read()
        py = re.search(r"ag_gate\(\) \{.*?<<'EOF'\n(.*?)\nEOF\n", src, re.S).group(1)
        for n, c in (("st", json.dumps(st)), ("trust", ""), ("facts", "{}"), ("pre", ""), ("nv", "")):
            open(os.path.join(self.d, n), "w").write(c)
        r = subprocess.run([sys.executable, "-I", "-", *(os.path.join(self.d, n) for n in ("st", "trust", "facts")), "./wazuh-migrate.sh",
                            os.path.join(self.d, "pre"), os.path.join(self.d, "nv"), SRC], input=py.encode(), capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def report(self, gate):
        """report.py upgrade-end on that gate output: the upgrade section of report.md."""
        p = os.path.join(self.d, "gate.log")
        open(p, "wb").write(gate)
        with mock.patch.dict(os.environ, {"IMPORT_HOME": self.d, "WM_SELF_CMD": "./wazuh-migrate.sh", "RUNLOG": p}), \
                contextlib.redirect_stdout(io.StringIO()):
            self.R.cmd_upgrade_end(p, os.path.join(self.d, "nv"))
        return open(os.path.join(self.d, "reports", "upgrade-section.md"), newline="").read()

    def assert_one_line(self, text, what):
        self.assertFalse([c for c in text if ord(c) < 32 or 127 <= ord(c) < 160 or ord(c) in (0x2028, 0x2029)],
                         "%s: %r" % (what, text))

    def test_the_agent_list_gives_each_reported_field_as_one_visible_line(self):
        api = self.api()
        got = {x["id"]: x for x in self.FU.fleet(api)}
        self.assertEqual(sorted(got), ["001", "002", "003"])
        for i in ("001", "003"):
            x = got[i]
            for v in [x["name"], x["version"], x["status"]] + [x["os"][k] for k in ("platform", "name", "version", "major", "minor", "arch")]:
                self.assert_one_line(v, i)
        self.assertEqual(got["001"]["os"]["platform"], self.CR.replace("\r", "\\r"))      # visible escapes, nothing dropped
        self.assertEqual(got["003"]["name"], "db\\x1b[31m-03\\x07")
        self.assertEqual(got["003"]["os"]["arch"], "x86_64\\n")
        self.assertEqual(got["002"], [x for x in self.listed if x["id"] == "002"][0])    # an ordinary agent as it came

    def test_a_platform_with_line_breaks_gives_one_verdict_and_one_report_entry(self):
        p = self.preflight()
        st = {"agents": {}, "events": []}
        with contextlib.redirect_stdout(io.StringIO()):
            self.FU.merge_plan(st, p)
        for i in ("001", "003"):
            self.assertEqual(st["agents"][i]["state"], "skipped")
            self.assert_one_line(st["agents"][i]["reason"], i)
            self.assert_one_line(st["agents"][i]["name"], i)
        self.assertIn("distribution 'gentoo\\ragent 777 web-99", st["agents"]["001"]["reason"])
        gate = self.gate(st)
        self.assertNotIn(b"\r", gate)
        self.assertNotIn(b"\x1b", gate)
        self.assertNotIn(b"\x07", gate)
        lines = gate.decode().split("\n")
        self.assertEqual([l.split()[1] for l in lines if l.startswith("agent ")], ["001", "002", "003"])
        sec = self.report(gate)
        self.assert_one_line(sec.replace("\n", ""), "report.md")
        entries = [l for l in sec.split("\n") if re.match(r"^- \d+ ", l)]
        self.assertEqual([e.split()[1] for e in entries], ["001", "002", "003"], sec)
        self.assertNotIn("- 777", sec)
        self.assertNotIn("- 778", sec)
        self.assertFalse([e for e in entries if e.split(": ", 1)[1].startswith(self.UP)], sec)

    def test_the_pre_upgrade_table_writes_no_control_byte(self):
        p = self.preflight()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.FU.print_preflight(p)
        self.assert_one_line(out.getvalue().replace("\n", ""), "the pre-upgrade table")
        self.assertIn("gentoo\\ragent 777", out.getvalue())

    def test_an_ordinary_platform_is_planned_as_before(self):
        e = self.preflight()["plan"]["002"]
        self.assertEqual((e["platform"], e["arch"], e["name"], e["os"], e["family"]), ("ubuntu", "x86_64", "web-02", "Ubuntu 24.04", "deb"))
        self.assertIsNone(e["skip"])
        self.assertEqual(self.FU.package_family("ubuntu", "24"), ("deb", None))
        self.assertEqual(self.FU.package_family("windows", "10"), ("msi", None))
        self.assertEqual(self.FU.package_family("rhel", "9"), ("rpm", None))

    def test_the_report_splits_the_gate_output_at_line_feeds_only(self):
        """A gate output that still holds a raw carriage return (an older tool's): report.md keeps it in its agent's entry."""
        gate = ("agent 001 pt-agent     not upgraded, still on Wazuh 4.x: distribution '%s' is not in the manager's deb/rpm "
                "tables; the request needs package_type\n"
                "gate: 1 agent(s): 0 upgraded with trust proven, 1 left on 4.x, 0 never connected, 0 failed or unproven []\n" % self.CR)
        sec = self.report(gate.encode())
        entries = [l for l in sec.split("\n") if re.match(r"^- \d+ ", l)]
        self.assertEqual(len(entries), 1, sec)
        self.assertTrue(entries[0].startswith("- 001 (pt-agent): not upgraded, still on Wazuh 4.x: distribution 'gentoo\\ragent 777"), sec)
        self.assertNotIn("\r", sec)
        self.assertNotIn("- 777", sec)

    def test_a_state_from_an_older_tool_prints_one_line(self):
        """An older tool stored the agent's platform and reason as they came. An agent this run leaves out (removed from the
        manager, or not in --agents) keeps them: the gate and the fleet report still print each as one visible line."""
        st = {"target": "5.0.1", "agents": {
            "001": {"name": "pt-agent", "state": "failed", "platform": self.CR, "warn": [self.LF],
                    "requests": [{"t": 1765000000, "version": "v5.0.1", "closed": "failed"}],
                    "reason": "distribution '%s' is not in the manager's deb/rpm tables" % self.CR},
            "002": {"name": "db\x1b[31m-02\x07", "state": "skipped", "platform": "ubuntu", "requests": [], "reason": self.LF}}}
        gate = self.gate(st)
        for b in (b"\r", b"\x1b", b"\x07"):
            self.assertNotIn(b, gate)
        lines = gate.decode().split("\n")
        self.assertEqual([l.split()[1] for l in lines if l.startswith("agent ")], ["001", "002"], lines)
        self.assertIn("distribution 'gentoo\\ragent 777", gate.decode())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.FU.report(st, types.SimpleNamespace(report=None))
        self.assert_one_line(out.getvalue().replace("\n", ""), "the fleet report")
        self.assertIn("gentoo\\ragent 777", out.getvalue())
        self.assertEqual(len([l for l in out.getvalue().split("\n") if re.match(r"^\d{3} ", l)]), 2, out.getvalue())
