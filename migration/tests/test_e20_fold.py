"""E20 fold (B8, 2026-11-29): the findings of E20-aio-same and E20-cluster-rpm, each with a case that fails on the tree
before the fold unless marked guard. Small items: no blocker.
The in-memory indexer answers a policy read as the real ISM does (with the fields ISM adds), and keeps ISM's delay: an
index a policy was attached to is not started until ISM's next check."""
import contextlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

import helpers
import test_b1_export_import as B1
import test_e14_fold as E14
import test_e18_fold as E18
import test_e19_fold as E19

SRC = helpers.SRC
_Lab = E14._Lab
FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "e20_fleet_upgrade", extra_path=SRC)
MH = helpers.load(os.path.join(SRC, "mig_helper.py"), "e20_mig_helper", extra_path=SRC)

# Tonight's nightly list as E20-cluster-rpm used it (the E20-cluster-rpm lab notes): the 40 lines of
# artifact_urls.yaml without its 7 wazuh_wpk_* lines, 33 left, two of them under vm/ (the OVA). The evidence keeps the
# keys and addresses of most lines and the OVA address; the others follow the same pattern. The host is a stand-in.
H = "https://packages-dev.example/nightly/5.0.0"
NOWPK = "".join('%s: "%s/%s"\n' % (k, H, v) for k, v in (
    ("wazuh_agent_aarch64_rpm", "yum/wazuh-agent-5.0.0-latest.aarch64.rpm"),
    ("wazuh_agent_x86_64_rpm", "yum/wazuh-agent-5.0.0-latest.x86_64.rpm"),
    ("wazuh_agent_amd64_deb", "apt/pool/main/w/wazuh-agent/wazuh-agent_5.0.0-latest_amd64.deb"),
    ("wazuh_agent_arm64_deb", "apt/pool/main/w/wazuh-agent/wazuh-agent_5.0.0-latest_arm64.deb"),
    ("wazuh_agent_debug_aarch64_rpm", "debug-symbols/yum/wazuh-agent-debuginfo-5.0.0-latest.aarch64.rpm"),
    ("wazuh_agent_debug_x86_64_rpm", "debug-symbols/yum/wazuh-agent-debuginfo-5.0.0-latest.x86_64.rpm"),
    ("wazuh_agent_debug_amd64_deb", "debug-symbols/apt/wazuh-agent-dbg_5.0.0-latest_amd64.deb"),
    ("wazuh_agent_macos_arm64", "macos/wazuh-agent-5.0.0-latest.arm64.pkg"),
    ("wazuh_agent_macos_intel64", "macos/wazuh-agent-5.0.0-latest.intel64.pkg"),
    ("wazuh_agent_windows", "windows/wazuh-agent-5.0.0-latest.msi"),
    ("wazuh_manager_aarch64_rpm", "yum/wazuh-manager-5.0.0-latest.aarch64.rpm"),
    ("wazuh_manager_x86_64_rpm", "yum/wazuh-manager-5.0.0-latest.x86_64.rpm"),
    ("wazuh_manager_amd64_deb", "apt/pool/main/w/wazuh-manager/wazuh-manager_5.0.0-latest_amd64.deb"),
    ("wazuh_manager_arm64_deb", "apt/pool/main/w/wazuh-manager/wazuh-manager_5.0.0-latest_arm64.deb"),
    ("wazuh_manager_debug_aarch64_rpm", "debug-symbols/yum/wazuh-manager-debuginfo-5.0.0-latest.aarch64.rpm"),
    ("wazuh_manager_debug_x86_64_rpm", "debug-symbols/yum/wazuh-manager-debuginfo-5.0.0-latest.x86_64.rpm"),
    ("wazuh_manager_debug_amd64_deb", "debug-symbols/apt/wazuh-manager-dbg_5.0.0-latest_amd64.deb"),
    ("wazuh_indexer_aarch64_rpm", "yum/wazuh-indexer-5.0.0-latest.aarch64.rpm"),
    ("wazuh_indexer_x86_64_rpm", "yum/wazuh-indexer-5.0.0-latest.x86_64.rpm"),
    ("wazuh_indexer_amd64_deb", "apt/pool/main/w/wazuh-indexer/wazuh-indexer_5.0.0-latest_amd64.deb"),
    ("wazuh_indexer_arm64_deb", "apt/pool/main/w/wazuh-indexer/wazuh-indexer_5.0.0-latest_arm64.deb"),
    ("wazuh_dashboard_aarch64_rpm", "yum/wazuh-dashboard-5.0.0-latest.aarch64.rpm"),
    ("wazuh_dashboard_x86_64_rpm", "yum/wazuh-dashboard-5.0.0-latest.x86_64.rpm"),
    ("wazuh_dashboard_amd64_deb", "apt/pool/main/w/wazuh-dashboard/wazuh-dashboard_5.0.0-latest_amd64.deb"),
    ("wazuh_dashboard_arm64_deb", "apt/pool/main/w/wazuh-dashboard/wazuh-dashboard_5.0.0-latest_arm64.deb"),
    ("wazuh_installation_assistant", "installation-assistant/wazuh-install-5.0.0-latest.sh"),
    ("wazuh_certs_tool", "installation-assistant/wazuh-certs-tool-5.0.0-latest.sh"),
    ("wazuh_passwords_tool", "installation-assistant/wazuh-passwords-tool-5.0.0-latest.sh"),
    ("wazuh_config_yml", "installation-assistant/config-5.0.0-latest.yml"),
    ("wazuh_artifact_urls", "artifact-urls/artifact_urls_5.0.0-latest.yaml"),
    ("wazuh_agent_i386_deb", "apt/pool/main/w/wazuh-agent/wazuh-agent_5.0.0-latest_i386.deb"),
    ("wazuh_ova", "vm/wazuh-5.0.0-latest.ova"),
    ("wazuh_ova_sha512", "vm/wazuh-5.0.0-latest.ova.sha512"),
))


def quiet(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        r = fn(*a, **k)
    return r, buf.getvalue()


# ================================================================================================ item 1
class _Kept(E18._Retention):
    """The loader as migrate.sh runs it since E20: with the record of the policy version every index was handled at,
    kept across imports (each import has its own state folder)."""

    def setUp(self):
        super().setUp()
        self.rec = os.path.join(self.t, "alerts-retention-record.json")

    def run_hl(self, cmd, bundle, state, retention, record=True):
        HL = self.HL
        argv = ["history_load.py", cmd, "--bundle", bundle, "--state-dir", state, "--cluster-name", "wazuh", "--agent-ids",
                "not-carried", "--retention", retention, "--workers", "1", "--breaker-max", "0", "--add"]
        if record:
            argv += ["--retention-record", self.rec]
        tmpl = {"index_patterns": [HL.MAIN_PREFIX + "*"], "template": {"mappings": {"_meta": dict(HL.MARK)}}}
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(HL, "Api", lambda a: self.mem), \
                mock.patch.object(HL, "build_template", lambda api, b, p, ids, reg=None: (dict(tmpl, template={"mappings": {"_meta": dict(HL.MARK, wazuh_migration_bundle=b.man["bundle_id"])}}), 1, {})), \
                mock.patch.object(HL, "url_is_local", lambda u: False), mock.patch.object(HL, "ISM_POLL_S", 0.01, create=True), \
                contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            try:
                HL.main()
                rc = 0
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else 1
        return rc, buf.getvalue()

    def policy_version(self):
        return self.mem.pol_seq.get(self.HL.POLICY)


class AnUnchangedRetentionWritesNothingItem1(_Kept):
    """E20-aio-same 1: import 2, a few minutes after import 1 with the same 90 days, wrote the policy again (a new
    version) and moved every month ISM had not started yet; the screen said "4 months loaded earlier get it within a few
    minutes". E19 passed only because its third import came 10 minutes later (ISM had started the months)."""

    def test_an_unchanged_import_minutes_later_writes_no_policy_and_moves_nothing(self):
        b1, b2 = self.bundles()
        self.assertEqual(self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")[0], 0)
        self.a_minute_later()                                       # ISM has not started the months yet
        v = self.policy_version()
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "90d")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.policy_version(), v, out)             # not written again
        self.assertNotRegex(out, r"(?m)^(LATER|UNCHECKED) ")         # nothing for the screen
        self.assertNotIn("moved", out)
        self.assertEqual(self.mem.change, {})
        self.assertIn("unchanged, not written again", out)
        self.mem.ism_run()
        self.assertTrue(self.ages())
        self.assertEqual(self.ages(), dict.fromkeys(self.ages(), "90d"))

    def test_a_real_change_still_reaches_the_months_not_started_and_a_third_import_moves_nothing(self):
        """B6's fix kept: 400d a minute after 90d moves them; a third import with 400d, before ISM's check, moves nothing"""
        b1, b2 = self.bundles()
        self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")
        self.a_minute_later()
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "400d")
        self.assertEqual(rc, 0, out)
        self.assertEqual(sorted(set(re.findall(r"(?m)^LATER (\S+)$", out))), self.legacy(), out)
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s3"), "400d")
        self.assertEqual(rc, 0, out)
        self.assertNotRegex(out, r"(?m)^LATER ")
        self.mem.ism_run()
        self.assertEqual(self.ages(), dict.fromkeys(self.ages(), "400d"))

    def test_a_month_an_earlier_run_could_not_check_is_moved_by_the_next_import(self):
        """the record is removed when a month could not be checked: the next import with the same retention moves it"""
        b1, b2 = self.bundles()
        self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")
        self.a_minute_later()
        real = self.mem.handle

        def refuse(method, path, body):
            if path.startswith(("/_plugins/_ism/change_policy/", "/_plugins/_ism/remove/")):
                n = path.split("?")[0].rsplit("/", 1)[1]
                return 200, {"updated_indices": 0, "failures": True, "failed_indices": [{"index_name": n, "reason": "busy"}]}
            return real(method, path, body)
        self.mem.handle = refuse
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "400d")
        self.assertRegex(out, r"(?m)^UNCHECKED ")
        self.assertFalse(os.path.exists(self.rec))
        self.mem.handle = real
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s3"), "400d")
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"(?m)^LATER ")
        self.mem.ism_run()
        self.assertEqual(self.ages(), dict.fromkeys(self.ages(), "400d"))

    def test_without_the_record_the_months_not_started_are_moved_as_before(self):
        """guard: no record (an import by an earlier tool, or a run stopped before its moves): moved, never assumed"""
        b1, b2 = self.bundles()
        self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d", record=False)
        self.a_minute_later()
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "90d", record=False)
        self.assertEqual(rc, 0, out)
        self.mem.ism_run()
        self.assertEqual(self.ages(), dict.fromkeys(self.ages(), "90d"))

    def test_the_policy_as_ism_returns_it_is_compared_by_its_retention(self):
        """ISM adds its own fields (an action's retry, ids, times): the same retention is still the same"""
        HL = self.HL
        a = mock.Mock(retention="90d")
        pol = HL.policy_body(a)
        self.mem.policies[HL.POLICY] = json.loads(json.dumps(pol["policy"]))
        self.mem.pol_seq[HL.POLICY] = 7
        s, o = self.mem("GET", "/_plugins/_ism/policies/%s" % HL.POLICY)
        self.assertIn("retry", json.dumps(o))
        self.assertTrue(HL.same_policy(o, pol))
        self.assertFalse(HL.same_policy(o, HL.policy_body(mock.Mock(retention="400d"))))


class TheArchivesTooItem1(_Kept):
    """The same for the archives (load_unchanged.py): the policy was written again on every import."""
    setUp = B1.ArchivesLoad.setUp
    IDX = "wazuh-legacy-4x-archives-%s" % __import__("datetime").date.today().strftime("%Y.%m")

    def run_lu(self, bundle, state, retention):
        rec = os.path.join(self.t, "archives-retention-record.json")
        return B1.ArchivesLoad.run_lu(self, bundle, state, "--add", "--retention", retention, "--retention-record", rec)

    def bundle(self, name, ids):
        import datetime
        return B1.history_bundle(os.path.join(self.t, name), {"wazuh-archives-4.x-%s.01" % datetime.date.today().strftime("%Y.%m"): ids}, name)

    def test_an_unchanged_import_minutes_later_writes_no_policy_and_moves_nothing(self):
        self.assertEqual(self.run_lu(self.bundle("a1", ["x1"]), os.path.join(self.t, "s1"), "365d")[0], 0)
        self.a_minute_later()
        v = dict(self.mem.pol_seq)
        rc, err = self.run_lu(self.bundle("a2", ["x1", "x2"]), os.path.join(self.t, "s2"), "365d")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.mem.pol_seq, v, err)
        self.assertEqual(self.mem.change, {}, err)
        self.assertNotIn("moved to the retention", err)
        self.assertIn("unchanged (365d), not written again", err)
        self.mem.ism_run()
        self.assertEqual(self.mem.runs_age(self.IDX), "365d")

    def test_a_real_change_still_moves_it(self):
        """guard (B6)"""
        self.run_lu(self.bundle("a1", ["x1"]), os.path.join(self.t, "s1"), "365d")
        self.a_minute_later()
        rc, err = self.run_lu(self.bundle("a2", ["x1", "x2"]), os.path.join(self.t, "s2"), "400d")
        self.assertEqual(rc, 0, err)
        self.mem.ism_run()
        self.assertEqual(self.mem.runs_age(self.IDX), "400d")


class TheImportPassesTheRecordItem1(_Lab):
    def test_both_loaders_get_a_record_kept_across_imports(self):
        f, _ = self.export()
        self.import_(f)
        home = os.path.join(self.lab.home(self.lab.v5root), "import")
        v5 = self.v5()
        for k, name in (("history_args", "alerts-retention-record.json"), ("archives_args", "archives-retention-record.json")):
            a = v5.get(k) or []
            self.assertIn("--retention-record", a, k)
            self.assertEqual(a[a.index("--retention-record") + 1], os.path.join(home, name))


# ================================================================================================ item 2
class ThePackageLocationComparedNormalisedItem2(unittest.TestCase):
    """E20-aio-same 2: --packages https://X/ after a run that set X without the scheme (as read from the list) restarted
    the manager on a run with nothing to upgrade."""

    def conf(self, repo):
        d = tempfile.mkdtemp(prefix="e20-tm-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "wazuh-manager.conf")
        open(p, "w").write("<ossec_config>\n  <task-manager>\n    <wpk_repository>%s</wpk_repository>\n  </task-manager>\n</ossec_config>\n" % repo)
        return p

    def test_the_same_place_written_another_way_is_not_written_again(self):
        p = self.conf("packages-dev.example/nightly/5.0.0/wpk/")
        before = open(p).read()
        for r in ("https://packages-dev.example/nightly/5.0.0/wpk/", "https://Packages-Dev.example/nightly/5.0.0/wpk",
                  "packages-dev.example/nightly/5.0.0/wpk"):
            rc, _ = quiet(MH.task_manager_repo, p, r)
            self.assertEqual(rc, 0, r)
        self.assertEqual(open(p).read(), before)

    def test_another_place_is_written(self):
        """guard"""
        for r in ("https://other-dev.example/nightly/5.0.0/wpk/", "http://packages-dev.example/nightly/5.0.0/wpk/"):
            p = self.conf("packages-dev.example/nightly/5.0.0/wpk/")
            rc, _ = quiet(MH.task_manager_repo, p, r)
            self.assertEqual(rc, 10, r)


class NoRestartWithNothingToUpgradeItem2(E19._Upgrade):
    def restarts(self):
        try:
            return open(os.path.join(self.lab.v5root, "fake", "calls.log")).read().count("systemctl restart wazuh-manager")
        except OSError:
            return 0

    def list_(self, text):
        open(os.path.join(self.lab.v5root, "root", "artifact_urls.yaml"), "w").write(text)

    def test_the_lab_case_the_location_with_its_scheme_after_the_list(self):
        self.list_(E19.NIGHTLY + 'wazuh_wpk_agent_x86_64_rpm: "https://packages-dev.example/nightly/5.0.0/wpk/linux/rpm/x86_64/a.wpk"\n')
        self.connect("001", "002")
        rc, out = self.upgrade()
        self.assertEqual(rc, 0, out)
        self.assertIn("The agent packages: packages-dev.example/nightly/5.0.0/wpk/ (read from ", out)
        n = self.restarts()
        rc, out = self.upgrade("--packages", "https://packages-dev.example/nightly/5.0.0/wpk/")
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
        self.assertEqual(rc, 0, out)
        self.assertIn("restarted once to use this package location", out)


# ================================================================================================ item 5 (J2)
class TheWpkGuessWithOvaLinesJ2(unittest.TestCase):
    """E20-cluster-rpm J2: tonight's list with its wpk lines removed: no wpk/ address proposed, because two OVA lines
    sit under nightly/5.0.0/vm/ ("an address in no known package folder")."""

    def guess(self, text):
        d = tempfile.mkdtemp(prefix="e20-wpk-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "artifact_urls.yaml")
        open(p, "w").write(text)
        return quiet(MH.wpk_guess, p)[0], quiet(MH.wpk_guess, p)[1].strip()

    def test_tonights_list_shape_gives_the_wpk_folder_of_its_build(self):
        self.assertEqual(len(NOWPK.splitlines()), 33)
        self.assertEqual(self.guess(NOWPK), (0, H + "/wpk/"))

    def test_never_packages_wazuh_com_nor_two_places(self):
        """guard"""
        self.assertEqual(self.guess(NOWPK.replace("https://packages-dev.example/nightly/5.0.0", "https://packages.wazuh.com/5.x"))[0], 1)
        self.assertEqual(self.guess(NOWPK + 'wazuh_x: "https://elsewhere.example/nightly/5.0.0/yum/x.rpm"\n')[0], 1)
        self.assertEqual(self.guess(NOWPK + 'wazuh_x: "https://packages-dev.example/nightly/5.0.1/yum/x.rpm"\n')[0], 1)
        self.assertEqual(E19.TheLikelyPlaceA1.guess(self, E19.NIGHTLY), (0, "https://packages-dev.example/nightly/5.0.0/wpk/"))


class TheStopProposesTheFolderJ2(E19._Upgrade):
    def test_the_stop_proposes_it_with_tonights_list(self):
        p = os.path.join(self.lab.v5root, "root", "artifact_urls.yaml")
        open(p, "w").write(NOWPK)
        self.connect("001")
        rc, out = self.upgrade()
        self.assertEqual(rc, 2, out)
        self.assertIn("most likely in %s/wpk/. To use that: sudo " % H, out)


# ================================================================================================ item 7 (J3)
class WhereTheKeptLocationCameFromJ3(E19._Upgrade):
    """E20-cluster-rpm J3: "(the location given on an earlier run)" when the earlier run had read it from the list."""

    def home(self):
        return os.path.join(self.lab.home(self.lab.v5root), "import")

    def test_read_from_the_list(self):
        open(os.path.join(self.lab.v5root, "root", "artifact_urls.yaml"), "w").write(
            E19.NIGHTLY + 'wazuh_wpk_agent_x86_64_rpm: "https://packages-dev.example/nightly/5.0.0/wpk/linux/rpm/x86_64/a.wpk"\n')
        self.connect("001")
        self.upgrade()
        self.connect("001", "002")
        rc, out = self.upgrade()
        self.assertIn("The agent packages: packages-dev.example/nightly/5.0.0/wpk/ (read from the 5.x package list on an earlier run).", out)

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


# ================================================================================================ items 3/8, 4, 6
class OneRecipesFolderJ4(_Lab):
    """E20-aio-same 3 (J4): the review question named work/ruleset-build/out/recipes, the report
    work/ruleset-migration/out/recipes."""

    def test_the_question_and_the_report_name_one_folder(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_RMIG_RECIPE="1")
        self.assertEqual(rc, 3, out)
        home = os.path.join(self.lab.home(self.lab.v5root), "import")
        want = os.path.join(home, "reports", "recipes")
        d = json.load(open(os.path.join(home, "decisions.json")))
        self.assertEqual(d["ruleset-hints"]["review"]["recipes"], want)
        self.assertTrue(os.path.isfile(os.path.join(want, "rule-100203.md")))
        E14.answer_all(self.lab)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_RMIG_RECIPE="1", FAKE_RMIG_REPRODUCED="1", FAKE_RMIG_NO_SAMPLE="1")
        self.assertEqual(rc, 3, out)
        t = open(os.path.join(home, "reports", "ruleset-report.md")).read()
        self.assertIn("the written steps for each one are in %s." % want, t)
        self.assertNotIn("/work/ruleset-", t)
        self.assertTrue(os.path.isfile(os.path.join(want, "rule-100203.md")))


class SwitchedOnIfYouSayYesItem4(_Lab):
    """E20-aio-same 4: at the activation question the report's Migrated row already said the import "switches them on"."""

    def report(self, home):
        return open(os.path.join(home, "reports", "ruleset-report.md")).read()

    def at_the_question(self):
        f, _ = self.export()
        self.lab.import_(f, "--passphrase-file", self.pf)
        E14.answer_all(self.lab)
        env = dict(FAKE_RMIG_REPRODUCED="1", FAKE_RMIG_NO_SAMPLE="1")
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **env)
        self.assertEqual(rc, 3, out)
        return f, env, os.path.join(self.lab.home(self.lab.v5root), "import")

    def answer(self, home, action):
        dec = os.path.join(home, "decisions.json")
        d = json.load(open(dec))
        for e in d["ruleset-activate"]:
            e["action"] = action
        json.dump(d, open(dec, "w"))

    def test_until_the_answer_then_the_result(self):
        f, env, home = self.at_the_question()
        t = self.report(home)
        self.assertIn("switched on if you say yes", t)
        self.assertNotIn("switches them on", t)
        self.answer(home, "test")
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **env)
        self.assertEqual(rc, 0, out)
        t = self.report(home)
        self.assertIn("not switched on, as you chose", t)
        self.assertNotIn("if you say yes", t)

    def test_switched_on_after_yes(self):
        f, env, home = self.at_the_question()
        self.answer(home, "activate")
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **env)
        self.assertEqual(rc, 0, out)
        t = self.report(home)
        self.assertIn("checked against your old alerts and switched on.", t)
        self.assertNotIn("if you say yes", t)


class TheNameLineJ1(unittest.TestCase):
    """E20-cluster-rpm J1: 180-182 characters with the "ID (name): " prefix."""

    def line(self, prefix, ip, name):
        return prefix + FU.NAME_WORDS % (ip, prefix[:3], name) + "; it stays on 4.x until then"

    def test_under_180_for_the_lab_and_for_long_addresses_and_names(self):
        for prefix, ip, name in (("002 (acme-w-02): ", "198.51.100.12", "mgr2.acme.lab"),
                                 ("003 (acme-win-01): ", "198.51.100.12", "mgr2.acme.lab"),
                                 ("003 (acme-win-01): ", "255.255.255.255", "mgr2.acme.lab"),
                                 ("004 (acme-db-0004): ", "255.255.255.255", "manager2.acme.lab")):
            ln = self.line(prefix, ip, name)
            self.assertLess(len(ln), 180, (len(ln), ln))
            self.assertTrue(ln.startswith(prefix + "change its manager address to " + ip))

    def test_the_gate_says_it(self):
        import subprocess
        st = {"agents": {"002": {"name": "acme-w-02", "state": "skipped",
                                 "reason": FU.NAME_WORDS % ("198.51.100.12", "002", "mgr2.acme.lab")}}}
        d = tempfile.mkdtemp(prefix="e20-gate-")
        self.addCleanup(shutil.rmtree, d, True)
        src = open(os.path.join(SRC, "migrate.sh")).read()
        py = re.search(r"ag_gate\(\) \{.*?<<'EOF'\n(.*?)\nEOF\n", src, re.S).group(1)
        for n, c in (("st", json.dumps(st)), ("trust", ""), ("facts", "{}"), ("pre", "")):
            open(os.path.join(d, n), "w").write(c)
        r = subprocess.run([sys.executable, "-I", "-", *(os.path.join(d, n) for n in ("st", "trust", "facts")), "./wazuh-migrate.sh",
                            os.path.join(d, "pre")], input=py, capture_output=True, text=True)
        line = [l for l in r.stdout.splitlines() if l.startswith("agent 002")][0]
        shown = "002 (acme-w-02): " + re.sub(r"^agent 002 +acme-w-02 +", "", line)
        self.assertLess(len(shown), 180, shown)
        self.assertTrue(shown.endswith("; it stays on 4.x until then"), shown)


# ================================================================================================ item 6 (decision of 2026-11-29)
class NameAgentsMayBeUpgradedByHandItem6(E19._Upgrade):
    """design decision, 2026-11-29: agents that use a name stay as now (upgraded only with --agents-moved IDs), but the
    person may instead upgrade them by hand later, without the tool: one short line says so, and a later run reports
    such an agent as already on Wazuh 5.x, never asks it and never names it in the to-do lines."""

    def test_one_line_after_the_name_lines(self):
        self.connect("001", "002")
        # B10 (J-C): the short screen: the agent in the To do list, then the by-hand line once
        rc, scr = self.upgrade(FAKE_NAME_AGENTS="002:mgr2.acme.lab")
        self.assertEqual(rc, 0, scr)
        self.assertEqual(scr.count('\n  You can also upgrade 002 by hand, without this tool (README, "Upgrading an agent by hand").\n'), 1, scr)
        # B11 (E23 F8): "002 (db-01) uses the name ...: change its manager address ..., then run: COMMAND"
        self.assertRegex(scr, r"To do later:\n  1\. 002 \(db-01\) uses the name mgr2\.acme\.lab: change its manager address [^\n]*"
                              r"--agents-moved 002\n  You can also upgrade 002 by hand")
        # the long output keeps each agent's line and its by-hand line after them
        rc, out = self.upgrade_long(FAKE_NAME_AGENTS="002:mgr2.acme.lab")
        self.assertEqual(rc, 0, out)
        lines = [re.sub(r"^\[[^]]*\] ?", "", l) for l in out.splitlines()]
        k = [i for i, l in enumerate(lines) if l.startswith("   002 (db-01): change its manager address")]
        self.assertEqual(len(k), 1, out)
        self.assertLess(len(lines[k[0]].strip()), 180, lines[k[0]])
        self.assertTrue(lines[k[0]].endswith("; it stays on 4.x until then"), lines[k[0]])
        h = [i for i, l in enumerate(lines) if l == "   You can also upgrade 002 by hand later, without this tool (README, step 4)."]
        self.assertEqual(len(h), 1, out)
        self.assertGreater(h[0], k[0], out)          # right after the agents' lines
        self.assertTrue(all(re.match(r"^   \d{3} \(", l) for l in lines[k[0]:h[0]]), out)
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
        self.lab.set_world(lambda w: w["v5"]["agents"]["002"].__setitem__(2, "5.0.0"))     # upgraded by hand
        rc, out = self.upgrade_long(FAKE_NAME_AGENTS="002:mgr2.acme.lab")       # B10: the long output keeps each agent's line
        self.assertEqual(rc, 0, out)
        self.assertIn("002 (db-01): already on Wazuh 5.x and connected securely to your manager", out)
        self.assertNotIn("change its manager address", out)
        self.assertNotIn("by hand", out)
        self.assertNotIn("waiting for", out)
        home = os.path.join(self.lab.home(self.lab.v5root), "import")
        st = json.load(open(os.path.join(home, "fleet", "upgrade-state.json")))["agents"]["002"]
        self.assertEqual(st["state"], "already-target")
        logs = sorted(x for x in os.listdir(os.path.join(home, "logs")) if re.match(r"run-\d+\.log$", x))
        self.assertNotIn("[002] upgraded", open(os.path.join(home, "logs", logs[-1])).read())


if __name__ == "__main__":
    unittest.main()
