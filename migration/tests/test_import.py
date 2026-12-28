"""The import: its steps and their order, a second import of a newer file, a cut import that resumes, the identity stage
(users, keys, the agents' records), the dashboards and the 5.x content feed."""
from unittest import mock
import contextlib
import fakehost
import hashlib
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
import urllib.error
import urllib.parse

from cases import (_ScreensLab, _C as _CL, _Lab, _Lab_2, _ts, after_agents, answer_all_2 as answer_all, BY_ID, DEFAULT,
    EQUAL, FIRST_LOAD, H_3 as H, H_13, H_7, INTERRUPTED, IS_2 as IS, IS_3, IS_4, IS_7, IS_8, journal_order, newer_4x,
    NF_3 as NF, PASS, PUBLISHED_WPK, quiet_2 as quiet, quiet as quiet_2, RESTART, sequence, SHORT, SRC, START, VS, WPK,
    write_2 as write, write as write_2)


class SecondImportKeepsItsUsers(_Lab):
    def test_a_second_import_does_not_refuse_the_users_the_first_one_created(self):
        f, _ = self.export()
        self.import_(f)
        st = os.path.join(self.lab.home(self.lab.v5root), "import", "indexer-import-state.json")
        self.assertTrue(os.path.isfile(st))                         # the record outlives the file's content
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("b3"))
        f2, _ = self.export()
        rc, out = self.import_(f2)
        self.assertNotIn("refused          ", out)
        self.assertIn("indexer stage import: 1 user(s), 0 refused", open(os.path.join(self.lab.home(self.lab.v5root), "import", "logs", "indexer-stage-import.log")).read())
        os.unlink(st)                                               # without the record: refused, as in the lab
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("b4"))
        f3, _ = self.export()
        rc, out = self.import_(f3, ok=False)
        self.assertNotEqual(rc, 0)
        self.assertIn("refused          internalusers/analyst", out)


class ALaterUsersImportNeverDeletesWithoutAWord(_Lab):
    """QA: a later users import (export again, or a second 4.x) replaced the whole Wazuh 5.0.4 Server API database and
    deleted the users, roles and policies made on Wazuh 5.0.4, with exit 0 and no word. Each import now keeps the database
    it replaces (timestamped, root only) and names what the file does not hold, on screen and in the To do list."""

    def rbac(self, root):
        return os.path.join(root, "var/wazuh-manager/api/configuration/security/rbac.db") if root == self.lab.v5root else \
            os.path.join(root, "var/ossec/api/configuration/security/rbac.db")

    def test_the_users_made_on_wazuh_5_are_named_and_kept_in_a_copy(self):
        import glob, sqlite3
        f, out = self.export()
        rc, out = self.import_(f)
        self.assertIn("Server API: the users, roles and policies Wazuh 5.0.4 had are kept in /var/wazuh-manager/api/configuration/"
                      "security/rbac.db.before-import-", out)
        self.assertIn("Kept to go back, root only: /var/wazuh-manager/api/configuration/security/rbac.db.pre-migration, "
                      "/var/wazuh-manager/api/configuration/security/rbac.db.before-import-", out)
        c = sqlite3.connect(self.rbac(self.lab.v5root))
        c.execute("INSERT INTO users VALUES (150, 'created-on-5x', 'pbkdf2:sha256:600000$eeee$ffff')")
        c.commit(); c.close()
        c = sqlite3.connect(self.rbac(self.lab.v4root))
        c.execute("INSERT INTO users VALUES (101, 'added-on-4x-later', 'pbkdf2:sha256:600000$gggg$hhhh')")
        c.commit(); c.close()
        time.sleep(1.1)                                               # the copies are named by the second
        f2, _ = self.export("--only", "users")
        rc, out = self.import_(f2, "--only", "users")
        self.assertIn("Server API: Wazuh 5.0.4 had users, roles or policies this file does not hold, now replaced (users "
                      "created-on-5x). A copy of them is kept: /var/wazuh-manager/api/configuration/security/rbac.db.before-import-", out)
        copies = sorted(glob.glob(self.rbac(self.lab.v5root) + ".before-import-*"))
        self.assertEqual(len(copies), 2)
        self.assertEqual(os.stat(copies[-1]).st_mode & 0o777, 0o600)
        c = sqlite3.connect(copies[-1])
        self.assertIn(("created-on-5x",), c.execute("SELECT username FROM users").fetchall())
        c.close()
        report = open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read()
        self.assertIn("The users import replaced the Server API users, roles and policies Wazuh 5.0.4 had, and these are not in the "
                      "file: users created-on-5x.", report)
        self.assertIn("rbac.db.before-import-", report.split("## Copies kept to go back", 1)[1])


class DashboardsDoNotWaitForTheAlerts(_Lab):
    def test_the_dashboards_are_loaded_when_the_alerts_part_fails(self):
        f, _ = self.export()
        rc, out = self.import_(f, ok=False, FAKE_HISTORY_FAIL="1")
        self.assertNotEqual(rc, 0)
        self.assertIn('Stopped: something went wrong in "alerts: load"', out)
        self.assertEqual(sorted(self.v5()["saved_objects"]), ["d-1", "v-1"])
        rc, out = self.import_(f)                                    # the rerun finishes the alerts; dashboards not again
        self.assertTrue(self.v5()["alias"])
        self.assertEqual(sorted(self.v5()["saved_objects"]), ["d-1", "v-1"])


class KeptCopiesNamed(_Lab):
    def test_the_copies_the_import_kept_are_named_and_root_only(self):
        f, _ = self.export()
        rc, out = self.import_(f)
        self.assertIn("Kept to go back, root only: /var/wazuh-manager/api/configuration/security/rbac.db.pre-migration", out)
        self.assertEqual(os.stat(os.path.join(self.lab.v5root, "var/wazuh-manager/api/configuration/security/rbac.db.pre-migration")).st_mode & 0o777, 0o600)


class TheKeptCopiesAreRootsOnly(_Lab):
    """QA (E32): the screen, the report and the guide call the kept rbac.db copies "root only", but the copy kept the owner
    wazuh-manager (cp -p), so that user could read it too. Every kept copy is now root:root, mode 600."""

    def test_every_kept_copy_is_given_to_root(self):
        write_2(os.path.join(self.lab.bin, "chown"), '#!/usr/bin/env bash\necho "chown $*" >> "$WM_ROOT/fake/calls.log"\n', 0o755)
        f, _ = self.export()
        rc, out = self.import_(f)
        self.assertIn("Kept to go back, root only:", out)
        calls = open(os.path.join(self.lab.v5root, "fake", "calls.log")).read().splitlines()
        sec = os.path.join(self.lab.v5root, "var/wazuh-manager/api/configuration/security")
        bk = [l for l in calls if l.startswith("chown root:root %s/rbac.db.before-import-" % sec)]
        self.assertTrue(bk, [l for l in calls if l.startswith("chown")])
        self.assertIn("chown root:root %s/rbac.db.pre-migration" % sec, calls)
        for p in [os.path.join(sec, "rbac.db.pre-migration")] + [l.split(" ", 2)[2] for l in bk]:
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o600, p)

    def test_the_copy_does_not_keep_the_owner_of_the_database(self):
        """the copy is made by root without -p: owned by whoever runs the import (root), never the database's owner"""
        sh = open(os.path.join(SRC, "migrate.sh")).read()
        fn = sh[sh.index("im_users_api() {"):]
        fn = fn[:fn.index("\n}\n")]
        self.assertNotRegex(fn, r"cp -p [^\n]*rbac|cp -p \"\$db\"")
        self.assertIn('root_copy "$db" "$bk"', fn)


class OneBrokenGroupFileEndToEnd(_Lab_2):
    """QA (one group with a malformed agent.conf blocked every agent): the export says it, the import registers every
    agent and carries the group without that file, and the To do list names the group."""

    def test_every_agent_is_registered_and_the_group_is_named(self):
        import sqlite3
        o = os.path.join(self.lab.v4root, "var", "ossec")
        write(os.path.join(o, "etc", "shared", "bad-xml", "agent.conf"),
              "<agent_config>\n  <localfile>\n    <location>/var/log/broken.log\n  </localfile>\n</agent_config>\n")
        c = sqlite3.connect(os.path.join(o, "queue", "db", "global.db"))
        c.execute("INSERT INTO `group` VALUES (9, 'bad-xml')")
        c.execute("INSERT INTO belongs VALUES (2, 9, 1)")
        c.commit()
        c.close()
        f, out = self.export()
        self.assertIn("Group bad-xml: its agent.conf is not well-formed XML (line 4): the import carries the group and its agents "
                      "without it.", out)
        out = self.import_ok(f)
        v5 = self.v5()
        self.assertEqual(sorted(v5["agents"]), sorted(self.lab.agents))
        self.assertIn("bad-xml", v5["groups"])
        report = open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read()
        self.assertIn("The agent group bad-xml was carried without its agent.conf, which is not well-formed XML (line 4)", report)
        self.assertIn("The agent group bad-xml was carried without its agent.conf", out)


class CommonFimAttributesInAGroupEndToEnd(_Lab_2):
    """QA: the default import (no flags) of a 4.x with QA's two groups (report_changes; whodata, recursion_level, tags and
    <ignore type="sregex">) looped on the tool's refused answer 30 times and loaded nothing (exit 3). It finishes in one
    run, nothing refused, and the plan carries each group file as it was, the FIM ignore entry included."""

    def test_the_default_import_finishes_and_carries_the_groups(self):
        import sqlite3
        from test_settings import QA_FIM_GROUPS
        o = os.path.join(self.lab.v4root, "var", "ossec")
        c = sqlite3.connect(os.path.join(o, "queue", "db", "global.db"))
        for k, (g, body) in enumerate(sorted(QA_FIM_GROUPS.items()), 21):
            write(os.path.join(o, "etc", "shared", g, "agent.conf"), body)
            c.execute("INSERT INTO `group` VALUES (?, ?)", (k, g))
            c.execute("INSERT INTO belongs VALUES (2, ?, ?)", (k, k - 20))
        c.commit()
        c.close()
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **DEFAULT)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("REFUSED", out)
        self.assertNotIn("came back", out)
        self.assertIn("fim-attrs", self.v5()["groups"])
        d = json.load(open(os.path.join(self.lab.home(self.lab.v5root), "import", "decisions.json")))
        post = d.get("groups-post-upgrade") or {}
        for g in sorted(QA_FIM_GROUPS):          # B24: the attributes are ones the Wazuh 5.0.4 agent reads: no entry at all
            self.assertEqual(post.get(g) or {}, {}, g)
        self.assertNotIn("does not know", out)


class EveryFimOptionInAGroupEndToEnd(_Lab_2):
    """B24: the default import of a 4.x whose groups set every syscheck option and attribute the Wazuh 5.0.4 agent reads,
    and one option it does not read: no question about the first, no "does not know" line; the other is left out by the
    tool and the To do later (report and screen) names it with its group."""

    def test_the_default_import_carries_them_and_names_the_one_left_out(self):
        import sqlite3
        from test_settings import FIM_GROUPS, FIM_UNREAD, FIM_UNREAD_TODO
        o = os.path.join(self.lab.v4root, "var", "ossec")
        c = sqlite3.connect(os.path.join(o, "queue", "db", "global.db"))
        for k, (g, body) in enumerate(sorted(FIM_GROUPS.items()) + [FIM_UNREAD], 21):
            write(os.path.join(o, "etc", "shared", g, "agent.conf"), body)
            c.execute("INSERT INTO `group` VALUES (?, ?)", (k, g))
            c.execute("INSERT INTO belongs VALUES (2, ?, ?)", (k, k - 20))
        c.commit()
        c.close()
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **DEFAULT)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("REFUSED", out)
        self.assertNotIn("does not know", out)
        d = json.load(open(os.path.join(self.lab.home(self.lab.v5root), "import", "decisions.json")))
        for sec in ("groups-pre-upgrade", "groups-post-upgrade"):
            for g in FIM_GROUPS:
                self.assertEqual((d.get(sec) or {}).get(g) or {}, {}, (sec, g))
        (k, e), = d["groups-post-upgrade"]["fim-unread"].items()
        self.assertEqual((k.rsplit("/", 1)[-1], e["action"], e["decided_by"]), ("future_fim_option[1]", "omit", "tool-recommended"))
        report = open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read()
        todo = report.split("## To do later", 1)[1].split("\n## ", 1)[0]
        self.assertIn(FIM_UNREAD_TODO, todo)
        self.assertIn(FIM_UNREAD_TODO, out)
        for g in FIM_GROUPS:
            self.assertNotIn("Agent group %s:" % g, report)


class TheExportLogNeverContradictsWhatTheImportDoes(_Lab_2):
    """QA (E32): the export log still carried the identity tool's own words, "'import' will refuse it ... export again"
    for a short enrollment password and "it is carried as is, and the 5.0 manager will refuse it at import" for a group
    agent.conf that is not well-formed, while the import keeps the Wazuh 5.0.4 password and carries the group without that
    file. The lines now say what the import does (the identity tool itself is not changed)."""

    def test_the_short_password_and_the_broken_group_file_are_said_as_the_import_does(self):
        import sqlite3
        o = os.path.join(self.lab.v4root, "var", "ossec")
        write(os.path.join(o, "etc", "authd.pass"), "Wazuh12345\n")
        write(os.path.join(o, "etc", "shared", "bad-xml", "agent.conf"),
              "<agent_config>\n  <localfile>\n    <location>/var/log/broken.log\n  </localfile>\n</agent_config>\n")
        c = sqlite3.connect(os.path.join(o, "queue", "db", "global.db"))
        c.execute("INSERT INTO `group` VALUES (9, 'bad-xml')")
        c.execute("INSERT INTO belongs VALUES (2, 9, 1)")
        c.commit()
        c.close()
        f, out = self.export()
        home = self.lab.home(self.lab.v4root)
        logs = [os.path.join(r, n) for r, _, ns in os.walk(home) for n in ns if n.endswith(".log")]
        idlog = [p for p in logs if os.path.basename(p) == "identity-export.log"]
        self.assertEqual(len(idlog), 1, logs)
        for text in [out] + [open(p, errors="replace").read() for p in logs]:
            self.assertNotIn("'import' will refuse it", text)
            self.assertNotIn("will refuse it at import", text)
        said = open(idlog[0]).read()
        self.assertIn("note: the 4.x enrollment password is shorter than 16 bytes, which Wazuh 5.0.4 does not accept: the import "
                      "keeps the Wazuh 5.0.4 password and registers the agents with their keys", said)
        self.assertIn("- group 'bad-xml': agent.conf is not well-formed XML: the import carries the group and its agents without it", said)
        self.assertIn("note: the 4.x enrollment password is shorter than 16 bytes", out)

    def test_the_guide_pages_it_names_are_not_named(self):
        """RC 3 testing: the identity tool's "See the migration guide "<title>"" named pages the published guide does not
        have (Integratord to notifications plugin, Migrating Syslog Input to Logcollector with rsyslog, ...); the line now
        says where the import says what to set up. Here an integration and a syslog listener."""
        conf = os.path.join(self.lab.v4root, "var", "ossec", "etc", "ossec.conf")
        with open(conf, "a") as h:
            h.write("<ossec_config>\n  <integration>\n    <name>slack</name>\n    <hook_url>https://hooks.example/x</hook_url>\n"
                    "  </integration>\n  <remote>\n    <connection>syslog</connection>\n    <port>514</port>\n"
                    "    <allowed-ips>192.0.2.0/24</allowed-ips>\n  </remote>\n</ossec_config>\n")
        f, out = self.export()
        home = self.lab.home(self.lab.v4root)
        said = "".join(open(os.path.join(r, n), errors="replace").read() for r, _, ns in os.walk(home) for n in ns
                       if n == "identity-export.log")
        for what in ("integrations (Slack, PagerDuty, VirusTotal...) stop", "the manager stops receiving syslog from network devices"):
            self.assertRegex(said, r"(?m)^.*4\.x ossec\.conf: %s.*\(\d+ block\(s\)\)\. The import's To do list says what to set up on "
                                   r"Wazuh 5\.0\.\d+\.$" % re.escape(what))
        self.assertNotIn("See the migration guide", said + out)

    def test_other_lines_of_the_identity_tool_are_left_as_they_are(self):
        """guard: only those two lines are rewritten"""
        sh = open(os.path.join(SRC, "migrate.sh")).read()
        fn = sh[sh.index("identity_words() {"):sh.index("\nex_agents() {")]
        t = tempfile.mkdtemp(prefix="b21-idwords-")
        self.addCleanup(shutil.rmtree, t, True)
        log = os.path.join(t, "identity-export.log")
        keep = ("  agents   4\n  - group 'acme-web': <client_buffer> is ignored by 5.0 agents.\n"
                "WARNING: something else the identity tool says.\n")
        write(log, keep)
        subprocess.run(["bash", "-c", fn + "\nidentity_words \"$1\"", "x", log], check=True)
        self.assertEqual(open(log).read(), keep)


class AShortEnrollmentPasswordNeverBlocksTheAgents(_Lab_2):
    """QA: a 4.x enrollment password under 16 bytes (allowed on 4.x, common) stopped the agents part with exit 4 on every
    run, after Wazuh 4.x was gone. With agents, the import now does as it does without them: the agents are registered
    with their keys, Wazuh 5.0.4 keeps its own password, and the screen, the report and the To do list say so. The export
    says it while Wazuh 4.x is still there."""

    def test_the_agents_are_registered_and_the_password_is_said(self):
        o = os.path.join(self.lab.v4root, "var", "ossec", "etc", "authd.pass")
        write(o, "Wazuh12345\n")
        f, out = self.export()
        self.assertIn("Your enrollment password is 10 characters; Wazuh 5.0.4 needs at least 16, so the import keeps the Wazuh "
                      "5.0.4 one", out)
        out = self.import_ok(f)
        self.assertEqual(sorted(self.v5()["agents"]), sorted(self.lab.agents))
        self.assertNotIn("BLOCKER", out)
        self.assertIn("Your Wazuh 4.x enrollment password is 10 characters, shorter than the 16 Wazuh 5.0.4 needs: Wazuh 5.0.4 keeps "
                      "its own.", out)
        p5 = os.path.join(self.lab.v5root, "etc", "wazuh-manager", "authd.pass")
        self.assertFalse(os.path.isfile(p5) and "Wazuh12345" in open(p5).read())
        report = open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read()
        self.assertIn("Your Wazuh 4.x enrollment password was not carried: it is 10 characters, and Wazuh 5.0.4 needs at least 16", report)
        self.assertIn("the 4.x enrollment password is 10 characters, shorter than the 16 Wazuh 5.0.4 accepts: it is not carried", report)

    def test_a_long_password_is_still_carried(self):
        """guard"""
        f, _ = self.export()
        out = self.import_ok(f)
        self.assertNotIn("enrollment password was not carried", out)
        self.assertFalse(os.path.exists(os.path.join(self.lab.home(self.lab.v5root), "import", "enrollment-short.json")))


class Import(_Lab_2):
    def test_every_part_is_loaded_after_the_questions(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 3, out)
        self.assertIn("QUESTION: ", out)
        self.assertIn("monitord.day_wait", out)
        self.assertIn('section "ruleset", "review"', out)
        self.assertNotIn("agents", self.v5())          # nothing was loaded before the questions were answered
        answer_all(self.lab)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 0, out)
        v5 = self.v5()
        self.assertEqual({i: a[:2] for i, a in v5["agents"].items()}, {i: [self.lab.agents[i], self.lab.keys[i]] for i in self.lab.agents})
        self.assertEqual(v5["groups"], ["acme-web", "c4-audit"])
        self.assertEqual(v5["group_passes"], ["pre-upgrade"])
        self.assertIn("analyst", v5["indexer_users"])
        self.assertEqual(sum(len(t["docs"]) for t in v5["history"].values()), 5)
        self.assertTrue(v5["alias"])
        self.assertEqual({k: (len(v["docs"]), v["retention"]) for k, v in v5["archives"].items()}, {"wazuh-legacy-4x-archives-2026.11": (4, "30d")})
        self.assertEqual(sorted(v5["saved_objects"]), ["d-1", "v-1"])
        conf = open(os.path.join(self.lab.v5root, "etc/wazuh-manager/wazuh-manager-internal-options.conf")).read()
        self.assertNotIn("day_wait=0", conf.replace(" ", ""))            # the converted settings are in place
        for line in ("Agents: 3 agents with their IDs and keys, 3 groups", "Old alerts: 5 alert(s), kept 90 days",
                     "Archives: 4 archived event(s), kept 30 days", "Where to look in the Wazuh 5.0.4 dashboard:",
                     "Old alerts: Discover, index pattern wazuh-findings-v5*-legacy-4x", "Import finished.",
                     "upgrade them to Wazuh 5.0.4: sudo"):
            self.assertIn(line, out)

    def test_no_secret_is_left_unencrypted_after_the_import(self):
        f, _ = self.export()
        self.import_ok(f)
        home = self.lab.home(self.lab.v5root)
        self.assertEqual(self.lab.find_secrets(home), [])
        self.assertFalse(os.path.exists(os.path.join(home, "import", "file")))
        logs = "".join(open(os.path.join(r, x), errors="replace").read() for r, _, fs in os.walk(home) for x in fs)
        self.assertNotIn(PASS, logs)

    def test_a_failed_import_leaves_no_secret_and_goes_on_from_the_failed_part(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        answer_all(self.lab)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_HISTORY_FAIL="1")
        self.assertNotEqual(rc, 0)
        self.assertIn('Stopped: something went wrong in "alerts: load"', out)
        self.assertIn("Run the same command again: it goes on from the part that failed", out)
        self.assertEqual(self.lab.find_secrets(self.lab.home(self.lab.v5root)), [])
        agents_before = self.v5()["agents"]
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 0, out)
        self.assertIn("skip  agents: register them with the same IDs and keys", out)
        self.assertEqual(self.v5()["agents"], agents_before)
        self.assertEqual(sum(len(t["docs"]) for t in self.v5()["history"].values()), 5)

    def test_import_refuses_a_host_without_5x_in_one_plain_line(self):
        f, _ = self.export()
        json.dump({"wazuh-manager": "4.14.11-1"}, open(os.path.join(self.lab.v5root, "fake", "packages.json"), "w"))
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 2)
        self.assertIn("Not started: this machine runs Wazuh 4.14.11: import runs on Wazuh 5.0.4. Install Wazuh 5.0.4 (on new machines, or here after removing 4.x), then import", out)
        json.dump({}, open(os.path.join(self.lab.v5root, "fake", "packages.json"), "w"))
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 2)
        self.assertIn("Wazuh 5.0.4 is not installed on this machine: install it first (the tool installs nothing)", out)

    def test_a_wrong_passphrase_or_a_changed_file_is_refused_and_nothing_is_loaded(self):
        f, _ = self.export()
        pf2 = self.lab.passfile("another passphrase entirely")
        rc, out = self.lab.import_(f, "--passphrase-file", pf2)
        self.assertEqual(rc, 2)
        self.assertIn("The file was not imported: the passphrase is not the one this file was exported with", out)
        self.assertIn("   Put in %s the passphrase given at the export, then run the same command again." % pf2, out)
        self.assertIn("   If that passphrase is lost, the file cannot be opened: while Wazuh 4.x is still installed, export again "
                      "with a new one. If the copy may be damaged, copy the file again from where you kept it.", out)
        data = bytearray(open(f, "rb").read())
        data[len(data) // 2] ^= 1
        open(f, "wb").write(bytes(data))
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 2)
        self.assertIn("The file was not imported: the file is damaged or was changed after the export", out)
        self.assertEqual(self.v5(), {})
        self.assertEqual(self.lab.find_secrets(self.lab.home(self.lab.v5root)), [])

    def test_only_loads_the_parts_named(self):
        f, _ = self.export()
        out = self.import_ok(f, "--only", "alerts,dashboards")
        v5 = self.v5()
        self.assertNotIn("agents", v5)
        self.assertNotIn("indexer_users", v5)
        self.assertEqual(sum(len(t["docs"]) for t in v5["history"].values()), 5)
        self.assertEqual(sorted(v5["saved_objects"]), ["d-1", "v-1"])
        self.assertIn("Agents: not loaded yet: not asked for in this run (--only)", out)
        self.assertNotIn("QUESTION", out)                    # no settings or ruleset question for parts not loaded

    def test_dashboards_without_the_old_alerts_are_loaded_and_say_when_they_show_them(self):
        """The dashboards no longer wait for the old alerts (a failed alerts part lost them)."""
        f, _ = self.export()
        out = self.import_ok(f, "--only", "dashboards")
        self.assertEqual(sorted(self.v5()["saved_objects"]), ["d-1", "v-1"])
        self.assertIn("they show your old alerts once those are loaded (import the alerts part)", out)

    def test_a_part_not_in_the_file_is_said(self):
        f, _ = self.export("--only", "agents")
        out = self.import_ok(f)
        self.assertIn("Not in the file: users, settings, ruleset, dashboards, alerts, archives.", out)
        self.assertIn("Old alerts: not in the file: not asked for (--only)", out)

    def test_rules_that_did_not_reproduce_are_a_question_with_the_tools_proposal(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        answer_all(self.lab)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_RMIG_REPRODUCED="1", FAKE_RMIG_NO_SAMPLE="1")
        self.assertEqual(rc, 3, out)
        d = json.load(open(os.path.join(self.lab.home(self.lab.v5root), "import", "decisions.json")))
        e = d["ruleset-activate"][0]
        self.assertEqual((e["action"], e["recommended"]), (None, "activate"))     # no rule failed: only one had no sample
        sys.path.insert(0, SRC)
        import ask_terminal
        q = ask_terminal.flow_q("ruleset-activate", e, d, "x", "")
        self.assertEqual(q.default, 1)
        self.assertIn("1 rule(s) gave the same alerts as on 4.x, 0 did not, 1 had no old alert to check with", dict(q.facts)["Result"])
        e["action"] = "test"
        json.dump(d, open(os.path.join(self.lab.home(self.lab.v5root), "import", "decisions.json"), "w"))
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_RMIG_REPRODUCED="1", FAKE_RMIG_NO_SAMPLE="1")
        self.assertEqual(rc, 0, out)
        self.assertIn("Your rules: loaded but not active (as you chose)", out)

    def test_roles_that_would_lose_access_stop_the_old_alerts_until_answered(self):
        f, _ = self.export()
        self.lab.set_world(lambda w: w["v5"].__setitem__("role_loss", ["soc-exact"]))
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        answer_all(self.lab)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 3, out)
        self.assertNotIn("alias", self.v5())
        dec = os.path.join(self.lab.home(self.lab.v5root), "import", "decisions.json")
        d = json.load(open(dec))
        d["history-roles"][0]["action"] = "accept"
        json.dump(d, open(dec, "w"))
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 0, out)
        self.assertTrue(self.v5()["alias"])


class SecondImport(_Lab_2):
    """Export again just before switching 4.x off: the import of that file adds what is new and duplicates nothing."""

    def test_a_newer_export_adds_the_new_alerts_and_agents_and_duplicates_nothing(self):
        f1, _ = self.export()
        self.import_ok(f1)

        def more(w):
            w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"] += ["b3", "b4"]
            w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.27"] = ["c1"]
            w["v4"]["indices"]["wazuh-archives-4.x-2026.11.26"] += ["x5"]
            w["v5"]["agents"]["010"] = ["enrolled-on-5", "e" * 64, "5.0.4"]      # enrolled on 5.x since the first import
        self.lab.set_world(more)
        with open(os.path.join(self.lab.v4root, "var/ossec/etc/client.keys"), "a") as k:
            k.write("004 late-01 any %s\n" % ("d" * 64))
        import time
        time.sleep(1.1)          # a new export id (by the second)
        f2, _ = self.export()
        self.assertNotEqual(f1, f2)
        out = self.import_ok(f2)
        v5 = self.v5()
        docs = [d for t in v5["history"].values() for d in t["docs"]]
        self.assertEqual(len(docs), len(set(docs)))
        self.assertEqual(len(docs), 8)
        self.assertIn("loaded 8 docs (3 created, 5 already there", out)
        arch = [d for t in v5["archives"].values() for d in t["docs"]]
        self.assertEqual(sorted(arch), ["x1", "x2", "x3", "x4", "x5"])
        self.assertEqual(sorted(v5["agents"]), ["001", "002", "003", "004", "010"])
        self.assertIn("left as they are: ['010']", out)
        self.assertEqual(sorted(v5["saved_objects"]), ["d-1", "v-1"])
        self.assertIn("Settings: unchanged since the import of", out)
        self.assertIn("Your rules: unchanged since the import of", out)
        self.assertNotIn("QUESTION", out)          # the answers of the first import still stand

    def test_an_agent_whose_id_another_agent_took_on_5x_is_refused(self):
        f1, _ = self.export()
        self.import_ok(f1)
        self.lab.set_world(lambda w: w["v5"]["agents"].__setitem__("002", ["impostor", "f" * 64, "5.0.4"]))
        f2, _ = self.export()
        rc, out = self.lab.import_(f2, "--passphrase-file", self.pf)
        self.assertNotEqual(rc, 0)
        self.assertIn("name or key differs for ['002']", out)


class IdentityKeepOthers(unittest.TestCase):
    """identity_stage.py --keep-others: an agent on 5.x that the bundle does not carry is left as it is; an agent whose
    id the bundle gives to another (name or key differs) is still refused."""
    IS = helpers.load(os.path.join(SRC, "identity_stage.py"), "b1_identity_stage", extra_path=SRC)

    def test_the_preflight_names_them_instead_of_blocking(self):
        IS = self.IS
        t = tempfile.mkdtemp(prefix="b1-is-")
        self.addCleanup(shutil.rmtree, t, True)
        json.dump({"bundle_version": 3, "agents": [{"id": 1, "name": "a", "ip": "any", "key": "k" * 64, "groups": ["default"]}],
                   "groups": [], "secrets": []}, open(os.path.join(t, "manifest.json"), "w"))

        class Api:
            def all_items(self, path):
                return [{"id": "001", "name": "a"}, {"id": "010", "name": "enrolled-on-5"}] if path.startswith("/agents") else [{"name": "default"}]
        for keep, blocked in ((False, True), (True, False)):
            args = types.SimpleNamespace(with_password=False, with_rbac=False, keep_others=keep)
            with mock.patch.object(IS, "read_api_yaml_limit", lambda: (300, None)), contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                rep = IS.preflight(t, args, Api(), quiet=True)
            self.assertEqual(any("does not carry" in b for b in rep["blockers"]), blocked, rep)
            if keep:
                self.assertEqual(rep["kept_others"], ["010"])

    def test_the_cut_import_check_still_tells_another_agent_from_a_missing_one(self):
        eq, miss, wrong, foreign = self.IS.cut_import_check({"001": {"name": "a", "key": "k1"}, "002": {"name": "b", "key": "k2"}},
                                                            {"001": ("a", "k1"), "002": ("impostor", "k9"), "010": ("c", "k3")})
        self.assertEqual((eq, wrong, foreign), (["001"], ["002"], ["010"]))


class TheAgentsComeLastAllInOne(_ScreensLab):
    """The import registered the agents first, then restarted the manager for the users and the
    settings: the events the agents kept during the stop, sent within seconds of connecting, died with the restarts."""

    def setUp(self):
        super().setUp()
        fakehost.write(os.path.join(self.lab.v5root, "root", "artifact_urls.yaml"), WPK)
        self.seq = sequence(self.lab)

    def test_no_manager_restart_after_the_agents_and_the_order(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **DEFAULT)
        self.assertEqual(rc, 0, out)
        lines, after = after_agents(self.seq)
        self.assertIsNotNone(after, lines)
        self.assertEqual(after, [], lines)                        # no manager restart once the agents are registered
        self.assertTrue([l for l in lines if l.startswith("restart")], lines)    # the users and settings restarts, before
        order = journal_order(os.path.join(self.lab.home(self.lab.v5root), "import"))
        want = ["users.api", "settings.apply", "ruleset.activate", "ruleset.sync", "agents.packages", "agents.register"]
        self.assertEqual([s for s in order if s in want], want, order)
        # the package location is set during the import, before the agents
        self.assertIn("<wpk_repository>packages-dev.example/x/wpk/</wpk_repository>",
                      open(os.path.join(self.lab.v5root, "etc/wazuh-manager/wazuh-manager.conf")).read())

    def test_upgrade_agents_then_restarts_no_manager(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **DEFAULT)
        self.assertEqual(rc, 0, out)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        open(self.seq, "w").close()
        rc, out = self.lab.import_("--upgrade-agents", FAKE_NEVER="003", **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertEqual(open(self.seq).read(), "", out)          # the location was set already: no restart
        self.assertNotIn("restarted", out)
        self.assertIn("The agent packages: packages-dev.example/x/wpk/", out)


class ThePublishedPackageListSetsNothing(_ScreensLab):
    """#1300: the artifact_urls.yaml of a published release names packages.wazuh.com/production/5.x/wpk/, the Wazuh 5.0.4
    manager's default: the import wrote it as <wpk_repository> and restarted the manager for it."""

    def setUp(self):
        super().setUp()
        fakehost.write(os.path.join(self.lab.v5root, "root", "artifact_urls.yaml"), PUBLISHED_WPK)

    def test_the_import_sets_no_package_location(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **DEFAULT)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("<wpk_repository>", open(os.path.join(self.lab.v5root, "etc/wazuh-manager/wazuh-manager.conf")).read())
        self.assertFalse(os.path.exists(os.path.join(self.lab.home(self.lab.v5root), "import", "fleet", "packages-location")))
        logs = os.path.join(self.lab.home(self.lab.v5root), "import", "logs")
        log = "".join(open(os.path.join(logs, x)).read() for x in sorted(os.listdir(logs)) if x.startswith("run-"))
        self.assertIn("agent upgrade packages: the manager's default repository (nothing to set)", log)


class IdentityRestartThroughTheUnit(unittest.TestCase):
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


class FeedCompleteAfterARestart(unittest.TestCase):
    """A restart after a complete load logs an incremental update and 'Feed update process completed', never 'CVE feed
    fully loaded' again: the wait failed on a loaded feed (feed-wait NOT LOADED, cluster legacy-close, deb agents/finish
    reruns). A first load still running must never read as loaded."""

    def test_a_restart_after_a_complete_load_is_complete(self):
        self.assertEqual(H.feed_load_state(FIRST_LOAD + RESTART, _ts("2026/11/24 19:21:36")), ("complete", "2026/11/24 19:19:07"))


    def test_the_first_load_completes_on_either_line(self):
        self.assertEqual(H.feed_load_state(FIRST_LOAD, _ts("2026/11/24 18:40:00")), ("complete", "2026/11/24 18:31:29"))
        no_fully = [l for l in FIRST_LOAD if "fully loaded" not in l]
        self.assertEqual(H.feed_load_state(no_fully, _ts("2026/11/24 18:40:00")), ("complete", "2026/11/24 18:31:29"))

    def test_a_first_load_still_running_is_never_loaded(self):
        running = FIRST_LOAD[:4]
        self.assertEqual(H.feed_load_state(running, _ts("2026/11/24 18:28:00"))[0], "loading")
        self.assertEqual(H.feed_load_state(running, _ts("2026/11/24 19:00:00"))[0], "quiet")
        self.assertEqual(H.feed_load_state(INTERRUPTED, _ts("2026/11/24 17:32:00"))[0], "loading")

    def test_a_completion_line_inside_a_full_load_does_not_count(self):
        """Only a load that is incremental, or whose initial download completed, ends on 'Feed update process completed'.
        The run's own fix (a second alternative in the completion regex) would take this as loaded."""
        odd = INTERRUPTED + ["2026/11/24 17:31:50 " + VS + "Feed update process completed (changed=false)."]
        self.assertEqual(H.feed_load_state(odd, _ts("2026/11/24 17:32:00"))[0], "loading")
        self.assertEqual(H.feed_load_state(odd, _ts("2026/11/24 18:00:00"))[0], "quiet")

    def test_a_feed_removed_after_a_complete_load_loads_again(self):
        """The local feed removed, the manager started: a full load in progress after an earlier complete."""
        again = FIRST_LOAD + RESTART + [
            "2026/11/24 19:57:18 " + VS + "No existing local vulnerability feed detected at startup. A full feed will be downloaded.",
            "2026/11/24 19:57:18 " + START]
        self.assertEqual(H.feed_load_state(again, _ts("2026/11/24 19:58:00"))[0], "loading")

    def test_feed_wait_returns_on_the_restart_lines(self):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        log = write(os.path.join(t, "wazuh-manager.log"), "\n".join(FIRST_LOAD + RESTART) + "\n")
        clock = [_ts("2026/11/24 19:21:36")]
        r, out = quiet(H.feed_wait, log, "60", "", "30", lambda: clock[0], lambda s: clock.__setitem__(0, clock[0] + s))
        self.assertEqual(r, 0, out)
        self.assertIn("load is complete", out)
        clock = [_ts("2026/11/24 19:21:36")]


class IdentityStageRestartsOnlyAfterAWrite(unittest.TestCase):
    """The hand repair changed nothing and still restarted the manager ("apply nothing", 7.9 s), dropping every agent; on the cluster master three identity-stage restarts each threw away the feed's first load."""

    def run_stage(self, mod, writes=(), pending=None):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        json.dump({"agents": [{"id": 1, "name": "ag1", "key": "K1", "groups": ["default"]}], "groups": []},
                  open(os.path.join(d, "manifest.json"), "w"))
        stdir = os.path.join(d, "st")
        if pending:
            os.makedirs(stdir)
            json.dump({"runs": [], "steps": {}, "restart_pending": pending}, open(os.path.join(stdir, "state.json"), "w"))
        args = types.SimpleNamespace(state=stdir, bundle=d, limit_mode="stock", raised_value=0, workers=1, chunk=500,
                                     max_passes=1, cooldown_wait=0, stop_after=None, with_password=False, with_rbac=False,
                                     expected_conf=None)
        ran = []

        def fake_groups(api, st, *a, **k):
            for w in writes:
                if hasattr(mod, "will_write"):
                    mod.will_write(st, w)
            return 0, 0

        def up(*a, **k):
            import urllib.error
            raise urllib.error.HTTPError("https://localhost:55000/", 401, "unauthorized", {}, None)
        patches = [mock.patch.object(mod, "read_api_yaml_limit", lambda: (300, None)),
                   mock.patch.object(mod, "Api", lambda *a, **k: types.SimpleNamespace(stats={}, set_budget=lambda v: None)),
                   mock.patch.object(mod, "preflight", lambda *a, **k: {"blockers": [], "conf_refused": []}),
                   mock.patch.object(mod, "read_registry", lambda api: ({"001": {"name": "ag1", "groups": ["default"]}}, {"default"})),
                   mock.patch.object(mod, "registry_keys", lambda path=None: {"001": ("ag1", "K1")}),
                   mock.patch.object(mod, "do_groups", fake_groups),
                   mock.patch.object(mod, "do_inserts", lambda *a, **k: 0),
                   mock.patch.object(mod, "do_memberships", lambda *a, **k: 0),
                   mock.patch.object(mod, "compare", lambda *a, **k: (dict(EQUAL), {}, set())),
                   mock.patch.object(mod, "restart_cmd", lambda: ["systemctl", "restart", "wazuh-manager"]),
                   mock.patch.object(mod.subprocess, "run", lambda cmd, **k: ran.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", "")),
                   mock.patch.object(mod.urllib.request, "urlopen", up)]
        with contextlib.ExitStack() as es:
            for x in patches:
                es.enter_context(x)
            r, out = quiet(mod.cmd_run, args)
        state = json.load(open(os.path.join(stdir, "state.json")))
        return r, out, [c for c in ran if "restart" in c], state

    def test_a_run_that_wrote_nothing_does_not_restart(self):
        r, out, restarts, st = self.run_stage(IS_3)
        self.assertEqual(r, 0, out)
        self.assertEqual(restarts, [], out)
        self.assertIn("manager restart skipped", out)
        self.assertIn("GATE PASS", out)


    def test_an_api_write_needs_no_restart(self):
        """The agents, groups, their files and memberships take effect without a restart; only the carried secrets
        need one, and it comes before the agents."""
        r, out, restarts, st = self.run_stage(IS_3, writes=["agent.conf of acme-audit"])
        self.assertEqual(restarts, [], out)
        self.assertIn("manager restart skipped", out)
        self.assertNotIn("restart_pending", st)

    def test_a_killed_runs_writes_are_restarted_for_by_the_rerun(self):
        r, out, restarts, st = self.run_stage(IS_3, pending="agent 002")
        self.assertEqual(len(restarts), 1, out)
        self.assertNotIn("restart_pending", st)


class IdentityResumesAfterARbacCut(unittest.TestCase):
    """A reboot 0.25 s after the stage wrote the carried rbac.db back left 'wazuh' on its 4.x password;
    every rerun stopped on 'API login as wazuh failed: HTTP 401'."""

    class Api:
        def __init__(self, err):
            self.err = err

        def authenticate(self):
            if self.err:
                raise SystemExit(self.err)

    def test_a_401_to_the_published_password_is_recognised_and_other_failures_still_stop(self):
        self.assertTrue(IS_4.published_login_refused(self.Api('API login as wazuh failed: HTTP 401 b\'{"title": "Unauthorized"}\'')))
        self.assertFalse(IS_4.published_login_refused(self.Api(None)))
        with self.assertRaises(SystemExit):
            IS_4.published_login_refused(self.Api("API login as wazuh failed: connection refused"))

    def test_the_resume_resets_the_service_passwords_before_the_preflight(self):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        open(os.path.join(t, "rbac.db.pre-migration"), "w").close()
        calls = []

        class Stop(Exception):
            pass

        def preflight(*a, **k):
            calls.append("preflight")
            raise Stop()
        args = mock.Mock(with_rbac=True, with_password=False, workers=4, state=os.path.join(t, "state"), limit_mode="raise", bundle=t)
        with mock.patch.object(IS_4, "RBAC_DB", os.path.join(t, "rbac.db")), \
                mock.patch.object(IS_4, "Api", lambda *a, **k: self.Api("API login as wazuh failed: HTTP 401 x")), \
                mock.patch.object(IS_4, "read_api_yaml_limit", lambda: (300, None)), mock.patch.object(IS_4, "load_bundle", lambda b: ({}, {}, {})), \
                mock.patch.object(IS_4, "read_registry", lambda api: ({}, set())), mock.patch.object(IS_4, "registry_keys", lambda path=None: {}), \
                mock.patch.object(IS_4, "reset_service_passwords", lambda st: calls.append("reset") or True), \
                mock.patch.object(IS_4, "preflight", preflight), mock.patch.object(IS_4, "log", lambda *a: None):
            with self.assertRaises(Stop):
                IS_4.cmd_run(args)
        self.assertEqual(calls, ["reset", "preflight"])



class FeedWaitWritesEachLine(unittest.TestCase):
    def first_output(self, tree):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        import time
        log = write_2(os.path.join(t, "m.log"), time.strftime("%Y/%m/%d %H:%M:%S") + " wazuh-manager-modulesd: content-updater: INFO: Starting feed download\n")
        o = open(os.path.join(t, "out"), "w")
        p = subprocess.Popen([sys.executable, os.path.join(tree, "mig_helper.py"), "feed-wait", log, "5", "", "1"], stdout=o, stderr=subprocess.STDOUT)
        time.sleep(2)
        seen = open(os.path.join(t, "out")).read()
        p.kill()
        p.wait()
        o.close()
        return seen

    def test_progress_is_in_the_log_while_it_waits(self):
        self.assertIn("feed-wait:", self.first_output(SRC))



class IdentityJournalIsSynced(unittest.TestCase):
    def test_each_line_is_on_disk_before_the_stage_goes_on(self):
        for mod, want in ((IS_4, True),):
            t = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, t, True)
            st = mod.State(t)
            calls = []
            real = os.fsync
            with mock.patch.object(mod.os, "fsync", lambda fd: calls.append(fd) or real(fd)):
                st.journal(event="x")
            self.assertEqual(bool(calls), want, mod)


class IndexPatternsAsTheDashboardShowsThem(_Lab):
    def test_the_summary_names_the_patterns_as_shown_and_the_archives_one_is_made(self):
        f, _ = self.export()
        rc, out = self.import_(f)      # The long output (the short screen leaves these words to the report)
        self.assertIn("Old alerts: Discover, index pattern wazuh-findings-v5*-legacy-4x.", out)
        self.assertNotIn("wazuh-findings-v5-legacy-4x (and", out)
        self.assertIn("Archives: Discover, index pattern wazuh-legacy-4x-archives-*.", out)
        self.assertNotIn("after you add an index pattern", out)
        pats = self.v5()["index_patterns"]
        self.assertEqual(pats["wazuh-legacy-4x-archives-*"]["time"], "timestamp")
        self.assertIn("wazuh-findings-v5*-legacy-4x", pats)

    def test_a_dashboard_that_does_not_take_it_is_said_in_one_line(self):
        f, _ = self.export()
        rc, out = self.import_(f, FAKE_NO_DASHBOARD="1")      # The long output (the short screen leaves these words to the report)
        self.assertIn("Archives: Discover, index pattern wazuh-legacy-4x-archives-* (the dashboard did not take it: add it in "
                      "Dashboards Management > Index patterns, time field timestamp).", out)


class The5xDashboardIsFoundAndKept(_CL):
    def test_found_in_the_5x_install_files_and_kept_for_the_next_run(self):
        import subprocess, tempfile
        f, _ = self.export()
        self.lab.world_set("v5", "dashboard_addr", "198.51.100.99")
        d = tempfile.mkdtemp(dir=self.lab.tmp)
        os.makedirs(os.path.join(d, "wazuh-install-files"))
        open(os.path.join(d, "wazuh-install-files", "config.yml"), "w").write(
            "nodes:\n  indexer:\n    - name: idx-5a\n      ip: \"198.51.100.21\"\n  server:\n    - name: master-5\n      ip: \"198.51.100.10\"\n"
            "  dashboard:\n    - name: dash-5\n      ip: \"198.51.100.99\"\n")
        subprocess.run(["tar", "-cf", os.path.join(self.lab.v5root, "root", "wazuh-install-files.tar"), "-C", d, "wazuh-install-files"], check=True)
        out = self.import_ok(f)
        self.assertIn("Dashboards: 2 saved object(s) (dashboards, visualizations and saved searches)", out)
        self.assertNotIn("dashboard not known", out)
        os.unlink(os.path.join(self.lab.v5root, "root", "wazuh-install-files.tar"))     # the next run: the kept address
        out = self.import_ok(f, "--only", "dashboards")
        self.assertNotIn("dashboard not known", out)


class NeverSaysToAddAPatternThatExists(_Lab):
    """The screen said to add wazuh-findings-v5*-legacy-4x by hand though the dashboards part had
    loaded it (the 4.x alerts pattern, retitled)."""

    def test_the_pattern_the_dashboards_part_loaded_is_not_said_missing(self):
        self.lab.set_world(lambda w: w["v4"]["saved_objects"].append(
            {"type": "index-pattern", "id": "wazuh-alerts", "attributes": {"title": "wazuh-alerts-*"}}))
        f, _ = self.export()
        rc, out = self.import_(f, FAKE_NO_DASHBOARD="1")     # The long output (and the report)
        self.assertIn("Old alerts: Discover, index pattern wazuh-findings-v5*-legacy-4x.", out)
        self.assertNotIn("wazuh-findings-v5*-legacy-4x (the dashboard did not take it", out)


class NoLeftoversOfAnEarlierRun(_Lab):
    """After a stop, the next run's summary had no Settings line (the earlier run found them
    unchanged), kept an earlier tool's "Not needed: list etc/lists/amazon/aws-sources (... 5.0 ...)"."""

    def test_after_a_stop_the_rerun_still_says_the_settings(self):
        f, _ = self.export()
        self.import_(f)
        newer_4x(self.lab, "e16-a6")
        f2, _ = self.export()
        rc, out = self.import_(f2, "--quiet", ok=False, FAKE_RMIG_REFUSE="1")
        self.assertEqual(rc, 4, out)
        rc, out = self.import_(f2, "--quiet")
        self.assertIn("\n  Settings      unchanged\n", out)        # The short screen's part line

    def test_an_earlier_review_naming_a_stock_list_is_not_repeated(self):
        d = tempfile.mkdtemp(prefix="e16-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "decisions.json")
        json.dump({"ruleset-hints": {"review": {"not_applicable_items": [
            "list etc/lists/amazon/aws-sources (nothing in it changes how 5.0 works)",
            "rule 100200 (it only groups other rules, which keep its conditions)"]}}}, open(p, "w"))
        _, out = quiet_2(NF.cmd_finish_notes, p)
        self.assertIn("Not needed on Wazuh 5.0.4: rule 100200", out)
        self.assertNotIn("aws-sources", out)


class TheServerApiUsersStep(_Lab):
    """"Server API users and roles created (41 s)" (12 s on an earlier run), with nothing in the log to say where
    the time went. A try the 5.x security database refuses was tried again after 10 s."""

    def test_its_parts_are_timed_and_a_refused_try_is_tried_again_soon(self):
        b = os.path.join(self.lab.v5root, "var", "wazuh-manager", "bin", "rbac_control")
        n = os.path.join(self.lab.tmp, "rbac-tries")
        open(b, "w").write("#!/usr/bin/env bash\ncat > /dev/null\nc=$(cat %s 2>/dev/null || echo 0); c=$((c + 1)); echo $c > %s\n"
                           "[ $c -gt 2 ]\n" % (n, n))           # two tries refused, as a security database still being rebuilt
        f, _ = self.export()
        rc, out = self.import_(f, "--only", "agents,users", PASSWORD_WAIT="")
        self.assertEqual(rc, 0, out)
        log = open(sorted(p for p in (os.path.join(self.lab.home(self.lab.v5root), "import", "logs", x) for x in
                                      os.listdir(os.path.join(self.lab.home(self.lab.v5root), "import", "logs"))) if re.search(r"run-\d+\.log$", p))[-1]).read()
        self.assertRegex(log, r"users: the manager restarted in \d+ s")
        self.assertRegex(log, r"users: the Server API answered \d+ s after the restart began")
        self.assertRegex(log, r"passwords: try 1: the Wazuh 5\.0\.\d+ security database did not take them yet \(\d+ s\)")
        self.assertRegex(log, r"login as wazuh works \(try 3, \d+ s\)")
        took = int(re.search(r"done  users: Server API users and roles \((\d+) s\)", log).group(1))
        self.assertLess(took, 15, log)           # two waits of 3 s (20 s before)


class TheImportPassesTheRecord(_Lab):
    def test_both_loaders_get_a_record_kept_across_imports(self):
        f, _ = self.export()
        self.import_(f)
        home = os.path.join(self.lab.home(self.lab.v5root), "import")
        v5 = self.v5()
        for k, name in (("history_args", "alerts-retention-record.json"), ("archives_args", "archives-retention-record.json")):
            a = v5.get(k) or []
            self.assertIn("--retention-record", a, k)
            self.assertEqual(a[a.index("--retention-record") + 1], os.path.join(home, name))


try:
    import yaml as _yaml  # bundled with the Wazuh 5.0.4 manager's Python, which runs the identity stage
except ImportError:
    _yaml = None


@unittest.skipIf(_yaml is None, "PyYAML is not installed: the identity stage uses the one bundled with the Wazuh 5.0.4 manager")
class IdentityStagePowerCut(unittest.TestCase):
    ORIGINAL = b"host: 0.0.0.0\nport: 55000\nhttps:\n  enabled: yes\n"

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.api_yaml = write(os.path.join(self.t, "api.yaml"), self.ORIGINAL)

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def patches(self, mod):
        return [mock.patch.object(mod, "API_YAML", self.api_yaml), mock.patch.object(mod, "restart_manager", lambda st, why: 0.0),
                mock.patch.object(mod, "log", lambda m: None)] + ([mock.patch.object(mod, "chown_like", lambda p, r: None)])

    def ctx(self, mod):
        st = contextlib.ExitStack()
        for p in self.patches(mod):
            st.enter_context(p)
        return st

    def test_state_and_saved_original_are_fsynced(self):
        with self.ctx(IS_7), mock.patch("os.fsync", wraps=os.fsync) as fs:
            st = IS_7.State(os.path.join(self.t, "st"))
            IS_7.raise_limit(st, 0)
        self.assertGreaterEqual(fs.call_count, 4)          # saved original, state, raised api.yaml, state again


    def _cut_after_raise(self, mod, emptied):
        """raise, then a power cut that empties `emptied` (paths under the state directory or 'api'): the run A picture."""
        with self.ctx(mod):
            st = mod.State(os.path.join(self.t, "st"))
            mod.raise_limit(st, 0)
        for e in emptied:
            open(self.api_yaml if e == "api" else os.path.join(self.t, "st", e), "w").close()
        return os.path.join(self.t, "st")

    def test_an_empty_saved_original_is_never_put_back(self):
        sd = self._cut_after_raise(IS_7, ["api.yaml.orig"])
        with self.ctx(IS_7):
            st = IS_7.State(sd)
            with self.assertRaises(SystemExit) as e:
                IS_7.put_back_yaml(st)
        self.assertIn("cannot be put back automatically", str(e.exception))
        self.assertTrue(open(self.api_yaml, "rb").read().startswith(IS_7.RAISED_MARK.encode()))   # left as it was, not emptied


    def test_a_damaged_original_with_an_unraised_live_file_is_saved_again(self):
        st_dir = os.path.join(self.t, "st")
        with self.ctx(IS_7):
            st = IS_7.State(st_dir)
            write(st.saved_yaml, b"")                     # the cut came before the raise reached the disk
            st.data["limit"] = {"saved_sha": "x"}
            IS_7.check_saved_original(st)
        self.assertEqual(open(os.path.join(st_dir, "api.yaml.orig"), "rb").read(), self.ORIGINAL)

    def test_the_raise_is_built_from_the_saved_original_not_an_emptied_live_file(self):
        sd = self._cut_after_raise(IS_7, ["api"])
        with self.ctx(IS_7):
            IS_7.raise_limit(IS_7.State(sd), 0)
        self.assertIn(b"port: 55000", open(self.api_yaml, "rb").read())


    def test_an_emptied_state_file_is_set_aside_not_a_traceback(self):
        sd = self._cut_after_raise(IS_7, ["state.json"])
        with self.ctx(IS_7):
            st = IS_7.State(sd)
        self.assertIn("damaged_state", st.data)
        pre = os.path.join(self.t, "st-pre")
        write(os.path.join(pre, "state.json"), "")


class FeedCompletionLine(unittest.TestCase):
    LINES = ["2026/11/24 11:06:01 wazuh-manager-modulesd:content-updater: INFO: IndexerDownloader: Consumer 'x' is ready. Starting feed download.",
             "2026/11/24 11:13:55 wazuh-manager-modulesd:content-updater: INFO: IndexerDownloader: Initial load download phase complete — 424972 documents, cursor: '1346239'",
             "2026/11/24 11:13:55 wazuh-manager-modulesd:vulnerability-scanner: INFO: CVE feed fully loaded — per-agent scans unblocked."]

    def test_the_completion_line_is_complete(self):
        t = time.mktime(time.strptime("2026/11/24 11:14:00", "%Y/%m/%d %H:%M:%S"))
        self.assertEqual(H_7.feed_load_state(self.LINES, t), ("complete", "2026/11/24 11:13:55"))

    def test_a_download_after_the_completion_is_a_new_load(self):
        later = self.LINES + ["2026/11/24 12:00:00 wazuh-manager-modulesd:content-updater: INFO: IndexerDownloader: Consumer 'x' is ready. Starting feed download."]
        t = time.mktime(time.strptime("2026/11/24 12:00:30", "%Y/%m/%d %H:%M:%S"))
        self.assertEqual(H_7.feed_load_state(later, t)[0], "loading")



class SavedObjects(unittest.TestCase):
    NDJSON = "\n".join(json.dumps(o) for o in [
        {"type": "index-pattern", "id": "wazuh-alerts-*", "attributes": {"title": "wazuh-alerts-*", "timeFieldName": "timestamp"}},
        {"type": "search", "id": "s1", "attributes": {"title": "high", "columns": ["rule.level"], "sort": [["timestamp", "desc"]],
                                                       "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                                                           {"query": {"query": "rule.level >= 10 and agent.name:web", "language": "kuery"}})}}},
    ]) + "\n"

    def _run(self, aliases, fields=5):
        sent = {}

        def fake_idx(method, path, pw, body=None, **k):
            return (200, aliases) if path.startswith("/_cat/aliases") else (404, {})

        def fake_http(method, url, **k):
            if "_import" in url:
                sent["payload"] = k.get("body", b"")
                return 200, json.dumps({"success": True}).encode()
            if "_fields_for_wildcard" in url:
                sent["fields_url"] = url
                return 200, json.dumps({"fields": [{"name": "x"}] * fields}).encode()
            return 404, b"{}"
        with tempfile.NamedTemporaryFile("w", suffix=".ndjson", delete=False) as f:
            f.write(self.NDJSON)
        try:
            with mock.patch.object(H_13, "idx", fake_idx), mock.patch.object(H_13, "http", fake_http), \
                    mock.patch.object(H_13, "idx_password5", lambda: "x"), mock.patch.object(H_13, "saved_objects", lambda *a: []):
                r, out = quiet(H_13.import_saved_objects, f.name)
        finally:
            os.unlink(f.name)
        return r, out, sent

    def test_imported_while_no_history_alias_exists(self):
        """The dashboards no longer wait for the old alerts; they read them once those are on."""
        r, out, sent = self._run([])
        self.assertEqual(r, 0, out)
        self.assertIn("payload", sent)
        self.assertNotIn("fields_url", sent)
        self.assertIn("the old alerts are not on yet", out)

    def test_one_wildcard_over_the_aliases_kql_range_and_sort_rewritten(self):
        r, out, sent = self._run([{"alias": "wazuh-findings-v5-legacy-4x", "index": "wazuh-legacy-4x-alerts-2026.11"}])
        self.assertEqual(r, 0, out)
        p = sent["payload"].decode()
        self.assertIn("wazuh-findings-v5*-legacy-4x", p)
        self.assertIn("legacy.alert.rule.level >= 10", p)           # KQL range on the preserved field
        self.assertIn('[\\"legacy.alert.timestamp\\", \\"desc\\"]', json.dumps(p)[0:0] + p.replace('"', '\\"'))
        self.assertIn("pattern=wazuh-findings-v5%2A-legacy-4x", sent["fields_url"])

    def test_an_import_whose_pattern_has_no_fields_fails(self):
        r, out, sent = self._run([{"alias": "wazuh-findings-v5-legacy-4x", "index": "i"}], fields=0)
        self.assertEqual(r, 1)


class FeedLoadInProgress(unittest.TestCase):
    LINES = ["2026/11/23 15:58:01 wazuh-manager-modulesd:content-updater: INFO: IndexerDownloader: Consumer 'cti:catalog:consumer:vulnerabilities' in index '.wazuh-cti-consumers' is ready. Starting feed download.",
             "2026/11/23 16:15:32 wazuh-manager-modulesd:content-updater: INFO: IndexerDownloader: Slice 0 (1/2) in progress \u2014 203900 documents so far, cursor '1321088', 1050s elapsed"]

    def test_a_load_in_progress_is_seen_and_quiet_after(self):
        import time as _t
        t = _t.mktime(_t.strptime("2026/11/23 16:15:32", "%Y/%m/%d %H:%M:%S"))
        self.assertEqual(H_13.feed_load_state(self.LINES, t + 60)[0], "loading")
        self.assertEqual(H_13.feed_load_state(self.LINES, t + 600)[0], "quiet")
        self.assertEqual(H_13.feed_load_state(["2026/11/23 16:00:00 other: INFO: x"], t)[0], "unknown")


class CutImportResumes(unittest.TestCase):
    def test_a_cut_import_of_this_bundle_resumes(self):
        eq, miss, wrong, foreign = IS_8.cut_import_check(BY_ID, {"001": ("ag1", "K1")})
        self.assertEqual((eq, miss, wrong, foreign), (["001"], ["002"], [], []))

    def test_a_self_enrolled_agent_under_a_bundle_id_is_named(self):
        eq, miss, wrong, foreign = IS_8.cut_import_check(BY_ID, {"001": ("ag2", "NEWKEY"), "005": ("x", "K5")})
        self.assertEqual((wrong, foreign), (["001"], ["005"]))

    def test_registry_keys_reads_usable_entries(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("001 ag1 any K1\n002 !ag2 any K2\n# c\n3 ag3 any K3\n")
        try:
            self.assertEqual(IS_8.registry_keys(f.name), {"001": ("ag1", "K1"), "003": ("ag3", "K3")})
        finally:
            os.unlink(f.name)

    def _run(self, mod, on_disk):
        d = tempfile.mkdtemp()
        try:
            json.dump({"agents": [dict(v, groups=["default"]) for v in BY_ID.values()], "groups": []}, open(os.path.join(d, "manifest.json"), "w"))
            args = types.SimpleNamespace(state=os.path.join(d, "st"), bundle=d, limit_mode="stock", raised_value=0, workers=1, chunk=500,
                                         max_passes=1, cooldown_wait=0, stop_after="inserts", with_password=False, with_rbac=False)
            touched = []
            patches = [mock.patch.object(mod, "read_api_yaml_limit", lambda: (300, None)),
                       mock.patch.object(mod, "Api", lambda *a, **k: types.SimpleNamespace(stats={}, set_budget=lambda v: None)),
                       mock.patch.object(mod, "preflight", lambda *a, **k: {"blockers": [], "conf_refused": []}),
                       mock.patch.object(mod, "read_registry", lambda api: ({"001": {"name": "ag2", "groups": ["default"]}}, {"default"})),
                       mock.patch.object(mod, "do_groups", lambda *a, **k: touched.append("groups") or (0, 0)),
                       mock.patch.object(mod, "do_inserts", lambda *a, **k: touched.append("inserts") or 0)]
            if hasattr(mod, "registry_keys"):
                patches.append(mock.patch.object(mod, "registry_keys", lambda path=None: on_disk))
            with contextlib.ExitStack() as st:
                for p in patches:
                    st.enter_context(p)
                r, out = quiet(mod.cmd_run, args)
            return r, out, touched
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_the_stage_refuses_before_writing_anything(self):
        # a name the file does not carry (an agent of the file that enrolled again under its own name is kept instead:
        # TheAgentsThatEnrolledAgainAreKept)
        r, out, touched = self._run(IS_8, {"001": ("intruder", "NEWKEY")})
        self.assertEqual(r, 3)
        self.assertIn("REFUSE", out)
        self.assertEqual(touched, [])



class TheEnrollmentPasswordComesAfterTheAgents(unittest.TestCase):
    """The carried 4.x enrollment password was installed and restarted for before the agents were written: the connected
    4.x agents, refused while their keys were missing, enrolled again with it in that gap and took new IDs (the import's
    inserts then met "Duplicate ID"). It is put in place once the agents are written, with no restart (Wazuh 5.0.4's authd on
    an all-in-one reads it at its next start), and not while agents of the file are still missing."""

    def order(self, mod, missing=()):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        json.dump({"agents": [{"id": 1, "name": "ag1", "key": "K1", "groups": ["default"]}], "groups": []},
                  open(os.path.join(d, "manifest.json"), "w"))
        open(os.path.join(d, "authd.pass"), "w").write("a-carried-enrollment-password\n")
        conf = os.path.join(d, "etc")
        os.makedirs(conf)
        args = types.SimpleNamespace(state=os.path.join(d, "st"), bundle=d, limit_mode="stock", raised_value=0, workers=1,
                                     chunk=500, max_passes=1, cooldown_wait=0, stop_after=None, with_password=True,
                                     with_rbac=False, expected_conf=None)
        seen = []
        pw = os.path.join(conf, "authd.pass")

        def inserts(api, st, *a, **k):
            mod.will_write(st, "agent 001")
            seen.append("insert (password %s)" % ("in place" if os.path.exists(pw) else "not in place"))
            return 0

        def run(cmd, **k):
            if "restart" in cmd:
                seen.append("restart")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        def up(*a, **k):
            import urllib.error
            raise urllib.error.HTTPError("https://localhost:55000/", 401, "unauthorized", {}, None)
        diff = dict(EQUAL, agents_missing=list(missing))
        patches = [mock.patch.object(mod, "CONF", conf),
                   mock.patch.object(mod, "read_api_yaml_limit", lambda: (300, None)),
                   mock.patch.object(mod, "Api", lambda *a, **k: types.SimpleNamespace(stats={}, set_budget=lambda v: None)),
                   mock.patch.object(mod, "preflight", lambda *a, **k: {"blockers": [], "conf_refused": []}),
                   mock.patch.object(mod, "read_registry", lambda api: ({}, {"default"})),
                   mock.patch.object(mod, "registry_keys", lambda path=None: {}),
                   mock.patch.object(mod, "do_groups", lambda *a, **k: (0, 0)),
                   mock.patch.object(mod, "do_inserts", inserts),
                   mock.patch.object(mod, "do_memberships", lambda *a, **k: 0),
                   mock.patch.object(mod, "compare", lambda *a, **k: (dict(diff), {}, set())),
                   mock.patch.object(mod, "restart_cmd", lambda: ["systemctl", "restart", "wazuh-manager"]),
                   mock.patch.object(mod.subprocess, "run", run),
                   mock.patch.object(mod.urllib.request, "urlopen", up)]
        with contextlib.ExitStack() as es:
            for x in patches:
                es.enter_context(x)
            r, out = quiet(mod.cmd_run, args)
        return seen, out, os.path.exists(pw)

    def test_the_password_comes_after_the_agents_with_no_restart(self):
        seen, out, placed = self.order(IS_3)
        self.assertEqual(seen, ["insert (password not in place)"], out)
        self.assertTrue(placed, out)
        self.assertIn("enrollment password: the 4.x one is in place, after the agents", out)
        self.assertIn("manager restart skipped", out)

    def test_not_while_agents_of_the_file_are_missing(self):
        seen, out, placed = self.order(IS_3, missing=["001"])
        self.assertFalse(placed, out)
        self.assertIn("enrollment password: not put in place yet", out)


class GroupFilesKeepTheir4xBytes(unittest.TestCase):
    """Wazuh 5.0.4's API re-indents an agent.conf it is given: the same settings with another checksum. A 4.x Linux agent
    that came back saw another checksum, reloaded at once and dropped every event it kept (0 of 120 on a cluster). Each
    group's shared files are written byte for byte as Wazuh 4.x had them; a group the pre-upgrade pass cleaned still
    goes through the API."""

    CONF = (b"<agent_config>\n  <localfile>\n    <log_format>syslog</log_format>\n"
            b"    <location>/var/log/app.log</location>\n  </localfile>\n</agent_config>\n")
    POLICY = b"policy:\n  id: baseline\n"

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t, True)
        self.shared, self.g4, self.bundle = (os.path.join(self.t, x) for x in ("shared", "groups4", "bundle"))
        for d in (os.path.join(self.g4, "linux-servers"), os.path.join(self.bundle, "groups", "linux-servers"),
                  os.path.join(self.shared, "linux-servers")):
            os.makedirs(d)
        open(os.path.join(self.g4, "linux-servers", "agent.conf"), "wb").write(self.CONF)
        for d in (self.g4, os.path.join(self.bundle, "groups")):
            open(os.path.join(d, "linux-servers", "baseline.yml"), "wb").write(self.POLICY)
        open(os.path.join(self.shared, "linux-servers", "agent.conf"), "wb").write(b"<agent_config></agent_config>\n")
        self.calls = []

    def run_groups(self, mod, expected=None, **kw):
        shared, calls = self.shared, self.calls

        class Api:
            def call(self, method, path, body=None, ctype=None, timeout=None):
                calls.append((method, path))
                if method == "PUT" and path.endswith("/configuration"):     # as Wazuh 5.0.4 does: re-indented
                    text = body.decode() if isinstance(body, bytes) else body
                    with open(os.path.join(shared, path.split("/")[2], "agent.conf"), "w") as f:
                        f.write("".join("  " + l + "\n" for l in text.splitlines()))
                return 200, {"error": 0, "data": {}}
        m = {"groups": [{"name": "linux-servers", "agent_conf": self.CONF.decode(), "sca_policies": ["baseline.yml"]}]}
        st = types.SimpleNamespace(will_write=lambda what: None, journal=lambda **k: None)
        with mock.patch.object(mod, "SHARED", shared), mock.patch.object(mod.pwd, "getpwnam", mock.Mock(side_effect=KeyError)):
            mod.do_groups(Api(), st, self.bundle, m, {"linux-servers"}, set(), __import__("collections").Counter(), expected, **kw)

    def read(self, f):
        with open(os.path.join(self.shared, "linux-servers", f), "rb") as h:
            return h.read()

    def test_every_shared_file_is_the_4x_bytes(self):
        self.run_groups(IS_3, groups4=self.g4)
        self.assertEqual(self.read("agent.conf"), self.CONF)
        self.assertEqual(self.read("baseline.yml"), self.POLICY)
        self.assertNotIn(("PUT", "/groups/linux-servers/configuration"), self.calls)

    def test_a_second_run_writes_nothing(self):
        self.run_groups(IS_3, groups4=self.g4)
        before = os.stat(os.path.join(self.shared, "linux-servers", "agent.conf")).st_mtime_ns
        self.run_groups(IS_3, groups4=self.g4)
        self.assertEqual(os.stat(os.path.join(self.shared, "linux-servers", "agent.conf")).st_mtime_ns, before)

    def test_a_cleaned_group_still_goes_through_the_api(self):
        """guard"""
        cleaned = "<agent_config>\n  <localfile>\n    <location>/var/log/other.log</location>\n  </localfile>\n</agent_config>\n"
        self.run_groups(IS_3, expected={"linux-servers": cleaned}, groups4=self.g4)
        self.assertIn(("PUT", "/groups/linux-servers/configuration"), self.calls)
        self.assertEqual(self.read("baseline.yml"), self.POLICY)


class TheMergedSumsAreSaidNotWaitedFor(unittest.TestCase):
    """Wazuh 4.x builds merged.mg as '#group', its active-response list (shared/ar.conf), then the group's files; Wazuh 5.0.4
    from the group's files only. The import waited up to 180 s, before the agents, for sums that could not become equal
    (on the all-in-one every group differed). They are said once, with the reason, and never waited for."""

    def sums(self, mod, reported):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        p = os.path.join(t, "groups4-merged.json")
        json.dump({"linux-servers": "a" * 32, "default": "b" * 32}, open(p, "w"))
        calls = []
        api = types.SimpleNamespace(all_items=lambda path: calls.append(path) or [{"name": g, "mergedSum": s} for g, s in reported.items()])
        sleeps = []
        with mock.patch.object(mod.time, "sleep", lambda s: sleeps.append(s)):
            if hasattr(mod, "say_merged"):
                out = quiet(mod.say_merged, api, p)[1]
            else:
                out = quiet(mod.wait_merged, api, p, 0, 0)[1]      # the earlier stage: its wait cut to nothing
        return out, calls, sleeps

    def test_a_different_sum_is_said_once_with_the_reason_and_not_waited_for(self):
        out, calls, sleeps = self.sums(IS_3, {"linux-servers": "c" * 32, "default": "d" * 32})
        self.assertEqual(sleeps, [], out)
        self.assertEqual(len(calls), 1, out)
        self.assertIn("MERGED-DIFF 2 group(s) (default, linux-servers)", out)
        self.assertIn("shared/ar.conf", out)
        self.assertIn("reload their settings", out)

    def test_equal_sums_are_said(self):
        out, calls, sleeps = self.sums(IS_3, {"linux-servers": "a" * 32, "default": "b" * 32})
        self.assertIn("shared files: 2 group(s) as on Wazuh 4.x", out)
        self.assertNotIn("MERGED-DIFF", out)

    def test_the_run_does_not_wait_before_the_agents(self):
        t = open(os.path.join(SRC, "identity_stage.py")).read()
        run = t[t.index("def cmd_run("):t.index("def cmd_verify(")]
        self.assertNotIn("wait_merged", run)


class NoGroupFileMakesThe5xMergedSumEqual(unittest.TestCase):
    """Why the merged sums are said and not waited for: merged.mg built the way each manager builds it (wazuh/wazuh
    v4.14.11 and 5.0.4, src/remoted/manager.c c_group(); entries as MergeAppendFile writes them, "!<size> <name>\\n" then
    the bytes; a folder read in strcmp order, as wreaddir sorts it) gives exactly the sums a cluster lab reported for its
    group pci-scope (4.x a44ddc2d..., 5.x 4cd0bc9a...). Wazuh 4.x puts shared/ar.conf first, before the group's files;
    Wazuh 5.0.4 reads the group's folder only. An ar.conf written into the 5.x group folder sorts after agent.conf, so the
    sum still differs: no file the import can write makes it equal."""

    AGENT_CONF = ('<agent_config>\n  <labels>\n    <label key="compliance.scope">pci</label>\n  </labels>\n  <syscheck>\n'
                  '    <frequency>3600</frequency>\n  </syscheck>\n</agent_config>\n<agent_config os="Linux">\n  <syscheck>\n'
                  '    <directories check_all="yes" realtime="yes">/opt/acme/conf</directories>\n  </syscheck>\n</agent_config>\n')
    AR_CONF = ('restart-ossec0 - restart-ossec.sh - 0\nrestart-ossec0 - restart-ossec.cmd - 0\nrestart-wazuh0 - restart-ossec.sh - 0\n'
               'restart-wazuh0 - restart-ossec.cmd - 0\nrestart-wazuh0 - restart-wazuh - 0\nrestart-wazuh0 - restart-wazuh.exe - 0\n'
               'firewall-drop600 - firewall-drop - 600\n')

    @staticmethod
    def entry(name, text):
        return "!%d %s\n%s" % (len(text.encode()), name, text)

    def merged_4x(self, group, files, ar_conf):
        return "#%s\n" % group + self.entry("ar.conf", ar_conf) + "".join(self.entry(n, files[n]) for n in sorted(files))

    def merged_5x(self, group, files):
        return "#%s\n" % group + "".join(self.entry(n, files[n]) for n in sorted(files))

    @staticmethod
    def md5(text):
        return hashlib.md5(text.encode()).hexdigest()

    def test_the_two_ways_give_the_sums_the_lab_reported(self):
        files = {"agent.conf": self.AGENT_CONF}
        self.assertEqual(self.md5(self.merged_4x("pci-scope", files, self.AR_CONF)), "a44ddc2dd6e39a27ffd7d2356aa47580")
        self.assertEqual(self.md5(self.merged_5x("pci-scope", files)), "4cd0bc9a154a02d291d6f375f72e9929")

    def test_an_ar_conf_in_the_5x_group_folder_still_differs(self):
        files = {"agent.conf": self.AGENT_CONF}
        four = self.merged_4x("pci-scope", files, self.AR_CONF)
        five = self.merged_5x("pci-scope", dict(files, **{"ar.conf": self.AR_CONF}))
        self.assertEqual(sorted(four), sorted(five))           # the same bytes ...
        self.assertNotEqual(self.md5(four), self.md5(five))    # ... in another order: agent.conf sorts before ar.conf

    def test_the_stage_says_why_and_does_not_wait(self):
        self.assertIn("shared/ar.conf", IS_3.MERGED_WHY)
        self.assertFalse(hasattr(IS_3, "wait_merged"))


class TheAgentsThatEnrolledAgainAreKept(unittest.TestCase):
    """With the 4.x enrollment password in place before the agents, the connected 4.x agents enrolled again and took new
    IDs (t1aio-lin2, 004 on 4.x, became 002, the ID of a 4.x agent that never connected). Every rerun then stopped at
    once ("1 agent id(s) on the target carry another name") and told the person to run the same command again. A rerun
    keeps each agent that enrolled again as it is (its machine holds the new ID and key), with its 4.x groups, and leaves
    out the agent whose 4.x ID it took; a name the file does not carry still stops it."""

    KEY = {i: (c * 64) for i, c in (("001", "a"), ("002", "b"), ("003", "c"), ("004", "d"))}
    NEW = {i: (c * 64) for i, c in (("001", "1"), ("002", "2"), ("003", "3"))}

    def run_preflight(self, mod, target):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        agents = [{"id": 1, "name": "t1aio-win", "key": self.KEY["001"], "groups": ["default", "acme-audit"]},
                  {"id": 2, "name": "t1aio-never", "key": self.KEY["002"], "groups": ["default"]},
                  {"id": 3, "name": "t1aio-lin", "key": self.KEY["003"], "groups": ["default", "acme-linux"]},
                  {"id": 4, "name": "t1aio-lin2", "key": self.KEY["004"], "groups": ["default", "acme-linux", "acme-pci"]}]
        json.dump({"agents": agents, "groups": [{"name": g} for g in ("acme-audit", "acme-linux", "acme-pci")]},
                  open(os.path.join(d, "manifest.json"), "w"))
        args = types.SimpleNamespace(bundle=d, state=os.path.join(d, "st"), with_password=False, with_rbac=False,
                                     keep_others=True, expected_conf=None, expected_conf_post=None)

        class Api:
            def __init__(self, *a, **k):
                self.stats = {}

            def all_items(self, path):
                if path.startswith("/agents"):
                    return [{"id": "000", "name": "manager", "group": []}] + [
                        {"id": i, "name": n, "group": ["default"]} for i, (n, _k) in sorted(target.items())]
                return [{"name": g} for g in ("default", "acme-audit", "acme-linux", "acme-pci")]
        with mock.patch.object(mod, "Api", Api), mock.patch.object(mod, "read_api_yaml_limit", lambda: (300, None)), \
                mock.patch.object(mod, "registry_keys", lambda path=None: dict(target)):
            r, out = quiet(mod.cmd_preflight, args)
        st = json.load(open(os.path.join(d, "st", "state.json")))
        return r, out, st

    def e27(self):
        return {"001": ("t1aio-win", self.NEW["001"]), "002": ("t1aio-lin2", self.NEW["002"]),
                "003": ("t1aio-lin", self.NEW["003"])}

    def test_the_rerun_keeps_them_and_does_not_stop(self):
        r, out, st = self.run_preflight(IS_3, self.e27())
        self.assertEqual(r, 0, out)
        self.assertEqual(st["preflight"]["blockers"], [], out)
        self.assertIn("enrolled again: agent 004 (t1aio-lin2) enrolled by itself on Wazuh 5.0.4 as 002", out)
        self.assertIn("agent 002 (t1aio-never) cannot keep its 4.x ID", out)

    def test_the_kept_agents_get_their_4x_groups(self):
        target = self.e27()
        by_id = {"%03d" % a: {"name": n, "key": self.KEY["%03d" % a]} for a, n in
                 ((1, "t1aio-win"), (2, "t1aio-never"), (3, "t1aio-lin"), (4, "t1aio-lin2"))}
        have = {i: {"name": n, "groups": ["default"]} for i, (n, _k) in target.items()}
        adopted, displaced = IS_3.enrolled_again(by_id, have, target)
        self.assertEqual(adopted, {"001": "001", "003": "003", "004": "002"})
        self.assertEqual(displaced, ["002"])
        want = {"001": ["default", "acme-audit"], "002": ["default"], "003": ["default", "acme-linux"],
                "004": ["default", "acme-linux", "acme-pci"]}
        m2, want2, by2 = IS_3.views_after_enrolling_again({"agents": [], "groups": []}, want, by_id, adopted, displaced, target)
        self.assertEqual(want2, {"001": ["default", "acme-audit"], "002": ["default", "acme-linux", "acme-pci"],
                                 "003": ["default", "acme-linux"]})
        self.assertEqual({i: (a["name"], a["key"]) for i, a in by2.items()}, target)
        self.assertEqual(IS_3.cut_import_check(by2, target)[1:], ([], [], []))

    def test_an_agent_the_file_does_not_name_still_stops_it(self):
        """guard"""
        target = self.e27()
        target["005"] = ("someone-else", "e" * 64)
        r, out, st = self.run_preflight(IS_3, target)
        self.assertIn("005", " ".join(st["preflight"]["blockers"]) + " ".join(st["preflight"].get("kept_others", [])), out)


class TheExportCarriesTheMergedSums(_Lab_2):
    """The export records the md5 of each 4.x group's merged.mg, and the import hands the 4.x group folders and those sums
    to the identity stage."""

    def test_the_sums_reach_the_identity_stage(self):
        sh = os.path.join(self.lab.v4root, "var", "ossec", "etc", "shared")
        sums = {}
        for g in sorted(os.listdir(sh)):
            data = ("#%s\n!0 agent.conf\n" % g).encode()
            with open(os.path.join(sh, g, "merged.mg"), "wb") as f:
                f.write(data)
            sums[g] = hashlib.md5(data).hexdigest()
        f, _ = self.export()
        self.import_ok(f)
        v5 = self.lab.world_()["v5"]
        self.assertEqual(v5.get("merged4"), sums)
        self.assertIn("--groups4", v5.get("identity_args", []))


if __name__ == "__main__":
    unittest.main()


class TheImportRunsOnWazuh500Only(_Lab_2):
    """The import runs on Wazuh 5.0.4 only (manifest/builds.json "target_5x"): the package version without its release
    suffix. Any other version is refused in one line before the file is opened or anything is loaded, and the line
    says what to do: install Wazuh 5.0.4, import, then upgrade Wazuh as usual."""

    def packages5(self, v):
        json.dump({"wazuh-manager": v, "wazuh-indexer": v, "wazuh-dashboard": v},
                  open(os.path.join(self.lab.v5root, "fake", "packages.json"), "w"))

    def test_5_0_1_is_taken(self):
        f, _ = self.export()
        self.packages5("5.0.4")
        self.assertIn("Import finished.", self.import_ok(f))

    def test_5_0_1_with_its_release_suffix_is_taken(self):
        f, _ = self.export()
        self.packages5("5.0.4-1")
        self.assertIn("Import finished.", self.import_ok(f))

    def test_another_5x_is_refused_in_one_plain_line_and_nothing_is_loaded(self):
        f, _ = self.export()
        for v in ("5.0.0", "5.0.0-1", "5.1.0-1", "6.0.0-1"):
            self.packages5(v)
            rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
            self.assertEqual(rc, 2, out)
            self.assertEqual(re.findall(r"Not started: .*", out),
                             ["Not started: this machine runs Wazuh %s, and this tool migrates to Wazuh 5.0.4 only: install "
                              "Wazuh 5.0.4 instead, import, then upgrade Wazuh as usual" % v.split("-")[0]])
            self.assertNotIn("newer", out)
            self.assertNotIn("passphrase", out)
            v5 = self.v5()
            self.assertNotIn("agents", v5)
            self.assertFalse(v5.get("history"))
            self.assertFalse(os.path.exists(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")))

    def test_4x_is_refused_in_one_plain_line(self):
        f, _ = self.export()
        for v in ("4.14.11-1", "4.14.13-1", "4.13.2-1"):
            self.packages5(v)
            rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
            self.assertEqual(rc, 2, out)
            self.assertIn("Not started: this machine runs Wazuh %s: import runs on Wazuh 5.0.4. Install Wazuh 5.0.4 (on new "
                          "machines, or here after removing 4.x), then import" % v.split("-")[0], out)
            self.assertNotIn("agents", self.v5())

    def test_an_export_of_a_later_4_14_release_is_imported(self):
        json.dump({"wazuh-manager": "4.14.13-1", "wazuh-indexer": "4.14.13-1", "wazuh-dashboard": "4.14.13-1"},
                  open(os.path.join(self.lab.v4root, "fake", "packages.json"), "w"))
        f, out = self.export()
        self.assertIn("Import finished.", self.import_ok(f))


class ADashboardsRunMakesThePatternsAnEarlierRunCouldNot(_Lab):
    """The old alerts' pattern could not be made (the Wazuh 5.0.4 dashboard did not answer, its address not known);
    a later `--only dashboards` run reached the dashboard and the pattern existed, but report.md still said "the dashboard
    did not take it: add it in Dashboards Management"."""

    def test_the_only_dashboards_run_makes_them_and_the_report_says_nothing_is_missing(self):
        f, _ = self.export()
        rc, out = self.import_(f, FAKE_NO_DASHBOARD="1")
        self.assertIn("wazuh-findings-v5*-legacy-4x (the dashboard did not take it", out)
        rc, out = self.import_(f, "--only", "dashboards")
        report = open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read()
        for text in (out, report):
            self.assertNotIn("did not take it", text)
            self.assertIn("index pattern wazuh-findings-v5*-legacy-4x.", text)
            self.assertIn("index pattern wazuh-legacy-4x-archives-*.", text)
        pats = self.v5()["index_patterns"]
        self.assertIn("wazuh-findings-v5*-legacy-4x", pats)
        self.assertIn("wazuh-legacy-4x-archives-*", pats)


class TheImagesOwnAgentStepsAside(_Lab):
    """A Wazuh 5.0.4 image (AMI, OVA) enrolls an agent on its own manager at first boot, as ID 001, an ID the 4.x agents
    need: the import stopped ("already has an agent with ID 001 under another name"), and removing it by hand was not
    enough (it enrolls again within seconds and takes the next ID). The import stops it, removes it, clears its
    identity, waits until the ID is free, registers your agents, then enrolls it again with a one-time token."""

    def setUp(self):
        super().setUp()
        r = self.lab.v5root
        pk = os.path.join(r, "fake", "packages.json")
        p = json.load(open(pk)); p["wazuh-agent"] = "5.0.4-1"; json.dump(p, open(pk, "w"))
        fakehost.write(os.path.join(r, "var", "ossec", "etc", "client.keys"), "001 wazuh any 0123456789abcdef\n", 0o640)
        self.lab.set_world(lambda w: w["v5"].setdefault("agents", {}).__setitem__("001", ["wazuh", "image-key", "5.0.4"]))

    def test_the_import_registers_the_agents_and_enrolls_the_images_agent_again(self):
        f, _ = self.export()
        rc, out = self.import_(f, AGENT_PURGE_WAIT="0")
        self.assertEqual(rc, 0, out)
        self.assertIn("this machine's own Wazuh agent (001, wazuh) holds an ID one of your agents needs: it is stopped and "
                      "removed now, and enrolled again with a new ID once your agents are in", out)
        v5 = self.v5()
        self.assertEqual(v5["deleted"], ["001"])
        self.assertEqual(v5["agents"]["001"][0], "web-01")
        r = self.lab.v5root
        calls = open(os.path.join(r, "fake", "calls.log")).read()
        self.assertLess(calls.index("systemctl stop wazuh-agent"), calls.index("systemctl start wazuh-agent"))
        self.assertIn("--create-enrollment-token --address 127.0.0.1 --embed-ca --max-uses 1", calls)
        self.assertEqual(open(os.path.join(r, "var", "ossec", "etc", "client.keys")).read(), "")
        self.assertEqual(open(os.path.join(r, "var", "ossec", "etc", "enrollment_token")).read(), "fake-enrollment-token\n")
        self.assertFalse(os.path.exists(os.path.join(self.lab.home(r), "import", "local-agent-out")))
        rc, out = self.import_(f, AGENT_PURGE_WAIT="0")        # a rerun leaves the agent as it is now
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.v5()["deleted"], ["001"])

    def test_an_agent_of_another_id_is_left_alone(self):
        fakehost.write(os.path.join(self.lab.v5root, "var", "ossec", "etc", "client.keys"), "009 wazuh any 0123456789abcdef\n", 0o640)
        self.lab.set_world(lambda w: w["v5"]["agents"].pop("001") and w["v5"]["agents"].__setitem__("009", ["wazuh", "image-key", "5.0.4"]))
        f, _ = self.export()
        rc, out = self.import_(f, AGENT_PURGE_WAIT="0")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("own Wazuh agent", out)
        self.assertNotIn("systemctl stop wazuh-agent", open(os.path.join(self.lab.v5root, "fake", "calls.log")).read())


class ABareFileNameIsFound(_Lab):
    """The export writes the file to /root and printed "import <bare name>"; run from the folder where the tool is (a sudo
    user's home), the import refused "... is not a file". J1 (manual test: "what if they move it to another
    folder"): the export prints the bare name, to run in the folder the file was copied to; the import finds a bare name
    that is not there in /root or a user's home, and says where it found it."""

    def test_the_import_finds_the_file_and_says_where(self):
        f, out = self.export()
        self.assertIn("import %s" % os.path.basename(f), out)
        self.assertNotIn("import %s" % f, out)
        here = os.path.join(self.lab.v5root, "root", os.path.basename(f))      # the same machine: the file in /root
        shutil.copy(f, here)
        rc, out = self.lab.import_(os.path.basename(f), "--passphrase-file", self.pf, **DEFAULT)
        self.assertEqual(rc, 0, out)
        self.assertIn("%s is not in this folder: importing %s" % (os.path.basename(f), here), out)
        self.assertIn("Import finished", out)


class TheImagesOwnAgentWaitsWithoutTheVariable(_Lab):
    """On every Wazuh 5.0.4 image (AMI, OVA) the import stopped right after removing the image's own agent, with
    "Stopped (exit 2)" and no reason, and every run again the same: the purge wait read authd.purge_delay with one sed
    over local_internal_options.conf, which Wazuh 5.0.4 does not install, under errexit and pipefail. The earlier cases
    set AGENT_PURGE_WAIT, so that read never ran. Here it runs, with the file absent and present."""

    def setUp(self):
        super().setUp()
        r = self.lab.v5root
        pk = os.path.join(r, "fake", "packages.json")
        p = json.load(open(pk)); p["wazuh-agent"] = "5.0.4-1"; json.dump(p, open(pk, "w"))
        fakehost.write(os.path.join(r, "var", "ossec", "etc", "client.keys"), "001 wazuh any 0123456789abcdef\n", 0o640)
        self.lab.set_world(lambda w: w["v5"].setdefault("agents", {}).__setitem__("001", ["wazuh", "image-key", "5.0.4"]))
        self.etc = os.path.join(r, "etc", "wazuh-manager")

    def options(self, name, text):
        open(os.path.join(self.etc, name), "a").write(text)

    def registered(self, rc, out):
        self.assertEqual(rc, 0, out)
        self.assertNotIn("Stopped", out)
        self.assertEqual(self.v5()["deleted"], ["001"])
        self.assertEqual(self.v5()["agents"]["001"][0], "web-01")

    def test_without_local_internal_options_the_installed_value_is_used(self):
        self.assertFalse(os.path.exists(os.path.join(self.etc, "local_internal_options.conf")))
        self.options("wazuh-manager-internal-options.conf", "authd.purge_delay=0\n")
        f, _ = self.export()
        rc, out = self.import_(f, ok=False)
        self.registered(rc, out)

    def test_local_internal_options_comes_first(self):
        self.options("wazuh-manager-internal-options.conf", "authd.purge_delay=600\n")
        self.options("local_internal_options.conf", "# the person's own\nauthd.purge_delay=0\n")
        f, _ = self.export()
        rc, out = self.import_(f, ok=False)
        self.registered(rc, out)

    def test_the_screen_says_it_in_one_plain_line(self):
        self.options("wazuh-manager-internal-options.conf", "authd.purge_delay=0\n")
        f, _ = self.export()
        rc, out = self.import_(f, ok=False, **SHORT)
        self.assertEqual(rc, 0, out)
        line = ("This machine's own Wazuh agent (wazuh, ID 001) holds an ID your agents need: the import removes it now and "
                "enrolls it again with a new ID after your agents.")
        back = ("This machine's own Wazuh agent (wazuh, ID 001 before) is enrolled again with a new ID: the agent named wazuh "
                "with the next free ID is this machine's own, not one of yours.")
        self.assertEqual([l.strip() for l in out.splitlines() if "own Wazuh agent" in l], [line, back])

    def test_a_rerun_after_a_stop_says_the_new_id_is_this_machines_own_agent(self):
        """E31-ami: a run stopped after it removed the image's agent; the rerun enrolled it again and its screen said
        nothing about it (the log only), so 003 read as a stranger. The rerun's screen says it now."""
        self.options("wazuh-manager-internal-options.conf", "authd.purge_delay=0\n")
        f, _ = self.export()
        # as the stopped run left it: the agent removed from Wazuh 5.0.4, its keys emptied, the record of it kept
        self.lab.set_world(lambda w: w["v5"]["agents"].pop("001", None))
        open(os.path.join(self.lab.v5root, "var", "ossec", "etc", "client.keys"), "w").close()
        home = os.path.join(self.lab.home(self.lab.v5root), "import")
        os.makedirs(home, exist_ok=True)
        open(os.path.join(home, "local-agent-out"), "w").write("001 wazuh %d\n" % (time.time() - 3600))
        rc, out = self.import_(f, ok=False, **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertEqual([l.strip() for l in out.splitlines() if "own Wazuh agent" in l], [
            "This machine's own Wazuh agent (wazuh, ID 001 before) is enrolled again with a new ID: the agent named wazuh with the "
            "next free ID is this machine's own, not one of yours."])

    def test_an_unexpected_stop_says_why_on_the_screen(self):
        """Any stop outside a step says where it happened, never a bare "Stopped (exit N)"."""
        self.options("wazuh-manager-internal-options.conf", "authd.purge_delay=0\n")
        os.makedirs(os.path.join(self.lab.home(self.lab.v5root), "import", "local-agent-out"))    # unreadable as a file
        f, _ = self.export()
        rc, out = self.import_(f, ok=False, **SHORT)
        self.assertEqual(rc, 4, out)
        self.assertRegex(out, r"Stopped: the tool met an error it did not expect \(exit \d+ at line \d+ of migrate\.sh, in "
                              r"local_agent_wait\)\. Its log: \S+run-01\.log")
        self.assertIn("Run the same command again: what is done is not done again. If it stops at the same place, the log "
                      "names the command that failed.", out)
        self.assertNotRegex(out, r"Stopped \(exit \d+\)")


class ThePurgeWaitReadsOnlyTheFilesThatExist(unittest.TestCase):
    """local_agent_wait under the tool's own errexit and pipefail, with no AGENT_PURGE_WAIT: each way the two option
    files can be, and the wait it takes (sleep is a stub that records its seconds)."""

    def setUp(self):
        # every function of the tool (up to its main part), sourced as a child of the run is
        self.sh = helpers.Shell(os.path.join(SRC, "migrate.sh"), stop_marker="###### main\n")
        self.addCleanup(self.sh.close)
        lib = open(self.sh.lib).read()
        open(self.sh.lib, "w").write("set -- __step\n" + lib)
        self.sh.stub("sleep")
        self.etc = os.path.join(self.sh.root, "etc", "wazuh-manager")

    def wait(self, local=None, installed=None):
        os.makedirs(self.etc, exist_ok=True)
        for name, text in (("local_internal_options.conf", local), ("wazuh-manager-internal-options.conf", installed)):
            if text is not None:
                open(os.path.join(self.etc, name), "w").write(text)
        rc, out = self.sh.run('set -Eeuo pipefail; unset AGENT_PURGE_WAIT; LOCAL_AGENT=$STATE/local-agent-out\n'
                              'printf "001 wazuh %s\\n" "$(date +%s)" > "$LOCAL_AGENT"\nlocal_agent_wait\necho REACHED',
                              env={"STATE": os.path.join(self.sh.tmp, "state"), "LOGS": os.path.join(self.sh.tmp, "logs"),
                                   "RESULTS": os.path.join(self.sh.tmp, "results")})
        self.assertEqual(rc, 0, out)
        self.assertIn("REACHED", out)
        slept = [int(l.split()[1]) for l in self.sh.called() if l.startswith("sleep ")]
        self.assertEqual(len(slept), 1, out)
        return slept[0]

    def test_neither_file_waits_the_default(self):
        self.assertIn(self.wait(), (124, 125))

    def test_only_the_installed_file(self):
        self.assertIn(self.wait(installed="# 5.x internal options\nauthd.purge_delay=30\n"), (34, 35))

    def test_only_the_persons_own_file(self):
        self.assertIn(self.wait(local="authd.purge_delay=10\n"), (14, 15))

    def test_both_files_the_persons_own_first(self):
        self.assertIn(self.wait(local="authd.purge_delay=10\n", installed="authd.purge_delay=30\n"), (14, 15))

    def test_files_without_the_option_wait_the_default(self):
        self.assertIn(self.wait(local="# nothing\n", installed="remoted.debug=0\n"), (124, 125))


class DashboardsNeverHoldBackTheAlerts(unittest.TestCase):
    """Experience Quality: saved objects built on the stock 4.x pattern id wazuh-alerts-*, which the file did not hold,
    failed to load (missing references) and the failed step stopped the import before the alerts and archives; on a first
    import no pattern with the old alerts' title exists yet. A pattern an object needs and the file lacks is made with
    the title the tool's old alerts use (or the object is pointed at the one Wazuh 5.0.4 has), an archives pattern reads
    the archives, an object that needs any other missing pattern is left out and named, and nothing here stops the run."""
    VIS = {"type": "visualization", "id": "v-ip", "attributes": {"title": "Mig: attackers by source IP", "visState": json.dumps(
        {"aggs": [{"params": {"field": "data.srcip"}}]}), "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
            {"query": {"query": "rule.level >= 10", "language": "kuery"}})}},
           "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": "wazuh-alerts-*"}]}

    def _run(self, objs, have=(), aliases=None, import_ok=True):
        sent = {}

        def fake_idx(method, path, pw, body=None, **k):
            return (200, aliases or []) if path.startswith("/_cat/aliases") else (404, {})

        def fake_http(method, url, **k):
            if "_import" in url:
                sent["payload"] = k.get("body", b"")
                if not import_ok:
                    return 200, json.dumps({"success": False, "successCount": 0, "errors": [
                        {"id": "v-ip", "type": "visualization", "error": {"type": "missing_references"}}]}).encode()
                return 200, json.dumps({"success": True}).encode()
            if "_fields_for_wildcard" in url:
                return 200, json.dumps({"fields": [{"name": "x"}]}).encode()
            return 404, b"{}"
        d = tempfile.mkdtemp(prefix="b22-dash-")
        self.addCleanup(shutil.rmtree, d, True)
        nd = os.path.join(d, "saved-objects.ndjson")
        with open(nd, "w") as f:
            f.write("".join(json.dumps(o) + "\n" for o in objs) + json.dumps({"exportedCount": len(objs)}) + "\n")
        with mock.patch.object(H_13, "idx", fake_idx), mock.patch.object(H_13, "http", fake_http), \
                mock.patch.object(H_13, "idx_password5", lambda: "x"), mock.patch.object(H_13, "saved_objects", lambda *a: list(have)):
            r, out = quiet(H_13.import_saved_objects, nd)
        sent["objects"] = [json.loads(l) for l in sent.get("payload", b"").decode(errors="replace").splitlines()
                           if l.startswith("{") and '"type"' in l]
        return r, out, sent

    def by_id(self, sent):
        return {(o["type"], o["id"]): o for o in sent["objects"]}

    def test_a_pattern_the_file_lacks_is_made_with_the_old_alerts_title(self):
        r, out, sent = self._run([self.VIS])
        self.assertEqual(r, 0, out)
        objs = self.by_id(sent)
        p = objs[("index-pattern", "wazuh-alerts-*")]
        self.assertEqual((p["attributes"]["title"], p["attributes"]["timeFieldName"]), ("wazuh-findings-v5*-legacy-4x", "@timestamp"))
        self.assertIn("legacy.alert.data.srcip", objs[("visualization", "v-ip")]["attributes"]["visState"])
        # the alerts part reads this line and does not make a second pattern with the same title
        self.assertRegex(out, r"index pattern wazuh-alerts-\*: not in the file.*-> 'wazuh-findings-v5\*-legacy-4x'")

    def test_a_pattern_wazuh_500_has_with_that_title_is_used(self):
        have = [{"type": "index-pattern", "id": "wazuh-legacy-4x-alerts", "title": "wazuh-findings-v5*-legacy-4x"}]
        r, out, sent = self._run([self.VIS], have=have)
        self.assertEqual(r, 0, out)
        objs = self.by_id(sent)
        self.assertNotIn(("index-pattern", "wazuh-alerts-*"), objs)
        self.assertEqual(objs[("visualization", "v-ip")]["references"][0]["id"], "wazuh-legacy-4x-alerts")

    def test_the_archives_pattern_reads_the_archives_with_their_own_fields(self):
        arch = {"type": "index-pattern", "id": "arch-1", "attributes": {"title": "wazuh-archives-*", "timeFieldName": "timestamp"}}
        vis = json.loads(json.dumps(self.VIS))
        vis.update(id="v-arch")
        vis["references"][0]["id"] = "arch-1"
        r, out, sent = self._run([arch, vis])
        self.assertEqual(r, 0, out)
        objs = self.by_id(sent)
        self.assertEqual((objs[("index-pattern", "arch-1")]["attributes"]["title"],
                          objs[("index-pattern", "arch-1")]["attributes"]["timeFieldName"]), ("wazuh-legacy-4x-archives-*", "timestamp"))
        self.assertIn('"field": "data.srcip"', objs[("visualization", "v-arch")]["attributes"]["visState"])   # 4.x fields kept
        self.assertNotIn("legacy.alert", json.dumps(objs[("visualization", "v-arch")]))

    def test_an_object_on_a_pattern_of_other_data_is_left_out_and_named(self):
        vis = json.loads(json.dumps(self.VIS))
        vis["references"][0]["id"] = "wazuh-monitoring-*"
        dash = {"type": "dashboard", "id": "d-1", "attributes": {"title": "Mon"},
                "references": [{"name": "panel_0", "type": "visualization", "id": "v-ip"}]}
        r, out, sent = self._run([vis, dash, dict(json.loads(json.dumps(self.VIS)), id="v-ok")])
        self.assertEqual(r, 0, out)
        self.assertEqual(sorted(k[1] for k in self.by_id(sent)), ["v-ok", "wazuh-alerts-*"])
        self.assertIn("visualization v-ip (Mig: attackers by source IP) left out: it reads the index pattern wazuh-monitoring-*, "
                      "which neither the file nor Wazuh 5.0.4 has", out)
        self.assertIn("dashboard d-1 (Mon) left out: it shows visualization v-ip, left out", out)

    def test_a_refused_import_says_why_in_one_line(self):
        r, out, sent = self._run([self.VIS], import_ok=False)
        self.assertEqual(r, 1)
        self.assertIn("import-saved-objects: problem: the Wazuh 5.0.4 dashboard refused 1 object(s) (visualization v-ip: "
                      "missing_references)", out)

    def test_a_pattern_of_indices_of_your_own_is_named_left_out(self):
        """A custom index pattern (migtest-custom-*) was exported and dropped without a word (its indices are not
        migrated); the stock ones (monitoring, statistics) stay quiet."""
        own = {"type": "index-pattern", "id": "p-own", "attributes": {"title": "migtest-custom-*", "timeFieldName": "ts"}}
        mon = {"type": "index-pattern", "id": "p-mon", "attributes": {"title": "wazuh-monitoring-*", "timeFieldName": "timestamp"}}
        r, out, sent = self._run([own, mon, self.VIS])
        self.assertEqual(r, 0, out)
        self.assertIn("import-saved-objects: index-pattern p-own (migtest-custom-*) left out: it reads data the migration does "
                      "not carry", out)
        self.assertNotIn("p-mon (wazuh-monitoring-*) left out", out)
        self.assertIn("the index pattern(s) $np left out", open(os.path.join(SRC, "migrate.sh")).read())


class AnObjectOfAnotherTypeNeverHidesThePattern(unittest.TestCase):
    """What Wazuh 5.0.4 already has was looked up by id only: a 5.0.4 object of another type with the id wazuh-alerts-*
    (a visualization or a saved search) stood for the index pattern, so the pattern was neither made nor sent, and every
    migrated object that reads it said "Could not locate that index-pattern". Every lookup is by type and id."""
    VIS = DashboardsNeverHoldBackTheAlerts.VIS
    _run = DashboardsNeverHoldBackTheAlerts._run
    by_id = DashboardsNeverHoldBackTheAlerts.by_id
    PAT = {"type": "index-pattern", "id": "wazuh-alerts-*", "attributes": {"title": "wazuh-alerts-*", "timeFieldName": "timestamp"}}

    def test_a_pattern_the_file_lacks_is_still_made(self):
        r, out, sent = self._run([self.VIS], have=[{"type": "visualization", "id": "wazuh-alerts-*", "title": "Made on 5.0"}])
        self.assertEqual(r, 0, out)
        objs = self.by_id(sent)
        self.assertEqual(objs[("index-pattern", "wazuh-alerts-*")]["attributes"]["title"], "wazuh-findings-v5*-legacy-4x")
        self.assertIn(("visualization", "v-ip"), objs)
        self.assertNotIn(("visualization", "wazuh-alerts-*"), objs)            # the 5.0.4 object is not touched

    def test_the_files_pattern_is_still_sent(self):
        r, out, sent = self._run([self.PAT, self.VIS], have=[{"type": "search", "id": "wazuh-alerts-*", "title": "Made on 5.0"}])
        self.assertEqual(r, 0, out)
        objs = self.by_id(sent)
        self.assertEqual(objs[("index-pattern", "wazuh-alerts-*")]["attributes"]["title"], "wazuh-findings-v5*-legacy-4x")
        self.assertNotIn("index-pattern/wazuh-alerts-* exists on 5.0", out)

    def test_a_pattern_wazuh_500_has_with_that_id_is_still_kept(self):
        r, out, sent = self._run([self.PAT, self.VIS], have=[{"type": "index-pattern", "id": "wazuh-alerts-*", "title": "theirs-*"}])
        self.assertEqual(r, 0, out)
        self.assertNotIn(("index-pattern", "wazuh-alerts-*"), self.by_id(sent))
        self.assertIn("index-pattern/wazuh-alerts-* exists on 5.0 (made on Wazuh 5.0.4, not by this tool", out)


class ALaterImportUpdatesTheToolsOwnDashboards(unittest.TestCase):
    """Experience: a visualization renamed on 4.x after the first import, exported again and imported into the same 5.0:
    the import skipped the four objects the first import had loaded as "not the tool's" (its record of them was kept
    beside the file's copy, which every run deletes), loaded nothing, and the screen said "Dashboards: done (3)". Now the
    record is kept with the import: an object the tool wrote and nobody changed on 5.0 is updated when it changed on 4.x,
    one changed on 5.0 is kept and named, one made on 5.0 is kept and named, and none of them is counted as loaded."""

    def setUp(self):
        import cases
        self.h = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_b28_so", extra_path=SRC)
        self.dash = cases._FakeDashboard()
        self.d = tempfile.mkdtemp(prefix="b28-so-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.ledger = os.path.join(self.d, "import", "saved-objects-ledger.json")
        os.makedirs(os.path.dirname(self.ledger))
        # an object made on Wazuh 5.0.4 with an id the file also has
        self.dash.objs[("visualization", "theirs")] = {"attributes": {"title": "Made on 5.0"}}
        self.runs = 0

    def objs(self, vis_title="UX alerts by agent", search_title="UX failed logins"):
        ref = [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": "wazuh-alerts-*"}]
        return [
            {"type": "index-pattern", "id": "wazuh-alerts-*", "attributes": {"title": "wazuh-alerts-*", "timeFieldName": "timestamp"}},
            {"type": "visualization", "id": "ux-alerts-by-agent", "references": ref, "attributes": {
                "title": vis_title, "visState": json.dumps({"aggs": [{"params": {"field": "agent.name"}}]})}},
            {"type": "search", "id": "ux-failed-logins", "references": ref, "attributes": {"title": search_title, "columns": ["agent.name"]}},
            {"type": "dashboard", "id": "ux-overview", "references": [{"name": "panel_0", "type": "visualization", "id": "ux-alerts-by-agent"}],
             "attributes": {"title": "UX overview"}},
            {"type": "visualization", "id": "theirs", "references": ref, "attributes": {"title": "From 4.x"}}]

    def run_import(self, objs):
        """One import of a file, from its own copy (the file's copy is deleted after every run)."""
        self.runs += 1
        b = os.path.join(self.d, "bundle-%d" % self.runs)
        os.makedirs(b)
        nd = os.path.join(b, "saved-objects.ndjson")
        with open(nd, "w") as f:
            f.write("".join(json.dumps(o) + "\n" for o in objs) + json.dumps({"exportedCount": len(objs)}) + "\n")
        out = io.StringIO()
        with mock.patch.object(self.h, "http", self.dash.http), mock.patch.object(self.h, "idx_password5", lambda: "x"), \
                mock.patch.object(self.h, "idx", lambda m, p, pw, body=None, **k: (200, [{"alias": "a"}])), \
                mock.patch.dict(os.environ, {"MIG_SO_LEDGER": self.ledger, "MIG_DASH5_URL": "https://dash5"}), \
                contextlib.redirect_stdout(out):
            rc = self.h.import_saved_objects(nd)
        shutil.rmtree(b)
        return rc, out.getvalue()

    def title(self, t, i):
        return self.dash.objs[(t, i)]["attributes"]["title"]

    def test_a_change_made_on_4x_reaches_5x_and_nothing_skipped_is_counted_as_loaded(self):
        rc, out = self.run_import(self.objs())
        self.assertEqual(rc, 0, out)
        self.assertIn("import-saved-objects: result new=3 updated=0 unchanged=0 skipped=1", out)
        self.assertIn("kept as on Wazuh 5.0.4: visualization/theirs (From 4.x): made on Wazuh 5.0.4, not by this tool", out)
        self.assertEqual(self.title("visualization", "theirs"), "Made on 5.0")
        rc, out = self.run_import(self.objs(vis_title="UX alerts by agent (renamed on 4.x)"))
        self.assertEqual(rc, 0, out)
        self.assertNotIn("ux-alerts-by-agent exists on 5.0 (not the tool", out)
        self.assertIn("import-saved-objects: result new=0 updated=1 unchanged=2 skipped=1", out)
        self.assertEqual(self.title("visualization", "ux-alerts-by-agent"), "UX alerts by agent (renamed on 4.x)")
        self.assertTrue(any(c[1].endswith("_import?overwrite=true") for c in self.dash.calls))
        self.assertEqual(self.title("visualization", "theirs"), "Made on 5.0")          # never overwritten

    def test_an_object_changed_on_5x_since_is_kept_and_named(self):
        self.run_import(self.objs())
        self.dash.objs[("search", "ux-failed-logins")]["attributes"]["title"] = "Edited on 5.0"
        rc, out = self.run_import(self.objs(search_title="UX failed logins, 4.x edit"))
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.title("search", "ux-failed-logins"), "Edited on 5.0")
        self.assertIn("kept as on Wazuh 5.0.4: search/ux-failed-logins (UX failed logins, 4.x edit): changed on Wazuh 5.0.4 "
                      "since the import that loaded it", out)
        self.assertIn("result new=0 updated=0 unchanged=2 skipped=2", out)

    def test_the_record_is_kept_with_the_import(self):
        self.assertIn('MIG_SO_LEDGER="$IMPORT_HOME/saved-objects-ledger.json"', open(os.path.join(SRC, "migrate.sh")).read())


class TheOldAlertsTimeIsNotHidden(unittest.TestCase):
    """RC 3 testing: the Wazuh 4.x app makes its wazuh-alerts-* pattern with sourceFilters [{"value":"@timestamp"}]
    (harmless there: its time field is timestamp). The import made @timestamp the time field and kept the filter, so the
    Time column of every migrated saved search was empty. Only the @timestamp entries go (the person's own filters stay,
    the attribute goes when none is left), and the record keeps what it was, so it can be put back."""
    APP = '[{"value":"@timestamp"}]'

    def setUp(self):
        import cases
        self.h = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_b42_sf", extra_path=SRC)
        self.dash = cases._FakeDashboard()
        self.d = tempfile.mkdtemp(prefix="b42-sf-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.ledger = os.path.join(self.d, "saved-objects-ledger.json")

    def run_import(self, objs):
        nd = os.path.join(self.d, "saved-objects.ndjson")
        with open(nd, "w") as f:
            f.write("".join(json.dumps(o) + "\n" for o in objs) + json.dumps({"exportedCount": len(objs)}) + "\n")
        out = io.StringIO()
        with mock.patch.object(self.h, "http", self.dash.http), mock.patch.object(self.h, "idx_password5", lambda: "x"), \
                mock.patch.object(self.h, "idx", lambda m, p, pw, body=None, **k: (200, [{"alias": "a"}])), \
                mock.patch.dict(os.environ, {"MIG_SO_LEDGER": self.ledger, "MIG_DASH5_URL": "https://dash5"}), \
                contextlib.redirect_stdout(out):
            rc = self.h.import_saved_objects(nd)
        self.assertEqual(rc, 0, out.getvalue())
        return out.getvalue(), json.load(open(self.ledger))

    def pattern(self, filters=None, pid="wazuh-alerts-*", title="wazuh-alerts-*"):
        at = {"title": title, "timeFieldName": "timestamp"}
        if filters is not None:
            at["sourceFilters"] = filters
        return {"type": "index-pattern", "id": pid, "attributes": at}

    SEARCH = {"type": "search", "id": "s-1", "attributes": {"title": "high", "columns": ["rule.level"]},
              "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": "wazuh-alerts-*"}]}

    def test_the_apps_own_filter_goes_and_the_record_can_put_it_back(self):
        out, led = self.run_import([self.pattern(self.APP), self.SEARCH])
        at = self.dash.objs[("index-pattern", "wazuh-alerts-*")]["attributes"]
        self.assertEqual(at["timeFieldName"], "@timestamp")
        self.assertNotIn("sourceFilters", at)
        self.assertIn("@timestamp no longer hidden", out)
        rec = led["index-pattern/wazuh-alerts-*"]["attributes"]["sourceFilters"]
        self.assertEqual((rec["before"], rec["before_absent"], rec["written_absent"]), (self.APP, False, True))
        self.assertIn("sourceFilters", self.h.TOOL_ATTRS["index-pattern"])

    def test_your_own_filters_stay(self):
        mine = '[{"value":"@timestamp"},{"value":"data.secret"}]'
        out, led = self.run_import([self.pattern(mine), self.SEARCH])
        at = self.dash.objs[("index-pattern", "wazuh-alerts-*")]["attributes"]
        self.assertEqual(json.loads(at["sourceFilters"]), [{"value": "data.secret"}])
        self.assertEqual(led["index-pattern/wazuh-alerts-*"]["attributes"]["sourceFilters"]["before"], mine)

    def test_a_pattern_without_that_filter_is_not_touched(self):
        mine = '[{"value":"data.secret"}]'
        out, led = self.run_import([self.pattern(mine), self.SEARCH])
        self.assertEqual(self.dash.objs[("index-pattern", "wazuh-alerts-*")]["attributes"]["sourceFilters"], mine)
        self.assertNotIn("sourceFilters", led["index-pattern/wazuh-alerts-*"]["attributes"])
        self.assertNotIn("no longer hidden", out)

    def test_a_pattern_the_tool_makes_has_none(self):
        out, led = self.run_import([self.SEARCH])
        at = self.dash.objs[("index-pattern", "wazuh-alerts-*")]["attributes"]
        self.assertEqual((at["title"], at["timeFieldName"]), ("wazuh-findings-v5*-legacy-4x", "@timestamp"))
        self.assertNotIn("sourceFilters", at)


class TheKeptDashboardsAreNamedNotCounted(_Lab):
    """The same finding, end to end: an object of the file that exists on Wazuh 5.0.4 and is not the tool's is said
    "not loaded" in the part line and named in To do later with how to load it, never counted among the loaded."""

    def test_the_part_line_and_the_todo(self):
        self.lab.set_world(lambda w: w["v5"].__setitem__("saved_objects", ["v-1"]))
        f, _ = self.export()
        rc, out = self.import_(f, NX_QUIET="1")
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"(?m)^  Dashboards +done \(1\)$")
        self.assertRegex(out, r"(?m)^  \d\. 1 of your dashboards, visualizations or saved searches were not loaded \(report\.md, "
                              r"item \d\)$")                                                    # J1: the short screen
        rep = open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read()
        self.assertIn("1 of your dashboards, visualizations or saved searches were not loaded: they exist on Wazuh 5.0.4 and were "
                      "left as they are there: visualization/v-1 (Top): made on Wazuh 5.0.4, not by this tool. To load the Wazuh "
                      "4.x copy of one, delete it on Wazuh 5.0.4 (Dashboards Management > Saved objects), then run the same "
                      "import again with --only dashboards.", rep)
        self.assertIn("1 saved object(s) (dashboards, visualizations and saved searches); 1 not loaded, left as they are on Wazuh 5.0.4 (To do "
                      "later names them)", rep)


class TheDashboardsStepNeverStopsTheImport(_Lab):
    """The same finding, end to end: the dashboards come before the old alerts (a failed alerts part must not lose them),
    so a dashboards part that is not loaded is said, with what to do, and the alerts and archives are loaded all the same;
    the next run loads the dashboards."""

    def test_alerts_and_archives_load_when_the_dashboards_do_not(self):
        f, _ = self.export()
        rc, out = self.import_(f, ok=False, FAKE_DASH_FAIL="1")
        self.assertEqual(rc, 0, out)
        self.assertTrue(self.v5()["alias"])                       # the old alerts are on
        self.assertNotIn("d-1", self.v5().get("saved_objects") or [])
        self.assertIn("Dashboards were not loaded: The Wazuh 5.0.4 dashboard refused 1 object(s) (visualization v-1: missing_references); your old alerts and archives are loaded all the same", out)
        self.assertIn("run the same import again with --only dashboards", out)
        rc, out = self.import_(f)
        self.assertEqual(sorted(x for x in self.v5()["saved_objects"] if not x.startswith("wazuh")), ["d-1", "v-1"])


class RestrictedRolesKeepTheArchives(unittest.TestCase):
    """Experience Quality: a role with document-level security on wazuh-archives-* was carried as it was, while the
    archives load into wazuh-legacy-4x-archives-*: the user got 403 on archives they read on 4.x. The archives keep the
    4.x fields, so the role's own rules apply to them unchanged: a permission with them is added for the legacy archives,
    and no "archives are not migrated" problem is said any more."""

    def setUp(self):
        self.IS = helpers.load(os.path.join(SRC, "indexer_stage.py"), "b22_indexer_stage", extra_path=SRC)

    def role(self, patterns, **extra):
        p = {"index_patterns": patterns, "allowed_actions": ["read"]}
        p.update(extra)
        return {"cluster_permissions": [], "index_permissions": [p]}

    def legacy_archives(self, new):
        return [p for p in new["index_permissions"] if "wazuh-legacy-4x-archives-*" in p["index_patterns"]]

    def test_an_archives_permission_with_document_level_security_reaches_the_legacy_archives(self):
        dls = '{"bool":{"must":{"match":{"agent.name":"web-01"}}}}'
        new, changes, problems = self.IS.translate_role("soc_read", self.role(["wazuh-archives-*"], dls=dls, fls=["~data.secret"]),
                                                       {}, {}, False)
        got = self.legacy_archives(new)
        self.assertEqual(len(got), 1, new)
        self.assertEqual((got[0]["dls"], got[0]["fls"], got[0]["allowed_actions"]), (dls, ["~data.secret"], ["read"]))
        self.assertFalse(any("archives" in p for p in problems), problems)
        self.assertTrue(any("wazuh-legacy-4x-archives-*" in c for c in changes), changes)

    def test_alerts_and_archives_in_one_permission_each_get_their_own_rules(self):
        dls = '{"bool":{"must":{"match":{"agent.name":"web-01"}}}}'
        new, _, problems = self.IS.translate_role("soc_read", self.role(["wazuh-alerts-*", "wazuh-archives-*"], dls=dls),
                                                 {"agent.name": "wazuh.agent.name"}, {}, False)
        got = self.legacy_archives(new)
        self.assertEqual([g["dls"] for g in got], [dls])                     # the archives: the 4.x filter as it was
        self.assertTrue(any("legacy.alert.agent.name" in (p.get("dls") or "") for p in new["index_permissions"]), new)

    def test_a_role_without_the_archives_gets_nothing_more(self):
        """guard"""
        new, _, _ = self.IS.translate_role("r", self.role(["wazuh-alerts-*"]), {}, {}, False)
        self.assertEqual(self.legacy_archives(new), [])


class TheReplacedUsersLineSurvivesAStoppedRun(unittest.TestCase):
    """The run that replaced Server API users stopped at a later part, and an --only run finished the import: the
    To-do list lost the line naming them, because an earlier import had saved an empty users list (todo-open.json) and
    this run's lines were taken only for a part with nothing saved."""

    def test_an_only_run_keeps_the_replaced_users_line(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "b26_report_users", extra_path=SRC)
        home = tempfile.mkdtemp(prefix="users-todo-")
        self.addCleanup(shutil.rmtree, home, True)
        json.dump({"users": [], "alerts": []}, open(os.path.join(home, "todo-open.json"), "w"))
        json.dump({"replaced": {"users": ["created-on-5x"], "roles": ["role-on-5x"]}, "copy": "/x/rbac.db.before-import-1"},
                  open(os.path.join(home, "users-replaced.json"), "w"))
        lines = R.todo_union(home, {"users": R.users_todo(home)}, ["archives"])
        self.assertEqual(len([l for l in lines if "users created-on-5x; roles role-on-5x" in l]), 1, lines)
        self.assertIn("created-on-5x", json.load(open(os.path.join(home, "todo-open.json")))["users"][0])

    def test_a_part_with_no_lines_now_keeps_what_was_saved(self):   # guard: the rule for the other parts is unchanged
        R = helpers.load(os.path.join(SRC, "report.py"), "b26_report_users_2", extra_path=SRC)
        home = tempfile.mkdtemp(prefix="users-todo-")
        self.addCleanup(shutil.rmtree, home, True)
        json.dump({"users": ["an earlier line"], "ruleset": ["a rules line"]}, open(os.path.join(home, "todo-open.json"), "w"))
        lines = R.todo_union(home, {"users": [], "ruleset": ["this run's rules line"]}, ["archives"])
        self.assertIn("an earlier line", lines)
        self.assertIn("a rules line", lines)
        self.assertNotIn("this run's rules line", lines)


class TheRaisedLimitOfZeroSaysNoLimit(unittest.TestCase):
    """identity-stage-run.log said "manager restart (limit raised to 0)": 0 is the Server API's "no limit", which reads
    oddly. The line says so now (the grep that counts these restarts still matches "limit raised to")."""

    def test_the_restart_line_says_no_limit(self):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        api_yaml = write(os.path.join(t, "api.yaml"), b"host: 0.0.0.0\nport: 55000\n")
        mod = helpers.load(os.path.join(SRC, "identity_stage.py"), "b26_identity_limit", extra_path=SRC)
        said = []
        with mock.patch.object(mod, "API_YAML", api_yaml), mock.patch.object(mod, "log", lambda m: None), \
                mock.patch.object(mod, "restart_manager", lambda st, why: said.append(why) or 0.0), \
                mock.patch.object(mod, "chown_like", lambda p, r: None):
            mod.raise_limit(mod.State(os.path.join(t, "st")), 0)
        self.assertEqual(said, ["limit raised to 0: no limit"])


IS_B29 = helpers.load(os.path.join(SRC, "indexer_stage.py"), "b29_indexer_stage", extra_path=SRC)
RP_B29 = helpers.load(os.path.join(SRC, "report.py"), "b29_report", extra_path=SRC)
MH_B29 = helpers.load(os.path.join(SRC, "mig_helper.py"), "b29_mig_helper", extra_path=SRC)


class ARoleNeverReadsMoreThanOn4x(unittest.TestCase):
    """An indexer role limited to some days of the 4.x alerts became read access to every old alert and every new
    finding on 5.0 (one sample day decided it); other date patterns stayed on index names 5.0 does not have, with no
    word. A document filter written with query_string or multi_match went to 5.0 untranslated: as an exclusion filter it
    hid nothing there. Such a permission is not granted at all, and "To do later" names the role."""

    def role(self, patterns, **extra):
        p = {"index_patterns": patterns, "allowed_actions": ["read"]}
        p.update(extra)
        return {"cluster_permissions": [], "index_permissions": [p]}

    def granted(self, new):
        return sorted(p for ip in new["index_permissions"] for p in ip["index_patterns"])

    def test_a_pattern_of_some_days_is_never_the_whole_history(self):
        for p in ("wazuh-alerts-4.x-2026.01.*", "wazuh-alerts-4.x-2025.*", "wazuh-alerts-4.x-2026.12.*"):
            new, _, problems = IS_B29.translate_role("one_month", self.role([p]), {}, {}, False)
            self.assertEqual(self.granted(new), [], (p, new))
            self.assertTrue([x for x in problems if p in x and "NOT granted" in x], problems)

    def test_the_rest_of_the_permission_is_kept(self):
        new, _, _ = IS_B29.translate_role("mixed", self.role(["wazuh-alerts-4.x-2026.01.*", "wazuh-archives-*"]), {}, {}, False)
        self.assertNotIn("wazuh-findings-v5*", self.granted(new))
        self.assertIn("wazuh-legacy-4x-archives-*", self.granted(new))

    def test_the_whole_family_is_still_the_history_and_the_findings(self):
        """guard"""
        for p in ("wazuh-alerts-*", "wazuh-alerts-4.x-*"):
            new, _, problems = IS_B29.translate_role("all", self.role([p]), {}, {}, False)
            self.assertEqual(self.granted(new), ["wazuh-findings-v5*"])
            self.assertEqual(problems, [])

    def test_a_filter_the_tool_cannot_translate_is_not_granted(self):
        for q in ({"query_string": {"query": "rule.groups:secret"}}, {"multi_match": {"query": "secret", "fields": ["rule.groups"]}}):
            dls = json.dumps({"bool": {"must_not": [q]}})
            new, _, problems = IS_B29.translate_role("no_secret", self.role(["wazuh-alerts-*"], dls=dls), {"rule.groups": "wazuh.rule.tags"}, {}, False)
            self.assertEqual(self.granted(new), [], q)
            self.assertTrue([x for x in problems if x.startswith("DLS not translated") and "NOT granted" in x], problems)

    def test_a_filter_it_translates_is_granted(self):
        """guard"""
        dls = json.dumps({"bool": {"must_not": [{"term": {"rule.groups": "secret"}}]}})
        new, _, problems = IS_B29.translate_role("no_secret", self.role(["wazuh-alerts-*"], dls=dls), {"rule.groups": "wazuh.rule.tags"}, {}, False)
        self.assertEqual(self.granted(new), ["wazuh-findings-v5*"])
        self.assertIn("legacy.alert.rule.groups", new["index_permissions"][0]["dls"])

    def test_the_to_do_names_the_roles(self):
        home = tempfile.mkdtemp(prefix="b29-roles-")
        self.addCleanup(shutil.rmtree, home, True)
        _, _, p1 = IS_B29.translate_role("one_month", self.role(["wazuh-alerts-4.x-2026.01.*"]), {}, {}, False)
        _, _, p2 = IS_B29.translate_role("no_secret", self.role(["wazuh-alerts-*"], dls=json.dumps({"query_string": {"query": "x"}})), {}, {}, False)
        json.dump({"one_month": p1, "no_secret": p2}, open(os.path.join(home, "indexer-roles-not-granted.json"), "w"))
        lines = RP_B29.roles_todo(home)
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("one_month (its index pattern names only some days of the old alerts)", lines[0])
        self.assertIn("no_secret (its document filter cannot be translated)", lines[0])
        self.assertIn("never more", lines[0])
        json.dump({}, open(os.path.join(home, "indexer-roles-not-granted.json"), "w"))
        self.assertEqual(RP_B29.roles_todo(home), [])


class ARoleNeverReadsMoreArchivesThanOn4x(unittest.TestCase):
    """The same for the archives: a role with an archives pattern for some days only (wazuh-archives-4.x-2026.01.*) was
    given the whole archive history on 5.0 (wazuh-legacy-4x-archives-*) when it matched the sample day, and was dropped
    without a word when it did not. Such a pattern is not granted, and "To do later" names the role and the pattern."""

    role = ARoleNeverReadsMoreThanOn4x.role
    granted = ARoleNeverReadsMoreThanOn4x.granted

    def test_an_archives_pattern_of_some_days_is_never_the_whole_archive(self):
        for p in ("wazuh-archives-4.x-2026.01.*", "wazuh-archives-4.x-2025.*", "wazuh-archives-4.x-2026.12.*"):
            new, _, problems = IS_B29.translate_role("one_month_archives", self.role([p]), {}, {}, False)
            self.assertEqual(self.granted(new), [], (p, new))
            self.assertTrue([x for x in problems if p in x and "NOT granted" in x and "archives" in x], problems)

    def test_the_whole_archives_family_is_still_the_archive_history(self):
        """guard"""
        for p in ("wazuh-archives-*", "wazuh-archives-4.x-*"):
            new, _, problems = IS_B29.translate_role("all_archives", self.role([p]), {}, {}, False)
            self.assertEqual(self.granted(new), sorted([p, "wazuh-legacy-4x-archives-*"]))    # as before
            self.assertEqual(problems, [])

    def test_the_rest_of_an_archives_permission_is_kept(self):
        new, _, _ = IS_B29.translate_role("mixed", self.role(["wazuh-archives-4.x-2026.01.*", "wazuh-alerts-*"]), {}, {}, False)
        self.assertEqual(self.granted(new), ["wazuh-findings-v5*"])

    def test_the_to_do_names_the_role_and_the_pattern(self):
        home = tempfile.mkdtemp(prefix="b32-roles-")
        self.addCleanup(shutil.rmtree, home, True)
        _, _, p1 = IS_B29.translate_role("one_month_archives", self.role(["wazuh-archives-4.x-2026.01.*"]), {}, {}, False)
        json.dump({"one_month_archives": p1}, open(os.path.join(home, "indexer-roles-not-granted.json"), "w"))
        lines = RP_B29.roles_todo(home)
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("one_month_archives (its index pattern wazuh-archives-4.x-2026.01.* names only some days of the old "
                      "archives)", lines[0])
        self.assertIn("never more", lines[0])


class AFamilyPatternMatchesEveryDay(unittest.TestCase):
    """Whether a 4.x alerts pattern was the whole family was decided on two sample days, so wazuh-alerts-4.x-*1* (both
    have a 1) became every old alert and every new finding. A pattern is the whole family only when it matches every day
    of a spread (several years, every month, days 01 to 31); the same for the archives."""

    role = ARoleNeverReadsMoreThanOn4x.role
    granted = ARoleNeverReadsMoreThanOn4x.granted

    def test_patterns_of_some_days_are_not_granted(self):
        for fam, wide in (("wazuh-alerts-4.x-", "wazuh-findings-v5*"), ("wazuh-archives-4.x-", "wazuh-legacy-4x-archives-*")):
            for d in ("*1*", "2026.0*", "20?6.*"):
                p = fam + d
                new, _, problems = IS_B29.translate_role("some_days", self.role([p]), {}, {}, False)
                self.assertNotIn(wide, self.granted(new), p)
                self.assertEqual(self.granted(new), [], (p, new))
                self.assertTrue([x for x in problems if p in x and "NOT granted" in x], (p, problems))

    def test_whole_family_patterns_are_still_granted(self):
        """guard"""
        for p, wide in (("wazuh-alerts-4.x-*", "wazuh-findings-v5*"), ("wazuh-alerts-*", "wazuh-findings-v5*"),
                        ("wazuh-archives-4.x-*", "wazuh-legacy-4x-archives-*"), ("wazuh-archives-*", "wazuh-legacy-4x-archives-*")):
            new, _, problems = IS_B29.translate_role("all", self.role([p]), {}, {}, False)
            self.assertIn(wide, self.granted(new), p)
            self.assertEqual(problems, [], p)


class AMixedPermissionKeepsTheOtherIndicesRules(unittest.TestCase):
    """A permission on the 4.x alerts and other indices (wazuh-alerts-* and customer-*) gave the other indices the filter
    translated for the alerts: an exclusion on rule.groups became one on wazuh.rule.tags, which customer documents do
    not have, so it excluded nothing there. The other indices keep the permission as on 4.x."""

    role = ARoleNeverReadsMoreThanOn4x.role

    def test_customer_indices_keep_the_original_filter(self):
        dls = json.dumps({"bool": {"must_not": [{"term": {"rule.groups": "secret"}}]}})
        new, _, problems = IS_B29.translate_role("mixed", self.role(["wazuh-alerts-*", "customer-*"], dls=dls, fls=["~data.secret"]),
                                                 {"rule.groups": "wazuh.rule.tags"}, {}, False)
        by = {tuple(ip["index_patterns"]): ip for ip in new["index_permissions"]}
        self.assertEqual(sorted(by), [("customer-*",), ("wazuh-findings-v5*",)], new)
        self.assertEqual(by[("customer-*",)]["dls"], dls)
        self.assertEqual(by[("customer-*",)]["fls"], ["~data.secret"])
        self.assertIn("legacy.alert.rule.groups", by[("wazuh-findings-v5*",)]["dls"])
        self.assertNotIn("customer-*", by[("wazuh-findings-v5*",)]["index_patterns"])

    def test_an_alerts_only_permission_is_as_before(self):
        """guard"""
        dls = json.dumps({"bool": {"must_not": [{"term": {"rule.groups": "secret"}}]}})
        new, _, _ = IS_B29.translate_role("alerts", self.role(["wazuh-alerts-*"], dls=dls), {"rule.groups": "wazuh.rule.tags"}, {}, False)
        self.assertEqual([ip["index_patterns"] for ip in new["index_permissions"]], [["wazuh-findings-v5*"]])


FLS_LINE = ("The indexer role %s now also reads your old Wazuh 4.x alerts, whose fields are under legacy.alert.* with their "
            "Wazuh 4.x names, and its field-level security does not hide these there: ")
FLS_END = ". Add them to its field-level security on Wazuh 5.0.4 (the dashboard's Security > Roles)."


class RolesWithFieldLevelSecurityAreNamed(_ScreensLab):
    """The role audit before the old alerts are switched on lists the roles with field-level security on the finding
    streams: once the old alerts are on, they read them too, with their fields under legacy.alert.* and the Wazuh 4.x names,
    which their field-level security does not hide. It was only printed in the log. The switch stays; the import's To do
    list names each such role, and the fields it leaves visible there."""

    def test_the_to_do_names_each_role(self):
        self.lab.set_world(lambda w: w["v5"].__setitem__("fls_roles", ["analyst_masked", "soc_no_ip"]))
        f, _ = self.export()
        rc, out = self.import_(f)
        rep = open(self.home5("report.md")).read()
        todo = re.sub(r"\s+", " ", rep.split("## To do later", 1)[1].split("\n## ", 1)[0])
        for r in ("analyst_masked", "soc_no_ip"):
            self.assertEqual(todo.count(FLS_LINE % r), 1, todo)
        self.assertIn("~legacy.alert.data.srcip", todo)

    def test_without_such_a_role_nothing_is_said(self):
        """guard"""
        f, _ = self.export()
        rc, out = self.import_(f)
        self.assertNotIn("field-level security", open(self.home5("report.md")).read())

    def test_the_line_from_the_audit_file(self):
        home = tempfile.mkdtemp(prefix="b32-fls-")
        self.addCleanup(shutil.rmtree, home, True)
        os.makedirs(os.path.join(home, "reports"))
        json.dump({"lose_modules": [], "gain_history": ["r1"], "dls": [],
                   "fls_leak": [{"role": "r1", "fls": ["~source.ip"]}, {"role": "r1", "fls": ["~message"]}]},
                  open(os.path.join(home, "reports", "role-audit.json"), "w"))
        lines = RP_B29.fls_todo(home)
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith(FLS_LINE % "r1") and lines[0].endswith(FLS_END), lines[0])
        for x in ("~legacy.alert.data.srcip", "~legacy.alert.full_log"):
            self.assertIn(x, lines[0])
        self.assertEqual(RP_B29.fls_todo(tempfile.gettempdir() + "/no-such-b32-home"), [])


RP_B34 = helpers.load(os.path.join(SRC, "report.py"), "b34_report", extra_path=SRC)


class OnlyTheFieldsNotHiddenYetAreNamed(unittest.TestCase):
    """QA: the To do line about legacy.alert.* came for a role the import had already translated: its field-level security
    held ~legacy.alert.data.srcip and ~legacy.alert.full_log beside ~source.ip, ~event.original and ~message, and the role
    found no srcip in the old alerts. The line names only the fields not hidden yet, and is not given when none."""

    QA = ["~event.original", "~legacy.alert.data.srcip", "~legacy.alert.full_log", "~message", "~source.ip"]

    def lines(self, *fls):
        home = tempfile.mkdtemp(prefix="b34-fls-")
        self.addCleanup(shutil.rmtree, home, True)
        os.makedirs(os.path.join(home, "reports"))
        json.dump({"lose_modules": [], "gain_history": ["r"], "dls": [], "fls_leak": [{"role": "r", "fls": f} for f in fls]},
                  open(os.path.join(home, "reports", "role-audit.json"), "w"))
        return RP_B34.fls_todo(home)

    def test_a_role_the_import_translated_needs_nothing(self):
        self.assertEqual(self.lines(self.QA), [])

    def test_a_field_still_visible_is_named_and_only_it(self):
        got = self.lines(["~legacy.alert.data.srcip", "~source.ip", "~message"])
        self.assertEqual(len(got), 1, got)
        self.assertIn("~legacy.alert.full_log", got[0])
        self.assertNotIn("srcip", got[0])

    def test_a_role_written_on_wazuh_5_is_given_the_4x_names(self):
        got = self.lines(["~source.ip"])
        self.assertEqual(len(got), 1, got)
        self.assertIn("~legacy.alert.data.srcip", got[0])

    def test_an_include_list_hides_what_it_does_not_name(self):
        self.assertEqual(self.lines(["source.ip", "@timestamp"]), [])

    def test_a_wildcard_under_legacy_alert_hides_them_all(self):
        self.assertEqual(self.lines(["~legacy.alert.*", "~source.ip", "~message"]), [])


class AcceptingTheRoleLossSwitchesTheOldAlertsOn(_ScreensLab):
    """QA: answering "switch the old alerts on anyway" (or ACCEPT_ROLE_LOSS=1) saved the answer and said "Going on", and the
    same step refused again on every run: the accept flag went to the audit and not to the switch, which audits the roles
    again. Accepted, the old alerts are switched on, and "To do later" names the roles that lost access."""

    ROLE_LINE = ("The indexer role migtest_exact_security lost access to the Wazuh 5.0.4 modules when your old alerts were "
                 "switched on, as you accepted: it names the finding streams by their exact names. To give it access again, "
                 "add wazuh-findings-v5-legacy-4x and wazuh-findings-v5-cloud-services-legacy-4x to its index patterns")

    def setUp(self):
        super().setUp()
        self.f, _ = self.export()
        self.lab.set_world(lambda w: w["v5"].__setitem__("role_loss", ["migtest_exact_security"]))
        rc, out = self.import_(self.f, ok=False)
        self.assertEqual(rc, 3, out)
        self.assertNotIn("alias", self.v5())

    def todo(self):
        rep = open(self.home5("report.md")).read()
        return re.sub(r"\s+", " ", rep.split("## To do later", 1)[1].split("\n## ", 1)[0])

    def test_the_answer_saved_as_accept_switches_them_on_and_names_the_roles(self):
        dec = self.home5("decisions.json")
        d = json.load(open(dec))
        d["history-roles"][0]["action"] = "accept"
        json.dump(d, open(dec, "w"))
        rc, out = self.lab.import_(self.f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 0, out)
        self.assertTrue(self.v5().get("alias"))
        self.assertIn(self.ROLE_LINE, self.todo())

    def test_accept_role_loss_1_does_the_same(self):
        rc, out = self.lab.import_(self.f, "--passphrase-file", self.pf, ACCEPT_ROLE_LOSS="1")
        self.assertEqual(rc, 0, out)
        self.assertTrue(self.v5().get("alias"))
        self.assertIn(self.ROLE_LINE, self.todo())

    def test_not_accepted_it_still_stops(self):
        """guard"""
        rc, out = self.lab.import_(self.f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 3, out)
        self.assertNotIn("alias", self.v5())

    def test_the_real_switch_takes_the_flag(self):
        HL = helpers.load(os.path.join(SRC, "history_load.py"), "history_load_b34", extra_path=SRC)
        roles = {"migtest_exact_security": {"index_permissions": [{"index_patterns": ["wazuh-findings-v5-security"], "allowed_actions": ["read"]}]}}
        sd = tempfile.mkdtemp(prefix="b34-on-")
        self.addCleanup(shutil.rmtree, sd, True)
        a = types.SimpleNamespace(accept_role_loss=True, remove_bundle=False, state_dir=sd, json_out=None)
        with mock.patch.object(HL, "cmd_prove", lambda *x: 0), mock.patch.object(HL, "alias_actions", lambda *x: []), \
                mock.patch.object(HL, "count", lambda *x: 0):
            b = types.SimpleNamespace(total=lambda: 0, man={"indices": {}}, skipped=[])
            rc, out = quiet(HL.cmd_on, lambda m, p, body=None, timeout=600: (200, roles), a, b)
        self.assertEqual(rc, 0, out)
        self.assertIn("migtest_exact_security", out)

    def test_migrate_passes_it_to_the_switch(self):
        t = open(os.path.join(SRC, "migrate.sh")).read()
        body = t[t.index("im_alerts_on() {"):t.index("\n  # the dashboards loaded before the old alerts")]
        self.assertIn("hload on $acc", body)


class OnlyDashboardsPutsBackAMissingPattern(_ScreensLab):
    """An RC 3 tester's migrated dashboard said "Could not locate that index-pattern (id: wazuh-alerts-*)" and the
    saved search opened on wazuh-events-v5* with no query: the Wazuh 5.0.4 dashboard had the dashboards, visualizations
    and saved search, but not the pattern they read. `import FILE --only dashboards` skipped the part as done ("Dashboards
    done") and sent nothing, so the tool had no way to put it back. The person asks for the dashboards again: the part
    runs again, and the tool's record sends only what Wazuh 5.0.4 lacks."""

    def test_the_missing_pattern_is_sent_again(self):
        pat = {"type": "index-pattern", "id": "wazuh-alerts-*", "attributes": {"title": "wazuh-alerts-*", "timeFieldName": "timestamp"}}
        self.lab.set_world(lambda w: w["v4"]["saved_objects"].insert(0, pat))
        f, _ = self.export()
        self.import_(f)
        self.assertIn("wazuh-alerts-*", self.v5()["saved_objects"])

        def lose(w):      # gone from Wazuh 5.0.4 after the import (the dashboards still there)
            w["v5"]["saved_objects"].remove("wazuh-alerts-*")
        self.lab.set_world(lose)
        _, out = self.import_(f, "--only", "dashboards")
        self.assertIn("wazuh-alerts-*", self.v5()["saved_objects"], out)
        self.assertEqual(self.v5()["saved_objects"].count("d-1"), 1, out)     # what is there is not sent twice

    def test_the_guide(self):
        from cases import guide
        t = guide("troubleshooting")
        self.assertIn('**A migrated dashboard says "Could not locate that index-pattern (id: wazuh-alerts-*)"**', t)
        self.assertIn("Run `sudo ./wazuh-migrate.sh import FILE --only dashboards` with the same export file", t)


class AdvancedSettingsInTheImportToDo(_ScreensLab):
    """The dashboard's Advanced settings are not carried: the import's "To do later" names those changed on Wazuh 4.x."""

    def test_named_in_to_do_later(self):
        self.lab.set_world(lambda w: w["v4"].__setitem__("advanced_settings", {"buildNum": 1, "dateFormat:tz": "Europe/Madrid",
                                                                                "discover:sampleSize": 1000}))
        f, _ = self.export()
        self.import_(f)
        todo = re.sub(r"\s+", " ", open(self.home5("report.md")).read().split("## To do later", 1)[1].split("\n## ", 1)[0])
        self.assertIn("Your Wazuh 4.x dashboard's Advanced settings are not carried: dateFormat:tz, discover:sampleSize. Set them "
                      "again on Wazuh 5.0.4 if you need them (Dashboards Management > Advanced settings).", todo)

    def test_none_changed_nothing_said(self):
        """guard"""
        f, _ = self.export()
        self.import_(f)
        self.assertNotIn("Advanced settings", open(self.home5("report.md")).read())


class AnAgentRemovedOn4xIsNamed(unittest.TestCase):
    """An agent removed on 4.x between two exports keeps its key on 5.0 and can still connect; only the agents log said
    so. "To do later" names the agents Wazuh 5.0.4 has and the newer file does not, with how to remove them."""

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="b29-others-")
        self.addCleanup(shutil.rmtree, self.home, True)
        os.makedirs(os.path.join(self.home, "identity-stage"))

    def runs(self, *runs):
        json.dump({"runs": list(runs), "steps": {}}, open(os.path.join(self.home, "identity-stage", "state.json"), "w"))
        return RP_B29.others_todo(self.home)

    def test_the_last_agents_run_names_them(self):
        lines = self.runs({}, {"kept_others": ["009", "012"]})
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("2 agent(s) this file does not carry: 009, 012", lines[0])
        self.assertIn("remove those in Wazuh 5.0.4 (Agents management > Summary)", lines[0])

    def test_nothing_when_the_last_run_kept_none(self):
        """guard"""
        self.assertEqual(self.runs({"kept_others": ["009"]}, {}), [])


def _sh_b29():
    sh = helpers.Shell(os.path.join(SRC, "migrate.sh"), stop_marker="###### main\n")
    lib = open(sh.lib).read()
    open(sh.lib, "w").write("set -- __step\n" + lib)
    return sh


class TheRerunLineRepeatsTheOptions(unittest.TestCase):
    """After Ctrl-C (or at a question) the line "run the same command again" gave "sudo X import FILE" and dropped the
    run's options: the retention went back to 365 days (applied at once to the months already loaded) and the parts left
    out on purpose (users) were loaded. A retention given on the command line was also kept only after the load ended
    well."""

    def setUp(self):
        self.sh = _sh_b29()
        self.addCleanup(self.sh.close)

    def test_the_line_is_the_command_that_ran(self):
        code = ('ME=./wazuh-migrate.sh; IN_GIVEN="/data/my file.gpg"; IN_FILE="$IN_GIVEN"; UPGRADE=0; NX_PROMPT=auto\n'
                'RUN_ARGS=(import "/data/my file.gpg" --only alerts,archives --alerts-retention 400d --passphrase-file /root/pp)\n'
                'BUNDLE_DIR=/nonexistent; WM_ASKING=""; STATE=/nonexistent; say() { printf "%s\\n" "$*"; }\n'
                'import_interrupted')
        rc, out = self.sh.run(code)
        self.assertEqual(rc, 130, out)
        self.assertIn("run the same command again: sudo ./wazuh-migrate.sh import /data/my\\ file.gpg --only alerts,archives "
                      "--alerts-retention 400d --passphrase-file /root/pp", out)

    def test_the_question_stops_say_it_too(self):
        src = open(os.path.join(SRC, "migrate.sh")).read()
        body = src[src.index("questions_or_stop() {"):src.index("child_failed() {")]
        self.assertEqual(body.count("$(rerun_cmd)"), 2, body)
        self.assertNotIn('ac="sudo $ME import', body)

    def test_an_explicit_retention_is_kept_before_the_load(self):
        src = open(os.path.join(SRC, "migrate.sh")).read()
        for fn, var, load in (("im_alerts_load() {", "HISTORY_RETENTION", "hload apply"), ("im_archives() {", "ARCHIVES_RETENTION", "load_unchanged.py")):
            body = src[src.index(fn):]
            body = body[:body.index("\n}\n")]
            keep = body.index('echo "$%s" > "$IMPORT_HOME/' % var)
            self.assertLess(keep, body.index(load), fn)


class TheFivePasswordsAreCheckedFirst(_Lab):
    """A Wazuh 5.0.4 password changed after the install (its credentials.env keeps the install's) gave a 401, or a 300 s
    wait for an indexer "not answering", with no word on the cause. One login each at the start of the import: a refusal
    names the file."""

    def test_the_indexer_password(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_V5_PW_REFUSED=":9200/")
        self.assertEqual(rc, 2, out)
        self.assertIn("the Wazuh 5.0.4 indexer refuses the admin password in ", out)
        self.assertIn("etc/wazuh-indexer/export/credentials.env", out)
        self.assertNotIn("users", self.v5().get("loaded", {}), out)

    def test_the_server_api_password(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_V5_PW_REFUSED="security/user/authenticate")
        self.assertEqual(rc, 2, out)
        self.assertIn("the Wazuh 5.0.4 Server API refuses the password of its user wazuh in ", out)
        self.assertIn("etc/wazuh-manager/export/credentials.env", out)


class APackagesListIsTakenWithCare(unittest.TestCase):
    """artifact_urls.yaml in the current folder was taken whatever its owner, and its value written into the manager
    configuration as it was (markup included)."""

    def test_the_value_is_written_as_text(self):
        conf = "<wazuh_config>\n  <task-manager>\n    <wpk_repository>old</wpk_repository>\n  </task-manager>\n</wazuh_config>\n"
        got = MH_B29.task_manager_set(conf, {"wpk_repository": "h.example/x</wpk_repository><y>&\\1"})
        self.assertIn("<wpk_repository>h.example/x&lt;/wpk_repository&gt;&lt;y&gt;&amp;\\1</wpk_repository>", got)
        self.assertEqual(got.count("<wpk_repository>"), 1)
        got = MH_B29.task_manager_set("<wazuh_config>\n</wazuh_config>\n", {"wpk_repository": "a<b"})
        self.assertIn("<wpk_repository>a&lt;b</wpk_repository>", got)

    def test_a_file_others_can_write_is_not_taken(self):
        sh = _sh_b29()
        self.addCleanup(sh.close)
        p = os.path.join(sh.tmp, "artifact_urls.yaml")
        open(p, "w").write("x: y\n")
        os.chmod(p, 0o600)
        rc, out = sh.run('own_file %s && echo TAKEN || echo LEFT' % p)
        self.assertIn("TAKEN", out)
        os.chmod(p, 0o666)
        rc, out = sh.run('own_file %s && echo TAKEN || echo LEFT' % p)
        self.assertIn("LEFT", out)


class AnScaPolicyIsABareFileName(unittest.TestCase):
    """An import without agents copied each SCA policy a group's agent.conf names with "etc/shared/<path>", a ".."
    included: a crafted group file could copy a host file in, or over another one, as root."""

    def regex(self):
        src = open(os.path.join(SRC, "migrate.sh")).read()
        body = src[src.index("im_groups_noagents() {"):]
        return re.compile(eval(re.search(r'for pol in re\.findall\((rb"[^"]+")', body).group(1)))

    def test_a_path_is_not_taken(self):
        r = self.regex()
        self.assertEqual(r.findall(b"<policy>etc/shared/../../../etc/shadow</policy>"), [])
        self.assertEqual(r.findall(b"<policy>etc/shared/sub/x.yml</policy>"), [])
        self.assertEqual(r.findall(b"<policy> etc/shared/cis_win.yml </policy>"), [b"cis_win.yml"])


class NoPasswordOnACommandLine(unittest.TestCase):
    """The groups step of a Wazuh 4.x with no agent gave the Wazuh 5.0.4 Server API password to python3 as an argument:
    any user of the machine can read a command line (ps, /proc/PID/cmdline). It goes in the environment now."""

    def test_the_groups_step_without_agents_puts_no_password_on_the_command_line(self):
        t = tempfile.mkdtemp(prefix="b32-argv-")
        self.addCleanup(shutil.rmtree, t, True)
        stub = os.path.join(t, "bin")
        os.makedirs(stub)
        with open(os.path.join(stub, "python3"), "w") as f:     # records what the step runs it with, and reads the script
            f.write('#!/bin/sh\nprintf "%%s\\n" "$@" > "%s/argv"\nprintf "%%s" "${WM_API5_PW:-}" > "%s/env"\ncat > /dev/null\n' % (t, t))
        os.chmod(os.path.join(stub, "python3"), 0o755)
        text = open(os.path.join(SRC, "migrate.sh")).read()
        fn = text[text.index("im_groups_noagents() {"):text.index("\nim_groups_pre() {")]     # the function alone
        secret = "S3cr3t-api-password.x"
        code = ('noagents() { return 0; }\nmanager5_up() { return 0; }\napi5pw() { echo "%s"; }\n' % secret) + fn + "\nim_groups_noagents"
        p = subprocess.run(["bash", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           env=dict(os.environ, PATH=stub + ":" + os.environ["PATH"], BUNDLE_DIR=t, V5ETC=t))
        self.assertTrue(os.path.exists(os.path.join(t, "argv")), p.stdout.decode())
        self.assertNotIn(secret, open(os.path.join(t, "argv")).read())
        self.assertEqual(open(os.path.join(t, "env")).read(), secret)       # it gets it in its environment

    def test_no_password_expansion_is_an_argument_in_migrate_sh(self):
        """The whole script: a password helper's output is passed in the environment or a -K file only"""
        bad = []
        for i, l in enumerate(open(os.path.join(SRC, "migrate.sh")).read().splitlines(), 1):
            for m in re.finditer(r'\$\((api5pw|idx5pw)\)', l):
                before = l[:m.start()]
                if not (re.search(r'[A-Z0-9_]+="?$', before) or before.endswith('curl_user "admin:') or before.endswith('curl_user "wazuh:')):
                    bad.append((i, l.strip()[:120]))
        self.assertEqual(bad, [])


class OnlyTheCarriedTypesAreSent(DashboardsNeverHoldBackTheAlerts):
    """The export asks the 4.x dashboard for five types with their references, so an object of another type (the
    Advanced settings, config) can ride along, and the import posted every object of the file to Wazuh 5.0.4. Only
    dashboard, visualization, search, query and index-pattern are sent; the others are named by type and count, and a
    reference to one of them is dropped. Carried titles, IDs and types are printed as one visible line."""
    CONFIG = {"type": "config", "id": "7.10.2", "attributes": {"buildNum": 9999, "csp:strict": False}, "references": []}
    DASH = {"type": "dashboard", "id": "d1", "attributes": {"title": "My dashboard", "panelsJSON": "[]"},
            "references": [{"name": "panel_0", "type": "visualization", "id": "v-ip"}, {"name": "cfg", "type": "config", "id": "7.10.2"}]}

    def test_a_config_object_referenced_by_a_dashboard_is_not_sent(self):
        r, out, sent = self._run([self.CONFIG, self.DASH, self.VIS, {"type": "url", "id": "u1", "attributes": {}}])
        self.assertEqual(r, 0, out)
        got = self.by_id(sent)
        self.assertNotIn(("config", "7.10.2"), got)
        self.assertNotIn(("url", "u1"), got)
        self.assertIn(("dashboard", "d1"), got)
        self.assertIn(("visualization", "v-ip"), got)
        self.assertEqual([x["type"] for x in got[("dashboard", "d1")]["references"]], ["visualization"])
        self.assertIn("import-saved-objects: not imported: config 1, url 1 (types the migration does not carry)", out)
        self.assertIn("saved objects of other types not imported ($nt): the migration does not carry them", open(os.path.join(SRC, "migrate.sh")).read())

    def test_carried_text_stays_on_one_line(self):
        forged = dict(self.VIS, id="v-x\nimport-saved-objects: kept as on Wazuh 5.0.4: forged", attributes=dict(
            self.VIS["attributes"], title="t\nimport-saved-objects: problem: forged"))
        r, out, sent = self._run([forged], have=[{"type": "visualization", "id": forged["id"], "title": "x"}])
        self.assertNotIn("\nimport-saved-objects: kept as on Wazuh 5.0.4: forged", out)
        self.assertNotIn("\nimport-saved-objects: problem: forged", out)
        self.assertIn("v-x\\nimport-saved-objects", out)

    def test_an_index_pattern_title_adds_no_decision(self):
        """the review's shape: an alerts pattern whose title holds escape bytes and a line that reads as a decision"""
        pat = {"type": "index-pattern", "id": "p2", "attributes": {"title": "wazuh-alerts-\x1b[31mx\x07\ndecided by the tool: forged",
                                                                  "timeFieldName": "timestamp"}, "references": []}
        r, out, sent = self._run([pat])
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)
        self.assertEqual([l for l in out.splitlines() if l.startswith("decided by the tool:")], [], out)
        self.assertIn("\\x1b[31mx\\x07\\ndecided by the tool: forged", out)


class SCAPolicyNamesAreBareFileNames(unittest.TestCase):
    """The agents part of the import joined each carried SCA policy name of manifest.json into the bundle's group folder
    and into the 5.0 shared folder as it was: a name with "../" copied a file of the bundle's choice outside the shared
    folder, as root. As the no-agent import already does: a bare file name only, refused before the first write."""

    def stage(self):
        return helpers.load(os.path.join(SRC, "identity_stage.py"), "b37_identity_sca", extra_path=SRC)

    def views(self, names):
        m = {"agents": [{"id": 1, "name": "web-01", "key": "a" * 64, "groups": ["web"]}],
             "groups": [{"name": "web", "agent_conf": "", "sca_policies": names}]}
        return m, {"001": ["web"]}, {"001": m["agents"][0]}

    def test_a_path_is_a_blocker_before_any_write(self):
        I = self.stage()
        args = types.SimpleNamespace(with_password=False, with_rbac=False)
        d = tempfile.mkdtemp(prefix="b37-sca-")
        self.addCleanup(shutil.rmtree, d, True)
        with mock.patch.object(I, "read_api_yaml_limit", lambda: (300, None)):
            for bad in ("../../../profile.d/x.sh", "..", ".", "", "a/b.yml", "agent.conf", "merged.mg", "x\nREFUSED.yml", "a\\b"):
                rep = I.preflight(d, args, quiet=True, views=self.views(["ok.yml", bad]))
                self.assertEqual(len([b for b in rep["blockers"] if b.startswith("SCA policy names that are not a plain file name")]), 1, (bad, rep["blockers"]))
                self.assertNotIn("\n", "".join(rep["blockers"]))
            rep = I.preflight(d, args, quiet=True, views=self.views(["cis_ubuntu24.yml", "my-policy.yaml"]))
            self.assertEqual(rep["blockers"], [])

    def test_the_copy_itself_refuses_a_path(self):
        I = self.stage()
        with self.assertRaises(ValueError):
            I.install_policy("/nonexistent-bundle", "web", "../../../profile.d/x.sh")


class TheIdentityStagesNewFilesAreRootOnly(unittest.TestCase):
    """The identity stage's temporary file (renamed into place as authd.pass, a key file, a state file) was created 0666
    less the umask, and its final mode was set only after the rename: under umask 022 authd.pass was world-readable for
    a moment. It is created 0600 on the open descriptor now, whatever the umask."""

    def test_the_temporary_file_is_0600_whatever_the_umask(self):
        mod = helpers.load(os.path.join(SRC, "identity_stage.py"), "b37_identity_tmp", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="b37-ids-")
        self.addCleanup(shutil.rmtree, d, True)
        old = os.umask(0)
        try:
            fd, tmp = mod.excl_tmp(os.path.join(d, "authd.pass"))
            os.close(fd)
            self.assertEqual(os.stat(tmp).st_mode & 0o777, 0o600)
            p = os.path.join(d, "state.json")
            mod.durable_write(p, "{}")
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
        finally:
            os.umask(old)


class TheImportFindsTheExportFile(unittest.TestCase):
    """J1 (manual test): "sudo ./wazuh-migrate.sh import /root/wazuh-export-...tar.gz.gpg, what if they move it to another
    folder". Without a file (or with a bare name not in this folder) the import looks in this folder, /root and each
    user's home: one found is taken and said; several are listed newest first and asked by number in a terminal (without
    one: listed, exit 3); none: the places looked in. Links and names with control characters are passed over."""

    def setUp(self):
        self.EF = helpers.load(os.path.join(SRC, "export_file.py"), "j1_export_file", extra_path=SRC)
        self.r = tempfile.mkdtemp(prefix="j1-find-")
        self.addCleanup(shutil.rmtree, self.r, True)
        self.cwd = os.path.join(self.r, "work")
        for d in (self.cwd, os.path.join(self.r, "root"), os.path.join(self.r, "home", "ubuntu"), os.path.join(self.r, "home", "ana")):
            os.makedirs(d)
        old = os.getcwd()
        os.chdir(self.cwd)
        self.addCleanup(os.chdir, old)
        p = mock.patch.dict(os.environ, {"WM_ROOT": self.r})
        p.start()
        self.addCleanup(p.stop)

    def put(self, folder, name, age=0):
        p = os.path.join(self.r, folder, name)
        open(p, "w").write("x")
        t = time.time() - age
        os.utime(p, (t, t))
        return p

    def find(self, *args):
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = self.EF.main(["find-export"] + list(args))
        return rc, out.getvalue()

    def test_one_file_in_a_home_is_taken(self):
        p = self.put("home/ubuntu", "wazuh-export-aio-20261204-114301.tar.gz.gpg")
        self.assertEqual(self.find(), (0, p + "\n"))

    def test_a_bare_name_is_looked_for_by_its_name(self):
        self.put("home/ubuntu", "wazuh-export-aio-20261204-114301.tar.gz.gpg")
        p = self.put("root", "wazuh-export-aio-20261205-090000.tar.gz.gpg")
        self.assertEqual(self.find("--name", "wazuh-export-aio-20261205-090000.tar.gz.gpg"), (0, p + "\n"))

    def test_several_are_listed_newest_first(self):
        old = self.put("home/ana", "wazuh-export-aio-20261201-100000.tar.gz.gpg", age=7200)
        new = self.put("work", "wazuh-export-aio-20261204-114301.tar.gz.gpg", age=60)
        rc, out = self.find()
        self.assertEqual(rc, 3)
        lines = out.splitlines()
        self.assertTrue(lines[0].startswith("  1. %s (" % new), lines)
        self.assertTrue(lines[1].startswith("  2. %s (" % old), lines)

    def test_none_says_where_it_looked(self):
        rc, out = self.find()
        self.assertEqual(rc, 1)
        self.assertIn("this folder (%s), %s/root and the users' homes (%s/home/*)" % (self.cwd, self.r, self.r), out)

    def test_links_and_odd_names_are_passed_over(self):
        target = self.put("root", "secret.txt")
        os.symlink(target, os.path.join(self.r, "home", "ana", "wazuh-export-aio-20261204-114301.tar.gz.gpg"))
        self.put("home/ubuntu", "wazuh-export-aio\n-20261204.tar.gz.gpg")
        self.assertEqual(self.find()[0], 1)

    def test_the_import_runs_without_a_file(self):
        m = open(os.path.join(SRC, "migrate.sh")).read()
        self.assertIn("  im_find_file\n", m[m.index("cmd_import() {"):])
        self.assertNotIn('refuse "give the export file', m)


class TheImportWithoutAFileTakesTheOneFound(_Lab):
    """The whole run: the export's file copied into a user's home on Wazuh 5.0.4, `import` with no file."""

    def test_it_imports_the_file_found(self):
        f, _ = self.export()
        home = os.path.join(self.lab.v5root, "home", "ubuntu")
        os.makedirs(home)
        shutil.copy(f, home)
        rc, out = self.lab.import_("--passphrase-file", self.pf, **DEFAULT)
        self.assertEqual(rc, 0, out)
        self.assertIn("Importing the export file found here: %s" % os.path.join(home, os.path.basename(f)), out)
        self.assertIn("Import finished", out)


class TheOldAlertsChecksComeFirst(_Lab):
    """The security review (scale): the old alerts' shard and disk checks ran in the alerts step, after the users,
    settings and agents were loaded, so a file that did not fit stopped half-way. They run before anything is loaded now
    (the load checks again), and a shorter --alerts-retention, which the refusal names, gets past them."""
    LIMIT = {"FAKE_HISTORY_LIMIT": "990,20,1000", "FAKE_HISTORY_FITS": "30d"}

    def test_a_file_that_does_not_fit_stops_before_anything_is_loaded(self):
        f, _ = self.export()
        rc, out = self.import_(f, ok=False, **self.LIMIT)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: the old alerts do not fit: the Wazuh 5.0.4 indexer can hold 1000 shards "
                      "(cluster.max_shards_per_node, 1000 per data node, 1 data node). It holds 990, and the old alerts add 20.", out)
        self.assertIn("or load fewer months with a shorter --alerts-retention (the months it leaves out are not loaded, and not counted)", out)
        self.assertIn("To load the other parts meanwhile: sudo ", out)
        self.assertIn("Nothing was loaded.", out)
        for step in ("users: Server API users and roles", "agents: register them", "settings: convert and apply"):
            self.assertNotIn(step, out)
        self.assertFalse(self.v5().get("history"))

    def test_the_retention_that_fits_gets_past(self):
        f, _ = self.export()
        rc, out = self.import_(f, "--alerts-retention", "30d", **self.LIMIT)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("do not fit", out)
        self.assertTrue(self.v5().get("history"))


class AnAlertsLoadTheIndexerRefusesSaysWhy(_Lab):
    """The security review (scale): when the indexer refused a month for its shard limit, the screen cut its answer to
    "(the details are in the log)" and said to run the same command again, which met the same refusal."""

    def test_the_cause_and_what_to_change(self):
        f, _ = self.export()
        rc, out = self.import_(f, ok=False, FAKE_HISTORY_FAIL="shards")
        self.assertNotEqual(rc, 0)
        self.assertIn("Stopped: the old alerts stopped: the Wazuh 5.0.4 indexer refused to add 2 shards, which would take it over "
                      "its limit of 1000 open shards (cluster.max_shards_per_node times its data nodes). It holds 999.", out)
        self.assertIn("Raise cluster.max_shards_per_node on the Wazuh 5.0.4 indexer (PUT _cluster/settings), or load fewer "
                      "months with a shorter --alerts-retention", out)
        self.assertNotIn("it goes on from the part that failed", out)
        self.assertNotIn("(the details are in the log)", out)
        log = re.search(r"Its log: (\S+)", out).group(1)
        self.assertIn("maximum LOCAL_ONLY shards open", open(log).read())      # the whole answer stays in the log


class TheGuideSaysTheChecksComeFirst(unittest.TestCase):
    def test_the_guide_says_so(self):
        from cases import guide
        self.assertIn("The import checks the disk and the shards for every month it loads, before it loads anything; a month "
                      "the retention leaves out is not counted. When they do not fit, it says what to change: the indexer's "
                      "`cluster.max_shards_per_node`, more disk, or a shorter `--alerts-retention`.", guide("old-alerts"))
        self.assertIn("before it loads anything, the import checks that three times the uncompressed size of the alerts it "
                      "loads is free there", guide("before-you-start"))



class FakeServerApi:
    """The Wazuh 5.0.4 Server API as identity_stage.py uses it, on a local HTTP port: login, paged agent and group lists,
    group creation and agent.conf upload, agent insert (which writes the manager's client.keys, as the manager does) and
    group assignment in bulk. `stored_key` / `stored_name` make the manager keep another key or name than the one sent for
    an id; `refuse_group` makes it refuse assigning a group (failed_items). Every request is recorded."""

    TOKEN = "fake-token-for-tests"

    def __init__(self, conf, shared, agents=None, stored_key=None, stored_name=None, refuse_group=None):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        self.conf, self.shared = conf, shared
        self.agents = dict(agents or {})          # id: {"name", "key", "groups"}
        self.groups = {"default"}
        self.stored_key, self.stored_name = dict(stored_key or {}), dict(stored_name or {})
        self.refuse_group = set(refuse_group or ())
        self.requests, self.unknown, self.lock = [], [], threading.Lock()
        os.makedirs(os.path.join(shared, "default"), exist_ok=True)
        self.write_keys()
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, code, body, ctype="application/json"):
                data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def handle_any(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                u = urllib.parse.urlsplit(self.path)
                qs = dict(urllib.parse.parse_qsl(u.query))
                with fake.lock:
                    fake.requests.append((self.command, u.path, qs))
                    if u.path == "/security/user/authenticate":
                        return self.reply(200, fake.TOKEN, "text/plain")
                    if self.headers.get("Authorization") != "Bearer " + fake.TOKEN:
                        return self.reply(401, {"title": "Unauthorized", "error": 6000})
                    code, body = fake.route(self.command, u.path, qs, raw)
                return self.reply(code, body)

            do_GET = do_POST = do_PUT = do_DELETE = handle_any

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def write_keys(self):
        with open(os.path.join(self.conf, "client.keys"), "w") as h:
            for i in sorted(self.agents):
                h.write("%s %s any %s\n" % (i, self.agents[i]["name"], self.agents[i]["key"]))

    @staticmethod
    def page(items, qs):
        off, lim = int(qs.get("offset", 0)), int(qs.get("limit", 500))
        return 200, {"data": {"affected_items": items[off:off + lim], "total_affected_items": len(items),
                              "failed_items": [], "total_failed_items": 0}, "error": 0}

    def writes(self):
        return [r for r in self.requests if r[0] in ("POST", "PUT", "DELETE") and r[1] != "/security/user/authenticate"]

    def route(self, method, path, qs, raw):
        if method == "GET" and path == "/agents":
            items = [{"id": "000", "name": "manager", "group": None}] + \
                    [{"id": i, "name": a["name"], "group": list(a["groups"])} for i, a in sorted(self.agents.items())]
            return self.page(items, qs)
        if method == "GET" and path == "/groups":
            return self.page([{"name": g} for g in sorted(self.groups)], qs)
        if method == "POST" and path == "/groups":
            g = json.loads(raw)["group_id"]
            if g in self.groups:
                return 400, {"title": "Bad Request", "detail": "Group already exists", "error": 1711}
            self.groups.add(g)
            os.makedirs(os.path.join(self.shared, g), exist_ok=True)
            with open(os.path.join(self.shared, g, "agent.conf"), "w") as h:
                h.write("<agent_config>\n\n  <!-- Shared agent configuration here -->\n\n</agent_config>\n")
            return 200, {"data": {"affected_items": [g], "failed_items": []}, "message": "Group created", "error": 0}
        if method == "PUT" and path.startswith("/groups/") and path.endswith("/configuration"):
            g = urllib.parse.unquote(path.split("/")[2])
            with open(os.path.join(self.shared, g, "agent.conf"), "w") as h:
                h.write(raw.decode())
            return 200, {"data": {"affected_items": [g], "failed_items": []}, "error": 0}
        if method == "POST" and path == "/agents/insert":
            b = json.loads(raw)
            if b["id"] in self.agents:
                return 400, {"title": "Bad Request", "detail": "Agent ID already exists", "error": 1708}
            self.agents[b["id"]] = {"name": self.stored_name.get(b["id"], b["name"]),
                                    "key": self.stored_key.get(b["id"], b["key"]), "groups": ["default"]}
            self.write_keys()
            return 200, {"data": {"id": b["id"], "key": "base64"}, "error": 0}
        if method == "PUT" and path == "/agents/group":
            g, ids = qs["group_id"], [x for x in qs.get("agents_list", "").split(",") if x]
            ok, bad = [], []
            for i in ids:
                if i not in self.agents or g not in self.groups or g in self.refuse_group:
                    bad.append({"error": {"code": 1751, "message": "refused by the fake"}, "id": [i]})
                    continue
                a = self.agents[i]
                if qs.get("force_single_group") == "true":
                    a["groups"] = [g]
                elif g not in a["groups"]:
                    a["groups"].append(g)
                ok.append(i)
            return 200, {"data": {"affected_items": ok, "failed_items": bad, "total_failed_items": len(bad)},
                         "error": 0 if not bad else 2}
        self.unknown.append((method, path))
        return 404, {"title": "Not Found", "detail": "%s %s is not served by the fake" % (method, path), "error": 404}


class TheAgentsImportIsCheckedForReal(unittest.TestCase):
    """identity_stage.py run, unmocked from the command line to the gate: do_inserts, plan_memberships, do_memberships and
    compare run against a fake Server API and a temporary client.keys that the fake manager writes. The gate must say
    PASS (exit 0) only when Wazuh 5.0.4 holds every agent with the file's ID, name, key and groups."""

    K1, K2, K3 = "a" * 64, "b" * 64, "c" * 64

    def setUp(self):
        self.mod = helpers.load(os.path.join(SRC, "identity_stage.py"), "b50_identity_stage_real", extra_path=SRC)
        self.t = tempfile.mkdtemp(prefix="b50-identity-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.conf, self.bundle = os.path.join(self.t, "etc"), os.path.join(self.t, "bundle")
        self.shared = os.path.join(self.conf, "shared")
        os.makedirs(self.shared)
        os.makedirs(self.bundle)
        self.api_yaml = os.path.join(self.t, "api.yaml")
        with open(self.api_yaml, "w") as h:
            h.write("access:\n  max_request_per_minute: 300\n")
        self.verify = os.path.join(self.t, "verify-agent-conf")       # the manager's validator: accepts every file
        with open(self.verify, "w") as h:
            h.write("#!/bin/sh\nexit 0\n")
        os.chmod(self.verify, 0o755)
        self.agents = [{"id": 1, "name": "web-01", "key": self.K1, "ip": "any", "groups": ["default", "web", "pci"]},
                       {"id": 2, "name": "db-01", "key": self.K2, "ip": "any", "groups": ["db"]},
                       {"id": 3, "name": "lap-01", "key": self.K3, "ip": "any", "groups": ["default"]}]
        self.web_conf = "<agent_config>\n  <labels>\n    <label key=\"tier\">web</label>\n  </labels>\n</agent_config>\n"
        json.dump({"agents": self.agents,
                   "groups": [{"name": "web", "agent_conf": self.web_conf}, {"name": "pci", "agent_conf": ""},
                              {"name": "db", "agent_conf": ""}]},
                  open(os.path.join(self.bundle, "manifest.json"), "w"))

    def fake(self, **k):
        f = FakeServerApi(self.conf, self.shared, **k)
        self.addCleanup(f.close)
        return f

    def run_stage(self, fake, *extra):
        mod, real_api = self.mod, self.mod.Api
        argv = ["identity_stage.py", "run", self.bundle, "--state", os.path.join(self.t, "state"), "--max-passes", "2",
                "--cooldown-wait", "0"] + list(extra)
        plans = []
        real_plan = mod.plan_memberships

        class Pointed(real_api):
            """the module's own client, pointed at the fake (its static Api.ok stays the real one)"""
            def __init__(self, per_minute, *a, **k):
                real_api.__init__(self, per_minute, url=fake.url, password="test-only")

        def plan(want, have):
            p = real_plan(want, have)
            plans.append(p)
            return p
        with mock.patch.object(sys, "argv", argv), mock.patch.object(mod, "CONF", self.conf), \
                mock.patch.object(mod, "SHARED", self.shared), mock.patch.object(mod, "API_YAML", self.api_yaml), \
                mock.patch.object(mod, "VERIFY_CONF", self.verify), mock.patch.object(mod, "plan_memberships", plan), \
                mock.patch.object(mod, "Api", Pointed):
            rc, out = quiet(mod.main)
        self.assertEqual(fake.unknown, [], out)       # every request the stage sent is one the fake knows
        st = json.load(open(os.path.join(self.t, "state", "state.json")))
        return rc, out, plans, st["runs"][-1]

    def keys_on_disk(self):
        return self.mod.registry_keys(os.path.join(self.conf, "client.keys"))

    def test_a_matching_import_passes_and_writes_every_agent_as_the_file_says(self):
        fake = self.fake()
        rc, out, plans, run = self.run_stage(fake)
        self.assertEqual(rc, 0, out)
        self.assertIn("GATE PASS: target equals the bundle True", out)
        self.assertEqual(run["result"], "PASS")
        self.assertEqual(run["gate"]["differences"], {k: 0 for k in run["gate"]["differences"]}, out)
        self.assertEqual(self.keys_on_disk(), {"001": ("web-01", self.K1), "002": ("db-01", self.K2), "003": ("lap-01", self.K3)})
        self.assertEqual({i: a["groups"] for i, a in fake.agents.items()},
                         {"001": ["default", "web", "pci"], "002": ["db"], "003": ["default"]})
        self.assertEqual(open(os.path.join(self.shared, "web", "agent.conf")).read(), self.web_conf)
        # after the inserts every agent is in default only: 001 gets its tail appended, 002 is reset to db, 003 is equal
        self.assertEqual(plans[0], {"001": (1, False), "002": (0, True)})
        self.assertEqual(run["counters"]["inserted"], 3)
        # a rerun on the equal target writes nothing and still passes
        n = len(fake.writes())
        rc, out, plans, run = self.run_stage(fake)
        self.assertEqual(rc, 0, out)
        self.assertIn("cut import: 3 agent(s) already on 5.0, every one equal to the bundle", out)
        self.assertEqual(fake.writes()[n:], [], out)
        self.assertEqual(plans[0], {})

    def test_a_key_the_manager_holds_differently_fails_the_gate(self):
        fake = self.fake(stored_key={"002": "d" * 64})
        rc, out, plans, run = self.run_stage(fake)
        self.assertEqual(rc, 1, out)
        self.assertIn("GATE FAIL: target equals the bundle False", out)
        self.assertEqual(run["result"], "FAIL")
        self.assertEqual(run["gate"]["differences"]["keys_differ"], 1, out)
        self.assertEqual(run["gate"]["differences"]["renamed"], 0, out)

    def test_an_agent_the_manager_holds_under_another_name_fails_the_gate(self):
        fake = self.fake(stored_name={"003": "lap-01-renamed"})
        rc, out, plans, run = self.run_stage(fake)
        self.assertEqual(rc, 1, out)
        self.assertIn("GATE FAIL", out)
        self.assertEqual(run["gate"]["differences"]["renamed"], 1, out)
        self.assertEqual(run["gate"]["differences"]["keys_differ"], 0, out)

    def test_an_agent_already_there_under_another_name_is_refused_before_any_write(self):
        fake = self.fake(agents={"001": {"name": "someone-else", "key": self.K1, "groups": ["default"]}})
        rc, out, plans, run = self.run_stage(fake)
        self.assertEqual(rc, 2, out)
        self.assertIn("BLOCKER: 1 agent id(s) on the target carry another name", out)
        self.assertEqual(run["result"], "refused by the preflight")
        self.assertEqual(fake.writes(), [])

    def test_a_membership_difference_is_planned_and_applied(self):
        # a cut import: the agents are there with the file's keys, 001 in default only, 002 in the wrong group
        fake = self.fake(agents={"001": {"name": "web-01", "key": self.K1, "groups": ["default"]},
                                 "002": {"name": "db-01", "key": self.K2, "groups": ["default", "web"]},
                                 "003": {"name": "lap-01", "key": self.K3, "groups": ["default"]}})
        rc, out, plans, run = self.run_stage(fake)
        self.assertEqual(rc, 0, out)
        self.assertIn("GATE PASS", out)
        self.assertEqual(plans[0], {"001": (1, False), "002": (0, True)})
        self.assertEqual({i: a["groups"] for i, a in fake.agents.items()},
                         {"001": ["default", "web", "pci"], "002": ["db"], "003": ["default"]})
        self.assertEqual(run["counters"].get("inserted", 0), 0)
        assigns = [(qs["group_id"], qs["agents_list"], qs.get("force_single_group")) for m, p, qs in fake.writes() if p == "/agents/group"]
        self.assertIn(("db", "002", "true"), assigns)
        self.assertIn(("web", "001", None), assigns)

    def test_a_membership_the_manager_refuses_fails_the_gate(self):
        fake = self.fake(refuse_group={"pci"})
        rc, out, plans, run = self.run_stage(fake)
        self.assertEqual(rc, 1, out)
        self.assertIn("GATE FAIL", out)
        self.assertEqual(run["gate"]["differences"]["membership_differs"], 1, out)
        self.assertEqual(fake.agents["001"]["groups"], ["default", "web"])


class TheRoleAuditBeforeTheOldAlertsForReal(unittest.TestCase):
    """history_load.py's role audit (audit-roles, and the one inside `on`), run from its command line against an in-memory
    indexer that serves the security plugin's roles: wildcard patterns that also cover the two history aliases are
    listed as readers of the old alerts, a pattern that covers one alias only or names a stream exactly loses the
    modules, a write-only role is no reader, FLS and DLS roles are named, and a loss not accepted refuses (exit 3) and
    switches nothing on. Needs neither the identity tool nor the ruleset tool."""

    ROLES = {
        "wide_reader": [{"index_patterns": ["wazuh-findings-v5*"], "allowed_actions": ["read"]}],
        "all_indices": [{"index_patterns": ["*"], "allowed_actions": ["indices_all"]}],
        "search_family": [{"index_patterns": ["wazuh-findings-*"], "allowed_actions": ["indices:data/read/search"]}],
        "fls_reader": [{"index_patterns": ["wazuh-findings-v5*"], "allowed_actions": ["read"], "fls": ["~source.ip"]}],
        "dls_reader": [{"index_patterns": ["wazuh-findings-*"], "allowed_actions": ["search"],
                        "dls": "{\"term\": {\"agent.id\": \"001\"}}"}],
        "writer_only": [{"index_patterns": ["wazuh-findings-v5*", "wazuh-findings-v5-security"],
                         "allowed_actions": ["indices:data/write/index", "write", "create_index"]}],
        "unrelated": [{"index_patterns": ["logs-*"], "allowed_actions": ["read"]}],
        "exact_security": [{"index_patterns": ["wazuh-findings-v5-security"], "allowed_actions": ["read"]}],
        "main_alias_only": [{"index_patterns": ["wazuh-findings-v5-l*", "wazuh-findings-v5-system-activity"],
                             "allowed_actions": ["read"]}],
    }
    GAIN = ["all_indices", "dls_reader", "fls_reader", "search_family", "wide_reader"]
    LOSE = ["exact_security", "main_alias_only"]

    def setUp(self):
        import cases
        import copy
        HL = self.HL = helpers.load(os.path.join(SRC, "history_load.py"), "b50_history_load_roles", extra_path=SRC)
        self.t = tempfile.mkdtemp(prefix="b50-roles-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.bundle = cases.history_bundle(os.path.join(self.t, "b"), {"wazuh-alerts-4.x-2026.11.02": ["a1", "a2"]}, "bundle-b50")
        self.state = os.path.join(self.t, "s")

        class Indexer(cases.MemIndexer):
            """MemIndexer with the security plugin's roles and the history aliases resolved to their indices"""
            def __init__(self, roles):
                cases.MemIndexer.__init__(self)
                self.roles, self.sent = roles, []

            def names(self, pat):
                real = []
                for p in pat.split(","):
                    if p == HL.ALIAS_MAIN and p in self.aliases:
                        p = HL.MAIN_PREFIX + "*"
                    elif p == HL.ALIAS_CLOUD and p in self.aliases:
                        p = HL.CLOUD_PREFIX + "*"
                    real.append(p)
                return cases.MemIndexer.names(self, ",".join(real))

            def handle(self, method, path, body):
                self.sent.append((method, path.partition("?")[0]))
                if path.partition("?")[0] == "/_plugins/_security/api/roles" and method == "GET":
                    return 200, {n: {"reserved": False, "index_permissions": copy.deepcopy(v)} for n, v in self.roles.items()}
                return cases.MemIndexer.handle(self, method, path, body)
        self.Indexer = Indexer

    def run_hl(self, mem, cmd, *extra):
        HL = self.HL
        argv = ["history_load.py", cmd, "--bundle", self.bundle, "--state-dir", self.state, "--cluster-name", "wazuh",
                "--agent-ids", "not-carried", "--workers", "1", "--breaker-max", "0"] + list(extra)
        tmpl = {"index_patterns": [HL.MAIN_PREFIX + "*"],
                "template": {"mappings": {"_meta": dict(HL.MARK, wazuh_migration_bundle="bundle-b50")}}}
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(HL, "Api", lambda a: mem), \
                mock.patch.object(HL, "build_template", lambda api, b, p, ids, reg=None: (tmpl, 1, {})), \
                mock.patch.object(HL, "url_is_local", lambda u: False), contextlib.redirect_stdout(buf):
            try:
                HL.main()
                rc = 0
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else 1
                if not isinstance(e.code, int) and e.code:
                    buf.write("\n" + str(e.code))
        return rc, buf.getvalue()

    def audit(self, roles, *extra):
        mem = self.Indexer(roles)
        js = os.path.join(self.t, "role-audit.json")
        rc, out = self.run_hl(mem, "audit-roles", "--json", js, *extra)
        return rc, out, json.load(open(js)), mem

    def test_a_loss_not_accepted_refuses_with_exit_3_and_writes_nothing(self):
        rc, out, res, mem = self.audit(self.ROLES)
        self.assertEqual(rc, 3, out)
        self.assertIn("REFUSE: fix or accept the exact-name roles (--accept-role-loss)", out)
        self.assertEqual(res["gain_history"], self.GAIN, out)
        self.assertEqual(res["lose_modules"], self.LOSE, out)
        self.assertEqual([m for m, p in mem.sent if m != "GET"], [], out)
        self.assertEqual(mem.aliases, set())

    def test_the_lists_name_each_kind_of_role(self):
        rc, out, res, mem = self.audit(self.ROLES, "--accept-role-loss")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("REFUSE", out)
        self.assertIn("(they will read the 4.x alerts): %s" % self.GAIN, out)
        self.assertIn("(403 on every module once the aliases are on): %s" % self.LOSE, out)
        self.assertEqual(res["fls_leak"], [{"role": "fls_reader", "fls": ["~source.ip"]}])
        self.assertEqual(res["dls"], [{"role": "dls_reader", "dls": "{\"term\": {\"agent.id\": \"001\"}}"}])
        listed = set(res["gain_history"]) | set(res["lose_modules"])
        self.assertNotIn("writer_only", listed)          # it writes the findings, it does not read them
        self.assertNotIn("unrelated", listed)

    def test_wildcards_over_the_aliases_alone_switch_on_without_a_question(self):
        rc, out, res, mem = self.audit({n: self.ROLES[n] for n in self.GAIN + ["writer_only", "unrelated"]})
        self.assertEqual(rc, 0, out)
        self.assertEqual(res["lose_modules"], [], out)
        self.assertEqual(res["gain_history"], self.GAIN, out)

    def test_the_switch_refuses_a_loss_not_accepted_and_takes_the_flag(self):
        mem = self.Indexer(self.ROLES)
        rc, out = self.run_hl(mem, "apply")
        self.assertEqual(rc, 0, out)
        rc, out = self.run_hl(mem, "on")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("PROOF: OK", out)                  # the refusal is the audit's, not the proof's
        self.assertIn("a role would lose every module: not switching the history on", out)
        self.assertEqual(mem.aliases, set(), out)
        self.assertNotIn(("POST", "/_aliases"), mem.sent, out)
        rc, out = self.run_hl(mem, "on", "--accept-role-loss")
        self.assertEqual(rc, 0, out)
        self.assertEqual(mem.aliases, {self.HL.ALIAS_MAIN}, out)
        self.assertIn("2 of 2 expected history documents", out)
