"""The export: the encrypted file and its passphrase, the 4.x stop before the copy and the checks before it, and the
secrets it never leaves unencrypted."""
from unittest import mock
import contextlib
import fakehost
import helpers
import io
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import time
import types
import unittest
import unittest.mock

from cases import (_ScreensLab, _Lab, _Lab_2, DOCS, KEEP_LINE, BS_3 as BS, BS_4, DEFAULT, DF_STUB, EF, PASS,
    quiet_2 as quiet, SHORT, SRC, guide, tree_digest, write_2 as write)


class WrongPassphraseAskedAgain(_Lab):
    def test_three_tries_at_the_terminal(self):
        f, _ = self.export()
        rc, out = self.lab.tty(self.lab.v5root, ["import", f, "--only", "agents"],
                               [(r"Passphrase of the export file: ", "not the passphrase at all"),
                                (r"Passphrase of the export file: ", PASS)])
        self.assertEqual(rc, 0, out)
        self.assertIn("That passphrase does not open this file: try again (1 of 3 tries used).", out)
        self.assertEqual(out.count("Passphrase of the export file:"), 2)
        rc, out = self.lab.tty(self.lab.v5root, ["import", f, "--only", "agents"], [(r"Passphrase of the export file: ", PASS)])
        # The explanation left the short screen for the report (and the long output, --verbose)
        self.assertNotIn("The passphrase is asked on every run", out)
        self.assertIn("The passphrase is asked on every run: the file's content is never kept unencrypted between runs",
                      open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read())
        rc, out = self.lab.tty(self.lab.v5root, ["import", f, "--only", "agents", "--verbose"], [(r"Passphrase of the export file: ", PASS)])
        self.assertIn("The passphrase is asked on every run: the file's content is never kept unencrypted between runs", out)


class ThePassphraseScreensSayItOnce(_Lab):
    """RC 3 user test: after three passphrases too short, the export said REFUSED twice ("no passphrase was given after
    three tries: nothing was written", then "no passphrase was given: nothing was written"); a wrong passphrase at the
    import said only that it was wrong, not what to do next."""

    def test_three_short_passphrases_are_refused_once(self):
        rc, ex = self.lab.tty(self.lab.v4root, ["export"], [(r"Passphrase for the export file: ", "short"),
                                                           (r"Passphrase for the export file: ", "short"),
                                                           (r"Passphrase for the export file: ", "short")])
        self.assertEqual(rc, 2, ex)
        self.assertEqual(ex.count("REFUSED"), 1, ex)
        self.assertIn("no passphrase was given after three tries: nothing was written", ex)
        # RC 3 test (slot 9): "Type it again" after the first try read as the confirmation, which is asked only after a
        # passphrase long enough
        self.assertEqual(ex.count("Too short: use at least 12 characters (a few words work well).\n"), 3, ex)
        self.assertNotIn("Type it again", ex)
        self.assertNotIn("again", ex[:ex.index("Passphrase for the export file:")])     # the first prompt of all

    def test_an_empty_passphrase_at_the_import_is_asked_once_more(self):
        f, _ = self.export()
        rc, out = self.lab.tty(self.lab.v5root, ["import", f, "--only", "agents"],
                               [(r"Passphrase of the export file: ", ""), (r"Passphrase of the export file: ", PASS)])
        self.assertEqual(rc, 0, out)
        self.assertIn("No passphrase was typed.", out)
        self.assertNotIn("Type it again", out)

    def test_a_wrong_passphrase_at_the_terminal_says_what_to_do(self):
        f, _ = self.export()
        rc, out = self.lab.tty(self.lab.v5root, ["import", f, "--only", "agents"],
                               [(r"Passphrase of the export file: ", "not the passphrase at all")] * 3)
        self.assertEqual(rc, 2, out)
        self.assertIn("The file was not imported: the passphrase is not the one this file was exported with", out)
        self.assertIn("Run the same command again and type the passphrase given at the export.", out)
        self.assertIn("If that passphrase is lost, the file cannot be opened: while Wazuh 4.x is still installed, export "
                      "again with a new one. If the copy may be damaged, copy the file again from where you kept it.", " ".join(out.split()))


class NothingWrittenUnderVarOssec(_Lab):
    def test_no_python_cache_file_appears_under_4x(self):
        f, out = self.export()
        caches = [r for r, ds, _ in os.walk(os.path.join(self.lab.v4root, "var", "ossec")) if os.path.basename(r) == "__pycache__"]
        self.assertEqual(caches, [])
        self.assertIn("export PYTHONDONTWRITEBYTECODE=1", open(os.path.join(SRC, "migrate.sh")).read())


class Stop4xFirst(_ScreensLab):
    """The export stops the 4.x manager and Filebeat before it copies (after the passphrase and every check), leaves
    them stopped and says so in one line with the command to start them; a second export of a stopped 4.x works."""

    def test_the_stop_comes_after_the_checks_and_before_the_copy(self):
        f, out = self.export()
        c = self.calls4()
        self.assertEqual(self.stopped4(), ["filebeat", "wazuh-manager"])
        self.assertLess(c.index("_cat/indices/wazuh-alerts-4.x-*,wazuh-archives-4.x-*"), c.index("systemctl stop wazuh-manager"))  # the space check
        self.assertLess(c.index("systemctl stop wazuh-manager"), c.index("_cat/indices/wazuh-archives-4.x-*?h=index"))           # the copy
        self.assertIn("Wazuh 4.x is stopped, so nothing arrives after the copy. %s" % KEEP_LINE.rstrip(), out)
        self.assertNotIn("To start it again meanwhile", out)      # J1: the guide's "Export again" page says how and when
        self.assertTrue(os.path.exists(os.path.join(self.lab.home(self.lab.v4root), "export-fleet-facts.json")))

    def test_a_refused_export_stops_nothing(self):   # guard
        json.dump({"wazuh-manager": "4.13.0-1", "wazuh-indexer": "4.13.0-1", "wazuh-dashboard": "4.13.0-1"},
                  open(os.path.join(self.lab.v4root, "fake", "packages.json"), "w"))
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertNotIn("systemctl stop", self.calls4())
        self.assertEqual(self.stopped4(), [])

    def test_a_second_export_of_a_stopped_4x_works(self):
        f1, _ = self.export()
        self.assertEqual(self.stopped4(), ["filebeat", "wazuh-manager"])
        f2, out = self.export()
        self.assertNotEqual(f1, f2)
        self.assertIn("Agents: 3 agents, 3 groups", out)
        log = re.search(r"Details: (\S+)/report\.md", out).group(1) + "/logs/run-01.log"
        self.assertIn("what it knew of each agent comes from that export", open(log).read())
        rc, out = self.lab.import_(f2, "--passphrase-file", self.pf, **DEFAULT)
        self.assertEqual(rc, 0, out)
        self.assertEqual(sorted(json.load(open(self.home5("preflight", "fleet-facts.json")))["agents"]), ["001", "002", "003"])

    def test_a_stopped_4x_no_export_read_says_what_to_do_and_changes_nothing(self):
        open(os.path.join(self.lab.v4root, "fake", "stopped"), "w").write("wazuh-manager\n")
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: the Wazuh 4.x manager is not running, and no earlier export read what it knows of your agents. "
                      "Start it (sudo systemctl start wazuh-manager), then run the same command again", out)
        self.assertNotIn("systemctl stop", self.calls4())
        self.assertNotIn("Passphrase", out)                          # refused before anything is asked

    def test_an_export_that_fails_after_the_stop_says_4x_is_stopped(self):
        rc, out = self.lab.export("--passphrase-file", self.pf, FAKE_DUMP_FAIL="1")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("Wazuh 4.x is stopped, so nothing arrives after the copy. To start it again meanwhile, sudo systemctl enable --now "
                      "wazuh-manager filebeat", out)


class EncryptedFile(unittest.TestCase):
    """export_file.py: gpg AES-256 with its integrity check; the passphrase through a pipe; refusals in plain words."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="b1-ef-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.b = os.path.join(self.t, "bundle")
        os.makedirs(os.path.join(self.b, "identity"))
        os.makedirs(os.path.join(self.b, "history", "data"))
        self.fmt(1, "4.14.3")
        open(os.path.join(self.b, "identity", "manifest.json"), "w").write('{"agents": [{"id": 1, "key": "SECRET-KEY-0123456789"}]}')
        open(os.path.join(self.b, "history", "data", "x.gz"), "wb").write(os.urandom(40000))
        self.pf = os.path.join(self.t, "pass")
        fakehost.write(self.pf, PASS + "\n", 0o600)

    def fmt(self, version, source, name="wazuh-migrate-export"):
        json.dump({"format": name, "format_version": version, "source": {"version": source},
                   "parts": {"agents": {"carried": True}, "alerts": {"carried": True}}}, open(os.path.join(self.b, "FORMAT.json"), "w"))

    def run_ef(self, *args, stdin=None):
        p = subprocess.run([sys.executable, os.path.join(SRC, "export_file.py")] + list(args), input=stdin,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        return p.returncode, p.stdout.decode(errors="replace")

    def seal(self, out=None):
        out = out or os.path.join(self.t, "out", "export.tar.gz.gpg")
        rc, o = self.run_ef("seal", "--bundle", self.b, "--out", out, "--passphrase-file", self.pf)
        self.assertEqual(rc, 0, o)
        return out

    def raw_seal(self, members, out):
        """An encrypted file of any content (for the refusals seal itself would not write)."""
        g = EF.Gpg(self.t)
        try:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as t:
                for name, data, *link in members:     # (name, b"", first name): a hard link to an earlier member
                    ti = tarfile.TarInfo(name)
                    if link:
                        ti.type, ti.linkname = tarfile.LNKTYPE, link[0]
                    ti.size = len(data)
                    t.addfile(ti, io.BytesIO(data))
            p = g.popen(EF.ENCRYPT + ["--output", out], PASS, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            p.communicate(buf.getvalue())
            self.assertEqual(p.returncode, 0)
        finally:
            g.close()
        return out

    def open_(self, f, into=None, *extra, pf=None):
        into = into or os.path.join(self.t, "into-%d" % len(os.listdir(self.t)))
        rc, o = self.run_ef("open", "--file", f, "--into", into, "--passphrase-file", pf or self.pf, *extra)
        return rc, o, into

    def test_a_sealed_file_opens_with_its_passphrase_and_holds_the_bundle(self):
        f = self.seal()
        self.assertEqual(os.stat(f).st_mode & 0o777, 0o600)
        self.assertFalse(os.path.exists(f + ".part"))
        self.assertNotIn(b"SECRET-KEY-0123456789", open(f, "rb").read())
        self.assertEqual(open(f, "rb").read(1)[0] & 0xC0, 0x80)          # an OpenPGP packet, not a tar
        rc, o, into = self.open_(f)
        self.assertEqual(rc, 0, o)
        self.assertEqual(open(os.path.join(into, "identity", "manifest.json")).read(), open(os.path.join(self.b, "identity", "manifest.json")).read())
        self.assertTrue(os.path.isfile(os.path.join(into, "MANIFEST.sha256")))
        self.assertEqual(os.stat(into).st_mode & 0o777, 0o700)

    def test_gpg_writes_aes256_with_the_integrity_check(self):
        f = self.seal()
        g = EF.Gpg(self.t)
        try:
            p = g.popen(["--list-packets", f], PASS, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            out = p.communicate()[0].decode(errors="replace")
        finally:
            g.close()
        self.assertIn("cipher 9", out)          # AES-256
        self.assertIn("mdc_method: 2", out)     # the integrity check (SEIPD version 1, read by every gpg since 2.2)
        self.assertIn("hash 10", out)           # the passphrase stretched with SHA-512

    def test_a_wrong_passphrase_is_refused_and_nothing_is_left(self):
        f = self.seal()
        bad = os.path.join(self.t, "bad")
        fakehost.write(bad, "not the passphrase at all\n", 0o600)
        rc, o, into = self.open_(f, pf=bad)
        self.assertEqual(rc, 2)
        self.assertIn("REFUSED: the passphrase is not the one this file was exported with", o)
        self.assertEqual(os.listdir(into), [])

    def test_a_changed_byte_is_refused_and_what_was_extracted_is_deleted(self):
        f = self.seal()
        data = bytearray(open(f, "rb").read())
        data[len(data) // 2] ^= 0x55
        t = os.path.join(self.t, "tampered.gpg")
        open(t, "wb").write(bytes(data))
        rc, o, into = self.open_(t)
        self.assertEqual(rc, 2, o)
        self.assertIn("the file is damaged or was changed after the export", o)
        self.assertEqual(os.listdir(into), [])

    def test_a_cut_file_is_refused(self):
        f = self.seal()
        t = os.path.join(self.t, "cut.gpg")
        open(t, "wb").write(open(f, "rb").read()[:-500])
        rc, o, into = self.open_(t)
        self.assertEqual(rc, 2)
        self.assertIn("damaged or was changed", o)
        self.assertEqual(os.listdir(into), [])

    def test_a_format_this_tool_does_not_know_is_refused_in_plain_words(self):
        t = self.raw_seal([("FORMAT.json", json.dumps({"format": "wazuh-migrate-export", "format_version": 3,
                                                       "source": {"version": "4.14.3"}}).encode()), ("MANIFEST.sha256", b"")],
                          os.path.join(self.t, "v3.gpg"))
        rc, o, into = self.open_(t)
        self.assertEqual(rc, 2)
        # Format 2 (a cluster's file) is read too; a format-1-only reader refuses it (test_b2_cluster FileFormat)
        self.assertIn("this file has export format 3, which this version of the tool does not read (it reads format 1, 2)", o)
        self.assertEqual(os.listdir(into), [])

    def test_an_export_of_another_4x_series_is_refused(self):
        for v in ("4.13.2", "4.15.0", "5.0.4"):
            t = self.raw_seal([("FORMAT.json", json.dumps({"format": "wazuh-migrate-export", "format_version": 1,
                                                           "source": {"version": v}}).encode())], os.path.join(self.t, v + ".gpg"))
            rc, o, into = self.open_(t)
            self.assertEqual(rc, 2, v)
            self.assertIn("this file comes from Wazuh %s; this tool imports exports of Wazuh 4.14.x only" % v, o)

    def test_every_4_14_release_is_accepted(self):
        for v in ("4.14.0", "4.14.1", "4.14.11", "4.14.12"):
            self.assertTrue(EF.supported_source(v)[0], v)

    def test_a_file_that_is_not_an_export_is_refused(self):
        plain = os.path.join(self.t, "plain.txt")
        open(plain, "w").write("hello\n")
        rc, o, _ = self.open_(plain)
        self.assertEqual(rc, 2)
        self.assertIn("this is not a file written by wazuh-migrate export", o)
        other = self.raw_seal([("hello.txt", b"hi")], os.path.join(self.t, "other.gpg"))
        rc, o, into = self.open_(other)
        self.assertEqual(rc, 2)
        self.assertIn("this is not a file written by wazuh-migrate export", o)
        self.assertEqual(os.listdir(into), [])

    def test_an_entry_outside_the_folder_is_refused(self):
        t = self.raw_seal([("FORMAT.json", json.dumps({"format": "wazuh-migrate-export", "format_version": 1,
                                                       "source": {"version": "4.14.3"}}).encode()), ("../escape", b"x")],
                          os.path.join(self.t, "escape.gpg"))
        rc, o, into = self.open_(t)
        self.assertEqual(rc, 2)
        self.assertIn("unsafe entry", o)
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(into), "escape")))

    def test_only_opens_the_parts_asked_for(self):
        f = self.seal()
        rc, o, into = self.open_(f, None, "--only", "alerts")
        self.assertEqual(rc, 0, o)
        self.assertTrue(os.path.isfile(os.path.join(into, "history", "data", "x.gz")))
        self.assertFalse(os.path.exists(os.path.join(into, "identity")))
        self.assertIn("not opened (not asked for): agents", o)

    def test_an_unknown_part_is_refused(self):
        with self.assertRaises(EF.Refused) as e:
            EF.parse_only("agents,keys")
        self.assertIn("unknown part keys: the parts are agents, users, settings, ruleset, dashboards, alerts, archives", str(e.exception))

    def test_the_passphrase_file_must_be_the_users_own_and_private(self):
        f = os.path.join(self.t, "open-pass")
        fakehost.write(f, PASS + "\n", 0o644)
        self.assertIn("can be read or changed by other users: run chmod 600", EF.check_passphrase_file(f))
        fakehost.write(f, PASS + "\n", 0o600)
        self.assertIsNone(EF.check_passphrase_file(f))
        os.symlink(f, f + ".lnk")
        self.assertIn("is not a regular file", EF.check_passphrase_file(f + ".lnk"))
        with mock.patch.object(EF.os, "geteuid", lambda: os.getuid() + 1):
            self.assertIn("belongs to another user", EF.check_passphrase_file(f))

    def test_a_short_passphrase_is_refused_at_export(self):
        short = os.path.join(self.t, "short")
        fakehost.write(short, "tooshort\n", 0o600)
        rc, o = self.run_ef("seal", "--bundle", self.b, "--out", os.path.join(self.t, "o.gpg"), "--passphrase-file", short)
        self.assertEqual(rc, 2)
        self.assertIn("shorter than 12 characters", o)
        self.assertFalse(os.path.exists(os.path.join(self.t, "o.gpg")))

    def test_without_a_terminal_or_a_file_no_passphrase_is_asked(self):
        p = subprocess.run([sys.executable, os.path.join(SRC, "export_file.py"), "seal", "--bundle", self.b, "--out",
                            os.path.join(self.t, "o.gpg")], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           start_new_session=True, timeout=60)       # a new session: no controlling terminal
        self.assertEqual(p.returncode, 2)
        self.assertIn("there is no terminal to ask it in", p.stdout.decode())

    def test_the_passphrase_never_reaches_gpgs_command_line_or_environment(self):
        seen = []
        real = subprocess.Popen

        def spy(cmd, *a, **k):
            seen.append((list(cmd), dict(k.get("env") or {})))
            return real(cmd, *a, **k)
        with mock.patch.object(EF.subprocess, "Popen", spy), contextlib.redirect_stdout(io.StringIO()):
            EF.seal(self.b, os.path.join(self.t, "spy.gpg"), self.pf)
            EF.open_file(os.path.join(self.t, "spy.gpg"), os.path.join(self.t, "spy-into"), None, self.pf)
        gpg = [c for c in seen if c[0][0] == "gpg" and c[0][1:] != ["--version"]]   # the version probe carries no passphrase
        self.assertEqual(len(gpg), 2)
        for cmd, env in gpg:
            self.assertNotIn(PASS, " ".join(cmd))
            self.assertFalse([k for k, v in env.items() if PASS in v])
            self.assertIn("--passphrase-fd", cmd)
            self.assertIn("--no-symkey-cache", cmd)
            self.assertNotIn(os.path.expanduser("~/.gnupg"), cmd)       # a throwaway key directory, not the user's

    def test_nothing_unencrypted_is_left_beside_the_file(self):
        out = os.path.join(self.t, "o2", "export.gpg")
        self.seal(out)
        self.assertEqual(os.listdir(os.path.dirname(out)), ["export.gpg"])
        self.assertEqual([x for x in os.listdir(self.t) if x.startswith(".g")], [])   # the key directory is gone

    def test_the_file_is_never_written_inside_the_folder_it_holds(self):
        rc, o = self.run_ef("seal", "--bundle", self.b, "--out", os.path.join(self.b, "x.gpg"), "--passphrase-file", self.pf)
        self.assertEqual(rc, 2)
        self.assertIn("cannot be written inside the folder being exported", o)


class Export(_Lab_2):
    def test_every_part_is_exported_and_nothing_on_4x_changes_but_its_stop(self):
        # The export stops the 4.x manager and Filebeat before it copies and leaves them stopped; nothing else
        # on 4.x changes (its files, no restart, nothing disabled)
        before = tree_digest(os.path.join(self.lab.v4root, "var", "ossec"))
        os.makedirs(os.path.join(self.lab.v4root, "var/ossec/var/run"), exist_ok=True)
        open(os.path.join(self.lab.v4root, "var/ossec/var/run/wazuh-db-1234.pid"), "w").write("1234\n")   # 4.x runs
        before = tree_digest(os.path.join(self.lab.v4root, "var", "ossec"))
        f, out = self.export()
        self.assertEqual(tree_digest(os.path.join(self.lab.v4root, "var", "ossec")), before)
        calls = open(os.path.join(self.lab.v4root, "fake", "calls.log")).read()
        self.assertNotRegex(calls, r"systemctl (restart|start|enable)")
        self.assertEqual(re.findall(r"systemctl stop (\S+)", calls), ["wazuh-manager", "filebeat"])
        # and disabled, so a reboot of the 4.x machine does not start it again (its agents would go back to it)
        self.assertEqual(re.findall(r"systemctl disable --quiet (\S+)", calls), ["wazuh-manager", "filebeat"])
        self.assertIn("sudo systemctl enable --now wazuh-manager filebeat", out)
        self.assertEqual(sorted(open(os.path.join(self.lab.v4root, "fake", "stopped")).read().split()), ["filebeat", "wazuh-manager"])
        self.assertEqual(os.stat(f).st_mode & 0o777, 0o600)
        self.assertTrue(f.startswith(os.path.join(self.lab.v4root, "root") + os.sep))
        for part in ("Agents: 3 agents, 3 groups", "Users: Server API users and roles; indexer users, roles and mappings",
                     "Settings: the manager configuration", "Your rules: 3 file(s)", "Dashboards: 2 saved object(s) (dashboards, visualizations and saved searches)",
                     "Old alerts: 5 alert(s) in 2 daily index(es)", "Archives: 4 archived event(s) in 1 daily index(es)"):
            self.assertIn(part, out)
        self.assertIn("Copy it to the machine where Wazuh 5.0.4 runs, or to a safe place, before you remove Wazuh 4.x", out)
        self.assertIn("Each agent's own state (inventory, file integrity baselines, SCA results): the agents send it again", out)
        into = os.path.join(self.lab.tmp, "check")
        with contextlib.redirect_stdout(io.StringIO()):
            EF.open_file(f, into, None, self.pf)
        fmt = json.load(open(os.path.join(into, "FORMAT.json")))
        self.assertEqual((fmt["format"], fmt["format_version"], fmt["source"]["version"]), ("wazuh-migrate-export", 1, "4.14.11"))
        self.assertEqual(sorted(k for k, v in fmt["parts"].items() if v["carried"]), sorted(EF.ORDER))
        man = json.load(open(os.path.join(into, "identity", "manifest.json")))
        self.assertEqual(sorted("%03d" % a["id"] for a in man["agents"]), ["001", "002", "003"])     # read from the live copy
        self.assertEqual({a["name"]: a["key"] for a in man["agents"]}["web-01"], self.lab.keys["001"])
        self.assertTrue(os.path.isfile(os.path.join(into, "identity", "authd.pass")))
        self.assertTrue(os.path.isfile(os.path.join(into, "api-users", "rbac.db")))
        self.assertEqual(json.load(open(os.path.join(into, "history-registry.json")))["agents"]["001"]["groups"], ["default", "acme-web"])
        self.assertTrue(os.path.isfile(os.path.join(into, "archives", "manifest.json")))
        self.assertEqual(json.load(open(os.path.join(into, "archives", "retention-4x.json")))["retention_days"], 30)

    def test_no_secret_is_left_unencrypted_after_the_export(self):
        f, out = self.export()
        home = self.lab.home(self.lab.v4root)
        self.assertEqual(self.lab.find_secrets(home), [])
        runs = [x for x in os.listdir(home) if x.startswith("export-2")]      # The facts kept for a second export sit beside it
        self.assertEqual(len(runs), 1)
        self.assertEqual([d for d in os.listdir(os.path.join(home, runs[0])) if d == "bundle"], [])
        self.assertNotIn(PASS, open(os.path.join(self.lab.tmp, "v4", "fake", "calls.log")).read())
        logs = "".join(open(os.path.join(r, x), errors="replace").read() for r, _, fs in os.walk(home) for x in fs)
        self.assertNotIn(PASS, logs)
        self.assertNotIn(self.lab.keys["001"], logs)

    def test_a_failed_export_leaves_no_secret_and_no_file(self):
        rc, out = self.lab.export("--passphrase-file", self.pf, FAKE_DUMP_FAIL="1")
        self.assertNotEqual(rc, 0)
        self.assertIn("Stopped: something went wrong in \"alerts: the alert indices and their retention\"", out)
        self.assertEqual(self.lab.find_secrets(self.lab.home(self.lab.v4root)), [])
        self.assertEqual([x for x in os.listdir(os.path.join(self.lab.v4root, "root")) if x.endswith((".gpg", ".part"))], [])

    def test_a_version_other_than_4_14_is_refused_in_one_plain_line(self):
        """Any 4.14.x is exported; 4.13 and older, 4.15 and newer and 5.x are refused in one line that says what to do
        and never sends the person to another version of the tool."""
        for v, todo in (("4.13.1-1", ": upgrade Wazuh to 4.14.x first, then export"),
                        ("4.13.2-1", ": upgrade Wazuh to 4.14.x first, then export"),
                        ("4.15.0-1", " only, so it cannot migrate this version"),
                        ("5.0.4-1", ": run the export on your Wazuh 4.14.x")):
            json.dump({"wazuh-manager": v, "wazuh-indexer": v, "wazuh-dashboard": v}, open(os.path.join(self.lab.v4root, "fake", "packages.json"), "w"))
            rc, out = self.lab.export("--passphrase-file", self.pf)
            self.assertEqual(rc, 2, out)
            line = "Not started: this machine runs Wazuh %s, and this tool exports Wazuh 4.14.x%s" % (
                v.split("-")[0], todo if todo.startswith(" only") else " only" + todo)
            self.assertIn(line + "\n", out + "\n")
            self.assertNotIn("newer", out)
            self.assertNotIn("systemctl stop", open(os.path.join(self.lab.v4root, "fake", "calls.log")).read())
            self.assertEqual([x for x in os.listdir(os.path.join(self.lab.v4root, "root")) if x.endswith(".gpg")], [])

    def test_any_4_14_release_is_exported(self):
        """4.14.0 and 4.14.11 (tested), 4.14.12 and 4.14.13 (later releases of the same series) are all taken."""
        for v in ("4.14.0-1", "4.14.11-1", "4.14.12-1", "4.14.13-1"):
            json.dump({"wazuh-manager": v, "wazuh-indexer": v, "wazuh-dashboard": v}, open(os.path.join(self.lab.v4root, "fake", "packages.json"), "w"))
            rc, out = self.lab.export("--passphrase-file", self.pf, "--only", "agents")
            self.assertEqual(rc, 0, (v, out))
            self.assertNotIn("Not started", out)

    def test_a_cluster_worker_is_refused_and_the_master_named(self):
        """A cluster is exported from its master (test_b2_cluster.py); a worker refuses in one line."""
        conf = os.path.join(self.lab.v4root, "var/ossec/etc/ossec.conf")
        text = re.sub(r"(<cluster>.*?<disabled>)\s*yes\s*(</disabled>)", r"\1no\2", open(conf).read(), count=1, flags=re.S)
        text = text.replace("<node_type>master</node_type>", "<node_type>worker</node_type>").replace("<node>NODE_IP</node>", "<node>10.0.0.1</node>")
        open(conf, "w").write(text)
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: this is a worker of a Wazuh 4.x cluster: run the export on its master (10.0.0.1)", out)

    def test_every_4_14_release_is_exported(self):
        json.dump({"wazuh-manager": "4.14.0-1", "wazuh-indexer": "4.14.0-1", "wazuh-dashboard": "4.14.0-1"},
                  open(os.path.join(self.lab.v4root, "fake", "packages.json"), "w"))
        f, out = self.export("--only", "settings")
        self.assertTrue(os.path.isfile(f))

    def test_only_exports_the_parts_named(self):
        f, out = self.export("--only", "agents,alerts")
        into = os.path.join(self.lab.tmp, "only")
        with contextlib.redirect_stdout(io.StringIO()):
            EF.open_file(f, into, None, self.pf)
        fmt = json.load(open(os.path.join(into, "FORMAT.json")))
        self.assertEqual(sorted(k for k, v in fmt["parts"].items() if v["carried"]), ["agents", "alerts"])
        self.assertEqual(fmt["parts"]["dashboards"], {"carried": False, "summary": "not asked for (--only)"})
        self.assertFalse(os.path.exists(os.path.join(into, "dashboard")))
        self.assertIn("Dashboards: not asked for (--only)", out)

    def test_no_archive_index_is_said_and_not_carried(self):
        self.lab.set_world(lambda w: w["v4"]["indices"].pop("wazuh-archives-4.x-2026.11.26"))
        f, out = self.export()
        self.assertIn("Archives: Wazuh 4.x has no archive indices (archiving was not switched on)", out)

    def test_archives_written_to_files_but_not_indexed_are_said_so(self):
        """A 4.x with logall_json yes whose Filebeat did not index the archives (the 4.x Ansible role): the report said
        "archiving was not switched on". Its archives were written to files, not indexed, and so not carried."""
        conf = os.path.join(self.lab.v4root, "var", "ossec", "etc", "ossec.conf")
        t = open(conf).read()
        open(conf, "w").write(re.sub(r"<logall_json>[^<]*</logall_json>", "<logall_json>yes</logall_json>", t, count=1))
        self.lab.set_world(lambda w: w["v4"]["indices"].pop("wazuh-archives-4.x-2026.11.26"))
        f, out = self.export()
        said = ("Wazuh 4.x has no archive indices (its archives were written to files but not indexed, so they cannot be carried: "
                "the files stay in /var/ossec/logs/archives on Wazuh 4.x)")
        self.assertIn("Archives: " + said, out)
        self.assertNotIn("archiving was not switched on", out)
        out = self.import_ok(f, "--only", "settings")
        report = re.sub(r"\s+", " ", open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read())
        self.assertNotIn("archiving was not switched on", report + out)
        self.assertNotIn("the old archives are loaded with the archives part", report + out)
        self.assertIn("the old archives were written to files on Wazuh 4.x but not indexed, so they are not in the file", report)

    def test_the_file_never_goes_where_the_4x_removal_or_a_reboot_deletes_it(self):
        for where in ("var/ossec/x.gpg", "etc/wazuh-indexer/x.gpg", "tmp/x.gpg"):
            rc, out = self.lab.export("--passphrase-file", self.pf, "-o", os.path.join(self.lab.v4root, where))
            self.assertEqual(rc, 2, out)
            self.assertIn("removing Wazuh 4.x or a reboot deletes it", out)
        existing = os.path.join(self.lab.v4root, "root", "taken.gpg")
        open(existing, "w").write("x")
        rc, out = self.lab.export("--passphrase-file", self.pf, "-o", existing)
        self.assertEqual(rc, 2)
        self.assertIn("already exists: choose another name", out)
        self.assertEqual(open(existing).read(), "x")

    def test_a_passphrase_file_others_can_read_is_refused(self):
        rc, out = self.lab.export("--passphrase-file", self.lab.passfile(mode=0o644))
        self.assertEqual(rc, 2)
        self.assertIn("can be read or changed by other users", out)

    def test_without_a_terminal_and_without_a_passphrase_file_nothing_is_exported(self):
        p = subprocess.run(["bash", os.path.join(SRC, "migrate.sh"), "export"], env=self.lab.env(self.lab.v4root),
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True, timeout=120)
        out = p.stdout.decode()
        self.assertEqual(p.returncode, 2, out)
        # said once, with its own reason (it was said, then followed by "no passphrase was given: nothing was written")
        self.assertIn("REFUSED: a passphrase is needed and there is no terminal to ask it in: run the tool in a terminal, or "
                      "give --passphrase-file FILE", out)
        self.assertEqual(out.count("REFUSED"), 1, out)

    def test_install_files_elsewhere_are_named_or_the_passwords_given(self):
        """The file in another folder: no question about its place (a deployment without one, Ansible for example, could
        not answer it); the passwords it cannot read are asked at a terminal, or named in one line without one, with
        V4_INSTALL_FILES_TAR for the file's place."""
        os.rename(os.path.join(self.lab.v4root, "root", "wazuh-install-files.tar"), os.path.join(self.lab.tmp, "elsewhere.tar"))
        rc, out = self.lab.export("--passphrase-file", self.pf, V4_INSTALL_FILES_TAR="")
        self.assertEqual(rc, 2, out)
        self.assertNotIn("QUESTION: Where is wazuh-install-files.tar", out)
        self.assertRegex(out, r"\(or the file's place: sudo V4_INSTALL_FILES_TAR=/path \S+ export; the 4\.x installation assistant "
                              r"writes it in the folder where you ran it")
        rc, out = self.lab.export("--passphrase-file", self.pf, V4_INSTALL_FILES_TAR=os.path.join(self.lab.tmp, "elsewhere.tar"))
        self.assertEqual(rc, 0, out)
        self.assertIn("Export finished.", out)


class ExportAndImportInATerminal(_Lab_2):
    """Export and import in a pseudo-terminal, as a person runs them. In the user test of 2026-11-30: the
    passphrase asked twice at export and once at import, no other question (the tool takes its recommended answers),
    and the short screen of her mock-up: no time on the lines, one line per part, the end, one "To do later" list and
    the report's name."""

    def test_export_and_import_in_a_terminal(self):
        rc, ex = self.lab.tty(self.lab.v4root, ["export"], [(r"Passphrase for the export file: ", PASS), (r"Type it again: ", PASS)])
        self.assertEqual(rc, 0, ex)
        f = re.search(r"The file: (\S+) \(", ex).group(1)
        rc, im = self.lab.tty(self.lab.v5root, ["import", f], [(r"Passphrase of the export file: ", PASS)])
        self.assertEqual(rc, 0, im)
        self.assertNotIn(PASS, ex + im)
        for t in (ex, im):
            self.assertNotRegex(t, r"(?m)^\d\d:\d\d:\d\d ")                       # no time on the short screen
            self.assertNotRegex(t, r"STEP STOPPED|Traceback|\bstep  |rmig |identity_stage|FORMAT\.json|== |The tool decided|Note:")
            self.assertNotIn("Your choice", t)
        self.assertEqual(ex.count("Passphrase for the export file:"), 1)
        self.assertEqual(ex.count("Type it again:"), 1)
        self.assertEqual(im.count("Passphrase of the export file:"), 1)
        self.assertNotIn("question", im)
        lines = [l for l in im.splitlines() if l.strip()]
        self.assertEqual(lines[1], "Importing Wazuh 4.14.11 from %s (exported %s)" % (re.search(r"Importing Wazuh 4\.14\.11 from (\S+)", im).group(1),
                                                                                        re.search(r"\(exported (\d{4}-\d\d-\d\d \d\d:\d\d)\)", im).group(1)))
        # The agents come after the users, the settings and the rules
        # right after the agents, that they can be pointed now (the old alerts and archives load meanwhile)
        self.assertEqual(lines[2:10], ["  Users         done", "  Settings      done", "  Your rules    done (2, switched on)",
                                       "  Agents        done (3)", "   Your agents are registered: you can point them to Wazuh 5.0.4 now "
                                       "(migration guide, \"Pointing the Wazuh agents to Wazuh 5.0\"). The old alerts and archives keep "
                                       "loading meanwhile.", "  Dashboards    done (2)", "  Old alerts    done (5)", "  Archives      done (4)"])
        self.assertEqual(lines[10:13], ["Import finished.", "Each Wazuh 4.x agent reloads once when it first connects, and can lose "
                                        "the events it kept during the stop.", "To do later:"])
        # J1: pointing the agents first, the settings to set up again in one line with their count (report.md has them whole)
        self.assertEqual(lines[13], "  1. Point your Wazuh agents to Wazuh 5.0, then upgrade them (guide \"Pointing the Wazuh agents to Wazuh 5.0\")")
        self.assertEqual(lines[14], "  2. Set up again, if you need them: 4 settings that the migration doesn't carry (report.md, item 1)")
        rep = open(re.search(r"Details: (\S+)", im).group(1)).read()
        self.assertRegex(rep, r"\n1\. Email alerts, the integration \(custom-acme-webhook\), syslog output and active response "
                              r"were not migrated: set them up again in Wazuh 5\.0\.\d+ if you need them\.\n")
        self.assertRegex(lines[-1], r"^Details: \S+/root/wazuh-migrate/import/report\.md$")
        self.assertLessEqual(len(lines), 17)
        ex_lines = [l for l in ex.splitlines() if l.strip()]
        self.assertRegex(ex_lines[0], r"^Exporting Wazuh 4\.14\.11 from \S+ \(Wazuh 4\.x is stopped before the copy\)$")
        self.assertIn("  Archives      done (4)", ex_lines)
        self.assertIn("Wazuh 4.x is stopped, so nothing arrives after the copy. The events your agents produce while it is stopped "
                      "are lost: install Wazuh 5.0.4 and import soon.", ex_lines)   # The short stop
        self.assertRegex(ex_lines[-1], r"^Details: \S+/root/wazuh-migrate/export-\d{8}-\d{6}/report\.md$")
        # J1: the passphrase's rule said before the first try; the copy and the import commands (two lines more)
        self.assertLess(ex.index("The passphrase needs at least 12 characters (a few words work well). You type it twice."),
                        ex.index("Passphrase for the export file:"))
        # RC 3 test (slot 10): before the passphrase, that it stops Wazuh 4.x, what is lost, and how to stop with nothing changed
        self.assertEqual(ex_lines[1], "When you give the passphrase, Wazuh 4.x stops: the events your agents produce from then until "
                                      "the import are lost. To stop here: Ctrl-C (nothing is changed).")
        self.assertLessEqual(len(ex_lines), 19)     # that line is one more
        # A second export and import of the same 4.x (new alerts, a rule's text changed), as the person runs them;
        # The first export left Wazuh 4.x stopped, and the second one works on it
        o = os.path.join(self.lab.v4root, "var", "ossec")
        with open(os.path.join(o, "logs", "alerts", "alerts.json"), "a") as a_:
            a_.write(json.dumps({"rule": {"id": "100100"}, "id": "walk-2"}) + "\n")
        r_ = os.path.join(o, "etc", "rules", "local_rules.xml")
        t_ = open(r_).read()
        open(r_, "w").write(t_.replace("<description>x</description>", "<description>x, second export</description>"))
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("walk-2"))
        self.assertIn("wazuh-manager", open(os.path.join(self.lab.v4root, "fake", "stopped")).read().split())
        rc, ex2 = self.lab.tty(self.lab.v4root, ["export"], [(r"Passphrase for the export file: ", PASS), (r"Type it again: ", PASS)])
        self.assertEqual(rc, 0, ex2)
        f2 = re.search(r"The file: (\S+) \(", ex2).group(1)
        rc, im2 = self.lab.tty(self.lab.v5root, ["import", f2], [(r"Passphrase of the export file: ", PASS)])
        self.assertEqual(rc, 0, im2)
        self.assertIn("Import finished.", im2)
        self.assertNotIn("Stopped", im2)
        self.assertIn("  Settings      unchanged", im2)
        ex = ex + "\n# ---- a second export, of the Wazuh 4.x the first one stopped\n\n" + ex2
        im = im + "\n# ---- a second export of the same Wazuh 4.x (new alerts, a rule's text changed), imported after the first\n\n" + im2
        d = os.environ.get("MIG_TEST_TRANSCRIPT_DIR")
        if d:
            for name, text in (("TRANSCRIPT-export.txt", ex), ("TRANSCRIPT-import.txt", im)):
                open(os.path.join(d, name), "w").write(text.replace(self.lab.tmp + "/v4", "").replace(self.lab.tmp + "/v5", "")
                                                       .replace(os.path.join(SRC, "migrate.sh"), "./wazuh-migrate.sh")
                                                       .replace("msizojmgn", "wazuh-aio"))


class TheAgentsReadAreCounted(_ScreensLab):
    """RC 3 user test: the export step "agents: what Wazuh 4.x knows of each agent, read while it runs" printed the
    agents 002 and 003 only (the last two lines of its log), while 001 was read too. It prints how many it read."""

    def test_every_agent_read_is_counted(self):
        f, out = self.export("--verbose")
        log = re.search(r"Details: (\S+)/report\.md", out).group(1) + "/logs/run-01.log"
        text = open(log).read()
        self.assertIn("3 agents read (each one in ", text)
        self.assertNotRegex(text, r"\n[^\n]*  003 [^\n]*dials=")      # no single agent's line in its place
        self.assertIn("3 agents read (each one in ", out)


class AFullFolderIsRefusedBeforeTheStop(_ScreensLab):
    """An export into a full folder stopped Wazuh 4.x, copied a minute, then failed with gpg's "No space left on
    device", Wazuh 4.x left stopped."""

    def test_the_full_folder_is_refused_and_nothing_is_stopped(self):
        stub = os.path.join(self.lab.tmp, "stub-bin")
        os.makedirs(stub)
        real = shutil.which("df")
        open(os.path.join(stub, "df"), "w").write(DF_STUB.replace("exec /usr/bin/env -u WM_NONE df", "exec %s" % real))
        os.chmod(os.path.join(stub, "df"), 0o755)
        full = os.path.join(self.lab.tmp, "full")
        os.makedirs(full)
        rc, out = self.lab.export("--passphrase-file", self.pf, "-o", os.path.join(full, "w.tar.gz.gpg"),
                                  PATH=stub + ":" + self.lab.bin + ":" + os.environ["PATH"])
        self.assertEqual(rc, 2, out)
        self.assertIn("not enough free disk in %s for the file" % full, out)
        self.assertEqual(self.stopped4(), [])                        # Wazuh 4.x still runs
        self.assertFalse(os.path.exists(os.path.join(full, "w.tar.gz.gpg")))

    def test_a_write_that_fails_later_says_it_plainly(self):
        src = open(os.path.join(SRC, "migrate.sh")).read()
        self.assertIn('is full. Free some space there, or choose another place (-o FILE), then run the same command again."', src)


class TheSpaceCheckCountsThePrimariesOnce(_ScreensLab):
    """The export's space check counted every copy of the old alerts and archives (replicas included, store.size) and
    asked twice that, while the export copies only the primaries, compressed; a refusal printed "something went wrong",
    and the way past (WAZUH_MIGRATE_HOME, -o) was nowhere."""
    MB = 1048576
    PRI = 1000 * MB                      # the primaries; store.size counts one replica too

    def run_with(self, free_mb, **env):
        stub = os.path.join(self.lab.tmp, "stub-bin")
        os.makedirs(stub, exist_ok=True)
        curl = os.path.join(self.lab.bin, "curl")
        open(os.path.join(stub, "curl"), "w").write(
            "#!/bin/bash\nfor a in \"$@\"; do case \"$a\" in\n"
            "  *'_cat/indices/wazuh-alerts-4.x-*,wazuh-archives-4.x-*'*h=pri.store.size*) echo %d; exit 0;;\n"
            "  *'_cat/indices/wazuh-alerts-4.x-*,wazuh-archives-4.x-*'*h=store.size*) echo %d; exit 0;;\n"
            "esac; done\nexec %s \"$@\"\n" % (self.PRI, 2 * self.PRI, curl))
        open(os.path.join(stub, "df"), "w").write(
            "#!/bin/bash\nlast=\"${@: -1}\"\ncase \"$last\" in\n  %s*) echo \"Filesystem 1-blocks Used Available Capacity Mounted on\"\n"
            "    echo \"/dev/fake 1 1 %d 50%% /fakefs\";;\n  *) exec %s \"$@\";;\nesac\n" % (self.lab.tmp, free_mb * self.MB, shutil.which("df")))
        for n in ("curl", "df"):
            os.chmod(os.path.join(stub, n), 0o755)
        return self.lab.export("--passphrase-file", self.pf, PATH=stub + ":" + self.lab.bin + ":" + os.environ["PATH"], **env)

    def test_the_short_screen_says_the_refusal_once(self):
        """The screen said it twice: "REFUSED: not enough free disk ..." (the log line), then "Stopped: ..."."""
        rc, out = self.run_with(1100, **SHORT)
        self.assertEqual(rc, 2, out)
        self.assertEqual(out.count("not enough free disk"), 1, out)
        self.assertNotIn("REFUSED", out)

    def test_room_for_the_primaries_and_a_margin_is_enough(self):
        rc, out = self.run_with(1500)      # was refused: 2 x 2000 MB + 200 MB asked
        self.assertEqual(rc, 0, out)
        self.assertNotIn("not enough free disk", out)

    def test_a_refusal_says_the_way_past_in_plain_words(self):
        rc, out = self.run_with(1100)      # under the primaries and the margin
        self.assertEqual(rc, 2, out)
        self.assertNotIn("something went wrong", out)
        self.assertIn("Stopped: not enough free disk for the copy of the old alerts and archives: about 1200 MB are needed", out)
        self.assertIn("1100 MB are free", out)
        self.assertIn("sudo WAZUH_MIGRATE_HOME=/bigger/disk/wazuh-migrate ", out)
        self.assertIn("export -o /bigger/disk/wazuh-export.tar.gz.gpg", out)
        self.assertEqual(self.stopped4(), [])                        # Wazuh 4.x still runs

    def test_the_guide_and_the_help_name_the_work_folder(self):
        g = guide("export")
        self.assertIn("WAZUH_MIGRATE_HOME=/bigger/disk/wazuh-migrate", g)
        self.assertIn("without their replicas, plus 200 MB", g)
        # J1: --help lists the options only; the variables are in the command line reference, which --help names
        h = subprocess.run(["bash", os.path.join(SRC, "migrate.sh"), "--help"], stdout=subprocess.PIPE, universal_newlines=True).stdout
        self.assertIn('guide, "Migration tool reference" > "Environment variables"', h)
        self.assertIn("`WAZUH_MIGRATE_HOME=DIR`", open(os.path.join(DOCS, "ref", "migration", "command-line-options.md")).read())


class KeepTheStopShort(_ScreensLab):
    """The events the agents produce while the 4.x manager is stopped are lost, as the guide says."""

    def test_the_export_end_says_it_in_one_sentence(self):
        rc, out = self.lab.export("--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        stop = [l for l in out.splitlines() if l.startswith("Wazuh 4.x is stopped")]
        self.assertEqual(len(stop), 1, out)
        self.assertIn("The events your agents produce while it is stopped are lost: install Wazuh 5.0.4 and import soon.", stop[0])
        self.assertNotIn("keep only their last few minutes", stop[0])
        rep = re.sub(r"\s+", " ", open(os.path.join(re.search(r"Details: (\S+)", out).group(1))).read())
        self.assertIn("The events your agents produce while the manager is stopped are lost. A Wazuh 4.x agent keeps some of "
                      "them while it waits, but it reloads its settings when it first connects to Wazuh 5.0.4 and loses them "
                      "then: all of them on a Linux agent, part of them on a Windows agent. So install Wazuh 5.0.4 and import "
                      "soon after the export.", rep)
        for old in ("1,000 events", "can be lost then", "send them when they reach a manager again"):
            self.assertNotIn(old, rep)

    def test_a_failed_export_keeps_its_stop_line(self):   # guard: the restart command, without the advice to import soon
        rc, out = self.lab.export("--passphrase-file", self.pf, FAKE_DUMP_FAIL="1")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("Wazuh 4.x is stopped, so nothing arrives after the copy. To start it again meanwhile", out)


class SecretDigestsAreOwnerOnly(unittest.TestCase):
    def test_mode_600(self):
        for tree, want in ((SRC, 0o600),):
            bs = helpers.load(os.path.join(tree, "bundle_secrets.py"), "cl1_bs_%d" % (want or 0))
            t = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, t, True)
            old = os.umask(0o022)
            try:
                bs.record_digests(t, {"x": "a" * 20})
            finally:
                os.umask(old)
            m = os.stat(os.path.join(t, "state", "secret-digests.json")).st_mode & 0o777
            if want:
                self.assertEqual(m, want)
            else:
                self.assertEqual(m, 0o644)

    def test_the_ca_key_message_does_not_claim_what_the_key_signs(self):
        self.assertNotIn("signs this deployment's certificates", open(os.path.join(SRC, "bundle_secrets.py")).read())


class TheSweepIsShortAndSaysWhatItDoes(_Lab):
    """Every import ended with 60-80 s of secret sweep, even a 13 s run: the old alerts got shred's three random passes
    and every file of the work folder was searched again on every run."""

    def test_a_rerun_searches_only_what_it_wrote_and_still_finds_a_copy_it_wrote(self):
        f, _ = self.export()
        self.import_(f)
        imp = os.path.join(self.lab.home(self.lab.v5root), "import")
        old = os.path.join(imp, "logs", "old-note.txt")                 # written before this run, checked back then
        open(old, "w").write("nothing secret\n")
        os.utime(old, (1000000000, 1000000000))
        rc, out = self.import_(f)      # The long output (the short screen leaves these words to the report)
        self.assertIn("Checking the ", out)
        self.assertIn("file(s) this run wrote for a copy of a secret.", out)
        log = open(sorted(os.path.join(imp, "logs", x) for x in os.listdir(os.path.join(imp, "logs")) if re.match(r"run-\d+\.log$", x))[-1]).read()
        self.assertRegex(log, r"searched: \d+ file\(s\) this run wrote; [1-9]\d* older file\(s\)")
        # a copy of a carried secret written now is still found (the search covers what this run wrote)
        leak = os.path.join(imp, "logs", "leak.txt")
        open(leak, "w").write(self.lab.authd + "\n")
        os.utime(leak, (4000000000, 4000000000))
        rc, out = self.import_(f, ok=False)
        self.assertIn("a copy of a secret was found", out)
        os.unlink(leak)

    def test_the_old_alerts_get_one_pass_of_zeros(self):
        import subprocess, tempfile, shutil
        bs = fakehost.helpers.load(os.path.join(fakehost.SRC, "bundle_secrets.py"), "e15_bs")
        d = tempfile.mkdtemp(prefix="e15-")
        self.addCleanup(shutil.rmtree, d, True)
        for x in ("history/data/a.ndjson.gz", "identity/authd.pass"):
            os.makedirs(os.path.dirname(os.path.join(d, x)), exist_ok=True)
            open(os.path.join(d, x), "w").write("x" * 100)
        calls = []
        real = bs.subprocess.run
        bs.subprocess.run = lambda a, **k: (calls.append(a), real(a, **k))[1]
        try:
            bs.shred(os.path.join(d, "history", "data"), bulk=True)
            bs.shred(os.path.join(d, "identity"))
        finally:
            bs.subprocess.run = real
        if not shutil.which("shred"):
            self.skipTest("no shred here")
        # The old alerts get their pass of zeros in one go, no shred per file. The
        # secret parts too (shred's passes and renames cost about 15 syncs per file)
        self.assertEqual(calls, [])
        self.assertFalse(os.path.exists(os.path.join(d, "identity")))
        self.assertFalse(os.path.exists(os.path.join(d, "history", "data")))
        self.assertIn("history/data", bs.BULK)


class TheDeletionCostsOneSyncPerFile(unittest.TestCase):
    """Deleting the unencrypted copy took 25-61 s on the labs' disks. Every part but
    the old alerts and archives went through `shred -u` per file: three passes and a rename per letter of the name, each
    synced (about 15 syncs per file; the copy of the 4.x ruleset is hundreds of files)."""

    def test_small_files_are_zeroed_with_one_fdatasync_each_and_no_shred(self):
        d = tempfile.mkdtemp(prefix="e17-bs-")
        self.addCleanup(shutil.rmtree, d, True)
        part = os.path.join(d, "ruleset-src", "ruleset", "rules")
        os.makedirs(part)
        for i in range(20):
            open(os.path.join(part, "0%03d-rules.xml" % i), "w").write("secret-%d " % i * 50)
        seen, synced, ran = [], [], []
        real_unlink, real_fds = os.unlink, os.fdatasync

        def unlink(p):
            if os.path.isfile(p):
                seen.append(open(p, "rb").read().strip(b"\0"))   # what is on the file when it goes
            return real_unlink(p)
        with mock.patch.object(BS.subprocess, "run", lambda *a, **k: ran.append(a) or types.SimpleNamespace(returncode=0)), \
                mock.patch.object(BS.os, "unlink", unlink), mock.patch.object(BS.os, "fdatasync", lambda fd: synced.append(fd) or real_fds(fd)), \
                mock.patch.object(BS.os, "sync", lambda: synced.append("sync")), mock.patch.object(BS.os, "fsync", lambda fd: synced.append(fd)):
            BS.shred(os.path.join(d, "ruleset-src"), bulk=False)
        self.assertEqual(ran, [])                          # no shred per file
        self.assertEqual(len(seen), 20)
        self.assertEqual(set(seen), {b""})                 # every file held only zeros when it was unlinked
        self.assertLessEqual(len(synced), 20)              # at most one sync per file
        self.assertNotIn("sync", synced)                   # never every program's data
        self.assertFalse(os.path.exists(os.path.join(d, "ruleset-src")))


class BundleSecretsSweep(unittest.TestCase):
    KEY = "0123456789abcdef0123456789abcdef01234567"

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.b = os.path.join(self.t, "bundle")
        write(os.path.join(self.b, "v4", "etc", "client.keys"), "001 ag1 any %s\n" % self.KEY)
        os.makedirs(os.path.join(self.b, "state"))
        self.work = os.path.join(self.t, "work")
        os.makedirs(self.work)

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def tgz(self, path, members):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with tarfile.open(path, "w:gz") as t:
            for name, data in members.items():
                i = tarfile.TarInfo(name)
                i.size = len(data)
                t.addfile(i, io.BytesIO(data))

    def sweep(self, **kw):
        return quiet(BS_4.sweep, self.b, [self.work], (), False, [self.t], **kw)

    def test_a_carried_value_inside_an_archive_is_found(self):
        """Values inside a gzip archive were not seen by the raw search."""
        self.tgz(os.path.join(self.b, "logs", "evidence.tar.gz"), {"x/log.txt": ("key %s\n" % self.KEY).encode()})
        rc, out = self.sweep()
        self.assertEqual(rc, 1, out)
        self.assertIn("key of agent 001 in %s:x/log.txt" % os.path.join(self.b, "logs", "evidence.tar.gz"), out)


    def test_an_installer_credentials_archive_in_the_work_directory_is_named_not_failed(self):
        self.tgz(os.path.join(self.work, "v5-install", "wazuh-install-files.tar"),
                 {"wazuh-install-files/wazuh-passwords.txt": b"x", "wazuh-install-files/admin-key.pem": b"-----BEGIN PRIVATE KEY-----\n"})
        rc, out = self.sweep()
        self.assertEqual(rc, 0, out)
        self.assertIn("v5-install/wazuh-install-files.tar (holds installer credentials", out)

    def test_cluster_bundle_values_are_read_from_the_rollback_archive(self):
        shutil.rmtree(os.path.join(self.b, "v4", "etc"))
        self.tgz(os.path.join(self.b, "v4", "rollback", "var-ossec.tar.gz"),
                 {"var/ossec/etc/client.keys": ("002 ag2 any %s\n" % self.KEY).encode(),
                  "var/ossec/etc/ossec.conf": b"<ossec_config><cluster><key>2123456789abcdef0123456789abcdef</key></cluster></ossec_config>",
                  "var/ossec/etc/authd.pass": b"enrollment-password-28-bytes\n"})
        vals = BS_4.carried_values(self.b)
        self.assertEqual(sorted(vals), ["4.x cluster key", "enrollment password", "key of agent 002"])

    def test_the_identity_stage_state_is_not_another_bundle(self):
        """The identity stage keeps its own journal.ndjson; it was named as another migration bundle."""
        write(os.path.join(self.b, "identity-stage", "journal.ndjson"), "{}\n")
        os.makedirs(os.path.join(self.b, "identity-stage", "state"))
        other = os.path.join(self.t, "bundle-a")
        write(os.path.join(other, "journal.ndjson"), "{}\n")
        os.makedirs(os.path.join(other, "state"))
        self.assertEqual(BS_4.other_bundles(self.b, [self.t]), [os.path.realpath(other)])


if __name__ == "__main__":
    unittest.main()


class AnyRelease414IsASource(unittest.TestCase):
    """The export's version check: the series (manifest/builds.json "source_series") decides, not a list of releases;
    the releases it was tested on are kept apart as a note."""
    MH = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_b17", extra_path=SRC)

    def check(self, v):
        series, minimum = self.MH.source_policy()
        return self.MH.source_versions_check([("aio", "wazuh-manager", v)], series, minimum)

    def test_4_14_0_to_4_14_13_are_taken(self):
        for v in ("4.14.0", "4.14.11", "4.14.12", "4.14.13", "4.14.13-1", "4.14.40"):
            bad, good = self.check(v)
            self.assertEqual(bad, [], v)
            self.assertEqual(len(good), 1, v)

    def test_other_series_are_refused(self):
        for v in ("4.13.1", "4.13.2-1", "4.15.0", "5.0.4", "5.0.4-1"):
            bad, good = self.check(v)
            self.assertEqual(len(bad), 1, v)
            self.assertIn("is not a Wazuh 4.14.x source", bad[0])
            self.assertNotIn("newer", bad[0])
            self.assertEqual(good, [], v)

    def test_the_manifest_has_a_series_and_no_highest_release(self):
        m = json.load(open(os.path.join(SRC, "manifest", "builds.json")))
        self.assertEqual((m["source_series"], m["source_min_version"]), ("4.14", "4.14.0"))
        self.assertNotIn("source_max_version", m)
        self.assertNotIn("source_4x", m)
        self.assertEqual(m["source_4x_tested"][0], "4.14.0")
        self.assertEqual(m["source_4x_tested"][-1], "4.14.11")
        self.assertEqual(m["target_5x"], ["5.0.4"])

    def test_the_import_takes_an_export_of_any_4_14_release(self):
        for v in ("4.14.0", "4.14.11", "4.14.12", "4.14.13"):
            self.assertTrue(EF.supported_source(v)[0], v)
        for v in ("4.13.1", "4.15.0", "5.0.4"):
            self.assertFalse(EF.supported_source(v)[0], v)


class NoHostnameCommand(_Lab_2):
    """Minimal systems and container images can lack the hostname command: the export named its file with
    `hostname -s || hostname` and stopped there with exit 127 (errexit). The machine's name comes from the kernel then."""

    def without_hostname(self):
        fakehost.write(os.path.join(self.lab.bin, "hostname"), "#!/bin/sh\necho 'hostname: command not found' >&2\nexit 127\n", 0o755)

    def test_the_export_names_its_file_after_the_kernels_host_name(self):
        self.without_hostname()
        rc, out = self.lab.export("--passphrase-file", self.pf, "--only", "agents")
        self.assertEqual(rc, 0, out)
        here = open("/proc/sys/kernel/hostname").read().strip().split(".")[0]
        self.assertRegex(os.path.basename(self.lab.export_file(out)), r"^wazuh-export-%s-\d{8}-\d{6}\.tar\.gz\.gpg$" % re.escape(here))
        self.assertNotIn("command not found", out)

    def test_every_name_and_address_lookup_has_a_fallback(self):
        """No bash file of the tool runs `hostname` outside the helpers that fall back to the kernel's name."""
        found = []
        for f in ("migrate.sh", os.path.join("cluster", "remote.sh")):
            for n, line in enumerate(open(os.path.join(SRC, f)), 1):
                code = re.sub(r"^\s*#.*|\s#\s.*$", "", line)
                rest = re.sub(r'\b(h|a)=\$\(hostname -[sfI] 2>/dev/null\) \|\| (h|a)=""', "", code)   # a helper's first try
                if re.search(r"(^|[\s($`|;&])hostname\b(?![-_.])", rest):
                    found.append("%s:%d: %s" % (f, n, line.strip()))
        self.assertEqual(found, [])

    def test_a_cluster_node_without_hostname_still_says_its_name(self):
        self.without_hostname()
        p = subprocess.run(["bash", os.path.join(SRC, "cluster", "remote.sh"), "facts"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           env=dict(os.environ, PATH=self.lab.bin + ":" + os.environ["PATH"], WM_ROOT=self.lab.v4root))
        out = p.stdout.decode()
        self.assertEqual(p.returncode, 0, out)
        here = open("/proc/sys/kernel/hostname").read().strip().split(".")[0]
        self.assertIn("host %s\n" % here, out)
        self.assertNotIn("command not found", out)


class DeploymentsTheToolDoesNotCover(_Lab_2):
    """Wazuh in Docker or Kubernetes runs from images, not from packages and system services: the tool does not migrate
    it. On a Docker host (no wazuh-manager package) and inside a container, the refusal names the guide's page
    "Deployment types", which links the Docker and Kubernetes migration guides."""

    POINTER = 'Wazuh in Docker or Kubernetes is not migrated with this tool: see the migration guide, "Migrating Docker and Kubernetes deployments"'

    def marker(self, root, rel):
        p = os.path.join(root, rel)
        if rel.endswith("/"):
            os.makedirs(p, exist_ok=True)
        else:
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w").close()

    def test_a_docker_host_without_the_package_is_pointed_to_the_page(self):
        json.dump({}, open(os.path.join(self.lab.v4root, "fake", "packages.json"), "w"))
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: Wazuh 4.x is not installed on this machine (no wazuh-manager package): run the export on "
                      "your Wazuh 4.x all-in-one. " + self.POINTER, out)
        self.assertNotIn("newer", out)

    def test_inside_a_container_the_export_and_the_import_refuse_before_anything(self):
        for rel in (".dockerenv", "run/.containerenv", "var/run/secrets/kubernetes.io/"):
            for root, run in ((self.lab.v4root, lambda: self.lab.export("--passphrase-file", self.pf)),
                              (self.lab.v5root, lambda: self.lab.import_(os.path.join(self.lab.tmp, "none.gpg"), "--passphrase-file", self.pf))):
                self.marker(root, rel)
                home = self.lab.home(root)
                rc, out = run()
                self.assertEqual(rc, 2, (rel, out))
                self.assertIn("Not started: this machine is a container. The tool runs where Wazuh is installed from packages "
                              "and runs as system services. " + self.POINTER + ". Nothing was changed.", out)
                self.assertFalse(os.path.exists(home), (rel, os.listdir(home) if os.path.isdir(home) else None))
                self.assertEqual(open(os.path.join(root, "fake", "calls.log")).read(), "")
                p = os.path.join(root, rel.rstrip("/"))
                shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)

    def test_no_package_is_refused_before_any_line_or_folder(self):
        """The refusal came after "Exporting Wazuh 4.x ... it stops the Wazuh 4.x manager and Filebeat" and after the run's
        folder /root/wazuh-migrate/export-<time>/ was made: now it is the first and only line, and nothing is made."""
        json.dump({}, open(os.path.join(self.lab.v4root, "fake", "packages.json"), "w"))
        for env in ({}, SHORT):
            rc, out = self.lab.export("--passphrase-file", self.pf, **env)
            self.assertEqual(rc, 2, out)
            self.assertEqual([l for l in out.splitlines() if l.strip()], [
                "Not started: Wazuh 4.x is not installed on this machine (no wazuh-manager package): run the export on your "
                "Wazuh 4.x all-in-one. " + self.POINTER + ". Nothing was changed."])
            self.assertFalse(os.path.exists(self.lab.home(self.lab.v4root)))

    def test_without_wazuh_500_the_import_says_so_first(self):
        """--upgrade-agents said "your agents are not loaded on this machine yet ... Load them first"; an import of a file
        that is not there said "... is not a file": on a machine without Wazuh 5.0.4 both say that first, with the page."""
        json.dump({}, open(os.path.join(self.lab.v5root, "fake", "packages.json"), "w"))
        line = ("Not started: Wazuh 5.0.4 is not installed on this machine: install it first (the tool installs nothing), then "
                "import. " + self.POINTER + ". Nothing was changed.")
        for args in (["--upgrade-agents"], [os.path.join(self.lab.tmp, "none.gpg"), "--passphrase-file", self.pf]):
            rc, out = self.lab.import_(*args)
            self.assertEqual(rc, 2, out)
            self.assertEqual([l for l in out.splitlines() if l.strip()], [line], args)
            self.assertFalse(os.path.exists(self.lab.home(self.lab.v5root)), args)

    def test_a_container_that_runs_systemd_is_a_machine(self):
        self.marker(self.lab.v4root, ".dockerenv")
        self.marker(self.lab.v4root, "run/systemd/system/")
        rc, out = self.lab.export("--passphrase-file", self.pf, "--only", "agents")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("container", out)


class ExportWithoutInstallFiles(_Lab_2):
    """Wazuh 4.x installed without the installation assistant (with Ansible, for example) has no wazuh-install-files.tar:
    the export asked where it was and could not go on. Now the passwords it would give are read where they can be (the
    indexer's admin password from Filebeat's settings, the Server API's when it is still the 4.x package's own), and only
    the others are asked at the terminal, never written anywhere. A file made by hand still works."""

    NO_TAR = {"V4_INSTALL_FILES_TAR": ""}     # the lab names the file's place, as a person who sets it does: not here
    FILEBEAT = ('output.elasticsearch:\n  hosts:\n  - 127.0.0.1\n\n  username: admin\n  password: "fake-v4-admin-password"\n'
                '  ssl.certificate_authorities:\n    - /etc/pki/filebeat/root-ca.pem\n')

    def setUp(self):
        super().setUp()
        os.remove(os.path.join(self.lab.v4root, "root", "wazuh-install-files.tar"))

    def secrets_written(self):
        home = self.lab.home(self.lab.v4root)
        return [os.path.join(r, x) for r, _, fs in os.walk(home) for x in fs
                for v in (b"fake-v4-admin-password", b"fake-v4-api-password") if v in open(os.path.join(r, x), "rb").read()]

    def test_what_filebeat_and_the_package_default_give_needs_no_question(self):
        write(os.path.join(self.lab.v4root, "etc", "filebeat", "filebeat.yml"), self.FILEBEAT)
        self.lab.set_world(lambda w: w["v4"].__setitem__("api_password", "wazuh"))
        rc, out = self.lab.export("--passphrase-file", self.pf, **self.NO_TAR)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("wazuh-install-files.tar", out)
        self.assertIn("Users: Server API users and roles; indexer users, roles and mappings", out)
        self.assertEqual(self.secrets_written(), [])

    def test_without_a_terminal_the_passwords_it_cannot_read_are_named_in_one_line(self):
        rc, out = self.lab.export("--passphrase-file", self.pf, **self.NO_TAR)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: this machine has no wazuh-install-files.tar, so the tool cannot read the Wazuh 4.x password of "
                      "the indexer's admin user (V4_INDEXER_ADMIN_PASSWORD) and the Server API user wazuh (V4_API_PASSWORD): run "
                      "the export in a terminal, where it asks for it, or give it in the variable named, after sudo: sudo "
                      "V4_INDEXER_ADMIN_PASSWORD='PASSWORD' V4_API_PASSWORD='PASSWORD' ", out)
        self.assertRegex(out, r" export \(or the file's place: sudo V4_INSTALL_FILES_TAR=/path \S+ export; the 4\.x installation "
                              r"assistant writes it in the folder where you ran it, such as /home/<user>/wazuh-install/; to find it: "
                              r"sudo find / -name wazuh-install-files\.tar\)")
        self.assertNotIn("systemctl stop", open(os.path.join(self.lab.v4root, "fake", "calls.log")).read())
        rc, out = self.lab.export("--passphrase-file", self.pf, V4_INDEXER_ADMIN_PASSWORD="fake-v4-admin-password",
                                  V4_API_PASSWORD="fake-v4-api-password", **self.NO_TAR)
        self.assertEqual(rc, 0, out)

    def test_in_a_terminal_it_asks_only_what_it_cannot_read_and_writes_it_nowhere(self):
        write(os.path.join(self.lab.v4root, "etc", "filebeat", "filebeat.yml"), self.FILEBEAT)
        rc, out = self.lab.tty(self.lab.v4root, ["export", "--passphrase-file", self.pf],
                               [(r"Password of the Wazuh 4\.x Server API user wazuh: ", "not-the-password"),
                                (r"Password of the Wazuh 4\.x Server API user wazuh: ", "fake-v4-api-password")], **self.NO_TAR)
        self.assertEqual(rc, 0, out)
        self.assertIn("This machine has no wazuh-install-files.tar in the current folder, /root or the users' homes (the file the "
                      "Wazuh 4.x installation assistant writes, in the folder where it ran), so the tool asks for the Wazuh 4.x "
                      "passwords it cannot read. They are used by this run only and written nowhere.", out)
        self.assertNotIn("indexer user admin", out)              # Filebeat's settings gave it
        self.assertEqual(out.count("Not accepted: type it again."), 1)
        # RC 3 test (slot 11): the refusal says how to get a password the user does not know
        self.assertIn("   Not accepted: type it again. If you do not know it, stop here (Ctrl-C), set a new one with the Wazuh "
                      "4.x passwords tool (wazuh-passwords-tool.sh), then run the export again.", out)
        self.assertNotIn("fake-v4-api-password", out)
        self.assertEqual(self.secrets_written(), [])

    def test_a_file_made_by_hand_with_the_passwords_only_still_works(self):
        d = os.path.join(self.lab.tmp, "hand", "wazuh-install-files")
        write(os.path.join(d, "wazuh-passwords.txt"), "  indexer_username: 'admin'\n  indexer_password: 'fake-v4-admin-password'\n"
                                                     "  api_username: 'wazuh'\n  api_password: 'fake-v4-api-password'\n")
        tar = os.path.join(self.lab.v4root, "root", "wazuh-install-files.tar")
        subprocess.run(["tar", "-cf", tar, "-C", os.path.dirname(d), "wazuh-install-files"], check=True)
        os.chmod(tar, 0o600)
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("Password of", out)

    def _tar_at(self, where):
        d = os.path.join(self.lab.tmp, "hand", "wazuh-install-files")
        write(os.path.join(d, "wazuh-passwords.txt"), "  indexer_username: 'admin'\n  indexer_password: 'fake-v4-admin-password'\n"
                                                     "  api_username: 'wazuh'\n  api_password: 'fake-v4-api-password'\n")
        tar = os.path.join(self.lab.v4root, where, "wazuh-install-files.tar")
        os.makedirs(os.path.dirname(tar), exist_ok=True)
        subprocess.run(["tar", "-cf", tar, "-C", os.path.dirname(d), "wazuh-install-files"], check=True)
        os.chmod(tar, 0o600)
        return tar

    def test_the_file_where_the_assistant_left_it_in_a_home_is_found(self):
        """Experience: the 4.x assistant left the file in /home/ubuntu/wazuh-install/ (the folder it ran in); the export
        looked only in the current folder and /root and asked for it. The users' homes are looked in too, the file found
        is taken and named."""
        tar = self._tar_at("home/ubuntu/wazuh-install")
        rc, out = self.lab.export("--passphrase-file", self.pf, **self.NO_TAR)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("Password of", out)
        self.assertNotIn("This machine has no wazuh-install-files.tar", out)
        log = "".join(open(os.path.join(r, x)).read() for r, _, fs in os.walk(self.lab.home(self.lab.v4root)) for x in fs if x.startswith("run-"))
        self.assertIn("The 4.x installation files: taken from %s (not in the current folder or /root)." % tar, log)

    def test_the_question_names_root_once_and_says_where_the_file_usually_is(self):
        nf = helpers.load(os.path.join(helpers.SRC, "next_flow.py"), "next_flow_b28_inputs")
        d = tempfile.mkdtemp(prefix="b28-inputs-")
        self.addCleanup(shutil.rmtree, d, True)
        dec = os.path.join(d, "decisions.json")
        with mock.patch.dict(os.environ, {"WM_ROOT": d}), contextlib.redirect_stdout(io.StringIO()):
            rc = nf.cmd_inputs(dec, "V4_INSTALL_FILES_TAR=/root/wazuh-install-files.tar")
        self.assertEqual(rc, 3)
        q = nf.flow_entry(nf.load(dec), "inputs", "V4_INSTALL_FILES_TAR")["question"]
        self.assertEqual(q.count("/root"), 1, q)
        self.assertIn("The 4.x installation assistant writes it in the folder where you ran it, such as "
                      "/home/<user>/wazuh-install/. To find it: sudo find / -name wazuh-install-files.tar", q)
        # two homes hold one: the first is taken, the other named
        for h in ("alice", "bob/wazuh-install"):
            os.makedirs(os.path.join(d, "home", h))
            open(os.path.join(d, "home", h, "wazuh-install-files.tar"), "w").write("x")
            os.chmod(os.path.join(d, "home", h, "wazuh-install-files.tar"), 0o600)
        out = io.StringIO()
        copies = os.path.join(d, "copies")
        with mock.patch.dict(os.environ, {"WM_ROOT": d, "WM_INPUT_COPIES": copies}), contextlib.redirect_stdout(out):
            rc = nf.cmd_inputs(dec, "V4_INSTALL_FILES_TAR=/root/wazuh-install-files.tar")
        self.assertEqual(rc, 0, out.getvalue())
        # the tool reads its private copy of the home file; the screen names the home file it was taken from
        self.assertIn("V4_INSTALL_FILES_TAR=" + os.path.join(copies, "V4_INSTALL_FILES_TAR", "wazuh-install-files.tar"), out.getvalue())
        self.assertIn("taken from " + os.path.join(d, "home", "alice", "wazuh-install-files.tar"), out.getvalue())
        self.assertIn("also found: " + os.path.join(d, "home", "bob", "wazuh-install", "wazuh-install-files.tar"), out.getvalue())

    def test_a_question_left_open_about_the_file_is_dropped_once_it_is_there(self):
        """A run stopped (Ctrl-C) at "where is wazuh-install-files.tar" left the question open; the person then put the
        file at its usual place, and the next run asked the question again."""
        dec = os.path.join(self.lab.home(self.lab.v4root), "export-decisions.json")
        os.makedirs(os.path.dirname(dec), exist_ok=True)
        json.dump({"inputs": [{"id": "V4_INSTALL_FILES_TAR", "fill": ["path"], "path": None, "question": "Where is it?"}]}, open(dec, "w"))
        self.test_a_file_made_by_hand_with_the_passwords_only_still_works()
        self.assertEqual(json.load(open(dec)).get("inputs") or [], [])


class APythonBelow38IsRefusedFirst(_Lab_2):
    """A python3 older than 3.8 (CentOS 7, RHEL 8, Amazon Linux 2) gave an argparse traceback at the export's first
    Python step, before the 3.8 check, and the import's too: now one plain line first, with the way past, nothing made.
    A Wazuh 5.0.4 worker whose python3 is old now uses the Python Wazuh 5.0.4 includes, as one with none does."""

    # the version check says 3.6; anything else runs (the lab's own stubs read their files with python3)
    OLD = '#!/bin/sh\ncase "$*" in *version_info*) echo 3.6; exit 1;; esac\nexec %s "$@"\n' % sys.executable

    def old_path(self):
        d = os.path.join(self.lab.tmp, "oldpy")
        fakehost.write(os.path.join(d, "python3"), self.OLD, 0o755)
        return d + ":" + self.lab.bin + ":" + os.environ["PATH"]

    def test_export_and_import_say_it_in_one_line(self):
        line = ("Not started: the tool needs Python 3.8 or later, and the python3 of this machine is 3.6 (wazuh-migrate.sh "
                "also looks for python3.8 to python3.13 and for the Wazuh manager's own Python, and found none it can use). "
                "Install a Python 3.8 or later package of this system (migration guide, \"Requirements\"), then run the "
                "same command again. Nothing was changed.")
        for root, run in ((self.lab.v4root, lambda: self.lab.export("--passphrase-file", self.pf, PATH=self.old_path())),
                          (self.lab.v5root, lambda: self.lab.import_(os.path.join(self.lab.tmp, "none.gpg"), "--passphrase-file",
                                                                     self.pf, PATH=self.old_path()))):
            rc, out = run()
            self.assertEqual(rc, 2, out)
            self.assertEqual([l for l in out.splitlines() if l.strip()], [line])
            self.assertFalse(os.path.exists(self.lab.home(root)))
        self.assertIn("sudo dnf install python39", guide("before-you-start"))
        self.assertIn("sudo amazon-linux-extras install python3.8", guide("before-you-start"))

    def test_a_worker_with_an_old_python3_uses_the_wazuh_python(self):
        remote = os.path.join(SRC, "cluster", "remote.sh")
        env = dict(os.environ, PATH=self.old_path(), WM_ROOT=self.lab.v4root, WAZUH_MIGRATE_HOME=os.path.join(self.lab.tmp, "wm"))
        p = subprocess.run(["bash", remote, "facts"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertIn("python3 no\n", p.stdout.decode())      # no Wazuh 5.0.4 Python there, and python3 is too old
        py5 = fakehost.write(os.path.join(self.lab.v4root, "var", "wazuh-manager", "framework", "python", "bin", "python3"),
                             "#!/bin/sh\n", 0o755)
        p = subprocess.run(["bash", remote, "facts"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertIn("python3 yes\n", p.stdout.decode())
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            ti = tarfile.TarInfo("migrate.sh")
            t.addfile(ti, io.BytesIO(b""))
        p = subprocess.run(["bash", remote, "push"], env=env, input=buf.getvalue(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(p.returncode, 0, p.stdout.decode())
        self.assertEqual(os.readlink(os.path.join(self.lab.tmp, "wm", "node", "bin", "python3")), py5)


class AChangedIndexerPasswordIsFoundBeforeTheStop(_ScreensLab):
    """The indexer's admin password in wazuh-install-files.tar is the install's; one changed since passed every check,
    Wazuh 4.x was stopped, then the dashboards export failed with HTTP 401. It is tried before the stop now, and the
    refusal names the variable that gives the current one."""

    def test_a_changed_password_stops_nothing_and_the_variable_works(self):
        self.lab.set_world(lambda w: w["v4"].__setitem__("admin_password", "a-changed-admin-password"))
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: the Wazuh 4.x indexer refuses the admin password in ", out)
        self.assertIn("(it keeps the one of the install: was it changed since?). Give the current one: sudo "
                      "V4_INSTALL_FILES_TAR=%s V4_INDEXER_ADMIN_PASSWORD='PASSWORD' " % self.lab.env(self.lab.v4root)["V4_INSTALL_FILES_TAR"], out)
        self.assertIn("Wazuh 4.x still runs.", out)
        self.assertNotIn("systemctl stop", self.calls4())
        self.assertNotIn("a-changed-admin-password", out)
        rc, out = self.lab.export("--passphrase-file", self.pf, V4_INDEXER_ADMIN_PASSWORD="a-changed-admin-password")
        self.assertEqual(rc, 0, out)
        self.assertIn("V4_INDEXER_ADMIN_PASSWORD='PASSWORD' ./wazuh-migrate.sh export", guide("export"))

    def test_the_password_of_the_install_still_passes(self):   # guard
        f, out = self.export()
        self.assertEqual(self.stopped4(), ["filebeat", "wazuh-manager"])

    def test_the_command_given_keeps_the_install_files_the_person_named(self):
        """The person gave V4_INSTALL_FILES_TAR (a copy elsewhere); the command the refusal gave dropped it, so
        it read /root/wazuh-install-files.tar. The command keeps it, quoted for the shell, and works as printed."""
        import shlex
        self.lab.set_world(lambda w: w["v4"].__setitem__("admin_password", "a-changed-admin-password"))
        tar = os.path.join(self.lab.tmp, "a copy", "wazuh-install-files.tar")
        os.makedirs(os.path.dirname(tar))
        shutil.copy(self.lab.env(self.lab.v4root)["V4_INSTALL_FILES_TAR"], tar)
        rc, out = self.lab.export("--passphrase-file", self.pf, V4_INSTALL_FILES_TAR=tar)
        self.assertEqual(rc, 2, out)
        m = re.search(r"Give the current one: (sudo .*? export)\. ", out)
        self.assertTrue(m, out)
        words = shlex.split(m.group(1))
        given = dict(w.split("=", 1) for w in words if "=" in w)
        self.assertEqual(given, {"V4_INSTALL_FILES_TAR": tar, "V4_INDEXER_ADMIN_PASSWORD": "PASSWORD"}, m.group(1))
        given["V4_INDEXER_ADMIN_PASSWORD"] = "a-changed-admin-password"
        rc, out = self.lab.export("--passphrase-file", self.pf, **given)
        self.assertEqual(rc, 0, out)


class ChecksBeforeTheStop(_Lab_2):
    """Run as another user, the export stopped at "mkdir: cannot create directory '/root'"; a passphrase file under 12
    characters was refused only at the seal, after Wazuh 4.x was stopped and copied. Both are said first now."""

    def test_a_short_passphrase_file_stops_nothing(self):
        short = self.lab.passfile("eleven-char")
        rc, out = self.lab.export("--passphrase-file", short)
        self.assertEqual(rc, 2, out)
        self.assertIn("is shorter than 12 characters: use a longer one", out)
        self.assertNotIn("systemctl stop", open(os.path.join(self.lab.v4root, "fake", "calls.log")).read())

    @unittest.skipIf(os.geteuid() == 0, "run as root: the check passes")
    def test_another_user_is_told_to_run_it_as_root(self):
        stubs = os.path.join(self.lab.tmp, "pkg")
        fakehost.write(os.path.join(stubs, "dpkg-query"), "#!/bin/sh\necho 'installed 4.14.1-1'\n", 0o755)
        fakehost.write(os.path.join(stubs, "apt-get"), "#!/bin/sh\nexit 0\n", 0o755)
        env = {k: v for k, v in os.environ.items() if k not in ("WM_ROOT", "WAZUH_MIGRATE_HOME")}
        env["PATH"] = stubs + ":" + os.environ["PATH"]
        p = subprocess.run(["bash", os.path.join(SRC, "migrate.sh"), "export"], env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, cwd=self.lab.tmp)
        out = p.stdout.decode()
        self.assertEqual(p.returncode, 2, out)
        self.assertEqual(out.strip(), "Not started: run the export as root (sudo %s export). Nothing was changed."
                         % os.path.join(SRC, "migrate.sh"))


MH_B29E = helpers.load(os.path.join(SRC, "mig_helper.py"), "b29_mig_helper_export", extra_path=SRC)
DUMP_B29 = helpers.load(os.path.join(SRC, "dump.py"), "b29_dump", extra_path=SRC)


class TheIndexerIsCheckedBeforeTheStop(_ScreensLab):
    """The 4.x indexer did not answer: the export passed its checks, stopped and disabled Wazuh 4.x, then failed at its
    first indexer step. "No answer" refuses before the stop now, while Wazuh 4.x still runs."""

    def test_an_indexer_that_does_not_answer_stops_nothing(self):
        rc, out = self.lab.export("--passphrase-file", self.pf, FAKE_IDX4_DOWN="1")
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: the Wazuh 4.x indexer at https://", out)
        self.assertIn("does not answer, and the parts to export read it.", out)
        self.assertIn("Wazuh 4.x still runs.", out)
        self.assertNotIn("systemctl stop", self.calls4())
        self.assertEqual(self.stopped4(), [])

    def test_an_export_without_the_indexer_parts_does_not_ask_it(self):
        """guard"""
        rc, out = self.lab.export("--passphrase-file", self.pf, "--only", "agents,settings,ruleset", FAKE_IDX4_DOWN="1")
        self.assertEqual(rc, 0, out)


class TheApiPortComesFromItsSettings(_ScreensLab):
    """The 4.x Server API was called on port 55000 whatever its api.yaml said: an export of a 4.x whose API listens
    elsewhere could not run."""

    def test_the_port_of_api_yaml_is_used(self):
        p = os.path.join(self.lab.v4root, "var", "ossec", "api", "configuration", "api.yaml")
        open(p, "a").write("\nport: 55001\n")
        f, out = self.export()
        self.assertEqual(open(os.path.join(self.lab.v4root, "fake", "fleet-facts-api")).read(), "https://localhost:55001")

    def test_the_login_check_uses_it(self):
        seen = []
        with mock.patch.object(MH_B29E, "http", lambda m, url, **k: (seen.append(url), (200, b"x"))[1]), \
                mock.patch.dict(os.environ, {"API4_URL": "https://localhost:55001"}), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(MH_B29E.login_check("api"), 0)
        self.assertEqual(seen, ["https://localhost:55001/security/user/authenticate?raw=true"])

    def test_without_a_port_it_is_55000(self):
        """guard"""
        f, out = self.export()
        self.assertEqual(open(os.path.join(self.lab.v4root, "fake", "fleet-facts-api")).read(), "https://localhost:55000")


class TheClusterIndexerIsChecked(unittest.TestCase):
    """A cluster export sent the 4.x indexer's admin password to the indexer node with no certificate check (curl -k,
    dump.py --insecure), while the deployment's CA was at hand. With that CA, the node's certificate is checked."""

    def setUp(self):
        self.sh = helpers.Shell(os.path.join(SRC, "migrate.sh"), stop_marker="###### main\n")
        self.addCleanup(self.sh.close)
        lib = open(self.sh.lib).read()
        open(self.sh.lib, "w").write("set -- __step\n" + lib)
        self.ca = os.path.join(self.sh.tmp, "root-ca.pem")
        open(self.ca, "w").write("ca\n")
        self.helper = os.path.join(self.sh.tmp, "helper.py")
        open(self.helper, "w").write("import sys\nprint('HELPER ' + ' '.join(sys.argv[1:]))\n")
        self.sh.stub("curl", 'echo "CURL $*"')

    def run_(self, code, ca=True):
        pre = 'HELPER=%s; IDX_HOST=10.0.0.9; MIG_IDX_URL=https://10.0.0.9:9200; MIG_REMOTE_CA=%s; V4_INDEXER_ADMIN_PASSWORD=x\n' % (
            self.helper, self.ca if ca else os.path.join(self.sh.tmp, "none.pem"))
        return self.sh.run(pre + code)

    def test_idx4_reads_through_the_ca(self):
        rc, out = self.run_("idx4 GET /_cluster/health")
        self.assertIn("HELPER idx4-get /_cluster/health", out)
        self.assertNotIn("CURL", out)
        rc, out = self.run_("idx4 GET /_cluster/health", ca=False)     # no CA here (yet): still the helper, never curl -k
        self.assertIn("HELPER idx4-get /_cluster/health", out)
        self.assertNotIn("CURL", out)

    def test_the_copy_checks_the_certificate(self):
        stub = os.path.join(self.sh.tmp, "dump.py")
        open(stub, "w").write("import sys\nprint('DUMP ' + ' '.join(sys.argv[1:]))\n")
        rc, out = self.run_('stagep() { echo %s; }; idx_ready() { return 0; }; dump_indices "wazuh-alerts-4.x-*" /tmp/x' % stub)
        self.assertIn("--cafile %s" % self.ca, out)
        self.assertNotIn("--insecure", out)
        rc, out = self.run_('IDX_HOST=""; stagep() { echo %s; }; idx_ready() { return 0; }; dump_indices "wazuh-alerts-4.x-*" /tmp/x' % stub)
        self.assertIn("--insecure", out)                                 # this host's own indexer: loopback, as before

    def test_the_helper_and_dump_check_the_chain(self):
        seen = []
        with mock.patch.object(MH_B29E, "http", lambda m, url, **k: (seen.append((url, k.get("user"))), (200, b"{}"))[1]), \
                mock.patch.dict(os.environ, {"MIG_IDX_URL": "https://10.0.0.9:9200"}), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(MH_B29E.idx4_get("/_cat/indices"), 0)
        self.assertEqual(seen, [("https://10.0.0.9:9200/_cat/indices", "admin")])
        ca = ssl.get_default_verify_paths().cafile
        if not ca or not os.path.isfile(ca):
            self.skipTest("no CA bundle on this host to build a context with")
        c = DUMP_B29.Client("https://10.0.0.9:9200", "admin", "x", cafile=ca)
        self.assertEqual(c.ctx.verify_mode, ssl.CERT_REQUIRED)


class ThePartFileIsNeverALink(unittest.TestCase):
    """-o FILE wrote FILE.part through whatever was there: a link planted in a folder others can write made root
    truncate and overwrite the file it pointed to."""

    def test_a_link_is_refused_and_its_target_untouched(self):
        t = tempfile.mkdtemp(prefix="b29-part-")
        self.addCleanup(shutil.rmtree, t, True)
        b = os.path.join(t, "bundle")
        os.makedirs(b)
        json.dump({"format": EF.FORMAT_NAME, "format_version": 1, "source": {"deployment": "all-in-one"}}, open(os.path.join(b, "FORMAT.json"), "w"))
        victim = os.path.join(t, "victim")
        open(victim, "w").write("keep me\n")
        out = os.path.join(t, "out", "export.gpg")
        os.makedirs(os.path.dirname(out))
        os.symlink(victim, out + ".part")
        pf = os.path.join(t, "pass")
        open(pf, "w").write("a long enough passphrase\n")
        os.chmod(pf, 0o600)
        with self.assertRaises(EF.Refused), contextlib.redirect_stderr(io.StringIO()):
            EF.seal(b, out, pf)
        self.assertEqual(open(victim).read(), "keep me\n")


class TheGuideSaysWhatIsNotCarried(unittest.TestCase):
    """The guide on what the tool leaves to the person: the limits of a second export (an agent removed on 4.x, a month
    deleted early, a field type that changed, an index without a date), the CA of <auth><ssl_agent_ca>, an address not
    on the new machine, rules Wazuh 5.0.4 refuses, role permissions not given, and retention in days."""

    def test_the_second_export(self):
        g = guide("export-again")
        for w in ("What a second export does not cover", "Agents management > Summary", "`wazuh-legacy-4x-alerts-<YYYY.MM>`",
                  "exit 4 every time", "deleted up to a few weeks before"):
            self.assertIn(w, g)

    def test_the_import_page(self):
        g = guide("import")
        for w in ("`<auth><ssl_agent_ca>`", "Before the import, copy that file to the same path on the Wazuh 5.0.4 manager",
                  "`<remote><local_ip>`", "Rules Wazuh 5.0.4 refuses", "is not given at all, never wider"):
            self.assertIn(w, g)

    def test_the_retention_is_in_days(self):
        self.assertIn("A time is a whole number of days followed by `d`, at least `1d`", guide("old-alerts"))
        self.assertNotIn("`12h`", guide("old-alerts"))


class TheGroupCheckReadsAs4xReads(_Lab_2):
    """Every export said "Group G: its agent.conf is not well-formed XML ... the import carries the group and its agents
    without it" for a group file with "--" in a comment or a bare "&" (in a command's "&&"), which Wazuh 4.x reads and
    the import carries whole. The export's check reads the file as Wazuh 4.x reads it; a truly broken file still warns."""

    GOOD = ("<!-- a -- b & c -->\n<agent_config>\n  <localfile>\n    <log_format>full_command</log_format>\n"
            "    <command>df -P / && uptime</command>\n    <frequency>120</frequency>\n  </localfile>\n</agent_config>\n")
    BAD = "<agent_config>\n  <localfile>\n    <location>/var/log/broken.log\n  </localfile>\n</agent_config>\n"

    def test_only_the_broken_file_is_named(self):
        import sqlite3
        o = os.path.join(self.lab.v4root, "var", "ossec")
        write(os.path.join(o, "etc", "shared", "good4x", "agent.conf"), self.GOOD)
        write(os.path.join(o, "etc", "shared", "bad-xml", "agent.conf"), self.BAD)
        c = sqlite3.connect(os.path.join(o, "queue", "db", "global.db"))
        c.execute("INSERT INTO `group` VALUES (8, 'good4x')")
        c.execute("INSERT INTO `group` VALUES (9, 'bad-xml')")
        c.execute("INSERT INTO belongs VALUES (2, 8, 1)")
        c.execute("INSERT INTO belongs VALUES (2, 9, 2)")
        c.commit()
        c.close()
        f, out = self.export()
        self.assertNotIn("Group good4x", out)
        self.assertIn("Group bad-xml: its agent.conf is not well-formed XML (line 4): the import carries the group and its agents "
                      "without it.", out)
        home = self.lab.home(self.lab.v4root)
        logs = "".join(open(os.path.join(r, x), errors="replace").read() for r, _, fs in os.walk(home) for x in fs if x.endswith(".log"))
        self.assertNotIn("WARN group good4x", logs)
        self.assertIn("WARN group bad-xml", logs)


MH_B30E = helpers.load(os.path.join(SRC, "mig_helper.py"), "b30_mig_helper_export", extra_path=SRC)


class _TwoCas:
    """Two CAs and an HTTPS server on this host whose certificate the first one signed: the real TLS check."""

    def make_cas(self):
        t = tempfile.mkdtemp(prefix="b30-ca-")
        self.addCleanup(shutil.rmtree, t, True)
        def ssl_(*a):
            p = subprocess.run(["openssl"] + list(a), cwd=t, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if p.returncode:
                self.skipTest("openssl could not make the test certificates: %s" % p.stdout.decode()[-200:])
        if not shutil.which("openssl"):
            self.skipTest("needs openssl to make the test certificates")
        for ca in ("signer", "other"):
            ssl_("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", ca + ".key", "-out", ca + ".pem", "-subj", "/CN=" + ca, "-days", "2")
        open(os.path.join(t, "ext"), "w").write("basicConstraints=CA:FALSE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
                                                "subjectAltName=IP:127.0.0.1\n")
        ssl_("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "idx.key", "-out", "idx.csr", "-subj", "/CN=indexer")
        ssl_("x509", "-req", "-in", "idx.csr", "-CA", "signer.pem", "-CAkey", "signer.key", "-CAcreateserial", "-out", "idx.pem",
             "-days", "2", "-extfile", "ext")
        return t

    def serve(self, t):
        import http.server, threading
        seen = []
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")
            def log_message(self, *a):
                pass
        class S(http.server.HTTPServer):
            def handle_error(self, *a):
                pass
        srv = S(("127.0.0.1", 0), H)
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain(os.path.join(t, "idx.pem"), os.path.join(t, "idx.key"))
        srv.socket = c.wrap_socket(srv.socket, server_side=True)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return "https://127.0.0.1:%d" % srv.server_address[1], seen


class TheLoginCheckUsesTheCopysCa(_TwoCas, unittest.TestCase):
    """mig_helper login-check indexer on another host: a CA that did not sign the indexer's certificate is said as such
    (exit 3, its file named, no password sent), not as an indexer that does not answer; the CA it checked with is said."""

    def check(self, ca):
        t = self.make_cas()
        url, seen = self.serve(t)
        env = {k: v for k, v in os.environ.items() if k not in ("MIG_IDX_CAFILE", "IDX5_CA")}
        env.update(MIG_REMOTE_CA=os.path.join(t, ca), V4_INDEXER_ADMIN_PASSWORD="x")
        out = io.StringIO()
        with mock.patch.object(MH_B30E, "is_local", lambda h: False), mock.patch.dict(MH_B30E._CTX_CACHE, clear=True), \
                mock.patch.dict(MH_B30E._CA_OF, clear=True), mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(out):
            rc = MH_B30E.login_check("indexer", url)
        return rc, out.getvalue(), seen, os.path.join(t, ca)

    def test_a_ca_that_did_not_sign_is_named_and_nothing_is_sent(self):
        rc, out, seen, ca = self.check("other.pem")
        self.assertEqual(rc, 3, out)
        self.assertIn("login-check indexer: the CA %s did not sign the certificate of https://127.0.0.1:" % ca, out)
        self.assertEqual(seen, [])

    def test_the_signing_ca_passes_and_is_said(self):
        """guard"""
        rc, out, seen, ca = self.check("signer.pem")
        self.assertEqual(rc, 0, out)
        self.assertIn("is checked with the CA %s" % ca, out)
        self.assertEqual(len(seen), 1)


from cases import _C as _CLUSTER   # noqa: E402  (the cluster lab, as test_clusters uses it)


class AWrongCaIsFoundBeforeTheStop(_CLUSTER):
    """A cluster export checked the indexer before the stop with Filebeat's CA, then copied with the CA of
    wazuh-install-files.tar: with a tar of another deployment, Wazuh 4.x was stopped, then the copy failed with an SSL
    traceback, on every run. The check uses the copy's CA now: a CA that did not sign the indexer's certificate is refused
    before the stop, in one line naming it; the run log names the CA used."""

    def setUp(self):
        super().setUp()
        fb = os.path.join(self.lab.v4root, "etc", "filebeat", "certs", "root-ca.pem")
        write(fb, "-----BEGIN CERTIFICATE-----\nfake-4x-root-ca.pem\n-----END CERTIFICATE-----\n")
        self.tar = os.path.join(self.lab.v4root, "root", "wazuh-install-files.tar")

    def tar_ca(self, text):
        d = tempfile.mkdtemp(prefix="b30-tar-")
        self.addCleanup(shutil.rmtree, d, True)
        subprocess.run(["tar", "-xf", self.tar, "-C", d], check=True)
        write(os.path.join(d, "wazuh-install-files", "root-ca.pem"), "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n" % text)
        os.unlink(self.tar)
        subprocess.run(["tar", "-cf", self.tar, "-C", d, "wazuh-install-files"], check=True)
        os.chmod(self.tar, 0o600)

    def logs(self):
        home = self.lab.home(self.lab.v4root)
        return "".join(open(os.path.join(r, x), errors="replace").read() for r, _, fs in os.walk(home) for x in fs if x.endswith(".log"))

    def test_a_ca_of_another_deployment_is_refused_before_the_stop(self):
        self.tar_ca("another-deployment-ca")
        rc, out = self.lab.export("--passphrase-file", self.pf, FAKE_IDX4_SIGNED_BY="fake-4x-root-ca.pem")
        if rc == 3 and "ssh-access" in out:
            self.lab.ssh_answer(self.lab.v4root)
            rc, out = self.lab.export("--passphrase-file", self.pf, FAKE_IDX4_SIGNED_BY="fake-4x-root-ca.pem")
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: the CA certificate in %s (wazuh-install-files/root-ca.pem) did not sign the certificate of the "
                      "Wazuh 4.x indexer at https://192.0.2.21:9200" % self.tar, out)
        self.assertIn("Wazuh 4.x still runs.", out)
        self.assertNotIn("Traceback", out)
        calls = open(os.path.join(self.lab.v4root, "fake", "calls.log")).read()
        self.assertNotIn("systemctl stop", calls)
        self.assertNotIn("stop4", self.lab.ssh_calls())
        self.assertIn("did not sign the certificate of https://192.0.2.21:9200", self.logs())
        home = self.lab.home(self.lab.v4root)
        self.assertEqual([x for r, _, fs in os.walk(home) for x in fs if x == "admin-key.pem"], [])

    def test_the_ca_of_this_deployment_passes_and_the_log_names_it(self):
        """guard: the tar's own CA signed the indexer's certificate"""
        f, out = self.export(FAKE_IDX4_SIGNED_BY="fake-4x-root-ca.pem")
        logs = self.logs()
        self.assertIn("the 4.x indexer's certificate is checked with the CA certificate in %s (wazuh-install-files/root-ca.pem), "
                      "the one the copy uses" % self.tar, logs)
        self.assertRegex(logs, r"login-check indexer: the certificate of https://192\.0\.2\.21:9200/? is checked with the CA \S+/idx4/certs/root-ca\.pem")
        self.assertIn("login-check indexer: HTTP 200", logs)


class NoInputCopyIsLeft(_ScreensLab):
    """The private copy the tool makes of an input another user could change (wazuh-install-files.tar, which holds the
    Wazuh 4.x passwords) stayed in the tool's folder (inputs/) after the export. It is overwritten and deleted at the end
    of every run, done or stopped, and the final secret check looks there too."""

    def setUp(self):
        super().setUp()
        tar = os.path.join(self.lab.v4root, "root", "wazuh-install-files.tar")
        os.chmod(tar, 0o600)          # the tool always reads it into a copy only it can read
        self.inputs = os.path.join(self.lab.home(self.lab.v4root), "inputs")

    def left(self):
        return [os.path.join(r, f) for r, _, fs in os.walk(self.inputs) for f in fs]

    def test_a_finished_export_leaves_no_copy(self):
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 0, out)
        log = "".join(open(os.path.join(r, x)).read() for r, _, fs in os.walk(self.lab.home(self.lab.v4root)) for x in fs if x.startswith("run-"))
        # the tar is always read into a private copy (CodeOthersCanChangeIsNotRun): it was used, no password asked
        self.assertNotIn("Password of", out)
        self.assertEqual(self.left(), [])
        text = open(os.path.join(SRC, "migrate.sh")).read()
        fn = text[text.index("sweep_bundle() {"):text.index("\n}", text.index("sweep_bundle() {"))]
        self.assertIn('inp=(--search "$WAZUH_MIGRATE_HOME/inputs")', fn)     # the final secret check searches there

    def test_a_stopped_export_leaves_no_copy(self):
        rc, out = self.lab.export("--passphrase-file", self.pf, FAKE_DUMP_FAIL="1")
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(self.left(), [])


class CodeOthersCanChangeIsNotRun(unittest.TestCase):
    """An input another user could change was copied, and the copy used. For a data file (wazuh-install-files.tar) that
    stays. For code the tool runs as root (the ruleset tool's folder, an identity tool not in the file) the other user
    could change it before the copy: it is refused, with the reason and the way past."""

    def setUp(self):
        self.nf = helpers.load(os.path.join(helpers.SRC, "next_flow.py"), "next_flow_b32_inputs")
        self.d = tempfile.mkdtemp(prefix="b32-inputs-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.copies = os.path.join(self.d, "copies")

    def run_inputs(self, pair):
        dec = os.path.join(self.d, "decisions.json")
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"WM_ROOT": self.d, "WM_INPUT_COPIES": self.copies}), contextlib.redirect_stdout(out):
            rc = self.nf.cmd_inputs(dec, pair)
        name = pair.split("=")[0].rstrip("!")
        e = self.nf.flow_entry(self.nf.load(dec), "inputs", name) if os.path.exists(dec) else None
        return rc, out.getvalue(), (e or {}).get("question", "")

    def copied(self):
        return [os.path.join(r, f) for r, _, fs in os.walk(self.copies) for f in fs]

    def test_a_ruleset_folder_others_can_change_is_refused(self):
        rm = os.path.join(self.d, "ruleset-migration")
        os.makedirs(os.path.join(rm, "rmig"))
        open(os.path.join(rm, "rmig", "__init__.py"), "w").write("")
        os.chmod(rm, 0o777)
        rc, out, q = self.run_inputs("RMIG_DIR!=" + rm)
        self.assertEqual(rc, 3, out)
        self.assertNotIn("RMIG_DIR=", out)
        self.assertEqual(self.copied(), [])
        self.assertIn("The tool runs it as root, and the one at %s can be changed by another user" % rm, q)
        self.assertIn("owned by root and writable only by root (for example: sudo chown -R root:root %s; sudo chmod -R go-w %s)" % (rm, rm), q)

    def test_an_identity_tool_others_can_change_is_refused(self):
        it = os.path.join(self.d, "wazuh-migrate-identity.py")
        open(it, "w").write("print('x')\n")
        os.chmod(it, 0o666)
        rc, out, q = self.run_inputs("IDENTITY_TOOL!=" + it)
        self.assertEqual(rc, 3, out)
        self.assertEqual(self.copied(), [])
        self.assertIn("The tool runs it as root", q)

    def test_the_installation_files_are_still_copied(self):
        """A data file is always read into a private copy; one that others can change is refused (another user could
        change it before the copy, as for code), with the way past"""
        tar = os.path.join(self.d, "wazuh-install-files.tar")
        open(tar, "w").write("x")
        os.chmod(tar, 0o600)
        rc, out, _ = self.run_inputs("V4_INSTALL_FILES_TAR!=" + tar)
        self.assertEqual(rc, 0, out)
        self.assertIn("V4_INSTALL_FILES_TAR=" + self.copies, out)
        os.chmod(tar, 0o666)
        rc, out, q = self.run_inputs("V4_INSTALL_FILES_TAR!=" + tar)
        self.assertEqual(rc, 3, out)
        self.assertIn("its group or others can write it", q)


class RedIndicesAndAStoppedDashboardAreFoundBeforeTheStop(_ScreensLab):
    """QA: a red cluster (one index the export does not read, its shard not placed) and a stopped dashboard passed the
    checks; the export stopped Wazuh 4.x, then failed at the alerts step (after waiting for the whole cluster, with "run
    the same command in a minute") or at the dashboards step. Both are refused now while Wazuh 4.x still runs, and only the
    indices the export copies count."""

    def red(self, *names):
        self.lab.set_world(lambda w: w["v4"].__setitem__("red_indices", list(names)))

    def test_a_red_index_the_export_copies_is_named_and_nothing_is_stopped(self):
        self.red("wazuh-alerts-4.x-2026.11.26")
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("the Wazuh 4.x indexer answers, but these indices the export copies are red: wazuh-alerts-4.x-2026.11.26", out)
        self.assertIn("fix them on the Wazuh 4.x indexer first", out)
        self.assertNotIn("in a minute", out)
        self.assertIn("Wazuh 4.x still runs", out)
        self.assertEqual(self.stopped4(), [])
        self.assertIn("_cluster/health/wazuh-alerts-4.x-*,wazuh-archives-4.x-*", self.calls4())

    def test_a_red_index_the_export_does_not_copy_does_not_stop_it(self):
        self.red("migtest-red")
        f, out = self.export()
        self.assertTrue(os.path.isfile(f))
        self.assertNotIn("red", " ".join(l for l in out.splitlines() if "indices" in l))

    def test_only_the_parts_asked_for_count(self):
        """guard: an archive index red does not stop an export without the archives"""
        self.red("wazuh-archives-4.x-2026.11.26")
        rc, out = self.lab.export("--passphrase-file", self.pf, "--only", "agents,alerts")
        self.assertEqual(rc, 0, out)

    def test_a_stopped_dashboard_is_refused_with_its_address_and_the_way_round(self):
        with open(os.path.join(self.lab.v4root, "fake", "stopped"), "a") as f:
            f.write("wazuh-dashboard\n")
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("the Wazuh 4.x dashboard at https://127.0.0.1:443 does not answer", out)
        self.assertIn("sudo systemctl start wazuh-dashboard", out)
        self.assertIn("run the same command with --only agents,users,settings,ruleset,alerts,archives", out)
        self.assertEqual(self.stopped4(), ["wazuh-dashboard"])          # the manager and Filebeat still run

    def test_a_stopped_dashboard_does_not_stop_an_export_without_the_dashboards(self):
        """guard"""
        with open(os.path.join(self.lab.v4root, "fake", "stopped"), "a") as f:
            f.write("wazuh-dashboard\n")
        rc, out = self.lab.export("--passphrase-file", self.pf, "--only", "agents,users,settings,ruleset,alerts,archives")
        self.assertEqual(rc, 0, out)


class TheCopyWaitsOnlyForTheIndicesItReads(unittest.TestCase):
    """idx_ready: the health of the indices a step reads when it names them, not of the whole cluster; a red end names the
    red indices and says they must be fixed first (it said "run the same command in a minute")."""

    def run_(self, code):
        sh = helpers.Shell(os.path.join(SRC, "migrate.sh"), stop_marker="###### main\n")
        self.addCleanup(sh.close)
        lib = open(sh.lib).read()
        open(sh.lib, "w").write("set -- __step\n" + lib)
        return sh.run('IDX_WAIT_SECS=10; IDX_WAIT_STEP=0\n'
                      'idx9() { case "$2" in /_cluster/health) echo \'{"status":"red"}\';;\n'
                      '  "/_cluster/health/wazuh-alerts-4.x-*") echo \'{"status":"green"}\';;\n'
                      '  "/_cluster/health/wazuh-archives-4.x-*") echo \'{"status":"red"}\';;\n'
                      '  /_cat/indices/wazuh-archives-4.x-*\\?health=red*) echo wazuh-archives-4.x-2026.11.26;;\n'
                      '  /_cat/indices\\?health=red*) printf "migtest-red\\nwazuh-archives-4.x-2026.11.26\\n";; esac; }\n' + code)

    def test_the_indices_it_reads_green_is_enough(self):
        rc, out = self.run_('idx_ready idx9 "wazuh-alerts-4.x-*"; echo "rc=$?"')
        self.assertIn("rc=0", out)

    def test_a_red_index_it_reads_is_named(self):
        rc, out = self.run_('idx_ready idx9 "wazuh-archives-4.x-*"; echo "rc=$?"')
        self.assertIn("rc=1", out)
        self.assertIn("the indexer answers, but these indices are red: wazuh-archives-4.x-2026.11.26: nothing is lost, but a red "
                      "index stays red until its shards are placed again: fix them on the indexer first", out)
        self.assertNotIn("in a minute", out)

    def test_the_whole_cluster_names_every_red_index(self):
        rc, out = self.run_('idx_ready idx9; echo "rc=$?"')
        self.assertIn("these indices are red: migtest-red, wazuh-archives-4.x-2026.11.26", out)

    def test_the_copy_names_its_indices(self):
        t = open(os.path.join(SRC, "migrate.sh")).read()
        body = t[t.index("dump_indices() {"):t.index("\nsettle() {")]
        self.assertIn('idx_ready idx4 "$1"', body)


class AdvancedSettingsAreNamedNotCarried(_ScreensLab):
    """QA: the dashboard's Advanced settings (saved-object type config: dateFormat:tz, discover:sampleSize) were lost
    without a word. They are not carried; the export and the import name the ones changed on Wazuh 4.x."""

    SETTINGS = {"buildNum": 41411, "defaultIndex": "wazuh-alerts-*", "defaultRoute": "/app/wz-home",
                "dateFormat:tz": "Europe/Madrid", "discover:sampleSize": 1000}
    LINE = "Your dashboard's Advanced settings are not carried: dateFormat:tz, discover:sampleSize."

    def test_the_export_report_and_its_to_do_name_them(self):
        self.lab.set_world(lambda w: w["v4"].__setitem__("advanced_settings", self.SETTINGS))
        f, out = self.export()
        self.assertIn(self.LINE, out)
        rep = open(sorted(__import__("glob").glob(os.path.join(self.lab.home(self.lab.v4root), "export-*", "report.md")))[-1]).read()
        self.assertIn(self.LINE, rep)
        self.assertIn("not carried: the Advanced settings changed on Wazuh 4.x (dateFormat:tz, discover:sampleSize)", rep)

    def test_none_changed_nothing_said(self):
        """guard"""
        self.lab.set_world(lambda w: w["v4"].__setitem__("advanced_settings", {"buildNum": 41411, "defaultIndex": "x"}))
        f, out = self.export()
        self.assertNotIn("Advanced settings", out)

    def test_the_helper_names_the_changed_ones(self):
        H = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_b34_adv", extra_path=SRC)
        t = tempfile.mkdtemp(prefix="b34-adv-")
        self.addCleanup(shutil.rmtree, t, True)
        calls = []

        def http(method, url, **k):
            calls.append(url)
            if url.endswith("/api/saved_objects/_export"):
                return 200, b'{"type": "dashboard", "id": "d-1", "attributes": {}}\n{"exportedCount": 1}\n'
            return 200, json.dumps({"saved_objects": [{"type": "config", "id": "2.19.1", "attributes": self.SETTINGS}]}).encode()
        with mock.patch.object(H, "http", http), mock.patch.dict(os.environ, {"V4_INDEXER_ADMIN_PASSWORD": "x"}):
            quiet(H.export_saved_objects, os.path.join(t, "saved-objects.ndjson"))
        self.assertTrue(any("/api/saved_objects/_find?type=config" in c for c in calls), calls)
        self.assertEqual(json.load(open(os.path.join(t, "advanced-settings-4x.json"))), {"settings": ["dateFormat:tz", "discover:sampleSize"]})


class TheWazuhAppsOwnDefaultsAreNotNamed(_ScreensLab):
    """The Wazuh 4.x app writes metaFields, timelion:max_buckets and timepicker:timeDefaults into the config object itself,
    with its own defaults, the first time the dashboard is opened: every migration named them as the user's own and asked
    to set them again. They are left out while they hold the app's default; a changed value is still named."""

    RC3 = {"buildNum": "4141102", "defaultIndex": "wazuh-alerts-*", "metaFields": ["_source", "_index"],
           "timelion:max_buckets": 200000, "timepicker:timeDefaults": "{\"from\":\"now-24h\",\"to\":\"now\"}"}

    def names(self, attributes):
        H = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_b41_adv", extra_path=SRC)
        t = tempfile.mkdtemp(prefix="b41-adv-")
        self.addCleanup(shutil.rmtree, t, True)

        def http(method, url, **k):
            return 200, json.dumps({"saved_objects": [{"type": "config", "id": "2.19.1", "attributes": attributes}]}).encode()
        with mock.patch.object(H, "http", http):
            quiet(H.advanced_settings, "https://127.0.0.1:443", "x", os.path.join(t, "advanced-settings-4x.json"))
        return json.load(open(os.path.join(t, "advanced-settings-4x.json")))["settings"]

    def test_the_rc3_config_object_names_none(self):
        self.assertEqual(self.names(self.RC3), [])

    def test_the_rc3_config_object_gives_no_to_do(self):
        self.lab.set_world(lambda w: w["v4"].__setitem__("advanced_settings", self.RC3))
        f, out = self.export()
        self.assertNotIn("Advanced settings", out)

    def test_each_key_with_a_changed_value_is_named(self):
        for key, value in (("metaFields", ["_source", "_index", "_id"]), ("timelion:max_buckets", 50000),
                           ("timeline:max_buckets", 1000), ("timepicker:timeDefaults", '{"from":"now-7d","to":"now"}')):
            with self.subTest(key=key):
                self.assertEqual(self.names(dict(self.RC3, **{key: value})), [key])

    def test_the_default_written_another_way_is_still_the_default(self):
        same = dict(self.RC3, **{"timepicker:timeDefaults": '{ "to": "now",\n  "from": "now-24h" }',
                                 "timeline:max_buckets": 200000})
        self.assertEqual(self.names(same), [])

    def test_other_keys_are_named_as_before(self):
        self.assertEqual(self.names(dict(self.RC3, **{"dateFormat:tz": "Europe/Madrid", "theme:darkMode": True})),
                         ["dateFormat:tz", "theme:darkMode"])


class TheGuideSaysWhatTheExportChecksAndLeaves(unittest.TestCase):
    """The guide says what the export now checks before Wazuh 4.x is stopped, and that the Advanced settings are not
    carried."""

    def test_the_export_page(self):
        t = guide("export")
        self.assertIn("the health of the alert and archive indices it copies, and, when your dashboards are exported, that the "
                      "dashboard answers", t)
        self.assertIn("A red index the export does not copy does not stop it.", t)
        self.assertIn("`sudo systemctl start wazuh-dashboard`", t)

    def test_what_is_not_carried(self):
        t = guide("before-you-start")
        self.assertIn("the dashboard's Advanced settings (Dashboards Management > Advanced settings", t)


class TheGuideNamesWhatIsNotQuiteCarried(unittest.TestCase):
    """The security review: five things the migration leaves as they are were named nowhere a user would find them. Each
    is one line in "What is not carried", with what the user does."""

    def section(self):
        t = guide("before-you-start")
        return t[t.index("## What is not carried"):t.index("## Get the tool")]

    def test_run_as_is_set_again(self):
        t = self.section()
        self.assertIn("Server API users of your own lose the \"run as\" permission (`allow_run_as`)", t)
        self.assertIn("`PUT /security/users/<user ID>/run_as?allow_run_as=true`", t)

    def test_tsvb_is_pointed_at_the_old_alerts(self):
        t = self.section()
        self.assertIn("TSVB visualizations still read the index `wazuh-alerts-*` with the time field `timestamp`", t)
        self.assertIn("set the index to `wazuh-findings-v5*-legacy-4x` and the time field to `@timestamp`", t)

    def test_registration_dates(self):
        t = self.section()
        self.assertIn("Each agent's registration date becomes the time of the import; its ID, name, key and groups do not change.", t)
        self.assertIn("note them from the agents list before the export", t)

    def test_a_field_of_two_types(self):
        t = self.section()
        self.assertIn("is kept in the events and shown in Discover, but not searchable", t)
        self.assertIn("The report's archives line names each such field of the archives", t)
        self.assertIn("\"4.x daily indices disagree on\"", t)

    def test_fts_decoders(self):
        t = self.section()
        self.assertIn("a rule of yours that uses first-time-seen fields (`<if_fts>`)", t)
        self.assertIn("\"To do later\" points to the written steps to set it up by hand", t)
        self.assertIn("the decoder that declares the fields, `<fts>`, and the other rules under it are migrated", t)
        self.assertNotIn("and the rules under it:", t)

    def test_the_words_match_the_tool(self):
        """The guide quotes the tool: the alerts' log line, the archives' words, the index pattern and time field the
        import gives the old alerts."""
        src = lambda f: open(os.path.join(SRC, f)).read()
        self.assertIn("4.x daily indices disagree on", src("history_load.py"))
        self.assertIn("kept in the events and shown in Discover, but not searchable", src("migrate.sh"))
        self.assertIn('HISTORY_PATTERN = "wazuh-findings-v5*-legacy-4x"', src("mig_helper.py"))
        self.assertIn('at["timeFieldName"] = "@timestamp"', src("mig_helper.py"))


class CarriedNamesKeepTheListOneForOne(unittest.TestCase):
    """A carried name holding a line break (a rule file, a group folder) split its line in MANIFEST.sha256: the import
    refused the whole file after Wazuh 4.x was stopped, or, with a name shaped as a second line, passed with a file the
    list does not name. Now the export refuses such names before the stop, naming them escaped; the seal refuses them
    too; the import refuses such a member and checks that the files opened and the list agree one for one."""
    setUp, fmt, run_ef, seal, raw_seal, open_ = (EncryptedFile.setUp, EncryptedFile.fmt, EncryptedFile.run_ef, EncryptedFile.seal,
                                                 EncryptedFile.raw_seal, EncryptedFile.open_)
    RULE = "ruleset-src/etc/rules/m1"

    def members(self, extra, lines=None):
        x = b"x\n"
        h = __import__("hashlib").sha256(x).hexdigest()
        lines = lines if lines is not None else ["%s  ./%s" % (h, self.RULE)] * 2
        return [("FORMAT.json", open(os.path.join(self.b, "FORMAT.json"), "rb").read()),
                ("MANIFEST.sha256", ("\n".join(lines) + "\n").encode()), (self.RULE, x)] + [(n, x) for n in extra], h

    def test_the_seal_refuses_a_name_with_a_line_break(self):
        d = os.path.join(self.b, "ruleset-src", "etc", "rules")
        os.makedirs(d)
        open(os.path.join(d, "m1\nx.xml"), "w").write("<group/>")
        out = os.path.join(self.t, "o.gpg")
        rc, o = self.run_ef("seal", "--bundle", self.b, "--out", out, "--passphrase-file", self.pf)
        self.assertEqual(rc, 2, o)
        self.assertIn("ruleset-src/etc/rules/m1\\nx.xml", o)
        self.assertFalse(os.path.exists(out))

    def test_a_name_shaped_as_a_second_line_is_refused(self):
        m, h = self.members([self.RULE + "\n%s  ./ruleset-src/etc/rules" % ("0" * 64)])
        m[-1] = (self.RULE + "\n%s  ./ruleset-src/etc/rules/m1" % h, b"x\n")     # the review's shape: both lines match
        rc, o, into = self.open_(self.raw_seal(m, os.path.join(self.t, "n.gpg")))
        self.assertEqual(rc, 2, o)
        self.assertIn("unsafe entry", o)
        self.assertNotIn("\n" + h, o)
        self.assertEqual(os.listdir(into), [])

    def test_a_file_the_list_does_not_name_is_refused(self):
        m, h = self.members(["ruleset-src/etc/rules/extra.xml"], ["%s  ./%s" % ("0" * 0 + __import__("hashlib").sha256(b"x\n").hexdigest(), self.RULE)])
        rc, o, into = self.open_(self.raw_seal(m, os.path.join(self.t, "e.gpg")))
        self.assertEqual(rc, 2, o)
        self.assertIn("not in the list ruleset-src/etc/rules/extra.xml", o)
        self.assertEqual(os.listdir(into), [])

    def test_a_list_naming_one_file_twice_is_refused(self):
        m, h = self.members([])
        rc, o, into = self.open_(self.raw_seal(m, os.path.join(self.t, "d.gpg")))
        self.assertEqual(rc, 2, o)
        self.assertIn("a line that is not one file", o)

    def test_an_ordinary_file_still_opens_with_only(self):
        d = os.path.join(self.b, "ruleset-src", "etc", "rules")
        os.makedirs(d)
        open(os.path.join(d, "local_rules.xml"), "w").write("<group/>")
        f = self.seal()
        for only in ([], ["--only", "ruleset"], ["--only", "agents"]):
            rc, o, into = self.open_(f, None, *only)
            self.assertEqual(rc, 0, (only, o))

    def test_the_export_refuses_before_wazuh_4x_is_stopped(self):
        sh = helpers.Shell(os.path.join(SRC, "migrate.sh"), stop_marker="###### main\n")
        self.addCleanup(sh.close)
        lib = open(sh.lib).read()
        open(sh.lib, "w").write("set -- __step\n" + lib)
        v4 = os.path.join(sh.root, "var", "ossec")
        os.makedirs(os.path.join(v4, "etc", "rules"))
        os.makedirs(os.path.join(v4, "etc", "shared", "web\nx"))
        open(os.path.join(v4, "etc", "rules", "local_rules.xml"), "w").write("<group/>")
        logs = os.path.join(sh.tmp, "logs")
        rc, out = sh.run('LOGS=%s; mkdir -p "$LOGS"; PARTS_SEL="ruleset"; ( ex_names ) && echo RULESET-OK; '
                         'PARTS_SEL="agents"; ( ex_names ); echo "rc=$?"' % logs)
        self.assertIn("RULESET-OK", out)
        self.assertIn("rc=2", out)
        self.assertIn("1 name(s) hold a control character (such as a line break)", out)
        self.assertIn("/etc/shared/web\\nx", out)
        body = open(os.path.join(SRC, "migrate.sh")).read()
        # with the other checks, before any step runs (the stop is the first step that changes Wazuh 4.x)
        self.assertIn('( ex_out_check ) >> "$RUNLOG" 2>&1 || { local rc=$?; say_refusal "$RUNLOG"; exit "$rc"; }\n'
                      '  ( ex_names ) >> "$RUNLOG" 2>&1 || { local rc=$?; say_refusal "$RUNLOG"; exit "$rc"; }', body)


class HardLinkedNamesAreRefusedBeforeTheStop(unittest.TestCase):
    """The export copies the rules, decoders and lists with cp -a, which keeps hard links, and the seal wrote a second
    name of a file as a hard-link entry, which the import refuses: the export ended with exit 0, Wazuh 4.x stopped, and
    the file could not be imported. Now the export refuses a file with a second name before the stop, naming it; the
    seal refuses one too; the import's refusal names a hard link as the cause."""
    setUp, fmt, run_ef, seal, raw_seal, open_ = (EncryptedFile.setUp, EncryptedFile.fmt, EncryptedFile.run_ef, EncryptedFile.seal,
                                                 EncryptedFile.raw_seal, EncryptedFile.open_)

    def rules(self):
        d = os.path.join(self.b, "ruleset-src", "etc", "rules")
        os.makedirs(d)
        open(os.path.join(d, "local_rules.xml"), "w").write('<group name="local,"></group>\n')
        return d

    def test_the_seal_refuses_a_file_with_a_second_name(self):
        d = self.rules()
        os.link(os.path.join(d, "local_rules.xml"), os.path.join(d, "local_rules.keep.xml"))
        out = os.path.join(self.t, "o.gpg")
        rc, o = self.run_ef("seal", "--bundle", self.b, "--out", out, "--passphrase-file", self.pf)
        self.assertEqual(rc, 2, o)
        self.assertIn("1 file(s) have a second name (a hard link)", o)
        self.assertIn("ruleset-src/etc/rules/local_rules.xml (a second name of ruleset-src/etc/rules/local_rules.keep.xml)", o)
        self.assertFalse(os.path.exists(out))
        self.assertFalse(os.path.exists(out + ".part"))

    def test_a_copy_instead_of_the_second_name_seals_and_opens(self):
        d = self.rules()
        shutil.copy2(os.path.join(d, "local_rules.xml"), os.path.join(d, "local_rules.keep.xml"))
        rc, o, into = self.open_(self.seal())
        self.assertEqual(rc, 0, o)
        for n in ("local_rules.xml", "local_rules.keep.xml"):
            self.assertEqual(open(os.path.join(into, "ruleset-src", "etc", "rules", n)).read(), '<group name="local,"></group>\n')

    def test_the_import_names_a_hard_link_as_the_cause(self):
        x = b"x\n"
        line = "%s  ./ruleset-src/etc/rules/m1" % __import__("hashlib").sha256(x).hexdigest()
        m = [("FORMAT.json", open(os.path.join(self.b, "FORMAT.json"), "rb").read()), ("MANIFEST.sha256", (line + "\n").encode()),
             ("ruleset-src/etc/rules/m1", x), ("ruleset-src/etc/rules/m2", b"", "ruleset-src/etc/rules/m1")]
        rc, o, into = self.open_(self.raw_seal(m, os.path.join(self.t, "l.gpg")))
        self.assertEqual(rc, 2, o)
        self.assertIn("the file holds a hard link (ruleset-src/etc/rules/m2, a second name of ruleset-src/etc/rules/m1)", o)
        self.assertNotIn("unsafe entry", o)
        self.assertEqual(os.listdir(into), [])

    def test_the_export_refuses_before_wazuh_4x_is_stopped(self):
        sh = helpers.Shell(os.path.join(SRC, "migrate.sh"), stop_marker="###### main\n")
        self.addCleanup(sh.close)
        lib = open(sh.lib).read()
        open(sh.lib, "w").write("set -- __step\n" + lib)
        v4 = os.path.join(sh.root, "var", "ossec")
        for d in ("etc/rules", "etc/decoders", "etc/lists", "ruleset/rules", "etc/shared/default", "etc/shared/web"):
            os.makedirs(os.path.join(v4, d))
        w = lambda p, t="<group/>\n": open(os.path.join(v4, p), "w").write(t)
        for p in ("etc/rules/local_rules.xml", "etc/decoders/local_decoder.xml", "ruleset/rules/0010-rules_config.xml",
                  "etc/shared/default/agent.conf", "etc/shared/web/agent.conf"):
            w(p)
        logs = os.path.join(sh.tmp, "logs")
        check = 'LOGS=%s; mkdir -p "$LOGS"; PARTS_SEL="%s"; ( ex_names ); echo "rc=$?"'
        # one name per file: both parts pass
        rc, out = sh.run(check % (logs, "ruleset agents"))
        self.assertIn("rc=0", out)
        # two names of one rules file, or a file of the stock ruleset with its second name outside the carried folders
        os.link(os.path.join(v4, "etc/rules/local_rules.xml"), os.path.join(v4, "etc/rules/local_rules.keep.xml"))
        os.link(os.path.join(v4, "ruleset/rules/0010-rules_config.xml"), os.path.join(sh.root, "elsewhere.xml"))
        rc, out = sh.run(check % (logs, "ruleset"))
        self.assertIn("rc=2", out)
        self.assertIn("3 file(s) have a second name (a hard link), which the export file cannot hold: %s/etc/rules/local_rules.keep.xml, "
                      "%s/etc/rules/local_rules.xml, %s/ruleset/rules/0010-rules_config.xml." % (v4, v4, v4), out)
        self.assertIn("cp -p FILE FILE.new && mv FILE.new FILE", out)
        # the agent groups, with the agents part only
        os.link(os.path.join(v4, "etc/shared/default/agent.conf"), os.path.join(v4, "etc/shared/web/agent.conf.ln"))
        rc, out = sh.run(check % (logs, "agents"))
        self.assertIn("rc=2", out)
        self.assertIn("2 file(s) have a second name (a hard link)", out)
        self.assertIn("%s/etc/shared/web/agent.conf.ln" % v4, out)
        # the advice makes each one a file of its own: the export goes on
        for p in ("etc/rules/local_rules.keep.xml", "ruleset/rules/0010-rules_config.xml", "etc/shared/web/agent.conf.ln"):
            subprocess.run(["bash", "-c", 'cp -p "$1" "$1.new" && mv "$1.new" "$1"', "-", os.path.join(v4, p)], check=True)
        rc, out = sh.run(check % (logs, "ruleset agents"))
        self.assertIn("rc=0", out)


class FolderNamesAreNeverRun(unittest.TestCase):
    """The export printed the path of the installation files unchanged in a note, and the shell ran every line of the
    helper's output that was not a note with eval: a folder name with a line break ran its second line as root. The
    helper's output is data now (NAME=value split in the shell, only the names asked for), paths with a control
    character are passed over (found) or refused (given, answered), notes are printed escaped, and a file in a user's
    home is taken only when it is a regular file of root."""

    def setUp(self):
        self.nf = helpers.load(os.path.join(SRC, "next_flow.py"), "next_flow_b37_inputs")
        self.d = tempfile.mkdtemp(prefix="b37-inputs-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.marker = os.path.join(self.d, "marker")

    def tar(self, folder, mode=0o600):
        os.makedirs(folder, exist_ok=True)
        p = os.path.join(folder, "wazuh-install-files.tar")
        open(p, "w").write("x")
        os.chmod(p, mode)
        return p

    def inputs(self, pair, cwd=None):
        dec = os.path.join(self.d, "decisions.json")
        out, here = io.StringIO(), os.getcwd()
        try:
            if cwd:
                os.chdir(cwd)
            with mock.patch.dict(os.environ, {"WM_ROOT": self.d, "WM_INPUT_COPIES": os.path.join(self.d, "copies")}), \
                    contextlib.redirect_stdout(out):
                rc = self.nf.cmd_inputs(dec, pair)
        finally:
            os.chdir(here)
        e = self.nf.flow_entry(self.nf.load(dec), "inputs", pair.split("=")[0].rstrip("!")) if os.path.exists(dec) else None
        return rc, out.getvalue(), (e or {}).get("question", "")

    def shell(self, cwd):
        """inputs_or_ask as the export runs it, started in `cwd` (the tool's own function, cut from migrate.sh)"""
        sh = helpers.Shell(os.path.join(SRC, "migrate.sh"), stop_marker="###### main\n")
        self.addCleanup(sh.close)
        lib = open(sh.lib).read()
        open(sh.lib, "w").write("set -- __step\n" + lib)
        home = os.path.join(self.d, "home-wm")
        code = ('declare -A NX_GIVEN=(); questions_or_stop() { echo QUESTION; exit 3; }; cd "$W" || exit 9\n'
                'inputs_or_ask V4_INSTALL_FILES_TAR; echo "rc=$? V4=[$V4_INSTALL_FILES_TAR]"')
        return sh.run(code, env={"W": cwd, "WAZUH_MIGRATE_HOME": home, "MIGRATION_DECISIONS": os.path.join(home, "decisions.json"),
                                 "V4_INSTALL_FILES_TAR": "/nonexistent/wazuh-install-files.tar", "WM_ROOT": self.d,
                                 "STATE": os.path.join(self.d, "s"), "LOGS": os.path.join(self.d, "l"), "RESULTS": os.path.join(self.d, "r")})

    def test_a_line_break_in_the_folder_the_export_runs_in_runs_nothing(self):
        w = os.path.join(self.d, "a") + "\nx;touch %s;#" % self.marker
        self.tar(w, 0o666)
        rc, out = self.shell(w)
        self.assertFalse(os.path.exists(self.marker), out)
        self.assertEqual(out.strip().splitlines()[-1], "QUESTION", out)      # not taken: passed over, so asked

    def test_a_line_break_in_a_home_folder_runs_nothing(self):
        self.tar(os.path.join(self.d, "home", "eve", "wazuh-install") + "\nx;touch marker;#", 0o644)   # run in self.d
        rc, out = self.shell(self.d)
        self.assertFalse(os.path.exists(self.marker), out)
        rc, out, q = self.inputs("V4_INSTALL_FILES_TAR=/nonexistent/wazuh-install-files.tar", cwd=self.d)
        self.assertEqual(rc, 3, out)
        self.assertNotIn("V4_INSTALL_FILES_TAR=", out)

    def test_an_ordinary_folder_still_gives_the_file(self):
        """guard: the file found where the export runs (a name with a blank and quotes) is taken, through the copy"""
        w = os.path.join(self.d, "wazuh 'install'")
        self.tar(w)
        rc, out = self.shell(w)
        self.assertIn("rc=0 V4=[%s]" % os.path.join(self.d, "home-wm", "inputs", "V4_INSTALL_FILES_TAR", "wazuh-install-files.tar"), out)

    def test_a_given_or_answered_path_with_a_control_character_is_refused(self):
        t = self.tar(os.path.join(self.d, "b") + "\nc")
        rc, out, q = self.inputs("V4_INSTALL_FILES_TAR!=" + t)
        self.assertEqual(rc, 3, out)
        self.assertEqual(out, "")
        self.assertIn("The path %s holds a control character (such as a line break), which the tool does not take" %
                      t.replace("\n", "\\n"), q)
        self.assertNotIn("\n", q)

    def test_a_home_file_is_taken_only_when_it_is_roots(self):
        alice = self.tar(os.path.join(self.d, "home", "alice"))
        os.makedirs(os.path.join(self.d, "home", "bob"))
        os.symlink(alice, os.path.join(self.d, "home", "bob", "wazuh-install-files.tar"))   # a link: never taken
        os.remove(alice)
        real = self.tar(os.path.join(self.d, "elsewhere"))
        os.symlink(real, alice)
        rc, out, q = self.inputs("V4_INSTALL_FILES_TAR=/nonexistent/wazuh-install-files.tar", cwd=self.d)
        self.assertEqual(rc, 3, out)
        self.assertIn("Found but not taken: %s (it is a symbolic link; to use it: sudo install -m 600 -o root %s /root/, then "
                      "give /root/wazuh-install-files.tar); %s (it is a symbolic link; " % (
                          alice, alice, os.path.join(self.d, "home", "bob", "wazuh-install-files.tar")), q)
        carol = self.tar(os.path.join(self.d, "home", "carol", "wazuh-install"))
        rc, out, q = self.inputs("V4_INSTALL_FILES_TAR=/nonexistent/wazuh-install-files.tar", cwd=self.d)
        self.assertEqual(rc, 0, out)
        self.assertIn("V4_INSTALL_FILES_TAR=%s\n" % os.path.join(self.d, "copies", "V4_INSTALL_FILES_TAR", "wazuh-install-files.tar"), out)
        self.assertIn("taken from %s" % carol, out)
        self.assertIn("The 4.x installation files: not taken, as only a file of root that only root can change is safe to "
                      "read as root: %s (it is a symbolic link; to use it: " % alice, out)
        self.assertIn("; %s (it is a symbolic link;" % os.path.join(self.d, "home", "bob", "wazuh-install-files.tar"), out)
        self.assertNotIn("also found", out)

    def test_another_users_file_in_a_home_is_passed_over(self):
        self.tar(os.path.join(self.d, "home", "dave"))
        with mock.patch.object(self.nf.os, "geteuid", lambda: 4242):       # the file is not this "root"'s
            rc, out, q = self.inputs("V4_INSTALL_FILES_TAR=/nonexistent/wazuh-install-files.tar", cwd=self.d)
        self.assertEqual(rc, 3, out)
        self.assertIn("Found but not taken: %s (it is owned by another user (uid %d); to use it: sudo install -m 600 -o root " % (
            os.path.join(self.d, "home", "dave", "wazuh-install-files.tar"), os.getuid()), q)

    def test_the_file_is_read_once_without_following_a_link(self):
        """Whatever route chose it, the installation files are opened once with no link followed, checked on that open
        file and copied; the run reads the copy, never the path again (a link switched later changes nothing)."""
        real = self.tar(os.path.join(self.d, "real"))
        open(real, "w").write("the real one")
        link = os.path.join(self.d, "given", "wazuh-install-files.tar")
        os.makedirs(os.path.dirname(link))
        os.symlink(real, link)
        rc, out, q = self.inputs("V4_INSTALL_FILES_TAR!=" + link)
        self.assertEqual(rc, 3, out)
        self.assertIn("The tool does not take the one at %s: it is a symbolic link" % link, q)
        rc, out, q = self.inputs("V4_INSTALL_FILES_TAR!=" + real)
        self.assertEqual(rc, 0, out)
        cp = os.path.join(self.d, "copies", "V4_INSTALL_FILES_TAR", "wazuh-install-files.tar")
        self.assertEqual(out, "V4_INSTALL_FILES_TAR=%s\n" % cp)
        self.assertEqual((open(cp).read(), os.stat(cp).st_mode & 0o777), ("the real one", 0o600))
        open(real, "w").write("changed after the check")
        self.assertEqual(open(cp).read(), "the real one")
        os.chmod(real, 0o666)                          # others can write it: refused when given, passed over when found
        rc, out, q = self.inputs("V4_INSTALL_FILES_TAR!=" + real)
        self.assertIn("its group or others can write it. To use it: sudo chmod 600 %s, then give that path." % real, q)
        rc, out, q = self.inputs("V4_INSTALL_FILES_TAR=/nonexistent/x.tar", cwd=os.path.dirname(real))
        self.assertEqual(rc, 3, out)
        self.assertIn("Found but not taken: %s (its group or others can write it; to use it: sudo chmod 600 %s, then give "
                      "that path)" % (real, real), q)

    def test_a_group_writable_file_is_named_once_with_its_reason_and_the_fix_that_works(self):
        """E39: a group-writable wazuh-install-files.tar of root in /root (664) was named four times (the default path,
        the current folder, /root, the tool's folder) as "not files of root", and the fix given after (install -m 600
        ... /root/) fails for a file already in /root: "are the same file". Named once, with its reason and chmod."""
        f = os.path.join(self.d, "root")
        t = self.tar(f, 0o664)
        with mock.patch.dict(os.environ, {"WM_ORIGIN_DIR": f}):
            rc, out, q = self.inputs("V4_INSTALL_FILES_TAR=" + t, cwd=f)
        self.assertEqual(rc, 3, out)
        self.assertIn("Found but not taken: %s (its group or others can write it; to use it: sudo chmod 600 %s, then give "
                      "that path)" % (t, t), q)
        self.assertEqual(q.count(t), 2, q)               # the path once, and once in its command
        self.assertNotIn("not files of root", q)
        self.assertNotIn("install -m 600", q)
        rc, out, q = self.inputs("V4_INSTALL_FILES_TAR!=" + t)
        self.assertIn("The tool does not take the one at %s: its group or others can write it. To use it: sudo chmod 600 %s, "
                      "then give that path." % (t, t), q)
        self.assertNotIn("install -m 600", q)

    def test_the_fix_fits_the_reason_and_the_place(self):
        fix = self.nf.fix_for
        self.assertEqual(fix("/root/wazuh-install-files.tar", "its group or others can write it"),
                         "sudo chmod 600 /root/wazuh-install-files.tar, then give that path")
        self.assertEqual(fix("/root/wazuh-install-files.tar", "it is owned by another user (uid 1000)"),
                         "sudo chown root:root /root/wazuh-install-files.tar, then sudo chmod 600 "
                         "/root/wazuh-install-files.tar and give that path")
        self.assertEqual(fix("/srv/wazuh install/wazuh-install-files.tar", "it is owned by another user (uid 1000)"),
                         "sudo install -m 600 -o root '/srv/wazuh install/wazuh-install-files.tar' /root/, then give "
                         "/root/wazuh-install-files.tar")

    def test_the_helper_output_is_never_run(self):
        src = open(os.path.join(SRC, "migrate.sh")).read()
        body = src[src.index("inputs_or_ask() {"):src.index("###### main")]
        self.assertNotIn("eval", body)
        self.assertIn("printf -v \"$n\" '%s' \"${kv#*=}\"", body)


class TheCleanupIsNotCutShort(unittest.TestCase):
    """The cleanup at the end of an export or an import wrote a line first and deleted after: with the output piped to a
    reader that had gone, the first write ended the shell, and a second Ctrl-C during the sweep ended it too, leaving
    the work folder (with the copy of the 4.x agent registry), the input copies, the indexer credentials. The signals
    are ignored from the cleanup's first line, the deletions come first and the lines last."""

    def setUp(self):
        self.sh = helpers.Shell(os.path.join(SRC, "migrate.sh"), stop_marker="###### main\n")
        self.addCleanup(self.sh.close)
        lib = open(self.sh.lib).read()
        open(self.sh.lib, "w").write("set -- __step\n" + lib)
        t = self.sh.tmp
        self.home, self.ih = os.path.join(t, "wm"), os.path.join(t, "wm", "import")
        self.left = {"inputs": os.path.join(self.home, "inputs", "V4_INSTALL_FILES_TAR", "wazuh-install-files.tar"),
                     "work": os.path.join(t, "work", "identity-source", "client.keys"),
                     "idx5": os.path.join(self.ih, "work", "idx5", "admin-key.pem"),
                     "bundle": os.path.join(self.ih, "file", "manifest.json")}
        for p in self.left.values():
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w").write("x")
        os.makedirs(os.path.join(t, "state"))
        open(os.path.join(t, "state", "stopped4"), "w").close()

    def start(self, which, out):
        # the sweep stands in for the real one: a line, then a wait, as a long sweep does
        code = textwrap.dedent('''
            set -Eeuo pipefail
            sweep_bundle() { echo "searching" > "$WM_SWEEP_STATUS"; sleep 3; rm -rf "$BUNDLE_DIR"; }
            STATE=%(t)s/state; RUNLOG=%(t)s/run.log; NX_QUIET=0; CLUSTER=0; IMPORT_HOME=%(ih)s; WAZUH_MIGRATE_HOME=%(home)s
            BUNDLE_DIR=%(ih)s/file; WORK_DIR=%(t)s/work; IDXETC=%(ih)s/work/idx5; WM_PROGRESS_S=1
            stop_line4() { echo "Wazuh 4.x is stopped: sudo systemctl start wazuh-manager"; }
            trap %(which)s EXIT
            exit 1
        ''') % {"t": self.sh.tmp, "ih": self.ih, "home": self.home, "which": which}
        full = "source %s\n%s" % (self.sh.lib, code)
        return subprocess.Popen(["bash", "-c", full], stdout=out, stderr=subprocess.STDOUT, start_new_session=True,
                                env=dict(os.environ, PATH=self.sh.bin + ":" + os.environ["PATH"], PYTHONDONTWRITEBYTECODE="1"))

    def remains(self):
        return sorted(k for k, p in self.left.items() if os.path.exists(p))

    def test_a_pipe_whose_reader_is_gone(self):
        for which, gone in (("export_cleanup", ["inputs", "work"]), ("import_cleanup", ["inputs", "idx5"])):
            self.setUp()
            p = self.start(which, subprocess.PIPE)
            p.stdout.close()                     # the reader went away (a Ctrl-C took `| tee` with it)
            p.wait(timeout=60)
            self.assertEqual([k for k in gone if k in self.remains()], [], which)

    def test_a_second_ctrl_c_during_the_sweep(self):
        import signal
        for which, gone in (("export_cleanup", ["inputs", "work", "bundle"]), ("import_cleanup", ["inputs", "idx5", "bundle"])):
            self.setUp()
            with open(os.path.join(self.sh.tmp, "out.txt"), "w") as out:
                p = self.start(which, out)
                time.sleep(1.5)
                os.killpg(p.pid, signal.SIGINT)        # Ctrl-C reaches every process of the run
                p.wait(timeout=60)
            self.assertEqual([k for k in gone if k in self.remains()], [], which)
            self.assertEqual(p.returncode, 1, which)



class TheClusterCleanupIsNotCutShort(unittest.TestCase):
    """On a cluster, import --upgrade-agents and import --rules-on removed the copy of the Wazuh 5.0.1 indexer's admin
    certificate, key, CA and password (import/work/idx5) from an exit trap that did not ignore Ctrl-C and cleaned the
    workers first: a second Ctrl-C while the workers were cleaned ended the run with that copy left. Both commands now
    exit through cl_cleanup, which ignores the signals from its first line and wipes the copy before it cleans the
    workers; one Ctrl-C still says the run's stop line and removes the workers' copies of the tool."""

    def setUp(self):
        self.sh = helpers.Shell(os.path.join(SRC, "migrate.sh"), stop_marker="###### main\n")
        self.addCleanup(self.sh.close)
        lib = open(self.sh.lib).read()
        open(self.sh.lib, "w").write("set -- __step\n" + lib)
        t = self.sh.tmp
        self.ih = os.path.join(t, "wm", "import")
        self.idx5 = os.path.join(self.ih, "work", "idx5")
        for f in ("certs/admin.pem", "certs/admin-key.pem", "certs/root-ca.pem", "export/credentials.env"):
            os.makedirs(os.path.dirname(os.path.join(self.idx5, f)), exist_ok=True)
            open(os.path.join(self.idx5, f), "w").write("x")
        self.pushed = os.path.join(self.ih, "pushed.worker-1")
        open(self.pushed, "w").close()
        self.nodes = os.path.join(t, "nodes.json")
        open(self.nodes, "w").write("{}")

    def start(self, out):
        # the worker's clean stands in for the SSH call: a wait, as a slow worker does; the INT trap has the shape of
        # cmd_upgrade_agents' own
        code = textwrap.dedent('''
            set -Eeuo pipefail
            HERE=%(src)s; CLUSTER=1; IMPORT_HOME=%(ih)s; IDXETC=%(ih)s/work/idx5; RUNLOG=%(t)s/run.log; NODES_FILE=%(nodes)s
            nodes_of() { echo "worker-1 worker 10.0.0.2"; }
            remote() { sleep 3; }
            trap cl_cleanup EXIT
            trap 'trap - INT; echo "Stopped (Ctrl-C)."; exit 130' INT
            sleep 30
        ''') % {"src": SRC, "t": self.sh.tmp, "ih": self.ih, "nodes": self.nodes}
        return subprocess.Popen(["bash", "-c", "source %s\n%s" % (self.sh.lib, code)], stdout=out, stderr=subprocess.STDOUT,
                                start_new_session=True,
                                env=dict(os.environ, PATH=self.sh.bin + ":" + os.environ["PATH"], PYTHONDONTWRITEBYTECODE="1"))

    def ctrl_c(self, times):
        import signal
        out_path = os.path.join(self.sh.tmp, "out.txt")
        with open(out_path, "w") as out:
            p = self.start(out)
            time.sleep(1)
            for _ in range(times):
                os.killpg(p.pid, signal.SIGINT)        # Ctrl-C reaches every process of the run
                time.sleep(1)                          # the second one lands while the worker is cleaned
            p.wait(timeout=60)
        return p.returncode, open(out_path).read()

    def test_both_commands_exit_through_cl_cleanup(self):
        text = open(os.path.join(SRC, "migrate.sh")).read()
        for cmd in ("cmd_upgrade_agents", "cmd_rules_on"):
            start = text.index("\n%s() {" % cmd) + 1
            end = re.search(r"\n[A-Za-z_0-9]+\(\) \{", text[start:]).start() + start
            self.assertIn("trap cl_cleanup EXIT", text[start:end], cmd)
        self.assertNotIn("cl_clean_nodes 2>/dev/null || true; cl_wipe_creds", text)

    def test_a_second_ctrl_c_while_the_workers_are_cleaned(self):
        rc, out = self.ctrl_c(2)
        self.assertFalse(os.path.exists(self.idx5), out)
        self.assertEqual(rc, 130, out)

    def test_one_ctrl_c_says_the_stop_line_and_cleans_the_workers(self):
        rc, out = self.ctrl_c(1)
        self.assertIn("Stopped (Ctrl-C).", out)
        self.assertFalse(os.path.exists(self.idx5), out)
        self.assertFalse(os.path.exists(self.pushed), out)   # the worker's copy of the tool was removed
        self.assertEqual(rc, 130, out)


class EveryCleanupStepRunsAndFailuresAreSaid(TheCleanupIsNotCutShort):
    """A failed deletion was silent (the input copies, a worker's copy of the tool) and a secret the export's sweep found
    was not said; the import's temporary copies that can hold a secret (an agent.conf checked, a securityconfig) went to
    the system's temporary folder. Now every step runs, what is left is named after all of them, and those copies are
    in the import's private folder, overwritten and deleted at the finish."""

    def run_(self, which, extra):
        code = textwrap.dedent('''
            set -Eeuo pipefail
            STATE=%(t)s/state; RUNLOG=%(t)s/run.log; NX_QUIET=0; CLUSTER=0; IMPORT_HOME=%(ih)s; WAZUH_MIGRATE_HOME=%(home)s
            BUNDLE_DIR=%(ih)s/file; WORK_DIR=%(t)s/work; IDXETC=%(ih)s/work/idx5; WM_PROGRESS_S=1; MIG_SECRET_TMP=%(ih)s/work/private-tmp
            stop_line4() { echo "Wazuh 4.x is stopped"; }
            %(extra)s
            trap %(which)s EXIT
            exit 0
        ''') % {"t": self.sh.tmp, "ih": self.ih, "home": self.home, "which": which, "extra": extra}
        p = subprocess.run(["bash", "-c", "source %s\n%s" % (self.sh.lib, code)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           env=dict(os.environ, PATH=self.sh.bin + ":" + os.environ["PATH"], PYTHONDONTWRITEBYTECODE="1"), timeout=60)
        return p.returncode, p.stdout.decode(errors="replace")

    test_a_pipe_whose_reader_is_gone = test_a_second_ctrl_c_during_the_sweep = None

    def test_an_input_copy_left_is_named_after_every_step(self):
        d = os.path.dirname(self.left["inputs"])
        os.chmod(d, 0o500)                       # its file cannot be deleted
        self.addCleanup(os.chmod, d, 0o700)
        for which in ("export_cleanup", "import_cleanup"):
            rc, out = self.run_(which, 'sweep_bundle() { rm -rf "$BUNDLE_DIR"; }')
            self.assertEqual(rc, 1, (which, out))
            self.assertIn("Problem: could not delete: %s/inputs; delete it as root" % self.home, out)
            self.assertNotIn("bundle", self.remains(), which)        # the steps after it still ran

    def test_a_secret_the_export_sweep_found_is_said(self):
        rc, out = self.run_("export_cleanup", 'sweep_bundle() { rm -rf "$BUNDLE_DIR"; return 1; }')
        self.assertEqual(rc, 1, out)
        self.assertIn("Problem: a copy of a secret was found after the export", out)

    def test_the_private_copies_and_a_workers_tool_folder(self):
        priv = os.path.join(self.ih, "work", "private-tmp", "g5-conf-x", "agent.conf")
        os.makedirs(os.path.dirname(priv))
        open(priv, "w").write("<secret_key>x</secret_key>")
        open(os.path.join(self.ih, "pushed.worker-2"), "w").close()
        rc, out = self.run_("import_cleanup", 'sweep_bundle() { rm -rf "$BUNDLE_DIR"; }; cl_clean_nodes() { return 1; }')
        self.assertFalse(os.path.exists(os.path.dirname(os.path.dirname(priv))))
        self.assertEqual(rc, 1, out)
        self.assertIn("could not delete: the tool's folder on worker-2 (/root/wazuh-migrate/node)", out)

    def test_the_group_check_copy_is_in_the_private_folder(self):
        I = helpers.load(os.path.join(SRC, "identity_stage.py"), "b37_identity_tmp", extra_path=SRC)
        priv = os.path.join(self.ih, "work", "private-tmp")
        seen = os.path.join(self.sh.tmp, "seen")
        verify = os.path.join(self.sh.bin, "verify-agent-conf")
        open(verify, "w").write("#!/bin/sh\necho \"$2\" > %s\ncp \"$2\" %s.copy\n" % (seen, seen))
        os.chmod(verify, 0o755)
        m = {"agents": [{"id": 1, "name": "web-01", "key": "a" * 64, "groups": ["web"]}],
             "groups": [{"name": "web", "agent_conf": "<agent_config><wodle name=\"aws-s3\"><secret_key>x</secret_key></wodle></agent_config>"}]}
        args = types.SimpleNamespace(with_password=False, with_rbac=False)
        with unittest.mock.patch.object(I, "VERIFY_CONF", verify), unittest.mock.patch.object(I, "read_api_yaml_limit", lambda: (300, None)), \
                unittest.mock.patch.dict(os.environ, {"MIG_SECRET_TMP": priv}):
            I.preflight(self.sh.tmp, args, quiet=True, views=(m, {"001": ["web"]}, {"001": m["agents"][0]}))
        self.assertTrue(open(seen).read().startswith(priv + "/g5-conf-"), open(seen).read())
        self.assertIn("secret_key", open(seen + ".copy").read())
        self.assertEqual(os.listdir(priv), [])
        self.assertEqual(os.stat(priv).st_mode & 0o777, 0o700)
        src = open(os.path.join(SRC, "indexer_stage.py")).read()
        self.assertIn('env = dict(os.environ, TMPDIR=os.environ["MIG_SECRET_TMP"])', src)
        self.assertIn("shred -u {tmp}", src)
        self.assertIn('chmod 700 "$IMPORT_HOME/groups4"', open(os.path.join(SRC, "migrate.sh")).read())

class TheFileGoesToTheSudoUsersHome(_ScreensLab):
    """J1 (manual test): "i'm blocked here i dont know how to get the export" (the file in /root, readable by root only, and a
    guide step with `sudo install ... ~<your user>/`, `<machine>` and `<time>` to fill in). The export writes the file in
    the home of the user who ran sudo, owned by that user, mode 600, created on its own descriptor (never through a link
    that user planted); its last lines give the scp line with the real file and user, only NEW-HOST left, and the import
    command with the bare name. Without a sudo user it stays in /root; -o keeps working."""

    def setUp(self):
        super().setUp()
        import getpass
        self.user = getpass.getuser()
        self.homed = os.path.join(self.lab.v4root, "home", self.user)
        os.makedirs(self.homed, exist_ok=True)

    def run_export(self, *args, **extra):
        e = dict(WAZUH_EXPORT_DIR="", SUDO_USER=self.user)
        e.update(extra)
        rc, out = self.lab.export("--passphrase-file", self.pf, *args, **e, **SHORT)
        self.assertEqual(rc, 0, out)
        return re.search(r"The file: (\S+) \(", out).group(1), out

    def test_the_file_is_the_users_and_the_screen_gives_the_commands(self):
        f, out = self.run_export()
        self.assertEqual(os.path.dirname(f), self.homed)
        st = os.lstat(f)
        self.assertEqual((st.st_mode & 0o777, st.st_uid), (0o600, os.getuid()))
        # the same-host path too: the file goes to a safe machine until Wazuh 5.0.4 is installed on this one
        self.assertIn("Next: copy the file to your Wazuh 5.0.4 machine. On this machine, as %s (NEW-HOST: the address of your "
                      "Wazuh 5.0.4 machine, or of a safe machine if you install Wazuh 5.0.4 on this one):" % self.user, out)
        self.assertIn("\n  scp %s %s@NEW-HOST:\n" % (f, self.user), out)
        # RC 3: "in the folder you copied the file to" ran the tool where it was not: the tool's own folder
        self.assertRegex(out, r"Then, on Wazuh 5\.0\.\d+ \(the new machine, or this one once Wazuh 4\.x is removed and Wazuh 5\.0\.\d+ "
                              r"installed\), in the folder where you put wazuh-migrate\.sh \(for example /root; the import "
                              r"finds the file in your home\): sudo \S+ import %s\n" % re.escape(os.path.basename(f)))
        self.assertNotIn("in the folder you copied the file to", out)
        import cases
        g = " ".join(open(os.path.join(cases.DOCS, "guide", "migration", n)).read()
                     for n in ("export.md", "import.md", "all-in-one.md", "clusterized.md"))
        self.assertNotIn("in the folder you copied", " ".join(g.split()))
        self.assertIn("in the folder where you put `wazuh-migrate.sh`", " ".join(g.split()))
        for w in ("<your user>", "<machine>", "<time>", "/root/wazuh-export", "off this one", "To start it again meanwhile"):
            self.assertNotIn(w, out)

    def test_the_owner_is_set_on_the_open_file_never_through_its_name(self):
        src = open(os.path.join(SRC, "export_file.py")).read()
        seal = src[src.index("def seal("):src.index("def human(")]
        self.assertIn("os.fchown(fd, owner[0], owner[1])", seal)
        self.assertIn("os.O_EXCL | getattr(os, \"O_NOFOLLOW\", 0)", seal)
        self.assertNotRegex(seal, r"os\.chown\(|os\.chmod\(")
        m = open(os.path.join(SRC, "migrate.sh")).read()
        self.assertIn('--owner "$EXPORT_UID:$EXPORT_GID"', m)

    def test_no_sudo_user_root_or_a_linked_home_keeps_root(self):
        root = os.path.join(self.lab.v4root, "root")
        f, out = self.run_export(SUDO_USER="")
        self.assertEqual(os.path.dirname(f), root)
        self.assertIn("as root, since only root has access to the file", out)
        self.assertIn("\n  scp %s NEW-HOST:\n" % f, out)
        f, _ = self.run_export(SUDO_USER="root")
        self.assertEqual(os.path.dirname(f), root)
        f, _ = self.run_export(SUDO_USER="../%s" % self.user)
        self.assertEqual(os.path.dirname(f), root)
        shutil.rmtree(self.homed)
        os.symlink(os.path.join(self.lab.v4root, "var"), self.homed)        # a home that is a link: not followed
        f, _ = self.run_export()
        self.assertEqual(os.path.dirname(f), root)

    def test_o_still_writes_where_it_says(self):
        o = os.path.join(self.lab.v4root, "root", "mine.tar.gz.gpg")
        f, out = self.run_export("-o", o)
        self.assertEqual(f, o)
        self.assertIn("import mine.tar.gz.gpg", out)

    def test_a_link_at_the_files_name_is_refused(self):
        os.symlink("/nonexistent-target", os.path.join(self.homed, "planted"))
        rc, out = self.lab.export("--passphrase-file", self.pf, "-o", os.path.join(self.homed, "planted"), WAZUH_EXPORT_DIR="",
                                  SUDO_USER=self.user)
        self.assertEqual(rc, 2, out)
        self.assertIn("already exists: choose another name", out)


class ThePassphraseRulesAreSaidFirst(unittest.TestCase):
    """J1 (manual test): "when asking for a passphrase it should say the requirements so the user don't think twice". The
    question says its one rule, read from the check itself, before the first try."""

    def test_the_rule_is_the_checks(self):
        self.assertIn("at least %d characters" % EF.MIN_PASSPHRASE, EF.PASSPHRASE_RULES)
        src = open(os.path.join(SRC, "export_file.py")).read()
        ask = src[src.index("def ask_passphrase("):src.index("def ask_secret(")]
        self.assertLess(ask.index("t.write(PASSPHRASE_RULES"), ask.index("getpass.getpass("))


class TheSavedObjectsAreCountedTogether(_Lab):
    """RC 3 (Experience team): the export said "2 dashboard(s), visualization(s) and saved search(es)", a count of the three
    types together that read as two of each. Both ends say one count of saved objects and name the three types."""

    def test_the_export_and_the_import(self):
        f, out = self.export()
        self.assertIn("2 saved object(s) (dashboards, visualizations and saved searches)", out)
        rc, out2 = self.import_(f)
        self.assertRegex(out2, r"\d+ saved object\(s\) \(dashboards, visualizations and saved searches\)")
        for t in (out, out2):
            self.assertNotIn("dashboard(s), visualization(s)", t)


class CtrlCDuringAnExport(_Lab):
    """RC 3 test (slot 10): Ctrl-C during an export printed a Python trace, "Stopped (exit 130) without a reason", the
    stop line twice and "Run the same command again: what is done is not done again", while a new export starts over in
    a new folder. One line says it was stopped, whether Wazuh 4.x is stopped and how to start it; one says what running
    the same command does."""

    def test_ctrl_c_during_the_copy(self):
        rc, ex = self.lab.tty(self.lab.v4root, ["export", "--passphrase-file", self.pf], [(r"  Dashboards    done", "\x03")],
                              FAKE_DUMP_SLEEP="40")
        self.assertEqual(rc, 130, ex)
        for w in ("Traceback", "KeyboardInterrupt", "without a reason", "what is done is not done again"):
            self.assertNotIn(w, ex)
        self.assertEqual(ex.split("Stopping (Ctrl-C)")[-1].count("Wazuh 4.x is stopped"), 1, ex)     # the stop said once
        self.assertIn("Stopped (Ctrl-C): no file was written. Wazuh 4.x is stopped: to start it again meanwhile, sudo systemctl "
                      "enable --now wazuh-manager filebeat.", ex)
        self.assertRegex(ex, r"Run the same command again: it makes a new export from the start \(the folder of the stopped "
                             r"export, \S+/export-\d{8}-\d{6}, can be removed\)\.")

    def test_ctrl_c_at_the_passphrase(self):
        rc, ex = self.lab.tty(self.lab.v4root, ["export"], [(r"Passphrase for the export file: ", "\x03")])
        self.assertEqual(rc, 130, ex)
        self.assertIn("Stopped (Ctrl-C) before anything was copied: nothing was changed, and Wazuh 4.x still runs.", ex)
        self.assertFalse(os.path.exists(os.path.join(self.lab.v4root, "fake", "stopped")) and
                         "wazuh-manager" in open(os.path.join(self.lab.v4root, "fake", "stopped")).read().split())

    def test_the_rerun_line_of_a_failed_export(self):
        rc, ex = self.lab.export("--passphrase-file", self.pf, FAKE_DUMP_FAIL="1")
        self.assertNotEqual(rc, 0, ex)
        self.assertNotIn("what is done is not done again", ex)
        self.assertNotIn("it goes on from the part that failed", ex)
        self.assertIn("Run the same command again: it makes a new export from the start", ex)
