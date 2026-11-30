"""B1 (2026-11-27): the tool as two modes, export on the 4.x all-in-one and import on the 5.x all-in-one.

Fake-host cases (tests/fakehost.py: migrate.sh, the encrypted file, the identity tool's export, the settings stage, the
questions and the secret sweep are real; the programs that talk to a server stand in) for every part in both modes,
--only, a second import of a newer export, --upgrade-agents, and the refusals. In-process cases for the encrypted file
(export_file.py with the host's gpg) and for the loaders' --add mode against an in-memory indexer (history_load.py,
load_unchanged.py: the real code, no stand-in), and identity_stage.py --keep-others.

B1_TRANSCRIPT_DIR=<dir>: the pseudo-terminal walk writes TRANSCRIPT-export.txt and TRANSCRIPT-import.txt there.
"""
import contextlib
import copy
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import types
import unittest
from unittest import mock

import helpers
import fakehost

SRC = helpers.SRC
EF = helpers.load(os.path.join(SRC, "export_file.py"), "b1_export_file", extra_path=SRC)
PASS = fakehost.PASS


def tree_digest(root):
    """sha256 of every file under root (names and contents): what "nothing on 4.x changed" is checked with."""
    h = hashlib.sha256()
    for r, ds, fs in sorted(os.walk(root)):
        ds.sort()
        for f in sorted(fs):
            p = os.path.join(r, f)
            h.update(p.encode())
            h.update(open(p, "rb").read())
    return h.hexdigest()


def answer_all(lab, review=True, settings="omit"):
    """What a person writes in the decisions file without a terminal: every settings question answered, the review accepted."""
    dec = os.path.join(lab.home(lab.v5root), "import", "decisions.json")
    d = json.load(open(dec))
    for sec in ("settings",):
        for e in (d.get(sec) or {}).values():
            if isinstance(e, dict) and e.get("action") is None:
                e["action"] = settings
    for g in ("groups-pre-upgrade",):
        for ent in (d.get(g) or {}).values():
            for e in (ent or {}).values():
                if isinstance(e, dict) and e.get("action") is None:
                    e["action"] = "omit"
    if review and isinstance(d.get("ruleset"), dict):
        d["ruleset"]["review"] = "accepted"
    json.dump(d, open(dec, "w"))
    return d


class _Lab(unittest.TestCase):
    def setUp(self):
        if not os.path.isfile(fakehost.IDENTITY):
            self.skipTest("needs the identity tool wazuh-migrate-identity.py: set MIG_TEST_IDENTITY_TOOL")
        self.lab = fakehost.Lab()
        self.addCleanup(self.lab.close)
        self.pf = self.lab.passfile()

    def export(self, *args, **env):
        rc, out = self.lab.export("--passphrase-file", self.pf, *args, **env)
        self.assertEqual(rc, 0, out)
        return self.lab.export_file(out), out

    def import_ok(self, f, *args, **env):
        """An import without a terminal: the first run stops on the questions (exit 3), they are answered in the file,
        the second run finishes."""
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, *args, **env)
        if rc == 3:
            answer_all(self.lab)
            rc, out = self.lab.import_(f, "--passphrase-file", self.pf, *args, **env)
        self.assertEqual(rc, 0, out)
        return out

    def v5(self):
        return self.lab.world_()["v5"]


# ================================================================================================ the encrypted file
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
                for name, data in members:
                    ti = tarfile.TarInfo(name)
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
        # B2: format 2 (a cluster's file) is read too; a format-1-only reader refuses it (test_b2_cluster FileFormat)
        self.assertIn("this file has export format 3, which this version of the tool does not read (it reads format 1, 2)", o)
        self.assertEqual(os.listdir(into), [])

    def test_an_export_of_another_4x_series_is_refused(self):
        for v in ("4.13.2", "4.15.0", "5.0.0"):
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
        gpg = [c for c in seen if c[0][0] == "gpg"]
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


# ================================================================================================ export
class Export(_Lab):
    def test_every_part_is_exported_and_nothing_on_4x_changes_but_its_stop(self):
        # B10 (J-B): the export stops the 4.x manager and Filebeat before it copies and leaves them stopped; nothing else
        # on 4.x changes (its files, no restart, nothing disabled)
        before = tree_digest(os.path.join(self.lab.v4root, "var", "ossec"))
        os.makedirs(os.path.join(self.lab.v4root, "var/ossec/var/run"), exist_ok=True)
        open(os.path.join(self.lab.v4root, "var/ossec/var/run/wazuh-db-1234.pid"), "w").write("1234\n")   # 4.x runs
        before = tree_digest(os.path.join(self.lab.v4root, "var", "ossec"))
        f, out = self.export()
        self.assertEqual(tree_digest(os.path.join(self.lab.v4root, "var", "ossec")), before)
        calls = open(os.path.join(self.lab.v4root, "fake", "calls.log")).read()
        self.assertNotRegex(calls, r"systemctl (restart|disable|start)")
        self.assertEqual(re.findall(r"systemctl stop (\S+)", calls), ["wazuh-manager", "filebeat"])
        self.assertEqual(sorted(open(os.path.join(self.lab.v4root, "fake", "stopped")).read().split()), ["filebeat", "wazuh-manager"])
        self.assertEqual(os.stat(f).st_mode & 0o777, 0o600)
        self.assertTrue(f.startswith(os.path.join(self.lab.v4root, "root") + os.sep))
        for part in ("Agents: 3 agents, 2 groups", "Users: Server API users and roles; indexer users, roles and mappings",
                     "Settings: the manager configuration", "Your rules: 3 file(s)", "Dashboards: 2 dashboard(s)",
                     "Old alerts: 5 alert(s) in 2 daily index(es)", "Archives: 4 archived event(s) in 1 daily index(es)"):
            self.assertIn(part, out)
        self.assertIn("Copy it to the machine where Wazuh 5.x runs, or to a safe place, before you remove Wazuh 4.x", out)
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
        runs = [x for x in os.listdir(home) if x.startswith("export-2")]      # B10: the facts kept for a second export sit beside it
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
        for v in ("4.13.2-1", "4.15.0-1", "5.0.0-1", "4.14.12-1"):   # B3: 4.14.0 to 4.14.11 supported (V1-matrix)
            json.dump({"wazuh-manager": v, "wazuh-indexer": v, "wazuh-dashboard": v}, open(os.path.join(self.lab.v4root, "fake", "packages.json"), "w"))
            rc, out = self.lab.export("--passphrase-file", self.pf)
            self.assertEqual(rc, 2, out)
            self.assertIn("Not started: this machine runs Wazuh %s, which this tool does not support. Supported: Wazuh 4.14.0 to 4.14.11. %s"
                          % (v.split("-")[0], "Upgrade Wazuh to 4.14.11 first, then export." if v < "4.14" else "Use a newer version of this tool."), out)
            self.assertEqual([x for x in os.listdir(os.path.join(self.lab.v4root, "root")) if x.endswith(".gpg")], [])

    def test_a_cluster_worker_is_refused_and_the_master_named(self):
        """B2: a cluster is exported from its master (test_b2_cluster.py); a worker refuses in one line."""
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
        self.assertIn("no passphrase was given: nothing was written", out)

    def test_the_install_files_are_asked_for_when_not_found(self):
        os.rename(os.path.join(self.lab.v4root, "root", "wazuh-install-files.tar"), os.path.join(self.lab.tmp, "elsewhere.tar"))
        rc, out = self.lab.export("--passphrase-file", self.pf, V4_INSTALL_FILES_TAR="")
        self.assertEqual(rc, 3, out)
        self.assertIn("QUESTION: Where is wazuh-install-files.tar, the file the 4.x installation assistant wrote", out)
        dec = os.path.join(self.lab.home(self.lab.v4root), "export-decisions.json")
        d = json.load(open(dec))
        d["inputs"][0]["path"] = os.path.join(self.lab.tmp, "elsewhere.tar")
        json.dump(d, open(dec, "w"))
        rc, out = self.lab.export("--passphrase-file", self.pf, V4_INSTALL_FILES_TAR="")
        self.assertEqual(rc, 0, out)
        self.assertIn("Export finished.", out)


# ================================================================================================ import
class Import(_Lab):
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
        for line in ("Agents: 3 agents with their IDs and keys, 2 groups", "Old alerts: 5 alert(s), kept 90 days",
                     "Archives: 4 archived event(s), kept 30 days", "Where to look in the Wazuh 5.x dashboard:",
                     "Old alerts: Discover, index pattern wazuh-findings-v5*-legacy-4x", "Import finished.",
                     "upgrade them to Wazuh 5.x: sudo"):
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
        self.assertIn("Not started: this machine runs Wazuh 4.14.11-1: import runs on Wazuh 5.x", out)
        json.dump({}, open(os.path.join(self.lab.v5root, "fake", "packages.json"), "w"))
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 2)
        self.assertIn("Wazuh 5.x is not installed on this machine: install it first (the tool installs nothing)", out)

    def test_a_wrong_passphrase_or_a_changed_file_is_refused_and_nothing_is_loaded(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.lab.passfile("another passphrase entirely"))
        self.assertEqual(rc, 2)
        self.assertIn("The file was not imported: the passphrase is not the one this file was exported with", out)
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
        """E14 gap 4: the dashboards no longer wait for the old alerts (a failed alerts part lost them)."""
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


class SecondImport(_Lab):
    """Export again just before switching 4.x off: the import of that file adds what is new and duplicates nothing."""

    def test_a_newer_export_adds_the_new_alerts_and_agents_and_duplicates_nothing(self):
        f1, _ = self.export()
        self.import_ok(f1)

        def more(w):
            w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"] += ["b3", "b4"]
            w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.27"] = ["c1"]
            w["v4"]["indices"]["wazuh-archives-4.x-2026.11.26"] += ["x5"]
            w["v5"]["agents"]["010"] = ["enrolled-on-5", "e" * 64, "5.0.0"]      # enrolled on 5.x since the first import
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
        self.lab.set_world(lambda w: w["v5"]["agents"].__setitem__("002", ["impostor", "f" * 64, "5.0.0"]))
        f2, _ = self.export()
        rc, out = self.lab.import_(f2, "--passphrase-file", self.pf)
        self.assertNotEqual(rc, 0)
        self.assertIn("name or key differs for ['002']", out)


class UpgradeAgents(_Lab):
    def test_connected_agents_are_upgraded_and_each_one_is_reported(self):
        f, _ = self.export()
        self.import_ok(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001"]))
        rc, out = self.lab.import_("--upgrade-agents")
        self.assertEqual(rc, 0, out)
        self.assertIn("001 (web-01): upgraded", out)
        self.assertIn("002 (db-01): not connected, still on 4.x", out)
        self.assertIn("run '", out)
        self.assertEqual(self.v5()["agents"]["001"][2], "5.0.0")
        self.assertEqual(self.v5()["agents"]["002"][2], "4.14.11")
        self.assertEqual(self.v5()["group_passes"], ["pre-upgrade", "post-upgrade"])
        # later, the others connected: a second run upgrades them, the first is not asked again
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002", "003"]))
        rc, out = self.lab.import_("--upgrade-agents")
        self.assertEqual(rc, 0, out)
        self.assertEqual({i: a[2] for i, a in self.v5()["agents"].items()}, {"001": "5.0.0", "002": "5.0.0", "003": "5.0.0"})
        self.assertIn("wave 1 (canary): 002, 003", open(sorted(
            os.path.join(r, x) for r, _, fs in os.walk(os.path.join(self.lab.home(self.lab.v5root), "import", "logs")) for x in fs if x.startswith("run-"))[-1]).read())

    def test_before_any_import_it_is_refused(self):
        rc, out = self.lab.import_("--upgrade-agents")
        self.assertEqual(rc, 2)
        self.assertIn("no import of agents was done on this machine", out)


# ================================================================================================ as a person sees it
class Walk(_Lab):
    """Export and import in a pseudo-terminal, as a person runs them. B10 (the user test of 2026-11-30, J-A and J-C): the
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
        self.assertEqual(lines[2:9], ["  Agents        done (3)", "  Users         done", "  Settings      done",
                                      "  Your rules    done (2, switched on)", "  Dashboards    done (2)", "  Old alerts    done (5)",
                                      "  Archives      done (4)"])
        self.assertEqual(lines[9:11], ["Import finished.", "To do later:"])
        # B11 (E23 F2): every setting to set up again, in one line
        self.assertRegex(lines[11], r"^  1\. Email alerts, the integration \(custom-acme-webhook\), syslog output and active response "
                                    r"were not migrated: set them up again in Wazuh 5\.x if you need them\.$")
        self.assertRegex(lines[-2], r"^  \d\. Point your agents to this machine( \(\S+\))?, then run: sudo \S+ import --upgrade-agents$")
        self.assertRegex(lines[-1], r"^Details: \S+/root/wazuh-migrate/import/report\.md$")
        self.assertLessEqual(len(lines), 16)
        ex_lines = [l for l in ex.splitlines() if l.strip()]
        self.assertRegex(ex_lines[0], r"^Exporting Wazuh 4\.14\.11 from \S+ \(Wazuh 4\.x is stopped before the copy\)$")
        self.assertIn("  Archives      done (4)", ex_lines)
        self.assertIn("Wazuh 4.x is stopped, so nothing arrives after the copy. To start it again meanwhile, sudo systemctl start "
                      "wazuh-manager filebeat (then export again just before you switch).", ex_lines)
        self.assertRegex(ex_lines[-1], r"^Details: \S+/root/wazuh-migrate/export-\d{8}-\d{6}/report\.md$")
        self.assertLessEqual(len(ex_lines), 16)
        # B3: a second export and import of the same 4.x (new alerts, a rule's text changed), as the person runs them;
        # B10 (J-B): the first export left Wazuh 4.x stopped, and the second one works on it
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
        d = os.environ.get("B1_TRANSCRIPT_DIR")
        if d:
            for name, text in (("TRANSCRIPT-export.txt", ex), ("TRANSCRIPT-import.txt", im)):
                open(os.path.join(d, name), "w").write(text.replace(self.lab.tmp + "/v4", "").replace(self.lab.tmp + "/v5", "")
                                                       .replace(os.path.join(SRC, "migrate.sh"), "./wazuh-migrate.sh")
                                                       .replace("msizojmgn", "wazuh-aio"))


# ================================================================================================ the loaders' --add
class MemIndexer:
    """The indexer as history_load.py and load_unchanged.py see it, in memory: indices with documents by id (create answers
    409 for an id that is there), mappings' _meta, templates, aliases, ISM policies; counts and terms aggregations on
    legacy.index; the queries the proof sends."""

    def __init__(self):
        self.idx, self.template, self.aliases, self.policies, self.attached, self.lock = {}, {}, set(), {}, {}, threading.Lock()
        # E17, as the real ISM: a policy attached a moment ago shows in explain only after a delay (here: the next
        # SHOW_AFTER reads of that index), and an add on an index that has a policy is refused
        self.hidden, self.SHOW_AFTER = {}, 2
        self.pol_seq, self.att_seq = {}, {}      # each policy's seq_no (raised by every PUT); the version each index follows
        # E18-aio-same, as the real ISM: an index a policy was attached to is not started until ISM's next check (about
        # every 5 minutes; here: ism_run()); until then explain shows its policy but no version, and at that check it
        # starts on the policy as it was when attached. change_policy is not applied at once either: ISM applies it at
        # its next check, with the policy as it is then (also on an index not started yet)
        self.started, self.change, self.att_pol = {}, {}, {}

    def ism_run(self):
        """ISM's periodic check of every managed index: an index not started yet starts, on the policy it was attached
        with, or on the policy as it is now when a change_policy waits; a change_policy waiting on a started index is
        applied with the policy as it is now."""
        with self.lock:
            for n in list(self.attached):
                if n in self.change:
                    pid = self.change.pop(n)
                    self.attached[n], self.att_seq[n] = pid, self.pol_seq.get(pid)
                    self.att_pol[n] = copy.deepcopy(self.policies.get(pid))
                self.started[n] = True
                self.hidden.pop(n, None)

    def runs_age(self, n):
        """The delete age of the policy index n runs (or starts on), as ISM holds it."""
        for st in (self.att_pol.get(n) or {}).get("states") or []:
            for t in st.get("transitions") or []:
                v = (t.get("conditions") or {}).get("min_index_age")
                if v:
                    return v
        return None

    @staticmethod
    def _get(d, dotted):
        for k in dotted.split("."):
            if not isinstance(d, dict) or k not in d:
                return None
            d = d[k]
        return d

    def _match(self, doc, q):
        if not q or "match_all" in q:
            return True
        if "terms" in q:
            (f, vals), = q["terms"].items()
            return self._get(doc, f) in vals
        if "term" in q:
            (f, v), = q["term"].items()
            x = self._get(doc, f)
            return v in x if isinstance(x, list) else x == v
        if "exists" in q:
            return self._get(doc, q["exists"]["field"]) is not None
        if "bool" in q:
            return all(self._match(doc, x) for x in q["bool"].get("filter", []))
        raise AssertionError("query not known to the fake: %s" % q)

    def names(self, pat):
        import fnmatch
        out = []
        for p in pat.split(","):
            out += [n for n in self.idx if fnmatch.fnmatchcase(n, p)]
        return sorted(set(out))

    def __call__(self, method, path, body=None, timeout=600):
        with self.lock:
            return self.handle(method, path, body)

    def handle(self, method, path, body):
        import urllib.parse
        p, _, qs = path.partition("?")
        if isinstance(body, bytes) and not p.endswith("/_bulk"):
            body = json.loads(body)
        if p == "/_cluster/health":
            return 200, {"status": "green", "number_of_data_nodes": 1, "active_shards": 10, "unassigned_shards": 0, "initializing_shards": 0}
        if p == "/_cluster/settings":
            return 200, {"defaults": {"cluster.max_shards_per_node": "1000"}}
        if p == "/_nodes/stats/fs":
            return 200, {"nodes": {"n1": {"fs": {"total": {"available_in_bytes": 10 ** 12}}}}}
        if p.startswith("/_nodes/stats/breaker"):
            return 200, {"nodes": {"n1": {"name": "n1", "breakers": {"parent": {"limit_size_in_bytes": 1000, "estimated_size_in_bytes": 10}}}}}
        if p.startswith("/_cat/indices/"):
            return 200, [{"index": n, "docs.count": str(len(self.idx[n]["docs"])), "status": "open"} for n in self.names(urllib.parse.unquote(p[14:]))]
        if p.startswith("/_data_stream/"):
            return 404, {}
        if p.startswith("/_alias/"):
            return 200, {}
        if method == "HEAD":
            n = urllib.parse.unquote(p[1:])
            return (200 if n in self.idx or n in self.aliases else 404), {}
        if p.startswith("/_index_template/"):
            self.template = body
            return 200, {"acknowledged": True}
        if p.startswith("/_ingest/pipeline/"):
            return 200, {"acknowledged": True}
        if p.startswith("/_plugins/_ism/policies/"):
            name = p.split("/")[4]
            if method == "GET":     # E20: as the real ISM, with the fields it adds (an action's retry, its own ids and times)
                if name not in self.policies:
                    return 404, {}
                pol = copy.deepcopy(self.policies[name])
                pol.update({"policy_id": name, "schema_version": 21, "last_updated_time": 1764300000000, "error_notification": None,
                            "ism_template": None})
                for st in pol.get("states") or []:
                    for act in st.get("actions") or []:
                        act.setdefault("retry", {"count": 3, "backoff": "exponential", "delay": "1m"})
                return 200, {"_id": name, "_version": self.pol_seq.get(name, 1), "_seq_no": self.pol_seq.get(name, 1), "_primary_term": 1, "policy": pol}
            self.policies[name] = body["policy"]
            self.pol_seq[name] = self.pol_seq.get(name, 0) + 1
            return 200, {"_id": name, "_seq_no": self.pol_seq[name], "_primary_term": 1}
        if p.startswith("/_plugins/_ism/explain/"):
            r = {}
            for n in self.names(urllib.parse.unquote(p[23:])):
                if self.hidden.get(n, 0) > 0:
                    self.hidden[n] -= 1
                    r[n] = {"index.plugins.index_state_management.policy_id": None}
                elif n not in self.attached:
                    r[n] = {"index.plugins.index_state_management.policy_id": None}
                else:
                    pid = self.attached[n]
                    r[n] = {"index.plugins.index_state_management.policy_id": pid, "policy_id": pid, "enabled": True}
                    if self.started.get(n):       # the version it runs, its state, and with show_policy the policy itself
                        r[n].update({"policy_seq_no": self.att_seq.get(n), "state": {"name": "keep"}})
                        if "show_policy=true" in qs:
                            r[n]["policy"] = copy.deepcopy(self.att_pol.get(n))
            return 200, r
        if p.startswith("/_plugins/_ism/add/"):
            ok, failed = 0, []
            for n in self.names(urllib.parse.unquote(p[19:])):
                if n in self.attached:
                    failed.append({"index_name": n, "index_uuid": "u-" + n, "reason": "This index already has a policy, use the update policy API to update index policies"})
                    continue
                self.attached[n] = body["policy_id"]
                self.att_seq[n] = self.pol_seq.get(body["policy_id"])
                self.att_pol[n] = copy.deepcopy(self.policies.get(body["policy_id"]))
                self.started[n] = False
                self.change.pop(n, None)
                self.hidden[n] = self.SHOW_AFTER
                ok += 1
            return 200, {"updated_indices": ok, "failures": bool(failed), "failed_indices": failed}
        if p.startswith("/_plugins/_ism/change_policy/"):
            ok, failed = 0, []
            for n in self.names(urllib.parse.unquote(p[29:])):
                if n not in self.attached:
                    failed.append({"index_name": n, "reason": "This index is not being managed"})
                    continue
                self.change[n] = body["policy_id"]
                ok += 1
            return 200, {"updated_indices": ok, "failures": bool(failed), "failed_indices": failed}
        if p.startswith("/_plugins/_ism/remove/"):
            for n in self.names(urllib.parse.unquote(p[22:])):
                for d in (self.attached, self.hidden, self.att_seq, self.att_pol, self.started, self.change):
                    d.pop(n, None)
            return 200, {}
        if p == "/_aliases":
            for a in body["actions"]:
                (verb, x), = a.items()
                (self.aliases.add if verb == "add" else self.aliases.discard)(x["alias"])
            return 200, {"acknowledged": True}
        if p == "/":
            return 200, {"version": {"distribution": "opensearch", "number": "2.19.0"}}
        parts = p.strip("/").split("/")
        name = urllib.parse.unquote(parts[0])
        op = parts[1] if len(parts) > 1 else ""
        if op == "_bulk":
            lines = body.split(b"\n")
            items, errors = [], False
            for a, d in zip(lines[0::2], lines[1::2]):
                act = json.loads(a)["create"]
                t = act.get("_index", name)
                ix = self.idx.setdefault(t, {"docs": {}, "meta": dict(self._get(self.template, "template.mappings._meta") or {}), "settings": {}})
                if act["_id"] in ix["docs"]:
                    items.append({"create": {"status": 409, "_id": act["_id"], "_index": t}})
                    errors = True
                else:
                    ix["docs"][act["_id"]] = json.loads(d)
                    items.append({"create": {"status": 201, "_id": act["_id"], "_index": t}})
            return 200, {"errors": errors, "items": items}
        if op == "_refresh":
            return 200, {}
        if op == "_count":
            q = (body or {}).get("query")
            return 200, {"count": sum(1 for n in self.names(name) for d in self.idx[n]["docs"].values() if self._match(d, q))}
        if op == "_search":
            q = (body or {}).get("query")
            agg = {}
            for n in self.names(name):
                for d in self.idx[n]["docs"].values():
                    if self._match(d, q):
                        k = self._get(d, "legacy.index")
                        agg[k] = agg.get(k, 0) + 1
            return 200, {"aggregations": {"i": {"buckets": [{"key": k, "doc_count": v} for k, v in sorted(agg.items())]}}}
        if op == "_mapping":
            return 200, {n: {"mappings": {"_meta": self.idx[n]["meta"]}} for n in self.names(name)}
        if op == "_settings" and method == "GET":
            return 200, {n: {"settings": {"index.blocks.write": "true" if self.idx[n]["settings"].get("index.blocks.write") else "false"}} for n in self.names(name)}
        if op == "_settings":
            for n in self.names(name):
                self.idx[n]["settings"].update(body.get("index", body) if isinstance(body, dict) else {})
            return 200, {}
        if method == "PUT" and not op:
            if name in self.idx:
                return 400, {"error": "resource_already_exists_exception"}
            meta = (body or {}).get("mappings", {}).get("_meta") or dict(self._get(self.template, "template.mappings._meta") or {})
            self.idx[name] = {"docs": {}, "meta": meta, "settings": {}}
            return 200, {"acknowledged": True}
        if op == "_forcemerge":
            return 200, {}
        if method == "DELETE" and not op:
            for n in self.names(name):
                del self.idx[n]
            return 200, {"acknowledged": True}
        raise AssertionError("request not known to the fake: %s %s" % (method, path))


def history_bundle(t, docs, bundle_id):
    """A dump.py bundle: {4.x daily index: [ids]} with real alert documents."""
    doc = {"timestamp": "2026-11-02T03:04:05.000+0000", "rule": {"id": "5501", "level": 3, "description": "x", "groups": ["pam"]},
           "agent": {"id": "001", "name": "a"}, "manager": {"name": "m"}, "full_log": "hello", "location": "/var/log/auth.log"}
    man = {"bundle_id": bundle_id, "indices": {}}
    for n, ids in docs.items():
        os.makedirs(os.path.join(t, "data", n), exist_ok=True)
        os.makedirs(os.path.join(t, "indices"), exist_ok=True)
        f = "data/%s/r001-0.ndjson.gz" % n
        with gzip.open(os.path.join(t, f), "wb") as g:
            for i in ids:
                g.write(json.dumps({"_id": i}, separators=(",", ":")).encode() + b"\n" + json.dumps(dict(doc, id=i)).encode() + b"\n")
        raw = open(os.path.join(t, f), "rb").read()
        man["indices"][n] = {"docs_expected": len(ids), "complete": True,
                             "files": [{"index": n, "file": f, "docs": len(ids), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}]}
        json.dump({"settings": {"index": {"number_of_shards": "1", "number_of_replicas": "0"}}, "mappings": {"properties": {"rule": {"properties": {"id": {"type": "keyword"}}}}},
                   "shards": 1}, open(os.path.join(t, "indices", n + ".json"), "w"))
    json.dump(man, open(os.path.join(t, "manifest.json"), "w"))
    return t


class HistoryLoadAdd(unittest.TestCase):
    """history_load.py --add, the real loader against the in-memory indexer: a second, newer bundle of the same 4.x adds
    the new alerts, sends again only the 4.x indices not loaded whole, and never duplicates."""
    HL = helpers.load(os.path.join(SRC, "history_load.py"), "b1_history_load", extra_path=SRC)

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="b1-hl-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.mem = MemIndexer()

    def run_hl(self, cmd, bundle, state, add=True):
        HL = self.HL
        argv = ["history_load.py", cmd, "--bundle", bundle, "--state-dir", state, "--cluster-name", "wazuh", "--agent-ids", "not-carried",
                "--retention", "3650d", "--workers", "1", "--breaker-max", "0"] + (["--add"] if add else [])
        tmpl = ({"index_patterns": [HL.MAIN_PREFIX + "*"], "template": {"mappings": {"_meta": dict(HL.MARK)}}}, 1, {})
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(HL, "Api", lambda a: self.mem), \
                mock.patch.object(HL, "build_template", lambda api, b, p, ids, reg=None: (dict(tmpl[0], template={"mappings": {"_meta": dict(HL.MARK, wazuh_migration_bundle=b.man["bundle_id"])}}), 1, {})), \
                mock.patch.object(HL, "url_is_local", lambda u: False), mock.patch.object(HL, "ISM_POLL_S", 0.01, create=True), \
                contextlib.redirect_stdout(buf):
            try:
                HL.main()
                rc = 0
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else 1
        return rc, buf.getvalue()

    def total(self):
        return sum(len(i["docs"]) for n, i in self.mem.idx.items() if n.startswith(self.HL.MAIN_PREFIX))

    def test_a_newer_bundle_adds_only_what_is_new(self):
        b1 = history_bundle(os.path.join(self.t, "b1"), {"wazuh-alerts-4.x-2026.10.01": ["a1", "a2"], "wazuh-alerts-4.x-2026.11.02": ["b1"]}, "bundle-1")
        rc, out = self.run_hl("apply", b1, os.path.join(self.t, "s1"))
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.run_hl("prove", b1, os.path.join(self.t, "s1"))[0], 0)
        self.assertEqual(self.total(), 3)
        b2 = history_bundle(os.path.join(self.t, "b2"), {"wazuh-alerts-4.x-2026.10.01": ["a1", "a2"], "wazuh-alerts-4.x-2026.11.02": ["b1", "b2", "b3"],
                                                         "wazuh-alerts-4.x-2026.11.03": ["c1"]}, "bundle-2")
        sent = []
        real = self.mem.handle

        def count_sent(method, path, body):
            if path.split("?")[0].endswith("/_bulk"):
                sent.extend(json.loads(l)["create"]["_id"] for l in body.split(b"\n")[0::2] if l.strip())
            return real(method, path, body)
        self.mem.handle = count_sent
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"))
        self.assertEqual(rc, 0, out)
        self.assertIn("add: 1 of 3 4.x daily index(es) of this file are already loaded whole by an earlier import: not sent again", out)
        self.assertNotIn("wazuh-alerts-4.x-2026.10.01:a1", sent)          # the whole October index was not sent again
        self.assertEqual(self.total(), 6)
        ids = [i for n, x in self.mem.idx.items() for i in x["docs"]]
        self.assertEqual(len(ids), len(set(ids)))
        rc, out = self.run_hl("prove", b2, os.path.join(self.t, "s2"))
        self.assertEqual(rc, 0, out)
        self.assertIn("PROOF: OK", out)

    def test_without_add_an_earlier_imports_index_is_refused(self):
        b1 = history_bundle(os.path.join(self.t, "b1"), {"wazuh-alerts-4.x-2026.10.01": ["a1"]}, "bundle-1")
        self.assertEqual(self.run_hl("apply", b1, os.path.join(self.t, "s1"))[0], 0)
        b2 = history_bundle(os.path.join(self.t, "b2"), {"wazuh-alerts-4.x-2026.10.01": ["a1", "a2"]}, "bundle-2")
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), add=False)
        self.assertEqual(rc, 2)
        self.assertIn("REFUSE index wazuh-legacy-4x-alerts-2026.10 exists and was not created from this bundle", out)

    def test_add_still_refuses_an_index_this_tool_did_not_make(self):
        self.mem.idx["wazuh-legacy-4x-alerts-2026.10"] = {"docs": {}, "meta": {"managed_by": "someone-else"}, "settings": {}}
        b1 = history_bundle(os.path.join(self.t, "b1"), {"wazuh-alerts-4.x-2026.10.01": ["a1"]}, "bundle-1")
        rc, out = self.run_hl("apply", b1, os.path.join(self.t, "s1"))
        self.assertEqual(rc, 2)
        self.assertIn("exists and was not created from this bundle", out)


class ArchivesLoad(unittest.TestCase):
    """load_unchanged.py, the real loader, for the archives: monthly indices of their own, the retention policy, and a
    second, newer bundle with --add that duplicates nothing."""
    LU = helpers.load(os.path.join(SRC, "load_unchanged.py"), "b1_load_unchanged", extra_path=SRC)

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="b1-lu-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.mem = MemIndexer()
        mem = self.mem

        class Client:
            def __init__(self, **k):
                pass

            def request(self, method, path, body=None, ok=(200,), retries=10, raw_body=None, ctype="application/json"):
                s, o = mem(method, path, raw_body if raw_body is not None else body)
                if s not in ok:
                    raise RuntimeError("%s %s -> HTTP %s: %s" % (method, path, s, o))
                return s, o
        self.Client = Client

    def run_lu(self, bundle, state, *extra):
        argv = ["load_unchanged.py", "--bundle", bundle, "--url", "https://x:9200", "--user", "admin", "--password-env", "B1_PW",
                "--state-dir", state, "--rollup", "month", "--rename", "wazuh-archives-4.x-=wazuh-legacy-4x-archives-",
                "--retention", "30d", "--retention-policy", "wazuh-legacy-4x-archives-retention"] + list(extra)
        err = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.dict(os.environ, {"B1_PW": "x"}), mock.patch.object(self.LU, "Client", self.Client), \
                mock.patch.object(self.LU, "ISM_POLL_S", 0.01, create=True), contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            try:
                self.LU.main()
                rc = 0
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else 1
        return rc, err.getvalue()

    def test_archives_go_to_their_own_monthly_indices_with_the_retention_and_a_second_bundle_adds(self):
        b1 = history_bundle(os.path.join(self.t, "b1"), {"wazuh-archives-4.x-2026.11.01": ["x1", "x2"], "wazuh-archives-4.x-2026.11.02": ["x3"]}, "arch-1")
        rc, err = self.run_lu(b1, os.path.join(self.t, "s1"), "--add")
        self.assertEqual(rc, 0, err)
        self.assertEqual(sorted(self.mem.idx), ["wazuh-legacy-4x-archives-2026.11"])
        self.assertEqual(len(self.mem.idx["wazuh-legacy-4x-archives-2026.11"]["docs"]), 3)
        self.assertEqual(self.mem.attached, {"wazuh-legacy-4x-archives-2026.11": "wazuh-legacy-4x-archives-retention"})
        pol = self.mem.policies["wazuh-legacy-4x-archives-retention"]
        self.assertEqual(pol["states"][0]["transitions"][0]["conditions"]["min_index_age"], "30d")
        self.assertEqual(pol["states"][1]["actions"], [{"delete": {}}])
        b2 = history_bundle(os.path.join(self.t, "b2"), {"wazuh-archives-4.x-2026.11.01": ["x1", "x2"], "wazuh-archives-4.x-2026.11.02": ["x3", "x4"]}, "arch-2")
        rc, err = self.run_lu(b2, os.path.join(self.t, "s2"), "--add")
        self.assertEqual(rc, 0, err)
        self.assertIn("made by an earlier import: this file adds to it", err)
        self.assertEqual(sorted(self.mem.idx["wazuh-legacy-4x-archives-2026.11"]["docs"]),
                         ["2026.11.01:x1", "2026.11.01:x2", "2026.11.02:x3", "2026.11.02:x4"])
        self.assertIn("1 created, 3 already there", err)

    def test_without_add_an_earlier_bundles_index_is_refused(self):
        b1 = history_bundle(os.path.join(self.t, "b1"), {"wazuh-archives-4.x-2026.11.01": ["x1"]}, "arch-1")
        self.assertEqual(self.run_lu(b1, os.path.join(self.t, "s1"))[0], 0)
        b2 = history_bundle(os.path.join(self.t, "b2"), {"wazuh-archives-4.x-2026.11.01": ["x1", "x2"]}, "arch-2")
        rc, err = self.run_lu(b2, os.path.join(self.t, "s2"))
        self.assertNotEqual(rc, 0)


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


# ================================================================================================ what goes
class InPlaceCodeIsGone(unittest.TestCase):
    """The in-place migration's own commands and phases are not in the tool any more (the snapshot keeps them)."""

    def test_no_removal_install_outage_or_going_back(self):
        text = open(os.path.join(SRC, "migrate.sh")).read()
        for word in ("rp_remove4x", "rp_install5", "cmd_back", "confirm-no-return", "phase_freeze", "V4_PACKAGES_CACHE",
                     "guard_resume", "POINT OF NO RETURN", "wazuh-install.sh -u", "op_listeners", "precopy"):
            self.assertNotIn(word, text)
        for f in ("snap_consolidate.py", "snapshot_repo.py", "migrate-cluster.sh"):
            self.assertFalse(os.path.exists(os.path.join(SRC, f)), f)

    def test_the_commands_are_export_and_import(self):
        p = subprocess.run(["bash", os.path.join(SRC, "migrate.sh"), "back"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        self.assertEqual(p.returncode, 2)
        self.assertIn("unknown command back: use export or import", p.stdout.decode())
        p = subprocess.run(["bash", os.path.join(SRC, "migrate.sh"), "--help"], stdout=subprocess.PIPE, timeout=60)
        h = p.stdout.decode()
        for x in ("export [--only PARTS] [-o FILE] [--passphrase-file FILE]", "import FILE [--only PARTS]", "import --upgrade-agents",
                  "agents users settings ruleset dashboards alerts archives"):
            self.assertIn(x, h)
        p = subprocess.run(["bash", os.path.join(SRC, "migrate.sh"), "--version"], stdout=subprocess.PIPE, timeout=60)
        self.assertRegex(p.stdout.decode(), r"wazuh-migrate [0-9a-f]{16} \(tool fingerprint, LC_ALL=C form\)\nexport format 1 \(all-in-one\) and 2 \(cluster\);")


if __name__ == "__main__":
    unittest.main()
