#!/usr/bin/env python3
"""export_file.py - the one encrypted file of `wazuh-migrate export`, and its opening at `wazuh-migrate import`.
Python 3.8+, standard library only, and gpg (GnuPG 2.0 or later: installed by default on every system Wazuh supports;
CentOS 7 and Amazon Linux 2 have 2.0, which lacks the options of 2.1 and 2.2.7 named in Gpg.popen).

    export_file.py seal  --bundle DIR --out FILE [--passphrase-file F]
    export_file.py open  --file FILE --into DIR [--only PARTS] [--passphrase-file F]
    export_file.py parts                          the parts and the bundle paths each one carries
    export_file.py check-passphrase-file F        exit 0 when F may hold an export's passphrase, its length included
                                                  (else the reason, exit 2): the export checks it before it stops 4.x
    export_file.py ask-passphrase [--twice]       ask at the terminal; print it for the run (read through a pipe)
    export_file.py ask-secret PROMPT              one password asked at the terminal, printed the same way (exit 4: no terminal)
    export_file.py seal ... --passphrase-stdin    the passphrase on the first line of standard input
    export_file.py wipe DIR                       overwrite and delete everything under DIR
    export_file.py selftest                       a small encrypt and decrypt with a throwaway key directory

The file is a gzip tar of the export bundle (FORMAT.json first, MANIFEST.sha256 second, then the parts), encrypted with
gpg's symmetric mode: AES-256, the integrity check gpg calls MDC (a change anywhere in the file makes the opening fail),
and the passphrase stretched with SHA-512 at gpg's highest iteration count. That packet format (OpenPGP SEIPD version 1)
is the one every gpg since 2.0 writes and reads, so a file exported on one system opens on any other.

The passphrase never reaches the command line, the environment or the disk: it is read at the terminal (twice at
export) or from --passphrase-file (a file of the user running the tool, not readable by anyone else), and handed to gpg
through a pipe. gpg runs with a throwaway key directory, keeps no copy of the passphrase (--no-symkey-cache), and its
agent is stopped afterwards.

Opening: the file is decrypted as a stream and each member is extracted into DIR (regular files and directories only,
no absolute path, no "..", no link). FORMAT.json is read first: a format this tool does not know, or a 4.x version it
does not support, is refused before anything else is extracted. gpg checks the integrity only at the end of the file, so
when gpg fails, everything extracted is deleted. MANIFEST.sha256 is checked last, for the parts extracted.
Exit codes: 0 done; 2 refused, with one plain line saying why (wrong passphrase, damaged or changed file, not an
export file, unknown format, unsupported 4.x version); 1 anything else.
"""
import getpass
import glob
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
import tarfile
import tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oneline import vis, print1 as print  # noqa: E402  one visible line per message (oneline.py)

FORMAT_NAME = "wazuh-migrate-export"
FORMAT_VERSION = 1          # an all-in-one's export
FORMAT_CLUSTER = 2          # B2: a cluster's export (per-node parts under nodes/<node>/; a version-1 reader would load
                            # the master's settings and silently drop every worker's, so it must refuse the file)
FORMATS_READ = (1, 2)
MIN_PASSPHRASE = 12
# what the export's passphrase question says first: every rule ask_passphrase and get_passphrase check
PASSPHRASE_RULES = "The passphrase needs at least %d characters (a few words work well). You type it twice." % MIN_PASSPHRASE
CHUNK = 1 << 20

# what each part carries, by path inside the bundle (the stage interfaces of the in-place tool's bundle, kept)
PARTS = {
    "agents": ["identity", "identity-noagents", "preflight", "groups4", "history-registry.json"],
    "users": ["api-users", "indexer"],
    "settings": ["v4/config"],
    "ruleset": ["ruleset-src", "v4/alerts"],
    "dashboards": ["dashboard"],
    "alerts": ["history", "retention-4x.json", "ism-4x.json"],
    "archives": ["archives"],
}
ORDER = ["agents", "users", "settings", "ruleset", "dashboards", "alerts", "archives"]
ALWAYS = ("FORMAT.json", "MANIFEST.sha256")


class Refused(Exception):
    """A plain reason, said to the person in one line."""


def say(msg):
    print(msg, flush=True)


def has_control(name):
    """A control character (a line break, a tab, ...): the list of contents holds one name per line"""
    return any(ord(c) < 32 or 127 <= ord(c) < 160 for c in name)


def shown(name):
    """A name on one visible line: control characters written as escapes"""
    return "".join(c if not (ord(c) < 32 or 127 <= ord(c) < 160) else
                   {"\n": "\\n", "\t": "\\t", "\r": "\\r"}.get(c, "\\x%02x" % ord(c)) for c in name)


def control_names(roots):
    """The names under roots (folders and files, links not followed) that hold a control character"""
    bad = []
    for r in roots:
        if not os.path.isdir(r):
            continue
        for root, dirs, files in os.walk(r):
            dirs.sort()
            for n in sorted(dirs + files):
                if has_control(n):
                    bad.append(os.path.join(root, n))
            dirs[:] = [d for d in dirs if not has_control(d)]
    return bad


def names_refusal(bad):
    return ("%d name(s) hold a control character (such as a line break), which the export file's list of contents cannot "
            "hold: %s%s. Rename or remove them, then run the export again" % (
                len(bad), ", ".join(shown(b) for b in bad[:5]), " and %d more" % (len(bad) - 5) if len(bad) > 5 else ""))


def linked_files(roots):
    """The regular files under roots (links not followed) that have more than one name (a hard link)"""
    bad = []
    for r in roots:
        if not os.path.isdir(r):
            continue
        for root, dirs, files in os.walk(r):
            dirs.sort()
            for n in sorted(files):
                p = os.path.join(root, n)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                    bad.append(p)
    return bad


def links_refusal(bad):
    return ("%d file(s) have a second name (a hard link), which the export file cannot hold: %s%s. Make each one a file "
            "of its own (cp -p FILE FILE.new && mv FILE.new FILE), then run the export again" % (
                len(bad), ", ".join(shown(b) for b in bad[:5]), " and %d more" % (len(bad) - 5) if len(bad) > 5 else ""))


HARD_LINK = ("the file holds a hard link (%s, a second name of %s), which the import does not open: a file of the Wazuh "
             "4.x rules, decoders, lists or stock ruleset had two names when the file was exported. Export again with this "
             "wazuh-migrate.sh: it names such files before it stops Wazuh 4.x")


class Ticker:
    """A line on standard error at most every WM_PROGRESS_S seconds (60) while a long write or read runs, so the person
    never waits a minute without a word: "progress: <what>: N MB so far"."""

    def __init__(self, what):
        import threading
        self.what, self.n, self.stop = what, 0, threading.Event()
        self.every = max(1, int(os.environ.get("WM_PROGRESS_S") or 60))
        self.t = threading.Thread(target=self.run, daemon=True)
        self.t.start()

    def add(self, n):
        self.n += n

    def run(self):
        while not self.stop.wait(self.every):
            sys.stderr.write("progress: %s: %s so far\n" % (vis(self.what), human(self.n)))
            sys.stderr.flush()

    def close(self):
        self.stop.set()


class Counting:
    """A file object that counts what goes through it (for the Ticker)."""

    def __init__(self, f, ticker):
        self.f, self.ticker = f, ticker

    def write(self, b):
        self.ticker.add(len(b))
        return self.f.write(b)

    def read(self, n=-1):
        b = self.f.read(n)
        self.ticker.add(len(b))
        return b

    def close(self):
        return self.f.close()

    def flush(self):
        return self.f.flush()


def part_of(name):
    """The part a bundle path belongs to, or None (FORMAT.json, MANIFEST.sha256, unknown). A cluster's per-node path
    nodes/<node>/<path> belongs to the part of <path> (nodes/worker-1/v4/config/ossec.conf: settings)."""
    m = re.fullmatch(r"nodes/[^/]+/(.+)", name)
    if m:
        return part_of(m.group(1))
    for p, paths in PARTS.items():
        for x in paths:
            if name == x or name.startswith(x + "/"):
                return p
    return None


def parse_only(text):
    """'agents,alerts' -> ['agents', 'alerts'] in the tool's order; an unknown name is refused."""
    if not text:
        return list(ORDER)
    got = [x.strip() for x in re.split(r"[,\s]+", text) if x.strip()]
    bad = [x for x in got if x not in PARTS]
    if bad:
        raise Refused("unknown part %s: the parts are %s" % (", ".join(bad), ", ".join(ORDER)))
    return [p for p in ORDER if p in got]


# ------------------------------------------------------------------------------------------------ the passphrase
def check_passphrase_file(path):
    """The reason path may not hold the passphrase, or None."""
    try:
        st = os.lstat(path)
    except OSError as e:
        return "the passphrase file %s cannot be read (%s)" % (path, e.strerror)
    if not os.path.isfile(path) or os.path.islink(path):
        return "the passphrase file %s is not a regular file" % path
    if st.st_uid != os.geteuid():
        return "the passphrase file %s belongs to another user: it must be yours (%s)" % (
            path, "root" if os.geteuid() == 0 else "uid %d" % os.geteuid())
    if st.st_mode & 0o077:
        return "the passphrase file %s can be read or changed by other users: run chmod 600 %s first" % (path, path)
    return None


def passphrase_from_file(path):
    why = check_passphrase_file(path)
    if why:
        raise Refused(why)
    with open(path, "rb") as f:
        raw = f.read(4096)
    pw = raw.split(b"\n", 1)[0].rstrip(b"\r").decode("utf-8", "replace")
    if not pw:
        raise Refused("the passphrase file %s is empty" % path)
    return pw


def tty_streams():
    """The terminal, read and written directly (stdin and stdout may be pipes), or None."""
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    except OSError:
        return None
    return io.TextIOWrapper(io.FileIO(fd, "r+", closefd=True), write_through=True)


def ask_passphrase(twice):
    t = tty_streams()
    if t is None:
        raise Refused("a passphrase is needed and there is no terminal to ask it in: run the tool in a terminal, or give "
                      "--passphrase-file FILE (a file only you can read, holding the passphrase on its first line)")
    try:
        if twice:
            # the rules before the first try (the ones checked below), so that a person does not choose a passphrase twice
            t.write(PASSPHRASE_RULES + "\n")
        for attempt in range(3):
            pw = getpass.getpass("Passphrase for the export file: ", stream=t) if twice else \
                getpass.getpass("Passphrase of the export file: ", stream=t)
            if not twice:
                if not pw:
                    t.write("No passphrase was typed.\n")     # the next line asks for it: no "again" (it reads as the check)
                    continue
                return pw
            if len(pw) < MIN_PASSPHRASE:
                t.write("Too short: use at least %d characters (a few words work well).\n" % MIN_PASSPHRASE)
                continue
            again = getpass.getpass("Type it again: ", stream=t)
            if again != pw:
                t.write("The two do not match. Type it again.\n")
                continue
            t.write("Keep this passphrase safe: the file cannot be opened without it.\n")
            return pw
        raise Refused("no passphrase was given after three tries: nothing was written")
    finally:
        t.close()


def ask_secret(prompt):
    """One password typed at the terminal (not shown), for the run, which keeps it in its own memory. None: no terminal."""
    t = tty_streams()
    if t is None:
        return None
    try:
        return getpass.getpass(prompt, stream=t)
    finally:
        t.close()


def passphrase_from_stdin():
    """The first line of standard input (the run hands over the passphrase it asked for through a pipe)."""
    raw = sys.stdin.buffer.readline()
    pw = raw.rstrip(b"\n").rstrip(b"\r").decode("utf-8", "replace")
    if not pw:
        raise Refused("no passphrase was given: nothing was written")
    return pw


def get_passphrase(path, twice):
    if path == "-":
        return passphrase_from_stdin()
    if path:
        pw = passphrase_from_file(path)
        if twice and len(pw) < MIN_PASSPHRASE:
            raise Refused("the passphrase in %s is shorter than %d characters: use a longer one" % (path, MIN_PASSPHRASE))
        return pw
    return ask_passphrase(twice)


# ------------------------------------------------------------------------------------------------ gpg
class Gpg:
    """gpg with a throwaway key directory, the passphrase through a pipe; stopped and removed by close()."""

    def __init__(self, work):
        if not shutil.which("gpg"):
            raise Refused("gpg is not installed on this system: install the gnupg2 package (it is part of every supported "
                          "system's default install) and run the same command again")
        os.makedirs(work, mode=0o700, exist_ok=True)
        self.home = tempfile.mkdtemp(prefix=".g", dir=work)      # short: gpg-agent's socket path has a length limit
        os.chmod(self.home, 0o700)
        self.version = gpg_version()

    def popen(self, args, passphrase, **kw):
        r, w = os.pipe()
        try:
            os.write(w, passphrase.encode("utf-8") + b"\n")
        finally:
            os.close(w)
        # gpg 2.0 refuses the options it does not know ("invalid option"): --pinentry-mode and --no-auto-key-retrieve came
        # with 2.1, --no-symkey-cache with 2.2.7. 2.0 takes the passphrase from the pipe without them and caches nothing
        v = self.version or (9, 9, 9)
        cmd = ["gpg", "--homedir", self.home, "--batch", "--no-tty", "--quiet", "--no-options"] \
            + (["--pinentry-mode", "loopback"] if v >= (2, 1) else []) + ["--passphrase-fd", str(r)] \
            + (["--no-symkey-cache"] if v >= (2, 2, 7) else []) + (["--no-auto-key-retrieve"] if v >= (2, 1) else []) + args
        env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "HOME")}
        env["LC_ALL"] = "C"        # gpg's messages are read below
        try:
            return subprocess.Popen(cmd, pass_fds=(r,), env=env, **kw)
        finally:
            os.close(r)

    def close(self):
        if shutil.which("gpgconf"):
            subprocess.run(["gpgconf", "--homedir", self.home, "--kill", "gpg-agent"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        shutil.rmtree(self.home, ignore_errors=True)
        try:
            os.rmdir(os.path.dirname(self.home))      # the folder of the key directories, when nothing else is in it
        except OSError:
            pass


def gpg_version():
    """(major, minor, patch) of the gpg on the PATH, or None when its first line names none."""
    try:
        out = subprocess.run(["gpg", "--version"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.decode(errors="replace")
    except OSError:
        return None
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", (out.splitlines() or [""])[0])
    return tuple(int(x) for x in m.groups()) if m else None


ENCRYPT = ["--symmetric", "--cipher-algo", "AES256", "--s2k-mode", "3", "--s2k-digest-algo", "SHA512", "--s2k-count",
           "65011712", "--compress-algo", "none"]


def gpg_refusal(err):
    """gpg's words -> the plain reason."""
    if "Bad session key" in err:
        return "the passphrase is not the one this file was exported with (or the file's first bytes were changed)"
    if "no valid OpenPGP data" in err:
        return "this is not a file written by wazuh-migrate export"
    if "manipulated" in err or "invalid packet" in err or "Invalid packet" in err or "problem reading source" in err \
            or "CRC" in err or "decryption failed" in err:
        return "the file is damaged or was changed after the export (it is incomplete, or someone changed it): export again, " \
               "or copy the file again"
    return "the file is damaged or was changed after the export (gpg: %s): export again, or copy the file again" % (
        err.strip().splitlines() or ["no message"])[-1].replace("gpg: ", "")


# ------------------------------------------------------------------------------------------------ seal
def manifest_lines(bundle):
    bad = control_names([bundle])
    if bad:
        raise Refused(names_refusal([os.path.relpath(x, bundle) for x in bad]))
    out, seen, linked = [], {}, []
    for root, dirs, files in os.walk(bundle):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(root, f)
            rel = os.path.relpath(p, bundle)
            if rel in ALWAYS or os.path.islink(p):
                continue
            # a second name of a file already listed would go in the tar as a hard link, which the import refuses
            st = os.lstat(p)
            first = seen.setdefault((st.st_dev, st.st_ino), rel)
            if first != rel:
                linked.append("%s (a second name of %s)" % (rel, first))
                continue
            h = hashlib.sha256()
            with open(p, "rb") as fh:
                for b in iter(lambda: fh.read(CHUNK), b""):
                    h.update(b)
            out.append("%s  ./%s" % (h.hexdigest(), rel))
    if linked:
        raise Refused(links_refusal(linked))
    return out


def owner_ids(text):
    """--owner UID:GID: the user the export file is given to (the one who ran sudo), as two numbers; None when not given."""
    if not text:
        return None
    m = re.fullmatch(r"([0-9]+):([0-9]+)", text)
    if not m:
        raise Refused("--owner takes UID:GID (two numbers)")
    return int(m.group(1)), int(m.group(2))


def seal(bundle, out, passphrase_file=None, owner=None):
    bundle = os.path.abspath(bundle)
    out = os.path.abspath(out)
    if out == bundle or out.startswith(bundle + os.sep):
        raise Refused("the export file cannot be written inside the folder being exported")
    fmt = json.load(open(os.path.join(bundle, "FORMAT.json")))
    if fmt.get("format") != FORMAT_NAME or fmt.get("format_version") not in FORMATS_READ:
        raise Refused("FORMAT.json does not describe format %s %s" % (FORMAT_NAME, " or ".join(map(str, FORMATS_READ))))
    if (fmt.get("format_version") == FORMAT_CLUSTER) != ((fmt.get("source") or {}).get("deployment") == "cluster"):
        raise Refused("FORMAT.json: format %s does not go with a deployment %r" % (fmt.get("format_version"), (fmt.get("source") or {}).get("deployment")))
    lines = manifest_lines(bundle)
    with open(os.path.join(bundle, "MANIFEST.sha256"), "w") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))
    pw = get_passphrase(passphrase_file, twice=True)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    part = out + ".part"
    # a new file of its own, never through a link: a .part an earlier run left is removed only when it is a plain file
    try:
        st = os.lstat(part)
    except FileNotFoundError:
        st = None
    if st is not None:
        if not stat.S_ISREG(st.st_mode):
            raise Refused("%s is in the way and is not a plain file (a link?): remove it, then run the same command again" % part)
        os.unlink(part)
    try:
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except FileExistsError:
        raise Refused("%s appeared while the file was being written: remove it, then run the same command again" % part)
    try:
        # mode and owner set on the open file itself, never through its name (in a user's home, that user can change
        # the name's target at any time): only its owner and root can read it
        os.fchmod(fd, 0o600)
        if owner:
            os.fchown(fd, owner[0], owner[1])
    except OSError as e:
        os.close(fd)
        try:
            os.unlink(part)
        except OSError:
            pass
        raise Refused("the export file could not be given to its user (%s)" % e.strerror)
    g = Gpg(os.path.join(os.path.dirname(bundle), ".gpg"))
    try:
        with os.fdopen(fd, "wb") as fh:
            p = g.popen(ENCRYPT + ["--output", "-"], pw, stdin=subprocess.PIPE, stdout=fh, stderr=subprocess.PIPE)
            pw = None
            tick = Ticker("writing the encrypted file")
            try:
                with tarfile.open(fileobj=Counting(p.stdin, tick), mode="w|gz", format=tarfile.PAX_FORMAT) as t:
                    names = list(ALWAYS) + [l.split("  ./", 1)[1] for l in lines]
                    for n in names:
                        ti = t.gettarinfo(os.path.join(bundle, n), arcname=n)
                        ti.uid = ti.gid = 0
                        ti.uname = ti.gname = "root"
                        ti.mode = 0o600
                        with open(os.path.join(bundle, n), "rb") as src:
                            t.addfile(ti, src)
                p.stdin.close()
            except BrokenPipeError:
                pass
            finally:
                tick.close()
            err = p.stderr.read().decode(errors="replace")
            rc = p.wait()
            fh.flush()
            os.fsync(fh.fileno())
        if rc != 0:
            raise Refused("gpg could not encrypt the file: %s" % (err.strip().splitlines() or ["no message"])[-1])
        os.replace(part, out)
    except BaseException:
        try:
            os.unlink(part)
        except OSError:
            pass
        raise
    finally:
        g.close()
    size = os.path.getsize(out)
    say("sealed %s: %d file(s), %s, encrypted with AES-256 (gpg)" % (out, len(lines) + 2, human(size)))
    return 0


# ------------------------------------------------------------------------------------------------ finding the file
EXPORT_NAMES = "wazuh-export-*.tar.gz.gpg"


def export_places():
    """Where the import looks for an export file it was not given (or given by its bare name): the folder it runs in,
    /root (where an export run by root writes it), then each user's home (where an export run with sudo writes it, and
    where scp puts a copy). Under WM_ROOT in the tests."""
    root = os.environ.get("WM_ROOT", "")
    homes = sorted(p for p in glob.glob(root + "/home/*") if os.path.isdir(p) and not os.path.islink(p))
    out = []
    for d in [os.getcwd(), root + "/root"] + homes:
        if d not in out:
            out.append(d)
    return out


def found_exports(name=""):
    """[(path, size, mtime)] newest first: the export files (or the files of that bare name) at export_places(). Regular
    files only (never a link), each once, a name with a control character passed over (it could not be printed)."""
    out, seen = [], set()
    for d in export_places():
        for p in glob.glob(os.path.join(glob.escape(d), glob.escape(name) if name else EXPORT_NAMES)):
            if has_control(p):
                continue
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) in seen:
                continue
            seen.add((st.st_dev, st.st_ino))
            out.append((os.path.abspath(p), st.st_size, st.st_mtime))
    out.sort(key=lambda x: (-x[2], x[0]))
    return out


def found_line(k, f):
    return "  %d. %s (%s, written %s)" % (k, f[0], human(f[1]), time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(f[2])))


def find_export(name="", ask=False):
    """find-export [--name NAME] [--ask]: the export file to import. One found: its path printed, exit 0. Several: with
    --ask and a terminal, the list newest first and the person's choice by number (exit 0, 130 on Ctrl-C); else the list
    printed, exit 3. None: the places looked in printed, exit 1."""
    fs = found_exports(name)
    if len(fs) == 1:
        print(fs[0][0])
        return 0
    if not fs:
        root = os.environ.get("WM_ROOT", "")
        print("this folder (%s), %s/root and the users' homes (%s/home/*)" % (os.getcwd(), root, root))
        return 1
    t = tty_streams() if ask else None
    if t is None:
        for k, f in enumerate(fs, 1):
            print(found_line(k, f))
        return 3
    try:
        t.write("Several export files were found, newest first:\n")
        for k, f in enumerate(fs, 1):
            t.write(found_line(k, f) + "\n")
        for _ in range(3):
            t.write("Which one to import? Type its number (1 to %d): " % len(fs))
            t.flush()
            a = t.readline()
            if not a:
                return 130
            a = a.strip()
            if re.match(r"^[0-9]+$", a) and 1 <= int(a) <= len(fs):
                print(fs[int(a) - 1][0])
                return 0
            t.write("Type a number from 1 to %d.\n" % len(fs))
        for k, f in enumerate(fs, 1):
            print(found_line(k, f))
        return 3
    except KeyboardInterrupt:
        return 130
    finally:
        t.close()


def human(n):
    for unit in ("bytes", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return ("%d %s" % (n, unit)) if unit == "bytes" else ("%.1f %s" % (n, unit))
        n /= 1024.0


# ------------------------------------------------------------------------------------------------ open
def supported_source(version):
    """The 4.x versions an export may come from: every 4.14.x (the build manifest's source series)."""
    series = "4.14"
    try:
        m = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "manifest", "builds.json")))
        series = m.get("source_series") or series
    except (OSError, ValueError):
        pass
    return bool(re.fullmatch(r"v?%s\.\d+(?:[-.].*)?" % re.escape(series), str(version or ""))), series


def check_format(fmt):
    if not isinstance(fmt, dict) or fmt.get("format") != FORMAT_NAME:
        raise Refused("this is not a file written by wazuh-migrate export")
    v = fmt.get("format_version")
    if v not in FORMATS_READ:
        raise Refused("this file has export format %s, which this version of the tool does not read (it reads format %s): "
                      "use the wazuh-migrate.sh file that wrote it" % (
                          v, ", ".join(str(x) for x in FORMATS_READ)))
    src = (fmt.get("source") or {}).get("version")
    ok, series = supported_source(src)
    if not ok:
        raise Refused("this file comes from Wazuh %s; this tool imports exports of Wazuh %s.x only" % (src or "(unknown)", series))


def safe_member(m):
    n = m.name
    bad = n.startswith("/") or n.startswith("\\") or ".." in n.split("/") or has_control(n)
    if m.islnk() and not bad:
        raise Refused(HARD_LINK % (shown(n[:80]), shown(m.linkname[:80])))
    if bad or not (m.isfile() or m.isdir()):
        raise Refused("the file holds an unsafe entry (%s): it was not written by wazuh-migrate export" % shown(n[:80]))
    return n.lstrip("./") if n.startswith("./") else n


def open_file(path, into, only=None, passphrase_file=None):
    if not os.path.isfile(path):
        raise Refused("%s is not a file" % path)
    only = parse_only(only) if not isinstance(only, list) else only
    into = os.path.abspath(into)
    os.makedirs(into, mode=0o700, exist_ok=True)
    os.chmod(into, 0o700)
    if os.listdir(into):
        raise Refused("the folder %s to open the file into is not empty" % into)
    with open(path, "rb") as f:
        head = f.read(1)
    if not head or not (head[0] & 0x80):
        raise Refused("this is not a file written by wazuh-migrate export")
    pw = get_passphrase(passphrase_file, twice=False)
    g = Gpg(os.path.join(os.path.dirname(into), ".gpg"))
    errf = tempfile.TemporaryFile()
    fmt, ok, skipped = None, False, set()
    p = None
    try:
        p = g.popen(["--decrypt", path], pw, stdout=subprocess.PIPE, stderr=errf)
        pw = None
        tick = Ticker("opening the file")
        try:
            with tarfile.open(fileobj=Counting(p.stdout, tick), mode="r|gz") as t:
                for m in t:
                    n = safe_member(m)
                    if fmt is None:
                        if n != "FORMAT.json" or not m.isfile() or m.size > 1 << 20:
                            raise Refused("this is not a file written by wazuh-migrate export")
                        fmt = json.loads(t.extractfile(m).read().decode())
                        check_format(fmt)
                        dst = os.path.join(into, n)
                        with open(os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as fh:
                            json.dump(fmt, fh)
                        continue
                    part = part_of(n)
                    if part is not None and part not in only:
                        skipped.add(part)
                        continue
                    dst = os.path.join(into, n)
                    if m.isdir():
                        os.makedirs(dst, mode=0o700, exist_ok=True)
                        continue
                    os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
                    src = t.extractfile(m)
                    with open(os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
                        for b in iter(lambda: src.read(CHUNK), b""):
                            fh.write(b)
            # the rest of the stream (gpg's integrity check comes after the tar's end)
            while p.stdout.read(CHUNK):
                pass
            tick.close()
        except (tarfile.TarError, EOFError, OSError, ValueError, zlib_error()) as e:
            tick.close()
            rc = p.wait()
            errf.seek(0)
            err = errf.read().decode(errors="replace")
            if rc != 0:
                raise Refused(gpg_refusal(err))
            raise Refused("the file is damaged or was changed after the export (%s): export again, or copy the file again" % e)
        rc = p.wait()
        errf.seek(0)
        err = errf.read().decode(errors="replace")
        if rc != 0:
            raise Refused(gpg_refusal(err))
        if fmt is None:
            raise Refused("this is not a file written by wazuh-migrate export")
        check_manifest(into, only)
        ok = True
    except Refused:
        tick.close() if "tick" in locals() else None
        raise
    finally:
        if p is not None and p.poll() is None:
            p.kill()
            p.wait()
        g.close()
        errf.close()
        if not ok:
            wipe(into)
    carried = [x for x in ORDER if (fmt.get("parts") or {}).get(x, {}).get("carried")]
    say("opened %s: Wazuh %s %s export of %s, parts in the file: %s%s" % (
        path, fmt["source"].get("version"), fmt["source"].get("deployment", "all-in-one"), fmt.get("created", "?"), ", ".join(carried) or "none",
        ("; not opened (not asked for): %s" % ", ".join(sorted(skipped))) if skipped else ""))
    return 0


def zlib_error():
    import zlib
    return zlib.error


def check_manifest(into, only):
    mp = os.path.join(into, "MANIFEST.sha256")
    if not os.path.isfile(mp):
        raise Refused("the file is damaged or was changed after the export (its list of contents is missing)")
    want, bad = {}, []
    for line in open(mp, encoding="utf-8", errors="surrogateescape"):
        line = line.rstrip("\n")
        if not line:
            continue
        h, sep, n = line.partition("  ./")
        if not sep or not re.fullmatch(r"[0-9a-f]{64}", h) or not n or n in want or n in ALWAYS or has_control(n):
            raise Refused("the file is damaged or was changed after the export (its list of contents has a line that is not "
                          "one file: %s): export again, or copy the file again" % shown(line[:120]))
        want[n] = h
    want = {n: h for n, h in want.items() if part_of(n) is None or part_of(n) in only}
    # one for one: every file opened is named in the list (FORMAT.json and the list itself apart)
    for root, dirs, files in os.walk(into):
        for f in files:
            n = os.path.relpath(os.path.join(root, f), into)
            if n not in ALWAYS and n not in want:
                bad.append("not in the list " + shown(n))
    for n, h in sorted(want.items()):
        p = os.path.join(into, n)
        if not os.path.isfile(p):
            bad.append("missing " + n)
            continue
        d = hashlib.sha256()
        with open(p, "rb") as fh:
            for b in iter(lambda: fh.read(CHUNK), b""):
                d.update(b)
        if d.hexdigest() != h:
            bad.append("changed " + n)
    if bad:
        raise Refused("the file is damaged or was changed after the export (%s)" % ", ".join(shown(b) for b in bad[:3]))


def wipe(d):
    """Overwrite, then remove, everything under d (it may hold decrypted secrets); d itself stays, empty. E16: every
    file is overwritten first, then one sync, then the unlinks (an fsync per file made big folders slow)."""
    names = [os.path.join(r, f) for r, _, fs in os.walk(d) for f in fs]
    for p in names:
        try:
            if not os.path.islink(p):
                n = os.path.getsize(p)
                with open(p, "r+b") as h:
                    while n > 0:
                        w = min(n, CHUNK)
                        h.write(b"\0" * w)
                        n -= w
        except OSError:
            pass
    for p in names:     # E17: the zeros on disk before the unlink, this copy's files only (os.sync() waited for every program)
        try:
            fd = os.open(p, os.O_WRONLY)
        except OSError:
            continue
        try:
            os.fdatasync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)
    for root, dirs, files in os.walk(d, topdown=False):
        for f in files:
            try:
                os.unlink(os.path.join(root, f))
            except OSError:
                pass
        for x in dirs:
            try:
                os.rmdir(os.path.join(root, x))
            except OSError:
                shutil.rmtree(os.path.join(root, x), ignore_errors=True)


def selftest(work):
    """A round trip through gpg with a throwaway key directory: 0 when it works."""
    g = Gpg(work)
    try:
        p = g.popen(ENCRYPT + ["--output", "-"], "selftest-passphrase", stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE)
        enc, err = p.communicate(b"wazuh-migrate")
        if p.returncode != 0:
            raise Refused("gpg could not encrypt: %s" % err.decode(errors="replace").strip())
        p = g.popen(["--decrypt"], "selftest-passphrase", stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        dec, err = p.communicate(enc)
        if p.returncode != 0 or dec != b"wazuh-migrate":
            raise Refused("gpg could not decrypt its own file: %s" % err.decode(errors="replace").strip())
    finally:
        g.close()
    v = subprocess.run(["gpg", "--version"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.decode().splitlines()
    say("gpg works: %s" % (v[0] if v else "gpg"))
    return 0


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("seal")
    s.add_argument("--bundle", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--passphrase-file")
    s.add_argument("--passphrase-stdin", action="store_true", help="the passphrase on the first line of standard input")
    s.add_argument("--owner", default="", help="UID:GID: the file belongs to that user (mode 600)")
    o = sub.add_parser("open")
    o.add_argument("--file", required=True)
    o.add_argument("--into", required=True)
    o.add_argument("--only", default="")
    o.add_argument("--passphrase-file")
    sub.add_parser("parts")
    as_ = sub.add_parser("ask-secret")
    as_.add_argument("prompt")
    ap_ = sub.add_parser("ask-passphrase")
    ap_.add_argument("--twice", action="store_true")
    w = sub.add_parser("wipe")
    w.add_argument("dir")
    c = sub.add_parser("check-passphrase-file")
    c.add_argument("path")
    st = sub.add_parser("selftest")
    st.add_argument("--work", default=tempfile.gettempdir())
    cn = sub.add_parser("check-names")
    cn.add_argument("roots", nargs="*")
    fe = sub.add_parser("find-export")
    fe.add_argument("--name", default="")
    fe.add_argument("--ask", action="store_true")
    q = sub.add_parser("parse-only")
    q.add_argument("text", nargs="?", default="")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "seal":
            return seal(a.bundle, a.out, "-" if a.passphrase_stdin else a.passphrase_file, owner_ids(a.owner))
        if a.cmd == "ask-passphrase":
            # for the run, which keeps it in its own memory until the file is sealed: printed on standard output, which
            # the run reads through a pipe
            pw = ask_passphrase(a.twice)
            sys.stdout.write(pw + "\n")
            sys.stdout.flush()
            return 0
        if a.cmd == "ask-secret":     # printed on standard output, which the run reads through a pipe; exit 4: no terminal
            try:
                pw = ask_secret(a.prompt)
            except (KeyboardInterrupt, EOFError):
                return 130
            if pw is None:
                return 4
            sys.stdout.write(pw + "\n")
            sys.stdout.flush()
            return 0
        if a.cmd == "wipe":
            wipe(a.dir)
            return 0
        if a.cmd == "open":
            return open_file(a.file, a.into, a.only, a.passphrase_file)
        if a.cmd == "parts":
            for p in ORDER:
                say("%s %s" % (p, " ".join(PARTS[p])))
            return 0
        if a.cmd == "check-passphrase-file":
            why = check_passphrase_file(a.path)
            if why:
                raise Refused(why)
            get_passphrase(a.path, twice=True)      # the length too (it was found only at the seal, after the stop)
            return 0
        if a.cmd == "selftest":
            return selftest(a.work)
        if a.cmd == "check-names":
            bad = control_names(a.roots)
            if bad:
                raise Refused(names_refusal(bad))
            bad = linked_files(a.roots)
            if bad:
                raise Refused(links_refusal(bad))
            return 0
        if a.cmd == "find-export":
            return find_export(a.name, a.ask)
        if a.cmd == "parse-only":
            say(" ".join(parse_only(a.text)))
            return 0
    except Refused as e:
        print("REFUSED: %s" % e, file=sys.stderr, flush=True)
        return 2
    except KeyboardInterrupt:
        print("Stopped: nothing was written.", file=sys.stderr, flush=True)
        return 130
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
