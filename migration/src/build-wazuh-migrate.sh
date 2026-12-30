#!/usr/bin/env bash
# build-wazuh-migrate.sh [--out FILE] [--identity FILE | --fetch-identity] : the migration tool as one file,
# wazuh-migrate.sh, from this tree (the directory this script is in).
#
# The file is a short bash launcher followed by the tool (this tree, the ruleset tool and, when given, the identity tool)
# as a base64 gzip tar. On start it checks the tar against the sha256 written in the launcher, extracts it to a private
# directory (mode 700, under /root, never under /tmp: a reboot cleans /tmp while the tool runs), runs migrate.sh from
# there with the same arguments (export, import), and removes the directory at exit.
#   wazuh-migrate.sh --version     the tool fingerprint, the ruleset tool version and commit, and the identity tool it carries
#   wazuh-migrate.sh --self-test   extracts, checks the sha256 and the fingerprints, parses every script, looks for the
#                                  reference files the scripts read; changes nothing.
#                                  It finds a damaged or cut copy, not a changed one: the values it compares with are
#                                  launcher lines of the same file (the published .sha512 is the check for that)
#
# The ruleset tool (rmig, tools/ruleset-migration of wazuh/intelligence-data) is always embedded, at the version the
# build manifest pins (manifest/builds.json "ruleset_tool": version, tag, commit and content fingerprint). By default it
# is fetched from GitHub at the pinned tag, and a copy whose commit or fingerprint differ from the pinned ones is refused.
# That repository is private: the token is read from INTELLIGENCE_DATA_TOKEN, else GITHUB_TOKEN, else GH_TOKEN, else
# from a logged-in gh, and goes to git through the environment only (never to a file, a log or a command line).
# For testing, RMIG_REF=<branch, tag or full commit> fetches another one, and RMIG_SRC_DIR=DIR takes it from a local
# folder (a copy of tools/ruleset-migration, with rmig/ inside: offline builds and the tests); its commit is
# RMIG_SRC_COMMIT, else the folder's git checkout's, else "unknown". Either way, a copy that is not the pinned one
# (another commit or another content) is embedded and said plainly to be "not the pinned version": by the build, by
# --version and in the reports. RMIG_REQUIRE_PIN=1 refuses it instead (the release workflow's default run). The
# version (rmig --version) and the commit embedded are printed at the end, by --version and in the reports. The build
# fails, and writes no file, when it cannot get the ruleset tool or the one it got lacks what this tool uses.
#
# The identity tool (wazuh/wazuh, tools/migration/wazuh-migrate-identity.py) is embedded at the commit the build
# manifest pins (manifest/builds.json "identity_tool"): --identity takes a local copy, --fetch-identity downloads it
# read-only from GitHub; either must match the pinned sha256. Without either, the file carries no identity tool and the
# run needs IDENTITY_TOOL (it asks for its path).
# Python 3 standard library, coreutils and git.
set -euo pipefail
HERE="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
OUT="$PWD/wazuh-migrate.sh"; IDENT=""; FETCH=0
while [ $# -gt 0 ]; do case "$1" in
  --out) OUT="$2"; shift;; --identity) IDENT="$2"; shift;; --fetch-identity) FETCH=1;;
  -h|--help) sed -n '2,29p' "$0"; exit 0;; *) echo "unknown option $1" >&2; exit 2;; esac; shift; done
mf() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1]));
for k in sys.argv[2].split("."): d=(d or {}).get(k)
print(d or "")' "$HERE/manifest/builds.json" "$1"; }
ID_COMMIT=$(mf identity_tool.commit); ID_SHA=$(mf identity_tool.sha256)
ID_REPO=$(mf identity_tool.repository); ID_PATH=$(mf identity_tool.path)

STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/p/src"
tar -C "$HERE" --exclude=__pycache__ --exclude='*.pyc' -cf - . | tar -C "$STAGE/p/src" -xf -
if [ "$FETCH" = 1 ] && [ -z "$IDENT" ]; then
  IDENT="$STAGE/wazuh-migrate-identity.py"
  curl -fsSL --retry 3 -o "$IDENT" "https://raw.githubusercontent.com/$ID_REPO/$ID_COMMIT/$ID_PATH" || { echo "the identity tool could not be downloaded from $ID_REPO at $ID_COMMIT" >&2; exit 1; }
fi
IDENTITY="not embedded: the run asks where the identity tool is (wazuh/wazuh $ID_PATH at $ID_COMMIT)"
if [ -n "$IDENT" ]; then
  got=$(sha256sum "$IDENT" | cut -d' ' -f1)
  [ "$got" = "$ID_SHA" ] || { echo "the identity tool $IDENT has sha256 $got, not the pinned $ID_SHA ($ID_REPO $ID_PATH at $ID_COMMIT)" >&2; exit 1; }
  mkdir -p "$STAGE/p/identity"; cp "$IDENT" "$STAGE/p/identity/wazuh-migrate-identity.py"
  IDENTITY="embedded: $ID_REPO $ID_PATH at $ID_COMMIT (sha256 ${ID_SHA:0:16})"
fi
# ---- the ruleset tool (rmig), embedded under ruleset-tool/, at the version the manifest pins
RMIG_REPO=$(mf ruleset_tool.repository) RMIG_PATH=$(mf ruleset_tool.path)    # where the ruleset tool lives (private repository)
PIN_VERSION=$(mf ruleset_tool.version) PIN_TAG=$(mf ruleset_tool.tag) PIN_COMMIT=$(mf ruleset_tool.commit) PIN_FP=$(mf ruleset_tool.fingerprint)
: "${RMIG_REPO:=wazuh/intelligence-data}" "${RMIG_PATH:=tools/ruleset-migration}"
PINNED_AS="$PIN_VERSION (tag $PIN_TAG, commit $PIN_COMMIT)"
rmig_fail() { echo "the ruleset tool could not be embedded: $1" >&2
  echo "Give a token with read access to $RMIG_REPO in INTELLIGENCE_DATA_TOKEN, or a copy of its $RMIG_PATH folder in RMIG_SRC_DIR. No file was written." >&2
  exit 1; }
[ -n "$PIN_TAG" ] && [ -n "$PIN_COMMIT" ] && [ -n "$PIN_FP" ] || rmig_fail "manifest/builds.json pins no ruleset tool (ruleset_tool: tag, commit and fingerprint)"
rmig_fetch() { # rmig_fetch: $RMIG_PATH at RMIG_REF (default: the pinned tag), a shallow sparse git checkout under $STAGE/rmig-git; sets RMIG_SRC and RMIG_COMMIT
  local ref="${RMIG_REF:-$PIN_TAG}" g="$STAGE/rmig-git" tok
  tok="${INTELLIGENCE_DATA_TOKEN:-${GITHUB_TOKEN:-${GH_TOKEN:-}}}"
  if [ -z "$tok" ] && command -v gh > /dev/null 2>&1; then tok=$(gh auth token 2> /dev/null || true); fi
  [ -n "$tok" ] || rmig_fail "no GitHub token (INTELLIGENCE_DATA_TOKEN, GITHUB_TOKEN, GH_TOKEN or a logged-in gh) to read $RMIG_REPO"
  command -v git > /dev/null 2>&1 || rmig_fail "git is not installed"
  # git asks this script for the password; the script holds no secret, it prints the variable git's environment carries
  printf '#!/bin/sh\ncase "$1" in Username*) echo x-access-token;; *) printf "%%s\\n" "$WM_RMIG_TOKEN";; esac\n' > "$STAGE/askpass"
  chmod 700 "$STAGE/askpass"; mkdir -p "$g"
  if ! ( export WM_RMIG_TOKEN="$tok" GIT_ASKPASS="$STAGE/askpass" GIT_TERMINAL_PROMPT=0 GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
         unset GIT_TRACE GIT_TRACE_CURL GIT_CURL_VERBOSE GIT_TRACE_PACKET
         cd "$g" && git init -q && git config credential.helper '' && git remote add origin "https://github.com/$RMIG_REPO.git" \
           && git sparse-checkout set "$RMIG_PATH" \
           && git fetch -q --depth 1 --filter=blob:none origin "$ref" && git checkout -q FETCH_HEAD ) > "$STAGE/rmig-fetch.log" 2>&1; then
    rmig_fail "git could not fetch $RMIG_PATH of $RMIG_REPO at $ref: $(grep -v '^ *$' "$STAGE/rmig-fetch.log" | tail -n 2 | tr '\n' ' ')"
  fi
  RMIG_COMMIT=$(git -C "$g" rev-parse HEAD); RMIG_SRC="$g/$RMIG_PATH"; RMIG_FROM="fetched at $ref"; }
REQUIRE_PIN="${RMIG_REQUIRE_PIN:-}"
if [ -n "${RMIG_SRC_DIR:-}" ]; then
  [ -d "$RMIG_SRC_DIR/rmig" ] || rmig_fail "RMIG_SRC_DIR=$RMIG_SRC_DIR has no rmig/ folder"
  RMIG_SRC=$(cd "$RMIG_SRC_DIR" && pwd); RMIG_FROM="local folder"
  RMIG_COMMIT="${RMIG_SRC_COMMIT:-}"          # given, else the folder's git checkout, else unknown
  if [ -z "$RMIG_COMMIT" ]; then
    RMIG_COMMIT=$(git -C "$RMIG_SRC" rev-parse HEAD 2> /dev/null || true)
    if [[ "$RMIG_COMMIT" =~ ^[0-9a-f]{40}$ ]]; then
      [ -z "$(git -C "$RMIG_SRC" status --porcelain -- . 2> /dev/null)" ] || RMIG_FROM="local folder, with changes not committed"
    else RMIG_COMMIT=unknown; fi
  fi
else
  [ -n "${RMIG_REF:-}" ] || REQUIRE_PIN=1      # the default fetch takes the pinned tag: anything else there is refused
  rmig_fetch
fi
RC_=$(PYTHONDONTWRITEBYTECODE=1 python3 "$HERE/mig_helper.py" rmig-check "$RMIG_SRC" 2>&1) || rmig_fail "$RC_"
mkdir -p "$STAGE/p/ruleset-tool"
tar -C "$RMIG_SRC" --exclude=__pycache__ --exclude='*.pyc' -cf - rmig $(cd "$RMIG_SRC" && ls NOTICE LICENSE* 2> /dev/null) | tar -C "$STAGE/p/ruleset-tool" -xf -
( cd "$STAGE/p/ruleset-tool" && PYTHONDONTWRITEBYTECODE=1 python3 -m rmig --help > /dev/null 2>&1 ) || rmig_fail "the copy taken does not start (python3 -m rmig --help fails)"
RMIG_VERSION=$(cd "$STAGE/p/ruleset-tool" && PYTHONDONTWRITEBYTECODE=1 python3 -m rmig --version 2> /dev/null | sed -n 's/^rmig \([0-9A-Za-z.+-]*\)$/\1/p' | head -n1)
: "${RMIG_VERSION:=unknown}"
# the content fingerprint: every file of the copy taken (rmig/, NOTICE, LICENSE), as the manifest pins it; the SOURCE note
# written next is not part of it, so the same content gives the same fingerprint however it was taken
RMIG_FP=$(cd "$STAGE/p/ruleset-tool" && find . -type f ! -path "*/__pycache__/*" -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -c1-16)
if [ "$RMIG_COMMIT" = "$PIN_COMMIT" ] && [ "$RMIG_FP" = "$PIN_FP" ]; then
  RMIG_PIN=pinned
  [ "$RMIG_VERSION" = "$PIN_VERSION" ] || rmig_fail "the pinned commit $PIN_COMMIT says it is version $RMIG_VERSION, not $PIN_VERSION: correct manifest/builds.json"
  RMIG="$RMIG_REPO $RMIG_PATH $RMIG_VERSION at commit $RMIG_COMMIT (tag $PIN_TAG, the pinned version)"
else
  RMIG_PIN=override
  [ -z "$REQUIRE_PIN" ] || rmig_fail "$RMIG_REPO $RMIG_PATH at $PIN_TAG is now commit $RMIG_COMMIT, content fingerprint $RMIG_FP; the manifest pins commit $PIN_COMMIT, fingerprint $PIN_FP. Find out why the tag changed; the pin moves only by a change of manifest/builds.json"
  RMIG="$RMIG_REPO $RMIG_PATH $RMIG_VERSION at commit $RMIG_COMMIT ($RMIG_FROM), NOT the pinned version $PINNED_AS"
  echo "WARNING: this build embeds a ruleset tool that is not the pinned version: $RMIG_VERSION at commit $RMIG_COMMIT, content fingerprint $RMIG_FP ($RMIG_FROM); the manifest pins $PINNED_AS, fingerprint $PIN_FP. For testing only." >&2
fi
printf 'repository %s\npath %s\ncommit %s\nfrom %s\nversion %s\npin %s\npinned %s\n' "$RMIG_REPO" "$RMIG_PATH" "$RMIG_COMMIT" "$RMIG_FROM" "$RMIG_VERSION" "$RMIG_PIN" "$PINNED_AS" > "$STAGE/p/ruleset-tool/SOURCE"
FP=$(cd "$STAGE/p/src" && find . -type f ! -path "*/__pycache__/*" -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sed "s#  \./#  src/#" | sha256sum | cut -c1-16)
# --mode=go-w: no file of the payload is writable by its group or others, whatever the builder's umask or checkout modes
# (as root, tar -x keeps the modes it is given, and the run refuses a tool another user could change); the same tree
# then gives the same payload, byte for byte, under umask 002 and 022, as root or as another user. A umask that also
# takes away read or execute bits gives other modes: builder.sh sets umask 066, so the folders and files this build
# creates itself lose their group and other bits, and run as another user than root every file does too (tar -x applies
# the umask; as root it keeps the tree's modes). Those payloads differ from a umask 022 one, and from each other, in
# file modes only. The run extracts under umask 077 without the stored modes, so the tool on the target is the same.
( cd "$STAGE/p" && tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode=go-w -cf - * ) | gzip -n -9 > "$STAGE/payload.tgz"
SHA=$(sha256sum "$STAGE/payload.tgz" | cut -d' ' -f1)

{
cat <<'LAUNCHER' | sed -e "s|@FP@|$FP|" -e "s|@RMIG@|$RMIG|" -e "s|@RMIGC@|$RMIG_COMMIT|" -e "s|@RMIGV@|$RMIG_VERSION|" -e "s|@RMIGPIN@|$RMIG_PIN|" -e "s|@RMIGFP@|$RMIG_FP|" -e "s|@SHA@|$SHA|" -e "s|@IDENTITY@|$IDENTITY|" -e "s|@IDSHA@|$ID_SHA|"
#!/usr/bin/env bash
# wazuh-migrate.sh - any Wazuh 4.14.x to Wazuh 5.0.1 only, as one file, in two steps. As root on the
# Wazuh 4.14.x all-in-one, while it keeps running: `wazuh-migrate.sh export` writes one encrypted file (it asks for a
# passphrase). Install Wazuh 5.0.1 your own way, then as root on it: `wazuh-migrate.sh import FILE` loads it (it asks the passphrase, and in a terminal every
# question, Enter taking the recommended answer). Later, `wazuh-migrate.sh import --upgrade-agents` upgrades the agents.
#   --version     the tool fingerprint, the ruleset tool version and commit, and the identity tool it carries
#   --self-test   checks the embedded tool for damage (sha256, fingerprints, syntax); changes nothing
#   --help        the tool's own help (every command, the advanced ones included)
set -euo pipefail
WM_TOOL_FINGERPRINT="@FP@"
WM_RMIG="@RMIG@"
WM_RMIG_COMMIT="@RMIGC@"
WM_RMIG_VERSION="@RMIGV@"
WM_RMIG_PIN="@RMIGPIN@"
WM_RMIG_FP="@RMIGFP@"
WM_IDENTITY="@IDENTITY@"
WM_IDENTITY_SHA256="@IDSHA@"
WM_PAYLOAD_SHA256="@SHA@"
WM_FILE="$(readlink -f "$0")"
wm_extract() { # wm_extract <dir>: the embedded tool, checked against its sha256, into <dir>
  awk 'f{print} $0=="__WAZUH_MIGRATE_PAYLOAD__"{f=1}' "$WM_FILE" | base64 -d > "$1/payload.tgz"
  if [ "$(sha256sum "$1/payload.tgz" | cut -d' ' -f1)" != "$WM_PAYLOAD_SHA256" ]; then
    echo "wazuh-migrate.sh: the embedded tool does not match its sha256 ($WM_PAYLOAD_SHA256): the file is damaged or incomplete; get it again and check it against its published checksum" >&2
    return 1
  fi
  wm_untar "$1/payload.tgz" "$1" || return 1; rm -f "$1/payload.tgz"; }
wm_py() { # a Python 3.8 or later with what the tool uses: python3 on the PATH, else python3.13 to python3.8 there (a
  # package of that version leaves an older python3, as on RHEL 8), else the one Wazuh 5.0.1 or Wazuh 4.x includes (the
  # python3 of CentOS 7, RHEL 8 and Amazon Linux 2 is 3.6 or 3.7; WM_ROOT: tests only)
  local p
  for p in python3 python3.13 python3.12 python3.11 python3.10 python3.9 python3.8 \
           "${WM_ROOT:-}/var/wazuh-manager/framework/python/bin/python3" "${WM_ROOT:-}/var/ossec/framework/python/bin/python3"; do
    case "$p" in /*) [ -x "$p" ] || continue;; *) p=$(command -v "$p" 2>/dev/null) || continue;; esac
    if "$p" -I -c 'import sys; sys.exit(sys.version_info < (3, 8))' >/dev/null 2>&1 \
       && "$p" -I -c 'import hashlib, json, sqlite3, ssl, tarfile, zlib' >/dev/null 2>&1; then echo "$p"; return 0; fi
  done
  return 1; }
wm_untar() { # wm_untar <file.tgz> <dir>: with tar and gzip when the machine has them, else with python3's tarfile
  # (container images and minimal systems can lack tar and gzip). Owner-only modes whatever the archive says (as root,
  # tar keeps the archive's modes by default): the run refuses a tool file its group or others could change, its own
  # embedded copy included. -m: the files get the time of the unpacking (the payload is packed at time 0, which tar 1.26
  # warns about once per file)
  if command -v tar >/dev/null 2>&1 && command -v gzip >/dev/null 2>&1; then
    WM_UNPACKED=tar; ( umask 077; tar --no-same-permissions -m -xzf "$1" -C "$2" ); return; fi
  local py; py=$(wm_py) || { echo "wazuh-migrate.sh: this machine has no tar (with gzip) and no python3 to unpack the tool: install tar and gzip, or python3 3.8 or later" >&2; return 1; }
  WM_UNPACKED="python3 ($py; this machine has no tar or gzip)"
  ( umask 077; "$py" -I - "$1" "$2" <<'PY'
import os, sys, tarfile
src, dst = sys.argv[1], os.path.realpath(sys.argv[2])
with tarfile.open(src, "r:gz") as t:
    members = t.getmembers()
    for m in members:
        p = os.path.realpath(os.path.join(dst, m.name))
        if not (m.isreg() or m.isdir()) or not p.startswith(dst + os.sep):
            sys.exit("wazuh-migrate.sh: the embedded tool holds an unexpected entry: %s" % m.name)
        m.mode &= 0o700
    if hasattr(tarfile, "data_filter"):
        t.extractall(dst, members, filter="data")
    else:
        t.extractall(dst, members)
PY
  ); }
wm_fp() { ( cd "$1" && find . -type f ! -path "*/__pycache__/*" -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sed "s#  \./#  src/#" | sha256sum | cut -c1-16 ); }
case "${1:-}" in
  --version)
    echo "wazuh-migrate.sh $WM_TOOL_FINGERPRINT (tool fingerprint)"
    echo "ruleset tool $WM_RMIG: embedded"
    echo "identity tool $WM_IDENTITY"
    exit 0;;
  --self-test)
    d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
    wm_extract "$d" || exit 1
    echo "payload: sha256 $WM_PAYLOAD_SHA256 matches; unpacked with $WM_UNPACKED"
    py=$(wm_py) || { echo "self-test FAILED: this machine has no Python 3.8 or later to run the tool (the file itself is whole: its sha256 matches). Install a Python 3.8 or later package of this system: migration guide, \"Requirements\"" >&2; exit 1; }
    echo "python: $py ($("$py" -I -c 'import platform; print(platform.python_version())'))"
    fp=$(wm_fp "$d/src")
    [ "$fp" = "$WM_TOOL_FINGERPRINT" ] || { echo "self-test FAILED: the extracted tool's fingerprint is $fp, not $WM_TOOL_FINGERPRINT" >&2; exit 1; }
    echo "tool: fingerprint $fp matches"
    for f in $(cd "$d/src" && find . -name '*.sh'); do bash -n "$d/src/$f" || { echo "self-test FAILED: $f does not parse" >&2; exit 1; }; done
    "$py" -I -c 'import ast,sys; [ast.parse(open(f).read(), f) for f in sys.argv[1:]]' $(find "$d/src" -name '*.py') || { echo "self-test FAILED: a Python file does not parse" >&2; exit 1; }
    echo "scripts: every bash and Python file parses ($(find "$d/src" -name '*.sh' -o -name '*.py' | wc -l) files)"
    "$py" -I - "$d/src" << 'PY' || exit 1
import ast, os, sys
src, n = sys.argv[1], 0
for top, _, names in os.walk(src):
    for name in sorted(x for x in names if x.endswith(".py")):
        here = os.path.join(top, name)
        for c in ast.walk(ast.parse(open(here, encoding="utf-8").read())):
            # os.path.join(HERE, "file.json"), or CONV, the converter folder: a file of the tool, read by its name
            if not (isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "join" and len(c.args) > 1 and isinstance(c.args[0], ast.Name)
                    and c.args[0].id in ("HERE", "CONV") and all(isinstance(a, ast.Constant) for a in c.args[1:])):
                continue
            path = os.path.join(top, *(["converter"] if c.args[0].id == "CONV" else []), *(a.value for a in c.args[1:]))
            n += 1
            if not os.path.exists(path):
                sys.exit("self-test FAILED: %s reads %s, which is not in the file" % (os.path.relpath(here, src), os.path.relpath(path, src)))
print("reference files: every one the scripts name is in the file (%d)" % n)
PY
    [ -d "$d/ruleset-tool/rmig" ] || { echo "self-test FAILED: the ruleset tool is not in the file" >&2; exit 1; }
    fp=$( cd "$d/ruleset-tool" && find . -type f ! -path "*/__pycache__/*" ! -path ./SOURCE -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -c1-16 )
    [ "$fp" = "$WM_RMIG_FP" ] || { echo "self-test FAILED: the ruleset tool's fingerprint is $fp, not $WM_RMIG_FP" >&2; exit 1; }
    "$py" -I -c 'import ast,sys; [ast.parse(open(f).read(), f) for f in sys.argv[1:]]' $(find "$d/ruleset-tool" -name '*.py') || { echo "self-test FAILED: a Python file of the ruleset tool does not parse" >&2; exit 1; }
    echo "ruleset tool: $WM_RMIG, fingerprint $fp matches"
    if [ -f "$d/identity/wazuh-migrate-identity.py" ]; then
      [ "$(sha256sum "$d/identity/wazuh-migrate-identity.py" | cut -d' ' -f1)" = "$WM_IDENTITY_SHA256" ] || { echo "self-test FAILED: the identity tool's sha256 differs from the pinned one" >&2; exit 1; }
      echo "identity tool: $WM_IDENTITY"
    else echo "identity tool: $WM_IDENTITY"; fi
    echo "self-test passed"; exit 0;;
esac
base="${WAZUH_MIGRATE_TMP:-/root}"   # never /tmp: a reboot cleans it
{ [ -d "$base" ] && [ -w "$base" ]; } || base="$HOME"
wm_in_use() { # wm_in_use <dir>: a live process runs from <dir> (its command line or working directory is in it). A kill -9
  # of the tool leaves its children running (the agent upgrade, the alert copy or load); their folder must stay
  local q a w
  for q in /proc/[0-9]*; do
    a=$(tr '\0' '\n' 2>/dev/null < "$q/cmdline") || continue
    case "$a" in *"$1/"*) return 0;; esac
    w=$(readlink "$q/cwd" 2>/dev/null) || continue
    case "$w/" in "$1/"*) return 0;; esac
  done
  return 1; }
for old in "$base"/.wazuh-migrate.*; do   # the directories of runs killed before their exit (kill -9, a reboot)
  [ -d "$old" ] || continue; p=$(cat "$old/.pid" 2>/dev/null || echo 0)
  { [ "$p" -gt 0 ] && kill -0 "$p" 2>/dev/null; } || wm_in_use "$old" || rm -rf "$old"
done
WM_DIR=$(mktemp -d "$base/.wazuh-migrate.XXXXXX"); chmod 700 "$WM_DIR"; ( umask 077; echo $$ > "$WM_DIR/.pid" )
trap 'rm -rf "$WM_DIR"' EXIT
trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP
wm_extract "$WM_DIR"
# the tool calls python3: when the one on the PATH is older than 3.8 (or missing), the one wm_py found is put first
if WM_PY=$(wm_py) && [ "$WM_PY" != "$(command -v python3 2>/dev/null || true)" ]; then
  mkdir -p "$WM_DIR/bin"; ln -s "$WM_PY" "$WM_DIR/bin/python3"; export PATH="$WM_DIR/bin:$PATH"; fi
[ ! -f "$WM_DIR/identity/wazuh-migrate-identity.py" ] || export WM_IDENTITY_TOOL="$WM_DIR/identity/wazuh-migrate-identity.py"
[ ! -d "$WM_DIR/ruleset-tool/rmig" ] || export WM_RMIG_DIR="$WM_DIR/ruleset-tool" WM_RMIG_COMMIT WM_RMIG_VERSION WM_RMIG_PIN
export WM_SELF="${WM_SELF:-$0}" WM_ORIGIN_DIR="$(dirname "$WM_FILE")"
rc=0; bash "$WM_DIR/src/migrate.sh" "$@" || rc=$?
exit "$rc"
LAUNCHER
echo "__WAZUH_MIGRATE_PAYLOAD__"
base64 -w 76 "$STAGE/payload.tgz"
} > "$OUT.part"
chmod 755 "$OUT.part"; mv -f "$OUT.part" "$OUT"
echo "built $OUT: tool fingerprint $FP, payload sha256 ${SHA:0:16}, $(du -h "$OUT" | cut -f1); identity tool $IDENTITY; ruleset tool $RMIG, content fingerprint $RMIG_FP, embedded"
