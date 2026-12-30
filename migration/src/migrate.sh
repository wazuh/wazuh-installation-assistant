#!/usr/bin/env bash
# wazuh-migrate: migrates a Wazuh 4.14.x deployment to Wazuh 5.0.4 (to Wazuh 5.0.4 only): export, then import.
# Guide: "Migration guide" in the Wazuh 5.0.4 documentation. Run every command as root.
#
# Usage:
#   sudo ./migrate.sh export [OPTIONS]: on the Wazuh 4.x all-in-one, or the 4.x cluster's master
#   sudo ./migrate.sh import [FILE] [OPTIONS]: on the Wazuh 5.0.4 all-in-one, or the 5.0.4 cluster's master (without
#        FILE, it finds the export file in this folder, in /root or in a user's home)
#   sudo ./migrate.sh import --upgrade-agents [OPTIONS]: on the same machine, once your agents are connected to it
#   sudo ./migrate.sh import --rules-on: on the same machine, switch on the rules an import loaded but left off
#
# Options:
#   --only PARTS               only these parts: agents,users,settings,ruleset,dashboards,alerts,archives
#   -o, --output FILE          export: write the file there
#   --passphrase-file FILE     read the passphrase from FILE (yours, chmod 600)
#   --alerts-retention TIME    import: keep the old alerts this many days, for example 400d
#   --archives-retention TIME  import: the same, for the old archives
#   --packages LOCATION        --upgrade-agents: where the agent packages are (a URL or an artifact_urls.yaml)
#   --agents-moved ID,ID       --upgrade-agents: the agents whose manager address you changed on the agent
#   --node-address NODE=ADDR   --upgrade-agents: ADDR reaches only the Wazuh 5.0.4 manager node NODE
#   --ask, --prompt            ask every question at the terminal
#   --no-prompt                ask nothing: open questions go into the decisions file (exit 3)
#   --decisions FILE           the decisions file to use
#   --verbose, --quiet         every line on the screen, or the short screen only
#   --version                  the tool's version
#   --self-test                check wazuh-migrate.sh for damage (the one-file tool only)
#   -h, --help                 this help
#
# Variables go after sudo: sudo NAME=VALUE ... (guide, "Migration tool reference" > "Environment variables").
# Exit codes: 0 done, 1 failed, 2 refused (nothing changed), 3 a question is open, 4 stopped part-way or some agents
# stay on Wazuh 4.x, 130 stopped with Ctrl-C.
#
set -Eeuo pipefail
export PYTHONDONTWRITEBYTECODE=1   # E14: no Python cache file is written anywhere, 4.x's own Python under /var/ossec included
declare -A NX_GIVEN=(); for _v in V4_INSTALL_FILES_TAR IDENTITY_TOOL RMIG_DIR; do [ -z "${!_v:-}" ] || NX_GIVEN[$_v]=1; done   # set by the person, not defaults

############ Values the user may set; none is required ###########################################
# Product paths are fixed; WM_ROOT (tests only) puts them under another directory.
R="${WM_ROOT:-}"
# The tool's own folder on each host: export work, import state, logs, the decisions file. Root only (700).
WAZUH_MIGRATE_HOME="${WAZUH_MIGRATE_HOME:-/root/wazuh-migrate}"
# Export: wazuh-install-files.tar of the 4.x assistant (the indexer admin and Server API passwords); asked if not found.
V4_INSTALL_FILES_TAR="${V4_INSTALL_FILES_TAR:-/root/wazuh-install-files.tar}"
# Export: wazuh-migrate-identity.py (wazuh/wazuh 5.0, tools/migration). The one-file tool carries it.
IDENTITY_TOOL="${IDENTITY_TOOL:-${WM_IDENTITY_TOOL:-/root/mig-tools/wazuh-migrate-identity.py}}"
# Import of the ruleset: the ruleset migration tool directory (wazuh/intelligence-data, tools/ruleset-migration). The
# one-file tool carries it (WM_RMIG_DIR); RMIG_DIR names another copy.
RMIG_DIR="${RMIG_DIR:-${WM_RMIG_DIR:-/root/ruleset-migration}}"
RMIG_FINDINGS="${RMIG_FINDINGS:-all}"            # rmig --findings: all (every 4.x rule at or above the 4.x alert level a detection rule) or mitre
RMIG_ENGINE_LIMITS="${RMIG_ENGINE_LIMITS:-}"     # rmig --engine-limit NAME=N, space separated
RMIG_DECISIONS="${RMIG_DECISIONS:-}"             # rmig's own decisions.json, instead of the decisions file's "ruleset"
RMIG_ENGINE_HELPERS="${RMIG_ENGINE_HELPERS:-}"   # empty: from the installed Wazuh 5.0.4 build
RMIG_SAMPLES="${RMIG_SAMPLES:-}"
# Import of the alerts and archives: how long they are kept, counted from the newest day each monthly index holds
# (30d: days only, at least 1). Empty: the retention 4.x had (its ISM policies' delete age); when none deleted them,
# "none": every month loaded and kept, as on 4.x.
HISTORY_RETENTION="${HISTORY_RETENTION:-}"
ARCHIVES_RETENTION="${ARCHIVES_RETENTION:-}"
ACCEPT_ROLE_LOSS="${ACCEPT_ROLE_LOSS:-0}"        # 1: switch the old alerts on although some indexer roles lose access
IDENTITY_LIMIT_MODE="${IDENTITY_LIMIT_MODE:-raise}"   # the Server API request limit during the agent import (raise|stock)
_np=$(nproc 2>/dev/null || echo 2); _hp=$(( _np / 2 )); [ "$_hp" -ge 1 ] || _hp=1; [ "$_hp" -le 8 ] || _hp=8
HISTORY_PROCS="${HISTORY_PROCS:-$_hp}"           # processes shaping the old alerts at import
# --upgrade-agents: where the Wazuh 5.0.4 manager fetches agent packages (development builds only; empty for a release)
WPK_REPO="${WPK_REPO-}"
# the Wazuh 5.0.4 manager's own agent package location, used when no <wpk_repository> is set: nothing to set for it
WPK_DEFAULT=packages.wazuh.com/production/5.x/wpk/
FEED_WAIT_MAX="${FEED_WAIT_MAX:-0}"              # seconds to wait for the vulnerability feed after the upgrade (0: report only)
PACKAGES_GIVEN="${PACKAGES_GIVEN:-0}"
ASK_GIVEN="${ASK_GIVEN:-0}"
FORCE_BUILDS="${FORCE_BUILDS:-0}"                # 1: go on with an identity tool that is not the pinned file
FLEET_ARGS="${FLEET_ARGS:-}"; AGENTS_MOVED="${AGENTS_MOVED:-}"; AGENTS_MOVED_BARE="${AGENTS_MOVED_BARE:-}"; NODE_ADDRESSES="${NODE_ADDRESSES:-}"
WORK_DIR="${WORK_DIR:-$WAZUH_MIGRATE_HOME/work}"
# A cluster: the dashboard's address when the tool cannot find it (https://ADDRESS[:PORT]); the SSH client
DASHBOARD4_URL="${DASHBOARD4_URL:-}"
DASHBOARD5_URL="${DASHBOARD5_URL:-}"
MIG_SSH="${MIG_SSH:-ssh}"

SELF="$(readlink -f "$0")"
ME="${WM_SELF:-$0}"   # how the person runs this tool (the one-file tool passes its own name)
# "bash wazuh-migrate.sh" from its folder: every command the tool says starts with ./, so that it works as printed
case "$ME" in */*) ;; *) [ ! -f "$ME" ] || ME="./$ME";; esac
RUN_T0="${RUN_T0:-$(date +%s)}"; export RUN_T0   # E15: the secret sweep searches only what this run wrote
HERE="$(dirname "$SELF")"
V4=$R/var/ossec; V5=$R/var/wazuh-manager; V5ETC=$R/etc/wazuh-manager
IDXETC="${IDXETC:-$R/etc/wazuh-indexer}"   # the indexer's certificates and published passwords (a cluster: a private copy)
IMPORT_HOME="$WAZUH_MIGRATE_HOME/import"; export IMPORT_HOME
MIG_SECRET_TMP="$IMPORT_HOME/work/private-tmp"; export MIG_SECRET_TMP   # the import's temporary copies that can hold a secret
PART_ORDER=(agents users settings ruleset dashboards alerts archives)
# Directories the 4.x removal deletes, and places a reboot empties: the export file is never written there.
UNSAFE_PATHS=(/var/ossec /var/lib/wazuh-indexer /etc/wazuh-indexer /usr/share/wazuh-indexer /var/log/wazuh-indexer
              /etc/wazuh-dashboard /usr/share/wazuh-dashboard /var/lib/wazuh-dashboard /run/wazuh-dashboard
              /etc/filebeat /var/lib/filebeat /usr/share/filebeat /var/log/filebeat
              /var/wazuh-manager /etc/wazuh-manager /tmp /var/tmp /run /dev/shm)

usage() { local u; u=$(sed -n '2,/^set -Eeuo/p' "$SELF" | sed '$d' | sed 's/^# \{0,1\}//'); echo "${u//.\/migrate.sh/$ME}"; }
# The tool's fingerprint: every file of this tree as "src/<path>" with its sha256, in C-locale order, hashed
tool_fingerprint() { ( cd "$HERE" && find . -type f ! -path "*/__pycache__/*" -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sed "s#  \./#  src/#" | sha256sum | cut -c1-16 ); }
version() {
  echo "wazuh-migrate $(tool_fingerprint) (tool fingerprint, LC_ALL=C form)"
  python3 -I -c 'import json,sys; m=json.load(open(sys.argv[1])); import os; i=m.get("identity_tool",{}); r=m.get("ruleset_tool",{}); e=os.environ.get
pin="%s (tag %s, commit %s)" % (r.get("version"), r.get("tag"), r.get("commit"))
rm=("%s at commit %s, %s" % (e("WM_RMIG_VERSION") or "version unknown", e("WM_RMIG_COMMIT"), "the pinned version" if e("WM_RMIG_PIN") == "pinned" else "NOT the pinned version " + pin)) if e("WM_RMIG_COMMIT") else "not carried (run from the source tree; the build pins %s)" % pin
print("export format %s; ruleset tool (rmig) %s; identity tool %s at %s" % (m.get("export_format", 1), rm, i.get("path","tools/migration/wazuh-migrate-identity.py"), i.get("commit","not pinned")))' "$HERE/manifest/builds.json"
}

# ------------------------------------------------------------------------------------------------ arguments
RUN_ARGS=("$@")   # the command as the person ran it: the "run the same command again" lines repeat it whole
CMD="${1:-}"; [ $# -eq 0 ] || shift
ONLY="${ONLY:-}"; OUT_FILE="${OUT_FILE:-}"; IN_FILE="${IN_FILE:-}"; PASSFILE="${PASSFILE:-}"; UPGRADE="${UPGRADE:-0}"; RULES_ON="${RULES_ON:-0}"
NX_PROMPT="${NX_PROMPT:-}"; NX_QUIET="${NX_QUIET:-}"
case "$CMD" in
  --version) version; exit 0;;
  -h|--help|help) usage; exit 0;;
  export|import) while [ $# -gt 0 ]; do case "$1" in
      --only) ONLY="${2:-}"; shift;; --only=*) ONLY="${1#*=}";;
      -o|--output) OUT_FILE="${2:-}"; shift;; --output=*) OUT_FILE="${1#*=}";;
      --passphrase-file) PASSFILE="${2:-}"; shift;; --passphrase-file=*) PASSFILE="${1#*=}";;
      --decisions) MIGRATION_DECISIONS="${2:-}"; shift;; --decisions=*) MIGRATION_DECISIONS="${1#*=}";;
      --upgrade-agents) UPGRADE=1;;
      --rules-on) RULES_ON=1;;
      # E17-cluster-rpm P1: the agents the person moved, by ID (what a 4.x agent dials cannot be read on Wazuh 5.0.4)
      --agents-moved) if [[ "${2:-}" =~ ^[0-9]+(,[0-9]+)*$ ]]; then AGENTS_MOVED="${AGENTS_MOVED:+$AGENTS_MOVED,}$2"; shift; else AGENTS_MOVED_BARE=1; fi;;
      --agents-moved=*) AGENTS_MOVED="${AGENTS_MOVED:+$AGENTS_MOVED,}${1#*=}";;
      # an address that reaches only one Wazuh 5.0.4 manager node, which this master cannot resolve (fleet-upgrade.py)
      --node-address) [[ "${2:-}" =~ ^[^=[:space:]]+=[^=[:space:]]+$ ]] || { echo "--node-address needs NODE=ADDR, for example --node-address worker-1=wazuh-worker.example.com (see $ME --help)" >&2; exit 2; }
        NODE_ADDRESSES="${NODE_ADDRESSES:+$NODE_ADDRESSES }$2"; shift;;
      --node-address=*) [[ "${1#*=}" =~ ^[^=[:space:]]+=[^=[:space:]]+$ ]] || { echo "--node-address needs NODE=ADDR (see $ME --help)" >&2; exit 2; }
        NODE_ADDRESSES="${NODE_ADDRESSES:+$NODE_ADDRESSES }${1#*=}";;
      --packages) WPK_REPO="${2:-}"; PACKAGES_GIVEN=1; shift;; --packages=*) WPK_REPO="${1#*=}"; PACKAGES_GIVEN=1;;
      --alerts-retention) HISTORY_RETENTION="${2:-}"; shift;; --alerts-retention=*) HISTORY_RETENTION="${1#*=}";;
      --archives-retention) ARCHIVES_RETENTION="${2:-}"; shift;; --archives-retention=*) ARCHIVES_RETENTION="${1#*=}";;
      --no-prompt) NX_PROMPT=0;; --prompt|--ask) NX_PROMPT=1; ASK_GIVEN=1;; --verbose) NX_QUIET=0;; --quiet) NX_QUIET=1;;
      -h|--help) usage; exit 0;;
      -*) echo "unknown option $1 (see $ME --help)" >&2; exit 2;;
      *) if [ "$CMD" = import ] && [ -z "$IN_FILE" ]; then IN_FILE="$1"; else echo "unexpected argument $1 (see $ME --help)" >&2; exit 2; fi;;
    esac; shift; done;;
  __step|__export|__import|__plan|__upgrade|__node|__rsh) ;;   # internal: a child of the run, a node's own work
  "") usage; exit 2;;
  *) echo "unknown command $CMD: use export or import (see $ME --help)" >&2; exit 2;;
esac
# the retention of the old alerts and archives: a whole number of days, at least 1, refused before anything ("1m" was one
# minute and "0d" was taken: either deleted every month already loaded within minutes)
if [ "$CMD" = import ]; then for _v in HISTORY_RETENTION ARCHIVES_RETENTION; do
  if [ -n "${!_v}" ] && ! [[ "${!_v}" =~ ^[1-9][0-9]*d$ ]]; then
    echo "--$([ "$_v" = HISTORY_RETENTION ] && echo alerts || echo archives)-retention takes a number of days, at least 1, for example 400d (given: ${!_v}). Nothing was changed." >&2; exit 2; fi
done; fi
# the Wazuh 4.x Server API: on the port its api.yaml sets (55000 when it sets none)
if [ "$CMD" = export ] && [ -z "${API4_URL:-}" ]; then
  _p=$(sed -n -E 's/^port:[[:space:]]*"?([0-9]+)"?[[:space:]]*(#.*)?$/\1/p' "$R/var/ossec/api/configuration/api.yaml" 2>/dev/null | head -n1) || _p=""
  API4_URL="https://localhost:${_p:-55000}"; export API4_URL; fi
# the decisions file: the questions of a run and their answers (export: only where an input is; import: every question)
if [ -z "${MIGRATION_DECISIONS:-}" ]; then
  if [ "$CMD" = export ]; then MIGRATION_DECISIONS="$WAZUH_MIGRATE_HOME/export-decisions.json"; else MIGRATION_DECISIONS="$IMPORT_HOME/decisions.json"; fi
fi
# J-A (user test, 2026-11-30): the default run asks nothing it can decide: it takes its recommended answer for each question
# and lists what was not migrated at the end; only what it cannot guess (a path, a cluster's SSH access) is asked at the
# terminal (without one, the run stops with exit 3 on it). The terminal is the controlling one, as for the passphrase: a
# run whose output goes to a pipe or a file (| tee) still asks there (ask_terminal.py open_terminal); cron, a CI job or
# ssh without -t have none. --ask asks every question at the prompt as before; --no-prompt
# stops with exit 3 on every question (the decisions file, for scripts). When the output is a terminal the console is
# short (the detail goes to the log and the report); --verbose prints everything.
if [ -z "$NX_PROMPT" ]; then NX_PROMPT=auto; fi
if [ -z "$NX_QUIET" ]; then if [ -t 1 ]; then NX_QUIET=1; else NX_QUIET=0; fi; fi
export WAZUH_MIGRATE_HOME WM_ROOT V4_INSTALL_FILES_TAR IDENTITY_TOOL RMIG_DIR RMIG_FINDINGS RMIG_ENGINE_LIMITS RMIG_DECISIONS \
       RMIG_ENGINE_HELPERS RMIG_SAMPLES HISTORY_RETENTION ARCHIVES_RETENTION ACCEPT_ROLE_LOSS IDENTITY_LIMIT_MODE HISTORY_PROCS \
       WPK_REPO FEED_WAIT_MAX FORCE_BUILDS FLEET_ARGS AGENTS_MOVED AGENTS_MOVED_BARE NODE_ADDRESSES WORK_DIR MIGRATION_DECISIONS ONLY OUT_FILE IN_FILE PASSFILE UPGRADE RULES_ON NX_PROMPT NX_QUIET \
       DASHBOARD4_URL DASHBOARD5_URL MIG_SSH IDXETC PACKAGES_GIVEN ASK_GIVEN

# ------------------------------------------------------------------------------------------------ the steps
ts()   { date -u +%Y-%m-%dT%H:%M:%SZ; }
log()  { printf '[%s] %s\n' "$(ts)" "$*"; }
die()  { log "FATAL: $*"; exit 1; }
refuse() { log "REFUSED: $*"; exit 2; }   # nothing was changed
# This machine's short name and its addresses. Minimal systems and containers can lack the hostname command: the
# kernel's own name and the ip command stand in, so neither fails (an empty or missing answer never stops a run).
host_short() { local h=""
  h=$(hostname -s 2>/dev/null) || h=""
  [ -n "$h" ] || h=$(cat /proc/sys/kernel/hostname 2>/dev/null) || h=""
  [ -n "$h" ] || h=$(uname -n 2>/dev/null) || h=""
  [ -n "$h" ] || h=$(cat /etc/hostname 2>/dev/null) || h=""
  [ -n "$h" ] || h=$(python3 -I -c 'import socket; print(socket.gethostname())' 2>/dev/null) || h=""
  h=${h%%.*}; h=${h//[[:space:]]/}; printf '%s\n' "${h:-localhost}"; }
host_fqdn() { local h=""; h=$(hostname -f 2>/dev/null) || h=""; [ -n "$h" ] || h=$(uname -n 2>/dev/null) || h=""; printf '%s\n' "$h"; }
host_ips() { local a=""   # every address of this machine, space separated (empty when none can be read)
  a=$(hostname -I 2>/dev/null) || a=""
  [ -n "${a//[[:space:]]/}" ] || a=$(ip -o addr show scope global 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $4}') || a=""
  echo $a; }
host_ip() { local a; a=$(host_ips); printf '%s\n' "${a%% *}"; }
host_nets() { ip -o addr show scope global 2>/dev/null | awk '{print $4}' | paste -sd ' ' || true; }   # "198.51.100.30/24 ..."
# A Docker, Podman or Kubernetes container that systemd does not run: Wazuh there runs from images, not from packages
# and system services, so the tool does not migrate it (the Docker and Kubernetes guides do). A container that boots
# systemd, as a machine does, is not refused.
in_container() {
  { [ -e "$R/.dockerenv" ] || [ -e "$R/run/.containerenv" ] || [ -d "$R/var/run/secrets/kubernetes.io" ] \
    || { [ -z "$R" ] && [ -n "${KUBERNETES_SERVICE_HOST:-}" ]; }; } && [ ! -d "$R/run/systemd/system" ]; }
NOT_HERE="Wazuh in Docker or Kubernetes is not migrated with this tool: see the migration guide, \"Migrating Docker and Kubernetes deployments\""
container_check() { # before anything else runs (the image may have no python3): one plain line, nothing changed
  in_container || return 0
  echo "Not started: this machine is a container. The tool runs where Wazuh is installed from packages and runs as system services. $NOT_HERE. Nothing was changed."
  exit 2; }
mark() { sync; stamp "$1"; }   # what the step wrote is on disk before its marker exists
stamp() { local f="$STATE/$1" t="$STATE/.$1.tmp"
  printf '%s\n' "$(ts)" > "$t"; sync "$t" 2>/dev/null || sync; mv -f "$t" "$f"; sync "$STATE" 2>/dev/null || sync; }
done_() { [ -e "$STATE/$1" ]; }
jr()   { # jr <step> <event> [detail]: one journal line
  python3 -I - "$JOURNAL" "$1" "$2" "${3:-}" <<'EOF'
import json, sys, time
open(sys.argv[1], "a").write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "step": sys.argv[2], "event": sys.argv[3], "detail": sys.argv[4]}) + "\n")
EOF
}
result() { # result <step> <rc> <start-epoch> <description>
  python3 -I - "$RESULTS/$1.json" "$1" "$2" "$3" "$4" <<'EOF'
import json, sys, time
p, step, rc, t0, d = sys.argv[1:6]
tail = ""
try: tail = open(p[:-5] + ".log", errors="replace").read()[-1500:]
except OSError: pass
json.dump({"step": step, "description": d, "exit": int(rc), "result": "ok" if rc == "0" else ("question" if rc == "3" else "failed"), "started_epoch": int(t0),
           "ended": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "seconds": int(time.time()) - int(t0), "output_tail": tail},
          open(p, "w"), indent=1)
EOF
}
# A step body that errexit ends names the command and the line that failed, in the step's log
STEP_ERR_TRAP='rc_=$?; [ "$BASHPID" != "$$" ] || [ "$rc_" = 3 ] || echo "STEP STOPPED: the command \"${BASH_COMMAND%%$'"'"'\n'"'"'*}\" exited $rc_ (line $LINENO of ${BASH_SOURCE[0]##*/}${FUNCNAME[0]:+, in ${FUNCNAME[0]}})" >&2'
# An error the tool did not expect (a command that failed outside a step, with errexit on): where it happened is always said.
# In a child (the steps' run) one "RUN STOPPED: " line goes to the run's log, which the run's own stop line reads; in the
# command itself the stop line is said on the screen at once. Not when errexit is off (set +e) or in a subshell: the
# caller handles the result there. A subshell is told by its own process ID: bash 4.2 (CentOS 7, Amazon Linux 2) leaves
# BASH_SUBSHELL at 0 in a process substitution, where a failed `tail` read through `< <(...)` said "Stopped" while the
# run went on
RUN_ERR_TRAP='rc_=$?; case $- in *e*) [ "$BASHPID" != "$$" ] || [ "$rc_" = 3 ] || unexpected_stop "$rc_" "$LINENO" "${FUNCNAME[0]:-the main part}" "${BASH_COMMAND%%$'"'"'\n'"'"'*}";; esac'
unexpected_stop() { # unexpected_stop <exit> <line> <function> <command>
  local w="exit $1 at line $2 of ${SELF##*/}, in $3"
  case "$CMD" in
    __*) printf 'RUN STOPPED: %s: the command "%s"\n' "$w" "$(cut -c1-300 <<<"$4")" >&2;;
    *) trap - ERR
       [ -z "${RUNLOG:-}" ] || printf '[%s] RUN STOPPED: %s: the command "%s"\n' "$(ts)" "$w" "$(cut -c1-300 <<<"$4")" >> "$RUNLOG" 2>/dev/null || true
       say "Stopped: the tool met an error it did not expect ($w).${RUNLOG:+ Its log: $RUNLOG}"
       say "   $(rerun_words "Run the same command again: what is done is not done again.") If it stops at the same place, the log names the command that failed.";;
  esac; }
step() { # step <marker> <description> <function>: run once, skip when the marker exists; result file and journal either way.
  # The body runs in a fresh bash process with errexit (a function reached from an if, a "!" or an && list would run
  # with errexit off); a failed step ends the run.
  local m=$1 d=$2 f=$3 rc t0
  if done_ "$m"; then log "  skip  $d (done $(cat "$STATE/$m"))"; jr "$m" skip; return 0; fi
  log "  step  $d"
  jr "$m" begin "$d"; t0=$(date +%s); rm -f "$RESULTS/$m.plain" "$RESULTS/$m.same"
  rc=0; STEP_MARK=$m bash "$SELF" __step "$f" 2>&1 | tee "$RESULTS/$m.log" || rc=${PIPESTATUS[0]}
  result "$m" "$rc" "$t0" "$d"
  if [ "$rc" = 3 ]; then jr "$m" question "exit 3"; log "  stop  $d: a question is open (in the decisions file)"; trap - ERR; exit 3; fi
  if [ "$rc" != 0 ]; then jr "$m" fail "exit $rc"; log "  FAIL  $d (exit $rc); see $RESULTS/$m.log"
    grep -h '^STEP STOPPED: \|\] STEP STOPPED: ' "$RESULTS/$m.log" 2>/dev/null | tail -n1 | sed 's/^.*STEP STOPPED: /        stopped at: /' || true
    trap - ERR; exit "$rc"; fi
  mark "$m"; jr "$m" end "$(( $(date +%s) - t0 )) s"
  # E16-cluster-deb: a step that found its part as it was says so (the console does not say "applied" over it)
  if [ -e "$RESULTS/$m.same" ]; then log "  done  $d ($(( $(date +%s) - t0 )) s, unchanged)"; else log "  done  $d ($(( $(date +%s) - t0 )) s)"; fi
}
same_note() { [ -n "${STEP_MARK:-}" ] && [ -n "${RESULTS:-}" ] && : > "$RESULTS/$STEP_MARK.same" || true; }   # this step changed nothing
stop_words() { # stop_words "<what happened>" "<what to do>": what the screen says when this step stops, in plain words
  # (its log keeps the detail); with it, a stop that a rerun would meet again proposes what helps instead (E15)
  [ -n "${STEP_MARK:-}" ] && [ -n "${RESULTS:-}" ] || return 0
  { printf 'SAY\t%s\n' "$1"; [ -z "${2:-}" ] || printf 'DO\t%s\n' "$2"; } > "$RESULTS/$STEP_MARK.plain"; }
run_order() { # B12 (E24-events): the selected parts in the order the import loads them (the agents after the rules)
  local p; for p in users settings ruleset agents dashboards alerts archives; do ! part_on "$p" || printf '%s ' "$p"; done; }
parts_after() { # parts_after <part>: the selected parts the import loads after it, comma separated
  local p out="" on=0; for p in $(run_order); do [ "$on" = 1 ] && out+="${out:+,}$p"; [ "$p" = "$1" ] && on=1; done; echo "$out"; }
if [ "$CMD" = __step ]; then QSTEP_OPEN="${QSTEP_OPEN:-}"; else QSTEP_OPEN=""; fi   # a step sees the questions its phase has open so far
qstep() { # a step that may ask (exit 3): the steps after it still run, so the questions of a phase come in one round
  local rc=0; ( step "$@" ) || rc=$?
  [ "$rc" = 0 ] && return 0
  if [ "$rc" = 3 ]; then QSTEP_OPEN="${QSTEP_OPEN:+$QSTEP_OPEN; }$2"; export QSTEP_OPEN; return 0; fi
  trap - ERR; exit "$rc"; }
qstep_end() { [ -z "$QSTEP_OPEN" ] && return 0
  log "  stop  questions are open ($QSTEP_OPEN): every one is in the decisions file; nothing was loaded yet"; trap - ERR; exit 3; }
stagep() { # the program of a stage: this tree's; a fake host (tests) puts a stand-in for a networked stage in WM_FAKE
  if [ -n "${WM_FAKE:-}" ] && [ -e "$WM_FAKE/$1" ]; then echo "$WM_FAKE/$1"; else echo "$HERE/$1"; fi; }
HELPER="$(stagep mig_helper.py)"
part_on() { [[ " $PARTS_SEL " == *" $1 "* ]]; }   # the part is selected in this run (and, at import, in the file)

# ------------------------------------------------------------------------------------------------ host helpers
if command -v apt-get >/dev/null 2>&1 && command -v dpkg-query >/dev/null 2>&1; then PKGFAM=deb; else PKGFAM=rpm; fi
pkgver() { if [ "$PKGFAM" = deb ]; then { dpkg-query -W -f='${db:Status-Status} ${Version}' "$1" 2>/dev/null || true; } | awk '$1=="installed"{print $2}'
           else rpm -q --qf '%{VERSION}-%{RELEASE}\n' "$1" 2>/dev/null | grep -v 'not installed' | head -n1 || true; fi; }
v4pw()  { tar -axf "$1" wazuh-install-files/wazuh-passwords.txt -O 2>/dev/null | grep -P "'$2'" -A1 | sed -n "2s/.*password: '\(.*\)'/\1/p"; }
v5env() { sed -n "s/^$2=//p" "$1" | head -n1 | sed "s/^'\(.*\)'$/\1/"; }
# the indexer address: the assistant's all-in-one listens on loopback; an Ansible-made one on the host's own address
idxhost() { [ -z "${IDX_HOST:-}" ] || { echo "$IDX_HOST"; return; }   # a cluster: the indexer node's address
            local h; h=$(sed -n "s/^network.host:[[:space:]]*['\"]\{0,1\}\([^'\"]*\)['\"]\{0,1\}[[:space:]]*$/\1/p" $R/etc/wazuh-indexer/opensearch.yml 2>/dev/null) || h=""; h=${h%%$'\n'*}
            case "$h" in ""|0.0.0.0|127.0.0.1|localhost|_local_*|"["*) echo 127.0.0.1;; *) echo "$h";; esac; }
# a password goes to curl through a configuration read from a pipe, never on its command line (the process list)
curl_user() { printf 'user = "%s"\n' "$(printf '%s' "$1" | sed 's/[\\"]/\\&/g')"; }
idx4() { local m=$1 p=$2; shift 2
  # a cluster's indexer node (another host): every call goes through the helper, which checks the node's certificate
  # with the deployment's CA (MIG_REMOTE_CA once it is here, else another on this host) or refuses before any password
  # is sent; never curl -k with the admin password to another host
  if [ -n "${IDX_HOST:-}" ]; then
    if [ "$m" = GET ] && [ $# = 0 ]; then MIG_IDX_URL="https://$IDX_HOST:9200" python3 "$HELPER" idx4-get "$p"; return; fi
    echo "idx4: $m $p with options is not sent to the indexer node $IDX_HOST (only checked GET requests are)" >&2; return 1; fi
  curl -sS -k -K <(curl_user "admin:$V4_INDEXER_ADMIN_PASSWORD") -X "$m" "https://$(idxhost):9200$p" -H 'Content-Type: application/json' "$@"; }
idx5pw() { v5env "$IDXETC/export/credentials.env" WAZUH_INDEXER_ADMIN_PASSWORD; }
idx5() { local m=$1 p=$2; shift 2; curl -sS --cacert "$IDXETC/certs/root-ca.pem" -K <(curl_user "admin:$(idx5pw)") -X "$m" "https://$(idxhost):9200$p" -H 'Content-Type: application/json' "$@"; }
api5pw() { v5env $V5ETC/export/credentials.env WAZUH_MANAGER_API_PASSWORD; }
idx_status() { # idx_status <idx4|idx5> [INDICES[?QUERY]]: the health of the whole cluster, or of these indices only
  "$1" GET "/_cluster/health${2:+/$2}" 2>/dev/null | python3 -I -c 'import json,sys
try: print(json.load(sys.stdin).get("status") or "")
except Exception: print("")' || true; }
red_indices() { # red_indices <idx4|idx5> [INDICES]: the red ones among them (all of the cluster's without), comma separated
  "$1" GET "/_cat/indices${2:+/$2}?health=red&h=index&expand_wildcards=all" 2>/dev/null | awk 'NF {print $1}' | grep -v '^[{[]' | sort | paste -sd, - | sed 's/,/, /g' || true; }
idx_ready() { # idx_ready <idx4|idx5> [INDICES]: 0 once the indexer answers green or yellow, for these indices only when given
  # (an index the step does not read, red, does not hold it back); waits up to IDX_WAIT_SECS; 1, in plain words, when not
  local i st="" n=$(( (${IDX_WAIT_SECS:-300} + 4) / 5 )) said="" red
  for i in $(seq 1 "$n"); do
    st=$(idx_status "$1" "${2:-}")
    case "$st" in green|yellow) [ -z "$said" ] || echo "the indexer answers (cluster $st): going on"; return 0;; esac
    if [ -z "$said" ]; then said=1; echo "the indexer is not answering yet${st:+ (cluster $st)}: waiting for it, up to ${IDX_WAIT_SECS:-300} s"; fi
    [ "$i" = "$n" ] || sleep "${IDX_WAIT_STEP:-5}"
  done
  if [ "$st" = red ]; then   # a red index does not turn green by waiting: named, to be fixed first
    red=$(red_indices "$1" "${2:-}"); if [ -n "$red" ]; then red="these indices are red: $red"; else red="some indices are red"; fi
    echo "the indexer answers, but $red: nothing is lost, but a red index stays red until its shards are placed again: fix them on the indexer first (GET _cluster/allocation/explain says why), then run the same command again"; return 1; fi
  echo "the indexer is not answering${st:+ (cluster $st)}: nothing is lost; run the same command in a minute"; return 1; }
wait_api5() { local i; for i in $(seq 1 "${1:-60}"); do curl -sk -o /dev/null -m 5 https://localhost:55000/ && return 0; sleep "${API5_WAIT_STEP:-3}"; done; return 1; }
wait_clusterd() { # after a manager restart "ready" also means the cluster daemon answers
  local i out
  [ -x $V5/bin/cluster_control ] || return 0
  for i in $(seq 1 ${CLUSTERD_TRIES:-15}); do
    out=$(timeout 30 $V5/bin/cluster_control -l 2>&1) && return 0
    grep -qi "disabled" <<<"$out" && return 0
    sleep 30
  done
  echo "the cluster daemon does not answer (cluster_control -l): $(tail -n 1 <<<"$out")"; return 1
}
manager5_up() { # the Wazuh 5.0.4 unit stays "active" after an unclean stop with every daemon dead: look at the daemons
  local st; st=$($V5/bin/wazuh-manager-control status 2>/dev/null || true)
  if ! grep -q "not running" <<<"$st"; then
    wait_api5 "${API5_WAIT_TRIES:-20}" && { wait_clusterd; return; }
    echo "the Wazuh 5.0.4 manager's daemons are running but the Server API did not answer on https://localhost:55000/ within the wait: restarting the unit"
  else
    echo "the Wazuh 5.0.4 manager's daemons are not running (an unclean stop): restarting it"; grep "not running" <<<"$st" | tr '\n' ' '; echo
  fi
  systemctl restart wazuh-manager
  wait_api5 || { echo "the Server API does not answer after the restart"; return 1; }
  wait_clusterd
}
load_v4_passwords() {
  export V4_INDEXER_ADMIN_PASSWORD="${V4_INDEXER_ADMIN_PASSWORD:-$(v4pw "$V4_INSTALL_FILES_TAR" admin)}"
  export V4_API_PASSWORD="${V4_API_PASSWORD:-$(v4pw "$V4_INSTALL_FILES_TAR" wazuh)}"
}
# Without wazuh-install-files.tar (Wazuh 4.x not installed with the installation assistant, for example with Ansible):
# the 4.x passwords are read where they can be, and only the others are asked at the terminal. They stay in this run's
# environment: never written to a file, a log or the decisions file.
API4_DEFAULT_PASSWORD=wazuh   # what the 4.x package gives the Server API user wazuh; an install may keep it (Ansible does)
v4_passwords_asked() {
  local fb="$R/etc/filebeat/filebeat.yml" missing=() rc pw i u
  if [ -z "${V4_INDEXER_ADMIN_PASSWORD:-}" ]; then
    V4_INDEXER_ADMIN_PASSWORD=$(python3 "$HERE/next_flow.py" filebeat-admin "$fb" 2>/dev/null) || V4_INDEXER_ADMIN_PASSWORD=""
    [ -z "$V4_INDEXER_ADMIN_PASSWORD" ] || log "the 4.x indexer admin password: from Filebeat's settings ($fb), which send to the indexer as admin"
  fi
  if [ -z "${V4_API_PASSWORD:-}" ] && V4_API_PASSWORD="$API4_DEFAULT_PASSWORD" python3 "$HELPER" login-check api >> "$RUNLOG" 2>&1; then
    V4_API_PASSWORD="$API4_DEFAULT_PASSWORD"; log "the 4.x Server API user wazuh: its password is still the one the 4.x package gives"
  fi
  export V4_INDEXER_ADMIN_PASSWORD V4_API_PASSWORD
  [ -n "${V4_INDEXER_ADMIN_PASSWORD:-}" ] || missing+=("the indexer's admin user (V4_INDEXER_ADMIN_PASSWORD)")
  [ -n "${V4_API_PASSWORD:-}" ] || missing+=("the Server API user wazuh (V4_API_PASSWORD)")
  [ ${#missing[@]} -gt 0 ] || return 0
  local give=""     # the variables go after sudo: one set before sudo does not reach the tool
  [ -n "${V4_INDEXER_ADMIN_PASSWORD:-}" ] || give+="V4_INDEXER_ADMIN_PASSWORD='PASSWORD' "
  [ -n "${V4_API_PASSWORD:-}" ] || give+="V4_API_PASSWORD='PASSWORD' "
  local no_tty="this machine has no wazuh-install-files.tar, so the tool cannot read the Wazuh 4.x password of $(printf '%s and ' ${missing[@]+"${missing[@]}"} | sed 's/ and $//'): run the export in a terminal, where it asks for it, or give it in the variable named, after sudo: sudo ${give}$ME export (or the file's place: sudo V4_INSTALL_FILES_TAR=/path $ME export; the 4.x installation assistant writes it in the folder where you ran it, such as /home/<user>/wazuh-install/; to find it: sudo find / -name wazuh-install-files.tar)"
  [ "$NX_PROMPT" != 0 ] || { say "Not started: $no_tty. Nothing was changed."; exit 2; }
  say "This machine has no wazuh-install-files.tar in the current folder, /root or the users' homes (the file the Wazuh 4.x installation assistant writes, in the folder where it ran), so the tool asks for the Wazuh 4.x passwords it cannot read. They are used by this run only and written nowhere. If you have the file, stop here (Ctrl-C) and give its place: sudo V4_INSTALL_FILES_TAR=/path/to/wazuh-install-files.tar $ME export"
  for u in admin wazuh; do
    if [ "$u" = admin ]; then [ -z "${V4_INDEXER_ADMIN_PASSWORD:-}" ] || continue; else [ -z "${V4_API_PASSWORD:-}" ] || continue; fi
    for i in 1 2 3; do
      rc=0; pw=$(python3 "$HERE/export_file.py" ask-secret "$([ "$u" = admin ] && echo "Password of the Wazuh 4.x indexer user admin: " || echo "Password of the Wazuh 4.x Server API user wazuh: ")") || rc=$?
      [ "$rc" != 130 ] || exit 130
      [ "$rc" = 0 ] || { say "Not started: $no_tty. Nothing was changed."; exit 2; }
      [ -n "$pw" ] || continue
      rc=0
      if [ "$u" = admin ]; then
        V4_INDEXER_ADMIN_PASSWORD="$pw" python3 "$HELPER" login-check indexer "https://$([ "$CLUSTER" = 1 ] && python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import next_flow as N; print((N.filebeat_hosts(sys.argv[2]) or ["127.0.0.1"])[0])' "$HERE" "$fb" || idxhost):9200" >> "$RUNLOG" 2>&1 || rc=$?
      else V4_API_PASSWORD="$pw" python3 "$HELPER" login-check api >> "$RUNLOG" 2>&1 || rc=$?; fi
      # RC 3 test (slot 11): the refusal gave no way to get or reset the password; said once, at the first refusal
      if [ "$rc" = 1 ]; then
        if [ "$i" = 1 ]; then say "   Not accepted: type it again. If you do not know it, stop here (Ctrl-C), set a new one with the Wazuh 4.x passwords tool (wazuh-passwords-tool.sh), then run the export again."
        else say "   Not accepted: type it again."; fi
        pw=""; continue; fi
      break   # taken, or not checkable from here (the run says so later if it is wrong)
    done
    [ -n "$pw" ] || { say "Not started: the Wazuh 4.x password of $([ "$u" = admin ] && echo "the indexer's admin user" || echo "the Server API user wazuh") was not given, or not accepted three times. Nothing was changed."; say "   If you do not know it, set a new one with the Wazuh 4.x passwords tool (wazuh-passwords-tool.sh), then run the export again."; exit 2; }
    if [ "$u" = admin ]; then V4_INDEXER_ADMIN_PASSWORD="$pw"; else V4_API_PASSWORD="$pw"; fi
    pw=""
  done
  export V4_INDEXER_ADMIN_PASSWORD V4_API_PASSWORD; }
under_unsafe() { local p u; p=$(readlink -m "$1"); for u in ${UNSAFE_PATHS[@]+"${UNSAFE_PATHS[@]}"}; do case "$p/" in "${R:-}$u"/*) echo "$u"; return 0;; esac; done; return 1; }   # WM_ROOT (tests): under it
py4() { if [ -x $V4/framework/python/bin/python3 ]; then echo $V4/framework/python/bin/python3; else echo python3; fi; }
usable_keys() { { awk '!/^[[:space:]]*(#|$)/ && $2 !~ /^!/ && NF >= 4' "$1" 2>/dev/null || true; } | wc -l; }   # agents a client.keys holds
noagents() { [ -e "$BUNDLE_DIR/identity-noagents/MANIFEST" ]; }                                    # the source had no agent
idx_cert_args() { local c=$IDXETC/certs; echo "--cacert $c/root-ca.pem --cert $c/admin.pem --key $c/admin-key.pem"; }
part_note() { # part_note <part> <carried 0|1> <words>: what the part carried (or why not), for FORMAT.json and the summary
  mkdir -p "$PARTNOTES"; python3 -I -c 'import json,sys; json.dump({"carried": sys.argv[2] == "1", "summary": sys.argv[3]}, open(sys.argv[1], "w"))' "$PARTNOTES/$1.json" "$2" "$3"; }

###################################################################################### clusters (B2): the other nodes
# A cluster is worked from its master. The node list is a JSON file ("nodes": name, role, address; "ssh": the access
# answered once), the SSH user is root or has sudo without a password, and what a node holds is read by
# cluster/remote.sh, sent on the SSH command line: nothing is written on a 4.x node. A Wazuh 5.0.4 worker gets the tool in a work
# folder of its own for its settings (removed at the end of the import).
CLUSTER="${CLUSTER:-0}"; NODES_FILE="${NODES_FILE:-}"; MATCH="${MATCH:-0}"; NOTHING="${NOTHING:-Nothing was changed.}"
REMOTE_B64=""
ssh_args() { python3 "$HERE/next_flow.py" ssh-args "$NODES_FILE"; }
rsh() { # rsh <address> <remote command>: one SSH command as the answered user; BatchMode: never a password prompt
  # Only a node whose host key root has recorded (root's known_hosts, for this address as written and this port) is
  # reached: an unknown or changed key is refused, and no key is ever added, removed or replaced (UpdateHostKeys=no)
  local a=$1 u k p; shift
  read -r u k p < <(ssh_args) || { echo "no SSH access answered in $NODES_FILE" >&2; return 255; }
  "$MIG_SSH" -i "$k" -p "$p" -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=20 -o ServerAliveInterval=30 \
    -o StrictHostKeyChecking=yes -o UpdateHostKeys=no "$u@$a" "$@"; }
hostkey_first() { # hostkey_first "<name address>"...: the nodes whose host key root has not recorded, refused with the one
  # command that records each key after the person checks it on the node (exit 2: nothing was stopped or copied)
  local u k p n a seen=" "
  read -r u k p < <(ssh_args) || return 0
  say "Not started: root on this machine has no SSH host key recorded for $(printf '%s, ' "$@" | sed 's/, $//'), so the tool does not connect to $([ $# = 1 ] && echo it || echo them). $NOTHING"
  say "   Record each key once, on this machine:"
  for n in "$@"; do a=${n##*(}; a=${a%)}
    case "$seen" in *" $a "*) continue;; esac; seen+="$a "      # one command per host (an indexer and a dashboard on one host)
    say "     sudo ssh -p $p -i $(printf '%q' "$k") $(printf '%q' "$u@$a") true"; done
  say "   Each time, check the fingerprint it shows against \`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub\` on that node and answer yes. Then run the $CMD again: $(rerun_cmd)"
  exit 2; }
rsudo() { local u _x; read -r u _x < <(ssh_args); [ "$u" = root ] || echo "sudo -n"; }
remote() { # remote <address> <operation> [args]: cluster/remote.sh on the node; standard input and output are its data
  local a=$1 x args=""; shift
  [ -n "$REMOTE_B64" ] || REMOTE_B64=$(base64 -w0 < "$HERE/cluster/remote.sh")
  for x in "$@"; do args+=" $(printf '%q' "$x")"; done
  rsh "$a" "$(rsudo) bash -c \"\$(printf %s '$REMOTE_B64' | base64 -d)\" remote.sh$args"; }
nodes_of() { python3 "$HERE/next_flow.py" nodes "$NODES_FILE" "$@"; }                     # "name role address" lines
addr_of() { nodes_of | awk -v n="$1" '$1==n{print $3; exit}'; }
first_of() { nodes_of "$1" | awk 'NR==1{print $'"${2:-3}"'}'; }
cl_say_nodes() { python3 -I - "$NODES_FILE" "$1" <<'PY' | detail_lines
import json, sys
n = json.load(open(sys.argv[1]))["nodes"]
# a dashboard the tool reaches on this machine's loopback listens on the master's own address too: that is the address
# people open, so it is the one said (the tool still connects where it did)
m = next((x for x in n if x["role"] == "master"), None)
for x in n:
    if x["role"] == "dashboard" and m and x["address"] in ("127.0.0.1", "localhost", "::1"):
        x["name"] = x["address"] = m["address"]
def of(r):
    return ", ".join(x["name"] if x["name"] == x["address"] else "%s (%s)" % (x["name"], x["address"]) for x in n if x["role"] == r)
print("   %s: master %s; worker(s) %s; indexer node(s) %s; dashboard %s." % (sys.argv[2], of("master"), of("worker") or "none",
      of("indexer"), of("dashboard") or "not known"))
PY
}
cl_reach() { # cl_reach "<name role address lines>": the answered SSH access works on each of those nodes. Asked when it
  # is not answered; asked again at once when a node refuses the key; a node that cannot be reached stops the run, named
  local lines=$1 n r a out rc bad unknown changed
  while :; do
    rc=0; out=$(python3 "$HERE/next_flow.py" ssh "$NODES_FILE" "$MIGRATION_DECISIONS" $(awk '{print $1}' <<<"$lines") 2>&1) || rc=$?
    [ -z "$out" ] || printf '%s\n' "$out" >> "$RUNLOG"
    if [ "$rc" = 3 ]; then grep -h '^SSH ACCESS ASKED AGAIN: ' <<<"$out" | sed 's/^SSH ACCESS ASKED AGAIN: /   The SSH access is asked again: /' | say_lines || true
      questions_or_stop; continue; fi
    [ "$rc" = 0 ] || { say "Not started: the SSH access could not be read ($(grep -v '^\s*$' <<<"$out" | tail -n1 | sed 's/[[:space:]]*$//'))"; exit 2; }
    bad=(); unknown=(); changed=()
    while read -r n r a; do
      [ -n "$n" ] || continue
      if out=$(rsh "$a" "$(rsudo) true" < /dev/null 2>&1); then printf '[%s] ssh: %s (%s, %s) answers\n' "$(ts)" "$n" "$r" "$a" >> "$RUNLOG"; continue; fi
      printf '[%s] ssh: %s (%s, %s): %s\n' "$(ts)" "$n" "$r" "$a" "$out" >> "$RUNLOG"
      case "$out" in
        *"REMOTE HOST IDENTIFICATION HAS CHANGED"*|*"has changed and you have requested strict checking"*) changed+=("$n ($a)");;
        *"host key is known for"*|*"Host key verification failed"*) unknown+=("$n ($a)");;
        *"Permission denied"*|*publickey*|*"Too many authentication failures"*|*"invalid format"*|*"Load key"*) bad+=("$n ($a)");;
        *"password is required"*|*"sudo: "*) say "Not started: on the node $n ($a) the SSH user needs a password for sudo: answer root, or a user with sudo without a password, then run the same command again. $NOTHING"; exit 2;;
        *) say "Not started: the node $n ($r, $a) cannot be reached over SSH ($(grep -v '^\s*$' <<<"$out" | tail -n1 | sed 's/[[:space:]]*$//')). $NOTHING Check that it runs and that this host reaches it, then run the same command again."; exit 2;;
      esac
    done <<<"$lines"
    if [ ${#changed[@]} -gt 0 ]; then
      local hp x ca rm=""; read -r _ _ hp < <(ssh_args) || hp=22
      for x in ${changed[@]+"${changed[@]}"}; do ca=${x##*(}; ca=${ca%)}     # each node's own address and the answered port, filled in
        if [ "$hp" = 22 ]; then ca=$(printf %q "$ca"); elif [[ "$ca" =~ ^[A-Za-z0-9.:_-]+$ ]]; then ca="'[$ca]:$hp'"; else ca=$(printf %q "[$ca]:$hp"); fi
        case "; $rm;" in *"; sudo ssh-keygen -R $ca;"*) continue;; esac   # one command per host
        rm+="${rm:+; }sudo ssh-keygen -R $ca"; done
      say "Not started: the SSH host key of $(printf '%s, ' ${changed[@]+"${changed[@]}"} | sed 's/, $//') changed: it is not the key root recorded for that address. $NOTHING The tool never replaces a recorded key: find out why it changed (the node installed again, or another machine answering for its address). Only if the new key is right, remove the old one yourself ($rm), record the new one as for a new node (migration guide, \"Distributed deployment\"), then run the $CMD again: $(rerun_cmd)"
      exit 2; fi
    [ ${#unknown[@]} -eq 0 ] || hostkey_first ${unknown[@]+"${unknown[@]}"}
    [ ${#bad[@]} -eq 0 ] && { python3 "$HERE/next_flow.py" ssh-worked "$MIGRATION_DECISIONS" >> "$RUNLOG" 2>&1 || true; return 0; }
    if ! python3 "$HERE/next_flow.py" ssh-refused "$MIGRATION_DECISIONS" "the key was refused by $(printf '%s, ' ${bad[@]+"${bad[@]}"} | sed 's/, $//')" >> "$RUNLOG" 2>&1; then
      say "Not started: the SSH key named in $NODES_FILE is refused by $(printf '%s, ' ${bad[@]+"${bad[@]}"} | sed 's/, $//'): correct it there, then run the same command again. $NOTHING"; exit 2; fi
    say "   The SSH key was refused by $(printf '%s, ' ${bad[@]+"${bad[@]}"} | sed 's/, $//'): it is asked again."
  done; }

# --- export: the 4.x cluster, from its master
cl_nodes4() { # the node list: the managers from the cluster API, the indexer and dashboard nodes from the install files
  NODES_FILE="$WAZUH_MIGRATE_HOME/export-nodes.json"; export NODES_FILE
  mkdir -p "$WORK_DIR"; chmod 700 "$WORK_DIR"
  if [ "$(cat "$STATE/role4" 2>/dev/null)" = single ]; then   # one manager (its cluster off), the indexer on other nodes
    python3 -I -c 'import json,re,sys; t=open(sys.argv[1]).read(); m=re.search(r"<node_name>\s*([^<]*?)\s*</node_name>", t); json.dump([{"name": m.group(1) if m else sys.argv[2], "role": "master", "address": sys.argv[2]}], open(sys.argv[3], "w"))' \
      "$V4/etc/ossec.conf" "$(host_short)" "$WORK_DIR/managers.json"
  elif ! python3 "$HELPER" cluster-nodes 4 "$WORK_DIR/managers.json" > "$WORK_DIR/cluster-nodes.txt" 2>&1; then
    cat "$WORK_DIR/cluster-nodes.txt" >> "$RUNLOG"
    ! grep -q '^REFUSED: ' "$WORK_DIR/cluster-nodes.txt" || { say "Not started: $(sed -n 's/^REFUSED: //p' "$WORK_DIR/cluster-nodes.txt" | head -n1) $NOTHING"; exit 2; }
    # B10 (J-B): a 4.x cluster an earlier export stopped: its node list is the one that export kept
    if ! systemctl is-active --quiet wazuh-manager 2>/dev/null && [ -s "$NODES_FILE" ] \
       && python3 -I -c 'import json,sys; m=[n for n in json.load(open(sys.argv[1]))["nodes"] if n.get("role") in ("master","worker")]; m or sys.exit(1); json.dump(m, open(sys.argv[2], "w"))' "$NODES_FILE" "$WORK_DIR/managers.json" 2>> "$RUNLOG"; then
      printf '[%s] the Wazuh 4.x manager is stopped (an earlier export stopped it): the cluster nodes of that export are used\n' "$(ts)" >> "$RUNLOG"
    else say "Not started: the Wazuh 4.x Server API on this master did not give the cluster's nodes (see $RUNLOG): is the manager running?"; exit 2; fi; fi
  python3 "$HERE/next_flow.py" nodes4 "$NODES_FILE" "$V4_INSTALL_FILES_TAR" "$WORK_DIR/managers.json" "$R/etc/filebeat/filebeat.yml" >> "$RUNLOG" 2>&1 \
    || { say "Not started: $(grep -h '^REFUSED: ' "$RUNLOG" | tail -n1 | sed 's/^REFUSED: //')"; exit 2; }
  cl_say_nodes "The Wazuh 4.x cluster"; }
cl_versions4() { # every other node runs a Wazuh 4.14.x (this master was checked by ex_check)
  local n r a out args k p v
  while read -r n r a; do
    [ -n "$n" ] || continue
    out=$(remote "$a" facts < /dev/null 2>> "$RUNLOG") || { say "Not started: the node $n ($a) did not say what it runs (see $RUNLOG). $NOTHING"; exit 2; }
    printf '[%s] facts of %s (%s):\n%s\n' "$(ts)" "$n" "$a" "$out" >> "$RUNLOG"
    args=(); while read -r k p v; do [ "$k" != pkg ] || args+=("$p" "$v"); done <<<"$out"
    [ ${#args[@]} -gt 0 ] || { say "Not started: no Wazuh package is installed on the node $n ($a): is it a node of this cluster? $NOTHING"; exit 2; }
    python3 "$HELPER" source-version "$n" ${args[@]+"${args[@]}"} >> "$RUNLOG" 2>&1 \
      || { say "Not started: $(src_refusal "the node $n ($r, $a)" "${args[1]}"). $NOTHING"; exit 2; }
  done < <(nodes_of worker indexer dashboard); }
cl_env4() { # where this run reaches the 4.x indexer and dashboard, and the private folder of the indexer's admin certificate
  IDX_HOST=$(first_of indexer); MIG_IDX_URL="https://$IDX_HOST:9200"; IDXETC="$WORK_DIR/idx4"; MIG_REMOTE_CA="$IDXETC/certs/root-ca.pem"
  local d; d=$(first_of dashboard)
  if [ -n "$DASHBOARD4_URL" ]; then MIG_DASH4_URL="$DASHBOARD4_URL"; elif [ -n "$d" ]; then MIG_DASH4_URL="https://$d:443"; else MIG_DASH4_URL=""; fi
  export IDX_HOST MIG_IDX_URL IDXETC MIG_REMOTE_CA MIG_DASH4_URL; }
dash4_ask() { # a cluster whose installation files do not name the 4.x dashboard (Ansible, for example): its address is
  # asked before Wazuh 4.x is stopped, never after, when the dashboards are exported; an address that does not answer as
  # a dashboard is asked again; "skip" exports without them. Then the dashboard check before the stop runs as anywhere
  part_on dashboards || return 0
  [ -z "${MIG_DASH4_URL:-}" ] || return 0
  local rc out why=() again=()
  [ -z "$ONLY" ] || again=(--again-if-later)     # a run that names the dashboards with --only asks again after "skip"
  while :; do
    rc=0; out=$(python3 "$HERE/next_flow.py" dashboard4 "$MIGRATION_DECISIONS" "${again[@]+"${again[@]}"}" "${why[@]+"${why[@]}"}" 2>> "$RUNLOG") || rc=$?
    why=()
    if [ "$rc" = 3 ]; then again=(); questions_or_stop; continue; fi
    [ "$rc" = 0 ] || return 0
    if [ "$out" = skip ]; then log "the Wazuh 4.x dashboard: not exported, as answered" >> "$RUNLOG"; return 0; fi
    if python3 "$HELPER" dash4-probe "$out" >> "$RUNLOG" 2>&1; then MIG_DASH4_URL="$out"; export MIG_DASH4_URL; return 0; fi
    say "   $out does not answer as a Wazuh dashboard: its address is asked again."
    why=("does not answer as a Wazuh dashboard: check the address, or start it on its node (sudo systemctl start wazuh-dashboard)")
  done; }
idx_certs_tar() { # the indexer's admin certificate and its CA from the 4.x install files into IDXETC/certs; 1 when one lacks
  local c="${IDXETC:?}/certs" m
  rm -rf "${IDXETC:?}"; mkdir -p "$c"; chmod 700 "$IDXETC" "$c"
  for m in root-ca.pem admin.pem admin-key.pem; do
    tar -axf "$V4_INSTALL_FILES_TAR" "wazuh-install-files/$m" -O > "$c/$m" 2>/dev/null || rm -f "${c:?}/${m:?}"; done
  chmod 600 "$c"/* 2>/dev/null || true
  [ -s "$c/admin.pem" ] && [ -s "$c/admin-key.pem" ] && [ -s "$c/root-ca.pem" ]; }
ex_idx_certs() { # the indexer's admin certificate: from the 4.x install files, else from the indexer node (read only)
  local c="${IDXETC:?}/certs"
  if idx_certs_tar; then echo "the indexer's admin certificate: from the 4.x install files (its CA: $(tar_shown), wazuh-install-files/root-ca.pem)"; return 0; fi
  # the node's answer is data: only the three files named, each a regular file (a link is refused, never followed)
  { remote "$IDX_HOST" idx-creds < /dev/null | python3 "$HELPER" node-extract "$IDXETC" certs/root-ca.pem certs/admin.pem certs/admin-key.pem \
      && [ -s "$c/root-ca.pem" ] && [ -s "$c/admin.pem" ] && [ -s "$c/admin-key.pem" ]; } \
    || { echo "the indexer's admin certificate is neither in the install files nor readable on $IDX_HOST"; return 1; }
  chmod 600 "$c"/*; echo "the indexer's admin certificate: from the indexer node $IDX_HOST"; }
ex_node_settings() { # ex_node_settings <worker> <address>: its settings files, read over SSH, with the stock reference of its system
  local n=$1 a=$2 d="${BUNDLE_DIR:?}/nodes/$1/v4/config" raw="${WORK_DIR:?}/node-$1" f cj
  rm -rf "${d:?}" "${raw:?}"; mkdir -p "$d" "$raw"; chmod 700 "$raw" "$BUNDLE_DIR/nodes"
  # the worker's answer is data: only the files named, each a regular file (a link is refused, never followed)
  remote "$a" settings4 < /dev/null | python3 "$HELPER" node-extract "$raw" var/ossec/etc/ossec.conf var/ossec/etc/local_internal_options.conf \
      var/ossec/etc/internal_options.conf var/ossec/api/configuration/api.yaml etc/os-release \
      var/ossec/framework/wazuh/core/cluster/cluster.json 'var/ossec/framework/python/*/wazuh/core/cluster/cluster.json' \
    && [ -f "$raw/var/ossec/etc/ossec.conf" ] || { echo "$n: its settings could not be read over SSH"; return 1; }
  cp -f "$raw/var/ossec/etc/ossec.conf" "$d/"
  for f in var/ossec/etc/local_internal_options.conf var/ossec/etc/internal_options.conf var/ossec/api/configuration/api.yaml; do
    [ ! -f "$raw/$f" ] || cp -f "$raw/$f" "$d/"; done
  cj=$(find "$raw" -name cluster.json -type f | head -n1); [ -z "$cj" ] || cp -f "$cj" "$d/cluster.json"
  if [ -s "$raw/etc/os-release" ]; then MIG_OS_RELEASE="$raw/etc/os-release" settings_stock "$d/stock" "" "$raw/var/ossec/etc/internal_options.conf"
  else settings_stock "$d/stock" "" "$raw/var/ossec/etc/internal_options.conf"; fi
  python3 "$HERE/export_file.py" wipe "$raw"; rm -rf "${raw:?}"
  echo "$n: $(find "$d" -maxdepth 1 -type f | sed "s|$d/||" | sort | tr '\n' ' ')"; }
idx_local() { echo "bash $SELF __rsh $IDX_HOST"; }   # indexer_stage.py --local: its reads of the indexer's own files, over SSH

# --- import: the Wazuh 5.0.4 cluster, from its master
cl_dash5() { # the Wazuh 5.0.4 dashboard: DASHBOARD5_URL, else the first address that answers as a dashboard (the 4.x dashboard's
  # address, this host); empty when none does
  local u c=() a kept="$IMPORT_HOME/dashboard5-url"
  # E15-cluster-deb: the address given once is kept for the next runs
  [ -z "$DASHBOARD5_URL" ] || { echo "$DASHBOARD5_URL" > "$kept"; echo "$DASHBOARD5_URL"; return; }
  [ ! -s "$kept" ] || c+=("$(cat "$kept")")
  # the dashboard this import's own node list names (an earlier run's node list, and the Wazuh 5.0.4 install files'
  # config.yml on this master, which names a dashboard on its own node): tried first, and used before any question
  local named=()
  a=$(python3 -I -c 'import json,sys; print(next((n["address"] for n in json.load(open(sys.argv[1])).get("nodes") or [] if n.get("role") == "dashboard" and n.get("address")), ""))' "$IMPORT_HOME/nodes5.json" 2>/dev/null || true)
  [ -z "$a" ] || named+=("https://$a:443")
  local t5="${V5_INSTALL_FILES_TAR:-$R/root/wazuh-install-files.tar}"
  if [ -r "$t5" ]; then
    for a in $(python3 -I - "$t5" "$HERE" <<'PY'
import sys
sys.path.insert(0, sys.argv[2]); import next_flow as N
try:
    conf, _ = N.install_files(sys.argv[1])
except Exception:
    conf = None
for n in (N.parse_config_yml(conf).get("dashboard") or []) if conf else []:
    ip = n.get("ip")
    for x in (ip if isinstance(ip, list) else [ip]):
        if x:
            print(x)
PY
); do named+=("https://$a:443"); done; fi
  c+=("${named[@]+"${named[@]}"}")
  a=$(python3 -I -c 'import json,sys; print(next((n["address"] for n in (json.load(open(sys.argv[1])).get("source") or {}).get("nodes") or [] if n.get("role") == "dashboard"), ""))' "$BUNDLE_DIR/FORMAT.json" 2>/dev/null || true)
  [ -z "$a" ] || c+=("https://$a:443")
  [ -z "$(pkgver wazuh-dashboard)" ] || c+=("https://127.0.0.1:443")
  # a dashboard that shares a host with a node of this cluster (its managers, its indexer nodes)
  for a in $(python3 -I - "$IMPORT_HOME/managers5.json" "$V5ETC/wazuh-manager.conf" "$HERE" <<'PY' 2>/dev/null || true
import json, sys
sys.path.insert(0, sys.argv[3]); import next_flow as N
seen = []
try:
    seen += [n.get("address") for n in json.load(open(sys.argv[1]))]
except (OSError, ValueError, TypeError):
    pass
for a in seen + N.indexer_hosts5(sys.argv[2]):
    if a and a not in ("127.0.0.1", "localhost"):
        print(a)
PY
); do c+=("https://$a:443"); done
  local seen=" "
  for u in "${c[@]+"${c[@]}"}"; do
    case "$seen" in *" $u "*) continue;; esac; seen+="$u "
    if python3 "$HELPER" dash-probe "$u" >> "$RUNLOG" 2>&1; then echo "$u" > "$kept"; echo "$u"; return 0; fi; done
  # none answers: the dashboard the node list names is used, not asked for (a dashboard still starting answers by the
  # time the dashboards load; one that does not is said then, with what to do)
  if [ ${#named[@]} -gt 0 ]; then
    printf '[%s] the Wazuh 5.0.4 dashboard: %s, named by this import'"'"'s node list (it did not answer yet)\n' "$(ts)" "${named[0]}" >> "$RUNLOG"
    echo "${named[0]}" > "$kept"; echo "${named[0]}"; return 0; fi
  return 0; }
dash5_ask() { # the Wazuh 5.0.4 dashboard's address, asked once when the tool cannot find it and this run loads the
  # dashboards (a dashboard on its own host, with no installation files on this master to name it: Ansible). An address
  # that does not answer as a dashboard is asked again; "later" leaves the dashboards for a later run
  part_on dashboards || return 0
  python3 -I -c 'import json,sys; sys.exit(0 if (json.load(open(sys.argv[1]))["parts"].get("dashboards") or {}).get("carried") else 1)' "$BUNDLE_DIR/FORMAT.json" 2>/dev/null || return 0
  local rc out why=() again=()
  # a run that names the dashboards with --only is the later run an earlier "later" answer meant: asked again, once
  [ -z "$ONLY" ] || again=(--again-if-later)
  while :; do
    rc=0; out=$(python3 "$HERE/next_flow.py" dashboard5 "$MIGRATION_DECISIONS" "${again[@]+"${again[@]}"}" "${why[@]+"${why[@]}"}" 2>> "$RUNLOG") || rc=$?
    why=()
    if [ "$rc" = 3 ]; then again=()
      # the SSH access is asked right after it when not known yet: the count says so ("Question 1 of 2")
      WM_Q_MORE=0; ! python3 "$HERE/next_flow.py" ssh-open "$NODES_FILE" "$MIGRATION_DECISIONS" 2>/dev/null || WM_Q_MORE=1
      export WM_Q_MORE; questions_or_stop; WM_Q_MORE=0; continue; fi
    [ "$rc" = 0 ] || return 0
    if [ "$out" = later ]; then log "the Wazuh 5.0.4 dashboard: its address is left for a later run, as answered" >> "$RUNLOG"; return 0; fi
    if python3 "$HELPER" dash-probe "$out" >> "$RUNLOG" 2>&1; then MIG_DASH5_URL="$out"; echo "$out" > "$IMPORT_HOME/dashboard5-url"; return 0; fi
    say "   $out does not answer as a Wazuh dashboard: its address is asked again."
    why=("does not answer as a Wazuh dashboard")
  done; }
cl_setup5() { # cl_setup5 [upgrade]: the node list, the SSH access, the indexer's admin credentials (a private copy)
  NODES_FILE="$IMPORT_HOME/nodes5.json"; export NODES_FILE
  manager5_up >> "$RUNLOG" 2>&1 || true
  local cn=0; python3 "$HELPER" cluster-nodes 5 "$IMPORT_HOME/managers5.json" > "$IMPORT_HOME/cluster-nodes.txt" 2>&1 || cn=$?
  cat "$IMPORT_HOME/cluster-nodes.txt" >> "$RUNLOG"
  ! grep -q '^REFUSED: ' "$IMPORT_HOME/cluster-nodes.txt" || { say "Not started: $(sed -n 's/^REFUSED: //p' "$IMPORT_HOME/cluster-nodes.txt" | head -n1) $NOTHING"; exit 2; }
  [ "$cn" = 0 ] \
    || { say "Not started: the Wazuh 5.0.4 Server API on this master did not give the cluster's nodes (see $RUNLOG): is the manager running?"; exit 2; }
  # IDR#8197: the API lists running managers only; a worker an earlier run of this file planned and did not apply (its
  # manager stopped since) is kept from that run's node list, so its pending step runs
  local kept=""
  if [ -s "$NODES_FILE" ]; then
    kept=$(python3 -I - "$IMPORT_HOME/managers5.json" "$NODES_FILE" "$STATE" 2>> "$RUNLOG" <<'PY'
import json, os, sys
m = json.load(open(sys.argv[1])); s = sys.argv[3]
old = [n for n in json.load(open(sys.argv[2])).get("nodes") or [] if n.get("role") == "worker" and n.get("name") not in {x["name"] for x in m}
       and os.path.exists(os.path.join(s, "plan.settings." + n["name"])) and not os.path.exists(os.path.join(s, "settings.apply." + n["name"]))]
old and json.dump(m + old, open(sys.argv[1], "w"))
print(", ".join("%s (%s)" % (n["name"], n["address"]) for n in old))
PY
) || { say "Not started: the node list of an earlier run ($NODES_FILE) could not be read (see $RUNLOG). $NOTHING"; exit 2; }
    [ -z "$kept" ] || say "   $kept: not in the cluster's node list now (its manager does not run), kept from an earlier run of this file: its pending step runs now."
  fi
  if [ "${1:-}" != upgrade ]; then MIG_DASH5_URL=$(cl_dash5); [ -n "$MIG_DASH5_URL" ] || dash5_ask; export MIG_DASH5_URL; fi
  local dash; dash=$(sed -E 's#^https?://##; s#[:/].*$##' <<<"${MIG_DASH5_URL:-}")
  python3 "$HERE/next_flow.py" nodes5 "$NODES_FILE" "$IMPORT_HOME/managers5.json" "$V5ETC/wazuh-manager.conf" "$dash" "${V5_INSTALL_FILES_TAR:-$R/root/wazuh-install-files.tar}" >> "$RUNLOG" 2>&1 \
    || { say "Not started: $(grep -h '^REFUSED: ' "$RUNLOG" | tail -n1 | sed 's/^REFUSED: //')"; exit 2; }
  [ "${1:-}" = upgrade ] || cl_say_nodes "This Wazuh 5.0.4 cluster"
  cl_reach "$(nodes_of worker; nodes_of indexer | head -n1)"   # the upgrade too: each worker's package repository (E15)
  cl_creds5
  [ "${1:-}" = upgrade ] || cl_versions5; }
cl_versions5() { # every Wazuh 5.0.4 worker runs Wazuh 5.0.4 with a python3 for its settings
  local n r a out v
  while read -r n r a; do
    [ -n "$n" ] || continue
    out=$(remote "$a" facts < /dev/null 2>> "$RUNLOG") || { say "Not started: the worker $n ($a) did not say what it runs (see $RUNLOG). $NOTHING"; exit 2; }
    printf '[%s] facts of %s (%s):\n%s\n' "$(ts)" "$n" "$a" "$out" >> "$RUNLOG"
    v=$(sed -n 's/^pkg wazuh-manager //p' <<<"$out" | head -n1)
    case "$v" in
      "") say "Not started: the worker $n ($a) does not run a Wazuh $(tgt_list) manager. $NOTHING"; exit 2;;
      *) target_ok "$v" || { say "Not started: the worker $n ($a) runs Wazuh ${v%%-*}, and this tool migrates to Wazuh $(tgt_list) only: install Wazuh $(tgt_list) on every node, import, then upgrade Wazuh as usual. $NOTHING"; exit 2; };;
    esac
    grep -q '^python3 yes' <<<"$out" || { say "Not started: the worker $n ($a) has no python3 for its settings. $NOTHING"; exit 2; }
  done < <(nodes_of worker); }
cl_creds5() { # the Wazuh 5.0.4 indexer's admin certificate, CA and password, read from its first node into a private folder
  local a; a=$(first_of indexer)
  IDXETC="$IMPORT_HOME/work/idx5"; rm -rf "${IDXETC:?}"; mkdir -p "$IDXETC"; chmod 700 "$IMPORT_HOME/work" "$IDXETC"
  remote "$a" idx-creds < /dev/null 2>> "$RUNLOG" | python3 "$HELPER" node-extract "$IDXETC" certs/root-ca.pem certs/admin.pem \
    certs/admin-key.pem export/credentials.env 2>> "$RUNLOG" || true
  if [ ! -s "$IDXETC/export/credentials.env" ] || [ ! -s "$IDXETC/certs/admin.pem" ] || [ ! -s "$IDXETC/certs/root-ca.pem" ]; then
    cl_wipe_creds; say "Not started: the indexer node $a did not give its admin certificate and password over SSH (/etc/wazuh-indexer/certs, /etc/wazuh-indexer/export/credentials.env; see $RUNLOG). $NOTHING"; exit 2; fi
  chmod -R go= "$IDXETC"
  IDX_HOST=$a; IDX5_CA="$IDXETC/certs/root-ca.pem"; MIG_IDX_URL="https://$a:9200"; MIG_IDX_CAFILE="$IDX5_CA"
  export IDXETC IDX_HOST IDX5_CA MIG_IDX_URL MIG_IDX_CAFILE; }
cl_wipe_creds() { [ "${IDXETC:-}" = "$IMPORT_HOME/work/idx5" ] && [ -d "$IDXETC" ] || return 0
  python3 "$HERE/export_file.py" wipe "$IDXETC" 2>/dev/null || true; rm -rf "${IDXETC:?}"; }
cl_clean_nodes() { # the tool's work folder on every Wazuh 5.0.4 worker it was copied to, removed
  local n r a
  [ "$CLUSTER" = 1 ] && [ -s "${NODES_FILE:-}" ] || return 0
  while read -r n r a; do
    [ -n "$n" ] && [ -e "$IMPORT_HOME/pushed.$n" ] || continue
    if remote "$a" clean < /dev/null >> "$RUNLOG" 2>&1; then rm -f "$IMPORT_HOME/pushed.$n"; fi
  done < <(nodes_of worker); }
cl_cleanup() { # on any exit of --upgrade-agents and --rules-on on a cluster: the indexer credentials copy, then the workers'
  # copies of the tool. As import_cleanup: INT, TERM, HUP and PIPE ignored from here on and the local copy wiped first, so
  # a second Ctrl-C while the workers are cleaned leaves no copy of the indexer's admin credentials in import/work/idx5
  local rc=$?; trap '' INT TERM HUP PIPE; trap - ERR; set +e
  cl_wipe_creds 2>/dev/null
  cl_clean_nodes 2>/dev/null
  exit "$rc"; }
cl_push() { # cl_push <worker> <address>: the tool on that worker, for its settings
  tar -C "$HERE" -czf - --exclude=__pycache__ . | remote "$2" push && : > "$IMPORT_HOME/pushed.$1"; }
m4_name() { python3 -I -c 'import json,sys; f=json.load(open(sys.argv[1])); s=f.get("source") or {}; print(next((n["name"] for n in s.get("nodes") or [] if n.get("role") == "master"), s.get("host") or "4.x"))' "$BUNDLE_DIR/FORMAT.json"; }
m5_name() { if [ "$CLUSTER" = 1 ]; then first_of master 1; else python3 -I -c 'import re,sys; t=open(sys.argv[1]).read(); m=re.search(r"<node_name>\s*([^<]*?)\s*</node_name>", t); print(m.group(1) if m else "this-manager")' "$V5ETC/wazuh-manager.conf"; fi; }
managers5() { m5_name; [ "$CLUSTER" != 1 ] || nodes_of worker | awk '{print $1}'; }
pair_of() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["pairs"].get(sys.argv[2], ""))' "$STATE/match.json" "$1"; }
src4_dir() { if [ "$1" = "$(m4_name)" ]; then echo "$BUNDLE_DIR/v4/config"; else echo "$BUNDLE_DIR/nodes/$1/v4/config"; fi; }
v4src() { # v4src <Wazuh 5.0.4 manager>: the 4.x settings it gets (empty: it keeps its installed ones), as the converter reads them:
  # without the 4.x <cluster> section, which the Wazuh 5.0.4 install owns on every node (names, addresses and key differ)
  [ "$MATCH" = 1 ] || { echo "$BUNDLE_DIR/v4/config"; return; }
  local from d; from=$(pair_of "$1"); [ -n "$from" ] || return 0
  d="${BUNDLE_DIR:?}/settings/src/$1"; rm -rf "${d:?}"; mkdir -p "$(dirname "$d")"; cp -a "$(src4_dir "$from")" "$d"
  python3 -I - "$d/ossec.conf" <<'PY'
import re, sys
p = sys.argv[1]; t = open(p).read()
open(p, "w").write(re.sub(r"[ \t]*<cluster>.*?</cluster>[ \t]*\n?", "", t, flags=re.S))
PY
  echo "$d"; }
src_digest() { # src_digest <prepared 4.x settings folder>: the sha256 of its files, the stock reference aside
  ( cd "$1" && find . -maxdepth 1 -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -c1-16 ); }
same4() { # 1 when every 4.x worker in the file has the same settings (the <cluster> section aside)
  python3 -I - "$BUNDLE_DIR/nodes" <<'PY'
import hashlib, os, re, sys
d = sys.argv[1]; seen = set()
for n in sorted(os.listdir(d)) if os.path.isdir(d) else []:
    c = os.path.join(d, n, "v4", "config"); h = hashlib.sha256()
    if not os.path.isdir(c):
        continue
    for f in sorted(x for x in os.listdir(c) if os.path.isfile(os.path.join(c, x))):
        b = open(os.path.join(c, f), "rb").read()
        h.update(f.encode() + (re.sub(rb"<cluster>.*?</cluster>", b"", b, flags=re.S) if f == "ossec.conf" else b))
    seen.add(h.hexdigest())
print(1 if len(seen) <= 1 else 0)
PY
}
workers4() { python3 -I - "$BUNDLE_DIR/FORMAT.json" "$BUNDLE_DIR/nodes" <<'PY'
import json, os, sys
f = json.load(open(sys.argv[1])); ns = (f.get("source") or {}).get("nodes") or []
print(",".join(n["name"] for n in ns if n.get("role") == "worker" and os.path.isdir(os.path.join(sys.argv[2], n["name"], "v4", "config"))))
PY
}
pl_match() { # which 4.x manager's settings each Wazuh 5.0.4 manager gets (asked only when the tool cannot decide)
  local w5; w5=$(managers5 | sed 1d | paste -sd, -)
  python3 "$HERE/next_flow.py" match "$STATE/match.json" "$MIGRATION_DECISIONS" "$(m4_name)" "$(workers4)" "$(m5_name)" "$w5" "$(same4)"; }
cl_base5() { # cl_base5 <worker>: the files Wazuh 5.0.4 installed on it (read over SSH), the base of its conversion
  local w=$1 a b="${BUNDLE_DIR:?}/settings/nodes/$1"
  [ -s "$b/base-installed/wazuh-manager.conf" ] && [ -s "$b/targets.json" ] && return 0
  a=$(addr_of "$w"); rm -rf "${b:?}"; mkdir -p "$b"; chmod 700 "$BUNDLE_DIR/settings" "$BUNDLE_DIR/settings/nodes" "$b"
  [ -e "$IMPORT_HOME/pushed.$w" ] || cl_push "$w" "$a" || { echo "$w: the tool could not be copied to it over SSH"; return 1; }
  remote "$a" run base5 < /dev/null | python3 "$HELPER" node-extract "$b" 'base-installed/*' targets.json \
    && [ -s "$b/targets.json" ] || { echo "$w: its installed settings could not be read over SSH"; return 1; }
  pristine_base "$b/base-installed" "$w"
  echo "$w: installed base read: $(ls "$b/base-installed" | tr '\n' ' ')"; }
node_dec() { python3 "$HERE/next_flow.py" node-dec "$@"; }
pl_node_settings() { # a Wazuh 5.0.4 worker's settings questions, against the files Wazuh 5.0.4 installed on it ($CL_NODE)
  local w=$CL_NODE from seed=0 rc=0 tmp v4
  [ -s "$STATE/match.json" ] || { echo "$w: its settings are compared once you chose which Wazuh 4.x settings go where"; return 3; }
  from=$(pair_of "$w"); [ -n "$from" ] || { echo "$w keeps the settings Wazuh 5.0.4 installed on it"; return 0; }
  if [ -s "$IMPORT_HOME/settings.digest" ] && [ "$(cat "$IMPORT_HOME/settings.digest")" = "$(part_digest settings)" ]; then
    echo "settings unchanged since an earlier import: nothing to plan"; return 0; fi
  settings_same "$w" && return 0
  v4=$(v4src "$w")
  local mv4; mv4=$(v4src "$(m5_name)")
  echo "$w: its 4.x settings $(src_digest "$v4"), the master's $( [ -n "$mv4" ] && src_digest "$mv4" || echo none) (the <cluster> section and the stock reference aside)"
  if [ -n "$mv4" ] && [ "$(src_digest "$v4")" = "$(src_digest "$mv4")" ]; then
    seed=1   # the same 4.x settings as the master's (the <cluster> section aside): its answers stand for these questions
    if [[ "${QSTEP_OPEN:-}" == *"settings: compare with the installed Wazuh 5.0.4"* ]]; then echo "$w: its questions come once the master's are answered (the same 4.x settings)"; return 3; fi
  fi
  cl_base5 "$w" || return 1
  tmp=$(mktemp "$IMPORT_HOME/.node-dec.XXXXXX")
  node_dec get "$MIGRATION_DECISIONS" "$w" "$tmp" "$seed"
  DECISIONS_SHOWN="$MIGRATION_DECISIONS" python3 "$HERE/settings_stage.py" plan --v4 "$v4" --stock "$v4/stock" --base "$BUNDLE_DIR/settings/nodes/$w/base-installed" \
    --decisions "$tmp" --work "$BUNDLE_DIR/settings/nodes/$w/plan" || rc=$?
  node_dec put "$MIGRATION_DECISIONS" "$w" "$tmp"; rm -f "${tmp:?}"
  return $rc; }
enrollment_kept() { # enrollment_kept <candidate folder or ""> <manager>: the 4.x enrollment setting the conversion did not carry
  # (settings_stage.py auth-kept-5x.json), kept with the import's state for the "To do later" list: the candidate folder
  # is part of the file's decrypted copy, which every run deletes at its end (a rerun after a stop skips the settings step)
  local d="$IMPORT_HOME/enrollment-kept"
  if [ -n "$1" ] && [ -s "$1/auth-kept-5x.json" ]; then mkdir -p "$d"; cp -f "$1/auth-kept-5x.json" "$d/$2.json"
  else rm -f "$d/$2.json"; fi; }
cl_settings_convert() { # every manager's candidate files, then the cross-node check: nothing is applied anywhere before it passes
  unchanged settings && { echo skip > "$STATE/settings.skip"; return 0; }
  local t from v4 c base dec tmp="" cands=() m5 rc
  m5=$(m5_name)
  for t in $(managers5); do
    from=$(pair_of "$t")
    if [ "$t" = "$m5" ]; then collect_base; base="$BUNDLE_DIR/settings/base-installed"; c="$BUNDLE_DIR/settings/candidate"; dec="$MIGRATION_DECISIONS"
    else cl_base5 "$t" || return 1; base="$BUNDLE_DIR/settings/nodes/$t/base-installed"; c="$BUNDLE_DIR/settings/nodes/$t/candidate"
         tmp=$(mktemp "$IMPORT_HOME/.node-dec.XXXXXX"); node_dec get "$MIGRATION_DECISIONS" "$t" "$tmp"; dec=$tmp; fi
    if [ -z "$from" ] || settings_same "$t"; then    # E15: a manager whose settings are those already applied keeps them
      [ -n "$from" ] || { echo "$t keeps the settings Wazuh 5.0.4 installed on it"; enrollment_kept "" "$t"; }; cands+=("$base/wazuh-manager.conf")
      [ -z "$tmp" ] || rm -f "${tmp:?}"; tmp=""; continue; fi
    v4=$(v4src "$t"); rc=0
    DECISIONS_SHOWN="$MIGRATION_DECISIONS" python3 "$HERE/settings_stage.py" convert --v4 "$v4" --stock "$v4/stock" --base "$base" --decisions "$dec" --out "$c" || rc=$?
    if [ -n "$tmp" ]; then node_dec put "$MIGRATION_DECISIONS" "$t" "$tmp"; rm -f "${tmp:?}"; tmp=""; fi
    [ "$rc" = 0 ] || return "$rc"
    enrollment_kept "$c" "$t"
    echo "$t: converted from the settings of the Wazuh 4.x manager $from"
    if [ -s "$c/wazuh-manager.conf" ]; then cands+=("$c/wazuh-manager.conf"); else cands+=("$base/wazuh-manager.conf"); fi   # unchanged: the installed one
  done
  if [ ${#cands[@]} -gt 1 ]; then
    python3 "$HERE/converter/cluster_check.py" ${cands[@]+"${cands[@]}"} || { echo "the cross-node check failed: nothing was applied on any manager"; return 1; }
  fi; }
settings_key() { # settings_key <Wazuh 5.0.4 manager>: what its settings are made from (the 4.x settings it gets and the answers
  # about them): equal to the last applied one, the manager is not touched again (E15-cluster-deb: an unchanged master was
  # applied and restarted again because a worker's 4.x settings had changed)
  local t=$1 v4; v4=$(v4src "$t")
  { echo "$(pair_of "$t") $( [ -n "$v4" ] && src_digest "$v4")"
    python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); s=d.get("settings") if sys.argv[2] == "1" else (d.get("nodes") or {}).get(sys.argv[3]); print(json.dumps(s, sort_keys=True))' \
      "$MIGRATION_DECISIONS" "$([ "$t" = "$(m5_name)" ] && echo 1 || echo 0)" "$t" 2>/dev/null; } | sha256sum | cut -c1-16; }
settings_same() { # settings_same <Wazuh 5.0.4 manager>: 0 (and one line) when its settings are those an earlier import applied
  [ -s "$IMPORT_HOME/settings-applied.$1" ] && [ "$(cat "$IMPORT_HOME/settings-applied.$1")" = "$(settings_key "$1")" ] || return 1
  echo "$1: its settings are unchanged since an earlier import: not applied again (no restart)"; : > "$STATE/settings.same.$1"; same_note; }
cl_settings_master() { # this master's converted settings: staged, checked, restarted (the installed files back on a failure)
  [ ! -e "$STATE/settings.skip" ] || { echo "settings unchanged since an earlier import"; same_note; return 0; }
  [ -n "$(pair_of "$(m5_name)")" ] || { echo "this manager keeps the settings Wazuh 5.0.4 installed on it"; return 0; }
  settings_same "$(m5_name)" && return 0
  local S="$BUNDLE_DIR/settings" c="$BUNDLE_DIR/settings/candidate"
  python3 "$HERE/settings_stage.py" apply --candidate "$c" --saved "$S/saved" --targets "$(cat "$S/targets.json")" \
    --validate-cmd "$V5/bin/wazuh-manager-conf -f $c/wazuh-manager.conf validate" --check-cmd "$V5/bin/wazuh-manager-control check" || return 1
  ts > "$STATE/T_settings_staged"
  im_restart || return 1
  settings_key "$(m5_name)" > "$IMPORT_HOME/settings-applied.$(m5_name)"; }
cl_settings_worker() { # one Wazuh 5.0.4 worker's converted settings, applied on it over SSH ($CL_NODE)
  [ ! -e "$STATE/settings.skip" ] || { echo "settings unchanged since an earlier import"; same_note; return 0; }
  local w=$CL_NODE a; [ -n "$(pair_of "$w")" ] || { echo "$w keeps the settings Wazuh 5.0.4 installed on it"; same_note; return 0; }
  settings_same "$w" && return 0
  a=$(addr_of "$w")
  [ -e "$IMPORT_HOME/pushed.$w" ] || cl_push "$w" "$a" || { echo "$w: the tool could not be copied to it over SSH"; return 1; }
  local o="$IMPORT_HOME/apply5.$w.out" rest back
  tar -C "$BUNDLE_DIR/settings/nodes/$w/candidate" -cf - . | remote "$a" run apply5 | tee "$o" && rm -f "$o" || {
    # the worker's manager did not start on its converted settings: its installed ones are back (said in plain words)
    back=$(sed -n 's/^.*the converted settings are refused: its installed settings are back//p' "$o" 2>/dev/null | tail -n1) || back=""; rm -f "$o"
    if [ -n "$back" ]; then rest=$(parts_but settings)
      stop_words "Wazuh 5.0.4 did not start on $w with its converted settings, so they are refused there: its installed settings are back $(if [ "$back" = " and the manager runs on them" ]; then echo "and its manager runs on them"; else echo "but its manager does not come up on them either (check it on $w: sudo systemctl status wazuh-manager)"; fi)." \
        "Its manager log on $w (${V5#$R}/logs/wazuh-manager.log) says why. Once the cause is fixed there (a port in use, a start slower than the service allows), run the same command again.${rest:+ To load the other parts meanwhile: sudo $ME import ${IN_FILE:-FILE} --only $rest}"; fi
    return 1; }
  settings_key "$w" > "$IMPORT_HOME/settings-applied.$w"; }
cl_settings_done() { # what the settings part loaded, per manager
  [ ! -e "$STATE/settings.skip" ] || return 0
  part_digest settings > "$IMPORT_HOME/settings.digest"
  local t from words="" rep m5 left; m5=$(m5_name); mkdir -p "$IMPORT_HOME/reports"
  for t in $(managers5); do
    from=$(pair_of "$t"); rep="$BUNDLE_DIR/settings/candidate/report.md"; [ "$t" = "$m5" ] || rep="$BUNDLE_DIR/settings/nodes/$t/candidate/report.md"
    [ ! -s "$rep" ] || report_applied "$rep" "$IMPORT_HOME/reports/settings-report-$t.md" "$([ "$MATCH" != 1 ] || echo "$BUNDLE_DIR/settings/src/$t")"
    words+="${words:+; }$t $(if [ -e "$STATE/settings.same.$t" ]; then echo "unchanged, not applied again"; elif [ -n "$from" ]; then echo "from $from"; else echo "kept as installed"; fi)"
  done
  left=$(python3 -I -c 'import json,sys; print("; ".join(l.replace("decided by the tool: ", "") for l in json.load(open(sys.argv[1])).get("said", []) if "not loaded" in l))' "$STATE/match.json")
  loaded settings "the manager configuration of each manager, converted ($words); what Wazuh 5.0.4 has no place for is in $IMPORT_HOME/reports/$(archives_dropped "$BUNDLE_DIR/v4/config")${left:+. ${left^}}"; }

# --- on a Wazuh 5.0.4 worker: its own part of the import (migrate.sh __node, through cluster/remote.sh run)
node_base5() { BUNDLE_DIR="$WAZUH_MIGRATE_HOME/node/work"; rm -rf "${BUNDLE_DIR:?}/settings"; mkdir -p "$BUNDLE_DIR/settings"
  collect_base >&2; tar -C "$BUNDLE_DIR/settings" -cf - base-installed targets.json; }
worker5_up() { local i st
  for i in $(seq 1 "${API5_WAIT_TRIES:-20}"); do
    st=$($V5/bin/wazuh-manager-control status 2>/dev/null || true)
    if ! grep -q "not running" <<<"$st"; then wait_clusterd && return 0; fi
    sleep "${API5_WAIT_STEP:-3}"; done
  return 1; }
node_apply5() { # the candidate files (a tar on standard input): validated, staged, checked, restarted; the installed
  # files go back when the manager does not come up on them
  local W="$WAZUH_MIGRATE_HOME/node/work/settings" c
  c="$W/candidate"; rm -rf "${c:?}"; mkdir -p "$c"; chmod 700 "$W" "$c"; tar -xf - -C "$c"
  [ -s "$W/targets.json" ] || { BUNDLE_DIR="$WAZUH_MIGRATE_HOME/node/work"; collect_base; }
  python3 "$HERE/settings_stage.py" apply --candidate "$c" --saved "$W/saved" --targets "$(cat "$W/targets.json")" \
    --validate-cmd "$V5/bin/wazuh-manager-conf -f $c/wazuh-manager.conf validate" --check-cmd "$V5/bin/wazuh-manager-control check" || return 1
  # a failed restart (the unit's start fails or times out) takes the same way back as a manager that does not come up
  if ! systemctl restart wazuh-manager || ! worker5_up; then
    echo "the manager did not come up on the converted settings: putting the installed files back"
    python3 "$HERE/settings_stage.py" restore --saved "$W/saved" --targets "$(cat "$W/targets.json")"
    if systemctl restart wazuh-manager && worker5_up; then echo "$(host_short): the converted settings are refused: its installed settings are back and the manager runs on them"
    else echo "$(host_short): the converted settings are refused: its installed settings are back, but the manager does not come up on them either"; fi
    return 1; fi
  echo "$(host_short): restarted on its converted settings; the cluster daemon answers"; }

###################################################################################### EXPORT (on the 4.x all-in-one or master)
src_series() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("source_series", "4.14"))' "$HERE/manifest/builds.json"; }
src_refusal() { # src_refusal <who runs> <package version>: the one line for a version the export does not take (any
  # 4.14.x is taken: manifest/builds.json "source_series"); what to do depends on the version
  local v=${2%%-*} s; s=$(src_series)
  case "$v" in
    5.*) echo "$1 runs Wazuh $v, and this tool exports Wazuh $s.x only: run the export on your Wazuh $s.x";;
    *) if python3 -I -c 'import sys; t=lambda v: tuple(int(x) for x in v.split(".")[:2]); sys.exit(0 if t(sys.argv[1]) < t(sys.argv[2]) else 1)' "$v" "$s" 2>/dev/null
       then echo "$1 runs Wazuh $v, and this tool exports Wazuh $s.x only: upgrade Wazuh to $s.x first, then export"
       else echo "$1 runs Wazuh $v, and this tool exports Wazuh $s.x only, so it cannot migrate this version"; fi;;
  esac; }
ex_check() { # what the export needs; refuses in one plain line
  local v ok=1
  [ "$(id -u)" = 0 ] || [ -n "$R" ] || refuse "run the export as root (sudo $ME export)"
  v=$(pkgver wazuh-manager)
  [ -n "$v" ] || refuse "Wazuh 4.x is not installed on this machine (no wazuh-manager package): run the export on your Wazuh 4.x all-in-one. $NOT_HERE"
  python3 "$HELPER" source-version "$(host_short)" wazuh-manager "$v" wazuh-indexer "$(pkgver wazuh-indexer)" \
      wazuh-dashboard "$(pkgver wazuh-dashboard)" > "$LOGS/source-version.txt" 2>&1 || ok=0
  if [ "$ok" = 0 ]; then
    refuse "$(src_refusal "this machine" "$v")"
  fi
  echo "${v%%-*}" > "$STATE/source.version"
  local role; role=$(python3 "$HERE/next_flow.py" cluster-role "$V4/etc/ossec.conf" 2>/dev/null || echo single)
  case "$role" in
    worker*) refuse "this is a worker of a Wazuh 4.x cluster: run the export on its master (${role#worker }): it reads every node from there";;
    master) echo cluster > "$STATE/deployment";;
    *) if [ -z "$(pkgver wazuh-indexer)" ]; then echo cluster > "$STATE/deployment"; echo single > "$STATE/role4"   # one manager, the indexer on other nodes
       else echo all-in-one > "$STATE/deployment"; fi;;
  esac
  python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 8))' || refuse "python3 3.8 or later is needed"
  # a FIPS host refuses some hashes: tried before Wazuh 4.x is stopped, never found after it
  python3 "$HELPER" hash-check > "$LOGS/hash-check.txt" 2>&1 || refuse "$(sed -n 's/^REFUSED: //p' "$LOGS/hash-check.txt" | head -n1)"
  python3 "$HERE/export_file.py" selftest --work "$WORK_DIR" > "$LOGS/gpg-selftest.txt" 2>&1 || refuse "$(grep -h 'REFUSED' "$LOGS/gpg-selftest.txt" | sed 's/^REFUSED: //' | head -n1 || echo "gpg does not work on this machine")"
}
ex_names() { # the carried names (your rules, decoders and lists, the stock ruleset, the agent groups): one holding a
  # control character (a line break) would split its line in the file's list of contents, and a file with a second name
  # (a hard link) would go in the file as a hard link, which the import refuses; both refused before Wazuh 4.x is stopped
  local roots=()
  if part_on ruleset; then roots+=("$V4/etc/rules" "$V4/etc/decoders" "$V4/etc/lists" "$V4/ruleset"); fi
  if part_on agents; then roots+=("$V4/etc/shared"); fi
  [ ${#roots[@]} != 0 ] || return 0
  python3 "$HERE/export_file.py" check-names ${roots[@]+"${roots[@]}"} > "$LOGS/names-check.txt" 2>&1 \
    || refuse "$(sed -n 's/^REFUSED: //p' "$LOGS/names-check.txt" | head -n1)"
}
tar_shown() { # the wazuh-install-files.tar the person gave or the tool found, for the lines the person reads: the tool
  # reads its private copy (next_flow data_copy), whose place is said nowhere
  local s; s="$(dirname "$(dirname "$V4_INSTALL_FILES_TAR")")/V4_INSTALL_FILES_TAR.source"
  if [ -s "$s" ] && [ "$(basename "$(dirname "$V4_INSTALL_FILES_TAR")")" = V4_INSTALL_FILES_TAR ]; then head -n1 "$s"; else printf '%s\n' "$V4_INSTALL_FILES_TAR"; fi; }
sudo_home() { # the user who ran the tool with sudo, when the export file can go in that user's home: sets EXPORT_USER,
  # EXPORT_UID, EXPORT_GID and EXPORT_HOME (the home under WM_ROOT in the tests). That user copies the file to Wazuh 5.0.4
  # without root (one scp). Not when sudo was run by root, the name or the home is not plain, the home is not a folder of
  # its own (a link), or it is where the 4.x removal deletes or a reboot empties: the file then goes to /root
  local u=${SUDO_USER:-} e n x uid gid g c h sh
  [ -n "$u" ] && [ "$u" != root ] && [[ "$u" =~ ^[A-Za-z0-9_][A-Za-z0-9._-]*$ ]] || return 1
  e=$(getent passwd "$u" 2>/dev/null | head -n1) || return 1
  IFS=: read -r n x uid gid g h sh <<<"$e"
  [ "$n" = "$u" ] && [[ "$uid" =~ ^[0-9]+$ ]] && [[ "$gid" =~ ^[0-9]+$ ]] && [ "$uid" != 0 ] || return 1
  [[ "$h" =~ ^/[A-Za-z0-9._/-]+$ ]] && [[ "$h" != *..* ]] || return 1
  h="$R$h"; [ -d "$h" ] && [ ! -L "$h" ] || return 1
  ! under_unsafe "$h/x" > /dev/null || return 1
  [ "$(stat -f -c %T "$h" 2>/dev/null)" != tmpfs ] || return 1
  EXPORT_USER=$u; EXPORT_UID=$uid; EXPORT_GID=$gid; EXPORT_HOME=$h; }
ex_out_check() { # the export file: never where the 4.x removal deletes or a reboot empties, never over another file
  local u d
  if u=$(under_unsafe "$OUT_FILE"); then refuse "the export file cannot go under $u: removing Wazuh 4.x or a reboot deletes it. Choose a place such as /root or /var/backups (-o FILE)"; fi
  { [ ! -e "$OUT_FILE" ] && [ ! -L "$OUT_FILE" ]; } || refuse "$OUT_FILE already exists: choose another name (-o FILE); the tool never overwrites a file"
  d=$(dirname "$OUT_FILE"); [ -d "$d" ] || refuse "the folder $d does not exist: create it or choose another place (-o FILE)"
  if [ "$(stat -f -c %T "$d" 2>/dev/null)" = tmpfs ]; then refuse "the folder $d is in memory (tmpfs): a reboot empties it. Choose a place such as /root (-o FILE)"; fi
}
ex_space() { # the copy and the file both fit. The export copies the primaries only (never a replica), compressed, and the
  # file is about as big (the file was 0.17 to 0.28 of the primaries in the exports measured): the primaries once and a
  # fixed margin are enough
  local need free b=0
  if part_on alerts || part_on archives; then
    b=$(idx4 GET "/_cat/indices/wazuh-alerts-4.x-*,wazuh-archives-4.x-*?h=pri.store.size&bytes=b" 2>/dev/null | awk '{s+=$1} END{print s+0}') || b=0
    need=$(( b + 200 * 1048576 ))
    free=$(df -PB1 "$WAZUH_MIGRATE_HOME" 2>/dev/null | awk 'NR==2{print $4}') || free=""; free=${free:-0}
    echo "space: the old alerts and archives take $((b / 1048576)) MB in the indexer (primaries); $((free / 1048576)) MB free for the copy"
    if [ "$free" -lt "$need" ] && [ "$free" != 0 ]; then
      stop_words "Not enough free disk for the copy of the old alerts and archives: about $((need / 1048576)) MB are needed in $WAZUH_MIGRATE_HOME, $((free / 1048576)) MB are free. Nothing was changed: Wazuh 4.x still runs." \
        "Put the tool's work folder and the file on a disk with more room, for example: sudo WAZUH_MIGRATE_HOME=/bigger/disk/wazuh-migrate $ME export -o /bigger/disk/wazuh-export.tar.gz.gpg (use the same WAZUH_MIGRATE_HOME on later exports of this machine)."
      # the stop words above are the screen's one line: the log line has no REFUSED word, which the console would show too
      log "space: not enough free disk for the copy: about $((need / 1048576)) MB are needed in $WAZUH_MIGRATE_HOME, $((free / 1048576)) MB are free"; exit 2; fi
  fi
}
ex_out_space() { # B11 (E23-aio-same A1): the folder of the file itself, checked before the passphrase and before Wazuh 4.x
  # is stopped (a full -o folder was found only by gpg, after the stop and the copy): the file is at most about the size
  # of the old alerts and archives in the indexer (primaries), plus room to spare; on the tool's own disk the copy's check covers it
  local b=0 od fo nf dh do_
  if part_on alerts || part_on archives; then
    b=$(idx4 GET "/_cat/indices/wazuh-alerts-4.x-*,wazuh-archives-4.x-*?h=pri.store.size&bytes=b" 2>/dev/null | awk '{s+=$1} END{print s+0}') || b=0; fi
  od=$(dirname "$OUT_FILE"); fo=$(df -PB1 "$od" 2>/dev/null | awk 'NR==2{print $4}') || fo=""; fo=${fo:-0}
  dh=$(df -P "$WAZUH_MIGRATE_HOME" 2>/dev/null | awk 'NR==2{print $6}') || dh=""; do_=$(df -P "$od" 2>/dev/null | awk 'NR==2{print $6}') || do_=""
  nf=$(( ${b:-0} + 50 * 1048576 ))
  echo "space: $((fo / 1048576)) MB free in $od for the file (about $((nf / 1048576)) MB needed at most)"
  if { [ -n "$do_" ] && [ "$do_" != "$dh" ]; } || ! { part_on alerts || part_on archives; }; then
    [ "$fo" -ge "$nf" ] || [ "$fo" = 0 ] || refuse "not enough free disk in $od for the file: about $((nf / 1048576)) MB are needed, $((fo / 1048576)) MB are free. Free some space there or choose another place (-o FILE)"
  fi
}
identity_live_copy() { # identity_live_copy <dir>: a consistent private copy of what the identity tool reads, taken while 4.x runs.
  # The identity tool reads a STOPPED manager's files; its databases are copied with SQLite's own backup (a consistent
  # snapshot of a live database), the other files as they are. The copy has no running daemon, so the tool's check passes
  # for what it really is: files that nothing writes to.
  local d=$1 f
  rm -rf "$d"; mkdir -p "$d/etc" "$d/queue/db" "$d/api/configuration/security"; chmod 700 "$d"
  for f in VERSION.json VERSION; do [ ! -f "$V4/$f" ] || cp -p "$V4/$f" "$d/$f"; done
  for f in client.keys authd.pass ossec.conf local_internal_options.conf; do [ ! -f "$V4/etc/$f" ] || cp -p "$V4/etc/$f" "$d/etc/$f"; done
  [ ! -d "$V4/etc/shared" ] || cp -a "$V4/etc/shared" "$d/etc/shared"
  [ ! -f "$V4/api/configuration/api.yaml" ] || cp -p "$V4/api/configuration/api.yaml" "$d/api/configuration/api.yaml"
  python3 -I - "$V4/queue/db/global.db" "$d/queue/db/global.db" "$V4/api/configuration/security/rbac.db" "$d/api/configuration/security/rbac.db" <<'PY'
import os, sqlite3, sys
for src, dst in zip(sys.argv[1::2], sys.argv[2::2]):
    if not os.path.isfile(src):
        continue
    s = sqlite3.connect("file:%s?mode=ro" % src, uri=True, timeout=30)
    d = sqlite3.connect(dst)
    s.backup(d)
    d.close(); s.close()
    os.chmod(dst, 0o600)
PY
}
ex_facts() { # B10 (J-B): what only a running 4.x manager tells (each agent's address, version, status), read before the
  # stop; a 4.x an earlier export stopped gives what that export read (kept, root only)
  local f="$BUNDLE_DIR/preflight/fleet-facts.json" kept="$WAZUH_MIGRATE_HOME/export-fleet-facts.json"
  mkdir -p "$BUNDLE_DIR/preflight"
  if WAZUH_API_PASSWORD="$V4_API_PASSWORD" python3 "$(stagep fleet-facts-4x.py)" --api "${API4_URL:-https://localhost:55000}" --insecure --out "$f" > "$LOGS/fleet-facts.log" 2>&1; then
    # the count of the agents read (the log's last lines are single agents: the screen showed only the last ones)
    awk '/^[0-9]+ agents written to /{ print $1 " agent" ($1 == 1 ? "" : "s") " read (each one in " L ")"; exit }' L="$LOGS/fleet-facts.log" "$LOGS/fleet-facts.log"
    # connected agents whose live configuration Wazuh 4.x did not give: the manager address they use is not known
    local nr; nr=$(sed -n 's/^CLIENT NOT READ \([0-9][0-9]*\):.*/\1/p' "$LOGS/fleet-facts.log" | tail -n1)
    if [ -n "$nr" ]; then
      echo "WARN Wazuh 4.x did not give the live configuration of $nr connected agent(s), so the manager address they use is not known and $ME import --upgrade-agents cannot check it against the Wazuh 5.0.4 certificate for them (their IDs: $LOGS/fleet-facts.log)"
      echo "screen: Warning: Wazuh 4.x did not give the live configuration of $nr connected agent(s), so the manager address they use is not known and $ME import --upgrade-agents cannot check it against the Wazuh 5.0.4 certificate for them (their IDs: $LOGS/fleet-facts.log)."; fi
    cp -f "$f" "$kept"; chmod 600 "$kept"; return 0; fi
  tail -n 5 "$LOGS/fleet-facts.log"
  if ! systemctl is-active --quiet wazuh-manager 2>/dev/null; then
    if [ -s "$kept" ]; then cp -f "$kept" "$f"
      echo "the Wazuh 4.x manager is stopped (an earlier export stopped it): what it knew of each agent comes from that export ($(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("captured_at") or "an earlier export")' "$kept" 2>/dev/null))"
      return 0; fi
    stop_words "The Wazuh 4.x manager is not running, and no earlier export read what it knows of your agents. Nothing was changed." \
      "Start it (sudo systemctl start wazuh-manager), then run the same command again: the export stops it again before it copies."
    return 2; fi
  return 1; }
managers4() { # a cluster's Wazuh 4.x managers, each with its address, the master as "this machine" (B11, E23-cluster-deb
  # D7: the first line names it by its host name, the node list by its node name); nothing on an all-in-one
  if [ "$CLUSTER" = 1 ] && [ -n "${NODES_FILE:-}" ] && [ -n "$(nodes_of worker 2>/dev/null)" ]; then
    nodes_of master worker | awk '{ if ($2 == "master") printf "%s%s (this machine, %s)", (NR > 1 ? ", " : ""), $1, $3; else printf "%s%s (%s)", (NR > 1 ? ", " : ""), $1, $3 }'; fi; }
stop_cmd4() { # the one command that starts Wazuh 4.x again (a cluster: on each manager)
  local m; m=$(managers4)
  if [ -n "$m" ]; then echo "on each Wazuh 4.x manager ($m): sudo systemctl enable --now wazuh-manager filebeat"
  else echo "sudo systemctl enable --now wazuh-manager filebeat"; fi; }
stop_line4() { # stop_line4 [end]: at the export's end, the short stop in one sentence, as the guide says it: the events the
  # agents produce while the 4.x manager is stopped are lost (a 4.x agent loses what it kept when it first connects to 5.0.4).
  # A finished export does not offer to start Wazuh 4.x again (the guide's "Export again" page says how and when); a
  # failed one gives the command, since nothing was exported
  if [ "${1:-}" = end ]; then
    local m; m=$(managers4)
    echo "Wazuh 4.x is stopped${m:+ on each manager ($m)}, so nothing arrives after the copy. The events your agents produce while it is stopped are lost: install Wazuh 5.0.4 and import soon."
  else echo "Wazuh 4.x is stopped, so nothing arrives after the copy. To start it again meanwhile, $(stop_cmd4) (then export again just before you switch)."; fi; }
ex_stop4() { # B10 (J-B, user test of 2026-11-30): the 4.x manager and Filebeat stopped before the copy, so nothing arrives after it,
  # and left stopped (the indexer and the dashboard keep running for the copy); on a cluster every manager, over the same SSH
  local u was="" n r a
  for u in wazuh-manager filebeat; do ! systemctl is-active --quiet "$u" 2>/dev/null || was+=" $u"; done
  systemctl stop wazuh-manager || { echo "the Wazuh 4.x manager could not be stopped (systemctl stop wazuh-manager)"; return 1; }
  systemctl stop filebeat 2>/dev/null || echo "filebeat: not stopped (not installed here?)"
  # and disabled: a reboot of this machine would start Wazuh 4.x again, and its agents would go back to it
  systemctl disable --quiet wazuh-manager 2>/dev/null || echo "wazuh-manager: not disabled (a reboot starts it again)"
  systemctl disable --quiet filebeat 2>/dev/null || true
  echo "this machine: Wazuh 4.x stopped and disabled (wazuh-manager, filebeat)${was:+; they were running:$was}${was:-; they were stopped already (an earlier export)}"
  if [ "$CLUSTER" = 1 ] && [ -n "${NODES_FILE:-}" ]; then
    while read -r n r a; do
      [ -n "$n" ] || continue
      remote "$a" stop4 < /dev/null || { echo "$n ($a): Wazuh 4.x could not be stopped over SSH"; return 1; }
    done < <(nodes_of worker)
  fi
  : > "$STATE/stopped4"; date -u +%Y-%m-%dT%H:%M:%SZ > "$WAZUH_MIGRATE_HOME/export-stopped-4x"
  echo "Wazuh 4.x stays stopped: $(stop_cmd4) starts it again"; }
identity_words() { # identity_words <identity tool log>: the identity tool's lines that this tool's import makes untrue, in
  # the words of what it does: the identity tool says its import refuses an enrollment password under 16 bytes and that
  # a group agent.conf that is not well-formed XML is carried as is; this tool's import keeps the Wazuh 5.0.4 password and
  # carries the group without that file (the WARN lines after it say what to do). RC 3: its "See the migration guide
  # "<title>"" names pages the published guide does not have; the import's To do list says what to set up instead.
  # The identity tool is not changed.
  sed -i -E \
    -e "s#^(.*4\.x ossec\.conf: .*) See the migration guide [\"][^\"]*[\"]\.\$#\1 The import's To do list says what to set up on Wazuh 5.0.4.#" \
    -e "s#^WARNING: the 4\.x enrollment password is shorter than 16 bytes.*#note: the 4.x enrollment password is shorter than 16 bytes, which Wazuh 5.0.4 does not accept: the import keeps the Wazuh 5.0.4 password and registers the agents with their keys (the WARN line below says what to do)#" \
    -e "s#^([[:space:]]*- group '[^']+': agent\.conf is not well-formed XML); it is carried as is, and the 5\.0 manager will refuse it at import\.\$#\1: the import carries the group and its agents without it (the WARN line below says what to fix).#" \
    "$1"
}
ex_agents() {
  local snap="$WORK_DIR/identity-source" n
  identity_live_copy "$snap"
  n=$(usable_keys "$snap/etc/client.keys")
  if [ "$n" = 0 ]; then   # the identity tool refuses a source with no agent ("nothing to migrate"): its two files and the groups instead
    local d="$BUNDLE_DIR/identity-noagents"; rm -rf "${d:?}"; mkdir -p "$d"; chmod 700 "$d"
    [ ! -s "$snap/etc/authd.pass" ] || cp -p "$snap/etc/authd.pass" "$d/authd.pass"
    { echo "source: 4.x manager with no agent in client.keys, $(ts)"; ( cd "$d" && sha256sum authd.pass 2>/dev/null || true ); } > "$d/MANIFEST"
    echo "no agent in client.keys: the agent groups and the enrollment password are carried"
  else
    rm -rf "$BUNDLE_DIR/identity"
    $(py4) "$IDENTITY_TOOL" export "$BUNDLE_DIR/identity" --source-dir "$snap" --with-password > "$LOGS/identity-export.log" 2>&1 \
      || { tail -n 30 "$LOGS/identity-export.log"; rm -rf "$snap"; return 1; }
    sed -i "s#$snap#$V4#g" "$LOGS/identity-export.log"   # the review names the 4.x paths, not the private copy's
    identity_words "$LOGS/identity-export.log"
    { grep -v '^$' "$LOGS/identity-export.log" || true; } | head -n 14
  fi
  rm -rf "$BUNDLE_DIR/groups4"; mkdir -p "$BUNDLE_DIR/groups4"
  local g; for g in "$snap"/etc/shared/*/; do [ -d "$g" ] || continue; g=$(basename "$g"); mkdir -p "$BUNDLE_DIR/groups4/$g"
    find "$snap/etc/shared/$g" -maxdepth 1 -type f ! -name merged.mg -exec cp -p {} "$BUNDLE_DIR/groups4/$g/" \; ; done
  # the md5 of each group's merged.mg: what a 4.x agent of the group holds and compares at each connection; the import
  # checks Wazuh 5.0.4 reports the same before any agent comes in (another sum makes the agent reload and drop what it kept)
  python3 "$HELPER" merged-sums "$snap/etc/shared" > "$BUNDLE_DIR/groups4-merged.json" 2> "$LOGS/merged-sums.log" \
    || { rm -f "$BUNDLE_DIR/groups4-merged.json"; echo "WARN the group files' checksums could not be read: the import does not compare them ($(tail -n1 "$LOGS/merged-sums.log"))"; }
  # an enrollment password Wazuh 5.0.4 refuses (under 16 bytes): said now, while Wazuh 4.x is still here
  if [ -s "$snap/etc/authd.pass" ]; then local pn; pn=$(pw_bytes "$snap/etc/authd.pass")
    if [ "$pn" -lt 16 ]; then
      echo "WARN your enrollment password (/var/ossec/etc/authd.pass) is $pn characters; Wazuh 5.0.4 needs at least 16, so the import keeps the Wazuh 5.0.4 password and agents that still enroll need that one. To carry yours, lengthen it on Wazuh 4.x (and on the agents that enroll with it), then export again"
      echo "screen: Your enrollment password is $pn characters; Wazuh 5.0.4 needs at least 16, so the import keeps the Wazuh 5.0.4 one (your agents are registered with their keys and do not need it)."; fi; fi
  # a group file 4.x keeps although it is not well-formed (edited by hand): said now; the import carries the group without it
  python3 -I - "$BUNDLE_DIR/groups4" "$HERE/converter" <<'PY' || true
import os, sys
from xml.parsers import expat
d = sys.argv[1]
sys.path.insert(0, sys.argv[2])
sys.dont_write_bytecode = True
from migration_common import as_4x_reads   # "--" in a comment and a bare & are read by 4.x and carried by the import
for g in sorted(os.listdir(d)):
    f = os.path.join(d, g, "agent.conf")
    if not os.path.isfile(f):
        continue
    p = expat.ParserCreate()
    try:
        p.Parse(b"<r>" + as_4x_reads(open(f, "rb").read())[0] + b"</r>", True)
    except expat.ExpatError as e:
        w = ("group %s: its agent.conf is not well-formed XML (line %d): the import carries the group and its agents without it. "
             "To carry it, correct /var/ossec/etc/shared/%s/agent.conf and export again" % (g, e.lineno, g))
        print("WARN " + w)
        print("screen: " + w[:1].upper() + w[1:] + ".")
PY
  rm -rf "$snap"
  # the old alerts' group stamp needs each agent's id, name and groups
  [ ! -s "$BUNDLE_DIR/identity/manifest.json" ] || python3 -I - "$BUNDLE_DIR/identity/manifest.json" "$BUNDLE_DIR/history-registry.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
reg = {"source": "the 4.x registry at the export (identity bundle)",
       "agents": {"%03d" % int(a["id"]): {"name": a["name"], "groups": list(a.get("groups") or [])} for a in m.get("agents", [])}}
json.dump(reg, open(sys.argv[2], "w"), indent=1)
PY
  # B10 (J-B): the agents' facts were read before the stop (ex_facts)
  [ -s "$BUNDLE_DIR/preflight/fleet-facts.json" ] || { echo "what Wazuh 4.x knows of the agents was not read before the stop"; return 1; }
  local summary; summary=$(python3 -I - "$BUNDLE_DIR" <<'PY'
import json, os, sys
b = sys.argv[1]
try:
    m = json.load(open(os.path.join(b, "identity", "manifest.json")))
    a, g = len(m.get("agents", [])), len(m.get("groups", [])) + (1 if m.get("default_group") else 0)   # default is carried too
except (OSError, ValueError):
    a, g = 0, len(os.listdir(os.path.join(b, "groups4")))
print("%d agent%s, %d group%s" % (a, "" if a == 1 else "s", g, "" if g == 1 else "s"))
PY
)
  part_note agents 1 "$summary"; echo "agents: $summary"
}
ex_users() {
  local d="$BUNDLE_DIR/api-users"; rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
  python3 -I - "$V4/api/configuration/security/rbac.db" "$d/rbac.db" <<'PY'
import os, sqlite3, sys
s = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True, timeout=30)
d = sqlite3.connect(sys.argv[2]); s.backup(d); d.close(); s.close(); os.chmod(sys.argv[2], 0o600)
c = sqlite3.connect("file:%s?mode=ro" % sys.argv[2], uri=True)
try:
    n = c.execute("SELECT count(*) FROM users WHERE id >= 100").fetchone()[0]
    print("Server API: %d user(s) of your own" % n)
except sqlite3.Error:
    print("Server API: users, roles and policies copied")
PY
  local loc=(); [ "$CLUSTER" != 1 ] || loc=(--local "$(idx_local)")
  python3 "$(stagep indexer_stage.py)" export --bundle "$BUNDLE_DIR" --url "https://$(idxhost):9200" $(idx_cert_args) ${loc[@]+"${loc[@]}"} > "$LOGS/indexer-stage-export.log" 2>&1 \
    || { tail -n 20 "$LOGS/indexer-stage-export.log"; return 1; }
  tail -n 3 "$LOGS/indexer-stage-export.log"
  chmod -R go= "$BUNDLE_DIR/indexer" "$d"
  part_note users 1 "Server API users and roles; indexer users, roles and mappings"
}
os_field() { # os_field <NAME> <os-release>: the value of NAME, its quotes taken off, letters, digits, dots, dashes and underscores only
  sed -n "s/^$1=//p" "$2" 2>/dev/null | head -n1 | sed -E 's/^"(.*)"$/\1/; s/^'"'"'(.*)'"'"'$/\1/' | tr -cd 'A-Za-z0-9._-'; }
settings_stock() { # settings_stock <dir> [<4.x version> [<this manager's internal_options.conf>]]: what the 4.x package itself
  # would write, so that only the site's changes are carried. E14-old C: the reference is chosen by the installed
  # version and system and its words never claim a match that is not there; internal_options.conf is the manager's own
  # (the package replaces it at every upgrade, so it is the stock file of exactly the installed version: the site's
  # changes belong in local_internal_options.conf)
  local o=$1 ver=${2:-$(cat "$STATE/source.version" 2>/dev/null || echo unknown)} io=${3:-$V4/etc/internal_options.conf} os ref="" d why
  # only ID and VERSION_ID are read, as data (a worker's copy comes over SSH): the file is never run
  local osr="${MIG_OS_RELEASE:-$R/etc/os-release}" id vid
  id=$(os_field ID "$osr"); vid=$(os_field VERSION_ID "$osr"); os="${id:-unknown}${vid%%.*}"
  ref=$(python3 -I - "$HERE/converter/refs" "$ver" "$os" <<'PY'
import os, re, sys
d, ver, osn = sys.argv[1:4]
refs = [(m.group(1), m.group(2), n) for n in os.listdir(d) for m in [re.match(r"^stock-([0-9.]+)-(.+)\.txt$", n)] if m]
key = lambda r: tuple(int(x) for x in r[0].split("."))
for ok in (lambda r: r[0] == ver and r[1] == osn, lambda r: r[0] == ver, lambda r: r[1] == osn, lambda r: True):
    c = sorted((r for r in refs if ok(r)), key=key)
    if c:
        print(os.path.join(d, c[-1][2])); break
PY
)
  local rv rs; rv=$(basename "$ref" .txt | sed -E 's/^stock-([0-9.]+)-.*/\1/'); rs=$(basename "$ref" .txt | sed -E 's/^stock-[0-9.]+-//')
  if [ "$rv" = "$ver" ] && [ "$rs" = "$os" ]; then why="made for this release ($ver) and system ($os)"
  else why="made for Wazuh $rv on $rs; this manager runs Wazuh $ver on $os, and none ships for it: a default that differs between the two may be carried as yours"; fi
  rm -rf "$o"; mkdir -p "$o"; python3 -I "$HERE/converter/refpack.py" unpack "$ref" "$o"   # one file per release (refpack.py)
  if [ -s "$io" ]; then cp -f "$io" "$o/internal_options.conf"; why="$why; internal_options.conf: this manager's own (Wazuh $ver's, as the package installed it)"; fi
  echo "stock reference: $(basename "$ref" .txt), $why" | tee "$o/SOURCE"
}
ex_settings() { # the files the settings converter reads, unmodified
  local d="$BUNDLE_DIR/v4/config"; rm -rf "$d"; mkdir -p "$d"
  cp -f $V4/etc/ossec.conf "$d/"
  local f; for f in $V4/etc/local_internal_options.conf $V4/etc/internal_options.conf $V4/api/configuration/api.yaml; do [ ! -f "$f" ] || cp -f "$f" "$d/"; done
  local cj; cj=$(cd / && $(py4) -I -c 'import os, wazuh.core.cluster.utils as u; print(os.path.join(os.path.dirname(u.__file__), "cluster.json"))' 2>/dev/null || true)
  [ -s "$cj" ] || cj=$V4/framework/wazuh/core/cluster/cluster.json
  [ ! -s "$cj" ] || cp -f "$cj" "$d/cluster.json"
  settings_stock "$d/stock"
  find "$d" -maxdepth 1 -type f | sed "s|$d/||" | sort | tr '\n' ' '; echo
  if [ "$CLUSTER" = 1 ]; then   # each worker's own files, read over SSH
    local n r a w=()
    while read -r n r a; do [ -z "$n" ] || { ex_node_settings "$n" "$a" || return 1; w+=("$n"); }; done < <(nodes_of worker)
    part_note settings 1 "the manager configuration of the master$([ ${#w[@]} -eq 0 ] || echo " and of the worker$([ ${#w[@]} = 1 ] || echo s) $(printf '%s, ' ${w[@]+"${w[@]}"} | sed 's/, $//')") (ossec.conf, internal options, api.yaml)"
  else part_note settings 1 "the manager configuration (ossec.conf, internal options, api.yaml)"; fi
}
ex_ruleset() { # what the ruleset tool reads at import: your own rules, decoders and lists, the stock ruleset they build on, and recent alerts
  local d="$BUNDLE_DIR/ruleset-src" n
  rm -rf "$d"; mkdir -p "$d/etc"
  cp -a $V4/etc/rules $V4/etc/decoders $V4/etc/lists "$d/etc/"; cp -f $V4/etc/ossec.conf "$d/etc/"; cp -a $V4/ruleset "$d/ruleset"
  # every other folder or file the 4.x <ruleset> declares (rule_dir, decoder_dir, list, rule_include, decoder_include),
  # at the same place under etc/, where the ruleset tool reads it; what cannot be carried is said, never skipped
  local extra; extra=$(python3 -I - "$V4" "$d" "$STATE/export-todo.txt" <<'PY'
import os, re, shutil, sys
v4, d, todo_p = sys.argv[1:4]
text = open(os.path.join(v4, "etc", "ossec.conf"), errors="replace").read()
text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
seen, carried, todo = [], [], []
for blk in re.findall(r"<ruleset>(.*?)</ruleset>", text, re.S):
    for tag, val in re.findall(r"<(rule_dir|decoder_dir|list|rule_include|decoder_include)(?:\s[^>]*)?>\s*([^<]*?)\s*</\1>", blk):
        p = val.strip()
        if not p or (tag, p) in seen:
            continue
        seen.append((tag, p))
        rel = os.path.relpath(p, v4) if os.path.isabs(p) else os.path.normpath(p)
        if rel.startswith("..") or not (rel.startswith("etc/") or rel.startswith("ruleset/")):
            todo.append("The %s %s in the 4.x <ruleset> is outside /var/ossec/etc, so it was not copied: copy its rules, decoders "
                        "or lists into /var/ossec/etc/rules, etc/decoders or etc/lists on Wazuh 4.x, then export again." % (tag, p))
            continue
        if rel.startswith("ruleset/") or rel.split("/")[:2] in (["etc", "rules"], ["etc", "decoders"], ["etc", "lists"]):
            continue          # copied whole already
        src = os.path.join(v4, rel)
        srcs = [src] + ([src + ".cdb"] if tag == "list" and os.path.isfile(src + ".cdb") else [])
        if not os.path.exists(src):
            todo.append("The %s %s in the 4.x <ruleset> does not exist on Wazuh 4.x, so nothing was copied from it (Wazuh 4.x "
                        "loads nothing from it either)." % (tag, p))
            continue
        for s in srcs:
            dst = os.path.join(d, os.path.relpath(s, v4))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if os.path.isdir(s):
                shutil.copytree(s, dst, symlinks=False, dirs_exist_ok=True)
            else:
                shutil.copy2(s, dst)
        carried.append(rel)
with open(todo_p, "a") as f:
    for line in todo:
        print("not copied: " + line)
        f.write(line + "\n")
print("EXTRA " + " ".join(carried))
PY
) || extra=""
  printf '%s\n' "$extra" | grep -v '^EXTRA ' || true
  extra=$(sed -n 's/^EXTRA //p' <<<"$extra")
  [ -z "$extra" ] || echo "carried from the 4.x <ruleset> too: ${extra// /, }"
  ( cd "$d" && find etc/rules etc/decoders etc/lists $extra -type f -print0 | sort -z | xargs -0 -r sha256sum ) > "$d/custom-content.sha256"
  # the lists the 4.x package itself ships (and their compiled .cdb) are copied for the ruleset tool but not counted as
  # yours (E14: a stock list was counted among "your own rules")
  n=$(grep -v -E '  etc/lists/(audit-keys|security-eventchannel|amazon/aws-(eventnames|sources)|malicious-ioc/(malicious-ip|malicious-domains|malware-hashes))(\.cdb)?$' "$d/custom-content.sha256" | grep -c . || true)
  # V1-matrix: local_rules.xml and local_decoder.xml as the package wrote them are not yours either
  n=$(( n - $(python3 "$HELPER" strip-stock-examples "$d/etc" "$HERE/converter/refs/stock-local" 0 | grep -c 'as the package wrote it' || true) ))
  # samples for the check at import: the current alerts file and the last week's (the rules are checked against them)
  local a="$BUNDLE_DIR/v4/alerts"; rm -rf "$a"; mkdir -p "$a"
  { [ ! -f $V4/logs/alerts/alerts.json ] || echo $V4/logs/alerts/alerts.json
    find $V4/logs/alerts -mindepth 2 -type f \( -name 'ossec-alerts-*.json' -o -name 'ossec-alerts-*.json.gz' \) -mtime -8 2>/dev/null | sort | tail -n 14; } \
    | while IFS= read -r f; do [ -n "$f" ] || continue
        # Wazuh 4.x keeps alerts.json as a hard link of today's ossec-alerts-DD.json: the same alerts once, not twice
        [ "$f" = "$V4/logs/alerts/alerts.json" ] || [ ! "$f" -ef "$V4/logs/alerts/alerts.json" ] || continue
        cp -f "$f" "$a/$(echo "${f#$V4/logs/alerts/}" | tr / _)"; done
  echo "custom content: $n file(s); alert samples: $(ls "$a" | wc -l) file(s), $(du -sh "$a" | cut -f1)"
  part_note ruleset 1 "$n file(s) of your own rules, decoders and lists"
}
ex_dashboards() {
  if [ "$CLUSTER" = 1 ] && [ -z "${MIG_DASH4_URL:-}" ]; then
    echo "the dashboard's address is not known (no config.yml of the installation assistant names it)"
    part_note dashboards 0 "not exported, as you answered: the dashboard's address is not known (no config.yml of the installation assistant names it); to export them, run: sudo DASHBOARD4_URL=https://ADDRESS $ME export --only dashboards"; return 0; fi
  mkdir -p "$BUNDLE_DIR/dashboard"
  python3 "$HELPER" export-saved-objects "$BUNDLE_DIR/dashboard/saved-objects.ndjson"
  local n adv; n=$(python3 -I -c 'import json,sys; print(sum(1 for l in open(sys.argv[1]) if l.strip() and "type" in json.loads(l) and json.loads(l)["type"] in ("dashboard","visualization","search")))' "$BUNDLE_DIR/dashboard/saved-objects.ndjson")
  # the dashboard's Advanced settings are not carried: those changed on Wazuh 4.x named (export-saved-objects wrote them)
  adv=$(python3 -I -c 'import json,sys; print(", ".join(json.load(open(sys.argv[1])).get("settings") or []))' "$BUNDLE_DIR/dashboard/advanced-settings-4x.json" 2>/dev/null || true)
  [ -z "$adv" ] || ex_todo "Your dashboard's Advanced settings are not carried: $adv. Set them again on Wazuh 5.0.4 if you need them (Dashboards Management > Advanced settings)."
  part_note dashboards 1 "$n saved object(s) (dashboards, visualizations and saved searches)${adv:+; not carried: the Advanced settings changed on Wazuh 4.x ($adv)}"
}
dump_indices() { # dump_indices <pattern> <out>: the indexed documents while 4.x runs (dump.py resumes a cut run)
  idx_ready idx4 "$1" || return 1   # the health of the indices it copies, not of the whole cluster
  local tls=(--insecure)   # this host's indexer; a cluster's indexer node is checked with its CA when the CA is here
  [ -z "${IDX_HOST:-}" ] || [ ! -s "${MIG_REMOTE_CA:-}" ] || tls=(--cafile "$MIG_REMOTE_CA")
  python3 "$(stagep dump.py)" --url "https://$(idxhost):9200" --user admin --password-env V4_INDEXER_ADMIN_PASSWORD ${tls[@]+"${tls[@]}"} --indices "$1" \
    --out "$2" --workers 4
}
settle() { # settle <dump dir> [export]: a copy of a running 4.x made consistent (mig_helper.py bundle-settle); prints "<time> <after>"
  local out; out=$(python3 "$HELPER" bundle-settle "$1" ${2:+"$2"}) || { printf '%s\n' "$out"; return 1; }
  printf '%s\n' "$out" | grep -v '^CUT ' >&2; printf '%s\n' "$out" | sed -n 's/^CUT //p' | tail -n1; }
short_stop() { # short_stop "<settle output>" <alert|archived event> <alert|archive>: the copy missed documents of an index
  # that was not written meanwhile (SHORT <index> <missing> <held>): the export stops, in plain words, with the way on
  printf '%s\n' "$1"
  local l; l=$(sed -n "s/^SHORT \([^ ]*\) \([0-9]*\) \([0-9]*\)$/\2 of the \3 $2(s) of \1/p" <<<"$1" | paste -sd ';' | sed 's/;/; /g')
  [ -n "$l" ] || return 0
  stop_words "The copy of the Wazuh 4.x $3 indices is not complete: $l are not in it (a connection problem during the copy). No file was written." \
    "Run the same command again: the export copies every index again from the start, and Wazuh 4.x stays stopped, so nothing is added meanwhile."; }
missed_words() { # missed_words <dump manifest> <what>: an older file whose copy missed documents of an index (bundle-settle "missed")
  local n; n=$(python3 -I -c 'import json,sys; print(sum(int(e.get("missed") or 0) for e in json.load(open(sys.argv[1]))["indices"].values()))' "$1" 2>/dev/null) || n=0
  [ "${n:-0}" -gt 0 ] 2>/dev/null || return 0
  printf '; %s %s the Wazuh 4.x indices held are not in the file (the export missed them), so they are not loaded' "$n" "$2"; }
cut_words() { # cut_words "<time> <after> <indices cut>" <what>: the part's words for what arrived after the copy started
  # (E15-cluster: said whenever an index was still written, even when none was counted after the copy: late alerts of a
  # worker reach the indexer later)
  local t a c; read -r t a c <<<"$1"
  { [ "${c:-0}" -gt 0 ] || [ "${a:-0}" -gt 0 ]; } 2>/dev/null && [ "$t" != - ] || return 0
  printf '; %s written after %s%s are not in the file' "$2" "$(sed 's/T/ /; s/:[0-9][0-9]Z$/ UTC/' <<<"$t")" "$([ "${a:-0}" -gt 0 ] && echo " (about $a)")"; }
docs_of() { # docs_of <dump dir>: "<documents> <the indices in words>": "2 daily index(es)", or "149 index(es) (148 daily, 1
  # monthly)" when not every index is daily (a monthly index, or one with no date in its name, is not a daily one)
  python3 -I - "$1/manifest.json" <<'PY' 2>/dev/null || echo "0 0 index(es)"
import json, re, sys
m = json.load(open(sys.argv[1]))
names = list(m["indices"])
kinds = {"daily": 0, "monthly": 0, "with no date in the name": 0}
for n in names:
    kinds["daily" if re.search(r"-\d{4}\.\d{2}\.\d{2}$", n) else "monthly" if re.search(r"-\d{4}\.\d{2}$", n) else "with no date in the name"] += 1
docs = sum(e["docs_expected"] for e in m["indices"].values())
if kinds["daily"] == len(names):
    print("%d %d daily index(es)" % (docs, len(names)))
else:
    print("%d %d index(es) (%s)" % (docs, len(names), ", ".join("%d %s" % (v, k) for k, v in kinds.items() if v)))
PY
}
ex_todo() { # ex_todo "<line>": one line of the export's To do list (report.md and the screen's end), each once
  grep -qxF -- "$1" "$STATE/export-todo.txt" 2>/dev/null || printf '%s\n' "$1" >> "$STATE/export-todo.txt"; }
ex_left_indices() { # ex_left_indices <dump dir> <alert|archive>: the indices of that kind the copy did not take, never silent:
  # closed ones it could not open (dump.py lists them), and ones whose name is outside wazuh-<kind>s-4.x-* (another
  # prefix, a restored copy) that the dashboard's wazuh-<kind>s-* pattern still shows; prints "; not copied: ..." words
  local cat; cat=$(idx4 GET "/_cat/indices/*wazuh-$2s-*?format=json&h=index,status,docs.count,store.size&bytes=b&expand_wildcards=all" 2>/dev/null) || cat="[]"
  LEFT_CAT="$cat" python3 -I - "$1/manifest.json" "$2" "$STATE/export-todo.txt" <<'PY'
import json, os, sys
man_p, kind, todo_p = sys.argv[1:4]
try:
    man = json.load(open(man_p))
except (OSError, ValueError):
    man = {}
try:
    cat = json.loads(os.environ.get("LEFT_CAT") or "[]")
    cat = cat if isinstance(cat, list) else []
except ValueError:
    cat = []
closed = man.get("closed") or {}
pre = "wazuh-%ss-4.x-" % kind
info = {x.get("index"): x for x in cat if isinstance(x, dict)}
def size(n):
    x = info.get(n) or {}
    d, b = x.get("docs.count"), x.get("store.size")
    parts = []
    if d not in (None, "", "null"):
        parts.append("%s %s(s)" % (d, kind))
    if b not in (None, "", "null"):
        parts.append("%.1f MB" % (int(b) / 1048576.0))
    return " (%s)" % ", ".join(parts) if parts else " (closed: its size shows once it is open)"
left, todo = [], []
for e in closed.get("left") or []:
    n = e.get("index")
    left.append(n)
    todo.append("The closed %s index %s was not copied: %s. To carry it, open it on the Wazuh 4.x indexer (POST /%s/_open), "
                "then export again." % (kind, n, e.get("why", "closed"), n))
for n in sorted(info):
    if n.startswith(pre) or n.startswith("."):
        continue
    left.append(n)
    todo.append("The %s index %s%s was not copied: the tool carries the indices named %s* only. To carry its %ss, copy them "
                "on Wazuh 4.x into an index named %sYYYY.MM.DD (the _reindex API), then export again." % (kind, n, size(n), pre, kind, pre))
reopened = list(closed.get("reopened") or [])
for n in reopened:
    print("screen: The closed %s index %s was opened for the copy, then closed again." % (kind, n))
with open(todo_p, "a") as f:
    for line in todo:
        print("not copied: " + line)    # the To do list (report.md, the screen's end) says it
        f.write(line + "\n")
words = ""
if reopened:     # the report says it too, beside the count it belongs to
    words += "; the closed index%s %s %s opened for the copy, then closed again" % (
        "" if len(reopened) == 1 else "es", ", ".join(reopened), "was" if len(reopened) == 1 else "were")
if left:
    words += "; not copied: %s (see To do)" % ", ".join(left)
if words:
    print("LEFT " + words)
PY
}
ex_alerts() {
  python3 "$HELPER" retention-4x "$BUNDLE_DIR/retention-4x.json" alerts
  dump_indices 'wazuh-alerts-4.x-*' "$BUNDLE_DIR/history"
  local n cut lw; cut=$(settle "$BUNDLE_DIR/history" export) || { short_stop "$cut" alert alert; return 1; }
  read -r n i < <(docs_of "$BUNDLE_DIR/history")      # i: "149 index(es) (148 daily, 1 monthly)"
  ex_left_indices "$BUNDLE_DIR/history" alert > "$STATE/left-alert.txt" || true; grep -v '^LEFT ' "$STATE/left-alert.txt" || true
  lw=$(sed -n 's/^LEFT //p' "$STATE/left-alert.txt")
  part_note alerts 1 "$n alert(s) in $i, with their retention$(cut_words "$cut" alerts)$lw"
}
ex_archives() { # the 4.x archive indices, when they exist
  local n
  n=$(idx4 GET "/_cat/indices/wazuh-archives-4.x-*?h=index" 2>/dev/null | grep -c . || true)
  if [ "${n:-0}" = 0 ]; then
    # archives written to files (logall, logall_json) are not indexed by Filebeat unless its archives input is on: the
    # tool carries only the archive indices, so those files are not carried
    if grep -q -E '<logall(_json)?>[[:space:]]*yes[[:space:]]*</logall' "$V4/etc/ossec.conf" 2>/dev/null; then
      echo "no archive index on Wazuh 4.x: its archives were written to files but not indexed"
      part_note archives 0 "Wazuh 4.x has no archive indices (its archives were written to files but not indexed, so they cannot be carried: the files stay in /var/ossec/logs/archives on Wazuh 4.x)"
    else echo "no archive index on Wazuh 4.x (archiving was not switched on)"; part_note archives 0 "Wazuh 4.x has no archive indices (archiving was not switched on)"; fi
    return 0; fi
  mkdir -p "$BUNDLE_DIR/archives"
  python3 "$HELPER" retention-4x "$BUNDLE_DIR/archives/retention-4x.json" archives
  dump_indices 'wazuh-archives-4.x-*' "$BUNDLE_DIR/archives"
  local d i cut lw; cut=$(settle "$BUNDLE_DIR/archives" export) || { short_stop "$cut" "archived event" archive; return 1; }
  read -r d i < <(docs_of "$BUNDLE_DIR/archives")
  ex_left_indices "$BUNDLE_DIR/archives" archive > "$STATE/left-archive.txt" || true; grep -v '^LEFT ' "$STATE/left-archive.txt" || true
  lw=$(sed -n 's/^LEFT //p' "$STATE/left-archive.txt")
  part_note archives 1 "$d archived event(s) in $i, with their retention$(cut_words "$cut" "archived events")$lw"
}
ex_format() { # FORMAT.json: the format, the 4.x version, what each part carried
  python3 -I - "$BUNDLE_DIR/FORMAT.json" "$PARTNOTES" "$(cat "$STATE/source.version")" "$(host_short)" "$(tool_fingerprint)" "$EXPORT_ID" "$PARTS_SEL" "${NODES_FILE:-}" "$(host_ips)" <<'PY'
import json, os, sys, time
out, notes, ver, host, fp, eid, sel, nodes, addrs = sys.argv[1:10]
parts = {}
for p in ("agents", "users", "settings", "ruleset", "dashboards", "alerts", "archives"):
    f = os.path.join(notes, p + ".json")
    if p not in sel.split():
        parts[p] = {"carried": False, "summary": "not asked for (--only)"}
    elif os.path.isfile(f):
        parts[p] = json.load(open(f))
src = {"product": "wazuh", "version": ver, "host": host, "deployment": "all-in-one"}
src["addresses"] = addrs.split()   # this Wazuh 4.x machine's own addresses: never offered for the Wazuh 5.0.4 certificate
if nodes:   # B2: a cluster's file (format 2): its nodes, and each worker's settings under nodes/<node>/
    src["deployment"] = "cluster"
    src["nodes"] = [{k: n.get(k) for k in ("name", "role", "address")} for n in json.load(open(nodes))["nodes"]]
json.dump({"format": "wazuh-migrate-export", "format_version": 2 if nodes else 1, "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "export_id": eid + "-" + os.urandom(4).hex(), "tool": fp, "source": src, "parts": parts},
          open(out, "w"), indent=1)
print("format %d, Wazuh %s %s" % (2 if nodes else 1, ver, src["deployment"]))
PY
  echo "parts: $PARTS_SEL"
}
run_export() { # the export's steps (a child of the run, its output through the console)
  log "=== PHASE 1 export BEGIN"
  load_v4_passwords
  if [ "$CLUSTER" = 1 ] && part_on users; then step cluster.certs "the indexer's admin certificate" ex_idx_certs; fi
  if part_on alerts || part_on archives; then step check.space "space for the copy" ex_space; fi
  # B10 (J-B): what only a running manager tells is read first; then Wazuh 4.x is stopped, so nothing arrives after the copy
  if part_on agents; then step agents.facts "agents: what Wazuh 4.x knows of each agent, read while it runs" ex_facts; fi
  if [ -n "$(sed 's/\bdashboards\b//g; s/ //g' <<<"$PARTS_SEL")" ]; then step stop4 "stop Wazuh 4.x (the manager and Filebeat)" ex_stop4; fi
  local p
  for p in ${PART_ORDER[@]+"${PART_ORDER[@]}"}; do part_on "$p" || continue
    case "$p" in
      agents) step agents "agents: their IDs, names, keys and groups" ex_agents;;
      users) step users "users: Server API and indexer users and roles" ex_users;;
      settings) step settings "settings: the manager configuration" ex_settings;;
      ruleset) step ruleset "ruleset: your own rules, decoders and lists" ex_ruleset;;
      dashboards) step dashboards "dashboards: your dashboards, visualizations and saved searches" ex_dashboards;;
      alerts) step alerts "alerts: the alert indices and their retention" ex_alerts;;
      archives) step archives "archives: the archive indices and their retention" ex_archives;;
    esac
    part_end export "$p"
  done
  step format "the file's description (format and version)" ex_format
  log "=== PHASE 1 export END"
}
export_summary() { # the last lines: what was carried, what was not and why, the file and its size
  python3 -I - "$BUNDLE_DIR/FORMAT.json" <<'PY'
import json, sys
f = json.load(open(sys.argv[1]))
words = {"agents": "Agents", "users": "Users", "settings": "Settings", "ruleset": "Your rules", "dashboards": "Dashboards",
         "alerts": "Old alerts", "archives": "Archives"}
c = [(k, v) for k, v in f["parts"].items() if v.get("carried")]
n = [(k, v) for k, v in f["parts"].items() if not v.get("carried")]
print("Carried:")
for k, v in c:
    print("   %s: %s" % (words[k], v.get("summary", "")))
print("Not carried:")
for k, v in n:
    print("   %s: %s" % (words[k], v.get("summary", "")))
print("   Each agent's own state (inventory, file integrity baselines, SCA results): the agents send it again to Wazuh 5.0.4.")
PY
}
installed_check() { # installed_check <export|import>: before anything is written or said about the run, a machine without the
  # Wazuh manager package the command needs is refused in one plain line (as the container check), nothing created
  local v; v=$(pkgver wazuh-manager) || v=""
  [ -z "$v" ] || return 0
  if [ "$1" = export ]; then echo "Not started: Wazuh 4.x is not installed on this machine (no wazuh-manager package): run the export on your Wazuh 4.x all-in-one. $NOT_HERE. Nothing was changed."
  else local w; w=$(tgt_list 2>/dev/null) || w=""
    echo "Not started: Wazuh ${w:-5.0.4} is not installed on this machine: install it first (the tool installs nothing), then import. $NOT_HERE. Nothing was changed."; fi
  exit 2; }
py_check() { # the first Python step needs 3.8 (a 3.6 one stopped with a traceback): checked first, in bash, nothing changed
  local v; v=$(python3 -I -c 'import sys; print("%d.%d" % sys.version_info[:2]); sys.exit(sys.version_info < (3, 8))' 2>/dev/null) && return 0
  echo "Not started: the tool needs Python 3.8 or later, and $([ -n "$v" ] && echo "the python3 of this machine is $v" || echo "this machine has no python3") (wazuh-migrate.sh also looks for python3.8 to python3.13 and for the Wazuh manager's own Python, and found none it can use). Install a Python 3.8 or later package of this system (migration guide, \"Requirements\"), then run the same command again. Nothing was changed."
  exit 2; }
cmd_export() {
  # as root first, before any other check (a run without sudo was told "not installed" on a 4.x machine's twin), and
  # before the tool's folder is made under /root ("mkdir: cannot create directory '/root'" for another user)
  [ "$(id -u)" = 0 ] || [ -n "$R" ] || { echo "Not started: run the export as root (sudo $ME export). Nothing was changed."; exit 2; }
  container_check
  installed_check export
  py_check
  [ -z "$IN_FILE" ] || refuse "export takes no file name; use -o FILE for where to write it"
  [ "$UPGRADE" = 0 ] || refuse "--upgrade-agents belongs to import"
  [ "$RULES_ON" = 0 ] || refuse "--rules-on belongs to import"
  PARTS_SEL=$(python3 "$HERE/export_file.py" parse-only "$ONLY" 2>&1) || refuse "${PARTS_SEL#REFUSED: }"
  EXPORT_ID=$(date -u +%Y%m%d-%H%M%S)
  local W="$WAZUH_MIGRATE_HOME/export-$EXPORT_ID"
  mkdir -p "$WAZUH_MIGRATE_HOME"; chmod 700 "$WAZUH_MIGRATE_HOME"
  BUNDLE_DIR="$W/bundle"; STATE="$W/state"; LOGS="$W/logs"; RESULTS="$W/results"; JOURNAL="$W/journal.ndjson"; PARTNOTES="$W/parts"
  WORK_DIR="$W/work"
  mkdir -p "$BUNDLE_DIR" "$STATE" "$LOGS" "$RESULTS" "$WORK_DIR"; chmod 700 "$W" "$BUNDLE_DIR" "$WORK_DIR"
  export BUNDLE_DIR STATE LOGS RESULTS JOURNAL PARTNOTES WORK_DIR EXPORT_ID PARTS_SEL
  RUNLOG="$LOGS/run-01.log"; : > "$RUNLOG"; chmod 600 "$RUNLOG"; export RUNLOG
  # the file: -o FILE; else the home of the user who ran sudo (owned by that user, who copies it to Wazuh 5.0.4 without
  # root); else beside the tool's folder (/root). WAZUH_EXPORT_DIR names another folder
  EXPORT_USER=""; EXPORT_UID=""; EXPORT_GID=""; EXPORT_HOME=""
  if [ -z "$OUT_FILE" ]; then
    if [ -n "${WAZUH_EXPORT_DIR:-}" ]; then OUT_FILE="$WAZUH_EXPORT_DIR/wazuh-export-$(host_short)-$EXPORT_ID.tar.gz.gpg"
    elif sudo_home; then OUT_FILE="$EXPORT_HOME/wazuh-export-$(host_short)-$EXPORT_ID.tar.gz.gpg"
    else OUT_FILE="$(dirname "$WAZUH_MIGRATE_HOME")/wazuh-export-$(host_short)-$EXPORT_ID.tar.gz.gpg"; fi
  fi
  # the folder made absolute, the name itself never followed: a link at the file's name (in a user's home that user can
  # plant one) is refused below, never written through
  OUT_FILE="$(readlink -m "$(dirname "$OUT_FILE")")/$(basename "$OUT_FILE")"; export OUT_FILE
  trap 'export_cleanup' EXIT
  trap 'export_interrupted' INT
  detail "Exporting Wazuh 4.x into one encrypted file. Once the checks pass, it stops the Wazuh 4.x manager and Filebeat, so nothing arrives after the copy."
  detail "The whole output of this run is written to $RUNLOG"
  ( ex_check ) >> "$RUNLOG" 2>&1 || { local rc=$?; say_refusal "$RUNLOG"; exit "$rc"; }
  ( ex_out_check ) >> "$RUNLOG" 2>&1 || { local rc=$?; say_refusal "$RUNLOG"; exit "$rc"; }
  ( ex_names ) >> "$RUNLOG" 2>&1 || { local rc=$?; say_refusal "$RUNLOG"; exit "$rc"; }
  [ "$(cat "$STATE/deployment" 2>/dev/null)" != cluster ] || CLUSTER=1
  NOTHING="Nothing was copied."; export CLUSTER NOTHING
  [ "$CLUSTER" != 1 ] || detail "   This is the master of a Wazuh 4.x cluster: every node is read from here; nothing on any node changes until the copy, then every manager is stopped."
  detail "   Parts to export: $(sed 's/ /, /g' <<<"$PARTS_SEL")"
  # B10 (J-B): a Wazuh 4.x someone stopped, that no export read while it ran: refused before anything (what the manager
  # knows of each agent is read only while it runs)
  if part_on agents && ! systemctl is-active --quiet wazuh-manager 2>/dev/null && [ ! -s "$WAZUH_MIGRATE_HOME/export-fleet-facts.json" ]; then
    say "Not started: the Wazuh 4.x manager is not running, and no earlier export read what it knows of your agents. Start it (sudo systemctl start wazuh-manager), then run the same command again: the export stops it again before it copies. $NOTHING"; exit 2; fi
  # the 4.x passwords (indexer admin, Server API) come from the 4.x assistant's install files, unless given; a cluster
  # also reads its nodes and the indexer's admin certificate there
  # Without the file (Wazuh 4.x installed another way, Ansible for example), the passwords it would give are read where
  # they can be, and only the others asked (v4_passwords_asked); a cluster's nodes then come from its Server API and
  # Filebeat, and the indexer's admin certificate from the indexer node
  local need=() pwneed=0 tar4=0
  if [ "$CLUSTER" = 1 ] || { { part_on agents || part_on dashboards || part_on alerts || part_on archives; } && { [ -z "${V4_INDEXER_ADMIN_PASSWORD:-}" ] || [ -z "${V4_API_PASSWORD:-}" ]; }; }; then pwneed=1; fi
  if [ "$pwneed" = 1 ] && { [ -n "${NX_GIVEN[V4_INSTALL_FILES_TAR]:-}" ] || python3 "$HERE/next_flow.py" input-found "$MIGRATION_DECISIONS" V4_INSTALL_FILES_TAR "$V4_INSTALL_FILES_TAR"; }; then
    need+=(V4_INSTALL_FILES_TAR); tar4=1; fi
  if part_on agents; then need+=(IDENTITY_TOOL); fi
  inputs_or_ask ${need[@]+"${need[@]}"}
  if [ "$tar4" = 1 ] && [ ! -r "$V4_INSTALL_FILES_TAR" ]; then
    refuse "the Wazuh 4.x installation files are not at $V4_INSTALL_FILES_TAR: give the place of wazuh-install-files.tar (sudo V4_INSTALL_FILES_TAR=/path $ME export), or run the export in the folder that holds it"; fi
  [ "$tar4" = 1 ] || V4_INSTALL_FILES_TAR=""
  local pwgiven=${V4_INDEXER_ADMIN_PASSWORD:+1}
  load_v4_passwords
  if [ "$pwneed" = 1 ] && [ "$tar4" = 0 ]; then v4_passwords_asked; fi
  if [[ " ${need[*]-} " == *" V4_INSTALL_FILES_TAR "* ]] && [ -z "$V4_INDEXER_ADMIN_PASSWORD" ]; then
    refuse "$(tar_shown) holds no indexer admin password (wazuh-install-files/wazuh-passwords.txt): is it the file the Wazuh 4.x installation assistant wrote?"; fi
  if [ "$CLUSTER" = 1 ]; then   # the nodes, the SSH access to them (asked here), what each one runs
    cl_nodes4
    cl_reach "$(nodes_of worker indexer dashboard)"
    cl_versions4
    cl_env4
    dash4_ask
  fi
  # the admin password of the install files is the install's: one changed since then was found only after the stop (a
  # 401 at the dashboards). Tried here. An indexer that does not answer is refused here too, while Wazuh 4.x still runs:
  # the export stopped Wazuh 4.x, then failed at its first indexer step
  if [ -n "$V4_INDEXER_ADMIN_PASSWORD" ] && { part_on users || part_on dashboards || part_on alerts || part_on archives; }; then
    # a cluster's copy checks the indexer node with the CA of the install files (ex_idx_certs): this check uses that same
    # CA, taken now, not another one of this host (Filebeat's), so a CA that did not sign the indexer's certificate is
    # found while Wazuh 4.x still runs
    local tarca=""
    if [ "$CLUSTER" = 1 ] && part_on users && [ -n "$V4_INSTALL_FILES_TAR" ]; then
      if idx_certs_tar; then tarca="the CA certificate in $(tar_shown) (wazuh-install-files/root-ca.pem)"; log "the 4.x indexer's certificate is checked with $tarca, the one the copy uses" >> "$RUNLOG"
      else rm -rf "${IDXETC:?}"; fi
    fi
    local lrc=0; python3 "$HELPER" login-check indexer "https://$(idxhost):9200" >> "$RUNLOG" 2>&1 || lrc=$?
    if [ "$lrc" = 4 ]; then
      say "Not started: the Wazuh 4.x indexer at https://$(idxhost):9200 does not answer, and the parts to export read it. Start it (sudo systemctl start wazuh-indexer) and wait until it answers, then run the same command again. $NOTHING Wazuh 4.x still runs."; exit 2; fi
    if [ "$lrc" = 3 ]; then
      if [ -n "$tarca" ]; then
        say "Not started: ${tarca} did not sign the certificate of the Wazuh 4.x indexer at https://$(idxhost):9200, so the export cannot check the indexer it copies from: the file is from another deployment or from before a certificate change. Give the wazuh-install-files.tar of this deployment, whose root-ca.pem is the one in /etc/wazuh-indexer/certs/ on the indexer node: sudo V4_INSTALL_FILES_TAR=/path/to/wazuh-install-files.tar $ME export. $NOTHING Wazuh 4.x still runs."; exit 2; fi
      say "Not started: the CA certificate $(sed -n 's/^login-check indexer: the CA \(.*\) did not sign the certificate of .*/\1/p' "$RUNLOG" | tail -n1) did not sign the certificate of the Wazuh 4.x indexer at https://$(idxhost):9200, so the export cannot check the indexer it copies from. Check that it is this deployment's CA (the root-ca.pem in /etc/wazuh-indexer/certs/ on the indexer node), then run the same command again. $NOTHING Wazuh 4.x still runs."; exit 2; fi
    if [ "$lrc" = 1 ] && [ "$tar4" = 1 ]; then
      say "Not started: the Wazuh 4.x indexer refuses the admin password $([ -n "$pwgiven" ] && echo "given in V4_INDEXER_ADMIN_PASSWORD" || echo "in $(tar_shown) (it keeps the one of the install: was it changed since?)"). Give the current one: sudo $([ -z "${NX_GIVEN[V4_INSTALL_FILES_TAR]:-}" ] || printf 'V4_INSTALL_FILES_TAR=%q ' "$(tar_shown)")V4_INDEXER_ADMIN_PASSWORD='PASSWORD' $ME export. $NOTHING Wazuh 4.x still runs."; exit 2; fi
  fi
  # the indices the copy reads, healthy, and the dashboard, answering: both were found only after Wazuh 4.x was stopped
  # (the copy waited for the whole cluster, which an index it does not read kept red; the dashboards step met a stopped
  # dashboard). Only these indices count: a red index the export does not read does not hold it back
  if [ -n "$V4_INDEXER_ADMIN_PASSWORD" ] && { part_on alerts || part_on archives; }; then
    local hp="" red=""
    ! part_on alerts || hp="wazuh-alerts-4.x-*"
    ! part_on archives || hp="${hp:+$hp,}wazuh-archives-4.x-*"
    if [ "$(idx_status idx4 "$hp?wait_for_status=yellow&timeout=30s")" = red ]; then
      red=$(red_indices idx4 "$hp")
      log "health of $hp: red${red:+ ($red)}" >> "$RUNLOG"
      say "Not started: the Wazuh 4.x indexer answers, but ${red:+these indices the export copies are red: $red}$([ -n "$red" ] || echo "some of the indices the export copies ($hp) are red"). A red index stays red until its shards are placed again: fix them on the Wazuh 4.x indexer first (GET _cluster/allocation/explain says why), then run the same command again. $NOTHING Wazuh 4.x still runs."; exit 2; fi
  fi
  if part_on dashboards && { [ "$CLUSTER" != 1 ] || [ -n "${MIG_DASH4_URL:-}" ]; }; then
    local d4="${MIG_DASH4_URL:-https://127.0.0.1:443}" rest
    if ! python3 "$HELPER" dash4-probe "$d4" >> "$RUNLOG" 2>&1; then
      rest=$(sed 's/\bdashboards\b//; s/  */ /g; s/^ //; s/ $//; s/ /,/g' <<<"$PARTS_SEL")
      say "Not started: the Wazuh 4.x dashboard at $d4 does not answer, and the dashboards part reads it. Start it$([ "$CLUSTER" != 1 ] || echo " on its node") (sudo systemctl start wazuh-dashboard) and wait until it answers, then run the same command again.${rest:+ To export without your dashboards, run the same command with --only $rest.} $NOTHING Wazuh 4.x still runs."; exit 2; fi
  fi
  ( ex_out_space ) >> "$RUNLOG" 2>&1 || { local rc=$?; say_refusal "$RUNLOG"; exit "$rc"; }   # B11 (A1): before the passphrase
  # B10 (J-C mock-up): the short screen's first line; it says Wazuh 4.x is stopped before the copy (J-B). B12 (E25-aio-same
  # G3): said once every check has passed, so a refused run does not read as if it stopped something
  brief "Exporting Wazuh $(cat "$STATE/source.version" 2>/dev/null || echo 4.x) from $(host_short)$([ "$CLUSTER" != 1 ] || echo ", the master of its cluster") (Wazuh 4.x is stopped before the copy)"
  # the passphrase is asked now, before the copy (which can take long): it stays in this process only
  local pw=""
  if [ -n "$PASSFILE" ]; then
    python3 "$HERE/export_file.py" check-passphrase-file "$PASSFILE" 2>> "$RUNLOG" || refuse "$(python3 "$HERE/export_file.py" check-passphrase-file "$PASSFILE" 2>&1 | sed 's/^REFUSED: //')"
    detail "   The passphrase is taken from $PASSFILE."
  else
    # RC 3 test (slot 10): the passphrase is the last point to stop with nothing changed, and the screen did not say so
    say "When you give the passphrase, Wazuh 4.x stops: the events your agents produce from then until the import are lost. To stop here: Ctrl-C (nothing is changed)."
    # its refusal (three tries, no terminal) is said once, with its own reason, by refuse
    pw=$(python3 "$HERE/export_file.py" ask-passphrase --twice 2> "$LOGS/passphrase.err") || { local rc=$?; [ "$rc" = 130 ] && exit 130
      local why; why=$(sed -n 's/^REFUSED: //p' "$LOGS/passphrase.err" | tail -n1); cat "$LOGS/passphrase.err" >> "$RUNLOG"; rm -f "$LOGS/passphrase.err"
      refuse "${why:-no passphrase was given: nothing was written}"; }
    cat "$LOGS/passphrase.err" >> "$RUNLOG" 2>/dev/null || true; rm -f "$LOGS/passphrase.err"
  fi
  run_child __export || child_failed $?
  local rc=0
  detail "   Writing the encrypted file."
  set +e
  local own=(); [ -z "$EXPORT_USER" ] || own=(--owner "$EXPORT_UID:$EXPORT_GID")
  if [ -n "$PASSFILE" ]; then python3 "$HERE/export_file.py" seal --bundle "$BUNDLE_DIR" --out "$OUT_FILE" ${own[@]+"${own[@]}"} --passphrase-file "$PASSFILE" 2>&1 | relay; rc=${PIPESTATUS[0]}
  else printf '%s\n' "$pw" | python3 "$HERE/export_file.py" seal --bundle "$BUNDLE_DIR" --out "$OUT_FILE" ${own[@]+"${own[@]}"} --passphrase-stdin 2>&1 | relay; rc=${PIPESTATUS[1]}; fi
  set -e
  pw=""
  if [ "$rc" != 0 ]; then   # B11 (E23-aio-same A1): a full folder in plain words, not gpg's own line
    if grep -q 'No space left on device' "$RUNLOG" 2>/dev/null; then
      say "The file could not be written: $(dirname "$OUT_FILE") is full. Free some space there, or choose another place (-o FILE), then run the same command again."
    else say "The file could not be written: $(grep -h 'REFUSED' "$RUNLOG" | tail -n1 | sed 's/^.*REFUSED: //')"; fi
    exit "$rc"; fi
  EXPORT_WRITTEN=1   # a Ctrl-C from here on stops the last lines only
  export_summary > "$STATE/summary.txt"
  local size stopl=""; size=$(du -h "$OUT_FILE" | cut -f1); [ ! -e "$STATE/stopped4" ] || stopl=$(stop_line4 end)
  WM_TOOL_FP="$(tool_fingerprint)" python3 "$HERE/report.py" export-end "$STATE/summary.txt" "$OUT_FILE" "$size" "$stopl" > "$STATE/todo.txt" 2>> "$RUNLOG" || true
  swept || { say "Problem: a copy of a secret was found in the work folder; see $RUNLOG"; exit 1; }
  detail_lines < "$STATE/summary.txt"
  say "Export finished. The file: $OUT_FILE ($size)."
  detail "   Copy it to the machine where Wazuh 5.0.4 runs, or to a safe place, before you remove Wazuh 4.x from this machine."
  detail "   Keep the passphrase: the file cannot be opened without it. The file holds your agents' keys and password hashes: store it like a password."
  [ -z "$stopl" ] || say "$stopl"
  # the next step with the real commands: the copy in one scp line (only the new machine's address left to fill in), then
  # the import with the bare file name, which the import finds in the folder it runs in, in /root or in a user's home
  if [ -n "$EXPORT_USER" ]; then
    say "Next: copy the file to your Wazuh 5.0.4 machine. On this machine, as $EXPORT_USER (NEW-HOST: the address of your Wazuh 5.0.4 machine, or of a safe machine if you install Wazuh 5.0.4 on this one):"
    say "  scp $OUT_FILE $EXPORT_USER@NEW-HOST:"
  else
    say "Next: copy the file to your Wazuh 5.0.4 machine. On this machine, as root, since only root has access to the file (NEW-HOST: the address of your Wazuh 5.0.4 machine, or of a safe machine if you install Wazuh 5.0.4 on this one):"
    say "  scp $OUT_FILE NEW-HOST:"
  fi
  # RC 3: "in the folder you copied the file to" ran the tool where it was not (command not found): the tool's folder
  say "Then, on Wazuh 5.0.4 (the new machine, or this one once Wazuh 4.x is removed and Wazuh 5.0.4 installed), in the folder where you put wazuh-migrate.sh (for example /root; the import finds the file in your home): sudo $ME import $(basename "$OUT_FILE")"
  todo_list "$STATE/todo.txt" "To do:"
  say "Details: $(dirname "$LOGS")/report.md"
  detail "   The whole output of this run: $RUNLOG"
  STOP_SAID=1; exit 0
}
export_cleanup() { # on any exit: nothing unencrypted with secrets stays (the bundle is swept, then removed)
  # A second Ctrl-C, a closed terminal or a pipe whose reader is gone (a write then fails) must not cut it short: those
  # signals are ignored from here on, the deletions and overwrites come first and the lines for the person last, each
  # allowed to fail
  local rc=$? left="" found=""; trap '' INT TERM HUP PIPE; trap - ERR; set +e   # a failed step never skips the next
  wipe_inputs || left+=" $WAZUH_MIGRATE_HOME/inputs"
  [ -z "${WORK_DIR:-}" ] || rm -rf "$WORK_DIR" 2>/dev/null || left+=" $WORK_DIR"
  swept || found=1
  # B10 (J-B): an export that stopped Wazuh 4.x and then failed (or was stopped) says so, with the command to start it again
  if [ "$rc" != 0 ] && [ -z "${STOP_SAID:-}" ] && [ -e "${STATE:-/nonexistent}/stopped4" ]; then say "$(stop_line4 2>/dev/null || true)" 2>/dev/null || true; fi
  [ -z "$left" ] || { echo "Problem: could not delete:$left; delete it as root" >&2 2>/dev/null || true; [ "$rc" != 0 ] || rc=1; }
  if [ -n "$found" ]; then
    echo "Problem: a copy of a secret was found after the export; see ${RUNLOG:-the log}" >&2 2>/dev/null || true; [ "$rc" != 0 ] || rc=1; fi
  exit "$rc"
}
swept() { # swept: sweep_bundle into the run's log, with a line at least every minute while it runs (E14 gap 9: the end
  # of an export and of a cut import were silent for 1.5 to 4 min)
  # E15: it says each thing it does as it starts it (sweep's WM_SWEEP_STATUS), and searches only what this run wrote
  local pid t0 every=${WM_PROGRESS_S:-20} next rc=0 st cur="" now n=0 l   # E16: no silence over about 20 s
  wipe_inputs
  [ -n "${BUNDLE_DIR:-}" ] && [ -d "$BUNDLE_DIR" ] || return 0
  # E15-cluster: a run refused before anything was copied has nothing to delete: no line about it
  if [ -z "$(find "$BUNDLE_DIR" -type f -print -quit 2>/dev/null)" ]; then rm -rf "$BUNDLE_DIR"; return 0; fi
  st="$(dirname "$BUNDLE_DIR")/.sweep-status"; rm -f "$st"
  WM_SWEEP_STATUS=$st sweep_bundle >> "${RUNLOG:-/dev/null}" 2>&1 & pid=$!
  t0=$(date +%s); next=$((t0 + every))
  while kill -0 "$pid" 2>/dev/null; do
    # E17: each line the sweep wrote, in order (a step that ends within the second is said too)
    while IFS= read -r l; do n=$((n + 1)); cur=$l; detail "   $cur"; next=$(( $(date +%s) + every )); done < <(tail -n +$((n + 1)) "$st" 2>/dev/null)
    sleep 1
    if [ "$(date +%s)" -ge "$next" ] && kill -0 "$pid" 2>/dev/null; then
      say "   Still: ${cur:-deleting the unencrypted copy and checking for secrets} ($(( $(date +%s) - t0 )) s)"; next=$((next + every)); fi
  done
  wait "$pid" || rc=$?
  while IFS= read -r l; do n=$((n + 1)); detail "   $l"; done < <(tail -n +$((n + 1)) "$st" 2>/dev/null)
  rm -f "$st" "$st.tmp"
  return $rc; }
wipe_inputs() { # the private copies of the inputs (next_flow.py private_copy: the 4.x installation files hold the
  # passwords) are overwritten and deleted at the end of every run, done or stopped, as the other secret copies
  local d="$WAZUH_MIGRATE_HOME/inputs"
  [ -d "$d" ] || return 0
  python3 "$HERE/export_file.py" wipe "$d" 2>/dev/null || rm -rf "${d:?}"/* "${d:?}"/.[!.]* 2>/dev/null || true
  [ -z "$(find "$d" -mindepth 1 -print -quit 2>/dev/null)" ]; }   # 1 when anything is left: said by the caller
sweep_bundle() { # the bundle's secret parts overwritten and deleted, the rest (and the work folder, the logs) searched for
  # the secrets' values; then the whole bundle goes
  [ -d "$BUNDLE_DIR" ] || return 0
  local rc=0 inp=()
  [ ! -d "$WAZUH_MIGRATE_HOME/inputs" ] || inp=(--search "$WAZUH_MIGRATE_HOME/inputs")    # wiped by swept: checked empty
  WM_TOOL_COPIES="${WORK_DIR:-}:$IMPORT_HOME/work/idx5" python3 "$HERE/bundle_secrets.py" sweep --bundle "$BUNDLE_DIR" --search "$(dirname "$BUNDLE_DIR")" --roots "$BUNDLE_DIR" \
    ${inp[@]+"${inp[@]}"} ${RUN_T0:+--since $((RUN_T0 - 2))} || rc=$?
  python3 "$HERE/export_file.py" wipe "$BUNDLE_DIR" && rmdir "$BUNDLE_DIR" 2>/dev/null || rm -rf "$BUNDLE_DIR"
  return $rc
}

###################################################################################### IMPORT (on the Wazuh 5.0.4 all-in-one)
# The Wazuh versions the import runs on: manifest/builds.json "target_5x", the one place they are listed
tgt_list() { python3 -I -c 'import json,sys; print(" or ".join(json.load(open(sys.argv[1]))["target_5x"]))' "$HERE/manifest/builds.json"; }
target_ok() { # target_ok <package version>: the version without its release suffix (5.0.4-1: 5.0.4) is one of target_5x
  python3 -I -c 'import json,sys; sys.exit(0 if sys.argv[2].split("-")[0] in json.load(open(sys.argv[1]))["target_5x"] else 1)' "$HERE/manifest/builds.json" "$1"; }
im_check() {
  local v
  [ "$(id -u)" = 0 ] || [ -n "$R" ] || refuse "run the import as root (sudo $ME import FILE)"
  v=$(pkgver wazuh-manager)
  case "$v" in
    "") refuse "Wazuh $(tgt_list) is not installed on this machine: install it first (the tool installs nothing), then import. $NOT_HERE";;
    4.*) refuse "this machine runs Wazuh ${v%%-*}: import runs on Wazuh $(tgt_list). Install Wazuh $(tgt_list) (on new machines, or here after removing 4.x), then import";;
    *) target_ok "$v" || refuse "this machine runs Wazuh ${v%%-*}, and this tool migrates to Wazuh $(tgt_list) only: install Wazuh $(tgt_list) instead, import, then upgrade Wazuh as usual";;
  esac
  echo "${v%%-*}" > "$STATE/target.version"
  local role; role=$(python3 "$HERE/next_flow.py" cluster-role "$V5ETC/wazuh-manager.conf" 5 2>/dev/null || echo single)
  case "$role" in
    worker*) refuse "this is a worker of a Wazuh 5.0.4 cluster: run the import on its master (${role#worker }): it loads every node from there";;
    master) echo cluster > "$IMPORT_HOME/deployment";;
    *) if [ -z "$(pkgver wazuh-indexer)" ]; then echo cluster > "$IMPORT_HOME/deployment"   # one manager, the indexer on other nodes
       else echo all-in-one > "$IMPORT_HOME/deployment"; fi;;
  esac
  [ -s $V5ETC/export/credentials.env ] || refuse "the Wazuh 5.0.4 passwords are not where the Wazuh 5.0.4 install puts them ($V5ETC/export/credentials.env): is the installation complete?"
  # a Wazuh 5.0.4 password changed since the install (these files keep the install's) gave a 401 or a 300 s wait with no
  # word on the cause: one login each now, before anything is loaded; only a refusal stops here
  local code=""
  if [ -s "$IDXETC/export/credentials.env" ]; then
    code=$(curl -sS -o /dev/null -w '%{http_code}' -m 20 --cacert "$IDXETC/certs/root-ca.pem" -K <(curl_user "admin:$(idx5pw)") "https://$(idxhost):9200/" 2>/dev/null) || code=""
    [ "$code" != 401 ] || refuse "the Wazuh 5.0.4 indexer refuses the admin password in $IDXETC/export/credentials.env (WAZUH_INDEXER_ADMIN_PASSWORD, the one of the install: was it changed since?). Put the current one there, then run the same command again"; fi
  code=$(curl -sS -k -o /dev/null -w '%{http_code}' -m 20 -K <(curl_user "wazuh:$(api5pw)") -X POST "https://localhost:55000/security/user/authenticate" 2>/dev/null) || code=""
  [ "$code" != 401 ] || refuse "the Wazuh 5.0.4 Server API refuses the password of its user wazuh in $V5ETC/export/credentials.env (WAZUH_MANAGER_API_PASSWORD, the one of the install: was it changed since?). Put the current one there, then run the same command again"
  python3 "$HELPER" hash-check > "$LOGS/hash-check.txt" 2>&1 || refuse "$(sed -n 's/^REFUSED: //p' "$LOGS/hash-check.txt" | head -n1)"
}
im_open() { # decrypt and check the file into the import folder
  local rc=0 a=(--file "$IN_FILE" --into "$BUNDLE_DIR" --only "$PARTS_SEL")
  [ -z "$PASSFILE" ] || a+=(--passphrase-file "$PASSFILE")
  python3 "$HERE/export_file.py" open ${a[@]+"${a[@]}"} || rc=$?
  return $rc
}
part_digest() { # part_digest <part>: the sha256 of the part's lines in the file's MANIFEST (what it carries, byte for byte)
  python3 -I - "$BUNDLE_DIR/MANIFEST.sha256" "$1" "$HERE" <<'PY'
import hashlib, sys
sys.path.insert(0, sys.argv[3]); import export_file as E
h = hashlib.sha256()
for l in open(sys.argv[1]):
    n = l.rstrip("\n").partition("  ./")[2]
    # E15: the rules' alert samples change on every export; they are not the rules (an unchanged ruleset is not loaded again)
    if E.part_of(n) == sys.argv[2] and not (sys.argv[2] == "ruleset" and n.startswith("v4/alerts/")):
        h.update(l.encode())
if sys.argv[2] == "ruleset":
    # the answers about the decoders' fields (the decisions file, "ruleset" > "fields") change what the rules keep: a
    # field mapped after an import makes the next run of the same file convert and load the rules again
    import json, os
    try:
        fl = (json.load(open(os.environ.get("MIGRATION_DECISIONS", ""))).get("ruleset") or {}).get("fields") or {}
    except (OSError, ValueError, AttributeError):
        fl = {}
    ans = sorted((k, e.get("action"), e.get("wcs")) for k, e in fl.items() if isinstance(e, dict) and e.get("action"))
    if ans:
        h.update(json.dumps(ans).encode())
    # the answers about the 4.x stock content a rule builds on ("ruleset" > "stock": left out, or the Wazuh 5.0.4
    # integration and selection that stand for it): a rule left out is brought back by changing its answer, then
    # running the import again (--only ruleset); the ruleset tool takes such an answer over its own table
    try:
        st = (json.load(open(os.environ.get("MIGRATION_DECISIONS", ""))).get("ruleset") or {}).get("stock") or {}
    except (OSError, ValueError, AttributeError):
        st = {}
    sa = sorted((k, bool(e.get("leave_out")), e.get("integration"), e.get("selection")) for k, e in st.items() if isinstance(e, dict))
    if sa:
        h.update(json.dumps(sa, sort_keys=True, default=str).encode())
    # a cluster's workers that alerted from a lower level than the master change the rules (ruleset_source)
    import mig_helper as M
    b = os.path.dirname(sys.argv[1])
    lv = M.alert_levels(os.path.join(b, "ruleset-src", "etc", "ossec.conf"), os.path.join(b, "nodes"))
    if lv["used"] < lv["master"]:
        h.update(("log_alert_level %d" % lv["used"]).encode())
print(h.hexdigest())
PY
}
imported() { # imported get <part> | imported put <part> <words>: the record of what each part loaded from which file
  python3 -I - "$IMPORT_HOME/imported.json" "$@" "$(cat "$BUNDLE_DIR/FORMAT.json" 2>/dev/null | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d.get("export_id","?") + " " + d.get("created","?"))' 2>/dev/null || echo "? ?")" <<'PY'
import json, os, sys, time
p, verb, part = sys.argv[1:4]
d = json.load(open(p)) if os.path.exists(p) else {}
if verb == "get":
    e = d.get(part) or {}
    print("%s\t%s\t%s" % (e.get("digest", ""), e.get("at", ""), e.get("file_created", "")))
else:
    digest, words, file_ = sys.argv[4], sys.argv[5], sys.argv[6]
    d[part] = {"digest": digest, "summary": words, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "export_id": file_.split()[0], "file_created": file_.split()[1]}
    tmp = p + ".tmp"
    json.dump(d, open(tmp, "w"), indent=1)
    os.replace(tmp, p)
PY
}
unchanged() { # unchanged <part>: 0 (and a plain line) when the part's content equals what an earlier import loaded
  local cur rec
  cur=$(part_digest "$1"); rec=$(imported get "$1")
  if [ -n "$cur" ] && [ "${rec%%$'\t'*}" = "$cur" ]; then
    local at; at=$(cut -f2 <<<"$rec")
    echo "unchanged since the import of $at: not loaded again"; part_note "$1" 2 "unchanged since the import of $at"; same_note; return 0; fi
  return 1; }
loaded() { imported put "$1" "$(part_digest "$1")" "$2"; part_note "$1" 1 "$2"; }

# --- agents
idw() { [ "$IDENTITY_LIMIT_MODE" = raise ] && echo 4 || echo 1; }
pw_bytes() { python3 -I -c 'import sys; print(len(open(sys.argv[1], "rb").readline().rstrip(b"\r\n")))' "$1" 2>/dev/null || echo 0; }   # as the identity stage counts it
pwflag() { # the 4.x enrollment password goes with the agents only when Wazuh 5.0.4 accepts it (16 bytes or more): a shorter one
  # blocked every agent before; the agents of the file are registered with their keys and never need it
  [ -s "$BUNDLE_DIR/identity/authd.pass" ] && [ "$(pw_bytes "$BUNDLE_DIR/identity/authd.pass")" -ge 16 ] && echo --with-password || true; }
pw_short() { # with agents: a 4.x enrollment password Wazuh 5.0.4 refuses is left out, said on screen, in the report and To do
  # (read from the import's own state, so a rerun after a stop still says it)
  local f="$BUNDLE_DIR/identity/authd.pass" n k="$IMPORT_HOME/enrollment-short.json"
  [ -s "$f" ] || { rm -f "$k"; return 0; }
  n=$(pw_bytes "$f")
  if [ "$n" -ge 16 ]; then rm -f "$k"; return 0; fi
  printf '{"bytes": %d}\n' "$n" > "$k"
  echo "decided by the tool: the 4.x enrollment password is $n characters, shorter than the 16 Wazuh 5.0.4 accepts: it is not carried, the Wazuh 5.0.4 one stays (your agents are registered with their keys and do not need it)"
  echo "screen: Your Wazuh 4.x enrollment password is $n characters, shorter than the 16 Wazuh 5.0.4 needs: Wazuh 5.0.4 keeps its own. Your agents do not need it (see To do later)."; }
g4flags() { # the 4.x group folders, written byte for byte, and their merged sums (said once, not waited for)
  [ ! -d "$BUNDLE_DIR/groups4" ] || printf -- '--groups4 %s ' "$BUNDLE_DIR/groups4"
  [ ! -s "$BUNDLE_DIR/groups4-merged.json" ] || printf -- '--merged4 %s' "$BUNDLE_DIR/groups4-merged.json"; }
expected_conf() { EXP=(); local f="$BUNDLE_DIR/settings/groups-pre/uploaded.json"; [ ! -s "$f" ] || EXP=(--expected-conf "$f")
  # E18-cluster-deb D1: the group files the agent upgrade set for Wazuh 5.0.4 agents are kept while the 4.x file is the same
  f="$IMPORT_HOME/groups-post/uploaded.json"; [ ! -s "$f" ] || EXP+=(--expected-conf-post "$f"); }
im_agents() {
  local py=$V5/framework/python/bin/python3
  [ -x "$py" ] || py=python3
  manager5_up || return 1
  if noagents; then
    local d="$BUNDLE_DIR/identity-noagents" n
    if [ -s "$d/authd.pass" ]; then
      n=$(tr -d '\n' < "$d/authd.pass" | wc -c)
      if [ "$n" -ge 16 ]; then install -m 640 "$d/authd.pass" $V5ETC/authd.pass; chown wazuh-manager:wazuh-manager $V5ETC/authd.pass 2>/dev/null || true; echo "enrollment password carried ($n bytes)"
      else echo "decided by the tool: the 4.x enrollment password is $n characters, shorter than the 16 Wazuh 5.0.4 accepts: the Wazuh 5.0.4 one stays"; fi
    fi
    echo "no agent to register: Wazuh 4.x had none"
    loaded agents "no agents (Wazuh 4.x had none); groups carried"
    return 0
  fi
  # the identity stage (paged, paced, repaired until equal). --keep-others: agents already on Wazuh 5.0.4 that this file does not
  # carry (enrolled on Wazuh 5.0.4 since an earlier import, or removed on 4.x since) are left as they are and named
  expected_conf    # E17: the group files the pre-upgrade pass cleaned are what Wazuh 5.0.4 must hold (the stage also keeps them by content)
  pw_short
  $py "$(stagep identity_stage.py)" run "$BUNDLE_DIR/identity" --state "$IMPORT_HOME/identity-stage" --limit-mode "$IDENTITY_LIMIT_MODE" \
      --workers "$(idw)" $(pwflag) $(g4flags) --keep-others ${EXP[@]+"${EXP[@]}"} > "$LOGS/identity-stage-run.log" 2>&1 || { tail -n 30 "$LOGS/identity-stage-run.log"; other_name_words "$LOGS/identity-stage-run.log"; return 1; }
  { grep -E 'GATE|REFUSE|cut import|already on|left as they are|preflight:|shared files:|enrolled again:|enrollment password:' "$LOGS/identity-stage-run.log" || true; } | cut -c1-400 | tail -n 16
  # E14-same 12 / E15: Wazuh 5.0.4 puts every agent in a group (an agent with none is placed in "default" when it is
  # registered, and the API gives "default" back when an agent's last group is removed): said in one line
  local s; s=$(python3 -I -c '
import json,sys
m=json.load(open(sys.argv[1])); ags=m.get("agents",[]); a=len(ags); g=len(m.get("groups",[]))+(1 if m.get("default_group") else 0)
none=["%03d" % x["id"] for x in ags if not x.get("groups")]
print("%d agent%s with their IDs and keys, %d group%s%s" % (a, "" if a==1 else "s", g, "" if g==1 else "s",
      ("; %s had no group on Wazuh 4.x: Wazuh 5.0.4 puts every agent in a group, so %s in the group default" % (", ".join(none[:10]) + (" and others" if len(none) > 10 else ""), "it is" if len(none)==1 else "they are")) if none else ""))' "$BUNDLE_DIR/identity/manifest.json")
  if grep -q 'manager restart skipped: this run wrote nothing' "$LOGS/identity-stage-run.log" 2>/dev/null && ! grep -q 'inserts: [1-9]' "$LOGS/identity-stage-run.log"; then
    same_note; s="$s (already registered as in the file: nothing written)"
  elif [ -n "$(imported get agents | cut -f2)" ]; then
    # RC 3 test (slot 10): after an earlier import, "Agents done (1)" said neither added nor already there. The identity
    # stage says how many agents it inserts (those Wazuh 5.0.4 does not have yet); the others were registered already
    # (their groups or files may have changed: the stage counts those per group, not per agent)
    local ins tot; ins=$(sed -n 's/^.*inserts: \([0-9][0-9]*\) agents to insert.*$/\1/p' "$LOGS/identity-stage-run.log" | tail -n1)
    tot=${s%% *}
    if [ -n "$ins" ] && [[ "$tot" =~ ^[0-9]+$ ]] && [ "$ins" -le "$tot" ]; then
      s=$(sed -E "s/^([0-9]+ agents?) with their IDs and keys/\1 with their IDs and keys ($ins new, $((tot - ins)) already there)/" <<<"$s"); fi; fi
  # agents that enrolled by themselves before the import wrote them (an earlier run): kept with the ID they hold now
  local again; again=$(grep -c 'enrolled again: agent .* is kept as' "$LOGS/identity-stage-run.log" 2>/dev/null || true)
  [ "${again:-0}" = 0 ] || s="$s; $again of them enrolled again by themselves before the import wrote them: kept with the new ID they hold now (their old alerts stay under the 4.x ID; the IDs are in $LOGS/identity-stage-run.log)"
  ! grep -q 'enrollment password: the 4.x one is in place' "$LOGS/identity-stage-run.log" 2>/dev/null \
    || s="$s; the 4.x enrollment password is in place, after the agents: a Wazuh 4.x agent that enrolls on this manager is checked against it from the manager's next restart"
  # Wazuh 5.0.4 builds each group's files without the Wazuh 4.x active-response list: a Wazuh 4.x agent written by this run
  # reloads its settings when it first connects, and the events it kept during the stop can be lost then
  rm -f "$STATE/agents.reload"
  local il="$LOGS/identity-stage-run.log"
  if grep -q 'inserts: [1-9]' "$il" 2>/dev/null && { grep -q 'shared files: MERGED-DIFF' "$il" || ! grep -q 'shared files: [0-9]* group(s) as on Wazuh 4.x' "$il"; }; then
    : > "$STATE/agents.reload"
    s="$s; each Wazuh 4.x agent reloads its settings once when it first connects to Wazuh 5.0.4, and the events it kept during the stop can be lost then"; fi
  loaded agents "$s$(restart_words "$LOGS/identity-stage-run.log")"
}
other_name_words() { # other_name_words <log>: the agents step stopped because Wazuh 5.0.4 holds an agent ID of the file under
  # another name (an agent the file does not carry enrolled on Wazuh 5.0.4 before the import): plain words, and what helps
  local ids; ids=$(sed -n "s/.*BLOCKER: [0-9]* agent id(s) on the target carry another name (first \[\(.*\)\]).*/\1/p" "$1" 2>/dev/null | tr -d "' ") || ids=""; ids=${ids%%$'\n'*}
  [ -n "$ids" ] || return 0
  if [ "${ids#*,}" = "$ids" ]; then
    stop_words "Wazuh 5.0.4 already has an agent with ID $ids under another name: an agent that is not in this file enrolled on Wazuh 5.0.4 before the import, and took an ID that one of your Wazuh 4.x agents needs." \
      "Remove agent $ids in Wazuh 5.0.4 (Agents management > Summary), then run the same command again. Enroll that agent again afterwards: it gets a new ID."
  else
    stop_words "Wazuh 5.0.4 already has agents with IDs ${ids//,/, } under other names: agents that are not in this file enrolled on Wazuh 5.0.4 before the import, and took IDs that your Wazuh 4.x agents need." \
      "Remove agents ${ids//,/, } in Wazuh 5.0.4 (Agents management > Summary), then run the same command again. Enroll those agents again afterwards: they get new IDs."
  fi; }
restart_words() { # restart_words <log>: E16: a manager restart a part needed is said in its line (agents drop for seconds).
  # Only a restart after the agents were written: one before them (the API limit raised, a secret) took no agent of the file
  local n; n=$(grep 'manager restart (.*): exit 0, API answering' "$1" 2>/dev/null | grep -c -v -e 'before the agents' -e '^.*manager restart (limit raised to ' || true)
  [ "${n:-0}" -gt 0 ] || return 0
  printf '; the manager restarted %s to take them%s' "$([ "$n" = 1 ] && echo once || echo "$n times")" "$(reconnect_words)"; }
reconnect_words() { # the words for connected agents, only when an earlier import registered agents here (before, none is connected)
  [ -z "$(imported get agents | cut -f1)" ] || printf ' (connected agents reconnect within seconds)'; }
rbac_digest() { # rbac_digest <rbac.db>: what the Server API users, roles and policies are, not how the file is laid out
  # (E16: a newer export's copy differed byte for byte, and the unchanged users were installed again with a restart)
  python3 -I - "$1" <<'PY'
import hashlib, sqlite3, sys
c = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
h = hashlib.sha256()
for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"):
    if "token" in t.lower():
        continue                       # tokens revoked or expired: not users, roles or policies
    cols = [r[1] for r in c.execute('PRAGMA table_info("%s")' % t) if r[1].lower() not in ("created_at", "updated_at")]
    h.update(("\n" + t + ":" + ",".join(cols)).encode())
    for row in sorted(repr(r) for r in c.execute('SELECT %s FROM "%s"' % (",".join('"%s"' % x for x in cols) or "1", t))):
        h.update(row.encode())
print(h.hexdigest())
PY
}
rbac_replaced() { # rbac_replaced <the Wazuh 5.0.4 database, as kept> <the file's> <the kept copy's path as said>: the users,
  # roles, policies and security rules made on Wazuh 5.0.4 (ID 100 and up; lower IDs are its defaults, rebuilt) that the
  # file does not hold; written to import/users-replaced.json for the report and said in plain words
  python3 -I - "$1" "$2" "$3" "$IMPORT_HOME/users-replaced.json" <<'PY'
import json, sqlite3, sys, time
cur_p, file_p, shown, out_p = sys.argv[1:5]
def names(p, table, col):
    try:
        c = sqlite3.connect("file:%s?mode=ro" % p, uri=True)
        try:
            return {str(n): int(i) for i, n in c.execute('SELECT id, "%s" FROM "%s"' % (col, table))}
        finally:
            c.close()
    except (sqlite3.Error, ValueError, TypeError):
        return {}
gone = {}
for table, col, word in (("users", "username", "users"), ("roles", "name", "roles"), ("policies", "name", "policies"), ("rules", "name", "security rules")):
    have, want = names(cur_p, table, col), names(file_p, table, col)
    left = sorted(n for n, i in have.items() if i >= 100 and n not in want)
    if left:
        gone[word] = left
json.dump({"at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()), "copy": shown, "replaced": gone}, open(out_p, "w"), indent=1)
if gone:
    what = "; ".join("%s %s" % (w, ", ".join(v[:8]) + (" and %d more" % (len(v) - 8) if len(v) > 8 else "")) for w, v in gone.items())
    print("replaced on Wazuh 5.0.4, not in this file: %s; the copy before this import: %s" % (what, shown))
    print("screen: Server API: Wazuh 5.0.4 had users, roles or policies this file does not hold, now replaced (%s). A copy of them is "
          "kept: %s (see To do later)." % (what, shown))
else:   # nothing of Wazuh 5.0.4's own replaced: the copy is in the run's last lines and report.md ("Kept to go back")
    print("Server API: the users, roles and policies Wazuh 5.0.4 had are kept in %s before this import replaced them" % shown)
PY
}
im_groups_noagents() { # groups of a source with no agent, through the API (the identity tool refuses such a source)
  noagents || { echo "the identity stage carried the groups"; return 0; }
  manager5_up || return 1
  # the password in the environment, never on the command line (any user can read a command line)
  WM_API5_PW="$(api5pw)" python3 -I - "$BUNDLE_DIR/groups4" "$V5ETC/shared" <<'PY'
import base64, grp, json, os, pwd, re, shutil, ssl, sys, urllib.error, urllib.request
src, dst = sys.argv[1:3]; pw = os.environ.pop("WM_API5_PW", ""); ctx = ssl._create_unverified_context(); B = "https://localhost:55000"
def call(m, path, body=None, ct="application/json", tok=None):
    r = urllib.request.Request(B + path, method=m, data=body)
    r.add_header("Authorization", ("Bearer " + tok) if tok else "Basic " + base64.b64encode(("wazuh:" + pw).encode()).decode())
    if body is not None: r.add_header("Content-Type", ct)
    try: return json.load(urllib.request.urlopen(r, context=ctx, timeout=60))
    except urllib.error.HTTPError as e: return json.loads(e.read() or b"{}")
tok = call("POST", "/security/user/authenticate")["data"]["token"]
have = {g["name"] for g in call("GET", "/groups?limit=500", tok=tok)["data"]["affected_items"]}
bad = 0
for g in sorted(os.listdir(src)):
    d = os.path.join(src, g)
    if g == "default" or not os.path.isdir(d): continue
    if g not in have:
        r = call("POST", "/groups", json.dumps({"group_id": g}).encode(), tok=tok); print("group %s: create: %s" % (g, r.get("message", r)))
    conf = open(os.path.join(d, "agent.conf"), "rb").read() if os.path.exists(os.path.join(d, "agent.conf")) else b""
    # a bare file name only, as the agents' cleaner takes it: a path (a "..") would copy another file in or over one
    for pol in re.findall(rb"<policy>\s*etc/shared/([^/\\<\s]+)\s*</policy>", conf):
        f = pol.decode(); s = os.path.join(d, f); t = os.path.join(dst, g, f)
        if f in (".", ".."): continue
        if os.path.isfile(s):
            shutil.copyfile(s, t); os.chmod(t, 0o660)
            try: os.chown(t, pwd.getpwnam("wazuh-manager").pw_uid, grp.getgrnam("wazuh-manager").gr_gid)
            except KeyError: pass
            print("group %s: SCA policy %s installed" % (g, f))
        else:
            print("group %s: SCA policy %s named in agent.conf but not in the group folder" % (g, f)); bad += 1
    if conf.strip():
        r = call("PUT", "/groups/%s/configuration" % g, conf, ct="application/xml", tok=tok)
        ok = r.get("error") == 0; bad += not ok; print("group %s: agent.conf: %s" % (g, r.get("message", r)))
sys.exit(1 if bad else 0)
PY
}
im_groups_pre() { # the group files a 4.x agent or the Wazuh 5.0.4 API refuses are cleaned; the files an agent.conf names are carried
  [ -d "$BUNDLE_DIR/groups4" ] || { echo "no 4.x group folders in the file"; return 0; }
  manager5_up || return 1
  local post=(); [ ! -s "$IMPORT_HOME/groups-post/uploaded.json" ] || post=(--post-record "$IMPORT_HOME/groups-post/uploaded.json")
  python3 "$(stagep settings_stage.py)" groups --phase pre-upgrade --groups "$BUNDLE_DIR/groups4" --decisions "$MIGRATION_DECISIONS" \
    --work "$BUNDLE_DIR/settings/groups-pre" --shared "$V5ETC/shared" ${post[@]+"${post[@]}"}
  rm -rf "$IMPORT_HOME/groups4"; cp -a "$BUNDLE_DIR/groups4" "$IMPORT_HOME/groups4"   # the post-upgrade pass of --upgrade-agents
  chmod 700 "$IMPORT_HOME/groups4"   # the group files can hold a secret: root only (the person deletes it, see the guide)
}
facts_node5() { # facts_node5 <kept fleet facts> <match.json>: each agent's Wazuh 5.0.4 manager, the one that took the settings
  # of the Wazuh 4.x manager it reported to ("node5"), so the To-do and the agent upgrade name that manager's address
  [ -s "$1" ] && [ -s "$2" ] || return 0
  python3 -I - "$1" "$2" <<'PY' || true
import json, sys
d = json.load(open(sys.argv[1])); pairs = json.load(open(sys.argv[2])).get("pairs") or {}
back = {}
for n5, n4 in pairs.items():
    if n4:
        back.setdefault(n4, n5)
for f in d.get("agents", {}).values():
    if f.get("node4") in back:
        f["node5"] = back[f["node4"]]
json.dump(d, open(sys.argv[1], "w"), indent=1)
PY
}
facts_keep() { # facts_keep <new fleet facts> <kept> [FORMAT.json]: E17-cluster-rpm P2: an export taken once the agents moved to Wazuh 5.0.4 reads no
  # address for them (4.x no longer reaches them); the address an earlier file recorded is kept, never dropped for "unknown"
  # Every manager address of the file (and of an earlier one) goes through the upgrade tool's one address check here,
  # where the file's facts enter: one that is neither an IP address nor a host name is left out, the agent named.
  # The Wazuh 4.x managers' own addresses (FORMAT.json) are recorded as "managers4": the agent upgrade never offers one
  # of them for the Wazuh 5.0.4 certificate
  [ -s "$1" ] || return 0
  python3 -I - "$1" "$2" "$HERE/fleet-upgrade.py" "${3:-}" <<'PY'
import importlib.util, json, os, sys
sp = importlib.util.spec_from_file_location("fleet_upgrade", sys.argv[3]); F = importlib.util.module_from_spec(sp); sp.loader.exec_module(F)
new = json.load(open(sys.argv[1])); old, at = {}, "an earlier export"
src = {}
try:
    src = json.load(open(sys.argv[4])).get("source") or {} if sys.argv[4] else {}
except (OSError, ValueError, AttributeError):
    src = {}
m4 = [n.get("address") for n in src.get("nodes") or [] if isinstance(n, dict) and n.get("role") in ("master", "worker")]
# the nodes' addresses alone, as the node list has them ("nodes4"): what tells a cluster on the same hosts (report.py)
new["nodes4"] = sorted(F.old_managers({"managers4": m4}))
m4 += src.get("addresses") if isinstance(src.get("addresses"), list) else []
new["managers4"] = sorted(F.old_managers({"managers4": m4}))
try:
    od = json.load(open(sys.argv[2])); old, at = od.get("agents", {}), od.get("captured_at") or at
except (OSError, ValueError):
    pass
new["agents"] = F.checked_facts(new.get("agents"))
old = F.checked_facts(old)
kept = []
for i, f in (new.get("agents") or {}).items():
    o = old.get(i) or {}
    if not f.get("dialed") and o.get("dialed") and o.get("name") == f.get("name"):
        f["dialed"] = o["dialed"]; f["dialed_from"] = o.get("dialed_from") or at
        kept.append(i)
tmp = sys.argv[2] + ".tmp"
with open(tmp, "w") as h:
    json.dump(new, h, indent=1, sort_keys=True)
os.replace(tmp, sys.argv[2])
if kept:
    print("agent addresses: %s from an earlier export (this file has none for them: they no longer reach Wazuh 4.x)" % ", ".join(sorted(kept)))
PY
}
im_agents_check() { # the registry against the file (keys included), repaired through the API when it differs
  noagents && { echo "no agent to compare"; return 0; }
  local py=$V5/framework/python/bin/python3; [ -x "$py" ] || py=python3; expected_conf
  if ! $py "$(stagep identity_stage.py)" verify "$BUNDLE_DIR/identity" --state "$IMPORT_HOME/identity-stage" --keep-others ${EXP[@]+"${EXP[@]}"} > "$LOGS/identity-verify.json" 2>&1; then
    echo "the registry differs from the file after the group pass: running the identity stage again (it repairs)"
    $py "$(stagep identity_stage.py)" run "$BUNDLE_DIR/identity" --state "$IMPORT_HOME/identity-stage" --limit-mode "$IDENTITY_LIMIT_MODE" \
        --workers "$(idw)" $(pwflag) $(g4flags) --keep-others ${EXP[@]+"${EXP[@]}"} >> "$LOGS/identity-stage-run.log" 2>&1 || { tail -n 20 "$LOGS/identity-stage-run.log"; return 1; }
    $py "$(stagep identity_stage.py)" verify "$BUNDLE_DIR/identity" --state "$IMPORT_HOME/identity-stage" --keep-others ${EXP[@]+"${EXP[@]}"} > "$LOGS/identity-verify-2.json" 2>&1 \
      || { cat "$LOGS/identity-verify-2.json"; echo "the registry still differs from the file"; return 1; }
  fi
  mkdir -p "$IMPORT_HOME/preflight"; facts_keep "$BUNDLE_DIR/preflight/fleet-facts.json" "$IMPORT_HOME/preflight/fleet-facts.json" "$BUNDLE_DIR/FORMAT.json"
  [ "$CLUSTER" != 1 ] || facts_node5 "$IMPORT_HOME/preflight/fleet-facts.json" "$STATE/match.json"
  echo "every agent of the file is registered with its ID, name, key and groups"
}

# --- users
im_passwords() { # the two service users of Wazuh 5.0.4 back on the passwords the Wazuh 5.0.4 install published
  # E19-cluster-rpm R3: the step took 41 s on one lab and 12 s on another, with nothing in the log to say where: each
  # part is timed in the log now, and a try that fails is tried again after 3 s (10 s before; about 80 s in all, as before)
  local i t0=$SECONDS
  for i in $(seq 1 "${PASSWORD_TRIES:-27}"); do
    if v5env $V5ETC/export/credentials.env WAZUH_MANAGER_API_PASSWORD | $V5/bin/rbac_control change-password -u wazuh -p - \
       && v5env $V5ETC/export/credentials.env WAZUH_MANAGER_WUI_PASSWORD | $V5/bin/rbac_control change-password -u wazuh-internal-client -p -; then
      curl -sk -K <(curl_user "wazuh:$(api5pw)") -X POST "https://localhost:55000/security/user/authenticate?raw=true" | grep -q '^ey' \
        && { echo "wazuh and wazuh-internal-client are on the Wazuh 5.0.4 passwords; login as wazuh works (try $i, $(( SECONDS - t0 )) s)"; return 0; }
      echo "passwords: try $i: set, but the login as wazuh did not work yet ($(( SECONDS - t0 )) s)"
    else echo "passwords: try $i: the Wazuh 5.0.4 security database did not take them yet ($(( SECONDS - t0 )) s)"; fi
    sleep "${PASSWORD_WAIT:-3}"
  done
  return 1
}
root_copy() { # root_copy <file> <copy>: a copy only root reads, owner root:root and mode 600 (a copy that kept the owner
  # wazuh-manager was readable by that user too), its times kept
  ( umask 077; cp --preserve=timestamps "$1" "$2" ) && chmod 600 "$2" && { chown root:root "$2" 2>/dev/null || true; }
}
im_users_api() { # the Server API users, roles and policies: the 4.x security database, with the Wazuh 5.0.4 defaults rebuilt
  unchanged users && return 0
  local db=$V5/api/configuration/security/rbac.db dg
  [ -s "$BUNDLE_DIR/api-users/rbac.db" ] || { echo "no Server API users in the file"; return 0; }
  dg=$(rbac_digest "$BUNDLE_DIR/api-users/rbac.db" 2>/dev/null || true)
  if [ -n "$dg" ] && [ -s "$IMPORT_HOME/users-api.digest" ] && [ "$(cat "$IMPORT_HOME/users-api.digest")" = "$dg" ] && [ -e "$db.pre-migration" ]; then
    echo "the Server API users, roles and policies are those an earlier import installed: not installed again (no restart)"
    : > "$STATE/users-api.same"; same_note; return 0; fi
  [ -e "$db.pre-migration" ] || root_copy "$db" "$db.pre-migration" 2>/dev/null || true
  # every import keeps the database it replaces (a later import, or one of another 4.x, would else delete what was made on
  # Wazuh 5.0.4 since without a trace), and names what it holds that the file does not: said on screen, in the report
  # and the To do list
  local bk; bk="$db.before-import-$(date -u +%Y%m%d-%H%M%S)"
  if [ -s "$db" ]; then root_copy "$db" "$bk" || { echo "the Wazuh 5.0.4 Server API database could not be copied to $bk: nothing was replaced"; return 1; }
    rbac_replaced "$bk" "$BUNDLE_DIR/api-users/rbac.db" "${bk#$R}"; fi
  install -m 640 "$BUNDLE_DIR/api-users/rbac.db" "$db"; chown wazuh-manager:wazuh-manager "$db" 2>/dev/null || true
  python3 -I -c 'import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute("PRAGMA user_version = 0"); c.commit()' "$db"
  echo "the 4.x Server API users, roles and policies are in place (Wazuh 5.0.4 rebuilds its own defaults beside them)"
  local t0=$SECONDS
  systemctl restart wazuh-manager
  echo "users: the manager restarted in $(( SECONDS - t0 )) s"
  manager5_up || return 1
  echo "users: the Server API answered $(( SECONDS - t0 )) s after the restart began"
  im_passwords || { echo "the Wazuh 5.0.4 service users could not be set back to the Wazuh 5.0.4 passwords"; return 1; }
  [ -z "$dg" ] || echo "$dg" > "$IMPORT_HOME/users-api.digest"
  : > "$STATE/users-api.restarted"
}
im_users_indexer() { # indexer users with their 4.x password hashes, roles (4.x alert roles translated), mappings
  # the record of what the tool wrote on the Wazuh 5.0.4 indexer stays outside the file's content (deleted at the end): a later
  # import of a newer export knows the users and roles the first one created (E14 gap 3)
  local st=(--state "$IMPORT_HOME/indexer-import-state.json") loc5=()
  [ "$CLUSTER" != 1 ] || loc5=(--local5 "bash $SELF __rsh $IDX_HOST")
  python3 "$(stagep indexer_stage.py)" import --bundle "$BUNDLE_DIR" --url "https://$(idxhost):9200" $(idx_cert_args) ${st[@]+"${st[@]}"} ${loc5[@]+"${loc5[@]}"} > "$LOGS/indexer-stage-import.log" 2>&1 \
    || { tail -n 30 "$LOGS/indexer-stage-import.log"; return 1; }
  tail -n 5 "$LOGS/indexer-stage-import.log"
  python3 "$(stagep indexer_stage.py)" verify --bundle "$BUNDLE_DIR" --url "https://$(idxhost):9200" $(idx_cert_args) ${st[@]+"${st[@]}"} > "$LOGS/indexer-stage-verify.log" 2>&1 \
    || { tail -n 20 "$LOGS/indexer-stage-verify.log"; return 1; }
  tail -n 1 "$LOGS/indexer-stage-verify.log"
  # E17-aio-same S5: "Indexer users and roles created" was said when the stage wrote nothing (every object already there)
  local idx_same=""; grep -q -E '^  (carried|changed) ' "$LOGS/indexer-stage-import.log" || { idx_same=" (unchanged)"; same_note; }
  loaded users "Server API users and roles$([ ! -e "$STATE/users-api.same" ] || echo " (unchanged, kept as they were)"); indexer users, roles and mappings$idx_same$([ ! -e "$STATE/users-api.restarted" ] || echo "; the manager restarted once to take them$(reconnect_words)")"
}

# --- settings
settings_targets() { # candidate file -> the installed file the Wazuh 5.0.4 daemons read
  local cj; cj=$(cd / && $V5/framework/python/bin/python3 -I -c 'import os, wazuh.core.cluster.utils as u; print(os.path.dirname(u.__file__))' 2>/dev/null || true)
  python3 -I -c 'import json,sys; print(json.dumps({k: v for k, v in zip(sys.argv[1::2], sys.argv[2::2]) if v}))' \
    wazuh-manager.conf "$V5ETC/wazuh-manager.conf" wazuh-manager-internal-options.conf "$V5ETC/wazuh-manager-internal-options.conf" \
    api.yaml "$V5/api/configuration/api.yaml" cluster.json "${cj:+$cj/cluster.json}"
}
collect_base() { # the installed Wazuh 5.0.4 files, collected whole or not at all
  local b="$BUNDLE_DIR/settings/base-installed" p
  if [ -s "$b/wazuh-manager.conf" ] && [ -s "$b/api.yaml" ] && [ -s "$BUNDLE_DIR/settings/targets.json" ]; then return 0; fi
  p="$b.partial"; rm -rf "$p"; mkdir -p "$p"; chmod 700 "$BUNDLE_DIR/settings" "$p"
  cp -p $V5ETC/wazuh-manager.conf $V5ETC/wazuh-manager-internal-options.conf "$p/"
  cp -p $V5ETC/wazuh-manager.schema.json "$p/" 2>/dev/null || echo "WARNING: no wazuh-manager.schema.json on this build: the converter cannot check option types"
  cp -p $V5/api/configuration/api.yaml "$p/"
  local t; t=$(settings_targets); echo "$t" > "$BUNDLE_DIR/settings/targets.json"
  python3 -I -c 'import json,sys,shutil; t=json.load(open(sys.argv[1])); "cluster.json" in t and shutil.copy2(t["cluster.json"], sys.argv[2])' "$BUNDLE_DIR/settings/targets.json" "$p/cluster.json" || true
  ( cd / && $V5/framework/python/bin/python3 -I -c 'import json; from api.validator import api_config_schema; print(json.dumps(api_config_schema, indent=1, default=str))' ) > "$p/api.schema.json" 2>/dev/null || rm -f "$p/api.schema.json"
  host_ips > "$p/host-addresses.txt"   # this machine's addresses: a 4.x <local_ip> that is not one of them is not carried
  [ -s "$p/host-addresses.txt" ] || rm -f "$p/host-addresses.txt"
  [ "$CMD" = __node ] || pristine_base "$p" "$(m5_name)"
  sync; rm -rf "$b"; mv "$p" "$b"; sync
}
pristine_base() { # pristine_base <base dir> <Wazuh 5.0.4 manager>: the files as Wazuh 5.0.4 installed them, kept (root only) from the
  # first import and used as the base of every later one: a later import converts onto them again, not onto the files
  # an earlier import wrote (E15: a changed 4.x setting met "4.x API settings collide with keys the 5.0 install set").
  # E16 (D5, R5): the kept copy holds no secret: the cluster key is masked in it and taken back from the manager's live
  # file (just read into the base dir) whenever the copy is used
  local d="$IMPORT_HOME/settings-installed/$2" f
  if [ -s "$d/wazuh-manager.conf" ]; then
    python3 -I - mask "$d/wazuh-manager.conf" <<'PY'
import re, sys
p = sys.argv[2]; t = open(p).read()
m = re.sub(r"(<cluster>.*?<key>)([^<]*)(</key>)", lambda x: x.group(1) + ("KEPT-OUT" if x.group(2).strip() else "") + x.group(3), t, flags=re.S)
if m != t:
    open(p, "w").write(m)      # a copy an earlier tool kept with the key in it
PY
    python3 -I - "$d" "$1" <<'PY'
import os, re, shutil, sys
kept, base = sys.argv[1:3]
try:
    live = open(os.path.join(base, "wazuh-manager.conf")).read()      # the manager's file as it runs now
except OSError:
    live = ""
k = re.search(r"<cluster>.*?<key>([^<]*)</key>", live, flags=re.S)
for f in ("wazuh-manager.conf", "wazuh-manager-internal-options.conf", "api.yaml"):
    if os.path.isfile(os.path.join(kept, f)):
        shutil.copy2(os.path.join(kept, f), os.path.join(base, f))
p = os.path.join(base, "wazuh-manager.conf")
t = open(p).read()
open(p, "w").write(re.sub(r"(<cluster>.*?<key>)KEPT-OUT(</key>)", lambda x: x.group(1) + (k.group(1) if k else "") + x.group(2), t, flags=re.S))
PY
    echo "installed base of $2: the files Wazuh 5.0.4 installed, kept by the first import (the cluster key taken from the running manager)"
  else mkdir -p "$d"; chmod 700 "$IMPORT_HOME/settings-installed" "$d"
    for f in wazuh-manager.conf wazuh-manager-internal-options.conf api.yaml; do [ ! -f "$1/$f" ] || cp -p "$1/$f" "$d/$f"; done
    python3 -I - mask "$d/wazuh-manager.conf" <<'PY'
import re, sys
p = sys.argv[2]
try:
    t = open(p).read()
except OSError:
    sys.exit(0)
open(p, "w").write(re.sub(r"(<cluster>.*?<key>)([^<]*)(</key>)", lambda x: x.group(1) + ("KEPT-OUT" if x.group(2).strip() else "") + x.group(3), t, flags=re.S))
PY
  fi; }
settings_plan() { # settings_plan <base-dir> <work-dir> [<4.x settings folder>]: every question of the converter (and of
  # the group pass) into the decisions file
  local g=() v4=${3:-$BUNDLE_DIR/v4/config} o rc=0; [ ! -d "$BUNDLE_DIR/groups4" ] || g=(--groups "$BUNDLE_DIR/groups4")
  o=$(python3 "$HERE/settings_stage.py" plan --v4 "$v4" --stock "$v4/stock" --base "$1" \
    --decisions "$MIGRATION_DECISIONS" --work "$2" ${g[@]+"${g[@]}"} 2>&1) || rc=$?
  printf '%s\n' "$o"
  [ "$rc" = 0 ] || [ "$rc" = 3 ] || settings_dead_end "$o"
  return "$rc"
}
settings_dead_end() { # settings_dead_end <the settings stage's output>: a conversion a rerun cannot finish says so and what
  # helps (never "run the same command again"): the other parts can be loaded without the settings
  local l rest; l=$(grep -o 'the settings of .* could not be converted.*' <<<"$1" | head -n1) || l=""
  [ -n "$l" ] || return 0
  rest=$(sed 's/\bsettings\b//; s/  */ /g; s/^ //; s/ $//; s/ /,/g' <<<"$PARTS_SEL")
  stop_words "${l^}" "The settings stay as Wazuh 5.0.4 installed them.${rest:+ To load the other parts meanwhile: sudo $ME import ${IN_FILE:-FILE} --only $rest}"; }
pl_settings() { # asked against the installed Wazuh 5.0.4 files: the questions come before anything is loaded
  if [ -s "$IMPORT_HOME/settings.digest" ] && [ "$(cat "$IMPORT_HOME/settings.digest")" = "$(part_digest settings)" ]; then
    echo "settings unchanged since an earlier import: nothing to plan"; return 0; fi
  if [ "$MATCH" = 1 ] && [ ! -s "$STATE/match.json" ]; then echo "the settings are compared once you chose which Wazuh 4.x settings go where"; return 3; fi
  local v4; v4=$(v4src "$(m5_name)")
  [ -n "$v4" ] || { echo "this manager keeps the settings Wazuh 5.0.4 installed on it"; return 0; }
  [ ! -e "$STATE/match.json" ] || [ "$MATCH" != 1 ] || echo "this manager gets the settings of the Wazuh 4.x manager $(pair_of "$(m5_name)") (its <cluster> section stays as Wazuh 5.0.4 installed it)"
  [ "$CLUSTER" != 1 ] || ! settings_same "$(m5_name)" || return 0
  collect_base
  echo "installed base: $(ls "$BUNDLE_DIR/settings/base-installed" | tr '\n' ' ')"
  settings_plan "$BUNDLE_DIR/settings/base-installed" "$BUNDLE_DIR/settings/plan" "$v4"
}
archives_dropped() { # archives_dropped <4.x settings dir>: one plain sentence when 4.x kept every event (logall, logall_json)
  # (E15-cluster: said only in the report): Wazuh 5.0.4 keeps raw events instead, off by default; the To do list says how
  grep -q -E '<logall(_json)?>[[:space:]]*yes[[:space:]]*</logall' "$1/ossec.conf" 2>/dev/null || return 0
  local old="the old archives are loaded with the archives part"
  python3 -I -c 'import json,sys; sys.exit(0 if (json.load(open(sys.argv[1]))["parts"].get("archives") or {}).get("carried") else 1)' "$BUNDLE_DIR/FORMAT.json" 2>/dev/null \
    || old="the old archives were written to files on Wazuh 4.x but not indexed, so they are not in the file"
  echo "; Wazuh 4.x kept a copy of every event (archives); Wazuh 5.0.4 keeps them as raw events instead, which are off by default and not switched on by the import, so new events are not kept for now (see To do later) ($old)"; }
report_applied() { # report_applied <converter report.md> <copy> [<4.x settings folder>]: the copy a person reads once the settings are applied
  # (E15-cluster: it began "Status: candidate_requires_lab_validation ... No runtime validation was run" over settings
  # Wazuh 5.0.4 had checked and was running)
  local dep; dep=$(python3 -I -c 'import json,sys; print((json.load(open(sys.argv[1])).get("source") or {}).get("deployment", ""))' "$BUNDLE_DIR/FORMAT.json" 2>/dev/null || true)
  python3 -I - "$1" "$2" "$dep" "${MIGRATION_DECISIONS:-}" "${3:-${BUNDLE_DIR:-}/v4/config}" <<'PY'
import json, os, re, sys
dep = sys.argv[3] if len(sys.argv) > 3 else ""
def api_port(p):
    try:
        m = re.search(r"(?m)^port:\s*[\"']?(\d+)", open(p, errors="replace").read())
    except OSError:
        return None
    return m.group(1) if m else None
# the Server API port: Wazuh 5.0.4 keeps the one its install wrote (55000 unless its api.yaml says another); a Wazuh 4.x
# port that differs is what the scripts and integrations that call the Server API must change
PORT4 = api_port(os.path.join(sys.argv[5], "api.yaml")) if len(sys.argv) > 5 and sys.argv[5] else None
PORT5 = api_port(os.path.join(os.path.dirname(sys.argv[1]), "api.yaml")) or "55000"
try:    # E18-aio-same A3: whose decision each row is (the person's, or the tool's when only one answer was possible)
    _D = json.load(open(sys.argv[4]))
    DEC = _D.get("settings") or {}
    # B11 (E23-cluster-deb 3e): a worker's settings are answered under "nodes": its report said "left out, as you
    # chose" for an answer the tool took (remote > queue_size, "decided_by": "tool")
    NODES = [(n.get("settings") or {}) for _, n in sorted((_D.get("nodes") or {}).items()) if isinstance(n, dict)]
except (OSError, ValueError, IndexError, AttributeError):
    DEC, NODES = {}, []
def decision_of(i):
    for sec in [DEC] + NODES:
        for k, e in (sec.items() if isinstance(sec, dict) else []):
            if isinstance(e, dict) and (i == k or i.startswith(k + "/") or i in (e.get("covers") or [])):
                return e
    return {}
cluster_src = dep in ("", "cluster")      # unknown: as a cluster (every row listed)
t = open(sys.argv[1], errors="replace").read()
t = re.sub(r"(?m)^Status: [a-z_]+\.\n\n[^\n]*\n", "Your settings were converted, checked by Wazuh 5.0.4 and applied: the manager runs with "
           "them. The table says what was done with each 4.x setting.\n", t, count=1)
# E15-cluster-deb: the converter's notes to its developers ("verify in the 5.0 lab") are not for the person
t = re.sub(r";? ?(verify in the 5\.0 lab|validate 5\.0 range/default in lab|validate API schema in lab|merge installer defaults in the lab)\.?", ".", t)
t = re.sub(r"\.\.(?!\d)", ".", re.sub(r"(?<![\d.])(?:Wazuh )?5\.0(?!\.?\d)", "Wazuh 5.0.4", t))     # E16: "range 1..600" stays as it is
# E16 (D6, R6): the table a person reads, in plain words: no converter classes, guide sections or tool names
t = t.replace("All input values are masked, including unknown values. Generated configs retain required secrets; protect them.",
              "Values that could be secret are not shown.").replace("# Migration report\n", "# Your settings on Wazuh 5.0.4\n", 1)
CLASS = {"carried_as_is": "carried as it was", "carried_with_change": "carried, adapted to Wazuh 5.0.4",
         "dropped_without_replacement": "not carried: Wazuh 5.0.4 has no such setting",
         "dropped_with_replacement": "not carried: Wazuh 5.0.4 does this another way",
         "kept_wazuh_rule": "kept the Wazuh 5.0.4 rule: an agent needs a password or a token to enroll",
         "raised_to_default": "set to the Wazuh 5.0.4 default: the Wazuh 4.x value is too short for Wazuh 5.0.4 agents, which keep alive about once a minute, and would show them disconnected"}
LISTENER = {"remote.syslog": "the syslog listener", "remote.second-listener": "the second agent listener"}
def where(i):
    f, _, path = i.partition(":")
    if path in ("/$root", "$root", "/$syntax"):
        return "%s (the whole file)" % f
    parts = [re.sub(r"\[\d+\]$", "", x) for x in path.strip("/").split("/") if x]
    parts = [x for x in parts if x not in ("ossec_config", "line")]
    lis = LISTENER.get(((decision_of(i).get("question") or {}).get("rule")) or "")
    if lis and parts:        # a <remote> Wazuh 5.0.4 cannot carry: its own row, apart from the listener that was carried
        parts[0] = "%s (%s)" % (parts[0], lis)
    return "%s: %s" % (f, " > ".join(parts)) if parts else f
REPL = (("notifications plugin", "the dashboard's notifications"), ("mail-forwarding-reporting", "mail forwarding and reporting"),
        ("5.0.4 Active Response", "5.0.4 active response"), ("agent's ossec.conf", "the agents' own configuration"),
        ("engine content management", "the rules part of this import"))
LAST = re.compile(r"Set in more than one <([\w-]+)> section: this is the last value")
def todo(a, c, i=""):
    """(what happened, what to do) in plain words, never contradicting each other; the converter's own notes stay in the
    run's files"""
    if re.search(r"/global(\[\d+\])?/logall(_json)?(\[\d+\])?$", i):
        # RC3: "Wazuh 5.0.4 has no such setting" was not true: it keeps raw events instead, off by default
        return ("not carried: Wazuh 5.0.4 keeps every event as raw events instead (wazuh-events-raw-v5), off by default; "
                "the import does not switch them on", "to keep every event, switch raw events on (see To do later in report.md)")
    if i == "api.yaml:/port" and PORT4 and PORT4 != PORT5:
        return ("not carried: Wazuh 5.0.4 keeps the value its install wrote",
                "scripts or integrations that called the Wazuh 4.x Server API on port %s now use port %s: change them" % (PORT4, PORT5))
    h, w = _todo(a, c, i)
    last = LAST.search(a)
    if last and h.startswith(("carried", "set to the")):
        h += " (the value of the last <%s> section, the one Wazuh 4.x used)" % last.group(1)
    if w.startswith("nothing: "):          # E18-aio-same A3: "has no such setting" beside "Wazuh 5.0.4 always does this"
        why = w[len("nothing: "):]
        return ("not needed: " if "always does this" in why else "not carried: ") + why, "nothing"
    return h, w
def _todo(a, c, i):
    d = re.search(r"Decision applied: (\w+)", a)
    q = decision_of(i).get("question") or {}
    if d and (q.get("rule") in LISTENER or q.get("rule") == "remote.local-ip-elsewhere") and q.get("todo"):
        first, _, rest = q["todo"].partition(". ")
        return "not carried: " + first, (rest[:1].lower() + rest[1:]) if rest else "nothing"
    if d and decision_of(i).get("decided_by") == "tool" and q.get("rule") == "xml.duplicate":
        return ("not carried: set more than once in one section, which Wazuh 5.0.4 does not accept, so Wazuh 5.0.4 keeps its own value",
                "if you need your value, set it again on Wazuh 5.0.4")
    if d and decision_of(i).get("decided_by") == "tool":
        # E18-aio-same A3: "left out, as you chose" for a question the person was never asked (one possible answer)
        return "not carried: Wazuh 5.0.4 has no such setting", "if you used it, set it up again on Wazuh 5.0.4"
    if d and decision_of(i).get("decided_by") == "tool-recommended":
        # B10 (J-A): the default run took the tool's recommended answer: never "as you chose"
        return ({"omit": "left out (the tool's recommended answer)", "keep": "kept (the tool's recommended answer)"}.get(
            d.group(1), "changed to the tool's recommended value"), "if you used it, set it again on Wazuh 5.0.4" if d.group(1) == "omit" else "nothing")
    if d:
        return {"omit": "left out, as you chose", "keep": "kept, as you chose"}.get(d.group(1), "changed, as you chose"), "nothing"
    happened = CLASS.get(c, c.replace("_", " "))
    if c == "kept_wazuh_rule":
        return happened, "nothing for the agents already registered; new agents enroll with a password or a token (see the To do list)"
    if c == "raised_to_default":
        r = re.search(r"Raised from (\S+) to (\S+?),", a)
        return happened + (" (%s instead of %s)" % (r.group(2), r.group(1)) if r else ""), "nothing"
    if c.startswith("carried"):
        r = re.search(r"Renamed to (\S+)", a)
        return happened, "nothing" + (" (its Wazuh 5.0.4 name: %s)" % r.group(1).rstrip(".;") if r else "")
    if re.search(r"install owns|install wrote|installed key|kept as installed|the Wazuh 5\.0\.\d+ default|5\.0\.\d+ install issued", a):
        return happened, "nothing: Wazuh 5.0.4 keeps the value its install wrote"
    if a.startswith("Stock 4.x default"):
        return happened, "nothing: it was the Wazuh 4.x default"
    if re.search(r"Recreate functionality|Replacement:", a):
        r = re.search(r"Replacement: (.+?)(?:;|\.\s|\.?$)", a)
        w = r.group(1).strip() if r else ""
        for k, v in REPL:
            if k in w:
                w = v
        w = re.sub(r"\.md\b", "", w).replace("-", " ")
        return happened, "if you used it, set it up again on Wazuh 5.0.4" + (" (%s)" % w if w else "")
    if re.search(r"\balways\b|is now the default", a):
        return happened, "nothing: Wazuh 5.0.4 always does this"
    return happened, "nothing, unless you relied on it"
def earlier_copy(l):
    """A value a later section of the same name sets again: Wazuh 4.x used the later one, whose row says it."""
    return bool(re.match(r"^\| .*? \| dropped_without_replacement \| .*? \| Set again in a later <[\w-]+> section", l))
out, stock = [], 0
rows, seen = [], {}
for l in t.splitlines():
    m = re.match(r"^\| (.*?) \| ([a-z_]+) \| (.*?) \| (.*) \|$", l)
    if m and (m.group(2) in CLASS or "_" in m.group(2)) and not re.match(r"^\| .*? \| dropped_without_replacement \| .*? \| Stock 4\.x default", l) and not earlier_copy(l):
        rows.append(where(m.group(1)))
# E17-aio-same S7: a setting both in internal_options.conf and in the person's local_internal_options.conf is said once,
# as the person's (two contradicting lines before); the internal "$topology" and, on an all-in-one, the switched-off
# cluster section are not 4.x settings a person set
local = {r.split(": ", 1)[1] for r in rows if r.startswith("local_internal_options.conf: ")}
cluster_rows = [r for r in rows if r.startswith("ossec.conf: cluster > ")]
def skip_row(w):
    if "$" in w and "(the whole file)" not in w:
        return True
    if w.startswith("internal_options.conf: ") and w.split(": ", 1)[1] in local:
        return True
    return not cluster_src and w.startswith("ossec.conf: cluster > ")
# E18-cluster-rpm R5: one setting with two outcomes (white_list: "always does this" for two entries, "does this another
# way" for a third) is one row, with the more careful words
CHOICE = {}
for l in t.splitlines():
    m = re.match(r"^\| (.*?) \| ([a-z_]+) \| (.*?) \| (.*) \|$", l)
    if not m or not (m.group(2) in CLASS or "_" in m.group(2)) or re.match(r"^\| .*? \| dropped_without_replacement \| .*? \| Stock 4\.x default", l) or earlier_copy(l):
        continue
    w0, ht = where(m.group(1)), todo(m.group(4), m.group(2), m.group(1))
    if w0 not in CHOICE or (CHOICE[w0][1] == "nothing" and ht[1] != "nothing"):
        CHOICE[w0] = ht
cluster_said = False
for l in t.splitlines():
    if l.startswith("| Option id | Classification"):
        out += ["| 4.x setting | What happened | What to do |"]
        continue
    if earlier_copy(l):
        continue        # said on the row of the value carried
    if re.match(r"^\| .*? \| dropped_without_replacement \| .*? \| Stock 4\.x default", l):
        stock += 1      # a 4.x default Wazuh 5.0.4 does not use: counted once below, not listed one by one
        continue
    if l == "|---|---|---|---|":
        out.append("|---|---|---|")
        continue
    m = re.match(r"^\| (.*?) \| ([a-z_]+) \| (.*?) \| (.*) \|$", l)
    if m and (m.group(2) in CLASS or "_" in m.group(2)):
        w = where(m.group(1))
        if skip_row(w):
            if w.startswith("ossec.conf: cluster > ") and not cluster_said:
                cluster_said = True
                out.append("| ossec.conf: cluster (%d settings) | not used: Wazuh 4.x was not a cluster | nothing |" % len(cluster_rows))
            continue
        h, td = CHOICE.get(w) or todo(m.group(4), m.group(2), m.group(1))
        # E17 (S7, P6): a setting listed several times with the same words ("white_list" x3): once. E18-aio-same A3: the
        # settings of one section with the same words are one row (email_alerts, integration, active-response, syslog)
        f_, _, path_ = w.partition(": ")
        sec, _, sub = path_.partition(" > ")
        key = (f_, sec, h, td) if path_ else (w, "", h, td)
        if key in seen:
            seen[key].append(sub)
            continue
        seen[key] = [sub]
        out.append(key)
        continue
    if l.strip() == "## Stock 4.x reference":
        continue
    m = re.match(r"^stock reference: \S+?(?:, made for this release \(([^)]*)\))?.*$", l)
    if m:                    # E17-aio-same S7: "stock reference: stock-4.14.11-ubuntu24" was the last line
        out.append("Only the settings that differ from a fresh Wazuh %s are listed." % (m.group(1) or "4.x"))
        continue
    out.append(l)
for k, l in enumerate(out):
    if not isinstance(l, tuple):
        continue
    f_, sec, h, td = l
    subs = seen[l]
    names = []
    for x in subs:
        if x not in names:
            names.append(x)
    if not sec:
        name = f_
    elif names == [""]:
        name = "%s: %s" % (f_, sec)
    else:       # the parts every name shares are said once: "indexer > ssl > certificate, key"
        parts = [x.split(" > ") for x in names]
        pre = []
        while all(len(p_) > len(pre) + 1 for p_ in parts) and len({tuple(p_[:len(pre) + 1]) for p_ in parts}) == 1:
            pre = parts[0][:len(pre) + 1]
        rest = [" > ".join(p_[len(pre):]) or "(the section)" for p_ in parts]
        name = "%s: %s > %s" % (f_, " > ".join([sec] + pre), ("; " if any(" > " in x for x in rest) else ", ").join(rest))
    if len(names) == 1 and len(subs) > 1:
        name += " (%d entries)" % len(subs)
    out[k] = "| %s | %s | %s |" % (name, h, td)
if stock:
    i = next((n for n, l in enumerate(out) if l.startswith("| 4.x setting |")), len(out))
    out.insert(i, "%d other setting(s) had their Wazuh 4.x default value, which Wazuh 5.0.4 does not need: nothing to do (not listed).\n" % stock)
open(sys.argv[2], "w").write("\n".join(out) + "\n")
PY
}
im_settings() { # convert against the installed base, validate, save the installed files, stage, check; a failed check puts them back
  unchanged settings && return 0
  local S="$BUNDLE_DIR/settings" c="$BUNDLE_DIR/settings/candidate"
  collect_base
  local v4; v4=$(v4src "$(m5_name)")
  local o; o=$(python3 "$HERE/settings_stage.py" convert --v4 "$v4" --stock "$v4/stock" --base "$S/base-installed" \
    --decisions "$MIGRATION_DECISIONS" --out "$c" 2>&1) || { printf '%s\n' "$o"; settings_dead_end "$o"; return 1; }
  printf '%s\n' "$o"
  enrollment_kept "$c" "$(m5_name)"
  python3 "$HERE/settings_stage.py" apply --candidate "$c" --saved "$S/saved" --targets "$(cat "$S/targets.json")" \
    --validate-cmd "$V5/bin/wazuh-manager-conf -f $c/wazuh-manager.conf validate" --check-cmd "$V5/bin/wazuh-manager-control check" || return 1
  ts > "$STATE/T_settings_staged"
  im_restart || return 1
  part_digest settings > "$IMPORT_HOME/settings.digest"
  local rep=""
  [ ! -s "$c/report.md" ] || { mkdir -p "$IMPORT_HOME/reports"; report_applied "$c/report.md" "$IMPORT_HOME/reports/settings-report.md" "$v4"; rep="$IMPORT_HOME/reports/settings-report.md"; echo "settings report: $rep"; }
  local left=""; [ "$MATCH" != 1 ] || left=$(python3 -I -c 'import json,sys; print("; ".join(l.replace("decided by the tool: ", "") for l in json.load(open(sys.argv[1])).get("said", []) if "not loaded" in l))' "$STATE/match.json")
  loaded settings "the manager configuration, converted${rep:+ (what Wazuh 5.0.4 has no place for is in $rep)}$(archives_dropped "$BUNDLE_DIR/v4/config")${left:+. ${left^}}"
}
im_restart() { # the restart of the converted settings; the saved installed files go back when the manager does not come up
  systemctl restart wazuh-manager
  if ! manager5_up; then
    if [ -e "$STATE/T_settings_staged" ] && [ -s "$BUNDLE_DIR/settings/saved/saved.json" ]; then
      echo "the manager did not come up on the converted settings: putting the installed files back"
      python3 "$HERE/settings_stage.py" restore --saved "$BUNDLE_DIR/settings/saved" --targets "$(cat "$BUNDLE_DIR/settings/targets.json")"
      rm -f "$STATE/T_settings_staged"; systemctl restart wazuh-manager
      if manager5_up; then echo "the installed files are back and the Server API answers again"
      else echo "the installed files are back, but the Server API does not answer on them either"; fi
      return 1
    fi
    echo "the Server API did not come back"; return 1
  fi
}

# --- ruleset
rmig_limits() { local t; for t in $RMIG_ENGINE_LIMITS; do printf -- '--engine-limit %s ' "$t"; done; }
vis1() { # vis1 TEXT...: a value carried from the export file or reported by an agent, as one visible line (oneline.py)
  python3 -I "$HERE/oneline.py" "$@"; }
rmig() { # the command line goes first in the step's log and in rmig-commands.log (no secret on it: the password is in the environment)
  echo "# rmig $*"; printf '[%s] rmig %s\n' "$(ts)" "$*" >> "$LOGS/rmig-commands.log" 2>/dev/null || true
  ( cd "$RMIG_DIR" && WAZUH_INDEXER_URL=https://$(idxhost):9200 WAZUH_INDEXER_USER=admin WAZUH_INDEXER_PASSWORD="$(idx5pw 2>/dev/null || true)" python3 -m rmig "$@" ); }
dialect_for_stage() { # the build manifest's table; the case is its fallback
  local d; d=$(python3 -I -c 'import json,re,sys; t=json.load(open(sys.argv[1])).get("ruleset_engine_helpers",{}); s=sys.argv[2]
k=next((k for k in t if k!="default" and re.fullmatch(re.escape(k)+r"\d*", s)), None); print(t.get(k, t.get("default","")))' "$HERE/manifest/builds.json" "$1" 2>/dev/null || true)
  [ -n "$d" ] && { echo "$d"; return; }
  case "$1" in alpha*|beta*|rc1|rc2) echo 5.0-rc1;; *) echo 5.0;; esac; }
rmig_dialect_installed() { [ -n "$RMIG_ENGINE_HELPERS" ] && { echo "$RMIG_ENGINE_HELPERS"; return; }
  dialect_for_stage "$($V5/bin/wazuh-manager-control info 2>/dev/null | sed -n 's/^WAZUH_REVISION="\(.*\)"/\1/p')"; }
RWORK() { echo "$IMPORT_HOME/work/ruleset-migration"; }    # what rmig applied and activated (kept: rollback, activate later)
RBUILD() { echo "$IMPORT_HOME/work/ruleset-build"; }       # this import's build (its report stays readable after the import)
ruleset_source() { # ruleset_source <ruleset-src> <workdir>: the folder the ruleset tool reads (--source), always a copy
  # of the file's etc whose ossec.conf is masked: the ruleset tool writes what it reads of ossec.conf into its work files
  # (work/inventory.json), and a <command> that is only a script path stayed there as it was, which the check at the
  # end of the import finds as a copy of a secret. The masked copy holds no 4.x secret (the cluster key, the
  # integrations' hook_url, every <command>), and the rules and levels stay. The ruleset tool takes the level a rule
  # must reach to give a finding from <alerts><log_alert_level> of that ossec.conf, as Wazuh 4.x did. A cluster's workers
  # can have another level in their own ossec.conf (the settings part carries it): the rules are one set for the whole
  # cluster, so they take the lowest (a rule that alerted on any manager keeps its findings), which the copy's ossec.conf
  # ends with. The levels go to alert-levels.json beside the workdir (the reports read them).
  local s=$1 w=$2 low c
  c="$(dirname "$w")/ruleset-source"; rm -rf "$c"
  low=$(python3 "$HELPER" alert-levels "$s/etc/ossec.conf" "$BUNDLE_DIR/nodes" "$(dirname "$w")/alert-levels.json") || low=""
  cp -a "$s/etc" "$c" && python3 "$HELPER" conf-mask "$c/ossec.conf" || return 1
  [ -z "$low" ] || python3 "$HELPER" alert-level-set "$c/ossec.conf" "$low" || return 1
  echo "$c"; }
ruleset_build() { # ruleset_build <workdir> <engine helper dialect>: rmig migrate, the person's answers, plan, build.
  # Exit codes as rmig: 0 done, 1 done with questions open or with items it failed on (RM-X-INTERNAL, work/errors.txt;
  # since 1.3.1), 2 stopped. The step stays open (exit 3) while a question is.
  local w="$1" s="$BUNDLE_DIR/ruleset-src" rc=0 dl="$2" answered=0 fd src
  fd="--findings ${RMIG_FINDINGS:-all} $(rmig_limits)"
  rm -rf "$w"; mkdir -p "$(dirname "$w")"
  src=$(ruleset_source "$s" "$w") || { echo "the ruleset tool's source could not be prepared in $(dirname "$w")"; return 1; }
  echo "engine helper names: $dl; findings criterion: ${RMIG_FINDINGS:-all}"
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d["used"] < d["master"] else 1)' "$(dirname "$w")/alert-levels.json" 2>/dev/null \
    && echo "the Wazuh 4.x managers alerted from different levels: your rules take the lowest, $(sed -n 's/.*"used": *\([0-9]*\).*/\1/p' "$(dirname "$w")/alert-levels.json" | head -n1) (ossec.conf of $src)"
  rmig migrate --source "$src" --stock-dir "$s/ruleset" --workdir "$w" --engine-helpers "$dl" $fd > "$LOGS/rmig-1-migrate.log" 2>&1 || rc=$?
  tail -n 4 "$LOGS/rmig-1-migrate.log"; echo "rmig migrate exit $rc (0 done, 1 questions open in decisions.json or rules the tool failed on (see $w/work/errors.txt when it is there), 2 stopped: nothing written)"
  [ "$rc" -le 1 ] || return 1
  [ ! -f "$(dirname "$w")/alert-levels.json" ] || mv -f "$(dirname "$w")/alert-levels.json" "$w/alert-levels.json"
  if [ -n "$RMIG_DECISIONS" ] && [ -f "$RMIG_DECISIONS" ]; then cp -f "$RMIG_DECISIONS" "$w/decisions.json"; answered=1
  elif python3 "$HELPER" decisions-section get "$MIGRATION_DECISIONS" ruleset "$w/decisions.answered.json" && \
       python3 "$HELPER" ruleset-answers-differ "$w/decisions.answered.json" "$w/decisions.json"; then
    mv -f "$w/decisions.answered.json" "$w/decisions.json"; answered=1
  else rm -f "$w/decisions.answered.json"; fi
  if [ "$rc" = 1 ] && [ "$answered" = 0 ]; then
    python3 "$HELPER" decisions-section put "$MIGRATION_DECISIONS" ruleset "$w/decisions.json"
    python3 "$HELPER" ruleset-hints "$MIGRATION_DECISIONS" "$BUNDLE_DIR/ruleset-src" "$RMIG_DIR" || true
    python3 "$HELPER" ruleset-review show "$w" "$MIGRATION_DECISIONS"; python3 "$HELPER" ruleset-review ask "$MIGRATION_DECISIONS" "$w" > /dev/null || true
    if [ -s "$w/work/errors.txt" ]; then   # exit 1 for the rules the tool failed on (RM-X-INTERNAL), not for a question
      echo "the ruleset tool failed on some rules: they are left to set up by hand (see $w/work/errors.txt); the questions open are in $MIGRATION_DECISIONS, section \"ruleset\""
    else echo "ruleset questions are open: answer them in $MIGRATION_DECISIONS, section \"ruleset\""; fi
    return 3
  fi
  if [ "$answered" = 1 ]; then
    rc=0
    rmig plan --workdir "$w" $fd > "$LOGS/rmig-2-plan.log" 2>&1 || rc=$?; tail -n 2 "$LOGS/rmig-2-plan.log"; [ "$rc" -le 1 ] || return 1
    [ "$rc" = 0 ] || ! ruleset_pending "$w" || { ruleset_still_open "$w"; return 3; }
    rc=0
    rmig build --workdir "$w" --source "$src" --stock-dir "$s/ruleset" --engine-helpers "$dl" $fd > "$LOGS/rmig-3-build.log" 2>&1 || rc=$?; tail -n 2 "$LOGS/rmig-3-build.log"
    echo "rmig build exit $rc"; [ "$rc" -le 1 ] || return 1
    [ "$rc" = 0 ] || ! ruleset_pending "$w" || { ruleset_still_open "$w"; return 3; }
  fi
  echo "$dl" > "$w/ENGINE_HELPERS"
  python3 "$HERE/next_flow.py" left-out "$MIGRATION_DECISIONS" || true
  python3 "$HELPER" ruleset-review show "$w" "$MIGRATION_DECISIONS"
  python3 "$HELPER" ruleset-review ask "$MIGRATION_DECISIONS" "$w" "$( [ -n "$RMIG_DECISIONS" ] && [ -f "$RMIG_DECISIONS" ] && echo "$RMIG_DECISIONS")" || return 3
  ls "$w" | tr '\n' ' '; echo
}
ruleset_pending() { local w=$1
  [ -z "$RMIG_DECISIONS" ] || [ ! -f "$RMIG_DECISIONS" ] || return 0
  python3 "$HELPER" ruleset-merge flow "$MIGRATION_DECISIONS" "$w/decisions.json"
  python3 "$HELPER" ruleset-hints "$MIGRATION_DECISIONS" "$BUNDLE_DIR/ruleset-src" "$RMIG_DIR" || true
  python3 "$HERE/next_flow.py" ruleset-pending "$MIGRATION_DECISIONS"; }
ruleset_still_open() { local w=$1 own=""; [ -n "$RMIG_DECISIONS" ] && [ -f "$RMIG_DECISIONS" ] && own=$RMIG_DECISIONS
  if [ -n "$own" ]; then python3 "$HELPER" ruleset-merge own "$own" "$w/decisions.json"
  else python3 "$HELPER" ruleset-merge flow "$MIGRATION_DECISIONS" "$w/decisions.json"
       python3 "$HELPER" ruleset-hints "$MIGRATION_DECISIONS" "$BUNDLE_DIR/ruleset-src" "$RMIG_DIR" || true; fi
  echo "ruleset questions are open: your answers opened new ones (some are asked only once others are answered)"
  python3 "$HELPER" ruleset-open "$w" || true; }
pl_ruleset() { # built against the installed Wazuh 5.0.4 engine: its questions come before anything is loaded
  if [ -s "$IMPORT_HOME/ruleset.digest" ] && [ "$(cat "$IMPORT_HOME/ruleset.digest")" = "$(part_digest ruleset)" ]; then
    echo "your rules are unchanged since an earlier import: nothing to build"; same_note; return 0; fi
  # V1-matrix: the package's own examples (rule 100001, local_decoder_example) are not your rules: left out before rmig
  python3 "$HELPER" strip-stock-examples "$BUNDLE_DIR/ruleset-src/etc" "$HERE/converter/refs/stock-local"
  local rc_; rc_=$(python3 "$HELPER" rmig-check "$RMIG_DIR" 2>&1) || { echo "$rc_"; return 1; }
  echo "$rc_"
  ruleset_build "$(RBUILD)" "$(rmig_dialect_installed)"
}
aside_words() { # "; N of your M rules not migrated: X left out, Y to set up by hand, Z refused by Wazuh 5.0.4 (see To do
  # later)" for the ruleset line: the rules left out (each builds on Wazuh 4.x content Wazuh 5.0.4 does not have), the
  # manual recipes and the rules Wazuh 5.0.4 refused (RC 3: the line counted only the refused ones)
  local t; t=$(not_migrated_words) || t=""; [ -z "$t" ] || printf '; %s' "$t"; }
not_migrated_words() { python3 "$HELPER" not-migrated-words "$(RWORK)" "${MIGRATION_DECISIONS:-}" "$IMPORT_HOME" 2>/dev/null; }
plain_verify() { python3 -I -c 'import sys; sys.path.insert(0, sys.argv[2]); import ask_terminal; print(ask_terminal.plain_verify(sys.argv[1]))' "$1" "$HERE"; }
ruleset_clean() { local s; s=$(cat "$STATE/ruleset.verify_summary" 2>/dev/null || true)
  [ "$(cat "$STATE/ruleset.verify_rc" 2>/dev/null || echo 9)" = 0 ] || return 1
  grep -q -E 'NOT_REPRODUCED 0, .*NOT_SILENCED 0, NO_SAMPLE 0' <<<"$s"; }
ruleset_samples() { # ruleset_samples <workdir>: rmig verify's samples (and RMIG_SAMPLES). rmig verify reads every alert it
  # is given into memory, and a week of busy alerts ran an 8 GB all-in-one out of memory: the 4.x alerts the file carries
  # are read one line at a time and only the alerts the verification picks (20 per rule, each alert once) go to one
  # file, kept inside the file's content (v4/alerts, deleted at the end with it): it can hold a command line
  local f a="" s="$BUNDLE_DIR/v4/alerts/.verify-samples.json"
  for f in "$BUNDLE_DIR"/v4/alerts/*; do if [ -f "$f" ]; then a+="$f "; fi; done
  if [ -n "$a" ]; then
    if python3 "$HELPER" ruleset-samples "$s" "$1" $a >> "$LOGS/ruleset-samples.log" 2>&1; then a="$s"
    else echo "the alert samples could not be reduced (see $LOGS/ruleset-samples.log): every file goes to the verification" >&2; fi
  fi
  echo "${a:+--alerts $a}${RMIG_SAMPLES:+ --samples $RMIG_SAMPLES}"; }
im_ruleset() { # load the rules (not active yet), verify with the 4.x alerts
  unchanged ruleset && { echo skip > "$STATE/ruleset.skip"; return 0; }
  local w ca=${IDX5_CA:-$IDXETC/certs/root-ca.pem} rc=0
  w=$(RWORK)
  # E15 (blocker): an earlier import's rules are updated in place. Its record of which Wazuh 5.0.4 copy is which rule is kept,
  # so the rules it switched on stay on and this import's activation updates them. A rollback here took them out of
  # test only; the new copies got new ids and Wazuh 5.0.4 refused to switch them on, every time ("it would leave detector
  # [...] without enabled rules": the earlier rules were still on, with their detector).
  rm -rf "$w.new"; mkdir -p "$(dirname "$w")"; cp -a "$(RBUILD)" "$w.new"
  if [ -s "$w/work/state.json" ]; then mkdir -p "$w.new/work"; cp -p "$w/work/state.json" "$w.new/work/"
    [ ! -f "$w/work/mapping-applied.csv" ] || cp -p "$w/work/mapping-applied.csv" "$w.new/work/"
    echo "your rules of an earlier import: kept and updated in place"; fi
  rm -rf "$w"; mv "$w.new" "$w"
  rm -f "$IMPORT_HOME/ruleset-no-detector.json"   # the rules no detector ran: said again after this load's activation
  # RC3: one rule Wazuh 5.0.4 refuses made the ruleset tool set its whole integration aside (142 of 152 rules out). A rule
  # over Wazuh 5.0.4's limits is left out alone before the apply; one it refuses at the apply is left out alone and the
  # apply runs again; the rest of the integration is loaded and checked as usual
  python3 "$HELPER" ruleset-limits "$w"
  rmig apply --workdir "$w" --ca $ca --dry-run $(rmig_limits) > "$LOGS/rmig-4-apply-dry-run.log" 2>&1 || true
  ruleset_apply "$w" "$ca" "$LOGS/rmig-5-apply.log" || return 1
  local k=1 orc
  while [ "$k" -le 5 ]; do
    orc=0; python3 "$HELPER" ruleset-refused-rule "$w" || orc=$?
    [ "$orc" = 10 ] || break
    ruleset_apply "$w" "$ca" "$LOGS/rmig-5-apply-again-$k.log" || return 1
    k=$((k + 1))
  done
  python3 "$HELPER" ruleset-refused-copy "$w" "$IMPORT_HOME/ruleset-refused-rules.json"   # the rules left out alone: said
  python3 "$HELPER" ruleset-set-aside "$w" "$IMPORT_HOME/ruleset-set-aside.json"   # rules Wazuh 5.0.4 refused: said, never "loaded"
  rc=0; rmig verify --workdir "$w" --ca $ca $(ruleset_samples "$w") > "$LOGS/rmig-6-verify.log" 2>&1 || rc=$?
  verify_masked "$w"
  tail -n 4 "$LOGS/rmig-6-verify.log"; echo "rmig verify exit $rc (0 = every rule reproduced, 1 = at least one was not)"
  echo "$rc" > "$STATE/ruleset.verify_rc"
  grep -E '^verify: REPRODUCED' "$LOGS/rmig-6-verify.log" | tail -n1 > "$STATE/ruleset.verify_summary" || true
  # the rules whose old events also gave a finding of another of the person's rules (a parent or a sibling the ruleset tool
  # could not leave out): counted apart, never "the same alerts as on 4.x"
  python3 -I - "$w/verification.json" "$STATE/ruleset.verify_summary" <<'PY' 2>/dev/null || true
import json, sys
try:
    rules = json.load(open(sys.argv[1])).get("rules") or []
except (OSError, ValueError, AttributeError):
    sys.exit(0)
n = sum(1 for e in rules if isinstance(e, dict) and e.get("result") == "REPRODUCED" and e.get("shadowing"))
s = open(sys.argv[2]).read().strip()
if s and n:
    open(sys.argv[2], "w").write("%s, WITH_OTHERS %d\n" % (s, n))
PY
  [ "$rc" -le 1 ] || return 1
}
ruleset_apply() { # ruleset_apply <workdir> <ca> <log>: rmig apply; 0 done (an integration set aside included), 1 stopped
  local rc=0 orc=0
  rmig apply --workdir "$1" --ca $2 $(rmig_limits) > "$3" 2>&1 || rc=$?; tail -n 3 "$3"; echo "rmig apply exit $rc"
  [ "$rc" != 0 ] || return 0
  python3 "$HELPER" rmig-outcome apply "$3" "$rc" || orc=$?
  [ "$rc" = 1 ] && [ "$orc" = 0 ]; }
verify_masked() { # verify_masked <workdir>: the ruleset tool's verification copies each 4.x sample alert's location, and the
  # location of a command's output is the command line, which can hold a password: masked in the work folder's reports
  # (verification.json and the others beside it; the check at the end of the import looks for every 4.x <command>)
  local f; for f in "$1"/*.json "$1"/*.md; do [ ! -f "$f" ] || python3 "$HELPER" mask-commands "$BUNDLE_DIR" "$f" || true; done; }
rules_switched() { # B12 (E24-events): when this run switched the person's rules on (the sync wait reads it); not when Wazuh 5.0.4
  # already had them as they are (nothing for the manager to synchronize)
  grep -q 'already match' "$LOGS/rmig-7-activate.log" 2>/dev/null || echo "$1" > "$STATE/ruleset.switched"; }
rules_held() { # rules_held <workdir>: the rules switched on that no detector runs (they give no findings): listed in
  # import/ruleset-no-detector.json, which the screen line, the reports and To do later read; the ruleset tool ends "ok" then
  python3 "$HELPER" ruleset-held "$1" "$IMPORT_HOME/ruleset-no-detector.json" || rm -f "$IMPORT_HOME/ruleset-no-detector.json"; }
held_words() { # held_words [short]: "active", or what the rules no detector runs make of it (mig_helper held-words);
  # short: nothing, or what follows "activated" or "switched on"
  local t; t=$(python3 "$HELPER" held-words "$IMPORT_HOME/ruleset-no-detector.json" ${1:-} 2>/dev/null) || t=""
  if [ -n "${1:-}" ]; then printf '%s' "$t"; else printf '%s' "${t:-active}"; fi; }
rmig_activate() { # rmig_activate <workdir> <ca> [--force]: 0 activated; 3 rmig waits for an answer; 1 another stop
  local w=$1 ca=$2 rc=0 orc=0 t0; shift 2; t0=$(date +%s)
  rmig activate --workdir "$w" --ca $ca --yes $(rmig_limits) "$@" > "$LOGS/rmig-7-activate.log" 2>&1 || rc=$?
  tail -n 4 "$LOGS/rmig-7-activate.log"
  if [ "$rc" = 1 ] && grep -q 'without enabled rules' "$LOGS/rmig-7-activate.log"; then
    # E15: rules a tool before this fix left on with their detector, under other ids than this import's copies (Wazuh 5.0.4
    # refuses to switch the new ones on while the old detector would be left with no rule): one clean reload. The
    # tool's detectors and rules are taken out (rollback --yes), then this file's rules are loaded, checked and
    # switched on again; for that minute no rule of yours is on.
    echo "your rules of an earlier import are still on under other ids: they are replaced by this file's"
    rc=0; rmig rollback --workdir "$w" --ca $ca --yes > "$LOGS/rmig-7b-rollback-replace.log" 2>&1 || rc=$?
    tail -n 3 "$LOGS/rmig-7b-rollback-replace.log"; [ "$rc" = 0 ] || return 1
    rmig apply --workdir "$w" --ca $ca $(rmig_limits) > "$LOGS/rmig-7c-apply-replace.log" 2>&1 || rc=$?; tail -n 2 "$LOGS/rmig-7c-apply-replace.log"
    if [ "$rc" != 0 ]; then python3 "$HELPER" rmig-outcome apply "$LOGS/rmig-7c-apply-replace.log" "$rc" || return 1; fi
    rc=0; rmig verify --workdir "$w" --ca $ca $(ruleset_samples "$w") > "$LOGS/rmig-7d-verify-replace.log" 2>&1 || rc=$?; verify_masked "$w"; tail -n 2 "$LOGS/rmig-7d-verify-replace.log"
    [ "$rc" -le 1 ] || return 1
    rc=0; rmig activate --workdir "$w" --ca $ca --yes $(rmig_limits) "$@" > "$LOGS/rmig-7-activate.log" 2>&1 || rc=$?
    tail -n 4 "$LOGS/rmig-7-activate.log"
  fi
  [ "$rc" = 0 ] && { rules_switched "$t0"; rules_held "$w"; return 0; }
  # since the ruleset tool 1.3.0, activate exits 1 when it names rules no detector runs: the rules are switched on, and
  # those are said not running (rules_held reads its list); any other exit 1 is a failure
  local x1=4; [ "$rc" != 1 ] || { x1=0; python3 "$HELPER" activate-exit1 "$w" "$LOGS/rmig-7-activate.log" || x1=$?; }
  [ "$x1" = 0 ] && { rules_switched "$t0"; rules_held "$w"; return 0; }
  python3 "$HELPER" rmig-outcome activate "$LOGS/rmig-7-activate.log" || orc=$?
  [ "$rc" = 1 ] && [ "$orc" = 0 ] && [ "$x1" = 4 ] && { rules_switched "$t0"; rules_held "$w"; ruleset_reports "$w" on; echo "WARNING: your rules are on, but some of them still need a step by hand: see $IMPORT_HOME/reports/ruleset-report.md"; return 0; }
  if [ "$orc" != 3 ]; then local rest; rest=$(parts_after ruleset)
    stop_words "Wazuh 5.0.4 refused to switch on your rules: they are loaded, not on (rules an earlier import switched on stay as they were)." \
      "Running the same command again meets the same refusal; its log says why. $([ -n "$rest" ] && echo "To load the rest of the file without them: $ME import $(printf %q "$IN_FILE") --only $rest")"; fi
  [ "$orc" = 0 ] && return 1; return "$orc"
}
im_ruleset_activate() { # verified cleanly: the tool activates; otherwise the person decides (the tool proposes)
  if [ -e "$STATE/ruleset.skip" ]; then
    # RC3: rules an earlier import left off stay off, and are said to be off, until they are switched on (with
    # --rules-on, or by answering "activate" in the decisions file and running the import again)
    if rules_off_now_on; then rules_on_now || return $?; return 0; fi
    echo "your rules are unchanged since an earlier import$([ ! -e "$IMPORT_HOME/ruleset.off" ] || echo "; they are still not switched on: sudo $ME import --rules-on")"; return 0; fi
  local w ca=${IDX5_CA:-$IDXETC/certs/root-ca.pem} ans sum
  w=$(RWORK); sum=$(cat "$STATE/ruleset.verify_summary" 2>/dev/null || echo "no summary")
  # V1-matrix: with no rule migrated, "converted ... and active" and "reproduced every checked alert" said what did not happen
  local nmig; nmig=$(python3 -I -c 'import json,sys; sys.path.insert(0, sys.argv[2]); import mig_helper as M; print(M.review_summary(sys.argv[1]).get("migrate", "?"))' "$w" "$HERE" 2>/dev/null || echo "?")
  if [ "$nmig" = 0 ]; then
    rmig_activate "$w" "$ca" --force > /dev/null 2>&1 || true   # the tool's base content only, kept consistent
    rm -f "$STATE/ruleset.switched" "$IMPORT_HOME/ruleset.off"   # no rule of the person's to wait for
    part_digest ruleset > "$IMPORT_HOME/ruleset.digest"
    # RC 3: rules left out or to set up by hand are not "needed migrating": said with their count
    local nm; nm=$(not_migrated_words) || nm=""
    if [ -n "$nm" ]; then
      echo "your rules: $nm; nothing to switch on"
      loaded ruleset "$nm; nothing to switch on"
    else
      echo "no rule of yours needed migrating: nothing to switch on"
      loaded ruleset "no rule of yours needed migrating (Wazuh 5.0.4 covers them, or they are examples the package ships): nothing to switch on"
    fi
    return 0; fi
  if ruleset_clean; then
    echo "decided by the tool: your rules reproduced every checked alert, so they are activated"
    rmig_activate "$w" "$ca" || return $?
  else
    ans=$(python3 "$HERE/next_flow.py" answer "$MIGRATION_DECISIONS" ruleset-activate activate 2>/dev/null || true)
    if [ -z "$ans" ]; then
      local rec=activate; grep -q -E 'NOT_REPRODUCED [1-9]' <<<"$sum" && rec=test
      # E18 (A2, D2): its "Details:" is the plain report, not the ruleset tool's own (E20-aio-same: "switched on if you
      # say yes" until the answer)
      ruleset_reports "$w" pending
      # its "question" is what a run without a terminal prints after QUESTION: (the terminal asks in its own words)
      python3 "$HERE/next_flow.py" ask "$MIGRATION_DECISIONS" ruleset-activate activate "$(python3 -I -c 'import json,sys; print(json.dumps({"action": None, "choices": ["activate", "test"], "recommended": sys.argv[1], "summary": sys.argv[2], "report": sys.argv[3],
"question": "your rules: activate them now? They are loaded in Wazuh 5.0.4 but not active, and were checked against your old alerts: %s. Read %s first. \"activate\" switches them on; \"test\" keeps them loaded but not active%s" % ("some did not give the same alerts (the report names each one and why)" if sys.argv[1] == "test" else "some had no old alert to check with", sys.argv[3], " (recommended)" if sys.argv[1] == "test" else "")}))' "$rec" "$sum" "$IMPORT_HOME/reports/ruleset-report.md")" > /dev/null
      echo "a question is open: whether to activate your rules"; return 3
    fi
    # E16-aio-same A6: an answer given in an earlier run is said as such (this run asked nothing)
    local when; when=$(python3 -I -c 'import json,sys,calendar,time
d=json.load(open(sys.argv[1])); e=[x for x in (d.get("ruleset-activate") or []) if isinstance(x, dict) and x.get("id") == "activate"]
a=(e[-1].get("asked") if e else "") or ""
print("earlier" if a and calendar.timegm(time.strptime(a, "%Y-%m-%dT%H:%M:%SZ")) < int(sys.argv[2]) - 5 else "now")' "$MIGRATION_DECISIONS" "${RUN_T0:-0}" 2>/dev/null || echo now)
    # B10 (J-A): the default run took the tool's recommended answer: said as such, never "as you chose"
    local chose="as you chose"
    [ "$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); e=[x for x in (d.get("ruleset-activate") or []) if isinstance(x, dict) and x.get("id") == "activate"]; print(e[-1].get("decided_by", "") if e else "")' "$MIGRATION_DECISIONS" 2>/dev/null)" != tool-recommended ] || chose="as the tool recommends"
    case "$ans" in
      activate) rmig_activate "$w" "$ca" --force || return $?
        if [ "$when" = earlier ]; then echo "your rules: activated, $chose on an earlier import$(held_words short)"; else echo "your rules: activated, $chose$(held_words short)"; fi;;
      *) rm -rf "$IMPORT_HOME/ruleset-tool"   # an earlier tool kept a copy to switch them on by hand: --rules-on does it
        : > "$IMPORT_HOME/ruleset.off"   # kept until they are switched on: every later import says they are off
        echo "your rules: loaded but not active, $chose (to switch them on later: sudo $ME import --rules-on)"; ruleset_reports "$w" off; loaded ruleset "loaded but not active ($chose); checked against your old alerts: $(plain_verify "$sum")$(aside_words)"; part_digest ruleset > "$IMPORT_HOME/ruleset.digest"; return 0;;
    esac
  fi
  part_digest ruleset > "$IMPORT_HOME/ruleset.digest"; rm -f "$IMPORT_HOME/ruleset.off"
  loaded ruleset "converted, checked against your old alerts ($(plain_verify "$sum")) and $(held_words)$(aside_words)"
  ruleset_reports "$w" on
}
rules_off_now_on() { # 0 when an earlier import left the rules off and the answer to "switch them on?" is now "activate"
  [ -e "$IMPORT_HOME/ruleset.off" ] && [ "$(python3 "$HERE/next_flow.py" answer "$MIGRATION_DECISIONS" ruleset-activate activate 2>/dev/null || true)" = activate ]; }
rules_on_now() { # the rules an earlier import loaded and left off, switched on now (import --rules-on, or the answer changed
  # to "activate"): the same activation the import runs, with no file, no question and no credential to type
  local w ca=${IDX5_CA:-$IDXETC/certs/root-ca.pem}
  w=$(RWORK)
  [ -s "$w/work/state.json" ] || { echo "no rules of yours are loaded on this machine"; return 1; }
  rmig_activate "$w" "$ca" --force || return $?
  python3 -I - "$MIGRATION_DECISIONS" "$HERE" <<'PY' || true
import sys, time
sys.path.insert(0, sys.argv[2])
import next_flow as N
d = N.load(sys.argv[1])
e = [x for x in N.flow_entries(d, "ruleset-activate") if isinstance(x, dict) and x.get("id") == "activate"]
if e:
    e[-1].update(action="activate", decided_by="person", answered=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    N.save(sys.argv[1], d)
PY
  python3 -I - "$IMPORT_HOME/imported.json" "$(held_words)" "$(held_words short)" <<'PY' || true
import json, os, re, sys
p, hw, short = sys.argv[1:4]
try:
    d = json.load(open(p))
except (OSError, ValueError):
    sys.exit(0)
e = d.get("ruleset")
s = (e.get("summary") or "") if isinstance(e, dict) else ""
# the rules no detector runs, as this activation found them: never "active" for them, never a list an earlier one gave
held = re.compile(r"\band (?:active(?:, except \d+ of the \S+ loaded: not running, no detector runs (?:it|them) \([^)]*\))?|"
                  r"loaded, but not running: no detector runs (?:it|them) \([^)]*\))")
if "not active" in s:
    e["summary"] = "switched on after the import%s; before: %s" % (short, s.replace("not active", "not active then"))
elif held.search(s):
    e["summary"] = held.sub(lambda m: "and " + hw, s, 1)
else:
    sys.exit(0)
json.dump(d, open(p + ".tmp", "w"), indent=1)
os.replace(p + ".tmp", p)
PY
  rm -f "$IMPORT_HOME/ruleset.off"
  ruleset_reports "$w" on
  echo "your rules: switched on$(held_words short)"; }
cmd_rules_on() { # import --rules-on: the rules an earlier import loaded but left off, switched on
  [ -z "$IN_FILE" ] || refuse "--rules-on takes no file: it switches on the rules an earlier import loaded"
  if [ ! -s "$(RWORK)/work/state.json" ]; then
    echo "Not started: no rules of yours are loaded on this machine, so there is nothing to switch on. Load them first:" \
         "sudo $ME import FILE --only ruleset (FILE: your export file). Nothing was changed."; exit 2; fi
  LOGS="$IMPORT_HOME/logs"; JOURNAL="$IMPORT_HOME/journal.ndjson"; STATE="$IMPORT_HOME/state/rules-on"; RESULTS="$IMPORT_HOME/results"
  mkdir -p "$LOGS" "$STATE" "$RESULTS"; local n=1; while [ -e "$(printf '%s/run-%02d.log' "$LOGS" "$n")" ]; do n=$((n + 1)); done
  RUNLOG=$(printf '%s/run-%02d.log' "$LOGS" "$n"); : > "$RUNLOG"; chmod 600 "$RUNLOG"
  BUNDLE_DIR="$IMPORT_HOME/file"; PARTNOTES="$IMPORT_HOME/parts.$n"; PARTS_SEL=""
  export LOGS JOURNAL STATE RESULTS RUNLOG BUNDLE_DIR PARTNOTES PARTS_SEL
  NOTHING="Your rules were not switched on."
  run_lock "$IMPORT_HOME" "rules-on"
  ( im_check ) >> "$RUNLOG" 2>&1 || { local rc=$?; say_refusal "$RUNLOG"; exit "$rc"; }
  [ "$(cat "$IMPORT_HOME/deployment" 2>/dev/null)" != cluster ] || CLUSTER=1
  export CLUSTER NOTHING
  if [ "$CLUSTER" = 1 ]; then trap cl_cleanup EXIT; cl_setup5 upgrade; fi
  local rc=0; ( rules_on_now ) >> "$RUNLOG" 2>&1 || rc=$?
  rm -f "$IMPORT_HOME/state/run.pid"
  if [ "$rc" = 0 ]; then
    local hw; hw=$(python3 "$HELPER" held-words "$IMPORT_HOME/ruleset-no-detector.json" rules-on 2>/dev/null) || hw=""
    say "${hw:-Your rules are switched on. Wazuh 5.0.4 uses them within about 2 minutes.}"
    say "Details: $IMPORT_HOME/reports/ruleset-report.md"; exit 0; fi
  say "Your rules were not switched on: Wazuh 5.0.4 refused it. Its answer is in $LOGS/rmig-7-activate.log (and in $RUNLOG)."
  say "Read it, correct what it names, then run the same command again: sudo $ME import --rules-on"
  exit 1; }
ruleset_reports() { # ruleset_reports <work> [pending|on|off]: E17-cluster-deb C8, the copy a person reads in plain words
  # (import/reports/ruleset-report.md), the ruleset tool's own report beside it (ruleset-report-full.md). E20-aio-same:
  # the written steps for the rules to set up by hand beside them too (import/reports/recipes), the one folder the
  # questions and the report name; the Migrated row says whether the rules are switched on (pending: if you say yes)
  local w=$1 act=${2:-}
  [ -s "$w/report.md" ] || return 0
  mkdir -p "$IMPORT_HOME/reports"; cp -f "$w/report.md" "$IMPORT_HOME/reports/ruleset-report-full.md"
  # (with the monitors they name, filtering on the field Wazuh 5.0.4 findings carry the rule tag in)
  if [ -d "$w/out/recipes" ]; then python3 "$HELPER" publish-recipes "$w" "$IMPORT_HOME/reports" > /dev/null || true; fi
  WM_SELF_CMD="$ME" python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import mig_helper as m; print(m.person_report(sys.argv[2], sys.argv[3], sys.argv[4] or None))' "$HERE" "$w" "$MIGRATION_DECISIONS" "$act" > /dev/null 2>&1 || true
  if [ -s "$w/report-for-you.md" ]; then sed -e "s|$w/report.md|$IMPORT_HOME/reports/ruleset-report-full.md|" -e "s|$w/out/recipes|$IMPORT_HOME/reports/recipes|" "$w/report-for-you.md" > "$IMPORT_HOME/reports/ruleset-report.md"
  else cp -f "$w/report.md" "$IMPORT_HOME/reports/ruleset-report.md"; fi
  # the Wazuh 5.0.4 field names a decoder field can be mapped to, where the person finds them (the ruleset tool's copy is
  # inside the one-file tool, unpacked only while it runs)
  [ ! -s "${RMIG_DIR:-}/rmig/data/wcs-fields.csv" ] || cp -f "$RMIG_DIR/rmig/data/wcs-fields.csv" "$IMPORT_HOME/reports/wazuh-5.0.4-fields.csv"
  # what the rules do differently on Wazuh 5.0.4 (two findings for one event, the managers' different alert levels, decoder
  # fields not kept): for To do later
  python3 "$HELPER" ruleset-notes "$w" "$IMPORT_HOME/ruleset-notes.json" > /dev/null 2>&1 || rm -f "$IMPORT_HOME/ruleset-notes.json"; }

im_ruleset_sync() { # B12 (E24-events): before the agents come in, the manager uses the person's rules (its engine
  # synchronizes the switched-on rules about every 2 min and drops, until then, what only they decode). Polled in the
  # manager log (and its rotated copies) with a time limit, on every Wazuh 5.0.4 manager; never a question: when the line does
  # not come, the import goes on and its report says the rules may start a few minutes late
  local since max=${SYNC_WAIT_MAX:-240} pause=${SYNC_WAIT_STEP:-5} t0=$SECONDS m=0 n r a pend=() left=()
  since=$(cat "$STATE/ruleset.switched" 2>/dev/null || true)
  [ -n "$since" ] || { echo "ruleset sync: this run switched no rule of yours on: nothing to wait for"; same_note; return 0; }
  if [ "$CLUSTER" = 1 ]; then while read -r n r a; do [ -n "$n" ] && pend+=("$n $a"); done < <(nodes_of worker); fi
  echo "ruleset sync: waiting up to $max s until the manager uses your rules (switched on at $(date -u -d "@$since" +%H:%M:%S 2>/dev/null || echo "$since") UTC)"
  while :; do
    [ "$m" = 1 ] || { python3 "$HELPER" sync-seen "$V5/logs/wazuh-manager.log" "$since" && m=1; } || true
    left=()
    for n in ${pend[@]+"${pend[@]}"}; do
      a=${n#* }
      { [ -e "$IMPORT_HOME/pushed.${n%% *}" ] || cl_push "${n%% *}" "$a" >> "$LOGS/sync-push.log" 2>&1; } \
        && remote "$a" run syncseen "$since" < /dev/null 2>> "$LOGS/sync-push.log" | sed "s/^/${n%% *}: /" | grep -q 'synchronized your rules' \
        && { echo "${n%% *}: the worker synchronized your rules"; continue; }
      left+=("$n")
    done
    pend=(${left[@]+"${left[@]}"})
    if [ "$m" = 1 ] && [ "${#pend[@]}" = 0 ]; then echo "ruleset sync: the manager uses your rules ($(( SECONDS - t0 )) s of waiting)"; return 0; fi
    if [ $(( SECONDS - t0 )) -ge "$max" ]; then
      echo "ruleset sync: not seen within $max s on $([ "$m" = 1 ] || echo "this manager ")${pend[*]:+${pend[*]%% *}}: going on"
      echo "WARN  Your rules may start a few minutes late: Wazuh 5.0.4 did not confirm within $(if [ "$max" -ge 60 ]; then echo "$(( (max + 59) / 60 )) min"; else echo "$max s"; fi) that it uses them, so some events your agents sent first may not be checked against them."
      return 0; fi
    sleep "$pause"
  done; }

# --- alerts and archives
cluster_name5() { local n; n=$(sed -n '/<cluster>/,/<\/cluster>/s/.*<name>\(.*\)<\/name>.*/\1/p' $V5ETC/wazuh-manager.conf 2>/dev/null) || n=""; printf '%s\n' "${n%%$'\n'*}"; }
retention_of() { # retention_of <retention-4x.json> <explicit> [alerts|archives]: the retention to load with, and why (one
  # line each). E16-aio-same: a retention the person set on an earlier import is kept by a later run without the option
  # (a plain rerun put the policy back to the 4.x 90 days and said so as if nothing had been chosen)
  local f=$1 v=$2 k=${3:-alerts} n
  if [ -n "$v" ]; then echo "$v"; echo "set explicitly"
  elif [ -s "$IMPORT_HOME/$k-retention" ]; then cat "$IMPORT_HOME/$k-retention"; echo "set explicitly on an earlier import"
  elif n=$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); n=d.get("retention_days"); print(n) if n is not None else sys.exit(1)' "$f" 2>/dev/null); then
    echo "${n}d"; echo "the retention Wazuh 4.x had ($n days)"
  else echo none; echo "Wazuh 4.x deleted none (every month kept)"; fi; }   # as on 4.x: every month loaded, none deleted
history_retention() { retention_of "$BUNDLE_DIR/retention-4x.json" "$HISTORY_RETENTION" | sed -n 1p; }
hload() { local c ids=carried reg=(); c=$(cluster_name5)
          if noagents || ! [ -s "$BUNDLE_DIR/history-registry.json" ]; then ids=not-carried; fi
          [ ! -s "$BUNDLE_DIR/history-registry.json" ] || reg=(--agent-registry "$BUNDLE_DIR/history-registry.json")
          INDEXER_PASSWORD="$(idx5pw)" python3 "$(stagep history_load.py)" "$@" --bundle "$BUNDLE_DIR/history" --state-dir "$STATE/history-load" \
            --url https://$(idxhost):9200 --cacert "$IDXETC/certs/root-ca.pem" --cluster-name "${c:-wazuh}" --agent-ids "$ids" ${reg[@]+"${reg[@]}"} \
            --retention "$(history_retention)" --retention-record "$IMPORT_HOME/alerts-retention-record.json" --add; }
im_alerts_load() { idx_ready idx5 || return 1
  settle "$BUNDLE_DIR/history" > /dev/null || return 1    # a file from a tool before E14's fix: made consistent here
  echo "retention: $(retention_of "$BUNDLE_DIR/retention-4x.json" "$HISTORY_RETENTION" | paste -sd ':' | sed 's/:/: /')"
  # a retention given on the command line is kept before the load: a rerun after a stop (Ctrl-C) keeps it, never the 4.x
  # one, which would apply at once to the months already loaded
  [ -z "$HISTORY_RETENTION" ] || echo "$HISTORY_RETENTION" > "$IMPORT_HOME/alerts-retention"
  local rc=0; hload apply --procs "$HISTORY_PROCS" 2>&1 | tee "$STATE/alerts.apply.out" || rc=${PIPESTATUS[0]}
  grep -h '^NOT LOADED (retention' "$STATE/alerts.apply.out" | tail -n1 > "$STATE/alerts.expired" || true
  grep -h '^NOT LOADED [^(]' "$STATE/alerts.apply.out" | sort -u > "$STATE/alerts.skipped" || true
  grep -h '^OLDEST ' "$STATE/alerts.apply.out" | tail -n1 > "$STATE/alerts.oldest" || true
  grep -h '^FOREIGN ' "$STATE/alerts.apply.out" | sort -u > "$STATE/alerts.foreign" || true
  grep -h -E '^(LATER|UNCHECKED) ' "$STATE/alerts.apply.out" | sort -u > "$STATE/alerts.later" || true
  history_retention > "$STATE/alerts.retention"
  local hs; hs=$(sed -n 's/^STOP: //p' "$STATE/alerts.apply.out" | tail -n1)
  if [ "$rc" != 0 ] && [ -n "$hs" ]; then   # an indexer of another build: said in plain words, with what helps
    local rest; rest=$(parts_but alerts)
    stop_words "${hs^}" "Install the Wazuh 5.0.4 indexer of the release this tool migrates to, or get the tool made for this indexer, then run the same command again.${rest:+ To load the other parts meanwhile: sudo $ME import ${IN_FILE:-FILE} --only $rest}"
  elif [ "$rc" != 0 ]; then load_stop_words "$STATE/alerts.apply.out" --alerts-retention "old alerts" alerts || true; fi
  return "$rc"; }
parts_but() { # parts_but <part>: the selected parts but that one, comma separated (for --only)
  sed "s/\b$1\b//; s/  */ /g; s/^ //; s/ $//; s/ /,/g" <<<"$PARTS_SEL"; }
load_stop_words() { # load_stop_words <loader output> <retention option or ""> <part words> <part> [--limits-only]: a load
  # stopped by the indexer's shard limit, its free disk, or another refusal of the indexer: the cause in one plain line
  # and what to change, never "run the same command again" alone, which meets the same refusal (its log keeps the
  # indexer's whole answer); 1 when the output shows no such stop
  local w say act rest
  w=$(python3 "$HERE/shard_limit.py" words "$1" "$2" "$3" ${5:+"$5"} 2>/dev/null) || return 1
  say=$(sed -n 's/^SAY\t//p' <<<"$w" | head -n1); act=$(sed -n 's/^DO\t//p' <<<"$w" | head -n1)
  [ -n "$say" ] || return 1
  rest=$(parts_but "$4")
  LOAD_STOP_SAY="$say"; LOAD_STOP_DO="$act${rest:+ To load the other parts meanwhile: sudo $ME import ${IN_FILE:-FILE} --only $rest}"
  stop_words "$LOAD_STOP_SAY" "$LOAD_STOP_DO"; }
im_limits_early() { # the old alerts' shard and disk checks, before the users, settings and agents are loaded: a file
  # whose months do not fit stops here, with the way past (a higher limit, more disk, a shorter --alerts-retention, or
  # --only without the alerts), not after the other parts. The load checks again; any other refusal is left to it.
  part_on alerts || return 0
  [ ! -e "$STATE/alerts.load" ] || return 0
  [ -s "$BUNDLE_DIR/history/manifest.json" ] || return 0
  case "$(idx_status idx5 2>/dev/null)" in green|yellow) ;; *) return 0;; esac   # not answering yet: the load waits for it
  local out="$LOGS/alerts-early-checks.out"
  { settle "$BUNDLE_DIR/history" > /dev/null && hload plan --checks-only --red-wait 0; } > "$out" 2>&1 || true
  cat "$out" >> "$RUNLOG"
  STEP_MARK="" load_stop_words "$out" --alerts-retention "old alerts" alerts --limits-only || return 0
  say "Not started: ${LOAD_STOP_SAY,}"
  say "   $LOAD_STOP_DO"
  say "   $NOTHING"
  exit 2; }
foreign_words() { # foreign_words <file with "FOREIGN <index> <policy>" lines>: E17, an index under someone else's retention rule
  local n; n=$(grep -c '^FOREIGN ' "$1" 2>/dev/null) || n=0; [ "$n" -gt 0 ] || return 0
  if [ "$n" = 1 ]; then printf '; 1 month keeps a retention rule someone set on Wazuh 5.0.4 (%s): left as it is' "$(awk '{print $3; exit}' "$1")"
  else printf '; %s months keep a retention rule someone set on Wazuh 5.0.4: left as they are' "$n"; fi; }
unsearchable_words() { # unsearchable_words <file with "UNSEARCHABLE <index> <field>" lines>: fields kept but not searchable
  # (a value one day and an object another in the Wazuh 4.x daily indices of one month: no mapping takes both)
  python3 -I - "$1" "$HERE" <<'PY' 2>/dev/null || true
import sys
sys.path.insert(0, sys.argv[2])
from oneline import vis
try:
    rows = [l.split(None, 2)[1:] for l in open(sys.argv[1]) if l.startswith("UNSEARCHABLE ") and len(l.split()) >= 3]
except OSError:
    rows = []
fields = sorted({vis(f.strip()) for _, f in rows})
if fields:
    print("; %s kept in the events and shown in Discover, but not searchable: %s %s a value on some days and an object on "
          "others, which one index cannot map both ways" % (
              "the field" if len(fields) == 1 else "%d fields" % len(fields), ", ".join(fields[:10]) + (" and more" if len(fields) > 10 else ""),
              "was" if len(fields) == 1 else "were"), end="")
PY
}
oldest_words() { # oldest_words <file with "OLDEST <date> <month>">: "; the oldest month, <month>, is deleted on <date>"
  local d m; read -r _ d m < "$1" 2>/dev/null || return 0; [ -n "$m" ] || return 0
  if [[ "$d" > "$(date -u +%Y-%m-%d)" ]]; then printf '; the oldest month, %s, is deleted on %s' "${m/./-}" "$d"
  else printf '; the oldest month, %s, is already past this time: it is deleted within a day' "${m/./-}"; fi; }
soon_words() { # soon_words <OLDEST file> <option>: E18-cluster-deb D5, a line when the oldest month goes within a week
  local d m; read -r _ d m < "$1" 2>/dev/null || return 0; [ -n "$m" ] || return 0
  [[ "$d" < "$(date -u -d '+8 days' +%Y-%m-%d 2>/dev/null || echo 0)" ]] || return 0
  printf '\n      That is within a week: to keep it longer, run the same command again with %s and a longer time, for example %s 400d.' "$2" "$2"; }
later_words() { # later_words <file with "LATER|UNCHECKED <index>" lines>: E18-aio-same A1, what the indexer has not applied yet
  # (ISM applies a retention change at its next check of each index, about every 5 minutes; counted in months)
  local n u
  n=$({ grep '^LATER ' "$1" 2>/dev/null || true; } | sed -E 's/.*-([0-9]{4}\.[0-9]{2})$/\1/' | sort -u | wc -l)
  u=$({ grep '^UNCHECKED ' "$1" 2>/dev/null || true; } | sed -E 's/.*-([0-9]{4}\.[0-9]{2})$/\1/' | sort -u | wc -l)
  [ "$n" = 0 ] || printf '; %s month%s loaded earlier get%s it within a few minutes (the indexer applies it by itself)' "$n" "$([ "$n" = 1 ] || echo s)" "$([ "$n" = 1 ] && echo s)"
  [ "$u" = 0 ] || printf '; %s month%s could not be given it now: run the same command again to set %s' "$u" "$([ "$u" = 1 ] || echo s)" "$([ "$u" = 1 ] && echo it || echo them)"; }
im_alerts_prove() { idx_ready idx5 || return 1; hload prove; }
role_loss_args() { if [ "$ACCEPT_ROLE_LOSS" = 1 ] || [ "$(python3 "$HERE/next_flow.py" answer "$1" history-roles role-loss 2>/dev/null)" = accept ]; then echo --accept-role-loss; fi; }
im_alerts_on() { # only after the proof, and only after the roles that would lose access are fixed or accepted
  local acc; acc=$(role_loss_args "$MIGRATION_DECISIONS")
  idx_ready idx5 || return 1
  mkdir -p "$IMPORT_HOME/reports"
  hload audit-roles --json "$IMPORT_HOME/reports/role-audit.json" $acc || { local rc=$?
    [ "$rc" != 3 ] || { python3 "$HERE/next_flow.py" role-loss "$MIGRATION_DECISIONS" "$IMPORT_HOME/reports/role-audit.json"; echo "a question is open: indexer roles that would lose access"; }; return "$rc"; }
  hload on $acc   # the switch audits the roles again itself: the loss accepted above is accepted there too
  # the dashboards loaded before the old alerts (E14 gap 4) read them from now on
  [ ! -f "$PARTNOTES/dashboards.json" ] || sed -i 's/; they show your old alerts once those are loaded (import the alerts part)/; reading your old alerts/' "$PARTNOTES/dashboards.json"
  local n x="" e; n=$(python3 -I -c 'import json,sys; m=json.load(open(sys.argv[1])); print(sum(e["docs_expected"] for e in m["indices"].values()))' "$BUNDLE_DIR/history/manifest.json")
  e=$(cat "$STATE/alerts.expired" 2>/dev/null || true)
  if [ -n "$e" ]; then   # E14 gap 6: said on screen, with the option that loads them
    local k m; k=$(sed -E 's/^NOT LOADED \(retention [^)]*\): ([0-9]+) alert.*/\1/' <<<"$e"); m=$(sed -E 's/^.* alert\(s\) of (.*), older than the retention$/\1/' <<<"$e")
    n=$(( n - k ))
    x="; not loaded: $k alert(s) of $m, older than the retention: to load them, run the same command again with --alerts-retention and a longer time, for example --alerts-retention 400d"; fi
  # an alert index of the file the loader could not place (said by it, with its count and why): never counted as loaded
  if [ -s "$STATE/alerts.skipped" ]; then local sk sn
    sk=$(sed -E 's/^NOT LOADED ([^:]*): ([0-9]+) alert.*/\2/' "$STATE/alerts.skipped" | awk '{s+=$1} END{print s+0}')
    sn=$(sed -E 's/^NOT LOADED ([^:]*): ([0-9]+) alert\(s\): (.*)$/\1 (\2, \3)/' "$STATE/alerts.skipped" | paste -sd ';' | sed 's/;/; /g')
    n=$(( n - ${sk:-0} ))
    x="$x; also not loaded: $sn"; fi
  # RC 3 test (slot 10): after an earlier import, "Old alerts done (2,655)" said neither added nor already there: the
  # loader's own counts, when they add up to the alerts said
  local cr="" ex="" nw=""
  read -r cr ex < <(sed -n 's/^.*loaded [0-9]* docs (\([0-9]*\) created, \([0-9]*\) already there.*$/\1 \2/p' "$STATE/alerts.apply.out" 2>/dev/null | tail -n1) || true
  if [ -n "$(imported get alerts | cut -f2)" ] && [ -n "$cr" ] && [ -n "$ex" ] && [ "$((cr + ex))" = "$n" ]; then nw=" ($cr new, $ex already there)"; fi
  local kept="as on Wazuh 4.x" span
  case "$(retention_of "$BUNDLE_DIR/retention-4x.json" "$HISTORY_RETENTION" | tail -n1)" in
    "set explicitly"*) kept="as you set it";; esac
  if [ "$(history_retention)" = none ]; then   # Wazuh 4.x deleted none: every month loaded and kept, as there
    span="every month kept, as on Wazuh 4.x, which deleted none (to delete them after a time, run the same command again with --alerts-retention, for example --alerts-retention 365d)"
  else span="kept $(history_retention | sed 's/d$/ days/; s/h$/ hours/; s/m$/ minutes/') from the newest day of each month, $kept"; fi
  # E15: the pattern a person opens in Discover, named on screen as the dashboard shows it (made when no 4.x one was rewritten)
  # E16-cluster-deb: the indexer password goes with the call, as the dashboards part passes it (a Wazuh 5.0.4 master with no
  # indexer of its own has no local password file: HTTP 401, and no pattern was ever made on a cluster); a pattern the
  # dashboards part already loaded with that title is never said to be missing
  if MIG_IDX5_PASSWORD="$(idx5pw)" python3 "$HELPER" index-pattern 'wazuh-findings-v5*-legacy-4x' @timestamp wazuh-legacy-4x-alerts \
     || [ -e "$IMPORT_HOME/alerts-pattern-by-dashboards" ]; then echo made > "$STATE/alerts.pattern"; else echo none > "$STATE/alerts.pattern"; fi
  loaded alerts "$n alert(s)$nw, $span$(missed_words "$BUNDLE_DIR/history/manifest.json" "alert(s)")$(oldest_words "$STATE/alerts.oldest")$(later_words "$STATE/alerts.later")$(foreign_words "$STATE/alerts.foreign")$x$(soon_words "$STATE/alerts.oldest" --alerts-retention)"
}
im_archives() { # the 4.x archives, unchanged, in monthly indices wazuh-legacy-4x-archives-YYYY.MM, with the 4.x retention
  idx_ready idx5 || return 1
  settle "$BUNDLE_DIR/archives" > /dev/null || return 1
  local ret why; ret=$(retention_of "$BUNDLE_DIR/archives/retention-4x.json" "$ARCHIVES_RETENTION" archives | sed -n 1p)
  why=$(retention_of "$BUNDLE_DIR/archives/retention-4x.json" "$ARCHIVES_RETENTION" archives | tail -n1)
  echo "archives retention: $ret: $why"
  [ -z "$ARCHIVES_RETENTION" ] || echo "$ARCHIVES_RETENTION" > "$IMPORT_HOME/archives-retention"   # kept before the load, as the alerts'
  local rc=0
  WAZUH_INDEXER_PASSWORD="$(idx5pw)" python3 "$(stagep load_unchanged.py)" --bundle "$BUNDLE_DIR/archives" --url "https://$(idxhost):9200" --user admin \
    --password-env WAZUH_INDEXER_PASSWORD --cafile "$IDXETC/certs/root-ca.pem" --state-dir "$STATE/archives-load" --rollup month \
    --rename 'wazuh-archives-4.x-=wazuh-legacy-4x-archives-' --add --retention "$ret" --retention-policy wazuh-legacy-4x-archives-retention --retention-record "$IMPORT_HOME/archives-retention-record.json" \
    2>&1 | tee "$STATE/archives.load.out" || rc=${PIPESTATUS[0]}
  [ "$rc" = 0 ] || { load_stop_words "$STATE/archives.load.out" "" archives archives || true; return "$rc"; }
  grep -h '^OLDEST ' "$STATE/archives.load.out" | tail -n1 > "$STATE/archives.oldest" || true
  grep -h '^FOREIGN ' "$STATE/archives.load.out" | sort -u > "$STATE/archives.foreign" || true
  grep -h -E '^(LATER|UNCHECKED) ' "$STATE/archives.load.out" | sort -u > "$STATE/archives.later" || true
  grep -h '^UNSEARCHABLE ' "$STATE/archives.load.out" | sort -u > "$STATE/archives.unsearchable" || true
  local n; n=$(python3 -I -c 'import json,sys; m=json.load(open(sys.argv[1])); print(sum(e["docs_expected"] for e in m["indices"].values()))' "$BUNDLE_DIR/archives/manifest.json")
  echo "$ret" > "$STATE/archives.retention"
  # E15: the archives' index pattern, as the alerts' (the 4.x archives keep the 4.x time field "timestamp")
  MIG_IDX5_PASSWORD="$(idx5pw)" python3 "$HELPER" index-pattern 'wazuh-legacy-4x-archives-*' timestamp wazuh-legacy-4x-archives && echo made > "$STATE/archives.pattern" || echo none > "$STATE/archives.pattern"
  local span; span="kept $(sed 's/d$/ days/; s/h$/ hours/; s/m$/ minutes/' <<<"$ret")"
  case "$why" in "set explicitly"*) span+=", as you set it";; esac
  # Wazuh 4.x deleted none: every month loaded and kept, as there
  [ "$ret" != none ] || span="every month kept, as on Wazuh 4.x, which deleted none (to delete them after a time, run the same command again with --archives-retention, for example --archives-retention 365d)"
  loaded archives "$n archived event(s), $span$(missed_words "$BUNDLE_DIR/archives/manifest.json" "archived event(s)")$(oldest_words "$STATE/archives.oldest")$(later_words "$STATE/archives.later")$(foreign_words "$STATE/archives.foreign")$(unsearchable_words "$STATE/archives.unsearchable")$(soon_words "$STATE/archives.oldest" --archives-retention)"
}
im_dashboards() {
  local code
  if [ "$CLUSTER" = 1 ] && [ -z "${MIG_DASH5_URL:-}" ]; then
    echo "the Wazuh 5.0.4 dashboard's address is not known: none answered (DASHBOARD5_URL, the 4.x dashboard's address, this host)"
    part_note dashboards 0 "the Wazuh 5.0.4 dashboard's address is not known: run the same import again with --only dashboards and give its address when asked (or sudo DASHBOARD5_URL=https://ADDRESS $ME import FILE --only dashboards)"
    : > "$STATE/dashboards.failed"; return 0; fi
  # never a stop: the dashboards come before the old alerts (a failed alerts part must not lose them), so a dashboards
  # part that the Wazuh 5.0.4 dashboard does not take is said, with what to do, and the alerts and archives are loaded
  # all the same; the next run of this file tries the dashboards again (nothing is recorded as loaded)
  rm -f "$IMPORT_HOME/dashboards-kept.txt"
  # the record of what the tool wrote is kept with the import (the file's copy is deleted after every run): a later import
  # updates its own objects that changed on 4.x, and never takes them for someone else's
  code=$(MIG_SO_LEDGER="$IMPORT_HOME/saved-objects-ledger.json" MIG_IDX5_PASSWORD="$( [ "$CLUSTER" = 1 ] && idx5pw || true)" python3 "$HELPER" import-saved-objects "$BUNDLE_DIR/dashboard/saved-objects.ndjson" 2>&1) || {
    echo "$code"
    local why; why=$(sed -n 's/^import-saved-objects: problem: //p' <<<"$code" | tail -n1)
    echo "WARN  Dashboards not loaded: $(vis1 "${why:-the Wazuh 5.0.4 dashboard did not take them}"). The old alerts and archives are loaded all the same."
    part_note dashboards 0 "${why:-the Wazuh 5.0.4 dashboard did not take them}; your old alerts and archives are loaded all the same: run the same import again with --only dashboards"
    : > "$STATE/dashboards.failed"; return 0; }
  rm -f "$STATE/dashboards.failed"
  echo "$code"
  # E16-cluster-deb: the 4.x alerts pattern this part loaded under the title the alerts part names (not said missing later)
  ! grep -q -e "-> 'wazuh-findings-v5\*-legacy-4x'\|index-pattern/.* exists on 5.0 (written by an earlier run)" <<<"$code" || : > "$IMPORT_HOME/alerts-pattern-by-dashboards"
  # E14 gap 4: loaded whether or not the old alerts are in (yet): they read them once they are
  local how="reading your old alerts"; grep -q 'old alerts are not on yet' <<<"$code" && how="they show your old alerts once those are loaded (import the alerts part)"
  # objects that read data the migration does not carry are left out by the helper, each named in the log
  local nl n; nl=$(grep -c '^import-saved-objects: \(dashboard\|visualization\|search\) .* left out: ' <<<"$code" || true)
  n=$(python3 -I -c 'import json,sys; print(sum(1 for l in open(sys.argv[1]) if l.strip() and json.loads(l).get("type") in ("dashboard","visualization","search")))' "$BUNDLE_DIR/dashboard/saved-objects.ndjson")
  if [ "${nl:-0}" = 0 ]; then nl=""; else n=$((n - nl)); nl="; $nl more left out: they read data the migration does not carry (the log names them)"; fi
  # what the dashboard has now as on Wazuh 4.x (new, updated, unchanged), and what was kept as it is on Wazuh 5.0.4 (never
  # counted as loaded; To do later names them)
  local r_ new upd unch kept more=""
  r_=$(sed -n 's/^import-saved-objects: result new=\([0-9]*\) updated=\([0-9]*\) unchanged=\([0-9]*\) skipped=\([0-9]*\)$/\1 \2 \3 \4/p' <<<"$code" | tail -n1)
  if [ -n "$r_" ]; then read -r new upd unch kept <<<"$r_"
    n=$((new + upd + unch))
    [ "$upd" = 0 ] || more+="; $upd of them updated with the changes made on Wazuh 4.x since the import that loaded them"
    [ "$unch" = 0 ] || more+="; $unch of them already as on Wazuh 4.x (an earlier import loaded them)"
    if [ "$kept" != 0 ]; then
      sed -n 's/^import-saved-objects: kept as on Wazuh 5.0.4: //p' <<<"$code" > "$IMPORT_HOME/dashboards-kept.txt"
      more+="; $kept not loaded, left as they are on Wazuh 5.0.4 (To do later names them)"; fi
  fi
  local np; np=$(sed -n 's/^import-saved-objects: index-pattern [^ ]* (\(.*\)) left out: .*/\1/p' <<<"$code" | paste -sd, | sed 's/,/, /g')
  [ -z "$np" ] || nl="$nl; the index pattern(s) $np left out: they read indices of your own, which the migration does not carry"
  local nt; nt=$(sed -n 's/^import-saved-objects: not imported: \(.*\) (types the migration does not carry)$/\1/p' <<<"$code" | tail -n1)
  [ -z "$nt" ] || nl="$nl; saved objects of other types not imported ($nt): the migration does not carry them"
  loaded dashboards "$n saved object(s) (dashboards, visualizations and saved searches)$more; $how$nl"
}
# This machine's own Wazuh agent. A Wazuh 5.0.4 image (AMI, OVA) enrolls an agent on its own manager at first boot, as
# ID 001: an ID the 4.x agents need. Removed through the API, it enrolls again within seconds and takes the next ID, so
# the tool does what the Wazuh 5.0.4 migration guide says, on this machine only: stop it, delete it, clear its identity,
# wait until Wazuh 5.0.4 frees the ID (authd.purge_delay), and enroll it again with a token once your agents are in
# (it takes a new ID). Only when its ID is one the file carries.
LOCAL_AGENT="$IMPORT_HOME/local-agent-out"
local_agent_out() {
  [ -n "$(pkgver wazuh-agent)" ] && [ "$(pkgver wazuh-agent | cut -c1)" != 4 ] || return 0
  [ ! -s "$LOCAL_AGENT" ] || return 0
  local k="$R/var/ossec/etc/client.keys" id name
  read -r id name < <(awk '!/^[[:space:]]*(#|$)/ && $2 !~ /^!/ && NF >= 4 {print $1, $2; exit}' "$k" 2>/dev/null) || true
  [ -n "${id:-}" ] || return 0
  python3 -I -c 'import json,sys; ids={"%03d" % int(a["id"]) for a in json.load(open(sys.argv[1])).get("agents", [])}; sys.exit(0 if sys.argv[2] in ids else 1)' \
    "$BUNDLE_DIR/identity/manifest.json" "$id" 2>/dev/null || return 0
  echo "decided by the tool: this machine's own Wazuh agent ($(vis1 "$id"), $(vis1 "$name")) holds an ID one of your agents needs: it is stopped and removed now, and enrolled again with a new ID once your agents are in"
  # the short screen's one line for it (the log and the report keep the line above)
  echo "screen: This machine's own Wazuh agent ($name, ID $id) holds an ID your agents need: the import removes it now and enrolls it again with a new ID after your agents."
  systemctl stop wazuh-agent 2>/dev/null || true
  python3 "$HELPER" agent-delete5 "$id" || { echo "this machine's own agent $id could not be removed through the Server API"
    echo "screen: This machine's own Wazuh agent ($name, ID $id) could not be removed through the Server API, so your agents cannot take its ID: see $RUNLOG"
    systemctl start wazuh-agent 2>/dev/null || true; return 1; }
  : > "$k"; rm -f "$R/var/ossec/etc/certs/root-ca.pem" "$R/var/ossec/etc/certs/.anchor-committed" "$R/var/ossec/etc/reenroll.secret"
  printf '%s %s %s\n' "$id" "$name" "$(date +%s)" > "$LOCAL_AGENT"; }
purge_delay() { # authd.purge_delay as Wazuh 5.0.4 reads it: the person's local_internal_options.conf first (Wazuh 5.0.4 does
  # not install one), then wazuh-manager-internal-options.conf; empty when neither sets it. Only the files that exist are
  # read, and a missing file never stops the run
  local f v
  for f in "$V5ETC/local_internal_options.conf" "$V5ETC/wazuh-manager-internal-options.conf"; do
    [ -f "$f" ] || continue
    v=$(sed -n 's/^[[:space:]]*authd\.purge_delay[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$f" 2>/dev/null) || v=""
    v=${v%%$'\n'*}
    [ -z "$v" ] || { echo "$v"; return 0; }
  done
  return 0; }
local_agent_wait() { # Wazuh 5.0.4 keeps a deleted ID reserved authd.purge_delay seconds (120 by default)
  [ -s "$LOCAL_AGENT" ] || return 0
  local id t d left
  read -r id _ t < "$LOCAL_AGENT"
  d=${AGENT_PURGE_WAIT:-$(purge_delay)}
  left=$(( t + ${d:-120} + 5 - $(date +%s) ))
  [ "$left" -gt 0 ] || return 0
  echo "waiting ${left} s until Wazuh 5.0.4 frees the ID $id of this machine's own agent"
  sleep "$left"; }
local_agent_back() { # this machine's own agent, enrolled again with a one-time token (a new ID), once the agents are in
  [ -s "$LOCAL_AGENT" ] || return 0
  local id name
  read -r id name _ < "$LOCAL_AGENT"
  if ( umask 077; $V5/bin/wazuh-manager-authd --create-enrollment-token --address 127.0.0.1 --embed-ca --max-uses 1 > "$R/var/ossec/etc/enrollment_token" ) 2>> "$RUNLOG" \
     && systemctl start wazuh-agent; then
    rm -f "$LOCAL_AGENT"; echo "this machine's own Wazuh agent ($name, ID $id before) is enrolled again: it takes the next free ID"
    # said on the short screen too: a rerun after a stop says it here, not only the run that removed it
    echo "screen: This machine's own Wazuh agent ($name, ID $id before) is enrolled again with a new ID: the agent named $name with the next free ID is this machine's own, not one of yours."
  else
    echo "WARNING: this machine's own Wazuh agent ($(vis1 "$name")) is not enrolled again: run sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address 127.0.0.1 --embed-ca --max-uses 1 > /var/ossec/etc/enrollment_token, then sudo systemctl start wazuh-agent"
    echo "screen: This machine's own Wazuh agent ($name) is not enrolled again: run sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address 127.0.0.1 --embed-ca --max-uses 1 > /var/ossec/etc/enrollment_token, then sudo systemctl start wazuh-agent"
  fi; }
patterns_again() { # the old alerts' and archives' patterns an earlier run could not make (the dashboard did not answer
  # then, for example its address was not known): made on a later run that reaches it, so the report stops saying they are
  # missing. Not a step: each run that loads the dashboards part tries again
  if [ "$(cat "$STATE/alerts.pattern" 2>/dev/null)" = none ] && { [ -e "$IMPORT_HOME/alerts-pattern-by-dashboards" ] \
     || MIG_IDX5_PASSWORD="$(idx5pw)" python3 "$HELPER" index-pattern 'wazuh-findings-v5*-legacy-4x' @timestamp wazuh-legacy-4x-alerts; }; then
    echo made > "$STATE/alerts.pattern"; fi
  if [ "$(cat "$STATE/archives.pattern" 2>/dev/null)" = none ] \
     && MIG_IDX5_PASSWORD="$(idx5pw)" python3 "$HELPER" index-pattern 'wazuh-legacy-4x-archives-*' timestamp wazuh-legacy-4x-archives; then
    echo made > "$STATE/archives.pattern"; fi
  return 0; }
part_end() { python3 "$HERE/report.py" part-line "$1" "$2" 2>/dev/null || true; }   # B10 (J-C): the part's one line on the short screen
agents_now() { # the agents do not wait for the old alerts and archives: once they are registered, they can be pointed to
  # Wazuh 5.0.4 while the history loads (nothing restarts the manager after them); said when the history comes next
  local rest; rest=$(parts_after agents)
  case ",$rest," in *,alerts,*|*,archives,*) ;; *) return 0;; esac
  WM_REMOTED_PEM="$V5ETC/certs/remoted.pem" python3 "$HERE/report.py" point-now "$IMPORT_HOME/preflight/fleet-facts.json" "$rest" 2>/dev/null || true; }
run_plan() { # the questions, before anything is loaded (a child of the run)
  log "=== PHASE 2 plan BEGIN"
  if part_on settings && [ "$MATCH" = 1 ]; then qstep plan.match "settings: which Wazuh 4.x settings go to each manager" pl_match; fi
  if part_on settings; then qstep plan.settings "settings: compare with the installed Wazuh 5.0.4" pl_settings; fi
  if part_on settings && [ "$CLUSTER" = 1 ]; then local w
    for w in $(nodes_of worker | awk '{print $1}'); do export CL_NODE=$w; qstep "plan.settings.$w" "$w: settings: compare with the installed Wazuh 5.0.4" pl_node_settings; done; fi
  if part_on ruleset; then qstep plan.ruleset "ruleset: convert your rules for the installed Wazuh 5.0.4" pl_ruleset; fi
  qstep_end
  log "=== PHASE 2 plan END"
}
run_import() { # the parts, in the order they depend on each other (a child of the run)
  # B12 (E24-events): the agents come last among the parts that touch the manager. A 4.x agent sends what it kept while
  # Wazuh 4.x was stopped within seconds of connecting, and a Wazuh 5.0.4 manager restart drops what it received in its last
  # ~18 s; the engine also drops what only the person's rules decode until it has synchronized them (about 2 min after
  # they are switched on). So users, settings and the rules first (each restart before any agent can connect), the wait
  # for that synchronization, the agent package location, and the agents last: no manager restart after them.
  log "=== PHASE 3 import BEGIN"
  ! part_on agents || local_agent_out
  if part_on users; then
    step users.api "users: Server API users and roles" im_users_api
    step users.indexer "users: indexer users, roles and mappings" im_users_indexer
    part_end import users
  fi
  if part_on settings && [ "$CLUSTER" = 1 ]; then local w
    done_ settings.done || rm -f "$STATE/settings.convert"   # its candidates are in the file's copy, which every run deletes
    step settings.convert "settings: convert for every manager and check them together" cl_settings_convert
    step settings.apply "settings: convert and apply" cl_settings_master
    for w in $(nodes_of worker | awk '{print $1}'); do export CL_NODE=$w; step "settings.apply.$w" "$w: settings: apply on the worker" cl_settings_worker; done
    step settings.done "settings: what was loaded" cl_settings_done
  elif part_on settings; then step settings.apply "settings: convert and apply" im_settings; fi
  ! part_on settings || part_end import settings
  if part_on ruleset; then
    step ruleset.apply "ruleset: load and check against your old alerts" im_ruleset
    ! { done_ ruleset.activate && rules_off_now_on; } || rm -f "$STATE/ruleset.activate" "$STATE/ruleset.sync"   # asked on since
    step ruleset.activate "ruleset: activate" im_ruleset_activate
    part_end import ruleset
    ! part_on agents || step ruleset.sync "ruleset: wait until the manager uses your rules" im_ruleset_sync
  fi
  if part_on agents; then
    step agents.packages "agents: the manager uses the agent package location, set before the agents come in" im_wpk
    local_agent_wait
    step agents.register "agents: register them with the same IDs and keys" im_agents
    step agents.groups_noagents "agents: groups of a Wazuh 4.x with no agent" im_groups_noagents
    step agents.groups "agents: group files" im_groups_pre
    step agents.check "agents: compare with the file" im_agents_check
    local_agent_back
    part_end import agents
    agents_now
  fi
  if part_on dashboards; then   # before the alerts (E14 gap 4: a failed alerts part lost them); not loaded by an earlier run: tried again
    # this file's dashboards not loaded by an earlier run (none, or the dashboard did not take them): tried again; also
    # when the person names them with --only: an object Wazuh 5.0.4 lost since (the index pattern they read, for
    # example) is sent again, and the tool's record keeps the rest as it is
    if [ -z "$(imported get dashboards | cut -f1)" ] || [ -e "$STATE/dashboards.failed" ] || [ -s "$IMPORT_HOME/dashboards-kept.txt" ] \
       || [ -n "$ONLY" ]; then rm -f "$STATE/dashboards.load"; fi
    step dashboards.load "dashboards: load" im_dashboards; patterns_again >> "$RUNLOG" 2>&1 || true; part_end import dashboards; fi
  if part_on alerts; then
    # a rerun with another --alerts-retention loads again what the earlier retention left out
    if [ -s "$STATE/alerts.retention" ] && [ "$(cat "$STATE/alerts.retention")" != "$(history_retention)" ]; then rm -f "$STATE"/alerts.load "$STATE"/alerts.prove "$STATE"/alerts.on; fi
    step alerts.load "alerts: load" im_alerts_load
    step alerts.prove "alerts: count what was loaded" im_alerts_prove
    step alerts.on "alerts: check who can read them, then show them" im_alerts_on
    part_end import alerts
  fi
  if part_on archives; then
    if [ -s "$STATE/archives.retention" ] && [ "$(cat "$STATE/archives.retention")" != "$(retention_of "$BUNDLE_DIR/archives/retention-4x.json" "$ARCHIVES_RETENTION" archives | sed -n 1p)" ]; then rm -f "$STATE/archives.load"; fi
    step archives.load "archives: load" im_archives; part_end import archives; fi
  log "=== PHASE 3 import END"
}
agents_settle() { # RC 3 testing: a cluster's agents behind a load balancer come back a minute after the last manager
  # restart (their reconnect back-off). While some agent not connected yet has nothing to change on it (report.py
  # agents-wait), the agents are read again every 10 s, AGENTS_SETTLE seconds at most (60), so the last lines see them back
  [ "$CLUSTER" = 1 ] && [ -s "$STATE/agents.now" ] || return 0
  local t=0 max="${AGENTS_SETTLE:-60}" w
  while :; do
    w=$(WM_HOST_ADDRS="${WM_HOST_ADDRS:-}" python3 "$HERE/report.py" agents-wait "$IMPORT_HOME/preflight/fleet-facts.json" "$STATE/agents.now" "${NODES_FILE:-}" "$V5ETC/certs/remoted.pem" 2>/dev/null) || w=""
    [ -n "$w" ] || break
    if [ "$t" -ge "$max" ]; then log "agents: still not connected after ${t}s, with nothing to change on them: $w" >> "$RUNLOG"; break; fi
    [ "$t" != 0 ] || log "agents: not connected yet, with nothing to change on them: $w; read again for up to ${max}s" >> "$RUNLOG"
    sleep 10; t=$((t + 10))
    V5_API_PASSWORD="$(api5pw)" python3 "$HELPER" agents-state "$STATE/agents.now.new" >> "$RUNLOG" 2>&1 && mv -f "$STATE/agents.now.new" "$STATE/agents.now" || { rm -f "$STATE/agents.now.new"; break; }
  done; }
import_summary() { # the last lines: what was loaded, what was not and why, where to look in the dashboard
  # the names the agents dial that resolve to an address of this machine are this machine's too (RC 3: agents on a DNS
  # name of this host were told to point their address)
  WM_AGENTS_WAIT="$([ "$CLUSTER" != 1 ] || WM_HOST_ADDRS="${WM_HOST_ADDRS:-}" python3 "$HERE/report.py" agents-wait "$IMPORT_HOME/preflight/fleet-facts.json" "$STATE/agents.now" "${NODES_FILE:-}" "$V5ETC/certs/remoted.pem" 2>/dev/null || true)" \
  WM_AGENTS_MOVE="$([ "$CLUSTER" != 1 ] || WM_HOST_ADDRS="${WM_HOST_ADDRS:-}" python3 "$HERE/report.py" agents-wait "$IMPORT_HOME/preflight/fleet-facts.json" "$STATE/agents.now" "${NODES_FILE:-}" "$V5ETC/certs/remoted.pem" move 2>/dev/null || true)" \
  WM_HOST_ADDRS="${WM_HOST_ADDRS:-} $(python3 "$HERE/report.py" host-names "$IMPORT_HOME/preflight/fleet-facts.json" 2>/dev/null || true)" \
  python3 -I - "$BUNDLE_DIR/FORMAT.json" "$PARTNOTES" "${PARTS_ASKED:-$PARTS_SEL}" "$CLUSTER" "${NODES_FILE:-}" "$IMPORT_HOME/imported.json" "$STATE" \
    "$IMPORT_HOME/preflight/fleet-facts.json" "$(python3 "$HERE/report.py" agent-address "$IMPORT_HOME/preflight/fleet-facts.json" "$V5ETC/certs/remoted.pem" 2>/dev/null || host_ip)" <<'PY'
import json, os, re, sys
f = json.load(open(sys.argv[1])); notes = sys.argv[2]; sel = sys.argv[3].split(); cluster = sys.argv[4] == "1"
def pattern(part):
    try:
        return open(os.path.join(sys.argv[7], part + ".pattern")).read().strip() == "made"
    except OSError:
        return True    # a run before this record: the pattern of the 4.x dashboards
try:   # E14-new J: a part an earlier run of this same file loaded keeps its line in the summary
    allrec = json.load(open(sys.argv[6]))
    rec = {k: v for k, v in allrec.items() if v.get("export_id") == f.get("export_id")}
except (OSError, ValueError, AttributeError):
    allrec, rec = {}, {}
words = {"agents": "Agents", "users": "Users", "settings": "Settings", "ruleset": "Your rules", "dashboards": "Dashboards",
         "alerts": "Old alerts", "archives": "Archives"}
done, skip, nope, earlier, other_file = [], [], [], [], set()
MARK = {"agents": "agents.register", "users": "users.api", "settings": "settings.apply", "ruleset": "ruleset.apply",
        "dashboards": "dashboards.load", "alerts": "alerts.on", "archives": "archives.load"}
for k in ("agents", "users", "settings", "ruleset", "dashboards", "alerts", "archives"):
    infile = (f["parts"].get(k) or {})
    p = os.path.join(notes, k + ".json")
    n = json.load(open(p)) if os.path.isfile(p) else ({"carried": True, "summary": rec[k]["summary"], "earlier": True} if k in rec else None)
    if k not in sel and (allrec.get(k) or {}).get("summary"):
        # a part an earlier import loaded keeps its line, and its place to look, on a run that did not take it (--only),
        # as the To do list keeps its lines
        s_ = re.sub(r"; the manager restarted [^;]*? to take them(?: \(connected agents reconnect within seconds\))?", "", allrec[k]["summary"])
        if allrec[k].get("export_id") != f.get("export_id"):
            other_file.add(k)
            if infile.get("carried"):     # an older file's: this file's copy of the part is not in Wazuh 5.0.4
                s_ += " (from another file%s; this file's copy is not loaded)" % (
                    ", exported %s" % allrec[k]["file_created"].replace("T", " ").replace("Z", " UTC") if allrec[k].get("file_created") else "")
        earlier.append((k, s_))
    elif k not in sel:
        # E15-cluster-deb: --only lists what this run was asked for, and a part left out only while nothing loaded it yet
        if not infile.get("carried"):
            nope.append((k, "not in the file: %s" % (infile.get("summary") or "not exported")))
        elif not allrec.get(k):
            nope.append((k, "not loaded yet: not asked for in this run (--only)"))
    elif not infile.get("carried"):
        nope.append((k, "not in the file: %s" % (infile.get("summary") or "not exported")))
    elif n and n.get("carried") is True and n.get("earlier"):
        # E17 (S5, C9): loaded by an earlier run of this file: said so, and without that run's restarts
        earlier.append((k, re.sub(r"; the manager restarted [^;]*? to take them(?: \(connected agents reconnect within seconds\))?", "", n.get("summary", ""))))
    elif n and n.get("carried") is True:
        done.append((k, n.get("summary", "")))
    elif n and n.get("summary"):
        (skip if "unchanged" in n["summary"] else nope).append((k, n["summary"]))
    elif n is None and allrec.get(k) and os.path.exists(os.path.join(sys.argv[7], MARK.get(k, k))) \
            and not os.path.exists(os.path.join(sys.argv[7], k + ".failed")):
        # E16-aio-same A6: a part an earlier run of this file found unchanged (its step is done, it left no record of this
        # file): said as such, not left out of the summary
        skip.append((k, "unchanged since the import of %s" % allrec[k].get("at", "an earlier import")))
if any(k == "alerts" for k, _ in done + earlier):   # a dashboards line recorded before the old alerts were on
    done, earlier = [[(k, s.replace("; they show your old alerts once those are loaded (import the alerts part)", "; reading your old alerts"))
                      for k, s in x] for x in (done, earlier)]
if done:
    print("Loaded:")
    for k, s in done:
        print("   %s: %s" % (words[k], s))
for head, mine in (("Loaded by an earlier run of this file:", True), ("Loaded by an earlier import:", False)):
    these = [(k, s) for k, s in earlier if (k not in other_file) == mine]
    if these:
        print(head)
        for k, s in these:
            print("   %s: %s" % (words[k], s))
for k, s in skip:
    print("   %s: %s" % (words[k], s))
if nope:
    print("Not loaded:")
    for k, s in nope:
        print("   %s: %s" % (words[k], s))
print("Where to look in the Wazuh 5.0.4 dashboard:")
try:    # E16 (D7, A5): where the agents are now, read from Wazuh 5.0.4 at the end of this run
    now = json.load(open(os.path.join(sys.argv[7], "agents.now")))
except (OSError, ValueError):
    now = None
if any(k == "agents" for k, _ in done + earlier):
    mine = set()
    if cluster:
        m = [n for n in json.load(open(sys.argv[5]))["nodes"] if n["role"] in ("master", "worker")]
        mine = {str(x).lower() for n in m for x in (n.get("name"), n.get("address")) if x}
        where = "point the address they use to its managers (%s)" % ", ".join("%s %s" % (n["name"], n["address"]) for n in m)
    else:
        where = "point the address they use to this machine%s" % (" (%s)" % sys.argv[9] if len(sys.argv) > 9 and sys.argv[9] else "")
    if now is None:
        print("   Agents: Agents management > Summary. They show as disconnected until they reach this %s: %s." % ("cluster" if cluster else "manager", where))
    else:
        # E17-cluster-deb C3: an agent registered on Wazuh 5.0.4 that never connected to it, but was connected to Wazuh 4.x when
        # the file was made, still reports to 4.x: said with where to point it (before: "3 never connected" only)
        try:
            facts = json.load(open(sys.argv[8])).get("agents", {})
        except (OSError, ValueError, IndexError):
            facts = {}
        on4x = [i for i in now["never"] if (facts.get(i) or {}).get("status") == "active"]
        now["never"] = [i for i in now["never"] if i not in on4x]
        # the same machine: the agents that used only this machine's addresses on Wazuh 4.x have nothing to point
        # a cluster on the same hosts: the managers' own names and addresses
        here = {h.lower() for h in os.environ.get("WM_HOST_ADDRS", "").split()} | mine
        # RC 3 testing: a cluster's agents on an address the Wazuh 5.0.4 certificate carries (on the same hosts) or that
        # other agents already came back through (a load balancer) have nothing to change either (report.py agents-wait)
        okw = set(os.environ.get("WM_AGENTS_WAIT", "").split()) if cluster else set()
        # #1356: on new hosts, the ones only the certificate relates to Wazuh 5.0.4: their address may have to be moved
        mv = set(os.environ.get("WM_AGENTS_MOVE", "").split()) & set(on4x + now["disconnected"]) if cluster else set()
        on4x, now["disconnected"] = [i for i in on4x if i not in mv], [i for i in now["disconnected"] if i not in mv]
        wait, same = on4x + now["disconnected"], False
        if wait and (here or okw) and all(i in okw or ((facts.get(i) or {}).get("dialed") and all(str(d).lower() in here for d in facts[i]["dialed"])) for i in wait):
            beyond = [i for i in wait if not ((facts.get(i) or {}).get("dialed") and all(str(d).lower() in here for d in facts[i]["dialed"]))]
            where = ("they already use the address of this cluster, nothing to change on them" if cluster and beyond else
                     "they already use the addresses of its managers, nothing to change on them" if cluster else
                     "they already use the address of this machine%s, nothing to change on them" % (" (%s)" % sys.argv[9] if len(sys.argv) > 9 and sys.argv[9] else ""))
            now["disconnected"], on4x, same = wait, [], True
        try:
            open(os.path.join(sys.argv[7], "agents.on4x"), "w").write("%d\n" % len(on4x + sorted(mv)))
        except OSError:
            pass
        n5, n4, nd = len(now["on5"]), len(now["on4"]), len(now["disconnected"])
        said = []
        if mv:
            to = sorted({str(d) for i in mv for d in (facts.get(i) or {}).get("dialed") or []})
            said.append("%d not connected yet: point %s to this cluster if %s still lead%s to Wazuh 4.x" % (
                len(mv), ", ".join(to), "it" if len(to) == 1 else "they", "s" if len(to) == 1 else ""))
        if on4x and not same and okw & set(on4x):     # the agents of the cluster's own addresses, apart from the others
            w8 = [i for i in on4x if i in okw]
            on4x = [i for i in on4x if i not in okw]
            said.append("%d not connected yet: %s already use%s the address of this cluster, nothing to change on %s" % (
                len(w8), "it" if len(w8) == 1 else "they", "s" if len(w8) == 1 else "", "it" if len(w8) == 1 else "them"))
        # RC 3 testing: Wazuh 4.x was on this machine (the same machine or the same hosts): it is gone, so its agents do not
        # "still report to Wazuh 4.x"
        src = f.get("source") or {}
        seen = {str(x).lower() for n in src.get("nodes") or [] if isinstance(n, dict) for x in (n.get("name"), n.get("address")) if x}
        seen |= {str(src.get("host")).lower()} if src.get("host") else set()
        seen |= {x.split(".", 1)[0] for x in seen if not re.fullmatch(r"[0-9.:]+", x)}
        mehere = {h.lower() for h in os.environ.get("WM_HOST_ADDRS", "").split()}
        mehere |= {x.split(".", 1)[0] for x in mehere if not re.fullmatch(r"[0-9.:]+", x)}
        gone4 = bool(seen & mehere)
        if on4x:
            said.append(("%d not connected yet: %s" if gone4 else "%d still report%s to Wazuh 4.x: %s") % (
                (len(on4x), where) if gone4 else (len(on4x), "s" if len(on4x) == 1 else "", where)))
        if n5:
            said.append("%s connected and on Wazuh 5.0.4" % ("all %d are" % n5 if not (n4 or nd or now["never"] or on4x or mv or now.get("off5") or now.get("back")) else "%d %s" % (n5, "is" if n5 == 1 else "are")))
        if n4:
            said.append("%d connected, still on Wazuh 4.x" % n4)
        back = now.get("back") or []
        if back:      # E18-cluster-rpm R1: connected to this Wazuh 5.0.4 before (a restart cut them off): nothing to point
            said.append("%d reconnecting by %s (%s connected to Wazuh 5.0.4 a moment ago)" % (
                len(back), "itself" if len(back) == 1 else "themselves", "it was" if len(back) == 1 else "they were"))
        if nd and same:
            said.append("%d not connected yet: %s" % (nd, where))
        elif nd:
            said.append("%d disconnected until %s reach%s this %s: %s" % (nd, "it" if nd == 1 else "they", "es" if nd == 1 else "", "cluster" if cluster else "manager", where))
        off5 = now.get("off5") or []
        if off5:
            said.append("%d on Wazuh 5.0.4 but not connecting (%s): its log on the agent (ossec.log) says why; most often the "
                        "address it uses for the manager is not one the Wazuh 5.0.4 certificate carries" % (len(off5), ", ".join(off5)))
        if now["never"]:
            said.append("%d never connected" % len(now["never"]))
        s = "; ".join(said) or "no agent"
        print("   Agents: Agents management > Summary. %s." % (s[:1].upper() + s[1:]))
if any(k == "alerts" for k, _ in done + earlier):
    print("   Old alerts: Discover, index pattern wazuh-findings-v5*-legacy-4x%s." % ("" if pattern("alerts") else
          " (the dashboard did not take it: add it in Dashboards Management > Index patterns)"))
if any(k == "archives" for k, _ in done + earlier):
    print("   Archives: Discover, index pattern wazuh-legacy-4x-archives-*%s." % ("" if pattern("archives") else
          " (the dashboard did not take it: add it in Dashboards Management > Index patterns, time field timestamp)"))
if any(k == "dashboards" for k, _ in done + earlier):
    print("   Your dashboards: Dashboards, under their 4.x names.")
if any(k == "ruleset" for k, _ in done + earlier):
    # a migrated rule's findings go to the findings index of its integration's category (the "other" one for a
    # rule on a decoder of yours, "system-activity" for one on the sshd or sudo stock rules); each carries the tag
    # wazuh4.rule.<its 4.x ID>
    print("   Findings of your own rules: Threat Hunting > Findings, search wazuh.rule.tags: wazuh4.rule.* (one rule: wazuh4.rule.ID, its Wazuh 4.x ID).")
PY
}
im_find_file() { # the export file to import: the one given; with none given, or a bare name that is not in this folder, the
  # one found in this folder, in /root or in a user's home (export_file.py find-export: newest first; several are asked
  # by number in a terminal). The file found is said, with its whole place, which the later commands repeat
  local out rc name=""
  if [ -n "$IN_FILE" ]; then
    [ ! -f "$IN_FILE" ] || return 0
    case "$IN_FILE" in */*) return 0;; esac   # a place given: taken as it is (refused below when it is not a file)
    name=$IN_FILE; fi
  set +e; out=$(python3 "$HERE/export_file.py" find-export ${name:+--name "$name"} $([ "$NX_PROMPT" = 0 ] || echo --ask)); rc=$?; set -e
  case "$rc" in
    0) IN_FILE=$out
       if [ -n "$name" ]; then say "$name is not in this folder: importing $IN_FILE"; else say "Importing the export file found here: $IN_FILE"; fi;;
    1) if [ -n "$name" ]; then refuse "$name is not in this folder, in /root or in a user's home: give it with the folder you copied it to: sudo $ME import FOLDER/$name"; fi
       refuse "no export file was given, and none (wazuh-export-*.tar.gz.gpg) is in $out. Give it with the folder you copied it to: sudo $ME import FOLDER/wazuh-export-HOST-TIME.tar.gz.gpg";;
    130) echo "Stopped: nothing was changed."; exit 130;;
    *) refuse "several export files were found, newest first: $(sed 's/^ *//' <<<"$out" | paste -sd ';' | sed 's/;/; /g'). Give the one to import: sudo $ME import FILE";;
  esac; }
cmd_import() {
  # as root first, before any other check, as the export
  [ "$(id -u)" = 0 ] || [ -n "$R" ] || { echo "Not started: run the import as root (sudo $ME import $([ "$UPGRADE" = 1 ] && echo --upgrade-agents || echo FILE)). Nothing was changed."; exit 2; }
  container_check
  installed_check import
  py_check
  [ -z "$OUT_FILE" ] || refuse "import takes no -o; give the export file: $ME import FILE"
  [ "$UPGRADE" = 0 ] || [ "$RULES_ON" = 0 ] || refuse "run --rules-on and --upgrade-agents one at a time"
  if [ "$UPGRADE" = 1 ]; then cmd_upgrade_agents; fi
  if [ "$RULES_ON" = 1 ]; then cmd_rules_on; fi
  im_find_file
  IN_GIVEN="$IN_FILE"; export IN_GIVEN    # E17-aio-same S3: the file as the person gave it, for the commands said
  IN_FILE=$(readlink -m "$IN_FILE"); export IN_FILE
  [ -f "$IN_FILE" ] || refuse "$IN_FILE is not a file"
  PARTS_SEL=$(python3 "$HERE/export_file.py" parse-only "$ONLY" 2>&1) || refuse "${PARTS_SEL#REFUSED: }"
  mkdir -p "$WAZUH_MIGRATE_HOME" "$IMPORT_HOME"; chmod 700 "$WAZUH_MIGRATE_HOME" "$IMPORT_HOME"
  BUNDLE_DIR="$IMPORT_HOME/file"; LOGS="$IMPORT_HOME/logs"; JOURNAL="$IMPORT_HOME/journal.ndjson"
  mkdir -p "$LOGS"; local n=1; while [ -e "$(printf '%s/run-%02d.log' "$LOGS" "$n")" ]; do n=$((n + 1)); done
  RUNLOG=$(printf '%s/run-%02d.log' "$LOGS" "$n"); : > "$RUNLOG"; chmod 600 "$RUNLOG"
  STATE="$IMPORT_HOME/state/pending"; RESULTS="$IMPORT_HOME/results"; PARTNOTES="$IMPORT_HOME/parts.$n"
  mkdir -p "$STATE" "$RESULTS"; export BUNDLE_DIR LOGS JOURNAL RUNLOG STATE RESULTS PARTNOTES PARTS_SEL
  run_lock "$IMPORT_HOME"
  trap 'import_cleanup' EXIT
  detail "Importing a Wazuh 4.x export into this Wazuh 5.0.4."
  detail "The whole output of this run is written to $RUNLOG"
  ( im_check ) >> "$RUNLOG" 2>&1 || { local rc=$?; say_refusal "$RUNLOG"; exit "$rc"; }
  [ "$(cat "$IMPORT_HOME/deployment" 2>/dev/null)" != cluster ] || CLUSTER=1
  NOTHING="Nothing was loaded."; export CLUSTER NOTHING
  # this machine's addresses and names: agents that used one of them on Wazuh 4.x need nothing pointed (the same machine)
  WM_HOST_ADDRS="$(host_ips) $(host_short) $(host_fqdn)"; export WM_HOST_ADDRS
  # with their networks: the address to offer the agents is one on the network their connections came from
  WM_HOST_NETS="$(host_nets)"; export WM_HOST_NETS
  # a copy of an earlier file's content left by a cut run is deleted first
  [ ! -d "$BUNDLE_DIR" ] || swept || true
  mkdir -p "$BUNDLE_DIR"; chmod 700 "$BUNDLE_DIR"
  detail "== Opening the export file"
  local rc=0 out
  if [ -z "$PASSFILE" ] && [ -n "$(ls -A "$IMPORT_HOME/state" 2>/dev/null | grep -v -e '^pending$' -e '^run.pid$' -e '^agents$' || true)" ]; then
    detail "   The passphrase is asked on every run: the file's content is never kept unencrypted between runs (--passphrase-file FILE reads it from a file)."; fi
  local try
  for try in 1 2 3; do   # E14: a mistyped passphrase is asked again (three tries), not the whole command
    set +e; im_open 2>&1 | relay "$LOGS/open.out"; rc=${PIPESTATUS[0]}; set -e
    out=$(cat "$LOGS/open.out" 2>/dev/null || true); rm -f "$LOGS/open.out"
    if [ "$rc" = 2 ] && [ -z "$PASSFILE" ] && [ "$try" -lt 3 ] && grep -q '^REFUSED: the passphrase is not the one' <<<"$out"; then
      say "   That passphrase does not open this file: try again ($try of 3 tries used)."; continue; fi
    break
  done
  if [ "$rc" != 0 ]; then
    say "The file was not imported: $(grep -h '^REFUSED: ' <<<"$out" | tail -n1 | sed 's/^REFUSED: //' || echo "see $RUNLOG")"
    if grep -q '^REFUSED: the passphrase is not the one' <<<"$out"; then    # what to do next, true on either path
      if [ -n "$PASSFILE" ]; then say "   Put in $PASSFILE the passphrase given at the export, then run the same command again."
      else say "   Run the same command again and type the passphrase given at the export."; fi
      say "   If that passphrase is lost, the file cannot be opened: while Wazuh 4.x is still installed, export again with a new one. If the copy may be damaged, copy the file again from where you kept it."; fi
    [ "$rc" = 130 ] && exit 130; exit 2; fi
  # each file has its own record of the steps done: a rerun of the same file goes on where it stopped
  local eid; eid=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("export_id","unknown"))' "$BUNDLE_DIR/FORMAT.json")
  STATE="$IMPORT_HOME/state/$eid"; mkdir -p "$STATE"; rm -rf "$IMPORT_HOME/state/pending"; export STATE
  rm -f "$STATE/agents.reload"     # said by the run that writes the agents only
  python3 -I - "$BUNDLE_DIR/FORMAT.json" "$PARTS_SEL" <<'PY' | detail_lines
import json, sys
f = json.load(open(sys.argv[1])); sel = sys.argv[2].split()
c = [k for k in sel if (f["parts"].get(k) or {}).get("carried")]
miss = [k for k in sel if not (f["parts"].get(k) or {}).get("carried")]
print("   The file: Wazuh %s on %s, exported %s. Parts to load: %s." % (f["source"].get("version"), f["source"].get("host", "?"),
      f.get("created", "?").replace("T", " ").replace("Z", " UTC"), ", ".join(c) or "none"))
if miss:
    print("   Not in the file: %s." % ", ".join(miss))
PY
  # B10 (J-C mock-up): the short screen's first line, once the file is open (its content is encrypted until then)
  brief "$(python3 -I -c 'import json,sys; f=json.load(open(sys.argv[1])); s=f.get("source") or {}; print("Importing Wazuh %s from %s (exported %s)" % (s.get("version", "4.x"), s.get("host", "?"), (f.get("created") or "?").replace("T", " ")[:16]))' "$BUNDLE_DIR/FORMAT.json")"
  # a cluster's file, or a cluster here: which 4.x manager's settings go to which Wazuh 5.0.4 manager (B2)
  if [ "$CLUSTER" = 1 ] || [ "$(python3 -I -c 'import json,sys; print((json.load(open(sys.argv[1])).get("source") or {}).get("deployment", ""))' "$BUNDLE_DIR/FORMAT.json")" = cluster ]; then MATCH=1; fi
  export MATCH
  [ "$CLUSTER" != 1 ] || cl_setup5
  PARTS_ASKED="$PARTS_SEL"; export PARTS_ASKED   # what the person asked for; PARTS_SEL: of those, what the file carries
  PARTS_SEL=$(python3 -I -c 'import json,sys; f=json.load(open(sys.argv[1])); print(" ".join(k for k in sys.argv[2].split() if (f["parts"].get(k) or {}).get("carried")))' "$BUNDLE_DIR/FORMAT.json" "$PARTS_SEL"); export PARTS_SEL
  if part_on ruleset; then inputs_or_ask RMIG_DIR; fi
  AUTO_LOG="$IMPORT_HOME/answers-by-tool.txt"; export AUTO_LOG   # B10 (J-A): the answers the tool took, for the report
  # rules this file loaded before, whose answers changed since (a field mapped in the decisions file, or the answer for
  # the 4.x stock content a rule builds on): converted, loaded and checked again
  if part_on ruleset && [ -e "$STATE/ruleset.apply" ] && [ -n "$(imported get ruleset | cut -f1)" ] \
     && [ "$(imported get ruleset | cut -f1)" != "$(part_digest ruleset)" ]; then
    log "your answers about the rules (their fields, or the stock content they build on) changed since this file's rules were loaded: they are converted and loaded again" >> "$RUNLOG"
    rm -f "$STATE/plan.ruleset" "$STATE/ruleset.apply" "$STATE/ruleset.activate" "$STATE/ruleset.sync" "$STATE/ruleset.skip"; fi
  trap 'import_interrupted' INT
  im_limits_early
  run_rounds __plan
  run_rounds __import
  # E16 (D7, A5): the last lines about the agents say where they are now (connected, on Wazuh 5.0.4, disconnected)
  rm -f "$STATE/agents.now" "$STATE/agents.on4x" "$STATE/agents.known" "$STATE/end-line.txt"
  if part_on agents && ! noagents; then
    V5_API_PASSWORD="$(api5pw)" python3 "$HELPER" agents-state "$STATE/agents.now" >> "$RUNLOG" 2>&1 || rm -f "$STATE/agents.now"
    agents_settle
  elif ! noagents && python3 -I -c 'import json,sys; sys.exit(0 if ((json.load(open(sys.argv[1])).get("parts") or {}).get("agents") or {}).get("carried") else 1)' "$BUNDLE_DIR/FORMAT.json" 2>/dev/null; then
    # the file's agents, not taken by this run (--only): which of them Wazuh 5.0.4 already has (an earlier import's), so the
    # last lines never call working agents unknown
    V5_API_PASSWORD="$(api5pw)" python3 "$HELPER" agents-state "$STATE/agents.known" >> "$RUNLOG" 2>&1 || rm -f "$STATE/agents.known"; fi
  # B10 (J-C): the long lines (what was loaded, where to look, the copies kept) go to the report and the long output;
  # the short screen ends with "Import finished.", one "To do later" list and the report's name
  local noag=0; ! noagents || noag=1
  import_summary > "$STATE/summary.txt" 2>> "$RUNLOG" || true
  : > "$STATE/finish-notes.txt"
  if part_on ruleset; then   # custom rules left out by an answer, and items the ruleset tool found nothing to migrate in
    python3 "$HERE/next_flow.py" finish-notes "$MIGRATION_DECISIONS" > "$STATE/finish-notes.all" 2>/dev/null || true
    grep -v '^Not migrated' "$STATE/finish-notes.all" > "$STATE/finish-notes.txt" || true; fi
  # E14-new M: the copies the import kept of files it replaced on Wazuh 5.0.4, named (root only), never left unsaid
  local kept=() k
  for k in $V5ETC/authd.pass.pre-migration* $V5/api/configuration/security/rbac.db.pre-migration $V5/api/configuration/security/rbac.db.before-import-*; do [ ! -e "$k" ] || { chmod 600 "$k" 2>/dev/null || true; chown root:root "$k" 2>/dev/null || true; kept+=("${k#$R}"); }; done
  rm -f "$STATE/todo-short.txt"
  WM_TOOL_FP="$(tool_fingerprint)" WM_SELF_CMD="$ME" WM_HOST_IP="$(host_ip)" WM_IDX_HOST="$(idxhost 2>/dev/null || true)" WM_REMOTED_PEM="$V5ETC/certs/remoted.pem" python3 "$HERE/report.py" import-end "$STATE/summary.txt" ${kept[@]+"${kept[@]}"} > "$STATE/todo.txt" 2>> "$RUNLOG" || true
  # the decrypted copy of the file goes before the last lines (its lines belong to the long output)
  cp -f "$BUNDLE_DIR/FORMAT.json" "$STATE/format.json" 2>/dev/null || true   # what the file holds (no secret), for the lines below
  local secret=0; swept || secret=1
  detail_lines < "$STATE/summary.txt"
  if part_on ruleset; then grep -E '^(Not migrated|Not needed)' "$STATE/finish-notes.all" 2>/dev/null | sed 's/^/   /' | detail_lines || true; fi
  python3 -I - "$STATE/format.json" "${PARTS_ASKED:-}" <<'PY' 2>/dev/null | brief_lines || true
import json, sys
f = json.load(open(sys.argv[1]))
for k in sys.argv[2].split():
    if not (f["parts"].get(k) or {}).get("carried"):
        print("  %-13s not in the file" % {"agents": "Agents", "users": "Users", "settings": "Settings", "ruleset": "Your rules",
                                            "dashboards": "Dashboards", "alerts": "Old alerts", "archives": "Archives"}[k])
PY
  # RC 3 test (slot 13): --ask on a file every step of which an earlier run did asked nothing, skipped every step and
  # said "done", with no word that --ask changed nothing
  if [ "${ASK_GIVEN:-0}" = 1 ] && ! grep -q '^\[[^]]*\]   step  ' "$RUNLOG" 2>/dev/null; then
    say "Nothing was asked: every step of this file was done by an earlier run."; fi
  # RC 3 test (slot 13): a rule left out stays out on a rerun with the same answers (the rules are not converted again);
  # the way to bring it back is its answer in the decisions file, said when this run converted nothing
  if part_on ruleset && { [ -e "$STATE/ruleset.skip" ] || ! grep -q '^\[[^]]*\]   step  ruleset: convert' "$RUNLOG" 2>/dev/null; } \
     && [[ "$(not_migrated_words)" == *" left out"* ]]; then
    say "Your rules were not converted again: the file and your answers are as at the last import. To bring back a rule left out: change its answer in $MIGRATION_DECISIONS, \"ruleset\" > \"stock\", then run: sudo $ME import ${IN_FILE:-FILE} --only ruleset"; fi
  # every part of this file that no run of it loaded is named in the last line (report.py import-end writes it)
  if [ -s "$STATE/end-line.txt" ]; then say "$(head -n1 "$STATE/end-line.txt")"
  elif grep -q '^Your agents are not loaded yet' "$STATE/todo.txt" 2>/dev/null; then say "Import finished, except your agents: they are not loaded yet (see To do later)."
  else say "Import finished."; fi
  [ ! -e "$STATE/agents.reload" ] || say "Each Wazuh 4.x agent reloads once when it first connects, and can lose the events it kept during the stop."
  [ ${#kept[@]} -eq 0 ] || detail "   Kept to go back, root only: $(printf '%s, ' ${kept[@]+"${kept[@]}"} | sed 's/, $//'). Delete them once Wazuh 5.0.4 works as you want."
  if part_on agents && [ "$noag" = 0 ]; then
    local n4="" nd="" nx=0
    # E18-cluster-rpm R1: an agent reconnecting after this run's restart counts as connected for what to do next
    if [ -s "$STATE/agents.now" ]; then read -r n4 nd < <(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(len(d["on4"]) + len(d.get("back") or []), len(d["disconnected"]))' "$STATE/agents.now"); fi
    nx=$(cat "$STATE/agents.on4x" 2>/dev/null || echo 0)
    if [ -n "$n4" ] && [ "$n4" = 0 ] && [ "${nx:-0}" -gt 0 ]; then   # E17 C3: agents to point to Wazuh 5.0.4 first
      detail "   Next: once they show as connected in Wazuh 5.0.4, upgrade them to Wazuh 5.0.4: sudo $ME import --upgrade-agents"
      detail "   Until then they keep working as Wazuh 4.x agents."
    elif [ -z "$n4" ]; then
      detail "   Next: once your agents show as connected, upgrade them to Wazuh 5.0.4: sudo $ME import --upgrade-agents"
      detail "   Until then they keep working as Wazuh 4.x agents."
    elif [ "$n4" -gt 0 ]; then
      detail "   Next: upgrade the connected agents to Wazuh 5.0.4: sudo $ME import --upgrade-agents$([ "$nd" = 0 ] || echo " (the disconnected ones once they connect)")"
      detail "   Until then they keep working as Wazuh 4.x agents."
    elif [ "$nd" -gt 0 ]; then
      detail "   Next: once the disconnected agents connect, upgrade them to Wazuh 5.0.4: sudo $ME import --upgrade-agents"
    fi
  fi
  todo_list "$STATE/todo.txt" "To do later:" "$STATE/todo-short.txt"
  say "Details: $IMPORT_HOME/report.md"
  detail "   The whole output of this run: $RUNLOG"
  [ "$secret" = 0 ] || { say "Problem: a copy of a secret was found after the import; see $RUNLOG"; exit 1; }
  exit 0
}
todo_list() { # todo_list <file> <title> [<short file>]: B10 (J-A, J-C): the numbered list of what was not migrated and what to
  # do, one plain line each. J1 (manual test): with a short file, the short screen shows its short lines (each
  # naming where the details are), and the long output and the log every line whole, as report.md has them
  [ -s "$1" ] || return 0
  local l k=0
  if [ -n "${3:-}" ] && [ -s "$3" ]; then
    brief "$2"; while IFS= read -r l; do [ -n "$l" ] || continue; k=$((k + 1)); brief "  $k. $l"; done < "$3"
    k=0; detail "$2"; while IFS= read -r l; do [ -n "$l" ] || continue; k=$((k + 1)); detail "  $k. $l"; done < "$1"
    return 0; fi
  say "$2"; while IFS= read -r l; do [ -n "$l" ] || continue; k=$((k + 1)); say "  $k. $l"; done < "$1"; }
import_cleanup() { # on any exit: the decrypted content of the file does not stay (swept, then removed)
  # As export_cleanup: INT, TERM, HUP and PIPE ignored from here on, the deletions and overwrites first (the input
  # copies, the indexer credentials, the workers' copies of the tool, then the sweep), the line for the person last
  local rc=$? found="" left="" w; trap '' INT TERM HUP PIPE; trap - ERR; set +e   # a failed step never skips the next
  wipe_inputs || left+=" $WAZUH_MIGRATE_HOME/inputs"
  cl_wipe_creds 2>/dev/null || left+=" ${IDXETC:-}"
  if [ -d "${MIG_SECRET_TMP:-}" ]; then   # the private temporary copies (an agent.conf checked, a securityconfig)
    python3 "$HERE/export_file.py" wipe "$MIG_SECRET_TMP" 2>/dev/null; rm -rf "${MIG_SECRET_TMP:?}" 2>/dev/null || left+=" $MIG_SECRET_TMP"; fi
  cl_clean_nodes 2>/dev/null
  for w in "$IMPORT_HOME"/pushed.*; do [ -e "$w" ] && left+=" the tool's folder on ${w##*/pushed.} (/root/wazuh-migrate/node)"; done
  if [ -n "${BUNDLE_DIR:-}" ] && [ -d "$BUNDLE_DIR" ]; then swept || found=1; fi
  rm -f "$IMPORT_HOME/state/run.pid" 2>/dev/null || true
  [ -z "$left" ] || { echo "Problem: could not delete:$left; delete it as root" >&2 2>/dev/null || true; [ "$rc" != 0 ] || rc=1; }
  if [ -n "$found" ]; then
    echo "Problem: a copy of a secret was found after the import; see ${RUNLOG:-the log}" >&2 2>/dev/null || true; [ "$rc" != 0 ] || rc=1; fi
  exit "$rc"
}
when_utc() { # when_utc <epoch>: "02:33 UTC", "tomorrow at 02:33 UTC" or "2026-11-29 at 02:33 UTC" (E17 C4, P6: the day when not today)
  local e=$1 d; d=$(( e / 86400 - $(date +%s) / 86400 ))
  case "$d" in 0) date -u -d "@$e" '+%H:%M UTC';; 1) date -u -d "@$e" '+tomorrow at %H:%M UTC';; *) date -u -d "@$e" '+%Y-%m-%d at %H:%M UTC';; esac 2>/dev/null || echo "its limit"; }
run_lock() { # run_lock <folder> [what]: one run of the tool at a time on a folder; what the running one does is said
  # (E16-cluster-rpm: an import met "another run of this tool (pid N) is working" while the agent upgrade waited hours)
  local f="$1/state/run.pid" p w=""
  mkdir -p "$1/state"; p=$(cat "$f" 2>/dev/null || echo 0); [[ "$p" =~ ^[0-9]+$ ]] || p=0
  if [ "$p" != "$$" ] && [ "$p" -gt 0 ] && kill -0 "$p" 2>/dev/null; then
    w=$(cat "$1/state/run.what" 2>/dev/null || true)
    case "$w" in
      upgrade\ *) say "Not started: the agent upgrade ($ME import --upgrade-agents) is still running. It waits for agents to check in, until $(when_utc "${w#upgrade }") at the latest. Wait for it to end, or stop it with Ctrl-C in its terminal (nothing is lost: run it again later), then run this command again. $NOTHING";;
      *) say "Not started: another run of this tool is still working (it started at $(date -d "@$(stat -c %Y "$f" 2>/dev/null || date +%s)" +%H:%M 2>/dev/null)). Wait for it to end, then run this command again. $NOTHING";;
    esac
    trap - EXIT; exit 2; fi
  echo $$ > "$f"; printf '%s\n' "${2:-run}" > "$1/state/run.what"; }

###################################################################################### --upgrade-agents
fu() { # fleet-upgrade.py with the connection filled in
  local a=(--api https://localhost:55000 --ca $V5ETC/certs/root-ca.pem --fleet-facts "$IMPORT_HOME/preflight/fleet-facts.json" --state "$IMPORT_HOME/fleet/upgrade-state.json"
           --indexer https://$(idxhost):9200 --indexer-ca "${IDX5_CA:-$IDXETC/certs/root-ca.pem}" --manager-log $V5/logs/wazuh-manager.log --tasks-db $V5/queue/tasks/tasks.db)
  [ -z "$WPK_REPO" ] || a+=(--wpk-repo "$WPK_REPO")
  [ -z "${RESULTS:-}" ] || a+=(--never-log "$RESULTS/agents.never-connected.log")   # their lines: the log and report.md
  local na; for na in $NODE_ADDRESSES; do a+=(--node-address "$na"); done
  WAZUH_API_PASSWORD="$(api5pw)" WAZUH_INDEXER_PASSWORD="$(idx5pw)" python3 "$(stagep fleet-upgrade.py)" "$@" ${a[@]+"${a[@]}"}
}
wpk_set() { # wpk_set <repo> <up check>: this manager's <task-manager><wpk_repository>, restarted when it changed
  local repo=$1 up=$2 c=$V5ETC/wazuh-manager.conf rc=0
  python3 "$HELPER" task-manager-repo "$c" "$repo" || rc=$?
  [ "$rc" != 0 ] || return 0; [ "$rc" = 10 ] || return 1
  if [ -x "$V5/bin/wazuh-manager-conf" ] && ! "$V5/bin/wazuh-manager-conf" -f "$c" validate; then
    cp -p "$c.pre-wpk" "$c"; rm -f "$c.pre-wpk"; echo "the Wazuh 5.0.4 configuration check refused <task-manager><wpk_repository>: the earlier file is back"; return 1; fi
  # a failed restart, or a manager that does not come back: the earlier file goes back and the manager restarts on it
  if ! systemctl restart wazuh-manager || ! "$up"; then
    cp -p "$c.pre-wpk" "$c"; rm -f "$c.pre-wpk"
    if systemctl restart wazuh-manager && "$up"; then
      echo "$(host_short): the manager did not come back after the agent package repository was set: the earlier file is back and the manager runs on it"
    else echo "$(host_short): the manager did not come back after the agent package repository was set: the earlier file is back, but the manager does not come up on it either"; fi
    return 1; fi
  rm -f "$c.pre-wpk"   # E14: the copy holds the whole configuration (a webhook URL, ...): not left behind
  echo "$(host_short): the manager restarted with the agent package repository $repo"; }
node_wpk5() { wpk_set "$1" worker5_up; }   # on a Wazuh 5.0.4 worker (migrate.sh __node wpk5 REPO)
wpk_keep() { # E19-cluster-rpm R2: the location kept for the later runs (the next run without --packages stopped again),
  # with where it came from (E20-cluster-rpm J3: a location read from the package list was said "given")
  # The third line: which run set it (import: during the import; upgrade: an --upgrade-agents run). A later run that sets
  # the same location again keeps "import", so the screen keeps saying where it was set first
  local f="$IMPORT_HOME/fleet/packages-location" by="${2:-upgrade}"
  [ "$by" = import ] || { [ "$(sed -n 1p "$f" 2>/dev/null)" = "$1" ] && [ "$(sed -n 3p "$f" 2>/dev/null)" = import ] && by=import; } || true
  mkdir -p "$IMPORT_HOME/fleet"; printf '%s\n%s\n%s\n' "$1" "${WPK_FROM:-given}" "$by" > "$f"; }
ag_wpk_repo() { # Wazuh 5.0.4 refuses an upgrade whose package repository is not its own <task-manager><wpk_repository>
  local repo="$WPK_REPO" n r a out k=0
  case "$([ -z "$repo" ] || python3 "$HELPER" repo-norm "$repo")" in ""|"$WPK_DEFAULT")
    [ -z "$repo" ] || rm -f "$IMPORT_HOME/fleet/packages-location"
    echo "agent upgrade packages: the manager's default repository"; return 0;; esac
  # E20-aio-same: a run with no agent to upgrade never restarts a manager (it restarted one to set the location again)
  if V5_API_PASSWORD="$(api5pw)" python3 "$HELPER" agents-state "$STATE/agents.before" > /dev/null 2>&1 \
     && python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(1 if d.get("on4") or d.get("disconnected") or d.get("back") else 0)' "$STATE/agents.before"; then
    wpk_keep "$repo"; echo "agent upgrade packages: no agent is on Wazuh 4.x, so the manager is left as it is (no restart)"; return 0; fi
  wpk_all "$repo" || return 1
  wpk_keep "$repo"
  # E18-cluster-deb D3: the restart is said (both managers of the lab restarted once, with nothing on screen). B12: the
  # import sets the location before its agents come in, so this restart (agents connected) is only for a location
  # given or found after the import
  [ "$WPK_K" = 0 ] || echo "PACKAGES RESTARTED $WPK_K"; }
wpk_all() { # wpk_all <repo>: <task-manager><wpk_repository> on this manager and on each Wazuh 5.0.4 worker; WPK_K = the managers
  # restarted for it (none when it was set already)
  local repo=$1 n r a out; WPK_K=0
  out=$(wpk_set "$repo" manager5_up) || { printf '%s\n' "$out"; return 1; }
  printf '%s\n' "$out"; ! grep -q 'restarted with the agent package repository' <<<"$out" || WPK_K=$((WPK_K + 1))
  # E15-cluster-deb (blocker): every Wazuh 5.0.4 manager checks the request of its own agents against its own setting: a worker
  # without it refused, and its agents stayed on 4.x. Set on each worker over SSH (the tool copied there, removed at the end)
  if [ "$CLUSTER" = 1 ]; then
    while read -r n r a; do
      [ -n "$n" ] || continue
      [ -e "$IMPORT_HOME/pushed.$n" ] || cl_push "$n" "$a" || { echo "$n: the tool could not be copied to it over SSH"; return 1; }
      out=$(remote "$a" run wpk5 "$repo" < /dev/null) || { printf '%s\n' "$out"; echo "$n: the agent package repository could not be set"; return 1; }
      printf '%s\n' "$out"; ! grep -q 'restarted with the agent package repository' <<<"$out" || WPK_K=$((WPK_K + 1))
    done < <(nodes_of worker)
  fi; }
own_file() { # own_file <path>: owned by the user that runs the tool (root) and writable by nobody else. An artifact_urls.yaml
  # found by itself in the current folder sets where the managers fetch agent packages: taken only then
  local s; s=$(stat -c '%u %a' "$1" 2>/dev/null) || return 1
  [ "${s%% *}" = "$(id -u)" ] && [ $(( 8#${s##* } & 8#022 )) = 0 ]; }
im_wpk() { # B12 (E24-events): the agent package location (--packages, or the artifact_urls.yaml Wazuh 5.0.4 was installed
  # with, in this folder or in /root) set during the import, before any agent can connect: --upgrade-agents then finds
  # it set and restarts no manager while the agents send their events. Nothing found: the manager's own default, nothing
  # to set; anything unclear is left to --upgrade-agents, which says what it needs
  local f="" r; WPK_FROM=given
  if [ -n "$WPK_REPO" ] && [ -f "$WPK_REPO" ]; then f=$WPK_REPO
  elif [ -z "$WPK_REPO" ] && [ -s "$IMPORT_HOME/fleet/packages-location" ]; then
    WPK_REPO=$(head -n1 "$IMPORT_HOME/fleet/packages-location"); WPK_FROM=$(sed -n 2p "$IMPORT_HOME/fleet/packages-location")
  elif [ -z "$WPK_REPO" ]; then for r in "$PWD/artifact_urls.yaml" "$R/root/artifact_urls.yaml"; do [ -s "$r" ] || continue
      if [ "$r" = "$PWD/artifact_urls.yaml" ] && ! own_file "$r"; then echo "agent upgrade packages: $r not taken: root does not own it, or others can write it"; continue; fi
      f=$r; break; done; fi
  if [ -n "$f" ]; then
    r=$(python3 "$HELPER" wpk-repo "$f" 2>&1) || { echo "agent upgrade packages: $f names no single place for them: left to --upgrade-agents"; return 0; }
    WPK_REPO=$r; WPK_FROM=list; fi
  case "$([ -z "$WPK_REPO" ] || python3 "$HELPER" repo-norm "$WPK_REPO")" in ""|"$WPK_DEFAULT")
    echo "agent upgrade packages: the manager's default repository (nothing to set)"; return 0;; esac
  export WPK_FROM
  if ! wpk_all "$WPK_REPO"; then
    echo "WARN  The agent package location could not be set during the import: --upgrade-agents sets it, and restarts the manager once then."
    return 0; fi
  wpk_keep "$WPK_REPO" import
  echo "agent upgrade packages: $WPK_REPO, set before the agents come in ($WPK_K manager restart(s), no agent connected yet)"; }
moved_args() { [ -z "${AGENTS_MOVED:-}" ] || echo "--moved $AGENTS_MOVED"; }
ag_preflight() { mkdir -p "$IMPORT_HOME/fleet"; fu preflight $FLEET_ARGS $(moved_args); }
ag_run() { fu run --report "$IMPORT_HOME/fleet/report.json" $FLEET_ARGS $(moved_args); }
ag_trust() { local i rc
  for i in $(seq 1 "${TRUST_TRIES:-12}"); do
    # RC 3: one refused read of the indexer (HTTP 429, too many requests) ended the tries, and the agents upgraded a
    # moment before were never proven: a failed audit is tried again too
    rc=0; fu trust-audit > "$IMPORT_HOME/fleet/trust-audit.txt" 2>&1 || rc=$?
    if [ "$rc" != 0 ]; then echo "trust audit, try $i: it could not read the indexer (exit $rc): $(tail -n 1 "$IMPORT_HOME/fleet/trust-audit.txt")"
    elif ! grep -q "NO configuration report" "$IMPORT_HOME/fleet/trust-audit.txt"; then break; fi
    [ "$i" = "${TRUST_TRIES:-12}" ] || sleep "${TRUST_WAIT:-15}"
  done
  # B11 (E23-cluster-rpm F7): report.json says what each agent on Wazuh 5.0.4 dials now, from this same audit
  [ ! -s "$IMPORT_HOME/fleet/report.json" ] || python3 "$HERE/report.py" fleet-refresh "$IMPORT_HOME/fleet/report.json" "$IMPORT_HOME/fleet/trust-audit.txt" || true
  cat "$IMPORT_HOME/fleet/trust-audit.txt"; }
ag_gate() { # a verdict for every agent: upgraded, left on 4.x (and why), or failed
  python3 -I - "$IMPORT_HOME/fleet/upgrade-state.json" "$IMPORT_HOME/fleet/trust-audit.txt" "$IMPORT_HOME/preflight/fleet-facts.json" "$ME" "$RESULTS/agents.preflight.log" "$RESULTS/agents.never-connected.log" "$HERE" <<'EOF'
import json, re, sys
sys.path.insert(0, sys.argv[7])
from oneline import vis
st = json.load(open(sys.argv[1])); ags = st.get("agents", {})
# the trust audit's verdict, read where the audit writes it (after the state column): the fields before it are printed by
# the audit with no "=" or "<" in them, and the mode is one the agent documents, else "unknown"
CONFIRMED = re.compile(r"^\d{3,} .* verification_mode=full, CA (set|none), dials ")
# E19-cluster-rpm R1: the upgrade's state keeps "upgraded" from an earlier run, so a run that upgraded nothing said
# "upgraded" for every agent. This run's preflight read each agent's version from Wazuh 5.0.4 before any request: those
# already on Wazuh 5.0.4 then were upgraded by an earlier run (or were never on 4.x)
before = set()
try:
    for l in open(sys.argv[5]):
        m = re.search(r"already on target: (.*)$", l)
        if m:
            before = {x for x in re.split(r"[ ,]+", m.group(1).strip()) if re.fullmatch(r"\d{3,}", x)}
            break
except (OSError, IndexError):
    pass
earlier = set()
try:
    facts = json.load(open(sys.argv[3])).get("agents", {})
except (OSError, ValueError):
    facts = {}
for i, f in facts.items():
    if i != "000" and i not in ags:
        ags[i] = {"name": f.get("name", ""), "state": "skipped", "reason": "not in this run's selection: still on 4.x"}
trust = {}
for l in open(sys.argv[2]):
    m = re.match(r"^(\d{3,})\s", l)
    if m: trust[m.group(1)] = l.rstrip()
upgraded, left, bad, never = {}, {}, {}, {}
cert_gap = set()
CERT_GAP = re.compile(r"<-- dials (\S+), not in the listener certificate of node\(s\) (\S+?)(?: \(carried by node\(s\) (\S+?)\))?(?=\s|$)")
PLAIN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")     # an address or a node name that may go into a command


def cert_gap_words(t, me):
    """The agent's line when the trust audit says an address it uses (NAT, public, DNS) is not in the certificate of every
    node it may reach: the fix, with its command. A command is given only with an address and node names that are plain
    (an address the agent reported can hold anything else)."""
    parts = []
    for m in CERT_GAP.finditer(t):
        addr, without, has = m.group(1), m.group(2).split(","), m.group(3).split(",") if m.group(3) else []
        plain = PLAIN.match(addr) and all(PLAIN.match(n) for n in without + has)
        guide = "(migration guide, \"Adding an address to the Wazuh manager certificate\"), then run: sudo %s import --upgrade-agents" % me
        if len(has) == 1 and plain:
            parts.append("%s is not in every node's certificate: it is in node %s's only. If %s leads to %s only, run: sudo %s "
                         "import --upgrade-agents --node-address %s=%s; else add %s to the certificate of %s %s"
                         % (addr, has[0], addr, has[0], me, has[0], addr, addr, " and ".join(without), guide))
        else:
            parts.append("%s is not in every node's certificate (not in %s's): add it to the certificate of each node it "
                         "leads to %s; when it leads to one node only, also name that node: --node-address NODE=%s"
                         % (addr, " and ".join(without), guide, addr if plain else "ADDRESS"))
    return "upgraded, but " + "; ".join(parts)
# E18-cluster-rpm R2: the reason an upgrade failed is in the agent's upgrade log, not in ossec.log
UPGRADE_LOG = "its upgrade log on the agent says why (/var/ossec/logs/upgrade.log; on Windows, upgrade\\upgrade.log in the agent's folder; on macOS, /Library/Ossec/logs/upgrade.log)"
for i, a in sorted(ags.items()):
    s, t = a.get("state"), trust.get(i, "")
    if (s == "already-target" or (s == "upgraded" and i in before)) and CONFIRMED.match(t) and "<--" not in t:
        upgraded[i] = "already on Wazuh 5.0.4 and connected securely to your manager"     # E18-cluster-rpm R5: an earlier run's
        earlier.add(i)
    elif s in ("upgraded", "already-target"):
        # E17-cluster-deb C5: "it checks it talks to the real manager" was unclear
        if CONFIRMED.match(t) and "<--" not in t: upgraded[i] = "upgraded to Wazuh 5.0.4 and connected securely to your manager"
        elif CONFIRMED.match(t) and t.count("<--") == len(CERT_GAP.findall(t)):
            # an address the agent uses (NAT, public, DNS) is not in the certificate of every node it may reach: the line
            # names the fix (one node named with --node-address, or the address added to the other certificates)
            bad[i] = cert_gap_words(t, sys.argv[4]); cert_gap.add(i)
        else: bad[i] = "upgraded, but it was not seen checking the manager's identity: " + (t.split(None, 4)[-1] if t else "no line in the trust audit")
    elif s in ("upgraded-trust-unconfirmed", "upgraded-not-verifying"):
        bad[i] = "upgraded, but it was not seen checking the manager's identity: " + a.get("reason", "")
    elif s == "upgraded-not-connecting":   # E17-cluster-rpm P4: no code word on screen
        bad[i] = ("installed Wazuh 5.0.4 but does not connect: its log on the agent (ossec.log) says why; most often the address "
                  "it uses for the manager is not one the Wazuh 5.0.4 certificate carries")
    elif s == "failed" and re.search(r"upgrade result error 2\b", a.get("reason", "")) and a.get("dialed") and not a.get("give") \
            and not any("not in the listener certificate" in w for w in a.get("warn") or []):
        # the tool's own check found the address it dials in the certificate: the port is the likely cause, not the certificate
        bad[i] = ("not upgraded, still on Wazuh 4.x: its installer stopped; the address it uses for the manager (%s) is in the "
                  "Wazuh 5.0.4 certificate, so most often it cannot reach the manager on port 1517 (a load balancer, proxy or "
                  "firewall in front of the managers must forward 1517 as well as 1514 and 1515); %s. Next: fix what that log "
                  "says, then run: sudo %s import --upgrade-agents" % (", ".join(a["dialed"]), UPGRADE_LOG, sys.argv[4]))
    elif s == "failed" and re.search(r"upgrade result error 2\b", a.get("reason", "")):
        # E19-cluster-rpm R3: the last line says what to do next (the address the certificate carries, when known)
        # RC 3 test (slot 9): the reason and both ways, as for an agent on a name; the agent reached Wazuh 5.0.4 through
        # that address (it took the upgrade from it), so adding it to the certificate is safe
        dl = ", ".join(a.get("dialed") or [])
        bad[i] = ("not upgraded, still on Wazuh 4.x: its installer stopped; most often the address it uses for the manager%s "
                  "is not in the Wazuh 5.0.4 certificate, or it cannot reach the manager on port 1517; %s. Next: fix what that "
                  "log says. For the certificate: %s, then run again with --agents-moved %s; or, with nothing to change on the "
                  "agent, add %s to the Wazuh 5.0.4 certificate "
                  "(migration guide, \"Adding an address to the Wazuh manager certificate\"), then run again" % (
                      " (%s)" % dl if dl else "", UPGRADE_LOG,
                      "change its manager address to %s" % a["give"] if a.get("give") else "point it at the manager's IP address",
                      i, dl or "the address it uses"))
    elif s == "expired":
        bad[i] = "not upgraded, still on Wazuh 4.x: it did not check in before the request ran out; run the upgrade again once it is connected"
    elif s in ("skipped", "held", "planned") and "never reported to this manager" in a.get("reason", ""):
        never[i] = "never connected, so there is nothing to upgrade (it stays as it is)"   # not "skipped, still on 4.x"
    elif s == "skipped" and a.get("reason", "").startswith("change its manager address"):
        left[i] = "%s; it stays on 4.x until then" % a["reason"]     # E18-cluster-rpm R3: the action first (E20 J1: shorter)
    elif s in ("skipped", "held", "planned") and re.match(r"agent is (disconnected|never_connected)\b", a.get("reason", "")):
        # the planner's own words ("a task waits at most task_ttl ...") are not the person's: what it is and what to run
        left[i] = "not connected to Wazuh 5.0.4 now, still on Wazuh 4.x; once it is connected again, run: sudo %s import --upgrade-agents" % sys.argv[4]
    elif s in ("skipped", "held", "planned"): left[i] = "%s, still on Wazuh 4.x: %s" % ("not upgraded" if s == "skipped" else "not upgraded yet", a.get("reason", "not requested"))
    elif s == "waiting-for-agent": left[i] = "not connected, still on 4.x: its upgrade waits for it to connect (run again once it is back)"
    else: bad[i] = "not upgraded: %s" % (a.get("reason") or s)
# the agents that never connected (thousands, on some fleets): their lines go to the run's log and report.md, and one
# line here says how many; every other agent keeps its own line
nv = []
for i in sorted(ags):
    # one visible line: a state from an older tool may hold an agent's name or reason with line breaks in it
    line = vis("agent %s %-12s %s" % (i, ags[i].get("name", ""), upgraded.get(i) or left.get(i) or bad.get(i) or never.get(i)))
    if i in never:
        nv.append(line)
    else:
        print(line)
if nv:
    with open(sys.argv[6], "a") as fh:
        fh.write("".join(x + "\n" for x in ["== verdicts: the agents that never connected (%d line(s))" % len(nv)] + nv))
    print("%d never connected: nothing to upgrade; the list is in report.md" % len(nv))
late = [i for i, a in sorted(ags.items()) if i in left and (a.get("state") == "waiting-for-agent" or re.search(r"agent is (pending|disconnected)", a.get("reason", "")))]
if late:
    print("not active, still on 4.x: %s: once they are connected, run: sudo %s import --upgrade-agents" % (" ".join(late), sys.argv[4]))
print("gate: %d agent(s): %d upgraded with trust proven, %d left on 4.x, %d never connected, %d failed or unproven %s"
      % (len(ags), len(upgraded), len(left), len(never), len(bad), sorted(bad)))
# RC 3: an agent upgraded but not yet seen checking the manager's identity runs Wazuh 5.0.4: not "a Wazuh 4.x agent"
unproven = sorted(i for i, w in bad.items() if w.startswith("upgraded, but"))
print("gate unproven: %d upgraded, not yet proven %s" % (len(unproven), unproven))
print("gate unproven certificate: %d %s" % (len(cert_gap), sorted(cert_gap)))
print("gate earlier: %d already on Wazuh 5.0.4 before this run %s" % (len(earlier), sorted(earlier)))
# E15-cluster: a failed agent is a verdict, not a failure of this step: the run ends with one line per agent and the
# count (cmd_upgrade_agents exits 1 when any failed or none was upgraded); never the step's source on screen
sys.exit(0)
EOF
}
ag_groups_post() { # per group, once every agent of the group runs Wazuh 5.0.4: the post-upgrade group files
  [ -d "$IMPORT_HOME/groups4" ] || { echo "no group pass to run"; return 0; }
  # the agents' versions go through a file: with thousands of agents they are more than one argument may hold (128 KiB)
  wait_api5; local v="$IMPORT_HOME/fleet/group-versions.json"; mkdir -p "$IMPORT_HOME/fleet"
  python3 "$HELPER" group-versions > "$v" || return 1
  python3 "$(stagep settings_stage.py)" groups --phase post-upgrade --groups "$IMPORT_HOME/groups4" --decisions "$MIGRATION_DECISIONS" \
    --work "$IMPORT_HOME/groups-post" --shared "$V5ETC/shared" --versions-file "$v"
}
ag_feed() { if [ "$FEED_WAIT_MAX" = 0 ]; then python3 "$HELPER" feed-status "$V5/logs/wazuh-manager.log" || true; return 0; fi
  python3 "$HELPER" feed-wait "$V5/logs/wazuh-manager.log" "$FEED_WAIT_MAX" "$V5ETC/wazuh-manager.conf"; }
run_upgrade() {
  log "=== PHASE 4 agents BEGIN"
  rm -f "$STATE"/agents.*   # every run asks again for the agents still on 4.x (the upgrade's own state keeps the finished ones)
  rm -f "$RESULTS/agents.never-connected.log"
  step agents.repo      "agents: the manager uses the agent package repository the upgrade names" ag_wpk_repo
  step agents.preflight "agents: preflight (read-only)" ag_preflight
  step agents.run       "agents: upgrade in waves" ag_run
  step agents.trust     "agents: trust audit from the indexer" ag_trust
  step agents.feed      "agents: the vulnerability feed" ag_feed
  step agents.gate      "agents: a verdict for every agent" ag_gate
  step agents.groups_post "agents: group files for the groups whose agents all run Wazuh 5.0.4" ag_groups_post
  log "=== PHASE 4 agents END"
}
cmd_upgrade_agents() {
  [ -z "$IN_FILE" ] || refuse "--upgrade-agents takes no file: it works on the agents an earlier import registered"
  if [ ! -s "$IMPORT_HOME/preflight/fleet-facts.json" ]; then   # plain words, no time stamp: the person reads this line
    echo "Not started: your agents are not loaded on this machine yet, so there is nothing to upgrade. Load them first:" \
         "sudo $ME import FILE --only agents (FILE: your export file), then run this again. Nothing was changed."
    exit 2; fi
  LOGS="$IMPORT_HOME/logs"; JOURNAL="$IMPORT_HOME/journal.ndjson"; STATE="$IMPORT_HOME/state/agents"; RESULTS="$IMPORT_HOME/results"
  mkdir -p "$LOGS" "$STATE" "$RESULTS"; local n=1; while [ -e "$(printf '%s/run-%02d.log' "$LOGS" "$n")" ]; do n=$((n + 1)); done
  RUNLOG=$(printf '%s/run-%02d.log' "$LOGS" "$n"); : > "$RUNLOG"; chmod 600 "$RUNLOG"
  BUNDLE_DIR="$IMPORT_HOME/file"; PARTNOTES="$IMPORT_HOME/parts.$n"; PARTS_SEL=""
  export LOGS JOURNAL STATE RESULTS RUNLOG BUNDLE_DIR PARTNOTES PARTS_SEL
  local mw; mw=$(sed -nE 's/.*--max-wait[ =]([0-9]+).*/\1/p' <<<"$FLEET_ARGS"); mw=${mw:-21600}
  NOTHING="No agent was upgraded."
  run_lock "$IMPORT_HOME" "upgrade $(( $(date +%s) + mw ))"
  detail "Upgrading your agents to Wazuh 5.0.4, in waves. Agents not connected now are upgraded by a later run."
  detail "The whole output of this run is written to $RUNLOG"
  brief "Upgrading your agents to Wazuh 5.0.4"
  [ "$AGENTS_MOVED_BARE" != 1 ] || [ -n "$AGENTS_MOVED" ] || say "   --agents-moved needs the IDs of the agents whose manager address you changed, for example --agents-moved 003,005 (Wazuh 5.0.4 cannot see which address an agent uses now). Agents that used a name are not upgraded in this run."
  ( im_check ) >> "$RUNLOG" 2>&1 || { local rc=$?; say_refusal "$RUNLOG"; exit "$rc"; }
  [ "$(cat "$IMPORT_HOME/deployment" 2>/dev/null)" != cluster ] || CLUSTER=1
  NOTHING="No agent was upgraded."; export CLUSTER NOTHING
  if [ "$CLUSTER" = 1 ]; then trap cl_cleanup EXIT; cl_setup5 upgrade; fi   # the indexer's credentials, from an indexer node
  ag_packages
  # E15-cluster-deb: Ctrl-C during the upgrade ended with no line: what state the agents are in, and what to run next
  # E17-cluster-rpm P4: an agent already asked may still install Wazuh 5.0.4 (the Windows one did, then refused the manager): said
  trap 'trap - INT; say "Stopped (Ctrl-C). Agents already upgraded stay on Wazuh 5.0.4; agents not asked yet keep working as Wazuh 4.x agents; an agent already asked may still upgrade in the next minutes. To go on: sudo $ME import --upgrade-agents$([ -z "$AGENTS_MOVED" ] || echo " --agents-moved $AGENTS_MOVED")$(for na in $NODE_ADDRESSES; do printf " --node-address %s" "$na"; done)"; exit 130' INT
  run_rounds __upgrade
  # E14-new I: a Wazuh 5.0.4 that is no published release has its agent packages elsewhere: asked once (in plain words), then
  # the upgrade runs again with the answer
  if [ "$PACKAGES_GIVEN" = 0 ] && grep -q '^gate: [0-9]* agent(s): 0 upgraded' "$RESULTS/agents.gate.log" 2>/dev/null \
     && grep -q 'could not download the Wazuh' "$RESULTS/agents.gate.log" 2>/dev/null && [ -z "$(packages_answer)" ]; then
    say "The Wazuh 5.0.4 agent packages could not be downloaded from packages.wazuh.com: this Wazuh 5.0.4 is not a published release."
    python3 "$HERE/next_flow.py" packages-ask "$MIGRATION_DECISIONS" > /dev/null || true
    questions_or_stop
    WPK_REPO=""; ag_packages; run_rounds __upgrade
  fi
  # B10 (J-C): each agent's line is in the long output and the report; the short screen ends with the counts, then one
  # "To do later" list for the agents left on Wazuh 4.x (with what to do) and one line on upgrading by hand
  # the lines of the agents that never connected, set aside by each step (one line for them on the screen), into the log
  if [ -s "$RESULTS/agents.never-connected.log" ]; then
    { printf '[%s] the agents that never connected, as each step listed them (one line for them on the screen):\n' "$(ts)"
      cat "$RESULTS/agents.never-connected.log"; } >> "$RUNLOG"; fi
  detail "Agents:"
  grep -h '^agent [0-9]' "$RESULTS/agents.gate.log" 2>/dev/null | sed -E 's/^agent ([0-9]+) +([^ ]+) +/   \1 (\2): /' | detail_lines || true
  grep -h '^[0-9]* never connected: ' "$RESULTS/agents.gate.log" 2>/dev/null | sed 's/^/   /' | detail_lines || true
  grep -h '^not active, still on 4.x' "$RESULTS/agents.gate.log" 2>/dev/null | sed 's/^/   /' | detail_lines || true
  # E20 (decision of 2026-11-29): the agents that use a name may also be upgraded by hand later, without this tool: one line
  local byhand; byhand=$(sed -nE 's/^agent ([0-9]+) +[^ ]* +change its manager address .*/\1/p' "$RESULTS/agents.gate.log" 2>/dev/null | paste -sd ',' | sed 's/,/, /g') || byhand=""
  [ -z "$byhand" ] || detail "   You can also upgrade $byhand by hand later, without this tool (migration guide, \"Upgrading a Wazuh agent manually\")."
  WM_SELF_CMD="$ME" WM_SHARED5="$V5ETC/shared" python3 "$HERE/report.py" upgrade-end "$RESULTS/agents.gate.log" "$RESULTS/agents.never-connected.log" > "$STATE/todo.raw" 2>> "$RUNLOG" || true
  sed -n 's/^TODO\t//p' "$STATE/todo.raw" > "$STATE/todo.txt"; sed -n 's/^SHORT\t//p' "$STATE/todo.raw" > "$STATE/todo-short.txt"
  # E14 gap 5: the count is the gate's, and a run that upgraded no agent says so and exits 1
  local g up tot nv; g=$({ grep -h '^gate: ' "$RESULTS/agents.gate.log" 2>/dev/null || true; } | tail -n1)
  tot=$(sed -nE 's/^gate: ([0-9]+) agent.*/\1/p' <<<"$g"); up=$(sed -nE 's/^gate: [0-9]+ agent\(s\): ([0-9]+) upgraded.*/\1/p' <<<"$g")
  # E16 (D10, A7): one count rule: an agent that never connected has nothing to upgrade and is not counted
  nv=$(sed -nE 's/^gate: .* ([0-9]+) never connected, .*/\1/p' <<<"$g")
  [ -z "$tot" ] || tot=$(( tot - ${nv:-0} ))
  rm -f "$IMPORT_HOME/state/run.pid"
  local bad; bad=$(sed -nE 's/^gate: .* ([0-9]+) failed or unproven.*/\1/p' <<<"$g")
  local above="; each one's reason is above" above2="each one's reason is above; "; [ "${NX_QUIET:-0}" != 1 ] || { above=""; above2=""; }
  # RC 3: the agents upgraded but not yet proven are said apart from the failed ones (they run Wazuh 5.0.4)
  local unp fl w2=""; unp=$(sed -nE 's/^gate unproven: ([0-9]+) .*/\1/p' "$RESULTS/agents.gate.log" 2>/dev/null | tail -n1) || unp=""
  unp=${unp:-0}; fl=$(( ${bad:-0} - unp )); [ "$fl" -ge 0 ] || fl=0
  if [ "${up:-0}" = 0 ] && [ "$unp" = 0 ]; then
    say "No agent was upgraded (${tot:-0} agent(s) checked)$above."
    # the download's own failure only: a To-do reason can name "every agent package" of a location that answered
    if grep -q 'could not download the Wazuh' "$RESULTS/agents.gate.log" 2>/dev/null; then
      say "   The agent packages for this Wazuh 5.0.4 were not found. If it is not a published release, say where they are: sudo $ME import --upgrade-agents --packages URL (or the artifact_urls.yaml Wazuh 5.0.4 was installed with)."; fi
    upgrade_end; exit 1; fi
  # E19-cluster-rpm R1: the agents an earlier run upgraded are said as such (a run that upgraded nothing said "4 of 4 upgraded").
  # E21-cluster-rpm J1: they may also have been upgraded by hand: "on Wazuh 5.0.4 (3 of them before this run)"
  local ea ew=" upgraded"; ea=$(sed -nE 's/^gate earlier: ([0-9]+) .*/\1/p' "$RESULTS/agents.gate.log" 2>/dev/null | tail -n1) || ea=""; ea=${ea:-0}
  if [ "$ea" != 0 ]; then if [ "$ea" = "$up" ]; then ew=" on Wazuh 5.0.4 (already before this run)"; else ew=" on Wazuh 5.0.4 ($ea of them before this run)"; fi; fi
  if [ "${bad:-0}" != 0 ]; then
    [ "$unp" = 0 ] || [ "$ea" != 0 ] || ew=" upgraded and proven"
    [ "$fl" = 0 ] || w2=", ${fl} failed (${above2}the failed ones keep running as Wazuh 4.x agents)"
    # an agent whose address is missing from a node's certificate needs that fixed first: its line says how
    local ucg; ucg=$(sed -nE 's/^gate unproven certificate: ([0-9]+) .*/\1/p' "$RESULTS/agents.gate.log" 2>/dev/null | tail -n1) || ucg=""; ucg=${ucg:-0}
    if [ "$unp" != 0 ] && [ "$ucg" = "$unp" ]; then w2="${w2}, ${unp} upgraded, not yet proven (an address they use is not in every node's certificate: do what the To do later list says for each)"
    elif [ "$unp" != 0 ] && [ "$ucg" != 0 ]; then w2="${w2}, ${unp} upgraded, not yet proven (run the same command again; for the ${ucg} whose line names a certificate, do what it says first)"
    elif [ "$unp" != 0 ]; then w2="${w2}, ${unp} upgraded, not yet proven (run the same command again)"; fi
    say "Agent upgrade finished: ${up} of ${tot} agent(s)${ew}${w2}."
    upgrade_end; exit 1; fi
  if [ "$ea" = "$up" ] && [ "$up" = "${tot:-x}" ]; then
    say "Agent upgrade finished: the ${tot} agent(s) were already on Wazuh 5.0.4, so this run had nothing to upgrade."
    upgrade_end; exit 0; fi
  say "Agent upgrade finished: ${up} of ${tot} agent(s)${ew}."
  # a partial upgrade is not a success: some agents stay on Wazuh 4.x (the "To do later" list says why, for each), so a
  # script can tell it from a full one (exit 4, as an import that stopped part-way: the same command goes on later)
  if [ "${up:-0}" -lt "${tot:-0}" ]; then upgrade_end; exit 4; fi
  upgrade_end; exit 0
}
upgrade_end() { # B10 (J-C): the agents left on Wazuh 4.x and what to do, the by-hand line, the report
  todo_list "$STATE/todo.txt" "To do later:" "$STATE/todo-short.txt"
  sed -n 's/^HAND\t/  /p' "$STATE/todo.raw" 2>/dev/null | brief_lines || true
  say "Details: $IMPORT_HOME/report.md"
  detail "The whole output of this run: $RUNLOG"; }
wpk_stop() { # wpk_stop <list> <rc>: E19-aio-same A1, E19-cluster-deb E1: the list Wazuh 5.0.4 was installed from names no
  # single place for the agent upgrade packages: said in plain words, with where they most likely are when it can tell
  local f=$1 rc=$2 g m="" w="the list Wazuh 5.0.4 was installed from" e=""; [ -z "$AGENTS_MOVED" ] || m=" --agents-moved $AGENTS_MOVED"
  [ "${LIST_GIVEN:-0}" != 1 ] || w="the list you gave"     # E21-aio-same 2: a list given with --packages (or as the answer) may be a copy
  # RC 3 test (slot 11): a value of an earlier run was used again with no word, and one package file was called a list
  [ "${WPK_EARLIER:-0}" != 1 ] || { e=" (given in an earlier run)"; w="the list you gave in an earlier run"; }
  case "${f,,}" in *.deb|*.rpm|*.msi|*.pkg|*.wpk|*.tar.gz|*.zip)
    say "Not started: $f$e is one package file: --packages takes the web address of the agent upgrade (WPK) packages, or the artifact_urls.yaml list Wazuh 5.0.4 was installed from."
    say "   Give their web address: sudo $ME import --upgrade-agents --packages URL$m (migration guide, \"Migration tool reference\" > \"Options\")."
    exit 2;; esac
  if [ "$rc" = 1 ]; then say "Not started: $f, $w, does not say where the agent upgrade packages are."
  else say "Not started: $f, $w, names more than one place for the agent upgrade packages."; fi
  if [ "$rc" = 1 ] && g=$(python3 "$HELPER" wpk-guess "$f" 2>> "$RUNLOG"); then
    say "   A development build keeps them next to its other packages, so most likely in $g. To use that: sudo $ME import --upgrade-agents --packages $g$m"
  else say "   Give their web address: sudo $ME import --upgrade-agents --packages URL$m (migration guide, \"Migration tool reference\" > \"Options\")."; fi
  exit 2; }
packages_answer() { python3 "$HERE/next_flow.py" answer "$MIGRATION_DECISIONS" agent-packages packages 2>/dev/null \
  | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("location") or "")' 2>/dev/null || true; }
ag_packages() { # where the Wazuh 5.0.4 agent packages are: --packages (a URL, or an artifact_urls.yaml), else an artifact_urls.yaml
  # in this folder or in /root (a Wazuh 5.0.4 installed from development packages), else the manager's own default
  local f="" r kept=""
  WPK_FROM=given; export WPK_FROM
  LIST_GIVEN=$PACKAGES_GIVEN; WPK_EARLIER=0
  [ -n "$WPK_REPO" ] || { WPK_REPO=$(packages_answer); [ -z "$WPK_REPO" ] || { LIST_GIVEN=1; WPK_EARLIER=1; }; }   # the answer to the question below, from an earlier run
  # E19-cluster-rpm R2: the location an earlier run gave (with --packages or read from a file) and set on the managers
  if [ -z "$WPK_REPO" ] && [ -s "$IMPORT_HOME/fleet/packages-location" ]; then WPK_REPO=$(head -n1 "$IMPORT_HOME/fleet/packages-location"); kept=1
    WPK_FROM=$(sed -n 2p "$IMPORT_HOME/fleet/packages-location"); WPK_EARLIER=1; fi
  if [ -n "$WPK_REPO" ] && [ -f "$WPK_REPO" ]; then f=$WPK_REPO
  elif [ -z "$WPK_REPO" ]; then for r in "$PWD/artifact_urls.yaml" "$R/root/artifact_urls.yaml"; do [ -s "$r" ] || continue
      if [ "$r" = "$PWD/artifact_urls.yaml" ] && ! own_file "$r"; then say "   $r is not taken: root does not own it, or others can write it."; continue; fi
      f=$r; break; done; fi
  if [ -n "$f" ]; then
    r=$(python3 "$HELPER" wpk-repo "$f" 2>> "$RUNLOG") || wpk_stop "$f" $?
    WPK_REPO=$r; WPK_FROM=list; export WPK_REPO; say "   The agent packages: $r (read from $f)."
  elif [ -n "$kept" ]; then export WPK_REPO
    # E20-cluster-rpm J3: where the kept location came from, and which run set it (the import, or an earlier
    # --upgrade-agents run)
    local when="on an earlier run"; [ "$(sed -n 3p "$IMPORT_HOME/fleet/packages-location" 2>/dev/null)" != import ] || when="during the import"
    case "$WPK_FROM" in
      list) say "   The agent packages: $WPK_REPO (read from the Wazuh 5.0.4 package list $when).";;
      given) say "   The agent packages: $WPK_REPO (given $when).";;
      *) WPK_FROM=found; say "   The agent packages: $WPK_REPO (found $when).";; esac
  elif [ -n "$WPK_REPO" ]; then say "   The agent packages: $WPK_REPO."; fi; }

###################################################################################### the run: console and questions
say() { # a line for the person: on the quiet console in plain words (B10: the short screen, no time), else as it is with
  # the time; always in the run's log
  if [ "${NX_QUIET:-0}" = 1 ]; then python3 "$HERE/console.py" --say "${RUNLOG:-/dev/null}" --short $([ "$CLUSTER" != 1 ] || echo --cluster) "$*" || log "$*"; else log "$*"; fi
  [ -z "${RUNLOG:-}" ] || printf '[%s] %s\n' "$(ts)" "$*" >> "$RUNLOG" 2>/dev/null || true; }
say_lines() { local l; while IFS= read -r l; do say "$l"; done; }
# B10 (J-C, user test of 2026-11-30: "yet too much logs"): the short screen in a terminal. detail: a line of the long output only
# (--verbose, a pipe, a script), always in the run's log (and so in the report); brief: a line of the short screen only, as
# it is (no time), always in the run's log
detail() { if [ "${NX_QUIET:-0}" = 1 ]; then [ -z "${RUNLOG:-}" ] || printf '[%s] %s\n' "$(ts)" "$*" >> "$RUNLOG" 2>/dev/null || true; else say "$@"; fi; }
detail_lines() { local l; while IFS= read -r l; do detail "$l"; done; }
brief() { [ -z "${RUNLOG:-}" ] || printf '[%s] (screen) %s\n' "$(ts)" "$*" >> "$RUNLOG" 2>/dev/null || true
  [ "${NX_QUIET:-0}" != 1 ] || printf '%s\n' "$*"; }
brief_lines() { local l; while IFS= read -r l; do brief "$l"; done; }
relay() { # relay [FILE]: the lines of the file's encryption or opening into the run's log (and FILE); its progress lines
  # (one a minute while a big file is written or read) on the console
  local l
  while IFS= read -r l; do
    case "$l" in progress:\ *) say "   Still ${l#progress: }";; *) printf '[%s] %s\n' "$(ts)" "$l" >> "$RUNLOG"; [ -z "${1:-}" ] || printf '%s\n' "$l" >> "$1";; esac
  done; }
say_refusal() { # the refusal line of the log, said as it is
  local l; l=$({ grep -h 'REFUSED: \|FATAL: ' "$1" 2>/dev/null || true; } | tail -n1 | sed -E 's/^.*(REFUSED|FATAL): //')
  say "Not started: ${l:-see $1}"; }
run_child() { # run_child <__export|__plan|__import|__upgrade>: the steps in a child process, its output through the console
  local rc=0
  if [ "$NX_QUIET" = 1 ]; then bash "$SELF" "$1" < /dev/null 2>&1 | python3 "$HERE/console.py" "$RUNLOG" --short $([ "$CLUSTER" != 1 ] || echo --cluster) || rc=${PIPESTATUS[0]}
  else bash "$SELF" "$1" < /dev/null 2>&1 | tee -a "$RUNLOG" || rc=${PIPESTATUS[0]}; fi
  return "$rc"; }
run_rounds() { # run_rounds <child>: the child, and after each round of answers at the prompt the same child again
  local rc round=0
  while :; do
    rc=0; run_child "$1" || rc=$?
    [ "$rc" = 0 ] && return 0
    [ "$rc" = 3 ] || child_failed "$rc"
    questions_or_stop
    round=$((round + 1)); [ "$round" -lt 30 ] || { say "The same questions came back 30 times: stopping. Answer them in $MIGRATION_DECISIONS"; exit 3; }
  done; }
questions_or_stop() { # the open questions: at the prompt in a terminal (then the run goes on), else printed (exit 3)
  if [ "$NX_PROMPT" = auto ]; then   # J-A: the recommended answers taken; only what the tool cannot guess is asked
    local arc=0 ac ald=""; ac=$(rerun_cmd)
    if [ "$CMD" = import ] && [ -s "${BUNDLE_DIR:-}/FORMAT.json" ]; then ald=$(file_parts 2>/dev/null | cut -f1) || ald=""; fi
    WM_ASKING=1; WM_STOP_SAID=1 WM_LOADED="$ald" WM_ANSWER_LOG="$RUNLOG" WM_AUTO_LOG="${AUTO_LOG:-}" WM_Q_ASKED_FILE="${RUNLOG:+$RUNLOG.asked}" python3 "$HERE/next_flow.py" prompt --auto "$ac" "$MIGRATION_DECISIONS" || arc=$?
    WM_ASKING=""
    case "$arc" in
      0|1) return 0;;
      4) ;;   # left open, no terminal: printed below (exit 3)
      5) trap - ERR; exit 3;;   # a recommended "stop here": its line is said
      130) if [ -n "$ald" ]; then say "Stopped (Ctrl-C) at a question: these answers were not saved; what is loaded stays ($ald). To go on, run the same command again: $ac"
           else say "Stopped (Ctrl-C) at a question: nothing was written. To go on, run the same command again: $ac"; fi; exit 3;;
      *) say "Paused as you chose. Run the same command again when you are ready: it asks what is still open."; exit 3;;
    esac
  elif [ "$NX_PROMPT" = 1 ]; then
    local prc=0 c; c=$(rerun_cmd)
    local ld=""   # E18-aio-same A4: what this file has loaded already (a later round): Ctrl-C keeps it
    if [ "$CMD" = import ] && [ -s "${BUNDLE_DIR:-}/FORMAT.json" ]; then ld=$(file_parts 2>/dev/null | cut -f1) || ld=""; fi
    # E19-aio-same A3: one stop line at Ctrl-C, said here or by the import's own Ctrl-C line (WM_ASKING: at a question)
    WM_ASKING=1; WM_STOP_SAID=1 WM_LOADED="$ld" WM_ANSWER_LOG="$RUNLOG" WM_Q_ASKED_FILE="${RUNLOG:+$RUNLOG.asked}" python3 "$HERE/next_flow.py" prompt "$c" "$MIGRATION_DECISIONS" || prc=$?
    WM_ASKING=""
    case "$prc" in
      0|1) return 0;;
      130) if [ -n "$ld" ]; then say "Stopped (Ctrl-C) at a question: these answers were not saved; what is loaded stays ($ld). To go on, run the same command again: $c"
           else say "Stopped (Ctrl-C) at a question: nothing was written. To go on, run the same command again: $c"; fi; exit 3;;
      *) say "Paused as you chose. Run the same command again when you are ready: it asks what is still open."; exit 3;;
    esac
  fi
  local qt; qt=$(python3 "$HERE/next_flow.py" question "$MIGRATION_DECISIONS") || { say "Stopped: a step asked a question but none is open in $MIGRATION_DECISIONS; see $RUNLOG"; exit 1; }
  printf '%s\n' "$qt"; printf '%s\n' "$qt" >> "$RUNLOG"
  say "Paused for the question above. Answer it in $MIGRATION_DECISIONS, then run the same command again: it goes on from here."
  exit 3; }
rerun_words() { # rerun_words <an import's words>: the line on running the same command again. An export does not go on
  # from where it stopped: each run makes a new export folder and starts from the beginning
  if [ "${CMD:-}" = export ]; then
    echo "Run the same command again: it makes a new export from the start${STATE:+ (the folder of the stopped export, $(dirname "$STATE"), can be removed)}."
  else echo "$1"; fi; }
export_interrupted() { # Ctrl-C during an export: whether Wazuh 4.x is stopped (and how to start it), that no file was
  # written, and that a new export starts from the beginning; said once (the cleanup's stop line is not said again)
  trap - INT; STOP_SAID=1
  if [ "${EXPORT_WRITTEN:-0}" = 1 ]; then
    say "Stopped (Ctrl-C) after the file was written: $OUT_FILE."
    [ ! -e "${STATE:-/nonexistent}/stopped4" ] || say "$(stop_line4 end 2>/dev/null || true)"
  elif [ -e "${STATE:-/nonexistent}/stopped4" ]; then
    say "Stopped (Ctrl-C): no file was written. Wazuh 4.x is stopped: to start it again meanwhile, $(stop_cmd4)."
    say "   $(rerun_words "")"
  else say "Stopped (Ctrl-C) before anything was copied: nothing was changed, and Wazuh 4.x still runs."; fi
  exit 130; }
child_failed() { # a step failed: which one, its log, its last lines; the same command goes on from it
  local rc=$1 what desc slog unexp=0
  # RC 3 test (slot 10): an export's step stopped by Ctrl-C took the "without a reason" branch, with the trace of its log
  if [ "$CMD" = export ] && [ "$rc" = 130 ]; then export_interrupted; fi
  what=$(python3 "$HERE/next_flow.py" last-failure "$RESULTS" 2>/dev/null || true)
  local plain=""
  if [ -n "$what" ]; then desc="${what%%$'\t'*}"; slog="${what#*$'\t'}"; plain="${slog%.log}.plain"
    if [ -s "$plain" ] && grep -q '^SAY' "$plain"; then   # E15: plain words, first; the step's name and detail stay in the log
      local first; first=$(sed -n 's/^SAY\t//p' "$plain" | head -n1)
      [[ "$first" =~ ^(Wazuh|[A-Z][A-Z0-9]) ]] || first="${first,}"
      say "Stopped: $first"
      sed -n 's/^SAY\t/   /p' "$plain" | tail -n +2 | say_lines
      say "   Its log: $slog"
    else say "Stopped: something went wrong in \"$(sed -E 's/; it stopped at: .*$//; s/ \(step [^,)]*, exit ([0-9]+)\)$//' <<<"$desc")\". Its log: $slog"; fi
    if [ -s "$plain" ] && grep -q '^SAY' "$plain"; then :
    elif [ -f "$slog" ]; then say "   Its last lines:"   # E15-cluster: no program source or traceback on screen (the log has them)
      { grep -v -E 'STEP STOPPED: |stopped at: |^Traceback |^  File "|^    ' "$slog" || true; } | { grep -v '^\s*$' || true; } | tail -n 8 \
        | sed -E 's/[:[:space:]]*(HTTP [0-9]{3}[[:space:]]*)?[{[][[:space:]]*["{[].*$/ (the details are in the log)/; s/^/   | /' | say_lines; fi
  else   # the run stopped outside its steps: the reason its log has, never a bare exit code
    local why; why=$({ grep -h 'RUN STOPPED: ' "$RUNLOG" 2>/dev/null || true; } | tail -n1 | sed -E 's/^.*RUN STOPPED: //; s/: the command ".*$//')
    if [ -n "$why" ]; then unexp=1; say "Stopped: the tool met an error it did not expect ($why). Its log: $RUNLOG"
    else why=$({ grep -h 'REFUSED: \|FATAL: ' "$RUNLOG" 2>/dev/null || true; } | tail -n1 | sed -E 's/^.*(REFUSED|FATAL): //')
      if [ -n "$why" ]; then say "Stopped: $why"
      else unexp=1; say "Stopped (exit $rc) without a reason in its log, $RUNLOG. Its last lines:"
        { tail -n 6 "$RUNLOG" 2>/dev/null || true; } | sed -E 's/^\[[^]]*\] ?//; s/[:[:space:]]*(HTTP [0-9]{3}[[:space:]]*)?[{[][[:space:]]*["{[].*$/ (the details are in the log)/; s/^/   | /' | say_lines; fi; fi; fi
  # E14-old D: the exit code matches the README (2 is only "refused before anything changed"): 4 when the import
  # stopped part-way with parts loaded, else 1; the end line says which parts are loaded, and a rerun is proposed as
  # the way on only when the failure was not a refusal a rerun meets again
  local done_parts="" left=""
  if [ "$CMD" = import ] && [ "$UPGRADE" = 0 ] && [ -n "${BUNDLE_DIR:-}" ] && [ -s "$BUNDLE_DIR/FORMAT.json" ]; then
    local ln; ln=$(file_parts)
    done_parts=${ln%%$'\t'*}; left=${ln#*$'\t'}
    [ -z "$done_parts" ] || say "   Loaded from this file: $done_parts. Not loaded yet: ${left:-none}."; fi
  if [ -s "$plain" ] && grep -q '^DO' "$plain"; then sed -n 's/^DO\t/   /p' "$plain" | say_lines
  elif [ "$unexp" = 1 ]; then say "   $(rerun_words "Run the same command again: what is done is not done again.") If it stops at the same place, the log names the command that failed."
  elif [ "$rc" = 2 ]; then say "   Fix what the lines above say, then run the same command again: what is loaded is not loaded again."
  else say "   $(rerun_words "Run the same command again: it goes on from the part that failed (what is done is not done again).")"; fi
  if [ -n "$done_parts" ]; then rc=4
  elif [ "$CMD" = export ] && [ "$rc" = 2 ] && [ ! -e "${STATE:-/nonexistent}/stopped4" ]; then rc=2   # refused before the stop: nothing changed
  else rc=1; fi
  exit "$rc"; }
file_parts() { # "<parts this file put in>\t<parts not loaded yet>", in plain part names
  # E15: what THIS file put in: a part counts when this run found it already there unchanged, or this file's own
  # record says it loaded it (this run or an earlier run of the same file); a part an earlier file loaded does not
  python3 -I - "$BUNDLE_DIR/FORMAT.json" "$IMPORT_HOME/imported.json" "${PARTNOTES:-}" "$(run_order)" "${STATE:-}" "${RESULTS:-}" <<'PY'
import json, os, sys
eid = json.load(open(sys.argv[1])).get("export_id")
# the steps that find a part unchanged (unchanged() in them leaves <step>.same in the results): a part an earlier run of
# this file found unchanged has that step done and no note in this run (the screen says "unchanged" for it, report.py
# note_of): counted as there, never "not loaded yet"
mark = {"users": ("users.api",), "settings": ("settings.apply", "settings.convert"), "ruleset": ("ruleset.apply",)}
st = sys.argv[5] if len(sys.argv) > 5 else ""
res = sys.argv[6] if len(sys.argv) > 6 else ""
def found_unchanged(k):
    return bool(st and res) and any(os.path.exists(os.path.join(st, m)) and os.path.exists(os.path.join(res, m + ".same"))
                                    for m in mark.get(k, ()))
try:
    rec = json.load(open(sys.argv[2]))
except (OSError, ValueError):
    rec = {}
words = {"agents": "agents", "users": "users", "settings": "settings", "ruleset": "your rules", "dashboards": "dashboards",
         "alerts": "old alerts", "archives": "archives"}
done, left = [], []
for k in sys.argv[4].split():
    try:
        n = json.load(open(os.path.join(sys.argv[3], k + ".json")))
    except (OSError, ValueError):
        n = {}
    if n.get("carried") is not True and "unchanged since" in str(n.get("summary", "")):
        done.append(words[k] + " (already there, unchanged)")
    elif n.get("carried") is True or (rec.get(k) or {}).get("export_id") == eid:
        done.append(words[k])
    elif not n and rec.get(k) and found_unchanged(k):
        done.append(words[k] + " (already there, unchanged)")
    else:
        left.append(words[k])
print("%s\t%s" % (", ".join(done), ", ".join(left)))
PY
}
rerun_cmd() { # the command to go on: the one that ran, with every option the person gave (a rerun without them
  # fell back to another retention, applied at once to the months already loaded, and loaded the parts left out)
  local c="sudo $ME" x ask=""
  for x in ${RUN_ARGS[@]+"${RUN_ARGS[@]}"}; do
    if [[ "$x" =~ ^[A-Za-z0-9_./:,=@+%-]+$ ]]; then c+=" $x"; else c+=" $(printf %q "$x")"; fi
    case "$x" in --ask|--prompt) ask=1;; esac; done
  [ "${NX_PROMPT:-}" != 1 ] || [ -n "$ask" ] || c+=" --ask"       # B12 (E23-aio-same A5): the command to go on is the one that ran
  printf '%s\n' "$c"; }
import_interrupted() { # E16-aio-same A3: Ctrl-C during an import: what is loaded, that nothing is lost, the command to go on
  trap - INT
  local ln d l c q="" r=""; c=$(rerun_cmd)
  if [ -s "${BUNDLE_DIR:-}/FORMAT.json" ] && ln=$(file_parts 2>/dev/null); then d=${ln%%$'\t'*}; l=${ln#*$'\t'}; fi
  # E19-aio-same A3: at a question, the one stop line says the answers were not saved (ask_terminal says nothing more)
  [ -z "${WM_ASKING:-}" ] || q=" at a question: these answers were not saved"
  # E19-aio-same A4: rules loaded and checked but not switched on (the activation question) are not "not loaded yet"
  # (rules found unchanged are not this case: they are what an earlier import left, on or off as it left them)
  if [[ ", ${l:-}, " == *", your rules, "* ]] && [ -e "${STATE:-/nonexistent}/ruleset.apply" ] && [ ! -e "$STATE/ruleset.skip" ]; then
    l=$(sed -E 's/(^|, )your rules(, |$)/\1/; s/, $//' <<<"$l"); r="; your rules: loaded, not switched on yet"; fi
  if [ -n "${d:-}" ]; then
    say "Stopped (Ctrl-C)$q. Loaded from this file: $d$r.$([ -z "$l" ] || echo " Not loaded yet: $l.") Nothing is lost: to go on, run the same command again: $c"
  elif [ -n "$q" ]; then say "Stopped (Ctrl-C) at a question: nothing was loaded. To go on, run the same command again: $c"
  else say "Stopped (Ctrl-C) before anything was loaded. To go on, run the same command again: $c"; fi
  exit 130; }
inputs_or_ask() { # the inputs the run needs: the environment's, found, or answered at the prompt; else a question (exit 3)
  local out rc=0 a=() n
  for n in "$@"; do [ -n "$n" ] || continue; if [ -n "${NX_GIVEN[$n]:-}" ]; then a+=("$n!=${!n}"); else a+=("$n=${!n}"); fi; done
  [ "${#a[@]}" -gt 0 ] || return 0
  mkdir -p "$(dirname "$MIGRATION_DECISIONS")"
  while :; do
    rc=0; out=$(WM_INPUT_COPIES="$WAZUH_MIGRATE_HOME/inputs" python3 "$HERE/next_flow.py" inputs "$MIGRATION_DECISIONS" ${a[@]+"${a[@]}"}) || rc=$?
    # B11 (E23-cluster-rpm F4): a note on a copy the tool made of an input (the ruleset tool's folder) cannot be acted on:
    # the log and the report's notes, not the short screen
    # The helper's lines are data, never run: NAME=value split here, only the names this function was asked for
    # (the helper's inputs), each set with printf -v and exported
    while IFS= read -r kv; do case "$kv" in NOTE$'\t'*) detail "   ${kv#NOTE$'\t'}"; [ -z "${RUNLOG:-}" ] || printf '[%s] WARN  %s\n' "$(ts)" "${kv#NOTE$'\t'}" >> "$RUNLOG" 2>/dev/null || true;;
      ?*=*) n=${kv%%=*}
            case " $* " in *" $n "*) ;; *) continue;; esac
            case "$n" in V4_INSTALL_FILES_TAR|IDENTITY_TOOL|RMIG_DIR) printf -v "$n" '%s' "${kv#*=}"; export "${n?}";; esac;;
    esac; done <<<"$out"
    [ "$rc" = 0 ] && return 0
    questions_or_stop
  done; }

###################################################################################### main
case "$CMD" in
  __step)   # one step body in a fresh process (errexit cannot be switched off by the caller)
    declare -F "${1:-}" >/dev/null || { echo "__step: no such step function '${1:-}'" >&2; exit 2; }
    trap - ERR; set -Eeuo pipefail; trap "$STEP_ERR_TRAP" ERR; "$1"; exit 0;;
  __export) trap "$RUN_ERR_TRAP" ERR; run_export; exit 0;;
  __plan) trap "$RUN_ERR_TRAP" ERR; run_plan; exit 0;;
  __import) trap "$RUN_ERR_TRAP" ERR; run_import; exit 0;;
  __upgrade) trap "$RUN_ERR_TRAP" ERR; run_upgrade; exit 0;;
  __node)   # on a Wazuh 5.0.4 worker (cluster/remote.sh run): base5 | apply5
    case "${1:-}" in base5) node_base5;; apply5) node_apply5;; wpk5) node_wpk5 "${2:?}";;
      syncseen) python3 "$HELPER" sync-seen "$V5/logs/wazuh-manager.log" "${2:?}";;    # B12: the worker's own sync line
      *) echo "__node: base5, apply5, wpk5 or syncseen" >&2; exit 2;; esac; exit $?;;
  __rsh)    # __rsh <address> sh -c <command>: indexer_stage.py's reads on the indexer node (--local), over SSH
    a_=${1:-}; shift; [ "${1:-}" = sh ] && [ "${2:-}" = -c ] || { echo "__rsh <address> sh -c <command>" >&2; exit 2; }
    rsh "$a_" "$(rsudo) sh -c $(printf '%q' "$3")" < /dev/null; exit $?;;
  export) trap "$RUN_ERR_TRAP" ERR; cmd_export;;
  import) trap "$RUN_ERR_TRAP" ERR; cmd_import;;
esac
