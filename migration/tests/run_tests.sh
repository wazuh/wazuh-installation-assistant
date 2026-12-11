#!/usr/bin/env bash
# run_tests.sh [--serial | -j N] [MODULE...] - every unit test of the migration tool (standard library unittest), or
# only the test files named (for example test_import test_tool); the output is kept in tests/OUTPUT.txt.
#   (default)   the test classes run in parallel, one process per class, as many at a time as there are CPUs
#               (run_parallel.py); each class's output is printed whole when it ends
#   -j N        at most N classes at a time
#   --serial    one process, every test one after the other (python3 -m unittest -v)
# Both ways run the same tests and end with unittest's own summary: "Ran N tests in Xs", then OK or FAILED.
# Temporary files go under tests/.tmp (removed at the end); nothing is written outside the tests folder.
set -uo pipefail
T="$(cd "$(dirname "$0")" && pwd)"
MODULES=(test_export test_import test_settings test_ruleset test_alerts_archives test_clusters test_agents_upgrade test_screens_reports test_tool)
MODE=parallel; JOBS=(); PICK=()
while [ $# -gt 0 ]; do case "$1" in
  --serial) MODE=serial;;
  -j) JOBS=(-j "${2:?-j needs a number}"); shift;;
  -h|--help) sed -n '2,9p' "$0"; exit 0;;
  test_*) case " ${MODULES[*]} " in *" $1 "*) PICK+=("$1");; *) echo "no test file $1 (one of: ${MODULES[*]})" >&2; exit 2;; esac;;
  *) echo "unknown option $1 (--serial, -j N or test file names)" >&2; exit 2;;
esac; shift; done
if [ ${#PICK[@]} -gt 0 ]; then MODULES=("${PICK[@]}"); fi
mkdir -p "$T/.tmp"
export TMPDIR="$T/.tmp" PYTHONDONTWRITEBYTECODE=1
{
  echo "# unit tests of the migration tool, $(date -u +%Y-%m-%dT%H:%M:%SZ), $(python3 -V), $(bash --version | head -n1), $MODE"
  cd "$T" || exit 1
  if [ "$MODE" = serial ]; then
    python3 -W ignore::ResourceWarning -m unittest -v "${MODULES[@]}" 2>&1
  else
    python3 -W ignore::ResourceWarning run_parallel.py "${JOBS[@]}" "${MODULES[@]}" 2>&1
  fi
  rc=$?
  echo "# exit $rc"
  exit $rc
} | tee "$T/OUTPUT.txt"
rc=${PIPESTATUS[0]}
rm -rf "$T/.tmp"
exit $rc
