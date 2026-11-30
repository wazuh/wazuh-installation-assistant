#!/usr/bin/env bash
# run_tests.sh - every unit test of the merged tool, standard library unittest, output kept in tests/OUTPUT.txt.
# Temporary files go under tests/.tmp (removed at the end); nothing is written outside migration/.
set -uo pipefail
T="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$T/.tmp"
export TMPDIR="$T/.tmp" PYTHONDONTWRITEBYTECODE=1
{
  echo "# unit tests of the merged migration tool, $(date -u +%Y-%m-%dT%H:%M:%SZ), $(python3 -V), $(bash --version | head -n1)"
  cd "$T" && python3 -W ignore::ResourceWarning -m unittest -v test_b1_export_import test_b2_cluster test_e14_fold test_e15_fold test_e16_fold test_e17_fold test_e18_fold test_e19_fold test_e20_fold test_e21_fold test_b10_fold test_b11_fold test_helper test_history test_identity_guard_fleet test_settings_rule20 test_e2_fold test_of1 test_e3_fold test_cl1_cluster test_e5_fold test_r1_rmig test_compact_map test_f6_fold test_f7_fold test_f8_fold test_f9_ux test_f10_robust test_f11_fold 2>&1
  rc=$?
  echo "# exit $rc"
  exit $rc
} | tee "$T/OUTPUT.txt"
rc=${PIPESTATUS[0]}
rm -rf "$T/.tmp"
exit $rc
