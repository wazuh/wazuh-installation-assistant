# Run the migration tool tests

The migration tool's unit tests are in `migration/tests`. They use Python's standard library `unittest`. They run the
export and the import on fake Wazuh 4.x and Wazuh 5.0.0 machines and clusters: every system command the tool would call is a
stand-in that records its arguments (ssh included).

The tests are grouped by topic: `test_export.py`, `test_import.py`, `test_settings.py`, `test_ruleset.py`,
`test_alerts_archives.py`, `test_clusters.py`, `test_agents_upgrade.py`, `test_screens_reports.py` and `test_tool.py`
(the one-file build, its launcher and the test runner). What they share is in `cases.py`, `fakehost.py` (a fake 4.x and
a fake Wazuh 5.0.0 machine) and `fakecluster.py` (a fake 4.x and Wazuh 5.0.0 cluster; ssh stands in).

## Requirements

- bash, Python 3.8 or later and gpg.
- No root and no network access: the tests change nothing on the machine.

## Run them

From the root of the repository:

```bash
bash migration/tests/run_tests.sh
```

By default the test classes run in parallel: one process per test class, as many at a time as the machine has CPUs.
Each class's output is printed whole when it ends. The run ends as a serial run does:

```
Ran 572 tests in 585.284s
(in parallel: 261 classes, 16 at a time)

OK
```

Other ways:

```bash
bash migration/tests/run_tests.sh --serial    # one process, every test one after the other
bash migration/tests/run_tests.sh -j 4        # at most 4 test classes at a time
bash migration/tests/run_tests.sh test_import test_tool   # only these test files
```

Both ways run the same tests and give the same result. The output is also kept in `migration/tests/OUTPUT.txt`.
The exit code is 0 when every test passed, 1 otherwise.

To run one test file or one class, from `migration/tests`:

```bash
cd migration/tests
python3 -m unittest -v test_export
python3 -m unittest -v test_export.SomeClass
```

## The ruleset test cases

Some cases run the real ruleset migration tool on the Wazuh 4.14.10 stock ruleset. They are skipped, and say which
variable to set, when these are not given:

- `MIG_TEST_RMIG_DIR`: a copy of `tools/ruleset-migration` (with `rmig/` inside), at the version the build manifest
  pins (its tag, for example `rmig-v1.2.0`). It is in a private repository: see
  [Build the migration tool](build.md#where-the-ruleset-tool-comes-from).
- `MIG_TEST_STOCK_RULESET`: the 4.14.10 stock ruleset, a folder with `rules/` and `decoders/`. The `ruleset/` folder
  of `wazuh/wazuh` at the tag `v4.14.10` is one.

```bash
MIG_TEST_RMIG_DIR=/path/to/tools/ruleset-migration MIG_TEST_STOCK_RULESET=/path/to/wazuh/ruleset \
  bash migration/tests/run_tests.sh
```

The cases that build `wazuh-migrate.sh` take the ruleset tool from `MIG_TEST_RMIG_DIR` when it is set, else from a
small stand-in that the tests write when they start, so they need no network.

## On pull requests

The workflow `PR Check - Migration Tool` (`.github/workflows/5_check_migration_tool.yaml`) runs these tests on pull
requests that change `migration/`, `builder.sh` or the migration tool workflows (not while the pull request is a
draft, as the other checks). When the repository secret `GH_CLONE_TOKEN` is available, it also checks out the
ruleset tool at the pinned version, so the ruleset cases run, and builds and checks `wazuh-migrate.sh`. The test files run in four jobs at the same time, `migration_tests (<part>)`, one of which builds the file. On pull requests from forks the
secret is not available: those cases are skipped and the summary says so.

The build workflow runs no tests: it checks only the file it builds (`--self-test` and `--version`). See
[Build the migration tool](build.md#build-it-with-the-workflow).
