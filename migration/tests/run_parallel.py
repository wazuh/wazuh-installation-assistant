#!/usr/bin/env python3
"""run_parallel.py [-j N] [--outcomes FILE] MODULE...: the unit tests of the given modules, one process per test class, N at a time
(default: the number of CPUs). Standard library only; run from the tests folder (run_tests.sh does).

Each class runs in its own `python3 -m unittest`-like process (the same loader and runner, verbosity 2), so a class's
setUpClass and module state stay as in a serial run. The output of each class is printed whole when it ends (in the
order the classes end), then one summary in unittest's own words: "Ran N tests in Xs", then "OK" or
"FAILED (failures=F, errors=E)" with the skips, as a serial run ends. Exit 0 when every test passed, 1 otherwise.

--outcomes FILE writes each test id with its outcome (ok, FAIL, ERROR, skipped...) as JSON, to compare two runs.
--list prints every test id of the modules (the loader's own order) and exits: the same ids a serial run runs.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor


def classes(modules):
    """[(\"module.Class\", number of tests)] for every TestCase class of the modules that has tests, in loader order."""
    out, seen = [], {}
    for case in iter_cases(unittest.defaultTestLoader.loadTestsFromNames(modules)):
        key = "%s.%s" % (type(case).__module__, type(case).__qualname__)
        if key not in seen:
            seen[key] = len(out)
            out.append([key, 0])
        out[seen[key]][1] += 1
    return [tuple(x) for x in out]


def iter_cases(suite):
    for t in suite:
        if isinstance(t, unittest.TestSuite):
            yield from iter_cases(t)
        else:
            yield t


def worker(name, out_json):
    """Runs one class (or any unittest name) as `python3 -m unittest -v` would, and writes its counts and each test's
    outcome to out_json."""
    suite = unittest.defaultTestLoader.loadTestsFromName(name)
    outcome = {t.id(): "ok" for t in iter_cases(suite)}       # before the run: a suite lets go of its tests as they end
    result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(suite)
    for kind, items in (("FAIL", result.failures), ("ERROR", result.errors), ("skipped", result.skipped),
                        ("expected failure", result.expectedFailures)):
        for t, _ in items:
            outcome[t.id()] = kind
    for t in result.unexpectedSuccesses:
        outcome[t.id()] = "unexpected success"
    json.dump({"run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
               "skipped": len(result.skipped), "expected_failures": len(result.expectedFailures),
               "unexpected_successes": len(result.unexpectedSuccesses), "outcome": outcome}, open(out_json, "w"))
    return 0 if result.wasSuccessful() else 1


def main(argv):
    jobs = os.cpu_count() or 2
    if argv[:1] == ["--worker"]:
        return worker(argv[1], argv[2])
    outcomes = None
    while argv[:1] in (["-j"], ["--outcomes"]):
        if argv[0] == "-j":
            jobs = max(1, int(argv[1]))
        else:
            outcomes = argv[1]
        argv = argv[2:]
    if argv[:1] == ["--list"]:
        for t in iter_cases(unittest.defaultTestLoader.loadTestsFromNames(argv[1:])):
            print(t.id())
        return 0
    todo = classes(argv)
    todo.sort(key=lambda c: -c[1])           # the biggest classes first: the slowest one does not start last
    tmp = tempfile.mkdtemp(prefix="run-parallel-")
    t0 = time.time()
    total = {"run": 0, "failures": 0, "errors": 0, "skipped": 0, "expected_failures": 0, "unexpected_successes": 0}
    outcome, broken = {}, []

    def one(c):
        name = c[0]
        res = os.path.join(tmp, name + ".json")
        p = subprocess.run([sys.executable, "-W", "ignore::ResourceWarning", os.path.abspath(__file__), "--worker", name, res],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return name, p.returncode, p.stdout.decode("utf-8", "replace"), res

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for name, rc, text, res in _as_done(pool, one, todo):
            sys.stdout.write(text if text.endswith("\n") or not text else text + "\n")
            sys.stdout.flush()
            try:
                r = json.load(open(res))
            except (OSError, ValueError):
                broken.append(name)       # the process died before it could say anything: counted as an error
                total["errors"] += 1
                continue
            for k in total:
                total[k] += r[k]
            outcome.update(r["outcome"])
    for f in os.listdir(tmp):
        os.unlink(os.path.join(tmp, f))
    os.rmdir(tmp)
    took = time.time() - t0
    print("-" * 70)
    print("Ran %d test%s in %.3fs" % (total["run"], "" if total["run"] == 1 else "s", took))
    print("(in parallel: %d classes, %d at a time)" % (len(todo), jobs))
    if outcomes:
        json.dump(outcome, open(outcomes, "w"), indent=0, sort_keys=True)
    for name in broken:
        print("ERROR: the process of %s ended without a result" % name)
    print()
    extra = [("skipped", total["skipped"]), ("expected failures", total["expected_failures"]),
             ("unexpected successes", total["unexpected_successes"])]
    if total["failures"] or total["errors"] or total["unexpected_successes"]:
        info = [("failures", total["failures"]), ("errors", total["errors"])] + extra
        print("FAILED (%s)" % ", ".join("%s=%d" % kv for kv in info if kv[1]))
        return 1
    info = [kv for kv in extra if kv[1]]
    print("OK" + (" (%s)" % ", ".join("%s=%d" % kv for kv in info) if info else ""))
    return 0


def _as_done(pool, fn, items):
    """Results in the order the classes end (a long class does not hold back the output of the others)."""
    from concurrent.futures import as_completed
    for f in as_completed([pool.submit(fn, c) for c in items]):
        yield f.result()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
