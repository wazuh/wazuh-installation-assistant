# Wazuh 4.14.x to Wazuh 5.0.0 migration tool

This folder holds the migration tool that carries a Wazuh 4.14.x deployment (an all-in-one or a cluster, installed
with packages) to Wazuh 5.0.0, in two steps: `export` on any Wazuh 4.14.x (tested on 4.14.0 to 4.14.11), `import` on
Wazuh 5.0.0. It migrates to Wazuh 5.0.0 only: the import refuses any other version.

Rehearse the migration on a copy first: see "Rehearse first" in the migration guide.

## Documentation

The documentation is in the repository's `docs/` (an mdBook):

- User guide: [Migration from 4.x](../docs/guide/migration/migration.md): the deployments it covers
  ([Deployment types](../docs/guide/migration/deployments.md): the installation assistant and Ansible; Docker and
  Kubernetes have their own guides), before you start, export,
  install Wazuh 5.0.0, import, upgrade the agents (with the tool or by hand), agent 000, clusters, exporting again, old
  alerts, troubleshooting and exit codes.
- Reference: [Migration tool command line options](../docs/ref/migration/command-line-options.md).
- Development: [Build the migration tool](../docs/dev/migration/build.md) (with `builder.sh -m` or the
  `Build Migration Tool` workflow) and [Run the migration tool tests](../docs/dev/migration/run-tests.md).

## Layout

- `src/`: the tool. `migrate.sh` is the entry point of both commands. `build-wazuh-migrate.sh` makes the one file
  `wazuh-migrate.sh`, with the ruleset migration tool (taken at build time) and the identity tool inside.
  `manifest/builds.json` names the builds and tool versions the tool was checked with.
- `tests/`: the unit tests (`bash migration/tests/run_tests.sh`, in parallel by default; `--serial` for one process).

## Quick start for developers

```bash
bash builder.sh -m                       # builds wazuh-migrate.sh at the repository root (needs a token, see the build page)
bash wazuh-migrate.sh --self-test        # checks the file
bash migration/tests/run_tests.sh        # the unit tests
```
