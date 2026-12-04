# Migration tool

The Wazuh 4.14.x to Wazuh 5.0.0 migration tool lives in `migration/`:

- `migration/src/`: the tool. `migrate.sh` is the entry point of both commands, export and import.
  `build-wazuh-migrate.sh` makes the one file, `wazuh-migrate.sh`. `manifest/builds.json` names the builds and tool
  versions it was checked with, and pins the identity tool.
- `migration/tests/`: the unit tests and their runner.

The user guide is [Migration from 4.x](../../guide/migration/migration.md). Its options are in
[Migration tool command line options](../../ref/migration/command-line-options.md).

For development:

- [Build the migration tool](build.md): manually with `builder.sh -m`, or with the `Build Migration Tool` workflow.
- [Run the migration tool tests](run-tests.md).

## Run it from the source tree

You can run the tool without building the file, as root, from `migration/src`:

```bash
sudo bash migration/src/migrate.sh export
```

The source tree does not carry the ruleset tool or the identity tool. Give them with `RMIG_DIR` (a copy of
`tools/ruleset-migration`, with `rmig/` inside) and `IDENTITY_TOOL` (a copy of `wazuh-migrate-identity.py`). When they
are not given and not found, the run asks where they are.
