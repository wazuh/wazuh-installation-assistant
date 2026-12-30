# Build the migration tool

The migration tool (`migration/`) is shipped as one file, `wazuh-migrate.sh`: a short bash launcher followed by the
tool as a base64 gzip tar. It carries:

- the tool itself (`migration/src`),
- the ruleset migration tool (`rmig`, `tools/ruleset-migration` of the private `wazuh/intelligence-data` repository),
  at the version that `migration/src/manifest/builds.json` pins (`ruleset_tool`),
- the identity tool (`tools/migration/wazuh-migrate-identity.py` of `wazuh/wazuh`), at the commit and sha256 that
  `migration/src/manifest/builds.json` pins.

`migration/src/build-wazuh-migrate.sh` makes the file. `builder.sh -m` calls it.

## Build it manually

From the root of the repository:

```bash
bash builder.sh -m
# or the long option
bash builder.sh --migration-tool
```

It writes `wazuh-migrate.sh` at the repository root. Its last line names the tool fingerprint, the payload sha256, the
size, the identity tool, and the ruleset tool's version, commit and content fingerprint, for example:

```
built /path/to/wazuh-migrate.sh: tool fingerprint b8c216b32bfbba37, payload sha256 80f8ac7f4795c958, 1,2M; identity tool embedded: ...; ruleset tool wazuh/intelligence-data tools/ruleset-migration 1.3.1 at commit eec36f428ab4bffee0e4fb683c6770e5ffacd6ad (tag rmig-v1.3.1, the pinned version), content fingerprint f52f1f408cb5d068, embedded
```

The build needs bash, Python 3, coreutils, git and curl, and network access to GitHub. The identity tool is
downloaded read-only from `raw.githubusercontent.com` and checked against its pinned sha256.

The build runs on Linux only. The tool runs on the Linux hosts where Wazuh is installed, and the published file is
built on Linux.

### Where the ruleset tool comes from

The build always embeds the ruleset tool, at the version that `migration/src/manifest/builds.json` pins: its entry
`ruleset_tool` names the version, the tag (`rmig-v<version>`), the commit and the content fingerprint (the sha256 of
every file the build embeds). It fails, and writes no file, when it cannot get it, or when the copy it got lacks what
the migration tool uses (it names what is missing).

- **From GitHub (default).** It fetches `tools/ruleset-migration` of `wazuh/intelligence-data` at the pinned tag, with
  a shallow sparse git checkout, and refuses it when its commit or content fingerprint differ from the pinned ones (a
  tag that was moved). The repository is private, so the build needs a
  token with read access to it. It reads the token from the first of these that is set:
  `INTELLIGENCE_DATA_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN`, or the token of a logged-in `gh`. The token goes to git through
  the environment only: it is never written to a file, a log or a command line.

  If you use `gh`, `gh auth login` once is enough. Otherwise type the token at a prompt, so that it stays out of your
  shell history:

  ```bash
  read -rsp "Token: " INTELLIGENCE_DATA_TOKEN && export INTELLIGENCE_DATA_TOKEN
  bash builder.sh -m
  ```

- **Another branch, a tag or a commit, for testing.** Set `RMIG_REF` (a full 40-character commit, not a short one):

  ```bash
  RMIG_REF=<branch, tag or commit> bash builder.sh -m
  ```

- **From a local folder** (offline builds, the tests). Set `RMIG_SRC_DIR` to a copy of the `tools/ruleset-migration`
  folder, with `rmig/` inside. When that folder is in a git checkout, its commit is recorded (and "with changes not
  committed" when it has some). Otherwise give the commit in `RMIG_SRC_COMMIT`, or it is recorded as `unknown`.

  ```bash
  RMIG_SRC_DIR=/path/to/tools/ruleset-migration bash builder.sh -m
  ```

With `RMIG_REF` or `RMIG_SRC_DIR`, a copy whose commit and content fingerprint are the pinned ones is the pinned version.
Any other copy is embedded, and the file says plainly that it is not the pinned version: a warning at the build, `NOT
the pinned version` in its last line and in `wazuh-migrate.sh --version`, and `not the pinned version` in the reports
of every run. Such a file is for testing only. `RMIG_REQUIRE_PIN=1` makes the build refuse it instead.

The version (`rmig --version`) and the commit embedded are printed by the build's last line, by
`wazuh-migrate.sh --version`, and in the export and import reports.

### Move the pin

The ruleset tool has versions: each one has the tag `rmig-v<version>` in `wazuh/intelligence-data`, `tools/ruleset-migration`,
whose `CHANGELOG.md` says what changed. To take a new version:

1. Read its `CHANGELOG.md` entry. An entry marked **Field map** changes where a Wazuh 4.x field goes on Wazuh 5.0.1:
   the history field map (`migration/src/history-loader-map.json`) must follow it, so the old alerts and the new
   findings put the same field in the same place.
2. Build once with the new tag, `RMIG_REF=rmig-v<version> bash builder.sh -m`. Its last line prints the commit and the
   content fingerprint.
3. Open a pull request that changes the `ruleset_tool` entry of `migration/src/manifest/builds.json`: `version`, `tag`,
   `commit` and `fingerprint`, with whatever the migration tool needs to follow the new version.
4. QA validates the pull request (the ruleset tool's own tests, the migration tool's tests and a migration with the new
   file) before it is merged. Only then do the release builds take the new version.

### The identity tool

`builder.sh -m` downloads it (`--fetch-identity`). To build without network for it, call the build script directly
with a local copy, which must match the pinned sha256:

```bash
bash migration/src/build-wazuh-migrate.sh --out wazuh-migrate.sh --identity /path/to/wazuh-migrate-identity.py
```

Without `--identity` or `--fetch-identity`, the file carries no identity tool, and the run asks where it is.

### Check the file

```bash
bash wazuh-migrate.sh --version
bash wazuh-migrate.sh --self-test
```

`--self-test` extracts the file to a temporary folder, checks the payload sha256, the fingerprints of the tool and of
the ruleset tool, the identity tool's sha256, that every bash and Python file parses, and that the reference files the
scripts read are in it. It changes nothing and ends with `self-test passed`. It finds a damaged or cut copy, not a changed one: the values it compares with are lines of
the launcher, in the same file, and the launcher lines themselves are checked by nothing. A published file is checked
against its `.sha512` (the `checksum` input below) before it is run.

The same source tree gives the same file, byte for byte, under umask 002 and 022, as root or as another user.
`builder.sh` sets umask 066, which takes away the group and other bits of the files the build writes: a build run with
it as root and one run as another user differ, from a umask 022 build and from each other, in file modes only. The run
extracts the tool under umask 077 without those modes, so the tool on the target is the same.

## Build it with the workflow

The GitHub Actions workflow `Build Migration Tool` (`.github/workflows/5_builder_migration_tool.yml`) builds the file
and uploads it to the same S3 folder as the installation assistant files
(`development/wazuh/<major>.x/secondary/installation-assistant/<version>/`). It is a workflow of its own, separate from
`Build Installation Assistant`.

It runs, in this order:

1. Checks out this repository at the reference given.
2. Checks out `tools/ruleset-migration` of `wazuh/intelligence-data` at the pinned tag (or at the ruleset tool
   reference given), with the repository secret `GH_CLONE_TOKEN`. The token is not kept in the checkout.
3. Builds the file (`bash builder.sh -m`), and runs `--self-test` and `--version` on it. The build runs no tests:
   the migration tool's tests run on pull requests ([Run the tests](run-tests.md#on-pull-requests)), and the ruleset
   tool's own tests are run when its pin moves ([Move the pin](#move-the-pin)).
4. Uploads `wazuh-migrate-<suffix>.sh` (and its `.sha512` when asked) to S3, and writes a summary with the ruleset tool
   version and commit, whether it is the pinned version or an override, and the `--version` output.

### Build parameters

- `wazuh_installation_assistant_reference`: branch or tag of the wazuh-installation-assistant repository.
- `ruleset_tool_reference`: empty by default, which takes the version the build manifest pins; the build stops if
  the pinned tag no longer gives the pinned commit and content. A branch, tag or commit overrides it, for testing: the
  file then says it is not the pinned version, and so does the run summary.
- `is_stage`: sets how the file is named. If true, it is built once, named `wazuh-migrate-<version>-<revision>.sh`, for
  a release or pre-release. If false, it is built twice, named `wazuh-migrate-<version>-<revision>_<commit-hash>.sh`
  and `wazuh-migrate-<version>-latest.sh`, for development.
- `file_revision`: the revision number added to the file name.
- `checksum`: if true, the workflow also writes a SHA512 checksum file (`<file>.sha512`).
- `id`: a unique identifier for the workflow run.

### The repository secret

The workflow checks out the ruleset tool with the repository secret **`GH_CLONE_TOKEN`**, the token the other workflows
of this repository already use to clone private repositories. DevOps must make sure that token can read
`wazuh/intelligence-data`, where `tools/ruleset-migration` lives (contents: read). Without that access, the workflow
fails at the ruleset tool checkout. The workflow also uses the `AWS_IAM_ROLE` secret and the `AWS_S3_BUCKET` variable,
as `Build Installation Assistant` does.

For a build on your own machine, the token comes from the environment instead (`INTELLIGENCE_DATA_TOKEN`,
`GITHUB_TOKEN`, `GH_TOKEN` or a logged-in `gh`): see [Where the ruleset tool comes from](#where-the-ruleset-tool-comes-from).
