# Migration tool reference

The migration tool is one file, `wazuh-migrate.sh`. Run it as root. The guide is
[Migration guide](../../guide/migration/migration.md).

```
wazuh-migrate.sh export [--only PARTS] [-o FILE] [--passphrase-file FILE] [OPTIONS]
wazuh-migrate.sh import [FILE] [--only PARTS] [--passphrase-file FILE] [--alerts-retention TIME] [--archives-retention TIME] [OPTIONS]
wazuh-migrate.sh import --upgrade-agents [--packages LOCATION] [--agents-moved ID,ID] [--node-address NODE=ADDR] [OPTIONS]
wazuh-migrate.sh import --rules-on
wazuh-migrate.sh --version | --self-test | --help
```

## Commands

| Command | Where | What it does |
| - | - | - |
| `export` | The Wazuh 4.x all-in-one, or the master of a 4.x cluster. | Stops the Wazuh 4.x manager and Filebeat (every manager of a cluster) and leaves them stopped. Writes one encrypted file with every part, or the parts named. See [Export from Wazuh 4.x](../../guide/migration/export.md). |
| `import [FILE]` | The Wazuh 5.0.1 all-in-one, or the master of a Wazuh 5.0.1 cluster. | Loads the file. Without FILE, or with a bare file name that is not in the current folder, it takes the export file (`wazuh-export-*.tar.gz.gpg`) it finds in the current folder, in `/root` or in a user's home, and says which; when it finds several, it lists them newest first and asks which one (without a terminal it stops and lists them). Takes its recommended answer for each question and asks only what it cannot guess. Ends with one "To do later" list. A newer export of the same 4.x adds what is new and duplicates nothing. See [Import into Wazuh 5.0.1](../../guide/migration/import.md). |
| `import --upgrade-agents` | The same machine as the import. | A separate run, once your agents are connected to Wazuh 5.0.1: upgrades them in waves (the agents of every manager, the Windows agents first) and reports each one. Until then the 4.x agents keep working against Wazuh 5.0.1. First point your agents to Wazuh 5.0.1: see [Pointing the Wazuh agents to Wazuh 5.0](../../guide/migration/upgrade-agents.md#pointing-the-wazuh-agents-to-wazuh-50). See [Upgrade the agents](../../guide/migration/upgrade-agents.md). |
| `import --rules-on` | The same machine as the import. | Switches on your rules that an import loaded but left off (some did not give the same alerts as on Wazuh 4.x; the import's To do list says so). It takes no file and asks for no password. Run it once you have read `/root/wazuh-migrate/import/reports/ruleset-report.md`. Answering `"activate"` in the decisions file and running the import again does the same. |

## Options

| Option | Commands | Meaning |
| - | - | - |
| `--only PARTS` | export, import | Only these parts, separated by commas. The parts: `agents`, `users`, `settings`, `ruleset`, `dashboards`, `alerts`, `archives`. Default: every part. |
| `-o FILE`, `--output FILE` | export | Where to write the file (readable by root only). Default: the home of the user who ran `sudo`, owned by that user, mode `600`, for example `/home/ubuntu/wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg`; run as root without `sudo`, `/root`. |
| `--passphrase-file FILE` | export, import | Read the passphrase from the first line of FILE, for unattended runs. The file must belong to root and must not be readable by anyone else (`chmod 600`); any other file is refused. |
| `--alerts-retention TIME` | import | How long the old alerts are kept, counted from the newest day of each month, in days, for example `400d` (at least `1d`; any other value is refused before anything is loaded). Default: what you set on an earlier import, else what Wazuh 4.x had; when Wazuh 4.x deleted none, every month is loaded and kept, as there. It applies to every old month already loaded too. A longer time on a later run loads the months an earlier run left out as too old. See [Old alerts and archives](../../guide/migration/old-alerts.md). |
| `--archives-retention TIME` | import | The same, for the old archives. |
| `--upgrade-agents` | import | Upgrade the agents instead of importing a file. Exit code 1 when no agent was upgraded, or one failed; 4 when some agents stay on Wazuh 4.x. |
| `--packages LOCATION` | import | Where the Wazuh 5.0.1 agent upgrade packages are, for a Wazuh 5.0.1 that is not a published release, or your own copy of the published ones: a URL, or the `artifact_urls.yaml` it was installed with (a development build has them in the `wpk/` folder next to its other packages). An `artifact_urls.yaml` in the current folder or in `/root` is found by itself. The import sets it before the agents come in; set later, it restarts each manager once. Kept for later runs. See [Agent upgrade packages](../../guide/migration/upgrade-agents.md#agent-upgrade-packages). |
| `--agents-moved ID,ID` | import `--upgrade-agents` | An agent whose manager address you changed (by name or IP address) needs `--agents-moved` with its ID (the address is `<client><server><address>` in the agent's `ossec.conf`): the tool cannot see the change, so only the agents you name are asked. Agents that reach Wazuh 5.0.1 at the same address as on 4.x need nothing, when the Wazuh 5.0.1 certificate carries that address. An agent on a name the certificate does not carry: change its manager address and name it here, add the name to the certificate, or upgrade it by hand. See [Agents that reach the manager by a name](../../guide/migration/upgrade-agents.md#agents-that-reach-the-manager-by-a-name) and [Adding an address to the Wazuh manager certificate](../../guide/migration/upgrade-agents.md#adding-an-address-to-the-wazuh-manager-certificate). |
| `--node-address NODE=ADDR` | import `--upgrade-agents` | On a cluster: ADDR, a name or address the Wazuh 5.0.1 master cannot resolve, reaches only the Wazuh 5.0.1 manager node NODE (a name per node, or a NAT address). An agent that dials it is checked against that node's certificate only. Give it once per node, for example `--node-address worker-1=wazuh-worker.example.com`. The agent upgrade says when it needs it. |
| `--ask`, `--prompt` | export, import | Ask every question at the terminal, one at a time, with the recommended answer on Enter. By default the tool takes that answer by itself and asks only what it cannot guess. |
| `--no-prompt` | export, import | Ask no question at the terminal: open questions go into the decisions file and the run stops with exit code 3. Run the same command again after answering. |
| `--decisions FILE` | export, import | The decisions file (JSON) that holds the answers. Default: `/root/wazuh-migrate/import/decisions.json` for the import, `/root/wazuh-migrate/export-decisions.json` for the export. |
| `--verbose` | export, import | Print every line, with its time, as without a terminal. |
| `--quiet` | export, import | Keep the screen short also without a terminal (progress at 25, 50 and 75 % at most). |
| `--version` | | The tool's fingerprint, the version and commit of the ruleset tool it carries, and the identity tool it carries. Changes nothing. |
| `--self-test` | | Checks the file for damage (a broken or cut copy): the tool it carries against the checksum and fingerprints written in the same file, that every script can be read, and that the reference files they use are in it. It does not cover the launcher lines and cannot tell a file changed together with those values: check the file against its published checksum first ([Check the tool](../../guide/migration/before-you-start.md#check-the-tool)). Changes nothing. Ends with `self-test passed`. |
| `-h`, `--help` | | A short list of the commands and options. This page has the details. |

## Environment variables

You do not need any of these for a normal run. Each is given after `sudo`, before the command, for example
`sudo DASHBOARD5_URL=https://ADDRESS ./wazuh-migrate.sh import FILE --only dashboards`. A variable set before `sudo`
(`DASHBOARD5_URL=... sudo ./wazuh-migrate.sh ...`) does not reach the tool: `sudo` leaves it out.

| Variable | Meaning |
| - | - |
| `DASHBOARD4_URL=https://ADDRESS` | Export: the 4.x dashboard's address, when the 4.x installation files hold no `config.yml` (on a cluster). Without it, the export asks for it before it stops anything. |
| `DASHBOARD5_URL=https://ADDRESS` | Import: the Wazuh 5.0.1 dashboard's address, when the tool cannot find it or its node list names none. Kept for the next runs. |
| `V4_INSTALL_FILES_TAR=PATH` | Export: where `wazuh-install-files.tar` is, when it is not in the current folder or in `/root`. |
| `WAZUH_MIGRATE_HOME=DIR` | The tool's own folder (its work copy, logs and state). Default: `/root/wazuh-migrate`. Export: the old alerts and archives are copied there first (the file goes to your home, or where `-o` says); give a folder on a larger disk when the export says there is not enough room (see [Export](../../guide/migration/export.md#what-happens)). |
| `WAZUH_MIGRATE_TMP=DIR` | The folder where the file unpacks the tool while it runs. Default: `/root` (never `/tmp`: a reboot cleans `/tmp` while the tool runs). |
| `RMIG_DIR=DIR` | Use another copy of the ruleset migration tool instead of the one the file carries (a copy of its `tools/ruleset-migration` folder, with `rmig/` inside). |
| `IDENTITY_TOOL=FILE` | Use another copy of the identity tool (`wazuh-migrate-identity.py`) instead of the one the file carries. |

## Exit codes

| Code | Meaning |
| - | - |
| 0 | Done. |
| 1 | Any other failure: a step failed before anything was loaded, or the export failed. The screen and the log say why. `import --upgrade-agents` also exits 1 when no agent was upgraded, or one failed. |
| 2 | Refused, nothing was changed. |
| 3 | A question is open. Answer it, then run the same command again. |
| 4 | The import stopped part-way. The parts it names are loaded; the same command goes on from the part that failed. `import --upgrade-agents` exits 4 when it upgraded some agents and others stay on Wazuh 4.x: the "To do later" list says why for each, and the same command upgrades them once that is done. |
| 130 | Stopped with Ctrl-C. The same command goes on. |

See [Troubleshooting and exit codes](../../guide/migration/troubleshooting.md#exit-codes).

## Files

| Path | What it is |
| - | - |
| `/root/wazuh-migrate/export-<time>/report.md` | The export's report. |
| `/root/wazuh-migrate/export-decisions.json` | The export's answers. |
| `/root/wazuh-migrate/import/report.md` | The import's report, with the last agent upgrade's section. |
| `/root/wazuh-migrate/import/decisions.json` | The import's answers. |
| `/root/wazuh-migrate/import/reports/` | `settings-report.md`, `ruleset-report.md`, `ruleset-report-full.md` and `recipes/`. |
| `/root/wazuh-migrate/import/fleet/report.json` | Each agent's state after the last agent upgrade run. |
| `/root/wazuh-migrate/logs/run-NN.log` | The log of each run, with every detail. |
