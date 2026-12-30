# Troubleshooting and exit codes

## When a run stops

When a run stops, the screen says in plain words what happened and what to do. It proposes running the same command
again only when that can help. Most often, the same command goes on from where it stopped, and what is already loaded
is not loaded again.

An error the tool did not expect also says where it happened, for example "Stopped: the tool met an error it did not
expect (exit 2 at line 2199 of migrate.sh, in local_agent_wait)", with the run's log. The log names the command that
failed. Keep it if you report the problem.

## Exit codes

| Code | Meaning | What to do |
| - | - | - |
| 0 | Done. | Nothing. |
| 1 | A step failed before anything was loaded, or the export failed. When the export had already stopped Wazuh 4.x, its last line says so, with the command to start it again. The screen says which step, its last lines and where its log is. `import --upgrade-agents` also exits 1 when no agent was upgraded, or one failed. | Read the last lines and the log they name. |
| 2 | Refused before anything was changed. The line says why: the version, the file, the passphrase, the place. | Fix what the line says, then run the same command again. |
| 3 | A question is open (without a terminal), you chose to stop at one, or the recommended answer was to stop. The line says what to fix. | Answer the question or fix what the line says, then run the same command again. |
| 4 | The import stopped part-way. The screen says which parts are loaded and which are not yet. `import --upgrade-agents` exits 4 when it upgraded some agents and others stay on Wazuh 4.x (not connected, or waiting for something you do). | Run the same command again, after fixing what the screen says when it names a cause. What is loaded is not loaded again. For the agent upgrade, do what the "To do later" list says for each agent left, then run it again. |
| 130 | Stopped with Ctrl-C. The screen says "Stopping" at once, then what is loaded and the command to go on (with the file as you gave it). An export says whether Wazuh 4.x is stopped, and how to start it. | Run that command: it goes on, and what is loaded is not loaded again. An export run again makes a new export from the start. |

## The screen, the reports and the logs

In a terminal the screen is short:

- One line per part when it ends, for example `  Old alerts    done (5)`.
- The progress of long copies and loads, on one line updated in place, for example `Loading your old alerts: 40 %`.
  It shows only when the copy or load takes more than about 10 seconds, and the part's line replaces it at the end.
  With `--quiet` and no terminal, there is a line at 25, 50 and 75 % at most.
- After about 20 seconds without a line while a step runs, a line such as `Still checking your agents (1 min so far)`
  (updated in place in a terminal and gone once the next line comes). The agent upgrade's wait says what it waits
  for, again when that changes or after ten minutes.
- At the end, one "To do later" list and the report's name.

When the output goes to a pipe or a file (`| tee`), without a terminal, or with `--verbose`, every line is printed with
its time. The questions are still asked at the terminal when there is one.

The reports hold what left the screen:

- The export's report is beside its log: `/root/wazuh-migrate/export-<time>/report.md`.
- The import's report is `/root/wazuh-migrate/import/report.md`. It has what was loaded, a part that an earlier run of
  the same file loaded apart, where to look in the dashboard, what the tool decided for you, the notes, the copies kept
  to go back, and agent 000. Then comes the last agent upgrade's section.
- The other reports a person reads are in `/root/wazuh-migrate/import/reports/`:
  - `settings-report.md`: one row per section where the words are the same. A setting the tool decided by itself is
    never said as "as you chose".
  - `ruleset-report.md`: what happened to your rules, in plain words. It names the rules converted, the rules to set up
    by hand and those left out: "Left out by the tool (recommended)" when the tool took its recommended answer, "as you
    chose" only when you answered. A rule left out that raised the level of the Wazuh 4.x rule or group it builds on
    (`<if_sid>`, `<if_group>`), or asked more of it (a user, an address, a field), has its own row, "Left out: their
    level or condition is lost", which says what changes: its alert is lost, and those events get a finding only from
    one of Wazuh 5.0.4's own rules, if one matches them, at that rule's level. Set those up again if you need them; the
    To do later list names them too. The questions and their "Details:" point to it.
  - `ruleset-report-full.md`: the ruleset tool's own report, for someone who knows Wazuh 5.0.4.
  - `recipes/`: the written steps for the rules to set up by hand. It is the one folder the questions and the report
    name.
- The report names the log file, `logs/run-NN.log` under `/root/wazuh-migrate`. It holds every detail, the questions
  and the answers (typed, or taken by the tool) included.

About your rules: at the first questions, before your rules are loaded, the import says that they are switched on if
every check passes, or that you are asked first. Until you answer that question, they are "switched on if you say
yes". Then it says what happened. Its "Loaded from this file" line counts only what this file put in.

## Without a terminal

The questions are asked at the terminal the tool runs in, also when its output goes to a pipe or a file (`| tee`).
Without any terminal (cron, a CI job, `ssh` without `-t`), the run takes its recommended answers, as in a terminal.
What it cannot guess (where the 4.x installation files are, a cluster's SSH access) stops it with exit code 3.

With `--no-prompt`, it takes no answer by itself: it stops with exit code 3 at every question.

Either way, it prints each open question with what its answer needs, and names the decisions file (JSON) to answer it
in:

- the import's: `/root/wazuh-migrate/import/decisions.json`, or the file given with `--decisions FILE`,
- the export's: `/root/wazuh-migrate/export-decisions.json`.

Run the same command again after answering: it goes on from there. Every way (a terminal, `--ask`, the decisions file)
writes the same answers into the same file.

## The passphrase and the file

- The file holds your agents' keys and password hashes, so it is encrypted (gpg, AES-256, with an integrity check: a
  changed or incomplete file is refused).
- The archives part holds whatever Wazuh 4.x recorded. That can include passwords someone typed on a monitored
  command line. Keep the export file as safe as the 4.x machine itself.
- Choose a passphrase of at least 12 characters (a few words work well) and keep it: the file cannot be opened
  without it.
- The import asks the passphrase on every run: the file's content is not kept unencrypted between runs, except the copy
  of the 4.x group files named below.
- The passphrase is never written to disk, to a log, to the command line or to the environment.
- For unattended runs, `--passphrase-file FILE` reads it from the first line of a file. The file must belong to the
  user running the tool (root) and must not be readable by anyone else (`chmod 600`). Any other file is refused.

After an export or an import, whether it finished or failed:

- The copy the file is made from, the file's decrypted content at import, the tool's private copies of the files you
  gave it (such as `wazuh-install-files.tar`), and the temporary copies the import makes while it checks the groups'
  files and loads the indexer's security settings are overwritten with zeros (written to disk file by file) and
  deleted. On a cluster, the copy of the security settings is made on the indexer node, in a folder only root can
  read, and is overwritten and deleted as soon as the indexer has read it.
- The export's work folder (with its copy of the 4.x agent registry) is deleted, not overwritten.
- The tool's folder is searched for every secret value afterwards.
- If one of these deletions fails, the others still run, and the last line names what is left, for you to delete as
  root. On a cluster this includes the tool's folder on a worker it could not reach (`/root/wazuh-migrate/node`).
- The import keeps a copy of the 4.x group files in `/root/wazuh-migrate/import/groups4/`, readable by root only, for
  the last step of `--upgrade-agents`. The group files can hold secrets (for example, a key in a module's settings).
  The tool does not delete this folder. Once your agents are upgraded, delete it:
  `sudo rm -rf /root/wazuh-migrate/import/groups4`.
- The copies the import keeps of the files Wazuh 5.0.4 installed (`/root/wazuh-migrate/import/settings-installed/`, the
  base of later imports) hold no secret: the cluster key in them is masked, and read again from the running manager
  when they are used.
- The copies it keeps to go back (`*.pre-migration`, readable by root only) are named in the import's report.

## Common situations

- **Your agents reach Wazuh 5.0.4 before the import, and their log says "Invalid password"**: expected. Wazuh 5.0.4
  refuses them until the import registers them with their own IDs and keys. Then they connect by themselves.
- **"enrolled again: agent ... is kept as ..."**, or the agents' line in the report says that some of them "enrolled
  again by themselves": an agent enrolled on Wazuh 5.0.4 before the import registered it (for example with the Wazuh 5.0.4
  enrollment password you gave it), and got a new ID and key. Its machine holds that new ID and key, so the import
  keeps it as it is, with its Wazuh 4.x groups. Its old alerts stay under its Wazuh 4.x ID. An agent whose Wazuh 4.x
  ID it took is not registered: when it connects, it enrolls by itself with a new ID, once the manager takes the
  Wazuh 4.x enrollment password. There is nothing to run again: the same command goes on and ends.
- **"Wazuh 5.0.4 already has an agent with ID ... under another name"** (in the agents log: "agent id(s) on the target
  carry another name"): an agent that is not in the export file enrolled on Wazuh 5.0.4 before the import, and took an
  ID that one of your Wazuh 4.x agents needs. Running the same command again stops at the same place. Remove that
  agent in Wazuh 5.0.4 (Agents management > Summary), then run the same command again. Enroll that agent again
  afterwards: it gets a new ID.
- **"MERGED-DIFF" in the agents log, or a Wazuh 4.x agent logs "Agent is reloading due to shared configuration
  changes"**: expected. Wazuh 5.0.4 builds each group's files without the Wazuh 4.x active-response list, so each
  Wazuh 4.x agent reloads its settings once when it first connects. See
  [The agents come in last](import.md#the-agents-come-in-last).
- **A later `--only` run says "Import finished, except your agents"**: an earlier run stopped at the agents. Load them
  with `sudo ./wazuh-migrate.sh import FILE --only agents`. `--upgrade-agents` refuses until they are loaded.
- **"the embedded tool does not match its sha256 ... the file is damaged or incomplete"**: get `wazuh-migrate.sh`
  again, check it against its published checksum ([Check the tool](before-you-start.md#check-the-tool)), then with
  `sudo ./wazuh-migrate.sh --self-test`.
- **"this machine's Python cannot compute the ... hash the tool needs"**: the machine refuses a hash the tool uses (FIPS
  mode). The run stopped before it changed anything. Report it to Wazuh support with that line.
- **"The settings of ... could not be converted"**: a setting of yours the converter cannot finish although every
  question has an answer. Running the same command again ends the same way. The line gives the command that loads the
  other parts meanwhile; the settings stay as Wazuh 5.0.4 installed them. Report it to Wazuh support with that line.
- **"the Wazuh 5.0.4 indexer is a different build from the one this tool was checked with"**: the old alerts stop
  before anything of them is loaded, because that indexer lacks a field the old alerts need or stores it as another kind
  (a date as text). The other parts are not affected: the line gives the command that loads them meanwhile. A field
  stored as another type of the same kind (text or keyword) does not stop the load: it is one note in the log. A log
  line stored as keyword stays searchable up to 8191 characters; a longer one is kept in the alert but not searchable.
- **The export says that some files "have a second name (a hard link)"**: a file of your rules, decoders, lists, the
  stock ruleset or the agent groups has two names on disk. Make each file it names a file of its own, then export again:
  `sudo cp -p FILE FILE.new && sudo mv FILE.new FILE`. Nothing was stopped. The message names the first five. To list
  them all:
  ```
  sudo find /var/ossec/etc/rules /var/ossec/etc/decoders /var/ossec/etc/lists /var/ossec/ruleset /var/ossec/etc/shared -type f -links +1
  ```
- **The import says "the file holds a hard link"**: the file comes from an export that carried a file with two names,
  which the import does not open. While Wazuh 4.x is still installed, export again with the same `wazuh-migrate.sh` as
  the import: it names those files before it stops anything.
- **The export refuses the version**: the tool exports Wazuh 4.14.x only, any release. Upgrade Wazuh 4.13 or older to
  Wazuh 4.14.x first. On a machine that already runs Wazuh 5.0.4 or later, there is nothing to export: run the export
  on your Wazuh 4.14.x.
- **The import refuses the version**: the tool migrates to Wazuh 5.0.4 only. Install Wazuh 5.0.4 instead, import, then
  upgrade Wazuh as usual.
- **The export asks for the Wazuh 4.x passwords**: it found no `wazuh-install-files.tar`. Type them, or run it in the
  folder that holds the file, or give its place: `sudo V4_INSTALL_FILES_TAR=/path ./wazuh-migrate.sh export`. See
  [The installation files](export.md#the-installation-files).
- **The tool stops at once and names "Migrating Docker and Kubernetes deployments"**: it runs on a Docker host or inside a container. Wazuh in
  Docker or Kubernetes is migrated with their own guides: see [Deployment types](deployments.md).
- **The import refuses to start and says that the agent upgrade is running**: a `--upgrade-agents` run is still
  waiting for agents. Let it end, or stop it with Ctrl-C.
- **Agents show as disconnected after the import**: point the address they use to Wazuh 5.0.4 (see
  [Pointing the Wazuh agents to Wazuh 5.0](upgrade-agents.md#pointing-the-wazuh-agents-to-wazuh-50)).
- **The import says it found no export file, or several**: give the file with its folder,
  `sudo ./wazuh-migrate.sh import /home/ubuntu/wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg`. Without a file name
  it looks in the folder it runs in, in `/root` and in the users' homes; in a terminal it asks which of several files to
  take, newest first.
- **A migrated dashboard says "Could not locate that index-pattern (id: wazuh-alerts-*)"**, or a migrated saved search
  opens on `wazuh-events-v5*` with an empty query: the Wazuh 5.0.4 dashboard no longer has the index pattern your
  Wazuh 4.x dashboards read. Run `sudo ./wazuh-migrate.sh import FILE --only dashboards` with the same export file: it
  puts back what is missing and leaves the rest as it is.
- **An agent that uses a name is not upgraded**: see
  [Agents that reach the manager by a name](upgrade-agents.md#agents-that-reach-the-manager-by-a-name).
- **An agent's upgrade log says the CA "does not verify the manager's certificate at NAME:1517"**: the Wazuh 5.0.4
  certificate does not carry the name NAME the agent uses. Add NAME to it (see
  [Adding an address to the Wazuh manager certificate](upgrade-agents.md#adding-an-address-to-the-wazuh-manager-certificate)),
  then run again with that agent's ID: `sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved ID`.
