# Import into Wazuh 5.0.0

Run the import as root on the Wazuh 5.0.0 all-in-one machine, or on the **master** of the Wazuh 5.0.0 cluster (see
[Clusters](clusterized.md)). Wazuh 5.0.0 must be installed and running.

## Run it

Copy the export file and `wazuh-migrate.sh` to the Wazuh 5.0.0 machine (the first time you run the tool on this machine, check it against its published checksum first (see [Check the tool](./before-you-start.md#check-the-tool))). Go to their folder, then run:

```
sudo ./wazuh-migrate.sh import wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg
```

Use the name of your file, for example `wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg`: the export prints this
command with it. Run it in the folder where you put `wazuh-migrate.sh`. When the file is not there, the import looks for it in
`/root` and in the users' homes, and says where it found it. Without a file name, it takes the export file it finds
there (`wazuh-export-*.tar.gz.gpg`); when it finds several, it lists them, newest first, and asks which one by its
number. To load only some parts, add `--only`:

```
sudo ./wazuh-migrate.sh import wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg --only alerts,dashboards
```

Delete the copies of the file (in your home on both machines) once the migration is checked: it holds your agents'
keys.

## What happens

1. It asks the passphrase and checks the file.
2. It does not ask anything else it can decide. For each of these it takes its recommended answer:
   - a Wazuh 4.x setting that Wazuh 5.0.0 cannot use as it is,
   - a custom rule that maps to Wazuh 5.0.0 in another way,
   - the ruleset tool's review of your rules,
   - whether to switch your rules on.

   It asks only what it cannot guess: on a cluster, the SSH access to the other nodes.
3. It loads each part, one line each.
4. It ends with one "To do later" list: what it could not migrate, and what to do, one plain line each.

The "To do later" list keeps to what needs you. After a migration to new machines it also says that Wazuh 4.x stays on
the old ones as the export left it (manager and Filebeat stopped and disabled, the data in place) until you remove it.
When your agents reach the manager by a name the Wazuh 5.0.0 certificate does not carry, it says so before their
upgrade. The settings to set up again take one line. A setting that Wazuh 5.0.0
sets by itself asks nothing of you and is in the report only. When Wazuh 4.x archived every event (`<logall>` or
`<logall_json>`), one line says how to switch on the raw events of Wazuh 5.0.0, which take their place: the import does
not switch them on, and Wazuh 5.0.0 keeps them a short time.

When some of your rules did not give the same alerts as on Wazuh 4.x, the import loads them but leaves them off, and
the "To do later" list says so on every import until you switch them on. Read
`/root/wazuh-migrate/import/reports/ruleset-report.md`, then switch them on with one command, on the same machine:

```
sudo ./wazuh-migrate.sh import --rules-on
```

A rule that Wazuh 5.0.0 refuses (for example a condition with more than 128 `and`, `or` and `not`) is left out on its
own, before it is loaded: the rest of your rules are loaded and checked as usual, and the "To do later" list names that
rule and says why, to set it up by hand.

Your CDB lists are loaded with the rules that use them. `/root/wazuh-migrate/import/reports/ruleset-report.md` names
each of your lists, and says when one works differently on Wazuh 5.0.0;
`/root/wazuh-migrate/import/reports/ruleset-report-full.md` has the details.

## What you see

```
Passphrase of the export file:
Importing Wazuh 4.14.11 from wazuh-aio (exported 2026-11-30 10:23)
  Users         done
  Settings      done
  Your rules    done (2, switched on)
  Agents        done (3)
   Your agents are registered: you can point them to Wazuh 5.0.0 now (migration guide, "Pointing the Wazuh agents to Wazuh 5.0"). The old alerts and archives keep loading meanwhile.
  Dashboards    done (2)
  Old alerts    done (5)
  Archives      done (4)
Import finished.
Each Wazuh 4.x agent reloads once when it first connects, and can lose the events it kept during the stop.
To do later:
  1. Point your Wazuh agents to Wazuh 5.0, then upgrade them (guide "Pointing the Wazuh agents to Wazuh 5.0")
  2. Set up again, if you need them: 4 settings that the migration doesn't carry (report.md, item 1)
  3. Install a Wazuh agent on this host to monitor it (guide "Monitoring the Wazuh manager host")
Details: /root/wazuh-migrate/import/report.md
```

When some of your rules are not migrated, the rules line says how many, for example
`Your rules    done (2, switched on; 3 of your 5 not migrated, see To do later)`. The report says why for each:
left out (it builds on Wazuh 4.x content that Wazuh 5.0.0 does not have), to set up by hand, or refused by Wazuh 5.0.0.

A rule gives findings on Wazuh 5.0.0 only when a detector runs it. When a rule is loaded but no detector runs it, the
rules line says so, for example `Your rules    done (3 loaded: 2 switched on, 1 not running: no detector, see To do later)`,
and the "To do later" list names the rule: it gives no findings until a detector runs it. That item says what to do:
first `sudo ./wazuh-migrate.sh import --rules-on`, which runs the activation again.

The findings of your migrated rules are in the Wazuh 5.0.0 dashboard, Threat Hunting > Findings. Each one carries the
tag of its Wazuh 4.x rule: search `wazuh.rule.tags: wazuh4.rule.*` for all of them, or
`wazuh.rule.tags: wazuh4.rule.100104` for one.

When you import a later export file of the same host over an earlier import, a part says what it added and what was
already there, for example `Agents        done (3: 1 new, 2 already there)` and
`Old alerts    done (6: 1 new, 5 already there)`. A part with nothing new says `unchanged`; for your rules, it also
says whether they are switched on: `Your rules    unchanged (switched on)`.

The "To do later" list on the screen has one short line per item, the most urgent first: pointing and upgrading your
agents. Each line says where its details are. The things the import did not carry, which ask nothing of you unless you
need them, share one line with their counts. The report has every item in full, numbered (the screen names those
numbers), and, when your agents are to be pointed, the section "Point your agents to Wazuh 5.0.0" with your addresses
and agent IDs filled in. When the output is not a terminal (a pipe, a file), or with `--verbose`, the screen shows the full items as the report does.

Everything else is in one report, `/root/wazuh-migrate/import/report.md`: what was loaded in detail, what the tool
decided for you, where to look in the dashboard, the copies kept to go back, and what Wazuh 4.x watched on its own
machine. It links the settings and ruleset reports. See
[Troubleshooting and exit codes](troubleshooting.md#the-screen-the-reports-and-the-logs).

## What the import cannot carry

These never stop the import. Each one is one line on the screen and one in "To do later":

- **An enrollment password shorter than 16 characters.** Wazuh 4.x accepts it, Wazuh 5.0.0 does not. Your agents are
  registered with their IDs and keys and do not need it. Wazuh 5.0.0 keeps its own password,
  `/etc/wazuh-manager/authd.pass`: an agent that still enrolls needs it, or a one-time token (the line gives the
  command).
- **A group whose `agent.conf` is not well-formed XML** (edited by hand; Wazuh 4.x keeps such a file). The group is
  created and its agents are in it, without that file: they get the Wazuh 5.0.0 default group settings. The line names
  the group and where a copy of the file is, to correct it and set it on the group in Wazuh 5.0.0.
- **A group setting the tool does not know for Wazuh 5.0.0 agents.** The settings they read are carried as they are,
  file integrity monitoring (`<syscheck>`) included; one the tool does not know is left out of the group's
  `agent.conf` (run with `--ask` to keep it). The line names the group and the setting.
- **A second `<remote>` in `ossec.conf`.** The agents' listener is carried from the first secure `<remote>`. Wazuh 5.0.0
  has no syslog listener, so a `<remote>` that receives syslog (from firewalls and network devices) is left out. To
  keep receiving those logs, send them to a syslog server (rsyslog, for example) that writes them to a file, read
  that file with a Wazuh agent, and point the devices that sent syslog to Wazuh 4.x at that server. A second agent listener is left out too: Wazuh 5.0.0 has one.
- **An agent listener address (`<remote><local_ip>`) that is not an address of this machine** (Wazuh 5.0.0 on new
  machines). It is left out, and Wazuh 5.0.0 listens for agents on all of this machine's addresses; the line says where
  to set one.
- **Rules Wazuh 5.0.0 refuses** (a CDB list larger than it accepts, for example). Those rules are not loaded: the rules
  line on the screen counts them among your rules not migrated, and the line names them with Wazuh 5.0.0's own message
  and what to do.
- **A setting written twice inside one section** of `ossec.conf` (Wazuh 5.0.0 does not accept that). Wazuh 5.0.0 keeps
  its own value; the line names the setting, to set it again in Wazuh 5.0.0.
- **Server API users, roles and policies made on Wazuh 5.0.0** before a later import: see
  [Export again](export-again.md).
- **Dashboards the Wazuh 5.0.0 dashboard does not take.** The dashboards come before the old alerts, so that a stop in
  the old alerts never loses them; they never hold back the old alerts or the archives either. The line says why, and
  `--only dashboards` loads them later. An index pattern your dashboards read and the file does not hold (the 4.x
  dashboard's own `wazuh-alerts-*`, for example) is made for them, reading your old alerts. A dashboard,
  visualization or saved search that reads other data the migration does not carry (monitoring or statistics, for
  example) is left out; the log names each one.

Indexer roles keep what they gave on Wazuh 4.x. A role that read the alerts (`wazuh-alerts-*`) reads, on Wazuh 5.0.0,
the old alerts and the new findings (`wazuh-findings-v5*`). Its document-level rule (a filter, such as one agent group)
is translated: on the old alerts it reads the same alerts as on Wazuh 4.x, and on the new findings the same filter on
the Wazuh 5.0.0 field names. When a field of that filter has no Wazuh 5.0.0 name, the role reads no new finding until
the filter is rewritten; "To do later" names the role. Hidden and masked fields are translated the same way. A role
that read the archives (`wazuh-archives-*`) reads the old
archives on Wazuh 5.0.0 (`wazuh-legacy-4x-archives-*`) with the same document-level and field-level rules: the
archives keep their Wazuh 4.x fields. A permission the tool cannot carry exactly is not given at all, never wider: an
index pattern that names only some days of the old alerts (`wazuh-alerts-4.x-2026.01.*`), or a document filter it
cannot translate (`query_string`, `multi_match`). "To do later" names the role, to give it what it needs by hand.

**A CA for agent certificates (`<auth><ssl_agent_ca>`)** keeps the path Wazuh 4.x gave it (for example
`/var/ossec/etc/rootCA.pem`), and the CA file itself is not carried. Before the import, copy that file to the same path
on the Wazuh 5.0.0 manager (on the same machine too, where the removal of Wazuh 4.x took it away).

A setting written in two `<ossec_config>` blocks is carried as Wazuh 4.x uses it: the value of the last block, under the
usual Wazuh 5.0.0 rules (an `agents_disconnection_time` under 3 minutes is set to 15m, for example). The settings
report says so on that setting's row.

## The agents come in last

**The agents come in last.** A Wazuh 5.0.0 manager restart drops what it received in its last seconds, and Wazuh 5.0.0
drops the events that only your rules read until it uses them. So the import works in this order:

1. It loads the users, the settings and your rules first. Each of them may restart the manager, before any agent can
   connect.
2. It waits until the manager uses your rules. Wazuh 5.0.0 starts using rules about 2 minutes after they are switched
   on; until then, it drops the events that only your rules read. The wait shows one line, and only when it lasts
   more than a few seconds:

   ```
   Waiting until Wazuh 5.0.0 uses your rules, before your agents come in (at most 4 min)
   ```

   If the manager does not confirm in time, the import goes on, and its report says that your rules may start a few
   minutes late.
3. It registers the agents last. No manager restarts after them, on an all-in-one and on every manager of a cluster:
   the Server API request limit it raised for many agents comes back at the manager's next restart (its `api.yaml` is
   put back, and the "To do later" list says so).
4. It keeps the enrollment rule of Wazuh 5.0.0: an agent needs a password or a token to enroll. A Wazuh 4.x that let
   agents enroll without a password (`<use_password>no</use_password>`, the 4.x default) does not open Wazuh 5.0.0: the
   settings report says "kept the Wazuh 5.0.0 rule", and the "To do later" list says how a new agent enrolls. It puts
   the Wazuh 4.x enrollment password, when 4.x had one, in place after the agents, never before. Before that, a Wazuh 4.x agent
   that reaches Wazuh 5.0.0 is refused, and cannot enroll again and take a new ID. Wazuh 5.0.0 agents can enroll with the
   password at once. On an all-in-one, and on the master of a cluster, Wazuh 4.x agents that enroll are checked
   against it from the manager's next restart; until then, against the password Wazuh 5.0.0 made when it was
   installed. The agents of the file are not affected: they are already registered. While the import runs, an agent
   that enrolls with the name of an existing agent keeps that agent's ID: this is how agents that enroll again during
   an import on the same machine keep theirs. So keep the enrollment password private until the migration is done.

**The first connection reloads the agents' settings, and the events they kept are lost.** A Wazuh 4.x manager adds
its active-response list to each group's files, and Wazuh 5.0.0 does not. So each Wazuh 4.x agent gets its group's files
once when it reaches Wazuh 5.0.0, and reloads its settings. It loses then the events it kept while no manager took them:
all of them on a Linux agent, part of them on a Windows agent. The import cannot avoid this. The import's screen says it in one line ("Each Wazuh 4.x
agent reloads once ..."), and its report in the agents' line. Keep the stop short (see
[Export from Wazuh 4.x](export.md)).

When the agent upgrade packages do not come from packages.wazuh.com, the import also sets their location before the
agents come in, so that the later `--upgrade-agents` restarts no manager. This happens when there is an
`artifact_urls.yaml` in the current folder or in `/root`, or when you give `--packages` (see
[Agent upgrade packages](upgrade-agents.md#agent-upgrade-packages)).

## This machine's own agent

A Wazuh 5.0.0 image (the AMI or the OVA) enrolls a Wazuh agent on its own manager when it first starts, as ID `001`.
Your Wazuh 4.x agents need that ID. When the agent of this machine holds an ID the file carries, the import:

1. stops it, removes it from Wazuh 5.0.0 and clears its identity (it would enroll again within seconds and take the
   next ID),
2. waits until Wazuh 5.0.0 frees its ID (two minutes by default, `authd.purge_delay`), during the steps before the
   agents,
3. registers your agents,
4. enrolls it again with a one-time token. It takes the next free ID.

The import says so in one line. An agent of this machine whose ID the file does not carry is left as it is.

## Windows agents

Wazuh 5.0.0 does not analyse the Windows event logs of a Wazuh 4.x Windows agent until that agent is upgraded. When the
file has Windows agents, the "To do later" list says so in one line:

```
Windows event logs from your Windows agents are not analysed until those agents are upgraded (sudo ./wazuh-migrate.sh import --upgrade-agents). An upgraded agent cannot go back to Wazuh 4.x: upgrade them once you no longer need the rollback.
```

So you choose: upgrade them soon, to have their Windows event logs analysed, or keep the rollback until you have
checked Wazuh 5.0.0. `--upgrade-agents` upgrades the Windows agents first.

In its first seconds on Wazuh 5.0.0, a Windows agent may log "Duplicate agent name ... Unable to add agent (from
manager)": it then connects as itself, with its own ID. There is nothing to do.

## When to point your agents

Your agents still connect to the address they used for Wazuh 4.x. Either point that address (or its DNS name) to the
Wazuh 5.0.0 machine, or change the manager address on the agents: see
[Pointing the Wazuh agents to Wazuh 5.0](upgrade-agents.md#pointing-the-wazuh-agents-to-wazuh-50) for both ways, with the file and
the restart on each system. Until they are upgraded, they keep working as Wazuh 4.x agents.

Point them as soon as the screen says your agents are registered: you do not need to wait for the old alerts and
archives, which keep loading while the agents send events (nothing restarts the manager after the agents).

How you point them matters for the events they kept while Wazuh 4.x was stopped:

- **Move the name or address they already use** to the Wazuh 5.0.0 machine (a DNS name, a hosts file entry, or the IP
  address itself). Nothing changes on the agents: they reconnect by themselves, without a restart. They still reload
  their settings once on that first connection (see [The agents come in last](#the-agents-come-in-last)).
- **Change the manager address in each agent's `ossec.conf`.** The agent must then be restarted, and a restart drops
  the events it kept. (This follows from how a Wazuh 4.x agent keeps them; it was not measured.) An agent whose
  manager address you changed (by name or IP address) needs `--agents-moved` with its ID to be upgraded: the tool
  cannot see the change. The "To do later" list gives the command with them, for example
  `sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 002,003`.

So, when you can, move the name or address. On the same machine there is nothing to point: the address stays, and
the "To do later" list says that the agents already use it.

If your agents reach the manager by a name (for example `manager.example.com`), read
[Agents that reach the manager by a name](upgrade-agents.md#agents-that-reach-the-manager-by-a-name) before you
upgrade them.

## Differences in rule behavior

The ruleset migration tool converts your rules, decoders and lists so that they give what they gave on Wazuh 4.x: one
finding per event, and no finding below the level the manager alerted from. A few differences remain. The import names
them in the ruleset report (`reports/ruleset-report.md`) and in the "To do later" list.

### Rules that can give a finding together

On Wazuh 4.x an event gave one alert, from the deepest of your rules that matched it. Your migrated rules do the same:
each one leaves out the events of its child rules and of the rules Wazuh 4.x tried before it. Where the other rule is a
Wazuh 5.0.0 rule, or its conditions cannot be left out, the same event gives a finding of both rules. The check against
your old alerts says which rules do it ("1 gave them plus a finding of another of your rules for the same events"), and
never counts them among the rules that gave the same alerts as on Wazuh 4.x.

Count and search these events by the rule ID (`rule.id`) of the rule Wazuh 4.x alerted with. If you do not want the
other rule's findings for them, someone who knows Wazuh 5.0.0 rules can add to that rule the conditions that leave
these events out.

### Rules on a Wazuh 4.x rule that Wazuh 5.0.0 matches differently

Your rules that build on the Wazuh 4.x sshd rules 5710, 5715, 5716 and 5760, or on the sudo rules 5401 and 5402, are
migrated on the Wazuh 5.0.0 rule that stands for that rule, with no question. That rule does not match exactly the same
lines as on Wazuh 4.x, so some findings of your rule can differ from the alerts it gave. The ruleset report names each
of these rules and what changes, in "Rules on a Wazuh 4.x rule that Wazuh 5.0.0 matches differently". A rule that
builds on another Wazuh 4.x rule that Wazuh 5.0.0 does not have is left out, and the report says why.

### Rules below the Wazuh 4.x alert level

On Wazuh 4.x, a rule whose level is below the manager's `<log_alert_level>` (in `<alerts>` of `ossec.conf`, 3 in the
settings a Wazuh 4.x install writes) gave no alert. The migrated rule gives no finding either: Wazuh 5.0.0 stores its
events, with the Wazuh 4.x rule's ID, description and level where the rule's conditions can be checked when the event
is read, else as plain events. The ruleset report counts these rules ("Events, no finding").

On a cluster whose managers had different levels, your rules follow the lowest, so a rule that gave alerts on any
manager gives findings. The "To do later" list then names each manager's level.

### Fields of your decoders that are not kept

A field your decoder extracts that has no Wazuh 5.0.0 field to go to is still checked by your rules, but its value is
not stored in the events, and a finding title that used it on Wazuh 4.x (`$(uxaction)`) leaves it out. The ruleset
report names these fields, decoder by decoder.

To keep one, map it to a Wazuh 5.0.0 field in the decisions file, `/root/wazuh-migrate/import/decisions.json`, section
`"ruleset"`, `"fields"`. For some fields the entry already proposes one, from the end of the field's name, in
`"proposed"`: it is not used until you accept it. Set `"action"` to `"map"` and `"wcs"` to the Wazuh 5.0.0 field, the
proposed one or another. The import lists the Wazuh 5.0.0 field names in
`/root/wazuh-migrate/import/reports/wazuh-5.0.0-fields.csv`. For example, to accept `event.action` for `uxaction`:

```json
"ruleset": {
  "fields": {
    "uxaction": {"action": "map", "wcs": "event.action", "proposed": "event.action", "required": false, "used_by": ["decoder:uxapp"]}
  }
}
```

Change only `"action"` and `"wcs"` of the entry that is already there. Then run the same import again with
`--only ruleset`: the import sees the changed answer, converts your rules again and loads them. Events stored before
keep the field empty.

## Answer the questions yourself

To answer the questions yourself, run the import with `--ask`:

```
sudo ./wazuh-migrate.sh import wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg --ask
```

It asks them one at a time, in plain words. Enter takes the recommended answer. The answers stay in
`/root/wazuh-migrate/import/decisions.json` for the next runs.

`--ask` acts on the steps not done yet, so give it on the first import of a file. A later run skips the steps an
earlier one did, and asks nothing for them: when every step is done, it says `Nothing was asked: every step of this
file was done by an earlier run.` To bring back a rule left out after that, change its answer in the decisions file
(see below).

A rule of yours that builds on a Wazuh 4.x stock rule (with `<if_sid>`, `<if_group>`, `<if_level>` or `overwrite`, for
example) is left out by the default run, unless the tool can propose the Wazuh 5.0.0 integration that stands for that
stock rule; the "To do later" list names it. To migrate it, run the first import with `--ask` and choose "stop here"
at its question: someone who knows Wazuh 5.0.0 then names that integration in the decisions file (the screen says
where and how), and runs the same command again.

A recommended answer can be "stop here", for example when indexer roles would lose access to your old alerts. Then
the run stops with one line that says what to fix. To switch the old alerts on anyway, run it with `--ask` and choose
that answer: "To do later" then names the roles that lost access, and how to give it back.

### Bring back a rule the tool left out

A rule left out stays in the "To do later" list as "Rule N was not migrated" until a run migrates it. To bring it back
after the import:

1. Open `/root/wazuh-migrate/import/decisions.json` and find, under `"ruleset"` > `"stock"`, the entry whose `"used_by"`
   names the rule, for example `"rule:5503"` for a rule on the Wazuh 4.x rule 5503.
2. Set `"leave_out"` to `false`, `"decided_by"` to `"user"`, and give the Wazuh 5.0.0 integration and the selection
   that stand for that stock rule (someone who knows Wazuh 5.0.0 names them), for example:

   ```
   "rule:5503": {"decided_by": "user", "leave_out": false, "integration": "system-auth",
                 "selection": {"event.action": "authentication-failure"}, "used_by": ["rule:100120"]}
   ```

3. Run the same import with `--only ruleset`:

   ```
   sudo ./wazuh-migrate.sh import wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg --only ruleset
   ```

   The changed answer makes the run convert, load and switch on your rules again, with that rule. When the file and
   your answers are as at the last import, the run converts nothing and says so:
   `Your rules were not converted again: the file and your answers are as at the last import.`

## Stop and go on

Ctrl-C at a question changes nothing. Once parts are loaded, what is loaded stays. One line says which parts are
loaded (rules that are loaded and checked but not switched on are said as such; a part found unchanged is said
"already there, unchanged") and gives the command to go on. Run that command: what is loaded is not loaded again.

## Log in to the dashboard

Log in to the Wazuh 5.0.0 dashboard as `admin` with its Wazuh 5.0.0 password, the one Wazuh 5.0.0 was installed with
(the installation assistant prints it and keeps it in its own `wazuh-install-files.tar`). The import does not carry
the users Wazuh 4.x ships (`admin`, `kibanaserver` and the others), so they keep their Wazuh 5.0.0 passwords. Indexer
users you made on Wazuh 4.x keep their Wazuh 4.x passwords.

## Next steps

- [Upgrade the agents](upgrade-agents.md), once they show as connected to Wazuh 5.0.0.
- Do what the "To do later" list says. For agent 000, see [Monitoring the Wazuh manager host](agent-000.md).
