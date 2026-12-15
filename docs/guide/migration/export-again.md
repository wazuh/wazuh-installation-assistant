# Export again before you switch Wazuh 4.x off

This page is for new machines: Wazuh 5.0.0 runs on other machines than Wazuh 4.x. On the same machine there is no
"later": the one export is the last step before the removal (see [Install Wazuh 5.0.0](install-5x.md#on-the-same-machine)).

If you need Wazuh 4.x running while you install Wazuh 5.0.0 and import, start it again after the export (on a
cluster, on each manager, the master first). The command also enables it again:

```
sudo systemctl enable --now wazuh-manager filebeat
```

Wazuh 4.x then keeps receiving alerts. Just before you switch Wazuh 4.x off:

1. Run the export again on Wazuh 4.x. It stops Wazuh 4.x again.

   ```
   sudo ./wazuh-migrate.sh export
   ```

2. Import the new file on Wazuh 5.0.0.

   ```
   sudo ./wazuh-migrate.sh import wazuh-export-wazuh-aio-20261204-091500.tar.gz.gpg
   ```

Copy the new file as the first one, and give its name: the export prints both commands. An export of a stopped
Wazuh 4.x works: it uses what the first export read of your agents while the manager ran. The import adds the alerts
written in between and any new agent, and duplicates nothing.

Import only exports of the same Wazuh 4.x deployment. Importing the export of a second, different Wazuh 4.x deployment
into the same Wazuh 5.0.0 is not supported: its agent IDs, settings and Server API users would replace those of the
first, and its old alerts would mix with the first one's alerts of the same days.

- Parts that did not change since the first import are not loaded again.
- The answers you gave the first time still stand.
- Your rules, when they did not change, are left as they are. When they did change, the rules already switched on are
  updated in place.
- A manager whose settings did not change is not touched and not restarted.
- Dashboards, visualizations and saved searches that an earlier import loaded are updated when they changed on
  Wazuh 4.x. One changed on Wazuh 5.0.0 since, or made there, is left as it is: the screen does not count it as loaded,
  and "To do later" names it, with how to load the Wazuh 4.x copy.
- Agents, their group files (compared by content) and Server API users that did not change are not written again, so
  there is no manager restart for them.
- When a part does need a restart (new agents, changed users), its line on the screen says so. Connected agents
  reconnect within seconds.

**What a second export does not cover.**

- An agent you removed on Wazuh 4.x between the two exports stays on Wazuh 5.0.0 and can still connect with its key:
  "To do later" names the agents Wazuh 5.0.0 has and the newer file does not. Remove those in Wazuh 5.0.0 (Agents
  management > Summary).
- A month both files hold keeps the date of the first import, so its last days are deleted up to a few weeks before
  the retention would delete them. To keep them, give a longer retention (`--alerts-retention`).
- A field of the old alerts that changed kind between the two exports (a number in the first, text in the second) stops
  the old alerts on every run. Delete that month's `wazuh-legacy-4x-alerts-<YYYY.MM>` index on Wazuh 5.0.0 and run the
  import again: the newer file loads the whole month again.
- Old alerts in an index whose name has no date (an index you made) can be loaded twice, and the import then ends with
  exit 4 every time. Leave the old alerts out of the second export (`--only` without `alerts`) when you have such an
  index; the alerts written in between are then not carried.

**Server API users made on Wazuh 5.0.0.** The users part puts the Wazuh 4.x Server API users, roles and policies in
place of the ones Wazuh 5.0.0 has. A user, role, policy or security rule you made on Wazuh 5.0.0 between two imports
is not kept. So make them after the last import, or import the last
file without users (`--only` without `users`). Each import keeps the Wazuh 5.0.0 database it replaces,
`/var/wazuh-manager/api/configuration/security/rbac.db.before-import-<time>` (root only), and names on the screen and in
"To do later" what it held that the file does not, so nothing goes without a word.
