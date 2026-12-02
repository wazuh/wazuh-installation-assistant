# Export again before you switch Wazuh 4.x off

This page is for new machines: Wazuh 5.0.0 runs on other machines than Wazuh 4.x. On the same machine there is no
"later": the one export is the last step before the removal (see [Install Wazuh 5.0.0](install-5x.md#on-the-same-machine)).

If you started Wazuh 4.x again after the export (with the command its last lines give), Wazuh 4.x keeps receiving
alerts while you install Wazuh 5.0.0 and import. Just before you switch Wazuh 4.x off:

1. Run the export again on Wazuh 4.x. It stops Wazuh 4.x again.

   ```
   sudo ./wazuh-migrate.sh export
   ```

2. Import the new file on Wazuh 5.0.0.

   ```
   sudo ./wazuh-migrate.sh import wazuh-export-<machine>-<time>.tar.gz.gpg
   ```

The import adds the alerts written in between and any new agent, and duplicates nothing.

Import only exports of the same Wazuh 4.x deployment. Importing the export of a second, different Wazuh 4.x deployment
into the same Wazuh 5.0.0 is not supported: its agent IDs, settings and Server API users would replace those of the
first, and its old alerts would mix with the first one's alerts of the same days.

- Parts that did not change since the first import are not loaded again.
- The answers you gave the first time still stand.
- Your rules, when they did not change, are left as they are. When they did change, the rules already switched on are
  updated in place.
- A manager whose settings did not change is not touched and not restarted.
- Agents, their group files (compared by content) and Server API users that did not change are not written again, so
  there is no manager restart for them.
- When a part does need a restart (new agents, changed users), its line on the screen says so. Connected agents
  reconnect within seconds.

**Server API users made on Wazuh 5.0.0.** The users part puts the Wazuh 4.x Server API users, roles and policies in
place of the ones Wazuh 5.0.0 has. A user, role, policy or security rule you made on Wazuh 5.0.0 between two imports
is not kept. So make them after the last import, or import the last
file without users (`--only` without `users`). Each import keeps the Wazuh 5.0.0 database it replaces,
`/var/wazuh-manager/api/configuration/security/rbac.db.before-import-<time>` (root only), and names on the screen and in
"To do later" what it held that the file does not, so nothing goes without a word.
