## [v5.0.4]

### Added

| Issue | Comment |
| - | - |

### Changed

| Issue | Comment |
| - | - |
| [#974](https://github.com/wazuh/wazuh-installation-assistant/pull/974) | Adapt Allocator install and invocation to the new installable Python package |
| [#1098](https://github.com/wazuh/wazuh-installation-assistant/issues/1098) | Run the 5.x unit tests workflow only when a pull request changes the code it tests |

### Removed

| Issue | Comment |
| - | - |

### Fixed

| Issue | Comment |
| - | - |
| [#1356](https://github.com/wazuh/wazuh-installation-assistant/issues/1356) | Tell the user, after a cluster import on new hosts, to point the address the agents use to the new cluster when it is in the Wazuh 5.0.4 certificate but can still lead to Wazuh 4.x, instead of saying that there is nothing to change, in the migration tool |
| [#1339](https://github.com/wazuh/wazuh-installation-assistant/issues/1339) | `tools/repository_bumper.sh` bumps a version that follows an underscore, such as the one of `wazuh-agent_X.Y.Z_amd64.deb`, and leaves a longer number alone, such as `5.0.10` in a `5.0.4` bump. The migration tests comment that names a published `artifact_urls.yaml` is on `5.0.4` |
| [#1307](https://github.com/wazuh/wazuh-installation-assistant/pull/1307) | Refuse a root CA directory, `root-ca.pem` or `root-ca.key` that is not owned by root or that other users can change, and a `credentials.env` not owned by root, in the certs tool and `-g` |
| [#1099](https://github.com/wazuh/wazuh-installation-assistant/issues/1099) | Remove the duplicated `types` and `branches` keys from the `pull_request` trigger of the 4.x installation assistant test workflows |
| [#1300](https://github.com/wazuh/wazuh-installation-assistant/issues/1300) | Use `packages.wazuh.com/production/5.x/wpk/`, the default of the Wazuh 5.0.1 manager, as the default agent upgrade package location of the migration tool |
| [#1314](https://github.com/wazuh/wazuh-installation-assistant/pull/1314) | Keep a stopped Wazuh 5.0.4 worker whose settings step is pending when a cluster import is run again, and convert the settings again for the pending steps, in the migration tool |
| [#1309](https://github.com/wazuh/wazuh-installation-assistant/pull/1309) | Refuse rules, decoders, lists, stock ruleset and agent group files with a second name (a hard link) before the migration export stops Wazuh 4.x: a hard-linked rules, decoders, lists or stock ruleset file made an export file that the import refused |
| [#1313](https://github.com/wazuh/wazuh-installation-assistant/pull/1313) | Wipe the copy of the indexer's admin credentials first and ignore further Ctrl-C in the cluster cleanup of the migration tool's `--upgrade-agents` and `--rules-on` |
| [#1322](https://github.com/wazuh/wazuh-installation-assistant/issues/1322) | Name in the migration tool's ruleset report the migrated rules with stock child rules that can give findings where Wazuh 4.x gave no alert of them, and report a rule the ruleset tool failed on (`RM-X-INTERNAL`) as an error of the tool with the path of `errors.txt` |
| [#1344](https://github.com/wazuh/wazuh-installation-assistant/issues/1344) | `tools/repository_bumper.sh` updates `CHANGELOG.md` in the archived format: it renames the first section to the new version, keeps the entries not published yet, adds the old version to `Prior versions`, and fails when it cannot do it |
| [#1343](https://github.com/wazuh/wazuh-installation-assistant/issues/1343) | Match any `5.0.x` version in the migration tool's texts: after the version bumps, a rule that Wazuh refuses left the import without its "To do later" list and `report.md`, and other lines of the screen and the reports were not recognized |
| [#1323](https://github.com/wazuh/wazuh-installation-assistant/pull/1323) | Take any quote style, spacing and attributes in the command blocks looked up by the migration tool |
| [#1312](https://github.com/wazuh/wazuh-installation-assistant/pull/1312) | Write the fields an agent reports for itself (name, platform, OS, architecture) as one visible line in the migration tool's agent upgrade, so they cannot add lines to its verdicts or `report.md` |
| [#1349](https://github.com/wazuh/wazuh-installation-assistant/issues/1349) | Accept `@`, `+`, `,`, `=`, `:`, `%` and `~` in the paths of the certs tool, such as the `/home/<user>@<domain>` home directories of Active Directory accounts, and stop before the root CA is created when the path of `config.yml` is not supported |

## Prior versions

- [v5.0.1](https://github.com/wazuh/wazuh-installation-assistant/blob/v5.0.1/CHANGELOG.md)
- [v5.0.0](https://github.com/wazuh/wazuh-installation-assistant/blob/v5.0.0/CHANGELOG.md)
