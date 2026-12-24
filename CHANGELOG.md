## [v5.0.1]

### Added

| Issue | Comment |
| - | - |

### Changed

| Issue | Comment |
| - | - |
| [#1279](https://github.com/wazuh/wazuh-installation-assistant/issues/1279) | `-g` issues the certificate of the `load_balancer` entries of `config.yml` and refuses one node name in two sections. The installer names the next step at the end of `-wi`, `-s` and `-wm`, and says how long the Wazuh dashboard steps can take. Log lines start with a year-first date and the UTC offset. `wazuh-install-files.tar` is a plain tar file. The password tool checks the user before it asks for the password, and says when it did not update `wazuh-ca/credentials.env`. A shorter root CA line on a new deployment, and plainer `-g` and `-as` texts |

### Removed

| Issue | Comment |
| - | - |

### Fixed

| Issue | Comment |
| - | - |
| [#1306](https://github.com/wazuh/wazuh-installation-assistant/issues/1306) | Embed the ruleset tool 1.3.1 in the migration tool, so the import no longer stops at the ruleset step with `KeyError` when a custom rule file of `etc/rules` sorts before a stock rule file and a stock `<if_group>` or `<if_matched_group>` rule links to one of its rules |
| [#1300](https://github.com/wazuh/wazuh-installation-assistant/issues/1300) | Use `packages.wazuh.com/production/5.x/wpk/`, the default of the Wazuh 5.0.1 manager, as the default agent upgrade package location of the migration tool |
| [#1307](https://github.com/wazuh/wazuh-installation-assistant/pull/1307) | Refuse a root CA directory, `root-ca.pem` or `root-ca.key` that is not owned by root or that other users can change, and a `credentials.env` not owned by root, in the certs tool and `-g` |
| [#1321](https://github.com/wazuh/wazuh-installation-assistant/issues/1321) | Install `wazuh-agent_5.0.1_amd64.deb`, the file name of the published package, in "Monitoring the Wazuh manager host" and "Upgrading a Wazuh agent manually" of the migration guide |
| [#1339](https://github.com/wazuh/wazuh-installation-assistant/issues/1339) | `tools/repository_bumper.sh` bumps a version that follows an underscore, such as the one of `wazuh-agent_X.Y.Z_amd64.deb`, and leaves a longer number alone, such as `5.0.10` in a `5.0.1` bump. The DEB package names of the step-by-step guides, the WPK names of the agent upgrade guide, the sample `artifact_urls.yaml` of the usage guide, and the unit and migration tests that the `5.0.1` bump left on `5.0.0` are on `5.0.1` |
| [#1298](https://github.com/wazuh/wazuh-installation-assistant/pull/1298) | Look for the downloaded artifact URLs file in the directory of the script, where it is saved, instead of the working directory, so the installation no longer stops with `Failed to download the artifact URLs file` when the script is run from another directory |
| [#1297](https://github.com/wazuh/wazuh-installation-assistant/issues/1297) | Read the package URLs of the artifact URLs file without `xargs`, and add `findutils` to the dependencies of yum systems, so the download works on minimal images without `findutils`, such as the `amazonlinux:2023` container |
| [#1344](https://github.com/wazuh/wazuh-installation-assistant/issues/1344) | `tools/repository_bumper.sh` updates `CHANGELOG.md` in the archived format: it renames the first section to the new version, keeps the entries not published yet, adds the old version to `Prior versions`, and fails when it cannot do it |

## Prior versions

- [v5.0.0](https://github.com/wazuh/wazuh-installation-assistant/blob/v5.0.0/CHANGELOG.md)
