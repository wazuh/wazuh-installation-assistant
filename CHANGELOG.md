## [v5.0.1]

### Added

| Issue | Comment |
| - | - |

### Changed

| Issue | Comment |
| - | - |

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

## Prior versions

- [v5.0.0](https://github.com/wazuh/wazuh-installation-assistant/blob/v5.0.0/CHANGELOG.md)
