## [5.1.0]

### Added

| Issue | Comment |
| - | - |

### Changed

| Issue | Comment |
| - | - |
| [#1310](https://github.com/wazuh/wazuh-installation-assistant/issues/1310) | Write the cluster settings and the Wazuh indexer hosts in `wazuh-manager.yml`, and stop the installation when the file is not valid |

### Removed

| Issue | Comment |
| - | - |

### Fixed

| Issue | Comment |
| - | - |
| [#1099](https://github.com/wazuh/wazuh-installation-assistant/issues/1099) | Remove the duplicated `types` and `branches` keys from the `pull_request` trigger of the 4.x installation assistant test workflows |
| [#1094](https://github.com/wazuh/wazuh-installation-assistant/issues/1094) | Removed apt-transport-https from the offline installation's required Debian/Ubuntu packages: it is an empty transitional package since apt 1.5 that an offline host can't install, and was blocking offline installs on modern systems |

## Prior versions

- [v5.0.4](https://github.com/wazuh/wazuh-installation-assistant/blob/v5.0.4/CHANGELOG.md)
- [v5.0.1](https://github.com/wazuh/wazuh-installation-assistant/blob/v5.0.1/CHANGELOG.md)
- [v5.0.0](https://github.com/wazuh/wazuh-installation-assistant/blob/v5.0.0/CHANGELOG.md)
