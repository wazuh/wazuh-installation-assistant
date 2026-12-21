## [v5.0.1]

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
| [#1307](https://github.com/wazuh/wazuh-installation-assistant/pull/1307) | Refuse a root CA directory, `root-ca.pem` or `root-ca.key` that is not owned by root or that other users can change, and a `credentials.env` not owned by root, in the certs tool and `-g` |
| [#1099](https://github.com/wazuh/wazuh-installation-assistant/issues/1099) | Remove the duplicated `types` and `branches` keys from the `pull_request` trigger of the 4.x installation assistant test workflows |
| [#1300](https://github.com/wazuh/wazuh-installation-assistant/issues/1300) | Use `packages.wazuh.com/production/5.x/wpk/`, the default of the Wazuh 5.0.1 manager, as the default agent upgrade package location of the migration tool |
| [#1314](https://github.com/wazuh/wazuh-installation-assistant/pull/1314) | Keep a stopped Wazuh 5.0.1 worker whose settings step is pending when a cluster import is run again, and convert the settings again for the pending steps, in the migration tool |
| [#1312](https://github.com/wazuh/wazuh-installation-assistant/pull/1312) | Write the fields an agent reports for itself (name, platform, OS, architecture) as one visible line in the migration tool's agent upgrade, so they cannot add lines to its verdicts or `report.md` |

## Prior versions

- [v5.0.0](https://github.com/wazuh/wazuh-installation-assistant/blob/v5.0.0/CHANGELOG.md)
