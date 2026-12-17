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
| [#1307](https://github.com/wazuh/wazuh-installation-assistant/pull/1307) | Refuse a root CA directory, `root-ca.pem` or `root-ca.key` that is not owned by root or that other users can change, and a `credentials.env` not owned by root, in the certs tool and `-g` |

## [v5.0.0]

### Added

| Issue | Comment |
| - | - |
| [#1248](https://github.com/wazuh/wazuh-installation-assistant/pull/1248) | Add the 4.x to 5.0 migration tool |
| [#1257](https://github.com/wazuh/wazuh-installation-assistant/issues/1257) | In wazuh-passwords-tool.sh, find the Wazuh indexer security plugin tools under `plugins/wazuh-indexer-security/` and its configuration under `/etc/wazuh-indexer/wazuh-indexer-security/`, where the plugin built from the `wazuh-indexer-security` fork installs and reads them, falling back to `opensearch-security` for earlier packages. Name the new configuration directory in the backup and restore and security guides |
| [#1253](https://github.com/wazuh/wazuh-installation-assistant/issues/1253) | In the installation summary, give the enrollment token command that prints only the token. With `--offline-installation`, tell to install the agent package copied to the endpoint with the token and start it, instead of Deploy new agent, whose commands download the agent, and link the offline guide. With `--offline-installation`, check every required package before stopping and name all the missing ones at once, with the commands to download them with their dependencies on a host with Internet access and install them, instead of stopping at the first one. On RPM-based systems, check what the installed packages provide, so `gnupg2` counts as `gnupg`. In the offline installation assistant guide, explain that the content shipped with the Wazuh indexer keeps loading after the installation, and link the offline content update procedure |
| [#1233](https://github.com/wazuh/wazuh-installation-assistant/issues/1233) | Document the Wazuh indexer setup files (`/etc/wazuh-indexer/wazuh-indexer-setup/`): back them up, use the same files on every Wazuh indexer node, place them before the cluster forms, and explain that a change takes effect at restart and only for new indices. Remove `opensearch-observability/`, which the 5.0 Wazuh indexer does not have, from the backup and restore commands |
| [#1232](https://github.com/wazuh/wazuh-installation-assistant/issues/1232) | Document the migration of a 4.x deployment installed with the installation assistant to 5.0, on new hosts or on the same hosts, with `wazuh-migrate-identity.py` and a snapshot of the 4.x indices, and link it from the upgrade guides, which only said that the upgrade from 4.x is not supported |
| [#1053](https://github.com/wazuh/wazuh-installation-assistant/issues/1053) | Document how to renew the root CA and rename a Wazuh indexer node, start a new Wazuh indexer node only after the existing ones trust it, document a one-node-at-a-time Wazuh indexer upgrade, and fix the upgrade and offline guides found while testing the remaining install-time credentials scenarios |
| [#1169](https://github.com/wazuh/wazuh-installation-assistant/issues/1169) | Test the all-in-one installation on a RHEL host with firewalld enabled, with an agent on another host that enrolls once the documented ports are opened, and remove the integration test step that disabled the host firewall, which had no firewall to disable |
| [#1177](https://github.com/wazuh/wazuh-installation-assistant/issues/1177) | Add a `Next steps` part to the installation summary that explains how to enroll agents with a token and links to the agent installation guide |
| [#1116](https://github.com/wazuh/wazuh-installation-assistant/pull/1116) | Check that every Wazuh package is signed with the Wazuh key, whose fingerprint is pinned, before installing it; include the key in the offline bundle, refuse `http://` artifact URLs, and add `--skip-signature-check` for unsigned development packages |
| [#1121](https://github.com/wazuh/wazuh-installation-assistant/issues/1121) | Issue the Server API certificate (`apid.pem`) from root-ca in wazuh-certs-tool, deploy it, and add the `-ap\|--api-san` option |
| [#1025](https://github.com/wazuh/wazuh-installation-assistant/issues/1025) | Publish the shared `wazuh-credentials.sh` library used by the component packages as a build artifact |
| [#1027](https://github.com/wazuh/wazuh-installation-assistant/issues/1027) | Complete the agent listener certificate: SAN coverage, ip lists, public addresses, and a load balancer leaf |
| [#1009](https://github.com/wazuh/wazuh-installation-assistant/issues/1009) | Issue the agent listener certificate from root-ca in wazuh-certs-tool and deploy it |
| [#996](https://github.com/wazuh/wazuh-installation-assistant/issues/996) | Restore the -a\|--change-all option in wazuh-passwords-tool.sh to rotate all Wazuh indexer and Wazuh API passwords in one execution. |
| [#861](https://github.com/wazuh/wazuh-installation-assistant/issues/861) | Added bump-issue-link input in the 5.x bumper workflow. |
| [#894](https://github.com/wazuh/wazuh-installation-assistant/pull/894) | Add integration test module docs |
| [#843](https://github.com/wazuh/wazuh-installation-assistant/issues/843) | The passwords tool corrupts the admin hash |
| [#805](https://github.com/wazuh/wazuh-installation-assistant/pull/805) | Add open and reopened types for pull requests trigger in check_unit_tests workflow |
| [#785](https://github.com/wazuh/wazuh-installation-assistant/issues/785) | Dashboard connection error messages with the API. |
| [#784](https://github.com/wazuh/wazuh-installation-assistant/pull/784) | Added support for pre-release installation in documentation |
| [#710](https://github.com/wazuh/wazuh-installation-assistant/issues/710) | Add repository installation documentation |
| [#778](https://github.com/wazuh/wazuh-installation-assistant/issues/778) | Inconsistency in Amazon Linux 2023 dependencies in the assistant |
| [#713](https://github.com/wazuh/wazuh-installation-assistant/issues/713) | Support Revert bump functionality in wazuh-installation-assistant |
| [#602](https://github.com/wazuh/wazuh-installation-assistant/issues/602) | Missing documentation in the wazuh-installation-assistant repository |
| [#592](https://github.com/wazuh/wazuh-installation-assistant/issues/592) | Wazuh installation assistant test documentation. |
| [#590](https://github.com/wazuh/wazuh-installation-assistant/issues/590) | Wazuh installation assistant integration tests |
| [#666](https://github.com/wazuh/wazuh-installation-assistant/issues/666) | Add --set-as-main flag support to repository bumper. |
| [#662](https://github.com/wazuh/wazuh-installation-assistant/issues/662) | Missing wazuh-offline-installation documentation |
| [#589](https://github.com/wazuh/wazuh-installation-assistant/issues/589) | wazuh-passwords-tool integration tests and unit tests |
| [#628](https://github.com/wazuh/wazuh-installation-assistant/issues/628) | Certificates with multiple SAN |
| [#579](https://github.com/wazuh/wazuh-installation-assistant/issues/579) | Add documentation for Installation Assistant Tools in 5.0 |
| [#571](https://github.com/wazuh/wazuh-installation-assistant/issues/571) | Ensure the artifacts contain the version to the patch and revision level |
| [#518](https://github.com/wazuh/wazuh-installation-assistant/issues/518) | Backport the --install-dependencies option from 6.0 to main |
| [#513](https://github.com/wazuh/wazuh-installation-assistant/issues/513) | Add new custom internal users to the password file generation process in the password tool |
| [#511](https://github.com/wazuh/wazuh-installation-assistant/issues/511) | Remove Filebeat references from the password tool |
| [#515](https://github.com/wazuh/wazuh-installation-assistant/issues/515) | Remove all the custom option from the installation assistant |
| [#520](https://github.com/wazuh/wazuh-installation-assistant/issues/520) | Update the build workflow to upload config.yml along with the generated artifacts |

### Changed

| Issue | Comment |
| - | - |
| [#1278](https://github.com/wazuh/wazuh-installation-assistant/issues/1278) | Clearer installation assistant and password tool messages from the 5.0.0 user testing ([internal-devel-requests#8140](https://github.com/wazuh/internal-devel-requests/issues/8140), [#8143](https://github.com/wazuh/internal-devel-requests/issues/8143)): download errors give the cause in plain words (HTTP status, network error), the next step and the log, and no longer print the query string of a pre-signed URL; a missing node file suggests checking the node name before running `-g` again; the `-d` and `-of` errors say that `-g` takes neither; the `-g` output says that later edits to `config.yml` are not used; the `-wd` summary reads the password with the full path of the archive and points to changing the `admin` password; the password prompt shows the password rule; the uninstall end message names the logs that stay; a missing `artifact_urls.yaml` says what the file is; fix the `-wd` and `-s` argument errors |
| [#1246](https://github.com/wazuh/wazuh-installation-assistant/issues/1246) | In a cluster of more than one Wazuh manager node, write the address of the master node in `config.yml` in the `<cluster><bind_addr>` of the master node instead of `0.0.0.0`, when it is an address of the host, and print a warning and keep `0.0.0.0` when it is not; use it in the step-by-step guides and document it in the assisted guides |
| [#1229](https://github.com/wazuh/wazuh-installation-assistant/issues/1229) | Log the creation of a new root CA as INFO and say that it is expected for a new deployment, and remove the extra dash of the `--- Wazuh dashboard ---` and `--- Dependencies ---` headers |
| [#1226](https://github.com/wazuh/wazuh-installation-assistant/pull/1226) | Describe the 5.0.0 product in the docs, comments and test docstrings without the pre-release chronology, remove the unused `LAST_STAGE`, align the README and the workflows README with the code, and pin the links to other Wazuh repositories to `v5.0.0` |
| [#1170](https://github.com/wazuh/wazuh-installation-assistant/issues/1170) | Make the Wazuh server API of an all-in-one install listen only on `127.0.0.1` and `::1`, unless `-ap\|--api-san` is given, and document it, the legacy ports 1514 and 1515, and how to close them |
| [#1179](https://github.com/wazuh/wazuh-installation-assistant/issues/1179) | wazuh-passwords-tool creates the `local.env` of the package that owns the user when no credential file of the host holds it, so a new password is never lost; clarify the Wazuh dashboard dependencies, the `-as\|-ap` addresses on certificate renewal and the manager certificate order in the docs; explain that `-wi\|-wd\|-wm` take no argument; fix the offline guides: the Wazuh indexer packages load their content snapshots offline, keep `update_on_start` enabled, and list every tool the assistant checks on each host |
| [#1168](https://github.com/wazuh/wazuh-installation-assistant/issues/1168) | Log one line per package whose signature was verified, with the fingerprint of the Wazuh key, log the check for an existing installation as INFO, and detect the installed DEB packages with `dpkg-query` instead of `apt list --installed` |
| [#1139](https://github.com/wazuh/wazuh-installation-assistant/issues/1139) | Adapt to the 5.0.0 RC 2 per-package credentials: write each package `local.env`, CA and certificates under `/etc/<package>` instead of `/etc/wazuh`, keep the `-g` root CA and passwords in `wazuh-ca/`, read passwords from the package `export/` files, move the manager configuration to `/etc/wazuh-manager`, and print the package credential problems when a service does not start |
| [#1144](https://github.com/wazuh/wazuh-installation-assistant/issues/1144) | Print the admin password at the end of an all-in-one install when the output is an interactive terminal, keeping it out of the install log and of redirected output |
| [#1128](https://github.com/wazuh/wazuh-installation-assistant/pull/1128) | Adapt the integration tests to install-time credentials: agent listener address in the distributed flow, no install files in the offline flow, password generated without -p, expected version of the branch, and fail the job when a test fails |
| [#1112](https://github.com/wazuh/wazuh-installation-assistant/issues/1112) | Keep the log of every run in `/var/log/wazuh-install.log`: each run appends to it with a header line (date, assistant version and options) instead of emptying it |
| [#1105](https://github.com/wazuh/wazuh-installation-assistant/issues/1105) | Rename the Wazuh server API user `wazuh-wui` to `wazuh-internal-client`. The `WAZUH_MANAGER_WUI_PASSWORD` key keeps its name |
| [#1110](https://github.com/wazuh/wazuh-installation-assistant/pull/1110) | Start the OVA and AMI integration tests from PR labels |
| [#1092](https://github.com/wazuh/wazuh-installation-assistant/issues/1092) | Say how to share the CA when the credentials library creates a new one |
| [#1093](https://github.com/wazuh/wazuh-installation-assistant/issues/1093) | Print the real dashboard addresses and the exact command that reads the admin password in the install summary, and log it |
| [#1091](https://github.com/wazuh/wazuh-installation-assistant/issues/1091) | Write credentials.env values unquoted when they need no quoting, and describe the user of each key in its header |
| [#1061](https://github.com/wazuh/wazuh-installation-assistant/issues/1061) | Add port 1517 to the firewall warning and the port checks of the installation assistant |
| [#1058](https://github.com/wazuh/wazuh-installation-assistant/issues/1058) | Add port 1517 to the Wazuh manager entry of the glossary |
| [#1052](https://github.com/wazuh/wazuh-installation-assistant/issues/1052) | Rewrite the step-by-step guides (all-in-one, distributed and offline) for install-time credentials, and fix the development packages, dependencies and node name documentation of the installation assistant |
| [#1067](https://github.com/wazuh/wazuh-installation-assistant/issues/1067) | Print the dashboard node address in the installation summary and wait until the dashboard answers |
| [#1025](https://github.com/wazuh/wazuh-installation-assistant/issues/1025) | Align wazuh-passwords-tool.sh and wazuh-certs-tool.sh with the shared `wazuh-credentials.sh` library |
| [#1025](https://github.com/wazuh/wazuh-installation-assistant/issues/1025) | Let the component packages create the credentials in wazuh-install.sh: the all-in-one installation no longer creates certificates or passwords, and in a distributed installation -g generates the passwords and the certificates and each node places them before its package is installed |
| [#1025](https://github.com/wazuh/wazuh-installation-assistant/issues/1025) | Restrict the passwords the shared credentials library generates and accepts to `A-Z a-z 0-9 . , _ + : @ % ^ = ~ -`, with at least one uppercase letter, one lowercase letter, one digit and one symbol |
| [#970](https://github.com/wazuh/wazuh-installation-assistant/issues/970) | Deploy manager indexer certificates as root:wazuh-manager |
| [#972](https://github.com/wazuh/wazuh-installation-assistant/pull/972) | Change Codebuild runners to Github runners |
| [#909](https://github.com/wazuh/wazuh-installation-assistant/pull/909) | Change upload and download methods |
| [#928](https://github.com/wazuh/wazuh-installation-assistant/issues/928) | Update deployment for Wazuh Indexer 5.0.0 RBAC. |
| [#915](https://github.com/wazuh/wazuh-installation-assistant/issues/915) | The Wazuh indexer heap size was modified for the AIO installation. |
| [#930](https://github.com/wazuh/wazuh-installation-assistant/pull/930) | Add new WF for changelog check |
| [#885](https://github.com/wazuh/wazuh-installation-assistant/pull/885) | PR Revamp 5.0.0 |
| [#876](https://github.com/wazuh/wazuh-installation-assistant/pull/876) | Migrate GH runner to codebuild |
| [#855](https://github.com/wazuh/wazuh-installation-assistant/issues/855) | Minor change in step-by-step AIO documentation |
| [#835](https://github.com/wazuh/wazuh-installation-assistant/issues/835) | E2E documentation error found |
| [#829](https://github.com/wazuh/wazuh-installation-assistant/issues/829) | Change run_as: false default reference to run_as: true |
| [#792](https://github.com/wazuh/wazuh-installation-assistant/issues/792) | Delete Vulnerability Detection configuration log from the installation assistant |
| [#776](https://github.com/wazuh/wazuh-installation-assistant/issues/776) | wazuh-certs-tool script referenced but never used on Clusterized installations. |
| [#757](https://github.com/wazuh/wazuh-installation-assistant/issues/757) | Update step-by-step installation documentation. |
| [#720](https://github.com/wazuh/wazuh-installation-assistant/issues/720) | Change the destination path of the artifact_urls file in wazuh-installation-assistant. |
| [#694](https://github.com/wazuh/wazuh-installation-assistant/issues/694) | Improve the usage example for DNS or IP in config.yml |
| [#649](https://github.com/wazuh/wazuh-installation-assistant/issues/649) | Adapt the config.yml component names to match the default certificate names. |
| [#678](https://github.com/wazuh/wazuh-installation-assistant/pull/678) | Updated GitHub actions version for wazuh-installation-assistant main workflows. |
| [#673](https://github.com/wazuh/wazuh-installation-assistant/issues/673) | Ensure correct Wazuh manager certificates ownership |
| [#668](https://github.com/wazuh/wazuh-installation-assistant/issues/668) | Standarize Artifact URL keys. |
| [#663](https://github.com/wazuh/wazuh-installation-assistant/issues/663) | unneeded verification of package sudo in wazuh-password-tool.sh. |
| [#656](https://github.com/wazuh/wazuh-installation-assistant/issues/656) | Review and update the passwords tool's naming conventions. |
| [#655](https://github.com/wazuh/wazuh-installation-assistant/pull/655) | Installation assistant update pre release and prod artifact urls file paths bucket and naming. |
| [#650](https://github.com/wazuh/wazuh-installation-assistant/pull/650) | Updated wazuh-installation-assistant documentation config and tooling versions to meet new standards. |
| [#641](https://github.com/wazuh/wazuh-installation-assistant/pull/641) | Update artifact generation jobs to use wz-linux dedicated runner group |
| [#625](https://github.com/wazuh/wazuh-installation-assistant/issues/625) | Wazuh Manager/Agent Separation — Breaking Changes Summary |
| [#619](https://github.com/wazuh/wazuh-installation-assistant/issues/619) | Verify that the Wazuh installation tools comply with the development naming convention |
| [#600](https://github.com/wazuh/wazuh-installation-assistant/issues/600) | Change path and artifact names |
| [#601](https://github.com/wazuh/wazuh-installation-assistant/issues/601) | Change server references to manager |
| [#562](https://github.com/wazuh/wazuh-installation-assistant/pull/562) | Composite names update |
| [#519](https://github.com/wazuh/wazuh-installation-assistant/issues/519) | Change component installation to use packages instead of repositories |
| [#538](https://github.com/wazuh/wazuh-installation-assistant/issues/538) | Change the wazuh.yml references to opensearch_dashboards.yml |
| [#514](https://github.com/wazuh/wazuh-installation-assistant/issues/514) | Remove Filebeat references from the installation assistant |
| [#510](https://github.com/wazuh/wazuh-installation-assistant/issues/510) | Remove Filebeat references from the certs tool |

### Removed

| Issue | Comment |
| - | - |
| [#1225](https://github.com/wazuh/wazuh-installation-assistant/issues/1225) | Stop issuing, requiring and placing the Wazuh manager client certificate for the Wazuh indexer (`<node>.pem`, deployed as `indexer-connector.pem`): the Wazuh manager logs in to the Wazuh indexer with a password |
| [#1147](https://github.com/wazuh/wazuh-installation-assistant/issues/1147) | Remove the legacy Bach/Docker unit tests, replaced by the pytest suite |
| [#1139](https://github.com/wazuh/wazuh-installation-assistant/issues/1139) | Remove the shared `wazuh-credentials.sh` library and its build artifact |
| [#961](https://github.com/wazuh/wazuh-installation-assistant/issues/961) | Remove unnecessary debhelper install-time dependency |
| [#836](https://github.com/wazuh/wazuh-installation-assistant/issues/836) | Wazuh dashboard initialization message. |
| [#811](https://github.com/wazuh/wazuh-installation-assistant/issues/811) | Remove -i option from installation assistant |
| [#787](https://github.com/wazuh/wazuh-installation-assistant/issues/787) | Disable 4.x test triggers in the main branch. |
| [#653](https://github.com/wazuh/wazuh-installation-assistant/issues/653) | Offline prerequisites mismatch (lsof, yum-utils / dnf-utils) causes errors and confusing UX |
| [#587](https://github.com/wazuh/wazuh-installation-assistant/issues/587) | Remove last_stage variable from the Installation Assistant |
| [#582](https://github.com/wazuh/wazuh-installation-assistant/issues/582) | RRemove options related with the certs path in the Passwords Tool |
| [#542](https://github.com/wazuh/wazuh-installation-assistant/issues/542) | Remove harcoded configuration files and modify them instead |
| [#555](https://github.com/wazuh/wazuh-installation-assistant/issues/555) | The Password tool should support only individual password changes and remove file-based options |
| [#554](https://github.com/wazuh/wazuh-installation-assistant/issues/554) | Remove the Password Tool from the Installation Assistant |

### Fixed

| Issue | Comment |
| - | - |
| [#1306](https://github.com/wazuh/wazuh-installation-assistant/issues/1306) | Embed the ruleset tool 1.3.1 in the migration tool, so the import no longer stops at the ruleset step with `KeyError` when a custom rule file of `etc/rules` sorts before a stock rule file and a stock `<if_group>` or `<if_matched_group>` rule links to one of its rules |
| [#1298](https://github.com/wazuh/wazuh-installation-assistant/pull/1298) | Look for the downloaded artifact URLs file in the directory of the script, where it is saved, instead of the working directory, so the installation no longer stops with `Failed to download the artifact URLs file` when the script is run from another directory |
| [#1297](https://github.com/wazuh/wazuh-installation-assistant/issues/1297) | Read the package URLs of the artifact URLs file without `xargs`, and add `findutils` to the dependencies of yum systems, so the download works on minimal images without `findutils`, such as the `amazonlinux:2023` container |
| [#1292](https://github.com/wazuh/wazuh-installation-assistant/issues/1292) | On RPM-based systems, check what the installed packages provide before installing the dependencies, so `coreutils-single`, which container images ship, counts as `coreutils` for every component and the all-in-one installation no longer stops with `Cannot install dependency: coreutils` on Amazon Linux 2023 containers. Stop replacing `coreutils` with `coreutils-single` when `/.dockerenv` exists, which failed on containers with `coreutils` installed |
| [#1277](https://github.com/wazuh/wazuh-installation-assistant/pull/1277) | In the offline guides, set `plugins.content_manager.catalog.update_on_schedule` to `false` on every Wazuh indexer node, with the optional `plugins.content_manager.telemetry.enabled: false`, so an offline Wazuh indexer does not try to reach Wazuh CTI every hour: in `opensearch.yml` before the first start in the step-by-step guide, and with one `PUT _cluster/settings` request after the assisted installation, which applies them to every node with no restart |
| [#1276](https://github.com/wazuh/wazuh-installation-assistant/pull/1276) | Check for root before `-dw\|--download-wazuh` starts, as for every other option but `-V`, instead of failing on the first package with an error that named its URL. In the offline download guide, run the download with `sudo`, and say that `wazuh-offline.tar.gz` is also owned by `root` with mode `0600` and is copied with `sudo`, as `wazuh-install-files.tar` |
| [#1249](https://github.com/wazuh/wazuh-installation-assistant/issues/1249) | In wazuh-passwords-tool.sh, try the `securityadmin.sh` backup and load up to 5 times, 5 seconds apart, so a request the Wazuh indexer rejects for a moment while it is busy does not abort the password rotation |
| [#1216](https://github.com/wazuh/wazuh-installation-assistant/issues/1216) | Fix the documentation drift for 5.0.0: build workflow inputs and SHA512 checksums, password rule and unit test names, unit test module table, OpenSearch 3.6 references, and the `-d` option requirements |
| [#1200](https://github.com/wazuh/wazuh-installation-assistant/issues/1200) | Add `localhost`, `127.0.0.1` and `::1` to the agent listener certificate (`remoted.pem`) of each Wazuh manager node, as the Wazuh manager package does, so an enrollment token for a loopback address works on a distributed or step-by-step installation |
| [#1201](https://github.com/wazuh/wazuh-installation-assistant/issues/1201) | Move the multi-address example of the `config.yml` template into the Wazuh manager section so it can be uncommented in place, give each commented node its own placeholder, and shorten the `load_balancer` comment |
| [#1202](https://github.com/wazuh/wazuh-installation-assistant/issues/1202) | Create and place the admin certificate in the procedure to add a Wazuh indexer node to an existing deployment, without which the new node does not start |
| [#1192](https://github.com/wazuh/wazuh-installation-assistant/pull/1192) | Fixing integration tests |
| [#1165](https://github.com/wazuh/wazuh-installation-assistant/issues/1165) | Align the requirements page, the all-in-one guides and the glossary with the minimum hardware the installation assistant checks and the CA file the dashboard publishes for sharing, and give the disk space of an all-in-one installation instead of the 4.x figures per agent |
| [#1171](https://github.com/wazuh/wazuh-installation-assistant/issues/1171) | Verify the post-install checks of the guides, and the checks of the upgrade guide, with `curl --cacert` and the CA certificate each package publishes in `export/` or keeps in `certs/`, instead of turning TLS verification off with `curl -k` |
| [#1172](https://github.com/wazuh/wazuh-installation-assistant/issues/1172) | `-h\|--help` of the installation assistant, wazuh-certs-tool and wazuh-passwords-tool exits with 0; the help of `-d` no longer names a versioned script; the apt and yum output keeps its line breaks in the log |
| [#1164](https://github.com/wazuh/wazuh-installation-assistant/issues/1164) | Stop requiring `apt-transport-https`, an empty transitional package on Ubuntu 26.04, and report missing packages as an error. Running a command that does not need root, such as `-V`, as a regular user no longer tries to write the log file |
| [#1162](https://github.com/wazuh/wazuh-installation-assistant/issues/1162) | Keep the Wazuh indexer and its `/var/log/wazuh-indexer/` directory when `--start-cluster` is cancelled or fails: a rollback now only removes the files and systemd links of the components of the failed step. `--start-cluster` names the Wazuh indexer nodes of `config.yml` while it waits for the cluster to form, stops after 300 seconds with a clear error, and its messages no longer mention an installation |
| [#1156](https://github.com/wazuh/wazuh-installation-assistant/issues/1156) | Align the docs with the 5.0.0 packages: certificates owned by root with the service group, the offline package signature check, supported Ubuntu versions, missing options and node procedures, the `artifact_urls.yaml` name in the `-d` help, the Server API passwords in a cluster, and the upgrade and backup guides, which now follow the Wazuh manager documentation |
| [#1157](https://github.com/wazuh/wazuh-installation-assistant/issues/1157) | Configure nodes that only have `dns` in `config.yml` with that name instead of skipping them, which shifted or emptied the addresses of the other nodes |
| [#1158](https://github.com/wazuh/wazuh-installation-assistant/issues/1158) | Allow combining certificate options in one run of `wazuh-certs-tool.sh` (for example `-wi -wd`): every option writes to the same temporary directory, which is moved to `wazuh-certificates` once |
| [#1099](https://github.com/wazuh/wazuh-installation-assistant/issues/1099) | Remove the duplicated `types` and `branches` keys from the `pull_request` trigger of the 4.x installation assistant test workflows |
| [#1130](https://github.com/wazuh/wazuh-installation-assistant/issues/1130) | Give the manager indexer connector certificate pair the `root:wazuh-manager` owner on a distributed install, so the manager can connect to the indexer |
| [#1054](https://github.com/wazuh/wazuh-installation-assistant/issues/1054) | Fix small installer points after install-time credentials |
| [#1107](https://github.com/wazuh/wazuh-installation-assistant/issues/1107) | Repository bumper only replaces the stage when it is attached to the bumped version |
| [#1111](https://github.com/wazuh/wazuh-installation-assistant/issues/1111) | Align the hardware check with the documented minimums, add up the components already installed on the host, and write GB in the warning |
| [#1114](https://github.com/wazuh/wazuh-installation-assistant/issues/1114) | Print the section header of `-u\|--uninstall` before the per-component checks and end the run with "Uninstall finished." or "Nothing to uninstall." |
| [#1119](https://github.com/wazuh/wazuh-installation-assistant/issues/1119) | With `-v`, the tools read the exit code of `tee` instead of the command, so failed service starts, security initialization and downloads were reported as successful |
| [#1113](https://github.com/wazuh/wazuh-installation-assistant/issues/1113) | Fix the final messages of the offline download and link the offline installation guide of the assistant's own version |
| [#1108](https://github.com/wazuh/wazuh-installation-assistant/issues/1108) | Update the offline installation guide: no `-g` or `wazuh-install-files.tar` for all-in-one, `--agent-san` for distributed, dependency lists and dashboard password |
| [#1049](https://github.com/wazuh/wazuh-installation-assistant/issues/1049) | Warn when wazuh-certs-tool.sh creates a new root CA, and document how to add a Wazuh manager worker to an existing deployment with its root CA |
| [#1070](https://github.com/wazuh/wazuh-installation-assistant/issues/1070) | Fix the stale CI workflow file names and the integration test matrix in the test reference docs |
| [#1071](https://github.com/wazuh/wazuh-installation-assistant/issues/1071) | Fix the `config.yml` file name on the installation assistant page, and stop the package download commands of the documentation from saving HTTP error pages |
| [#1075](https://github.com/wazuh/wazuh-installation-assistant/issues/1075) | Start the Wazuh agent after installing it in the enrollment steps of the deployment guides |
| [#1062](https://github.com/wazuh/wazuh-installation-assistant/issues/1062) | Fix the global.db path, the incomplete Wazuh indexer restore, and a wrong dashboard menu name in the upgrade and backup guides |
| [#1068](https://github.com/wazuh/wazuh-installation-assistant/issues/1068) | Fix unclosed code fence and stale build artifact names in the generate-artifacts-manually guide and the glossary |
| [#1060](https://github.com/wazuh/wazuh-installation-assistant/issues/1060) | Fix broken code blocks in the documentation |
| [#1086](https://github.com/wazuh/wazuh-installation-assistant/pull/1086) | wazuh-certs-tool.sh and the distributed install no longer use fixed temporary directories in /tmp that another local user can create first |
| [#1026](https://github.com/wazuh/wazuh-installation-assistant/pull/1026) | wazuh-certs-tool.sh no longer relaxes generated private key permissions to world-readable |
| [#1023](https://github.com/wazuh/wazuh-installation-assistant/issues/1023) | Check the Wazuh manager keystore writes in the passwords tool and the installation assistant, and stop before the new password reaches the Wazuh indexer when a write fails |
| [#999](https://github.com/wazuh/wazuh-installation-assistant/issues/999) | Write both keystore keys for the wazuh-manager user, guard the manager restart with the service state, restart the services after the new passwords reach the Wazuh indexer, and document the multi-node procedure |
| [#992](https://github.com/wazuh/wazuh-installation-assistant/issues/992) | Remove test_check_wazuh_manager_monitord, daemon retired in 5.0.0 |
| [#950](https://github.com/wazuh/wazuh-installation-assistant/issues/950) | Align the passwords tool minimum length with the 12-character Wazuh server API policy |
| [#969](https://github.com/wazuh/wazuh-installation-assistant/issues/969) | Report skipped bumps in the repository bumper workflow |
| [#956](https://github.com/wazuh/wazuh-installation-assistant/pull/956) | Fixed changelog check workflow to accept Prior versions entries |
| [#933](https://github.com/wazuh/wazuh-installation-assistant/issues/933) | E2E Documentation issues in Release 5.0.0. |
| [#924](https://github.com/wazuh/wazuh-installation-assistant/issues/924) | Change minimum hardware requirements |
| [#925](https://github.com/wazuh/wazuh-installation-assistant/issues/925) | Fix typo |
| [#913](https://github.com/wazuh/wazuh-installation-assistant/issues/913) | Fix bumper workflow failure when bump produces no changes |
| [#875](https://github.com/wazuh/wazuh-installation-assistant/issues/875) | Bumper script issue when the tag is set to false |
| [#822](https://github.com/wazuh/wazuh-installation-assistant/issues/822) | Incorrect behavior when using the -d option in the Installation Assistant |
| [#793](https://github.com/wazuh/wazuh-installation-assistant/issues/793) | Recommended systems in the installation assistant differ from the compatibility matrix |
| [#799](https://github.com/wazuh/wazuh-installation-assistant/issues/799) | Removed simple quote from manager.sh. |
| [#758](https://github.com/wazuh/wazuh-installation-assistant/issues/758) | E2E documentation errors found |
| [#704](https://github.com/wazuh/wazuh-installation-assistant/issues/704) | Unexpected log messages in 4.14.5 RC1 assistant |
| [#693](https://github.com/wazuh/wazuh-installation-assistant/issues/693) | Improve input handling in YAML configuration parser. |
| [#654](https://github.com/wazuh/wazuh-installation-assistant/issues/654) | Wazuh Dashboard API host misconfigured (blank) leads to Invalid manager API URL. |
| [#652](https://github.com/wazuh/wazuh-installation-assistant/issues/652) | Offline one-liner (quickstart) AIO hang during files validation. |
| [#622](https://github.com/wazuh/wazuh-installation-assistant/issues/622) | The certificates script does not generate certificates when a valid YAML format is used |
| [#533](https://github.com/wazuh/wazuh-installation-assistant/issues/533) | Improve cluster initialization message to cluster security settings |

## Prior versions
- []()
