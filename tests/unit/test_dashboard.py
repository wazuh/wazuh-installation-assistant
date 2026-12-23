"""
Unit tests for install_functions/dashboard.sh

Covers: dashboard_install, dashboard_configure, dashboard_copyCertificates,
        dashboard_initialize
"""

import pytest

from tests.unit.conftest import assert_failure, assert_success, run_bash_function

DASHBOARD = "install_functions/dashboard.sh"
COMMON = "common_functions/common.sh"
COMMON_VARS = "common_functions/commonVariables.sh"
BASE_SOURCES = [COMMON_VARS, COMMON, DASHBOARD]

IGNORE_LOGGER = {"common_logger": "true"}


def make_tar(tmp_path, members):
    """Build a wazuh-install-files.tar holding files named after themselves."""
    import subprocess

    staging = tmp_path / "wazuh-install-files"
    staging.mkdir()
    for name in members:
        (staging / name).write_text(name)
    tar = tmp_path / "wazuh-install-files.tar"
    subprocess.run(["tar", "-cf", str(tar), "-C", str(tmp_path), "wazuh-install-files/"], check=True)
    return tar


# install -o root needs root; the owner of a pre-placed pair is the package's job anyway.
FAKE_INSTALL = 'if [ "$1" = -d ]; then mkdir -p "${@: -1}"; else cp "${@: -2:1}" "${@: -1}"; fi'


class TestDashboardInstall:
    """Tests for dashboard_install.

    The function:
    1. Finds the pre-downloaded package file in download_dir.
    2. Installs via installCommon_yumInstall or installCommon_aptInstall.
    3. Calls common_checkInstalled and checks install_result / dashboard_installed.
    """

    def _run(self, sys_type, sep, tmp_path, pkg_install_success=True):
        ext = "rpm" if sys_type == "yum" else "deb"
        pkg_dir = tmp_path / "packages"
        pkg_dir.mkdir()
        (pkg_dir / f"wazuh-dashboard-5.0.1.x86_64.{ext}").touch()

        install_result = "0" if pkg_install_success else "1"
        dashboard_installed = "1" if pkg_install_success else ""

        mocks = {
            **IGNORE_LOGGER,
            "installCommon_aptInstall": f"install_result={install_result}",
            "installCommon_yumInstall": f"install_result={install_result}",
            "common_checkInstalled": f"dashboard_installed={dashboard_installed}; install_result={install_result}",
            "installCommon_rollBack": "true",
        }
        return run_bash_function(
            BASE_SOURCES,
            "dashboard_install",
            mocks,
            {
                "sys_type": sys_type,
                "sep": sep,
                "dashboard_version": "5.0.1",
                "dashboard_revision": "1",
                "base_path": str(tmp_path),
                "download_packages_directory": "packages",
            },
        )

    def test_fail_package_not_found_yum(self, tmp_path):
        """Exit 1 when no .rpm package file is present in download_dir."""
        result = run_bash_function(
            BASE_SOURCES,
            "dashboard_install",
            {**IGNORE_LOGGER, "installCommon_rollBack": "true"},
            {
                "sys_type": "yum",
                "sep": "-",
                "dashboard_version": "5.0.1",
                "dashboard_revision": "1",
                "base_path": str(tmp_path),
                "download_packages_directory": "packages",
            },
        )
        assert_failure(result)

    def test_fail_package_not_found_apt(self, tmp_path):
        """Exit 1 when no .deb package file is present in download_dir."""
        result = run_bash_function(
            BASE_SOURCES,
            "dashboard_install",
            {**IGNORE_LOGGER, "installCommon_rollBack": "true"},
            {
                "sys_type": "apt-get",
                "sep": "=",
                "dashboard_version": "5.0.1",
                "dashboard_revision": "1",
                "base_path": str(tmp_path),
                "download_packages_directory": "packages",
            },
        )
        assert_failure(result)

    def test_fail_yum_install_error(self, tmp_path):
        """Exit 1 when yum package install fails."""
        result = self._run("yum", "-", tmp_path, pkg_install_success=False)
        assert_failure(result)

    def test_fail_apt_install_error(self, tmp_path):
        """Exit 1 when apt package install fails."""
        result = self._run("apt-get", "=", tmp_path, pkg_install_success=False)
        assert_failure(result)

    def test_success_yum_install(self, tmp_path):
        """Exit 0 when yum install succeeds and dashboard is detected."""
        result = self._run("yum", "-", tmp_path, pkg_install_success=True)
        assert_success(result)

    def test_success_apt_install(self, tmp_path):
        """Exit 0 when apt install succeeds and dashboard is detected."""
        result = self._run("apt-get", "=", tmp_path, pkg_install_success=True)
        assert_success(result)

    def test_says_it_can_take_minutes(self, tmp_path):
        """The package install takes some minutes and prints nothing meanwhile."""
        result = run_bash_function(
            BASE_SOURCES, "dashboard_install",
            {"common_logger": 'echo "LOG:$*"', "installCommon_rollBack": "true"},
            {"sys_type": "apt-get", "base_path": str(tmp_path), "download_packages_directory": "packages"},
        )
        assert "LOG:Starting Wazuh dashboard installation. It can take a few minutes." in result.stdout


class TestDashboardConfigure:
    """Tests for dashboard_configure.

    The function obtains the node IP, copies certs, and patches config files with sed.
    Array variables (node_names, node_ips) are passed as proper bash arrays.
    """

    def _run(self, extra_env=None, extra_mocks=None):
        mocks = {
            **IGNORE_LOGGER,
            "chown": "true",
            "chmod": "true",
            "installCommon_getConfig": "true",
            "sed": "true",
            **(extra_mocks or {}),
        }
        env = {
            "dashboard_node_names": "(node1)",
            "dashboard_node_ips": "(1.1.1.1)",
            "indexer_node_names": "(indexer1)",
            "indexer_node_ips": "(1.1.1.1)",
            "manager_node_names": "(manager1)",
            "manager_node_ips": "(1.1.1.1)",
            "manager_node_types": "(master)",
            "dashname": "node1",
            "debug": "",
            **(extra_env or {}),
        }
        return run_bash_function(BASE_SOURCES, "dashboard_configure", mocks, env)

    def test_success_single_node(self):
        result = self._run()
        assert_success(result)

    def test_success_aio_mode(self):
        result = self._run(extra_env={"AIO": "1"})
        assert_success(result)

    def test_success_single_manager_no_node_type(self):
        """When there is a single manager without node_type, wazuh_api_address should default to manager_node_ips[0]."""
        result = self._run(
            extra_env={
                "manager_node_types": "",
            }
        )
        assert_success(result)

    def test_success_multi_indexer_nodes(self):
        result = self._run(
            extra_env={
                "indexer_node_names": "(indexer1 indexer2)",
                "indexer_node_ips": "(1.1.1.1 2.2.2.2)",
            }
        )
        assert_success(result)

    def test_success_leaves_the_certificates_to_the_package(self, tmp_path):
        """The package sets the owner and mode of the placed files."""
        log = tmp_path / "perm.log"
        result = self._run(
            extra_env={"dashboard_cert_path": "/certs"},
            extra_mocks={"chown": f'echo "chown $*" >> "{log}"', "chmod": f'echo "chmod $*" >> "{log}"'},
        )
        assert_success(result)
        assert not log.exists()


class TestDashboardCopyCertificates:
    """dashboard_copyCertificates places the node pair and the peer CAs before the install."""

    def test_success_places_pair_and_cas_with_package_names(self, tmp_path):
        tar = make_tar(tmp_path, ["root-ca.pem", "dashboard1.pem", "dashboard1-key.pem"])
        cert_path = tmp_path / "certs"
        result = run_bash_function(
            [*BASE_SOURCES, "install_functions/installCommon.sh"],
            "dashboard_copyCertificates",
            {**IGNORE_LOGGER, "install": FAKE_INSTALL},
            {"dashname": "dashboard1", "dashboard_config_path": str(tmp_path), "dashboard_cert_path": str(cert_path),
             "tar_file": str(tar), "debug": ""},
        )
        assert_success(result)
        assert (cert_path / "dashboard.pem").read_text() == "dashboard1.pem"
        assert (cert_path / "dashboard-key.pem").read_text() == "dashboard1-key.pem"
        assert (cert_path / "indexer-ca.pem").read_text() == "root-ca.pem"
        assert (cert_path / "manager-ca.pem").read_text() == "root-ca.pem"


class TestDashboardInitialize:
    """dashboard_initialize waits for the dashboard, without credentials, and prints the summary."""

    def _run(self, tmp_path, env, dashboard_codes=("200",), indexer_code="401", extra_mocks=None):
        """curl answers the dashboard codes in order, the last one from then on, and logs each URL.

        common_logger writes to tmp_path/install.log unless called with -nl, like the real one.
        stdout is not a terminal unless extra_mocks says otherwise.
        """
        codes = tmp_path / "codes"
        codes.write_text("\n".join(dashboard_codes) + "\n")
        log = tmp_path / "curl.log"
        curl = (
            f'echo "${{@: -1}}" >> "{log}"; '
            f'case "${{@: -1}}" in *:9200/) echo {indexer_code};; '
            f'*) c=$(head -n1 "{codes}"); [ "$(wc -l < "{codes}")" -gt 1 ] && sed -i 1d "{codes}"; echo "$c";; esac'
        )
        install_log = tmp_path / "install.log"
        logger = f'if [ "$1" = -nl ]; then shift; echo "$*"; else echo "$*" | tee -a "{install_log}"; fi'
        # The sleep mock moves the bash clock, which the progress lines read.
        mocks = {"common_logger": logger, "curl": curl, "sleep": 'SECONDS=$((SECONDS + $1))', "installCommon_rollBack": "echo ROLLBACK",
                 "dashboard_stdoutIsTerminal": "false", **(extra_mocks or {})}
        result = run_bash_function(BASE_SOURCES, "dashboard_initialize", mocks, {"http_port": "443", "wazuh_version": "5.0.1", **env})
        return result, log.read_text().splitlines()

    DISTRIBUTED = {
        "dashboard_node_names": "(dashboard1)",
        "dashboard_node_ips": "(10.0.0.5)",
        "indexer_node_ips": "(10.0.0.1 10.0.0.2)",
        "dashname": "dashboard1",
        "tar_file_name": "wazuh-install-files.tar",
        "tar_file": "/root/wazuh/wazuh-install-files.tar",
    }

    def test_aio_waits_on_localhost_and_prints_a_placeholder(self, tmp_path):
        result, urls = self._run(tmp_path, {"AIO": "1"})
        assert_success(result)
        assert urls == ["https://127.0.0.1:443/status"]
        assert "https://<wazuh-dashboard-ip>:443" in result.stdout
        assert "\n        sudo grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' /etc/wazuh-indexer/export/credentials.env | cut -d= -f2-\n" in result.stdout

    @staticmethod
    def _cert(tmp_path, ips):
        """A dashboard.pem whose SANs are the given IPs; returns its directory."""
        import subprocess

        cert_dir = tmp_path / "certs"
        cert_dir.mkdir()
        sans = "subjectAltName=DNS:h," + ",".join(f"IP:{ip}" for ip in ips)
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=h", "-days", "1",
             "-addext", sans, "-keyout", str(tmp_path / "k"), "-out", str(cert_dir / "dashboard.pem")],
            check=True, capture_output=True)
        return str(cert_dir)

    def test_aio_prints_the_global_addresses_of_the_certificate(self, tmp_path):
        cert_dir = self._cert(tmp_path, ["127.0.0.1", "10.0.1.5", "169.254.1.1", "::1", "fe80::1", "203.0.113.7", "2001:db8::5"])
        result, _ = self._run(tmp_path, {"AIO": "1", "dashboard_cert_path": cert_dir})
        assert_success(result)
        assert "https://10.0.1.5:443" in result.stdout
        assert "https://203.0.113.7:443" in result.stdout
        assert "https://[2001:DB8:0:0:0:0:0:5]:443" in result.stdout
        assert "FE80" not in result.stdout and ":0:1]" not in result.stdout
        assert "127.0.0.1:443" not in result.stdout and "169.254" not in result.stdout
        assert "<wazuh-dashboard-ip>" not in result.stdout

    def test_distributed_prints_the_global_addresses_of_the_certificate(self, tmp_path):
        cert_dir = self._cert(tmp_path, ["10.0.0.5", "198.51.100.9", "127.0.0.1"])
        result, urls = self._run(tmp_path, {**self.DISTRIBUTED, "dashboard_cert_path": cert_dir})
        assert_success(result)
        assert urls == ["https://10.0.0.5:443/status"]
        assert "https://10.0.0.5:443" in result.stdout
        assert "https://198.51.100.9:443" in result.stdout

    def test_summary_is_logged(self, tmp_path):
        result, _ = self._run(tmp_path, {"AIO": "1"})
        assert_success(result)
        assert result.stdout == (tmp_path / "install.log").read_text()

    def test_distributed_single_node_prints_its_address(self, tmp_path):
        result, urls = self._run(tmp_path, self.DISTRIBUTED)
        assert_success(result)
        assert urls == ["https://10.0.0.5:443/status"]
        assert "https://10.0.0.5:443" in result.stdout
        assert "Password: to read it from wazuh-install-files.tar, run:" in result.stdout
        assert "The passwords of the other users are in wazuh-install-files/credentials.env of wazuh-install-files.tar." in result.stdout
        assert "\n        sudo tar -xOf /root/wazuh/wazuh-install-files.tar wazuh-install-files/credentials.env | grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' | cut -d= -f2-\n" in result.stdout

    TOKEN_COMMAND = "    sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address <WAZUH_MANAGER_ADDRESS> 2>/dev/null\n"
    DOCS = "For more information, see https://documentation.wazuh.com/5.0/installation-guide/wazuh-agent/index.html\n"

    def test_aio_prints_the_next_steps_to_enroll_agents(self, tmp_path):
        result, _ = self._run(tmp_path, {"AIO": "1"})
        assert_success(result)
        assert "--- Next steps ---\n" in result.stdout
        assert "use Deploy new agent in the Wazuh dashboard, or create an enrollment token on this server:\n" in result.stdout
        assert self.TOKEN_COMMAND in result.stdout
        assert self.DOCS in result.stdout
        assert result.stdout.endswith(self.DOCS)

    def test_next_steps_print_only_the_token(self, tmp_path):
        # Through a pipe the token comes after its details, so no line number is given
        result, _ = self._run(tmp_path, {"AIO": "1"})
        assert_success(result)
        assert "It prints only the token." in result.stdout
        assert "If it prints nothing, run it without 2>/dev/null to see the error." in result.stdout
        assert "first line" not in result.stdout

    def test_offline_next_steps_install_the_agent_package_locally(self, tmp_path):
        result, _ = self._run(tmp_path, {"AIO": "1", "offline_install": "1"})
        assert_success(result)
        assert "Deploy new agent" not in result.stdout
        assert "copy the Wazuh agent package to the endpoint, with GPG-KEY-WAZUH of wazuh-offline.tar.gz for an RPM package, and install it with an enrollment token. Create one on this server:\n" in result.stdout
        assert self.TOKEN_COMMAND in result.stdout
        assert "    sudo WAZUH_ENROLLMENT_TOKEN='<TOKEN>' dpkg -i wazuh-agent_*.deb\n" in result.stdout
        assert "WAZUH_ENROLLMENT_TOKEN='<TOKEN>' rpm -ivh wazuh-agent-*.rpm\n" in result.stdout
        assert "    sudo systemctl enable --now wazuh-agent\n" in result.stdout
        assert result.stdout.endswith(
            "For more information, see https://documentation.wazuh.com/5.0/deployment-options/offline-installation/index.html\n")

    def test_distributed_next_steps_point_to_the_manager(self, tmp_path):
        result, _ = self._run(tmp_path, self.DISTRIBUTED)
        assert_success(result)
        assert "create an enrollment token on the Wazuh manager (the master node in a cluster):\n" in result.stdout
        assert "this server" not in result.stdout
        assert self.TOKEN_COMMAND in result.stdout
        assert self.DOCS in result.stdout

    def test_distributed_picks_the_node_of_dashname(self, tmp_path):
        env = {**self.DISTRIBUTED, "dashboard_node_names": "(dashboard1 dashboard2)", "dashboard_node_ips": "(10.0.0.5 10.0.0.6)", "dashname": "dashboard2"}
        result, urls = self._run(tmp_path, env)
        assert_success(result)
        assert urls == ["https://10.0.0.6:443/status"]
        assert "https://10.0.0.6:443" in result.stdout

    @pytest.mark.parametrize("ip", ["localhost", "127.0.1.1"])
    def test_distributed_loopback_prints_a_placeholder(self, tmp_path, ip):
        result, urls = self._run(tmp_path, {**self.DISTRIBUTED, "dashboard_node_ips": f"({ip})"})
        assert_success(result)
        assert urls == [f"https://{ip}:443/status"]
        assert "https://<wazuh-dashboard-ip>:443" in result.stdout

    @pytest.mark.parametrize("ready", ["200", "302", "401"])
    def test_waits_while_not_ready(self, tmp_path, ready):
        result, urls = self._run(tmp_path, self.DISTRIBUTED, dashboard_codes=("000", "503", ready))
        assert_success(result)
        assert len(urls) == 3
        assert "--- Summary ---" in result.stdout

    @pytest.mark.parametrize("indexer_code,message", [
        ("000", "Failed to connect with the Wazuh indexer at 10.0.0.2:9200."),
        ("503", "security settings not initialized in 10.0.0.2"),
    ])
    def test_timeout_diagnoses_the_indexers_and_rolls_back(self, tmp_path, indexer_code, message):
        result, urls = self._run(tmp_path, self.DISTRIBUTED, dashboard_codes=("503",), indexer_code=indexer_code)
        assert_failure(result)
        assert urls.count("https://10.0.0.5:443/status") == 13
        assert "Cannot connect to Wazuh dashboard." in result.stdout
        assert message in result.stdout
        assert "ROLLBACK" in result.stdout
        assert "--- Summary ---" not in result.stdout
        assert "--- Next steps ---" not in result.stdout

    def test_says_how_long_it_can_take(self, tmp_path):
        """Every sleep, plus every try that waits 10 seconds with no answer."""
        result, _ = self._run(tmp_path, self.DISTRIBUTED)
        assert "Initializing Wazuh dashboard web application. It can take up to 5 minutes." in result.stdout
        result, _ = self._run(tmp_path, {"AIO": "1"})
        assert "Initializing Wazuh dashboard web application. It can take up to 9 minutes." in result.stdout

    def test_a_long_wait_prints_a_line_each_minute(self, tmp_path):
        result, _ = self._run(tmp_path, self.DISTRIBUTED, dashboard_codes=("503",), indexer_code="401")
        waits = [line for line in result.stdout.splitlines() if line.startswith("Still waiting")]
        assert waits == ["Still waiting for the Wazuh dashboard web application (1 min so far).",
                         "Still waiting for the Wazuh dashboard web application (2 min so far)."]

    def test_slow_tries_count_in_the_minutes(self, tmp_path):
        """Each try that waits 10 seconds for an answer adds to the time shown."""
        result, _ = self._run(tmp_path, self.DISTRIBUTED, dashboard_codes=("503",), indexer_code="401",
                              extra_mocks={"sleep": 'SECONDS=$((SECONDS + $1 + 10))'})
        waits = [line for line in result.stdout.splitlines() if line.startswith("Still waiting")]
        assert waits == [f"Still waiting for the Wazuh dashboard web application ({n} min so far)." for n in (1, 2, 3, 4)]

    def test_a_short_wait_prints_no_progress_line(self, tmp_path):
        result, _ = self._run(tmp_path, self.DISTRIBUTED, dashboard_codes=("000", "503", "200"))
        assert "Still waiting" not in result.stdout

    def test_aio_timeout_checks_the_local_indexer(self, tmp_path):
        result, urls = self._run(tmp_path, {"AIO": "1"}, dashboard_codes=("000",), indexer_code="000")
        assert_failure(result)
        assert urls.count("https://127.0.0.1:443/status") == 21
        assert "https://127.0.0.1:9200/" in urls
        assert "ROLLBACK" in result.stdout

    def test_never_prints_a_password(self, tmp_path):
        result, _ = self._run(tmp_path, {"AIO": "1"})
        assert "Password: to read it from /etc/wazuh-indexer/export/credentials.env, run:" in result.stdout
        assert "User: admin (Wazuh dashboard login and Wazuh indexer administrator)" in result.stdout
        assert "The passwords of the other users are in /etc/wazuh-indexer/export/credentials.env and /etc/wazuh-manager/export/credentials.env." in result.stdout
        assert "-u" not in result.stdout

    TTY = {"dashboard_stdoutIsTerminal": "true"}
    COMMAND = "sudo grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' /etc/wazuh-indexer/export/credentials.env | cut -d= -f2-"

    def test_aio_terminal_prints_the_password_but_does_not_log_it(self, tmp_path):
        result, _ = self._run(tmp_path, {"AIO": "1"}, extra_mocks={**self.TTY, "common_envGet": "echo 'Adm1n.Pass-word'"})
        assert_success(result)
        assert "    Password: Adm1n.Pass-word\n" in result.stdout
        assert f"    To read the password again, run:\n        {self.COMMAND}\n" in result.stdout
        log = (tmp_path / "install.log").read_text()
        assert "Adm1n.Pass-word" not in log
        assert self.COMMAND in log

    def test_aio_without_terminal_does_not_print_the_password(self, tmp_path):
        result, _ = self._run(tmp_path, {"AIO": "1"}, extra_mocks={"common_envGet": "echo 'Adm1n.Pass-word'"})
        assert_success(result)
        assert "Adm1n.Pass-word" not in result.stdout
        assert "Password: to read it from /etc/wazuh-indexer/export/credentials.env, run:" in result.stdout

    @pytest.mark.parametrize("env_get", ["return 1", "echo ''"])
    def test_aio_terminal_falls_back_to_the_command_without_a_password(self, tmp_path, env_get):
        result, _ = self._run(tmp_path, {"AIO": "1"}, extra_mocks={**self.TTY, "common_envGet": env_get})
        assert_success(result)
        assert "Password: to read it from /etc/wazuh-indexer/export/credentials.env, run:" in result.stdout
        assert "To read the password again" not in result.stdout

    def test_distributed_terminal_prints_only_the_tar_command(self, tmp_path):
        result, _ = self._run(tmp_path, self.DISTRIBUTED, extra_mocks={**self.TTY, "common_envGet": "echo 'Adm1n.Pass-word'"})
        assert_success(result)
        assert "Adm1n.Pass-word" not in result.stdout
        assert "Password: to read it from wazuh-install-files.tar, run:" in result.stdout
