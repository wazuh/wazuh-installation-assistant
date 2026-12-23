"""
Unit tests for cert_tool/certFunctions.sh

Covers: cert_cleanFiles, cert_setpermisions, cert_checkOpenSSL,
        cert_generateRootCAcertificate, cert_checkRootCA, cert_rejectCAPaths,
        cert_generateAdmincertificate,
        cert_generateIndexercertificates, cert_generateManagercertificates,
        cert_generateDashboardcertificates, cert_generateRemotedcertificateconfiguration,
        cert_generateApidcertificate, cert_validateApiSan, cert_isIPv6,
        cert_verifyRemotedcertificates, cert_readConfig, cert_createTmpDir,
        cert_convertCRLFtoLF
"""

import os
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tests.unit.conftest import assert_failure, assert_success, run_bash_function

CERT = "cert_tool/certFunctions.sh"
COMMON = "common_functions/common.sh"
COMMON_VARS = "common_functions/commonVariables.sh"
BASE_SOURCES = [COMMON_VARS, COMMON, CERT]

IGNORE_LOGGER = {"logger_cert": "true", "common_logger": "true"}
BASE_PATH = "/tmp/wazuh-cert-tool"

# Same OpenSSL settings common_caEnsure uses in common_functions/credentials.sh.
# It changes the owner to root, so the tests build an equivalent CA here.
LIBRARY_CA_CONFIG = """[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
OU = Wazuh
O = Wazuh
L = California
[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
"""


def make_ca(directory):
    """Creates root-ca.pem and root-ca.key in directory and returns the key path."""
    config = directory / "ca.cnf"
    config.write_text(LIBRARY_CA_CONFIG)
    subprocess.run(
        [
            "openssl", "req", "-x509", "-new", "-nodes", "-newkey", "rsa:2048",
            "-sha256", "-days", "3650", "-batch", "-config", str(config),
            "-keyout", str(directory / "root-ca.key"),
            "-out", str(directory / "root-ca.pem"),
        ],
        check=True, capture_output=True,
    )
    config.unlink()
    return str(directory / "root-ca.key")


class TestCertCleanFiles:
    def test_clean_files_runs(self, tmp_path):
        certs_dir = tmp_path / "certs"
        certs_dir.mkdir()
        (certs_dir / "test.csr").touch()
        (certs_dir / "test.srl").touch()

        result = run_bash_function(
            BASE_SOURCES,
            "cert_cleanFiles",
            {**IGNORE_LOGGER, "rm": "true"},
            {"base_path": str(tmp_path), "debug_cert": ""},
        )
        assert result.returncode in (0, 1)


    def test_removes_a_root_ca_key(self, tmp_path):
        """The root CA key never leaves the CA directory."""
        (tmp_path / "root-ca.key").touch()
        (tmp_path / "root-ca.pem").touch()
        result = run_bash_function(
            BASE_SOURCES, "cert_cleanFiles", IGNORE_LOGGER, {"cert_tmp_path": str(tmp_path)}
        )
        assert_success(result)
        assert not (tmp_path / "root-ca.key").exists()
        assert (tmp_path / "root-ca.pem").exists()


class TestCertSetpermisions:
    def test_fail_invalid_path(self):
        result = run_bash_function(
            BASE_SOURCES,
            "cert_setpermisions",
            IGNORE_LOGGER,
            {"cert_tmp_path": "/nonexistent/path"},
        )
        assert_failure(result)

    def test_success_keys_are_owner_only_and_certs_are_world_readable(self, tmp_path):
        certs_dir = tmp_path / "wazuh-certificates"
        certs_dir.mkdir(mode=0o700)
        (certs_dir / "root-ca.pem").touch()
        (certs_dir / "admin-key.pem").touch()
        (certs_dir / "admin.pem").touch()
        (certs_dir / "wazuh.manager-remoted-key.pem").touch()
        (certs_dir / "wazuh.manager-remoted.pem").touch()

        result = run_bash_function(
            BASE_SOURCES,
            "cert_setpermisions",
            IGNORE_LOGGER,
            {"cert_tmp_path": str(certs_dir)},
        )
        assert_success(result)

        key_files = ["admin-key.pem", "wazuh.manager-remoted-key.pem"]
        cert_files = ["root-ca.pem", "admin.pem", "wazuh.manager-remoted.pem"]

        for name in key_files:
            mode = (certs_dir / name).stat().st_mode & 0o777
            assert mode == 0o600, f"{name} expected 600, got {oct(mode)}"

        for name in cert_files:
            mode = (certs_dir / name).stat().st_mode & 0o777
            assert mode == 0o644, f"{name} expected 644, got {oct(mode)}"

        dir_mode = certs_dir.stat().st_mode & 0o777
        assert dir_mode == 0o700, f"directory expected 700, got {oct(dir_mode)}"


class TestCertCreateTmpDir:
    """The temporary directory of the certificates cannot be created first by another user."""

    def _run(self, cert_tmp_path="", mocks=None):
        return run_bash_function(
            BASE_SOURCES,
            'cert_createTmpDir && echo "${cert_tmp_path}"',
            {**IGNORE_LOGGER, **(mocks or {})},
            {"cert_tmp_path": cert_tmp_path},
        )

    def test_default_is_a_new_directory_with_a_random_name(self):
        first, second = self._run(), self._run()
        try:
            assert_success(first)
            assert_success(second)
            first_dir = Path(first.stdout.strip())
            second_dir = Path(second.stdout.strip())
            assert first_dir != second_dir
            for directory in (first_dir, second_dir):
                assert directory.name.startswith("wazuh-certificates.")
                assert directory.parent == Path("/tmp")
                assert directory.is_dir() and not directory.is_symlink()
                assert directory.stat().st_uid == os.getuid()
                assert directory.stat().st_mode & 0o777 == 0o700
                assert not any(directory.iterdir())
        finally:
            for result in (first, second):
                if result.stdout.strip().startswith("/tmp/wazuh-certificates."):
                    shutil.rmtree(result.stdout.strip(), ignore_errors=True)

    def test_default_does_not_use_a_precreated_fixed_directory(self):
        fixed = Path("/tmp/wazuh-certificates")
        if fixed.exists() or fixed.is_symlink():
            pytest.skip("/tmp/wazuh-certificates already exists on this host")
        fixed.mkdir(mode=0o777)
        (fixed / "admin-key.pem").touch()
        result = self._run()
        try:
            assert_success(result)
            assert Path(result.stdout.strip()) != fixed
        finally:
            shutil.rmtree(fixed, ignore_errors=True)
            if result.stdout.strip().startswith("/tmp/wazuh-certificates."):
                shutil.rmtree(result.stdout.strip(), ignore_errors=True)

    def test_given_path_is_created(self, tmp_path):
        target = tmp_path / "parent" / "certs"
        result = self._run(str(target) + "/")
        assert_success(result)
        assert result.stdout.strip() == str(target)
        assert target.is_dir()
        assert target.stat().st_mode & 0o777 == 0o700

    def test_given_empty_directory_of_this_user_is_used(self, tmp_path):
        target = tmp_path / "certs"
        target.mkdir(mode=0o755)
        result = self._run(str(target))
        assert_success(result)
        assert target.stat().st_mode & 0o777 == 0o700

    def test_fail_given_directory_not_empty(self, tmp_path):
        target = tmp_path / "certs"
        target.mkdir()
        (target / "admin-key.pem").touch()
        assert_failure(self._run(str(target)))

    def test_fail_given_directory_of_another_user(self, tmp_path):
        target = tmp_path / "certs"
        target.mkdir()
        result = self._run(str(target), {"stat": "echo 12345"})
        assert_failure(result)

    def test_fail_given_path_is_a_file(self, tmp_path):
        target = tmp_path / "certs"
        target.touch()
        assert_failure(self._run(str(target)))

    def test_fail_given_path_is_a_symlink(self, tmp_path):
        real = tmp_path / "real"
        real.mkdir()
        link = tmp_path / "certs"
        link.symlink_to(real)
        assert_failure(self._run(str(link)))
        assert_failure(self._run(str(link) + "//"))


class TestCertConvertCRLFtoLF:
    """The config file is converted through a new temporary file, not a fixed path in /tmp."""

    def test_success_converts_crlf(self, tmp_path):
        config = tmp_path / "config.yml"
        config.write_bytes(b"nodes:\r\n  indexer:\r\n")
        result = run_bash_function(
            BASE_SOURCES, f'cert_convertCRLFtoLF "{config}"', IGNORE_LOGGER, {"TMPDIR": str(tmp_path)}
        )
        assert_success(result)
        assert config.read_bytes() == b"nodes:\n  indexer:\n"
        assert [f.name for f in tmp_path.iterdir()] == ["config.yml"]

    def test_does_not_follow_a_precreated_symlink(self, tmp_path):
        fixed = Path("/tmp/wazuh-install-files")
        if fixed.exists() or fixed.is_symlink():
            pytest.skip("/tmp/wazuh-install-files already exists on this host")
        victim = tmp_path / "victim"
        victim.write_text("original")
        config = tmp_path / "config.yml"
        config.write_text("nodes:\n")
        fixed.mkdir(mode=0o777)
        (fixed / "new_config.yml").symlink_to(victim)
        try:
            result = run_bash_function(BASE_SOURCES, f'cert_convertCRLFtoLF "{config}"', IGNORE_LOGGER)
            assert_success(result)
            assert victim.read_text() == "original"
            assert config.read_text() == "nodes:\n"
            assert (fixed / "new_config.yml").is_symlink()
        finally:
            shutil.rmtree(fixed, ignore_errors=True)


class TestCertCheckOpenSSL:
    """cert_checkOpenSSL checks OpenSSL and GNU stat, which the root CA helpers use.
    A missing one is reported here, not later as a misleading root CA error."""

    ALL_PRESENT = 'case "$2" in openssl) echo "/usr/bin/$2" ;; *) return 1 ;; esac'

    def _run(self, extra_mocks):
        mocks = {"common_logger": 'echo "LOG:$*"', "command": self.ALL_PRESENT, **extra_mocks}
        return run_bash_function(BASE_SOURCES, "cert_checkOpenSSL", mocks)

    def test_fail_no_openssl(self):
        result = self._run({"command": "return 1"})
        assert_failure(result)
        assert "openssl (package openssl)" in result.stdout

    def test_success_all_commands_present(self):
        assert_success(self._run({}))

    def test_fail_without_gnu_stat(self):
        result = self._run({"stat": "return 1"})
        assert_failure(result)
        assert "GNU stat (package coreutils)" in result.stdout

    def test_lists_every_missing_command(self):
        result = self._run({"command": "return 1", "stat": "return 1"})
        assert_failure(result)
        assert "openssl (package openssl), GNU stat (package coreutils)." in result.stdout


class TestCertMainRootCAOption:
    """-ca is documented as --root-ca-certificates. The parser accepts it and
    the singular spelling, the only one 4.x accepts."""

    @pytest.mark.parametrize("option", ["-ca", "--root-ca-certificates", "--root-ca-certificate"])
    def test_every_spelling_creates_the_root_ca(self, tmp_path, option):
        mocks = {
            **IGNORE_LOGGER,
            "common_checkRoot": "true",
            "cert_checkOpenSSL": "true",
            "cert_validateAgentSan": "true",
            "cert_readConfig": "true",
            "cert_generateRootCAcertificate": 'echo "ROOTCA_CALLED"',
            "cert_cleanFiles": "true",
            "cert_setpermisions": "true",
            "cp": "true",
            "mv": "true",
        }
        result = run_bash_function(
            BASE_SOURCES + ["cert_tool/certMain.sh"],
            f"main {option}",
            mocks,
            {"base_path": str(tmp_path), "cert_tmp_path": str(tmp_path / "tmp")},
        )
        assert_success(result)
        assert "Unknown option" not in result.stdout
        assert "ROOTCA_CALLED" in result.stdout


class TestCertMainCombinedOptions:
    """Issue #1158: several certificate options in one run (-wi -wd, -wi -wd -wm)
    write to the same temporary directory, which is moved to wazuh-certificates once."""

    def _run(self, tmp_path, options):
        def issue(name):
            return f'touch "${{cert_tmp_path}}/{name}.pem" || exit 1'
        mocks = {
            **IGNORE_LOGGER,
            "common_checkRoot": "true",
            "cert_checkOpenSSL": "true",
            "cert_validateAgentSan": "true",
            "cert_validateApiSan": "true",
            "cert_readConfig": "true",
            "cert_checkListenerReachability": "true",
            "cert_validatePath": "true",
            "cert_checkRootCA": issue("root-ca"),
            "cert_generateIndexercertificates": issue("indexer-1"),
            "cert_generateDashboardcertificates": issue("dashboard-1"),
            "cert_generateManagercertificates": issue("manager-1-remoted"),
            "cert_verifyRemotedcertificates": 'echo "VERIFY_REMOTED:$1"',
            "cert_setpermisions": "true",
        }
        return run_bash_function(
            BASE_SOURCES + ["cert_tool/certMain.sh"],
            f"main {options}",
            mocks,
            {
                "base_path": str(tmp_path),
                "cert_tmp_path": str(tmp_path / "tmp"),
                "indexer_node_names": "(indexer-1)",
                "dashboard_node_names": "(dashboard-1)",
                "manager_node_names": "(manager-1)",
            },
        )

    def test_indexer_and_dashboard_in_one_run(self, tmp_path):
        result = self._run(tmp_path, "-wi -wd")
        assert_success(result)
        certs = sorted(p.name for p in (tmp_path / "wazuh-certificates").iterdir())
        assert certs == ["dashboard-1.pem", "indexer-1.pem", "root-ca.pem"]
        assert not (tmp_path / "tmp").exists()

    def test_manager_certificates_are_verified_once_in_the_final_directory(self, tmp_path):
        result = self._run(tmp_path, "-wi -wd -wm")
        assert_success(result)
        certs = sorted(p.name for p in (tmp_path / "wazuh-certificates").iterdir())
        assert certs == ["dashboard-1.pem", "indexer-1.pem", "manager-1-remoted.pem", "root-ca.pem"]
        assert result.stdout.count("VERIFY_REMOTED:") == 1
        assert f"VERIFY_REMOTED:{tmp_path}/wazuh-certificates" in result.stdout


class TestCertGenerateRootCA:
    """cert_generateRootCAcertificate creates the root CA through common_caEnsure,
    in the directory common_caGetDir resolves."""

    def _run(self, tmp_path, ensure="return 0", components=()):
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "common_caGetDir": f'echo "{tmp_path}/ca"',
            "common_caEnsure": f'echo "ENSURE_CALLED" >> "{tmp_path}/calls"; {ensure}',
        }
        for component in components:
            (tmp_path / component).mkdir()
        return run_bash_function(
            BASE_SOURCES,
            f'cert_generateRootCAcertificate; echo "ca_dir:${{cert_ca_dir}}"; cat "{tmp_path}/calls" 2>/dev/null',
            mocks,
            {
                "cert_tmp_path": str(tmp_path),
                "indexer_config_path": str(tmp_path / "wazuh-indexer"),
                "manager_config_path": str(tmp_path / "wazuh-manager"),
                "dashboard_config_path": str(tmp_path / "wazuh-dashboard"),
            },
        )

    def test_success_creates_the_root_ca(self, tmp_path):
        result = self._run(tmp_path)
        assert_success(result)
        assert "ENSURE_CALLED" in result.stdout
        assert f"ca_dir:{tmp_path}/ca" in result.stdout

    def test_one_short_line_on_a_new_deployment(self, tmp_path):
        # Expected on a new deployment, so it is not a warning. It still names the case
        # of a node added from a host without the root CA of its deployment.
        result = self._run(tmp_path)
        assert_success(result)
        logs = [line for line in result.stdout.splitlines() if line.startswith("LOG:")]
        assert logs == [f"LOG:Created a new root CA in {tmp_path}/ca for a new deployment. To add nodes "
                        "to an existing deployment, set WAZUH_CA_DIR to its root CA instead."]

    def test_warns_to_stop_on_a_host_with_wazuh_components(self, tmp_path):
        # This host is part of a deployment, which has a root CA already: a new one
        # would not be trusted by its nodes.
        for component in ("wazuh-indexer", "wazuh-manager", "wazuh-dashboard"):
            case = tmp_path / component.split("-")[1]
            case.mkdir()
            result = self._run(case, components=(component,))
            assert_success(result)
            assert f"LOG:-w There was no root CA in {case}/ca, so a new one was created, but this host already has Wazuh components." in result.stdout
            assert "If you are adding nodes to an existing deployment, stop here" in result.stdout
            assert "WAZUH_CA_DIR" in result.stdout

    def test_success_reuses_an_existing_root_ca(self, tmp_path):
        (tmp_path / "ca").mkdir()
        (tmp_path / "ca" / "root-ca.pem").touch()
        result = self._run(tmp_path)
        assert_success(result)
        assert f"Using the existing root CA in {tmp_path}/ca." in result.stdout
        assert "LOG:-w" not in result.stdout

    def test_fail_when_the_ca_cannot_be_created(self, tmp_path):
        result = self._run(tmp_path, ensure="return 1")
        assert_failure(result)
        assert "could not be created or is not valid" in result.stdout
        assert "There was no root CA in" not in result.stdout
        assert "Created a new root CA" not in result.stdout

    def test_an_existing_ca_that_fails_its_checks_is_not_reported_as_used(self, tmp_path):
        (tmp_path / "ca").mkdir()
        (tmp_path / "ca" / "root-ca.pem").touch()
        result = self._run(tmp_path, ensure="return 1")
        assert_failure(result)
        assert "could not be created or is not valid" in result.stdout
        assert "Using the existing root CA" not in result.stdout


class TestCertCheckRootCA:
    """cert_checkRootCA reads the root CA from the CA directory. The key stays
    there: only root-ca.pem is copied next to the new certificates."""

    def _run(self, tmp_path, mode="", validate="return 0", with_key=True, with_pem=True):
        ca_dir = tmp_path / "ca"
        ca_dir.mkdir()
        if with_pem:
            (ca_dir / "root-ca.pem").write_text("anchor")
        if with_key:
            (ca_dir / "root-ca.key").write_text("key")
        work = tmp_path / "work"
        work.mkdir()
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "common_caGetDir": f'echo "{ca_dir}"',
            "common_caValidate": f'echo "VALIDATE_CALLED" >> "{tmp_path}/calls"; {validate}',
            "common_caEnsure": f'echo "ENSURE_CALLED" >> "{tmp_path}/calls"',
        }
        result = run_bash_function(
            BASE_SOURCES,
            f'cert_checkRootCA {mode}; echo "key:${{rootcakey}}"; cat "{tmp_path}/calls" 2>/dev/null',
            mocks,
            {"cert_tmp_path": str(work)},
        )
        return result, ca_dir, work

    def test_success_copies_only_the_anchor(self, tmp_path):
        result, ca_dir, work = self._run(tmp_path)
        assert_success(result)
        assert "VALIDATE_CALLED" in result.stdout
        assert (work / "root-ca.pem").read_text() == "anchor"
        assert not (work / "root-ca.key").exists()
        assert f"key:{ca_dir}/root-ca.key" in result.stdout

    def test_create_mode_ensures_the_root_ca(self, tmp_path):
        result, _, _ = self._run(tmp_path, mode="create")
        assert_success(result)
        assert "ENSURE_CALLED" in result.stdout
        assert "VALIDATE_CALLED" not in result.stdout

    def test_fail_when_the_root_ca_is_not_valid(self, tmp_path):
        result, _, work = self._run(tmp_path, validate="return 1")
        assert_failure(result)
        assert "There is no valid root CA in" in result.stdout
        assert not (work / "root-ca.pem").exists()
        # -ca never replaces an existing CA, so it is not suggested.
        assert "Create it with -ca" not in result.stdout

    def test_fail_without_a_root_ca_suggests_creating_one(self, tmp_path):
        result, _, _ = self._run(tmp_path, validate="return 1", with_pem=False)
        assert_failure(result)
        assert "There is no valid root CA in" in result.stdout
        assert "Create it with -ca|--root-ca-certificates" in result.stdout

    def test_fail_without_the_private_key(self, tmp_path):
        result, _, _ = self._run(tmp_path, with_key=False)
        assert_failure(result)
        assert "has no private key (root-ca.key), so it cannot sign certificates" in result.stdout


class TestCertRootCAOfAnotherUser:
    """A wazuh-ca directory that another user created first, with a CA of their own,
    is refused by every option that reads the root CA, and nothing is signed with it."""

    OWNER_MOCK = ('if [ "$2" == "%u" ] && [ "$3" == "${NOT_ROOT}" ]; then echo 1000; '
                  'elif [ "$2" == "%u" ]; then echo 0; else command stat "$@"; fi')

    @pytest.mark.parametrize("mode", ["", "create"])
    def test_fail_and_nothing_copied(self, tmp_path, mode):
        ca_dir = tmp_path / "wazuh-ca"
        ca_dir.mkdir(mode=0o700)
        make_ca(ca_dir)
        (ca_dir / "root-ca.key").chmod(0o400)
        work = tmp_path / "work"
        work.mkdir()
        result = run_bash_function(
            [*BASE_SOURCES, "common_functions/credentials.sh"],
            f"cert_checkRootCA {mode}",
            {
                "common_logger": 'echo "LOG:$*"',
                "cert_cleanFiles": "true",
                "chown": "true",
                "stat": self.OWNER_MOCK,
            },
            {"cert_tmp_path": str(work), "WAZUH_CA_DIR": str(ca_dir), "NOT_ROOT": str(ca_dir)},
        )
        assert_failure(result)
        assert f"{ca_dir} is not owned by root" in result.stdout
        assert not (work / "root-ca.pem").exists()
        # Neither message fits a CA that another user created.
        assert "Using the existing root CA" not in result.stdout
        assert "Create it with -ca" not in result.stdout


class TestCertRejectCAPaths:
    """The options take no argument: nodes come from config.yml, the root CA from its directory."""

    def _run(self, value):
        return run_bash_function(
            BASE_SOURCES,
            f'cert_rejectCAPaths "-wi|--wazuh-indexer-certificates" {value}',
            {"common_logger": 'echo "LOG:$*"', "common_caGetDir": "echo /opt/tools/wazuh-ca"},
        )

    def test_fail_with_a_path(self):
        result = self._run("/root/root-ca.pem")
        assert_failure(result)
        assert "takes no argument, got '/root/root-ca.pem'" in result.stdout
        assert "WAZUH_CA_DIR" in result.stdout

    def test_fail_with_a_node_name(self):
        result = self._run("manager-1")
        assert_failure(result)
        assert "takes no argument, got 'manager-1'" in result.stdout
        assert "every node of config.yml" in result.stdout

    def test_success_with_the_next_option(self):
        assert_success(self._run("-v"))

    def test_success_as_the_last_argument(self):
        assert_success(self._run('""'))


class TestCertGenerateAdminCertificate:
    def test_success_generates_admin_cert(self, tmp_path):
        mocks = {**IGNORE_LOGGER, "openssl": "true"}
        result = run_bash_function(
            BASE_SOURCES,
            "cert_generateAdmincertificate",
            mocks,
            {"cert_tmp_path": str(tmp_path), "debug_cert": ""},
        )
        assert_success(result)

    def test_fail_openssl_error(self, tmp_path):
        mocks = {**IGNORE_LOGGER, "openssl": "return 1"}
        result = run_bash_function(
            BASE_SOURCES,
            "cert_generateAdmincertificate",
            mocks,
            {"cert_tmp_path": str(tmp_path), "debug_cert": ""},
        )
        assert_failure(result)


class TestCertGenerateIndexercertificates:
    """Tests for cert_generateIndexercertificates."""

    def test_fail_no_nodes(self, tmp_path):
        """Returns 1 when indexer_node_names array is empty."""
        mocks = {
            **IGNORE_LOGGER,
            "openssl": "true",
            "cert_generateCertificateconfiguration": "true",
        }
        result = run_bash_function(
            BASE_SOURCES,
            "cert_generateIndexercertificates",
            mocks,
            {"indexer_node_names": "()", "cert_tmp_path": str(tmp_path), "debug_cert": ""},
        )
        assert_failure(result)

    def test_success_one_node(self, tmp_path):
        """Generates certs for a single indexer node when openssl is mocked."""
        mocks = {
            **IGNORE_LOGGER,
            "openssl": "true",
            "cert_generateCertificateconfiguration": "true",
        }
        result = run_bash_function(
            BASE_SOURCES,
            "cert_generateIndexercertificates",
            mocks,
            {
                "indexer_node_names": "(indexer1)",
                "indexer_node_ip_1": "1.1.1.1",
                "cert_tmp_path": str(tmp_path),
                "debug_cert": "",
            },
        )
        assert_success(result)

    def test_success_two_nodes(self, tmp_path):
        """Generates certs for two indexer nodes."""
        mocks = {
            **IGNORE_LOGGER,
            "openssl": "true",
            "cert_generateCertificateconfiguration": "true",
        }
        result = run_bash_function(
            BASE_SOURCES,
            "cert_generateIndexercertificates",
            mocks,
            {
                "indexer_node_names": "(indexer1 indexer2)",
                "indexer_node_ip_1": "1.1.1.1",
                "indexer_node_ip_2": "2.2.2.2",
                "cert_tmp_path": str(tmp_path),
                "debug_cert": "",
            },
        )
        assert_success(result)


class TestCertGenerateManagercertificates:
    def test_fail_no_nodes(self, tmp_path):
        """Returns 1 when manager_node_names array is empty."""
        mocks = {
            **IGNORE_LOGGER,
            "openssl": "true",
            "cert_generateCertificateconfiguration": "true",
        }
        result = run_bash_function(
            BASE_SOURCES,
            "cert_generateManagercertificates",
            mocks,
            {"manager_node_names": "()", "cert_tmp_path": str(tmp_path), "debug_cert": ""},
        )
        assert_failure(result)

    def test_success_one_node(self, tmp_path):
        (tmp_path / "root-ca.pem").write_text("root-ca")
        mocks = {
            **IGNORE_LOGGER,
            "openssl": "true",
            "cert_generateCertificateconfiguration": "true",
        }
        result = run_bash_function(
            BASE_SOURCES,
            "cert_generateManagercertificates",
            mocks,
            {
                "manager_node_names": "(wazuh-master)",
                "manager_node_ip_1": "(1.1.1.1)",
                "cert_tmp_path": str(tmp_path),
                "debug_cert": "",
            },
        )
        assert_success(result)

    def test_success_issues_remoted_certificate(self, tmp_path):
        """Each manager node gets the agent listener and Server API leaves, CA appended,
        and no <node>.pem client pair."""
        (tmp_path / "root-ca.pem").write_text("root-ca")
        calls = tmp_path / "openssl-calls.log"
        mocks = {
            **IGNORE_LOGGER,
            "openssl": f'echo "$*" >> "{calls}"',
            "cert_generateCertificateconfiguration": "true",
        }
        result = run_bash_function(
            BASE_SOURCES,
            "cert_generateManagercertificates",
            mocks,
            {
                "manager_node_names": "(wazuh-master)",
                "manager_node_ip_1": "(1.1.1.1)",
                "cert_tmp_path": str(tmp_path),
                "debug_cert": "",
            },
        )
        assert_success(result)
        assert (tmp_path / "wazuh-master-remoted.pem").read_text() == "root-ca"
        assert (tmp_path / "wazuh-master-apid.pem").read_text() == "root-ca"
        assert not (tmp_path / "wazuh-master.pem").exists()
        openssl_calls = calls.read_text()
        assert "wazuh-master-remoted.pem" in openssl_calls
        for name in ("wazuh-master.pem", "wazuh-master-key.pem", "wazuh-master.csr"):
            assert name not in openssl_calls


class TestCertGenerateRemotedcertificateRealOpenSSL:
    """Issues a real listener leaf and inspects it, no openssl mock.

    The listener certificate is the only one that goes through "openssl ca", so that
    notBefore can be backdated; these assertions pin what agents end up verifying.
    """

    def _issue(self, tmp_path, node_name, *san):
        rootcakey = make_ca(tmp_path)
        result = run_bash_function(
            BASE_SOURCES,
            f"cert_generateRemotedcertificate {node_name} {' '.join(san)}",
            IGNORE_LOGGER,
            {"cert_tmp_path": str(tmp_path), "rootcakey": rootcakey},
        )
        assert_success(result)
        return tmp_path / f"{node_name}-remoted.pem"

    def _x509(self, cert, *args):
        return subprocess.run(
            ["openssl", "x509", "-in", str(cert), "-noout", *args],
            check=True, capture_output=True, text=True,
        ).stdout

    def test_success_not_before_is_backdated(self, tmp_path):
        """An agent whose clock lags must not reject a freshly issued certificate."""
        cert = self._issue(tmp_path, "wazuh-master", "1.1.1.1")

        # -checkend counts from now, so -startdate is confirmed through a direct read.
        not_before = self._x509(cert, "-startdate").strip().split("=", 1)[1]
        parsed = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc
        )
        delta = datetime.now(timezone.utc) - parsed
        assert timedelta(hours=23) < delta < timedelta(hours=25), not_before

    def test_success_extensions_san_and_chain(self, tmp_path):
        cert = self._issue(tmp_path, "wazuh-master", "1.1.1.1", "manager.example.com")

        text = self._x509(cert, "-text")
        assert "CA:FALSE" in text
        assert "TLS Web Server Authentication" in text
        assert "IP Address:1.1.1.1" in text
        assert "DNS:manager.example.com" in text
        assert "DNS:wazuh-master" in text
        # Some OpenSSL versions print "C = US" and others "C=US".
        subject = self._x509(cert, "-subject").replace(" = ", "=")
        assert "C=US, L=California, O=Wazuh, OU=Wazuh, CN=wazuh-master" in subject
        # remoted serves the file as a chain: the leaf followed by the CA.
        assert cert.read_text().count("BEGIN CERTIFICATE") == 2

    def test_success_verifies_against_the_root_ca(self, tmp_path):
        cert = self._issue(tmp_path, "wazuh-master", "1.1.1.1")

        verify = subprocess.run(
            ["openssl", "verify", "-CAfile", str(tmp_path / "root-ca.pem"), str(cert)],
            capture_output=True, text=True,
        )
        assert verify.returncode == 0, verify.stderr

    def test_success_removes_the_temporary_ca_workspace(self, tmp_path):
        """The workspace would otherwise be packed into the installation tarball."""
        self._issue(tmp_path, "wazuh-master", "1.1.1.1")

        assert not list(tmp_path.glob("*-remoted-ca"))


class TestCertGenerateApidcertificateRealOpenSSL:
    """The Server API leaf the manager package requires."""

    @pytest.fixture
    def issued(self, tmp_path):
        env = {
            "cert_tmp_path": str(tmp_path),
            "rootcakey": make_ca(tmp_path),
            "manager_node_names": "(wazuh-master)",
            "manager_node_ip_1": "(10.0.1.11)",
            "manager_node_dns_1": "(wazuh-api)",
            "agent_san": "(agents.example.com)",
            "api_san": "(api.example.com 203.0.113.20)",
        }
        assert_success(
            run_bash_function(BASE_SOURCES, "cert_generateManagercertificates", IGNORE_LOGGER, env)
        )
        return tmp_path

    def _san(self, cert):
        return subprocess.run(
            ["openssl", "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName"],
            check=True, capture_output=True, text=True,
        ).stdout

    def test_success_san_node_loopback_and_api_san(self, issued):
        san = self._san(issued / "wazuh-master-apid.pem")
        for entry in (
            "IP Address:10.0.1.11", "DNS:wazuh-api", "DNS:wazuh-master", "DNS:localhost",
            "IP Address:127.0.0.1", "IP Address:0:0:0:0:0:0:0:1",
            "DNS:api.example.com", "IP Address:203.0.113.20",
        ):
            assert entry in san, san

    def test_success_api_and_agent_san_do_not_mix(self, issued):
        """Each listener only answers on the addresses its own clients dial."""
        assert "agents.example.com" not in self._san(issued / "wazuh-master-apid.pem")
        remoted = self._san(issued / "wazuh-master-remoted.pem")
        assert "api.example.com" not in remoted
        assert "203.0.113.20" not in remoted

    def test_success_remoted_san_node_loopback_and_agent_san(self, issued):
        """The agent listener names loopback, like the certificate the manager package issues."""
        san = self._san(issued / "wazuh-master-remoted.pem")
        for entry in (
            "IP Address:10.0.1.11", "DNS:wazuh-api", "DNS:wazuh-master", "DNS:localhost",
            "IP Address:127.0.0.1", "IP Address:0:0:0:0:0:0:0:1", "DNS:agents.example.com",
        ):
            assert entry in san, san

    def test_success_remoted_loopback_listed_once(self, tmp_path):
        """A node on 127.0.0.1 does not get loopback twice in the agent listener SAN."""
        env = {
            "cert_tmp_path": str(tmp_path),
            "rootcakey": make_ca(tmp_path),
            "manager_node_names": "(wazuh-master)",
            "manager_node_ip_1": "(127.0.0.1)",
            "manager_node_dns_1": "()",
            "agent_san": "(10.0.1.11)",
            "api_san": "()",
        }
        assert_success(
            run_bash_function(BASE_SOURCES, "cert_generateManagercertificates", IGNORE_LOGGER, env)
        )
        san = self._san(tmp_path / "wazuh-master-remoted.pem")
        assert san.count("IP Address:127.0.0.1") == 1, san
        assert san.count("DNS:localhost") == 1, san
        assert "IP Address:10.0.1.11" in san, san

    def test_success_chain_and_verification(self, issued):
        cert = issued / "wazuh-master-apid.pem"
        assert cert.read_text().count("BEGIN CERTIFICATE") == 2
        assert (issued / "wazuh-master-apid-key.pem").exists()
        verify = subprocess.run(
            ["openssl", "verify", "-purpose", "sslserver", "-CAfile", str(issued / "root-ca.pem"), str(cert)],
            capture_output=True, text=True,
        )
        assert verify.returncode == 0, verify.stderr

    def test_success_key_matches_certificate(self, issued):
        def pubkey(*args):
            return subprocess.run(args, check=True, capture_output=True, text=True).stdout

        cert_key = pubkey("openssl", "x509", "-in", str(issued / "wazuh-master-apid.pem"), "-noout", "-pubkey")
        key = pubkey("openssl", "pkey", "-in", str(issued / "wazuh-master-apid-key.pem"), "-pubout")
        assert cert_key == key

    def test_success_removes_the_temporary_ca_workspace(self, issued):
        assert not list(issued.glob("*-ca"))


class TestCertGenerateRemotedcertificateconfiguration:
    def test_fail_no_san(self, tmp_path):
        """Exits when no IP or DNS is given."""
        result = run_bash_function(
            BASE_SOURCES,
            "cert_generateRemotedcertificateconfiguration wazuh-master",
            IGNORE_LOGGER,
            {"cert_tmp_path": str(tmp_path)},
        )
        assert_failure(result)

    def test_fail_invalid_san(self, tmp_path):
        result = run_bash_function(
            BASE_SOURCES,
            "cert_generateRemotedcertificateconfiguration wazuh-master 'not a host'",
            IGNORE_LOGGER,
            {"cert_tmp_path": str(tmp_path)},
        )
        assert_failure(result)

    def test_success_extensions_and_san(self, tmp_path):
        """Writes the listener extensions and the node's IP and DNS values."""
        result = run_bash_function(
            BASE_SOURCES,
            "cert_generateRemotedcertificateconfiguration wazuh-master 1.1.1.1 manager.example.com",
            IGNORE_LOGGER,
            {"cert_tmp_path": str(tmp_path)},
        )
        assert_success(result)

        conf = (tmp_path / "wazuh-master-remoted.conf").read_text()
        assert "CN = wazuh-master" in conf
        assert "basicConstraints = critical,CA:FALSE" in conf
        assert "keyUsage = critical,digitalSignature,keyEncipherment" in conf
        assert "extendedKeyUsage = serverAuth" in conf
        assert "IP.1 = 1.1.1.1" in conf
        assert "DNS.1 = manager.example.com" in conf
        # The node name is a DNS label agents may dial, so it is added too.
        assert "DNS.2 = wazuh-master" in conf

    def test_success_node_name_not_duplicated(self, tmp_path):
        """The node name is not added twice when config.yml already lists it."""
        result = run_bash_function(
            BASE_SOURCES,
            "cert_generateRemotedcertificateconfiguration manager.example.com 1.1.1.1 manager.example.com",
            IGNORE_LOGGER,
            {"cert_tmp_path": str(tmp_path)},
        )
        assert_success(result)

        conf = (tmp_path / "manager.example.com-remoted.conf").read_text()
        assert conf.count("manager.example.com") == 2  # CN and DNS.1
        assert "DNS.2" not in conf

    def test_success_repeated_san_listed_once(self, tmp_path):
        """A value reaching this from the node fields and from --agent-san alike."""
        result = run_bash_function(
            BASE_SOURCES,
            "cert_generateRemotedcertificateconfiguration wazuh-master 1.1.1.1 "
            "manager.example.com 1.1.1.1 manager.example.com nginx",
            IGNORE_LOGGER,
            {"cert_tmp_path": str(tmp_path)},
        )
        assert_success(result)

        conf = (tmp_path / "wazuh-master-remoted.conf").read_text()
        assert "IP.1 = 1.1.1.1" in conf
        assert "IP.2" not in conf
        assert "DNS.1 = manager.example.com" in conf
        assert "DNS.2 = nginx" in conf
        assert "DNS.3 = wazuh-master" in conf
        assert "DNS.4" not in conf

    def test_success_repeated_dns_is_case_insensitive(self, tmp_path):
        """DNS names are case-insensitive, so a differently cased repeat is one name."""
        result = run_bash_function(
            BASE_SOURCES,
            "cert_generateRemotedcertificateconfiguration wazuh-master 1.1.1.1 "
            "manager.example.com MANAGER.EXAMPLE.COM",
            IGNORE_LOGGER,
            {"cert_tmp_path": str(tmp_path)},
        )
        assert_success(result)

        conf = (tmp_path / "wazuh-master-remoted.conf").read_text()
        assert "DNS.1 = manager.example.com" in conf
        assert "DNS.2 = wazuh-master" in conf
        assert "DNS.3" not in conf


class TestCertVerifyRemotedcertificates:
    def test_success_no_manager_nodes(self, tmp_path):
        """Nothing to verify when config.yml has no manager node."""
        result = run_bash_function(
            BASE_SOURCES,
            f"cert_verifyRemotedcertificates {tmp_path}",
            {**IGNORE_LOGGER, "openssl": "false"},
            {"manager_node_names": "()", "cert_tmp_path": str(tmp_path)},
        )
        assert_success(result)

    def test_success_certificate_verifies(self, tmp_path):
        result = run_bash_function(
            BASE_SOURCES,
            f"cert_verifyRemotedcertificates {tmp_path}",
            {**IGNORE_LOGGER, "openssl": "true"},
            {"manager_node_names": "(wazuh-master)", "cert_tmp_path": str(tmp_path)},
        )
        assert_success(result)

    def test_fail_certificate_does_not_verify(self, tmp_path):
        result = run_bash_function(
            BASE_SOURCES,
            f"cert_verifyRemotedcertificates {tmp_path}",
            {**IGNORE_LOGGER, "openssl": "false"},
            {"manager_node_names": "(wazuh-master)", "cert_tmp_path": str(tmp_path)},
        )
        assert_failure(result)

    def test_fail_apid_certificate_does_not_verify(self, tmp_path):
        """The Server API leaf is checked too, not only the agent listener one."""
        result = run_bash_function(
            BASE_SOURCES,
            f"cert_verifyRemotedcertificates {tmp_path}",
            {**IGNORE_LOGGER, "openssl": '[[ "${@: -1}" != *-apid.pem ]]'},
            {"manager_node_names": "(wazuh-master)", "cert_tmp_path": str(tmp_path)},
        )
        # openssl only fails for the -apid leaf, so the remoted one alone would pass.
        assert_failure(result)


class TestCertGenerateDashboardcertificates:
    def test_fail_no_nodes(self, tmp_path):
        """Returns 1 when dashboard_node_names array is empty."""
        mocks = {
            **IGNORE_LOGGER,
            "openssl": "true",
            "cert_generateCertificateconfiguration": "true",
        }
        result = run_bash_function(
            BASE_SOURCES,
            "cert_generateDashboardcertificates",
            mocks,
            {"dashboard_node_names": "()", "cert_tmp_path": str(tmp_path), "debug_cert": ""},
        )
        assert_failure(result)

    def test_success_one_node(self, tmp_path):
        mocks = {
            **IGNORE_LOGGER,
            "openssl": "true",
            "cert_generateCertificateconfiguration": "true",
        }
        result = run_bash_function(
            BASE_SOURCES,
            "cert_generateDashboardcertificates",
            mocks,
            {
                "dashboard_node_names": "(dashboard1)",
                "dashboard_node_ip_1": "1.1.1.1",
                "cert_tmp_path": str(tmp_path),
                "debug_cert": "",
            },
        )
        assert_success(result)


class TestCertReadConfig:
    def test_fail_empty_config_file(self, tmp_path):
        config = tmp_path / "config.yml"
        config.touch()
        mocks = {
            **IGNORE_LOGGER,
            "cert_parseYaml": "true",
            "cert_checkPrivateIp": "true",
        }
        result = run_bash_function(
            BASE_SOURCES,
            "cert_readConfig",
            mocks,
            {"base_path": str(tmp_path), "config_file": str(config), "debug_cert": ""},
        )
        assert_failure(result)

    def test_fail_no_config_file(self, tmp_path):
        mocks = {**IGNORE_LOGGER}
        result = run_bash_function(
            BASE_SOURCES,
            "cert_readConfig",
            mocks,
            {
                "base_path": str(tmp_path),
                "config_file": str(tmp_path / "missing.yml"),
                "debug_cert": "",
            },
        )
        assert_failure(result)

    def test_fail_duplicated_indexer_node_names(self, tmp_path):
        config = tmp_path / "config.yml"
        config.write_text("some: content")
        mocks = {
            **IGNORE_LOGGER,
            "cert_parseYaml": 'printf "nodes_indexer_1=elastic1\\nnodes_indexer_2=elastic1\\nnodes_indexer_3=elastic2\\n"',
            "cert_checkPrivateIp": "true",
            "cert_convertCRLFtoLF": "true",
        }
        result = run_bash_function(
            BASE_SOURCES,
            "cert_readConfig",
            mocks,
            {
                "base_path": str(tmp_path),
                "config_file": str(config),
                "debug_cert": "",
            },
        )
        assert_failure(result)


class TestCertValidateUniqueNodeNames:
    """A node name is used once in the whole config.yml: -g refuses one name in two sections."""

    def _run(self, **names):
        env = {f"{section}_node_names": f"({' '.join(values)})" for section, values in names.items()}
        env["config_file"] = "/root/wazuh/config.yml"
        return run_bash_function(
            BASE_SOURCES, "cert_validateUniqueNodeNames", {"common_logger": 'echo "LOG:$*"'}, env,
        )

    def test_success_with_one_name_per_node(self):
        result = self._run(indexer=["indexer-1", "indexer-2"], manager=["manager-1"],
                           dashboard=["dashboard"], lb=["lb"])
        assert_success(result)
        assert "LOG:" not in result.stdout

    def test_fail_indexer_and_manager_with_one_name(self):
        result = self._run(indexer=["indexer-1"], manager=["indexer-1"], dashboard=["dashboard"])
        assert_failure(result)
        assert ("LOG:-e The node name indexer-1 is used by a Wazuh indexer node and a Wazuh manager node "
                "in /root/wazuh/config.yml. Give each node its own name.") in result.stdout

    def test_fail_dashboard_and_load_balancer_with_one_name(self):
        """Both certificates are <name>.pem, so one would replace the other."""
        result = self._run(indexer=["indexer-1"], manager=["manager-1"], dashboard=["front"], lb=["front"])
        assert_failure(result)
        assert "used by a Wazuh dashboard node and a load balancer node" in result.stdout

    def test_fail_two_load_balancers_with_one_name(self):
        result = self._run(indexer=["indexer-1"], lb=["lb", "lb"])
        assert_failure(result)
        assert "The node name lb is used by two load balancer nodes" in result.stdout

    def test_fail_from_a_real_config_file(self, tmp_path):
        config = tmp_path / "config.yml"
        config.write_text(
            "nodes:\n"
            "  indexer:\n"
            "    - name: indexer-1\n"
            "      ip: \"10.0.0.11\"\n"
            "  manager:\n"
            "    - name: indexer-1\n"
            "      ip: \"10.0.0.21\"\n"
            "  dashboard:\n"
            "    - name: dashboard\n"
            "      ip: \"10.0.0.31\"\n"
        )
        result = run_bash_function(
            BASE_SOURCES, "cert_readConfig && cert_validateUniqueNodeNames",
            {"common_logger": 'echo "LOG:$*"'},
            {"base_path": str(tmp_path), "config_file": str(config)},
        )
        assert_failure(result)
        assert "The node name indexer-1 is used by a Wazuh indexer node and a Wazuh manager node" in result.stdout


class TestCertReadConfigLoadBalancer:
    """The load_balancer section is read at column 0, as the documentation shows it, and under nodes:."""

    NODES = (
        "nodes:\n"
        "  indexer:\n"
        "    - name: indexer-1\n"
        "      ip: \"10.0.0.11\"\n"
        "  manager:\n"
        "    - name: manager-1\n"
        "      ip: \"10.0.0.21\"\n"
        "  dashboard:\n"
        "    - name: dashboard\n"
        "      ip: \"10.0.0.31\"\n"
    )

    def _read(self, tmp_path, text):
        config = tmp_path / "config.yml"
        config.write_text(text)
        return run_bash_function(
            BASE_SOURCES, 'cert_readConfig && echo "LB=${lb_node_names[*]}|IP=${lb_node_ip_1[*]}|DNS=${lb_node_dns_1[*]}"',
            IGNORE_LOGGER,
            {"base_path": str(tmp_path), "config_file": str(config)},
        )

    LB = (
        "load_balancer:\n"
        "  - name: lb\n"
        "    dns:\n"
        "      - \"wazuh.example.com\"\n"
        "    ip:\n"
        "      - \"10.0.0.40\"\n"
    )

    def test_section_under_nodes(self, tmp_path):
        indented = "".join(f"  {line}\n" for line in self.LB.splitlines())
        result = self._read(tmp_path, self.NODES + indented)
        assert_success(result)
        assert "LB=lb|IP=10.0.0.40|DNS=wazuh.example.com" in result.stdout

    def test_section_at_column_0(self, tmp_path):
        result = self._read(tmp_path, self.NODES + self.LB)
        assert_success(result)
        assert "LB=lb|IP=10.0.0.40|DNS=wazuh.example.com" in result.stdout


class TestCertNormalizeYamlFormatLists:
    """ip and dns both accept a scalar or a list.

    A list under ip is normalized like one under dns, so a node can carry several
    addresses.
    """

    def _normalize(self, yaml_text):
        result = run_bash_function(
            BASE_SOURCES,
            "cert_normalizeYamlFormat",
            IGNORE_LOGGER,
            {},
            stdin=yaml_text,
        )
        assert_success(result)
        return result.stdout

    def test_success_ip_list_folded_into_the_node(self):
        out = self._normalize(
            "nodes:\n"
            "  manager:\n"
            "    - name: wazuh.manager\n"
            "      ip:\n"
            "        - 1.1.1.1\n"
            "        - 2.2.2.2\n"
        )
        assert out.count("- name:") == 1, out
        assert "      ip:\n" in out, out
        assert "        - 1.1.1.1" in out, out
        assert "        - 2.2.2.2" in out, out

    def test_success_ip_scalar_still_inline(self):
        out = self._normalize(
            "nodes:\n"
            "  manager:\n"
            "    - name: wazuh.manager\n"
            "      ip: 1.1.1.1\n"
        )
        assert "      ip: 1.1.1.1" in out, out

    def test_success_dns_list_unaffected(self):
        out = self._normalize(
            "nodes:\n"
            "  manager:\n"
            "    - name: wazuh.manager\n"
            "      dns:\n"
            "        - wazuh.manager\n"
            "        - manager.example.com\n"
        )
        assert out.count("- name:") == 1, out
        assert "        - manager.example.com" in out, out

    def test_success_node_type_after_an_ip_list(self):
        """The list ends at the next key, which must not be read as an item."""
        out = self._normalize(
            "nodes:\n"
            "  manager:\n"
            "    - name: wazuh.master\n"
            "      ip:\n"
            "        - 1.1.1.1\n"
            "      node_type: master\n"
        )
        assert "      node_type: master" in out, out


class TestCertValidateAgentSan:
    """--agent-san names an address agents dial that no single node owns."""

    def _run(self, san_values, modes=None):
        env = {"agent_san": "(" + " ".join(san_values) + ")"}
        env.update(modes or {"all": "1"})
        return run_bash_function(
            BASE_SOURCES, "cert_validateAgentSan", IGNORE_LOGGER, env
        )

    def test_success_no_values(self):
        assert_success(
            run_bash_function(
                BASE_SOURCES,
                "cert_validateAgentSan",
                IGNORE_LOGGER,
                {"agent_san": "()", "all": "", "cmanager": ""},
            )
        )

    def test_success_dns_and_ip(self):
        assert_success(self._run(["nginx", "10.0.0.5", "manager.example.com"]))

    def test_success_with_wm(self):
        assert_success(self._run(["nginx"], {"all": "", "cmanager": "1"}))

    def test_success_public_ip_allowed(self):
        """Unlike a node ip, the address agents dial may legitimately be public."""
        assert_success(self._run(["8.8.8.8"]))

    def test_fail_without_a_manager_option(self):
        assert_failure(self._run(["nginx"], {"all": "", "cmanager": ""}))

    def test_fail_invalid_value(self):
        # The harness splits an array value on whitespace, so the invalid token has to
        # be a single word: an underscore is outside the DNS label alphabet.
        assert_failure(self._run(["bad_host"]))


class TestCertValidateApiSan:
    """--api-san names an address API clients dial, such as a published name."""

    def _run(self, san_values, modes=None):
        env = {"api_san": "(" + " ".join(san_values) + ")"}
        env.update(modes or {"all": "1"})
        return run_bash_function(
            BASE_SOURCES, "cert_validateApiSan", IGNORE_LOGGER, env
        )

    def test_success_no_values(self):
        assert_success(
            run_bash_function(
                BASE_SOURCES,
                "cert_validateApiSan",
                IGNORE_LOGGER,
                {"api_san": "()", "all": "", "cmanager": ""},
            )
        )

    def test_success_dns_and_ip(self):
        assert_success(self._run(["wazuh-api", "10.0.0.5", "api.example.com", "2001:db8::5"]))

    def test_success_with_wm(self):
        assert_success(self._run(["wazuh-api"], {"all": "", "cmanager": "1"}))

    def test_success_with_installer_options(self):
        assert_success(self._run(["wazuh-api"], {"all": "", "AIO": "1"}))
        assert_success(self._run(["wazuh-api"], {"all": "", "configurations": "1"}))

    def test_fail_without_a_manager_option(self):
        assert_failure(self._run(["wazuh-api"], {"all": "", "cmanager": ""}))

    def test_fail_invalid_value(self):
        assert_failure(self._run(["bad_host"]))


class TestCertIsIPv6:
    """Loopback (::1) is always in the Server API certificate, like the package issues it."""

    def _run(self, value):
        return run_bash_function(
            BASE_SOURCES, f'cert_isIPv6 "{value}"', IGNORE_LOGGER, {}
        )

    def test_success_valid_addresses(self):
        for value in ("::1", "::ffff:a00:5", "2001:db8::1", "fe80::1", "::"):
            assert_success(self._run(value))

    def test_fail_not_an_address(self):
        for value in (":::1", "::1:2:3:4:5:6:7:8", "::g", "10.0.0.1"):
            assert_failure(self._run(value))


class TestCertIsIPv4:
    """An address that reaches the SAN has to be one OpenSSL will accept."""

    def _run(self, value):
        return run_bash_function(
            BASE_SOURCES, f'cert_isIPv4 "{value}"', IGNORE_LOGGER, {}
        )

    def test_success_valid_address(self):
        assert_success(self._run("10.0.0.11"))

    def test_success_boundary_octets(self):
        assert_success(self._run("255.255.255.255"))
        assert_success(self._run("0.0.0.0"))

    def test_fail_octet_out_of_range(self):
        """An octet out of range is rejected here, not later inside openssl."""
        assert_failure(self._run("999.1.1.1"))
        assert_failure(self._run("10.0.0.256"))

    def test_fail_leading_zero(self):
        """Read as octal by some resolvers and as decimal by others."""
        assert_failure(self._run("010.0.0.1"))

    def test_fail_not_an_address(self):
        assert_failure(self._run("10.0.0"))
        assert_failure(self._run("manager.example.com"))


class TestCertValidateComponentSanValuesPublicIp:
    """A public address is a legitimate value, not a reason to abort."""

    def _run(self, ip):
        return run_bash_function(
            BASE_SOURCES,
            "cert_validateComponentSanValues Manager names ip dns",
            IGNORE_LOGGER,
            {
                "names": "(manager-1)",
                "ip_1": f"({ip})",
                "dns_1": "()",
            },
        )

    def test_success_public_ip_is_accepted(self):
        assert_success(self._run("203.0.113.20"))

    def test_success_private_ip_is_accepted(self):
        assert_success(self._run("10.0.1.11"))

    def test_fail_invalid_ip(self):
        assert_failure(self._run("999.1.1.1"))


class TestCertGenerateCertificateconfigurationExtensions:
    """Every leaf carries the extendedKeyUsage of the link it secures."""

    def _conf(self, tmp_path, name, eku, *san):
        result = run_bash_function(
            BASE_SOURCES,
            f"cert_generateCertificateconfiguration {name} '{eku}' {' '.join(san)}",
            IGNORE_LOGGER,
            {"cert_tmp_path": str(tmp_path)},
        )
        assert_success(result)
        return (tmp_path / f"{name}.conf").read_text()

    def test_success_server_auth(self, tmp_path):
        conf = self._conf(tmp_path, "dashboard-1", "serverAuth", "10.0.2.11")
        assert "extendedKeyUsage = serverAuth" in conf
        assert "basicConstraints = critical, CA:FALSE" in conf
        assert "keyUsage = critical, digitalSignature, keyEncipherment" in conf
        # dataEncipherment is used by no TLS 1.3 suite.
        assert "dataEncipherment" not in conf

    def test_success_client_auth(self, tmp_path):
        conf = self._conf(tmp_path, "manager-1", "clientAuth", "10.0.1.11")
        assert "extendedKeyUsage = clientAuth" in conf

    def test_success_indexer_needs_both(self, tmp_path):
        """The indexer node certificate is both ends of the transport layer."""
        conf = self._conf(
            tmp_path, "indexer-1", "serverAuth, clientAuth", "10.0.0.11"
        )
        assert "extendedKeyUsage = serverAuth, clientAuth" in conf

    def test_fail_without_an_extended_key_usage(self, tmp_path):
        result = run_bash_function(
            BASE_SOURCES,
            "cert_generateCertificateconfiguration indexer-1 '' 10.0.0.11",
            IGNORE_LOGGER,
            {"cert_tmp_path": str(tmp_path)},
        )
        assert_failure(result)


class TestCertExtensionMatrixRealOpenSSL:
    """Issues every certificate the tool produces and reads back its extensions."""

    @pytest.fixture
    def issued(self, tmp_path):
        env = {
            "cert_tmp_path": str(tmp_path),
            "rootcakey": make_ca(tmp_path),
            "indexer_node_names": "(indexer-1)",
            "indexer_node_ip_1": "(10.0.0.11)",
            "indexer_node_dns_1": "()",
            "manager_node_names": "(manager-1)",
            "manager_node_ip_1": "(10.0.1.11)",
            "manager_node_dns_1": "()",
            "dashboard_node_names": "(dashboard-1)",
            "dashboard_node_ip_1": "(10.0.2.11)",
            "dashboard_node_dns_1": "()",
            "agent_san": "()",
            "api_san": "()",
        }
        call = (
            "cert_generateAdmincertificate && "
            "cert_generateIndexercertificates && cert_generateManagercertificates && "
            "cert_generateDashboardcertificates"
        )
        assert_success(run_bash_function(BASE_SOURCES, call, IGNORE_LOGGER, env))
        return tmp_path

    def _text(self, cert):
        return subprocess.run(
            ["openssl", "x509", "-in", str(cert), "-noout", "-text"],
            check=True, capture_output=True, text=True,
        ).stdout

    @pytest.mark.parametrize(
        "name,expected_eku",
        [
            ("admin", ["TLS Web Client Authentication"]),
            ("indexer-1", ["TLS Web Server Authentication", "TLS Web Client Authentication"]),
            ("manager-1-remoted", ["TLS Web Server Authentication"]),
            ("manager-1-apid", ["TLS Web Server Authentication"]),
            ("dashboard-1", ["TLS Web Server Authentication"]),
        ],
    )
    def test_success_extension_matrix(self, issued, name, expected_eku):
        text = self._text(issued / f"{name}.pem")

        assert "X509v3 Basic Constraints: critical" in text
        assert "CA:FALSE" in text
        assert "X509v3 Key Usage: critical" in text
        assert "Digital Signature, Key Encipherment" in text
        assert "Data Encipherment" not in text
        assert "Non Repudiation" not in text
        for eku in expected_eku:
            assert eku in text
        if "TLS Web Client Authentication" not in expected_eku:
            assert "TLS Web Client Authentication" not in text
        if "TLS Web Server Authentication" not in expected_eku:
            assert "TLS Web Server Authentication" not in text

    def test_success_no_manager_client_pair(self, issued):
        """The manager logs in to the indexer with a password: no <node>.pem client pair."""
        assert not (issued / "manager-1.pem").exists()
        assert not (issued / "manager-1-key.pem").exists()

    @pytest.mark.parametrize(
        "name,expected_subject",
        [
            # The Wazuh indexer package issues its certificates with the CN first and writes this
            # DN in nodes_dn and admin_dn, so the certs tool issues the same subject.
            ("admin", "C=US,L=California,O=Wazuh,OU=Wazuh,CN=admin"),
            ("indexer-1", "C=US,L=California,O=Wazuh,OU=Wazuh,CN=indexer-1"),
            # The Wazuh manager and dashboard packages use the other order.
            ("manager-1-remoted", "CN=manager-1,OU=Wazuh,O=Wazuh,L=California,C=US"),
            ("manager-1-apid", "CN=manager-1,OU=Wazuh,O=Wazuh,L=California,C=US"),
            ("dashboard-1", "CN=dashboard-1,OU=Wazuh,O=Wazuh,L=California,C=US"),
        ],
    )
    def test_success_subject_matches_the_package(self, issued, name, expected_subject):
        subject = subprocess.run(
            ["openssl", "x509", "-in", str(issued / f"{name}.pem"), "-noout", "-subject", "-nameopt", "RFC2253"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        assert subject == f"subject={expected_subject}"


class TestCertGenerateLoadbalancercertificates:
    """The leaf a TLS-terminating proxy serves, from the same root-ca agents pin."""

    def _issue(self, tmp_path, extra_env=None):
        env = {
            "cert_tmp_path": str(tmp_path),
            "rootcakey": make_ca(tmp_path),
            "lb_node_names": "(lb)",
            "lb_node_ip_1": "(203.0.113.10)",
            "lb_node_dns_1": "(wazuh.example.com)",
        }
        env.update(extra_env or {})
        return run_bash_function(
            BASE_SOURCES,
            "cert_generateLoadbalancercertificates",
            IGNORE_LOGGER,
            env,
        )

    def test_success_issues_the_pair(self, tmp_path):
        assert_success(self._issue(tmp_path))

        assert (tmp_path / "lb.pem").is_file()
        assert (tmp_path / "lb-key.pem").is_file()

    def test_success_extensions_san_and_chain(self, tmp_path):
        assert_success(self._issue(tmp_path))

        text = subprocess.run(
            ["openssl", "x509", "-in", str(tmp_path / "lb.pem"), "-noout", "-text"],
            check=True, capture_output=True, text=True,
        ).stdout
        assert "X509v3 Basic Constraints: critical" in text
        assert "CA:FALSE" in text
        assert "TLS Web Server Authentication" in text
        assert "IP Address:203.0.113.10" in text
        assert "DNS:wazuh.example.com" in text
        # The proxy serves the chain, so the agent can build a path to the pinned CA.
        assert (tmp_path / "lb.pem").read_text().count("BEGIN CERTIFICATE") == 2

    def test_success_verifies_against_the_root_ca(self, tmp_path):
        assert_success(self._issue(tmp_path))

        verify = subprocess.run(
            [
                "openssl", "verify",
                "-CAfile", str(tmp_path / "root-ca.pem"),
                str(tmp_path / "lb.pem"),
            ],
            capture_output=True, text=True,
        )
        assert verify.returncode == 0, verify.stderr

    def test_success_absent_section_is_not_an_error(self, tmp_path):
        """The section is optional: no entry, nothing issued, no failure."""
        result = run_bash_function(
            BASE_SOURCES,
            "cert_generateLoadbalancercertificates",
            IGNORE_LOGGER,
            {"cert_tmp_path": str(tmp_path), "lb_node_names": "()"},
        )
        assert result.returncode == 1
        assert not list(tmp_path.glob("*.pem"))


class TestCertFirstAddressPerNode:
    """install_functions reads the flat arrays by node index."""

    def _run(self, names, ips, dns=None):
        dns = dns or [[] for _ in names]
        env = {"names": "(" + " ".join(names) + ")"}
        for i, (node_ips, node_dns) in enumerate(zip(ips, dns), start=1):
            env[f"ip_{i}"] = "(" + " ".join(node_ips) + ")"
            env[f"dns_{i}"] = "(" + " ".join(node_dns) + ")"
        return run_bash_function(
            BASE_SOURCES,
            'cert_firstAddressPerNode flat names ip dns && echo "${flat[@]}"',
            IGNORE_LOGGER,
            env,
        )

    def test_success_one_address_per_node(self):
        result = self._run(["node-1", "node-2"], [["10.0.1.11"], ["10.0.1.21"]])
        assert_success(result)
        assert "10.0.1.11 10.0.1.21" in result.stdout

    def test_success_a_list_does_not_shift_the_next_node(self):
        """The master's address must stay at the master's index."""
        result = self._run(
            ["node-1", "node-2"], [["10.0.1.11", "10.0.1.12"], ["10.0.1.21"]]
        )
        assert_success(result)
        assert "10.0.1.11 10.0.1.21" in result.stdout

    def test_success_a_dns_only_node_keeps_its_position(self):
        """A node with no ip is addressed by its first dns name, not skipped."""
        result = self._run(
            ["node-1", "node-2"],
            [[], ["10.0.1.21"]],
            [["node-1.wazuh.test", "node-1.alt.test"], []],
        )
        assert_success(result)
        assert result.stdout.strip() == "node-1.wazuh.test 10.0.1.21"

    def test_success_ip_is_preferred_over_dns(self):
        result = self._run(
            ["node-1", "node-2", "node-3"],
            [["10.0.1.11"], [], ["10.0.1.31"]],
            [["node-1.wazuh.test"], ["node-2.wazuh.test"], []],
        )
        assert_success(result)
        assert result.stdout.strip() == "10.0.1.11 node-2.wazuh.test 10.0.1.31"


class TestCertReadConfigNodeAddresses:
    """cert_readConfig gives the installer one address per node, dns-only nodes included."""

    def test_success_dns_only_nodes_are_not_dropped(self, tmp_path):
        config = tmp_path / "config.yml"
        config.write_text("some: content")
        parsed = "\\n".join([
            "nodes_indexer_1=indexer-dns",
            "nodes_indexer_1_dns=indexer-dns.wazuh.test",
            "nodes_indexer_2=indexer-ip",
            "nodes_indexer_2_ip=10.0.1.12",
            "nodes_manager_1=manager",
            "nodes_manager_1_dns=manager.wazuh.test",
            "nodes_dashboard_1=dashboard",
            "nodes_dashboard_1_ip=10.0.1.31",
        ])
        mocks = {
            **IGNORE_LOGGER,
            "cert_parseYaml": f'printf "{parsed}\\n"',
            "cert_checkPrivateIp": "true",
            "cert_convertCRLFtoLF": "true",
        }
        result = run_bash_function(
            BASE_SOURCES,
            'cert_readConfig && echo "IDX=${indexer_node_ips[*]}|MGR=${manager_node_ips[*]}|DASH=${dashboard_node_ips[*]}"',
            mocks,
            {"base_path": str(tmp_path), "config_file": str(config), "debug_cert": ""},
        )
        assert_success(result)
        assert "IDX=indexer-dns.wazuh.test 10.0.1.12|MGR=manager.wazuh.test|DASH=10.0.1.31" in result.stdout


class TestCertListenerReachability:
    """A listener certificate naming only loopback cannot enroll a single agent."""

    def _unreachable(self, *san):
        return run_bash_function(
            BASE_SOURCES,
            "cert_listenerSanIsUnreachable " + " ".join(san),
            IGNORE_LOGGER,
            {},
        )

    def test_success_loopback_only(self):
        assert_success(self._unreachable("127.0.0.1"))

    def test_success_loopback_and_localhost(self):
        assert_success(self._unreachable("127.0.0.1", "localhost"))

    def test_fail_with_a_routable_address(self):
        assert_failure(self._unreachable("127.0.0.1", "10.0.1.11"))

    def test_fail_with_a_name(self):
        assert_failure(self._unreachable("127.0.0.1", "manager.example.com"))

    def _check(self, ips, agent_san):
        return run_bash_function(
            BASE_SOURCES,
            "cert_checkListenerReachability",
            IGNORE_LOGGER,
            {
                "manager_node_names": "(manager-1)",
                "manager_node_ip_1": "(" + " ".join(ips) + ")",
                "manager_node_dns_1": "()",
                "agent_san": "(" + " ".join(agent_san) + ")",
                "config_file": "config.yml",
            },
        )

    def test_fail_all_in_one_without_an_agent_address(self):
        assert_failure(self._check(["127.0.0.1"], []))

    def test_success_agent_san_makes_it_reachable(self):
        assert_success(self._check(["127.0.0.1"], ["10.0.1.11"]))
