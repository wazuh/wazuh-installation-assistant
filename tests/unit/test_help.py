"""
Exit codes of getHelp in the installation assistant, the certs tool and the
passwords tool: 0 when the help is asked for, 1 when it is shown after an error.
Also the root check of the installation assistant.
"""

import os

import pytest

from tests.unit.conftest import assert_success, run_bash_function

COMMON_VARS = "common_functions/commonVariables.sh"
COMMON = "common_functions/common.sh"
MAINS = [
    "install_functions/installMain.sh",
    "cert_tool/certMain.sh",
    "passwords_tool/passwordsMain.sh",
]


@pytest.mark.parametrize("main_file", MAINS)
def test_help_asked_exits_0(main_file):
    assert_success(run_bash_function([COMMON_VARS, COMMON, main_file], "getHelp 0"))


@pytest.mark.parametrize("main_file", MAINS)
def test_help_after_error_exits_1(main_file):
    result = run_bash_function([COMMON_VARS, COMMON, main_file], "getHelp")
    assert result.returncode == 1


@pytest.mark.parametrize("args", ["-h", "--help"])
def test_install_main_help_exits_0(args):
    result = run_bash_function(
        [COMMON_VARS, COMMON, "install_functions/installMain.sh"],
        f"main {args}",
        {"installCommon_logRunHeader": "true"},
    )
    assert_success(result)
    assert "--development" in result.stdout


@pytest.mark.parametrize("args", ["", "--no-such-option"])
def test_install_main_no_args_or_unknown_option_exits_1(args):
    result = run_bash_function(
        [COMMON_VARS, COMMON, "install_functions/installMain.sh"],
        f"main {args}",
        {"installCommon_logRunHeader": "true"},
    )
    assert result.returncode == 1


@pytest.mark.skipif(os.geteuid() == 0, reason="needs a regular user")
class TestInstallMainRootCheck:
    """Every option but -V needs root, -dw included: its commands write to the log in /var/log."""

    def _main(self, args):
        return run_bash_function(
            [COMMON_VARS, COMMON, "install_functions/installMain.sh"],
            f"main {args}",
            {
                "installCommon_logRunHeader": "true",
                "installCommon_downloadArtifactURLs": "echo DOWNLOAD",
                "offline_download": "echo DOWNLOAD",
            },
        )

    @pytest.mark.parametrize("args", ["-dw deb -da amd64", "--download-wazuh rpm --download-arch x86_64"])
    def test_download_as_regular_user_stops_before_downloading(self, args):
        result = self._main(args)
        assert result.returncode == 1
        assert "This script must be run as root." in result.stdout
        assert "DOWNLOAD" not in result.stdout

    def test_version_as_regular_user_works(self):
        result = self._main("-V")
        assert_success(result)
        assert "Wazuh version" in result.stdout


def test_install_help_names_the_agent_certificate_in_plain_words():
    """-as names the certificate agents check, and its file names, without the internal word listener."""
    result = run_bash_function([COMMON_VARS, COMMON, "install_functions/installMain.sh"], "getHelp 0")
    help_text = " ".join(result.stdout.split())
    assert "Adds an address to the certificate that agents check when they connect to a Wazuh manager node" in help_text
    assert "This certificate is remoted.pem on the Wazuh manager, and <node>-remoted.pem in wazuh-install-files.tar." in help_text
    assert "listener" not in help_text
