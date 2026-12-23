# Passwords tool - main functions
# Copyright (C) Wazuh Inc.
#
# This program is a free software; you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License (version 2) as published by the FSF - Free Software
# Foundation.

function getHelp() {

    echo -e ""
    echo -e "NAME"
    echo -e "        $(basename "${0}") - Manage passwords for Wazuh indexer and Wazuh API users."
    echo -e ""
    echo -e "SYNOPSIS"
    echo -e "        $(basename "${0}") [OPTIONS]"
    echo -e ""
    echo -e "DESCRIPTION"
    echo -e "        -a,  --change-all"
    echo -e "                Changes the passwords of all the Wazuh indexer and Wazuh API users installed on this host."
    echo -e "                The new passwords are generated and saved in the credential files of this host."
    echo -e ""
    echo -e "        -u,  --user <user>"
    echo -e "                Indicates the name of the user whose password will be changed."
    echo -e "                Wazuh indexer users: ${indexer_accounts[*]}."
    echo -e "                Wazuh API users: ${api_accounts[*]}."
    echo -e "                If -p|--password is not used, a random password is generated and saved in the credential files of this host."
    echo -e ""
    echo -e "        -p,  --password"
    echo -e "                Reads the new password from the standard input, must be used with option -u."
    echo -e "                The password must have between 12 and 64 characters, only these characters:"
    echo -e "                A-Z a-z 0-9 . , _ + : @ % ^ = ~ -, and at least one upper case letter, one lower"
    echo -e "                case letter, one digit and one symbol."
    echo -e ""
    echo -e "        -v,  --verbose"
    echo -e "                Shows the complete script execution output."
    echo -e ""
    echo -e "        -h,  --help"
    echo -e "                Shows help."
    echo -e ""
    echo -e "FILES"
    echo -e "        ${indexer_config_path}/export/credentials.env, ${manager_config_path}/export/credentials.env"
    echo -e "                The passwords of the Wazuh indexer and Wazuh API users, published by their package."
    echo -e "        ${indexer_config_path}/local.env, ${manager_config_path}/local.env, ${dashboard_config_path}/local.env"
    echo -e "                The passwords each package uses."
    echo -e "        $(passwords_getDeploymentFile)"
    echo -e "                The passwords that --generate-config-files keeps next to the root CA, if this host has it."
    echo -e "        A new password is saved in each of these files that exists on this host and holds that user."
    echo -e "        If none of them holds it, the local.env of the package that owns the user is created with it."
    echo -e ""
    exit "${1:-1}"

}

function main() {

    umask 177

    common_checkRoot

    if [ -n "${1}" ]; then
        while [ -n "${1}" ]
        do
            case "${1}" in
            "-v"|"--verbose")
                verboseenabled=1
                shift 1
                ;;
            "-a"|"--change-all")
                changeall=1
                shift 1
                ;;
            "-u"|"--user")
                if [ -z "${2}" ]; then
                    echo "Argument --user needs a second argument"
                    getHelp
                    exit 1
                fi
                nuser=${2}
                shift 2
                ;;
            "-p"|"--password")
                readpassword=1
                shift 1
                ;;
            "-h"|"--help")
                getHelp 0
                ;;
            *)
                getHelp
            esac
        done

        export JAVA_HOME=/usr/share/wazuh-indexer/jdk/

        if [ -n "${verboseenabled}" ]; then
            debug="2>&1 | tee -a ${logfile}"
        fi

        common_checkSystem
        common_checkInstalled

        if [ -z "${nuser}" ] && [ -z "${changeall}" ]; then
            common_logger -e "Either -u|--user or -a|--change-all is required."
            getHelp
        fi

        if [ -n "${nuser}" ] && [ -n "${changeall}" ]; then
            getHelp
        fi

        if [ -n "${readpassword}" ] && [ -z "${nuser}" ]; then
            getHelp
        fi

        # Everything that can refuse the run without the password is checked before it is asked.
        if [ -n "${nuser}" ]; then
            passwords_checkUser
        fi

        passwords_checkCredentialsFile

        if [ -n "${readpassword}" ]; then
            passwords_readPassword
            passwords_checkPassword "${password}"
        fi

        # Reading the Wazuh indexer users backs up and replaces internal_users.yml, so it
        # runs only once the password is accepted.
        if [ -n "${nuser}" ] && passwords_isInList "${nuser}" "${indexer_accounts[@]}" && [ -n "${indexer_installed}" ]; then
            passwords_readUsers
            passwords_checkIndexerUser
        fi

        if [ -n "${changeall}" ]; then
            if [ -n "${indexer_installed}" ]; then
                passwords_readUsers
            fi
            if [ -n "${wazuh_installed}" ]; then
                api_users=("${api_accounts[@]}")
            fi
            if [ "${#users[@]}" -eq 0 ] && [ "${#api_users[@]}" -eq 0 ]; then
                common_logger -e "No Wazuh indexer or Wazuh API user to change on this host."
                exit 1
            fi
            passwords_generatePasswords
        fi

        if [ -n "${nuser}" ] && [ -z "${readpassword}" ]; then
            autopass=1
            passwords_generatePassword
        fi

        passwords_checkOwnerDirs

        if [ -z "${api}" ] && [ -n "${indexer_installed}" ]; then
            passwords_getNetworkHost
            passwords_generateHash
            passwords_changePassword
            passwords_runSecurityAdmin
            # Save the passwords the Wazuh indexer already uses before writing any keystore.
            passwords_saveIndexerCredentials
            if ! passwords_updateKeystores; then
                passwords_restartPendingServices
                passwords_reportDeploymentFile
                exit 1
            fi
        fi

        if [ -n "${api}" ] || [ "${#api_users[@]}" -gt 0 ]; then
            if ! passwords_changePasswordApi; then
                # The passwords changed before the failure are live, so the note still applies.
                passwords_restartPendingServices
                passwords_reportDeploymentFile
                exit 1
            fi
        fi

        passwords_restartPendingServices
        passwords_reportDeploymentFile

        if [ -n "${save_failed}" ]; then
            exit 1
        fi

    else
        getHelp
    fi

}
