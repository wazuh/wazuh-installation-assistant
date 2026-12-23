# Passwords tool - variables
# Copyright (C) Wazuh Inc.
#
# This program is a free software; you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License (version 2) as published by the FSF - Free Software
# Foundation.

base_path="$(dirname "$(readlink -f "$0")")"
readonly logfile="/var/log/wazuh-passwords-tool.log"
debug=">> ${logfile} 2>&1"
restart_manager=""
restart_dashboard=""
manager_keystore_updated=""
dashboard_keystore_updated=""
save_failed=""
# Keys whose new value did not go to the copy of the passwords next to the root CA.
deployment_skipped_keys=()
# The Wazuh indexer can reject a securityadmin.sh request for a moment while it is busy
# (circuit breaker), so the backup and the load are tried again before giving up.
securityadmin_attempts=5
securityadmin_retry_delay=5
indexer_accounts=("admin" "kibanaserver" "wazuh-manager")
api_accounts=("wazuh" "wazuh-internal-client")
security_tools="/usr/share/wazuh-indexer/plugins/wazuh-indexer-security/tools"
[ -d "${security_tools}" ] || security_tools="/usr/share/wazuh-indexer/plugins/opensearch-security/tools"  # pre-fork packages
security_conf="/etc/wazuh-indexer/wazuh-indexer-security"
[ -d "${security_conf}" ] || security_conf="/etc/wazuh-indexer/opensearch-security"  # pre-fork packages
hash_tool="${security_tools}/hash.sh"
rbac_control="/var/wazuh-manager/bin/rbac_control"
dashboard_keystore="/usr/share/wazuh-dashboard/bin/opensearch-dashboards-keystore"
dashboard_user="wazuh-dashboard"
