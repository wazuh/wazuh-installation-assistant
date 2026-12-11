#!/usr/bin/env bash
# remote.sh - what wazuh-migrate runs on another node of a cluster, over SSH (B2). The master sends this script on the
# SSH command line (bash -c), so nothing is written or changed on a node unless the operation says so; standard input stays free
# for data. Bash only; root (directly or through sudo -n).
#
#   remote.sh facts          what the node runs: "pkg NAME VERSION" per Wazuh package, "role4 ..." / "role5 ..." from
#                            its manager configuration, "python3 yes|no", "host NAME"
#   remote.sh settings4      a 4.x manager's settings as a tar on standard output (ossec.conf, the internal options,
#                            api.yaml, the framework's cluster.json, /etc/os-release); reads only
#   remote.sh idx-creds      a Wazuh 5.0.0 (or 4.x) indexer node's admin certificate, CA and published passwords as a tar on
#                            standard output; reads only
#   remote.sh stop4          B10 (J-B): a 4.x manager's wazuh-manager and filebeat stopped and disabled before the export
#                            copies (left so; the only thing the export changes on a 4.x node)
#   remote.sh push           the tool's own folder (a tar on standard input) into the node's work folder (700): the
#                            import's work on a Wazuh 5.0.0 worker (its settings) runs from there
#   remote.sh run OP ARGS    the tool's own command on the node (migrate.sh __node OP ARGS), from that folder
#   remote.sh clean          the node's work folder, overwritten and removed (its parent too when empty)
set -uo pipefail
R="${WM_ROOT:-}"                                                   # tests only: the node's root
NH="${WAZUH_MIGRATE_HOME:-/root/wazuh-migrate}/node"               # the tool's work folder on the node
op=${1:-}; [ $# -eq 0 ] || shift
host_short() { # this node's short name; the kernel's own name when the node has no hostname command
  local h=""; h=$(hostname -s 2>/dev/null) || h=""
  [ -n "$h" ] || h=$(cat /proc/sys/kernel/hostname 2>/dev/null) || h=""
  [ -n "$h" ] || h=$(uname -n 2>/dev/null) || h=""
  h=${h%%.*}; printf '%s\n' "${h:-localhost}"; }
if command -v apt-get >/dev/null 2>&1 && command -v dpkg-query >/dev/null 2>&1; then
  pkgver() { { dpkg-query -W -f='${db:Status-Status} ${Version}' "$1" 2>/dev/null || true; } | awk '$1=="installed"{print $2}'; }
else
  pkgver() { rpm -q --qf '%{VERSION}-%{RELEASE}\n' "$1" 2>/dev/null | grep -v 'not installed' | head -n1 || true; }
fi
py38() { python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 8))' >/dev/null 2>&1; }   # the tool needs 3.8 or later
role_of() { # role_of <conf> <4|5>: single, master or worker, from the <cluster> section (Wazuh 5.0.0 has no <disabled>: always on)
  local t; t=$(sed 's/<!--.*-->//' "$1" 2>/dev/null | tr '\n' ' ' | sed -n 's/.*<cluster>\(.*\)<\/cluster>.*/\1/p')
  [ -n "$t" ] || { echo single; return; }
  if [ "$2" = 4 ] && ! grep -q '<disabled>[[:space:]]*no[[:space:]]*</disabled>' <<<"$t"; then echo single; return; fi
  sed -n 's/.*<node_type>[[:space:]]*\([a-z]*\)[[:space:]]*<\/node_type>.*/\1/p' <<<"$t" | head -n1; }
case "$op" in
  facts)
    for p in wazuh-manager wazuh-indexer wazuh-dashboard; do v=$(pkgver "$p"); [ -z "$v" ] || echo "pkg $p $v"; done
    [ ! -f "$R/var/ossec/etc/ossec.conf" ] || echo "role4 $(role_of "$R/var/ossec/etc/ossec.conf" 4)"
    [ ! -f "$R/etc/wazuh-manager/wazuh-manager.conf" ] || echo "role5 $(role_of "$R/etc/wazuh-manager/wazuh-manager.conf" 5)"
    if py38 || [ -x "$R/var/wazuh-manager/framework/python/bin/python3" ]; then echo "python3 yes"; else echo "python3 no"; fi
    echo "host $(host_short)";;
  settings4)
    [ -f "$R/var/ossec/etc/ossec.conf" ] || { echo "no Wazuh 4.x manager on this node" >&2; exit 2; }
    f=(var/ossec/etc/ossec.conf); for x in var/ossec/etc/local_internal_options.conf var/ossec/etc/internal_options.conf var/ossec/api/configuration/api.yaml etc/os-release; do
      [ ! -f "$R/$x" ] || f+=("$x"); done
    py=$R/var/ossec/framework/python/bin/python3
    cj=$( [ -x "$py" ] && cd / && "$py" -B -I -c 'import os, wazuh.core.cluster.utils as u; print(os.path.join(os.path.dirname(u.__file__), "cluster.json"))' 2>/dev/null || true)
    [ -n "$cj" ] && [ -s "$cj" ] || cj=$R/var/ossec/framework/wazuh/core/cluster/cluster.json
    [ ! -s "$cj" ] || f+=("${cj#$R/}")
    tar -C "$R/" -hcf - ${f[@]+"${f[@]}"};;
  idx-creds)
    d=$R/etc/wazuh-indexer; f=()
    for x in certs/root-ca.pem certs/admin.pem certs/admin-key.pem export/credentials.env; do [ ! -f "$d/$x" ] || f+=("$x"); done
    [ ${#f[@]} -gt 0 ] || { echo "no indexer certificates on this node ($d/certs)" >&2; exit 2; }
    tar -C "$d" -hcf - ${f[@]+"${f[@]}"};;
  stop4)
    [ -f "$R/var/ossec/etc/ossec.conf" ] || { echo "no Wazuh 4.x manager on this node" >&2; exit 2; }
    systemctl stop wazuh-manager || exit 1
    systemctl stop filebeat 2>/dev/null || true
    systemctl disable --quiet wazuh-manager filebeat 2>/dev/null || systemctl disable --quiet wazuh-manager 2>/dev/null || true
    echo "Wazuh 4.x stopped and disabled on $(host_short) (wazuh-manager, filebeat)";;
  push)
    umask 077; mkdir -p "$NH"; chmod 700 "$NH"; rm -rf "$NH/src.part"; mkdir -p "$NH/src.part"
    tar -xzf - -C "$NH/src.part" && rm -rf "$NH/src" && mv "$NH/src.part" "$NH/src" || exit 1
    if ! py38 && [ -x "$R/var/wazuh-manager/framework/python/bin/python3" ]; then
      mkdir -p "$NH/bin"; ln -sf "$R/var/wazuh-manager/framework/python/bin/python3" "$NH/bin/python3"; fi
    echo "the tool is in $NH/src on $(host_short)";;
  run)
    [ -f "$NH/src/migrate.sh" ] || { echo "the tool is not on this node ($NH/src)" >&2; exit 2; }
    PATH="$NH/bin:$PATH" exec bash "$NH/src/migrate.sh" __node "$@";;
  clean)
    if [ -d "$NH" ]; then
      if [ -f "$NH/src/export_file.py" ] && command -v python3 >/dev/null 2>&1; then python3 "$NH/src/export_file.py" wipe "$NH" || true; fi
      rm -rf "$NH"; fi
    rmdir "$(dirname "$NH")" 2>/dev/null || true    # E15-cluster-deb: no empty /root/wazuh-migrate left on the worker
    echo "the tool's work folder is removed from $(host_short)";;
  *) echo "remote.sh: unknown operation ${op:-(none)}" >&2; exit 2;;
esac
