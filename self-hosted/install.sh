#!/bin/sh
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 022

INSTALL_DIR=/opt/zeropath
STATE_ROOT=/var/lib/zeropath
SUDOERS_FILE=/etc/sudoers.d/zeropath
SUDOERS_STAGING=/etc/sudoers.d/zeropath.new
RECORDER_PATH=$INSTALL_DIR/recorder
SENSOR_PATH=$INSTALL_DIR/zeropath-sensor
COLLECTOR_PATH=$INSTALL_DIR/collector.pyz
REQUIRED_PROGRAMS='tcpdump git sudo visudo'
SENSOR_PROBE_TENTHS=20
LISTENER_PROGRAM=Runner.Listener
USAGE='Usage: install.sh [--user NAME] | install.sh --remove'
ACCOUNT_PROMPT='Pass the account that runs your jobs: install.sh --user NAME'

PROBE_DIR=
SENSOR_FAILURE=

fail() {
    echo "$1" >&2
    exit 1
}

cleanup() {
    rm -f "$SUDOERS_STAGING"
    if [ -n "$PROBE_DIR" ]; then
        rm -rf "$PROBE_DIR"
    fi
}

require_root() {
    [ "$(id -u)" = 0 ] || fail 'Run this as root: sudo self-hosted/install.sh'
}

sensor_directory_of_machine() {
    [ "$(uname -s)" = Linux ] || fail 'The recorder runs on Linux only.'
    case $(uname -m) in
        x86_64) echo linux-x64 ;;
        aarch64) echo linux-arm64 ;;
        *) fail 'The recorder runs on x86_64 and aarch64 only.' ;;
    esac
}

missing_programs() {
    missing=
    for program in $REQUIRED_PROGRAMS; do
        command -v "$program" > /dev/null 2>&1 || missing="$missing, $program"
    done
    if ! command -v python3 > /dev/null 2>&1 || ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2> /dev/null; then
        missing="$missing, python3 3.9 or newer"
    fi
    echo "${missing#, }"
}

require_programs() {
    missing=$(missing_programs)
    [ -z "$missing" ] || fail "These are missing on this machine: $missing. Install them and run this again."
}

listener_owners() {
    for proc in /proc/[0-9]*; do
        exe=$(readlink "$proc/exe" 2> /dev/null) || continue
        exe=${exe% (deleted)}
        if [ "${exe##*/}" = "$LISTENER_PROGRAM" ]; then
            stat -c %U "$proc"
        fi
    done
}

account_of_listeners() {
    owners=$(listener_owners | sort -u)
    [ -n "$owners" ] && [ "$(echo "$owners" | wc -l)" -eq 1 ] || fail "$ACCOUNT_PROMPT"
    echo "$owners"
}

require_existing_account() {
    case $1 in
        '' | [!A-Za-z_]* | *[!A-Za-z0-9_.-]*) fail "This is not an account name: $1" ;;
    esac
    id -u "$1" > /dev/null 2>&1 || fail "There is no account named $1."
}

require_complete_release() {
    [ -f "$1" ] || fail "This copy of the release is incomplete. Missing: $1"
}

require_real_directory() {
    [ ! -L "$1" ] || fail "$1 is a symbolic link."
}

install_program() {
    staging=$INSTALL_DIR/.$(basename "$2").$$
    install -m 0755 -o root -g root "$1" "$staging"
    mv -f "$staging" "$2"
}

accounts_in_sudoers() {
    if [ -f "$SUDOERS_FILE" ]; then
        sed -n "s|^\\([A-Za-z_][A-Za-z0-9_.-]*\\) ALL=(root) NOPASSWD: $RECORDER_PATH\$|\\1|p" "$SUDOERS_FILE"
    fi
}

write_sudoers_for() {
    { accounts_in_sudoers; echo "$1"; } | sort -u | while read -r name; do
        echo "$name ALL=(root) NOPASSWD: $RECORDER_PATH"
    done > "$SUDOERS_STAGING"
    chmod 0440 "$SUDOERS_STAGING"
    chown root:root "$SUDOERS_STAGING"
    visudo -cf "$SUDOERS_STAGING" > /dev/null || fail 'sudo did not accept the rule for the recorder.'
    mv -f "$SUDOERS_STAGING" "$SUDOERS_FILE"
    sudo -n -l -U "$1" "$RECORDER_PATH" > /dev/null 2>&1 || fail "sudo does not apply the rule for $1."
}

probe_sensor() {
    PROBE_DIR=$(mktemp -d)
    "$SENSOR_PATH" "$PROBE_DIR/report.json" "$PROBE_DIR" - > "$PROBE_DIR/ready" 2> "$PROBE_DIR/reason" &
    probe_pid=$!
    waited=0
    while ! grep -qx READY "$PROBE_DIR/ready"; do
        if ! kill -0 "$probe_pid" 2> /dev/null; then
            SENSOR_FAILURE=$(head -n 1 "$PROBE_DIR/reason")
            SENSOR_FAILURE=${SENSOR_FAILURE:-it ended without giving a reason}
            return 0
        fi
        if [ "$waited" -ge "$SENSOR_PROBE_TENTHS" ]; then
            SENSOR_FAILURE='it was not ready after 2 seconds'
            kill -KILL "$probe_pid" 2> /dev/null || true
            break
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
    if [ -z "$SENSOR_FAILURE" ]; then
        kill -TERM "$probe_pid" 2> /dev/null || true
    fi
    wait "$probe_pid" || true
}

install_recorder() {
    sensor_directory=$(sensor_directory_of_machine)
    here=$(cd "$(dirname "$0")" && pwd -P)
    sensor_source=$here/../sensor/$sensor_directory/zeropath-sensor
    require_complete_release "$here/recorder"
    require_complete_release "$here/collector.pyz"
    require_complete_release "$sensor_source"
    require_programs
    if [ "$#" -eq 1 ]; then
        account=$1
    else
        account=$(account_of_listeners)
    fi
    require_existing_account "$account"
    require_real_directory "$INSTALL_DIR"
    require_real_directory "$STATE_ROOT"
    install -d -m 0755 -o root -g root "$INSTALL_DIR"
    install -d -m 0711 -o root -g root "$STATE_ROOT"
    install_program "$here/collector.pyz" "$COLLECTOR_PATH"
    install_program "$sensor_source" "$SENSOR_PATH"
    install_program "$here/recorder" "$RECORDER_PATH"
    write_sudoers_for "$account"
    probe_sensor
    echo "ZeroPath recorder installed for $account."
    if [ -n "$SENSOR_FAILURE" ]; then
        echo "This kernel did not start the recorder: $SENSOR_FAILURE. In an image build this is expected when the build machine has another kernel."
    fi
}

remove_recorder() {
    rm -f "$SUDOERS_FILE"
    if [ -x "$RECORDER_PATH" ]; then
        env -u SUDO_UID "$RECORDER_PATH" purge
    fi
    rm -rf "$RECORDER_PATH" "$SENSOR_PATH" "$COLLECTOR_PATH" "$STATE_ROOT"
    if [ -d "$INSTALL_DIR" ]; then
        rmdir --ignore-fail-on-non-empty "$INSTALL_DIR"
    fi
    echo 'ZeroPath recorder removed.'
}

main() {
    trap cleanup EXIT
    require_root
    case "$#:${1:-}" in
        0:) install_recorder ;;
        2:--user) install_recorder "$2" ;;
        1:--remove) remove_recorder ;;
        *) fail "$USAGE" ;;
    esac
}

main "$@"
