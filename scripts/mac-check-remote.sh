#!/usr/bin/env bash
#
# Project:   hyperi-agent
# File:      scripts/mac-check-remote.sh
# Purpose:   The Mac half of scripts/mac_check.py: bounded runs in a test folder, and cleanup
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Runs as `bash -s -- <command> [args]` over ssh on the stock macOS bash 3.2, as a freshly
# leased Mac has no Python. Everything lives in ~/hyperi-agent-check.

set -euo pipefail

dir="${HOME}/hyperi-agent-check"
pids="${dir}/pids"

# Ends each process group a run started, SIGTERM first: the agent reads SIGHUP as a reload.
stop_groups() {
    [[ -f "${pids}" ]] || return 0
    local pid
    while IFS= read -r pid; do kill -TERM -- "-${pid}" 2>/dev/null || true; done < "${pids}"
    sleep 1
    while IFS= read -r pid; do kill -KILL -- "-${pid}" 2>/dev/null || true; done < "${pids}"
    rm -f "${pids}"
}

# run <seconds> <script>: the script in the folder, in its own process group, which is ended
# after the seconds with anything the script left running. SIGKILL follows SIGTERM by 10 s.
run_bounded() {
    local seconds="${1:?run needs a time limit in seconds}" script="${2:?run needs a script}"
    local group watchdog status=0
    [[ "${seconds}" =~ ^[1-9][0-9]*$ ]] || { echo "run needs a time limit of 1 second or more" >&2; return 2; }
    cd "${dir}"
    set -m
    bash -c "${script}" &
    group=$!
    echo "${group}" >> "${pids}"
    # Its own group and no hold on ssh's output, so a run that ends early takes the sleep with it.
    (sleep "${seconds}"; kill -TERM -- "-${group}"; sleep 10; kill -KILL -- "-${group}") </dev/null >/dev/null 2>&1 &
    watchdog=$!
    set +m
    wait "${group}" || status=$?
    kill -- "-${watchdog}" 2>/dev/null || true
    wait "${watchdog}" 2>/dev/null || true
    stop_groups
    return "${status}"
}

case "${1:?usage: mac-check-remote.sh run|stop|clean ...}" in
    run) shift; run_bounded "$@" ;;
    stop) stop_groups ;;
    clean) stop_groups; rm -rf "${dir}" ;;
    *) echo "mac-check-remote.sh: unknown command ${1}" >&2; exit 2 ;;
esac
