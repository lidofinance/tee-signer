#!/usr/bin/env bash
# The parent as a systemd service (signer-runner.service next to this file).
# It runs parent-run.sh, then watches the enclave and the parent tools that
# parent-run.sh started, and exits when any of them ends, so that systemd
# starts the whole set again.
#
#   parent-service.sh run       ExecStart: parent-run.sh, then the watch
#   parent-service.sh cleanup   ExecStopPost: terminates the enclave this
#                               service started, if one is left
#   parent-service.sh check     lists each installed file that root does not
#                               own, that its group or others can write, or
#                               that the service user cannot read or run,
#                               and exits 1 if there is one (README.md,
#                               "Restarts"). run logs the same list as a
#                               warning and goes on
#
# Exit status of run, which Restart=on-failure and RestartPreventExitStatus=3
# of the unit act on:
#   0  stopped by SIGTERM (systemctl stop): the enclave is terminated and the
#      parent tools are stopped. No restart.
#   1  the enclave ended, a parent tool ended, or parent-run.sh failed. The
#      enclave and the tools are stopped first. systemd starts it again.
#   3  an enclave or parent tools were already running when it started, so
#      this service did not start them. It touches neither. No restart.
#
# The runner in an enclave ends only on an error (it reports the line to
# the host agent, which writes it to $STATE_DIR/last-exit.txt), so every
# enclave exit counts as a failure, as a non-zero exit does for the
# OnFailure policy of the Azure and GCP deploys. Stop it with systemctl
# stop: an enclave terminated by hand with nitro-cli is started again.
#
# Settings (environment, from the unit's EnvironmentFile): those of
# parent-run.sh (SETUP, STATE_DIR, EIF, CPU_COUNT, MEMORY_MIB, ENTRY_PORT,
# ENCLAVE_CID), and
#   WATCH_INTERVAL  seconds between checks, default 10
#   BACKOFF_BASE    seconds before a start after one failure, default 10;
#                   doubled for each further failure
#   BACKOFF_MAX     the longest wait before a start, default 300
#   BACKOFF_RESET   an enclave that ran this many seconds before it ended
#                   counts as a first failure again, default 600
#   START_WAIT      whole seconds to wait for each parent tool after
#                   parent-run.sh returns, default 10
# The failure count is in RUNTIME_DIRECTORY (systemd keeps it across
# restarts, not across a stop or a reboot).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE_DIR_GIVEN="${STATE_DIR:-}"
STATE_DIR="${STATE_DIR:-/var/lib/signer-runner}"
WATCH_INTERVAL="${WATCH_INTERVAL:-10}"
BACKOFF_BASE="${BACKOFF_BASE:-10}"
BACKOFF_MAX="${BACKOFF_MAX:-300}"
BACKOFF_RESET="${BACKOFF_RESET:-600}"
START_WAIT="${START_WAIT:-10}"
RUN_DIR="${RUNTIME_DIRECTORY:-/run/signer-runner}"
TOOLS=(hostagent forwarder udprelay vsock-proxy)
# parent-run.sh writes the PIDs of the optional routes' proxies here.
OPTIONAL_PIDS="$RUN_DIR/optional-pids"
export STATE_DIR OPTIONAL_PIDS

say() { echo "parent-service: $*"; }

# The JSON of describe-enclaves: one object per enclave.
enclave_count() { grep -o '"EnclaveID"' <<<"$1" | wc -l; }
running_count() { grep -o '"State": *"RUNNING"' <<<"$1" | wc -l; }

# Terminates the enclave if this service started it: "owned" is written
# only after the start found no enclave, and one enclave fits a parent.
# cleanup removes "owned", after systemd has killed what was left.
terminate_owned() {
  [ -f "$RUN_DIR/owned" ] || return 0
  local out
  out="$(nitro-cli describe-enclaves 2>/dev/null || true)"
  if [ "$(enclave_count "$out")" -gt 0 ]; then
    say "terminating the enclave"
    nitro-cli terminate-enclave --all >/dev/null || say "nitro-cli terminate-enclave failed"
  fi
}

# The installed files: this folder, the scripts, the parent tools, the EIF
# and the setup. root owns them and the service user reads and starts them,
# so a program without sudo cannot change them with a plain write.
# install_files prints them one per line as "KIND PATH": d for the folder,
# x for a program or script, r for a file that is only read. SETUP and EIF
# come from the environment, as the unit gives them, or else from the
# unit's settings file (PARENT_ENV, default /etc/signer-runner/parent.env).
PARENT_ENV="${PARENT_ENV:-/etc/signer-runner/parent.env}"
setting() {
  local v="${!1:-}"
  if [ -z "$v" ] && [ -r "$PARENT_ENV" ]; then
    v="$(sed -n "s/^$1=//p" "$PARENT_ENV" | tail -n 1)"
    # One pair of quotes around the value, which systemd takes off.
    case "$v" in \"*\") v="${v#\"}"; v="${v%\"}" ;; \'*\') v="${v#\'}"; v="${v%\'}" ;; esac
  fi
  echo "$v"
}
# store_here: the store (STATE_DIR) is the install folder itself. The host
# agent writes there as the service user, so that user must own the folder
# and can then rename or replace the files in it.
store_here() {
  local st
  st="$(STATE_DIR="$STATE_DIR_GIVEN" setting STATE_DIR)"
  [ "$(readlink -f -- "${st:-/var/lib/signer-runner}")" = "$(readlink -f -- "$HERE")" ]
}
install_files() {
  local f eif setup
  eif="$(setting EIF)"
  setup="$(setting SETUP)"
  echo "d $HERE"
  for f in parent-run.sh parent-service.sh hostagent forwarder udprelay; do echo "x $HERE/$f"; done
  echo "r $HERE/allocator.yaml"
  echo "r ${eif:-$HERE/runner-$(uname -m).eif}"
  [ -z "$setup" ] || echo "r $setup"
}
# install_issues prints one line for each of those files that exists and
# that root does not own, that its group or others can write, or that the
# service user, as one of the others, cannot read (r), read and run (x) or
# enter (d).
install_issues() {
  local kind f t name
  # Whole names as keys: the folders judged and the path names walked.
  declare -A WALKED=() SEEN=()
  while read -r kind f; do
    [ -e "$f" ] || continue
    # A link is judged by its target.
    t="$(readlink -f -- "$f")"
    name="$f"
    [ "$t" = "$f" ] || name="$f -> $t"
    if [ "$kind" = d ] && store_here; then
      echo "$f: STATE_DIR is $f, so the service user owns this folder and can replace the files in it; move the store to a folder of its own (README.md, \"Restarts\")"
      WALKED["$t"]=1
      walk_path "$(dirname "$f")" 0
      continue
    fi
    file_issue "$kind" "$t" "$name"
    # The folder itself is judged above, once.
    [ "$kind" != d ] || WALKED["$t"]=1
    walk_path "$f" 0
  done <<<"$(install_files)"
}
# The folders above INSTALL_CHECK_TOP are not looked at. The default is /:
# every folder counts. The self-test sets it to its temp folder. With any
# other value than / the check says that it was limited: check then exits
# 4 instead of 0, and run logs the line.
INSTALL_CHECK_TOP="${INSTALL_CHECK_TOP:-/}"
limited() { [ "$INSTALL_CHECK_TOP" != / ]; }
LIMIT_NOTE="folders above $INSTALL_CHECK_TOP were not checked (INSTALL_CHECK_TOP is a setting of the self-test: unset it)"
# walk_path PATH DEPTH: every folder on the way to PATH, as it is named and,
# for each link on the way, as the link resolves. Whoever can write one of
# these folders can put another file or link under the name, so each must
# be root's, with no write bit for the group or others, and open to the
# service user. A sticky folder that others can write (as /tmp) passes for
# an entry that root owns: only root can remove or rename that entry.
walk_path() {
  local path="$1" depth="$2" dir entry target
  [ "$depth" -lt 40 ] || { echo "$path: too many links"; return 0; }
  case "$path" in /*) ;; *) path="$PWD/$path" ;; esac
  entry="$path"
  while [ "$entry" != / ] && [ "$entry" != "${INSTALL_CHECK_TOP%/}" ]; do
    # A name walked before brings nothing new, and neither do the names
    # above it: a path through one link many times stays cheap.
    [ -z "${SEEN["$entry"]:-}" ] || return 0
    SEEN["$entry"]=1
    dir="$(dirname "$entry")"
    if [ -L "$entry" ]; then
      target="$(readlink -- "$entry")"
      case "$target" in /*) ;; *) target="$dir/$target" ;; esac
      walk_path "$target" $((depth + 1))
    fi
    folder_issue "$dir" "$entry"
    entry="$dir"
  done
}
# folder_issue DIR ENTRY: the line for folder DIR, which holds ENTRY, once.
folder_issue() {
  local d="$1" entry="$2" real
  real="$(readlink -f -- "$d")"
  if [ -n "$(find "$real" -maxdepth 0 -perm -1000 -perm /022)" ] && [ "$(stat -c %u "$real")" = 0 ]; then
    # Sticky: the entry's owner decides, so this is per entry.
    [ -z "${WALKED["sticky:$entry"]:-}" ] || return 0
    WALKED["sticky:$entry"]=1
    [ "$(stat -c %u "$entry")" = 0 ] || echo "$entry: owner $(stat -c %U "$entry"), not root, in the sticky folder $d"
    return 0
  fi
  [ -z "${WALKED["$real"]:-}" ] || return 0
  WALKED["$real"]=1
  file_issue d "$real" "$real"
}
# file_issue KIND PATH NAME: the line for PATH, if it has an issue.
file_issue() {
  local kind="$1" f="$2" name="$3" mode
  mode="$(stat -c %a "$f")"
  if [ "$(stat -c %u "$f")" != 0 ]; then
    echo "$name: owner $(stat -c %U "$f"), not root"
  elif [ -n "$(find "$f" -maxdepth 0 -perm /022)" ]; then
    echo "$name: writable by its group or by others"
  elif [ "$kind" = d ] && [ -z "$(find "$f" -maxdepth 0 -perm -005)" ]; then
    echo "$name: mode $mode, the service user cannot enter it"
  elif [ -z "$(find "$f" -maxdepth 0 -perm -004)" ]; then
    echo "$name: mode $mode, the service user cannot read it"
  elif [ "$kind" = x ] && [ -z "$(find "$f" -maxdepth 0 -perm -001)" ]; then
    echo "$name: mode $mode, the service user cannot run it"
  fi
}

cmd_check() {
  local issues rc=0 kind f seen=()
  issues="$(install_issues)"
  while read -r kind f; do
    if [ -e "$f" ]; then seen+=("$(readlink -f -- "$f")"); else echo "$f: no such file"; rc=1; fi
  done <<<"$(install_files)"
  if [ -z "$(setting SETUP)" ]; then
    echo "no SETUP in the environment or in $PARENT_ENV: the setup file was not checked"
    rc=1
  fi
  if [ -n "$issues" ]; then
    echo "$issues"
    rc=1
  fi
  say "checked: ${seen[*]}"
  if [ "$rc" != 0 ]; then
    ! limited || say "$LIMIT_NOTE"
    say "install these files as root, mode 755 for the folder, the programs and the scripts, 644 for the others (README.md, \"Restarts\")"
    exit 1
  fi
  say "the checked files are owned by root, only root can write them, and the service user can read and run them"
  if limited; then
    say "$LIMIT_NOTE"
    exit 4
  fi
}

PIDS=()
WATCH=()
stop_tools() {
  local p n
  for p in "${PIDS[@]}"; do kill "${p%% *}" 2>/dev/null || true; done
  for ((n = 0; n < 50; n++)); do
    local alive=0
    for p in "${PIDS[@]}"; do ! kill -0 "${p%% *}" 2>/dev/null || alive=1; done
    [ "$alive" = 1 ] || return 0
    sleep 0.1
  done
  for p in "${PIDS[@]}"; do kill -9 "${p%% *}" 2>/dev/null || true; done
}

stopping=0
PR=""
on_term() { stopping=1; }
stop_now() {
  [ -z "$PR" ] || kill "$PR" 2>/dev/null || true
  # Tools that parent-run.sh had started before the stop came.
  [ "${#PIDS[@]}" -gt 0 ] || collect_pids || true
  terminate_owned
  stop_tools
  say "stopped"
  exit 0
}
# Waits SECONDS, or less on SIGTERM.
pause() { sleep "$1" & wait $! || true; }

# PIDS: "PID NAME" of each parent tool of this user, which a stop ends.
# WATCH: those the watch loop needs running, all but the proxies of optional
# routes that parent-run.sh listed in OPTIONAL_PIDS: one of those may end
# (its host did not resolve) without a restart. Fails if a tool is missing.
collect_pids() {
  local t p found=0
  PIDS=()
  WATCH=()
  for t in "${TOOLS[@]}"; do
    found=0
    for p in $(pgrep -x -u "$(id -u)" "$t" || true); do
      PIDS+=("$p $t")
      if [ -f "$OPTIONAL_PIDS" ] && grep -q -x -F -- "$p" "$OPTIONAL_PIDS"; then continue; fi
      WATCH+=("$p $t")
      found=1
    done
    [ "$found" = 1 ] || { say "$t is not running after parent-run.sh"; return 1; }
  done
}

# parent-run.sh starts the tools in the background, so one may not run yet
# when it returns. Waits up to START_WAIT seconds for each, checking every
# 0.2 s; collect_pids then reports one that is still missing.
wait_tools() {
  local t n
  for t in "${TOOLS[@]}"; do
    for ((n = START_WAIT * 5; n > 0; n--)); do
      ! pgrep -x -u "$(id -u)" "$t" >/dev/null || break
      [ "$stopping" = 0 ] || stop_now
      sleep 0.2
    done
  done
}

failed() {
  local reason="$1" now n=0
  [ "$stopping" = 0 ] || stop_now
  now="$(date +%s)"
  [ ! -f "$RUN_DIR/failures" ] || n="$(cat "$RUN_DIR/failures")"
  if [ -f "$RUN_DIR/started" ] && [ $((now - $(cat "$RUN_DIR/started"))) -ge "$BACKOFF_RESET" ]; then n=0; fi
  echo $((n + 1)) >"$RUN_DIR/failures"
  say "$reason (failure $((n + 1)))"
  if [ -f "$STATE_DIR/last-exit.txt" ] && [ "$STATE_DIR/last-exit.txt" -nt "$RUN_DIR/started" ]; then
    say "last-exit.txt: $(head -c 2100 "$STATE_DIR/last-exit.txt")"
  fi
  terminate_owned
  stop_tools
  exit 1
}

cmd_run() {
  mkdir -p "$RUN_DIR"
  trap on_term TERM INT
  local n=0 delay out misses=0 t issue
  # A warning only: a parent installed before this check starts as before.
  while IFS= read -r issue; do
    [ -z "$issue" ] || say "warning: $issue (README.md, \"Restarts\": install as root)"
  done <<<"$(install_issues)"
  ! limited || say "warning: $LIMIT_NOTE"
  [ ! -f "$RUN_DIR/failures" ] || n="$(cat "$RUN_DIR/failures")"
  if [ "$n" -gt 0 ]; then
    delay="$BACKOFF_BASE"
    for ((t = 1; t < n && delay < BACKOFF_MAX; t++)); do delay=$((delay * 2)); done
    [ "$delay" -le "$BACKOFF_MAX" ] || delay="$BACKOFF_MAX"
    say "start after failure $n: waiting ${delay}s"
    pause "$delay"
    [ "$stopping" = 0 ] || { say "stopped"; exit 0; }
  fi

  # One enclave and one set of parent tools: refuse to start next to any.
  out="$(nitro-cli describe-enclaves)" || { say "nitro-cli describe-enclaves failed"; exit 1; }
  if [ "$(enclave_count "$out")" -gt 0 ]; then
    say "an enclave is already running that this service did not start; terminate it (nitro-cli terminate-enclave) and start the service again"
    exit 3
  fi
  for t in "${TOOLS[@]}"; do
    if pgrep -x "$t" >/dev/null; then
      say "$t is already running; stop it, or reboot, and start the service again"
      exit 3
    fi
  done
  : >"$RUN_DIR/owned"
  rm -f "$OPTIONAL_PIDS"
  date +%s >"$RUN_DIR/started"

  bash "$HERE/parent-run.sh" &
  PR=$!
  wait "$PR" || {
    local rc=$?
    PR=""
    [ "$stopping" = 0 ] || stop_now
    collect_pids || true
    failed "parent-run.sh failed (exit $rc)"
  }
  PR=""
  [ "$stopping" = 0 ] || stop_now
  wait_tools
  collect_pids || failed "a parent tool did not start"
  say "running: ${WATCH[*]}"

  while :; do
    pause "$WATCH_INTERVAL"
    [ "$stopping" = 0 ] || stop_now
    local reason=""
    if ! out="$(nitro-cli describe-enclaves 2>&1)"; then
      misses=$((misses + 1))
      [ "$misses" -ge 3 ] && reason="nitro-cli describe-enclaves failed 3 times: $out"
    else
      misses=0
      [ "$(running_count "$out")" -gt 0 ] || reason="the enclave ended"
    fi
    if [ -z "$reason" ]; then
      for t in "${WATCH[@]}"; do
        kill -0 "${t%% *}" 2>/dev/null || { reason="${t#* } (pid ${t%% *}) ended"; break; }
      done
    fi
    [ -z "$reason" ] || failed "$reason"
  done
}

case "${1:-}" in
  run) cmd_run ;;
  cleanup) mkdir -p "$RUN_DIR" && terminate_owned && rm -f "$RUN_DIR/owned" ;;
  check) cmd_check ;;
  *) echo "usage: parent-service.sh run|cleanup|check" >&2; exit 2 ;;
esac
