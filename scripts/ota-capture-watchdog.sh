#!/bin/bash
# Run on Unraid, not in Docker. Requires the existing restricted OpenWrt
# SSH key (forced capture command) and verified known_hosts file.
set -u
umask 077
CONTAINER=${LAB_OTA_CONTAINER:-openlinkplay-lab-monitor}
ROUTER=${LAB_OTA_ROUTER:-192.168.1.1}
KEY=${LAB_OTA_KEY:-/mnt/blackpool/openlinkplay-ssh/id_ed25519}
KNOWN=${LAB_OTA_KNOWN_HOSTS:-/mnt/blackpool/openlinkplay-ssh/known_hosts}
LOCK=${LAB_OTA_LOCK:-/var/lock/openlinkplay-ota-monitor.lock}
MAX_SESSION=${LAB_OTA_MAX_SESSION:-21600}
for bin in docker ssh flock timeout mktemp mkfifo; do
    command -v "$bin" >/dev/null || { echo "Missing command: $bin" >&2; exit 1; }
done
[[ -r "$KEY" && -r "$KNOWN" ]] || { echo "Missing SSH key or verified known_hosts" >&2; exit 1; }
[[ "$MAX_SESSION" =~ ^[0-9]+$ && "$MAX_SESSION" -ge 120 ]] || { echo "Invalid max session" >&2; exit 1; }
exec 9>"$LOCK"
flock -n 9 || { echo "Another capture watchdog holds $LOCK; stop it first." >&2; exit 1; }
ssh_pid=; observer_pid=; work=
log() { printf '%s %s\n' "$(date -Is)" "$*"; }
container_state() {
    timeout 10 docker inspect -f '{{.Id}} {{.State.StartedAt}} {{.State.Running}}' "$CONTAINER" 2>/dev/null
}
stop_children() {
    local pid
    for pid in "$ssh_pid" "$observer_pid"; do
        [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || :
    done
    if [[ -n "$ssh_pid" || -n "$observer_pid" ]]; then sleep 2; fi
    for pid in "$ssh_pid" "$observer_pid"; do
        if [[ -n "$pid" ]]; then
            kill -KILL "$pid" 2>/dev/null || :
            wait "$pid" 2>/dev/null || :
        fi
    done
    ssh_pid=; observer_pid=
    if [[ -n "$work" ]]; then rm -rf -- "$work"; work=; fi
}
trap 'exit 0' INT TERM
trap stop_children EXIT
while true; do
    state=$(container_state) || state=
    if [[ "$state" != *" true" ]]; then sleep 15; continue; fi
    work=$(mktemp -d /tmp/openlinkplay-capture.XXXXXXXX) || exit 1
    mkfifo "$work/stream" || exit 1
    session=${work##*/}
    # Separate children: an SSH writer must not keep running when Docker
    # restarts or the consumer exits, even if the router is silent.
    ssh -T -i "$KEY" -o IdentitiesOnly=yes -o BatchMode=yes \
        -o UserKnownHostsFile="$KNOWN" -o StrictHostKeyChecking=yes \
        -o ConnectTimeout=10 -o ServerAliveInterval=20 -o ServerAliveCountMax=3 \
        "root@$ROUTER" capture >"$work/stream" 9>&- &
    ssh_pid=$!
    docker exec -i "$CONTAINER" python /app/ota_monitor.py observe --live --session "$session" <"$work/stream" 9>&- &
    observer_pid=$!
    log "Capture started ($session SSH=$ssh_pid observer=$observer_pid)"
    started=$SECONDS
    while true; do
        sleep 10
        if ! kill -0 "$ssh_pid" 2>/dev/null || ! kill -0 "$observer_pid" 2>/dev/null; then
            log "Capture child exited; reconnecting"; break
        fi
        current=$(container_state) || current=
        if [[ "$current" != "$state" ]]; then
            log "Monitor container stopped/restarted; reconnecting"; break
        fi
        age=$((SECONDS-started))
        if (( age >= MAX_SESSION )); then
            log "Scheduled capture renewal; reconnecting"; break
        fi
        if (( age >= 60 )) && ! timeout 10 docker exec "$CONTAINER" python /app/ota_monitor.py capture-check --session "$session" >/dev/null 2>&1; then
            log "Observer heartbeat absent/stale; reconnecting"; break
        fi
    done
    stop_children
    sleep 10
done
