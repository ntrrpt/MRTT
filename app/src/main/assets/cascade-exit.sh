#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# One cascade exit: a MRTT tunnel from this server to another VPS with its own
# routing table. mrtt-server puts each client into the table of its exit; while
# the tunnel is down that table holds only a blackhole, so traffic never leaks
# out through this server.
set -euo pipefail
umask 077

action=${1:-}
id=${2:-}
[[ $id =~ ^[a-f0-9]{8}$ ]] || { echo "error: bad exit id" >&2; exit 2; }
dir=/etc/mrtt-exit/$id
iface=mrtx$id
unit=mrtt-exit-$id.service
unit_path=/etc/systemd/system/$unit
xray=/usr/local/lib/mrtt/xray-26.10.31
exec 9>/run/lock/mrtt-exit-deploy
flock -x 9

table_of() { cat "$dir/table" 2>/dev/null || true; }

ensure_tools() {
    local missing=() tool
    for tool in curl python3; do
        if ! command -v "$tool" >/dev/null; then missing+=("$tool"); fi
    done
    if (( ${#missing[@]} == 0 )); then return; fi
    if command -v apt-get >/dev/null; then
        apt-get update -qq >&2
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${missing[@]}" >&2
    elif command -v dnf >/dev/null; then
        dnf install -y "${missing[@]}" >&2
    elif command -v yum >/dev/null; then
        yum install -y "${missing[@]}" >&2
    elif command -v apk >/dev/null; then
        apk add "${missing[@]}" >&2
    else
        echo "Для исходящих нужны curl и python3" >&2
        return 1
    fi
}

state() {
    local table
    table=$(table_of)
    if [[ -n $table ]] && systemctl is-active --quiet "$unit" &&
        ip -4 route show table "$table" | grep -Fq "default dev $iface" &&
        { [[ -s "$dir/outbound.json" ]] || iptables -t nat -S "MRTTX$id" | grep -Fq -- "-j SNAT --to-source "; }; then
        echo active
    elif [[ -f /etc/systemd/system/$unit ]]; then
        echo blocked
    else
        echo disabled
    fi
}

remove_exit() {
    local table="$1"
    systemctl disable --now "$unit" 2>/dev/null || true
    if systemctl is-active --quiet "$unit"; then
        echo "error: не удалось остановить выход" >&2
        return 1
    fi
    rm -f -- "$unit_path"
    if [[ $table =~ ^2[0-9]{3}$ ]]; then
        ip -4 rule del pref 10596 iif lo oif "$iface" lookup "$table" protocol 242 2>/dev/null || true
        ip -4 rule del pref 10597 iif lo oif "$iface" unreachable protocol 242 2>/dev/null || true
        ip -4 route del default dev "$iface" metric 10 table "$table" 2>/dev/null || true
        ip -4 route del blackhole default metric 32767 table "$table" 2>/dev/null || true
    fi
    iptables -t nat -D POSTROUTING -o "$iface" -m comment --comment "MRTT_EXIT_$id" -j "MRTTX$id" 2>/dev/null || true
    iptables -t nat -F "MRTTX$id" 2>/dev/null || true
    iptables -t nat -X "MRTTX$id" 2>/dev/null || true
    iptables -D FORWARD -o "$iface" -m comment --comment "MRTT_EXIT_$id" -j ACCEPT 2>/dev/null || true
    iptables -D FORWARD -i "$iface" -m comment --comment "MRTT_EXIT_$id" -j ACCEPT 2>/dev/null || true
    iptables -t mangle -D FORWARD -o "$iface" -p tcp --tcp-flags SYN,RST SYN -m comment --comment "MRTT_EXIT_$id" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
    revoke_warp "$dir/warp-registration.json"
    rm -rf -- "$dir"
    systemctl daemon-reload
}

revoke_warp() {
    if [[ -s $1 ]]; then
        /usr/local/bin/mrtt-server --warp-masque delete < "$1" || true
    fi
}

ping_exit() {
    local table="$1" target="$2" slot=$(( $1 - 2000 ))
    [[ $target == http://* || $target == https://* ]]
    ip -4 addr replace "169.254.$((slot / 250 + 1)).$((slot % 250 + 1))/32" dev "$iface" noprefixroute
    if ! ip -4 -N rule show pref 10597 | grep -Fq "oif $iface "; then
        ip -4 rule add pref 10597 iif lo oif "$iface" unreachable protocol 242
    fi
    if ! ip -4 -N rule show pref 10596 | grep -Fq "oif $iface "; then
        ip -4 rule add pref 10596 iif lo oif "$iface" lookup "$table" protocol 242
    fi
    curl -q --globoff --ipv4 --noproxy '*' --interface "if!$iface" --max-time 10 --fail --silent \
        --output /dev/null --write-out '%{time_total}' -- "$target"
}

case "$action" in
tools)
    ensure_tools
    exit
    ;;
status)
    state
    exit
    ;;
ping)
    ensure_tools
    table=$(table_of)
    [[ $table =~ ^2[0-9]{3}$ && $(state) == active ]]
    ping_exit "$table" "${3:-}"
    exit
    ;;
credential)
    if [[ -s "$dir/password" ]]; then sha256sum -- "$dir/password" | cut -d ' ' -f1; fi
    exit
    ;;
quiesce)
    if [[ -f "$unit_path" ]]; then systemctl disable --now "$unit"; fi
    if systemctl is-active --quiet "$unit"; then exit 1; fi
    exit 0
    ;;
remove)
    remove_exit "$(table_of)"
    echo disabled
    exit
    ;;
install|install-xray) ;;
*) echo "error: unknown action" >&2; exit 2 ;;
esac

staging=${3:-}
peer=${4:-}
device=${5:-}
[[ $staging =~ ^/etc/\.mrtt-exit\.[A-Za-z0-9]{8}$ && -d $staging && ! -L $staging ]]
if [[ $action == install ]]; then
    [[ $device =~ ^mrtt-exit-[a-f0-9]{32}$ && $peer =~ ^[A-Za-z0-9.-]+:([0-9]{1,5})$ ]]
    (( 10#${BASH_REMATCH[1]} >= 1 && 10#${BASH_REMATCH[1]} <= 65535 ))
    test -x "$staging/client" && test -s "$staging/password"
else
    ensure_tools
    test -s "$staging/outbound.json"
    if [[ ! -x "$xray" ]]; then
        case "$(uname -m)" in
            x86_64) arch=64; digest=e4bd9119f50ae7c41658b1abd0679ae06f98bd864a2907ff33f2f2cf7081b214 ;;
            aarch64|arm64) arch=arm64-v8a; digest=1811c8f1da0c3b6dc707ebaf1c8390e987ba39859a8f0a7aadd8526157f2ec8d ;;
            armv7l|armv8l) arch=arm32-v7a; digest=2387f55239ee7799fd67d5382e79f589c1da07a97d993e86b058f2290b8e456b ;;
            *) echo "Архитектура VPS не поддерживается" >&2; exit 1 ;;
        esac
        curl -q --proto '=https' --proto-redir '=https' --fail --silent --show-error --location --max-time 90 \
            --output "$staging/xray.zip" "https://github.com/XTLS/Xray-core/releases/download/v26.10.31/Xray-linux-$arch.zip"
        printf '%s  %s\n' "$digest" "$staging/xray.zip" | sha256sum --check --status
        python3 -m zipfile -e "$staging/xray.zip" "$staging/xray-dist"
        install -d -m 0755 /usr/local/lib/mrtt
        install -m 0755 "$staging/xray-dist/xray" "$xray"
    fi
    python3 - "$iface" "$staging/outbound.json" "$staging/client.json" <<'PY'
import json
import sys

with open(sys.argv[2]) as source:
    outbound = json.load(source)
if outbound.get("protocol") not in {"masque", "vless", "hysteria"}:
    raise SystemExit("unsupported outbound")
config = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"protocol": "tun", "settings": {"name": sys.argv[1], "mtu": 1280}}],
    "outbounds": [outbound],
}
with open(sys.argv[3], "w") as target:
    json.dump(config, target)
PY
    "$xray" run -test -config "$staging/client.json" >/dev/null
fi
systemctl is-active --quiet mrtt || { echo "error: MRTT на этом сервере не запущен" >&2; exit 3; }
test -c /dev/net/tun
backup=""
previous_active=0
previous_enabled=0
committed=0
if [[ -f $unit_path ]]; then
    backup=$(mktemp -d /etc/.mrtt-exit-rollback.XXXXXXXX)
    if systemctl is-active --quiet "$unit"; then previous_active=1; fi
    if systemctl is-enabled --quiet "$unit"; then previous_enabled=1; fi
    cp -a -- "$dir" "$backup/state"
    cp -a -- "$unit_path" "$backup/unit"
    trap '
        status=$?
        trap "" TERM INT HUP # откат не прерывается повторной отменой
        if (( !committed )); then
            revoke_warp "$staging/warp-registration.json"
            systemctl stop "$unit" || true
            if cp -a --remove-destination -- "$backup/state/." "$dir/" &&
               cp -a --remove-destination -- "$backup/unit" "$unit_path" &&
               systemctl daemon-reload &&
               { (( previous_enabled )) || systemctl disable "$unit"; } &&
               { (( !previous_active )) || systemctl start "$unit"; }; then
                echo "Предыдущая конфигурация выхода восстановлена" >&2
            else
                echo "Не удалось восстановить выход. Резервная копия: $backup" >&2
                exit 1
            fi
        fi
        rm -rf -- "$backup"
        exit "$status"
    ' EXIT
fi

# A free table per exit, kept across reinstalls of the same exit.
table=$(table_of)
if [[ -z $table ]]; then
    used=$(cat /etc/mrtt-exit/*/table 2>/dev/null || true)
    table=2001
    while grep -qx "$table" <<< "$used" || [[ -n $(ip -4 route show table "$table" 2>/dev/null || true) ]]; do
        table=$((table + 1))
        if (( table > 2999 )); then echo "error: no free cascade routing table" >&2; exit 1; fi
    done
fi
if [[ -z $backup ]]; then
    trap '
        status=$?
        trap "" TERM INT HUP # откат не прерывается повторной отменой
        if (( !committed )); then
            revoke_warp "$staging/warp-registration.json"
            remove_exit "$table"
        fi
        exit "$status"
    ' EXIT
fi
if (( previous_active )); then systemctl stop "$unit"; fi
install -d -m 0700 "$dir"
if [[ $action == install ]]; then
    mv -fT -- "$staging/client" "$dir/client"
    mv -fT -- "$staging/password" "$dir/password"
    start="$dir/client -peer $peer -device-id $device -cascade-tun $iface -cascade-hook $dir/up -cascade-password-file $dir/password"
    post=""
else
    mv -fT -- "$staging/client.json" "$dir/outbound.json"
    start="$xray run -config $dir/outbound.json"
    post="ExecStartPost=$dir/xray-up"
fi
printf '%s\n' "$table" > "$dir/table"
printf '%s\n' "$peer" > "$dir/peer"

cat > "$dir/pre" <<PRE
#!/bin/sh
set -e
sysctl -qw net.ipv4.ip_forward=1
ip -4 route replace blackhole default metric 32767 table $table
iptables -t nat -N MRTTX$id 2>/dev/null || true
iptables -t nat -C POSTROUTING -o $iface -m comment --comment MRTT_EXIT_$id -j MRTTX$id 2>/dev/null ||
    iptables -t nat -I POSTROUTING 1 -o $iface -m comment --comment MRTT_EXIT_$id -j MRTTX$id
iptables -C FORWARD -o $iface -m comment --comment MRTT_EXIT_$id -j ACCEPT 2>/dev/null ||
    iptables -I FORWARD -o $iface -m comment --comment MRTT_EXIT_$id -j ACCEPT
iptables -C FORWARD -i $iface -m comment --comment MRTT_EXIT_$id -j ACCEPT 2>/dev/null ||
    iptables -I FORWARD -i $iface -m comment --comment MRTT_EXIT_$id -j ACCEPT
iptables -t mangle -C FORWARD -o $iface -p tcp --tcp-flags SYN,RST SYN -m comment --comment MRTT_EXIT_$id -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null ||
    iptables -t mangle -A FORWARD -o $iface -p tcp --tcp-flags SYN,RST SYN -m comment --comment MRTT_EXIT_$id -j TCPMSS --clamp-mss-to-pmtu
PRE
# \$2 is the address the exit assigned; it is never put on the interface
# (it may equal a client of this server), traffic is SNATed to it instead.
cat > "$dir/up" <<UP
#!/bin/sh
set -e
ip -4 route del default dev $iface metric 10 table $table 2>/dev/null || true
case "\$2" in *[!0-9.]*|"") echo "bad exit address" >&2; exit 1 ;; esac
sysctl -qw net.ipv4.conf.$iface.rp_filter=2 net.ipv4.conf.$iface.src_valid_mark=1
iptables -t nat -F MRTTX$id
iptables -t nat -A MRTTX$id -j SNAT --to-source "\$2"
ip -4 route replace default dev $iface metric 10 table $table
UP
cat > "$dir/down" <<DOWN
#!/bin/sh
ip -4 route del default dev $iface metric 10 table $table 2>/dev/null || true
DOWN
chmod 0700 "$dir/pre" "$dir/up" "$dir/down"
if [[ $action == install-xray ]]; then
    cat > "$dir/xray-up" <<UPXRAY
#!/bin/sh
set -e
# До 15 с: на нагруженном VPS Xray поднимает TUN дольше 5 с.
for _ in \$(seq 1 150); do
    if ip link show dev $iface >/dev/null 2>&1; then
        ip link set dev $iface up
        sysctl -qw net.ipv4.conf.$iface.rp_filter=2 net.ipv4.conf.$iface.src_valid_mark=1
        ip -4 route replace default dev $iface metric 10 table $table
        exit 0
    fi
    sleep 0.1
done
exit 1
UPXRAY
    chmod 0700 "$dir/xray-up"
fi

cat > "$unit_path" <<UNIT
[Unit]
Description=MRTT outbound $id
Wants=network-online.target
After=network-online.target mrtt.service

[Service]
ExecStartPre=$dir/pre
ExecStart=$start
$post
ExecStopPost=$dir/down
Restart=always
RestartSec=5s
UMask=0077

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable "$unit" >/dev/null 2>&1
systemctl restart "$unit"
for _ in $(seq 1 25); do
    if [[ $(state) == active ]]; then
        if [[ $action == install-xray && -n $peer ]] &&
            ! ping_exit "$table" "$peer" >/dev/null && ! ping_exit "$table" "$peer" >/dev/null; then
            echo "Трафик через WARP MASQUE не прошёл, установка отменена" >&2
            exit 1
        fi
        if [[ -s "$staging/warp-registration.json" ]]; then
            mv -fT -- "$staging/warp-registration.json" "$dir/warp-registration.json"
        fi
        committed=1
        if [[ -n $backup ]]; then revoke_warp "$backup/state/warp-registration.json"; fi
        printf 'EXIT_TABLE %s\nactive\n' "$table"
        exit 0
    fi
    sleep 1
done
echo blocked
exit 1
