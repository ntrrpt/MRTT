#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail
umask 077

dir=/etc/mrtt-cascade
service=mrtt-cascade.service
unit=/etc/systemd/system/$service
dropin=/etc/systemd/system/mrtt.service.d/90-mrtt-cascade.conf
args=(mrttraw0 mrttexit0 56010 10560)
action=${1:-}
mkdir -p /run/lock
exec 9>/run/lock/mrtt-cascade-deploy
flock -x 9

validate_peer() {
    local p=$1 port
    if [[ $p =~ ^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\]):([1-9][0-9]{0,4})$ ]]; then
        port=${BASH_REMATCH[2]}
        (( port >= 1 && port <= 65535 ))
        return
    fi
    return 1
}

case "$action" in
    status)
        if systemctl is-active --quiet "$service" &&
           ip -4 route show table 56010 | grep -q 'default dev mrttexit0'; then
            echo active
        elif [[ -f $unit ]]; then
            echo blocked
        else
            echo disabled
        fi
        if [[ -r $dir/peer ]]; then cat "$dir/peer"; fi
        exit
        ;;
    remove)
        if [[ -f $unit ]]; then
            systemctl disable --now "$service"
        fi
        if [[ -f $dropin && -x $dir/route ]]; then
            old_ingress=$(sed -nE 's#^ExecStartPre=/etc/mrtt-cascade/route guard (wdtt0|wdttraw0|mrttraw0) mrttexit0 56010 10560$#\1#p' "$dropin")
            "${dir}/route" remove "${old_ingress:-${args[0]}}" "${args[@]:1}"
        fi
        rm -f -- "$unit" "$dropin"
        rmdir -- "${dropin%/*}" 2>/dev/null || true
        rm -rf -- "$dir"
        systemctl daemon-reload
        exit
        ;;
    install) ;;
    *) exit 2 ;;
esac

staging=${2:-}
peer=${3:-}
device=${4:-}
[[ $staging =~ ^/etc/\.mrtt-cascade\.[A-Za-z0-9]{8}$ && -d $staging && ! -L $staging ]] || exit 2
validate_peer "$peer" || exit 2
[[ $device =~ ^mrtt-cascade-[a-f0-9]{32}$ ]] || exit 2
systemctl is-active --quiet mrtt
ip link show mrttraw0 >/dev/null
command -v iptables >/dev/null
test -c /dev/net/tun
test -s "$staging/password"
test -x "$staging/client"
test -x "$staging/route"
backup=""
previous_active=0
previous_enabled=0
previous_route=0
committed=0
# Готовность выхода — тот же критерий, что у установки: служба и маршрут.
cascade_route_ready() {
    local _
    for _ in {1..25}; do
        if systemctl is-active --quiet "$service" &&
           ip -4 route show table 56010 | grep -q 'default dev mrttexit0'; then
            return 0
        fi
        sleep 1
    done
    return 1
}
if [[ -f $unit ]]; then
    backup=$(mktemp -d /etc/.mrtt-cascade-rollback.XXXXXXXX)
    if systemctl is-active --quiet "$service"; then previous_active=1; fi
    if ip -4 route show table 56010 2>/dev/null | grep -q 'default dev mrttexit0'; then previous_route=1; fi
    if systemctl is-enabled --quiet "$service"; then previous_enabled=1; fi
    cp -a -- "$dir" "$backup/state"
    cp -a -- "$unit" "$backup/unit"
    if [[ -f $dropin ]]; then cp -a -- "$dropin" "$backup/dropin"; fi
    trap '
        status=$?
        trap "" TERM INT HUP # откат не прерывается повторной отменой
        if (( !committed )); then
            systemctl stop "$service" || true
            if cp -a --remove-destination -- "$backup/state/." "$dir/" &&
               cp -a --remove-destination -- "$backup/unit" "$unit" &&
               { if [[ -f $backup/dropin ]]; then
                     cp -a --remove-destination -- "$backup/dropin" "$dropin"
                 else
                     rm -f -- "$dropin"
                 fi; } &&
               systemctl daemon-reload &&
               { (( previous_enabled )) || systemctl disable "$service"; } &&
               { (( !previous_active )) || systemctl start "$service"; } &&
               # Прежний выход работал: откат удался, только когда он снова
               # поднял маршрут, а не когда systemd принял запуск.
               { (( !previous_route )) || cascade_route_ready; }; then
                echo "Предыдущая конфигурация каскада восстановлена" >&2
            else
                echo "Не удалось восстановить каскад. Резервная копия: $backup" >&2
                # stdout: приложение отбрасывает stderr и иначе по «blocked»
                # сообщало бы, что прежний каскад восстановлен.
                echo rollback_failed
                exit 1
            fi
        fi
        rm -rf -- "$backup"
        exit "$status"
    ' EXIT
fi
if [[ ! -f $unit ]]; then
    test -z "$(ip -4 rule show pref 10560)"
    test -z "$(ip -4 route show table 56010 2>/dev/null || true)"
fi

if [[ -f $dropin && -x $dir/route ]]; then
    old_ingress=$(sed -nE 's#^ExecStartPre=/etc/mrtt-cascade/route guard (wdtt0|wdttraw0) mrttexit0 56010 10560$#\1#p' "$dropin")
    if [[ -n $old_ingress ]]; then
        systemctl stop "$service"
        "$dir/route" remove "$old_ingress" "${args[@]:1}"
    fi
fi

if (( previous_active )); then systemctl stop "$service"; fi
install -d -m 0700 "$dir"
for file in client route password; do
    mv -T -- "$staging/$file" "$dir/$file"
done
printf '%s\n' "$peer" > "$dir/peer"
cat > "$dir/up" <<'HOOK'
#!/bin/sh
exec /etc/mrtt-cascade/route up mrttraw0 "$1" 56010 10560 "$2"
HOOK
chmod 0700 "$dir/up"
cat > "$unit" <<UNIT
[Unit]
Description=MRTT raw-IP cascade
Wants=network-online.target
After=network-online.target

[Service]
ExecStartPre=$dir/route guard ${args[*]}
ExecStart=$dir/client -peer $peer -device-id $device -cascade-tun mrttexit0 -cascade-hook $dir/up -cascade-password-file $dir/password
ExecStopPost=$dir/route down ${args[*]}
Restart=on-failure
RestartSec=5s
UMask=0077

[Install]
WantedBy=multi-user.target
UNIT
install -d -m 0755 "${dropin%/*}"
cat > "$dropin" <<DROPIN
[Service]
ExecStartPre=$dir/route guard ${args[*]}
DROPIN
systemctl daemon-reload
"$dir/route" guard "${args[@]}"
systemctl enable "$service"
systemctl restart "$service"
for _ in {1..25}; do
    if systemctl is-active --quiet "$service" &&
       ip -4 route show table 56010 | grep -q 'default dev mrttexit0'; then
        committed=1
        echo active
        exit
    fi
    sleep 1
done
echo blocked
# Замена работающего каскада не удалась: EXIT-trap вернёт прежний выход, и
# status покажет его как active. Без ненулевого кода приложение сообщало
# «Каскад работает», хотя выбранный выход не применён. Первая установка
# остаётся заблокированной (fail closed) и завершается как раньше.
if [[ -n $backup ]]; then
    exit 1
fi
