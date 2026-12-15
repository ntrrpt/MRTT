#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only
# ==============================================================================
#  MRTT Server — установщик для VPS
#  Поддержка: Debian 11+, Ubuntu 20.04+, CentOS/RHEL/Fedora/AlmaLinux/Rocky
#  Порты: 56000/udp (MRTT), 56002/tcp (панель и выдача TURN), 53/udp (MDTT)
#  Подсеть клиентов: 10.77.0.0/16 на mrttraw0
# ==============================================================================
set -uo pipefail
readonly UPLOAD_DIR="${MRTT_UPLOAD_DIR:-}"

readonly SCRIPT_VERSION="2.6"
readonly LOG_FILE="/var/log/mrtt-install.log"
readonly DTLS_PORT="${MRTT_DTLS_PORT:-56000}"
readonly SSH_PORT="${MRTT_SSH_PORT:-22}"
readonly ADMIN_PORT="${MRTT_ADMIN_PORT:-56002}"
# Пусто = выключено. Отдельный UDP-порт для клиентов MRTT.
readonly RAW_PORT="${MRTT_RAW_PORT:-}"
readonly DNS_SERVERS="${MRTT_DNS_SERVERS:-1.1.1.1,1.0.0.1}"
# Домен MDTT для выдачи TURN; пусто — MDTT не ставится.
readonly DNS_TUNNEL_DOMAIN="${MRTT_DNS_TUNNEL_DOMAIN:-}"
# 1 = сервер работает в Docker-контейнере (сеть хоста), 0 = обычная служба.
readonly USE_DOCKER="${MRTT_DOCKER:-0}"
readonly DOCKER_NAME="mrtt-server"
readonly DOCKER_IMAGE="mrtt-server:local"
readonly DOCKER_DIR="/var/lib/mrtt-docker"
readonly MRTT_IFACE="mrttraw0"
readonly MRTT_CONFIG_DIR="/etc/mrtt"
readonly MRTT_ACCESS_DB="passwords.json"
readonly IPT_COMMENT="MRTT_MANAGED"
readonly IPT_MIRROR_COMMENT="MRTT_MIRRORED"

validate_port() {
    local name="$1" value="$2"
    case "$value" in
        ''|*[!0-9]*) die "$name должен быть числом от 1 до 65535, получено: $value" ;;
    esac
    if [ "$value" -lt 1 ] || [ "$value" -gt 65535 ]; then
        die "$name должен быть в диапазоне 1..65535, получено: $value"
    fi
}

validate_dns_servers() {
    local old_ifs="$IFS" item octet
    IFS=','
    for item in $DNS_SERVERS; do
        case "$item" in
            ''|*[!0-9.]*) IFS="$old_ifs"; die "DNS должен быть IPv4-адресом: $item" ;;
        esac
        IFS='.' read -r o1 o2 o3 o4 extra <<< "$item"
        [ -n "${o1:-}" ] && [ -n "${o2:-}" ] && [ -n "${o3:-}" ] && [ -n "${o4:-}" ] && [ -z "${extra:-}" ] || {
            IFS="$old_ifs"; die "Некорректный DNS IPv4: $item"
        }
        for octet in "$o1" "$o2" "$o3" "$o4"; do
            [ "$octet" -ge 0 ] 2>/dev/null && [ "$octet" -le 255 ] 2>/dev/null || {
                IFS="$old_ifs"; die "Некорректный DNS IPv4: $item"
            }
        done
        IFS=','
    done
    IFS="$old_ifs"
}

# ─── Цвета ───────────────────────────────────────────────────────────────────
C_GREEN=''; C_YELLOW=''; C_RED=''
C_CYAN='';  C_BOLD='';      C_NC=''

log_info()  { echo -e "${C_GREEN}[✓]${C_NC} $*" | tee -a "$LOG_FILE"; }
log_warn()  { echo -e "${C_YELLOW}[!]${C_NC} $*" | tee -a "$LOG_FILE"; }
log_error() { echo -e "${C_RED}[✗]${C_NC} $*" | tee -a "$LOG_FILE"; }
log_step()  { echo -e "${C_CYAN}[►]${C_NC} ${C_BOLD}$*${C_NC}" | tee -a "$LOG_FILE"; }

die() { log_error "$*"; printf 'MRTT_DEPLOY_ERROR|%s\n' "$*"; exit 1; }

prog() { echo "MRTT_PROGRESS|$1|$2"; }

# ─── Проверка root ────────────────────────────────────────────────────────────
check_root() {
    if [ "$(id -u)" -ne 0 ]; then
        die "Скрипт должен быть запущен от root. Если sudo отсутствует, зайдите под root и запустите: bash $0 $*"
    fi
}

# ─── Определение ОС ──────────────────────────────────────────────────────────
OS_ID="" ; PKG_MGR=""

detect_os() {
    log_step "Определение операционной системы..."
    if [ ! -f /etc/os-release ]; then
        die "Файл /etc/os-release не найден."
    fi
    . /etc/os-release
    OS_ID="${ID:-unknown}"
    case "$OS_ID" in
        ubuntu|debian|linuxmint|pop)     PKG_MGR="apt" ;;
        centos|rhel|rocky|almalinux|oracle) PKG_MGR="yum"
            command -v dnf &>/dev/null && PKG_MGR="dnf" ;;
        fedora)                          PKG_MGR="dnf" ;;
        arch|manjaro|endeavouros)        PKG_MGR="pacman" ;;
        *) die "Неподдерживаемый дистрибутив: $OS_ID" ;;
    esac
    log_info "ОС: ${PRETTY_NAME:-$OS_ID} | PM: $PKG_MGR"
}

# ─── Пакеты ──────────────────────────────────────────────────────────────────
pkg_update_done=0

pkg_update() {
    [ "$pkg_update_done" = "1" ] && return 0
    log_step "Обновление индексов пакетов..."
    case "$PKG_MGR" in
        apt)
            export DEBIAN_FRONTEND=noninteractive
            apt-get update -y >>"$LOG_FILE" 2>&1 || log_warn "apt update завершился с ошибкой, пробую продолжить"
            ;;
        dnf)    dnf makecache -y >>"$LOG_FILE" 2>&1 || true ;;
        yum)    yum makecache -y >>"$LOG_FILE" 2>&1 || true ;;
        pacman) pacman -Sy --noconfirm >>"$LOG_FILE" 2>&1 || true ;;
    esac
    pkg_update_done=1
}

pkg_install() {
    [ "$#" -eq 0 ] && return 0
    case "$PKG_MGR" in
        apt)
            export DEBIAN_FRONTEND=noninteractive
            apt-get install -y -qq "$@" >>"$LOG_FILE" 2>&1
            ;;
        dnf)    dnf install -y "$@" >>"$LOG_FILE" 2>&1 ;;
        yum)    yum install -y "$@" >>"$LOG_FILE" 2>&1 ;;
        pacman) pacman -S --noconfirm --needed "$@" >>"$LOG_FILE" 2>&1 ;;
    esac
}

install_prerequisites() {
    prog 0.08 "Пакеты..."
    pkg_update
    log_step "Установка базовых зависимостей..."

    case "$PKG_MGR" in
        apt)
            pkg_install ca-certificates openssl iproute2 iptables nftables procps psmisc || \
                log_warn "Часть apt-пакетов не установилась, продолжаю с доступными утилитами"
            ;;
        dnf|yum)
            pkg_install ca-certificates openssl iproute iptables nftables procps-ng psmisc || \
                log_warn "Часть rpm-пакетов не установилась, продолжаю с доступными утилитами"
            ;;
        pacman)
            pkg_install ca-certificates openssl iproute2 iptables nftables procps-ng psmisc || \
                log_warn "Часть pacman-пакетов не установилась, продолжаю с доступными утилитами"
            ;;
    esac
}

require_runtime_tools() {
    command -v ip >/dev/null 2>&1 || die "Команда ip не найдена. Установите iproute2/iproute."
    command -v ss >/dev/null 2>&1 || die "Команда ss не найдена. Установите iproute2/iproute."
    command -v systemctl >/dev/null 2>&1 || die "systemctl не найден. Нужен VPS с systemd."
}

check_upload_directory() {
    local file owner mode
    [[ "$UPLOAD_DIR" =~ ^/tmp/mrtt-deploy\.[a-zA-Z0-9]{8}$ ]] &&
        [ -d "$UPLOAD_DIR" ] && [ ! -L "$UPLOAD_DIR" ] ||
        die "Требуется приватный каталог из mktemp -d /tmp/mrtt-deploy.XXXXXXXX"
    read -r owner mode < <(stat -c '%u %a' -- "$UPLOAD_DIR")
    [[ "$owner" = 0 || "$owner" = "${SUDO_UID:-0}" ]] && [ "$mode" = 700 ] ||
        die "Каталог установки должен принадлежать root или SSH-пользователю и иметь права 0700"
    for file in mrtt-server mrtt-admin.token mrtt-main.password mdtt-server; do
        if [[ "$file" == mdtt-server || "$file" == mrtt-main.password ]] &&
            [ ! -e "$UPLOAD_DIR/$file" ] && [ ! -L "$UPLOAD_DIR/$file" ]; then
            continue
        fi
        [ -f "$UPLOAD_DIR/$file" ] && [ ! -L "$UPLOAD_DIR/$file" ] &&
            [ "$(stat -c %u -- "$UPLOAD_DIR/$file")" = "$owner" ] ||
            die "Недопустимый файл установки: $file"
        mode=$(stat -c %a -- "$UPLOAD_DIR/$file") || die "Не удалось проверить $file"
        [[ "$mode" =~ ^[0-7]{3}$ ]] && (( (8#$mode & 022) == 0 )) ||
            die "Файл установки доступен для записи другим пользователям: $file"
    done
}

check_install_inputs() {
    [ -s "$UPLOAD_DIR/mrtt-server" ] || die "Серверный бинарник не загружен. Повторите установку из нового приложения."
    [ -s "$UPLOAD_DIR/mrtt-admin.token" ] || die "Токен панели не загружен."
    if [ -e "$MRTT_CONFIG_DIR/max-accounts" ] || [ -e "$MRTT_CONFIG_DIR/max.key" ]; then
        [ -d "$MRTT_CONFIG_DIR/max-accounts" ] && [ -s "$MRTT_CONFIG_DIR/max.key" ] &&
            [ -s "$MRTT_CONFIG_DIR/turn-bindings.json" ] ||
            die "Для MAX нужны max-accounts, max.key и turn-bindings.json в $MRTT_CONFIG_DIR."
    fi
}

check_install_ports() {
    # Порты занятой нами же службой (текущей или прежней сборки) не мешают.
    local old_pid
    old_pid=$(systemctl show --property=MainPID --value mrtt.service 2>/dev/null || true)
    # В Docker порты держит процесс контейнера, а не клиент docker из службы.
    if command -v docker >/dev/null 2>&1 && timeout 5 docker inspect "$DOCKER_NAME" >/dev/null 2>&1; then
        old_pid=$(timeout 5 docker inspect -f '{{.State.Pid}}' "$DOCKER_NAME" 2>/dev/null || true)
    fi
    if is_mrtt10_installed && command -v docker >/dev/null 2>&1; then
        local legacy_pid
        legacy_pid=$(timeout 5 docker inspect -f '{{.State.Pid}}' mrtt 2>/dev/null || true)
        if [[ "$legacy_pid" =~ ^[1-9][0-9]*$ ]]; then old_pid=$legacy_pid; fi
    fi
    if is_old_mrtt_build; then
        old_pid=$(systemctl show --property=MainPID --value wdtt.service 2>/dev/null || true)
    fi
    check_listener udp "$DTLS_PORT" "$old_pid"
    check_listener tcp "$ADMIN_PORT" "$old_pid"
    [ -z "$RAW_PORT" ] || check_listener udp "$RAW_PORT" "$old_pid"
}

check_listener() {
    local protocol="$1" port="$2" allowed_pid="$3" listeners line
    listeners=$(ss -H -lnp "--$protocol" "sport = :$port") || die "Не удалось проверить порт $port/$protocol"
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        if ! [[ "$allowed_pid" =~ ^[1-9][0-9]*$ ]] || [[ "$line" != *"pid=$allowed_pid,"* ||
              "${line//pid=$allowed_pid,/}" == *pid=* ]]; then
            die "Порт $port/$protocol уже занят. Выберите другой порт или остановите старый сервис после резервного копирования."
        fi
    done <<< "$listeners"
}

# ─── Автоопределение WAN-интерфейса ──────────────────────────────────────────
detect_wan_interface() {
    local iface=""
    iface=$(ip route show default 2>/dev/null | head -1 | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}')
    [ -z "$iface" ] && iface=$(ip -4 addr show scope global 2>/dev/null | grep -oP '(?<=dev )\S+' | head -1)
    [ -z "$iface" ] && iface=$(ls /sys/class/net/ | grep -v lo | head -1)
    echo "$iface"
}

# ─── Firewall helpers ────────────────────────────────────────────────────────
FW_BACKEND=""

detect_firewall() {
    if ! command -v iptables &>/dev/null; then
        log_warn "iptables не найден. Пытаюсь установить firewall-пакеты..."
        pkg_update
        pkg_install iptables nftables || true
    fi
    if command -v iptables &>/dev/null; then
        FW_BACKEND="iptables"
        log_info "Firewall backend: iptables (принудительно)"
    else
        FW_BACKEND="none"
        log_warn "iptables не найден. Установка продолжится, но NAT/firewall нужно настроить вручную."
    fi
}

# ─── Firewall-абстракция ─────────────────────────────────────────────────────
fw_add_input_udp() {
    local port="$1"
    case "$FW_BACKEND" in
        iptables)
            iptables -C INPUT -p udp --dport "$port" -m comment --comment "$IPT_COMMENT" -j ACCEPT 2>/dev/null || \
                iptables -I INPUT -p udp --dport "$port" -m comment --comment "$IPT_COMMENT" -j ACCEPT 2>/dev/null || true
            ;;
        nft)
            ensure_nft_mrtt
            nft add rule inet mrtt input udp dport "$port" accept 2>/dev/null || true
            ;;
        none) ;;
    esac
}

fw_add_input_tcp() {
    local port="$1"
    case "$FW_BACKEND" in
        iptables)
            iptables -C INPUT -p tcp --dport "$port" -m comment --comment "$IPT_COMMENT" -j ACCEPT 2>/dev/null || \
                iptables -I INPUT -p tcp --dport "$port" -m comment --comment "$IPT_COMMENT" -j ACCEPT 2>/dev/null || true
            ;;
        nft)
            ensure_nft_mrtt
            nft add rule inet mrtt input tcp dport "$port" accept 2>/dev/null || true
            ;;
        none) ;;
    esac
}

fw_add_input_udp_range() {
    local from="$1" to="$2"
    case "$FW_BACKEND" in
        iptables|nft) log_warn "Пропускаю широкий UDP range $from-$to: это не изолировано и может влиять на чужие сервисы." ;;
        none) ;;
    esac
}

fw_add_forward() {
    local tunnel_iface="$1"
    case "$FW_BACKEND" in
        iptables)
            iptables -C FORWARD -i "$tunnel_iface" -m comment --comment "$IPT_COMMENT" -j ACCEPT 2>/dev/null || \
                iptables -I FORWARD -i "$tunnel_iface" -m comment --comment "$IPT_COMMENT" -j ACCEPT 2>/dev/null || true
            iptables -C FORWARD -o "$tunnel_iface" -m comment --comment "$IPT_COMMENT" -j ACCEPT 2>/dev/null || \
                iptables -I FORWARD -o "$tunnel_iface" -m comment --comment "$IPT_COMMENT" -j ACCEPT 2>/dev/null || true
            ;;
        nft)
            ensure_nft_mrtt
            nft add rule inet mrtt forward iifname "$tunnel_iface" accept 2>/dev/null || true
            nft add rule inet mrtt forward oifname "$tunnel_iface" accept 2>/dev/null || true
            ;;
        none) ;;
    esac
}

fw_add_masquerade() {
    local iface="$1" subnet="$2"
    case "$FW_BACKEND" in
        iptables)
            iptables -t nat -C POSTROUTING -s "$subnet" -o "$iface" -m comment --comment "$IPT_COMMENT" -j MASQUERADE 2>/dev/null || \
                iptables -t nat -A POSTROUTING -s "$subnet" -o "$iface" -m comment --comment "$IPT_COMMENT" -j MASQUERADE 2>/dev/null || true
            ;;
        nft)
            nft add table ip mrtt 2>/dev/null || true
            nft add chain ip mrtt postrouting '{ type nat hook postrouting priority 100; }' 2>/dev/null || true
            nft add rule ip mrtt postrouting ip saddr "$subnet" oifname "$iface" masquerade 2>/dev/null || true
            ;;
        none) ;;
    esac
}

fw_add_mss_clamping() {
    local subnet="$1"
    case "$FW_BACKEND" in
        iptables)
            # Только для подсети MRTT
            iptables -t mangle -C FORWARD -s "$subnet" -p tcp -m tcp --tcp-flags SYN,RST SYN -m comment --comment "$IPT_COMMENT" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || \
                iptables -t mangle -I FORWARD -s "$subnet" -p tcp -m tcp --tcp-flags SYN,RST SYN -m comment --comment "$IPT_COMMENT" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
            iptables -t mangle -C FORWARD -d "$subnet" -p tcp -m tcp --tcp-flags SYN,RST SYN -m comment --comment "$IPT_COMMENT" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || \
                iptables -t mangle -I FORWARD -d "$subnet" -p tcp -m tcp --tcp-flags SYN,RST SYN -m comment --comment "$IPT_COMMENT" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
            ;;
        nft)
            nft add table inet mrtt_mangle 2>/dev/null || true
            nft add chain inet mrtt_mangle forward '{ type filter hook forward priority -150; policy accept; }' 2>/dev/null || true
            nft add rule inet mrtt_mangle forward ip saddr "$subnet" tcp flags syn tcp option maxseg size set rt mtu 2>/dev/null || true
            nft add rule inet mrtt_mangle forward ip daddr "$subnet" tcp flags syn tcp option maxseg size set rt mtu 2>/dev/null || true
            ;;
        none) ;;
    esac
}

fw_add_established() {
    return 0
}

# Удаляет правила по полному совпадению, чтобы изменения соседних правил не сдвигали номера.
delete_marked_rules() {
    local table="$1" chain="$2" marker="$3" rules
    command -v iptables >/dev/null 2>&1 || return 0
    rules=$(iptables -w -t "$table" -S "$chain" 2>/dev/null | awk -v c="$chain" -v m="$marker" '
        $1 == "-A" && $2 == c {
            for (i=3; i<NF; i++) {
                if ($i == "--comment" && ($(i+1) == m || $(i+1) == "\"" m "\"")) {
                    sub(/^-A /, "-D "); print; break
                }
            }
        }') || return 0
    if [ -n "$rules" ]; then
        printf '*%s\n%s\nCOMMIT\n' "$table" "$rules" | iptables-restore -w --noflush 2>/dev/null || return 1
    fi
}

delete_marked_rules_everywhere() {
    local marker table chain
    for marker in "$@"; do
        for table in filter nat mangle; do
            for chain in INPUT FORWARD PREROUTING POSTROUTING OUTPUT; do
                delete_marked_rules "$table" "$chain" "$marker" || return 1
            done
        done
    done
}

fw_cleanup_mrtt_rules() {
    local table tables listed
    delete_marked_rules_everywhere "$IPT_COMMENT" MRTT_RAW_MANAGED "$IPT_MIRROR_COMMENT" || return 1
    if command -v nft >/dev/null 2>&1; then
        nft delete table ip mrtt 2>/dev/null || true
        nft delete table inet mrtt 2>/dev/null || true
        nft delete table inet mrtt_mangle 2>/dev/null || true
        nft delete table ip mrttraw 2>/dev/null || true
        nft delete table inet mrttraw_mangle 2>/dev/null || true
    fi
    # Контрольное чтение: удаление выше молча пропускает несуществующие
    # цепочки и таблицы, а с ними и настоящий отказ чтения или удаления.
    if command -v iptables >/dev/null 2>&1; then
        for table in filter nat mangle; do
            if ! listed=$(iptables -w -t "$table" -S 2>&1); then
                # Таблицы нет в ядре (LXC/OpenVZ без iptable_mangle) — значит,
                # и правил MRTT в ней нет. Иной отказ чтения — ошибка уборки.
                grep -qiE "table does not exist|can't initialize iptables table" <<<"$listed" && continue
                return 1
            fi
            if grep -Eq -- "--comment \"?($IPT_COMMENT|MRTT_RAW_MANAGED|$IPT_MIRROR_COMMENT)\"?( |\$)" <<<"$listed"; then
                return 1
            fi
        done
    fi
    if command -v nft >/dev/null 2>&1; then
        # Без nf_tables в ядре список не читается — таких таблиц тогда нет.
        tables=$(nft list tables 2>/dev/null) || tables=""
        if grep -Eqx 'table (ip mrtt|inet mrtt|inet mrtt_mangle|ip mrttraw|inet mrttraw_mangle)' <<<"$tables"; then
            return 1
        fi
    fi
}

cleanup_config_dir_keep_access_db() {
    [ -d "$MRTT_CONFIG_DIR" ] || return 0
    find "$MRTT_CONFIG_DIR" -mindepth 1 -maxdepth 1 ! -name "$MRTT_ACCESS_DB" -exec rm -rf {} + 2>/dev/null || true
    [ -f "$MRTT_CONFIG_DIR/$MRTT_ACCESS_DB" ] && chmod 600 "$MRTT_CONFIG_DIR/$MRTT_ACCESS_DB" 2>/dev/null || true
}

# ══════════════════════════════════════════════════════════════════════════════
#  MRTT SERVER DEPLOYMENT
# ══════════════════════════════════════════════════════════════════════════════

# Сервер MRTT 1.0: своя служба mrtt (бинарник /usr/local/bin/mrtt) или
# Docker-контейнер, база /etc/mrtt/mrtt.db.
is_mrtt10_installed() {
    # Служба текущей сборки (обычная или в Docker) запускает mrtt-server.
    systemctl cat mrtt.service 2>/dev/null | grep -q 'mrtt-server' && return 1
    [ -e /etc/mrtt/mrtt.db ] && return 0
    systemctl cat mrtt.service 2>/dev/null | grep -Eq '^ExecStart=.*(/usr/local/bin/mrtt([[:space:]]|$)|/usr/local/lib/mrtt/|docker)' && return 0
    command -v docker >/dev/null 2>&1 && timeout 5 docker inspect mrtt >/dev/null 2>&1
}

# Прежние сборки 1.1 ставились службой wdtt с ключом -native-only. Служба
# wdtt без него — это qWDTT, её не трогаем.
is_old_mrtt_build() {
    systemctl cat wdtt.service 2>/dev/null | grep -Eq '^ExecStart=/usr/local/bin/wdtt-server .*-native-only'
}

replace_mrtt10() {
    [ "$legacy10" = 1 ] || return 0
    echo "♻️  Найден сервер MRTT 1.0, сохраняю его данные для отката"
    local unit path
    for unit in "${legacy_units[@]}"; do
        if [ "${upgrade_active[$unit]:-0}" = 1 ]; then
            systemctl stop "$unit" || return 1
        fi
        if [ "${upgrade_enabled[$unit]:-0}" != 0 ]; then
            systemctl disable "$unit" || return 1
        fi
    done
    # Keep a standalone container (and its image) available until the upgrade commits.
    if [ "$legacy_container_running" = 1 ] &&
        [ "$(timeout 10 docker inspect -f '{{.State.Running}}' mrtt 2>/dev/null)" = true ]; then
        timeout 20 docker stop mrtt >/dev/null || return 1
    fi
    for path in /etc/mrtt /etc/mrtt-cascade; do
        if [ -e "$path" ] || [ -L "$path" ]; then
            mv -T -- "$path" "$legacy_backup/${path##*/}" || return 1
        fi
    done
    for path in "${legacy_unit_paths[@]}"; do
        rm -rf -- "$path" || return 1
    done
    systemctl daemon-reload || return 1
    ip link del mrtt1 2>/dev/null || true
    delete_marked_rules_everywhere "${legacy_firewall_markers[@]}" || return 1
}

# Conflicting configuration was moved before startup. Remove remaining 1.0
# artifacts only after MRTT and MDTT have both started successfully.
finish_legacy_migration() {
    [ "$legacy10" = 1 ] || return 0
    if command -v docker >/dev/null 2>&1 &&
        timeout 10 docker inspect mrtt >/dev/null 2>&1; then
        timeout 20 docker rm mrtt >/dev/null || log_warn "Не удалось удалить остановленный контейнер MRTT 1.0"
    fi
    rm -f /usr/local/bin/mrtt /usr/local/bin/mrtt-cascade /usr/local/lib/mrtt-letsencrypt-renew.sh \
        /usr/local/bin/hev-socks5-tunnel /usr/local/bin/hev-socks5-server /etc/sysctl.d/99-mrtt-udp-buffers.conf
    rm -rf /run/mrtt /usr/local/lib/mrtt /var/lib/mrtt /opt/mrtt-certbot
    echo "✓ Данные MRTT 1.0 сохранены в $legacy_backup"
}

# Переносит установку прежней сборки (служба wdtt, /etc/wdtt) на имена MRTT.
migrate_old_build() {
    is_old_mrtt_build || return 0
    echo "♻️  Переношу прежнюю установку MRTT на новые имена"
    systemctl disable --now wdtt.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/wdtt.service
    if [ -f /etc/systemd/system/wdtt.service.d/90-mrtt-cascade.conf ]; then
        install -d -m 0755 /etc/systemd/system/mrtt.service.d
        mv -f /etc/systemd/system/wdtt.service.d/90-mrtt-cascade.conf /etc/systemd/system/mrtt.service.d/
    fi
    rm -rf /etc/systemd/system/wdtt.service.d
    # Выходы каскада и MDTT запускались после службы wdtt.
    sed -i 's/ wdtt\.service/ mrtt.service/' /etc/systemd/system/mrtt-exit-*.service /etc/systemd/system/mdtt.service 2>/dev/null || true
    systemctl daemon-reload
    ip link del wdtt0 2>/dev/null || true
    # Службы wdtt больше нет, поэтому правила с пометками WDTT_* принадлежат ей.
    delete_marked_rules_everywhere WDTT_MANAGED WDTT_RAW_MANAGED WDTT_WG_INTERNAL WDTT_MIRRORED
    if command -v nft >/dev/null 2>&1; then
        nft delete table ip wdtt 2>/dev/null || true
        nft delete table inet wdtt 2>/dev/null || true
        nft delete table inet wdtt_mangle 2>/dev/null || true
    fi
    if [ -d /etc/wdtt ] && [ ! -e "$MRTT_CONFIG_DIR" ]; then
        mv -T /etc/wdtt "$MRTT_CONFIG_DIR"
    fi
    rm -f /usr/local/bin/wdtt-server /etc/sysctl.d/99-wdtt.conf
}

# ─── Docker ──────────────────────────────────────────────────────────────────
remove_docker_container() {
    command -v docker >/dev/null 2>&1 || return 0
    timeout 30 docker rm -f "$DOCKER_NAME" >/dev/null 2>&1 || true
}

# Ставит Docker из пакетов дистрибутива и собирает образ с сервером и сетевыми утилитами.
setup_docker_runtime() {
    prog 0.65 "Docker..."
    echo "🐳 Подготовка Docker..."
    [ -c /dev/net/tun ] || die "На VPS нет /dev/net/tun: контейнер не сможет создать туннель"
    if ! command -v docker >/dev/null 2>&1; then
        pkg_update
        case "$PKG_MGR" in
            apt)     pkg_install docker.io ;;
            dnf|yum) pkg_install docker || pkg_install moby-engine ;;
            pacman)  pkg_install docker ;;
        esac
        command -v docker >/dev/null 2>&1 || die "Не удалось установить Docker из пакетов дистрибутива"
    fi
    systemctl enable --now docker >>"$LOG_FILE" 2>&1 || die "Не удалось запустить Docker"
    # Правила NAT ставит сервер: iptables в контейнере должен совпадать с хостом.
    local ipt=nft
    iptables -V 2>/dev/null | grep -q legacy && ipt=legacy
    install -d -m 0700 "$DOCKER_DIR"
    install -m 0755 "$UPLOAD_DIR/mrtt-server" "$DOCKER_DIR/mrtt-server" || die "Не удалось подготовить бинарник Docker"
    cat > "$DOCKER_DIR/Dockerfile" << DOCKERFILE
FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends iptables nftables iproute2 ca-certificates \\
    && rm -rf /var/lib/apt/lists/* && update-alternatives --set iptables /usr/sbin/iptables-${ipt}
COPY mrtt-server /usr/local/bin/mrtt-server
ENTRYPOINT ["/usr/local/bin/mrtt-server"]
DOCKERFILE
    timeout 900 docker build -q -t "$DOCKER_IMAGE-next" "$DOCKER_DIR" >>"$LOG_FILE" 2>&1 || die "Не удалось собрать образ Docker (см. $LOG_FILE)"
    echo "✓ Образ $DOCKER_IMAGE собран"
}

upgrade_backup=""
upgrade_docker_image=""
upgrade_paths=(
    /usr/local/bin/mrtt-server /etc/systemd/system/mrtt.service
    "$MRTT_CONFIG_DIR/admin.token" "$MRTT_CONFIG_DIR/admin.crt"
    "$MRTT_CONFIG_DIR/admin.key" "$MRTT_CONFIG_DIR/main.password"
    "$MRTT_CONFIG_DIR/bot.token" /usr/local/bin/mdtt-server
    /etc/systemd/system/mdtt.service /etc/mdtt /etc/sysctl.d/99-mrtt.conf
)
upgrade_started=0
fresh_install_started=0
fresh_ip_forward=""
legacy10=0
legacy_backup=""
legacy_container_running=0
upgrade_units=(mrtt.service mdtt.service)
legacy_units=(mrtt.service mrtt-cascade.service mrtt-letsencrypt.service mrtt-letsencrypt.timer mrtt-docker-prereq.service)
legacy_unit_paths=(
    /etc/systemd/system/mrtt.service /etc/systemd/system/mrtt.service.d
    /etc/systemd/system/mrtt-cascade.service /etc/systemd/system/mrtt-letsencrypt.service
    /etc/systemd/system/mrtt-letsencrypt.timer /etc/systemd/system/mrtt-docker-prereq.service
    /etc/systemd/system/docker.service.requires/mrtt-docker-prereq.service
    /etc/systemd/system/docker.service.wants/mrtt-docker-prereq.service
    /etc/cron.d/mrtt-letsencrypt /etc/sysctl.d/99-mrtt-udp-buffers.conf
)
legacy_firewall_markers=(MRTT_MANAGED MRTT_MIRRORED MRTT_TPROXY MRTT_LOCAL_SOCKS
    MRTT_LOCAL_SOCKS_MARK MRTT_SOCKS MRTT_CASCADE_NO_QUIC)
declare -A upgrade_active=() upgrade_enabled=()
old_ip_forward=""

save_upgrade_firewall() {
    local table rules family name marker markers="MRTT_MANAGED|MRTT_RAW_MANAGED|MRTT_MIRRORED"
    if [ "$legacy10" = 1 ]; then
        for marker in "${legacy_firewall_markers[@]}"; do markers+="|$marker"; done
    fi
    if command -v iptables >/dev/null 2>&1; then
        for table in filter nat mangle; do
            rules=$(iptables -w -t "$table" -S) || return 1
            printf '*%s\n' "$table"
            awk -v tags="$markers" '$1 == "-A" {
                chain=$2; index_in_chain[chain]++
                if ($0 ~ ("--comment \"?(" tags ")\"?( |$)"))
                    print "-I " chain " " index_in_chain[chain] substr($0, length(chain)+4)
            }' <<<"$rules"
            printf 'COMMIT\n'
        done >"$upgrade_backup/iptables.restore"
    fi
    if command -v nft >/dev/null 2>&1; then
        rules=$(nft list tables) || return 1
        while read -r family name; do
            if grep -Fxq "table $family $name" <<<"$rules"; then
                nft list table "$family" "$name" || return 1
            fi
        done >"$upgrade_backup/nft.restore" <<'TABLES'
ip mrtt
inet mrtt
inet mrtt_mangle
ip mrttraw
inet mrttraw_mangle
TABLES
    fi
}

stage_current_upgrade() {
    if is_mrtt10_installed; then
        legacy10=1
        upgrade_units+=( "${legacy_units[@]:1}" )
        upgrade_paths+=( "${legacy_unit_paths[@]:1}" )
        legacy_backup=$(mktemp -d /etc/mrtt-1.0-backup.XXXXXXXX) || die "Не удалось создать резервную копию MRTT 1.0"
    elif ! [ -f /usr/local/bin/mrtt-server ] && ! [ -e /etc/systemd/system/mrtt.service ] &&
        ! [ -L /etc/systemd/system/mrtt.service ]; then
        return 0
    fi
    upgrade_backup=$(mktemp -d "${legacy_backup:-$UPLOAD_DIR}/rollback.XXXXXXXX") || die "Не удалось создать резервную копию"
    local path saved unit enabled docker_state
    for path in "${upgrade_paths[@]}"; do
        if [ -e "$path" ] || [ -L "$path" ]; then
            saved="$upgrade_backup$path"
            mkdir -p -- "${saved%/*}" && cp -a -- "$path" "$saved" || die "Резервная копия: $path"
        fi
    done
    if command -v docker >/dev/null 2>&1; then
        upgrade_docker_image=$(timeout 10 docker image inspect -f '{{.Id}}' "$DOCKER_IMAGE" 2>/dev/null || true)
        if [ "$legacy10" = 1 ]; then
            docker_state=$(timeout 10 docker inspect -f '{{.State.Running}} {{.HostConfig.AutoRemove}}' mrtt 2>/dev/null || true)
            if [[ "$docker_state" == true\ * ]]; then
                legacy_container_running=1
                if [ "$docker_state" = "true true" ] && ! systemctl is-active --quiet mrtt.service; then
                    die "Автоудаляемый контейнер MRTT 1.0 запущен без службы. Сохраните способ его запуска перед миграцией."
                fi
            fi
        fi
    fi
    for unit in "${upgrade_units[@]}"; do
        if systemctl is-active --quiet "$unit"; then upgrade_active[$unit]=1; fi
        enabled=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        case "$enabled" in enabled|enabled-runtime) upgrade_enabled[$unit]="$enabled" ;; esac
    done
    old_ip_forward=$(sysctl -n net.ipv4.ip_forward) || die "Не удалось сохранить IPv4 forwarding"
    save_upgrade_firewall || die "Не удалось сохранить правила MRTT"
}

finish_install() {
    local status=$? path unit restore_failed=0
    trap - EXIT
    # Откат не должен прерваться повторной отменой по SSH.
    trap '' TERM INT HUP
    if [ "$status" -ne 0 ] && [ "$upgrade_started" = 1 ]; then
        log_warn "Восстанавливаю предыдущую установку MRTT"
        systemctl stop mrtt mdtt 2>/dev/null || true
        systemctl disable mrtt mdtt 2>/dev/null || true
        fw_cleanup_mrtt_rules || restore_failed=1
        if [ "$legacy10" = 1 ]; then
            delete_marked_rules_everywhere "${legacy_firewall_markers[@]}" || restore_failed=1
        fi
        if [ -s "$upgrade_backup/iptables.restore" ]; then
            iptables-restore -w --noflush <"$upgrade_backup/iptables.restore" || restore_failed=1
        fi
        if [ -s "$upgrade_backup/nft.restore" ]; then
            nft -f "$upgrade_backup/nft.restore" || restore_failed=1
        fi
        for path in "${upgrade_paths[@]}"; do
            if [ "$path" = /etc/mdtt ] || [ "$path" = /etc/systemd/system/mrtt.service.d ]; then
                rm -rf -- "$path" || restore_failed=1
            fi
            if [ -e "$upgrade_backup$path" ] || [ -L "$upgrade_backup$path" ]; then
                mkdir -p -- "$(dirname "$path")" || restore_failed=1
                cp -a --remove-destination -- "$upgrade_backup$path" "$path" || restore_failed=1
            elif [ "$path" != /etc/mdtt ]; then
                rm -f -- "$path" || restore_failed=1
            fi
        done
        if [ -n "$legacy_backup" ]; then
            for path in /etc/mrtt /etc/mrtt-cascade; do
                if [ -e "$legacy_backup/${path##*/}" ] || [ -L "$legacy_backup/${path##*/}" ]; then
                    rm -rf -- "$path" && mv -T -- "$legacy_backup/${path##*/}" "$path" || restore_failed=1
                fi
            done
        fi
        if [ -n "$upgrade_docker_image" ]; then
            docker tag "$upgrade_docker_image" "$DOCKER_IMAGE" || restore_failed=1
        fi
        systemctl daemon-reload || restore_failed=1
        for unit in "${upgrade_units[@]}"; do
            case "${upgrade_enabled[$unit]:-}" in
                enabled) systemctl enable "$unit" || restore_failed=1 ;;
                enabled-runtime) systemctl enable --runtime "$unit" || restore_failed=1 ;;
            esac
            if [ "${upgrade_active[$unit]:-0}" = 1 ]; then systemctl start "$unit" || restore_failed=1; fi
        done
        if [ "$legacy_container_running" = 1 ] && [ "${upgrade_active[mrtt.service]:-0}" = 0 ]; then
            timeout 20 docker start mrtt >/dev/null || restore_failed=1
        fi
        if [ "$(sysctl -n net.ipv4.ip_forward)" != "$old_ip_forward" ]; then
            sysctl -qw "net.ipv4.ip_forward=$old_ip_forward" || restore_failed=1
        fi
        if [ "$restore_failed" = 0 ]; then
            log_info "Предыдущая установка MRTT восстановлена"
        else
            log_error "Автоматический откат неполный. Резервная копия: ${legacy_backup:-$upgrade_backup}"
        fi
    fi
    if [ "$status" -ne 0 ] && [ "$fresh_install_started" = 1 ]; then
        # Первая установка без прежней версии: возвращаем VPS в исходное
        # состояние. Иначе оставались служба с ключами, которых приложение не
        # сохранило, правила фаервола и sysctl, а повторная установка считала
        # эти остатки прежней версией и откатывалась бы к ним.
        log_warn "Установка не завершена — убираю частично установленный MRTT"
        if ( do_uninstall ) >>"$LOG_FILE" 2>&1 &&
           ! systemctl is-active --quiet mrtt && ! systemctl is-active --quiet mdtt &&
           [ ! -e /etc/systemd/system/mrtt.service ] && [ ! -e /usr/local/bin/mrtt-server ]; then
            log_info "Частичная установка убрана"
        else
            log_error "Частичную установку убрать не удалось: проверьте службы mrtt и mdtt"
            echo "MRTT_DEPLOY_CLEANUP_FAILED"
        fi
        if [ -n "$fresh_ip_forward" ] && [ "$(sysctl -n net.ipv4.ip_forward)" != "$fresh_ip_forward" ]; then
            sysctl -qw "net.ipv4.ip_forward=$fresh_ip_forward" || true
        fi
    fi
    if [ "$restore_failed" = 0 ] && [ -n "$upgrade_backup" ]; then
        rm -rf -- "$upgrade_backup"
    fi
    if [ "$restore_failed" = 0 ] && [ "$status" -ne 0 ] && [ -n "$legacy_backup" ]; then
        rmdir -- "$legacy_backup" 2>/dev/null || true
    fi
    # Промежуточный тег сборки этой установки: после переключения он лишний,
    # при сбое — мусор на диске. Снимается только сам тег: образ, на который
    # указывает и рабочий тег, остаётся.
    if [ "$USE_DOCKER" = 1 ] && command -v docker >/dev/null 2>&1 &&
       timeout 10 docker image inspect "$DOCKER_IMAGE-next" >/dev/null 2>&1; then
        timeout 30 docker rmi "$DOCKER_IMAGE-next" >/dev/null 2>&1 || true
    fi
    rm -f -- "$UPLOAD_DIR/mrtt-admin.token" "$UPLOAD_DIR/mrtt-main.password"
    exit "$status"
}

# ─── Очистка прежней установки MRTT ──────────────────────────────────────────
mrtt_cleanup() {
    prog 0.05 "Очистка..."
    echo "🧹 Очистка прежней установки MRTT..."
    replace_mrtt10 || return 1
    migrate_old_build

    systemctl stop mrtt 2>/dev/null || true
    remove_docker_container
    rm -f /etc/systemd/system/mrtt.service 2>/dev/null || true
    systemctl daemon-reload 2>/dev/null || true
    ip link show "$MRTT_IFACE" >/dev/null 2>&1 && ip link del "$MRTT_IFACE" 2>/dev/null || true
    fw_cleanup_mrtt_rules || return 1
    rm -f /usr/local/bin/mrtt-server 2>/dev/null || true
    echo "✓ Очистка завершена (конфигурация и база доступа сохранены)"
}

# ─── Sysctl тюнинг ───────────────────────────────────────────────────────────
setup_sysctl() {
    prog 0.20 "Sysctl..."
    echo "⚙️  Настройка сетевых параметров..."

    echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || true
    mkdir -p /etc/sysctl.d
    cat > /etc/sysctl.d/99-mrtt.conf << 'SYSEOF'
net.ipv4.ip_forward = 1
SYSEOF

    sysctl -p /etc/sysctl.d/99-mrtt.conf >/dev/null 2>&1 || true

    echo "✓ Sysctl настроен"
}

# ─── Настройка NAT + Firewall ─────────────────────────────────────────────────
setup_nat_and_firewall() {
    prog 0.40 "NAT + Firewall..."
    echo "🛡  Настройка NAT и фаервола..."

    local iface
    iface=$(detect_wan_interface)

    if [ -z "$iface" ]; then
        log_warn "Не удалось определить WAN-интерфейс!"
        log_warn "Настройте NAT вручную для подсети 10.77.0.0/16."
        return 0
    fi

    log_info "WAN-интерфейс: $iface"

    # === Порты MRTT ===
    fw_add_input_udp "$DTLS_PORT"   # 56000 — DTLS сервер
    fw_add_input_tcp "$ADMIN_PORT"
    fw_add_input_tcp "$SSH_PORT"    # SSH порт, указанный пользователем в приложении
    if [ -n "$RAW_PORT" ]; then
        fw_add_input_udp "$RAW_PORT"   # -listen-raw: отдельный порт MRTT
    fi

    # === Forward ===
    fw_add_forward mrttraw0

    if [ "$FW_BACKEND" = "none" ]; then
        echo "⚠ NAT не настроен автоматически: firewall-бэкенд отсутствует"
    else
        echo "✓ NAT подсети MRTT настраивает сервер при запуске"
    fi
    echo "✓ Порты: ${DTLS_PORT}/udp(MRTT), ${SSH_PORT}/tcp(SSH)"
}

# ─── Установка бинарника mrtt-server ──────────────────────────────────────────
setup_mrtt_binary() {
    prog 0.60 "Бинарник..."
    echo "📦 Установка mrtt-server..."

    if [ -f "$UPLOAD_DIR/mrtt-server" ]; then
        install -m 0755 "$UPLOAD_DIR/mrtt-server" /usr/local/bin/mrtt-server || die "Не удалось установить бинарник"
        echo "✓ mrtt-server установлен"
    elif [ -f /usr/local/bin/mrtt-server ]; then
        echo "✓ mrtt-server уже установлен"
    else
        echo "⚠ mrtt-server не найден в /tmp/ — пропускаем"
        echo "  Загрузите бинарник вручную в /usr/local/bin/mrtt-server"
    fi

    mkdir -p "$MRTT_CONFIG_DIR"
}

check_existing_admin_tls() {
    local cert="$MRTT_CONFIG_DIR/admin.crt" key="$MRTT_CONFIG_DIR/admin.key" since timestamp
    [ -e "$cert" ] || [ -e "$key" ] || return 0
    [ -s "$cert" ] && [ -s "$key" ] || die "Неполная пара TLS для API: проверьте admin.crt и admin.key."
    since=$(openssl x509 -in "$cert" -noout -startdate) &&
        timestamp=$(LC_ALL=C date -d "${since#notBefore=}" +%s) &&
        [ "$timestamp" -le "$(date +%s)" ] &&
        openssl x509 -in "$cert" -noout -checkend 0 >/dev/null ||
        die "Сертификат API недействителен. Исправьте время VPS или замените сертификат и обновите выданные ссылки с отпечатком."
}

setup_admin_tls() {
    [ -s "$UPLOAD_DIR/mrtt-admin.token" ] || die "Токен защищённой админ-панели не загружен"
    install -m 0600 "$UPLOAD_DIR/mrtt-admin.token" "$MRTT_CONFIG_DIR/admin.token" || die "Не удалось сохранить токен панели"
    rm -f "$UPLOAD_DIR/mrtt-admin.token"
    if [ ! -s "$MRTT_CONFIG_DIR/admin.crt" ] || [ ! -s "$MRTT_CONFIG_DIR/admin.key" ]; then
        openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 3650 \
            -keyout "$MRTT_CONFIG_DIR/admin.key" \
            -out "$MRTT_CONFIG_DIR/admin.crt" \
            -subj "/CN=mrtt-admin" >/dev/null 2>&1 || die "Не удалось создать TLS-сертификат"
    fi
    chmod 0600 "$MRTT_CONFIG_DIR/admin.key" "$MRTT_CONFIG_DIR/admin.crt"
    local pin
    pin=$(openssl x509 -in "$MRTT_CONFIG_DIR/admin.crt" -outform DER | openssl dgst -sha256 -binary | openssl base64 -A)
    [ -n "$pin" ] || die "Не удалось получить отпечаток TLS-сертификата"
    echo "MRTT_ADMIN_PIN|sha256/$pin"
}

setup_server_secrets() {
    rm -f "$UPLOAD_DIR/mrtt-main.password"
    rm -f "$MRTT_CONFIG_DIR/bot.token"
    local legacy_key="$MRTT_CONFIG_DIR/main.password"
    if [ -s "$legacy_key" ]; then
        /usr/local/bin/mrtt-server -config-dir "$MRTT_CONFIG_DIR" -import-legacy-access-file "$legacy_key" >>"$LOG_FILE" 2>&1 ||
            die "Не удалось перенести прежний ключ в обычный профиль (см. $LOG_FILE)"
    fi
}

# ─── MDTT: выдача TURN через DNS (на основе MasterDnsVPN, MIT) ───────────────
# Сервер отвечает на DNS-запросы своего домена и пересылает каждый поток только
# на адрес выдачи TURN этого же сервера: через DNS не идёт ничего, кроме неё.
remove_dns_tunnel() {
    if [ -f /etc/systemd/system/mdtt.service ]; then
        systemctl disable --now mdtt >/dev/null 2>&1 || true
        rm -f /etc/systemd/system/mdtt.service
        systemctl daemon-reload
    fi
    rm -f /usr/local/bin/mdtt-server
}

mdtt_address=""
check_dns_tunnel() {
    [ -n "$DNS_TUNNEL_DOMAIN" ] || return 0
    if [ "$DTLS_PORT" = 53 ] || [ "$RAW_PORT" = 53 ] || [ "$ADMIN_PORT" = 53 ]; then
        echo "MRTT_DNS_ERROR|Порт 53 зарезервирован для MDTT"
        return 1
    fi
    if [[ ! "$DNS_TUNNEL_DOMAIN" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] || [ ${#DNS_TUNNEL_DOMAIN} -gt 120 ]; then
        echo "MRTT_DNS_ERROR|Некорректный домен MDTT"
        return 1
    fi
    if ! chmod u+x -- "$UPLOAD_DIR/mdtt-server" 2>/dev/null ||
        ! timeout 10 "$UPLOAD_DIR/mdtt-server" -h >>"$LOG_FILE" 2>&1; then
        echo "MRTT_DNS_ERROR|Новый бинарник MDTT не запускается на этом VPS"
        return 1
    fi
    local wan
    wan=$(detect_wan_interface)
    mdtt_address=$(ip -4 -o addr show dev "$wan" scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)
    [ -n "$mdtt_address" ] || { echo "MRTT_DNS_ERROR|Не найден IPv4-адрес сервера"; return 1; }
    # Leave unrelated listeners (for example 127.0.0.53) alone.
    local old_pid listeners endpoint protocol line
    old_pid=$(systemctl show --property=MainPID --value mdtt.service 2>/dev/null || true)
    for protocol in udp tcp; do
        listeners=$(ss -H -lnp "--$protocol" "sport = :53") || return 1
        while IFS= read -r line; do
            endpoint=$(awk '{print $4}' <<<"$line")
            case "$endpoint" in
                "0.0.0.0:53"|"*:53"|"[::]:53"|"$mdtt_address:53")
                    if ! [[ "$old_pid" =~ ^[1-9][0-9]*$ ]] || [[ "$line" != *"pid=$old_pid,"* ||
                        "${line//pid=$old_pid,/}" == *pid=* ]]; then
                        echo "MRTT_DNS_ERROR|Порт 53/$protocol на $mdtt_address занят другим DNS-сервером"
                        return 1
                    fi
                    ;;
            esac
        done <<<"$listeners"
    done
}

setup_dns_tunnel() {
    if [ -z "$DNS_TUNNEL_DOMAIN" ]; then
        remove_dns_tunnel
        rm -rf /etc/mdtt
        return 0
    fi
    prog 0.85 "MDTT..."
    echo "🌐 MDTT: ${DNS_TUNNEL_DOMAIN}"
    local address="$mdtt_address"
    install -d -m 0700 /etc/mdtt
    install -m 0755 "$UPLOAD_DIR/mdtt-server" /usr/local/bin/mdtt-server
    rm -f "$UPLOAD_DIR/mdtt-server"
    # 32 hex-символа — ключ AES-256-GCM; сохраняется между переустановками.
    if [[ ! "$(cat /etc/mdtt/encrypt_key.txt 2>/dev/null)" =~ ^[0-9a-f]{32}$ ]]; then
        (umask 077; openssl rand -hex 16 | tr -d '\n' > /etc/mdtt/encrypt_key.txt)
    fi
    # Сохраняем последние домены, чтобы пропустивший обновления клиент мог
    # получить текущий домен из ответа TURN по своему старому адресу.
    local previous domains count=0
    local -a retained=()
    local -A seen=(["$DNS_TUNNEL_DOMAIN"]=1)
    domains="\"$DNS_TUNNEL_DOMAIN\""
    while IFS= read -r previous; do
        [[ "$previous" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] &&
            [ "${#previous}" -le 120 ] || continue
        [ -z "${seen[$previous]:-}" ] || continue
        seen["$previous"]=1
        retained+=("$previous")
        domains+=", \"$previous\""
        count=$((count + 1))
        [ "$count" -lt 7 ] || break
    done < <(
        cat /etc/mdtt/current 2>/dev/null || true
        printf '\n'
        cat /etc/mdtt/previous 2>/dev/null || true
        printf '\n'
    )
    cat > /etc/mdtt/server_config.toml << DNSCFG
DOMAIN = [${domains}]
PROTOCOL_TYPE = "TCP"
FORWARD_IP = "127.0.0.1"
FORWARD_PORT = ${ADMIN_PORT}
UDP_HOST = "${address}"
UDP_PORT = 53
DNS_TCP = true
DATA_ENCRYPTION_METHOD = 5
ENCRYPTION_KEY_FILE = "/etc/mdtt/encrypt_key.txt"
LOG_LEVEL = "WARN"
DNSCFG
    chmod 0600 /etc/mdtt/server_config.toml
    cat > /etc/systemd/system/mdtt.service << DNSSVC
[Unit]
Description=MDTT: DNS tunnel for MRTT TURN credentials
After=network-online.target mrtt.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/etc/mdtt
ExecStartPre=-/usr/bin/env bash -c "for proto in udp tcp; do iptables -C INPUT -p \$\$proto --dport 53 -m comment --comment ${IPT_COMMENT} -j ACCEPT 2>/dev/null || iptables -I INPUT -p \$\$proto --dport 53 -m comment --comment ${IPT_COMMENT} -j ACCEPT; done"
ExecStart=/usr/local/bin/mdtt-server -config /etc/mdtt/server_config.toml -nowait
Restart=always
RestartSec=5
UMask=0077

[Install]
WantedBy=multi-user.target
DNSSVC
    fw_add_input_udp 53
    fw_add_input_tcp 53
    systemctl daemon-reload
    systemctl enable mdtt >/dev/null 2>&1 || true
    systemctl restart mdtt || true
    sleep 2
    if ! systemctl is-active --quiet mdtt; then
        echo "MRTT_DNS_ERROR|MDTT не запустился: $(journalctl -u mdtt -n 1 --no-pager -o cat 2>/dev/null | cut -c1-160)"
        return 1
    fi
    (umask 077; printf '%s\n' "${retained[@]}" > /etc/mdtt/previous.new &&
        mv -fT -- /etc/mdtt/previous.new /etc/mdtt/previous &&
        printf '%s' "$DNS_TUNNEL_DOMAIN" > /etc/mdtt/current.new &&
        mv -fT -- /etc/mdtt/current.new /etc/mdtt/current) ||
        die "Не удалось сохранить домены MDTT"
    echo "✓ MDTT запущен на ${address}:53 (UDP и TCP)"
    echo "MRTT_DNS_KEY|$(cat /etc/mdtt/encrypt_key.txt)"
    echo "MRTT_DNS_ADDRESS|${address}"
}

# ─── Systemd-сервис MRTT ─────────────────────────────────────────────────────
setup_mrtt_service() {
    prog 0.75 "Сервис..."
    echo "🔧 Создание systemd-сервиса MRTT..."

    local raw_exec_arg=""
    local raw_fw_rule=""
    if [ -n "$RAW_PORT" ]; then
        raw_exec_arg="-listen-raw 0.0.0.0:${RAW_PORT}"
        raw_fw_rule="iptables -C INPUT -p udp --dport ${RAW_PORT} -m comment --comment ${IPT_COMMENT} -j ACCEPT 2>/dev/null || iptables -I INPUT -p udp --dport ${RAW_PORT} -m comment --comment ${IPT_COMMENT} -j ACCEPT; "
    fi

    local binding_exec_arg=""
    if [ -s "$MRTT_CONFIG_DIR/turn-bindings.json" ]; then
        binding_exec_arg="-turn-bindings ${MRTT_CONFIG_DIR}/turn-bindings.json"
        if [ -d "$MRTT_CONFIG_DIR/max-accounts" ]; then
            binding_exec_arg+=" -max-accounts-dir ${MRTT_CONFIG_DIR}/max-accounts -max-key-file ${MRTT_CONFIG_DIR}/max.key"
        fi
    fi

    local server_args="-listen 0.0.0.0:${DTLS_PORT} -config-dir ${MRTT_CONFIG_DIR} -dns ${DNS_SERVERS} -admin-listen 0.0.0.0:${ADMIN_PORT} -admin-token-file ${MRTT_CONFIG_DIR}/admin.token -admin-cert ${MRTT_CONFIG_DIR}/admin.crt -admin-key ${MRTT_CONFIG_DIR}/admin.key ${raw_exec_arg} ${binding_exec_arg}"
    local unit_deps="" exec_start="/usr/local/bin/mrtt-server ${server_args}" docker_lines=""
    if [ "$USE_DOCKER" = 1 ]; then
        local docker_bin
        docker_bin=$(command -v docker)
        unit_deps=$'\nRequires=docker.service\nAfter=docker.service'
        # Сеть хоста: порты, туннель и правила те же, что у обычной службы.
        exec_start="${docker_bin} run --rm --name ${DOCKER_NAME} --network host --cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun -v ${MRTT_CONFIG_DIR}:${MRTT_CONFIG_DIR} -v /etc/mdtt:/etc/mdtt:ro --log-driver journald ${DOCKER_IMAGE} ${server_args}"
        docker_lines=$'\n'"ExecStartPre=-${docker_bin} rm -f ${DOCKER_NAME}"$'\n'"ExecStop=${docker_bin} stop -t 10 ${DOCKER_NAME}"
    fi

    # Drop-in старого каскада без его скрипта маршрутов не даёт mrtt.service запуститься.
    if [ -f /etc/systemd/system/mrtt.service.d/90-mrtt-cascade.conf ] && [ ! -x /etc/mrtt-cascade/route ]; then
        rm -f /etc/systemd/system/mrtt.service.d/90-mrtt-cascade.conf
        rmdir /etc/systemd/system/mrtt.service.d 2>/dev/null || true
    fi
    cat > /etc/systemd/system/mrtt.service << MRTTSVC
[Unit]
Description=MRTT Server
After=network.target network-online.target
Wants=network-online.target${unit_deps}

[Service]
Type=simple${docker_lines}
ExecStartPre=-/usr/bin/env bash -c "if command -v iptables >/dev/null 2>&1; then iptables -C INPUT -p udp --dport ${DTLS_PORT} -m comment --comment ${IPT_COMMENT} -j ACCEPT 2>/dev/null || iptables -I INPUT -p udp --dport ${DTLS_PORT} -m comment --comment ${IPT_COMMENT} -j ACCEPT; iptables -C INPUT -p tcp --dport ${ADMIN_PORT} -m comment --comment ${IPT_COMMENT} -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport ${ADMIN_PORT} -m comment --comment ${IPT_COMMENT} -j ACCEPT; iptables -C INPUT -p tcp --dport ${SSH_PORT} -m comment --comment ${IPT_COMMENT} -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport ${SSH_PORT} -m comment --comment ${IPT_COMMENT} -j ACCEPT; ${raw_fw_rule}fi"
ExecStart=${exec_start}
Restart=always
RestartSec=5
LimitNOFILE=65535
UMask=0077

[Install]
WantedBy=multi-user.target
MRTTSVC

    systemctl daemon-reload || die "Не удалось загрузить mrtt.service"
    systemctl unmask mrtt >/dev/null 2>&1 || true
    systemctl enable mrtt >/dev/null 2>&1 || true
    echo "✓ Сервис mrtt.service создан и включён"
}

# ─── Запуск MRTT ─────────────────────────────────────────────────────────────
start_mrtt() {
    prog 0.90 "Запуск..."
    echo "🚀 Запуск MRTT Server..."

    if [ ! -f /usr/local/bin/mrtt-server ]; then
        die "mrtt-server не установлен"
    fi

    systemctl restart mrtt || die "Не удалось запустить mrtt.service"

    local status="inactive" attempt expected actual
    expected=$(openssl x509 -in "$MRTT_CONFIG_DIR/admin.crt" -noout -fingerprint -sha256) ||
        die "Невозможно прочитать сертификат API"
    for attempt in {1..15}; do
        if systemctl is-active --quiet mrtt && ip link show "$MRTT_IFACE" >/dev/null 2>&1 &&
           [ -n "$(ss -H -lnu "sport = :$DTLS_PORT")" ] &&
           { [ -z "$RAW_PORT" ] || [ -n "$(ss -H -lnu "sport = :$RAW_PORT")" ]; }; then
            actual=$(timeout 2 openssl s_client -connect "127.0.0.1:$ADMIN_PORT" </dev/null 2>/dev/null |
                openssl x509 -noout -fingerprint -sha256 2>/dev/null) || actual=""
            if [ "$actual" = "$expected" ]; then
                status="active"
                break
            fi
        fi
        sleep 1
    done

    prog 1.0 "Готово!"

    echo ""
    echo "══════════════════════════════════════════════════════════════"

    if [ "$status" = "active" ]; then
        echo "✅ Деплой успешно завершён!"
        echo "   NAT:  MASQUERADE (стандартный)"
        echo "   MRTT: порт ${DTLS_PORT}/udp, API: ${ADMIN_PORT}/tcp"
        echo "   SSH:  порт ${SSH_PORT}"
        [ "$USE_DOCKER" = 1 ] && echo "   Docker: контейнер ${DOCKER_NAME}"
    else
        echo "⚠️ Сервис mrtt не запустился. Статус: $status"
        echo "   Последние логи:"
        journalctl -u mrtt -n 7 --no-pager 2>/dev/null | sed 's/^/   >> /'
        echo "MRTT_DEPLOY_SERVICE_FAILED"
        return 1
    fi

    echo "   Логи:   journalctl -u mrtt -f"
    echo "   Статус: systemctl status mrtt"
    echo "══════════════════════════════════════════════════════════════"
    echo ""
}

# ─── Команда: uninstall ──────────────────────────────────────────────────────
do_uninstall() {
    local cleanup_failed=0
    log_step "Удаление MRTT..."

    systemctl stop mrtt 2>/dev/null || true
    systemctl disable mrtt 2>/dev/null || true
    remove_docker_container
    if command -v docker >/dev/null 2>&1; then
        timeout 30 docker rmi "$DOCKER_IMAGE" >/dev/null 2>&1 || true
    fi
    rm -rf "$DOCKER_DIR"
    rm -f /etc/systemd/system/mrtt.service
    systemctl daemon-reload

    ip link show "$MRTT_IFACE" >/dev/null 2>&1 && ip link del "$MRTT_IFACE" 2>/dev/null || true

    # New rules are tagged by the MRTT daemon. Legacy priorities can be
    # shared with other services and must never be purged wholesale.
    ip -4 rule flush protocol 242 pref 10600 2>/dev/null || true
    ip -4 rule flush protocol 242 pref 10601 2>/dev/null || true
    for unit in /etc/systemd/system/mrtt-exit-*.service /etc/systemd/system/mrtt-cascade.service; do
        [ -e "$unit" ] || continue
        systemctl disable --now "$(basename "$unit")" 2>/dev/null || true
        rm -f "$unit"
    done
    # Остановка каскада (route down) снимает только маршрут через mrttexit0:
    # страховочные ip rule 10560 и blackhole в таблице 56010 остаются и после
    # переустановки отправляют Raw-трафик нового mrttraw0 в никуда. Снимаем их
    # штатным remove, а если скрипта уже нет — только свои правила по точному
    # совпадению интерфейса, приоритета и таблицы.
    for ingress in mrttraw0 wdttraw0 wdtt0; do
        if [ -x /etc/mrtt-cascade/route ]; then
            /etc/mrtt-cascade/route remove "$ingress" mrttexit0 56010 10560 2>/dev/null || true
        fi
        ip -4 rule del pref 10560 iif "$ingress" table 56010 2>/dev/null || true
    done
    ip -4 route del blackhole default metric 32767 table 56010 2>/dev/null || true
    rm -rf /etc/mrtt-exit /etc/mrtt-cascade
    # Drop-in каскада (ExecStartPre=/etc/mrtt-cascade/route ...) иначе ломает следующую установку.
    rm -f /etc/systemd/system/mrtt.service.d/90-mrtt-cascade.conf
    rmdir /etc/systemd/system/mrtt.service.d 2>/dev/null || true
    systemctl daemon-reload

    # Остальное убираем и при ошибке, но удаление не считается успешным:
    # правила фаервола MRTT остались бы на VPS незаметно.
    fw_cleanup_mrtt_rules || cleanup_failed=1

    remove_dns_tunnel
    rm -rf /etc/mdtt
    rm -f /usr/local/bin/mrtt-server
    cleanup_config_dir_keep_access_db
    rm -f /etc/sysctl.d/99-mrtt.conf
    sysctl --system >/dev/null 2>&1 || true

    if [ "$cleanup_failed" = 1 ]; then
        log_warn "MRTT удалён, но правила фаервола MRTT снять не удалось"
        return 1
    fi
    log_info "MRTT удалён. База доступа сохранена: ${MRTT_CONFIG_DIR}/${MRTT_ACCESS_DB}"
}

# ─── Команда: status ─────────────────────────────────────────────────────────
do_status() {
    echo "Статус MRTT:"
    echo ""
    if systemctl is-active mrtt &>/dev/null; then
        echo "Сервис: АКТИВЕН"
    else
        echo "Сервис: НЕ АКТИВЕН"
    fi
    if [ -f /usr/local/bin/mrtt-server ]; then
        echo "Бинарник: установлен"
    else
        echo "Бинарник: НЕ найден"
    fi
    if ip link show "$MRTT_IFACE" &>/dev/null; then
        echo "Интерфейс MRTT ($MRTT_IFACE): активен"
    else
        echo "Интерфейс MRTT ($MRTT_IFACE): не активен"
    fi
}

# ══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════════════════════
main() {
    echo "╔══════════════════════════════════════════════════════════════╗"
    echo "║       MRTT Server — установщик v${SCRIPT_VERSION}                          ║"
    echo "║       MRTT: ${DTLS_PORT}  |  SSH: ${SSH_PORT}                              ║"
    echo "╚══════════════════════════════════════════════════════════════╝"

    local action="${1:-install}"
    case "$action" in
        status|--status|-s) do_status; return ;;
        install|--install|-i|uninstall|--uninstall|-u) check_root ;;
        *) die "Неизвестная команда: $action" ;;
    esac
    exec 9>/run/lock/mrtt-deploy.lock || die "Не удалось создать блокировку установки"
    flock -n 9 || die "На этом сервере уже выполняется установка"
    case "$action" in
        uninstall|--uninstall|-u) do_uninstall; return ;;
    esac
    check_upload_directory
    trap finish_install EXIT
    # Отмена по SSH (TERM группе процессов): без явного выхода с кодом ловушка
    # EXIT видела статус 0, и откат обновления не запускался.
    trap 'exit 143' TERM
    trap 'exit 130' INT
    trap 'exit 129' HUP
    validate_port "MRTT_DTLS_PORT" "$DTLS_PORT"
    validate_port "MRTT_SSH_PORT" "$SSH_PORT"
    validate_port "MRTT_ADMIN_PORT" "$ADMIN_PORT"
    [ -n "$RAW_PORT" ] && validate_port "MRTT_RAW_PORT" "$RAW_PORT"
    [ "$ADMIN_PORT" != "$SSH_PORT" ] || die "TCP-порт API совпадает с портом SSH ($SSH_PORT)"
    [ -z "$RAW_PORT" ] || [ "$RAW_PORT" != "$DTLS_PORT" ] || die "Отдельный UDP-порт совпадает с портом MRTT ($DTLS_PORT)"
    case "$USE_DOCKER" in 0|1) ;; *) die "MRTT_DOCKER должен быть 0 или 1" ;; esac
    validate_dns_servers
    check_install_inputs
    command -v systemctl >/dev/null 2>&1 || die "systemctl не найден. Нужен VPS с systemd."
    mkdir -p "$(dirname "$LOG_FILE")"
    echo "=== MRTT Installer v${SCRIPT_VERSION} — $(date) ===" >> "$LOG_FILE"

    detect_os
    install_prerequisites
    require_runtime_tools
    check_install_ports
    check_existing_admin_tls
    check_dns_tunnel || return 1
    detect_firewall

    chmod u+x -- "$UPLOAD_DIR/mrtt-server" || die "Не удалось подготовить новый бинарник"
    if ! timeout 10 "$UPLOAD_DIR/mrtt-server" -h >>"$LOG_FILE" 2>&1; then
        die "Новый бинарник не запускается на этом VPS"
    fi
    stage_current_upgrade
    # Первая установка отмечается до Docker: его сбой тоже убирается.
    if [ -z "$upgrade_backup" ]; then
        fresh_ip_forward=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || true)
        fresh_install_started=1
    fi
    if [ "$USE_DOCKER" = 1 ]; then setup_docker_runtime; fi

    if [ -n "$upgrade_backup" ]; then
        upgrade_started=1
    fi
    mrtt_cleanup || die "Не удалось подготовить прежнюю установку к обновлению"
    setup_sysctl
    setup_nat_and_firewall
    setup_mrtt_binary
    if [ "$USE_DOCKER" = 1 ]; then
        docker tag "$DOCKER_IMAGE-next" "$DOCKER_IMAGE" || die "Не удалось переключить Docker-образ"
    fi
    setup_admin_tls
    setup_server_secrets
    setup_mrtt_service
    start_mrtt || return 1
    setup_dns_tunnel || return 1
    rm -f -- "$MRTT_CONFIG_DIR/main.password" || die "Не удалось удалить прежний файл ключа"
    finish_legacy_migration
    echo "MRTT_DEPLOY_OK"
}

main "$@"
