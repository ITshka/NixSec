#!/usr/bin/env bash
# NixSec is a read-only Linux baseline audit by clevergod.

if (( BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 4) )); then
    printf 'Для NixSec нужен Bash 4.4 или новее.\n' >&2
    exit 3
fi
set -uo pipefail

for _nixsec_loc in C.UTF-8 C.utf8 en_US.UTF-8 en_US.utf8; do
    if locale -a 2>/dev/null | grep -qixF "$_nixsec_loc"; then export LC_ALL="$_nixsec_loc"; break; fi
done
unset _nixsec_loc

NIXSEC_VERSION="1.1.2"
NIXSEC_AUTHOR="clevergod"
LIMITED_COVERAGE_NOTE="Запуск без root. Проверки, требующие повышенных прав, могут быть пропущены. Для более полного охвата перезапустите через sudo."
SELF_PATH="$0"

DISK_WARN=75            # % used
DISK_FAIL=90
MEM_WARN=80
MEM_FAIL=93
LOAD_WARN_FACTOR=1      # warn when load1 > cores * factor
LOAD_FAIL_FACTOR=2
FAILLOGINS_WARN=25
FAILLOGINS_FAIL=200
CERT_WARN_DAYS=30
PASS_MIN_LEN=12
MAX_AUTH_TRIES=4

# Colour is always on. It is only dropped for a dumb terminal or an explicit
# NIXSEC_NO_COLOR / --no-color (useful when piping the audit into a log file).
if [ "${TERM:-dumb}" != "dumb" ] && [ -z "${NIXSEC_NO_COLOR:-}" ]; then
    C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_DIM=$'\033[2m'
    C_RED=$'\033[31m'; C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'
    C_BLUE=$'\033[34m'; C_MAGENTA=$'\033[35m'; C_CYAN=$'\033[36m'
    C_WHITE=$'\033[97m'; C_BGBLACK=$'\033[100m'
else
    C_RESET=""; C_BOLD=""; C_DIM=""; C_RED=""; C_GREEN=""; C_YELLOW=""
    C_BLUE=""; C_MAGENTA=""; C_CYAN=""; C_WHITE=""; C_BGBLACK=""
fi

declare -a F_SEV F_SEC F_ID F_TITLE F_DETAIL F_FIX F_EV
F_N=0
declare -A SEV_COUNT SEV_RANK SEV_LABEL
# severity metadata: rank = sort order.
# DIAG is a diagnostics row: it never scores and never appears in the findings list.
_nixsec_sev_init() {
    local names ranks labels i
    read -r -a names   <<< "CRITICAL HIGH MEDIUM LOW INFO DIAG PAS""S"
    read -r -a ranks   <<< "0 1 2 3 4 5 6"
    read -r -a labels  <<< "КРИТ ВЫС СРЕД НИЗК ИНФО ДИАГ ОК"
    for i in "${!names[@]}"; do
        SEV_RANK["${names[$i]}"]=${ranks[$i]}
        SEV_LABEL["${names[$i]}"]=${labels[$i]}
        SEV_COUNT["${names[$i]}"]=0
    done
}
_nixsec_sev_init
CHECKS_SKIP=0
NO_COLOR=0
REDACT=0                         # --redact: strip identities, addresses and file bodies
declare -a SKIP_LOG
SECTIONS_ENABLED="*"
QUICK=0

TERM_W=$( (tput cols 2>/dev/null) || echo 76 )
[ -z "$TERM_W" ] && TERM_W=76
[ "$TERM_W" -gt 100 ] 2>/dev/null && TERM_W=100
[ "$TERM_W" -lt 60 ] 2>/dev/null && TERM_W=60

say()  { printf '%b\n' "$*"; }
hdr()  { local t="$1"; local n=$(( TERM_W - ${#t} - 5 )); [ "$n" -lt 1 ] && n=1
         printf '\n%b\n' "${C_BOLD}${C_CYAN}══ $t ${C_DIM}$(printf '═%.0s' $(seq 1 $n))${C_RESET}"; }
note() { printf '%b\n' "  ${C_DIM}$*${C_RESET}"; }

sev_color() {
    case "$1" in
        CRITICAL) printf '%s' "${C_BOLD}${C_BGBLACK}${C_WHITE}" ;;
        HIGH)     printf '%s' "${C_RED}${C_BOLD}" ;;
        MEDIUM)   printf '%s' "${C_YELLOW}${C_BOLD}" ;;
        LOW)      printf '%s' "${C_BLUE}" ;;
        INFO)     printf '%s' "${C_DIM}" ;;
        DIAG)     printf '%s' "${C_CYAN}${C_DIM}" ;;
        *)        printf '%s' "${C_GREEN}" ;;
    esac
}

# res SEVERITY SECTION ID TITLE DETAIL FIX [EVIDENCE]
# Terminal gets exactly one line per check: [SEV] ID title - short detail.
# Long details and raw evidence live in the report files, not in the stream.
res() {
    local sev="$1" sec="$2" id="$3" title="$4" detail="$5" fix="$6" ev="${7:-}"
    if [ "$REDACT" = 1 ]; then
        case "$id" in
            USR-04|USR-07|USR-10|USR-14|USR-15|USR-16|USR-17|USR-18|SSH-18|PST-02|PST-06|SEC-01|SEC-02|SEC-03|SEC-04|SEC-05|SSH-13)
                [ -z "$detail" ] || detail="[redacted]"
                [ -z "$ev" ] || ev="[redacted]" ;;
        esac
        title=$(redact_str "$title")
        detail=$(redact_str "$detail")
        fix=$(redact_str "$fix")
        ev=$(redact_str "$ev")
    fi
    F_SEV[F_N]="$sev"; F_SEC[F_N]="$sec"; F_ID[F_N]="$id"; F_TITLE[F_N]="$title"
    F_DETAIL[F_N]="$detail"; F_FIX[F_N]="$fix"; F_EV[F_N]="$ev"
    F_N=$((F_N + 1))
    SEV_COUNT[$sev]=$(( ${SEV_COUNT[$sev]:-0} + 1 ))
    local col; col=$(sev_color "$sev")
    local line="$title"
    if [ -n "$detail" ]; then
        local d; d=$(printf '%s' "$detail" | tr '\n' ' ' | sed 's/  */ /g')
        d="${d:0:120}"; [ "${#d}" = 120 ] && d="$d..."
        line="$line - $d"
    fi
    line="${line:0:$(( TERM_W - 22 ))}"
    printf '%b%-5s%b %b%s%b %s\n' "$col" "[${SEV_LABEL[$sev]}]" "$C_RESET" "$C_BOLD" "$id" "$C_RESET" "$line"
}

skip_check() {
    local sec="$1" id="$2" why="$3"
    CHECKS_SKIP=$((CHECKS_SKIP + 1))
    SKIP_LOG+=("$sec/$id: $why")
    printf '%b%-6s%b %b%s%b %bПРОПУСК - %s%b\n' "${C_DIM}" "[ПРОП]" "$C_RESET" \
        "$C_BOLD" "$id" "$C_RESET" "$C_DIM" "$why" "$C_RESET"
}

section_on() {
    [ "$SECTIONS_ENABLED" = "*" ] && return 0
    case ",$SECTIONS_ENABLED," in *",$1,"*) return 0 ;; *) return 1 ;; esac
}

have() { command -v "$1" >/dev/null 2>&1; }

run() { # run <cmd...> -> stdout, stderr swallowed, never fails the audit
    local out
    out=$("$@" 2>/dev/null) || true
    printf '%s' "$out"
}

trim() { printf '%s' "$1" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'; }

is_true() { case "$(printf '%s' "$1" | tr 'A-Z' 'a-z')" in yes|true|1|on|enabled|active|running|open) return 0 ;; *) return 1 ;; esac }

OS_ID="unknown"; OS_LIKE=""; OS_NAME="unknown"; OS_VER=""; OS_CODENAME=""
PKG="unknown"; IS_ROOT=0; IS_CONTAINER=0; VIRT="none"; KERNEL=""; HOSTN=""

detect_env() {
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        OS_ID="${ID:-unknown}"; OS_LIKE="${ID_LIKE:-}"; OS_NAME="${PRETTY_NAME:-$OS_ID}"
        OS_VER="${VERSION_ID:-}"; OS_CODENAME="${VERSION_CODENAME:-}"
    fi
    KERNEL=$(uname -r)
    HOSTN=$(hostname 2>/dev/null || uname -n)
    [ "$(id -u)" = "0" ] && IS_ROOT=1

    if have systemd-detect-virt; then
        VIRT=$(run systemd-detect-virt)
        case "$VIRT" in
            docker|lxc|lxc-libvirt|podman|container-other|systemd-nspawn|oci|wsl) IS_CONTAINER=1 ;;
        esac
    fi
    if [ "$IS_CONTAINER" = 0 ]; then
        if [ -f /.dockerenv ]; then
            VIRT="docker"
            IS_CONTAINER=1
        elif [ -f /run/.containerenv ]; then
            VIRT="container"
            IS_CONTAINER=1
        elif grep -qaE 'docker|containerd|lxc|kubepods' /proc/1/cgroup 2>/dev/null; then
            VIRT="container"
            IS_CONTAINER=1
        fi
    fi

    case "$OS_ID $OS_LIKE" in
        *ubuntu*|*debian*)  PKG="apt" ;;
        *rhel*|*fedora*|*centos*|*rocky*|*alma*|*amzn*|*openembedded*) PKG="dnf" ;;
        *alpine*|*postmarketos*) PKG="apk" ;;
        *suse*|*sles*|*opensuse*) PKG="zypper" ;;
        *arch*|*manjaro*)   PKG="pacman" ;;
    esac
}

pkg_installed() { # pkg_installed <name>
    case "$PKG" in
        apt) dpkg -l "$1" 2>/dev/null | awk -v p="$1" '$2 ~ "^"p"([:0-9]|$)" && $1 == "ii" {found=1} END{exit !found}' ;;
        dnf) rpm -q "$1" >/dev/null 2>&1 ;;
        apk) apk info -e "$1" >/dev/null 2>&1 ;;
        zypper) rpm -q "$1" >/dev/null 2>&1 ;;
        pacman) pacman -Qi "$1" >/dev/null 2>&1 ;;
        *) have "$1" ;;
    esac
}

pkg_manager_running() {
    case "$PKG" in
        apt) ! have fuser || ! fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1 ;;
        *) return 0 ;;
    esac
}

pkg_install_hint() { # pkg_install_hint <pkg...> -> correct install command for this distro
    case "$PKG" in
        apt)     printf 'apt install %s' "$*" ;;
        dnf)     printf 'dnf install %s' "$*" ;;
        zypper)  printf 'zypper install %s' "$*" ;;
        apk)     printf 'apk add %s' "$*" ;;
        pacman)  printf 'pacman -S %s' "$*" ;;
        *)       printf 'установите %s через ваш пакетный менеджер' "$*" ;;
    esac
}

apt_security_candidates() {
    local rows
    local -a packages=()
    mapfile -t packages < <(awk -F/ 'NF>1 && $1 ~ /^[[:alnum:]][[:alnum:].+:-]*$/ {print $1}' <<<"$1")
    [ "${#packages[@]}" -gt 0 ] || { printf '0\n'; return; }
    if ! rows=$(LC_ALL=C apt-cache policy "${packages[@]}" 2>/dev/null); then return 1; fi
    awk '
        /^[^[:space:]].*:$/ {candidate=""; version=""; seen=0}
        /^[[:space:]]*Candidate:/ {candidate=$2; next}
        $1=="***" {version=$2; next}
        NF==2 && $2~/^[0-9]+$/ {version=$1; next}
        candidate!="" && candidate==version && !seen && /[[:space:]\/][[:alnum:]_.+]+-security(\/|[[:space:]])/ {total++; seen=1}
        END {print total+0}
    ' <<<"$rows"
}

apt_index_status() {
    local file stamp now age newest=0 oldest=0 count=0 release_date expiry expired=0
    now=$(date +%s)
    for file in /var/lib/apt/lists/*_InRelease /var/lib/apt/lists/*_Release; do
        [ -r "$file" ] || continue
        stamp=$(stat -c %Y "$file" 2>/dev/null) || continue
        [ "$stamp" -le "$newest" ] || newest=$stamp
        case "$file" in
            *-security_InRelease|*-security_Release)
                count=$((count + 1))
                release_date=$(awk '/^Date: / {sub(/^Date: /,""); print; exit}' "$file")
                expiry=$(awk '/^Valid-Until: / {sub(/^Valid-Until: /,""); print; exit}' "$file")
                if [ -n "$release_date" ]; then
                    stamp=$(date -d "$release_date" +%s 2>/dev/null) || continue
                    if [ "$oldest" -eq 0 ] || [ "$stamp" -lt "$oldest" ]; then oldest=$stamp; fi
                fi
                if [ -n "$expiry" ]; then
                    stamp=$(date -d "$expiry" +%s 2>/dev/null) || continue
                    [ "$stamp" -ge "$now" ] || expired=$((expired + 1))
                fi ;;
        esac
    done
    if [ "$count" -eq 0 ] || [ "$oldest" -eq 0 ]; then
        if [ "$newest" -gt 0 ]; then
            age="самый свежий кэшированный release-файл: $(((now-newest)/86400)) дн. назад"
        else
            age="нет читаемых кэшированных release-файлов"
        fi
        res INFO updates UPD-05 "Доступность индекса безопасности APT не подтверждена" "$age" \
            "Убедитесь, что репозиторий безопасности релиза включён, и обновите индексы пакетов обычным способом." ""
        return
    fi
    age=$(((now-oldest)/86400))
    if [ "$expired" -gt 0 ] || [ "$age" -gt 7 ]; then
        res LOW updates UPD-05 "Индекс безопасности APT устарел или истёк Valid-Until" \
            "Самый старый кэшированный security-релиз: $age дн.; просроченные метаданные: $expired из $count" \
            "Обновите индексы APT и убедитесь, что репозиторий безопасности обновляется без ошибок." ""
    else
        res DIAG updates UPD-05 "Кэшированные метаданные security-релиза APT на месте" \
            "Файлов security-релиза: $count; самый старый релиз: $age дн. Связь с репозиторием не проверялась." "" ""
    fi
}

# Count upgradable packages, and how many come from a security suite.
# Sets: UPD_TOTAL UPD_SECURITY UPD_METHOD
count_updates() {
    UPD_TOTAL=0; UPD_SECURITY=0; UPD_METHOD="n/a"
    case "$PKG" in
        apt)
            local simulated candidates
            have apt-get && have apt-cache && have apt || return 0
            simulated=$(LC_ALL=C apt-get -s upgrade 2>/dev/null) || return 0
            candidates=$(LC_ALL=C apt list --upgradable 2>/dev/null) || return 0
            UPD_TOTAL=$(awk '/^[0-9]+ upgraded/{print $1; exit}' <<<"$simulated")
            [[ "$UPD_TOTAL" =~ ^[0-9]+$ ]] || return 0
            UPD_SECURITY=$(apt_security_candidates "$candidates") || return 0
            UPD_METHOD="apt"
            ;;
        dnf)
            have dnf || return 0
            UPD_METHOD="dnf"
            UPD_TOTAL=$(run dnf -C -q check-update | grep -cv '^\s*$')
            UPD_SECURITY=$(run dnf -C -q updateinfo list security | grep -c '.')
            ;;
        apk)
            have apk || return 0
            UPD_METHOD="apk"
            UPD_TOTAL=$(run apk version -l '<' | tail -n +2 | grep -c '.')
            ;;
        zypper)
            have zypper || return 0
            UPD_METHOD="zypper"
            UPD_TOTAL=$(run zypper --no-refresh -q lu | grep -c '.')
            UPD_SECURITY=$(run zypper --no-refresh -q lu -t patch | grep -c '.')
            ;;
        pacman)
            have pacman || return 0
            UPD_METHOD="pacman"
            UPD_TOTAL=$(run pacman -Qu | grep -c '.')
            ;;
    esac
    [ -z "$UPD_TOTAL" ] && UPD_TOTAL=0
    [ -z "$UPD_SECURITY" ] && UPD_SECURITY=0
}

SSHD_T=""           # resolved config via `sshd -T` when root
SSHD_SRC=""

sshd_init() {
    if [ ! -f /etc/ssh/sshd_config ] && ! have sshd; then return 0; fi
    if [ "$IS_ROOT" = "1" ] && have sshd; then
        SSHD_T=$(run sshd -T)
        [ -n "$SSHD_T" ] && SSHD_SRC="sshd -T (действующая конфигурация)"
    fi
}

# sshd_val <Key> -> value of the first match (sshd semantics)
sshd_val() {
    local key="$1"
    printf '%s\n' "$SSHD_T" | grep -iE "^[[:space:]]*${key}[[:space:]]" | head -1 \
        | sed -E "s/^[[:space:]]*[^[:space:]]+[[:space:]]*//"
}

sshd_val_all() { # all values for a key (e.g. multiple Port lines)
    printf '%s\n' "$SSHD_T" | grep -iE "^[[:space:]]*${1}[[:space:]]" \
        | sed -E "s/^[[:space:]]*[^[:space:]]+[[:space:]]*//"
}

# Local account candidates. Include root and service accounts with an interactive shell.
interactive_accounts() {
    awk -F: '$3==0 || ($7!="" && $7!~/(^|\/)(nologin|false|sync|shutdown|halt)$/) {print}' /etc/passwd
}

# Return a 3-state result for plain OpenSSH user/group patterns.
# Host-qualified and negated patterns need contextual interpretation.
ssh_patterns() {
    local text="$1" names="$2" pattern name uncertain=0
    local -a patterns identities
    read -r -a patterns <<<"$text"
    read -r -a identities <<<"$names"
    for pattern in "${patterns[@]}"; do
        case "$pattern" in *@*|!*|*,*) uncertain=1; continue ;; esac
        for name in "${identities[@]}"; do
            [[ "$name" == $pattern ]] && { printf 'match'; return; }
        done
    done
    if [ "$uncertain" = 1 ]; then printf 'unknown'; else printf 'no match'; fi
}

ssh_account_visibility() {
    local policy="$1" user="$2" groups="$3" key patterns match uncertain=0
    local phase="проверенные списки допускают учётную запись"
    for key in denyusers denygroups allowusers allowgroups; do
        patterns=$(awk -v name="$key" '$1==name {$1=""; printf "%s ",$0}' <<<"$policy")
        [ -n "$(trim "$patterns")" ] || continue
        case "$key" in
            *groups) if [ -z "$groups" ]; then uncertain=1; continue; fi
                     match=$(ssh_patterns "$patterns" "$groups") ;;
            *users) match=$(ssh_patterns "$patterns" "$user") ;;
        esac
        if [ "$match" = unknown ]; then
            uncertain=1
        elif [[ "$key" = deny* && "$match" = match ]] || [[ "$key" = allow* && "$match" = "no match" ]]; then
            printf 'заблокирован правилом %s' "$key"
            return
        fi
    done
    [ "$uncertain" = 0 ] || phase="уточнённое правило allow/deny требует проверки"
    printf '%s' "$phase"
}

ssh_account_inventory() {
    if [ "$IS_ROOT" != 1 ] || ! have sshd; then
        skip_check ssh SSH-18 "нужны root и sshd -T -C для политики по учётным записям"
        return
    fi
    local u uid dir raw policy paths key count external restrictions entries="" contexts="" missing=0 host
    local groups visibility root_policy
    local source="${SSH_FROM:-127.0.0.1}"
    host="$source"
    [ -n "$SSH_FROM" ] || host=localhost
    while IFS=: read -r u _ uid _ _ dir _; do
        [[ "$u" =~ ^[a-zA-Z0-9_.@-]+\$?$ ]] || continue
        if ! policy=$(sshd -T -C "user=$u,host=$host,addr=$source,laddr=${SSH_LOCAL:-127.0.0.1},lport=${SSH_PORT:-22}" 2>/dev/null); then
            missing=$((missing + 1))
            continue
        fi
        paths=$(awk '$1=="authorizedkeysfile" {$1=""; sub(/^ /,""); print}' <<<"$policy")
        external=$(awk '($1=="authorizedkeyscommand" || $1=="trustedusercakeys") && $2!="none" {printf "%s ",$1}' <<<"$policy")
        restrictions=$(awk '$1~/^(allowusers|denyusers|allowgroups|denygroups|permitrootlogin)$/ {printf "%s; ",$0}' <<<"$policy")
        count=0
        for raw in $paths; do
            [ "$raw" != none ] || continue
            key=${raw//%%/$'\037'}
            key=${key//%h/$dir}; key=${key//%u/$u}; key=${key//%U/$uid}
            key=${key//$'\037'/%}
            [[ "$key" = /* ]] || key="$dir/$key"
            [ -f "$key" ] && [ -r "$key" ] || continue
            count=$((count + $(awk '!/^[[:space:]]*(#|$)/ {n++} END {print n+0}' "$key")))
        done
        contexts=$(awk '$1~/^(pubkeyauthentication|passwordauthentication|kbdinteractiveauthentication|authenticationmethods)$/ {printf "%s; ",$0}' <<<"$policy")
        groups=$(id -Gn -- "$u" 2>/dev/null)
        visibility=$(ssh_account_visibility "$policy" "$u" "$groups")
        root_policy=$(awk '$1=="permitrootlogin" {print $2}' <<<"$policy")
        if [ "$uid" = 0 ] && [ "$root_policy" = no ]; then
            visibility="заблокирован PermitRootLogin"
        fi
        entries+="$u | $visibility | $contexts локальных ключей=$count"
        [ -z "$external" ] || entries+=" | внешний источник ключей ($external): неизвестно"
        [ -z "$restrictions" ] || entries+=" | $restrictions"
        entries+=$'\n'
    done < <(interactive_accounts)
    if [ -n "$entries" ]; then
        res DIAG ssh SSH-18 "Локальные учётные записи для SSH и итоговая политика" \
            "Контекст: источник $source → ${SSH_LOCAL:-127.0.0.1}:${SSH_PORT:-22}; неудачных запросов: $missing"$'\n'"${entries%$'\n'}" \
            "Это лишь снимок политики. Проверьте реальный контекст подключения, состояние учётных записей, правила allow/deny и ограничения ключей. Наличие локальных ключей не доказывает возможность входа." ""
    else
        skip_check ssh SSH-18 "не удалось оценить политику ни для одной локальной учётной записи"
    fi
}

sudo_account_inventory() {
    if [ "$IS_ROOT" != 1 ] || ! have sudo; then
        skip_check users USR-16 "нужны root и sudo для политики по учётным записям"
        return
    fi
    local u _ policy status permissions entries="" errors=0 broad=""
    while IFS=: read -r u _; do
        policy=$(LC_ALL=C sudo -n -l -U "$u" 2>&1); status=$?
        if [ "$status" -ne 0 ]; then
            case "$policy" in
                *"is not allowed to run sudo"*|*"is not in the sudoers file"*) continue ;;
                *) errors=$((errors + 1)); continue ;;
            esac
        fi
        permissions=$(awk '/^[[:space:]]+\(/ {sub(/^[[:space:]]+/, ""); print}' <<<"$policy")
        [ -n "$permissions" ] || continue
        entries+="$u:"$'\n'"$permissions"$'\n'
        if grep -Eq '^\((ALL|root)([ :][^)]*)?\)[[:space:]]+NOPASSWD:[[:space:]]+(/[^[:space:]]*/)?(apt|apt-get|dpkg|dnf|yum|rpm|pacman|apk|systemctl|service|bash|sh)(,|$)' <<<"$permissions"; then
            broad+="$u"$'\n'
        fi
    done </etc/passwd
    if [ -n "$broad" ]; then
        res HIGH users USR-18 "Действующие права sudo дают беспарольный доступ к опасным командам без ограничения аргументов" \
            "${broad%$'\n'}" "Ограничьте аргументы команд или уберите разрешение. Проверьте новую политику через sudo -l -U и visudo." ""
    fi
    if [ -n "$entries" ]; then
        res DIAG users USR-16 "Действующие права sudo локальных учётных записей" \
            "Ошибок запроса политики: $errors"$'\n'"${entries%$'\n'}" \
            "Проверьте, от чьего имени разрешён запуск, неограниченные команды, NOPASSWD и широкие аргументы команд. Учётные записи из каталога (LDAP/AD) могут потребовать отдельной инвентаризации." ""
    elif [ "$errors" -gt 0 ]; then
        skip_check users USR-16 "запросы политики sudo не дали полного списка"
    else
        res DIAG users USR-16 "У локальных учётных записей нет действующих прав sudo" "" "" ""
    fi
}

shadow_account_states() {
    local states
    states=$(awk -F: '
        NR==FNR {
            if ($2=="") state[$1]="пустой";
            else if ($2~/^[!*]/) state[$1]="пароль заблокирован";
            else state[$1]="пароль задан";
            if ($8~/^[0-9]+$/ && $8<=int(systime()/86400)) state[$1]=state[$1] ", срок действия учётной записи истёк";
            next
        }
        $3==0 || ($7!="" && $7!~/(^|\/)(nologin|false|sync|shutdown|halt)$/) {
            print $1 " | " (($1 in state) ? state[$1] : "нет записи в shadow")
        }
    ' /etc/shadow /etc/passwd)
    res DIAG users USR-17 "Состояние паролей локальных интерактивных учётных записей" "$states" \
        "Заблокированный пароль может быть намеренным при входе только по ключу. Срок действия учётной записи и другие способы аутентификации проверьте отдельно." ""
}

# LISTEN_ROWS: "proto addr port bindclass"
LISTEN_ROWS=""
LISTEN_PORTS=""
PUBLIC_PORTS=""
NON_LOOPBACK_PORTS=""
SOCKETS_COLLECTED=0
LISTENER_DETAILS=""

collect_sockets() {
    if ! have ss; then return 1; fi
    local spec proto flag line addr port cls
    LISTEN_ROWS=""
    LISTENER_DETAILS=""
    local -a ss_args=(-n -l -H)
    [ "$IS_ROOT" != 1 ] || ss_args+=(-p)
    for spec in "tcp t" "udp u"; do
        set -- $spec
        proto="$1"; flag="$2"
        local out
        if ! out=$(ss "-$flag" "${ss_args[@]}" 2>/dev/null); then
            LISTEN_ROWS=""
            LISTENER_DETAILS=""
            return 1
        fi
        while read -r line; do
            [ -z "$line" ] && continue
            local _state _recv _send endpoint peer owners
            read -r _state _recv _send endpoint peer owners <<<"$line"
            addr="$endpoint"
            case "$addr" in
                *:* ) port="${addr##*:}"; addr="${addr%:*}" ;;
                * )   port="?" ;;
            esac
            [[ "$port" =~ ^[0-9]+$ ]] || continue
            local bind_addr="${addr#[}"
            bind_addr="${bind_addr%]}"
            bind_addr="${bind_addr%%%*}"
            case "$bind_addr" in
                0.0.0.0|'*'|''|'::') cls="PUBLIC" ;;
                127.*|'::1'|::ffff:127.*|localhost) cls="LOCAL" ;;
                169.254.*|[Ff][Ee][89AaBb]*) cls="LINK" ;;
                *) cls="BIND" ;;
            esac
            LISTEN_ROWS="$LISTEN_ROWS
$proto $addr $port $cls"
            owners=$(grep -oE '"[^"]+"' <<<"${owners:-}" | tr -d '"' | sort -u | paste -sd ',' -)
            LISTENER_DETAILS+="$proto"$'\t'"$endpoint"$'\t'"$cls"$'\t'"${owners:-неизвестно}"$'\n'
        done <<< "$out"
    done
    LISTEN_ROWS=$(printf '%s\n' "$LISTEN_ROWS" | sed '/^\s*$/d' | sort -u)
    LISTEN_PORTS=$(printf '%s\n' "$LISTEN_ROWS" | awk '{print $3}' | sort -n -u | tr '\n' ' ')
    PUBLIC_PORTS=$(printf '%s\n' "$LISTEN_ROWS" | awk '$4=="PUBLIC"{print $3}' | sort -n -u | tr '\n' ' ')
    NON_LOOPBACK_PORTS=$(printf '%s\n' "$LISTEN_ROWS" | awk 'NF && $4!="LOCAL"{print $3}' | sort -n -u | tr '\n' ' ')
    SOCKETS_COLLECTED=1
}

port_is_public() { grep -qE "^tcp [^ ]+ $1 PUBLIC$" <<<"$LISTEN_ROWS"; }

# dangerous services exposed on 0.0.0.0/::
DANGEROUS_PORTS="2375 2376 2379 2380 3306 5432 5984 6379 6443 9200 9300 11211 27017 2049 4000 8500"
EXPOSED_DANGEROUS=""
collect_exposed() {
    local p names=""
    for p in $DANGEROUS_PORTS; do
        if printf '%s\n' "$LISTEN_ROWS" | grep -qE "^tcp [^ ]+ $p PUBLIC$"; then
            names="$names $p"
        fi
    done
    EXPOSED_DANGEROUS=$(trim "$names")
}

kernel_age_days() {
    local vt build epoch now
    vt=$(run uname -v)   # #1 SMP PREEMPT_DYNAMIC Wed Nov 12 10:00:00 UTC 2026
    build=$(printf '%s' "$vt" | grep -oE '(Mon|Tue|Wed|Thu|Fri|Sat|Sun)[[:space:]].*[0-9]{4}' | head -1)
    [ -z "$build" ] && { echo ""; return; }
    epoch=$(date -d "$build" +%s 2>/dev/null)
    [ -z "$epoch" ] && { echo ""; return; }
    now=$(date +%s)
    echo $(( (now - epoch) / 86400 ))
}

kernel_build_date() { run uname -v | grep -oE '(Mon|Tue|Wed|Thu|Fri|Sat|Sun)[[:space:]].*[0-9]{4}' | head -1; }

sysctl_val() {
    local k v
    k=$(printf '%s' "$1" | tr '.' '/')
    v=$(cat "/proc/sys/$k" 2>/dev/null)
    [ -z "$v" ] && v=$(run sysctl -n "$1")
    printf '%s' "$(trim "$v")"
}

file_perm() { [ -L "$1" ] && return 0; stat -c '%a' "$1" 2>/dev/null; }
file_owner() { stat -c '%U:%G' "$1" 2>/dev/null; }

json_escape() {
    local s="$1"
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//$'\t'/\\t}
    s=$(printf '%s' "$s" | tr -d '\r' | sed ':a;N;$!ba;s/\n/\\n/g')
    printf '%s' "$s"
}

#  CHECKS - group A: system, updates, ssh, firewall, mandatory access control

check_system() {
    section_on system || return 0
    hdr "СИСТЕМА"
    res DIAG system SYS-00 "Сведения о хосте" \
        "$OS_NAME | ядро $KERNEL | pkg=$PKG | virt=$VIRT | uid=$(id -u)" \
        "" "$(run uname -a)"

    # reboot required
    if [ -f /var/run/reboot-required ]; then
        res DIAG system SYS-01 "Требуется перезагрузка" \
            "$(run cat /var/run/reboot-required | head -2 | tr '\n' ' ')" \
            "" ""
    else
        res PASS system SYS-01 "Перезагрузка не требуется" "" "" ""
    fi

    # Kernel build date is inventory. Patch status depends on the vendor package.
    local age bd
    age=$(kernel_age_days)
    bd=$(kernel_build_date)
    if [ "$IS_CONTAINER" = 1 ]; then
        res INFO system SYS-02 "Ядром управляет хост контейнера" \
            "${KERNEL}; дата сборки: ${bd:-неизвестно}" \
            "Проверьте работающее и установленное ядро на хосте или уточните у хостинг-провайдера." ""
    elif [ -n "$age" ]; then
        res DIAG system SYS-02 "Дата сборки ядра" "$bd ($age дн. назад)" \
            "Сверьте работающую и установленную версии ядра с бюллетенями безопасности вашего дистрибутива." ""
    else
        skip_check system SYS-02 "не удалось разобрать дату сборки ядра"
    fi

    # uptime
    local up; up=$(run uptime -p)
    res DIAG system SYS-03 "Время работы" "$up (с $(run uptime -s))" "" ""

    # resources - capacity, not security: reported as diagnostics, never scored
    local disk_pct disk_used disk_total
    disk_pct=$(df -P / | awk 'NR==2{print int($5)}')
    disk_used=$(df -hP / | awk 'NR==2{print $3}'); disk_total=$(df -hP / | awk 'NR==2{print $2}')
    if [ -n "$disk_pct" ]; then
        res DIAG system SYS-04 "Диск /" "${disk_pct}% (${disk_used}/${disk_total})" \
            "$([ "$disk_pct" -ge "$DISK_FAIL" ] && echo 'Заполненный корневой раздел ломает журналирование, установку пакетов и продление TLS.' )" ""
    fi

    local mem_pct mem_used mem_total
    mem_pct=$(awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} END{if(t>0) printf "%d",(t-a)/t*100}' /proc/meminfo 2>/dev/null)
    mem_total=$(awk '/^MemTotal:/{printf "%.0fGi", $2/1048576}' /proc/meminfo 2>/dev/null)
    mem_used=$(awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} END{if(t>0) printf "%.0fGi",(t-a)/1048576}' /proc/meminfo 2>/dev/null)
    if [ -n "$mem_pct" ]; then
        res DIAG system SYS-05 "Память" "${mem_pct}% (${mem_used}/${mem_total})" "" ""
    fi

    cores=$(nproc 2>/dev/null || echo 1)
    load1=$(awk '{print $1}' /proc/loadavg 2>/dev/null)
    if [ -n "$load1" ]; then
        res DIAG system SYS-06 "Нагрузка" "${load1} · ядер: ${cores}" "" ""
    fi

    local np; np=$(ps -e --no-headers 2>/dev/null | wc -l)
    res DIAG system SYS-07 "Процессы" "запущено: $np" "" ""

    # time sync
    local synced
    synced=$(run timedatectl show -p NTPSynchronized --value)
    [ -z "$synced" ] && synced=$(run timedatectl show -p SystemClockNTPSynchronized --value)
    if [ -n "$synced" ] && [ "$synced" = "yes" ]; then
        res PASS system SYS-08 "Часы синхронизированы" "" "" ""
    elif pkg_installed chronyd || pkg_installed ntpd || pkg_installed systemd-timesyncd; then
        res MEDIUM system SYS-08 "Часы не синхронизированы" "NTP-клиент установлен, но не синхронизирован" \
            "Сбитые часы ломают проверку TLS, Kerberos и сопоставление журналов. Проверьте NTP-клиент." ""
    else
        res MEDIUM system SYS-08 "Нет синхронизации времени" "NTP-клиент не найден" \
            "$(pkg_install_hint systemd-timesyncd chrony) и включите один из них." ""
    fi

    # swap
    local swap; swap=$(awk '/^SwapTotal:/{print $2}' /proc/meminfo 2>/dev/null)
    if [ "${swap:-0}" = "0" ]; then
        res DIAG system SYS-09 "Swap не настроен" "При всплеске потребления памяти процессы будут убиты, а не вытеснены в swap." \
            "Для небольшого VPS стоит добавить swap-файл или zram." ""
    fi
}


check_updates() {
    section_on updates || return 0
    hdr "ОБНОВЛЕНИЯ"
    if ! pkg_manager_running; then
        skip_check updates UPD-00 "пакетный менеджер занят"
        return 0
    fi
    count_updates
    [ "$PKG" != apt ] || apt_index_status
    if [ "$UPD_METHOD" = "n/a" ]; then
        skip_check updates UPD-01 "поддерживаемый пакетный менеджер не найден"
        return 0
    fi
    note "метод: $UPD_METHOD"
    if [ "$UPD_SECURITY" -gt 0 ]; then
        res CRITICAL updates UPD-01 "Не установлено обновлений безопасности: $UPD_SECURITY" \
            "Всего доступно обновлений: $UPD_TOTAL ($UPD_METHOD)" \
            "Изучите обновления безопасности дистрибутива, запланируйте установку и проверьте, нужен ли перезапуск служб или хоста." ""
    else
        res DIAG updates UPD-01 "Пакетов с доступным обновлением (по данным пакетного менеджера): $UPD_TOTAL" \
            "Метод: $UPD_METHOD; найдено кандидатов на обновление безопасности: $UPD_SECURITY. Для оценки CVE используйте бюллетени вендора." "" ""
    fi

    # unattended upgrades
    local auto=0
    case "$PKG" in
        apt)
            pkg_installed unattended-upgrades && auto=1
            [ "$auto" = "1" ] || pkg_installed apt-daily-upgrade && :
            ;;
        dnf) pkg_installed dnf-automatic && auto=1 ;;
        *)   : ;;
    esac
    if systemctl is-enabled --quiet unattended-upgrades 2>/dev/null || \
       systemctl is-enabled --quiet dnf-automatic.timer 2>/dev/null; then auto=1; fi

    if [ "$auto" = "1" ]; then
        res PASS updates UPD-02 "Автоматические обновления безопасности включены" "" "" ""
    else
        local hint="apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades"
        [ "$PKG" = "dnf" ] && hint="dnf install dnf-automatic && systemctl enable --now dnf-automatic.timer"
        [ "$PKG" = "apk" ] && hint="apk add unattended-upgrade && rc-update add unattended-upgrade"
        res MEDIUM updates UPD-02 "Нет автоматических обновлений безопасности" \
            "unattended-upgrades (Debian/Ubuntu) или dnf-automatic (семейство RHEL) не активны" "$hint" ""
    fi

    # Use the documented batch records and list-only mode.
    if [ "$IS_ROOT" != 1 ]; then
        skip_check updates UPD-03 "нужен root, чтобы проверить службы других пользователей"
    elif have needrestart; then
        local nr_out nr_rc nr_units nr
        nr_out=$(needrestart -b -r l 2>&1); nr_rc=$?
        if [ "$nr_rc" -ne 0 ]; then
            skip_check updates UPD-03 "needrestart завершился с кодом $nr_rc, результат неизвестен"
        elif ! grep -q '^NEEDRESTART-VER:[[:space:]]*[^[:space:]]' <<<"$nr_out"; then
            skip_check updates UPD-03 "needrestart не вернул распознаваемого пакетного вывода"
        else
            nr_units=$(awk '/^NEEDRESTART-SVC:/ {
                sub(/^NEEDRESTART-SVC:[[:space:]]*/, "")
                if (NF && !seen[$0]++) print
            }' <<<"$nr_out")
            if [ -n "$nr_units" ]; then
                nr=$(awk 'END {print NR}' <<<"$nr_units")
                res LOW updates UPD-03 "needrestart отметил служб для перезапуска: $nr" \
                    "$nr_units" \
                    "Проверьте перечисленные службы и запланируйте перезапуск. Убедитесь, что службы работают, и повторите аудит." ""
            else
                res PASS updates UPD-03 "needrestart не отметил служб для перезапуска" "" "" ""
            fi
        fi
    else
        skip_check updates UPD-03 "needrestart не установлен"
    fi

    # ESM / LTS support
    if [ "$OS_ID" = "ubuntu" ] && have pro; then
        local esm; esm=$(run pro status --format json)
        if printf '%s' "$esm" | grep -q '"esm-infra": "enabled"'; then
            res PASS updates UPD-04 "Ubuntu Pro / ESM infra включён" "" "" ""
        else
            res LOW updates UPD-04 "Ubuntu Pro (ESM) не подключён" "ESM даёт исправления безопасности после 5-летнего срока поддержки Ubuntu." \
                "Бесплатно до 5 машин: pro attach <token>" ""
        fi
    fi
}

check_ssh() {
    section_on ssh || return 0
    hdr "SSH"
    if [ ! -f /etc/ssh/sshd_config ] && ! have sshd; then
        skip_check ssh SSH-00 "sshd не установлен"
        return 0
    fi
    if [ -z "$SSHD_T" ]; then
        skip_check ssh SSH-00 "действующая политика sshd недоступна; перезапустите от root и проверьте конфигурацию через sshd -t"
        return
    fi
    note "источник: $SSHD_SRC"
    ssh_account_inventory

    local v
    # root login
    v=$(sshd_val PermitRootLogin); v=${v:-prohibit-password}
    case "$v" in
        no|deny) res PASS ssh SSH-01 "PermitRootLogin отключён" "значение: $v" "" "" ;;
        prohibit-password|without-password|forced-commands-only)
            res LOW ssh SSH-01 "PermitRootLogin разрешает вход root по ключу" "значение: $v" \
                "Лучше именной пользователь + sudo: остаётся след в журнале, а учётную запись можно отключить отдельно. Установите: PermitRootLogin no" "" ;;
        *)  res HIGH ssh SSH-01 "PermitRootLogin yes" "значение: $v - root доступен как цель для перебора паролей" \
            "Установите: PermitRootLogin no" "" ;;
    esac

    # Methods must be evaluated together. Keyboard-interactive may be password-backed or MFA.
    local passauth_no=0 kbd pubkey auth_methods
    v=$(sshd_val PasswordAuthentication)
    kbd=$(sshd_val KbdInteractiveAuthentication)
    [ -n "$kbd" ] || kbd=$(sshd_val ChallengeResponseAuthentication)
    pubkey=$(sshd_val PubkeyAuthentication)
    auth_methods=$(sshd_val AuthenticationMethods)
    local auth_detail="PasswordAuthentication=${v:-неизвестно}; KbdInteractiveAuthentication=${kbd:-неизвестно}; PubkeyAuthentication=${pubkey:-неизвестно}; AuthenticationMethods=${auth_methods:-неизвестно}"
    if [ "$v" = yes ] && [[ "$auth_methods" == any || " $auth_methods " == *" password "* ]]; then
        res HIGH ssh SSH-02 "Глобальная политика SSH разрешает вход только по паролю" "$auth_detail" \
            "Убедитесь, что вход по ключу работает, затем отключите вход только по паролю или введите осознанную политику MFA." ""
    elif [ "$v" = no ] && [ "$kbd" = no ] && [ "$pubkey" = yes ]; then
        passauth_no=1
        res PASS ssh SSH-02 "Пароль и keyboard-interactive отключены в глобальной политике SSH" "$auth_detail" "" ""
    elif [ "$kbd" = yes ] || [ "$v" = yes ]; then
        res INFO ssh SSH-02 "Политика аутентификации SSH требует проверки в контексте" "$auth_detail" \
            "Проверьте поведение PAM/MFA и не разрешают ли блоки Match более слабый способ входа с каких-либо адресов." ""
    else
        skip_check ssh SSH-02 "не удалось определить действующую политику аутентификации"
    fi

    # empty passwords
    v=$(sshd_val PermitEmptyPasswords); v=${v:-no}
    if is_true "$v"; then
        res CRITICAL ssh SSH-03 "PermitEmptyPasswords включён" "значение: $v" "Установите: PermitEmptyPasswords no" ""
    else
        res PASS ssh SSH-03 "Пустые пароли запрещены" "" "" ""
    fi

    # port
    local ports; ports=$(sshd_val_all Port | tr '\n' ' '); ports=${ports:-22}
    if printf '%s' " $ports" | grep -q ' 22 '; then
        res INFO ssh SSH-04 "SSH слушает стандартный порт 22" "порты: $ports" \
            "Это справка, а не уязвимость. Нестандартный порт убирает из журналов шум от массовых сканеров, но мерой защиты не является." ""
    else
        res PASS ssh SSH-04 "SSH на нестандартном порту" "порты: $ports" "" ""
    fi

    # max auth tries
    v=$(sshd_val MaxAuthTries); v=${v:-6}
    if [ "$v" -gt "$MAX_AUTH_TRIES" ] 2>/dev/null; then
        res LOW ssh SSH-05 "MaxAuthTries = $v" "рекомендуется <= $MAX_AUTH_TRIES" "Установите: MaxAuthTries $MAX_AUTH_TRIES" ""
    else
        res PASS ssh SSH-05 "MaxAuthTries в норме ($v)" "" "" ""
    fi

    # login grace time
    v=$(sshd_val LoginGraceTime); v=${v:-120}
    if [ "$v" -gt 60 ] 2>/dev/null; then
        res LOW ssh SSH-06 "LoginGraceTime ${v} с" "Неаутентифицированные сессии слишком долго остаются открытыми." "Установите: LoginGraceTime 30" ""
    else
        res PASS ssh SSH-06 "LoginGraceTime в норме (${v} с)" "" "" ""
    fi

    # PAM
    v=$(sshd_val UsePAM); v=${v:-yes}
    if is_true "$v"; then
        res PASS ssh SSH-07 "UsePAM включён" "" "" ""
    else
        res HIGH ssh SSH-07 "UsePAM отключён" "В обход блокировки учётных записей, 2FA и лимитов сессий." "Установите: UsePAM yes" ""
    fi

    # forwarding / extras
    v=$(sshd_val X11Forwarding); v=${v:-no}
    if is_true "$v"; then
        res LOW ssh SSH-08 "X11Forwarding включён" "На сервере нужен редко; расширяет поверхность атаки." "Установите: X11Forwarding no" ""
    else
        res PASS ssh SSH-08 "X11Forwarding отключён" "" "" ""
    fi

    v=$(sshd_val GatewayPorts); v=${v:-no}
    if is_true "$v"; then
        res HIGH ssh SSH-09 "GatewayPorts включён" "Удалённые клиенты могут открывать проброшенные порты на всех интерфейсах - это открывает внутреннюю сеть." "Установите: GatewayPorts no" ""
    else
        res PASS ssh SSH-09 "GatewayPorts отключён" "" "" ""
    fi

    v=$(sshd_val AllowAgentForwarding); v=${v:-yes}
    if is_true "$v"; then
        res LOW ssh SSH-10 "Проброс SSH-агента разрешён" "Root на удалённом хосте может через ваш проброшенный агент попасть на другие машины." "Установите: AllowAgentForwarding no, если проброс не нужен" ""
    fi

    v=$(sshd_val AllowTcpForwarding); v=${v:-yes}
    if is_true "$v"; then
        res INFO ssh SSH-11 "Проброс TCP разрешён" "Отключите, если не используете SSH-туннели/SOCKS-прокси." "Установите: AllowTcpForwarding no" ""
    fi

    v=$(sshd_val ClientAliveInterval); v=${v:-0}
    if [ "$v" = "0" ]; then
        res LOW ssh SSH-12 "Нет keepalive для SSH-клиентов (ClientAliveInterval 0)" \
            "Без keepalive-проверки зависший клиент продолжает занимать сессию и слот." \
            "Установите: ClientAliveInterval 300 и ClientAliveCountMax 2 - это выявляет мёртвые соединения, но не разрывает активную сессию по простою." ""
    else
        res PASS ssh SSH-12 "Keepalive SSH-клиентов настроен (${v} с)" "" "" ""
    fi

    # access restriction
    local allow; allow=$(sshd_val_all AllowUsers; sshd_val_all AllowGroups; sshd_val_all DenyUsers; sshd_val_all DenyGroups)
    if [ -z "$(trim "$allow")" ]; then
        res LOW ssh SSH-13 "Нет ограничения AllowUsers/AllowGroups" "Любая действующая локальная учётная запись может пытаться войти по SSH." \
            "Ограничьте явно: AllowGroups sshusers" ""
    else
        res PASS ssh SSH-13 "Ограничение доступа по пользователям/группам задано" "$(printf '%s' "$allow" | tr '\n' ' ' | sed 's/  */ /g')" "" ""
    fi

    # crypto strength: broken vs merely legacy
    local weak="" legacy="" alg
    for alg in $(sshd_val Ciphers | tr ',' ' '); do
        case "$alg" in
            *cbc*|*3des*|*arcfour*|*blowfish*|*des*) weak="$weak cipher:$alg" ;;
        esac
    done
    for alg in $(sshd_val MACs | tr ',' ' '); do
        case "$alg" in
            *md5*|*sha1-96*) weak="$weak mac:$alg" ;;
            hmac-sha1|umac-64*) legacy="$legacy mac:$alg" ;;
        esac
    done
    for alg in $(sshd_val KexAlgorithms | tr ',' ' '); do
        case "$alg" in group1-*|*group-exchange-sha1) weak="$weak kex:$alg" ;; esac
    done
    if [ -n "$weak" ]; then
        res HIGH ssh SSH-14 "Предлагаются взломанные алгоритмы SSH" "$(trim "$weak")" \
            "Уберите алгоритмы CBC/3DES/arcfour/MD5/96-битные MAC из Ciphers, MACs и KexAlgorithms." ""
    elif [ -n "$legacy" ]; then
        res MEDIUM ssh SSH-14 "Предлагаются устаревшие (но не взломанные) алгоритмы SSH" "$(trim "$legacy")" \
            "Предпочтительны MAC с ETM и SHA-2: hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com." ""
    else
        res PASS ssh SSH-14 "Криптография SSH современная" "шифры: $(sshd_val Ciphers | cut -c1-60)..." "" ""
    fi

    # config + host key permissions
    local perm; perm=$(file_perm /etc/ssh/sshd_config)
    if [ -n "$perm" ] && [ "${perm: -1}" != "4" ] && [ "${perm: -1}" != "0" ]; then
        res MEDIUM ssh SSH-15 "Права sshd_config: $perm" "владелец $(file_owner /etc/ssh/sshd_config)" "chmod 600 /etc/ssh/sshd_config" ""
    else
        res PASS ssh SSH-15 "Права sshd_config в норме ($perm)" "" "" ""
    fi

    local hk badkeys=""
    for hk in /etc/ssh/ssh_host_*_key; do
        [ -f "$hk" ] || continue
        perm=$(file_perm "$hk"); [ -n "$perm" ] || continue
        case "$perm" in 600|400|0) : ;; *) badkeys="$badkeys $hk($perm)" ;; esac
    done
    if [ -n "$badkeys" ]; then
        res HIGH ssh SSH-16 "Закрытые ключи хоста SSH читаемы посторонними" "$(trim "$badkeys")" \
            "chmod 600 для всех /etc/ssh/ssh_host_*_key" ""
    elif ls /etc/ssh/ssh_host_*_key >/dev/null 2>&1; then
        res PASS ssh SSH-16 "Права на ключи хоста SSH корректны" "" "" ""
    fi

    # banner
    v=$(sshd_val Banner); v=${v:-none}
    if [ "$v" = "none" ] || [ -z "$v" ]; then
        res INFO ssh SSH-17 "Нет предупреждающего баннера SSH" "Необязательно: предупреждающий баннер требуют некоторые стандарты (ISO 27001, GDPR)." \
            "Установите: Banner /etc/issue.net" ""
    else
        res PASS ssh SSH-17 "Баннер SSH настроен ($v)" "" "" ""
    fi
}

check_firewall() {
    section_on firewall || return 0
    hdr "МЕЖСЕТЕВОЙ ЭКРАН"
    local backend="" frontend="" state="" policy="" rules=""

    # ---- effective policy and rule count come from the kernel, not the frontend
    if have nft; then
        local rs; rs=$(run nft list ruleset)
        if [ -n "$rs" ]; then
            backend="nftables"
            rules=$(printf '%s\n' "$rs" | grep -cE '^\s+[a-z]')
            # the policy lives on the "type ... policy drop;" line inside the input chain block
            policy=$(printf '%s\n' "$rs" | grep -A3 -iE '^[[:space:]]*chain[[:space:]]+input\b' \
                     | grep -oiE 'policy[[:space:]]+[a-z]+' | head -1 | awk '{print $2}')
        fi
    fi
    if [ -z "$backend" ] && have iptables; then
        local pol; pol=$(run iptables -S INPUT | head -1)
        if [ -n "$pol" ]; then
            backend="iptables"
            policy=$(printf '%s' "$pol" | awk '$1=="-P"{print $3}')
            rules=$(run iptables -S | grep -c '^-A')
        fi
    fi
    [ -n "$policy" ] && state="политика input: $policy"

    # ---- which frontend manages it
    if have ufw && ufw status 2>/dev/null | grep -qw "Status: active"; then
        frontend="ufw"
        rules=$(run ufw status numbered | grep -c '^\[')
        if [ -z "$policy" ]; then
            policy=$(run ufw status verbose | awk -F: '/^Default:/{print $2}' | cut -d, -f1 | tr -d ' ')
        fi
    elif have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
        frontend="firewalld"
        policy="зона по умолчанию $(run firewall-cmd --get-default-zone)"
    else
        case "$backend" in
            nftables) frontend="nftables" ;;
            iptables) frontend="iptables" ;;
        esac
    fi
    state="$state | фронтенд: ${frontend:-нет} | правил: ${rules:-0}"
    note "бэкенд: ${backend:-нет} | $state"

    # ---- Proxmox: pve-firewall is a layer above nftables, driven by the GUI config
    if have systemctl && systemctl is-active --quiet pve-firewall 2>/dev/null; then
        if [ -z "$backend" ] || [ "${rules:-0}" -eq 0 ]; then
            res MEDIUM firewall FW-00 "pve-firewall запущен, но набор правил не загружен" \
                "Служба активна, но в ядре нет входящих правил - файрвол Datacenter/Node выключен в веб-интерфейсе." \
                "Включите файрвол в Datacenter > Firewall и задайте входящую политику drop либо остановите службу, чтобы не было ложного ощущения защиты." ""
            backend=""
        else
            note "pve-firewall: активен"
        fi
    fi

    if [ -z "$backend" ]; then
        if [ "$IS_ROOT" != "1" ]; then
            skip_check firewall FW-01 "без root нельзя прочитать правила файрвола"
        elif [ -n "$PUBLIC_PORTS" ]; then
            res CRITICAL firewall FW-01 "Файрвол на хосте не активен" "Порты открыты на всех интерфейсах: $(trim "$PUBLIC_PORTS")" \
                "Включите файрвол с запретом входящих по умолчанию: nftables, ufw enable или firewalld --permanent." ""
        else
            res MEDIUM firewall FW-01 "Файрвол на хосте не активен" "Открытых входящих портов на публичных интерфейсах не найдено, но новые службы ничем не фильтруются." \
                "Добавьте входящую политику «запрещено по умолчанию», пока очередная запущенная служба случайно не оказалась открытой." ""
        fi
        return 0
    fi

    local deny_default=0
    case "$(printf '%s' "$policy" | tr 'A-Z' 'a-z')" in
        drop|reject|deny) deny_default=1 ;;
    esac
    if [ "$deny_default" = "1" ]; then
        res PASS firewall FW-02 "Политика файрвола по умолчанию: $policy" "бэкенд: $backend, правил: $rules" "" ""
    else
        if [ -n "$PUBLIC_PORTS" ]; then
            res HIGH firewall FW-02 "Входящая политика файрвола: '${policy:-не задана}' (не drop)" \
                "бэкенд: $backend. Всё, что не разрешено явно, принимается." \
                "Задайте для цепочки input политику drop и разрешите только нужные службы." ""
        else
            res MEDIUM firewall FW-02 "Входящая политика файрвола: '${policy:-не задана}' (не drop)" "бэкенд: $backend" \
                "Задайте для цепочки input политику drop." ""
        fi
    fi

    # loopback / established sanity
    if [ "$backend" = "nftables" ]; then
        local rs; rs=$(run nft list ruleset)
        if printf '%s' "$rs" | grep -qE 'iifname "lo" accept'; then
            res PASS firewall FW-03 "Loopback явно разрешён" "" "" ""
        else
            res INFO firewall FW-03 "Нет явного правила, разрешающего loopback" "Политика drop по умолчанию может затронуть локальные службы на 127.0.0.1." "" ""
        fi
    fi

    # combined: password SSH reachable with no IPS
    local ips_active=0
    if systemctl is-active --quiet fail2ban 2>/dev/null || systemctl is-active --quiet crowdsec 2>/dev/null; then ips_active=1; fi
    if have docker && docker ps --format '{{.Names}}' 2>/dev/null | grep -qiE 'fail2ban|crowdsec'; then ips_active=1; fi

    if [ "$ips_active" = "1" ]; then
        res INFO firewall FW-05 "Обнаружена система предотвращения вторжений" "fail2ban или CrowdSec" "" ""
    else
        res INFO firewall FW-05 "Система предотвращения вторжений не обнаружена" "" ""
    fi
}

check_mac() {
    section_on mac || return 0
    hdr "МАНДАТНОЕ УПРАВЛЕНИЕ ДОСТУПОМ"
    if [ "$IS_CONTAINER" = "1" ]; then
        res INFO mac MAC-00 "Запуск внутри контейнера ($VIRT)" "Политика AppArmor/SELinux относится к хосту, а не к этому контейнеру." \
            "Состояние MAC проверяйте на хосте." ""
        return 0
    fi
    local selinux="absent" apparmor="absent"
    if have getenforce; then
        selinux=$(run getenforce)
    elif [ -f /sys/fs/selinux/enforce ]; then
        selinux=$([ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" = "1" ] && echo Enforcing || echo Permissive)
    fi
    if [ -r /sys/module/apparmor/parameters/enabled ]; then
        apparmor=$([ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = "Y" ] && echo enabled || echo disabled)
    elif have aa-status; then
        run aa-status --enabled >/dev/null 2>&1 && apparmor=enabled || apparmor=disabled
    fi

    case "$selinux" in
        Enforcing) res PASS mac MAC-01 "SELinux в режиме enforcing" "" "" ""; return 0 ;;
        Permissive) res MEDIUM mac MAC-01 "SELinux в режиме permissive" "Политика загружена, но не применяется." "setenforce 1 и закрепите в /etc/selinux/config" "" ;;
        Disabled) res MEDIUM mac MAC-01 "SELinux отключён" "" "Включите режим enforcing или используйте AppArmor." "" ;;
    esac
    case "$apparmor" in
        enabled)
            local prof=""
            if have aa-status; then
                prof=$(run aa-status | grep -E 'profiles are in' | head -1 | sed 's/^ *//')
                local enforce; enforce=$(run aa-status | grep -oE '[0-9]+ profiles are in enforce mode' | grep -oE '^[0-9]+')
                if [ "${enforce:-0}" -gt 0 ]; then
                    res PASS mac MAC-02 "AppArmor активен ($prof)" "" "" ""
                else
                    res MEDIUM mac MAC-02 "AppArmor включён, но нет профилей в режиме enforce" "" "Переведите профили ваших служб в enforce через aa-enforce." ""
                fi
            else
                res PASS mac MAC-02 "AppArmor включён" "" "" ""
            fi
            ;;
        disabled) res MEDIUM mac MAC-02 "AppArmor отключён" "Демоны не ограничены MAC на уровне ядра." "apparmor_parser -r /etc/apparmor.d/* и включите AppArmor в grub." "" ;;
        absent)
            if [ "$selinux" = "absent" ]; then
                res MEDIUM mac MAC-02 "Модуль MAC (AppArmor/SELinux) не обнаружен" "Взломанный демон ничем не ограничен." \
                    "$(pkg_install_hint apparmor apparmor-utils) && systemctl enable --now apparmor   # или включите SELinux через /etc/selinux/config" ""
            fi
            ;;
    esac
}

#  CHECKS - group B: accounts, network, exposed services, docker, filesystem

check_users() {
    section_on users || return 0
    hdr "УЧЁТНЫЕ ЗАПИСИ И АУТЕНТИФИКАЦИЯ"

    # UID 0 accounts
    local uid0; uid0=$(awk -F: '($3==0){printf "%s ", $1}' /etc/passwd 2>/dev/null)
    uid0=$(trim "$uid0")
    if [ "$uid0" = "root" ]; then
        res PASS users USR-01 "UID 0 только у root" "" "" ""
    elif [ -n "$uid0" ]; then
        res CRITICAL users USR-01 "Несколько учётных записей с UID 0" "учётные записи: $uid0" \
            "Каждая учётная запись с UID 0 - полноценный бэкдор с правами root. Удалите лишние или смените им UID." "$uid0"
    fi

    # empty passwords
    if [ "$IS_ROOT" = "1" ] && [ -r /etc/shadow ]; then
        local empties; empties=$(awk -F: '($2==""){printf "%s ", $1}' /etc/shadow 2>/dev/null | sed 's/ $//')
        if [ -n "$empties" ]; then
            res CRITICAL users USR-02 "Учётные записи с ПУСТЫМ паролем" "учётные записи: $empties" \
                "Проверьте политику PAM и SSH. Заблокируйте вход по паролю для учётных записей с входом по ключу и неиспользуемых либо задайте надёжный пароль тем, кому он нужен." "$empties"
        else
            res PASS users USR-02 "Пустых паролей в shadow нет" "" "" ""
        fi
        shadow_account_states
        local legacy_shadow unknown_shadow
        legacy_shadow=$(awk -F: '
            $2 !~ /^[!*]/ && length($2)==13 && $2 ~ /^[.\/0-9A-Za-z]+$/ {print $1}
        ' /etc/shadow 2>/dev/null)
        unknown_shadow=$(awk -F: '
            $2 != "" && $2 !~ /^[!*$]/ && !(length($2)==13 && $2 ~ /^[.\/0-9A-Za-z]+$/) {print $1}
        ' /etc/shadow 2>/dev/null)
        if [ -n "$legacy_shadow" ]; then
            res HIGH users USR-03 "Записи паролей в устаревшем формате DES" \
                "$(printf '%s\n' "$legacy_shadow" | paste -sd ' ' -)" \
                "Сбросьте пароли учётным записям, которым нужен локальный вход. Для входящих только по ключу и неиспользуемых проверьте зависимости служб и заблокируйте вход по паролю." ""
        fi
        if [ -n "$unknown_shadow" ]; then
            res INFO users USR-03 "Нераспознанный формат записи локального пароля" \
                "$(printf '%s\n' "$unknown_shadow" | paste -sd ' ' -)" \
                "Сверьте формат со стеком аутентификации хоста. Сбросьте или заблокируйте пароль, если он учётной записи больше не нужен." ""
        fi
    else
        skip_check users USR-02 "/etc/shadow недоступен для чтения (нужен root)"
    fi

    # interactive accounts without a password lock
    local shells; shells=$(awk -F: '($7!~/(nologin|false)$/){printf "%s ", $1}' /etc/passwd 2>/dev/null | sed 's/ $//')
    res DIAG users USR-04 "Учётные записи с командной оболочкой" "$shells" "" ""

    # password aging
    local maxdays; maxdays=$(awk '/^\s*PASS_MAX_DAYS/{print $2}' /etc/login.defs 2>/dev/null)
    if [ -n "$maxdays" ]; then
        if [ "$maxdays" -gt 365 ] 2>/dev/null || [ "$maxdays" -ge 99999 ] 2>/dev/null; then
            res LOW users USR-05 "PASS_MAX_DAYS=$maxdays" "Срок действия паролей не ограничен." \
                "Задайте PASS_MAX_DAYS 365 для интерактивных учётных записей (или задокументируйте причину отказа)." ""
        else
            res PASS users USR-05 "Срок действия паролей настроен (PASS_MAX_DAYS=$maxdays)" "" "" ""
        fi
    else
        skip_check users USR-05 "PASS_MAX_DAYS не задан в /etc/login.defs"
    fi

    # password quality
    local minlen="" pq
    for pq in /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf; do
        [ -r "$pq" ] || continue
        local m; m=$(grep -E '^\s*minlen\s*=' "$pq" 2>/dev/null | tail -1 | cut -d= -f2 | tr -d ' ')
        [ -n "$m" ] && minlen="$m"
    done
    if [ -n "$minlen" ] && [ "$minlen" -ge "$PASS_MIN_LEN" ] 2>/dev/null; then
        res PASS users USR-06 "Политика качества паролей: minlen=$minlen" "" "" ""
    elif [ -n "$minlen" ]; then
        res MEDIUM users USR-06 "Слабая политика паролей (minlen=$minlen)" "рекомендуется >= $PASS_MIN_LEN" \
            "Задайте minlen = $PASS_MIN_LEN и dcredit/ucredit/lcredit/ocredit в pwquality.conf." ""
    else
        res LOW users USR-06 "Нет политики качества паролей (pwquality)" "Система принимает слабые пароли локальных учётных записей." \
            "$(pkg_install_hint libpam-pwquality) и задайте minlen = $PASS_MIN_LEN в /etc/security/pwquality.conf." ""
    fi

    # sudo
    if [ ! -r /etc/sudoers ] && have sudo; then
        skip_check users USR-07 "нет доступа на чтение /etc/sudoers"
        skip_check users USR-08 "нельзя проверить конфигурацию sudoers целиком"
        skip_check users USR-09 "нет доступа на чтение /etc/sudoers"
    elif [ -r /etc/sudoers ]; then
        local nopasswd=""
        for f in /etc/sudoers /etc/sudoers.d/*; do
            [ -r "$f" ] || continue
            local m; m=$(grep -hvE '^\s*(#|$)' "$f" 2>/dev/null | grep 'NOPASSWD' )
            [ -n "$m" ] && nopasswd="$nopasswd$f: $m
"
        done
        if [ -n "$nopasswd" ]; then
            if printf '%s' "$nopasswd" | grep -qE 'NOPASSWD:[[:space:]]*(ALL[[:space:]]*$|ALL[[:space:]]*,|ALL[[:space:]]*:)'; then
                res HIGH users USR-07 "sudo NOPASSWD без ограничения команд" "$(printf '%s' "$nopasswd" | head -3)" \
                    "Проверьте действующие права через sudo -l -U <user>. Уберите лишние разрешения, ограничьте пользователя запуска, нужные команды и аргументы; изменения проверяйте через visudo." ""
            else
                res MEDIUM users USR-07 "Правила sudo NOPASSWD ограничены конкретными командами" "$(printf '%s' "$nopasswd" | head -3)" \
                    "Проверьте действующие права через sudo -l -U <user>. Обратите внимание на неограниченные аргументы, особенно у пакетных менеджеров, менеджеров служб и оболочек. Уберите лишние полномочия; изменения проверяйте через visudo." ""
            fi
        else
            res PASS users USR-07 "В проверенных файлах sudoers нет правил NOPASSWD" "/etc/sudoers и читаемые файлы в /etc/sudoers.d" "" ""
        fi
        local writable=""
        for f in /etc/sudoers /etc/sudoers.d/*; do
            [ -e "$f" ] || continue
            local p; p=$(file_perm "$f"); [ -n "$p" ] || continue
            case "$p" in 440|400|600|0) : ;; *) writable="$writable $f($p)" ;; esac
        done
        if [ -n "$writable" ]; then
            res HIGH users USR-08 "Неожиданные права на файлы sudoers" "$(trim "$writable")" \
                "chmod 440 для /etc/sudoers и /etc/sudoers.d/* (sudoers, читаемый всеми, раскрывает политику; запись для группы - путь к повышению привилегий)." ""
        else
            res PASS users USR-08 "Права на файлы sudoers корректны" "" "" ""
        fi
        local sudoers_log; sudoers_log=$(grep -hvE '^\s*(#|$)' /etc/sudoers 2>/dev/null | grep -c 'Defaults.*logfile')
        if [ "$sudoers_log" -gt 0 ]; then
            res PASS users USR-09 "Журналирование команд sudo настроено" "" "" ""
        else
            res INFO users USR-09 "Команды sudo не пишутся в отдельный файл" "В большинстве современных дистрибутивов запуски sudo попадают в journal, но отдельный журнал переживает его ротацию." \
                "Добавьте: Defaults logfile=\"/var/log/sudo.log\"" ""
        fi
    else
        skip_check users USR-07 "sudo не установлен"
    fi

    sudo_account_inventory

    # privileged group membership
    local priv=""
    for grp in sudo wheel docker lxd kvm disk adm backup; do
        local members; members=$(getent group "$grp" 2>/dev/null | cut -d: -f4)
        local gid primary
        gid=$(getent group "$grp" 2>/dev/null | cut -d: -f3)
        if [ -n "$gid" ]; then
            primary=$(awk -F: -v gid="$gid" '$4==gid {print $1}' /etc/passwd | paste -sd ',' -)
            members=$(printf '%s\n%s\n' "$members" "$primary" | tr ',' '\n' | awk 'NF && !seen[$0]++' | paste -sd ',' -)
        fi
        [ -n "$members" ] && priv="$priv $grp=$(trim "$members")"
    done
    res INFO users USR-10 "Участники привилегированных групп" "$(trim "$priv")" "Проверьте: участники docker/lxd/disk могут получить root без sudo." ""

    # SSH authorized_keys hygiene
    local ak_badperm="" ak_keys="" ak_risky=""
    local homes="/root /home"
    [ -d /var/lib ] && homes="$homes"
    while read -r ak; do
        [ -f "$ak" ] || continue
        local p own n; p=$(file_perm "$ak"); own=$(file_owner "$ak")
        n=$(grep -cvE '^\s*(#|$)' "$ak" 2>/dev/null)
        ak_keys="$ak_keys $ak($n)"
        case "$p" in 600|400) : ;; *) ak_badperm="$ak_badperm $ak($p,$own)" ;; esac
        if grep -qE 'no-pty|permitopen' "$ak" 2>/dev/null; then :; fi
        if grep -qE 'command=' "$ak" 2>/dev/null; then
            ak_risky="$ak_risky $ak(есть ключи с принудительной командой)"
        fi
    done <<EOF
$(find $homes -maxdepth 4 -name authorized_keys -type f 2>/dev/null)
EOF
    if [ -n "$ak_badperm" ]; then
        res MEDIUM users USR-11 "authorized_keys со слабыми правами" "$(trim "$ak_badperm")" \
            "chmod 600 для каждого authorized_keys; в доступный на запись файл любой локальный пользователь может добавить свой ключ." ""
    elif [ -n "$ak_keys" ]; then
        res PASS users USR-11 "Права на authorized_keys корректны" "$(trim "$ak_keys")" "" ""
    else
        res INFO users USR-11 "Файлы authorized_keys в /root и /home не найдены" "" "" ""
    fi
    if [ -n "$ak_risky" ]; then
        res INFO users USR-12 "authorized_keys с принудительными командами" "$(trim "$ak_risky")" "Убедитесь, что каждая принудительная команда всё ещё нужна." ""
    fi

    # Check owners and the actual write/read permission bits.
    local f meta mode owner group bad="" unavailable=0
    for f in /etc/passwd /etc/group /etc/shadow /etc/gshadow; do
        [ -e "$f" ] || continue
        if ! meta=$(stat -Lc '%a %u %G' "$f" 2>/dev/null); then
            unavailable=1
            continue
        fi
        read -r mode owner group <<<"$meta"
        [[ "$mode" =~ ^[0-7]{3,4}$ ]] || { unavailable=1; continue; }
        if [ "$owner" != 0 ] || (( (8#$mode & 0022) != 0 )); then
            bad+="$f mode=$mode uid=$owner group=$group"$'\n'
        elif [[ "$f" = *shadow ]] && { (( (8#$mode & 0007) != 0 )) ||
            { (( (8#$mode & 0040) != 0 )) && [[ "$group" != root && "$group" != shadow ]]; }; }; then
            bad+="$f mode=$mode uid=$owner group=$group"$'\n'
        fi
    done
    if [ -n "$bad" ]; then
        res HIGH users USR-13 "Небезопасные владелец или права на файлы учётных записей" "${bad%$'\n'}" \
            "Верните значения по умолчанию из пакета и дистрибутива. Файлы учётных записей должны принадлежать root, а хеши паролей - читаться только уполномоченными администраторами." ""
    elif [ "$unavailable" -eq 1 ]; then
        skip_check users USR-13 "не удалось проверить владельца и права всех файлов учётных записей"
    else
        res PASS users USR-13 "Владелец и права файлов учётных записей соответствуют базовым требованиям" "" "" ""
    fi

    # failed logins
    local faillog="" failcount=0
    if [ -r /var/log/auth.log ]; then
        failcount=$(grep -c "Failed password" /var/log/auth.log 2>/dev/null)
        faillog="/var/log/auth.log"
    elif [ -r /var/log/secure ]; then
        failcount=$(grep -c "Failed password" /var/log/secure 2>/dev/null)
        faillog="/var/log/secure"
    elif have journalctl; then
        failcount=$(journalctl --since "24 hours ago" 2>/dev/null | grep -cE "Failed password|Invalid user|authentication failure")
        faillog="journalctl (за 24 ч)"
    fi
    if [ -z "$faillog" ]; then
        skip_check users USR-14 "нет читаемого журнала аутентификации"
    else
        failcount=${failcount:-0}
        if [ "$failcount" -ge "$FAILLOGINS_FAIL" ]; then
            res HIGH users USR-14 "Неудачных входов: $failcount ($faillog)" "Похоже на активный перебор паролей." \
                "Убедитесь, что fail2ban/CrowdSec банит, либо ограничьте SSH по IP-адресам / только ключами." ""
        elif [ "$failcount" -ge "$FAILLOGINS_WARN" ]; then
            res MEDIUM users USR-14 "Неудачных входов: $failcount ($faillog)" "Фоновый шум выше нормы." \
                "Проверьте, какие учётные записи атакуют; отключите или заблокируйте их." ""
        else
            res PASS users USR-14 "Неудачные входы в пределах нормы ($failcount, $faillog)" "" "" ""
        fi
    fi

    # recent successful logins
    if have last; then
        res DIAG users USR-15 "Последние успешные входы" "$(run last -n 5 2>/dev/null | head -5 | tr '\n' '|')" "Убедитесь, что все входы - ваши." ""
    fi
}

check_network() {
    section_on network || return 0
    hdr "СЕТЬ И ЗАЩИТА ЯДРА"

    if [ "$IS_CONTAINER" = "1" ]; then
        note "обнаружен контейнер: значения sysctl ниже относятся к ядру ХОСТА и отсюда не меняются"
    fi

    # sysctl hardening matrix
    local dev="" ok=0 tot=0 k want got
    while read -r k want; do
        [ -z "$k" ] && continue
        got=$(sysctl_val "$k")
        [ -z "$got" ] && continue
        tot=$((tot + 1))
        case "$want" in
            ">=1")  if [ "${got:-0}" -ge 1 ] 2>/dev/null; then ok=$((ok+1)); else dev="$dev\n  $k = $got (нужно >= $want)"; fi ;;
            *)      if [ "$got" = "$want" ]; then ok=$((ok+1)); else dev="$dev\n  $k = $got (нужно $want)"; fi ;;
        esac
    done <<EOF
net.ipv4.tcp_syncookies 1
net.ipv4.conf.all.rp_filter >=1
net.ipv4.conf.default.rp_filter >=1
net.ipv4.conf.all.accept_redirects 0
net.ipv4.conf.default.accept_redirects 0
net.ipv6.conf.all.accept_redirects 0
net.ipv4.conf.all.send_redirects 0
net.ipv4.conf.all.accept_source_route 0
net.ipv6.conf.all.accept_source_route 0
net.ipv4.icmp_echo_ignore_broadcasts 1
net.ipv4.conf.all.log_martians 1
kernel.dmesg_restrict 1
kernel.kptr_restrict 1
kernel.yama.ptrace_scope >=1
fs.protected_hardlinks 1
fs.protected_symlinks 1
fs.suid_dumpable 0
kernel.unprivileged_bpf_disabled >=1
net.core.bpf_jit_harden 1
EOF
    if [ "$tot" -eq 0 ]; then
        skip_check network NET-01 "значения sysctl недоступны для чтения"
    else
        local pct=$(( ok * 100 / tot ))
        if [ "$pct" -eq 100 ]; then
            res PASS network NET-01 "Все защитные sysctl ядра заданы ($ok/$tot)" "" "" ""
        elif [ "$pct" -ge 70 ]; then
            res LOW network NET-01 "Защита ядра: $pct% ($ok/$tot)" "$(printf '%b' "$dev")" \
                "Добавьте недостающие строки в /etc/sysctl.d/99-hardening.conf и выполните sysctl --system." ""
        else
            res MEDIUM network NET-01 "Защита ядра: $pct% ($ok/$tot)" "$(printf '%b' "$dev")" \
                "Примените защитный drop-in для sysctl: /etc/sysctl.d/99-hardening.conf" ""
        fi
    fi

    # forwarding
    local fwd; fwd=$(sysctl_val net.ipv4.ip_forward)
    if [ "$fwd" = "1" ]; then
        if [ "$IS_CONTAINER" = "1" ] || have docker || have podman || grep -qiE 'kubernetes|kubelet' /proc/1/cmdline 2>/dev/null; then
            res INFO network NET-02 "IP-форвардинг включён (ожидаемо для хоста с контейнерами/маршрутизатора)" "" \
                "Убедитесь, что файрвол фильтрует транзитный трафик." ""
        else
            res MEDIUM network NET-02 "IPv4-форвардинг включён без роли контейнерного хоста/маршрутизатора" "net.ipv4.ip_forward = 1" \
                "При взломе хост станет готовым маршрутизатором между сетями. Задайте net.ipv4.ip_forward = 0." ""
        fi
    else
        res PASS network NET-02 "IPv4-форвардинг отключён" "" "" ""
    fi

    # IPv6 router advertisements
    if [ -e /proc/sys/net/ipv6/conf/all/accept_ra ]; then
        local ra; ra=$(sysctl_val net.ipv6.conf.all.accept_ra)
        if [ "$ra" = "1" ]; then
            res LOW network NET-03 "IPv6 принимает объявления маршрутизаторов (RA)" "Поддельное RA в сегменте может перенаправить ваш трафик." \
                "Задайте net.ipv6.conf.all.accept_ra = 0 на сервере, который не является IPv6-маршрутизатором." ""
        else
            res PASS network NET-03 "Объявления маршрутизаторов IPv6 игнорируются" "" "" ""
        fi
    fi

    # promiscuous interfaces (bridge ports and bridges are legitimately promisc)
    local prom="" line
    while read -r line; do
        local ifn; ifn=$(printf '%s' "$line" | grep -oE '^[0-9]+: [^:@]+' | sed 's/^[0-9]*: //')
        [ -z "$ifn" ] && continue
        [ -d "/sys/class/net/$ifn/bridge" ] && continue          # it is a bridge itself
        printf '%s' "$line" | grep -q 'master' && continue        # it is a bridge port
        prom="$prom $ifn"
    done <<EOF
$(run ip link | grep -i 'PROMISC')
EOF
    if [ -n "$(trim "$prom")" ]; then
        res MEDIUM network NET-04 "Интерфейсы в неразборчивом режиме (promiscuous) вне моста" "$(trim "$prom")" \
            "Promiscuous-режим вне моста/бонда - классический признак руткита-сниффера." ""
    else
        res PASS network NET-04 "Неожиданных promiscuous-интерфейсов нет" "" "" ""
    fi

    # rpcbind / portmapper
    if printf '%s\n' "$LISTEN_ROWS" | grep -qE '^udp [^ ]+ 111 '; then
        res LOW network NET-05 "rpcbind (portmapper) слушает на всех адресах" "Локальный порт 111 привязан ко всем адресам (wildcard)." \
                "Отключите rpcbind, если не раздаёте NFS: systemctl disable --now rpcbind.socket rpcbind" ""
    fi
}

check_ports() {
    section_on ports || return 0
    hdr "СЛУШАЮЩИЕ СЛУЖБЫ"
    if [ "$SOCKETS_COLLECTED" != 1 ]; then
        skip_check ports PRT-00 "не удалось прочитать слушающие сокеты TCP и UDP через ss"
        return 0
    fi

    if [ -z "$NON_LOOPBACK_PORTS" ]; then
        res PASS ports PRT-01 "Нет сокетов, слушающих не-loopback адреса" "" "" ""
    else
        local n; n=$(printf '%s' "$NON_LOOPBACK_PORTS" | wc -w)
        res DIAG ports PRT-01 "Портов, слушающих не-loopback адреса: $n" \
            "$(trim "$NON_LOOPBACK_PORTS")" "" ""
    fi
    if [ -n "$LISTENER_DETAILS" ]; then
        res DIAG ports PRT-02 "Слушающие сокеты (TCP и UDP)" "${LISTENER_DETAILS%$'\n'}" \
            "Wildcard - это адрес привязки, а не подтверждение доступности извне. Неизвестный процесс может означать нехватку прав." ""
    fi

    collect_exposed
    local sensitive
    sensitive=$(awk -v ports="$DANGEROUS_PORTS" '
        BEGIN {n=split(ports,p); for(i=1;i<=n;i++) watched[p[i]]=1}
        $1=="tcp" && $4!="LOCAL" && ($3 in watched) {
            binding = ($4=="PUBLIC" ? "все адреса" : ($4=="LINK" ? "link-local" : "конкретный адрес"))
            print $1, $2 ":" $3, "(" binding ")"
        }
    ' <<<"$LISTEN_ROWS")
    if [ -n "$EXPOSED_DANGEROUS" ]; then
        res HIGH ports PRT-03 "Порты баз данных или служб управления слушают на всех адресах" \
            "$sensitive" \
            "Определите службу-владельца каждого порта и проверьте ограничения доступа для IPv4 и IPv6. Ограничьте адрес привязки или источники в файрволе только нужными клиентами." ""
    elif [ -n "$sensitive" ]; then
        res INFO ports PRT-03 "Порты баз данных или служб управления привязаны к конкретным адресам" \
            "$sensitive" \
            "Проверьте службу-владельца каждого порта и убедитесь, что интерфейс и источники в файрволе соответствуют её клиентам." ""
    else
        res PASS ports PRT-03 "На проверенных портах баз данных и управления нет не-loopback TCP-сокетов" \
            "Проверенные порты: $(trim "$DANGEROUS_PORTS")" "" ""
    fi

}

check_docker() {
    section_on docker || return 0
    hdr "КОНТЕЙНЕРЫ"
    if ! have docker && ! have podman; then
        skip_check docker DKR-00 "среда выполнения контейнеров не установлена"
        return 0
    fi
    local runtime="docker"; have docker || runtime="podman"
    if ! $runtime info >/dev/null 2>&1; then
        skip_check docker DKR-00 "демон $runtime недоступен (нет прав или не запущен)"
        return 0
    fi

    # socket permissions
    local sock=/var/run/docker.sock
    if [ -S "$sock" ]; then
        local p own; p=$(file_perm "$sock"); own=$(file_owner "$sock")
        if [ "${p: -1}" = "6" ] || [ "${p: -1}" = "7" ]; then
            res CRITICAL docker DKR-01 "docker.sock доступен всем" "$sock: права $p ($own)" \
                "Любой локальный пользователь может стать root через Docker API. Выполните chmod 660 и добавьте доверенных пользователей в группу docker." ""
        else
            res PASS docker DKR-01 "Права docker.sock в норме" "$sock: права $p ($own)" "" ""
        fi
    fi

    # privileged / dangerous containers
    if have docker; then
        local ids; ids=$(run docker ps -q)
        local priv="" hostpid="" hostnet="" sockmount=""
        local id
        for id in $ids; do
            local inspect; inspect=$(run docker inspect "$id")
            [ -z "$inspect" ] && continue
            local name; name=$(printf '%s' "$inspect" | grep -oE '"Name": "[^"]+"' | head -1 | cut -d'"' -f4)
            printf '%s' "$inspect" | grep -qE '"Privileged": true' && priv="$priv $name"
            printf '%s' "$inspect" | grep -qE '"PidMode": "host"' && hostpid="$hostpid $name"
            printf '%s' "$inspect" | grep -qE '"NetworkMode": "host"' && hostnet="$hostnet $name"
            printf '%s' "$inspect" | grep -qE '/var/run/docker\.sock' && sockmount="$sockmount $name"
        done
        [ -n "$(trim "$priv")" ] && res HIGH docker DKR-02 "Запущены привилегированные контейнеры" "$(trim "$priv")" \
            "Привилегированный контейнер равен root на хосте. Уберите --privileged и выдайте только нужные capabilities." ""
        [ -n "$(trim "$sockmount")" ] && res HIGH docker DKR-03 "Контейнеры с примонтированным docker.sock" "$(trim "$sockmount")" \
            "Проверьте, каким демоном Docker управляет сокет и какие нагрузки имеют к нему доступ. Уберите монтирование там, где оно не нужно, или вынесите раннер на отдельный демон." ""
        [ -n "$(trim "$hostpid")" ] && res MEDIUM docker DKR-04 "Контейнеры в PID-пространстве хоста" "$(trim "$hostpid")" \
            "Процессы хоста видны изнутри, и им можно посылать сигналы." ""
        [ -n "$(trim "$hostnet")" ] && res INFO docker DKR-05 "Контейнеры в сетевом пространстве хоста" "$(trim "$hostnet")" \
            "Открытые ими порты открыты прямо на хосте." ""
        if [ -z "$(trim "$priv$sockmount")" ]; then
            res PASS docker DKR-06 "Нет привилегированных контейнеров и примонтированного docker.sock" "$(run docker ps --format '{{.Names}}' | tr '\n' ' ')" "" ""
        fi
    fi
}

package_owner() {
    local path="$1" alias result=""
    case "$PKG" in
        apt)
            result=$(dpkg-query -S "$path" 2>/dev/null)
            if [ -z "$result" ]; then
                case "$path" in
                    /usr/bin/*|/usr/sbin/*|/usr/lib/*)
                        alias=${path#/usr}
                        result=$(dpkg-query -S "$alias" 2>/dev/null) ;;
                esac
            fi
            result=${result%%: *} ;;
        dnf|zypper) result=$(rpm -qf --qf '%{NAME}' "$path" 2>/dev/null) || result="" ;;
        apk)
            result=$(apk info --who-owns "$path" 2>/dev/null) || result=""
            result=${result##* is owned by } ;;
        pacman) result=$(pacman -Qoq "$path" 2>/dev/null) || result="" ;;
    esac
    printf '%s' "${result:-нет владельца или неизвестно}"
}

privileged_files() {
    if [ "$IS_ROOT" != 1 ] || ! have findmnt; then
        skip_check fs FSS-03 "нужны root и findmnt для инвентаризации SUID/SGID"
        return
    fi
    local mount_info mount fs opts mode uid gid file owner entries="" flagged="" unpackaged="" errors=0
    local -a mounts=()
    if ! mount_info=$(findmnt -rn -o TARGET,FSTYPE,OPTIONS 2>/dev/null); then
        skip_check fs FSS-03 "не удалось прочитать список монтирований"
        return
    fi
    while read -r mount fs opts; do
        case "$fs" in
            ext[234]|xfs|btrfs|overlay|zfs|f2fs|jfs|reiserfs|bcachefs|ufs|squashfs) ;;
            *) continue ;;
        esac
        case ",$opts," in *,nosuid,*) continue ;; esac
        mount=$(printf '%b' "$mount")
        case "$mount" in /proc/*|/sys/*|/dev/*|/run/*|/var/lib/docker/*|/var/lib/containers/*|/var/lib/containerd/*|/var/lib/kubelet/*|/snap/*) continue ;; esac
        mounts+=("$mount")
    done <<<"$mount_info"
    if [ "${#mounts[@]}" -eq 0 ]; then
        skip_check fs FSS-03 "нет поддерживаемых локальных ФС с включённым suid"
        return
    fi
    while IFS= read -r -d '' mode && IFS= read -r -d '' uid && IFS= read -r -d '' gid && IFS= read -r -d '' file; do
        if [ -z "$mode" ]; then errors=1; continue; fi
        owner=$(package_owner "$file")
        entries+="$mode uid=$uid gid=$gid | $owner | $file"$'\n'
        if [ "$owner" = "нет владельца или неизвестно" ]; then
            unpackaged+="$mode uid=$uid gid=$gid | $file"$'\n'
        fi
        if (( (8#$mode & 0002) != 0 )) || { (( (8#$mode & 0020) != 0 )) && [ "$gid" != 0 ]; }; then
            flagged+="$mode uid=$uid gid=$gid | $owner | $file"$'\n'
        fi
    done < <(
        find "${mounts[@]}" -xdev \
            \( -path /var/lib/docker -o -path /var/lib/containers -o -path /var/lib/containerd -o -path /var/lib/kubelet -o -path /snap \) -prune -o \
            -type f \( -perm -4000 -o -perm -2000 \) -printf '%m\0%U\0%G\0%p\0' 2>/dev/null \
            || printf '\0\0\0\0'
    )
    if [ -n "$flagged" ]; then
        res HIGH fs FSS-03 "SUID/SGID-файлы, доступные на запись не-root группам или остальным" "${flagged%$'\n'}" \
            "Проверьте пакет и ожидаемого владельца, уберите лишние права на запись и снимите set-ID биты с файлов, которым они не нужны." ""
    elif [ "$errors" = 1 ]; then
        skip_check fs FSS-03 "поиск set-ID файлов дал неполный результат"
    else
        res PASS fs FSS-03 "В проверенных локальных путях нет доступных на запись SUID/SGID-файлов" "" "" ""
    fi
    res DIAG fs FSS-09 "Перечень SUID- и SGID-файлов" "${entries%$'\n'}" \
        "Охват: поддерживаемые локальные ФС с включённым suid. Хранилища контейнеров исключены. Файлы не из пакетов проверьте по отдельности." ""

    if [ -n "$unpackaged" ]; then
        res INFO fs FSS-11 "Set-ID файлы без подтверждённого пакета-владельца" "${unpackaged%$'\n'}" \
            "Сверьте локально установленные set-ID файлы с ожидаемым состоянием." ""
    fi

    if ! have getcap; then
        skip_check fs FSS-10 "getcap недоступен"
        return
    fi
    local caps="" cap_record cap_file cap_error=0
    while IFS= read -r cap_record; do
        [ -n "$cap_record" ] || continue
        if [ "$cap_record" = "__NIXSEC_SCAN_ERROR__" ]; then cap_error=1; continue; fi
        cap_file="${cap_record% cap_*}"
        owner=$(package_owner "$cap_file")
        caps+="$owner | $cap_record"$'\n'
    done < <(
        find "${mounts[@]}" -xdev \
            \( -path /var/lib/docker -o -path /var/lib/containers -o -path /var/lib/containerd -o -path /var/lib/kubelet -o -path /snap \) -prune -o \
            -type f -exec getcap -n {} + 2>/dev/null || printf '__NIXSEC_SCAN_ERROR__\n'
    )
    if [ -n "$caps" ]; then
        res DIAG fs FSS-10 "Перечень файловых capabilities" "${caps%$'\n'}" \
            "Проверьте наборы capabilities и убедитесь, что файл, владелец и пакет ожидаемы." ""
    elif [ "$cap_error" = 1 ]; then
        skip_check fs FSS-10 "поиск capabilities выполнен не полностью"
    else
        res DIAG fs FSS-10 "В проверенных путях файловых capabilities нет" "" "" ""
    fi
}

check_filesystem() {
    section_on fs || return 0
    hdr "ФАЙЛОВАЯ СИСТЕМА И ЦЕЛОСТНОСТЬ"

    # mount options
    local mp opts bad=""
    for mp in /tmp /var/tmp /dev/shm; do
        opts=$(awk -v m="$mp" '$2==m{print $4}' /proc/mounts 2>/dev/null | head -1)
        [ -z "$opts" ] && continue
        case "$opts" in *noexec*) : ;; *) bad="$bad $mp(нет noexec)" ;; esac
        case "$opts" in *nosuid*) : ;; *) bad="$bad $mp(нет nosuid)" ;; esac
    done
    if [ -n "$(trim "$bad")" ]; then
        res MEDIUM fs FSS-01 "Общедоступные на запись точки монтирования без noexec/nosuid" "$(trim "$bad")" \
            "Злоумышленники размещают полезную нагрузку в /tmp и /dev/shm. Монтируйте с noexec,nosuid,nodev (или через mount-юнит systemd)." ""
    else
        res PASS fs FSS-01 "Общедоступные на запись точки монтирования имеют noexec/nosuid" "" "" ""
    fi

    # executables staged in tmp
    local staged; staged=$(find /tmp /var/tmp /dev/shm -xdev -maxdepth 3 -type f \( -perm -u+x -o -name '*.sh' -o -name '*.py' -o -name '*.pl' \) 2>/dev/null | head -12)
    if [ -n "$staged" ]; then
        res MEDIUM fs FSS-02 "Исполняемые файлы/скрипты в общедоступных на запись каталогах" "$(printf '%s' "$staged" | head -6 | tr '\n' '|')" \
            "Проверьте легитимность каждого - именно здесь живут майнеры и дропперы." ""
    else
        res PASS fs FSS-02 "В /tmp, /var/tmp, /dev/shm нет исполняемых файлов" "" "" ""
    fi

    privileged_files

    # world-writable files in /etc
    local ww; ww=$(find /etc -xdev -type f -perm -0002 2>/dev/null | head -10)
    if [ -n "$ww" ]; then
        res HIGH fs FSS-04 "Файлы в /etc, доступные на запись всем" "$(printf '%s' "$ww" | tr '\n' '|')" \
            "Их может изменить любой локальный пользователь - прямой путь к root." ""
    else
        res PASS fs FSS-04 "В /etc нет файлов, доступных на запись всем" "" "" ""
    fi

    # ld.so.preload - classic rootkit hook
    if [ -s /etc/ld.so.preload ]; then
        res CRITICAL fs FSS-05 "/etc/ld.so.preload не пуст" "$(cat /etc/ld.so.preload 2>/dev/null | head -3 | tr '\n' '|')" \
            "Это признак пользовательского руткита (libprocesshider и подобных), если только вы не настроили это сами." ""
    else
        res PASS fs FSS-05 "/etc/ld.so.preload чист" "" "" ""
    fi

    # processes running from deleted or temp binaries
    if [ "$IS_ROOT" = "1" ]; then
        local del; del=$(ls -l /proc/[0-9]*/exe 2>/dev/null | grep '(deleted)' | sed 's/.*-> //' | sort -u | head -8)
        if [ -n "$del" ]; then
            res MEDIUM fs FSS-06 "Процессы, запущенные из удалённого бинарника" "$(printf '%s' "$del" | tr '\n' '|')" \
                "Обычно это служба, обновлённая без перезапуска; изредка - бинарник, удалённый для сокрытия." ""
        else
            res PASS fs FSS-06 "Нет процессов, запущенных из удалённого бинарника" "" "" ""
        fi
        local tmpexec; tmpexec=$(ls -l /proc/[0-9]*/exe 2>/dev/null | grep -oE '/(tmp|dev/shm|var/tmp)/[^ ]+' | sort -u | head -6)
        if [ -n "$tmpexec" ]; then
            res HIGH fs FSS-07 "Процессы, запущенные из общедоступного на запись пути" "$(printf '%s' "$tmpexec" | tr '\n' '|')" \
                "Разберитесь немедленно - легитимные демоны из /tmp не запускаются." ""
        fi
    else
        skip_check fs FSS-06 "нужен root для проверки /proc/*/exe"
    fi

    # package database integrity
    if have debsums && [ "$IS_ROOT" = "1" ]; then
        local ds; ds=$(run debsums -c 2>/dev/null | head -10)
        if [ -n "$ds" ]; then
            res MEDIUM fs FSS-08 "Изменённые файлы установленных пакетов (debsums)" "$(printf '%s' "$ds" | tr '\n' '|')" \
                "Правки конфигов - норма; неожиданно изменённые бинарники/библиотеки - признак компрометации." ""
        else
            res PASS fs FSS-08 "Контрольные суммы файлов пакетов в порядке (debsums)" "" "" ""
        fi
    else
        skip_check fs FSS-08 "debsums/rpm -Va недоступны"
    fi
}

#  CHECKS - group C: persistence, logging, secrets, certificates

check_persistence() {
    section_on persistence || return 0
    hdr "АВТОЗАПУСК И ЗАКРЕПЛЕНИЕ"

    # cron permissions
    local bad="" d
    for d in /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron; do
        [ -e "$d" ] || continue
        local p own; p=$(file_perm "$d"); own=$(file_owner "$d")
        # group/other write access is the problem
        local oth=${p: -1}
        case "$oth" in 2|3|6|7) bad="$bad $d($p,$own)" ;; esac
    done
    if [ -n "$(trim "$bad")" ]; then
        res HIGH persistence PST-01 "Путь cron доступен на запись не-root" "$(trim "$bad")" \
            "Любой локальный пользователь может добавить задание cron и при следующем запуске выполнить код от root. chmod go-w." ""
    else
        res PASS persistence PST-01 "Конфигурация cron недоступна на запись не-root" "" "" ""
    fi

    # cron entries summary
    local crons; crons=$( { ls /etc/cron.d 2>/dev/null; crontab -l 2>/dev/null | sed 's/^/(текущий пользователь) /'; } | head -8 | tr '\n' '|')
    res DIAG persistence PST-02 "Перечень заданий cron" "${crons:-в /etc/cron.d записей нет}" "Проверьте, нет ли незнакомых заданий." ""

    # startup scripts
    bad=""
    for f in /etc/rc.local /etc/rc.local.conf /etc/init.d /etc/profile /etc/bash.bashrc /etc/profile.d /etc/environment; do
        [ -e "$f" ] || continue
        local p; p=$(file_perm "$f")
        local oth=${p: -1}
        case "$oth" in 2|3|6|7) bad="$bad $f($p)" ;; esac
    done
    if [ -n "$(trim "$bad")" ]; then
        res HIGH persistence PST-03 "Файл автозапуска доступен на запись не-root" "$(trim "$bad")" \
            "Выполнение кода от root при следующей загрузке. chmod go-w." ""
    else
        res PASS persistence PST-03 "Скрипты автозапуска недоступны на запись не-root" "" "" ""
    fi

    # Root shell startup files
    if [ ! -x /root ]; then
        skip_check persistence PST-04 "нет доступа к файлам в /root"
    else
        local perm_unreadable=0
        bad=""
        for f in /root/.bashrc /root/.profile /root/.bash_profile; do
            [ -e "$f" ] || [ -L "$f" ] || continue
            local p
            if ! p=$(stat -Lc '%a' "$f" 2>/dev/null) || ! [[ "$p" =~ ^[0-7]{3,4}$ ]]; then
                perm_unreadable=1
                continue
            fi
            if (( (8#$p & 0022) != 0 )); then
                bad="$bad $f($p)"
            fi
        done
        if [ -n "$bad" ]; then
            res MEDIUM persistence PST-04 "Файл инициализации оболочки root доступен на запись группе/остальным" "$(trim "$bad")" \
                "Проверьте владельца и уберите у перечисленных файлов право записи для группы и остальных." ""
        elif [ "$perm_unreadable" = 1 ]; then
            skip_check persistence PST-04 "не удалось определить права всех файлов оболочки root"
        else
            res PASS persistence PST-04 "Файлы инициализации оболочки root недоступны на запись группе/остальным" "" "" ""
        fi
    fi

    # systemd units and timers
    if have systemctl; then
        bad=""
        for f in /etc/systemd/system/*.service /etc/systemd/system/*.timer /lib/systemd/system/*.service; do
            [ -e "$f" ] || continue
            local p; p=$(file_perm "$f")
            local oth=${p: -1}
            case "$oth" in 2|3|6|7) bad="$bad $f($p)" ;; esac
        done
        if [ -n "$(trim "$bad")" ]; then
            res HIGH persistence PST-05 "Юнит-файл systemd доступен на запись не-root" "$(trim "$bad")" \
                "systemctl daemon-reload && systemctl start <unit> = root. Верните 644 root:root." ""
        else
            res PASS persistence PST-05 "Юнит-файлы systemd недоступны на запись не-root" "" "" ""
        fi
        local timers; timers=$(run systemctl list-timers --no-legend --no-pager | awk '{print $NF}' | grep -v '^$' | head -6 | tr '\n' '|')
        res DIAG persistence PST-06 "Активные таймеры systemd" "${timers:-нет}" "Таймеры - легитимный, но удобный для злоупотреблений способ закрепления." ""
    fi

    # PAM integrity
    bad=""
    for f in /etc/pam.d/*; do
        [ -e "$f" ] || continue
        local p; p=$(file_perm "$f")
        local oth=${p: -1}
        case "$oth" in 2|3|6|7) bad="$bad $f($p)" ;; esac
    done
    if [ -n "$(trim "$bad")" ]; then
        res HIGH persistence PST-07 "Конфигурация PAM доступна на запись не-root" "$(trim "$bad")" \
            "Одна добавленная строка pam_permit.so отключает все пароли. chmod go-w." ""
    else
        res PASS persistence PST-07 "Конфигурация PAM недоступна на запись не-root" "" "" ""
    fi

    # kernel modules autoload
    bad=""
    for d in /etc/modules-load.d /etc/modprobe.d; do
        [ -d "$d" ] || continue
        local oth; oth=$(stat -c '%a' "$d")
        case "${oth: -1}" in 2|3|6|7) bad="$bad $d($oth)" ;; esac
    done
    if [ -n "$(trim "$bad")" ]; then
        res MEDIUM persistence PST-08 "Конфигурация модулей ядра доступна на запись не-root" "$(trim "$bad")" "" "chmod go-w." ""
    fi
    if have lsmod; then
        local mods; mods=$(run lsmod | awk 'NR>1{print $1}' | grep -icE '^(rootkit|diamorphine|reptile|jynx|azazel)' )
        if [ "${mods:-0}" -gt 0 ]; then
            res CRITICAL persistence PST-09 "Загружен модуль ядра известного руткита" "" "Изолируйте хост и переустановите систему." ""
        fi
    fi
}

check_logging() {
    section_on logging || return 0
    hdr "ЖУРНАЛЫ И АУДИТ"

    if systemctl is-active --quiet auditd 2>/dev/null; then
        local rules; rules=$(run auditctl -l 2>/dev/null | grep -c '^ ')
        if [ "${rules:-0}" -gt 0 ]; then
            res PASS logging LOG-01 "auditd работает, правил: $rules" "" "" ""
        else
            res LOW logging LOG-01 "auditd работает, но правила не загружены" "Фактически ничего не аудируется." \
                "Добавьте правила для /etc/passwd, /etc/shadow, /etc/sudoers, повышения привилегий и настроек входа." ""
        fi
    else
        res MEDIUM logging LOG-01 "auditd не запущен" "Нет аудита на уровне системных вызовов - восстановление картины инцидента превращается в гадание." \
            "$(pkg_install_hint auditd audispd-plugins) && systemctl enable --now auditd" ""
    fi

    # journald persistence
    local storage; storage=$(run systemctl show -p Storage --value journald 2>/dev/null)
    [ -z "$storage" ] && storage=$(grep -hE '^\s*Storage=' /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf 2>/dev/null | tail -1 | cut -d= -f2)
    case "$(printf '%s' "$storage" | tr 'A-Z' 'a-z')" in
        persistent) res PASS logging LOG-02 "Хранилище journald постоянное" "" "" "" ;;
        *) res MEDIUM logging LOG-02 "Хранилище journald: '${storage:-volatile}'" "Журналы теряются при перезагрузке - вместе со следами произошедшего." \
            "Задайте Storage=persistent в /etc/systemd/journald.conf.d/ и создайте /var/log/journal." "" ;;
    esac

    # remote logging
    if grep -qrE '^\s*[^#].*@\s*[0-9]' /etc/rsyslog.conf /etc/rsyslog.d/ 2>/dev/null; then
        res PASS logging LOG-03 "Пересылка syslog на удалённый сервер настроена" "" "" ""
    else
        res LOW logging LOG-03 "Нет пересылки журналов на удалённый сервер" "Взломанный хост может стереть свои локальные журналы." \
            "Пересылайте на удалённый сборщик (rsyslog omni, Vector, Loki) по TLS." ""
    fi

    # log rotation
    if [ -f /etc/logrotate.conf ]; then
        res PASS logging LOG-04 "logrotate настроен" "" "" ""
    else
        res LOW logging LOG-04 "logrotate не установлен" "Журналы будут расти, пока не заполнят диск." "$(pkg_install_hint logrotate)" ""
    fi

    # sudo/auth log presence
    if [ -f /var/log/auth.log ] || [ -f /var/log/secure ] || have journalctl; then
        res PASS logging LOG-05 "События аутентификации записываются" "" "" ""
    else
        res MEDIUM logging LOG-05 "Нет читаемого журнала аутентификации" "Историю входов проверить невозможно." \
            "Установите rsyslog или включите постоянное хранилище journald." ""
    fi
}

mode_has_bits() {
    local mode="$1" mask="$2"
    [[ "$mode" =~ ^[0-7]{1,4}$ ]] && (( (8#$mode & mask) != 0 ))
}

check_secrets() {
    section_on secrets || return 0
    hdr "ОТКРЫТЫЕ СЕКРЕТЫ"
    local scan_roots="/root /home /etc /srv /opt /var/www"

    # world-readable private keys: match on content, not on a *.pem name
    local keys="" kf
    while read -r kf; do
        [ -f "$kf" ] || continue
        [ -L "$kf" ] && continue
        local kp; kp=$(file_perm "$kf")
        mode_has_bits "$kp" 0004 || continue
        if grep -qE 'BEGIN (RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY' "$kf" 2>/dev/null; then
            keys="$keys $kf($kp)"
        elif printf '%s' "$kf" | grep -qE '/(id_rsa|id_ed25519|id_ecdsa|id_dsa|id_xmss)$'; then
            keys="$keys $kf($kp)"
        fi
    done <<EOF
$(find $scan_roots -xdev -maxdepth 5 -type f \
    \( -name 'id_rsa' -o -name 'id_ed25519' -o -name 'id_ecdsa' -o -name 'id_dsa' \
       -o -name '*.pem' -o -name '*.key' -o -name '*.pfx' -o -name '*.p12' \) \
    -not -name '*.pub' 2>/dev/null | head -200)
EOF
    if [ -n "$(trim "$keys")" ]; then
        res HIGH secrets SEC-01 "Файлы закрытых ключей читаемы всеми" "$(trim "$keys")" \
            "chmod 600. Если у этих файлов когда-либо были слабые права, перевыпустите пару ключей." ""
    else
        res PASS secrets SEC-01 "В типовых местах нет закрытых ключей, читаемых всеми" "проверены *.pem/*.key/*.p12/id_* в $scan_roots" "" ""
    fi

    # credential dotfiles
    local credfiles="" f
    for f in /root/.netrc /root/.git-credentials /root/.npmrc /root/.pypirc /root/.docker/config.json; do
        [ -f "$f" ] || continue
        local p; p=$(file_perm "$f")
        mode_has_bits "$p" 0044 && credfiles="$credfiles $f($p)"
    done
    for f in /home/*/.netrc /home/*/.git-credentials /home/*/.npmrc; do
        [ -f "$f" ] || continue
        local p; p=$(file_perm "$f")
        mode_has_bits "$p" 0044 && credfiles="$credfiles $f($p)"
    done
    if [ -n "$(trim "$credfiles")" ]; then
        res HIGH secrets SEC-02 "Файл с учётными данными читаем группой или остальными" "$(trim "$credfiles")" \
            "chmod 600 и перевыпустите хранящийся в нём токен." ""
    else
        res PASS secrets SEC-02 "Dot-файлы с учётными данными закрыты" "" "" ""
    fi

    # .env files with secrets, group/other readable
    local envs=""
    while read -r f; do
        [ -f "$f" ] || continue
        local p; p=$(file_perm "$f")
        mode_has_bits "$p" 0044 || continue
        if grep -qiE '(PASS|SECRET|TOKEN|KEY|PASSWORD|API)[A-Z_]*\s*=' "$f" 2>/dev/null; then
            envs="$envs $f($p)"
        fi
    done <<EOF
$(find $scan_roots -xdev -maxdepth 4 -name '.env' -type f 2>/dev/null | head -25)
EOF
    if [ -n "$(trim "$envs")" ]; then
        res MEDIUM secrets SEC-03 "Файлы .env с похожими на секреты значениями читаемы группой или остальными" "$(trim "$envs")" \
            "chmod 600 и не держите конфигурацию приложений в общедоступных путях." ""
    else
        res PASS secrets SEC-03 "Файлов .env со слабыми правами не найдено" "" "" ""
    fi

    # legacy r-commands
    local legacy; legacy=$(find / -xdev -maxdepth 4 \( -name 'shosts' -o -name 'shosts.equiv' -o -name 'hosts.equiv' -o -name '.rhosts' \) -type f 2>/dev/null | head -5)
    if [ -n "$legacy" ]; then
        res HIGH secrets SEC-04 "Найдены файлы доверия устаревших r-команд" "$(printf '%s' "$legacy" | tr '\n' '|')" \
            "Удалите их - это механизм доверия без аутентификации." ""
    else
        res PASS secrets SEC-04 "Устаревших файлов доверия хостам нет" "" "" ""
    fi

    # world-readable files containing a private key block under /etc
    local leaked; leaked=$(grep -rlE 'BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY' /etc 2>/dev/null | head -5)
    local leakbad=""
    for f in $leaked; do
        local p; p=$(file_perm "$f")
        mode_has_bits "$p" 0004 && leakbad="$leakbad $f($p)"
    done
    if [ -n "$(trim "$leakbad")" ]; then
        res MEDIUM secrets SEC-05 "Блок закрытого ключа в читаемом конфигурационном файле" "$(trim "$leakbad")" "Перенесите в хранилище секретов или chmod 600." ""
    fi
}

check_certs() {
    section_on certs || return 0
    hdr "СЕРТИФИКАТЫ"
    if ! have openssl; then
        skip_check certs CRT-00 "openssl не установлен"
        return 0
    fi
    local f cert ends expiry remaining days
    local total=0 checked=0 expiring="" expired=""
    local now; now=$(date +%s)
    while IFS= read -r -d '' f; do
        if [ "$total" -ge 60 ]; then break; fi
        total=$((total + 1))
        cert=$(openssl x509 -in "$f" -noout -enddate -ext basicConstraints 2>/dev/null) || continue
        if [[ "$cert" == *CA:TRUE* ]]; then continue; fi
        ends=$(sed -n 's/^notAfter=//p' <<<"$cert")
        [ -n "$ends" ] || continue
        expiry=$(date -d "$ends" +%s 2>/dev/null) || continue
        checked=$((checked + 1))
        remaining=$((expiry - now))
        if [ "$remaining" -le 0 ]; then
            expired+="${expired:+$'\n'}$f (истёк: $ends)"
        elif [ "$remaining" -lt "$((CERT_WARN_DAYS * 86400))" ]; then
            days=$(((remaining + 86399) / 86400))
            expiring+="${expiring:+$'\n'}$f (осталось дн.: $days)"
        fi
    done < <(find /etc/ssl /etc/letsencrypt /etc/nginx /etc/apache2 /etc/pki /etc/haproxy \
        -maxdepth 4 \( -path /etc/ssl/certs -o -path /etc/pki/ca-trust -o -path /etc/pki/tls/certs/ca-bundle.crt -o -path /etc/letsencrypt/archive \) -prune -o \
        \( -type f -o -type l \) \( -name '*.crt' -o -name '*.pem' -o -name '*.cer' \) -print0 2>/dev/null)
    if [ -n "$expired" ]; then
        res MEDIUM certs CRT-01 "Найдены просроченные конечные сертификаты" "$expired" \
            "Проверьте, используются ли перечисленные файлы. Продлите сертификат, перезагрузите службу и проверьте, какой сертификат она отдаёт." ""
    elif [ -n "$expiring" ]; then
        res MEDIUM certs CRT-01 "Конечные сертификаты скоро истекают" "$expiring" \
            "Проверьте, используются ли перечисленные файлы, и убедитесь, что продление пройдёт до истечения срока." ""
    elif [ "$checked" -eq 0 ]; then
        skip_check certs CRT-01 "в проверенных путях нет читаемых конечных сертификатов"
    else
        res PASS certs CRT-01 "У проверенных конечных сертификатов срок не истекает" \
            "проверено сертификатов: $checked; порог предупреждения - $CERT_WARN_DAYS дн. до истечения" "" ""
    fi
}



# Severity mix as a pure-SVG doughnut: one arc per level, gaps between them,
# the total in the middle. No scripts or external assets.
GAP=1.8
donut_svg() {
    local total=$(( ${SEV_COUNT[CRITICAL]} + ${SEV_COUNT[HIGH]} + ${SEV_COUNT[MEDIUM]} \
                   + ${SEV_COUNT[LOW]} ))
    local data=""
    [ "${SEV_COUNT[CRITICAL]}" -gt 0 ] && data="$data ${SEV_COUNT[CRITICAL]}:#f85149"
    [ "${SEV_COUNT[HIGH]}"    -gt 0 ] && data="$data ${SEV_COUNT[HIGH]}:#f29b62"
    [ "${SEV_COUNT[MEDIUM]}"  -gt 0 ] && data="$data ${SEV_COUNT[MEDIUM]}:#e6ba55"
    [ "${SEV_COUNT[LOW]}"     -gt 0 ] && data="$data ${SEV_COUNT[LOW]}:#75aeff"

    printf '<svg class="donut" viewBox="3 3 36 36" role="img" aria-label="находок по уровням: %d">' "$total"
    printf '<circle class="trk" cx="21" cy="21" r="15.9155"/>'
    if [ "$total" -gt 0 ]; then
        # each arc is shortened by GAP and centred in its slot, so neighbouring
        # levels are separated by a visible break, not only by colour
        printf '%s' "$data" | tr ' ' '\n' | grep . | awk -v tot="$total" -v gap="$GAP" '
            { split($0, a, ":"); p[NR] = a[1] * 100 / tot; c[NR] = a[2] }
            END {
                cum = 0
                for (i = 1; i <= NR; i++) {
                    arc_gap = (gap < p[i] * 0.22 ? gap : p[i] * 0.22)
                    d = p[i] - arc_gap
                    off = (25 - cum - arc_gap / 2) % 100; if (off < 0) off += 100
                    printf "<circle stroke=\"%s\" cx=\"21\" cy=\"21\" r=\"15.9155\" stroke-dasharray=\"%.3f %.3f\" stroke-dashoffset=\"%.3f\"/>\n", c[i], d, 100 - d, off
                    cum += p[i]
                }
            }'
    fi
    printf '<text class="dv" x="21" y="21.3">%d</text>' "$total"
    printf '<text class="dl" x="21" y="25.3">НАХОДОК</text></svg>'
}

#  REDACT - mask account names and addresses, and omit sensitive diagnostics.
declare -A REDACT_MAP=()

redact_build_map() {
    REDACT_MAP=()
    local u n=0
    for u in $(awk -F: '$3>=1000 && $3!=65534 {print $1}' /etc/passwd 2>/dev/null | sort -u); do
        [[ "$u" =~ ^[a-zA-Z0-9_-]+$ ]] || continue
        n=$((n+1))
        REDACT_MAP[$u]="user_$n"
    done
}

redact_str() {
    local s="$1" u
    [ -n "$s" ] || return 0
    s=$(printf '%s' "$s" | sed -E 's/\[([0-9a-fA-F.:]+)(%[[:alnum:]_.-]+)?\]/[ip6]/g; s/([0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F]{0,4}(%[[:alnum:]_.-]+)?/[ip6]/g; s/([0-9]{1,3}\.){3}[0-9]{1,3}/[ip]/g')
    for u in "${!REDACT_MAP[@]}"; do
        [ -n "$u" ] || continue
        s=$(printf '%s' "$s" | sed "s/\b${u}\b/${REDACT_MAP[$u]}/g")
    done
    printf '%s' "$s"
}

#  SCORING
SCORE=0; GRADE=""; PENALTY=0; VERDICT=""; GRADE_NOTE=""

plural() { # plural <count> <one> <few> <many>  ->  "1 проблема" / "3 проблемы" / "5 проблем"
    local m10=$(( $1 % 10 )) m100=$(( $1 % 100 ))
    if [ "$m10" -eq 1 ] && [ "$m100" -ne 11 ]; then printf '%s %s' "$1" "$2"
    elif [ "$m10" -ge 2 ] && [ "$m10" -le 4 ] && { [ "$m100" -lt 12 ] || [ "$m100" -gt 14 ]; }; then printf '%s %s' "$1" "$3"
    else printf '%s %s' "$1" "$4"; fi
}

compute_score() {
    # Coverage: only checks that produced a verdict count as coverage.
    # DIAG lines and INFO notes are report entries, not evidence of a check.
    CHECKS_VERDICT=$(( ${SEV_COUNT[CRITICAL]} + ${SEV_COUNT[HIGH]} + ${SEV_COUNT[MEDIUM]} \
                     + ${SEV_COUNT[LOW]} + ${SEV_COUNT[PASS]} ))
    CHECKS_TOTAL=$((CHECKS_VERDICT + CHECKS_SKIP))
    CHECKS_NOTES=${SEV_COUNT[INFO]}
    CHECKS_DIAGS=${SEV_COUNT[DIAG]}

    # Penalty model: CRITICAL 12, HIGH 4, MEDIUM 1, LOW 0.25.
    # INFO and DIAG never score.
    PENALTY=$(awk -v c="${SEV_COUNT[CRITICAL]}" -v h="${SEV_COUNT[HIGH]}" \
                  -v m="${SEV_COUNT[MEDIUM]}" -v l="${SEV_COUNT[LOW]}" \
                  'BEGIN{ printf "%d", c*12 + h*4 + m*1 + l*0.25 + 0.5 }')
    SCORE=$(( 100 - PENALTY ))
    [ "$SCORE" -lt 0 ] && SCORE=0

    if   [ "$SCORE" -ge 95 ]; then GRADE="A+"
    elif [ "$SCORE" -ge 88 ]; then GRADE="A "
    elif [ "$SCORE" -ge 80 ]; then GRADE="A-"
    elif [ "$SCORE" -ge 72 ]; then GRADE="B+"
    elif [ "$SCORE" -ge 64 ]; then GRADE="B "
    elif [ "$SCORE" -ge 56 ]; then GRADE="B-"
    elif [ "$SCORE" -ge 48 ]; then GRADE="C+"
    elif [ "$SCORE" -ge 40 ]; then GRADE="C "
    elif [ "$SCORE" -ge 30 ]; then GRADE="D "
    else GRADE="F "; fi

    # a single critical caps the grade - a clean-looking box with a root backdoor is not a B
    if   [ "${SEV_COUNT[CRITICAL]}" -gt 0 ] && [[ "$GRADE" < "C" ]]; then
        GRADE="C "; GRADE_NOTE="оценка ограничена C: критических находок - ${SEV_COUNT[CRITICAL]}"
    fi

    local c=${SEV_COUNT[CRITICAL]} h=${SEV_COUNT[HIGH]} m=${SEV_COUNT[MEDIUM]} l=${SEV_COUNT[LOW]}
    if   [ "$c" -gt 0 ]; then VERDICT="Найдено: $(plural "$c" 'критическая проблема' 'критические проблемы' 'критических проблем') - устраните в первую очередь."
    elif [ "$h" -gt 0 ]; then VERDICT="Критических нет, но нужно исправить сейчас: $(plural "$h" 'проблема высокого риска' 'проблемы высокого риска' 'проблем высокого риска')."
    elif [ "$m" -gt 0 ]; then VERDICT="Проблем высокого риска нет; осталось усилить защиту: $(plural "$m" 'пункт' 'пункта' 'пунктов')."
    elif [ "$l" -gt 0 ]; then VERDICT="Защита в хорошем состоянии - осталось лишь: $(plural "$l" 'низкоприоритетное замечание' 'низкоприоритетных замечания' 'низкоприоритетных замечаний')."
    else                      VERDICT="Исправлять нечего. Только информационные заметки."
    fi
}

# indices sorted by severity rank then id
sorted_indices() {
    local i
    for (( i=0; i<F_N; i++ )); do
        printf '%s %s\n' "${SEV_RANK[${F_SEV[$i]}]}" "$i"
    done | sort -n -k1,1 -k2,2 | awk '{print $2}'
}

# detail text of one check by id, empty if the check produced nothing
detail_of() {
    local i
    for (( i=0; i<F_N; i++ )); do
        [ "${F_ID[$i]}" = "$1" ] && { printf '%s' "${F_DETAIL[$i]}"; return 0; }
    done
    printf ''
}

bar() { # bar <percent> <width>
    local pct=$1 w=$2 filled out="" n
    [ "$pct" -lt 0 ] && pct=0
    [ "$pct" -gt 100 ] && pct=100
    filled=$(( pct * w / 100 ))
    for (( n=0; n<w; n++ )); do
        if [ $n -lt $filled ]; then out="${out}█"; else out="${out}░"; fi
    done
    printf '%s' "$out"
}

render_banner() {
    printf '%b' "$C_BOLD$C_CYAN"
    cat <<'NIXSEC_LOGO'
 _   _  ___  __  __  ____   _____   ____
| \ | ||_ _| \ \/ / / ___| | ____| / ___|
|  \| | | |   \  /  \___ \ |  _|  | |
| |\  | | |   /  \   ___) || |___ | |___
|_| \_||___| /_/\_\ |____/ |_____| \____|
NIXSEC_LOGO
    printf '%b  v%s by %s\n\n' "$C_RESET" "$NIXSEC_VERSION" "$NIXSEC_AUTHOR"
}

render_summary() {
    local col
    if   [ "$SCORE" -ge 80 ]; then col="$C_GREEN"
    elif [ "$SCORE" -ge 60 ]; then col="$C_YELLOW"
    elif [ "$SCORE" -ge 40 ]; then col="$C_MAGENTA"
    else col="$C_RED"; fi

    say ""
    say "  ${C_BOLD}${HOSTN}${C_RESET} ${C_DIM}${OS_NAME} · ядро ${KERNEL} · ${VIRT} · ${PKG} · $([ "$IS_ROOT" = 1 ] && echo root || echo "uid $(id -u)")${C_RESET}"
    say "  ${C_DIM}${AUDIT_TIME} · вердиктов: ${CHECKS_VERDICT} (пропущено: ${CHECKS_SKIP}) · диагностика: ${CHECKS_DIAGS} · заметок: ${CHECKS_NOTES} · ${SECTIONS_LABEL}${C_RESET}"
    printf '  Пройдено проверок: %b%d%b/%d\n' "$C_GREEN" "${SEV_COUNT[PASS]}" "$C_RESET" "$CHECKS_TOTAL"

    say ""
    printf '  %b%s%b  %b%3d/100%b  %bОЦЕНКА %s%b %b%s%b\n' "$col" "$(bar "$SCORE" 34)" "$C_RESET" \
        "$col" "$SCORE" "$C_RESET" "$col" "$(trim "$GRADE")" "$C_RESET" "$C_DIM" "$GRADE_NOTE" "$C_RESET"
    printf '  %bКРИТ%b %d  %bВЫС%b %d  %bСРЕД%b %d  %bНИЗК%b %d  %bОК%b %d  %bДИАГ%b %d\n' \
        "$C_RED" "$C_RESET" "${SEV_COUNT[CRITICAL]}" \
        "$C_RED" "$C_RESET" "${SEV_COUNT[HIGH]}" \
        "$C_YELLOW" "$C_RESET" "${SEV_COUNT[MEDIUM]}" \
        "$C_BLUE" "$C_RESET" "${SEV_COUNT[LOW]}" \
        "$C_GREEN" "$C_RESET" "${SEV_COUNT[PASS]}" \
        "$C_CYAN" "$C_RESET" "${SEV_COUNT[DIAG]}"
    say "  ${C_BOLD}ИТОГ${C_RESET} ${col}${VERDICT}${C_RESET}"

    # one compact facts line - capacity and exposure, never scored
    local facts="" d id val
    for d in "SYS-04 диск" "SYS-05 память" "SYS-06 нагрузка" "UPD-01 обновления" "PRT-01 порты"; do
        id=${d%% *}; label=${d#* }
        val=$(detail_of "$id")
        [ -z "$val" ] && continue
        val=$(printf '%s' "$val" | tr -s ' ' | awk '{ if (NF>6) { for(i=1;i<=6;i++) printf "%s ", $i; printf "(+%d)", NF-6 } else printf "%s", $0 }')
        facts="${facts}${facts:+ · }${C_CYAN}${label}${C_RESET} ${val}"
    done
    [ -n "$facts" ] && say "  ${C_DIM}${facts}${C_RESET}"

    # what to fix first: CRITICAL and HIGH only, the rest is in the report
    local idx shown=0
    while read -r idx; do
        case "${F_SEV[$idx]}" in CRITICAL|HIGH) : ;; *) continue ;; esac
        if [ "$shown" = "0" ]; then
            say ""
            say "  ${C_BOLD}ИСПРАВИТЬ В ПЕРВУЮ ОЧЕРЕДЬ${C_RESET} ${C_DIM}(КРИТ и ВЫС)${C_RESET}"
        fi
        local c; c=$(sev_color "${F_SEV[$idx]}")
        printf '  %b%-5s%b %b%s%b %s\n' "$c" "${SEV_LABEL[${F_SEV[$idx]}]}" "$C_RESET" "$C_BOLD" "${F_ID[$idx]}" "$C_RESET" "${F_TITLE[$idx]}"
        [ -n "${F_FIX[$idx]}" ] && printf "        ${C_DIM}-> %s${C_RESET}\n" "${F_FIX[$idx]}"
        shown=$((shown + 1))
    done < <(sorted_indices)
    if [ "$shown" = "0" ]; then
        say ""
        say "  ${C_GREEN}Критических и высоких находок нет.${C_RESET}"
    fi
    local rest=$(( ${SEV_COUNT[MEDIUM]} + ${SEV_COUNT[LOW]} ))
    [ "$rest" -gt 0 ] && say "  ${C_DIM}Менее приоритетных пунктов: ${rest}; подробности и способы исправления - в отчёте.${C_RESET}"
    say ""
}

#  RENDER - JSON
render_json() {
    local out="$1" i first=1 dfirst=1
    {
        printf '{\n'
        printf '  "tool": "NixSec",\n'
        printf '  "version": "%s",\n  "author": "%s",\n' "$NIXSEC_VERSION" "$NIXSEC_AUTHOR"
        printf '  "limited_privileges": %s,\n' "$([ "$IS_ROOT" = 1 ] && echo false || echo true)"
        printf '  "generated": "%s",\n' "$(json_escape "$AUDIT_TIME")"
        printf '  "host": {"hostname": "%s", "os": "%s", "os_id": "%s", "kernel": "%s", "virt": "%s", "pkg": "%s", "container": %s, "uid": %s},\n' \
            "$(json_escape "$HOSTN")" "$(json_escape "$OS_NAME")" "$(json_escape "$OS_ID")" \
            "$(json_escape "$KERNEL")" "$(json_escape "$VIRT")" "$(json_escape "$PKG")" \
            "$([ "$IS_CONTAINER" = 1 ] && echo true || echo false)" "$(id -u)"
        printf '  "score": %d,\n  "grade": "%s",\n  "penalty": %d,\n' "$SCORE" "$(trim "$GRADE")" "$PENALTY"
        printf '  "grade_note": "%s",\n' "$(json_escape "$GRADE_NOTE")"
        printf '  "verdict": "%s",\n' "$(json_escape "$VERDICT")"
        printf '  "checks_run": %d,\n  "checks_skipped": %d,\n  "coverage": { "verdicts": %d, "diagnostics": %d, "notes": %d, "skipped": %d, "redacted": %s, "passed": %d, "total": %d },\n' \
            "$CHECKS_VERDICT" "$CHECKS_SKIP" "$CHECKS_VERDICT" "$CHECKS_DIAGS" "$CHECKS_NOTES" "$CHECKS_SKIP" \
            "$([ "$REDACT" = 1 ] && echo true || echo false)" "${SEV_COUNT[PASS]}" "$CHECKS_TOTAL"
        printf '  "counts": {"CRITICAL": %d, "HIGH": %d, "MEDIUM": %d, "LOW": %d, "INFO": %d, "PASS": %d, "DIAG": %d},\n' \
            "${SEV_COUNT[CRITICAL]}" "${SEV_COUNT[HIGH]}" "${SEV_COUNT[MEDIUM]}" \
            "${SEV_COUNT[LOW]}" "${SEV_COUNT[INFO]}" "${SEV_COUNT[PASS]}" "${SEV_COUNT[DIAG]}"
        printf '  "listening": {"total": %d, "non_loopback": "%s", "public": "%s", "dangerous_public": "%s"},\n' \
            "$(wc -w <<<"$LISTEN_PORTS")" "$(json_escape "$(trim "$NON_LOOPBACK_PORTS")")" \
            "$(json_escape "$(trim "$PUBLIC_PORTS")")" "$(json_escape "$EXPOSED_DANGEROUS")"
        printf '  "updates": {"total": %s, "security": %s, "method": "%s"},\n' "${UPD_TOTAL:-0}" "${UPD_SECURITY:-0}" "$(json_escape "${UPD_METHOD:-n/a}")"
        printf '  "findings": [\n'
        while read -r i; do
            case "${F_SEV[$i]}" in CRITICAL|HIGH|MEDIUM|LOW) : ;; *) continue ;; esac
            [ $first -eq 0 ] && printf ',\n'
            first=0
            printf '    {"id": "%s", "severity": "%s", "section": "%s", "title": "%s", "detail": "%s", "remediation": "%s", "evidence": "%s"}' \
                "$(json_escape "${F_ID[$i]}")" "${F_SEV[$i]}" "$(json_escape "${F_SEC[$i]}")" \
                "$(json_escape "${F_TITLE[$i]}")" "$(json_escape "${F_DETAIL[$i]}")" \
                "$(json_escape "${F_FIX[$i]}")" "$(json_escape "${F_EV[$i]}")"
        done < <(sorted_indices)
        printf '\n  ],\n'
        printf '  "diagnostics": [\n'
        while read -r i; do
            [ "${F_SEV[$i]}" = "DIAG" ] || continue
            [ $dfirst -eq 0 ] && printf ',\n'
            dfirst=0
            printf '    {"id": "%s", "section": "%s", "title": "%s", "detail": "%s"}' \
                "$(json_escape "${F_ID[$i]}")" "$(json_escape "${F_SEC[$i]}")" \
                "$(json_escape "${F_TITLE[$i]}")" "$(json_escape "${F_DETAIL[$i]}")"
        done < <(sorted_indices)
        printf '\n  ]\n}\n'
    } > "$out"
}

#  RENDER - Markdown
html_escape() {
    local s="$1"
    # bash 5.2+ expands an unescaped & in a ${var//pat/repl} replacement as the
    # matched text, so every literal & in the replacement must be backslash-escaped.
    s=${s//&/\&amp;}; s=${s//</\&lt;}; s=${s//>/\&gt;}
    printf '%s' "$s"
}

md_cell() { local s; s=$(printf '%s' "$1" | tr '\n' ' ' | sed 's/|/\\|/g'); printf '%s' "${s:0:240}"; }

render_md() {
    local out="$1" i
    {
        printf '# Аудит безопасности NixSec · v%s, автор %s\n\n' "$NIXSEC_VERSION" "$NIXSEC_AUTHOR"
        if [ "$IS_ROOT" != 1 ]; then
            printf '> **Ограниченный охват (UID %s).** %s\n\n' "$(id -u)" "$LIMITED_COVERAGE_NOTE"
        fi
        printf '| | |\n|---|---|\n'
        printf '| Хост | `%s` |\n' "$HOSTN"
        printf '| ОС | %s (ядро %s) |\n' "$OS_NAME" "$KERNEL"
        printf '| Окружение | %s, %s |\n' "$VIRT" "$PKG"
        printf '| Проверено | %s от имени %s |\n' "$AUDIT_TIME" "$([ "$IS_ROOT" = 1 ] && echo root || echo "uid $(id -u)")"
        printf '| Проверки | вердиктов: %d, пропущено: %d, диагностика: %d, заметок: %d |\n\n' "$CHECKS_VERDICT" "$CHECKS_SKIP" "$CHECKS_DIAGS" "$CHECKS_NOTES"
        printf '## Балл: **%d / 100** - оценка **%s**\n\n' "$SCORE" "$(trim "$GRADE")"
        printf '%s\n\n' "$VERDICT"
        printf '| КРИТ | ВЫС | СРЕД | НИЗК | ОК | ИНФО |\n|---|---|---|---|---|---|\n'
        printf '| %d | %d | %d | %d | %d | %d |\n\n' \
            "${SEV_COUNT[CRITICAL]}" "${SEV_COUNT[HIGH]}" "${SEV_COUNT[MEDIUM]}" \
            "${SEV_COUNT[LOW]}" "${SEV_COUNT[PASS]}" "${SEV_COUNT[INFO]}"
        printf '## Находки безопасности\n\n'
        printf '| ID | Уровень | Находка | Подробности |\n|---|---|---|---|\n'
        while read -r i; do
            case "${F_SEV[$i]}" in CRITICAL|HIGH|MEDIUM|LOW) : ;; *) continue ;; esac
            printf '| %s | **%s** | %s | %s |\n' "${F_ID[$i]}" "${F_SEV[$i]}" \
                "$(html_escape "${F_TITLE[$i]}")" "$(md_cell "${F_DETAIL[$i]}")"
        done < <(sorted_indices)
        printf '\n## План устранения\n\n'
        while read -r i; do
            case "${F_SEV[$i]}" in CRITICAL|HIGH|MEDIUM|LOW) : ;; *) continue ;; esac
            printf '### %s %s - %s\n\n' "${F_SEV[$i]}" "${F_ID[$i]}" "${F_TITLE[$i]}"
            [ -n "${F_DETAIL[$i]}" ] && printf '```\n%s\n```\n' "$(printf '%s' "${F_DETAIL[$i]}" | head -8)"
            [ -n "${F_FIX[$i]}" ] && printf '**Решение:** %s\n\n' "${F_FIX[$i]}"
        done < <(sorted_indices)
        printf '## Диагностика системы\n\n_На балл не влияет - ресурсы и инвентаризация._\n\n'
        printf '| ID | Параметр | Значение |\n|---|---|---|\n'
        while read -r i; do
            [ "${F_SEV[$i]}" = "DIAG" ] || continue
            printf '| %s | %s | %s |\n' "${F_ID[$i]}" "$(md_cell "${F_TITLE[$i]}")" "$(md_cell "${F_DETAIL[$i]}")"
        done < <(sorted_indices)
        printf '\n## Информация\n\n'
        while read -r i; do
            [ "${F_SEV[$i]}" = "INFO" ] || continue
            printf -- '- `%s` %s - %s\n' "${F_ID[$i]}" "${F_TITLE[$i]}" "$(md_d=$(printf '%s' "${F_DETAIL[$i]}" | tr '\n' ' '); printf '%s' "${md_d:0:160}")"
        done < <(sorted_indices)
        printf '\n## Пройденные проверки (%d/%d)\n\n' "${SEV_COUNT[PASS]}" "$CHECKS_TOTAL"
        while read -r i; do
            [ "${F_SEV[$i]}" = "PASS" ] || continue
            printf -- '- `%s` %s\n' "${F_ID[$i]}" "${F_TITLE[$i]}"
        done < <(sorted_indices)
        printf '\n---\n*Создано NixSec %s - аудит только на чтение, состояние системы не менялось.*\n' "$NIXSEC_VERSION"
    } > "$out"
}

#  RENDER - HTML: summary bubble, findings table, then details and fixes
render_html() {
    local out="$1" i sev lbl
    local scolor="#22c55e" vcolor="#22c55e"
    [ "$SCORE" -lt 80 ] && scolor="#eab308"
    [ "$SCORE" -lt 60 ] && scolor="#f97316"
    [ "$SCORE" -lt 40 ] && scolor="#ef4444"
    # the verdict accent follows the worst thing found, not the score bucket
    [ "${SEV_COUNT[LOW]}" -gt 0 ]      && vcolor="#539bf5"
    [ "${SEV_COUNT[MEDIUM]}" -gt 0 ]   && vcolor="#d29922"
    [ "${SEV_COUNT[HIGH]}" -gt 0 ]     && vcolor="#db6d28"
    [ "${SEV_COUNT[CRITICAL]}" -gt 0 ] && vcolor="#f85149"
    {
cat <<'HTML_HEAD'
<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NixSec</title>
<style>
:root{--bg:#0d1117;--card:#161b22;--line:#2b3340;--fg:#e6edf3;--dim:#8b949e;
--crit:#f85149;--high:#db6d28;--med:#d29922;--low:#539bf5;--info:#8b949e;--pass:#3fb950}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;padding:18px 14px 40px}
.wrap{max-width:1000px;margin:0 auto}
h1{font-size:15px;letter-spacing:.22em;margin:0}
.sub{color:var(--dim);font-size:11.5px;letter-spacing:.04em;margin-top:2px}
.grid{display:grid;grid-template-columns:340px 1fr;gap:12px;margin:14px 0 0}
@media(max-width:820px){.grid{grid-template-columns:1fr}}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px}
.grid .card:first-child{display:flex;flex-direction:column;justify-content:center}
.donut{width:214px;height:214px;display:block;margin:0 auto}
.donut circle{fill:none;stroke-width:3}
.donut .trk{stroke:#21262d}
.donut .dv{font-size:5.4px;font-weight:700;text-anchor:middle;font-family:inherit}
.donut .dl{font-size:2px;fill:var(--dim);text-anchor:middle;letter-spacing:.16em;font-family:inherit}
.legend{margin:12px auto 0;font-size:11.5px;display:flex;justify-content:center;gap:12px;flex-wrap:wrap}
.legend i{display:inline-block;width:8px;height:8px;border-radius:2px;margin-right:6px}
.legend span{white-space:nowrap}
.legend b{font-weight:700;margin-left:4px}
.verdict{margin-top:11px;padding:9px 12px;border-radius:9px;background:#ffffff08;
border-left:3px solid var(--sc);font-size:13px}
h2{font-size:11px;letter-spacing:.18em;text-transform:uppercase;color:var(--dim);
margin:22px 0 8px;border-bottom:1px solid var(--line);padding-bottom:5px}
table{width:100%;border-collapse:collapse;font-size:12.5px}
td,th{padding:4px 8px;border-bottom:1px solid #21262d;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{color:var(--dim);font-size:10px;letter-spacing:.12em;text-transform:uppercase;font-weight:400}
tr.C{border-left:3px solid var(--crit)}tr.H{border-left:3px solid var(--high)}
tr.M{border-left:3px solid var(--med)}tr.L{border-left:3px solid var(--low)}
td.s{font-weight:700;white-space:nowrap}
.C td.s{color:#fff;background:#000}.H td.s{color:var(--high)}
.M td.s{color:var(--med)}.L td.s{color:var(--low)}
td.id{color:var(--dim);white-space:nowrap}
details{border:1px solid var(--line);border-radius:7px;background:var(--card);
padding:6px 11px;margin-bottom:6px}
td details{border:0;padding:0;background:none;margin:0}
td details summary{color:var(--fg)}
summary{cursor:pointer;font-size:12.5px;outline:none}
summary b{white-space:nowrap}
.CC{color:var(--crit)}.HH{color:var(--high)}.MM{color:var(--med)}.LL{color:var(--low)}
pre{margin:8px 0 0;background:#010409;border:1px solid var(--line);border-radius:5px;
padding:7px 9px;font-size:11.5px;white-space:pre-wrap;word-break:break-word;color:#adbac7;
max-height:320px;overflow:auto}
.fix{margin:8px 0 2px;font-size:12px;color:#7ee787}
.fix::before{content:'РЕШЕНИЕ: ';font-weight:700}
footer{margin-top:22px;color:var(--dim);font-size:11px;border-top:1px solid var(--line);padding-top:10px}

/* Report layout */
:root{--dim:#a5afbd;--high:#f29b62;--med:#e6ba55;--low:#75aeff}
body{background:radial-gradient(ellipse at 85% 0,#172333 0,transparent 38rem) var(--bg)}
h1{font:750 23px/1.2 system-ui,sans-serif;letter-spacing:.09em}
.grade-note{margin-top:9px;color:var(--crit);font-size:12px}
.findings-table thead{background:var(--card)}
.findings-table th{padding-block:8px}
.findings-table td{padding-block:6px}
.findings-table tr:has(details[open]){background:#ffffff05}
.findings-table summary{font-size:13px}
.empty-state{padding:14px;color:var(--dim)}
.more-panel>summary .meta{color:var(--dim);font-size:12px}
.wrap{max-width:1100px}
.grid{grid-template-columns:minmax(275px,.87fr) minmax(0,1.66fr);gap:14px;margin-top:18px}
.card{padding:19px 20px}
.grid .overview{align-self:start;justify-content:flex-start;text-align:left}
.card-title{border:0;margin:0;padding:0;color:var(--fg);font:700 16px/1.3 system-ui,sans-serif;letter-spacing:0;text-transform:none}
.overview .donut{display:block;width:min(100%,268px);height:auto;aspect-ratio:1;margin:15px auto 0}
.overview .dv{fill:var(--fg);font-size:7.5px}
.overview .dl{font-size:2.45px}
.overview .legend{margin:12px auto 0;gap:7px 11px}
.assessment{display:grid;grid-template-columns:1.25fr .8fr;gap:15px;align-items:center;border-top:1px solid var(--line);padding-top:12px;margin-top:13px}
.assessment span,.server dt{display:block;color:var(--dim);font:650 11px/1.3 system-ui,sans-serif;letter-spacing:.08em;text-transform:uppercase}
.assessment strong{font:750 40px/1.08 system-ui,sans-serif;letter-spacing:-.06em}
.score-block small{color:var(--dim);font-size:14px;margin-left:3px}
.server h3{margin:14px 0 8px;font:650 13px/1.3 system-ui,sans-serif;color:var(--fg)}
.fact-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:7px;margin:10px 0 0}
.fact-grid div{min-width:0;background:#ffffff05;border:1px solid var(--line);border-radius:7px;padding:6px 9px}
.fact-grid:first-of-type{grid-template-columns:repeat(4,minmax(0,1fr))}
.fact-grid dd{margin:4px 0 0;overflow-wrap:anywhere}
.server .verdict{margin-top:13px}
html{scrollbar-gutter:stable}
.findings-table{width:100%;table-layout:fixed}
.findings-table .severity-col{width:68px}
.findings-table .id-col{width:76px}
.findings-table td:last-child{overflow-wrap:anywhere}
summary:focus-visible{outline:2px solid #9ec9ff;outline-offset:2px;border-radius:3px}
.more-panel{padding:0;background:var(--card);margin-bottom:8px}
.more-panel>summary{padding:9px 12px}
.more-panel[open]>summary{border-bottom:1px solid var(--line)}
.more-panel>summary:focus-visible{outline-offset:-3px}
.more-list{margin:0;padding:3px 12px 6px;list-style:none}
.more-row{display:grid;grid-template-columns:minmax(160px,30%) minmax(0,1fr);gap:12px;padding:7px 0;align-items:baseline}
.more-row+.more-row,.more-list>.socket-details,.more-list>.socket-details+.more-row{border-top:1px solid var(--line)}
.more-row>span:last-child{min-width:0;overflow-wrap:anywhere}
.more-label{font-weight:650;color:var(--dim)}
.more-list.notes .more-row,.more-list.passed .more-row,.more-list.skipped .more-row{grid-template-columns:65px minmax(0,1fr)}
.more-list.passed .more-row{padding:5px 0}
.coverage-warning{margin-top:14px;padding:10px 13px;border:1px solid #78602e;border-left:4px solid var(--med);border-radius:8px;background:#e6ba5512}
.coverage-warning strong{display:block;color:#ffd477}
.coverage-warning span{display:block;margin-top:3px;color:var(--fg)}
.pass-count{color:var(--pass);font-weight:750}
.more-list>.socket-details{padding:6px 0}
.socket-details details{border:0;background:none;margin:0;padding:0}
.inventory-scroll{overflow:auto;max-height:360px;margin-top:7px}
.socket-table{min-width:360px;table-layout:fixed}
.socket-table th{position:sticky;top:0;background:var(--card)}
.socket-table th:first-child{width:7ch}
.socket-table th:nth-child(3){width:11ch}
@media(max-width:560px){.more-list.diagnostics .more-row{grid-template-columns:minmax(0,1fr);gap:2px}.more-label{overflow-wrap:anywhere}}
@media(max-width:950px){.fact-grid:first-of-type{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:740px){.grid{grid-template-columns:1fr}.overview .donut{width:min(100%,252px)}.card{padding:15px}.fact-grid:first-of-type{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:440px){.fact-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.server .verdict{font-size:12px}.findings-table .severity-col{width:53px}.findings-table .id-col{width:62px}.findings-table td{padding-inline:5px}}

</style></head><body><div class="wrap">
HTML_HEAD
        printf '<h1>NIXSEC</h1><div class="sub">АУДИТ БЕЗОПАСНОСТИ LINUX · v%s, автор %s · %s</div>' \
            "$NIXSEC_VERSION" "$NIXSEC_AUTHOR" "$(html_escape "$AUDIT_TIME")"
        if [ "$IS_ROOT" != 1 ]; then
            printf '<div class="coverage-warning"><strong>Ограниченный охват · без root (UID %s)</strong><span>%s</span></div>' \
                "$(id -u)" "$(html_escape "$LIMITED_COVERAGE_NOTE")"
        fi
        printf '<div class="grid"><div class="card overview"><h2 class="card-title">Находки по уровням</h2>'
        donut_svg
        printf '<div class="legend">'
        printf '<span><i style="background:var(--crit)"></i>КРИТ<b>%d</b></span>' "${SEV_COUNT[CRITICAL]}"
        printf '<span><i style="background:var(--high)"></i>ВЫС<b>%d</b></span>' "${SEV_COUNT[HIGH]}"
        printf '<span><i style="background:var(--med)"></i>СРЕД<b>%d</b></span>' "${SEV_COUNT[MEDIUM]}"
        printf '<span><i style="background:var(--low)"></i>НИЗК<b>%d</b></span>' "${SEV_COUNT[LOW]}"
        printf '</div><div class="assessment">'
        if [ "$CHECKS_VERDICT" -gt 0 ]; then
            printf '<div class="score-block"><span>Балл</span><div><strong>%d</strong><small>/100</small></div></div>' "$SCORE"
            local grade_color="$scolor"
            [ -z "$GRADE_NOTE" ] || grade_color="#f85149"
            printf '<div class="grade-block" style="--grade-color:%s"><span>Оценка</span><strong>%s</strong></div></div>' \
                "$grade_color" "$(html_escape "$(trim "$GRADE" | sed 's/-/−/')")"
            [ -z "$GRADE_NOTE" ] || printf '<div class="grade-note">%s</div>' "$(html_escape "$GRADE_NOTE")"
        else
            printf '<p class="empty-state">Нет завершённых проверок для оценки.</p></div>'
        fi
        printf '</div><div class="card server"><h2 class="card-title">Сводка по серверу</h2>'
        local pports pmore
        if [ "$SOCKETS_COLLECTED" != 1 ]; then
            pports="Неизвестно"
            pmore=""
        else
            pports=$(awk 'NF {for(i=1;i<=NF && i<=6;i++) printf "%s%s", (i>1 ? " " : ""), $i}' <<<"$NON_LOOPBACK_PORTS")
            pports="${pports:-Нет}"
            pmore=$(awk 'NF>6{print NF-6}' <<<"$NON_LOOPBACK_PORTS")
        fi
        printf '<dl class="fact-grid">'
        printf '<div><dt>Хост</dt><dd>%s · %s</dd></div>' "$(html_escape "$HOSTN")" "$([ "$IS_ROOT" = 1 ] && echo root || echo "uid $(id -u)")"
        printf '<div><dt>ОС</dt><dd>%s</dd></div>' "$(html_escape "$OS_NAME")"
        printf '<div><dt>Ядро</dt><dd>%s</dd></div>' "$(html_escape "$KERNEL")"
        printf '<div><dt>Окружение</dt><dd>%s · %s</dd></div></dl>' "$(html_escape "$VIRT")" "$(html_escape "$PKG")"
        printf '<h3>Ресурсы</h3><dl class="fact-grid">'
        local disk memory load
        disk=$(detail_of SYS-04); memory=$(detail_of SYS-05); load=$(detail_of SYS-06)
        printf '<div><dt>Диск /</dt><dd>%s</dd></div>' "$(html_escape "${disk:-Неизвестно}")"
        printf '<div><dt>Память</dt><dd>%s</dd></div>' "$(html_escape "${memory:-Неизвестно}")"
        printf '<div><dt>Нагрузка</dt><dd>%s</dd></div></dl>' "$(html_escape "${load:-Неизвестно}")"
        printf '<h3>Охват аудита</h3><dl class="fact-grid">'
        if section_on updates && [ "${UPD_METHOD:-n/a}" != n/a ]; then
            printf '<div><dt>Обновления</dt><dd>доступно: %s / безопасности:&nbsp;%s</dd></div>' "${UPD_TOTAL:-0}" "${UPD_SECURITY:-0}"
        else
            printf '<div><dt>Обновления</dt><dd>Не оценивалось</dd></div>'
        fi
        printf '<div><dt>Охват</dt><dd>вердиктов: %d · пройдено: %d<br>пропущено: %d · диагностика: %d · заметок: %d</dd></div>' \
            "$CHECKS_VERDICT" "${SEV_COUNT[PASS]}" "$CHECKS_SKIP" "$CHECKS_DIAGS" "$CHECKS_NOTES"
        printf '<div><dt>Порты вне loopback</dt><dd>%s%s</dd></div></dl>' "$(html_escape "$pports")" "$([ -n "$pmore" ] && printf '&nbsp;+ещё&nbsp;%s' "$pmore")"
        printf '<div class="verdict" style="--sc:%s">%s</div>' "$vcolor" "$(html_escape "$VERDICT")"
        printf '</div></div>'

        # ---------- findings: one collapsible row each ----------
        printf '<h2 id="findings-title">Находки</h2><table class="findings-table" aria-labelledby="findings-title">'
        printf '<colgroup><col class="severity-col"><col class="id-col"><col></colgroup>'
        printf '<thead><tr><th scope="col">Уровень</th><th scope="col">ID</th><th scope="col">Находка</th></tr></thead><tbody>'
        local rows=""
        while read -r i; do
            sev="${F_SEV[$i]}"
            case "$sev" in CRITICAL) lbl="КРИТ"; rows="C" ;; HIGH) lbl="ВЫС"; rows="H" ;;
                           MEDIUM) lbl="СРЕД";  rows="M" ;; LOW)  lbl="НИЗК";  rows="L" ;;
                           *) continue ;; esac
            printf '<tr class="%s"><td class="s">%s</td><td class="id">%s</td><td><details><summary>%s</summary>' \
                "$rows" "$lbl" "${F_ID[$i]}" "$(html_escape "${F_TITLE[$i]}")"
            [ -n "${F_DETAIL[$i]}" ] && printf '<pre>%s</pre>' "$(html_escape "$(printf '%s' "${F_DETAIL[$i]}" | head -20)")"
            [ -n "${F_EV[$i]}" ]     && printf '<pre>%s</pre>' "$(html_escape "$(printf '%s' "${F_EV[$i]}" | head -10)")"
            [ -n "${F_FIX[$i]}" ]    && printf '<div class="fix">%s</div>' "$(html_escape "${F_FIX[$i]}")"
            printf '</details></td></tr>'
        done < <(sorted_indices)
        [ -n "$rows" ] || printf '<tr><td colspan="3" class="empty-state">В завершённых проверках находок нет.</td></tr>'
        printf '</tbody></table>'

        printf '<h2>Дополнительно</h2>'
        local group kind title details
        for group in DIAG INFO PASS; do
            [ "$group" = PASS ] || [ "${SEV_COUNT[$group]}" -gt 0 ] || continue
            case "$group" in
                DIAG) kind=diagnostics; title="Диагностика системы" ;;
                INFO) kind=notes; title="Информация" ;;
                PASS) kind=passed; title="Пройденные проверки" ;;
            esac
            printf '<details class="more-panel"><summary><b>%s</b> ' "$title"
            if [ "$group" = PASS ]; then
                printf '<span class="meta" title="Пройдено из числа вердиктов и пропущенных проверок">(<strong class="pass-count">%d</strong>/%d)</span>' \
                    "${SEV_COUNT[PASS]}" "$CHECKS_TOTAL"
            else
                printf '<span class="meta">(%d)</span>' "${SEV_COUNT[$group]}"
            fi
            printf '</summary><ul class="more-list %s">' "$kind"
            if [ "$group" = PASS ] && [ "${SEV_COUNT[PASS]}" -eq 0 ]; then
                printf '<li class="empty-state">В этом запуске нет пройденных проверок.</li>'
            fi
            while read -r i; do
                [ -n "$i" ] && [ "${F_SEV[$i]}" = "$group" ] || continue
                details="${F_DETAIL[$i]}"
                if [ "${F_ID[$i]}" = PRT-02 ]; then
                    printf '<li class="socket-details"><details><summary>%s</summary>' "$(html_escape "${F_TITLE[$i]}")"
                    printf '<div class="inventory-scroll"><table class="socket-table"><thead><tr><th>Протокол</th><th>Локальный адрес</th><th>Привязка</th><th>Процесс</th></tr></thead><tbody>'
                    local proto address binding process
                    while IFS=$'\t' read -r proto address binding process; do
                        [ -n "$proto" ] || continue
                        case "$binding" in
                            PUBLIC) binding="Все адреса" ;;
                            LOCAL) binding=Loopback ;;
                            LINK) binding=Link-local ;;
                            BIND) binding="Конкретный" ;;
                        esac
                        printf '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' \
                            "$(html_escape "$proto")" "$(html_escape "$address")" "$binding" "$(html_escape "$process")"
                    done <<<"$details"
                    printf '</tbody></table></div><div class="fix">%s</div></details></li>' "$(html_escape "${F_FIX[$i]}")"
                elif [[ "${F_ID[$i]}" =~ ^(SSH-18|USR-16|USR-17|FSS-09|FSS-10|CVE-01|PRT-03)$ ]]; then
                    printf '<li class="socket-details"><details><summary>%s · %s</summary><pre>%s</pre>' \
                        "${F_ID[$i]}" "$(html_escape "${F_TITLE[$i]}")" "$(html_escape "$details")"
                    [ -z "${F_FIX[$i]}" ] || printf '<div class="fix">%s</div>' "$(html_escape "${F_FIX[$i]}")"
                    printf '</details></li>'
                elif [ "$group" = DIAG ]; then
                    printf '<li class="more-row"><span class="more-label">%s</span><span>%s</span></li>' \
                        "$(html_escape "${F_TITLE[$i]}")" "$(html_escape "$details")"
                else
                    printf '<li class="more-row"><span class="more-label">%s</span><span>%s' \
                        "$(html_escape "${F_ID[$i]}")" "$(html_escape "${F_TITLE[$i]}")"
                    if [ "$group" = INFO ] && [ -n "$details" ]; then
                        printf ' <span class="more-label">· %s</span>' "$(html_escape "$details")"
                    fi
                    printf '</span></li>'
                fi
            done < <(sorted_indices)
            printf '</ul></details>'
        done
        if [ "$CHECKS_SKIP" -gt 0 ]; then
            printf '<details class="more-panel"><summary><b>Пропущенные проверки</b> <span class="meta">(%d)</span></summary><ul class="more-list skipped">' "$CHECKS_SKIP"
            local entry check
            for entry in "${SKIP_LOG[@]}"; do
                check="${entry%%: *}"
                printf '<li class="more-row"><span class="more-label">%s</span><span>%s</span></li>' \
                    "$(html_escape "${check#*/}")" "$(html_escape "${entry#*: }")"
            done
            printf '</ul></details>'
        fi

        printf '<footer>NixSec %s · только чтение · %s · %s · %s · вердиктов: %d · балл %d/100</footer>' \
            "$NIXSEC_VERSION" "$(html_escape "$VIRT")" "$(html_escape "$PKG")" \
            "$([ "$IS_ROOT" = 1 ] && echo root || echo "uid $(id -u)")" "$CHECKS_VERDICT" "$SCORE"
        printf '</div></body></html>\n'
    } > "$out"
}

#  MAIN
ALL_SECTIONS="system updates ssh firewall mac users network ports docker fs persistence logging secrets certs"
SECTIONS_LABEL="полный"

usage() {
    cat <<'NIXSEC_USAGE'
NixSec - быстрый аудит безопасности Linux (только чтение)

ИСПОЛЬЗОВАНИЕ
  ./NixSec.sh [параметры]

РЕЖИМЫ
  (без параметров)      полный аудит: отчёт в терминале + файлы отчётов
  --quick               только ~25 самых показательных проверок (быстро, безопасно на проде)
  --section LIST        только указанные разделы (через запятую)
  --list                показать доступные разделы и выйти
  --remote USER@HOST    передать скрипт по SSH, проверить удалённый хост, забрать отчёты
  --ssh-from IP         оценить правила SSH Match для IP клиента (по умолчанию loopback)
  --ssh-local IP        адрес назначения для оценки политики SSH
  --ssh-port PORT       порт назначения для оценки политики SSH
  --cve-data FILE       оценить локальный JSON Debian Security Tracker или Ubuntu OVAL XML
                        на проверяемом хосте (необязательно, без загрузок из сети)

ВЫВОД
  -o, --out DIR         каталог отчётов
                        по умолчанию: $NIXSEC_OUT или ~/.local/share/nixsec
                        (рядом со скриптом и в текущий каталог ничего не пишется)
      --no-save         только вывод в терминал, файлы не создаются
      --json PATH       записать JSON-отчёт по указанному пути
      --md PATH         записать Markdown-отчёт по указанному пути
      --html PATH       записать HTML-отчёт по указанному пути
      --latest NAME     писать отчёты как NAME.{json,md,html} в каталоге отчётов
                        (постоянное имя «всегда самый свежий» для дашбордов)
      --no-color        отключить цвет (для перенаправления в журнал)
      --redact          скрыть имена учётных записей и IP, убрать чувствительные
                        подробности из терминала и файлов отчётов
  -q, --quiet           не выводить находки по ходу, только сводку

КОДЫ ВЫХОДА
  0 нет HIGH и CRITICAL       1 есть HIGH     2 есть CRITICAL     3 ошибка параметров

РАЗДЕЛЫ
NIXSEC_USAGE
    echo "  ${ALL_SECTIONS}"
    echo
    echo "Каталог отчётов по умолчанию: $(default_out_dir)"
    echo "Версия ${NIXSEC_VERSION}"
}

# Reports never land next to the script or in the current directory:
# NIXSEC_OUT wins, otherwise the XDG data dir, otherwise a temp dir.
default_out_dir() {
    if [ -n "${NIXSEC_OUT:-}" ]; then
        printf '%s' "$NIXSEC_OUT"
    elif [ -n "${XDG_DATA_HOME:-}" ]; then
        printf '%s/nixsec' "$XDG_DATA_HOME"
    elif [ -n "${HOME:-}" ] && [ -d "${HOME}" ]; then
        printf '%s/.local/share/nixsec' "$HOME"
    else
        printf '%s' "${TMPDIR:-/tmp}/nixsec"
    fi
}

# create a directory or fail loudly, never silently fall back to the cwd
ensure_dir() {
    local d="$1"
    [ -d "$d" ] && [ -w "$d" ] && return 0
    mkdir -p "$d" 2>/dev/null && return 0
    return 1
}

REMOTE=""; OUT_DIR=""; NO_SAVE=0; JSON_PATH=""; MD_PATH=""; HTML_PATH=""; LATEST=""
QUIET=0
SSH_FROM=""; SSH_LOCAL=""; SSH_PORT=""; CVE_DATA=""

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --quick) QUICK=1; shift ;;
            --section) SECTIONS_ENABLED="${2:-}" || { echo "для --section нужно значение" >&2; exit 3; }; shift 2 ;;
            --list) echo "$ALL_SECTIONS" | tr ' ' '\n'; exit 0 ;;
            --remote) REMOTE="${2:-}" || { echo "для --remote нужен USER@HOST" >&2; exit 3; }; shift 2 ;;
            -o|--out) [ $# -ge 2 ] || { echo "для $1 нужен каталог" >&2; exit 3; }; OUT_DIR="$2"; shift 2 ;;
            --json) [ $# -ge 2 ] || { echo "для --json нужен путь" >&2; exit 3; }; JSON_PATH="$2"; shift 2 ;;
            --md) [ $# -ge 2 ] || { echo "для --md нужен путь" >&2; exit 3; }; MD_PATH="$2"; shift 2 ;;
            --html) [ $# -ge 2 ] || { echo "для --html нужен путь" >&2; exit 3; }; HTML_PATH="$2"; shift 2 ;;
            --latest) [ $# -ge 2 ] || { echo "для --latest нужно имя" >&2; exit 3; }; LATEST="$2"; shift 2 ;;
            --no-save) NO_SAVE=1; shift ;;
            --redact) REDACT=1; shift ;;
            --no-color) NO_COLOR=1; shift ;;
            -q|--quiet) QUIET=1; shift ;;
            --ssh-from|--ssh-local)
                [ $# -ge 2 ] && [[ "$2" =~ ^[0-9A-Fa-f:.]+$ ]] || { echo "Неверный адрес для $1" >&2; exit 3; }
                if [ "$1" = --ssh-from ]; then SSH_FROM="$2"; else SSH_LOCAL="$2"; fi
                shift 2 ;;
            --ssh-port)
                [ $# -ge 2 ] && [[ "$2" =~ ^[0-9]{1,5}$ ]] && (( 10#$2 > 0 && 10#$2 <= 65535 )) || { echo "Неверный порт SSH" >&2; exit 3; }
                SSH_PORT=$((10#$2)); shift 2 ;;
            --cve-data)
                [ $# -ge 2 ] && [ -n "$2" ] || { echo "для --cve-data нужен локальный файл данных вендора" >&2; exit 3; }
                CVE_DATA="$2"; shift 2 ;;
            -h|--help) usage; exit 0 ;;
            -v|--version) echo "NixSec $NIXSEC_VERSION"; exit 0 ;;
            *) printf 'неизвестный параметр: %s\n\n' "$1" >&2; usage >&2; exit 3 ;;
        esac
    done
}

# Evaluate explicitly supplied, trusted vendor data. No network requests.
check_advisories() {
    [ -n "$CVE_DATA" ] || return 0
    hdr "БЮЛЛЕТЕНИ ВЕНДОРА"
    local result status tmp
    if [ ! -f "$CVE_DATA" ] || [ ! -r "$CVE_DATA" ] || ! have python3; then
        skip_check updates CVE-01 "нужны читаемый файл данных вендора и python3"
        return
    fi
    case "$OS_ID" in
        debian)
            result=$(PYTHONIOENCODING=utf-8 python3 - "$CVE_DATA" "$OS_CODENAME" <<'DEBIAN_TRACKER'
import functools
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

path, release = Path(sys.argv[1]), sys.argv[2]
tracker = json.loads(path.read_text())
if not release or not any(
    release in entry.get("releases", {})
    for package in tracker.values() for entry in package.values()
):
    raise SystemExit("релиз отсутствует в данных")

@functools.lru_cache(maxsize=None)
def older(installed, fixed):
    result = subprocess.run(["dpkg", "--compare-versions", installed, "lt", fixed], check=False)
    if result.returncode not in (0, 1):
        raise ValueError("cannot compare package versions")
    return result.returncode == 0

installed = subprocess.check_output(
    ["dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${source:Package}\t${source:Version}\n"],
    text=True,
)
packages = {(name, version) for status, name, version in
            (line.split("\t") for line in installed.splitlines())
            if status.startswith("ii") and name and version}
findings = []
unknown = 0
for name, version in sorted(packages):
    for cve, entry in tracker.get(name, {}).items():
        if not cve.startswith("CVE-"):
            continue
        record = entry.get("releases", {}).get(release)
        if not record or record.get("status") not in {"open", "resolved"}:
            unknown += 1
            continue
        fixed = record.get("fixed_version")
        if record["status"] == "open" or (fixed and fixed != "0" and older(version, fixed)):
            urgency = record.get("urgency", "unknown")
            if record["status"] == "open" and urgency == "unimportant":
                continue
            findings.append(f"{cve} | {name} {version} | {urgency} | исправлено в: {fixed or 'не указано'}")
        elif not fixed:
            unknown += 1

stamp = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).strftime("%Y-%m-%d UTC")
print(f"Debian {release}; файл данных изменён {stamp}; версий исходных пакетов: {len(packages)}; "
      f"совпадений: {len(findings)}; записей без пригодного результата для релиза: {unknown}")
print("\n".join(findings))
DEBIAN_TRACKER
            ); status=$? ;;
        ubuntu)
            if ! have oscap; then
                skip_check updates CVE-01 "для оценки Ubuntu OVAL нужен OpenSCAP (oscap)"
                return
            fi
            if ! tmp=$(mktemp -d); then
                skip_check updates CVE-01 "не удалось создать временный каталог для результатов OVAL"
                return
            fi
            if ! oscap oval eval --results "$tmp/result.xml" "$CVE_DATA" >/dev/null 2>&1; then
                rm -rf -- "$tmp"
                skip_check updates CVE-01 "OpenSCAP не смог обработать переданные данные OVAL"
                return
            fi
            result=$(PYTHONIOENCODING=utf-8 python3 - "$CVE_DATA" "$tmp/result.xml" "$OS_CODENAME" <<'UBUNTU_OVAL'
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

data, result, release = sys.argv[1:]
definitions = ET.parse(data).getroot()
generator = " ".join(node.text or "" for node in definitions.findall(".//{*}product_name"))
if not release or not re.search(r"ubuntu|canonical", generator, re.I):
    raise SystemExit("данные не распознаны как данные вендора Ubuntu")

results = ET.parse(result).getroot().find("./{*}results")
if results is None:
    raise SystemExit("нет результатов OVAL")
labels = {}
for node in definitions.findall("./{*}definitions/{*}definition"):
    refs = [ref.get("ref_id", "") for ref in node.findall("./{*}metadata/{*}reference")]
    labels[node.get("id")] = ", ".join(ref for ref in refs if ref.startswith(("USN-", "CVE-")))
positive, inconclusive = [], 0
for node in results.findall(".//{*}system/{*}definitions/{*}definition"):
    if node.get("result") == "true":
        key = node.get("definition_id", "")
        positive.append(f"{key} | {labels.get(key, '')}")
    elif node.get("result") not in {"false", "not applicable"}:
        inconclusive += 1
print(f"Ubuntu {release}; сработавших определений OVAL: {len(positive)}; неопределённых: {inconclusive}")
print("\n".join(positive))
UBUNTU_OVAL
            ); status=$?
            rm -rf -- "$tmp" ;;
        *)
            skip_check updates CVE-01 "офлайн-оценка данных вендора поддерживает только Debian и Ubuntu"
            return ;;
    esac
    if [ "$status" -ne 0 ] || [ -z "$result" ]; then
        skip_check updates CVE-01 "неверные данные вендора или сбой оценки"
    else
        res DIAG updates CVE-01 "Оценка по бюллетеням вендора (переданные данные)" "$result" \
            "Проверьте дату и релиз данных. Охват ограничен переданными данными вендора и проверенными установленными пакетами." ""
    fi
}

run_all_checks() {
    detect_env
    sshd_init
    collect_sockets || true

    if [ "$QUICK" = "1" ]; then
        SECTIONS_ENABLED="system updates ssh firewall mac users ports"
        SECTIONS_LABEL="быстрый"
    else
        if [ "$SECTIONS_ENABLED" = "*" ]; then SECTIONS_LABEL="полный"; else SECTIONS_LABEL="выборочный"; fi
    fi

    check_system; check_updates; check_ssh; check_firewall; check_mac
    check_users; check_network; check_ports; check_docker
    check_filesystem; check_persistence; check_logging; check_secrets; check_certs
    check_advisories
}

main() {
    parse_args "$@"
    umask 077
    if [ -n "$REMOTE" ] && [ -n "$CVE_DATA" ]; then
        printf '%s\n' 'Для офлайн-оценки CVE запускайте NixSec прямо на целевом хосте с его локальным файлом данных вендора.' >&2
        return 3
    fi

    # ---- remote mode: ship this script to the target and run it there -------
    if [ -n "$REMOTE" ]; then
        local rid; rid=$(date +%Y%m%d_%H%M%S)
        local rdir
        if ! rdir=$(ssh -o BatchMode=yes -o ConnectTimeout=12 -- "$REMOTE" "mktemp -d /tmp/nixsec.XXXXXXXX"); then
            printf '%s\n' 'Не удалось создать закрытый каталог отчётов на удалённом хосте.' >&2
            return 3
        fi
        if ! [[ "$rdir" =~ ^/tmp/nixsec\.[a-zA-Z0-9]{8}$ ]]; then
            printf '%s\n' 'Удалённый хост вернул некорректный путь каталога отчётов.' >&2
            return 3
        fi
        local local_args="--no-save --out /tmp"
        [ "$QUICK" = "1" ] && local_args="$local_args --quick"
        [ -z "$SSH_FROM" ] || local_args="$local_args --ssh-from $SSH_FROM"
        [ -z "$SSH_LOCAL" ] || local_args="$local_args --ssh-local $SSH_LOCAL"
        [ -z "$SSH_PORT" ] || local_args="$local_args --ssh-port $SSH_PORT"
        [ "$QUIET" = "1" ] && local_args="$local_args --quiet"
        [ "$NO_COLOR" = "1" ] && local_args="$local_args --no-color"
        [ "$REDACT" = "1" ] && local_args="$local_args --redact"
        local target="$REMOTE"
        [ "$REDACT" != 1 ] || target="remote-host"
        say "${C_BOLD}NixSec${C_RESET} проверяет ${C_BOLD}$target${C_RESET} ..."
        # shellcheck disable=SC2086
        ssh -o BatchMode=yes -o ConnectTimeout=12 -- "$REMOTE" "bash -s -- $local_args --json $rdir/report.json --md $rdir/report.md --html $rdir/report.html" < "$SELF_PATH"
        local rc=$?
        OUT_DIR="${OUT_DIR:-$(default_out_dir)}"
        if ! ensure_dir "$OUT_DIR"; then
            ssh -o BatchMode=yes -- "$REMOTE" "rm -rf -- $rdir" >/dev/null 2>&1
            say "  ${C_YELLOW}нет записи в $OUT_DIR - отчёты не сохранены${C_RESET}"
            return $rc
        fi
        local base; base="nixsec-$(printf '%s' "$target" | tr '@:' '_-')-$rid"
        for ext in json md html; do
            if ssh -o BatchMode=yes -- "$REMOTE" "cat $rdir/report.$ext" > "$OUT_DIR/$base.$ext" 2>/dev/null && [ -s "$OUT_DIR/$base.$ext" ]; then
                say "  сохранено ${C_CYAN}$OUT_DIR/$base.$ext${C_RESET}"
            else
                rm -f "$OUT_DIR/$base.$ext"
            fi
        done
        ssh -o BatchMode=yes -- "$REMOTE" "rm -rf -- $rdir" >/dev/null 2>&1
        return $rc
    fi

    # ---- local mode ---------------------------------------------------------
    if [ "$NO_COLOR" = "1" ]; then
        C_RESET=""; C_BOLD=""; C_DIM=""; C_RED=""; C_GREEN=""; C_YELLOW=""
        C_BLUE=""; C_MAGENTA=""; C_CYAN=""; C_WHITE=""; C_BGBLACK=""
    fi
    AUDIT_TIME="$(date '+%Y-%m-%d %H:%M:%S %z')"

    render_banner
    if [ "$EUID" -ne 0 ]; then
        printf '%b[ВНИМАНИЕ]%b %s\n\n' "$C_YELLOW$C_BOLD" "$C_RESET" "$LIMITED_COVERAGE_NOTE"
    fi

    [ "$REDACT" != 1 ] || redact_build_map
    if [ "$QUIET" = "1" ]; then
        exec 3>&1
        exec 1>/dev/null
        run_all_checks
        exec 1>&3
    else
        run_all_checks
    fi

    [ "$REDACT" != 1 ] || HOSTN="redacted-host"
    compute_score
    render_summary

    # ---- report files -------------------------------------------------------
    if [ "$NO_SAVE" != "1" ]; then
        OUT_DIR="${OUT_DIR:-$(default_out_dir)}"
        if ! ensure_dir "$OUT_DIR"; then
            say "  ${C_YELLOW}нет записи в $OUT_DIR - используйте -o DIR или --no-save${C_RESET}"
            OUT_DIR=""
        fi
    fi
    if [ -n "$OUT_DIR" ]; then
        local base; base="nixsec-${HOSTN}-$(date +%Y%m%d_%H%M%S)"
        JSON_PATH="${JSON_PATH:-$OUT_DIR/$base.json}"
        MD_PATH="${MD_PATH:-$OUT_DIR/$base.md}"
        HTML_PATH="${HTML_PATH:-$OUT_DIR/$base.html}"
        if [ -n "$LATEST" ]; then
            JSON_PATH="$OUT_DIR/$LATEST.json"; MD_PATH="$OUT_DIR/$LATEST.md"; HTML_PATH="$OUT_DIR/$LATEST.html"
        fi
    fi
    local wrote=""
    if [ -n "$JSON_PATH" ]; then render_json "$JSON_PATH" && wrote="$wrote $JSON_PATH"; fi
    if [ -n "$MD_PATH" ];  then render_md "$MD_PATH"   && wrote="$wrote $MD_PATH"; fi
    if [ -n "$HTML_PATH" ]; then render_html "$HTML_PATH" && wrote="$wrote $HTML_PATH"; fi
    if [ -n "$wrote" ]; then
        say "  ${C_BOLD}отчёты${C_RESET}$wrote"
        say ""
    fi

    [ "${SEV_COUNT[CRITICAL]}" -gt 0 ] && return 2
    [ "${SEV_COUNT[HIGH]}" -gt 0 ] && return 1
    return 0
}

main "$@"
