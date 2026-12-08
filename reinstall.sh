#!/usr/bin/env bash
# 部分系统未提供 /bin/bash，因此统一走 env bash
# shellcheck disable=SC2086

# 本仓库是上游 bin456789/reinstall 的精简重构版。
# 目标系统支持 Debian 和 Alpine Linux（均使用 Btrfs + Zstd 透明压缩，根子卷为 @）；
# 其它发行版相关代码仅用于兼容当前宿主系统、安装运行时依赖，或作为引导组件来源。

set -eE
github_confhome=https://raw.githubusercontent.com/imengying/reinstall/main
jsdelivr_confhome=https://cdn.jsdelivr.net/gh/imengying/reinstall@main
confhome=$github_confhome

# 用于判断 reinstall.sh 与 trans.sh / alpine-install.sh 是否兼容
SCRIPT_VERSION=4BACD833-A585-23BA-6CBB-9AA4E08E0005

# 强制 linux 程序输出英文，防止 grep 不到想要的内容
# https://www.gnu.org/software/gettext/manual/html_node/The-LANGUAGE-variable.html
export LC_ALL=C

# 处理部分用户用 su 切换成 root 导致环境变量没 sbin 目录
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH

# 脚本依赖 bash；极简宿主上先补齐或切换到 bash
if [ -z "$BASH" ] ||
    # el 的 sh 是 bash 运行在 posix 模式，依然有 $BASH 和 $BASH_VERSION
    { [ -n "$BASH" ] && [ -n "$POSIXLY_CORRECT" ]; }; then
    if [ -f /etc/alpine-release ]; then
        if ! apk add bash; then
            echo "Error while install bash." >&2
            exit 1
        fi
    fi
    if command -v bash >/dev/null; then
        exec bash "$0" "$@"
    else
        echo "Please run this script with bash." >&2
        exit 1
    fi
fi

# 记录日志，过滤含有 password 的行
exec > >(tee >(grep -iv password >>/reinstall.log)) 2>&1
THIS_SCRIPT=$(readlink -f "$0")

# 清理临时文件的函数
cleanup_tmp() {
    exit_code=${1:-0}

    if [ -n "$tmp" ] && [ -d "$tmp" ]; then
        # 先尝试卸载可能挂载的目录
        if mount | grep -q "$tmp"; then
            umount_all "$tmp" 2>/dev/null || true
        fi
        # 删除临时目录
        rm -rf "$tmp" 2>/dev/null || true
    fi

    # 如果脚本异常退出，清理根目录下的临时文件
    # 正常完成时不清理，因为这些文件需要用于重启安装
    if [ "$exit_code" -ne 0 ]; then
        info false "Script failed, cleaning up installation files..."
        rm -f /reinstall-vmlinuz 2>/dev/null || true
        rm -f /reinstall-initrd 2>/dev/null || true
        rm -f /reinstall-firmware 2>/dev/null || true
    fi
}

# 设置 trap 捕获退出信号
# EXIT: 脚本正常退出或异常退出时触发
# INT: Ctrl+C 时触发
# TERM: kill 命令时触发
trap 'trap_err $LINENO $?' ERR
trap 'cleanup_tmp $?' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

trap_err() {
    line_no=$1
    ret_no=$2

    error "Line $line_no return $ret_no"
    sed -n "$line_no"p "$THIS_SCRIPT"
    # 错误时也会触发 EXIT trap，所以不需要在这里调用 cleanup_tmp
}

usage_and_exit() {
    # 引号定界符：正文含 $ 和 ` 字样，不能被 shell 展开
    cat <<'EOF'
Usage: ./reinstall.sh debian [9|10|11|12|13]
       ./reinstall.sh alpine [3.21|3.22|3.23|3.24|3.25]

       Options:        [--password  PASSWORD]
                       [--ssh-key   KEY]
                       [--ssh-port  PORT]
                       [--hostname  NAME]
                       [--timezone  TIMEZONE]
                       [--zstd-level LEVEL]
                       [--no-cloud-kernel]
                       [--bbr]
                       [--ethx]
                       [--jsdelivr]

WARNING: --password is parsed by your shell before this script sees it.
         Inside double quotes bash expands $var, `cmd` and !history, so a
         password like "a$7b!1c" silently becomes something else.
         Quote with SINGLE quotes, or just omit --password and type it when
         prompted (recommended; also keeps it out of shell history).

         注意：--password 的值会先经过 shell 解析。双引号内的 $变量、`命令`
         和 !历史 都会被展开，例如 "a$7b!1c" 会被改写成别的字符串。
         含特殊字符时请使用单引号，或省略 --password 由脚本交互式询问（推荐）。

EOF
    exit 1
}

info() {
    local msg
    if [ "$1" = false ]; then
        shift
        msg=$*
    else
        msg="***** $(to_upper <<<"$*") *****"
    fi
    echo_color_text '\e[32m' "$msg" >&2
}

warn() {
    local msg
    if [ "$1" = false ]; then
        shift
        msg=$*
    else
        msg="Warning: $*"
    fi
    echo_color_text '\e[33m' "$msg" >&2
}

error() {
    echo_color_text '\e[31m' "***** ERROR *****" >&2
    echo_color_text '\e[31m' "$*" >&2
}

echo_color_text() {
    color="$1"
    shift
    plain="\e[0m"
    echo -e "$color$*$plain"
}

error_and_exit() {
    error "$@"
    exit 1
}

# 连接超时与整体超时分开配置。
# 小文件（索引、脚本、key）不允许无限等待，否则安装界面会一直停在 Retrieving。
# 注意：curl() 会重试 5 次，所以单个 URL 的最坏耗时约为 5 × CURL_MAX_TIME。
# 因此 CURL_MAX_TIME 取较小值，避免「一次下载等 25 分钟」。
CURL_CONNECT_TIMEOUT=10
CURL_MAX_TIME=120

# 大文件单次尝试的上限。外层另有 3 次循环和多个镜像，
# 总时长由 BIG_TOTAL_BUDGET 兜底，不让任何一次尝试独占太久。
BIG_MAX_TIME=900
BIG_TOTAL_BUDGET=1800

curl() {
    is_have_cmd curl || install_pkg curl

    # 使用手动重试，兼容较旧的 curl 实现
    grep -o 'http[^ ]*' <<<"$@" >&2 || true
    local i ret
    for i in $(seq 5); do
        if command curl \
            --connect-timeout "$CURL_CONNECT_TIMEOUT" \
            --max-time "$CURL_MAX_TIME" \
            -f "$@"; then
            return
        else
            ret=$?
            # 60 = 证书校验失败。不降级：明确报错，交由上层切换镜像。
            if [ $ret -eq 60 ]; then
                error "TLS certificate verification failed: $(grep -o 'https[^ ]*' <<<"$@" | head -1)"
                error "Install ca-certificates on this host, or use a mirror with a valid certificate."
                return $ret
            fi
            # 403 404 错误，或者达到重试次数
            if [ $ret -eq 22 ] || [ $i -eq 5 ]; then
                return $ret
            fi
            sleep 1
        fi
    done
}

# 大文件（内核 / initrd / firmware）使用更长的整体超时，
# 但仍在传输停滞时主动中止，避免卡死在 Retrieving 状态。
# --speed-limit/--speed-time：低于 1KB/s 持续 120 秒即视为停滞。
curl_big() {
    is_have_cmd curl || install_pkg curl

    grep -o 'http[^ ]*' <<<"$@" >&2 || true
    local i ret
    for i in $(seq 3); do
        if command curl \
            --connect-timeout 15 \
            --max-time "$BIG_MAX_TIME" \
            --speed-limit 1024 --speed-time 120 \
            --retry 2 --retry-delay 3 \
            -f "$@"; then
            return
        else
            ret=$?
            if [ $ret -eq 60 ]; then
                error "TLS certificate verification failed: $(grep -o 'https[^ ]*' <<<"$@" | head -1)"
                return $ret
            fi
            if [ $ret -eq 22 ] || [ $i -eq 3 ]; then
                return $ret
            fi
            sleep 2
        fi
    done
}

# 按顺序尝试多个镜像地址下载同一个文件。
# 安全要求：
#   - 每个镜像使用独立的临时文件，绝不跨镜像续传；
#   - 失败立即删除残缺文件；
#   - 非 2xx 由 curl -f 判定为失败；
#   - 校验通过后用原子 mv 替换目标文件。
# 用法: download_file <目标文件> [--sha256 <hash>] <url1> [url2 ...]
download_file() {
    local dest=$1
    shift
    local expect_sha=
    if [ "$1" = --sha256 ]; then
        expect_sha=$2
        shift 2
    fi
    local url tmp_file deadline cost started url_started actual_sha

    # 整个文件（跨所有镜像）的总预算，避免镜像逐个超时导致总耗时失控
    started=$(date +%s)
    deadline=$((started + BIG_TOTAL_BUDGET))

    for url in "$@"; do
        [ -n "$url" ] || continue
        if [ "$(date +%s)" -ge "$deadline" ]; then
            warn "Download budget exhausted (${BIG_TOTAL_BUDGET}s) for $dest; skipping remaining mirrors."
            break
        fi
        # 每个镜像独立临时文件，避免把上一个源的半截内容当成本源的续传
        tmp_file=$dest.part.$RANDOM
        info false "Download: $url"
        rm -f "$tmp_file"
        url_started=$(date +%s)
        if curl_big -Lo "$tmp_file" "$url"; then
            if [ -n "$expect_sha" ]; then
                actual_sha=$(sha256sum "$tmp_file" 2>/dev/null | awk '{print $1}')
                if [ "$actual_sha" != "$expect_sha" ]; then
                    warn "SHA256 mismatch for $url (expected $expect_sha, got ${actual_sha:-none})"
                    rm -f "$tmp_file"
                    continue
                fi
                info false "SHA256 verified: $dest"
            fi
            mv -f "$tmp_file" "$dest"
            cost=$(($(date +%s) - url_started))
            info false "Downloaded: $dest (${cost}s)"
            return 0
        fi
        cost=$(($(date +%s) - url_started))
        warn "Download failed after ${cost}s, trying next mirror if any: $url"
        rm -f "$tmp_file"
    done

    error "All download sources failed for $dest (total $(( $(date +%s) - started ))s)"
    return 1
}

is_in_china() {
    if [ "$force_cn" = 1 ]; then
        return 0
    fi

    if [ -z "$_loc" ]; then
        # www.cloudflare.com/dash.cloudflare.com 国内访问的是美国服务器，而且部分地区被墙
        # 没有ipv6 www.visa.cn
        # 没有ipv6 www.bose.cn
        # 没有ipv6 www.garmin.com.cn
        # 备用 www.prologis.cn
        # 备用 www.autodesk.com.cn
        # 备用 www.keysight.com.cn
        if ! _loc=$(curl -L http://www.qualcomm.cn/cdn-cgi/trace | grep '^loc=' | cut -d= -f2 | grep .); then
            error_and_exit "Can not get location."
        fi
        echo "Location: $_loc" >&2
    fi
    [ "$_loc" = CN ]
}
is_boot_in_separate_partition() {
    mount | grep -q ' on /boot type '
}

is_os_in_btrfs() {
    mount | grep -q ' on / type btrfs '
}

get_root_reinstall_file_dir() {
    local dir

    # 获取当前系统根目录在 btrfs 中的绝对路径
    if is_os_in_btrfs; then
        install_pkg btrfs
        # btrfs subvolume show /
        # 输出可能是 / 或 root 或 @/.snapshots/1/snapshot
        dir=$(btrfs subvolume show / | head -1)
        if ! [ "$dir" = / ]; then
            dir="/$dir/"
        fi
    else
        dir=/
    fi

    echo "$dir"
}

umount_all() {
    if mount_lists=$(mount | grep -w "on $1" | awk '{print $3}' | grep .); then
        # alpine 没有 -R
        if umount --help 2>&1 | grep -wq -- '-R'; then
            umount -R "$1"
        else
            echo "$mount_lists" | tac | xargs -n1 umount
        fi
    fi
}

is_use_firmware() {
    [ "$nextos_distro" = debian ] && ! is_virt
}

is_digit() {
    [[ "$1" =~ ^[0-9]+$ ]]
}

is_zstd_level_valid() {
    [[ "$1" =~ ^([1-9]|1[0-5])$ ]]
}

is_port_valid() {
    is_digit "$1" && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

is_hostname_valid() {
    local h
    h=$1

    # 支持单段主机名和 FQDN
    [ -n "$h" ] || return 1
    [ "${#h}" -le 253 ] || return 1
    [[ "$h" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*$ ]]
}

is_timezone_valid() {
    local timezone=$1
    local part resolved
    local -a parts

    [[ "$timezone" =~ ^[A-Za-z0-9._+-]+(/[A-Za-z0-9._+-]+)*$ ]] || return 1

    IFS=/ read -r -a parts <<<"$timezone"
    for part in "${parts[@]}"; do
        [ "$part" != . ] && [ "$part" != .. ] || return 1
    done

    # 极简宿主可能没有安装 tzdata；存在 zoneinfo 时同时校验实际文件和解析范围。
    if [ -d /usr/share/zoneinfo ]; then
        resolved=$(readlink -f "/usr/share/zoneinfo/$timezone") || return 1
        [[ "$resolved" = /usr/share/zoneinfo/* ]] || return 1
        [ -f "$resolved" ] || return 1
    fi
}

get_function() {
    declare -f "$1"
}

get_function_content() {
    declare -f "$1" | sed '1d;2d;$d'
}

insert_into_file() {
    file=$1
    location=$2
    regex_to_find=$3
    shift 3

    [ -f "$file" ] || return 1

    # 默认按扩展正则匹配；必要时可传入 -F 做固定字符串匹配。
    if [ $# -eq 0 ]; then
        set -- -E
    fi

    line_num=$(grep "$@" -n "$regex_to_find" "$file" | cut -d: -f1) || return 1
    [ -n "$line_num" ] || return 1

    found_count=$(echo "$line_num" | wc -l)
    if [ ! "$found_count" -eq 1 ]; then
        return 1
    fi

    case "$location" in
    before) line_num=$((line_num - 1)) ;;
    replace)
        sed -i "${line_num}d" "$file"
        line_num=$((line_num - 1))
        ;;
    after) ;;
    *) return 1 ;;
    esac
    [ "$line_num" -gt 0 ] || return 1

    sed -i "${line_num}r /dev/stdin" "$file"
}

first_existing_path() {
    for path; do
        if [ -e "$path" ]; then
            echo "$path"
            return
        fi
    done
    return 1
}

add_community_repo_for_alpine() {
    local ver mirror

    # 先检查原来的 repo 是不是 edge 或者 latest-stable
    if grep -q '^http.*/edge/main$' /etc/apk/repositories; then
        ver=edge
    elif grep -q '^http.*/latest-stable/main$' /etc/apk/repositories; then
        ver=latest-stable
    else
        ver=v$(cut -d. -f1,2 </etc/alpine-release)
    fi

    if ! grep -q "^http.*/$ver/community$" /etc/apk/repositories; then
        mirror=$(grep '^http.*/main$' /etc/apk/repositories | sed 's,/[^/]*/main$,,' | head -1)
        echo "$mirror/$ver/community" >>/etc/apk/repositories
    fi
}

assert_not_in_container() {
    _error_and_exit() {
        error_and_exit "Not Supported OS in Container.\nPlease use https://github.com/LloydAsp/OsMutation"
    }

    if is_have_cmd systemd-detect-virt; then
        if systemd-detect-virt -qc; then
            _error_and_exit
        fi
    else
        if [ -d /proc/vz ] || grep -q container=lxc /proc/1/environ; then
            _error_and_exit
        fi
    fi
}

is_virt() {
    if [ -z "$_is_virt" ]; then
        # aws t4g debian 11
        # systemd-detect-virt: 为 none，即使装了dmidecode
        # virt-what: 未装 deidecode时结果为空，装了deidecode后结果为aws
        # 所以综合两个命令的结果来判断
        if is_have_cmd systemd-detect-virt && systemd-detect-virt -v; then
            _is_virt=true
        fi

        if [ -z "$_is_virt" ]; then
            # debian 安装 virt-what 不会自动安装 dmidecode，因此结果有误
            install_pkg dmidecode virt-what
            # virt-what 返回值始终是0，所以用是否有输出作为判断
            if [ -n "$(virt-what)" ]; then
                _is_virt=true
            fi
        fi

        if [ -z "$_is_virt" ]; then
            _is_virt=false
        fi
        echo "VM: $_is_virt"
    fi
    $_is_virt
}

set_var() {
    # 动态变量名由脚本内部生成，使用 Bash printf -v 避免 eval 展开变量值。
    printf -v "$1" '%s' "$2"
}

# 简单可用性检测：只看能否拿到指定文件，不做 ping。
# 必须跟随重定向（-L）并限制次数，否则 301/302 会被误判为可用；
# 也不能用 -I 的首次状态判断，因为镜像常把 HEAD 重定向到 CDN。
# 不做 TLS 降级：证书无效的镜像不应被选中。
url_ok() {
    local url=$1 code budget max_time connect_timeout

    # 跟随重定向（-L）并限制次数，否则 301/302 会被误判为可用。
    # 用最终响应码而不是 curl 退出码判断，避免把 404 页面当成成功。
    # 不做 TLS 降级：证书无效的镜像不应被选中。
    # 超时受剩余预算约束：预算只剩 N 秒时，本次最多再等 N 秒。
    budget=$(probe_budget_left)
    if [ "$budget" -le 0 ]; then
        return 1
    fi
    max_time=$budget
    [ "$max_time" -gt 12 ] && max_time=12
    connect_timeout=$max_time
    [ "$connect_timeout" -gt 6 ] && connect_timeout=6

    code=$(command curl \
        --connect-timeout "$connect_timeout" --max-time "$max_time" \
        --max-redirs 5 --proto-redir '=https,http' \
        -sSL -o /dev/null -w '%{http_code}' "$url" 2>/dev/null) || return 1
    case "$code" in
    2??) return 0 ;;
    *) return 1 ;;
    esac
}

# 针对较大文件（例如 Alpine netboot 的 modloop/initramfs）使用 HEAD 探测可用性，
# 避免探测阶段下载几十 MB 数据；跟随重定向并保留 TLS 校验。
url_head_ok() {
    local url=$1 code budget max_time connect_timeout

    budget=$(probe_budget_left)
    if [ "$budget" -le 0 ]; then
        return 1
    fi
    max_time=$budget
    [ "$max_time" -gt 12 ] && max_time=12
    connect_timeout=$max_time
    [ "$connect_timeout" -gt 6 ] && connect_timeout=6

    code=$(command curl \
        --connect-timeout "$connect_timeout" --max-time "$max_time" \
        --max-redirs 5 --proto-redir '=https,http' \
        -I -sSL -o /dev/null -w '%{http_code}' "$url" 2>/dev/null) || return 1
    case "$code" in
    2??) return 0 ;;
    *) return 1 ;;
    esac
}

# 镜像探测的全局时间预算（秒）。
# 不设预算时，4 个主源候选 × 3 个探测点 × 12s + 4 个安全源候选 × 2 × 12s
# 最坏要等 240 秒，用户会以为安装卡死。这里限制总耗时：
#   - 超过预算就不再探测新候选；
#   - 已经选中的镜像仍然有效。
MIRROR_PROBE_BUDGET=90
mirror_probe_deadline=

# 每次 URL 探测前都检查剩余预算，并用 min(剩余预算, 单次上限) 作为本次整体超时。
# 这样即使预算只剩 2 秒，也只会再等 2 秒，而不是完整的一轮探测。
# 用 /proc/uptime 而非 date：墙上时间可能被 NTP 调整，造成预算计算错误。
probe_budget_left() {
    local now
    now=$(cut -d' ' -f1 /proc/uptime)
    now=${now%.*}
    if [ -z "$mirror_probe_deadline" ]; then
        probe_budget_init
        now=$(cut -d' ' -f1 /proc/uptime)
        now=${now%.*}
    fi
    echo $((mirror_probe_deadline - now))
}

probe_budget_init() {
    local now
    now=$(cut -d' ' -f1 /proc/uptime)
    now=${now%.*}
    mirror_probe_deadline=$((now + MIRROR_PROBE_BUDGET))
}

# 校验一个 Debian 主镜像是否真的能用于安装。
# 必须同时满足：
#   1. 有该 suite 的 Release
#   2. 有该架构的 binary-<arch>/Release（choose-mirror 的 check_arch 会读它）
#   3. 有安装器 udeb 索引（base-installer / anna 要下载 udeb）
mirror_ok_for_install() {
    local mirror=$1 codename=$2 arch=$3 proto=${4:-http}

    url_ok "$proto://$mirror/dists/$codename/Release" &&
        url_ok "$proto://$mirror/dists/$codename/main/binary-$arch/Release" &&
        url_ok "$proto://$mirror/dists/$codename/main/debian-installer/binary-$arch/Packages.gz"
}

# 校验安全源：只需要 suite 的 Release 和该架构的软件包索引。
# Debian 11 及以前的安全源套件名是 <codename>/updates，之后是 <codename>-security。
mirror_ok_for_security() {
    local mirror=$1 codename=$2 arch=$3 proto=${4:-https}
    local suite

    case "$codename" in
    stretch | buster) suite="$codename/updates" ;;
    *) suite="$codename-security" ;;
    esac

    url_ok "$proto://$mirror/dists/$suite/Release" &&
        url_ok "$proto://$mirror/dists/$suite/main/binary-$arch/Release"
}

# 按候选顺序挑选第一个可用的镜像，全部失败时返回 1。
# 受全局时间预算约束：预算耗尽后不再尝试新候选（宁可用已知可用的源，
# 也不要让用户在镜像探测上等几分钟）。
pick_first_ok() {
    local check=$1 proto=$2
    shift 2
    local candidate

    probe_budget_init
    for candidate in "$@"; do
        [ -n "$candidate" ] || continue
        if [ "$(probe_budget_left)" -le 0 ]; then
            warn "Mirror probe budget exhausted (${MIRROR_PROBE_BUDGET}s); skipping: $candidate"
            break
        fi
        if "$check" "$candidate" "$codename" "$basearch_alt" "$proto"; then
            info false "Mirror selected: $candidate"
            printf '%s\n' "$candidate"
            return 0
        fi
        warn "Mirror unusable, trying next: $candidate"
    done
    return 1
}

# 校验 Alpine 镜像是否同时提供 APK 仓库索引和 netboot 启动组件。
mirror_ok_for_alpine() {
    local mirror=$1 ver=$2 arch=$3 flavour=$4 proto=${5:-https}
    local base="$proto://$mirror/v$ver"

    url_head_ok "$base/main/$arch/APKINDEX.tar.gz" &&
        url_head_ok "$base/releases/$arch/netboot/vmlinuz-$flavour" &&
        url_head_ok "$base/releases/$arch/netboot/initramfs-$flavour" &&
        url_head_ok "$base/releases/$arch/netboot/modloop-$flavour"
}

pick_first_ok_alpine() {
    local ver=$1 arch=$2 flavour=$3 proto=$4
    shift 4
    local candidate

    probe_budget_init
    for candidate in "$@"; do
        [ -n "$candidate" ] || continue
        if [ "$(probe_budget_left)" -le 0 ]; then
            warn "Mirror probe budget exhausted (${MIRROR_PROBE_BUDGET}s); skipping: $candidate"
            break
        fi
        if mirror_ok_for_alpine "$candidate" "$ver" "$arch" "$flavour" "$proto"; then
            info false "Mirror selected: $candidate"
            printf '%s\n' "$candidate"
            return 0
        fi
        warn "Mirror unusable, trying next: $candidate"
    done
    return 1
}


setos() {
    local step=$1
    local distro=$2
    local releasever=$3
    info set $step $distro $releasever

    set_osvar() {
        set_var "${step}_$1" "$2"
    }

    # 精简版支持 Debian 与 Alpine 目标系统配置。
    # 后续如出现其它发行版名称，通常是宿主兼容或引导组件来源。
    setos_alpine() {
        local mirror flavour

        if [ "$no_cloud_kernel" = 1 ] || ! is_virt; then
            flavour=lts
        else
            flavour=virt
        fi

        if is_in_china; then
            mirror=$(pick_first_ok_alpine "$releasever" "$basearch" "$flavour" https \
                mirrors.ustc.edu.cn/alpine \
                mirrors.tuna.tsinghua.edu.cn/alpine \
                mirror.nju.edu.cn/alpine \
                dl-cdn.alpinelinux.org/alpine) || mirror=
            if [ -z "$mirror" ]; then
                warn "No mirror passed probing; falling back to dl-cdn.alpinelinux.org/alpine."
                mirror=dl-cdn.alpinelinux.org/alpine
                if ! mirror_ok_for_alpine "$mirror" "$releasever" "$basearch" "$flavour" https; then
                    error_and_exit "No usable Alpine mirror found for v$releasever ($basearch, $flavour)."
                fi
            fi
        else
            mirror=dl-cdn.alpinelinux.org/alpine
            if ! mirror_ok_for_alpine "$mirror" "$releasever" "$basearch" "$flavour" https; then
                error_and_exit "Alpine mirror unreachable: $mirror (v$releasever $basearch $flavour)"
            fi
        fi

        alpine_mirror=$mirror
        set_osvar mirror "$mirror"
        set_osvar flavour "$flavour"
        # 宿主下载 vmlinuz / initramfs 强制使用 HTTPS（保留证书校验）；
        # initramfs 阶段 alpine_repo / modloop 按上游经验走 HTTP：部分 ARM 机器（如 Oracle ARM）
        # 在 initramfs 阶段未同步硬件时钟且无完整 CA 信任库，走 HTTPS 会直接失败；
        # 软件包完整性仍由 apk 内置官方 RSA 公钥签名校验保障。
        set_osvar vmlinuz "https://$mirror/v$releasever/releases/$basearch/netboot/vmlinuz-$flavour"
        set_osvar initrd "https://$mirror/v$releasever/releases/$basearch/netboot/initramfs-$flavour"
        set_osvar modloop "http://$mirror/v$releasever/releases/$basearch/netboot/modloop-$flavour"
        set_osvar repo "http://$mirror/v$releasever/main"
    }

    setos_debian() {
        is_debian_elts() {
            [ "$releasever" -le 11 ]
        }

        # 用此标记要是否 elts, 用于安装后修改 elts/etls-cn 源
        # shellcheck disable=SC2034
        if is_debian_elts; then
            elts=1
        else
            elts=0
        fi

        case "$releasever" in
        9) codename=stretch ;;
        10) codename=buster ;;
        11) codename=bullseye ;;
        12) codename=bookworm ;;
        13) codename=trixie ;;
        esac

        if is_debian_elts && is_in_china; then
            warn "
Due to the lack of Debian Freexian ELTS instaler mirrors in China, the installation time may be longer.
Continue?

由于没有 Debian Freexian ELTS 国内安装源，安装时间可能会比较长。
继续安装?
"
            read -r -p '[y/N]: '
            if ! [[ "$REPLY" = [Yy] ]]; then
                exit
            fi
        fi

        # 主软件源 / 安全更新源 / 安装器 udeb 源 / 内核 initrd 源 / firmware 源
        # 分别管理，不再把同一个 URL 套用到所有用途。
        #
        # Debian 11 及以前（ELTS 阶段）：
        #   - 官方安全源 <codename>/updates 已下线，apt-setup 仍会拼出旧的套件名，
        #     因此必须关闭 security 服务，否则安装期就是一次注定失败的验证。
        #   - 国内没有 Freexian 安装器镜像（含安装器 udeb），故 udeb/initrd 用官方源。
        #   - 安装完成后把源切换到国内 ELTS 镜像。
        # 注意：NJU debian-elts 虽然是完整仓库（main contrib non-free，
        # 带 Release.gpg / InRelease，来源标注 Origin: Freexian），但覆盖不全：
        #   - 没有 bullseye（dists/bullseye 404）
        #   - stretch 只有 amd64/i386/armhf，**没有 arm64**
        #     （Freexian 的 stretch 有 arm64，实测 1533 个包）
        # 因此只在「该版本 + 该架构」都确实存在时才使用 NJU，否则回退 Freexian。
        elts_mirror_cn=
        case "$releasever:$basearch_alt" in
        9:amd64 | 10:amd64 | 10:arm64) elts_mirror_cn=mirror.nju.edu.cn/debian-elts ;;
        9:arm64) warn "NJU debian-elts has no Debian 9 arm64; using Freexian ELTS." ;;
        esac

        if is_debian_elts; then
            # Freexian 是唯一提供 Debian 9-11 安装器组件（udeb）的源。
            # 注意：这是「安装器源」，与下面安装完成后使用的 APT 源是两回事。
            udeb_mirror=deb.freexian.com/extended-lts
            if is_in_china && [ -n "$elts_mirror_cn" ]; then
                deb_mirror=$elts_mirror_cn
            else
                deb_mirror=deb.freexian.com/extended-lts
            fi
            # 内核/initrd 用带安装器的归档源（Freexian 不提供 netboot）
            if is_in_china; then
                initrd_mirror=mirrors.ustc.edu.cn/debian-archive/debian
            else
                initrd_mirror=archive.debian.org/debian
            fi
            # ELTS 阶段官方 security 已下线，由 ELTS 源本身承担安全更新，
            # 不能再生成官方 security 条目，也不能因此丢掉 ELTS 源。
            security_mirror=
        else
            # 主源：国内优先中科大，失败依次回退清华 / 南京大学，最后回退官方源。
            if is_in_china; then
                mirror=$(pick_first_ok mirror_ok_for_install http \
                    mirrors.ustc.edu.cn/debian \
                    mirrors.tuna.tsinghua.edu.cn/debian \
                    mirror.nju.edu.cn/debian \
                    deb.debian.org/debian) || mirror=
                if [ -z "$mirror" ]; then
                    # 探测预算耗尽或全部不可用时，回退官方源再试一次；
                    # 官方源也不通才报错，避免因探测预算导致本可安装的环境失败。
                    warn "No mirror passed probing; falling back to deb.debian.org/debian."
                    mirror=deb.debian.org/debian
                    if ! mirror_ok_for_install "$mirror" "$codename" "$basearch_alt" http; then
                        error_and_exit "No usable Debian mirror found for $codename ($basearch_alt)."
                    fi
                fi
            else
                mirror=deb.debian.org/debian # fastly
                if ! mirror_ok_for_install "$mirror" "$codename" "$basearch_alt" http; then
                    if url_ok "https://$mirror/dists/$codename/Release"; then
                        warn "Mirror probe failed but release exists; continuing with $mirror"
                    else
                        error_and_exit "Debian mirror unreachable: $mirror"
                    fi
                fi
            fi
            udeb_mirror=$mirror
            deb_mirror=$mirror
            initrd_mirror=$mirror

            # 安全源：主机名配置，apt-setup 会自动拼接 /debian-security。
            if is_in_china; then
                # 安全源探测预算单独给一份，避免主源探测把预算吃光后
                # 直接丢掉安全更新（那只会在装机后才发现系统没有安全源）。
                probe_budget_init
                security_mirror=$(pick_first_ok mirror_ok_for_security https \
                    mirrors.ustc.edu.cn/debian-security \
                    mirrors.tuna.tsinghua.edu.cn/debian-security \
                    mirror.nju.edu.cn/debian-security \
                    security.debian.org/debian-security) || security_mirror=
                if [ -z "$security_mirror" ]; then
                    # 回退官方安全源；仍不通才关闭安全服务并明确告警。
                    if mirror_ok_for_security security.debian.org/debian-security "$codename" "$basearch_alt" https; then
                        warn "No security mirror passed probing; using security.debian.org."
                        security_mirror=security.debian.org/debian-security
                    else
                        warn "No usable Debian security mirror found; disabling security service."
                    fi
                fi
            else
                if mirror_ok_for_security security.debian.org/debian-security "$codename" "$basearch_alt" https; then
                    security_mirror=security.debian.org/debian-security
                elif mirror_ok_for_security "$mirror" "$codename" "$basearch_alt" http; then
                    security_mirror=$mirror
                else
                    warn "No usable Debian security mirror found; disabling security service."
                    security_mirror=
                fi
            fi
        fi

        # 安全源的 debconf 只接受主机名，去掉 /debian-security 后缀。
        case "$security_mirror" in
        '') security_host= ;;
        *) security_host=${security_mirror%%/*} ;;
        esac

        # ELTS 的 Freexian 源没有 -updates/-security 套件，必须整体关闭
        # apt-setup 的 service 生成器，否则安装期会弹「无法访问仓库」。
        # 这里只打标记，真正的 debconf-set 在 preseed/early_command 里做，
        # 因为内核命令行传空值会被 env2debconf 丢弃。
        # shellcheck disable=SC2034
        # disable_apt_services 由 build_extra_cmdline 读取，传给安装器
        if is_debian_elts || [ -z "$security_mirror" ]; then
            disable_apt_services=1
        else
            disable_apt_services=0
        fi

        # firmware 下载源
        if is_in_china; then
            cdimage_mirror=https://mirrors.ustc.edu.cn/debian-cdimage
        else
            cdimage_mirror=https://cdimage.debian.org/images # 在瑞典，不是 cdn
            # cloud.debian.org 同样在瑞典，不是 cdn
        fi

        if [ "$no_cloud_kernel" != 1 ] && is_virt; then
            flavour=-cloud
        else
            flavour=
        fi
        # debian 10 云内核 vultr efi vnc 没有显示
        if [ "$releasever" -le 10 ]; then
            flavour=
        fi
        # 甲骨文 arm64 cloud 内核 vnc 没有显示
        if [ "$basearch_alt" = arm64 ]; then
            flavour=
        fi

        # 传统安装
        initrd_dir=dists/$codename/main/installer-$basearch_alt/current/images/netboot/debian-installer/$basearch_alt

        set_osvar udeb_mirror "$udeb_mirror"
        # 单独保存 netboot 目录，供后续构建回退地址使用
        set_osvar initrd_subdir "$initrd_dir"
        set_osvar vmlinuz "https://$initrd_mirror/$initrd_dir/linux"
        set_osvar initrd "https://$initrd_mirror/$initrd_dir/initrd.gz"
        set_osvar ks "$confhome/debian.cfg"
        set_osvar firmware "$cdimage_mirror/unofficial/non-free/firmware/$codename/current/firmware.cpio.gz"
        set_osvar codename "$codename"

        # 官方安装会用到的
        set_osvar deb_mirror "$deb_mirror"
        set_osvar kernel "linux-image$flavour-$basearch_alt"
    }

    set_osvar distro "$distro"
    set_osvar releasever "$releasever"

    case "$distro" in
    debian) setos_debian ;;
    alpine) setos_alpine ;;
    *) error_and_exit "Unsupported distro: $distro" ;;
    esac

    # <=256M 内存约束：Debian 必须用云内核，Alpine 必须用 virt 内核
    if [ "$ram_size" -le 256 ]; then
        if [ "$distro" = debian ]; then
            case "$nextos_kernel" in
            linux-image-cloud-*) ;;
            *) error_and_exit "RAM <= 256 MB requires a cloud kernel; cannot use the selected normal kernel." ;;
            esac
            exit_if_cant_use_cloud_kernel
        elif [ "$distro" = alpine ] && [ "$no_cloud_kernel" = 1 ]; then
            error_and_exit "RAM <= 256 MB requires the virt kernel on Alpine; cannot use --no-cloud-kernel."
        fi
    fi

}

# 检查是否为正确的系统名
verify_os_name() {
    if [ -z "$*" ]; then
        usage_and_exit
    fi

    for os in \
        'debian 9|10|11|12|13' \
        'alpine 3.21|3.22|3.23|3.24|3.25'; do
        read -r ds vers <<<"$os"
        vers_=${vers//\./\\\.}
        finalos=$(echo "$@" | to_lower | sed -n -E "s,^($ds)[ :-]?(|$vers_)$,\1 \2,p")
        if [ -n "$finalos" ]; then
            read -r distro releasever <<<"$finalos"
            # 默认版本号
            if [ -z "$releasever" ] && [ -n "$vers" ]; then
                releasever=$(awk -F '|' '{print $NF}' <<<"|$vers")
            fi
            return
        fi
    done

    error "Please specify debian [version] or alpine [version]"
    usage_and_exit
}

get_cmd_path() {
    # command -v 包括脚本里面的方法
    # ash 无效
    type -f -p $1
}

is_have_cmd() {
    get_cmd_path $1 >/dev/null 2>&1
}

install_pkg() {
    # 宿主系统可能是 Debian/Alpine/RHEL-like 等，因此保留多包管理器支持。
    # 这里的发行版判断只服务于安装脚本运行依赖，不代表本项目支持安装这些发行版。
    find_pkg_mgr() {
        if [ -n "$pkg_mgr" ]; then
            return
        fi

        # 查找方法1: 通过 ID / ID_LIKE
        # 因为可能装了多种包管理器
        if [ -f /etc/os-release ]; then
            # shellcheck source=/dev/null
            . /etc/os-release
            for id in $ID $ID_LIKE; do
                # https://github.com/chef/os_release
                case "$id" in
                rhel | almalinux)
                    if is_have_cmd dnf; then
                        pkg_mgr=dnf
                    else
                        pkg_mgr=yum
                    fi
                    ;;
                debian) pkg_mgr=apt-get ;;
                alpine) pkg_mgr=apk ;;
                esac
                if [ -n "$pkg_mgr" ]; then
                    return
                fi
            done
        fi

        # 查找方法 2
        for mgr in dnf yum apt-get apk; do
            if is_have_cmd $mgr; then
                pkg_mgr=$mgr
                return
            fi
        done

        return 1
    }

    cmd_to_pkg() {
        unset USE
        case $cmd in
        ar)
            case "$pkg_mgr" in
            *) pkg="binutils" ;;
            esac
            ;;
        btrfs)
            pkg="btrfs-progs"
            ;;
        xz)
            case "$pkg_mgr" in
            apt-get) pkg="xz-utils" ;;
            *) pkg="xz" ;;
            esac
            ;;
        lsblk | findmnt)
            case "$pkg_mgr" in
            apk) pkg="$cmd" ;;
            *) pkg="util-linux" ;;
            esac
            ;;
        lsmem)
            case "$pkg_mgr" in
            apk) pkg="util-linux-misc" ;;
            *) pkg="util-linux" ;;
            esac
            ;;
        fdisk)
            case "$pkg_mgr" in
            apt-get) pkg="fdisk" ;;
            apk) pkg="util-linux-misc" ;;
            *) pkg="util-linux" ;;
            esac
            ;;
        hexdump)
            case "$pkg_mgr" in
            apt-get) pkg="bsdmainutils" ;;
            *) pkg="util-linux" ;;
            esac
            ;;
        unsquashfs)
            case "$pkg_mgr" in
            zypper) pkg="squashfs" ;;
            emerge) pkg="squashfs-tools" && export USE="lzma" ;;
            *) pkg="squashfs-tools" ;;
            esac
            ;;
        nslookup | dig)
            case "$pkg_mgr" in
            apt-get) pkg="dnsutils" ;;
            pacman) pkg="bind" ;;
            apk | emerge) pkg="bind-tools" ;;
            yum | dnf | zypper) pkg="bind-utils" ;;
            esac
            ;;
        iconv)
            case "$pkg_mgr" in
            apk) pkg="musl-utils" ;;
            *) error_and_exit "Which GNU/Linux do not have iconv built-in?" ;;
            esac
            ;;
        *) pkg=$cmd ;;
        esac
    }

    # 系统                       package名称                                    repo名称
    # centos/alma/rocky/fedora   epel-release                                   epel
    # oracle linux               oracle-epel-release                            ol9_developer_EPEL
    # opencloudos                epol-release                                   EPOL
    # anolis 23                  anolis-epao-release                            EPAO

    # anolis 8
    # [root@localhost ~]# yum search *ep*-release | grep -v next
    # ========================== Name Matched: *ep*-release ==========================
    # anolis-epao-release.noarch : EPAO Packages for Anolis OS 8 repository configuration
    # epel-aliyuncs-release.noarch : Extra Packages for Enterprise Linux repository configuration

    check_is_need_epel() {
        is_need_epel() {
            case "$pkg" in
            dpkg) true ;;
            jq) is_have_cmd yum && ! is_have_cmd dnf ;; # el7/ol7 的 jq 在 epel 仓库
            *) false ;;
            esac
        }

        get_epel_repo_name() {
            # el7 不支持 yum repolist --all，要使用 yum repolist all
            # el7 yum repolist 第一栏有 /x86_64 后缀，因此要去掉。而 el9 没有
            $pkg_mgr repolist all | awk '{print $1}' | awk -F/ '{print $1}' | grep -Ei 'ep(el|ol|ao)$'
        }

        get_epel_pkg_name() {
            # el7 不支持 yum list --available，要使用 yum list available
            $pkg_mgr list available | grep -E '(.*-)?ep(el|ol|ao)-(.*-)?release' |
                awk '{print $1}' | cut -d. -f1 | grep -v next | head -1
        }

        if is_need_epel; then
            if ! epel=$(get_epel_repo_name); then
                $pkg_mgr install -y "$(get_epel_pkg_name)"
                epel=$(get_epel_repo_name)
            fi
            enable_epel="--enablerepo=$epel"
        else
            enable_epel=
        fi
    }

    install_pkg_real() {
        text="$pkg"
        if [ "$pkg" != "$cmd" ]; then
            text+=" ($cmd)"
        fi
        echo "Installing package '$text'..."

        case $pkg_mgr in
        dnf)
            check_is_need_epel
            dnf install $enable_epel -y --setopt=install_weak_deps=False $pkg
            ;;
        yum)
            check_is_need_epel
            yum install $enable_epel -y $pkg
            ;;
        emerge) emerge --oneshot $pkg ;;
        pacman) pacman -Syu --noconfirm --needed $pkg ;;
        zypper) zypper install -y $pkg ;;
        apk)
            add_community_repo_for_alpine
            apk add $pkg
            ;;
        apt-get)
            if [ -z "$apt_updated" ]; then
                apt-get update
                apt_updated=1
            fi
            DEBIAN_FRONTEND=noninteractive apt-get install -y $pkg
            ;;
        nix-env)
            # 不指定 channel 会很慢，而且很占内存
            if [ -z "$nix_updated" ]; then
                nix-channel --update
                nix_updated=1
            fi
            nix-env -iA nixos.$pkg
            ;;
        esac
    }

    is_need_reinstall() {
        local cmd=$1

        # gentoo 默认编译的 unsquashfs 不支持 xz
        if [ "$cmd" = unsquashfs ] && is_have_cmd emerge && ! "$cmd" |& grep -wq xz; then
            echo "unsquashfs not supported xz. rebuilding."
            return 0
        fi

        # busybox grep 不支持 -oP
        # busybox lsblk 不支持 -r -n --inverse
        # busybox fdisk 无法显示 mbr 分区表的 id
        if { [ "$cmd" = grep ] || [ "$cmd" = lsblk ] || [ "$cmd" = fdisk ]; } &&
            is_have_cmd apk && "$cmd" --help |& grep -wq BusyBox; then
            return 0
        fi

        return 1
    }

    for cmd in "$@"; do
        if ! is_have_cmd $cmd || is_need_reinstall $cmd; then
            if ! find_pkg_mgr; then
                error_and_exit "Can't find compatible package manager. Please manually install $cmd."
            fi
            cmd_to_pkg
            install_pkg_real
        fi
    done >&2
}

is_valid_ram_size() {
    is_digit "$1" && [ "$1" -gt 0 ]
}

parse_dmidecode_ram() {
    awk '$1 == "Size:" && $2 ~ /^[0-9]+$/ {
        if ($3 == "GB" || $3 == "GiB") sum += $2 * 1024
        else if ($3 == "MB" || $3 == "MiB") sum += $2
    } END { if (sum > 0) printf "%.0f\n", sum }'
}

check_ram() {
    ram_standard=256

    # 按 lsmem -> dmidecode -> lshw -> /proc/meminfo 逐级兜底
    install_pkg lsmem
    ram_size=$(lsmem -b 2>/dev/null | grep 'Total online memory:' | awk '{ print $NF/1024/1024 }')

    if ! is_valid_ram_size "$ram_size"; then
        install_pkg dmidecode
        ram_size=$(dmidecode -t 17 | parse_dmidecode_ram)
    fi

    if ! is_valid_ram_size "$ram_size"; then
        install_pkg lshw
        # 保留 -i，兼容不同大小写输出
        ram_str=$(lshw -c memory -short | grep -i 'System Memory' | awk '{print $3}')
        ram_size=$(grep <<<$ram_str -o '[0-9]*')
        if grep <<<$ram_str -q GiB; then
            ram_size=$((ram_size * 1024))
        fi
    fi

    # 用于兜底，不太准确
    if ! is_valid_ram_size "$ram_size"; then
        ram_size_k=$(grep '^MemTotal:' /proc/meminfo | awk '{print $2}')
        ram_size=$((ram_size_k / 1024 + 64 + 4))
    fi

    if ! is_valid_ram_size "$ram_size"; then
        error_and_exit "Could not detect RAM size."
    fi

    if [ $ram_size -lt $ram_standard ]; then
        error_and_exit "Could not install $distro: RAM < $ram_standard MB."
    fi

    # Debian 9-11 的 installer 不支持安全创建 Btrfs swapfile，低内存时无法扩展内存。
    if [ "$distro" = debian ] && [ "$releasever" -le 11 ] && [ "$ram_size" -lt 512 ]; then
        error_and_exit "Could not install Debian $releasever with Btrfs: RAM < 512 MB."
    fi
}

is_efi() {
    [ -d /sys/firmware/efi ]
}

is_grub_dir_linked() {
    # cloudcone 重装前/重装后(方法1)
    if [ "$(readlink -f /boot/grub/grub.cfg)" = /boot/grub2/grub.cfg ]; then
        return 0
    fi
    if [ "$(readlink -f /boot/grub2/grub.cfg)" = /boot/grub/grub.cfg ]; then
        return 0
    fi
    # cloudcone 重装后(方法2)
    if [ -f /boot/grub2/grub.cfg ] && [ "$(cat /boot/grub2/grub.cfg)" = 'chainloader (hd0)+1' ]; then
        return 0
    fi
    return 1
}

is_secure_boot_enabled() {
    if is_efi; then
        if dmesg | grep -i 'Secure boot enabled'; then
            return 0
        fi
        install_pkg mokutil
        mokutil --sb-state 2>&1 | grep -i 'SecureBoot enabled'
    else
        return 1
    fi
}

# 只有 linux bios 是用本机的 grub/extlinux
is_use_local_grub_extlinux() {
    ! is_efi
}

is_use_local_grub() {
    if ! is_use_local_grub_extlinux; then
        return 1
    fi
    is_mbr_using_grub
}

is_use_local_extlinux() {
    if ! is_use_local_grub_extlinux; then
        return 1
    fi
    ! is_mbr_using_grub
}

is_mbr_using_grub() {
    find_main_disk
    # 各发行版不一定自带 strings hexdump xxd od 命令；用 -a 兼容 BusyBox grep
    head -c 440 /dev/$xda | grep -a -iq 'GRUB'
}

to_upper() {
    tr '[:lower:]' '[:upper:]'
}

to_lower() {
    tr '[:upper:]' '[:lower:]'
}

del_empty_lines() {
    sed '/^[[:space:]]*$/d'
}

prompt_password() {
    info "prompt password"
    warn false "Leave blank to use a random password."
    warn false "不填写则使用随机密码"
    while true; do
        # 特殊字符列表
        # 有的机器运行 centos 7 ，用 /dev/random 产生 16 位密码，开启了 rngd 也要 5 秒，关闭了 rngd 则长期阻塞
        chars='A-Za-z0-9~!@#$%^&*_=+`|(){}[]:;"<>,.?/-'
        random_password=$(tr -dc "$chars" </dev/urandom | head -c16)
        IFS= read -r -p "Password: " password
        if [ -n "$password" ]; then
            IFS= read -r -p "Retype password: " password_confirm
            if [ "$password" = "$password_confirm" ]; then
                break
            else
                error "Passwords don't match. Try again."
            fi
        else
            password=$random_password
            break
        fi
    done
}

save_password() {
    dir=$1

    # mkpasswd 有三个
    # expect 里的 mkpasswd 是用来生成随机密码的
    # whois 里的 mkpasswd 才是我们想要的，可能不支持 yescrypt，alpine 的 mkpasswd 是独立的包
    # busybox 里的 mkpasswd 也是我们想要的，但多数不支持 yescrypt

    # alpine 这两个包有冲突
    # apk add expect mkpasswd

    # 不要用 echo "$password" 保存密码，原因：
    # password="-n"
    # echo "$password"  # 空白

    # 明文密码
    # 假如用户运行 alpine live 直接打包硬盘镜像，如果保存了明文密码，则会暴露明文密码，因为 netboot initrd 在里面
    # 通过 --password 传入密码，history 有记录，也会暴露明文密码
    # /reinstall.log 也会暴露明文密码（已处理）
    # sha512
    # 以下系统均支持 sha512 密码，但是生成密码需要不同的工具
    # 兼容性     openssl   mkpasswd          busybox  python
    # centos 7     ×      只有expect的       需要编译    √
    # centos 8     √      只有expect的
    # debian 9     ×         √
    # ubuntu 16    ×         √
    # alpine       √      可能系统装了expect     √
    # others       √

    # alpine
    if is_have_cmd busybox && busybox mkpasswd --help 2>&1 | grep -wq sha512; then
        crypted=$(printf '%s' "$password" | busybox mkpasswd -m sha512)
    # others
    elif install_pkg openssl && openssl passwd --help 2>&1 | grep -wq '\-6'; then
        crypted=$(printf '%s' "$password" | openssl passwd -6 -stdin)
    # debian 9 / ubuntu 16
    elif is_have_cmd apt-get && install_pkg whois && mkpasswd -m help | grep -wq sha-512; then
        crypted=$(printf '%s' "$password" | mkpasswd -m sha-512 --stdin)
    # centos 7
    # crypt.mksalt 是 python3 的
    # 红帽把它 backport 到了 centos7 的 python2 上
    # 在其它发行版的 python2 上运行会出错
    elif is_have_cmd yum && is_have_cmd python2; then
        crypted=$(python2 -c "import crypt, sys; print(crypt.crypt(sys.argv[1], crypt.mksalt(crypt.METHOD_SHA512)))" "$password")
    else
        error_and_exit "Could not generate sha512 password."
    fi
    echo "$crypted" >"$dir/password-linux-sha512"

    return 0
}

get_mount_source() {
    mount | awk -v mountpoint="$1" '$3 == mountpoint { print $1; exit }'
}

get_disks_by_mountpoint() {
    local mountpoint=$1
    local source disks

    source=$(get_mount_source "$mountpoint")
    [ -n "$source" ] || return 1

    disks=$(lsblk -rno NAME,TYPE --inverse "$source" | awk '$2 == "disk" { print $1 }' | sort -u)
    [ -n "$disks" ] || return 1
    printf '%s\n' "$disks"
}

# 记录主硬盘
find_main_disk() {
    if [ -n "$main_disk" ]; then
        return
    fi

    # centos7下测试     lsblk --inverse $mapper | grep -w disk     grub2-probe -t disk /
    # 跨硬盘btrfs       只显示第一个硬盘                            显示两个硬盘
    # 跨硬盘lvm         显示两个硬盘                                显示/dev/mapper/centos-root
    # 跨硬盘软raid      显示两个硬盘                                显示/dev/md127

    install_pkg lsblk
    root_source=$(get_mount_source /)
    if [ -z "$root_source" ]; then
        error_and_exit "Could not find root mount source."
    fi

    if ! xda=$(get_disks_by_mountpoint /); then
        error_and_exit "Could not find main disk from $root_source."
    fi

    # 检测主硬盘是否横跨多个磁盘
    os_across_disks_count=$(awk 'NF {count++} END {print count+0}' <<<"$xda")
    if [ $os_across_disks_count -eq 1 ]; then
        info "Main disk: $xda"
    else
        error_and_exit "OS across $os_across_disks_count disk: $xda"
    fi

    # 独立 /boot 或 EFI 分区如果位于其它磁盘，自动选择目标盘风险过高。
    for mountpoint in /boot /boot/efi /efi; do
        mount_source=$(get_mount_source "$mountpoint")
        [ -n "$mount_source" ] || continue

        if ! mount_disks=$(get_disks_by_mountpoint "$mountpoint"); then
            error_and_exit "Could not find disk for $mountpoint from $mount_source."
        fi
        mount_disk_count=$(awk 'NF {count++} END {print count+0}' <<<"$mount_disks")
        if [ "$mount_disk_count" -ne 1 ] || [ "$mount_disks" != "$xda" ]; then
            error_and_exit "$mountpoint is not on the root disk: root=$xda, $mountpoint=$mount_disks"
        fi
    done

    # 可以用 dd 找出 guid?

    # centos7 blkid lsblk 不显示 PTUUID
    # centos7 sfdisk 不显示 Disk identifier
    # alpine blkid 不显示 gpt 分区表的 PTUUID
    # 因此用 fdisk

    # Disk identifier: 0x36778223                                  # gnu fdisk + mbr
    # Disk identifier: D6B17C1A-FA1E-40A1-BDCB-0278A3ED9CFC        # gnu fdisk + gpt
    # Disk identifier (GUID): d6b17c1a-fa1e-40a1-bdcb-0278a3ed9cfc # busybox fdisk + gpt
    # 不显示 Disk identifier                                        # busybox fdisk + mbr

    # 获取 xda 的 id
    install_pkg fdisk
    main_disk=$(fdisk -l /dev/$xda | grep 'Disk identifier' | awk '{print $NF}' | sed 's/0x//')

    # 检查 id 格式是否正确
    if ! grep -Eix '[0-9a-f]{8}' <<<"$main_disk" &&
        ! grep -Eix '[0-9a-f-]{36}' <<<"$main_disk"; then
        error_and_exit "Disk ID is invalid: $main_disk"
    fi
}

is_found_ipv4_netconf() {
    [ -n "$ipv4_mac" ] && [ -n "$ipv4_addr" ] && [ -n "$ipv4_gateway" ]
}

is_found_ipv6_netconf() {
    [ -n "$ipv6_mac" ] && [ -n "$ipv6_addr" ] && [ -n "$ipv6_gateway" ]
}

collect_netconf() {
    # linux
    # 通过默认网关得到默认网卡

    # 多个默认路由下
    # ip -6 route show default dev ens3 完全不显示

    # ip -6 route show default
    # default proto static metric 1024 pref medium
    #         nexthop via 2a01:1111:262:4940::2 dev ens3 weight 1 onlink
    #         nexthop via fe80::5054:ff:fed4:5286 dev ens3 weight 1

    # ip -6 route show default
    # default via 2602:1111:0:80::1 dev eth0 metric 1024 onlink pref medium

    # arch + vultr
    # ip -6 route show default
    # default nhid 4011550343 via fe80::fc00:5ff:fe3d:2714 dev enp1s0 proto ra metric 1024 expires 1504sec pref medium

    for v in 4 6; do
        probe=
        if [ $v -eq 4 ]; then
            probe=1.1.1.1
        else
            probe=2606:4700:4700::1111
        fi

        route_line=$(ip -$v route get "$probe" 2>/dev/null | head -1)
        ethx=$(awk '{for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}' <<<"$route_line")
        gateway=$(awk '{for (i=1;i<=NF;i++) if ($i=="via") {print $(i+1); exit}}' <<<"$route_line")
        src_addr=$(awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}' <<<"$route_line")

        if [ -z "$ethx" ] && via_gateway_dev_ethx=$(ip -$v route show default | grep -Ewo 'via [^ ]+ dev [^ ]+' | head -1 | grep .); then
            read -r _ gateway _ ethx <<<"$via_gateway_dev_ethx"
        fi

        if [ -n "$ethx" ]; then
            set_var ipv${v}_ethx "$ethx" # can_use_cloud_kernel 要用
            set_var ipv${v}_mac "$(ip link show dev "$ethx" | grep link/ether | head -1 | awk '{print $2}')"

            if [ -z "$gateway" ]; then
                gateway=$(ip -$v route show default dev "$ethx" | awk '{for (i=1;i<=NF;i++) if ($i=="via") {print $(i+1); exit}}')
            fi
            set_var ipv${v}_gateway "$gateway"

            all_addrs=$(ip -$v -o addr show scope global dev "$ethx" | grep -v temporary | awk '{print $4}')

            addr=
            if [ -n "$src_addr" ]; then
                addr=$(printf '%s\n' "$all_addrs" | awk -v src="$src_addr" '$0 ~ "^"src"/" {print; exit}')
            fi
            if [ -z "$addr" ]; then
                addr=$(printf '%s\n' "$all_addrs" | head -1)
            fi
            set_var ipv${v}_addr "$addr"

            if [ $v -eq 6 ]; then
                extra_addrs=$(printf '%s\n' "$all_addrs" | awk -v primary="$addr" '
                    $0 != primary {
                        if (seen) {
                            printf ","
                        }
                        printf "%s", $0
                        seen=1
                    }
                ')
                set_var ipv${v}_extra_addrs "$extra_addrs"
            fi
        fi
    done

    if ! is_found_ipv4_netconf && ! is_found_ipv6_netconf; then
        error_and_exit "Can not get IP info."
    fi

    info "Network Info"
    echo "IPv4 MAC: $ipv4_mac"
    echo "IPv4 Address: $ipv4_addr"
    echo "IPv4 Gateway: $ipv4_gateway"
    echo "---"
    echo "IPv6 MAC: $ipv6_mac"
    echo "IPv6 Address: $ipv6_addr"
    echo "IPv6 Gateway: $ipv6_gateway"
    echo
}

get_maybe_efi_dirs_in_linux() {
    efi_parttype=c12a7328-f81f-11d2-ba4b-00a0c93ec93b
    {
        if is_have_cmd lsblk; then
            lsblk -nrpo PARTTYPE,MOUNTPOINT 2>/dev/null |
                awk -v uuid="$efi_parttype" 'tolower($1)==uuid && $2!="" {print $2}'
        fi
        mount | awk '$5=="vfat" || $5=="autofs" {print $3}' | grep -E '/boot|/efi' || true
    } | sort -u
}

get_disk_by_part() {
    dev_part=$1
    install_pkg lsblk >&2
    lsblk -rn --inverse "$dev_part" | grep -w disk | awk '{print $1}'
}

get_part_num_by_part() {
    dev_part=$1
    grep -oE '[0-9]*$' <<<"$dev_part"
}

grep_efi_entry() {
    # efibootmgr
    # BootCurrent: 0002
    # Timeout: 1 seconds
    # BootOrder: 0000,0002,0003,0001
    # Boot0000* sles-secureboot
    # Boot0001* CD/DVD Rom
    # Boot0002* Hard Disk
    # Boot0003* sles-secureboot
    # MirroredPercentageAbove4G: 0.00
    # MirrorMemoryBelow4GB: false

    # 根据文档，* 表示 active，也就是说有可能没有*(代表inactive)
    # https://manpages.debian.org/testing/efibootmgr/efibootmgr.8.en.html
    grep -E '^Boot[0-9a-fA-F]{4}'
}

# trans.sh 有同名方法
grep_efi_index() {
    awk '{print $1}' | sed -e 's/Boot//' -e 's/\*//'
}

add_efi_entry_in_linux() {
    source=$1

    install_pkg efibootmgr

    for efi_part in $(get_efi_dirs_or_exit); do
        if find "$efi_part" -iname "*.efi" -print -quit | grep -q .; then
            dist_dir=$efi_part/EFI/reinstall
            basename=$(basename $source)
            mkdir -p $dist_dir

            if [[ "$source" = http* ]]; then
                curl -Lo "$dist_dir/$basename" "$source"
            else
                cp -f "$source" "$dist_dir/$basename"
            fi

            install_pkg findmnt
            # arch findmnt 会得到
            # systemd-1
            # /dev/sda2
            dev_part=$(findmnt -T "$dist_dir" -no SOURCE | grep '^/dev/')

            set -- efibootmgr --create-only \
                --disk "/dev/$(get_disk_by_part $dev_part)" \
                --part "$(get_part_num_by_part $dev_part)" \
                --label "$(get_entry_name)" \
                --loader "\\EFI\\reinstall\\$basename"

            if ! res=$("$@"); then
                echo "Command: $*"
                echo "$res"
                error_and_exit "Could not add efi entry."
            fi

            id=$(echo "$res" | grep_efi_entry | tail -1 | grep_efi_index || true)
            if [ -z "$id" ]; then
                echo "Command: $*"
                echo "$res"
                error_and_exit "Could not find new efi entry id."
            fi
            efibootmgr --bootnext "$id"
            return
        fi
    done

    error_and_exit "Can't find efi partition."
}

get_efi_dirs_or_exit() {
    get_maybe_efi_dirs_in_linux | grep . || error_and_exit "Can't find efi partition."
}

get_grub_efi_filename() {
    case "$basearch" in
    x86_64) echo grubx64.efi ;;
    aarch64) echo grubaa64.efi ;;
    esac
}

install_grub_linux_efi() {
    info 'download grub efi'

    grub_efi=$(get_grub_efi_filename)

    # 这里从 Fedora 仓库下载的是通用 GRUB EFI 二进制，仅用于引导重装环境。
    # 本项目没有 Fedora 安装目标支持。
    # 不要用 download.fedoraproject.org，ipv6 环境可能跳转失败
    fedora_ver=43
    local grub_path="releases/$fedora_ver/Everything/$basearch/os/EFI/BOOT/$grub_efi"
    if is_in_china; then
        download_file "$tmp/$grub_efi" \
            "https://mirrors.ustc.edu.cn/fedora/$grub_path" \
            "https://mirror.nju.edu.cn/fedora/$grub_path" \
            "https://d2lzkl7pfhq30w.cloudfront.net/pub/fedora/linux/$grub_path" || exit 1
    else
        download_file "$tmp/$grub_efi" \
            "https://d2lzkl7pfhq30w.cloudfront.net/pub/fedora/linux/$grub_path" || exit 1
    fi

    add_efi_entry_in_linux $tmp/$grub_efi
}

copy_installer_files_to_efi() {
    local dist_dir=$1 failed=0

    [ -d "$dist_dir" ] || return 1

    cp -f /reinstall-vmlinuz "$dist_dir/reinstall-vmlinuz.tmp" || failed=1
    cp -f /reinstall-initrd "$dist_dir/reinstall-initrd.tmp" || failed=1
    if is_use_firmware; then
        cp -f /reinstall-firmware "$dist_dir/reinstall-firmware.tmp" || failed=1
    fi

    if [ "$failed" -eq 0 ]; then
        mv -f "$dist_dir/reinstall-vmlinuz.tmp" "$dist_dir/reinstall-vmlinuz" || failed=1
        mv -f "$dist_dir/reinstall-initrd.tmp" "$dist_dir/reinstall-initrd" || failed=1
        if is_use_firmware; then
            mv -f "$dist_dir/reinstall-firmware.tmp" "$dist_dir/reinstall-firmware" || failed=1
        fi
    fi

    if [ "$failed" -ne 0 ]; then
        rm -f "$dist_dir/reinstall-vmlinuz.tmp" "$dist_dir/reinstall-initrd.tmp" "$dist_dir/reinstall-firmware.tmp"
        return 1
    fi
}


find_grub_extlinux_cfg() {
    dir=$1
    filename=$2
    keyword=$3

    # 当 ln -s /boot/grub /boot/grub2 时
    # find /boot/ 会自动忽略 /boot/grub2 里面的文件
    cfgs=$(
        # 只要 $dir 存在
        # 无论是否找到结果，返回值都是 0
        find $dir \
            -type f -name $filename \
            -exec grep -E -l "$keyword" {} \;
    )

    count="$(awk 'NF {count++} END {print count+0}' <<<"$cfgs")"
    if [ "$count" -eq 1 ]; then
        awk 'NF {print}' <<<"$cfgs"
    else
        error_and_exit "Find $count $filename."
    fi
}

# 空格、&、用户输入的网址要加引号，否则 grub 无法正确识别
is_need_quote() {
    [[ "$1" = *' '* ]] || [[ "$1" = *'&'* ]] || [[ "$1" = http* ]]
}

build_extra_cmdline() {
    # 使用 extra_xxx=yyy 而不是 extra.xxx=yyy
    # 因为 debian installer /lib/debian-installer-startup.d/S02module-params
    # 会将 extra.xxx=yyy 写入新系统的 /etc/modprobe.d/local.conf
    # https://answers.launchpad.net/ubuntu/+question/249456
    # https://salsa.debian.org/installer-team/rootskel/-/blob/master/src/lib/debian-installer-startup.d/S02module-params?ref_type=heads
    for key in confhome force_cn main_disk \
        elts deb_mirror security_host disable_apt_services \
        ssh_port hostname timezone bbr ethx no_cloud_kernel; do
        value=${!key}
        if [ "$key" = bbr ] || [ "$key" = ethx ] || [ "$key" = no_cloud_kernel ] || [ "$key" = disable_apt_services ]; then
            if [ -n "$value" ]; then
                extra_cmdline+=" extra_$key=$value"
            fi
        elif [ -n "$value" ]; then
            is_need_quote "$value" &&
                extra_cmdline+=" extra_$key='$value'" ||
                extra_cmdline+=" extra_$key=$value"
        fi
    done

    # cloudcone 特殊处理
    if is_grub_dir_linked; then
        extra_cmdline+=" extra_link_grub_dir=1"
    fi
}

echo_tmp_ttys() {
    case "$basearch" in
    x86_64) echo "console=ttyS0,115200n8 console=tty0" ;;
    aarch64) echo "console=ttyS0,115200n8 console=ttyAMA0,115200n8 console=tty0" ;;
    esac
}

get_entry_name() {
    printf 'reinstall ('
    printf '%s' "$distro"
    if [ -n "$releasever" ]; then
        printf ' %s' "$releasever"
    fi
    printf ')'
}

# shellcheck disable=SC2154
build_nextos_cmdline() {
    if [ "$nextos_distro" = alpine ]; then
        nextos_cmdline="alpine_repo=$nextos_repo modloop=$nextos_modloop $(echo_tmp_ttys)"
    else
        nextos_cmdline="lowmem/low=1 auto=true priority=critical"
        nextos_cmdline+=" url=$nextos_ks"
        nextos_cmdline+=" mirror/http/hostname=${nextos_udeb_mirror%/*}"
        nextos_cmdline+=" mirror/http/directory=/${nextos_udeb_mirror##*/}"
        nextos_cmdline+=" base-installer/kernel/image=$nextos_kernel"
        # 安全源主机名（debconf 只接受主机名，apt-setup 会补 /debian-security）
        # 为空时使用官方默认值，由 preseed 里的 debconf 设置负责关闭服务。
        if [ -n "$security_host" ]; then
            nextos_cmdline+=" apt-setup/security_host=$security_host"
        fi
        if [ "${nextos_releasever:-0}" -ge 13 ]; then
            nextos_cmdline+=" systemd.ssh_auto=no"
        fi
    fi

    # Debian 安装器阶段不追加 console 参数，避免 Debian installer 界面被固定到串口。
    # nextos_cmdline+=" mem=256M"
    # nextos_cmdline+=" lowmem=+1"
}

build_cmdline() {
    # nextos
    build_nextos_cmdline

    # extra
    build_extra_cmdline

    cmdline="$nextos_cmdline $extra_cmdline"
}

# 脚本可能多次运行，先清理之前的残留
mkdir_clear() {
    dir=$1

    if [ -z "$dir" ] || [ "$dir" = / ]; then
        return
    fi

    rm -rf $dir
    mkdir -p $dir
}

mod_inittab_for_screen() {
    # reopen-console 已创建主终端；其他可用终端共享同一安装界面。
    for tty in tty1 ttyS0 ttyAMA0; do
        if [ "$tty" = tty1 ] && grep -q '^tty[01]:' /etc/inittab; then
            continue
        fi
        if ! grep -q "^$tty:" /etc/inittab && [ -c "/dev/$tty" ] &&
            { stty -g -F "/dev/$tty" >/dev/null || echo >"/dev/$tty"; } 2>/dev/null; then
            echo "$tty::respawn:screen -x root/ -p 1" >>/etc/inittab
        fi
    done
}

force_serial_if_exists() {
    # 较小的串口界面通过 screen 同步到 VNC，避免分辨率/UTF-8 导致乱码。
    c_tty=$(grep -F '(EC' /proc/consoles | cut -d' ' -f1)
    case "$c_tty" in ttyAMA0 | ttyS0) ;; *) c_tty= ;; esac
    for tty in $c_tty ttyAMA0 ttyS0; do
        if [ -c "/dev/$tty" ] &&
            { stty -g -F "/dev/$tty" >/dev/null || echo >"/dev/$tty"; } 2>/dev/null; then
            consoles=$tty
            preferred=$tty
            break
        fi
    done
}

mod_debian_console() {
    # 强制 Debian installer 使用 screen。bterm/串口选择在部分 VNC 环境下只显示内核日志，
    # 后续安装界面会跑到串口，导致 VNC 看不到进度。
    menu_script=$(first_existing_path \
        usr/lib/debian-installer.d/S70menu \
        lib/debian-installer.d/S70menu) || true
    if [ -n "$menu_script" ]; then
        echo 'if false && : \' |
            insert_into_file "$menu_script" before 'if [ -x "$bterm" ]' -F || true
        echo 'if true  || : \' |
            insert_into_file "$menu_script" before 'if [ -x "$screen_bin" -a' -F || true
    fi

    # Debian 9 尚未在 reopen-console 中维护 inittab。
    if [ "$releasever" -ge 10 ]; then
        local reopen_console term_script
        reopen_console=$(first_existing_path sbin/reopen-console usr/sbin/reopen-console)
        term_script=$(first_existing_path usr/lib/debian-installer.d/S40term-linux lib/debian-installer.d/S40term-linux)
        get_function_content mod_inittab_for_screen |
            insert_into_file "$reopen_console" before 'kill -HUP 1' -F
        get_function_content force_serial_if_exists |
            insert_into_file "$reopen_console" before 'if [ $PRESEEDING = 1 ]; then' -F
        # 保留本地 usr/lib 与 lib 路径兼容；tty1 同步显示安装界面。
        echo 'if false && : \' |
            insert_into_file "$term_script" before 'if [ -d /usr/lib/locale/C.UTF-8 ]; then' -F
    fi
}

mod_initrd_debian() {
    # 允许配置 IPv4 onlink 网关
    sed -Ei 's,&&( onlink=),||\1,' etc/udhcpc/default.script

    mod_debian_console

    # 改写 netcfg.postinst，在安装期采集并固化网络配置
    netcfg() {
        #!/bin/sh
        # shellcheck source=/dev/null
        . /usr/share/debconf/confmodule
        db_progress START 0 5 debian-installer/netcfg/title

        : get_ip_conf_cmd

        # 运行 trans.sh，保存配置
        db_progress INFO base-installer/progress/netcfg
        sh /trans.sh
        db_progress STEP 1
    }

    # 直接覆盖 net-retriever，方便调试
    # curl -Lo /usr/lib/debian-installer/retriever/net-retriever $confhome/net-retriever

    postinst=var/lib/dpkg/info/netcfg.postinst
    get_function_content netcfg >$postinst
    get_ip_conf_cmd | insert_into_file $postinst after ": get_ip_conf_cmd"
    # cat $postinst

    change_priority() {
        while IFS= read -r line; do
            if [[ "$line" = Package:* ]]; then
                package=$(echo "$line" | cut -d' ' -f2-)

            elif [[ "$line" = Priority:* ]]; then
                # shellcheck disable=SC2154
                if [ "$line" = "Priority: standard" ]; then
                    for p in $disabled_list; do
                        if [ "$package" = "$p" ]; then
                            line="Priority: optional"
                            break
                        fi
                    done
                elif [[ "$package" = ata-modules* ]]; then
                    # 改成强制安装
                    # 因为是 pata-modules sata-modules scsi-modules 的依赖
                    # 但我们没安装它们，也就不会自动安装 ata-modules
                    line="Priority: standard"
                fi
            fi
            echo "$line"
        done
    }

    # shellcheck disable=SC2012
    kver=$(ls -d lib/modules/* | awk -F/ '{print $NF}')

    net_retriever=usr/lib/debian-installer/retriever/net-retriever
    # shellcheck disable=SC2016
    sed -i 's,>> "$1",| change_priority >> "$1",' $net_retriever
    insert_into_file $net_retriever after '#!/bin/sh' <<EOF
disabled_list="
depthcharge-tools-installer
kickseed-common
nobootloader

partman-cros
partman-iscsi
partman-jfs
partman-md
partman-xfs
rescue-check
wpasupplicant-udeb
lilo-installer
systemd-boot-installer
nic-modules-$kver-di
nic-pcmcia-modules-$kver-di
nic-usb-modules-$kver-di
nic-wireless-modules-$kver-di
nic-shared-modules-$kver-di
pcmcia-modules-$kver-di
pcmcia-storage-modules-$kver-di
cdrom-core-modules-$kver-di
firewire-core-modules-$kver-di
usb-storage-modules-$kver-di
isofs-modules-$kver-di
jfs-modules-$kver-di
xfs-modules-$kver-di
loop-modules-$kver-di
pata-modules-$kver-di
sata-modules-$kver-di
scsi-modules-$kver-di
"

$(get_function change_priority)
EOF

    # https://github.com/linuxhw/LsPCI?tab=readme-ov-file#storageata-pci
    # https://debian.pkgs.org/12/debian-main-amd64/linux-image-6.1.0-18-cloud-amd64_6.1.76-1_amd64.deb.html
    # https://deb.debian.org/debian/pool/main/l/linux-signed-amd64/
    # https://deb.debian.org/debian/dists/bookworm/main/debian-installer/binary-all/Packages.xz
    # https://deb.debian.org/debian/dists/bookworm/main/debian-installer/binary-amd64/Packages.xz
    # 以下是 debian-installer 有的驱动，这些驱动云内核不一定都有，(+)表示云内核有
    # scsi-core-modules 默认安装（不用修改），是 ata-modules 的依赖
    #                   包含 sd_mod.ko(+) scsi_mod.ko(+) scsi_transport_fc.ko(+) scsi_transport_sas.ko(+) scsi_transport_spi.ko(+)
    # ata-modules       默认可选（改成必装），是下方模块的依赖。只有 ata_generic.ko(+) 和 libata.ko(+) 两个驱动

    # pata-modules      默认安装（改成可选），里面的驱动都是 pata_ 开头，但只有 pata_legacy.ko(+) 在云内核中
    # sata-modules      默认安装（改成可选），里面的驱动大部分是 sata_ 开头的，其他重要的还有 ahci.ko libahci.ko ata_piix.ko(+)
    #                   云内核没有 sata 模块，也没有内嵌，有一个 CONFIG_SATA_HOST=y，libata-$(CONFIG_SATA_HOST)	+= libata-sata.o
    # scsi-modules      默认安装（改成可选），包含 nvme.ko(+) 和各种虚拟化驱动(+)

    download_and_extract_deb() {
        local type=$1
        local package=$2
        local extract_dir=$3
        local mirror url deb_list deb_path

        case "$type" in
        deb)
            mirror=$nextos_deb_mirror
            url=http://$mirror/dists/$nextos_codename/main/binary-$basearch_alt/Packages.gz
            ;;
        udeb)
            mirror=$nextos_udeb_mirror
            url=http://$mirror/dists/$nextos_codename/main/debian-installer/binary-$basearch_alt/Packages.gz
            ;;
        esac

        # 获取 deb/udeb 列表
        deb_list=$tmp/${type}_list
        if ! [ -f $deb_list ]; then
            curl -L "$url" | zcat | grep 'Filename:' | awk '{print $2}' >$deb_list
        fi

        # 下载 deb/udeb
        deb_path=$(grep -F "/${package}_" "$deb_list" | head -1 || true)
        if [ -z "$deb_path" ]; then
            error_and_exit "Could not find package $package in $url."
        fi
        curl -Lo $tmp/tmp.deb http://$mirror/"$deb_path"

        # 使用 ar tar xz
        # centos7 ar 不支持 --output
        install_pkg ar tar xz
        (cd $tmp && ar x $tmp/tmp.deb)
        tar xf $tmp/data.tar.xz -C $extract_dir
    }

    cp_debian_driver() {
        # debian 13 的 linux-image.deb 有 /usr/lib 没有 /lib
        # debian 13 的 scsi-modules.udeb 没有 /usr/lib 有 /lib
        local src_drivers_dir=$1/lib/modules/$kver/kernel/drivers
        if ! [ -d "$src_drivers_dir" ]; then
            src_drivers_dir=$1/usr/lib/modules/$kver/kernel/drivers
        fi
        local extra_drivers=$2
        local dst_drivers_dir=$initrd_dir/lib/modules/$kver/kernel/drivers

        (
            cd "$src_drivers_dir"
            for driver in $extra_drivers; do
                # 模块可能有压缩，因此要有 *
                if ! find "$dst_drivers_dir" -name "$driver.ko*" | grep -q .; then
                    echo "adding driver: $driver"
                    file=$(find . -name "$driver.ko*" | head -1)
                    if [ -z "$file" ]; then
                        error_and_exit "Could not find kernel module: $driver"
                    fi
                    cp -fv --parents "$file" "$dst_drivers_dir"
                fi
            done
        )
    }

    # 在 debian installer 中判断能否用云内核
    create_can_use_cloud_kernel_sh can_use_cloud_kernel.sh

    # 下载 fix-eth-name 脚本
    curl -LO "$confhome/fix-eth-name.sh"
    curl -LO "$confhome/fix-eth-name.service"

    curl -LO "$confhome/get-xda.sh"

    # 可以节省一点内存？
    menu_bin=$(first_existing_path \
        usr/lib/debian-installer/menu \
        lib/debian-installer/menu)
    echo 'export DEBCONF_DROP_TRANSLATIONS=1' |
        insert_into_file "$menu_bin" before 'exec debconf'

    if is_debian_elts; then
        # 这个 keyring 是安装期 APT / net-retriever 验证 ELTS 仓库签名的信任根，
        # 必须校验指纹：否则 HTTPS 一旦被降级或镜像被替换，
        # 前面所有包签名校验都建立在攻击者提供的公钥之上。
        freexian_key_fpr=AB597C4F6F3380BD4B2BEBC2A07310D369055D5A
        freexian_key_tmp=$tmp/freexian-archive-key.gpg
        curl -Lo "$freexian_key_tmp" https://deb.freexian.com/extended-lts/archive-key.gpg || \
            error_and_exit "Could not download the Freexian ELTS archive key."
        # gpg 不一定在极简宿主上，有就校验；没有则只提示（宿主侧校验见下）
        if is_have_cmd gpg; then
            actual_fpr=$(gpg --show-keys --with-colons "$freexian_key_tmp" 2>/dev/null |
                awk -F: '$1 == "fpr" { print $10; exit }')
            if [ "$actual_fpr" != "$freexian_key_fpr" ]; then
                error_and_exit "
Freexian archive key fingerprint mismatch.
Expected: $freexian_key_fpr
Actual:   ${actual_fpr:-<none>}
Refusing to trust this key."
            fi
            info false "Freexian archive key fingerprint verified."
        else
            warn "gpg not available on this host; the Freexian key fingerprint was not verified."
        fi
        mv -f "$freexian_key_tmp" usr/share/keyrings/debian-archive-keyring.gpg
    fi

    # 提前下载 fdisk
    # 因为 fdisk-udeb 包含 fdisk 和 sfdisk，提前下载可减少占用
    mkdir_clear $tmp/fdisk
    download_and_extract_deb udeb fdisk-udeb $tmp/fdisk
    cp -f $tmp/fdisk/usr/sbin/fdisk usr/sbin/

    # 提前下载 pci-hyperv。udeb 没有这个模块，缺少时 Azure 可能找不到 NVMe 硬盘。
    if [ -d /sys/module/pci_hyperv ] &&
        ! ls lib/modules/$kver/kernel/drivers/pci/*/pci-hyperv.ko* >/dev/null 2>&1 &&
        ! grep -Fq /pci-hyperv.ko lib/modules/$kver/modules.builtin; then
        mkdir_clear $tmp/linux-image-$kver
        download_and_extract_deb deb linux-image-$kver $tmp/linux-image-$kver
        cp_debian_driver $tmp/linux-image-$kver pci-hyperv
    fi

    # >256M
    if [ $ram_size -gt 256 ]; then
        sed -i '/^pata-modules/d' $net_retriever
        sed -i '/^sata-modules/d' $net_retriever
        sed -i '/^scsi-modules/d' $net_retriever
    else
        # <=256M 极限优化
        find_main_disk
        extra_drivers=
        for driver in $(get_disk_drivers $xda); do
            echo "using driver: $driver"
            case $driver in
            nvme)
                extra_drivers+=" nvme nvme-core"
                # debian 13+ 有 nvme-auth 模块，添加后才能识别部分 NVMe 硬盘。
                if grep -q nvme-auth lib/modules/$kver/modules.order; then
                    extra_drivers+=" nvme-auth"
                fi
                ;;
            # xen 的横杠特别不同
            xen_blkfront) extra_drivers+=" xen-blkfront" ;;
            xen_scsifront) extra_drivers+=" xen-scsifront" ;;
            virtio_blk | virtio_scsi | hv_storvsc | vmw_pvscsi) extra_drivers+=" $driver" ;;
            pata_legacy) sed -i '/^pata-modules/d' $net_retriever ;; # 属于 pata-modules
            ata_piix | ahci) sed -i '/^sata-modules/d' $net_retriever ;; # AHCI 依赖 libahci，安装整个 sata udeb
            ata_generic) ;;                                          # 属于 ata-modules，不用处理，因为我们设置强制安装了 ata-modules
            esac
        done

        # extra drivers
        # xen 还需要以下两个？
        # kernel/drivers/xen/xen-scsiback.ko
        # kernel/drivers/block/xen-blkback/xen-blkback.ko
        # 但反查也找不到 curl https://deb.debian.org/debian/dists/bookworm/main/Contents-udeb-amd64.gz | zcat | grep xen
        if [ -n "$extra_drivers" ]; then
            mkdir_clear $tmp/scsi
            download_and_extract_deb udeb scsi-modules-$kver-di $tmp/scsi
            cp_debian_driver $tmp/scsi "$extra_drivers"
        fi
    fi

    # amd64)
    # 	level1=737 # MT=754108, qemu: -m 780
    # 	level2=424 # MT=433340, qemu: -m 460
    # 	min=316    # MT=322748, qemu: -m 350

    # 将 use_level 2 9 修改为 use_level 1
    # x86 use_level 2 会出现 No root file system is defined.
    # arm 即使 use_level 1 也会出现 No root file system is defined.
    lowmem_script=$(first_existing_path \
        usr/lib/debian-installer-startup.d/S15lowmem \
        lib/debian-installer-startup.d/S15lowmem)
    sed -i 's/use_level=[29]/use_level=1/' "$lowmem_script"

    # trans.sh 已直接维护为 Debian 安装期 helper，无需再二次改写
}

get_disk_drivers() {
    get_drivers "/sys/block/$1"
}

get_net_drivers() {
    get_drivers "/sys/class/net/$1"
}

get_drivers() {
    # 有以下结果组合出现
    # sd_mod
    # virtio_blk
    # virtio_scsi
    # virtio_pci
    # pcieport
    # xen_blkfront
    # ahci
    # nvme
    # pci_hyperv
    # mptspi
    # mptsas
    # vmw_pvscsi
    (
        cd "$(readlink -f $1)"
        while ! [ "$(pwd)" = / ]; do
            if [ -d driver ]; then
                if [ -d driver/module ]; then
                    # 显示全名，例如 xen_blkfront sd_mod
                    # 但 ahci 没有这个文件，所以 else 不能省略
                    basename "$(readlink -f driver/module)"
                else
                    # 不显示全名，例如 vbd sd
                    basename "$(readlink -f driver)"
                fi
            fi
            cd ..
        done
    )
}

exit_if_cant_use_cloud_kernel() {
    find_main_disk
    collect_netconf

    # shellcheck disable=SC2154
    if ! can_use_cloud_kernel "$xda" $ipv4_ethx $ipv6_ethx; then
        error_and_exit "Can't use cloud kernel. And not enough RAM to run normal kernel."
    fi
}

can_use_cloud_kernel() {
    # initrd 下也要使用，不要用 <<<

    # Debian 13 起云内核包含 AHCI；旧版本仍需使用普通内核。
    cloud_eth_modules='ena|gve|mana|virtio_net|xen_netfront|hv_netvsc|vmxnet3|mlx4_en|mlx4_core|mlx5_core|ixgbevf'
    cloud_blk_modules='ata_generic|ata_piix|pata_legacy|nvme|virtio_blk|virtio_scsi|xen_blkfront|xen_scsifront|hv_storvsc|vmw_pvscsi'
    if [ "$releasever" -ge 13 ]; then
        cloud_blk_modules="$cloud_blk_modules|ahci"
    fi

    # disk
    drivers="$(get_disk_drivers $1)"
    shift
    for driver in $drivers; do
        echo "using disk driver: $driver"
    done
    echo "$drivers" | grep -Ewq "$cloud_blk_modules" || return 1

    # net
    [ $# -gt 0 ] || return 1

    # v4 v6 eth 相同，只检查一次
    if [ $# -gt 1 ] && [ "$1" = "$2" ]; then
        shift
    fi
    while [ $# -gt 0 ]; do
        drivers="$(get_net_drivers $1)"
        shift
        for driver in $drivers; do
            echo "using net driver: $driver"
        done
        echo "$drivers" | grep -Ewq "$cloud_eth_modules" || return 1
    done
}

create_can_use_cloud_kernel_sh() {
    cat <<EOF >$1
        $(get_function get_drivers)
        $(get_function get_net_drivers)
        $(get_function get_disk_drivers)
        $(get_function can_use_cloud_kernel)

        releasever="$releasever"
        can_use_cloud_kernel "\$@"
EOF
}

get_ip_conf_cmd() {
    if ! is_found_ipv4_netconf && ! is_found_ipv6_netconf; then
        collect_netconf >&2
    fi
    if is_in_china; then
        is_in_china=true
    else
        is_in_china=false
    fi

    sh=/initrd-network.sh
    if is_found_ipv4_netconf && is_found_ipv6_netconf && [ "$ipv4_mac" = "$ipv6_mac" ]; then
        echo "'$sh' '$ipv4_mac' '$ipv4_addr' '$ipv4_gateway' '$ipv6_addr' '$ipv6_gateway' '$is_in_china' '$ipv6_extra_addrs'"
    else
        if is_found_ipv4_netconf; then
            echo "'$sh' '$ipv4_mac' '$ipv4_addr' '$ipv4_gateway' '' '' '$is_in_china' ''"
        fi
        if is_found_ipv6_netconf; then
            echo "'$sh' '$ipv6_mac' '' '' '$ipv6_addr' '$ipv6_gateway' '$is_in_china' '$ipv6_extra_addrs'"
        fi
    fi
}


mod_initrd_alpine() {
    local txt_to_grep

    # 预先识别主盘，并把全部安装参数与辅助脚本打入 initrd，
    # 避免重启进入 Alpine netboot 后再依赖访问 GitHub Raw。
    find_main_disk

    curl -Lo "$initrd_dir/alpine-install.sh" "$confhome/alpine-install.sh"
    if ! grep -iq "$SCRIPT_VERSION" "$initrd_dir/alpine-install.sh"; then
        error_and_exit "
This script is outdated, please download reinstall.sh again.
脚本有更新，请重新下载 reinstall.sh"
    fi
    curl -Lo "$initrd_dir/configs/fix-eth-name.sh" "$confhome/fix-eth-name.sh"
    curl -Lo "$initrd_dir/configs/fix-eth-name.initd" "$confhome/fix-eth-name.initd"
    curl -Lo "$initrd_dir/configs/ttys.sh" "$confhome/ttys.sh"
    chmod a+x \
        "$initrd_dir/alpine-install.sh" \
        "$initrd_dir/configs/fix-eth-name.sh" \
        "$initrd_dir/configs/fix-eth-name.initd" \
        "$initrd_dir/configs/ttys.sh"

    printf '%s\n' "$main_disk" >"$initrd_dir/configs/main_disk"
    printf '%s\n' "${ssh_port:-}" >"$initrd_dir/configs/ssh_port"
    printf '%s\n' "${hostname:-}" >"$initrd_dir/configs/hostname"
    printf '%s\n' "${timezone:-}" >"$initrd_dir/configs/timezone"
    printf '%s\n' "${bbr:-0}" >"$initrd_dir/configs/bbr"
    printf '%s\n' "${ethx:-0}" >"$initrd_dir/configs/ethx"
    printf '%s\n' "${no_cloud_kernel:-0}" >"$initrd_dir/configs/no_cloud_kernel"
    printf '%s\n' "${force_cn:-0}" >"$initrd_dir/configs/force_cn"
    printf '%s\n' "${alpine_mirror:-}" >"$initrd_dir/configs/alpine_mirror"
    if is_grub_dir_linked; then
        printf '1\n' >"$initrd_dir/configs/link_grub_dir"
    else
        printf '0\n' >"$initrd_dir/configs/link_grub_dir"
    fi

    # 修补 /usr/share/udhcpc/default.script（采纳上游做法）：
    # 1. deconfig 提前返回，避免清掉静态或已有地址；
    # 2. bound 时若带 ipv6 变量（udhcpc6），直接配置 IPv6 地址；
    # 3. 允许配置 IPv4 onlink 网关。
    # shellcheck disable=SC2329
    udhcpc() {
        if [ "$1" = deconfig ]; then
            return
        fi
        if [ "$1" = bound ] && [ -n "$ipv6" ]; then
            # shellcheck disable=SC2154
            ip -6 addr add "$ipv6" dev "$interface"
            ip link set dev "$interface" up
            return
        fi
    }

    get_function_content udhcpc |
        insert_into_file usr/share/udhcpc/default.script after 'deconfig\|renew\|bound'

    sed -Ei 's,(0\.0\.0\.0\/0),"\1 onlink",' usr/share/udhcpc/default.script

    # 接管 initramfs 网络配置，Alpine 依据 MAC_ADDRESS 判断网络已就绪
    insert_into_file init after 'configure_ip\(\)' <<EOF
        depmod
        [ -d /sys/module/ipv6 ] || modprobe ipv6
        $(get_ip_conf_cmd)
        MAC_ADDRESS=1
        return
EOF

    # switch_root 前把安装脚本、trans.sh 和 configs 移入 sysroot，通过 OpenRC local.d 自动启动
    insert_into_file init before '^exec (/bin/busybox )?switch_root' <<'EOF'
        cp /alpine-install.sh "$sysroot/etc/local.d/trans.start"
        chmod a+x "$sysroot/etc/local.d/trans.start"
        ln -sf /etc/init.d/local "$sysroot/etc/runlevels/default/"

        cp /trans.sh "$sysroot/trans.sh"
        chmod a+x "$sysroot/trans.sh"

        if [ -d /configs ]; then
            cp -r /configs "$sysroot/"
            rm -rf /configs
        fi
EOF

    # 采纳上游修复（808e13b）：Alpine 3.24+ liveos getty 运行在 tty0 导致终端冲突
    # shellcheck disable=SC2016
    txt_to_grep='done < "$ROOT"/sys/class/tty/"$1"/active'
    if grep -qF "$txt_to_grep" init; then
        insert_into_file init replace "$txt_to_grep" -F <<'EOF'
done < <(cat "$ROOT"/sys/class/tty/"$1"/active | xargs -n 1)
EOF
    fi

    # 无法进入 Alpine 时在紧急恢复 shell 打印网络探测状态
    insert_into_file init after 'Launching initramfs emergency recovery shell' -F <<'EOF' || true
(cd /dev/netconf && grep -r . . >&2 || true)
EOF
}

mod_initrd() {
    info "mod $nextos_distro initrd"
    install_pkg gzip cpio

    # 解压
    # 先删除临时文件，避免之前运行中断有残留文件
    initrd_dir=$tmp/initrd
    mkdir_clear $initrd_dir
    cd $initrd_dir

    # shellcheck disable=SC2046
    # nonmatching 是精确匹配路径
    zcat /reinstall-initrd | cpio -idm

    curl -Lo $initrd_dir/trans.sh $confhome/trans.sh
    if ! grep -iq "$SCRIPT_VERSION" $initrd_dir/trans.sh; then
        error_and_exit "
This script is outdated, please download reinstall.sh again.
脚本有更新，请重新下载 reinstall.sh"
    fi

    curl -Lo $initrd_dir/initrd-network.sh $confhome/initrd-network.sh
    chmod a+x $initrd_dir/trans.sh $initrd_dir/initrd-network.sh

    # 保存配置
    mkdir -p $initrd_dir/configs
    if [ -n "$ssh_keys" ]; then
        cat <<<"$ssh_keys" >$initrd_dir/configs/ssh_keys
    else
        save_password $initrd_dir/configs
    fi
    printf '%s\n' "$nextos_distro" >$initrd_dir/configs/distro
    printf '%s\n' "$nextos_releasever" >$initrd_dir/configs/releasever
    printf '%s\n' "$zstd_level" >$initrd_dir/configs/zstd_level

    case "$nextos_distro" in
    debian)
        curl -Lo $initrd_dir/patch-partman-btrfs.sh $confhome/patch-partman-btrfs.sh
        chmod a+x $initrd_dir/patch-partman-btrfs.sh
        mod_initrd_debian
        ;;
    alpine)
        mod_initrd_alpine
        ;;
    *)
        error_and_exit "Unsupported initrd distro: $nextos_distro"
        ;;
    esac

    # 虚拟化环境下精简 initrd，尽量减少内存占用
    if is_virt; then
        remove_useless_initrd_files
    fi

    # 重建
    # 注意要用 cpio -H newc 不要用 cpio -c ，不同版本的 -c 作用不一样，很坑
    # -c    Use the old portable (ASCII) archive format
    # -c    Identical to "-H newc", use the new (SVR4)
    #       portable format.If you wish the old portable
    #       (ASCII) archive format, use "-H odc" instead.
    find . | cpio --quiet -o -H newc | gzip -1 >/reinstall-initrd
    cd - >/dev/null
}

remove_useless_initrd_files() {
    info "slim initrd"

    # 显示精简前的大小
    du -sh .

    # 删除 initrd 里面没用的文件/驱动
    rm -rf bin/brltty
    rm -rf etc/brltty
    rm -rf sbin/wpa_supplicant
    rm -rf usr/lib/libasound.so.*
    rm -rf usr/share/alsa
    for eth_dir in lib/modules/*/kernel/drivers/net/ethernet; do
        [ -d "$eth_dir" ] || continue
        (
            cd "$eth_dir"
            for item in *; do
                case "$item" in
                # 甲骨文 arm 用自定义镜像支持设为 mlx5 vf 网卡，且不是 azure 那样显示两个网卡
                amazon | google | mellanox | realtek | pensando) ;;
                intel)
                    (
                        cd "$item"
                        for sub_item in *; do
                            case "$sub_item" in
                            # 有 e100.ko e1000文件夹 e1000e文件夹
                            e100* | lib* | *vf | idpf) ;;
                            *) rm -rf $sub_item ;;
                            esac
                        done
                    )
                    ;;
                *) rm -rf $item ;;
                esac
            done
        )
    done
    for kernel_dir in lib/modules/*/kernel; do
        [ -d "$kernel_dir" ] || continue
        (
            cd "$kernel_dir"
            for item in \
                net/mac80211 \
                net/wireless \
                net/bluetooth \
                drivers/mtd \
                drivers/ssb \
                drivers/mfd \
                drivers/bcma \
                drivers/pcmcia \
                drivers/parport \
                drivers/platform \
                drivers/staging \
                drivers/net/usb \
                drivers/net/bonding \
                drivers/net/wireless \
                drivers/input/rmi4 \
                drivers/input/touchscreen \
                drivers/bus/mhi \
                drivers/char/pcmcia \
                drivers/misc/cardreader; do
                rm -rf $item
            done
        )
    done

    # 显示精简后的大小
    du -sh .
}

# 脚本入口
if mount | grep -q 'tmpfs on / type tmpfs'; then
    error_and_exit "Can't run this script in Live OS."
fi


# 检查 root 权限
if [ "$EUID" -ne 0 ]; then
    error_and_exit "Please run as root."
fi

long_opts=
for o in force-cn \
    passwd: password: \
    ssh-port: \
    hostname: \
    timezone: \
    zstd-level: \
    no-cloud-kernel \
    bbr \
    ethx \
    jsdelivr \
    ssh-key: public-key:; do
    if [ -n "$long_opts" ]; then
        long_opts+=,
    fi
    long_opts+=$o
done

# 整理参数
if ! opts=$(getopt -n $0 -o "" --long "$long_opts" -- "$@"); then
    exit
fi

# /tmp 挂载在内存的话，可能不够空间
tmp=/reinstall-tmp
mkdir_clear "$tmp"

eval set -- "$opts"
# shellcheck disable=SC2034
while true; do
    case "$1" in
    --force-cn)
        # 仅为了方便测试
        force_cn=1
        shift
        ;;
    --passwd | --password)
        [ -n "$2" ] || error_and_exit "Need value for $1"
        # 值可能已被 shell 改写（双引号里的 $、`、!）。
        # 这里无法还原，只在看起来可疑时提醒用户改用单引号。
        case "$2" in
        *' '*) warn "--password contains a space; quote it with SINGLE quotes if that was not intended." ;;
        esac
        password=$2
        shift 2
        ;;
    --ssh-key | --public-key)
        ssh_key_error_and_exit() {
            error "$1"
            cat <<EOF
Available options:
  --ssh-key "ssh-rsa ..."
  --ssh-key "ssh-ed25519 ..."
  --ssh-key "ecdsa-sha2-nistp256/384/521 ..."
  --ssh-key github:your_username
  --ssh-key gitlab:your_username
  --ssh-key http://path/to/public_key
  --ssh-key https://path/to/public_key
  --ssh-key /path/to/public_key
EOF
            exit 1
        }

        # https://manpages.debian.org/testing/openssh-server/authorized_keys.5.en.html#AUTHORIZED_KEYS_FILE_FORMAT
        is_valid_ssh_key() {
            grep -qE '^(ecdsa-sha2-nistp(256|384|521)|ssh-(ed25519|rsa)) ' <<<"$1"
        }

        [ -n "$2" ] || ssh_key_error_and_exit "Need value for $1"

        case "$(to_lower <<<"$2")" in
        github:* | gitlab:* | http://* | https://*)
            if [[ "$(to_lower <<<"$2")" = http* ]]; then
                key_url=$2
            else
                IFS=: read -r site user <<<"$2"
                [ -n "$user" ] || ssh_key_error_and_exit "Need a username for $site"
                key_url="https://$site.com/$user.keys"
            fi
            if ! ssh_key=$(curl -L "$key_url"); then
                error_and_exit "Can't get ssh key from $key_url"
            fi
            ;;
        *)
            # 检测值是否为 ssh key
            if is_valid_ssh_key "$2"; then
                ssh_key=$2
            else
                # 视为路径
                ssh_key_file=$2
                if ! [ -f "$ssh_key_file" ]; then
                    ssh_key_error_and_exit "SSH Key/File/Url \"$2\" is invalid."
                fi
                ssh_key=$(<"$ssh_key_file")
            fi
            ;;
        esac

        # 检查 key 格式
        if ! is_valid_ssh_key "$ssh_key"; then
            ssh_key_error_and_exit "SSH Key/File/Url \"$2\" is invalid."
        fi

        # 保存 key
        # 不用处理注释，可以支持写入 authorized_keys
        # 安装 nixos 时再处理注释/空行，转成数组，再添加到 nix 配置文件中
        if [ -n "$ssh_keys" ]; then
            ssh_keys+=$'\n'
        fi
        ssh_keys+=$ssh_key

        shift 2
        ;;
    --ssh-port)
        is_port_valid $2 || error_and_exit "Invalid $1 value: $2"
        ssh_port=$2
        shift 2
        ;;
    --hostname)
        [ -n "$2" ] || error_and_exit "Need value for $1"
        is_hostname_valid "$2" || error_and_exit "Invalid $1 value: $2"
        hostname=$2
        shift 2
        ;;
    --timezone)
        [ -n "$2" ] || error_and_exit "Need value for $1"
        is_timezone_valid "$2" || error_and_exit "Invalid $1 value: $2"
        timezone=$2
        shift 2
        ;;
    --zstd-level)
        is_zstd_level_valid "$2" || error_and_exit "Invalid $1 value: $2 (expected 1-15)"
        zstd_level=$2
        shift 2
        ;;
    --bbr)
        bbr=1
        shift
        ;;
    --no-cloud-kernel)
        no_cloud_kernel=1
        shift
        ;;
    --ethx)
        ethx=1
        shift
        ;;
    --jsdelivr)
        confhome=$jsdelivr_confhome
        shift
        ;;
    --)
        shift
        break
        ;;
    *)
        echo "Unexpected option: $1."
        usage_and_exit
        ;;
    esac
done

# 检查目标系统名
verify_os_name "$@"

# Btrfs 从 Linux 5.1 起支持在 mount 选项中指定 Zstd 等级。
if [ "$distro" = debian ] && [ -n "$zstd_level" ] && [ "$releasever" -le 10 ]; then
    error_and_exit "--zstd-level requires Debian 11 or later."
fi

# 不支持容器虚拟化
assert_not_in_container

# 不支持安全启动
if is_secure_boot_enabled; then
    error_and_exit "Please disable secure boot first."
fi

# 密码
if [ -z "$ssh_keys" ] && [ -z "$password" ]; then
    prompt_password
fi

# 检查硬件架构
basearch=$(uname -m)
# 统一架构名称，并强制 64 位
case "$(echo $basearch | to_lower)" in
i?86 | x64 | x86* | amd64)
    basearch=x86_64
    basearch_alt=amd64
    ;;
arm* | aarch64)
    basearch=aarch64
    basearch_alt=arm64
    ;;
*) error_and_exit "Unsupported arch: $basearch" ;;
esac

# 所有资源直接从 GitHub 获取

# 阶段耗时统计：把每个阶段写到 /reinstall.log，便于定位慢在哪一步。
# 只在宿主阶段使用，不进入安装器。
phase_start_time=
phase_start() {
    phase_name=$1
    phase_start_time=$(date +%s)
    info "$phase_name"
}
phase_end() {
    local now cost
    [ -n "$phase_start_time" ] || return 0
    now=$(date +%s)
    cost=$((now - phase_start_time))
    echo "===== phase $phase_name took ${cost}s =====" >&2
    phase_start_time=
}

# 检查内存
phase_start 'check ram'
check_ram
phase_end

# 镜像探测也计入耗时：国内网络差时这一步可能最慢
phase_start 'select mirrors'
setos nextos $distro $releasever
phase_end

# 删除上次残留的引导条目（EFI 场景）
# 防止重复运行后仍然进入旧的 reinstall 菜单项
if is_efi; then
    efi_dirs=$(get_efi_dirs_or_exit)

    # shellcheck disable=SC2046
    find $efi_dirs $([ -d /boot ] && echo /boot) \
        -type f -name 'custom.cfg' -exec rm -f {} \;
    # 清理上次可能复制到 EFI 分区的安装文件
    for efi_dir in $efi_dirs; do
        rm -f "$efi_dir/EFI/reinstall/reinstall-vmlinuz" \
            "$efi_dir/EFI/reinstall/reinstall-initrd" \
            "$efi_dir/EFI/reinstall/reinstall-firmware" 2>/dev/null || true
    done

    install_pkg efibootmgr
    if efibootmgr | grep -q 'BootNext:'; then
        efibootmgr --quiet --delete-bootnext
    fi
    efibootmgr | grep_efi_entry | grep 'reinstall' | grep_efi_index |
        xargs -I {} efibootmgr --quiet --bootnum {} --delete-bootnum
fi

# 部分宿主启用了 kexec，先禁用并尽量卸载当前已加载的 kexec 状态，避免干扰重启安装
if [ -f /etc/default/kexec ]; then
    sed -i 's/LOAD_KEXEC=true/LOAD_KEXEC=false/' /etc/default/kexec
fi
if command -v systemctl >/dev/null 2>&1; then
    systemctl stop kexec 2>/dev/null || true
    systemctl stop kexec-load 2>/dev/null || true
fi
if command -v kexec >/dev/null 2>&1; then
    kexec -u 2>/dev/null || true
fi

# 下载 nextos 内核
# 每个文件按候选镜像顺序尝试，失败的源会被跳过，避免反复重试同一个源。
phase_start 'download vmlinuz and initrd'
vmlinuz_urls="$nextos_vmlinuz"
initrd_urls="$nextos_initrd"
vmlinuz_sha=
initrd_sha=

if [ "$nextos_distro" = debian ]; then
    # ELTS 的主源只有归档镜像能提供 netboot，追加归档作为回退。
    # shellcheck disable=SC2154
    if is_debian_elts; then
        alt=archive.debian.org/debian
        vmlinuz_urls+=" https://$alt/$nextos_initrd_subdir/linux"
        initrd_urls+=" https://$alt/$nextos_initrd_subdir/initrd.gz"
    fi

    # 镜像的 images/ 目录带 SHA256SUMS，用于校验 linux / initrd.gz。
    # 注意：清单里同时有 cdrom/、hd-media/、netboot/gtk/ 等多套文件，
    # 必须精确匹配 netboot/debian-installer/<arch>/ 下的那个，否则会校验错对象。
    #
    # 这里刻意不复用 curl()：清单只有几 KB，必须用短超时且只请求一次。
    # 复用 curl() 的重试逻辑会让一次取清单放大成数分钟等待，
    # 而分别取 linux 和 initrd 会导致重复下载同一份清单。
    # 返回值：0 = 已解析；1 = 确认不存在(404)；2 = 网络/TLS/5xx 等暂时性失败
    SUMS_CONNECT_TIMEOUT=8
    SUMS_MAX_TIME=20
    fetch_netboot_sums() {
        local sums_url=$1 arch=$2 dest=$3
        local http_code rc

        http_code=$(command curl \
            --connect-timeout "$SUMS_CONNECT_TIMEOUT" \
            --max-time "$SUMS_MAX_TIME" \
            --max-redirs 5 -sSL -o "$dest" -w '%{http_code}' \
            "$sums_url" 2>/dev/null)
        rc=$?

        if [ $rc -ne 0 ]; then
            # 6 = 无法解析主机，7 = 连不上，28 = 超时，35/60 = TLS
            echo "SHA256SUMS request failed (curl exit $rc): $sums_url" >&2
            return 2
        fi

        case "$http_code" in
        200)
            # 解析出两个哈希，写进 key=value 文件，供后续分别判断
            printf '%s\n' \
                "vmlinuz_sha=$(awk -v want="./netboot/debian-installer/$arch/linux" '$2 == want { print $1; exit }' "$dest")" \
                "initrd_sha=$(awk -v want="./netboot/debian-installer/$arch/initrd.gz" '$2 == want { print $1; exit }' "$dest")" \
                >"$dest.parsed"
            return 0
            ;;
        404)
            echo "SHA256SUMS not published by this mirror (404): $sums_url" >&2
            return 1
            ;;
        *)
            echo "SHA256SUMS returned HTTP $http_code: $sums_url" >&2
            return 2
            ;;
        esac
    }

    # SHA256SUMS 位于 images/ 目录（netboot/ 的上一级）
    sums_url=https://$initrd_mirror/${nextos_initrd_subdir%%/netboot/*}/SHA256SUMS
    sums_file=$tmp/netboot-SHA256SUMS
    # 注意：不要写成 "cmd || state=$?"，那样成功时 state 会保留初值，
    # 从而把正常情况误判成网络失败。
    sums_state=0
    fetch_netboot_sums "$sums_url" "$basearch_alt" "$sums_file" || sums_state=$?
    if [ "$sums_state" = 0 ] && [ -f "$sums_file.parsed" ]; then
        # shellcheck source=/dev/null
        . "$sums_file.parsed"
    fi

    # 分别判断：任一哈希缺失就只对缺失的那个放弃校验，不影响另一个。
    # Debian 12/13 的镜像通常都有清单；清单存在却拿不到（临时性失败）时，
    # 视为镜像异常，直接中止，转入无校验下载是不可接受的降级。
    if [ "$sums_state" = 2 ]; then
        if [ "$releasever" -ge 12 ]; then
            error_and_exit "Cannot fetch SHA256SUMS (network/TLS error) from $sums_url.
Refusing to continue with unverified installer files."
        fi
        warn "SHA256SUMS unavailable (network/TLS error); installer files will not be checksum-verified."
    fi
    if [ -z "$vmlinuz_sha" ] || [ -z "$initrd_sha" ]; then
        if [ "$sums_state" = 0 ]; then
            if [ -z "$vmlinuz_sha" ]; then
                warn "SHA256SUMS has no 'linux' entry for $basearch_alt; vmlinuz will not be verified."
            fi
            if [ -z "$initrd_sha" ]; then
                warn "SHA256SUMS has no 'initrd.gz' entry for $basearch_alt; initrd will not be verified."
            fi
        fi
    fi
    if [ -n "$vmlinuz_sha" ] && [ -n "$initrd_sha" ]; then
        info false "Using SHA256SUMS from $sums_url"
    fi
elif [ "$nextos_distro" = alpine ]; then
    # 国内镜像下载失败时回退到官方 CDN（全程保留 HTTPS 证书校验）
    # shellcheck disable=SC2154
    if [ "$nextos_mirror" != dl-cdn.alpinelinux.org/alpine ]; then
        alt=dl-cdn.alpinelinux.org/alpine
        vmlinuz_urls+=" https://$alt/v$releasever/releases/$basearch/netboot/vmlinuz-$nextos_flavour"
        initrd_urls+=" https://$alt/v$releasever/releases/$basearch/netboot/initramfs-$nextos_flavour"
    fi
fi

# 分别判断：有哈希就强制校验，没有就直接下载（保留 HTTPS 校验）
if [ -n "$vmlinuz_sha" ]; then
    download_file /reinstall-vmlinuz --sha256 "$vmlinuz_sha" $vmlinuz_urls || exit 1
else
    download_file /reinstall-vmlinuz $vmlinuz_urls || exit 1
fi
if [ -n "$initrd_sha" ]; then
    download_file /reinstall-initrd --sha256 "$initrd_sha" $initrd_urls || exit 1
else
    download_file /reinstall-initrd $initrd_urls || exit 1
fi
if is_use_firmware; then
    firmware_urls="$nextos_firmware"
    if is_in_china; then
        firmware_urls+=" https://mirror.nju.edu.cn/debian-cdimage/unofficial/non-free/firmware/$nextos_codename/current/firmware.cpio.gz"
        firmware_urls+=" https://cdimage.debian.org/images/unofficial/non-free/firmware/$nextos_codename/current/firmware.cpio.gz"
    fi
    download_file /reinstall-firmware $firmware_urls || exit 1
fi
phase_end

# 修改 initrd
phase_start 'modify initrd'
mod_initrd
phase_end

# 配置下一次启动项（grub/extlinux）

# grub / extlinux
# linux efi 使用外部 grub，因为
# 1. 原系统 grub 可能没有去除 aarch64 内核 magic number 校验
# 2. 原系统可能不是用 grub
if is_efi; then
    install_grub_linux_efi
fi

# 寻找 grub.cfg / extlinux.conf
if is_efi; then
    # 现在 linux-efi 是使用 reinstall 目录下的 grub
    efi_dirs=$(get_efi_dirs_or_exit)
    efi_reinstall_dir=$(find $efi_dirs -type d -name "reinstall" | head -1)
    if [ -z "$efi_reinstall_dir" ]; then
        error_and_exit "Can't find efi reinstall directory."
    fi
    grub_cfg=$efi_reinstall_dir/grub.cfg
else
    if is_mbr_using_grub; then
        if is_have_cmd update-grub; then
            # alpine debian ubuntu
            grub_cfg=$(grep -o '[^ ]*grub.cfg' "$(get_cmd_path update-grub)" | head -1)
        else
            # 找出主配置文件（含有menuentry|blscfg）
            # 现在 efi 用下载的 grub，因此不需要查找 efi 目录
            grub_cfg=$(find_grub_extlinux_cfg '/boot/grub*' grub.cfg 'menuentry|blscfg')
        fi
    else
        # extlinux
        extlinux_cfg=$(find_grub_extlinux_cfg /boot extlinux.conf LINUX)
    fi
fi

# 找到 grub 程序的前缀
# 并重新生成 grub.cfg
# 因为有些机子例如hython debian的grub.cfg少了40_custom 41_custom
if is_use_local_grub; then
    if is_have_cmd grub2-mkconfig; then
        grub=grub2
    elif is_have_cmd grub-mkconfig; then
        grub=grub
    else
        error_and_exit "grub not found"
    fi

    # nixos 手动执行 grub-mkconfig -o /boot/grub/grub.cfg 会丢失系统启动条目
    # 正确的方法是修改 configuration.nix 的 boot.loader.grub.extraEntries
    # 但是修改 configuration.nix 不是很好，因此改成修改 grub.cfg
    if [ -x /nix/var/nix/profiles/system/bin/switch-to-configuration ]; then
        # 生成 grub.cfg
        /nix/var/nix/profiles/system/bin/switch-to-configuration boot
        # 手动启用 41_custom
        nixos_grub_home="$(dirname "$(readlink -f "$(get_cmd_path grub-mkconfig)")")/.."
        $nixos_grub_home/etc/grub.d/41_custom >>$grub_cfg
    elif is_have_cmd update-grub; then
        update-grub
    else
        $grub-mkconfig -o $grub_cfg
    fi
fi

# 重新生成 extlinux.conf
if is_use_local_extlinux; then
    if is_have_cmd update-extlinux; then
        update-extlinux
    fi
fi

# 选择用 custom.cfg (linux-bios) 还是 grub.cfg (linux-efi / win)
if is_use_local_grub; then
    target_cfg=$(dirname $grub_cfg)/custom.cfg
else
    target_cfg=$grub_cfg
fi

# 找到 /reinstall-vmlinuz /reinstall-initrd 的绝对路径
# linux efi 优先把文件放在 EFI/reinstall 下，减少独立 GRUB 扫描根分区失败的风险。
if is_efi && copy_installer_files_to_efi "$efi_reinstall_dir"; then
    dir=/EFI/reinstall/
elif is_use_local_extlinux && is_boot_in_separate_partition; then
    # extlinux + 单独的 boot 分区，把内核文件放在 extlinux.conf 所在的目录
    dir=
else
    dir=$(get_root_reinstall_file_dir)
fi

vmlinuz=${dir}reinstall-vmlinuz
initrd=${dir}reinstall-initrd
firmware=${dir}reinstall-firmware

# 设置 linux initrd 命令
if is_use_local_extlinux; then
    linux_cmd=LINUX
    initrd_cmd=INITRD
else
    linux_cmd="linux$efi"
    initrd_cmd="initrd$efi"
fi

# 组合 cmdline 和 initrd 列表
find_main_disk
build_cmdline

initrds="$initrd"
if is_use_firmware; then
    initrds+=" $firmware"
fi

initrd_line=
if [ -n "$initrds" ]; then
    initrd_line="$initrd_cmd $initrds"
fi

if is_use_local_extlinux; then
    info extlinux
    echo $extlinux_cfg
    extlinux_dir="$(dirname $extlinux_cfg)"

    append_line=
    if [ -n "$cmdline" ]; then
        append_line="APPEND $cmdline"
    fi

    # 这两项在部分环境会干扰一次性启动项
    sed -i "/^MENU HIDDEN/d" $extlinux_cfg
    sed -i "/^TIMEOUT /d" $extlinux_cfg

    del_empty_lines <<EOF | tee -a $extlinux_cfg
TIMEOUT 5
LABEL reinstall
  MENU LABEL $(get_entry_name)
  $linux_cmd $vmlinuz
  $initrd_line
  $append_line
EOF
    # 设置重启引导项
    extlinux --once=reinstall $extlinux_dir

    # 复制文件到 extlinux 工作目录
    if is_boot_in_separate_partition; then
        info "copying files to $extlinux_dir"
        cp -f /reinstall-initrd $extlinux_dir
        if is_use_firmware; then
            cp -f /reinstall-firmware $extlinux_dir
        fi
        # 放最后，防止前两条返回非 0 而报错
        cp -f /reinstall-vmlinuz $extlinux_dir
    fi
else
    # cloudcone 从光驱的 grub 启动，再加载硬盘的 grub.cfg
    # menuentry "Grub 2" --id grub2 {
    #         set root=(hd0,msdos1)
    #         configfile /boot/grub2/grub.cfg
    # }

    # 加载后 $prefix 依然是光驱的 (hd96)/boot/grub
    # 导致找不到 $prefix 目录的 grubenv，因此读取不到 next_entry
    # 以下方法为 cloudcone 重新加载 grubenv

    # 需查找 2*2 个文件夹
    # 分区：系统 / boot
    # 文件夹：grub / grub2
    # shellcheck disable=SC2121,SC2154
    # cloudcone debian 能用但 ubuntu 模板用不了
    # ubuntu 模板甚至没显示 reinstall menuentry
    load_grubenv_if_not_loaded() {
        if ! [ -s $prefix/grubenv ]; then
            for dir in /boot/grub /boot/grub2 /grub /grub2; do
                set grubenv="($root)$dir/grubenv"
                if [ -s $grubenv ]; then
                    load_env --file $grubenv
                    if [ "${next_entry}" ]; then
                        set default="${next_entry}"
                        set next_entry=
                        save_env --file $grubenv next_entry
                    else
                        set default="0"
                    fi
                    return
                fi
            done
        fi
    }

    # 生成 grub 配置
    # 实测 centos 7 lvm 要手动加载 lvm 模块
    info grub
    echo $target_cfg

    get_function_content load_grubenv_if_not_loaded >$target_cfg

    btrfs_relative_path_line=
    if is_os_in_btrfs; then
        btrfs_relative_path_line='set btrfs_relative_path=n'
    fi

    del_empty_lines <<EOF | tee -a $target_cfg
set timeout_style=menu
set timeout=5
menuentry "$(get_entry_name)" --unrestricted {
    insmod lvm
    insmod part_gpt
    insmod ext2
    insmod fat
    $btrfs_relative_path_line
    insmod all_video
    search --no-floppy --file --set=root $vmlinuz
    $linux_cmd $vmlinuz $cmdline
    $initrd_line
}
EOF

    # 设置重启引导项
    if is_use_local_grub; then
        $grub-reboot "$(get_entry_name)"
    fi
fi

info 'info'
echo "$distro $releasever"

if [ -n "$ssh_keys" ]; then
    echo "Public Key: $ssh_keys"
else
    echo "Username: root"
    echo "Password: $password"
fi
if [ -n "$ssh_port" ]; then
    echo "SSH Port: $ssh_port"
fi

echo "Reboot to start the installation."
