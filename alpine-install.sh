#!/bin/ash
# shellcheck shell=dash
# shellcheck disable=SC2086,SC3047,SC3036,SC3010,SC3001,SC3060,SC3043
# Alpine netboot Live OS 安装脚本：
# 自动完成目标盘识别、Btrfs + Zstd（@ 子卷）分区格式化、setup-disk 安装、
# GRUB 引导、网络/DNS/SSH/时区/BBR/固件微码配置与安装后校验。

set -eE

# 用于判断 reinstall.sh 与 alpine-install.sh 是否兼容
# shellcheck disable=SC2034
SCRIPT_VERSION=4BACD833-A585-23BA-6CBB-9AA4E08E0005

EFI_UUID=C12A7328-F81F-11D2-BA4B-00A0C93EC93B

to_upper() {
    tr '[:lower:]' '[:upper:]'
}

to_lower() {
    tr '[:upper:]' '[:lower:]'
}

error() {
    local color='\e[31m' plain='\e[0m'
    echo -e "${color}***** ERROR *****${plain}" >&2
    echo -e "${color}$*${plain}" >&2
}

info() {
    local color='\e[32m' plain='\e[0m' msg
    if [ "$1" = false ]; then
        shift
        msg=$*
    else
        msg=$(printf '%s' "$*" | to_upper)
    fi
    echo -e "${color}***** $msg *****${plain}" >&2
}

warn() {
    local color='\e[33m' plain='\e[0m'
    echo -e "${color}Warning: $*${plain}" >&2
}

error_and_exit() {
    error "$@"
    echo "Run '/alpine-install.sh' to retry." >&2
    exit 1
}

trap_err() {
    local line_no=$1 ret_no=$2
    error_and_exit "$(
        echo "Line $line_no return $ret_no"
        if [ -f /alpine-install.sh ]; then
            sed -n "${line_no}p" /alpine-install.sh
        fi
    )"
}

is_digit() {
    case "$1" in
    '' | *[!0-9]*) return 1 ;;
    *) return 0 ;;
    esac
}

retry() {
    local max_try=$1 interval=5 i ret
    shift
    if is_digit "$1"; then
        interval=$1
        shift
    fi

    for i in $(seq "$max_try"); do
        if "$@"; then
            return 0
        else
            ret=$?
            if [ "$ret" -eq 141 ]; then
                return 0
            fi
            if [ "$i" -ge "$max_try" ]; then
                return "$ret"
            fi
            sleep "$interval"
        fi
    done
}

apk() {
    retry 5 command apk "$@" >&2
}

is_have_cmd_on_disk() {
    local os_dir=$1 cmd=$2 bin_dir
    for bin_dir in /bin /sbin /usr/bin /usr/sbin; do
        if [ -f "$os_dir$bin_dir/$cmd" ]; then
            return 0
        fi
    done
    return 1
}

is_have_cmd() {
    is_have_cmd_on_disk "" "$1"
}

get_config() {
    [ -f "/configs/$1" ] && cat "/configs/$1"
}

set_config() {
    mkdir -p /configs
    printf '%s\n' "$2" >"/configs/$1"
}

is_efi() {
    [ -d /sys/firmware/efi ]
}

is_tencent_cloud() {
    [ "$(cat /sys/devices/virtual/dmi/id/sys_vendor 2>/dev/null)" = 'Tencent Cloud' ]
}

insert_into_file() {
    local file=$1 location=$2 regex_to_find=$3 line_num found_count
    shift 3

    [ -f "$file" ] || return 1
    if [ $# -eq 0 ]; then
        set -- -E
    fi

    line_num=$(grep "$@" -n "$regex_to_find" "$file" | cut -d: -f1) || return 1
    [ -n "$line_num" ] || return 1
    found_count=$(printf '%s\n' "$line_num" | wc -l)
    [ "$found_count" -eq 1 ] || return 1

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

add_community_repo() {
    local os_dir=${1:-} repo_file alpine_ver alpine_mirror
    repo_file="$os_dir/etc/apk/repositories"
    [ -f "$repo_file" ] || return 0

    if grep -q '^http.*/edge/main$' "$repo_file"; then
        alpine_ver=edge
    elif grep -q '^http.*/latest-stable/main$' "$repo_file"; then
        alpine_ver=latest-stable
    else
        alpine_ver=v$(cut -d. -f1,2 <"${os_dir}/etc/alpine-release")
    fi

    if ! grep -q "^http.*/$alpine_ver/community$" "$repo_file"; then
        alpine_mirror=$(grep '^http.*/main$' "$repo_file" | sed 's,/[^/]*/main$,,' | head -1)
        if [ -n "$alpine_mirror" ]; then
            echo "$alpine_mirror/$alpine_ver/community" >>"$repo_file"
        fi
    fi
}

ensure_service_started() {
    local service=$1 i
    if rc-service -q "$service" status 2>/dev/null; then
        return 0
    fi
    for i in $(seq 10); do
        if [ "$service" = modloop ] && [ "$i" -gt 1 ]; then
            # 防止 modloop 下载残缺导致签名或挂载报错
            rm -f /lib/modloop-lts /lib/modloop-virt
        fi
        if rc-service -q "$service" start; then
            return 0
        fi
        sleep 5
    done
    error_and_exit "Failed to start $service."
}

ensure_service_stopped() {
    local service=$1
    if rc-service -q "$service" status 2>/dev/null; then
        if ! retry 10 5 rc-service -q "$service" stop; then
            error_and_exit "Failed to stop $service."
        fi
    fi
}

get_ttys() {
    local prefix=$1
    if [ -f /configs/ttys.sh ]; then
        sh /configs/ttys.sh "$prefix"
    fi
}

get_approximate_ram_size() {
    free -m | awk 'NR == 2 { print $2 }'
}

get_need_swap_size() {
    local need_ram=$1 phy_ram
    phy_ram=$(get_approximate_ram_size)
    if [ "$need_ram" -gt "$phy_ram" ]; then
        echo $((need_ram - phy_ram))
    else
        echo 0
    fi
}

cache_dmi_and_virt() {
    if [ "${_dmi_and_virt_cached:-0}" != 1 ]; then
        apk add virt-what
        _virt=$(
            virt-what
            if ls /sys/bus/virtio/devices/* >/dev/null 2>&1; then
                echo virtio
            fi
        )
        _dmi=$(dmidecode 2>/dev/null | grep -E '(Manufacturer|Asset Tag|Vendor): ' | awk -F': ' '{print $2}' || true)
        _dmi_and_virt_cached=1
        apk del virt-what
    fi
}

is_virt() {
    cache_dmi_and_virt
    [ -n "$_virt" ]
}

get_cpu_vendor() {
    local cpu_vendor
    cpu_vendor=$(grep 'vendor_id' /proc/cpuinfo 2>/dev/null | head -1 | awk '{print $NF}')
    case "$cpu_vendor" in
    GenuineIntel) echo intel ;;
    AuthenticAMD) echo amd ;;
    *) echo other ;;
    esac
}

get_drivers() {
    (
        cd "$(readlink -f "$1")" || exit 0
        while [ "$(pwd)" != / ]; do
            if [ -d driver ]; then
                if [ -d driver/module ]; then
                    basename "$(readlink -f driver/module)"
                else
                    basename "$(readlink -f driver)"
                fi
            fi
            cd ..
        done
    )
}

get_alpine_firmware_pkgs() {
    local firmware_pkgs
    ensure_service_started modloop >&2

    firmware_pkgs=$(
        cd /sys/module && modinfo -F firmware -- * 2>/dev/null |
            awk -F/ '{print $1 == $0 ? "linux-firmware-other" : "linux-firmware-"$1}' |
            sort -u
    )

    retry 5 command apk search --quiet --exact ${firmware_pkgs:-linux-firmware-none} 2>/dev/null || true
}

get_ucode_firmware_pkgs() {
    if is_virt; then
        return 0
    fi

    case "$(get_cpu_vendor)" in
    intel) echo intel-ucode ;;
    amd) echo amd-ucode ;;
    *) ;;
    esac
}

sync_time() {
    local url date_header
    url="$(grep -m1 '^http' /etc/apk/repositories)/$(uname -m)/APKINDEX.tar.gz"
    [ -n "$url" ] || return 1
    date_header=$(command wget -S --no-check-certificate --spider -T 10 "$url" 2>&1 | grep -m1 '^  Date:') || return 1
    [ -n "$date_header" ] || return 1
    busybox date -u -D "  Date: %a, %d %b %Y %H:%M:%S GMT" -s "$date_header"
}

load_configs() {
    local str
    for str in $(grep -wo 'extra_[^ ]*' /proc/cmdline 2>/dev/null | sed 's/^extra_//'); do
        case "$str" in
        main_disk=*) main_disk=${str#*=} ;;
        ssh_port=*) ssh_port=${str#*=} ;;
        hostname=*) hostname=${str#*=} ;;
        timezone=*) timezone=${str#*=} ;;
        bbr=*) bbr=${str#*=} ;;
        ethx=*) ethx=${str#*=} ;;
        no_cloud_kernel=*) no_cloud_kernel=${str#*=} ;;
        link_grub_dir=*) link_grub_dir=${str#*=} ;;
        force_cn=*) force_cn=${str#*=} ;;
        esac
    done

    # /configs 由 reinstall.sh 打包进 initrd，优先于 cmdline，避免引号展开问题
    distro=$(get_config distro || echo alpine)
    releasever=$(get_config releasever || true)
    zstd_level=$(get_config zstd_level || true)
    [ -f /configs/main_disk ] && main_disk=$(get_config main_disk)
    [ -f /configs/ssh_port ] && ssh_port=$(get_config ssh_port)
    [ -f /configs/hostname ] && hostname=$(get_config hostname)
    [ -f /configs/timezone ] && timezone=$(get_config timezone)
    [ -f /configs/bbr ] && bbr=$(get_config bbr)
    [ -f /configs/ethx ] && ethx=$(get_config ethx)
    [ -f /configs/no_cloud_kernel ] && no_cloud_kernel=$(get_config no_cloud_kernel)
    [ -f /configs/link_grub_dir ] && link_grub_dir=$(get_config link_grub_dir)
    [ -f /configs/force_cn ] && force_cn=$(get_config force_cn)

    ssh_port=${ssh_port:-22}
    timezone=${timezone:-Asia/Shanghai}

    case "/$timezone/" in
    *"/./"* | *"/../"*) error_and_exit "Invalid timezone path: $timezone" ;;
    esac

    case "$zstd_level" in
    '') zstd_compress='compress=zstd' ;;
    [1-9] | 1[0-5]) zstd_compress="compress=zstd:$zstd_level" ;;
    *) error_and_exit "Invalid Btrfs Zstd compression level: $zstd_level" ;;
    esac
}

is_need_set_ssh_keys() {
    [ -s /configs/ssh_keys ]
}

is_ssh_kv_effective() {
    local os_dir=$1 key=$2 value=$3
    local we_create_run_sshd_dir=false res

    if [ ! -d "$os_dir/run/sshd" ]; then
        we_create_run_sshd_dir=true
        mkdir -p "$os_dir/run/sshd"
    fi

    if [ -z "$os_dir" ] || [ "$os_dir" = / ]; then
        res=$(sshd -G 2>/dev/null || sshd -T 2>/dev/null) || res=
    else
        res=$(chroot "$os_dir" sshd -G 2>/dev/null || chroot "$os_dir" sshd -T 2>/dev/null) || res=
    fi

    if $we_create_run_sshd_dir; then
        rm -rf "$os_dir/run/sshd"
    fi

    [ -n "$res" ] || return 1
    if [ -z "$value" ]; then
        printf '%s\n' "$res" | grep -Eiq "^$key "
    else
        printf '%s\n' "$res" | grep -Eiq "^$key $value$"
    fi
}

set_sshd_option() {
    local os_dir=$1 key=$2 value=$3
    local sshd_cfg="$os_dir/etc/ssh/sshd_config"
    local key_lower tmp_cfg

    if is_ssh_kv_effective "$os_dir" "$key" "$value"; then
        return 0
    fi

    # OpenSSH 按首次匹配生效；把配置写到 sshd_config 顶部并清理非 Match 块中的旧项，
    # 同时兼容 BusyBox awk（不依赖 GNU sed 的 /I 大小写标志）。
    key_lower=$(printf '%s' "$key" | to_lower)
    tmp_cfg="$sshd_cfg.reinstall.tmp"
    awk -v key="$key" -v key_l="$key_lower" -v val="$value" '
        BEGIN { print key " " val; in_match = 0 }
        {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            if (tolower(line) ~ /^match[[:space:]]/) {
                in_match = 1
            }
            if (!in_match) {
                clean = line
                sub(/^#[[:space:]]*/, "", clean)
                split(clean, parts, /[[:space:]]+/)
                if (tolower(parts[1]) == key_l) {
                    next
                }
            }
            print
        }
    ' "$sshd_cfg" >"$tmp_cfg"
    mv -f "$tmp_cfg" "$sshd_cfg"

    if ! is_ssh_kv_effective "$os_dir" "$key" "$value"; then
        error_and_exit "Failed to set sshd config: $key $value"
    fi
}

setup_ssh_for_root() {
    local os_dir=$1
    [ "$os_dir" = / ] && os_dir=

    if is_need_set_ssh_keys; then
        (
            umask 077
            mkdir -p "$os_dir/root/.ssh"
            cat /configs/ssh_keys >"$os_dir/root/.ssh/authorized_keys"
        )
        chmod 700 "$os_dir/root/.ssh"
        chmod 600 "$os_dir/root/.ssh/authorized_keys"
        if [ -n "$os_dir" ]; then
            chroot "$os_dir" chown -R 0:0 /root/.ssh
            # Alpine 默认未启用 PAM，锁定 root（passwd -l）会导致 SSH 公钥也无法登录；
            # 按上游经验仅删除密码（passwd -d）。
            chroot "$os_dir" passwd -d root
        else
            chown -R 0:0 /root/.ssh
            passwd -d root
        fi
        set_sshd_option "$os_dir" PasswordAuthentication no
        set_sshd_option "$os_dir" PermitRootLogin prohibit-password
        if is_ssh_kv_effective "$os_dir" ChallengeResponseAuthentication ""; then
            set_sshd_option "$os_dir" ChallengeResponseAuthentication no
        fi
        set_sshd_option "$os_dir" KbdInteractiveAuthentication no
    elif [ -s /configs/password-linux-sha512 ]; then
        if [ -n "$os_dir" ]; then
            printf 'root:%s\n' "$(cat /configs/password-linux-sha512)" | chroot "$os_dir" chpasswd -e
        else
            printf 'root:%s\n' "$(cat /configs/password-linux-sha512)" | chpasswd -e
        fi
        set_sshd_option "$os_dir" PermitRootLogin yes
        set_sshd_option "$os_dir" PasswordAuthentication yes
    fi

    if [ -n "$ssh_port" ] && [ "$ssh_port" != 22 ]; then
        set_sshd_option "$os_dir" Port "$ssh_port"
    fi
}

mod_motd() {
    local file=/etc/motd
    if [ ! -e "$file.orig" ]; then
        cp "$file" "$file.orig"
        # shellcheck disable=SC2016
        echo 'mv "$mnt/etc/motd.orig" "$mnt/etc/motd"' |
            insert_into_file "$(which setup-disk)" before 'cleanup_chroot_mounts "\$mnt"' || true

        cat <<'EOF' >"$file"
Reinstalling Alpine Linux (Btrfs + Zstd)...
To view logs run:
tail -fn+1 /reinstall.log
EOF
    fi
}

umount_pseudo_fs() {
    local os_dir mounts m
    os_dir=$(realpath "$1")
    # 按挂载路径逆序卸载 /os 下的所有伪文件系统（含 /os/dev/pts、efivars 等）
    if mounts=$(awk -v p="$os_dir/" 'index($2, p) == 1 && $2 != p "boot/efi" { print $2 }' /proc/mounts | tac); then
        for m in $mounts; do
            umount "$m" 2>/dev/null || umount -l "$m" 2>/dev/null || true
        done
    fi
}

mount_pseudo_fs() {
    local os_dir=$1
    mkdir -p "$os_dir/proc" "$os_dir/sys" "$os_dir/dev" "$os_dir/run"
    mount -t proc /proc "$os_dir/proc"
    mount -t sysfs /sys "$os_dir/sys"
    mount --rbind /dev "$os_dir/dev"
    mount --rbind /run "$os_dir/run"
    if is_efi && [ -d /sys/firmware/efi/efivars ]; then
        mkdir -p "$os_dir/sys/firmware/efi/efivars"
        mount --rbind /sys/firmware/efi/efivars "$os_dir/sys/firmware/efi/efivars"
    fi
}

umount_all_work() {
    local mounts m
    if mounts=$(mount | grep -Ew 'on (/os|/os/.*|/mnt/btrfs-top)' | awk '{print $3}' | tac); then
        for m in $mounts; do
            echo "umount $m"
            umount "$m" 2>/dev/null || umount -l "$m" 2>/dev/null || true
        done
    fi
}

clear_previous() {
    swapoff -a 2>/dev/null || true
    umount_all_work
}

get_all_disks() {
    # shellcheck disable=SC2010
    ls /sys/block/ | grep -Ev '^(loop|sr|nbd)'
}

find_xda() {
    local disk disk_id matched_disk match_count

    if xda=$(get_config xda 2>/dev/null) && [ -n "$xda" ] && [ -b "/dev/$xda" ]; then
        info "Main disk (cached): $xda"
        return 0
    fi

    [ -n "$main_disk" ] || error_and_exit "Main disk ID was not provided."
    main_disk=$(printf '%s' "$main_disk" | sed 's/^0x//' | to_lower)

    apk add sfdisk
    matched_disk=
    match_count=0
    for disk in $(get_all_disks); do
        disk_id=$(sfdisk --disk-id "/dev/$disk" 2>/dev/null | sed 's/^0x//' | to_lower || true)
        if [ -n "$disk_id" ] && [ "$disk_id" = "$main_disk" ]; then
            matched_disk=$disk
            match_count=$((match_count + 1))
        fi
    done
    apk del sfdisk

    case "$match_count" in
    1)
        xda=$matched_disk
        set_config xda "$xda"
        info "Main disk: $xda"
        ;;
    0)
        error_and_exit "No disk matches ID: $main_disk"
        ;;
    *)
        error_and_exit "Disk ID $main_disk is not unique ($match_count matches)."
        ;;
    esac
}

part_dev() {
    case "$xda" in
    *[0-9]) echo "/dev/${xda}p$1" ;;
    *) echo "/dev/${xda}$1" ;;
    esac
}

is_xda_gt_2t() {
    local sectors disk_size disk_2t
    sectors=$(cat "/sys/class/block/$xda/size")
    disk_size=$((sectors * 512))
    disk_2t=$((2 * 1024 * 1024 * 1024 * 1024))
    [ "$disk_size" -gt "$disk_2t" ]
}

get_part_uuid() {
    blkid "$1" 2>/dev/null | sed -n 's/.*[[:space:]]UUID="\([^"]*\)".*/\1/p' | head -1
}

update_part() {
    sleep 1
    sync
    sleep 1

    if is_have_cmd partprobe; then
        partprobe "/dev/$xda" 2>/dev/null || true
        sleep 1
    fi

    if is_have_cmd partx; then
        partx -u "/dev/$xda" 2>/dev/null || true
        sleep 1
    fi

    ensure_service_stopped mdev
    sleep 1
    retry 5 rm -rf /dev/disk/*
    mdev -sf 2>/dev/null || true
    sleep 1
    ensure_service_started mdev
    sleep 1
}

add_max_sectors_kb_rule() {
    local os_dir=$1
    [ "$os_dir" = / ] && os_dir=

    if [ -f "$os_dir/etc/mdev.conf" ]; then
        if ! grep -Eq '^vd.*max_sectors_kb' "$os_dir/etc/mdev.conf"; then
            # shellcheck disable=SC2016
            sed -Ei \
                '/^vd\[a-z\]/s,$,; case "$ACTION" in add|change) if [[ "$MDEV" =~ [a-z]$ ]]; then echo 512 >/sys/class/block/$MDEV/queue/max_sectors_kb; fi;; esac,' \
                "$os_dir/etc/mdev.conf"
        fi
    fi
}

set_max_sectors_kb_for_tencent_cloud_liveos() {
    local block
    if is_tencent_cloud; then
        for block in /sys/class/block/vd[a-z]; do
            if [ -f "$block/queue/max_sectors_kb" ]; then
                echo 512 >"$block/queue/max_sectors_kb"
            fi
        done
        add_max_sectors_kb_rule /
        rc-service mdev restart 2>/dev/null || true
        sleep 1
    fi
}

create_btrfs_swapfile() {
    local swapsize=$1 swapfile=$2

    swapoff "$swapfile" 2>/dev/null || true
    rm -f "$swapfile"

    if command -v btrfs >/dev/null 2>&1 && btrfs filesystem mkswapfile --help >/dev/null 2>&1; then
        btrfs filesystem mkswapfile --size "${swapsize}M" "$swapfile"
    else
        truncate -s 0 "$swapfile"
        chattr +C "$swapfile" 2>/dev/null || true
        fallocate -l "${swapsize}M" "$swapfile"
        chmod 0600 "$swapfile"
        mkswap "$swapfile"
    fi
    swapon "$swapfile"
}

create_btrfs_part_and_mount() {
    info "Create Btrfs partitions and @ subvolume"

    if ! grep -qw btrfs /proc/filesystems; then
        error_and_exit "Btrfs kernel module is not available; refusing to wipe disk."
    fi

    apk add parted btrfs-progs wipefs
    if is_efi; then
        apk add dosfstools
    fi

    wipefs -a -f "/dev/$xda"
    apk del wipefs

    dev_efi=
    dev_os=
    if is_efi; then
        parted "/dev/$xda" -s -- \
            mklabel gpt \
            mkpart '" "' fat32 1MiB 107MiB \
            mkpart '" "' btrfs 107MiB 100% \
            set 1 esp on
        dev_efi=$(part_dev 1)
        dev_os=$(part_dev 2)
        update_part

        mkfs.fat -F 32 "$dev_efi"
        mkfs.btrfs -f "$dev_os"
    elif is_xda_gt_2t; then
        local dev_bios_grub
        parted "/dev/$xda" -s -- \
            mklabel gpt \
            mkpart '" "' 1MiB 3MiB \
            mkpart '" "' btrfs 3MiB 100% \
            set 1 bios_grub on
        dev_bios_grub=$(part_dev 1)
        dev_os=$(part_dev 2)
        update_part

        # 采纳上游做法：擦除 bios_grub 分区防止残留文件系统签名
        dd if=/dev/zero of="$dev_bios_grub" bs=1M count=2
        mkfs.btrfs -f "$dev_os"
    else
        parted "/dev/$xda" -s -- \
            mklabel msdos \
            mkpart primary btrfs 1MiB 100% \
            set 1 boot on
        dev_os=$(part_dev 1)
        update_part

        mkfs.btrfs -f "$dev_os"
    fi

    update_part
    apk del parted

    mkdir -p /mnt/btrfs-top /os
    mount -t btrfs "$dev_os" /mnt/btrfs-top
    btrfs subvolume create /mnt/btrfs-top/@
    umount /mnt/btrfs-top
    rmdir /mnt/btrfs-top

    mount -t btrfs -o "subvol=@,$zstd_compress,noatime" "$dev_os" /os
    grep -q ' /os btrfs ' /proc/mounts || error_and_exit "Failed to mount Btrfs @ subvolume at /os."

    if is_efi; then
        mkdir -p /os/boot/efi
        mount -t vfat -o umask=077 "$dev_efi" /os/boot/efi
    fi
}

setup_network_config() {
    local need_ndisc6=false d
    info "Generate network configuration"

    if [ -d /dev/netconf ]; then
        for d in /dev/netconf/*; do
            [ -d "$d" ] || continue
            if [ "$(cat "$d/ipv6_has_internet" 2>/dev/null)" = 1 ] &&
                [ "$(cat "$d/dhcpv6_or_slaac" 2>/dev/null)" = 1 ]; then
                need_ndisc6=true
                break
            fi
        done
    fi

    if $need_ndisc6; then
        apk add ndisc6
    fi

    sh /trans.sh

    if $need_ndisc6; then
        apk del ndisc6
    fi

    if [ -f /etc/network/interfaces ]; then
        echo
        cat -n /etc/network/interfaces
        echo
    fi
}

normalize_fstab() {
    local fstab=/os/etc/fstab tmp_fstab=/os/etc/fstab.reinstall.tmp
    local root_uuid efi_uuid

    root_uuid=$(get_part_uuid "$dev_os")
    [ -n "$root_uuid" ] || error_and_exit "Could not determine UUID of Btrfs root partition: $dev_os"

    if is_efi; then
        efi_uuid=$(get_part_uuid "$dev_efi")
        [ -n "$efi_uuid" ] || error_and_exit "Could not determine UUID of EFI partition: $dev_efi"
    fi

    # 过滤掉旧的根分区、EFI 分区以及任何 swap 条目，重新写入标准化的 Btrfs @ + Zstd 配置
    if [ -f "$fstab" ]; then
        awk '
            /^[[:space:]]*#/ { print; next }
            NF == 0 { print; next }
            $2 == "/" { next }
            $2 == "/boot/efi" { next }
            $3 == "swap" || $2 == "none" || $1 == "/swapfile" { next }
            { print }
        ' "$fstab" >"$tmp_fstab"
    else
        : >"$tmp_fstab"
    fi

    printf 'UUID=%s\t/\tbtrfs\trw,noatime,%s,subvol=@\t0 0\n' "$root_uuid" "$zstd_compress" >>"$tmp_fstab"
    if is_efi; then
        printf 'UUID=%s\t/boot/efi\tvfat\tumask=0077\t0 2\n' "$efi_uuid" >>"$tmp_fstab"
    fi

    mv -f "$tmp_fstab" "$fstab"
    info false "Normalized /etc/fstab:"
    cat "$fstab"
}

normalize_grub_default() {
    local grub_default=/os/etc/default/grub
    local current_opts opt new_opts console_opts

    mkdir -p /os/etc/default
    [ -f "$grub_default" ] || : >"$grub_default"

    current_opts=$(sed -n 's/^GRUB_CMDLINE_LINUX_DEFAULT=//p' "$grub_default" | tail -1 |
        sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//")

    # 保留 setup-disk 生成的 modules=... 等关键启动参数，替换或补齐 Btrfs/Zstd 与网卡参数
    new_opts=
    for opt in $current_opts; do
        case "$opt" in
        rootfstype=* | rootflags=* | net.ifnames=* | biosdevname=*) continue ;;
        modules=*)
            case ",${opt#modules=}," in
            *,btrfs,*) new_opts="${new_opts:+$new_opts }$opt" ;;
            *) new_opts="${new_opts:+$new_opts }${opt},btrfs" ;;
            esac
            ;;
        *)
            new_opts="${new_opts:+$new_opts }$opt"
            ;;
        esac
    done

    case " $new_opts " in
    *" console="*) ;;
    *)
        console_opts=$(get_ttys console=)
        if [ -n "$console_opts" ]; then
            new_opts="${new_opts:+$new_opts }$console_opts"
        fi
        ;;
    esac

    new_opts="${new_opts:+$new_opts }rootfstype=btrfs rootflags=subvol=@,$zstd_compress,noatime"
    if [ "$ethx" = 1 ]; then
        new_opts="$new_opts net.ifnames=0 biosdevname=0"
    fi

    sed -i '/^GRUB_CMDLINE_LINUX_DEFAULT=/d' "$grub_default"
    printf 'GRUB_CMDLINE_LINUX_DEFAULT="%s"\n' "$new_opts" >>"$grub_default"

    info false "GRUB_CMDLINE_LINUX_DEFAULT=\"$new_opts\""
}

verify_installed_os() {
    info "Verify installed Alpine Btrfs + Zstd configuration"

    if ! awk '!/^[[:space:]]*#/ && $2 == "/" && $3 == "btrfs" { found=1; print $4 }' /os/etc/fstab | grep -q 'subvol=@'; then
        error_and_exit "Verification failed: /etc/fstab root entry is missing subvol=@."
    fi
    if ! awk '!/^[[:space:]]*#/ && $2 == "/" && $3 == "btrfs" { print $4 }' /os/etc/fstab | grep -Fq "$zstd_compress"; then
        error_and_exit "Verification failed: /etc/fstab root entry is missing $zstd_compress."
    fi
    if awk '!/^[[:space:]]*#/ && ($3 == "swap" || $1 == "/swapfile") { found=1 } END { exit !found }' /os/etc/fstab; then
        error_and_exit "Verification failed: unexpected swap entry found in /etc/fstab."
    fi
    if ! grep -Eq '^features="([^"]*[[:space:]])?btrfs([[:space:]][^"]*)?"' /os/etc/mkinitfs/mkinitfs.conf; then
        error_and_exit "Verification failed: btrfs feature is missing from /etc/mkinitfs/mkinitfs.conf."
    fi
    if [ ! -s /os/boot/grub/grub.cfg ]; then
        error_and_exit "Verification failed: /boot/grub/grub.cfg was not generated."
    fi
    if ! grep -q 'vmlinuz-' /os/boot/grub/grub.cfg || ! grep -q 'initramfs-' /os/boot/grub/grub.cfg; then
        error_and_exit "Verification failed: /boot/grub/grub.cfg is missing kernel or initramfs entries."
    fi
    if ! grep -Fq "rootflags=subvol=@,$zstd_compress,noatime" /os/boot/grub/grub.cfg; then
        error_and_exit "Verification failed: /boot/grub/grub.cfg is missing rootflags=subvol=@,$zstd_compress,noatime."
    fi
    if [ "$ethx" = 1 ] && ! grep -Fq 'net.ifnames=0 biosdevname=0' /os/boot/grub/grub.cfg; then
        error_and_exit "Verification failed: /boot/grub/grub.cfg is missing --ethx parameters."
    fi

    info false "Post-install verification passed."
}

grep_efi_index() {
    awk '{print $1}' | sed -e 's/Boot//' -e 's/\*//'
}

get_fallback_efi_file_name() {
    case "$(uname -m)" in
    x86_64) echo BOOTX64.EFI ;;
    aarch64) echo BOOTAA64.EFI ;;
    *) echo BOOTX64.EFI ;;
    esac
}

get_part_num_by_part() {
    printf '%s' "$1" | grep -oE '[0-9]+$'
}

cleanup_and_add_efi_nvram() {
    local line part_uuid efi_index efi_row efi_part_name efi_part_num efi_file

    is_efi || return 0
    info "Update EFI NVRAM entries"

    apk add lsblk efibootmgr

    efibootmgr --quiet --remove-dups 2>/dev/null || true

    while read -r line; do
        [ -n "$line" ] || continue
        part_uuid=$(printf '%s\n' "$line" | awk -F ',' '{print $3}')
        efi_index=$(printf '%s\n' "$line" | grep_efi_index)
        if [ -n "$part_uuid" ] && [ -n "$efi_index" ] && ! lsblk -o PARTUUID 2>/dev/null | grep -qi "$part_uuid"; then
            echo "Delete invalid EFI Entry: $line"
            efibootmgr --quiet --bootnum "$efi_index" --delete-bootnum 2>/dev/null || true
        fi
    done < <(efibootmgr 2>/dev/null | grep 'HD(.*,GPT,' || true)

    if efi_row=$(lsblk "/dev/$xda" -ro NAME,PARTTYPE,PARTUUID 2>/dev/null | grep -i "$EFI_UUID" | head -1); then
        efi_part_name=$(printf '%s\n' "$efi_row" | awk '{print $1}')
        efi_part_num=$(get_part_num_by_part "$efi_part_name")
        efi_file=$(get_fallback_efi_file_name)
        if [ -n "$efi_part_num" ]; then
            efibootmgr --create \
                --disk "/dev/$xda" \
                --part "$efi_part_num" \
                --label "$efi_file" \
                --loader "\\EFI\\boot\\$efi_file" 2>/dev/null ||
                warn "Could not update EFI NVRAM (removable EFI binary is already installed)."
        fi
    fi

    apk del lsblk efibootmgr 2>/dev/null || true
}

install_alpine() {
    local need_ram swap_size hack_lowram fw_pkgs ucode_pkgs all_fw_pkgs
    local block_drivers kernel_flavor ethx_opts mod kdir kver efi_target tmp_hosts

    info "Install Alpine Linux (Btrfs + $zstd_compress, subvol=@)"

    mod_motd
    ensure_service_started modloop
    cat /proc/cmdline
    clear_previous
    add_community_repo

    find_xda
    set_max_sectors_kb_for_tencent_cloud_liveos

    # 必须在卸载 modloop 之前检测固件、虚拟化和磁盘驱动
    fw_pkgs=$(get_alpine_firmware_pkgs)
    ucode_pkgs=$(get_ucode_firmware_pkgs)
    block_drivers=$(get_drivers "/sys/block/$xda")

    need_ram=512
    swap_size=$(get_need_swap_size "$need_ram")
    if [ "$swap_size" -gt 0 ]; then
        hack_lowram=true
    else
        hack_lowram=false
    fi

    # 无论是否低内存，先加载 btrfs 及其压缩依赖；确保模块就绪后再动硬盘
    if rc-service -q modloop status 2>/dev/null; then
        for mod in btrfs vfat nls_utf8 nls_cp437 zstd_compress zstd_decompress; do
            modprobe "$mod" 2>/dev/null || true
        done
        modprobe crc32c 2>/dev/null || modprobe crc32c-generic 2>/dev/null || true
    fi
    grep -qw btrfs /proc/filesystems || error_and_exit "Failed to load btrfs kernel module."

    if $hack_lowram; then
        info "Low RAM detected; unloading modloop to free memory"
        ensure_service_stopped modloop
        rm -f /lib/modloop-lts /lib/modloop-virt
    fi

    # 分区、格式化 Btrfs、创建并挂载 @ 子卷（开启 Zstd）
    create_btrfs_part_and_mount

    # 低内存安装期临时创建 Btrfs swapfile（安装完毕前会清理，不写进 fstab）
    if $hack_lowram; then
        info "Creating ${swap_size}MB temporary Btrfs swapfile"
        create_btrfs_swapfile "$swap_size" /os/swapfile
    fi

    # 生成网络与 DNS 配置
    setup_network_config

    if [ -n "$hostname" ]; then
        hostname "$hostname" 2>/dev/null || true
        printf '%s\n' "$hostname" >/etc/hostname
    fi

    # 采纳上游经验：ARM initramfs 可能添加了 swclock，在目标系统改用 hwclock
    rc-update del swclock boot 2>/dev/null || true
    rc-update add hwclock boot
    rc-update add networking boot
    rc-update add seedrng boot
    rc-update add crond default
    if [ -e /dev/input/event0 ]; then
        rc-update add acpid default
    fi

    if [ "$no_cloud_kernel" = 1 ] || ! is_virt; then
        kernel_flavor=lts
    else
        kernel_flavor=virt
    fi

    ethx_opts=
    if [ "$ethx" = 1 ]; then
        ethx_opts=' net.ifnames=0 biosdevname=0'
    fi

    export ROOTFS="btrfs"
    export BOOTLOADER="grub"
    export KERNELOPTS="$(get_ttys console=) rootfstype=btrfs rootflags=subvol=@,$zstd_compress,noatime$ethx_opts"

    info "Running setup-disk (-m sys -k $kernel_flavor)"
    setup-disk -m sys -k "$kernel_flavor" /os

    # 释放 Live OS 中临时安装包占用的内存
    apk del btrfs-progs dosfstools efibootmgr grub* 2>/dev/null || true

    mount_pseudo_fs /os

    # 确保 chroot 内可解析 DNS 与访问 community 仓库
    if [ ! -s /os/etc/resolv.conf ] && [ -s /etc/resolv.conf ]; then
        cp -f /etc/resolv.conf /os/etc/resolv.conf
    fi
    add_community_repo /os

    # 安装目标系统核心组件（与 Debian 保持一致：btrfs-progs、curl + dhcpcd/tzdata）
    info "Installing target packages (btrfs-progs, curl, dhcpcd, tzdata)"
    chroot /os apk add btrfs-progs curl dhcpcd tzdata

    # 采纳上游 dhcpcd 方案：支持 SLAAC/DHCPv6/RDNSS，并关闭隐私地址避免 IP 漂移
    if [ -f /os/etc/dhcpcd.conf ]; then
        chroot /os sed -i '/^slaac private/s/^/#/' /etc/dhcpcd.conf
        chroot /os sed -i '/^#slaac hwaddr/s/^#//' /etc/dhcpcd.conf
    fi

    # 回填经探测可用的 DNS；若 DHCP DNS 失效则通过 dhcpcd 强制覆盖
    if [ -s /configs/resolv.conf ]; then
        cp -f /configs/resolv.conf /os/etc/resolv.conf
    fi
    if [ -s /configs/dhcpcd-dns.conf ] && [ -f /os/etc/dhcpcd.conf ]; then
        cat /configs/dhcpcd-dns.conf /os/etc/dhcpcd.conf >/os/etc/dhcpcd.conf.reinstall
        mv -f /os/etc/dhcpcd.conf.reinstall /os/etc/dhcpcd.conf
    fi

    # 确保目标系统 initramfs 包含 btrfs 模块（避免 musl ERE 不支持 \b）
    if [ ! -f /os/etc/mkinitfs/mkinitfs.conf ]; then
        error_and_exit "Missing /etc/mkinitfs/mkinitfs.conf in target OS."
    fi
    if ! grep -Eq '^features="([^"]*[[:space:]])?btrfs([[:space:]][^"]*)?"' /os/etc/mkinitfs/mkinitfs.conf; then
        sed -i '/^features="/s/"$/ btrfs"/' /os/etc/mkinitfs/mkinitfs.conf
    fi
    if ! grep -qx 'btrfs' /os/etc/modules 2>/dev/null; then
        echo btrfs >>/os/etc/modules
    fi
    if [ -f /os/etc/init.d/btrfs-scan ]; then
        chroot /os rc-update add btrfs-scan boot 2>/dev/null || true
    fi

    # 采纳上游修复（eb071a1）：Azure NVMe 实例 initramfs 需加入 pci-hyperv
    if [ -d /sys/module/pci_hyperv ] && printf '%s\n' "$block_drivers" | grep -qx 'pci_hyperv'; then
        mkdir -p /os/etc/mkinitfs/features.d
        echo 'kernel/drivers/pci/controller/pci-hyperv.ko*' >/os/etc/mkinitfs/features.d/pci-hyperv.modules
        if ! grep -Eq '^features="([^"]*[[:space:]])?pci-hyperv([[:space:]][^"]*)?"' /os/etc/mkinitfs/mkinitfs.conf; then
            sed -i '/^features="/s/"$/ pci-hyperv"/' /os/etc/mkinitfs/mkinitfs.conf
        fi
    fi

    # 腾讯云持久化 max_sectors_kb 规则
    if is_tencent_cloud; then
        add_max_sectors_kb_rule /os
    fi

    # 键盘、时区与 NTP 时间同步
    chroot /os setup-keymap us us
    if [ ! -f "/os/usr/share/zoneinfo/$timezone" ]; then
        error_and_exit "Timezone does not exist in target OS: $timezone"
    fi
    chroot /os setup-timezone -i "$timezone"
    printf '\n' | chroot /os setup-ntp || true

    # 主机名与 /etc/hosts
    if [ -n "$hostname" ]; then
        printf '%s\n' "$hostname" >/os/etc/hostname
        tmp_hosts=/os/etc/hosts.reinstall.tmp
        {
            printf '127.0.1.1\t%s\n' "$hostname"
            if [ -f /os/etc/hosts ]; then
                grep -Ev '^127\.0\.1\.1[[:space:]]' /os/etc/hosts || true
            fi
        } >"$tmp_hosts"
        mv -f "$tmp_hosts" /os/etc/hosts
    fi

    # 可选启用 BBR
    if [ "$bbr" = 1 ]; then
        if ! grep -qx 'tcp_bbr' /os/etc/modules 2>/dev/null; then
            echo tcp_bbr >>/os/etc/modules
        fi
        mkdir -p /os/etc/modules-load.d /os/etc/sysctl.d
        echo tcp_bbr >/os/etc/modules-load.d/bbr.conf
        printf '%s\n' \
            'net.core.default_qdisc=fq' \
            'net.ipv4.tcp_congestion_control=bbr' \
            >/os/etc/sysctl.d/99-bbr.conf
        chroot /os rc-update add modules boot 2>/dev/null || true
        chroot /os rc-update add sysctl boot 2>/dev/null || true
    fi

    # 目标系统 SSH 配置与开机自启
    setup_ssh_for_root /os
    chroot /os rc-update add sshd default

    # 安装首次开机网卡名修正服务（OpenRC）
    cp -f /configs/fix-eth-name.sh /os/fix-eth-name.sh
    cp -f /configs/fix-eth-name.initd /os/etc/init.d/fix-eth-name
    chmod +x /os/fix-eth-name.sh /os/etc/init.d/fix-eth-name
    chroot /os rc-update add fix-eth-name boot

    # 物理机固件与 CPU 微码
    all_fw_pkgs=$(printf '%s %s\n' "$fw_pkgs" "$ucode_pkgs" | xargs)
    if [ -n "$all_fw_pkgs" ]; then
        info "Installing firmware / microcode: $all_fw_pkgs"
        chroot /os apk add $all_fw_pkgs
    fi

    # 重建 initramfs，使 btrfs / pci-hyperv / 腾讯云 mdev 规则全部生效
    info "Rebuilding initramfs"
    for kdir in /os/lib/modules/*-*; do
        [ -d "$kdir" ] || continue
        kver=$(basename "$kdir")
        chroot /os mkinitfs "$kver"
    done

    # 标准化 fstab 与 GRUB 配置，安装引导并生成 grub.cfg
    normalize_fstab
    normalize_grub_default

    if [ "$link_grub_dir" = 1 ]; then
        rm -rf /os/boot/grub2
        ln -s grub /os/boot/grub2
    fi

    info "Installing GRUB bootloader"
    if is_efi; then
        chroot /os apk add grub grub-efi efibootmgr
        case "$(uname -m)" in
        x86_64) efi_target=x86_64-efi ;;
        aarch64) efi_target=arm64-efi ;;
        *) error_and_exit "Unsupported EFI arch: $(uname -m)" ;;
        esac
        chroot /os grub-install --target="$efi_target" --efi-directory=/boot/efi --bootloader-id=alpine --recheck ||
            chroot /os grub-install --target="$efi_target" --efi-directory=/boot/efi --bootloader-id=alpine --recheck --no-nvram
        chroot /os grub-install --target="$efi_target" --efi-directory=/boot/efi --removable --no-nvram
    else
        chroot /os apk add grub grub-bios
        chroot /os grub-install --target=i386-pc "/dev/$xda"
    fi
    if is_have_cmd_on_disk /os update-grub; then
        chroot /os update-grub
    else
        chroot /os grub-mkconfig -o /boot/grub/grub.cfg
    fi

    # 失败即中止的安装后验收
    verify_installed_os

    # 清理临时 swapfile（不残留到目标系统）
    if [ -e /os/swapfile ]; then
        swapoff /os/swapfile 2>/dev/null || swapoff -a 2>/dev/null || true
        rm -f /os/swapfile
    fi

    umount_pseudo_fs /os
    if is_efi; then
        umount /os/boot/efi 2>/dev/null || true
    fi
    umount /os 2>/dev/null || true

    cleanup_and_add_efi_nvram

    info 'done'
}

# ============================================================
# 入口
# ============================================================
if [ "$(readlink -f "$0")" != /alpine-install.sh ]; then
    cp -f "$0" /alpine-install.sh
    chmod a+x /alpine-install.sh
fi
trap 'trap_err $LINENO $?' ERR

# 立即移除 local.d 启动脚本，防止被 setup-disk 复制进新系统
rm -f /etc/local.d/trans.start
rm -f /etc/runlevels/default/local

load_configs

# 允许 tmpfs 使用全部可用内存（默认仅 50%）
mount / -o remount,size=100%

# 同步时间（防止后续访问 HTTPS 或时钟异常）
sync_time || true

# 在 Live OS 中提前拉起 SSH，便于查看进度或在失败时排错；
# setup-disk 也会继承这里的 SSH 基础配置和密钥。
apk add openssh-server
setup_ssh_for_root /
if is_need_set_ssh_keys; then
    printf '\n' | setup-sshd
else
    printf '\nyes\n' | setup-sshd
fi

# 把完整安装日志同时输出到所有可用终端（串口 / VNC）和 /reinstall.log
exec > >(exec tee $(get_ttys /dev/) /reinstall.log) 2>&1

install_alpine

sync
sleep 3
reboot
