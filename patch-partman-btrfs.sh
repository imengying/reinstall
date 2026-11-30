#!/bin/sh
# 把 partman-btrfs 的根子卷从 @rootfs 改为 @
#
# 为什么需要：本项目要求根子卷叫 @（与常见的 Btrfs 布局一致），
# 而 Debian 11+ 的官方 partman-btrfs 会创建并挂载 @rootfs。
# mount.d 和 fstab.d 必须同时改，否则会出现「挂载用 @rootfs、fstab 写 @」
# 这类不一致布局。
#
# 退出码：
#   0  补丁生效（或该版本本来就不使用子卷），且布局可以确认
#   1  任何无法确认的情况：文件缺失、替换失败、解析不到 subvol、两边不一致
# 本项目 Btrfs 是默认文件系统，所以这里 fail-closed：
# 调用方必须把非 0 一律视为失败并中止安装。

partman_root=${PARTMAN_ROOT:-}

# 不同 Debian 版本的文件名不一致：
#   mount.d/70btrfs（当前版本）与 mount.d/btrfs（更早）
# fstab.d/btrfs 一直没变。
mount_script=
for f in "$partman_root/lib/partman/mount.d/70btrfs" \
    "$partman_root/lib/partman/mount.d/btrfs"; do
    if [ -f "$f" ]; then
        mount_script=$f
        break
    fi
done
fstab_script=$partman_root/lib/partman/fstab.d/btrfs

# 两个文件都不存在，说明 partman-btrfs 没有装进来。
# 调用方在此之前已经 anna-install partman-btrfs 并检查了结果，
# 走到这里说明安装器状态异常，按失败处理。
if [ -z "$mount_script" ] && [ ! -f "$fstab_script" ]; then
    echo 'partman-btrfs scripts not found; cannot apply the @ subvolume patch.' >&2
    echo 'Refusing to continue: btrfs partitioning would use an unexpected layout.' >&2
    exit 1
fi

patch_file() {
    file=$1
    [ -n "$file" ] && [ -f "$file" ] || return 0

    # 幂等：已经没有 @rootfs 就不必再改
    if ! grep -q '@rootfs' "$file"; then
        echo "already patched: $file" >&2
        return 0
    fi

    # 先备份再改。
    # 不能用 cksum 判断「文件是否变化」：Debian Installer 的 initrd 里没有 cksum
    # （实测 bookworm/trixie 均缺失），会得到空值而被误判成「未变化」。
    # 这里只用 cmp（initrd 里有）+ cp，不依赖任何哈希工具。
    backup=$file.reinstall-bak
    cp -f "$file" "$backup" || return 1

    if ! sed -i \
        -e 's#/@rootfs#/@#g' \
        -e 's#subvol=@rootfs#subvol=@#g' \
        "$file"; then
        echo "failed to patch (sed error): $file" >&2
        cp -f "$backup" "$file"
        rm -f "$backup"
        return 1
    fi

    # 校验：修改后不应再有 @rootfs
    if grep -q '@rootfs' "$file"; then
        echo "failed to patch (pattern not fully replaced): $file" >&2
        cp -f "$backup" "$file"
        rm -f "$backup"
        return 1
    fi

    # 校验：文件必须真的发生了变化
    if cmp -s "$backup" "$file"; then
        echo "failed to patch (file unchanged): $file" >&2
        rm -f "$backup"
        return 1
    fi

    rm -f "$backup"
    echo "patched: $file" >&2
    return 0
}

failed=0
patch_file "$mount_script" || failed=1
patch_file "$fstab_script" || failed=1

if [ "$failed" = 1 ]; then
    echo 'Could not patch partman-btrfs for the @ subvolume layout.' >&2
    exit 1
fi

# ---- 布局校验（fail-closed） ----
# 要区分两种「没有子卷」的情形：
#   1. 脚本里根本没有 subvol 语法 -> Debian 9/10 的布局，
#      partman-btrfs 35/49 直接把 btrfs 根挂到 /target/，不建子卷。
#      这是合法状态，允许继续。
#   2. 脚本里有 subvol 语法却解析不出名字 -> 上游改了写法，
#      我们无法确认布局，必须失败，不能当成「默认布局」放行。
# 其余情况要求 mount.d 与 fstab.d 都明确是 subvol=@。

root_subvol() {
    file=$1
    [ -n "$file" ] && [ -f "$file" ] || return 0
    # 跳过注释行，取第一条真正的 subvol= 赋值（忽略 ${...} 拼接形式）
    grep -v '^[[:space:]]*#' "$file" 2>/dev/null |
        sed -n 's/.*subvol=\([A-Za-z0-9@._/-]*\).*/\1/p' |
        grep -v '^$' | head -1
}

mentions_subvol() {
    file=$1
    [ -n "$file" ] && [ -f "$file" ] && grep -q 'subvol' "$file"
}

mount_subvol=$(root_subvol "$mount_script")
fstab_subvol=$(root_subvol "$fstab_script")

if ! mentions_subvol "$mount_script" && ! mentions_subvol "$fstab_script"; then
    echo 'partman-btrfs has no subvolume support (Debian 9/10 layout); nothing to patch.' >&2
    exit 0
fi

if [ -z "$mount_subvol" ]; then
    echo "Could not parse a subvol= option from: $mount_script" >&2
    echo 'Refusing to continue: the subvolume layout cannot be confirmed.' >&2
    exit 1
fi
if [ -z "$fstab_subvol" ]; then
    echo "Could not parse a subvol= option from: $fstab_script" >&2
    echo 'Refusing to continue: the subvolume layout cannot be confirmed.' >&2
    exit 1
fi
if [ "$mount_subvol" != "@" ] || [ "$fstab_subvol" != "@" ]; then
    echo "Unexpected subvolume layout: mount.d='$mount_subvol' fstab.d='$fstab_subvol' (expected '@' in both)." >&2
    exit 1
fi

echo 'partman-btrfs subvolume layout is consistent (subvol=@).' >&2
exit 0
