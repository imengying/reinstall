#!/bin/sh
# 把 partman-btrfs 的根子卷从 @rootfs 改为 @
#
# 为什么需要：本项目要求根子卷叫 @（与常见的 Btrfs 布局一致），
# 而 Debian 官方 partman-btrfs 会创建并挂载 @rootfs。
# mount.d 和 fstab.d 必须同时改，否则会出现「挂载用 @rootfs、fstab 写 @」
# 这类不一致布局。
#
# 退出码：
#   0  已打补丁（本次修改成功，或本来就是 @）
#   1  补丁失败或只改了一半：必须中止安装，避免产生错误子卷布局
#   2  partman-btrfs 尚未安装（找不到脚本），调用方决定是否可跳过

partman_root=${PARTMAN_ROOT:-}

# 不同 Debian 版本的文件名不一致：
#   mount.d/70btrfs（当前版本 6x）与 mount.d/btrfs（早期）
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

# 两个文件都不存在，说明 partman-btrfs 还没装进来
if [ -z "$mount_script" ] && [ ! -f "$fstab_script" ]; then
    echo 'partman-btrfs is not installed yet; btrfs subvolume patch skipped.' >&2
    exit 2
fi

patch_file() {
    file=$1
    [ -n "$file" ] && [ -f "$file" ] || return 0

    # 幂等：已经没有 @rootfs 就不必再改
    if ! grep -q '@rootfs' "$file"; then
        echo "already patched: $file" >&2
        return 0
    fi

    before=$(cksum <"$file")
    sed -i \
        -e 's#/@rootfs#/@#g' \
        -e 's#subvol=@rootfs#subvol=@#g' \
        "$file" || return 1

    # 校验：修改后不应再有 @rootfs
    if grep -q '@rootfs' "$file"; then
        echo "failed to patch (pattern not fully replaced): $file" >&2
        return 1
    fi

    # 校验：文件必须真的发生了变化
    after=$(cksum <"$file")
    if [ "$before" = "$after" ]; then
        echo "failed to patch (file unchanged): $file" >&2
        return 1
    fi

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

# 一致性校验：mount.d 决定实际挂载的子卷，fstab.d 决定开机挂载参数。
# 只要两者对根挂载的子卷说法不一致，就会产生挂载点与 fstab 不匹配的系统。
#   - mount.d 用了 @  -> fstab 必须也写 subvol=@（或 @rootfs）
#   - 两边的 subvol 名字必须相同
root_subvol() {
    file=$1
    [ -n "$file" ] && [ -f "$file" ] || return 0
    # 跳过注释行，取第一条真正的 subvol= 赋值（忽略 ${...} 拼接形式）
    grep -v '^[[:space:]]*#' "$file" 2>/dev/null |
        sed -n 's/.*subvol=\([A-Za-z0-9@._/-]*\).*/\1/p' |
        grep -v '^$' | head -1
}

mount_subvol=$(root_subvol "$mount_script")
fstab_subvol=$(root_subvol "$fstab_script")

if [ -z "$mount_subvol" ] && [ -z "$fstab_subvol" ]; then
    echo 'partman-btrfs subvolume layout is consistent (default layout).' >&2
    exit 0
fi

if [ "$mount_subvol" != "$fstab_subvol" ]; then
    echo "Inconsistent partman-btrfs state: mount.d uses subvol='$mount_subvol' but fstab.d uses subvol='$fstab_subvol'." >&2
    exit 1
fi

echo "partman-btrfs subvolume layout is consistent (subvol=$mount_subvol)." >&2
exit 0
