## 📖 项目简介

本项目是 [@bin456789/reinstall](https://github.com/bin456789/reinstall) 的精简重构版本。剔除了多余的发行版支持，专注于打磨 **Debian** 与 **Alpine Linux** 的安装体验。

**核心目标**：将任意 Linux 系统（VPS/云主机/物理机，不支持 LXC/OpenVZ 容器）一键重装为纯净的 **Debian** 或 **Alpine Linux** 系统，统一使用 **Btrfs 文件系统**（根子卷 `@`），自动开启 **Zstd 透明压缩**，实现 **30%-50% 的磁盘空间节省** 和显著的 I/O 性能提升。

## ✨ 核心特性

| 特性 | 描述 |
| :--- | :--- |
| 🐧 **纯净构建** | 仅安装最核心组件，无任何多余预装软件。 |
| 💾 **Btrfs + Zstd** | 自动开启 `compress=zstd`，可设置压缩等级，大幅节省空间并延长闪存寿命。 |
| 🔒 **安全强化** | 默认生成高强度随机密码（`/dev/urandom`），拒绝弱口令风险。 |
| ☁️ **云端适配** | 自动修复 Azure 加速网络问题；针对部分云厂商的 DHCP/RA 行为做兼容处理。 |
| 🔧 **灵活配置** | 支持自定义 SSH 端口、主机名、时区、Zstd 等级、BBR、传统网卡命名、导入 SSH 公钥。 |


## 下载

GitHub Raw：

```bash
curl -O https://raw.githubusercontent.com/imengying/reinstall/main/reinstall.sh || wget -O ${_##*/} $_
```

jsDelivr：

```bash
curl -O https://cdn.jsdelivr.net/gh/imengying/reinstall@main/reinstall.sh || wget -O ${_##*/} $_
```

## 🚀 快速开始

### 1. 标准安装 (推荐)

最简单的使用方式，自动下载并安装最新版 Debian 或 Alpine：

```bash
# 安装最新版 Debian (13)
bash reinstall.sh debian

# 安装最新版 Alpine (3.25)
bash reinstall.sh alpine
```

安装指定版本：

```bash
# Debian（支持 9, 10, 11, 12, 13）
bash reinstall.sh debian 12

# Alpine（支持 3.21, 3.22, 3.23, 3.24, 3.25）
bash reinstall.sh alpine 3.24
```

### 2. 高级配置

如果您有特定需求，可以使用以下参数（Debian 与 Alpine 通用）：

```bash
# 指定 SSH 端口 (默认 22)
bash reinstall.sh debian --ssh-port 2222
bash reinstall.sh alpine --ssh-port 2222

# 指定主机名
bash reinstall.sh debian --hostname my-debian
bash reinstall.sh alpine --hostname my-alpine

# 指定时区
bash reinstall.sh debian --timezone Asia/Shanghai

# 设置 Zstd 压缩等级 (1-15，默认等级 3；支持 Debian 11-13 及 Alpine 3.21-3.25；等级越高越消耗 CPU 和内存)
bash reinstall.sh debian --zstd-level 6
bash reinstall.sh alpine --zstd-level 6

# 启用 BBR (默认不启用)
bash reinstall.sh debian --bbr

# 使用传统网卡命名 eth0、eth1
bash reinstall.sh debian --ethx

# 使用普通内核（Debian 安装非云内核，Alpine 安装 linux-lts；内存不超过 256MB 时不可用）
bash reinstall.sh debian --no-cloud-kernel
bash reinstall.sh alpine --no-cloud-kernel

# 使用 jsDelivr 下载项目配置和辅助文件
bash reinstall.sh debian --jsdelivr
bash reinstall.sh alpine --jsdelivr

# 指定固定密码 (不推荐，建议使用默认随机密码)
bash reinstall.sh debian --password 'MySecurePassword123!'

# 密码含特殊字符时**务必用单引号**。双引号里 bash 会先展开 $变量、`命令`
# 和 !历史，例如 "a$7b!1c" 会被改写成别的内容，且脚本无法察觉：
# bash reinstall.sh debian --password 'edz%h$7&dv8!1tOZS@'
#
# 更稳妥的做法是不传 --password，由脚本交互式询问（推荐）：
#   bash reinstall.sh debian

# 导入 SSH 公钥 (直接提供)
bash reinstall.sh debian --ssh-key "ssh-ed25519 AAAA..."
```

## 📊 系统详情

| 项目 | 配置 |
| :--- | :--- |
| **默认用户** | `root` |
| **默认密码** | 安装结束时在终端**随机生成并显示**，请务必截图或记录！ |
| **文件系统** | **Btrfs**（根子卷 `@`，Zstd 压缩，默认等级 3；Debian 11–13 与 Alpine 3.21–3.25 可设置 1–15） |
| **分区方案** | 自动扩容根分区以利用所有空间，**无 Swap 分区**（低内存安装期的临时 swapfile 会在结束前自动清理）。 |
| **软件源** | 国内优先中科大镜像，探测失败自动回退清华 / 南京大学，再失败回退官方源（`deb.debian.org` / `dl-cdn.alpinelinux.org`）。 |
| **最低内存** | Debian 9–11：512MB；Debian 12–13：256MB；Alpine 3.21–3.25：256MB。内存不超过 256MB 时不能使用 `--no-cloud-kernel`。 |
| **引导方式** | 统一使用 **GRUB**（支持 BIOS / UEFI 及 `--removable` 回退），装完后支持再次用本脚本重装。 |
| **目标磁盘** | `/`、独立 `/boot` 和 EFI 分区必须位于同一块物理磁盘，否则脚本会停止。 |

Debian 9–11 使用 Freexian ELTS 安装源；Debian 11 的官方 LTS 已于 2026 年 8 月结束。默认仍安装最新的 Debian 13。

关于 ELTS（Extended LTS）需要区分两个不同的东西：

- **安装器源（udeb）**：Debian 9–11 的安装器组件只有 Freexian 提供，安装阶段始终使用它。
- **安装后的 APT 源**：国内优先南京大学 `debian-elts`（它是完整仓库，含 main/contrib/non-free），覆盖不全时回退 Freexian。

两者的架构覆盖并不完全一致，需要注意：

| 版本 | 官方 LTS | Freexian ELTS 架构 | 南大 debian-elts |
| :--- | :--- | :--- | :--- |
| Debian 9 stretch | 已结束 | amd64 / i386 / armhf / arm64 | amd64 / i386 / armhf（**无 arm64**） |
| Debian 10 buster | 已结束 | amd64 / i386 / armhf / arm64 | amd64 / i386 / armhf / arm64 |
| Debian 11 bullseye | 已结束 | amd64 / arm64 / armhf / i386 | **无 bullseye**（回退 Freexian） |

因此 **Debian 9 arm64 安装后会自动使用 Freexian 源**，南大镜像没有 arm64 索引；Debian 11 也一律使用 Freexian 源。其余组合优先使用国内镜像。

ELTS 阶段已没有官方 `-security` / `-updates` 套件，安装器不会再生成这些条目，安全更新由 ELTS 源本身提供。

安装阶段的下载都保留 HTTPS 证书校验：**不会**为了迁就镜像而自动使用 `--insecure`。证书校验失败的镜像会被直接跳过；如果宿主缺少 CA 证书，请先安装 `ca-certificates`，而不是关闭校验。ELTS 的 Freexian 公钥会按指纹 `AB597C4F6F3380BD4B2BEBC2A07310D369055D5A` 校验后才写入安装器。

安装界面会同步到可用的 VNC/本地终端和串口（Debian 10–13）；安装日志位于 tty4。网络探测会在 IP 可达但域名访问失败时尝试公共 DNS，保留原有多 IPv6 地址配置。Debian 13 云内核支持 AHCI，腾讯云磁盘会自动限制单次 I/O 大小以兼容其存储设备。

安装期不再执行 `apt-get upgrade`（`pkgsel/upgrade=none`），装完系统后请自行 `apt update && apt upgrade`。安装器相关步骤（partman-btrfs、临时 Swapfile、软件源替换等）会把进度写入 `/var/log/syslog`，可用 `tty4` 或 `logger -t reinstall` 过滤查看。

**安装完成后建议执行一次完整升级**（安装阶段为了缩短耗时跳过了）：

```bash
apt-get update
apt-get full-upgrade
```

安装阶段的这一取舍不影响安全机制：APT 的 GPG 签名校验全程开启，安全源（`<codename>-security`）在 Debian 12/13 上正常生成，ELTS 版本的安全更新由 ELTS 源提供。

### 安装后验收

重装完成后登录，用以下命令确认各项配置（任何一项异常都说明安装阶段出了问题）：

```bash
# 1. 软件源：12/13 应有 <codename>-security；9-11 应为 ELTS 源且不含 -security
cat /etc/apt/sources.list
ls /etc/apt/sources.list.d/

# 2. 源可用性（必须无 404/签名错误）
apt-get update

# 3. Btrfs 子卷布局：根应为 @，不应出现 @rootfs
btrfs subvolume list /

# 4. Zstd 挂载参数与 fstab 一致性
findmnt -no FSTYPE,OPTIONS /
grep -E '\s/\s' /etc/fstab

# 5. Btrfs 工具
dpkg -l btrfs-progs | tail -1

# 6. 临时 swapfile 应已被清理，不留 swap 条目
swapon --show
ls -l /swapfile 2>/dev/null || echo "no leftover swapfile (OK)"

# 7. SSH
systemctl is-active ssh
ss -lntp | grep -E ':22|sshd'

# 8. 时间同步（Debian 11+ 独立安装；9/10 由 systemd 自带）
timedatectl status
```

#### Alpine 安装后验收

```bash
# 1. 版本与软件源
cat /etc/alpine-release
cat /etc/apk/repositories
apk update

# 2. Btrfs 子卷布局与 Zstd 挂载参数
btrfs subvolume list /
grep ' / ' /proc/mounts
grep -E '\s/\s' /etc/fstab

# 3. 确认无残留临时 swapfile
swapon --show
ls -l /swapfile 2>/dev/null || echo "no leftover swapfile (OK)"

# 4. SSH、网络与 initramfs/GRUB 配置
rc-service sshd status
grep '^features=' /etc/mkinitfs/mkinitfs.conf
grep 'rootflags=subvol=@' /boot/grub/grub.cfg
```

## ⚙️ 前置依赖

脚本会自动检查环境，但在极简系统上可能需要手动安装基础工具：

```bash
# Debian/Ubuntu
apt update && apt install -y curl grep openssl

# CentOS/RHEL
yum install -y curl grep openssl

# Alpine
apk add curl grep openssl bash
```

## 🧹 临时文件管理

脚本运行时会创建以下临时文件：

- `/reinstall-tmp/` - 临时工作目录（脚本结束时自动清理）
- `/reinstall-vmlinuz` - 安装内核（重启后使用，正常完成时保留）
- `/reinstall-initrd` - 初始化内存盘（重启后使用，正常完成时保留）
- `/reinstall-firmware` - 固件文件（如需要，重启后使用）

**自动清理机制：**
- ✅ 脚本正常完成：清理 `/reinstall-tmp/`，保留安装文件
- ✅ 脚本异常退出：清理所有临时文件
- ✅ 用户中断（Ctrl+C）：清理所有临时文件

## 📜 许可证

本项目遵循 [GNU GPL v3.0](LICENSE) 开源协议。
