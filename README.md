## 📖 项目简介

基于 [@bin456789/reinstall](https://github.com/bin456789/reinstall) 精简重构，专注于 **Debian** 与 **Alpine Linux** 的一键重装。支持 KVM / 云主机 / 物理机，不支持 LXC / OpenVZ 容器。

目标系统统一使用 **Btrfs**（`@` 根子卷），默认开启 **Zstd** 透明压缩，兼顾磁盘空间利用率与 I/O 性能。

## ✨ 核心特性

| 特性 | 说明 |
| :--- | :--- |
| 🐧 **纯净安装** | 仅安装最小基础系统，无多余预装软件 |
| 💾 **Btrfs + Zstd** | 统一 `@` 根子卷，默认开启 `compress=zstd`，支持自定义压缩等级 |
| 🔒 **默认安全** | 未指定认证方式时随机生成强密码，下载全程校验 HTTPS 证书 |
| ☁️ **云环境兼容** | 兼容主流云厂商网络与存储（含 Azure 加速网络 / NVMe、腾讯云磁盘及异常 DHCP/RA 环境） |
| 🔧 **灵活配置** | 支持自定义 SSH 端口与公钥、主机名、时区、Zstd 等级、BBR、传统网卡名及内核类型 |

## 📥 下载

GitHub Raw：

```bash
curl -O https://raw.githubusercontent.com/imengying/reinstall/main/reinstall.sh || wget -O ${_##*/} $_
```

jsDelivr：

```bash
curl -O https://cdn.jsdelivr.net/gh/imengying/reinstall@main/reinstall.sh || wget -O ${_##*/} $_
```

## 🚀 快速开始

### 1. 标准安装

省略版本号时默认安装最新版（Debian 13 / Alpine 3.25）：

```bash
# Debian（支持 9, 10, 11, 12, 13）
bash reinstall.sh debian 12

# Alpine（支持 3.21, 3.22, 3.23, 3.24, 3.25）
bash reinstall.sh alpine 3.24
```

### 2. 高级配置

以下参数 Debian 与 Alpine 通用（以 `debian` 为例）：

```bash
# 指定 SSH 端口（默认 22）
bash reinstall.sh debian --ssh-port 2222

# 指定主机名
bash reinstall.sh debian --hostname my-debian

# 指定时区（默认 Asia/Shanghai）
bash reinstall.sh debian --timezone Asia/Shanghai

# 指定 Zstd 压缩等级（1-15，默认 3；支持 Debian 11-13 与 Alpine 3.21-3.25）
bash reinstall.sh debian --zstd-level 6

# 启用 BBR
bash reinstall.sh debian --bbr

# 使用传统网卡命名（eth0/eth1）
bash reinstall.sh debian --ethx

# 使用普通内核（Debian 标准内核 / Alpine linux-lts；内存 ≤ 256MB 时不可用）
bash reinstall.sh debian --no-cloud-kernel

# 通过 jsDelivr 拉取辅助文件
bash reinstall.sh debian --jsdelivr

# 指定 root 密码（含特殊字符请使用单引号；省略则交互输入或随机生成）
bash reinstall.sh debian --password 'MySecurePassword123!'

# 导入 SSH 公钥（支持公钥文本、本地文件、URL、github:<user>、gitlab:<user>）
bash reinstall.sh debian --ssh-key "ssh-ed25519 AAAA..."
```

## 📊 系统详情

| 项目 | 配置 |
| :--- | :--- |
| **默认用户** | `root` |
| **登录认证** | 支持 SSH 公钥、命令行指定密码、交互输入或随机生成 |
| **文件系统** | Btrfs（`@` 根子卷，`noatime,compress=zstd[:level]`，默认等级 3） |
| **分区方案** | 根分区占满磁盘，无 Swap 分区（低内存安装期的临时 swapfile 会在结束前清理） |
| **软件源** | 国内优先中科大，依次回退清华 / 南京大学 / 官方源；Debian 9–11 使用 Freexian ELTS（国内优先南大 `debian-elts`） |
| **最低内存** | Debian 9–11 为 512MB；Debian 12–13、Alpine 3.21–3.25 为 256MB |
| **引导方式** | 统一使用 GRUB（BIOS / UEFI），安装完成后可直接二次重装 |
| **目标磁盘** | `/`、独立 `/boot` 与 EFI 分区需位于同一物理磁盘 |

## ⚙️ 前置依赖

脚本会自动补装所需工具，极简环境可预先安装基础依赖：

```bash
# Debian/Ubuntu
apt update && apt install -y curl grep openssl

# CentOS/RHEL
yum install -y curl grep openssl

# Alpine
apk add curl grep openssl bash
```

## 🧹 临时文件

运行期间会在根目录生成 `/reinstall-tmp/`、`/reinstall-vmlinuz`、`/reinstall-initrd`（物理机 Debian 另含 `/reinstall-firmware`）。正常完成仅清理 `/reinstall-tmp/`，异常退出或 `Ctrl+C` 时清理全部临时文件。

## 📜 许可证

本项目基于 [GNU GPL v3.0](LICENSE) 协议开源。
