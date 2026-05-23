# system_hardware_io

全方位隐藏 KernelSU Root 的 KPM 模块。

对白名单 App 隐藏文件、进程、挂载、网络端口、系统属性、SELinux、内核符号，以及 Sui 自身。

## 快速开始

### 1. 下载

从 [Releases](https://github.com/LiarScapegoat/systemhardwareio/releases) 下载对应内核版本的 `.kpm` 文件：

- `android12-5.10` → 系统为 Android 12，内核 5.10.x
- `android13-5.15` → 系统为 Android 13，内核 5.15.x
- `android14-6.1` → 系统为 Android 14，内核 6.1.x
- `android15-6.6` → 系统为 Android 15，内核 6.6.x

### 2. 安装

```sh
# 推送模块到手机
adb push system_hardware_io-*.kpm /sdcard/

# 在 KernelSU App 中点击安装模块，选择 .kpm 文件
# 或者手动：
su -c "cp /sdcard/system_hardware_io-*.kpm /data/adb/ksu/modules/system_hardware_io/"
su -c "insmod /data/adb/ksu/modules/system_hardware_io/system_hardware_io-*.kpm"
```

### 3. 配置

编辑 `/data/adb/ksu/modules/system_hardware_io/hide.conf`：

```
# 对谁隐藏 root？
# * = 所有第三方 App（推荐）
# 也可以写具体包名，一行一个：
*
# com.example.bankapp
```

改完配置后**重新加载模块**生效。

### 4. 验证

```sh
adb push test/hide_verify.sh /data/local/tmp/
adb shell sh /data/local/tmp/hide_verify.sh
```

输出示例：
```
=== File Hiding ===
[PASS] ls /data/adb/ hidden
[PASS] stat /data/adb/ksu returns ENOENT

=== Process Hiding ===
[PASS] ksud process hidden

... (共 10 项检查)

Results: 10 / 10 passed
```

## 编译

```sh
# 本地编译（需要内核头文件）
make KDIR=/path/to/kernel-headers DEBUG=1

# CI 自动编译
# 推代码到 GitHub，Actions 自动构建 4 个版本
```

## 隐藏原理

| 层级 | 机制 | 覆盖 |
|------|------|------|
| 目录列表 | Hook getdents64 → 静默过滤条目 | 文件浏览、ls、find |
| 文件访问 | Hook openat/stat → 返回 ENOENT | 打开、状态检查 |
| 内容审查 | Hook read → 关键词审查 | 进程、挂载、网络、kallsyms |
| 系统属性 | Hook __system_property_read_callback | getprop |
| SELinux | Hook selinux_enforce_show | 安全状态 |

## 许可证

GPL-2.0
