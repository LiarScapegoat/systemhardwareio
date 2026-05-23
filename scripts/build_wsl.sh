#!/bin/bash
#
# system_hardware_io — WSL build script
#
# Usage (in WSL Ubuntu):
#   cd /mnt/d/deepcode
#   bash scripts/build_wsl.sh

set -e

KERNEL_VER="5.10.236"
GKI_VERSION="android12-5.10"
REPO_DIR="/mnt/d/deepcode"
BUILD_DIR="$HOME/shi_build"

echo "============================================"
echo " system_hardware_io KPM 模块 — WSL 编译脚本" 
echo " 目标: $GKI_VERSION ($KERNEL_VER)"
echo "============================================"
echo ""

# ---- Step 1: Install dependencies ----
echo "[1/5] 安装编译工具..."
sudo apt-get update -qq
sudo apt-get install -y -qq \
    build-essential \
    flex bison \
    bc \
    libssl-dev \
    libelf-dev \
    git \
    wget \
    curl \
    gcc-aarch64-linux-gnu \
    binutils-aarch64-linux-gnu 2>&1 | tail -5
echo "  ✓ 工具就绪"

# ---- Step 2: Download GKI kernel headers ----
echo "[2/5] 下载 GKI 内核头文件 ($GKI_VERSION)..."
mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"

# GKI prebuilt headers from Google
GKI_URL="https://android.googlesource.com/kernel/prebuilts/5.10/arm64"

if [ ! -f "kernel_headers.tar.gz" ]; then
    # Try downloading from common mirrors
    HEADER_URL="https://dl.google.com/android/gki/gki-certified-boot-5.10-android12.tar.gz"
    wget -q "$HEADER_URL" -O kernel_headers.tar.gz 2>/dev/null || {
        echo "  ⚠ 自动下载失败"
        echo "  请手动下载 GKI 5.10 内核头文件并放到 $BUILD_DIR/"
        echo "  下载地址: https://source.android.com/docs/core/architecture/kernel/gki-artifacts"
        exit 1
    }
    echo "  ✓ 下载完成"
else
    echo "  ✓ 已有缓存"
fi

# Extract headers
HEADER_DIR="$BUILD_DIR/kernel_headers"
mkdir -p "$HEADER_DIR"
cd "$HEADER_DIR"
tar xzf ../kernel_headers.tar.gz 2>/dev/null || true
echo "  ✓ 解压完成"

# ---- Step 3: Copy source ----
echo "[3/5] 准备源码..."
rm -rf "$BUILD_DIR/src"
cp -r "$REPO_DIR/src" "$BUILD_DIR/src"
cp "$REPO_DIR/Kbuild" "$BUILD_DIR/"
cp "$REPO_DIR/Makefile" "$BUILD_DIR/"
cp "$REPO_DIR/hide.conf" "$BUILD_DIR/"
cd "$BUILD_DIR"
echo "  ✓ 源码就绪"

# ---- Step 4: Compile ----
echo "[4/5] 编译模块..."
export ARCH=arm64
export CROSS_COMPILE=aarch64-linux-gnu-

make KDIR="$HEADER_DIR" DEBUG=1 -j$(nproc) 2>&1 | tail -10

if [ -f "system_hardware_io.ko" ]; then
    echo "  ✓ 编译成功！"
    ls -lh system_hardware_io.ko
else
    echo "  ✗ 编译失败，检查上面输出"
    exit 1
fi

# ---- Step 5: Push to phone ----
echo "[5/5] 推送到手机..."
echo ""
echo "  连接手机并确保 USB 调试已打开..."

# Copy .ko to phone
cp system_hardware_io.ko system_hardware_io-${GKI_VERSION}.kpm

echo ""
echo "============================================"
echo " 编译完成！输出文件:"
echo "   $BUILD_DIR/system_hardware_io-${GKI_VERSION}.kpm"
echo ""
echo " 接下来手动执行："
echo ""
echo "  1. 推送到手机"
echo "     adb push $BUILD_DIR/system_hardware_io-${GKI_VERSION}.kpm /sdcard/"
echo ""
echo "  2. 进入 adb shell"
echo "     adb shell"
echo "     su"
echo ""
echo "  3. 安装模块"
echo "     mkdir -p /data/adb/ksu/modules/system_hardware_io"
echo "     cp /sdcard/system_hardware_io-${GKI_VERSION}.kpm /data/adb/ksu/modules/system_hardware_io/"
echo "     cp /sdcard/hide.conf /data/adb/ksu/modules/system_hardware_io/"
echo "     insmod /data/adb/ksu/modules/system_hardware_io/system_hardware_io-${GKI_VERSION}.kpm"
echo ""
echo "  4. 验证"
echo "     lsmod | grep system_hardware_io"
echo "     dmesg | grep shi"
echo "============================================"
