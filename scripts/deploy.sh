#!/usr/bin/env bash
# webtmux 生产部署脚本
# 用法: ./scripts/deploy.sh
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BINARY_NAME="webtmux"
INSTALL_PATH="/usr/local/bin/$BINARY_NAME"
SERVICE_FILE="$PROJECT_DIR/deploy/webtmux.service"
SYSTEMD_DIR="$HOME/.config/systemd/user"
ENV_DIR="$HOME/.config/webtmux"
ENV_FILE="$ENV_DIR/env"
CONFIG_FILE="$ENV_DIR/config.yaml"

cd "$PROJECT_DIR"

# ─── 1. 构建 ───
echo "▶ 构建 $BINARY_NAME ..."
export GOTOOLCHAIN=auto
# 国内用户可设置 GOPROXY=https://goproxy.cn,direct
export GOPROXY="${GOPROXY:-https://proxy.golang.org,direct}"
go build -o "$BINARY_NAME" ./cmd/webtmux

if [ ! -f "$BINARY_NAME" ]; then
    echo "✗ 构建失败" >&2
    exit 1
fi
echo "  ✓ 构建成功: $(ls -lh $BINARY_NAME | awk '{print $5}')"

# ─── 2. 安装二进制 ───
# 用“临时文件 + 原子 rename”替换，不能直接 cp 覆盖运行中的二进制：
# cp 会以写方式打开 /usr/local/bin/webtmux，内核返回 ETXTBSY（文本文件忙），
# 在 set -euo pipefail 下脚本会中止在第 5 步重启之前，造成“已构建但未部署”。
# rename(2) 替换 inode：旧进程继续跑旧 inode（显示 (deleted)），新启动的进程用新文件。
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
echo "▶ 安装到 $INSTALL_DIR/$BINARY_NAME ..."
mkdir -p "$INSTALL_DIR"
INSTALL_TMP="$INSTALL_DIR/.$BINARY_NAME.new.$$"
trap 'rm -f "$INSTALL_TMP"' EXIT
install -m 755 "$BINARY_NAME" "$INSTALL_TMP"
mv -f "$INSTALL_TMP" "$INSTALL_DIR/$BINARY_NAME"
trap - EXIT
echo "  ✓ 已安装"

# ─── 3. 安装 systemd 服务 ───
echo "▶ 安装 systemd 服务 ..."
mkdir -p "$SYSTEMD_DIR"
mkdir -p "$ENV_DIR"
mkdir -p "$HOME/.webtmux"
if [ ! -f "$CONFIG_FILE" ]; then
    cp "$PROJECT_DIR/config.yaml.example" "$CONFIG_FILE"
    chmod 600 "$CONFIG_FILE"
    echo "  ✓ 已创建配置: $CONFIG_FILE（默认监听 127.0.0.1:3400，HTTP）"
fi
# 替换 ExecStart 路径为实际安装路径
sed "s|/usr/local/bin/$BINARY_NAME|$INSTALL_DIR/$BINARY_NAME|g" "$SERVICE_FILE" > "$SYSTEMD_DIR/webtmux.service"
systemctl --user daemon-reload
echo "  ✓ 服务文件已安装"

# ─── 4. 检查环境配置 ───
if [ ! -f "$ENV_FILE" ]; then
    echo "▶ 创建环境配置 ..."
    mkdir -p "$ENV_DIR"
    cp "$PROJECT_DIR/deploy/env.example" "$ENV_FILE"
    chmod 600 "$ENV_FILE"
    echo "  ⚠ 请编辑 $ENV_FILE 设置密码"
    echo "    然后运行: systemctl --user start webtmux"
    exit 0
fi
echo "  ✓ 环境配置已存在"

# ─── 5. 重启服务 ───
echo "▶ 重启 webtmux ..."
systemctl --user restart webtmux
sleep 2

if systemctl --user is-active --quiet webtmux; then
    echo "  ✓ webtmux 已启动"
    echo ""
    echo "  配置: $CONFIG_FILE（默认监听 127.0.0.1:3400）"
    echo "  日志: journalctl --user -u webtmux -f"
    echo "  状态: systemctl --user status webtmux"
else
    echo "  ✗ 启动失败，查看日志:" >&2
    echo "    journalctl --user -u webtmux -n 20" >&2
    exit 1
fi
