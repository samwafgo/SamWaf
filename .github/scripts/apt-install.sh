#!/usr/bin/env bash
# 统一的 apt 安装入口，解决 CI 偶发卡死在 apt 步骤上的问题。
#
# 背景：GitHub runner 上 apt 有三个常见坑
#   1) 第三方源拖累：ubuntu-24.04 预装十几个第三方源，全量 apt-get update 易被无关源卡住
#   2) 网络慢/挂死：Azure 镜像偶发限速或半挂，单次超时过长会耗光整步 15 分钟上限
#   3) 锁竞争：dpkg 锁被后台 unattended-upgrades / apt-daily 占用时默认无限等待
# 本脚本只刷新 Ubuntu 官方源，收紧单次超时，并做 3 源梯度兜底（Azure -> archive.ubuntu.com -> kernel.org）。
#
# 用法: bash .github/scripts/apt-install.sh gcc-mingw-w64-x86-64 build-essential
set -uo pipefail

if [ "$#" -eq 0 ]; then
  echo "[apt] 没有传入包名，跳过"
  exit 0
fi

export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a
export NEEDRESTART_SUSPEND=1

APT_OPTS=(
  -o Acquire::Retries=3
  -o Acquire::http::Timeout=20
  -o Acquire::https::Timeout=20
  -o Acquire::http::Pipeline-Depth=0 # 规避镜像节点 HTTP pipelining 半挂
  -o Acquire::ForceIPv4=true         # 规避 runner 上 IPv6 连接挂死
  -o DPkg::Lock::Timeout=60          # 锁最多等 1 分钟，而不是永远
  -o Dpkg::Use-Pty=0
)

# ---- 1. runner 镜像自带的包直接跳过，多数情况下整步变成 no-op ----
MISSING=()
for p in "$@"; do
  if dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q "ok installed"; then
    echo "[apt] 已安装，跳过: $p"
  else
    MISSING+=("$p")
  fi
done
if [ "${#MISSING[@]}" -eq 0 ]; then
  echo "[apt] 依赖全部就绪，无需执行 apt"
  exit 0
fi
echo "[apt] 待安装: ${MISSING[*]}"

# ---- 2. 停掉后台自动更新，避免它抢 dpkg 锁 ----
sudo systemctl stop unattended-upgrades.service apt-daily.service apt-daily-upgrade.service >/dev/null 2>&1 || true
sudo systemctl disable --now apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || true

# ---- 3. 隔离出纯 Ubuntu 官方源，跳过 runner 预装的十几个第三方源 ----
TMP_ROOT=$(mktemp -d)
trap 'rm -rf "$TMP_ROOT"' EXIT
TMP_SOURCES_D="$TMP_ROOT/sources.list.d"
mkdir -p "$TMP_SOURCES_D"

USE_ISOLATED_UBUNTU_SOURCES=false
if [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then
  cp /etc/apt/sources.list.d/ubuntu.sources "$TMP_ROOT/ubuntu.sources.orig"
  cp "$TMP_ROOT/ubuntu.sources.orig" "$TMP_SOURCES_D/ubuntu.sources"
  USE_ISOLATED_UBUNTU_SOURCES=true
  APT_OPTS+=(
    -o Dir::Etc::sourcelist=/dev/null
    -o Dir::Etc::sourceparts="$TMP_SOURCES_D"
  )
  echo "[apt] 已隔离为纯 Ubuntu 官方源 (ubuntu.sources)，跳过第三方仓库"
fi

switch_mirror() {
  local target="$1"
  if [ "$USE_ISOLATED_UBUNTU_SOURCES" = true ]; then
    cp "$TMP_ROOT/ubuntu.sources.orig" "$TMP_SOURCES_D/ubuntu.sources"
    sed -i -E "s|https?://[^/[:space:]]*archive\.ubuntu\.com/ubuntu|${target}|g" "$TMP_SOURCES_D/ubuntu.sources"
    if [ "$target" != "http://archive.ubuntu.com/ubuntu" ]; then
      sed -i -E "s|https?://security\.ubuntu\.com/ubuntu|${target}|g" "$TMP_SOURCES_D/ubuntu.sources"
    fi
  else
    sudo sed -i -E "s|https?://[^/[:space:]]*archive\.ubuntu\.com/ubuntu|${target}|g" \
      /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources >/dev/null 2>&1 || true
  fi
}

run_apt() { # run_apt <超时秒数> <apt-get 参数...>
  local secs="$1"; shift
  sudo timeout -k 10 "$secs" apt-get "${APT_OPTS[@]}" "$@"
}

MIRROR_LABELS=("default(azure)" "archive.ubuntu.com" "mirrors.edge.kernel.org")

for attempt in 1 2 3; do
  if [ "$attempt" -eq 2 ]; then
    echo "[apt] 切换到 http://archive.ubuntu.com/ubuntu 主源重试"
    switch_mirror "http://archive.ubuntu.com/ubuntu"
  elif [ "$attempt" -eq 3 ]; then
    echo "[apt] 切换到 http://mirrors.edge.kernel.org/ubuntu 备用源重试"
    switch_mirror "http://mirrors.edge.kernel.org/ubuntu"
  fi

  label="${MIRROR_LABELS[$((attempt - 1))]}"
  start_ts=$(date +%s)
  echo "[apt] 第 ${attempt}/3 次尝试 (源: ${label})"

  if run_apt 60 update && run_apt 180 install -y --no-install-recommends "${MISSING[@]}"; then
    elapsed=$(( $(date +%s) - start_ts ))
    echo "[apt] 安装成功 (源: ${label}, 耗时: ${elapsed}s): ${MISSING[*]}"
    exit 0
  fi

  elapsed=$(( $(date +%s) - start_ts ))
  echo "[apt] 第 ${attempt} 次失败或超时 (源: ${label}, 耗时: ${elapsed}s)"
  # 上一次可能被 timeout 打断在 dpkg 中途，先修复状态
  sudo timeout -k 10 60 dpkg --configure -a >/dev/null 2>&1 || true
  sleep 3
done

echo "[apt] 3 次尝试仍未成功: ${MISSING[*]}" >&2
exit 1
