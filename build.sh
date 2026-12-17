#!/usr/bin/env bash
#
# GYhost 多平台构建脚本 —— 与 Makefile 配套的一键发布构建
#
# 用法:
#   ./build.sh                  # 构建全部可构建目标（无 GPU 全平台 + 本机可编的 GPU）
#   ./build.sh nogpu            # 只构建无 GPU 版本
#   ./build.sh gpu              # 只构建带 GPU 版本
#   ./build.sh clean            # 清理 dist/、交叉编译目录与 CUDA 中间产物
#
# 实现说明: 每个目标直接调 go build（GPU 目标先 make -C internal/cuda 编静态库），
#   * 无 GPU 目标: 纯 Go 静态构建（CGO_ENABLED=0），可任意交叉编译
#   * GPU 目标   : 复用一次编译好的 libgyhost_cuda.a，避免重复编译 cuda.cu
#   * 构建日志   : dist/<目标>.log，失败时查看
#
# 可选架构过滤（第 2 个参数，按产物标签匹配）:
#   ./build.sh nogpu amd64      # 仅 windows/linux/macos 的 amd64
#   ./build.sh nogpu arm64      # 仅 windows/linux/macos 的 arm64
#   ./build.sh nogpu aarch64    # 仅 Termux (android/arm64)
#   ./build.sh nogpu linux      # 仅 linux 平台
#
# 产物: dist/gyhost-v<版本>-<平台>-<架构>[-gpu][.exe]
#
# 平台与架构覆盖:
#   无 GPU : Windows(amd64/arm64)、Linux(amd64/arm64)、macOS(amd64/arm64)、Termux(aarch64)
#   带 GPU : Windows(amd64)、Linux(amd64/arm64)
#
# 说明:
#   * 无 GPU 版本是纯 Go 静态构建（CGO_ENABLED=0），可任意交叉编译，运行不依赖 CUDA。
#   * 带 GPU 版本依赖 nvcc 与 CUDA 静态库 libgyhost_cuda.a，二者都绑定平台，
#     因此只能在“与本机 OS/ARCH 一致”的目标上构建：无法从 Linux 交叉编译出
#     Windows 或 arm64 的 CUDA 版本（脚本会跳过并给出提示）。
#     要出这些产物，请在对应平台（Windows 需装 CUDA Toolkit + MinGW/MSYS2）上运行本脚本。
#   * Termux 目标为 android/arm64，纯 Go 静态二进制可直接在 Termux 中运行；
#     如需 cgo DNS 解析，需改用 Android NDK 交叉编译（本脚本默认走纯 Go 解析器）。
#   * Termux 与 Windows 产物不含 proc 模块（约束见 modules/proc）：
#     Android 的 /proc 受限、Windows 走 WMI，都用不上进程分析。
#     这两个目标下 gyhost proc 会提示未知模块——本就没有此功能。
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

BIN="gyhost"
DIST="${DIST:-$ROOT/dist}"
CUDA_DIR="internal/cuda"

# ---------------------------------------------------------------- 颜色输出
if [ -t 1 ]; then
	C_INFO=$'\033[34m'; C_OK=$'\033[32m'; C_WARN=$'\033[33m'; C_ERR=$'\033[31m'; C_RST=$'\033[0m'
else
	C_INFO=; C_OK=; C_WARN=; C_ERR=; C_RST=
fi
info() { printf '%s[*]%s %s\n' "$C_INFO" "$C_RST" "$*"; }
ok()   { printf '%s[✓]%s %s\n' "$C_OK"   "$C_RST" "$*"; }
warn() { printf '%s[!]%s %s\n' "$C_WARN" "$C_RST" "$*"; }
err()  { printf '%s[✗]%s %s\n' "$C_ERR"  "$C_RST" "$*" >&2; }

# usage 打印文件头部的注释块（跳过 shebang 与紧随的空注释行）
usage() {
	awk 'NR>2 && /^#/ { sub(/^# ?/, ""); print; next } NR>2 { exit }' "$0"
}

# ---------------------------------------------------------------- 版本号
# 从 internal/cli/root.go 的 const Version = "x.y.z" 提取
VERSION="$(sed -n 's/^[[:space:]]*const[[:space:]]*Version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
	internal/cli/root.go 2>/dev/null | head -n1)"
VERSION="${VERSION:-0.0.0}"

HOST_OS="$(go env GOOS)"
HOST_ARCH="$(go env GOARCH)"

# ---------------------------------------------------------------- 目标矩阵
# 每项格式: 标签:GOOS:GOARCH
NOGPU_TARGETS=(
	"windows-amd64:windows:amd64"
	"windows-arm64:windows:arm64"
	"linux-amd64:linux:amd64"
	"linux-arm64:linux:arm64"
	"macos-amd64:darwin:amd64"
	"macos-arm64:darwin:arm64"
	"termux-aarch64:android:arm64"
)

GPU_TARGETS=(
	"windows-amd64:windows:amd64"
	"linux-amd64:linux:amd64"
	"linux-arm64:linux:arm64"
)

MODE="${1:-all}"
FILTER="${2:-}"
BUILT=0
FAILED=0
CUDA_LIB_READY=0

# ---------------------------------------------------------------- 工具函数
# match_filter 按产物标签做子串匹配；FILTER 为空则全部匹配。
match_filter() {
	[ -z "$FILTER" ] && return 0
	case "$1" in
		*"$FILTER"*) return 0 ;;
	esac
	return 1
}

# build_one 标签 GOOS GOARCH 是否GPU(0/1)
#
# 每个目标直接调 go build，产物落到 dist/。GPU 目标复用一次编译好的
# libgyhost_cuda.a（ensure_cuda_lib），不重复编译 cuda.cu。
build_one() {
	local label="$1" goos="$2" goarch="$3" gpu="$4"
	local ext="" suffix="" tags=""
	[ "$goos" = "windows" ] && ext=".exe"
	if [ "$gpu" = "1" ]; then
		suffix="-gpu"
		tags="-tags cuda"
		cgo=1
	else
		cgo=0
	fi

	local out="$DIST/${BIN}-v${VERSION}-${label}${suffix}${ext}"
	local log="$out.log"

	mkdir -p "$(dirname "$out")"

	info "构建 ${label}${suffix}  (GOOS=${goos} GOARCH=${goarch} GPU=${cgo})"

	# go 的构建缓存不跟踪 libgyhost_cuda.a：CUDA 库比产物新时普通 go build 会
	# 链接到旧的静态库（cubin 架构不匹配 → --gpu 内核超时回退 CPU），故用 -a 强制。
	local extra_args=""
	if [ "$gpu" = "1" ] && [ "${CUDA_DIR}/libgyhost_cuda.a" -nt "$out" ]; then
		extra_args="-a"
		info "  CUDA 库已更新，强制重建链接（go build -a）"
	fi

	if ! env GOOS="$goos" GOARCH="$goarch" CGO_ENABLED="$cgo" \
		go build $extra_args $tags -trimpath -o "$out" . > "$log" 2>&1
	then
		err "构建失败: ${label}${suffix}（详见 ${log}）"
		FAILED=$((FAILED + 1))
		return
	fi
	ok "$(basename "$out")  $(du -h "$out" | cut -f1)"
	BUILT=$((BUILT + 1))
}

# ensure_cuda_lib 按需编译一次 CUDA 静态库（make -C internal/cuda）
# 不设 GYHOST_CUDA_ARCH 时交给 Makefile 自动探测（nvidia-smi → sm_XX），
# 显式设置时才覆盖，避免默认 native 在无 GPU 环境静默编成 sm_75。
ensure_cuda_lib() {
	[ "$CUDA_LIB_READY" = "1" ] && return 0
	command -v nvcc >/dev/null 2>&1 || { warn "未找到 nvcc，无法构建 CUDA 静态库"; return 1; }
	info "编译 CUDA 静态库: make -C ${CUDA_DIR}${GYHOST_CUDA_ARCH:+ ARCH=${GYHOST_CUDA_ARCH}}"
	if ! make -C "$CUDA_DIR" ${GYHOST_CUDA_ARCH:+ARCH=$GYHOST_CUDA_ARCH} >/dev/null 2>&1; then
		err "CUDA 静态库编译失败"
		return 1
	fi
	CUDA_LIB_READY=1
}

# ---------------------------------------------------------------- 构建流程
run_nogpu() {
	info "== 无 GPU 版本（纯 Go 静态构建，可全平台交叉编译） =="
	local t label goos goarch
	for t in "${NOGPU_TARGETS[@]}"; do
		IFS=: read -r label goos goarch <<<"$t"
		match_filter "$label" || continue
		build_one "$label" "$goos" "$goarch" 0
	done
}

run_gpu() {
	info "== 带 GPU 版本（CUDA，仅本机 ${HOST_OS}/${HOST_ARCH} 可编） =="
	local t label goos goarch attempted=0
	for t in "${GPU_TARGETS[@]}"; do
		IFS=: read -r label goos goarch <<<"$t"
		match_filter "$label" || continue
		if [ "$goos" != "$HOST_OS" ] || [ "$goarch" != "$HOST_ARCH" ]; then
			warn "跳过 GPU ${label}: CUDA 静态库与工具链绑定平台，需在 ${goos}/${goarch} 上运行本脚本"
			continue
		fi
		attempted=1
		ensure_cuda_lib || { warn "跳过 GPU ${label}"; continue; }
		build_one "$label" "$goos" "$goarch" 1
	done
	[ "$attempted" = "1" ] || warn "没有与本机匹配的 GPU 目标，已全部跳过"
}

clean() {
	rm -rf "$DIST"
	# CUDA 静态库与中间目标落在 internal/cuda（cgo 的 -L${SRCDIR} 要求），需单独删。
	rm -f "${CUDA_DIR}/cuda.o" "${CUDA_DIR}/libgyhost_cuda.a"
	ok "已清理 ${DIST} 与 CUDA 中间产物"
}

# ---------------------------------------------------------------- 入口
case "$MODE" in
	clean) clean; exit 0 ;;
	all | nogpu | gpu) ;;
	-h | --help | help) usage; exit 0 ;;
	*) err "未知模式: $MODE"; echo; usage; exit 2 ;;
esac

mkdir -p "$DIST"

command -v go >/dev/null 2>&1 || { err "未找到 go，请先安装 Go 1.27+"; exit 1; }

info "GYhost v${VERSION}  主机: ${HOST_OS}/${HOST_ARCH}  产物目录: ${DIST}"
[ -n "$FILTER" ] && info "架构过滤: ${FILTER}"

case "$MODE" in
	all) run_nogpu; echo; run_gpu ;;
	nogpu) run_nogpu ;;
	gpu) run_gpu ;;
esac

echo
if [ "$FAILED" -eq 0 ]; then
	ok "构建完成: 成功 ${BUILT} 个目标"
	exit 0
fi
warn "构建完成: 成功 ${BUILT} 个，失败 ${FAILED} 个"
exit 1
