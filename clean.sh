#!/usr/bin/env bash
#
# GYhost 彻底清理 —— 删除全部 go build 与 CUDA 编译产物，只留源码和构建脚本
#
# 用法:
#   ./clean.sh            # 清构建产物（保留 dist/ 发布产物）
#   ./clean.sh --all      # 连 dist/ 发布产物一起清
#   ./clean.sh --dist     # 只清发布产物
#
# 清理范围:
#   * go build 产物     根目录 gyhost、gyhost-cpu、gyhost.exe、*.test
#   * CUDA 产物         internal/cuda/cuda.o、libgyhost_cuda.a（cgo -L 链接要求落在此处）
#   * 发布产物          dist/（--all 或 --dist 才清）
#   * 构建日志          *.log
#
# 保留: *.go、*.cu、*.h、go.mod/go.sum、Makefile、build.sh、clean.sh、
#       本文件、README.md、LOG.md、LICENSE、.gitignore
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

if [ -t 1 ]; then
	C_INFO=$'\033[34m'; C_OK=$'\033[32m'; C_WARN=$'\033[33m'; C_RST=$'\033[0m'
else
	C_INFO=; C_OK=; C_WARN=; C_RST=;
fi
info() { printf '%s[*]%s %s\n' "$C_INFO" "$C_RST" "$*"; }
ok()   { printf '%s[✓]%s %s\n' "$C_OK"   "$C_RST" "$*"; }
warn() { printf '%s[!]%s %s\n' "$C_WARN" "$C_RST" "$*" >&2; }

REMOVED=0

# remove_path 删除文件或目录，存在才删，删完计数
remove_path() {
	local p="$1"
	[ -e "$p" ] || return 0
	rm -rf "$p"
	printf '    删 %s\n' "$p"
	REMOVED=$((REMOVED + 1))
}

# ---------------------------------------------------------------- 发布产物
clean_dist() {
	info "== 发布产物 =="
	remove_path dist
}

# ---------------------------------------------------------------- go build 产物
clean_go_outputs() {
	info "== go build 产物 =="
	remove_path gyhost
	remove_path gyhost-cpu
	remove_path gyhost.exe
	remove_path gyhost-cpu.exe
	# 根目录可能散落其它 go build 输出
	local f
	for f in *.test; do remove_path "$f"; done
}

# ---------------------------------------------------------------- CUDA 产物
# 静态库必须落在 internal/cuda/（cgo 按源码目录做 -L 链接，不能放构建目录），
# 所以它不在别处，需单独清。
clean_cuda() {
	info "== CUDA 产物（internal/cuda/，cgo 链接要求落在此处）=="
	remove_path internal/cuda/libgyhost_cuda.a
	remove_path internal/cuda/cuda.o
}

# ---------------------------------------------------------------- 日志
clean_logs() {
	info "== 构建日志 =="
	local f
	for f in *.log; do remove_path "$f"; done
}

# ---------------------------------------------------------------- 入口
MODE="${1:-normal}"
case "$MODE" in
--dist)
	clean_dist
	ok "已清理发布产物"
	exit 0
	;;
--all | -a)
	clean_dist
	clean_go_outputs
	clean_cuda
	clean_logs
	ok "已彻底清理：只剩源码与构建脚本"
	exit 0
	;;
-h | --help | help)
	awk 'NR>2 && /^#/ { sub(/^ ?# ?/, ""); print; next } NR>2 { exit }' "$0"
	exit 0
	;;
normal | "")
	clean_go_outputs
	clean_cuda
	clean_logs
	ok "已清理构建产物（dist/ 保留，需要一并清请用 ./clean.sh --all）"
	;;
*)
	printf '未知参数: %s\n\n' "$MODE" >&2
	awk 'NR>2 && /^#/ { sub(/^ ?# ?/, ""); print; next } NR>2 { exit }' "$0" >&2
	exit 2
	;;
esac

printf '\n'
info "删除 ${REMOVED} 项"
exit 0
