# GYhost 构建入口 —— Makefile 驱动（纯 Go 工程，make 只负责编排）
#
# 用法:
#   make               默认构建 —— 有 nvcc 就启用 GPU (CUDA)，否则回退纯 CPU
#   make gpu           build 的别名（兼容旧命令）
#   make cpu           强制纯 CPU，二进制不依赖 CUDA
#   make cuda-lib      只编译 internal/cuda 的静态库 libgyhost_cuda.a
#   make ARCH=sm_86    指定 CUDA 目标架构（交叉编译时用）
#   make test          单元测试（默认构建）
#   make test-gpu      单元测试（-tags cuda，需要先有 libgyhost_cuda.a；无 GPU 时自动跳过用例）
#   make vet           go vet（两种构建形态都检查）
#   make fmt           列出未 gofmt 的文件（应为空）
#   make clean         清理产物
#   make help          显示本帮助
#
# 直接用 go 命令也可以:
#   go build -o gyhost .             # 纯 CPU
#   go build -tags cuda -o gyhost .  # 带 GPU（先 make -C internal/cuda）

BIN      := gyhost
CUDA_DIR := internal/cuda

.PHONY: all build gpu cpu cuda-lib test test-gpu vet fmt clean help

all: build

## build: 默认构建 —— 有 nvcc 就启用 GPU (CUDA)，否则回退纯 CPU
##
## 注意：go 的构建缓存不跟踪 libgyhost_cuda.a 的内容（cgo 链接结果被缓存），
## 只改 CUDA 库不改 .go 时普通 `go build` 会链接到旧的静态库（实测 cubin 架构
## 与新库不一致，表现为「--gpu 内核超时回退 CPU」）。因此 CUDA 库比二进制新时
## 用 `go build -a` 强制重建；没变化时走普通构建（快）。
build:
	@if command -v nvcc >/dev/null 2>&1; then \
		echo "[*] 检测到 nvcc，启用 GPU (CUDA) 加速构建"; \
		$(MAKE) -C $(CUDA_DIR) && { \
			if [ "$(CUDA_DIR)/libgyhost_cuda.a" -nt "$(BIN)" ]; then \
				echo "[*] CUDA 库已更新，强制重建链接（go build -a）"; \
				go build -a -tags cuda -o $(BIN) . ; \
			else \
				go build -tags cuda -o $(BIN) . ; \
			fi \
		}; \
	else \
		echo "[!] 未找到 nvcc，回退为纯 CPU 构建（安装 CUDA Toolkit 后再 make 即可启用 GPU）"; \
		go build -o $(BIN) . ; \
	fi

## gpu: build 的别名（兼容旧命令）
gpu: build

## cpu: 纯 CPU 构建，二进制不依赖 CUDA，可在任意机器上运行
cpu:
	go build -o $(BIN) .

## cuda-lib: 编译 internal/cuda 的 CUDA 静态库 libgyhost_cuda.a
cuda-lib:
	$(MAKE) -C $(CUDA_DIR)

## test: 单元测试（默认构建）
test:
	go test ./...

## test-gpu: 单元测试（CUDA 构建，验证 GPU 路径）
test-gpu:
	go test -tags cuda ./...

## vet: 静态检查（两种构建形态）
vet:
	go vet ./...
	go vet -tags cuda ./...

## fmt: 列出未 gofmt 的文件（应为空）
fmt:
	gofmt -l .

clean:
	rm -f $(BIN)
	$(MAKE) -C $(CUDA_DIR) clean

help:
	@grep -E '^## ' Makefile | sed 's/^## //'
