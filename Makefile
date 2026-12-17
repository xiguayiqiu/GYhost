# GYhost 构建入口 —— Makefile 驱动（纯 Go 工程，make 只负责编排）
#
# 用法:
#   make               默认构建 —— 有 nvcc 就启用 GPU (CUDA)，否则回退纯 CPU
#   make gpu           build 的别名（兼容旧命令）
#   make cpu           强制纯 CPU，二进制不依赖 CUDA
#   make cuda-lib      只编译 internal/cuda 的静态库 libgyhost_cuda.a
#   make ARCH=sm_86    指定 CUDA 目标架构（交叉编译时用）
#   make all           构建全部平台（windows/linux/macos/android × amd64/arm64，
#                      纯 CPU）+ 本机平台的 GPU 版本（linux-amd64-gpu /
#                      linux-arm64-gpu，有 nvcc 才编，否则跳过）
#   make windows-amd64 构建 Windows amd64（纯 CPU，产物在 dist/）
#   make windows-arm64 构建 Windows arm64
#   make linux-amd64   构建 Linux amd64
#   make linux-arm64   构建 Linux arm64
#   make macos-amd64   构建 macOS Intel（纯 CPU，产物 dist/gyhost-macos-amd64）
#   make macos-arm64   构建 macOS Apple 芯片/M 系列（纯 CPU，产物 dist/gyhost-macos-arm64）
#   make linux-amd64-gpu   构建 Linux amd64 GPU 版（仅本机 linux/amd64 + nvcc）
#   make linux-arm64-gpu   构建 Linux arm64 GPU 版（仅本机 linux/arm64 + nvcc）
#   make android-arm64 构建 Android/Termux arm64
#   make android-amd64 构建 Android/Termux amd64（需设置 CC 指向 NDK clang，否则跳过）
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
DIST     := dist

# 本机平台（用于 GPU 目标判定：CUDA 库与工具链绑定平台，只能本机构建）。
HOST_OS   := $(shell go env GOOS)
HOST_ARCH := $(shell go env GOARCH)

.PHONY: all build gpu cpu cuda-lib test test-gpu vet fmt clean help \
	windows-amd64 windows-arm64 linux-amd64 linux-arm64 \
	macos-amd64 macos-arm64 \
	linux-amd64-gpu linux-arm64-gpu android-arm64 android-amd64

# 交叉平台目标: 标签:GOOS:GOARCH（全部纯 CPU 静态构建，可任意交叉编译）
PLATFORM_TARGETS = windows-amd64:windows:amd64 \
                   windows-arm64:windows:arm64 \
                   linux-amd64:linux:amd64 \
                   linux-arm64:linux:arm64 \
                   macos-amd64:darwin:amd64 \
                   macos-arm64:darwin:arm64 \
                   android-arm64:android:arm64 \
                   android-amd64:android:amd64

## all: 构建全部平台（windows/linux/macos/android × amd64/arm64，纯 CPU）
##      外加本机平台的 GPU 版本（linux-amd64-gpu / linux-arm64-gpu，
##      本机有 nvcc 才编，无 GPU 或平台不匹配时自动跳过）。
##
## CUDA 静态库与工具链绑定平台，无法交叉编译，故 GPU 目标仅在本机平台构建；
## 其余平台的 GPU 版本需在对应平台运行本 Makefile（见 make help）。
## 注意：macOS 没有 GPU（CUDA）版本——NVIDIA 已停止 macOS 的驱动与 CUDA 支持，
## Apple 芯片使用 Metal，故 macOS 只有 Intel/M 系列的纯 CPU 版本。
all: $(foreach t,$(PLATFORM_TARGETS),$(word 1,$(subst :, ,$(t)))) \
	linux-amd64-gpu linux-arm64-gpu
	@echo "[*] 全部平台构建完成，产物见 $(DIST)/"
	@cd $(DIST) && ls -lh

# 通用交叉构建: $(call gox,GOOS,GOARCH,标签)
define gox
	@echo "[*] 构建 $(3)（GOOS=$(1) GOARCH=$(2)，纯 CPU）"
	@mkdir -p $(DIST)
	@env GOOS=$(1) GOARCH=$(2) CGO_ENABLED=0 go build -trimpath \
		-o $(DIST)/gyhost-$(3)$(if $(filter windows,$(1)),.exe) .
endef

## windows-amd64: 构建 Windows amd64（纯 CPU，产物 dist/gyhost-windows-amd64.exe）
windows-amd64:
	$(call gox,windows,amd64,windows-amd64)

## windows-arm64: 构建 Windows arm64（纯 CPU，产物 dist/gyhost-windows-arm64.exe）
windows-arm64:
	$(call gox,windows,arm64,windows-arm64)

## linux-amd64: 构建 Linux amd64（纯 CPU，产物 dist/gyhost-linux-amd64）
linux-amd64:
	$(call gox,linux,amd64,linux-amd64)

## linux-arm64: 构建 Linux arm64（纯 CPU，产物 dist/gyhost-linux-arm64）
linux-arm64:
	$(call gox,linux,arm64,linux-arm64)

## macos-amd64: 构建 macOS Intel（纯 CPU，产物 dist/gyhost-macos-amd64）
macos-amd64:
	$(call gox,darwin,amd64,macos-amd64)

## macos-arm64: 构建 macOS Apple 芯片/M 系列（纯 CPU，产物 dist/gyhost-macos-arm64）
macos-arm64:
	$(call gox,darwin,arm64,macos-arm64)

# 通用 GPU 交叉构建: $(call goxgpu,GOOS,GOARCH,标签)
#
# CUDA 静态库与工具链绑定平台：仅当目标与本机一致且装有 nvcc 时才构建，
# 否则跳过（不中断 make all）。与 build 相同地处理 libgyhost_cuda.a 缓存
# 问题（库比产物新时用 go build -a 强制重建链接）。
define goxgpu
	@echo "[*] 构建 $(3)-gpu（GOOS=$(1) GOARCH=$(2)，CUDA）"
	@mkdir -p $(DIST)
	@if [ "$(HOST_OS)" = "$(1)" ] && [ "$(HOST_ARCH)" = "$(2)" ]; then \
		if command -v nvcc >/dev/null 2>&1; then \
			$(MAKE) -C $(CUDA_DIR) && { \
				if [ "$(CUDA_DIR)/libgyhost_cuda.a" -nt "$(DIST)/gyhost-$(3)-gpu" ]; then \
					echo "[*] CUDA 库已更新，强制重建链接（go build -a）"; \
					env GOOS=$(1) GOARCH=$(2) CGO_ENABLED=1 go build -a -tags cuda -trimpath -o $(DIST)/gyhost-$(3)-gpu . ; \
				else \
					env GOOS=$(1) GOARCH=$(2) CGO_ENABLED=1 go build -tags cuda -trimpath -o $(DIST)/gyhost-$(3)-gpu . ; \
				fi \
			}; \
		else \
			echo "[!] 跳过 $(3)-gpu：未找到 nvcc（安装 CUDA Toolkit 后 make all 即可启用）"; \
		fi \
	else \
		echo "[!] 跳过 $(3)-gpu：CUDA 库与工具链绑定平台，需在 $(1)/$(2) 上运行本 Makefile"; \
	fi
endef

## linux-amd64-gpu: 构建 Linux amd64 GPU 版（仅本机 linux/amd64 且装有 nvcc；
##                   产物 dist/gyhost-linux-amd64-gpu）
linux-amd64-gpu:
	$(call goxgpu,linux,amd64,linux-amd64)

## linux-arm64-gpu: 构建 Linux arm64 GPU 版（仅本机 linux/arm64 且装有 nvcc；
##                   产物 dist/gyhost-linux-arm64-gpu）
linux-arm64-gpu:
	$(call goxgpu,linux,arm64,linux-arm64)

## android-arm64: 构建 Android/Termux arm64（纯 CPU，产物 dist/gyhost-android-arm64）
android-arm64:
	$(call gox,android,arm64,android-arm64)

## android-amd64: 构建 Android/Termux amd64（需 Android NDK，产物 dist/gyhost-android-amd64）
##
## Go 工具链对 android/amd64 强制 cgo external 链接（CGO_ENABLED=0 无法交叉编译），
## 需设置 CC 指向 NDK clang，例如:
##   CC=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android21-clang \
##     make android-amd64
## 未设置 CC 时自动跳过，不影响 make all。
android-amd64:
	@echo "[*] 构建 android-amd64（GOOS=android GOARCH=amd64，需 cgo/NDK）"
	@mkdir -p $(DIST)
	@if [ -n "$$CC" ]; then \
		env GOOS=android GOARCH=amd64 CGO_ENABLED=1 CC="$$CC" go build -trimpath \
			-o $(DIST)/gyhost-android-amd64 . ; \
	else \
		echo "[!] 跳过 android-amd64：android/amd64 强制 cgo external 链接，请设置 CC 指向 NDK clang（参见 make help / Makefile 注释）"; \
	fi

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
	rm -rf $(DIST)
	$(MAKE) -C $(CUDA_DIR) clean

help:
	@grep -E '^## ' Makefile | sed 's/^## //'
