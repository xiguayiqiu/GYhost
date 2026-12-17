# internal/cuda/Makefile — 编译 GYhost 公共 CUDA 静态库
#
# 用法:
#   make            生成 libgyhost_cuda.a
#   make ARCH=sm_86 指定目标架构（交叉编译时用）
#   make clean      清理中间产物
#
# 生成后即可: go build -tags cuda
#
# 架构默认值：先从 nvidia-smi 探测本机计算能力（8.6 → sm_86）生成匹配的 cubin。
# 探测不到 GPU 时（如无 /dev/nvidia 的沙箱、容器）会落到 native：
# nvcc 会静默退到工具链默认架构（本机 CUDA 13 是 sm_75），编出的 cubin 与
# 真实 GPU（如 RTX 3050 = sm_86）不匹配，驱动只能现场 JIT 嵌入的 PTX，
# 首次启动内核实测接近一分钟，表现为「--gpu 跑起来先卡住」。
# 交叉编译或探测失败时请显式指定，例如 make ARCH=sm_86。

NVCC      ?= nvcc
AR        ?= ar
TARGET    := libgyhost_cuda.a
NVCCFLAGS ?= -O2 -Xcompiler -fPIC -lineinfo

# 用户未显式指定 ARCH 时先探测本机架构；探测不到时回退 native（nvcc 默认，
# 即上述 sm_75 静默降级路径，此时请显式指定 ARCH=sm_XX）。
# 注意：nvidia-smi 输出为空行时不能直接 sed 加前缀（会得到 "sm_" 空架构），
# 因此只提取数字，探测失败为空 → native。
DETECTED ?= $(shell nvidia-smi --query-gpu=compute_cap --format=csv,noheader 2>/dev/null | head -1 | sed 's/[^0-9]//g')
ARCH ?= $(if $(DETECTED),sm_$(DETECTED),native)
NVCCFLAGS += -arch=$(ARCH)
NVCCFLAGS += $(EXTRA_NVCCFLAGS)

.PHONY: all clean

all: $(TARGET)

cuda.o: cuda.cu cuda.h
	@if [ "$(ARCH)" = "native" ]; then \
		echo "[warn] nvidia-smi 不可用或未探测到 GPU 计算能力，ARCH 回退为 native（nvcc 默认，本机 CUDA 是 sm_75）"; \
		echo "[warn] 若目标机有 GPU，请显式指定 ARCH=sm_XX（如 RTX 3050 为 sm_86），否则 cubin 架构不匹配，"; \
		echo "[warn] 驱动会现场 JIT PTX，首次启动内核实测接近一分钟（表现为「--gpu 先卡住」）"; \
	fi
	$(NVCC) $(NVCCFLAGS) -c cuda.cu -o $@

$(TARGET): cuda.o
	$(AR) rcs $@ $^

clean:
	rm -f cuda.o $(TARGET)
