/*
 * cuda.h — GYhost 公共 NVIDIA CUDA 加速接口。
 *
 * 本文件与同目录下的 cuda.cu 构成 GYhost 的公共 CUDA 库：
 * shadow 模块以及后续任何需要 GPU 加速的模块，统一通过
 * internal/cuda/cuda.go（cgo）调用这里声明的 extern "C" 函数，
 * 业务代码不直接触碰 CUDA 运行时。
 *
 * 接口风格参考项目内 cuda_kernel/cuda_kernel.h：
 *   - 设备查询（数量/名称/显存/选卡）
 *   - 批量校验（一个目标哈希 × 一批候选密码）
 *
 * 编译: nvcc -O2 -Xcompiler -fPIC -c cuda.cu && ar rcs libgyhost_cuda.a cuda.o
 * 链接: go build -tags cuda
 */
#ifndef GYHOST_CUDA_H
#define GYHOST_CUDA_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- 返回码（负数为错误） ---- */
#define GYHOST_CUDA_OK 0
#define GYHOST_CUDA_ERR_PARAM (-1)  /* 参数非法（长度/空指针/设备号） */
#define GYHOST_CUDA_ERR_NO_DEV (-2) /* 没有可用的 CUDA 设备 */
#define GYHOST_CUDA_ERR_ALLOC (-3)  /* 显存分配失败 */
#define GYHOST_CUDA_ERR_KERNEL (-4) /* 内核启动或同步失败 */
#define GYHOST_CUDA_ERR_ALGO (-5)   /* 不支持的哈希算法 */

/* ---- 算法编号：与 internal/pwdhash 的 AlgoOf 保持一致 ----
 *
 * 注意：$y$ yescrypt 没有编号，它的参数是 N/r 而不是 salt/rounds，
 * 走独立入口 gyhost_cuda_check_yescrypt / gyhost_cuda_verify_yescrypt。
 */
#define GYHOST_ALGO_MD5CRYPT 1    /* $1$   */
#define GYHOST_ALGO_SHA256CRYPT 5  /* $5$   */
#define GYHOST_ALGO_SHA512CRYPT 6  /* $6$   */

/* ---- 通用哈希算法编号：与 internal/cuda 的 HashXxx 常量保持一致 ---- */
#define GYHOST_HASH_RAW_MD5 100
#define GYHOST_HASH_RAW_SHA1 101
#define GYHOST_HASH_RAW_SHA256 102
#define GYHOST_HASH_RAW_SHA512 103
#define GYHOST_HASH_RAW_MD4 104 /* 裸 MD4（密码按 UTF-16LE 编码后由 Go 侧下发） */
#define GYHOST_HASH_NT_MD4 105  /* NT 哈希（-m 1000）：密码以原始 UTF-8 下发，GPU 内核内转 UTF-16LE 再算 MD4 */
#define GYHOST_HASH_ZIP_AES 110
#define GYHOST_HASH_ZIPCRYPTO 111 /* ZipCrypto 传统加密（-m 17200/17210），弱校验 */
#define GYHOST_HASH_WPA2_PMKID 120
#define GYHOST_HASH_WPA2_EAPOL 121 /* WPA/WPA2 四次握手（-m 22000 的 WPA*02*） */
#define GYHOST_HASH_RAR5 130
#define GYHOST_HASH_RAR3HP 131 /* RAR3 -hp 头加密（-m 12500） */
#define GYHOST_HASH_7Z 140     /* 7z AES-256，仅 Copy 编码器（-m 11600 的子集） */
#define GYHOST_HASH_PDF 150    /* 加密 PDF 口令校验（-m 10400/10500/10600/10700） */
#define GYHOST_HASH_OFFICE 160 /* 加密 Office 文档口令校验（-m 9400/9500/9600） */

/*
 * 通用哈希各字段的长度上限（与 internal/cuda 的 MaxHash* 一致）。
 *
 * MAX_DATA 取 384：WPA2-EAPOL 的 extra 为「MAC块(12) + ANonce(32) + EAPOL 帧」，
 * 需要容纳接近 255 字节的 802.1X 帧。
 */
#define GYHOST_HASH_MAX_SALT 64
#define GYHOST_HASH_MAX_DATA 384
#define GYHOST_HASH_MAX_CHECK 64

/*
 * 需要整段下发的密文上限：WinZip AES（-m 13600）的 10 字节认证码覆盖整段密文，
 * 7z AES-256（Copy 编码器）也要整段解密，两者都必须拿到全部密文才能校验，
 * 所以不受 GYHOST_HASH_MAX_DATA 限制。Go 侧 MaxCipherDataLen 必须与此一致。
 * （ZipCrypto 只需 12 字节头部，RAR3-hp 只要 16 字节，都远在通用上限之内。）
 */
#define GYHOST_HASH_MAX_CIPHER_DATA 1048576

/*
 * WPA2 四次握手（-m 22000 的 WPA*02*）的 EAPOL 帧上限：内核要对整帧算 MIC，
 * 帧必须完整下发，而真实抓包里 M2/M4 常见 100~1500 字节。
 * Go 侧 MaxEAPOLDataLen 必须与此一致。
 */
#define GYHOST_HASH_MAX_EAPOL_DATA 65536


/* ============================ 设备查询 ============================ */

/* 是否存在可用设备：1 可用 / 0 不可用（含驱动缺失、初始化失败）。 */
int gyhost_cuda_available(void);

/* 设备数量；CUDA 不可用时返回 0。 */
int gyhost_cuda_device_count(void);

/* 读取设备名称，成功返回 GYHOST_CUDA_OK，失败返回负数错误码。 */
int gyhost_cuda_device_name(int device, char *buf, int buf_len);

/* 设备显存总量（MB）；失败返回 0。 */
long long gyhost_cuda_device_memory(int device);

/* 选中设备，供后续校验调用使用。 */
int gyhost_cuda_set_device(int device);

/* 该算法编号是否支持 GPU 校验（1/5/6）。 */
int gyhost_cuda_supported(int algo);

/* 错误码转可读描述（英文，供日志/调试使用）。 */
const char *gyhost_cuda_strerror(int code);

/* ============================ 校验接口 ============================ */

/*
 * gyhost_cuda_check_host — 主机端（CPU）参考实现。
 *
 * 与 GPU 内核共用同一套 __host__ __device__ 算法代码，用于一致性自检与调试。
 * 返回 1 命中 / 0 未命中 / 负数错误码。
 *
 * pw      候选密码（按 pw_len 截取，可含 NUL）
 * salt    盐（按 salt_len 截取）
 * rounds  仅 sha-crypt 有意义；md5crypt 固定 1000 轮，此参数被忽略
 * key     目标密文（crypt base64，NUL 结尾）
 */
int gyhost_cuda_check_host(int algo, const char *pw, int pw_len,
                           const char *salt, int salt_len, int rounds,
                           const char *key);

/*
 * gyhost_cuda_verify — 批量校验候选密码（GPU）。
 *
 * 一批候选密码共享同一个目标哈希（salt/rounds/key 固定），
 * 内部按块分批发射内核，首个命中的候选下标写入 *match（无命中为 -1）。
 * 成功返回 GYHOST_CUDA_OK，失败返回负数错误码。
 *
 * pw_data  所有候选密码拼接后的连续缓冲
 * pw_total pw_data 的字节数（用于越界校验）
 * pw_off   第 i 个候选在 pw_data 中的偏移
 * pw_len   第 i 个候选的长度（<= 255）
 * count    候选数量（> 0）
 * device   设备编号
 */
int gyhost_cuda_verify(int algo,
                       const char *pw_data, int pw_total,
                       const int *pw_off, const int *pw_len, int count,
                       const char *salt, int salt_len, int rounds,
                       const char *key, int device, int *match);

/*
 * gyhost_cuda_check_hash — 通用哈希的主机端（CPU）参考实现。
 *
 * 与 GPU 内核共用同一套算法代码，返回 1 命中 / 0 未命中 / 负数错误码。
 * 各算法字段含义见 GYHOST_HASH_* 与 internal/cuda 的 HashXxx 注释。
 */
int gyhost_cuda_check_hash(int algo, const char *pw, int pw_len,
                           const char *salt, int salt_len,
                           const char *extra, int extra_len,
                           const char *check, int check_len,
                           const char *iv, int iv_len,
                           int iter, int key_len);

/*
 * gyhost_cuda_verify_hash — 通用哈希的批量校验（GPU）。
 *
 * 参数含义与 gyhost_cuda_verify 相同，另加：
 *   extra/extra_len  额外数据（ZIP AES 的密文、RAR3 的 16 字节密文头）
 *   check/check_len  目标校验值
 *   iv/iv_len        初始向量（仅 7z 使用，16 字节；其余算法传 NULL/0）
 *   iter             RAR5/7z 的 KDF power（RAR3 固定 2^18 轮，忽略）
 *   key_len          ZIP AES 的密钥长度 / 7z 的解压后字节数
 *
 * 注意：RAR3、7z 与 Office 的候选密码按 UTF-16LE 编码传入（pw_len 为编码后的
 * 字节数），由 internal/cuda 在 Go 侧完成转换。
 */
int gyhost_cuda_verify_hash(int algo,
                            const char *pw_data, int pw_total,
                            const int *pw_off, const int *pw_len, int count,
                            const char *salt, int salt_len,
                            const char *extra, int extra_len,
                            const char *check, int check_len,
                            const char *iv, int iv_len,
                            int iter, int key_len,
                            int device, int *match);

/*
 * gyhost_cuda_verify_hash_begin — 异步版批量校验：上传候选并发射内核后立即返回。
 *
 * 参数与 gyhost_cuda_verify_hash 相同，但用 handle（出参，槽位下标 0/1）代替 match。
 * 返回 GYHOST_CUDA_OK 表示已提交；之后用 gyhost_cuda_verify_hash_end 取结果。
 * 与同步版的区别：不做分块提前结束，整批候选都会算完（命中最小子标由设备端
 * atomicMin 保证）。
 */
int gyhost_cuda_verify_hash_begin(int algo,
                                  const char *pw_data, int pw_total,
                                  const int *pw_off, const int *pw_len, int count,
                                  const char *salt, int salt_len,
                                  const char *extra, int extra_len,
                                  const char *check, int check_len,
                                  const char *iv, int iv_len,
                                  int iter, int key_len,
                                  int device, int *handle);

/*
 * gyhost_cuda_verify_hash_end — 等 gyhost_cuda_verify_hash_begin 提交的那批完成，
 * 读回首个命中的候选下标（无命中为 -1）。handle/device 必须与 begin 一致。
 */
int gyhost_cuda_verify_hash_end(int handle, int device, int *match);

/*
 * gyhost_cuda_verify_begin — crypt 目标（$1$/$5$/$6$）的异步批量校验：上传候选并
 * 发射内核后立即返回，参数与 gyhost_cuda_verify 相同，用 handle（出参）代替 match。
 * 提交后必须配对 gyhost_cuda_verify_end 取结果（handle/device 要一致）。
 *
 * 与同步版的区别：不做分块提前结束，整批候选都会算完（命中最小下标由设备端
 * atomicMin 保证），换来主机与设备并行。
 */
int gyhost_cuda_verify_begin(int algo,
                             const char *pw_data, int pw_total,
                             const int *pw_off, const int *pw_len, int count,
                             const char *salt, int salt_len, int rounds,
                             const char *key, int device, int *handle);

/* 等 gyhost_cuda_verify_begin 提交的那批完成，读回首个命中下标（无命中为 -1）。 */
int gyhost_cuda_verify_end(int handle, int device, int *match);

/*
 * gyhost_cuda_check_yescrypt — yescrypt($y$) 的主机端（CPU）参考实现。
 *
 * 与 GPU 内核共用同一套算法代码，返回 1 命中 / 0 未命中 / 负数错误码。
 *
 * nlog2   N = 1<<nlog2（10..18）
 * r       块大小因子（1..32）
 * salt    解码后的盐字节（<= 64 字节）
 * key32   目标派生密钥（32 字节）
 */
int gyhost_cuda_check_yescrypt(int nlog2, int r, const char *pw, int pw_len,
                               const uint8_t *salt, int salt_len,
                               const uint8_t *key32);

/*
 * gyhost_cuda_verify_yescrypt — yescrypt($y$) 的批量校验（GPU）。
 *
 * 参数含义与 gyhost_cuda_verify 相同，另加 yescrypt 专有的 nlog2/r，
 * 且盐与目标密钥都是**解码后的原始字节**（盐 <= 64 字节，密钥固定 32 字节）。
 *
 * 注意：每个候选要独占一块 16*N*r 个 uint64 的 v 数组（N=4096、r=32 时约
 * 16 MiB），因此并发候选数由显存决定。显存不足时返回 GYHOST_CUDA_ERR_ALLOC，
 * 调用方应回退 CPU 校验。
 */
int gyhost_cuda_verify_yescrypt(int nlog2, int r,
                                const char *pw_data, int pw_total,
                                const int *pw_off, const int *pw_len, int count,
                                const uint8_t *salt, int salt_len,
                                const uint8_t *key32, int device, int *match);

/*
 * gyhost_cuda_yescrypt_wave — 一次能并发校验多少个 yescrypt 候选。
 *
 * 每个候选要独占一块 16·N·r 字节的工作区，所以并发数由空闲显存决定。
 * 调用方分块下发时，块大小不应小于这个值：yescrypt 内核是「一线程一候选」，
 * 耗时由最慢的一个 warp 决定，块变小并不会更快，只会把并发度白白扔掉。
 *
 * 返回负数表示出错（没有设备 / 连一个候选都放不下）。
 */
int gyhost_cuda_yescrypt_wave(int nlog2, int r, int device);

/*
 * gyhost_cuda_chunk — 一次内核发射处理的候选数（crypt 路径的内部粒度）。
 *
 * 与 GY_CHUNK 保持一致：分块下发时块不应小于它，否则同样会丢掉并发度。
 */
int gyhost_cuda_chunk(void);

/*
 * gyhost_cuda_pipeline_slots — 异步流水线可同时在飞的批次数上限。
 *
 * 调用方（Go 侧）应据此确定同时在飞批次的环大小，超过这个数再提交就会在
 * begin 里阻塞等最老的槽位，GPU 在主机准备下一批时空转。
 */
int gyhost_cuda_pipeline_slots(void);

/* 通用哈希算法编号是否受支持。 */
int gyhost_hash_supported(int algo);

#ifdef __cplusplus
}
#endif
#endif /* GYHOST_CUDA_H */
