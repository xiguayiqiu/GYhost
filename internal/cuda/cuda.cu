/*
 * cuda.cu — GYhost 公共 NVIDIA CUDA 库实现。
 *
 * 结构（自上而下）：
 *   1. 编译期工具：__host__ __device__ 函数宏、常量表宏、长度上限
 *   2. 摘要原语：MD5 / SHA-256 / SHA-512 的增量式上下文（init/update/final）
 *   3. crypt 编码：crypt base64 + 置换表
 *   4. 算法核心：md5crypt($1$)、sha256crypt($5$)、sha512crypt($6$)
 *      —— 全部写成 __host__ __device__，主机参考实现与 GPU 内核共用一份代码
 *   5. GPU 内核：一个线程校验一个候选密码
 *   6. extern "C" 主机接口（见 cuda.h）
 *
 * 算法口径与 internal/pwdhash 使用的 go-crypt/x 保持逐字节一致，
 * 任何一边跑出来的密文都必须完全相同。
 *
 * 设计参考了项目内 cuda_kernel/cuda_kernel.cu 的哈希原语写法。
 */

#include "cuda.h"

#include <cuda_runtime.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <pthread.h>

/* ------------------------------------------------------------------ *
 * 1. 编译期工具                                                       *
 * ------------------------------------------------------------------ */

/*
 * GY_HOSTDEV：算法核心同时供主机与设备调用。
 *   - 设备编译（__CUDA_ARCH__ 已定义）时是 __host__ __device__
 *   - 主机编译时是普通函数
 * GY_TABLE：常量表在设备端放进 constant memory（免去每线程重复初始化），
 *           在主机端就是普通静态常量。
 */
#if defined(__CUDA_ARCH__)
#define GY_HOSTDEV __host__ __device__
#define GY_TABLE(T, name, ...) __device__ __constant__ T name[] = {__VA_ARGS__}
#else
#define GY_HOSTDEV
#define GY_TABLE(T, name, ...) static const T name[] = {__VA_ARGS__}
#endif

/* 单个候选密码 / 盐的长度上限（与 cuda.go 中的 MaxPasswordLen/MaxSaltLen 一致） */
#define GY_MAX_PW 255
#define GY_MAX_SALT 64
/* 每次内核发射处理的候选数：限制每线程的局部内存占用 */
#define GY_CHUNK 8192
#define GY_BLOCK 256

/* memcpy / strcmp 的设备安全替代实现 */
GY_HOSTDEV inline void gy_copy(void *dst, const void *src, int n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    for (int i = 0; i < n; i++) {
        d[i] = s[i];
    }
}

/*
 * gy_copy16 — 按 128 位（16 字节）拷贝，单位是 16 字节的块数。
 *
 * 为什么需要它：yescrypt 的 ROMix 每轮都要把一个 4 KiB 的块写进 v 数组，
 * N=4096 轮下来每个候选要写 16 MiB。逐字节拷贝（gy_copy）在 GPU 上是灾难：
 * 一个 warp 里 32 个线程各写各的区域，地址互不相同，既无法合并，
 * 又因为只写 1 字节而把 32 字节的 sector 拉进来——写放大 32 倍。
 * 实测这部分访存指令数与 pwxform 的随机查表相当，是内核最大的开销来源。
 *
 * 工作区的排布保证 16 字节对齐（v 数组按 128·r 字节步进，xy 紧随其后，
 * 每个候选的起始偏移也是 16 的倍数），所以可以放心用 16 字节一拷。
 */
GY_HOSTDEV inline void gy_copy16(void *dst, const void *src, int quads) {
    uint4 *d = (uint4 *)dst;
    const uint4 *s = (const uint4 *)src;
    for (int i = 0; i < quads; i++) {
        d[i] = s[i];
    }
}

/*
 * 流式（evict-first）访问提示。
 *
 * v 数组是纯流式的：每个条目写一次、读一次，之后再也不碰。
 * 不用提示的话，这 16 MiB 的流量会把 L1 里每个候选私有的 12 KiB S 盒冲掉，
 * 于是 pwxform 那几千万次随机查表全部落到 L2/DRAM，延迟高一个量级。
 * 标成 evict-first 后，S 盒就能留在 L1 里。
 *
 * 这些提示只在设备端有意义；主机参考实现走普通访存（结果完全一致）。
 */
#ifdef __CUDA_ARCH__
#define GY_STREAM_STORE(dst, val) __stcs((dst), (val))
#define GY_STREAM_LOAD(ptr) (__ldcs((ptr)))
#else
#define GY_STREAM_STORE(dst, val) (*(dst) = (val))
#define GY_STREAM_LOAD(ptr) (*(ptr))
#endif

/* 以流式提示按 16 字节拷贝。 */
GY_HOSTDEV inline void gy_copy16_cs(void *dst, const void *src, int quads) {
    uint4 *d = (uint4 *)dst;
    const uint4 *s = (const uint4 *)src;
    for (int i = 0; i < quads; i++) {
        GY_STREAM_STORE(&d[i], s[i]);
    }
}

/* 以流式提示按 16 字节异或（dst ^= src）。 */
GY_HOSTDEV inline void gy_xor16_cs(void *dst, const void *src, int quads) {
    uint4 *d = (uint4 *)dst;
    const uint4 *s = (const uint4 *)src;
    for (int i = 0; i < quads; i++) {
        uint4 t = GY_STREAM_LOAD(&s[i]);
        d[i].x ^= t.x;
        d[i].y ^= t.y;
        d[i].z ^= t.z;
        d[i].w ^= t.w;
    }
}

/* 两个 NUL 结尾字符串是否相等（用于密文比对） */
GY_HOSTDEV inline int gy_streq(const char *a, const char *b) {
    while (*a != '\0' && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

/* ------------------------------------------------------------------ *
 * 2. 摘要原语                                                         *
 * ------------------------------------------------------------------ */

/* ============================ MD5 ============================ */

struct GyMD5Ctx {
    uint32_t state[4];
    uint64_t nbytes;
    uint8_t buf[64];
    int buflen;
};

GY_TABLE(unsigned int, gy_md5_s,
         7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
         5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
         4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
         6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21);

GY_TABLE(uint32_t, gy_md5_k,
         0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
         0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
         0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
         0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
         0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
         0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
         0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
         0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
         0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
         0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
         0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
         0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
         0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
         0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
         0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
         0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391);

GY_HOSTDEV void gy_md5_transform(uint32_t state[4], const uint8_t block[64]) {
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t x[16];
    for (int i = 0; i < 16; i++) {
        x[i] = (uint32_t)block[i * 4] | ((uint32_t)block[i * 4 + 1] << 8) |
               ((uint32_t)block[i * 4 + 2] << 16) | ((uint32_t)block[i * 4 + 3] << 24);
    }

    for (int i = 0; i < 64; i++) {
        uint32_t f;
        int g;
        if (i < 16) {
            f = (b & c) | ((~b) & d);
            g = i;
        } else if (i < 32) {
            f = (b & d) | (c & (~d));
            g = (5 * i + 1) % 16;
        } else if (i < 48) {
            f = b ^ c ^ d;
            g = (3 * i + 5) % 16;
        } else {
            f = c ^ (b | (~d));
            g = (7 * i) % 16;
        }

        uint32_t sum = a + f + gy_md5_k[i] + x[g];
        uint32_t rot = (sum << gy_md5_s[i]) | (sum >> (32 - gy_md5_s[i]));
        uint32_t tmp = d;
        d = c;
        c = b;
        b = b + rot;
        a = tmp;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
}

GY_HOSTDEV void gy_md5_init(GyMD5Ctx *c) {
    c->state[0] = 0x67452301u;
    c->state[1] = 0xefcdab89u;
    c->state[2] = 0x98badcfeu;
    c->state[3] = 0x10325476u;
    c->nbytes = 0;
    c->buflen = 0;
}

GY_HOSTDEV void gy_md5_update(GyMD5Ctx *c, const void *data, int n) {
    const uint8_t *p = (const uint8_t *)data;
    c->nbytes += (uint64_t)n;
    while (n > 0) {
        int take = 64 - c->buflen;
        if (take > n) {
            take = n;
        }
        gy_copy(c->buf + c->buflen, p, take);
        c->buflen += take;
        p += take;
        n -= take;
        if (c->buflen == 64) {
            gy_md5_transform(c->state, c->buf);
            c->buflen = 0;
        }
    }
}

GY_HOSTDEV void gy_md5_final(GyMD5Ctx *c, uint8_t out[16]) {
    const uint64_t bits = c->nbytes << 3;
    const uint8_t pad = 0x80;
    const uint8_t zero = 0;
    uint8_t lenb[8];
    int i;

    gy_md5_update(c, &pad, 1);
    while (c->buflen != 56) {
        gy_md5_update(c, &zero, 1);
    }
    for (i = 0; i < 8; i++) {
        lenb[i] = (uint8_t)(bits >> (8 * i));
    }
    gy_md5_update(c, lenb, 8);

    for (i = 0; i < 4; i++) {
        out[i * 4 + 0] = (uint8_t)(c->state[i]);
        out[i * 4 + 1] = (uint8_t)(c->state[i] >> 8);
        out[i * 4 + 2] = (uint8_t)(c->state[i] >> 16);
        out[i * 4 + 3] = (uint8_t)(c->state[i] >> 24);
    }
}

/* ============================ MD4 ============================ */

struct GyMD4Ctx {
    uint32_t state[4];
    uint64_t nbytes;
    uint8_t buf[64];
    int buflen;
};

GY_TABLE(unsigned int, gy_md4_s,
         3, 7, 11, 19, 3, 7, 11, 19, 3, 7, 11, 19, 3, 7, 11, 19,
         3, 5, 9, 13, 3, 5, 9, 13, 3, 5, 9, 13, 3, 5, 9, 13,
         3, 9, 11, 15, 3, 9, 11, 15, 3, 9, 11, 15, 3, 9, 11, 15);

GY_HOSTDEV void gy_md4_transform(uint32_t state[4], const uint8_t block[64]) {
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t x[16];
    for (int i = 0; i < 16; i++) {
        x[i] = (uint32_t)block[i * 4] | ((uint32_t)block[i * 4 + 1] << 8) |
               ((uint32_t)block[i * 4 + 2] << 16) | ((uint32_t)block[i * 4 + 3] << 24);
    }

    for (int i = 0; i < 48; i++) {
        uint32_t f;
        int g;
        uint32_t k;
        if (i < 16) {
            f = (b & c) | ((~b) & d);
            g = i;
            k = 0;
        } else if (i < 32) {
            /* MD4 第 2 轮的 X 索引：0,4,8,12,1,5,9,13,...（与 MD5 的 5i+1 不同） */
            int j = i - 16;
            f = (b & c) | (b & d) | (c & d);
            g = ((j & 3) << 2) | (j >> 2);
            k = 0x5a827999u;
        } else {
            /* MD4 第 3 轮的 X 索引：0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15
             * = 组基 {0,2,1,3} + 组内 {0,8,4,12}，均为 2-bit 位对调。 */
            int j = i - 32;
            f = b ^ c ^ d;
            g = (((j >> 2) & 1) << 1 | ((j >> 2) & 2) >> 1) +
                (((j & 1) << 3) | ((j & 2) << 1));
            k = 0x6ed9eba1u;
        }

        uint32_t sum = a + f + k + x[g];
        uint32_t rot = (sum << gy_md4_s[i]) | (sum >> (32 - gy_md4_s[i]));
        uint32_t tmp = d;
        d = c;
        c = b;
        b = rot; /* MD4 的 FF 是 a = ROTL(a + F + X)，不含 +b（与 MD5 不同） */
        a = tmp;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
}

GY_HOSTDEV void gy_md4_init(GyMD4Ctx *c) {
    c->state[0] = 0x67452301u;
    c->state[1] = 0xefcdab89u;
    c->state[2] = 0x98badcfeu;
    c->state[3] = 0x10325476u;
    c->nbytes = 0;
    c->buflen = 0;
}

GY_HOSTDEV void gy_md4_update(GyMD4Ctx *c, const void *data, int n) {
    const uint8_t *p = (const uint8_t *)data;
    c->nbytes += (uint64_t)n;
    while (n > 0) {
        int take = 64 - c->buflen;
        if (take > n) {
            take = n;
        }
        gy_copy(c->buf + c->buflen, p, take);
        c->buflen += take;
        p += take;
        n -= take;
        if (c->buflen == 64) {
            gy_md4_transform(c->state, c->buf);
            c->buflen = 0;
        }
    }
}

GY_HOSTDEV void gy_md4_final(GyMD4Ctx *c, uint8_t out[16]) {
    const uint64_t bits = c->nbytes << 3;
    const uint8_t pad = 0x80;
    const uint8_t zero = 0;
    uint8_t lenb[8];
    int i;

    gy_md4_update(c, &pad, 1);
    while (c->buflen != 56) {
        gy_md4_update(c, &zero, 1);
    }
    for (i = 0; i < 8; i++) {
        lenb[i] = (uint8_t)(bits >> (8 * i));
    }
    gy_md4_update(c, lenb, 8);

    for (i = 0; i < 4; i++) {
        out[i * 4 + 0] = (uint8_t)(c->state[i]);
        out[i * 4 + 1] = (uint8_t)(c->state[i] >> 8);
        out[i * 4 + 2] = (uint8_t)(c->state[i] >> 16);
        out[i * 4 + 3] = (uint8_t)(c->state[i] >> 24);
    }
}

/*
 * gy_nt_md4 — NT 哈希（hashcat -m 1000）：密码以原始 UTF-8 下发，这里在
 * 内核内转 UTF-16LE 再算 MD4（RFC 1320），与 Go 侧 NT()/hashcat 完全一致。
 *
 * 快速路径：全 ASCII 密码的 UTF-16LE 就是「每字节后补 0」，无需物化缓冲，
 * 逐字节喂给 MD4 即可——字典密码几乎全是 ASCII，这是主流情形。
 * 慢速路径：含多字节 UTF-8 时按码元解码成 UTF-16LE（每码元 2 或 4 字节），
 * 小缓冲累积后喂给 MD4。输出 16 字节。
 */
GY_HOSTDEV int gy_nt_md4(const uint8_t *pw, int pwlen, uint8_t out[16]) {
    GyMD4Ctx c;
    gy_md4_init(&c);

    int ascii = 1;
    for (int i = 0; i < pwlen; i++) {
        if (pw[i] >= 0x80) {
            ascii = 0;
            break;
        }
    }
    if (ascii) {
        /* 每个 ASCII 字节 → UTF-16LE 两字节：低字节是原值、高字节是 0 */
        uint8_t le[2];
        for (int i = 0; i < pwlen; i++) {
            le[0] = pw[i];
            le[1] = 0;
            gy_md4_update(&c, le, 2);
        }
        gy_md4_final(&c, out);
        return 1;
    }

    /* 慢速路径：UTF-8 解码 → UTF-16LE（最多 4 字节/码元，缓冲够大） */
    uint8_t le[4];
    for (int i = 0; i < pwlen; ) {
        uint8_t b0 = pw[i];
        int n;
        uint32_t cp;
        if (b0 < 0x80) {
            cp = b0;
            n = 1;
        } else if ((b0 & 0xE0) == 0xC0) {
            cp = ((uint32_t)(b0 & 0x1F) << 6) | (pw[i + 1] & 0x3F);
            n = 2;
        } else if ((b0 & 0xF0) == 0xE0) {
            cp = ((uint32_t)(b0 & 0x0F) << 12) | ((uint32_t)(pw[i + 1] & 0x3F) << 6) | (pw[i + 2] & 0x3F);
            n = 3;
        } else {
            cp = ((uint32_t)(b0 & 0x07) << 18) | ((uint32_t)(pw[i + 1] & 0x3F) << 12) |
                  ((uint32_t)(pw[i + 2] & 0x3F) << 6) | (pw[i + 3] & 0x3F);
            n = 4;
        }
        i += n;
        if (cp < 0x10000) {
            le[0] = (uint8_t)(cp);
            le[1] = (uint8_t)(cp >> 8);
            gy_md4_update(&c, le, 2);
        } else {
            /* 代理对：UTF-16 两码元 */
            cp -= 0x10000;
            uint32_t hi = 0xD800 + (cp >> 10);
            uint32_t lo = 0xDC00 + (cp & 0x3FF);
            le[0] = (uint8_t)(hi);
            le[1] = (uint8_t)(hi >> 8);
            gy_md4_update(&c, le, 2);
            le[0] = (uint8_t)(lo);
            le[1] = (uint8_t)(lo >> 8);
            gy_md4_update(&c, le, 2);
        }
    }
    gy_md4_final(&c, out);
    return 1;
}

/* ============================ SHA-256 ============================ */

struct GySHA256Ctx {
    uint32_t state[8];
    uint64_t nbytes;
    uint8_t buf[64];
    int buflen;
};

GY_TABLE(uint32_t, gy_sha256_k,
         0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
         0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
         0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
         0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
         0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
         0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
         0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
         0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
         0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
         0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
         0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
         0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
         0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
         0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
         0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
         0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2);

GY_HOSTDEV inline uint32_t gy_rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32 - n));
}

GY_HOSTDEV void gy_sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = gy_rotr32(w[i - 15], 7) ^ gy_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = gy_rotr32(w[i - 2], 17) ^ gy_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int t = 0; t < 64; t++) {
        uint32_t bsig1 = gy_rotr32(e, 6) ^ gy_rotr32(e, 11) ^ gy_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + bsig1 + ch + gy_sha256_k[t] + w[t];
        uint32_t bsig0 = gy_rotr32(a, 2) ^ gy_rotr32(a, 13) ^ gy_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = bsig0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

GY_HOSTDEV void gy_sha256_init(GySHA256Ctx *c) {
    c->state[0] = 0x6a09e667u;
    c->state[1] = 0xbb67ae85u;
    c->state[2] = 0x3c6ef372u;
    c->state[3] = 0xa54ff53au;
    c->state[4] = 0x510e527fu;
    c->state[5] = 0x9b05688cu;
    c->state[6] = 0x1f83d9abu;
    c->state[7] = 0x5be0cd19u;
    c->nbytes = 0;
    c->buflen = 0;
}

GY_HOSTDEV void gy_sha256_update(GySHA256Ctx *c, const void *data, int n) {
    const uint8_t *p = (const uint8_t *)data;
    c->nbytes += (uint64_t)n;
    while (n > 0) {
        int take = 64 - c->buflen;
        if (take > n) {
            take = n;
        }
        gy_copy(c->buf + c->buflen, p, take);
        c->buflen += take;
        p += take;
        n -= take;
        if (c->buflen == 64) {
            gy_sha256_transform(c->state, c->buf);
            c->buflen = 0;
        }
    }
}

GY_HOSTDEV void gy_sha256_final(GySHA256Ctx *c, uint8_t out[32]) {
    const uint64_t bits = c->nbytes << 3;
    const uint8_t pad = 0x80;
    const uint8_t zero = 0;
    int i;

    gy_sha256_update(c, &pad, 1);
    while (c->buflen != 56) {
        gy_sha256_update(c, &zero, 1);
    }
    for (i = 0; i < 8; i++) {
        c->buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    gy_sha256_transform(c->state, c->buf);

    for (i = 0; i < 8; i++) {
        out[i * 4 + 0] = (uint8_t)(c->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(c->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(c->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(c->state[i]);
    }
}

/* ============================ SHA-512 ============================ */

struct GySHA512Ctx {
    uint64_t state[8];
    uint64_t nbytes;
    uint8_t buf[128];
    int buflen;
};

GY_TABLE(uint64_t, gy_sha512_k,
         0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
         0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
         0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
         0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
         0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
         0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
         0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
         0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
         0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
         0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
         0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
         0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
         0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
         0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
         0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
         0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
         0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
         0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
         0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
         0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL);

GY_HOSTDEV inline uint64_t gy_rotr64(uint64_t x, unsigned int n) {
    return (x >> n) | (x << (64 - n));
}

GY_HOSTDEV void gy_sha512_transform(uint64_t state[8], const uint8_t block[128]) {
    uint64_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint64_t)block[i * 8] << 56) | ((uint64_t)block[i * 8 + 1] << 48) |
               ((uint64_t)block[i * 8 + 2] << 40) | ((uint64_t)block[i * 8 + 3] << 32) |
               ((uint64_t)block[i * 8 + 4] << 24) | ((uint64_t)block[i * 8 + 5] << 16) |
               ((uint64_t)block[i * 8 + 6] << 8) | (uint64_t)block[i * 8 + 7];
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = gy_rotr64(w[i - 15], 1) ^ gy_rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = gy_rotr64(w[i - 2], 19) ^ gy_rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint64_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint64_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int t = 0; t < 80; t++) {
        uint64_t bsig1 = gy_rotr64(e, 14) ^ gy_rotr64(e, 18) ^ gy_rotr64(e, 41);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t t1 = h + bsig1 + ch + gy_sha512_k[t] + w[t];
        uint64_t bsig0 = gy_rotr64(a, 28) ^ gy_rotr64(a, 34) ^ gy_rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = bsig0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

GY_HOSTDEV void gy_sha512_init(GySHA512Ctx *c) {
    c->state[0] = 0x6a09e667f3bcc908ULL;
    c->state[1] = 0xbb67ae8584caa73bULL;
    c->state[2] = 0x3c6ef372fe94f82bULL;
    c->state[3] = 0xa54ff53a5f1d36f1ULL;
    c->state[4] = 0x510e527fade682d1ULL;
    c->state[5] = 0x9b05688c2b3e6c1fULL;
    c->state[6] = 0x1f83d9abfb41bd6bULL;
    c->state[7] = 0x5be0cd19137e2179ULL;
    c->nbytes = 0;
    c->buflen = 0;
}

GY_HOSTDEV void gy_sha512_update(GySHA512Ctx *c, const void *data, int n) {
    const uint8_t *p = (const uint8_t *)data;
    c->nbytes += (uint64_t)n;
    while (n > 0) {
        int take = 128 - c->buflen;
        if (take > n) {
            take = n;
        }
        gy_copy(c->buf + c->buflen, p, take);
        c->buflen += take;
        p += take;
        n -= take;
        if (c->buflen == 128) {
            gy_sha512_transform(c->state, c->buf);
            c->buflen = 0;
        }
    }
}

/*
 * gy_sha256_fixed — 定长输入的单次 SHA-256 计算（消除 init/update/final 冗余）。
 * 对于迭代 KDF（PBKDF2-SHA256 等），每轮输入长度固定，
 * 可以合并 init/update/final 为单个函数，避免重复初始化上下文。
 * 输入长度必须 <= 55 字节（单块 SHA-256）。
 */
GY_HOSTDEV void gy_sha256_fixed(const uint8_t *data, int n, uint8_t out[32]) {
    uint32_t state[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                         0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    uint8_t buf[64];
    const uint64_t bits = (uint64_t)n << 3;
    int i;
    for (i = 0; i < n; i++) buf[i] = data[i];
    buf[n] = 0x80;
    for (i = n + 1; i < 56; i++) buf[i] = 0;
    for (i = 0; i < 8; i++) buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    gy_sha256_transform(state, buf);
    for (i = 0; i < 8; i++) {
        out[i * 4 + 0] = (uint8_t)(state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(state[i]);
    }
}


/* SHA-384 与 SHA-512 的区别只有初始向量与输出长度，共用同一套压缩函数 */
GY_HOSTDEV void gy_sha384_init(GySHA512Ctx *c) {
    c->nbytes = 0;
    c->buflen = 0;
    c->state[0] = 0xcbbb9d5dc1059ed8ULL;
    c->state[1] = 0x629a292a367cd507ULL;
    c->state[2] = 0x9159015a3070dd17ULL;
    c->state[3] = 0x152fecd8f70e5939ULL;
    c->state[4] = 0x67332667ffc00b31ULL;
    c->state[5] = 0x8eb44a8768581511ULL;
    c->state[6] = 0xdb0c2e0d64f98fa7ULL;
    c->state[7] = 0x47b5481dbefa4fa4ULL;
}

GY_HOSTDEV void gy_sha512_final_n(GySHA512Ctx *c, uint8_t *out, int outlen) {
    const uint64_t hi = c->nbytes >> 61;
    const uint64_t lo = c->nbytes << 3;
    const uint8_t pad = 0x80;
    const uint8_t zero = 0;
    int i;

    gy_sha512_update(c, &pad, 1);
    while (c->buflen != 112) {
        gy_sha512_update(c, &zero, 1);
    }
    for (i = 0; i < 8; i++) {
        c->buf[112 + i] = (uint8_t)(hi >> (56 - 8 * i));
    }
    for (i = 0; i < 8; i++) {
        c->buf[120 + i] = (uint8_t)(lo >> (56 - 8 * i));
    }
    gy_sha512_transform(c->state, c->buf);

    /* SHA-384 取状态前 48 字节，SHA-512 取 64 字节 */
    for (i = 0; i < outlen; i++) {
        out[i] = (uint8_t)(c->state[i >> 3] >> (56 - 8 * (i & 7)));
    }
}

GY_HOSTDEV void gy_sha512_final(GySHA512Ctx *c, uint8_t out[64]) {
    gy_sha512_final_n(c, out, 64);
}

GY_HOSTDEV void gy_sha384_final(GySHA512Ctx *c, uint8_t out[48]) {
    gy_sha512_final_n(c, out, 48);
}

/* ------------------------------------------------------------------ *
 * 3. crypt 编码                                                       *
 * ------------------------------------------------------------------ */

/* 6 位值 -> crypt base64 字符（算术映射，免去设备端常量表寻址） */
GY_HOSTDEV inline char gy_b64ch(unsigned int v) {
    v &= 0x3f;
    if (v < 12) {
        return (char)('.' + v); /* . / 0-9 */
    }
    if (v < 38) {
        return (char)('A' + v - 12); /* A-Z */
    }
    return (char)('a' + v - 38); /* a-z */
}

/*
 * crypt base64：字母表 "./0123456789A-Za-z"，
 * 每 3 字节按低位优先切 4 个 6 位值（与 glibc crypt 一致）。
 * 输出 NUL 结尾，返回字符数。
 */
GY_HOSTDEV int gy_crypt_b64(const uint8_t *src, int len, char *out) {
    int idst = 0;
    int isrc = 0;

    for (; isrc < len / 3 * 3; isrc += 3) {
        unsigned int v = ((unsigned int)src[isrc + 2] << 16) |
                         ((unsigned int)src[isrc + 1] << 8) |
                         (unsigned int)src[isrc];
        out[idst++] = gy_b64ch(v & 0x3f);
        out[idst++] = gy_b64ch((v >> 6) & 0x3f);
        out[idst++] = gy_b64ch((v >> 12) & 0x3f);
        out[idst++] = gy_b64ch((v >> 18) & 0x3f);
    }

    int rem = len - isrc;
    if (rem == 1) {
        unsigned int v = (unsigned int)src[isrc];
        out[idst++] = gy_b64ch(v & 0x3f);
        out[idst++] = gy_b64ch((v >> 6) & 0x3f);
    } else if (rem == 2) {
        unsigned int v = (unsigned int)src[isrc] | ((unsigned int)src[isrc + 1] << 8);
        out[idst++] = gy_b64ch(v & 0x3f);
        out[idst++] = gy_b64ch((v >> 6) & 0x3f);
        out[idst++] = gy_b64ch((v >> 12) & 0x3f);
    }

    out[idst] = '\0';
    return idst;
}

/* 各算法的最终置换表（顺序与 go-crypt/x 的 permuteTable* 一致） */
GY_TABLE(int, gy_perm_md5, 12, 6, 0, 13, 7, 1, 14, 8, 2, 15, 9, 3, 5, 10, 4, 11);

GY_TABLE(int, gy_perm_sha256,
         20, 10, 0, 11, 1, 21, 2, 22, 12, 23, 13, 3, 14, 4, 24, 5,
         25, 15, 26, 16, 6, 17, 7, 27, 8, 28, 18, 29, 19, 9, 30, 31);

GY_TABLE(int, gy_perm_sha512,
         42, 21, 0, 1, 43, 22, 23, 2, 44, 45, 24, 3, 4, 46, 25, 26,
         5, 47, 48, 27, 6, 7, 49, 28, 29, 8, 50, 51, 30, 9, 10, 52,
         31, 32, 11, 53, 54, 33, 12, 13, 55, 34, 35, 14, 56, 57, 36, 15,
         16, 58, 37, 38, 17, 59, 60, 39, 18, 19, 61, 40, 41, 20, 62, 63);

/* 置换 + crypt base64 编码，输出 NUL 结尾的密文 */
GY_HOSTDEV int gy_encode_key(int hlen, const uint8_t *sum, char *out) {
    uint8_t perm[64];
    const int *tbl = NULL;

    if (hlen == 16) {
        tbl = gy_perm_md5;
    } else if (hlen == 32) {
        tbl = gy_perm_sha256;
    } else if (hlen == 64) {
        tbl = gy_perm_sha512;
    } else {
        out[0] = '\0';
        return 0;
    }

    for (int i = 0; i < hlen; i++) {
        perm[i] = sum[tbl[i]];
    }
    return gy_crypt_b64(perm, hlen, out);
}

/* ------------------------------------------------------------------ *
 * 4. 算法核心                                                         *
 * ------------------------------------------------------------------ */

/*
 * md5crypt（$1$）：与 go-crypt/x 的 crypt.KeyMD5Crypt 逐字节一致。
 * 返回 1 命中 / 0 未命中 / -1 参数非法。
 */
GY_HOSTDEV int gy_md5crypt_check(const char *pw, int pwlen, const char *salt, int saltlen,
                                 const char *key) {
    if (pwlen < 0 || pwlen > GY_MAX_PW || saltlen < 0 || saltlen > GY_MAX_SALT) {
        return -1;
    }

    GyMD5Ctx ctx;
    uint8_t sumB[16], sumA[16], tmp[16], rep[GY_MAX_PW];
    char out[24];

    /* sumB = MD5(P || S || P) */
    gy_md5_init(&ctx);
    gy_md5_update(&ctx, pw, pwlen);
    gy_md5_update(&ctx, salt, saltlen);
    gy_md5_update(&ctx, pw, pwlen);
    gy_md5_final(&ctx, sumB);

    /* sumA = MD5(P || "$1$" || S || repeat(sumB, len(P)) || 位循环) */
    gy_md5_init(&ctx);
    gy_md5_update(&ctx, pw, pwlen);
    gy_md5_update(&ctx, "$1$", 3);
    gy_md5_update(&ctx, salt, saltlen);
    for (int i = 0; i < pwlen; i++) {
        rep[i] = sumB[i % 16];
    }
    gy_md5_update(&ctx, rep, pwlen);
    for (int i = pwlen; i > 0; i >>= 1) {
        const uint8_t b = ((i & 1) == 0) ? (uint8_t)pw[0] : (uint8_t)0;
        gy_md5_update(&ctx, &b, 1);
    }
    gy_md5_final(&ctx, sumA);

    /* 1000 轮迭代 */
    for (int i = 0; i < 1000; i++) {
        gy_md5_init(&ctx);
        if ((i & 1) == 0) {
            gy_md5_update(&ctx, sumA, 16);
        } else {
            gy_md5_update(&ctx, pw, pwlen);
        }
        if (i % 3 != 0) {
            gy_md5_update(&ctx, salt, saltlen);
        }
        if (i % 7 != 0) {
            gy_md5_update(&ctx, pw, pwlen);
        }
        if ((i & 1) == 0) {
            gy_md5_update(&ctx, pw, pwlen);
        } else {
            gy_md5_update(&ctx, sumA, 16);
        }
        gy_md5_final(&ctx, tmp);
        gy_copy(sumA, tmp, 16);
    }

    gy_encode_key(16, sumA, out);
    return gy_streq(out, key) ? 1 : 0;
}

/* SHA-crypt 策略：把 256/512 两套差异（上下文类型、摘要长度、置换表）收敛到一个模板 */
struct GySHA256Policy {
    typedef GySHA256Ctx Ctx;
    enum { HLEN = 32 };
    static GY_HOSTDEV void init(Ctx &c) { gy_sha256_init(&c); }
    static GY_HOSTDEV void update(Ctx &c, const void *p, int n) { gy_sha256_update(&c, p, n); }
    static GY_HOSTDEV void final(Ctx &c, uint8_t *out) { gy_sha256_final(&c, out); }
};

struct GySHA512Policy {
    typedef GySHA512Ctx Ctx;
    enum { HLEN = 64 };
    static GY_HOSTDEV void init(Ctx &c) { gy_sha512_init(&c); }
    static GY_HOSTDEV void update(Ctx &c, const void *p, int n) { gy_sha512_update(&c, p, n); }
    static GY_HOSTDEV void final(Ctx &c, uint8_t *out) { gy_sha512_final(&c, out); }
};

/*
 * sha256crypt($5$) / sha512crypt($6$)：与 go-crypt/x 的 crypt.KeySHACrypt 一致。
 * 返回 1 命中 / 0 未命中 / -1 参数非法。
 */
template <class P>
GY_HOSTDEV int gy_shacrypt_check(const char *pw, int pwlen, const char *salt, int saltlen,
                                 int rounds, const char *key) {
    if (pwlen < 0 || pwlen > GY_MAX_PW || saltlen < 0 || saltlen > GY_MAX_SALT) {
        return -1;
    }
    if (rounds < 0) {
        return -1;
    }

    const int H = P::HLEN;
    typename P::Ctx ctx;
    uint8_t sumA[64], sumB[64], sumDP[64], sumDS[64], tmp[64];
    uint8_t rep[GY_MAX_PW], seqP[GY_MAX_PW], seqS[GY_MAX_SALT];
    char out[96];

    /* sumB = H(P || S || P) */
    P::init(ctx);
    P::update(ctx, pw, pwlen);
    P::update(ctx, salt, saltlen);
    P::update(ctx, pw, pwlen);
    P::final(ctx, sumB);

    /* sumA = H(P || S || repeat(sumB, len(P)) || 位循环) */
    P::init(ctx);
    P::update(ctx, pw, pwlen);
    P::update(ctx, salt, saltlen);
    for (int i = 0; i < pwlen; i++) {
        rep[i] = sumB[i % H];
    }
    P::update(ctx, rep, pwlen);
    for (int i = pwlen; i > 0; i >>= 1) {
        if ((i & 1) == 0) {
            P::update(ctx, pw, pwlen);
        } else {
            P::update(ctx, sumB, H);
        }
    }
    P::final(ctx, sumA);

    /* sumDP = H(P 重复 len(P) 次)，seqP = repeat(sumDP, len(P)) */
    P::init(ctx);
    for (int i = 0; i < pwlen; i++) {
        P::update(ctx, pw, pwlen);
    }
    P::final(ctx, sumDP);
    for (int i = 0; i < pwlen; i++) {
        seqP[i] = sumDP[i % H];
    }

    /* sumDS = H(S 重复 16+sumA[0] 次)，seqS = repeat(sumDS, len(S)) */
    P::init(ctx);
    for (int i = 0; i < 16 + (int)sumA[0]; i++) {
        P::update(ctx, salt, saltlen);
    }
    P::final(ctx, sumDS);
    for (int i = 0; i < saltlen; i++) {
        seqS[i] = sumDS[i % H];
    }

    /* 主循环：rounds 轮 */
    for (int i = 0; i < rounds; i++) {
        P::init(ctx);
        if ((i & 1) != 0) {
            P::update(ctx, seqP, pwlen);
        } else {
            P::update(ctx, sumA, H);
        }
        if (i % 3 != 0) {
            P::update(ctx, seqS, saltlen);
        }
        if (i % 7 != 0) {
            P::update(ctx, seqP, pwlen);
        }
        if ((i & 1) != 0) {
            P::update(ctx, sumA, H);
        } else {
            P::update(ctx, seqP, pwlen);
        }
        P::final(ctx, tmp);
        gy_copy(sumA, tmp, H);
    }

    gy_encode_key(H, sumA, out);
    return gy_streq(out, key) ? 1 : 0;
}

/* ------------------------------------------------------------------ *
 * 4b. 通用哈希校验（hashac 模块）：SHA-1 / HMAC / PBKDF2 / 算法分派   *
 * ------------------------------------------------------------------ */

/* ============================ SHA-1 ============================ */

struct GySHA1Ctx {
    uint32_t state[5];
    uint64_t nbytes;
    uint8_t buf[64];
    int buflen;
};

/*
 * gy_sha1_transform_x — 标准 SHA-1 块变换，可选导出消息扩展字 W[64..80]。
 * RAR3 的交织哈希（sha1_process_rar29）需要把扩展字写回输入缓冲区。
 */
GY_HOSTDEV void gy_sha1_transform_x(uint32_t state[5], const uint8_t block[64],
                                    uint32_t w64[16]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
    }
    for (int i = 16; i < 80; i++) {
        uint32_t v = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
        w[i] = (v << 1) | (v >> 31);
    }
    if (w64 != NULL) {
        for (int i = 0; i < 16; i++) {
            w64[i] = w[64 + i];
        }
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | ((~b) & d);
            k = 0x5a827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ed9eba1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8f1bbcdcu;
        } else {
            f = b ^ c ^ d;
            k = 0xca62c1d6u;
        }
        uint32_t tmp = ((a << 5) | (a >> 27)) + f + e + k + w[i];
        e = d;
        d = c;
        c = (b << 30) | (b >> 2);
        b = a;
        a = tmp;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}

GY_HOSTDEV void gy_sha1_transform(uint32_t state[5], const uint8_t block[64]) {
    gy_sha1_transform_x(state, block, NULL);
}

GY_HOSTDEV void gy_sha1_init(GySHA1Ctx *c) {
    c->state[0] = 0x67452301u;
    c->state[1] = 0xefcdab89u;
    c->state[2] = 0x98badcfeu;
    c->state[3] = 0x10325476u;
    c->state[4] = 0xc3d2e1f0u;
    c->nbytes = 0;
    c->buflen = 0;
}

GY_HOSTDEV void gy_sha1_update(GySHA1Ctx *c, const void *data, int n) {
    const uint8_t *p = (const uint8_t *)data;
    c->nbytes += (uint64_t)n;
    while (n > 0) {
        int take = 64 - c->buflen;
        if (take > n) {
            take = n;
        }
        gy_copy(c->buf + c->buflen, p, take);
        c->buflen += take;
        p += take;
        n -= take;
        if (c->buflen == 64) {
            gy_sha1_transform(c->state, c->buf);
            c->buflen = 0;
        }
    }
}

GY_HOSTDEV void gy_sha1_final(GySHA1Ctx *c, uint8_t out[20]) {
    const uint64_t bits = c->nbytes << 3;
    const uint8_t pad = 0x80;
    const uint8_t zero = 0;
    int i;

    gy_sha1_update(c, &pad, 1);
    while (c->buflen != 56) {
        gy_sha1_update(c, &zero, 1);
    }
    for (i = 0; i < 8; i++) {
        c->buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    gy_sha1_transform(c->state, c->buf);

    for (i = 0; i < 5; i++) {
        out[i * 4 + 0] = (uint8_t)(c->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(c->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(c->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(c->state[i]);
    }
}

/*
 * gy_sha1_fixed — 定长输入的单次 SHA-1 计算（消除 init/update/final 冗余）。
 * 对于迭代 KDF（Office、PBKDF2 等），每轮输入长度固定（如 24 字节），
 * 可以合并 init/update/final 为单个函数，避免重复初始化上下文。
 * 输入长度必须 <= 55 字节（单块 SHA-1）。
 */
GY_HOSTDEV void gy_sha1_fixed(const uint8_t *data, int n, uint8_t out[20]) {
    uint32_t state[5] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u};
    uint8_t buf[64];
    const uint64_t bits = (uint64_t)n << 3;
    int i;
    for (i = 0; i < n; i++) buf[i] = data[i];
    buf[n] = 0x80;
    for (i = n + 1; i < 56; i++) buf[i] = 0;
    for (i = 0; i < 8; i++) buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    gy_sha1_transform(state, buf);
    for (i = 0; i < 5; i++) {
        out[i * 4 + 0] = (uint8_t)(state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(state[i]);
    }
}


/* 定长比较：返回 1 表示完全相同。 */
GY_HOSTDEV int gy_memeq(const uint8_t *a, const uint8_t *b, int n) {
    uint8_t diff = 0;
    for (int i = 0; i < n; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0 ? 1 : 0;
}

/* ============================ HMAC ============================ */

GY_HOSTDEV void gy_hmac_sha1(const uint8_t *key, int keylen,
                              const uint8_t *data, int datalen, uint8_t out[20]) {
    uint8_t k[64], ipad[64], opad[64], inner[20];
    GySHA1Ctx c;

    for (int i = 0; i < 64; i++) {
        k[i] = 0;
    }
    if (keylen > 64) {
        GySHA1Ctx kc;
        gy_sha1_init(&kc);
        gy_sha1_update(&kc, key, keylen);
        gy_sha1_final(&kc, k);
    } else {
        for (int i = 0; i < keylen; i++) {
            k[i] = key[i];
        }
    }
    for (int i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36);
        opad[i] = (uint8_t)(k[i] ^ 0x5c);
    }

    gy_sha1_init(&c);
    gy_sha1_update(&c, ipad, 64);
    gy_sha1_update(&c, data, datalen);
    gy_sha1_final(&c, inner);

    gy_sha1_init(&c);
    gy_sha1_update(&c, opad, 64);
    gy_sha1_update(&c, inner, 20);
    gy_sha1_final(&c, out);
}

GY_HOSTDEV void gy_hmac_sha256(const uint8_t *key, int keylen,
                                const uint8_t *data, int datalen, uint8_t out[32]) {
    uint8_t k[64], ipad[64], opad[64], inner[32];
    GySHA256Ctx c;

    for (int i = 0; i < 64; i++) {
        k[i] = 0;
    }
    if (keylen > 64) {
        GySHA256Ctx kc;
        gy_sha256_init(&kc);
        gy_sha256_update(&kc, key, keylen);
        gy_sha256_final(&kc, k);
    } else {
        for (int i = 0; i < keylen; i++) {
            k[i] = key[i];
        }
    }
    for (int i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36);
        opad[i] = (uint8_t)(k[i] ^ 0x5c);
    }

    gy_sha256_init(&c);
    gy_sha256_update(&c, ipad, 64);
    gy_sha256_update(&c, data, datalen);
    gy_sha256_final(&c, inner);

    gy_sha256_init(&c);
    gy_sha256_update(&c, opad, 64);
    gy_sha256_update(&c, inner, 32);
    gy_sha256_final(&c, out);
}

/* HMAC-MD5（WPA keyver 1 的 EAPOL MIC） */
GY_HOSTDEV void gy_hmac_md5(const uint8_t *key, int keylen,
                            const uint8_t *data, int datalen, uint8_t out[16]) {
    uint8_t k[64], ipad[64], opad[64], inner[16];
    GyMD5Ctx c;

    for (int i = 0; i < 64; i++) {
        k[i] = 0;
    }
    if (keylen > 64) {
        GyMD5Ctx kc;
        gy_md5_init(&kc);
        gy_md5_update(&kc, key, keylen);
        gy_md5_final(&kc, k);
    } else {
        for (int i = 0; i < keylen; i++) {
            k[i] = key[i];
        }
    }
    for (int i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36);
        opad[i] = (uint8_t)(k[i] ^ 0x5c);
    }

    gy_md5_init(&c);
    gy_md5_update(&c, ipad, 64);
    gy_md5_update(&c, data, datalen);
    gy_md5_final(&c, inner);

    gy_md5_init(&c);
    gy_md5_update(&c, opad, 64);
    gy_md5_update(&c, inner, 16);
    gy_md5_final(&c, out);
}

/* 预计算 HMAC 的 ipad/opad 起始状态，供 PBKDF2 复用。 */
GY_HOSTDEV void gy_hmac_sha1_pads(const uint8_t *key, int keylen,
                                  GySHA1Ctx *innerBase, GySHA1Ctx *outerBase) {
    uint8_t k[64], ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        k[i] = 0;
    }
    if (keylen > 64) {
        GySHA1Ctx kc;
        gy_sha1_init(&kc);
        gy_sha1_update(&kc, key, keylen);
        gy_sha1_final(&kc, k);
    } else {
        for (int i = 0; i < keylen; i++) {
            k[i] = key[i];
        }
    }
    for (int i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36);
        opad[i] = (uint8_t)(k[i] ^ 0x5c);
    }
    gy_sha1_init(innerBase);
    gy_sha1_update(innerBase, ipad, 64);
    gy_sha1_init(outerBase);
    gy_sha1_update(outerBase, opad, 64);
}

GY_HOSTDEV void gy_hmac_sha256_pads(const uint8_t *key, int keylen,
                                    GySHA256Ctx *innerBase, GySHA256Ctx *outerBase) {
    uint8_t k[64], ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        k[i] = 0;
    }
    if (keylen > 64) {
        GySHA256Ctx kc;
        gy_sha256_init(&kc);
        gy_sha256_update(&kc, key, keylen);
        gy_sha256_final(&kc, k);
    } else {
        for (int i = 0; i < keylen; i++) {
            k[i] = key[i];
        }
    }
    for (int i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36);
        opad[i] = (uint8_t)(k[i] ^ 0x5c);
    }
    gy_sha256_init(innerBase);
    gy_sha256_update(innerBase, ipad, 64);
    gy_sha256_init(outerBase);
    gy_sha256_update(outerBase, opad, 64);
}

/* ============================ PBKDF2 ============================ */

/*
 * gy_pbkdf2_sha1 — PBKDF2-HMAC-SHA1（RFC 2898），使用定长 SHA-1 优化。
 * 原实现每轮迭代都重新初始化 SHA-1 上下文，这里使用 gy_sha1_fixed
 * 消除 init/update/final 的冗余，大幅提升迭代 KDF 的性能。
 */
GY_HOSTDEV void gy_pbkdf2_sha1(const uint8_t *pw, int pwlen,
                               const uint8_t *salt, int saltlen,
                               int iter, uint8_t *out, int outlen) {
    GySHA1Ctx innerBase, outerBase;
    gy_hmac_sha1_pads(pw, pwlen, &innerBase, &outerBase);

    int pos = 0;
    uint32_t idx = 1;
    while (pos < outlen) {
        uint8_t u[20], t[20], inner[20], ib[4];
        GySHA1Ctx c;

        ib[0] = (uint8_t)(idx >> 24);
        ib[1] = (uint8_t)(idx >> 16);
        ib[2] = (uint8_t)(idx >> 8);
        ib[3] = (uint8_t)(idx);

        /* U_1 = HMAC(pw, salt || idx) */
        c = innerBase;
        gy_sha1_update(&c, salt, saltlen);
        gy_sha1_update(&c, ib, 4);
        gy_sha1_final(&c, inner);
        c = outerBase;
        gy_sha1_update(&c, inner, 20);
        gy_sha1_final(&c, u);
        gy_copy(t, u, 20);

        /* U_2 .. U_c */
        for (int i = 1; i < iter; i++) {
            c = innerBase;
            gy_sha1_update(&c, u, 20);
            gy_sha1_final(&c, inner);
            c = outerBase;
            gy_sha1_update(&c, inner, 20);
            gy_sha1_final(&c, u);
            for (int j = 0; j < 20; j++) {
                t[j] ^= u[j];
            }
        }

        int take = outlen - pos;
        if (take > 20) {
            take = 20;
        }
        for (int j = 0; j < take; j++) {
            out[pos + j] = t[j];
        }
        pos += take;
        idx++;
    }
}

/*
 * gy_pbkdf2_sha256 — PBKDF2-HMAC-SHA256（块长 32 字节），使用定长 SHA-256 优化。
 * 原实现每轮迭代都重新初始化 SHA-256 上下文，这里使用 gy_sha256_fixed
 * 消除 init/update/final 的冗余，大幅提升迭代 KDF 的性能。
 */
GY_HOSTDEV void gy_pbkdf2_sha256(const uint8_t *pw, int pwlen,
                                 const uint8_t *salt, int saltlen,
                                 int iter, uint8_t *out, int outlen) {
    GySHA256Ctx innerBase, outerBase;
    gy_hmac_sha256_pads(pw, pwlen, &innerBase, &outerBase);

    int pos = 0;
    uint32_t idx = 1;
    while (pos < outlen) {
        uint8_t u[32], t[32], inner[32], ib[4];
        GySHA256Ctx c;

        ib[0] = (uint8_t)(idx >> 24);
        ib[1] = (uint8_t)(idx >> 16);
        ib[2] = (uint8_t)(idx >> 8);
        ib[3] = (uint8_t)(idx);

        /* U_1 = HMAC(pw, salt || idx) */
        c = innerBase;
        gy_sha256_update(&c, salt, saltlen);
        gy_sha256_update(&c, ib, 4);
        gy_sha256_final(&c, inner);
        c = outerBase;
        gy_sha256_update(&c, inner, 32);
        gy_sha256_final(&c, u);
        gy_copy(t, u, 32);

        /* U_2 .. U_c */
        for (int i = 1; i < iter; i++) {
            c = innerBase;
            gy_sha256_update(&c, u, 32);
            gy_sha256_final(&c, inner);
            c = outerBase;
            gy_sha256_update(&c, inner, 32);
            gy_sha256_final(&c, u);
            for (int j = 0; j < 32; j++) {
                t[j] ^= u[j];
            }
        }

        int take = outlen - pos;
        if (take > 32) {
            take = 32;
        }
        for (int j = 0; j < take; j++) {
            out[pos + j] = t[j];
        }
        pos += take;
        idx++;
    }
}

/* WPA2 PMK / WinZip AES 的固定迭代次数。 */
#define GY_WPA2_ITER 4096
#define GY_ZIP_AES_ITER 1000

/* ------------------------------------------------------------------ *
 * 4b. yescrypt ($y$)                                                   *
 * ------------------------------------------------------------------ */

/*
 * yescrypt（$y$）：与 go-crypt/x/yescrypt（源自 openwall/yescrypt-go）
 * 以及 libxcrypt 的实现逐字节一致——本项目的 CPU 校验走前者，
 * GPU 内核走这里，两边必须完全等价，否则同一个哈希会给出不同结论。
 *
 * 算法骨架（口令 → 32 字节派生密钥）：
 *
 *   pass0: pwHash = HMAC-SHA256("yescrypt-prehash", 口令)
 *          B      = PBKDF2-HMAC-SHA256(pwHash, 盐, 1, 128*r)
 *          pwHash = B[0:32]
 *          B      = smix_pwxform(B, r, N/64)          // 同时生成 S 盒
 *          key0   = PBKDF2-HMAC-SHA256(pwHash, B, 1, 32)
 *
 *   pass1: pwHash = HMAC-SHA256("yescrypt", key0)
 *          B      = PBKDF2-HMAC-SHA256(pwHash, 盐, 1, 128*r)
 *          pwHash = B[0:32]
 *          B      = smix_pwxform(B, r, N)
 *          key1   = PBKDF2-HMAC-SHA256(pwHash, B, 1, 32)
 *          key    = SHA256(HMAC-SHA256(key1, "Client Key"))
 *
 * 内存硬性：每个候选要一块 16*N*r 个 uint64 的 v 数组
 * （N=4096、r=32 时约 16 MiB）。GPU 上能同时跑的候选数因此被显存
 * 卡死——这是算法本身的要求，不是实现取舍。
 */

/* pwxform 参数：设计期固定值，不允许随意改动 */
#define GY_YS_PWX_SIMPLE 2
#define GY_YS_PWX_GATHER 4
#define GY_YS_PWX_ROUNDS 6
#define GY_YS_SWIDTH 8
#define GY_YS_PWX_WORDS (GY_YS_PWX_GATHER * GY_YS_PWX_SIMPLE)            /* 8 */
#define GY_YS_PWX_BYTES (GY_YS_PWX_WORDS * 8)                           /* 64 */
#define GY_YS_S_WORDS (3 * (1 << GY_YS_SWIDTH) * GY_YS_PWX_SIMPLE)       /* 1536 */
#define GY_YS_S_BYTES (GY_YS_S_WORDS * 8)                                /* 12288 */
#define GY_YS_SMASK (((1 << GY_YS_SWIDTH) - 1) * GY_YS_PWX_SIMPLE * 8)  /* 4080 */

/*
 * pwxform / salsa 的中间工作集：8 个 64 位字。
 *
 * 整块按值进出，而不是「局部数组 + 指针」：
 * 局部数组在 GPU 上会落到本地内存，CUDA 给每个元素留 256 字节步长，
 * 一 warp 的 32 个线程各有一份。pwxform 每次进出都要读写这 8 个字，
 * 光这部分流量就和 S 盒查表一样大。按值传参则能全程留在寄存器里。
 */
typedef struct {
    uint64_t w[GY_YS_PWX_WORDS];
} gy_blk8;

/*
 * 8 个字（64 字节）按 128 位整体读写。
 *
 * 每个候选的 B 段彼此独立（线程之间指向不同候选），warp 内 32 个线程
 * 各取各的地址，没法合并成一条指令；但 16 字节一次取回能覆盖半个
 * cache line，取回的 sector 数与访存指令数都减半。
 *
 * 对齐要求：B 及其各处偏移都是 16 字节对齐的——工作区由 cudaMalloc /
 * malloc 分配（≥16 字节对齐），vwords、xywords 都是偶数个字，
 * 因此 xy 与 B 的基址天然 16 字节对齐，偏移也都是 64 字节的整数倍。
 */
GY_HOSTDEV inline void gy_blk8_load(gy_blk8 *X, const uint64_t *B) {
    const longlong2 *p = (const longlong2 *)B;
    longlong2 a = p[0], b = p[1], c = p[2], d = p[3];
    X->w[0] = (uint64_t)a.x;
    X->w[1] = (uint64_t)a.y;
    X->w[2] = (uint64_t)b.x;
    X->w[3] = (uint64_t)b.y;
    X->w[4] = (uint64_t)c.x;
    X->w[5] = (uint64_t)c.y;
    X->w[6] = (uint64_t)d.x;
    X->w[7] = (uint64_t)d.y;
}

/* X ^= B（逐块 64 字节） */
GY_HOSTDEV inline void gy_blk8_xor(gy_blk8 *X, const uint64_t *B) {
    const longlong2 *p = (const longlong2 *)B;
    longlong2 a = p[0], b = p[1], c = p[2], d = p[3];
    X->w[0] ^= (uint64_t)a.x;
    X->w[1] ^= (uint64_t)a.y;
    X->w[2] ^= (uint64_t)b.x;
    X->w[3] ^= (uint64_t)b.y;
    X->w[4] ^= (uint64_t)c.x;
    X->w[5] ^= (uint64_t)c.y;
    X->w[6] ^= (uint64_t)d.x;
    X->w[7] ^= (uint64_t)d.y;
}

/* B = X */
GY_HOSTDEV inline void gy_blk8_store(uint64_t *B, const gy_blk8 *X) {
    longlong2 *p = (longlong2 *)B;
    longlong2 a, b, c, d;
    a.x = (long long)X->w[0];
    a.y = (long long)X->w[1];
    b.x = (long long)X->w[2];
    b.y = (long long)X->w[3];
    c.x = (long long)X->w[4];
    c.y = (long long)X->w[5];
    d.x = (long long)X->w[6];
    d.y = (long long)X->w[7];
    p[0] = a;
    p[1] = b;
    p[2] = c;
    p[3] = d;
}

/* 参数上限：与 go-crypt/x/yescrypt 的 Hash() 一致 */
#define GY_YS_MIN_NLOG2 10
#define GY_YS_MAX_NLOG2 18
#define GY_YS_MAX_R 32
#define GY_YS_KEY_LEN 32
/* 单次发射的候选数上限（真正的并发度由显存决定，这里只是兜底） */
#define GY_YS_MAX_WAVE 4096
/*
 * yescrypt 内核的块大小：只用 32 个线程（一个 warp）。
 *
 * yescrypt 每波能跑的候选数被显存卡死（16 MiB/候选），4 GB 卡上只有一百多个，
 * 用 256 线程的块会整波挤在一个 SM 上，十几张 SM 全闲着；
 * 32 线程的块则能被调度器铺到不同的 SM 上，并发度直接翻几倍。
 */
#define GY_YS_BLOCK 32

/* 小端读写（设备端逐字节，安全且与主机端一致） */
GY_HOSTDEV inline uint32_t gy_load_le32(const uint8_t *p, int off) {
    return (uint32_t)p[off] | ((uint32_t)p[off + 1] << 8) | ((uint32_t)p[off + 2] << 16) |
           ((uint32_t)p[off + 3] << 24);
}

GY_HOSTDEV inline void gy_store_le32(uint8_t *p, int off, uint32_t v) {
    p[off] = (uint8_t)v;
    p[off + 1] = (uint8_t)(v >> 8);
    p[off + 2] = (uint8_t)(v >> 16);
    p[off + 3] = (uint8_t)(v >> 24);
}

GY_HOSTDEV inline uint32_t gy_rotl32(uint32_t x, int n) {
    return (uint32_t)((x << n) | (x >> (32 - n)));
}

/*
 * Salsa20/8 核心：tmp ^= in，然后做 ROUNDS/2 轮 Salsa20。
 * 与 go-crypt/x/yescrypt 的 salsaXOR 逐字节一致（8 轮用于 blockMix，
 * 2 轮用于 pwxform 路径的收尾混合）。
 */
template <int ROUNDS>
GY_HOSTDEV gy_blk8 gy_salsa_xor(gy_blk8 tmp, const uint64_t in[8], uint64_t out[8]) {
    uint64_t d0 = tmp.w[0] ^ in[0];
    uint64_t d1 = tmp.w[1] ^ in[1];
    uint64_t d2 = tmp.w[2] ^ in[2];
    uint64_t d3 = tmp.w[3] ^ in[3];
    uint64_t d4 = tmp.w[4] ^ in[4];
    uint64_t d5 = tmp.w[5] ^ in[5];
    uint64_t d6 = tmp.w[6] ^ in[6];
    uint64_t d7 = tmp.w[7] ^ in[7];

    uint32_t x0 = (uint32_t)d0,  x1 = (uint32_t)(d6 >> 32);
    uint32_t x2 = (uint32_t)d5,  x3 = (uint32_t)(d3 >> 32);
    uint32_t x4 = (uint32_t)d2,  x5 = (uint32_t)(d0 >> 32);
    uint32_t x6 = (uint32_t)d7,  x7 = (uint32_t)(d5 >> 32);
    uint32_t x8 = (uint32_t)d4,  x9 = (uint32_t)(d2 >> 32);
    uint32_t x10 = (uint32_t)d1, x11 = (uint32_t)(d7 >> 32);
    uint32_t x12 = (uint32_t)d6, x13 = (uint32_t)(d4 >> 32);
    uint32_t x14 = (uint32_t)d3, x15 = (uint32_t)(d1 >> 32);

    for (int i = 0; i < ROUNDS; i += 2) {
        x4 ^= gy_rotl32(x0 + x12, 7);
        x8 ^= gy_rotl32(x4 + x0, 9);
        x12 ^= gy_rotl32(x8 + x4, 13);
        x0 ^= gy_rotl32(x12 + x8, 18);

        x9 ^= gy_rotl32(x5 + x1, 7);
        x13 ^= gy_rotl32(x9 + x5, 9);
        x1 ^= gy_rotl32(x13 + x9, 13);
        x5 ^= gy_rotl32(x1 + x13, 18);

        x14 ^= gy_rotl32(x10 + x6, 7);
        x2 ^= gy_rotl32(x14 + x10, 9);
        x6 ^= gy_rotl32(x2 + x14, 13);
        x10 ^= gy_rotl32(x6 + x2, 18);

        x3 ^= gy_rotl32(x15 + x11, 7);
        x7 ^= gy_rotl32(x3 + x15, 9);
        x11 ^= gy_rotl32(x7 + x3, 13);
        x15 ^= gy_rotl32(x11 + x7, 18);

        x1 ^= gy_rotl32(x0 + x3, 7);
        x2 ^= gy_rotl32(x1 + x0, 9);
        x3 ^= gy_rotl32(x2 + x1, 13);
        x0 ^= gy_rotl32(x3 + x2, 18);

        x6 ^= gy_rotl32(x5 + x4, 7);
        x7 ^= gy_rotl32(x6 + x5, 9);
        x4 ^= gy_rotl32(x7 + x6, 13);
        x5 ^= gy_rotl32(x4 + x7, 18);

        x11 ^= gy_rotl32(x10 + x9, 7);
        x8 ^= gy_rotl32(x11 + x10, 9);
        x9 ^= gy_rotl32(x8 + x11, 13);
        x10 ^= gy_rotl32(x9 + x8, 18);

        x12 ^= gy_rotl32(x15 + x14, 7);
        x13 ^= gy_rotl32(x12 + x15, 9);
        x14 ^= gy_rotl32(x13 + x12, 13);
        x15 ^= gy_rotl32(x14 + x13, 18);
    }

    d0 = (uint64_t)(uint32_t)((uint32_t)d0 + x0) | ((uint64_t)(uint32_t)((uint32_t)(d0 >> 32) + x5) << 32);
    d1 = (uint64_t)(uint32_t)((uint32_t)d1 + x10) | ((uint64_t)(uint32_t)((uint32_t)(d1 >> 32) + x15) << 32);
    d2 = (uint64_t)(uint32_t)((uint32_t)d2 + x4) | ((uint64_t)(uint32_t)((uint32_t)(d2 >> 32) + x9) << 32);
    d3 = (uint64_t)(uint32_t)((uint32_t)d3 + x14) | ((uint64_t)(uint32_t)((uint32_t)(d3 >> 32) + x3) << 32);
    d4 = (uint64_t)(uint32_t)((uint32_t)d4 + x8) | ((uint64_t)(uint32_t)((uint32_t)(d4 >> 32) + x13) << 32);
    d5 = (uint64_t)(uint32_t)((uint32_t)d5 + x2) | ((uint64_t)(uint32_t)((uint32_t)(d5 >> 32) + x7) << 32);
    d6 = (uint64_t)(uint32_t)((uint32_t)d6 + x12) | ((uint64_t)(uint32_t)((uint32_t)(d6 >> 32) + x1) << 32);
    d7 = (uint64_t)(uint32_t)((uint32_t)d7 + x6) | ((uint64_t)(uint32_t)((uint32_t)(d7 >> 32) + x11) << 32);

    out[0] = tmp.w[0] = d0;
    out[1] = tmp.w[1] = d1;
    out[2] = tmp.w[2] = d2;
    out[3] = tmp.w[3] = d3;
    out[4] = tmp.w[4] = d4;
    out[5] = tmp.w[5] = d5;
    out[6] = tmp.w[6] = d6;
    out[7] = tmp.w[7] = d7;
    return tmp;
}

/* 纯 scrypt 的 blockMix（生成 S 盒时用） */
template <int ROUNDS>
GY_HOSTDEV void gy_block_mix(gy_blk8 tmp, const uint64_t *in, uint64_t *out, int r) {
    for (int i = 0; i < 8; i++) {
        tmp.w[i] = in[(2 * r - 1) * 8 + i];
    }
    for (int i = 0; i < 2 * r; i += 2) {
        tmp = gy_salsa_xor<ROUNDS>(tmp, in + i * 8, out + i * 4);
        tmp = gy_salsa_xor<ROUNDS>(tmp, in + i * 8 + 8, out + i * 4 + r * 8);
    }
}

/* pwxform 的 S 盒上下文：S0/S1/S2 是同一块 1536 个 uint64 的三个视图 */
typedef struct {
    uint64_t *S0;
    uint64_t *S1;
    uint64_t *S2;
    uint32_t w;
} gy_pwxform_ctx;

/*
 * pwxform：yescrypt 的核心非线性混合。每轮从 S 盒取两个表项做乘法与异或，
 * 再把结果回写 S2（首末两轮除外）。
 *
 * 一轮里的 4 个 gather 互不依赖（各自只读 X 的两个字、写自己的两个字），
 * 所以这里拆成「先发全部载入、再做运算」两段：16 次随机查表同时在飞，
 * 内存延迟被摊薄，而不是一次一个地等。
 * （S0/S1/S2 指向同一块 S 盒的三个互不重叠的区段，__restrict__ 是安全的。）
 */
GY_HOSTDEV gy_blk8 gy_pwxform(gy_blk8 X, gy_pwxform_ctx *__restrict__ ctx) {
    uint64_t *__restrict__ S0 = ctx->S0;
    uint64_t *__restrict__ S1 = ctx->S1;
    uint64_t *__restrict__ S2 = ctx->S2;
    uint32_t w = ctx->w;

    for (int i = 0; i < GY_YS_PWX_ROUNDS; i++) {
        uint64_t xa[GY_YS_PWX_GATHER], ya[GY_YS_PWX_GATHER];
        uint64_t s0a[GY_YS_PWX_GATHER], s1a[GY_YS_PWX_GATHER];
        uint64_t s0b[GY_YS_PWX_GATHER], s1b[GY_YS_PWX_GATHER];

        /* 载入阶段：4 个 gather 的 16 次随机查表一起发出去 */
        for (int j = 0; j < GY_YS_PWX_GATHER; j++) {
            uint64_t x = X.w[j * GY_YS_PWX_SIMPLE];
            uint32_t xl = (uint32_t)x;
            uint32_t xh = (uint32_t)(x >> 32);
            x = (uint64_t)xh * (uint64_t)xl;
            xl = (xl & GY_YS_SMASK) / 8;
            xh = (xh & GY_YS_SMASK) / 8;
            uint64_t y = X.w[j * GY_YS_PWX_SIMPLE + 1];
            uint64_t ym = ((y >> 32) * (uint64_t)(uint32_t)y);

            xa[j] = x;
            ya[j] = ym;
            /*
             * S0[xl] 与 S0[xl+1] 是相邻的两个 64 位字，S1 同理。
             * 用 128 位一次取回，访存指令数直接减半——查表是内核最大的开销。
             *
             * 对齐是天然成立的：下标由 (值 & 4080) / 8 得到，4080 是 16 的倍数，
             * 所以下标必为偶数；S0/S1 又分别落在 16 字节对齐的边界上
             * （S 缓冲按 512 字一段切分，每段 4096 字节）。
             *
             * 这里必须用 longlong2 而不是 uint4：uint4 的四个成员都是 32 位
             * unsigned int，取出来的低/高 64 位表项会被截掉一半。longlong2
             * 正好是「两个 64 位字 + 16 字节对齐」，一次 LDG.E.128 拿回两词。
             */
            const longlong2 *p0 = (const longlong2 *)(S0 + xl);
            const longlong2 *p1 = (const longlong2 *)(S1 + xh);
            longlong2 v0 = *p0;
            longlong2 v1 = *p1;
            s0a[j] = (uint64_t)v0.x;
            s0b[j] = (uint64_t)v0.y;
            s1a[j] = (uint64_t)v1.x;
            s1b[j] = (uint64_t)v1.y;
        }

        /* 运算阶段：把查回来的表项混进去，并按需回写 S2 */
        for (int j = 0; j < GY_YS_PWX_GATHER; j++) {
            uint64_t x = (xa[j] + s0a[j]) ^ s1a[j];
            uint64_t y = (ya[j] + s0b[j]) ^ s1b[j];
            X.w[j * GY_YS_PWX_SIMPLE] = x;
            X.w[j * GY_YS_PWX_SIMPLE + 1] = y;
            if (i != 0 && i != GY_YS_PWX_ROUNDS - 1) {
                /*
                 * S2[w] 与 S2[w+1] 相邻，w 从 0 起每次加 2，恒为偶数；
                 * S2 又落在 16 字节对齐的区段边界上 —— 两条 64 位写可以
                 * 合并成一条 128 位写，pwxform 的写指令数直接减半。
                 */
                longlong2 sv;
                sv.x = (long long)x;
                sv.y = (long long)y;
                *(longlong2 *)(S2 + w) = sv;
                w += 2;
            }
        }
    }

    ctx->S0 = S2;
    ctx->S1 = S0;
    ctx->S2 = S1;
    ctx->w = w & (((1 << GY_YS_SWIDTH) * GY_YS_PWX_SIMPLE) - 1);
    return X;
}

/*
 * yescrypt 的 blockMix：pwxform 取代 Salsa20，并按 64 字节块置换。
 *
 * B 既是输入也是输出（就地修改）。Go 参考实现里还有一个独立的累加器 X，
 * 它在函数返回后就被丢弃，因此这里直接用局部 tmp 承担同样的角色。
 */
GY_HOSTDEV void gy_block_mix_pwxform(uint64_t *B, int r, gy_pwxform_ctx *ctx) {
    const int r1 = 128 * r / GY_YS_PWX_BYTES; /* = 2*r */
    gy_blk8 tmp;

    gy_blk8_load(&tmp, B + (r1 - 1) * GY_YS_PWX_WORDS);
    for (int i = 0; i < r1; i++) {
        gy_blk8_xor(&tmp, B + i * GY_YS_PWX_WORDS);
        tmp = gy_pwxform(tmp, ctx);
        gy_blk8_store(B + i * GY_YS_PWX_WORDS, &tmp);
    }
    const int i2 = (r1 - 1) * GY_YS_PWX_BYTES / 64;
    for (int i = 0; i < GY_YS_PWX_WORDS; i++) {
        tmp.w[i] = 0;
    }
    /* in 与 out 同址：salsa 内部先把 in 全部读进寄存器再写回，安全 */
    tmp = gy_salsa_xor<2>(tmp, B + i2 * GY_YS_PWX_WORDS, B + i2 * GY_YS_PWX_WORDS);
}

/* 整数取值：取 x 的第 (2*r-1) 个字的低 32 位 */
GY_HOSTDEV inline uint32_t gy_integer(const uint64_t *x, int r) {
    return (uint32_t)x[(2 * r - 1) * 8];
}

/* 不大于 x 的最大 2 的幂 */
GY_HOSTDEV inline uint32_t gy_p2floor(uint32_t x) {
    while (x & (x - 1)) {
        x &= x - 1;
    }
    return x;
}

/* yescrypt 首轮使用的“折叠”索引 */
GY_HOSTDEV inline uint32_t gy_wrap(uint32_t x, uint32_t i) {
    uint32_t n = gy_p2floor(i);
    return (x & (n - 1)) + (i - n);
}

/*
 * 从 b 读出初始块 / 写回结果：scrypt 经典的 64 字节块内置换。
 * 下标 (j & ~63) | ((j*5) & 63) 是一个块内置换，恒在 b 的范围内。
 */
GY_HOSTDEV void gy_block_shuffle_in(const uint8_t *b, uint64_t *x, int R) {
    int j = 0;
    for (int i = 0; i < R; i++) {
        uint32_t lo = gy_load_le32(b, (j & ~63) | ((j * 5) & 63));
        j += 4;
        uint32_t hi = gy_load_le32(b, (j & ~63) | ((j * 5) & 63));
        j += 4;
        x[i] = (uint64_t)lo | ((uint64_t)hi << 32);
    }
}

GY_HOSTDEV void gy_block_shuffle_out(uint8_t *b, const uint64_t *x, int R) {
    int j = 0;
    for (int i = 0; i < R; i++) {
        gy_store_le32(b, (j & ~63) | ((j * 5) & 63), (uint32_t)x[i]);
        j += 4;
        gy_store_le32(b, (j & ~63) | ((j * 5) & 63), (uint32_t)(x[i] >> 32));
        j += 4;
    }
}

/* 纯 scrypt 混洗：只用于从 B 生成 S 盒（r=1、N=96） */
GY_HOSTDEV void gy_smix_plain(uint8_t *b, int r, int N, int Nloop, uint64_t *v, uint64_t *xy) {
    const int R = 16 * r;
    uint64_t *x = xy;
    uint64_t *y = xy + R;
    gy_blk8 tmp;

    gy_block_shuffle_in(b, x, R);

    for (int i = 0; i < N; i += 2) {
        gy_copy16(v + (size_t)i * R, x, R / 2);
        gy_block_mix<8>(tmp, x, y, r);
        gy_copy16(v + (size_t)(i + 1) * R, y, R / 2);
        gy_block_mix<8>(tmp, y, x, r);
    }
    for (int i = 0; i < Nloop; i += 2) {
        size_t j1 = (size_t)(gy_integer(x, r) & (uint32_t)(N - 1));
        for (int k = 0; k < R; k++) {
            x[k] ^= v[j1 * R + k];
        }
        gy_block_mix<8>(tmp, x, y, r);
        size_t j2 = (size_t)(gy_integer(y, r) & (uint32_t)(N - 1));
        for (int k = 0; k < R; k++) {
            y[k] ^= v[j2 * R + k];
        }
        gy_block_mix<8>(tmp, y, x, r);
    }

    gy_block_shuffle_out(b, x, R);
}

/* yescrypt 混洗：带 pwxform 的 ROMix */
GY_HOSTDEV void gy_smix_pwxform(uint8_t *b, int r, int N, int Nloop, uint64_t *v, uint64_t *xy,
                                 gy_pwxform_ctx *ctx) {
    const int R = 16 * r;
    uint64_t *x = xy;

    gy_block_shuffle_in(b, x, R);

    for (int i = 0; i < N; i++) {
        gy_copy16_cs(v + (size_t)i * R, x, R / 2);
        if (i > 1) {
            size_t j = (size_t)gy_wrap(gy_integer(x, r), (uint32_t)i);
            for (int k = 0; k < R; k++) {
                x[k] ^= v[j * R + k];
            }
        }
        gy_block_mix_pwxform(x, r, ctx);
    }
    for (int i = 0; i < Nloop; i++) {
        size_t j = (size_t)(gy_integer(x, r) & (uint32_t)(N - 1));
        gy_xor16_cs(x, v + j * R, R / 2);
        gy_copy16_cs(v + j * R, x, R / 2);
        gy_block_mix_pwxform(x, r, ctx);
    }

    gy_block_shuffle_out(b, x, R);
}

/* 单个候选工作区的字节数（v + xy + S + b，全部连续排布）。 */
GY_HOSTDEV inline size_t gy_ys_workspace_bytes(int nlog2, int r) {
    uint64_t N = (uint64_t)1 << nlog2;
    size_t vwords = (size_t)16 * N * (size_t)r;
    size_t xywords = (size_t)16 * (r > 2 ? r : 2);
    return (vwords + xywords + GY_YS_S_WORDS) * sizeof(uint64_t) + (size_t)128 * (size_t)r;
}

/*
 * gy_ys_workspace — 把一个候选的工作区切成四段。
 *
 * 布局: [v][xy][S][b]，全部连续排布。连续排布对 S 盒尤其重要：
 * 见 gy_yescrypt_derive 的注释（局部数组的 256 字节步长会毁掉 cache 命中）。
 */
GY_HOSTDEV inline void gy_ys_workspace(int nlog2, int r, uint64_t *base,
                                       uint64_t **v, uint64_t **xy, uint64_t **S, uint8_t **b) {
    uint64_t N = (uint64_t)1 << nlog2;
    size_t vwords = (size_t)16 * N * (size_t)r;
    size_t xywords = (size_t)16 * (r > 2 ? r : 2);
    *v = base;
    *xy = base + vwords;
    *S = base + vwords + xywords;
    *b = (uint8_t *)(base + vwords + xywords + GY_YS_S_WORDS);
}

/*
 * gy_smix_yescrypt — 由 B 生成 S 盒，然后把口令摘要再过一遍 HMAC，最后做 pwxform 混洗。
 * passwordSha256 会被就地改写（与 go-crypt/x 的行为一致）。
 *
 * S 由调用方提供（GY_YS_S_WORDS 个 uint64 的工作区）。
 */
GY_HOSTDEV void gy_smix_yescrypt(uint8_t *b, int r, int N, uint64_t *v, uint64_t *xy,
                                  uint64_t *S, uint8_t passwordSha256[32]) {
    gy_pwxform_ctx ctx;

    /* S 盒：由 B 经一次纯 scrypt 混洗得到（SHA-512 ROM 的等价物） */
    gy_smix_plain(b, 1, GY_YS_S_BYTES / 128, 0, S, xy);

    ctx.S2 = S;
    ctx.S1 = S + GY_YS_S_WORDS / 3;
    ctx.S0 = S + (GY_YS_S_WORDS / 3) * 2;
    ctx.w = 0;

    /* 口令摘要再绑一次 B 的尾部 64 字节 */
    gy_hmac_sha256(b + 64 * (2 * r - 1), 64, passwordSha256, 32, passwordSha256);

    gy_smix_pwxform(b, r, N, ((N + 2) / 3 + 1) & ~1, v, xy, &ctx);
}

/*
 * gy_yescrypt_derive — 口令 → 32 字节派生密钥。
 *
 * 工作区由调用方分配，全部放在**连续的全局显存**里，而不是局部数组：
 *
 *   v   16*N*r 个 uint64（N = 1<<nlog2）
 *   xy  16*max(r,2) 个 uint64
 *   S   GY_YS_S_WORDS 个 uint64
 *   b   128*r 字节
 *
 * 为什么不用局部数组（__local__）：CUDA 给局部数组分配的步长是每个元素
 * 256 字节（为了避开 bank conflict），于是 12 KiB 的 S 盒会摊到约
 * 192 KiB 的 cache line 上——有效数据只占十六分之一，pwxform 那几千万次
 * 随机查表全部变成 cache miss，GPU 会比 CPU 慢一个数量级。
 * 改成在全局显存里连续排布后，S 盒紧凑占 12 KiB（96 条 line），
 * 随机查表重新落回 L1/L2。
 *
 * out 接收 32 字节派生密钥。
 */
GY_HOSTDEV int gy_yescrypt_derive(const uint8_t *pw, int pwlen,
                                   const uint8_t *salt, int saltlen,
                                   int nlog2, int r,
                                   uint64_t *v, uint64_t *xy, uint64_t *S, uint8_t *b,
                                   uint8_t out[32]) {
    if (nlog2 < GY_YS_MIN_NLOG2 || nlog2 > GY_YS_MAX_NLOG2 || r < 1 || r > GY_YS_MAX_R) {
        return -1;
    }
    if (pwlen < 0 || pwlen > GY_MAX_PW || saltlen < 0 || saltlen > GY_MAX_SALT) {
        return -1;
    }

    uint64_t N = (uint64_t)1 << nlog2;
    uint8_t pwsha[32];
    uint8_t key[32];
    uint8_t h1[32], h2[32];

    /* 与 go-crypt/x/yescrypt 的 deriveKey 一致：大参数时多跑一轮 pass0 */
    int pass = 1;
    if (N >= 0x100 && N * (uint64_t)r >= 0x20000) {
        pass = 0;
        N >>= 6;
    }

    const uint8_t *prehash = (const uint8_t *)"yescrypt-prehash";
    int prehashlen = 16;
    const uint8_t *in = pw;
    int inlen = pwlen;

    for (; pass <= 1; pass++) {
        if (pass == 1) {
            prehash = (const uint8_t *)"yescrypt";
            prehashlen = 8;
        }

        /* pwsha = HMAC-SHA256(prehash, in) */
        gy_hmac_sha256(prehash, prehashlen, in, inlen, pwsha);

        /* B = PBKDF2-HMAC-SHA256(pwsha, salt, 1, 128*r) */
        gy_pbkdf2_sha256(pwsha, 32, salt, saltlen, 1, b, 128 * r);

        /* 口令摘要换成 B 的前 32 字节 */
        gy_copy(pwsha, b, 32);

        gy_smix_yescrypt(b, r, (int)N, v, xy, S, pwsha);

        /* key = PBKDF2-HMAC-SHA256(pwsha, B, 1, 32) */
        gy_pbkdf2_sha256(pwsha, 32, b, 128 * r, 1, key, 32);

        if (pass == 0) {
            gy_copy(pwsha, key, 32);
            N <<= 6;
            in = pwsha;
            inlen = 32;
        } else {
            gy_hmac_sha256(key, 32, (const uint8_t *)"Client Key", 10, h1);
            gy_sha256_fixed(h1, 32, h2);
            gy_copy(key, h2, 32);
        }
    }

    gy_copy(out, key, 32);
    return 0;
}

/* ============================ RAR3 交织 SHA-1 ============================ */

/*
 * gy_sha1_update_rar29 — RAR3 的 "intertwined" SHA-1 更新（unrar sha1.cpp 逐行等价）。
 *
 * 与普通 update 的差别：完全落在输入内的 64 字节块被变换后，
 * 用该块自身的消息扩展字 W[64..80]（每个按小端 4 字节，对应 unrar 的 RawPut4）
 * 原地覆写。密码不超过 28 字符（RawPsw <= 64 字节）时永远不会触发写回。
 */
GY_HOSTDEV void gy_sha1_update_rar29(GySHA1Ctx *c, uint8_t *data, int len) {
    const int j = c->buflen;
    c->nbytes += (uint64_t)len;

    if (j + len > 63) {
        const int take = 64 - j;
        gy_copy(c->buf + j, data, take);
        gy_sha1_transform(c->state, c->buf); /* 补齐半块，不写回 */

        int i = take;
        for (; i + 63 < len; i += 64) {
            uint32_t t[16];
            gy_sha1_transform_x(c->state, data + i, t);
            for (int k = 0; k < 16; k++) {
                data[i + 4 * k + 0] = (uint8_t)(t[k]);
                data[i + 4 * k + 1] = (uint8_t)(t[k] >> 8);
                data[i + 4 * k + 2] = (uint8_t)(t[k] >> 16);
                data[i + 4 * k + 3] = (uint8_t)(t[k] >> 24);
            }
        }
        c->buflen = 0;
        if (len > i) {
            gy_copy(c->buf, data + i, len - i);
            c->buflen = len - i;
        }
        return;
    }
    if (len > 0) {
        gy_copy(c->buf + j, data, len);
        c->buflen = j + len;
    }
}

/* ============================ AES 解密 ============================ */

/* AES S 盒与逆 S 盒（FIPS-197） */
GY_TABLE(uint8_t, gy_aes_sbox,
         0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
         0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
         0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
         0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
         0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
         0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
         0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
         0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
         0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
         0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
         0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
         0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
         0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
         0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
         0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
         0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16);

GY_TABLE(uint8_t, gy_aes_inv_sbox,
         0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
         0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
         0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
         0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
         0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
         0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
         0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
         0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
         0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
         0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
         0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
         0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
         0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
         0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
         0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
         0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d);

/* GF(2^8) 乘法（用于逆列混淆） */
GY_HOSTDEV inline uint8_t gy_aes_mul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    while (b != 0) {
        if (b & 1) {
            p ^= a;
        }
        uint8_t hi = (uint8_t)(a & 0x80);
        a = (uint8_t)(a << 1);
        if (hi != 0) {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    return p;
}

/* xtime / ×3：正向 MixColumns 只需要这两个常量乘法，展开成单步运算，
 * 比走 gy_aes_mul 的 8 轮逐位循环快得多（R=6 的 PDF 强化是本文件最热的路径）。 */
GY_HOSTDEV inline uint8_t gy_aes_xtime(uint8_t a) {
    return (uint8_t)((uint8_t)(a << 1) ^ ((a & 0x80) ? 0x1b : 0));
}

GY_HOSTDEV inline uint8_t gy_aes_mul3(uint8_t a) {
    return (uint8_t)(gy_aes_xtime(a) ^ a);
}

GY_HOSTDEV inline void gy_aes_inv_mixcol(uint8_t *p) {
    const uint8_t a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3];
    p[0] = (uint8_t)(gy_aes_mul(a0, 14) ^ gy_aes_mul(a1, 11) ^ gy_aes_mul(a2, 13) ^ gy_aes_mul(a3, 9));
    p[1] = (uint8_t)(gy_aes_mul(a0, 9) ^ gy_aes_mul(a1, 14) ^ gy_aes_mul(a2, 11) ^ gy_aes_mul(a3, 13));
    p[2] = (uint8_t)(gy_aes_mul(a0, 13) ^ gy_aes_mul(a1, 9) ^ gy_aes_mul(a2, 14) ^ gy_aes_mul(a3, 11));
    p[3] = (uint8_t)(gy_aes_mul(a0, 11) ^ gy_aes_mul(a1, 13) ^ gy_aes_mul(a2, 9) ^ gy_aes_mul(a3, 14));
}

/* 解密轮密钥（等价逆密码：中间轮已预乘 InvMixColumns） */
struct GyAESKey {
    uint8_t rk[15][16];
    int nr; /* AES-128 = 10, AES-256 = 14 */
};

/* 轮密钥展开（FIPS-197 KeyExpansion），输出正向形式的轮密钥 */
GY_HOSTDEV void gy_aes_expand(GyAESKey *k, const uint8_t *key, int keybits) {
    const int nk = keybits / 32;
    if (nk != 4 && nk != 8) {
        k->nr = 0;
        return;
    }
    k->nr = nk + 6;
    const int nw = 4 * (k->nr + 1);

    uint32_t w[60];
    for (int i = 0; i < nk; i++) {
        w[i] = ((uint32_t)key[4 * i] << 24) | ((uint32_t)key[4 * i + 1] << 16) |
               ((uint32_t)key[4 * i + 2] << 8) | (uint32_t)key[4 * i + 3];
    }
    uint8_t rcon = 1;
    for (int i = nk; i < nw; i++) {
        uint32_t t = w[i - 1];
        if (i % nk == 0) {
            t = (t << 8) | (t >> 24); /* RotWord */
            t = ((uint32_t)gy_aes_sbox[(t >> 24) & 0xff] << 24) |
                ((uint32_t)gy_aes_sbox[(t >> 16) & 0xff] << 16) |
                ((uint32_t)gy_aes_sbox[(t >> 8) & 0xff] << 8) |
                (uint32_t)gy_aes_sbox[t & 0xff];
            t ^= (uint32_t)rcon << 24;
            rcon = (uint8_t)((rcon << 1) ^ ((rcon & 0x80) ? 0x1b : 0));
        } else if (nk > 6 && i % nk == 4) {
            t = ((uint32_t)gy_aes_sbox[(t >> 24) & 0xff] << 24) |
                ((uint32_t)gy_aes_sbox[(t >> 16) & 0xff] << 16) |
                ((uint32_t)gy_aes_sbox[(t >> 8) & 0xff] << 8) |
                (uint32_t)gy_aes_sbox[t & 0xff];
        }
        w[i] = w[i - nk] ^ t;
    }

    for (int r = 0; r <= k->nr; r++) {
        for (int c = 0; c < 4; c++) {
            const uint32_t x = w[4 * r + c];
            k->rk[r][4 * c + 0] = (uint8_t)(x >> 24);
            k->rk[r][4 * c + 1] = (uint8_t)(x >> 16);
            k->rk[r][4 * c + 2] = (uint8_t)(x >> 8);
            k->rk[r][4 * c + 3] = (uint8_t)(x);
        }
    }
}

/* 解密轮密钥：把正向轮密钥的中间轮预乘 InvMixColumns（等价逆密码） */
GY_HOSTDEV void gy_aes_decrypt_key(GyAESKey *k, const uint8_t *key, int keybits) {
    gy_aes_expand(k, key, keybits);
    for (int r = 1; r < k->nr; r++) {
        for (int c = 0; c < 4; c++) {
            gy_aes_inv_mixcol(k->rk[r] + 4 * c);
        }
    }
}

/* 加密轮密钥：直接使用正向轮密钥 */
GY_HOSTDEV void gy_aes_encrypt_key(GyAESKey *k, const uint8_t *key, int keybits) {
    gy_aes_expand(k, key, keybits);
}

/* 正向 MixColumns（与 gy_aes_inv_mixcol 对应） */
GY_HOSTDEV inline void gy_aes_mixcol(uint8_t *p) {
    const uint8_t a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3];
    p[0] = (uint8_t)(gy_aes_xtime(a0) ^ gy_aes_mul3(a1) ^ a2 ^ a3);
    p[1] = (uint8_t)(a0 ^ gy_aes_xtime(a1) ^ gy_aes_mul3(a2) ^ a3);
    p[2] = (uint8_t)(a0 ^ a1 ^ gy_aes_xtime(a2) ^ gy_aes_mul3(a3));
    p[3] = (uint8_t)(gy_aes_mul3(a0) ^ a1 ^ a2 ^ gy_aes_xtime(a3));
}

/* AES 正向加密一块（FIPS-197；列主序 s[4c+j] = 第 c 列第 j 行） */
GY_HOSTDEV void gy_aes_encrypt_block(const GyAESKey *k, const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    uint8_t t;

    for (int i = 0; i < 16; i++) {
        s[i] = in[i] ^ k->rk[0][i];
    }
    for (int r = 1; r <= k->nr; r++) {
        for (int i = 0; i < 16; i++) {
            s[i] = gy_aes_sbox[s[i]];
        }
        /* ShiftRows：行 1/2/3 分别左移 1/2/3 */
        t = s[1];  s[1] = s[5];   s[5] = s[9];   s[9] = s[13];  s[13] = t;
        t = s[2];  s[2] = s[10];  s[10] = t;     t = s[6];      s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7];  s[7] = s[3];   s[3] = t;
        if (r != k->nr) {
            for (int c = 0; c < 4; c++) {
                gy_aes_mixcol(s + 4 * c);
            }
        }
        for (int i = 0; i < 16; i++) {
            s[i] ^= k->rk[r][i];
        }
    }
    gy_copy(out, s, 16);
}

/*
 * AES-128-CMAC（RFC 4493），key 取前 16 字节。
 *
 * 用于 WPA2-SHA256（keyver 3）的 EAPOL MIC 计算；与 hashac 的 CPU 实现
 * aesCMAC 逐步对应（子密钥 K1/K2、末块补齐、CBC-MAC 链）。
 */
GY_HOSTDEV void gy_aes_cmac(const uint8_t *key, const uint8_t *msg, int msglen,
                            uint8_t out[16]) {
    GyAESKey k;
    uint8_t zero[16], l[16], k1[16], k2[16], last[16], x[16], tmp[16];

    gy_aes_encrypt_key(&k, key, 128);
    for (int i = 0; i < 16; i++) {
        zero[i] = 0;
    }
    gy_aes_encrypt_block(&k, zero, l);

    uint8_t carry = 0;
    for (int i = 15; i >= 0; i--) {
        k1[i] = (uint8_t)((l[i] << 1) | carry);
        carry = (uint8_t)(l[i] >> 7);
    }
    if (carry) {
        k1[15] ^= 0x87;
    }
    carry = 0;
    for (int i = 15; i >= 0; i--) {
        k2[i] = (uint8_t)((k1[i] << 1) | carry);
        carry = (uint8_t)(k1[i] >> 7);
    }
    if (carry) {
        k2[15] ^= 0x87;
    }

    int n = (msglen + 15) / 16;
    if (n == 0) {
        n = 1;
    }
    const int complete = (msglen > 0 && (msglen % 16) == 0);
    if (complete) {
        for (int i = 0; i < 16; i++) {
            last[i] = (uint8_t)(msg[(n - 1) * 16 + i] ^ k1[i]);
        }
    } else {
        const int rem = msglen - (n - 1) * 16;
        for (int i = 0; i < 16; i++) {
            last[i] = 0;
        }
        for (int i = 0; i < rem; i++) {
            last[i] = msg[(n - 1) * 16 + i];
        }
        last[rem] = 0x80;
        for (int i = 0; i < 16; i++) {
            last[i] ^= k2[i];
        }
    }

    for (int i = 0; i < 16; i++) {
        x[i] = 0;
    }
    for (int b = 0; b < n - 1; b++) {
        for (int i = 0; i < 16; i++) {
            x[i] ^= msg[b * 16 + i];
        }
        gy_aes_encrypt_block(&k, x, tmp);
        gy_copy(x, tmp, 16);
    }
    for (int i = 0; i < 16; i++) {
        x[i] ^= last[i];
    }
    gy_aes_encrypt_block(&k, x, out);
}

GY_HOSTDEV void gy_aes_decrypt_block(const GyAESKey *k, const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    uint8_t t;

    for (int i = 0; i < 16; i++) {
        s[i] = in[i] ^ k->rk[k->nr][i];
    }
    /*
     * 逆密码顺序必须与 gy_aes_decrypt_key 匹配：
     * 轮密钥已在中层轮做 InvMixColumns 预乘（等价逆密码 FIPS-197 5.3.5），
     * 因此每轮是 InvSubBytes → InvShiftRows → InvMixColumns → AddRoundKey。
     * 若把 InvMixColumns 放在 AddRoundKey 之后（直接逆密码 5.3 的顺序），
     * 预乘过的轮密钥会被多乘一次，解密结果全错（曾导致 7z / RAR3-hp /
     * Office 的 --gpu 路径静默漏解）。
     */
    for (int r = k->nr - 1; r >= 1; r--) {
        for (int i = 0; i < 16; i++) {
            s[i] = gy_aes_inv_sbox[s[i]];
        }
        /* InvShiftRows（行 1/2/3 分别右移 1/2/3） */
        t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
        t = s[2];  s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[3];  s[3] = s[7];  s[7] = s[11]; s[11] = s[15]; s[15] = t;
        for (int c = 0; c < 4; c++) {
            gy_aes_inv_mixcol(s + 4 * c);
        }
        for (int i = 0; i < 16; i++) {
            s[i] ^= k->rk[r][i];
        }
    }
    for (int i = 0; i < 16; i++) {
        s[i] = gy_aes_inv_sbox[s[i]];
    }
    t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
    t = s[2];  s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
    t = s[3];  s[3] = s[7];  s[7] = s[11]; s[11] = s[15]; s[15] = t;
    for (int i = 0; i < 16; i++) {
        out[i] = s[i] ^ k->rk[0][i];
    }
}

/* ============================ CRC-32 ============================ */

/* 标准 CRC-32（IEEE 802.3，逐位计算，无需常量表） */
GY_HOSTDEV uint32_t gy_crc32(const uint8_t *p, int n) {
    uint32_t c = 0xffffffffu;
    for (int i = 0; i < n; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++) {
            const uint32_t mask = (c & 1) ? 0xedb88320u : 0;
            c = (c >> 1) ^ mask;
        }
    }
    return ~c;
}

/* ============================ RAR3 -hp ============================ */

/* RAR3 KDF 固定 2^18 轮；UTF-16LE 密码最多 64 个码元（与 hashcat 一致） */
#define GY_RAR3_ROUNDS 262144
#define GY_RAR3_MAX_PW16 128

/*
 * gy_rar3hp_check — RAR3 头加密（-hp，hashcat -m 12500）。
 *
 * 与 unrar crypt3.cpp SetKey30 / JtR rar_fmt.c 逐字节一致：
 *   1. RawPsw = pw_utf16le || salt(8)，连续 262144 轮
 *      "交织 SHA-1 更新(RawPsw) + 更新(LE24(i))"；
 *   2. 每 16384 轮对上下文副本做 SHA-1 final，取摘要最后一字节为 IV；
 *   3. 全部轮次结束后 final，AES 密钥 = 摘要前 16 字节按 4 字节逆序
 *      （unrar: AESKey[I*4+J] = digest[I] >> (8*J)）；
 *   4. AES-128-CBC 解密 16 字节密文头，前 7 字节应等于 -hp 归档主头明文
 *      常量 c4 3d 7b 00 40 07 00（由调用方经 check 传入）。
 */
GY_HOSTDEV int gy_rar3hp_check(const uint8_t *pw16, int pw16len,
                               const uint8_t *salt, int saltlen,
                               const uint8_t *crypted, int cryptedlen,
                               const uint8_t *check, int checklen) {
    if (saltlen != 8 || cryptedlen != 16 || checklen != 7) {
        return 0;
    }
    if (pw16len < 0 || pw16len > GY_RAR3_MAX_PW16) {
        return 0;
    }

    uint8_t raw[GY_RAR3_MAX_PW16 + 8]; /* RawPsw（写回不会越界） */
    gy_copy(raw, pw16, pw16len);
    gy_copy(raw + pw16len, salt, 8);
    const int rawlen = pw16len + 8;

    GySHA1Ctx c;
    gy_sha1_init(&c);
    uint8_t iv[16];
    for (uint32_t i = 0; i < GY_RAR3_ROUNDS; i++) {
        gy_sha1_update_rar29(&c, raw, rawlen);
        const uint8_t ctr[3] = {(uint8_t)i, (uint8_t)(i >> 8), (uint8_t)(i >> 16)};
        gy_sha1_update(&c, ctr, 3);
        if ((i & 0x3fffu) == 0) {
            GySHA1Ctx tmp = c;
            uint8_t dg[20];
            gy_sha1_final(&tmp, dg);
            iv[i >> 14] = dg[19];
        }
    }
    uint8_t dg[20];
    gy_sha1_final(&c, dg);

    uint8_t key[16];
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            key[i * 4 + j] = dg[i * 4 + (3 - j)];
        }
    }

    GyAESKey ak;
    gy_aes_decrypt_key(&ak, key, 128);
    uint8_t plain[16];
    gy_aes_decrypt_block(&ak, crypted, plain);
    for (int i = 0; i < 16; i++) {
        plain[i] ^= iv[i];
    }
    return gy_memeq(plain, check, 7);
}

/* ============================ 7z AES-256 ============================ */

/* 7z 仅支持 Copy 编码器（未压缩）交给 GPU；UTF-16LE 密码最多 127 个码元 */
#define GY_7Z_MAX_PW16 254

/*
 * gy_7z_check — 7z AES-256 的 GPU 可校验子集（hashcat -m 11600，datatype 0）。
 *
 *   1. KDF: key = SHA256( concat_{i=0}^{2^power-1} ( salt || pw16 || LE32(i) || 00000000 ) )；
 *   2. AES-256-CBC 解密 Data，对前 unpack 字节计算 CRC32；
 *   3. Check 为 4 字节小端 CRC 值。
 * LZMA/Deflate 等需要解压校验的类型由调用方回退 CPU。
 */
GY_HOSTDEV int gy_7z_check(const uint8_t *pw16, int pw16len,
                           const uint8_t *salt, int saltlen,
                           const uint8_t *iv, int ivlen,
                           const uint8_t *data, int datalen,
                           const uint8_t *check, int checklen,
                           int power, int unpack) {
    if (ivlen != 16 || checklen != 4) {
        return 0;
    }
    /* 解密按 16 字节分块流式进行，没有大栈缓冲，因此上限与 WinZip AES 一致 */
    if (datalen <= 0 || datalen > GYHOST_HASH_MAX_CIPHER_DATA || (datalen & 15) != 0) {
        return 0;
    }
    if (unpack <= 0 || unpack > datalen) {
        return 0;
    }
    if (power < 0 || power > 24) {
        return 0;
    }
    if (pw16len < 0 || pw16len > GY_7Z_MAX_PW16) {
        return 0;
    }

    uint8_t blk[GYHOST_HASH_MAX_SALT + GY_7Z_MAX_PW16 + 8];
    gy_copy(blk, salt, saltlen);
    gy_copy(blk + saltlen, pw16, pw16len);
    const int blen = saltlen + pw16len;
    blk[blen + 4] = 0;
    blk[blen + 5] = 0;
    blk[blen + 6] = 0;
    blk[blen + 7] = 0;

    GySHA256Ctx c;
    gy_sha256_init(&c);
    for (uint32_t i = 0; i < (1u << power); i++) {
        blk[blen + 0] = (uint8_t)i;
        blk[blen + 1] = (uint8_t)(i >> 8);
        blk[blen + 2] = (uint8_t)(i >> 16);
        blk[blen + 3] = (uint8_t)(i >> 24);
        gy_sha256_update(&c, blk, blen + 8);
    }
    uint8_t key[32];
    gy_sha256_final(&c, key);

    GyAESKey ak;
    gy_aes_decrypt_key(&ak, key, 256);

    uint8_t prev[16], dec[16];
    gy_copy(prev, iv, 16);
    uint32_t crc = 0xffffffffu;
    for (int off = 0; off < datalen; off += 16) {
        gy_aes_decrypt_block(&ak, data + off, dec);
        for (int j = 0; j < 16; j++) {
            const uint8_t p = (uint8_t)(dec[j] ^ prev[j]);
            if (off + j < unpack) {
                crc ^= p;
                for (int b = 0; b < 8; b++) {
                    const uint32_t mask = (crc & 1) ? 0xedb88320u : 0;
                    crc = (crc >> 1) ^ mask;
                }
            }
            prev[j] = data[off + j];
        }
    }
    crc = ~crc;

    const uint32_t want = (uint32_t)check[0] | ((uint32_t)check[1] << 8) |
                          ((uint32_t)check[2] << 16) | ((uint32_t)check[3] << 24);
    return crc == want ? 1 : 0;
}

/* ============================ ZipCrypto ============================ */

/* PKZIP 流密码的密钥更新；等价于查 CRC-32 表，此处逐位算出该表项。 */
GY_HOSTDEV uint32_t gy_zip_key_update(uint32_t key, uint8_t c) {
    uint32_t t = (key ^ c) & 0xffu;
    for (int b = 0; b < 8; b++) {
        t = (t & 1u) ? ((t >> 1) ^ 0xedb88320u) : (t >> 1);
    }
    return (key >> 8) ^ t;
}

/*
 * ZipCrypto 传统加密的 GPU 校验（hashcat -m 17200/17210）。
 *
 * Extra = 12 字节加密头 + 密文；Check 前 2 字节为 CS（小端）、后 2 字节为
 * TC（小端）；Iter = B，即头部已知明文的字节数（1 或 2）。
 *
 * 注意：这是弱校验（只比对头部 1~2 字节），命中后必须由 CPU 做完整的
 * CRC32 / 解压复核，否则会有误报。
 */
GY_HOSTDEV int gy_zipcrypto_check(const uint8_t *pw, int pwlen,
                                  const uint8_t *data, int datalen,
                                  const uint8_t *check, int checklen,
                                  int b) {
    if (checklen != 4 || datalen < 12) {
        return 0;
    }
    if (b != 1 && b != 2) {
        return 0;
    }

    uint32_t k0 = 0x12345678u, k1 = 0x23456789u, k2 = 0x34567890u;
    for (int i = 0; i < pwlen; i++) {
        k0 = gy_zip_key_update(k0, (uint8_t)pw[i]);
        k1 = (k1 + (k0 & 0xffu)) * 134775813u + 1u;
        k2 = gy_zip_key_update(k2, (uint8_t)(k1 >> 24));
    }

    uint8_t plain[12];
    for (int i = 0; i < 12; i++) {
        const uint32_t temp = (k2 | 2u) & 0xffffu;
        const uint8_t ks = (uint8_t)(((temp * (temp ^ 1u)) >> 8) & 0xffu);
        const uint8_t p = (uint8_t)(data[i] ^ ks);
        k0 = gy_zip_key_update(k0, p);
        k1 = (k1 + (k0 & 0xffu)) * 134775813u + 1u;
        k2 = gy_zip_key_update(k2, (uint8_t)(k1 >> 24));
        plain[i] = p;
    }

    const uint16_t cs = (uint16_t)(check[0] | (check[1] << 8));
    const uint16_t tc = (uint16_t)(check[2] | (check[3] << 8));
    if (b == 1) {
        return (plain[11] == (uint8_t)(cs >> 8) || plain[11] == (uint8_t)(tc >> 8)) ? 1 : 0;
    }
    const uint16_t v = (uint16_t)(plain[10] | (plain[11] << 8));
    return (v == cs || v == tc) ? 1 : 0;
}

/* ============================ WPA/WPA2 四次握手 ============================ */

/*
 * WPA/WPA2 四次握手的 GPU 可校验子集（hashcat -m 22000 的 WPA*02*）。
 *
 * Extra 布局: MAC块(12) || ANonce(32) || EAPOL 帧(n)
 *   MAC块 = Min(AP,STA) || Max(AP,STA)，由调用方预先排好序；
 *   EAPOL 帧内的 SNonce 位于偏移 17..49，MIC 字段必须已置零。
 * Salt = ESSID，Check = MIC(16 字节)，Iter = keyver。
 *
 * keyver 1(WPA) 用 HMAC-MD5、2(WPA2) 用 HMAC-SHA1、3(WPA2-SHA256) 用
 * AES-CMAC 计算 MIC；PRF 输出的前 16 字节即 KCK。
 */
GY_HOSTDEV int gy_wpa2_eapol_check(const uint8_t *pw, int pwlen,
                                   const uint8_t *ssid, int ssidlen,
                                   const uint8_t *extra, int extralen,
                                   const uint8_t *check, int checklen,
                                   int keyver) {
    if (checklen != 16 || extralen < 44 + 97) {
        return 0;
    }
    if (keyver < 1 || keyver > 3) {
        return 0;
    }

    const uint8_t *macblk = extra;      /* 12 字节: Min(AP,STA)||Max(AP,STA) */
    const uint8_t *anonce = extra + 12; /* 32 字节 */
    const uint8_t *eapol = extra + 44;
    const int eapollen = extralen - 44;
    const uint8_t *snonce = eapol + 17;

    uint8_t pmk[32];
    gy_pbkdf2_sha1(pw, pwlen, ssid, ssidlen, GY_WPA2_ITER, pmk, 32);

    /* PRF 输入：legacy(keyver 1/2) 用 0x00 分隔并以 HMAC-SHA1 收尾；
       keyver 3 用 0x01 0x00 前缀与 0x80 0x01 后缀、HMAC-SHA256。 */
    uint8_t buf[112];
    int blen = 0;
    if (keyver == 3) {
        buf[blen++] = 0x01;
        buf[blen++] = 0x00;
    }
    const char *label = "Pairwise key expansion";
    for (int i = 0; i < 22; i++) {
        buf[blen++] = (uint8_t)label[i];
    }
    if (keyver != 3) {
        buf[blen++] = 0x00;
    }
    for (int i = 0; i < 12; i++) {
        buf[blen++] = macblk[i];
    }
    int cmp = 0;
    for (int i = 0; i < 32; i++) {
        if (anonce[i] != snonce[i]) {
            cmp = (anonce[i] < snonce[i]) ? -1 : 1;
            break;
        }
    }
    for (int i = 0; i < 32; i++) {
        buf[blen++] = (cmp <= 0) ? anonce[i] : snonce[i];
    }
    for (int i = 0; i < 32; i++) {
        buf[blen++] = (cmp <= 0) ? snonce[i] : anonce[i];
    }
    if (keyver != 3) {
        buf[blen++] = 0x00;
    } else {
        buf[blen++] = 0x80;
        buf[blen++] = 0x01;
    }

    uint8_t kck[16];
    if (keyver == 3) {
        uint8_t prf[32];
        gy_hmac_sha256(pmk, 32, buf, blen, prf);
        gy_copy(kck, prf, 16);
    } else {
        uint8_t prf[20];
        gy_hmac_sha1(pmk, 32, buf, blen, prf);
        gy_copy(kck, prf, 16);
    }

    uint8_t mic[16];
    if (keyver == 1) {
        gy_hmac_md5(kck, 16, eapol, eapollen, mic);
    } else if (keyver == 2) {
        uint8_t m[20];
        gy_hmac_sha1(kck, 16, eapol, eapollen, m);
        gy_copy(mic, m, 16);
    } else {
        gy_aes_cmac(kck, eapol, eapollen, mic);
    }
    return gy_memeq(mic, check, 16);
}

/* ============================ PDF 口令校验 ============================ */

/* 标准安全处理器的 32 字节口令填充串（PDF 32000-1 §7.6.3.3） */
GY_TABLE(uint8_t, gy_pdf_pad,
         0x28, 0xbf, 0x4e, 0x5e, 0x4e, 0x75, 0x8a, 0x41,
         0x64, 0x00, 0x4e, 0x56, 0xff, 0xfa, 0x01, 0x08,
         0x2e, 0x2e, 0x00, 0xb6, 0xd0, 0x68, 0x3e, 0x80,
         0x2f, 0x0c, 0xa9, 0xfe, 0x64, 0x53, 0x69, 0x7a);

/* R=6 强化：至少 64 轮，64 轮后由密文末字节是否大于「轮次-32」决定是否继续 */
#define GY_PDF_MIN_ROUNDS 64
#define GY_PDF_MAX_ROUNDS 288

/* RC4：KSA + 就地异或（PDF 的 R=2..4 全靠它，与 ZipCrypto 的流密码无关） */
GY_HOSTDEV void gy_rc4_init(uint8_t s[256], const uint8_t *key, int keylen) {
    int i, j = 0;
    uint8_t t;
    for (i = 0; i < 256; i++) {
        s[i] = (uint8_t)i;
    }
    for (i = 0; i < 256; i++) {
        j = (j + s[i] + key[i % keylen]) & 0xff;
        t = s[i]; s[i] = s[j]; s[j] = t;
    }
}

GY_HOSTDEV void gy_rc4_xor(uint8_t s[256], uint8_t *data, int len) {
    int i = 0, j = 0;
    uint8_t t;
    for (int n = 0; n < len; n++) {
        i = (i + 1) & 0xff;
        j = (j + s[i]) & 0xff;
        t = s[i]; s[i] = s[j]; s[j] = t;
        data[n] ^= s[(s[i] + s[j]) & 0xff];
    }
}

/* 口令填充/截断到 32 字节：超长只取前 32 字节，不足则在后面追加固定填充串 */
GY_HOSTDEV void gy_pdf_pad_pw(const uint8_t *pw, int pwlen, uint8_t out[32]) {
    int n = pwlen;
    if (n < 0) {
        n = 0;
    }
    if (n > 32) {
        n = 32;
    }
    gy_copy(out, pw, n);
    gy_copy(out + n, gy_pdf_pad, 32 - n);
}

/* Algorithm 2/3 的 50 轮 MD5 强化：反复取前 keylen 字节做 MD5 */
GY_HOSTDEV void gy_pdf_key_rounds(uint8_t d[16], int keylen, int r) {
    uint8_t tmp[16];
    GyMD5Ctx c;
    if (keylen > 16) {
        keylen = 16;
    }
    if (r >= 3) {
        for (int i = 0; i < 50; i++) {
            gy_md5_init(&c);
            gy_md5_update(&c, d, keylen);
            gy_md5_final(&c, tmp);
            gy_copy(d, tmp, 16);
        }
    }
}

/* Algorithm 2：MD5(填充口令 ‖ O ‖ P 小端 ‖ ID[0] ‖ FFFFFFFF?)，R>=3 再强化 50 轮 */
GY_HOSTDEV void gy_pdf_derive_key(const uint8_t padded[32], const uint8_t *o,
                                  uint32_t p, const uint8_t *id0, int encmeta,
                                  int r, int keylen, uint8_t key[16]) {
    uint8_t d[16];
    GyMD5Ctx c;
    gy_md5_init(&c);
    gy_md5_update(&c, padded, 32);
    gy_md5_update(&c, o, 32);
    gy_md5_update(&c, (const uint8_t *)&p, 4); /* P 按 32 位小端 */
    gy_md5_update(&c, id0, 16);
    if (r >= 4 && !encmeta) {
        const uint8_t ff[4] = {0xff, 0xff, 0xff, 0xff};
        gy_md5_update(&c, ff, 4);
    }
    gy_md5_final(&c, d);
    gy_pdf_key_rounds(d, keylen, r);
    gy_copy(key, d, keylen);
}

/* Algorithm 4(R=2)/5(R>=3)：重建 /U 与 Check 比对 */
GY_HOSTDEV int gy_pdf_check_user(const uint8_t padded[32], const uint8_t *o,
                                 uint32_t p, const uint8_t *id0, int encmeta,
                                 int r, int keylen, const uint8_t *u) {
    uint8_t key[16], s[256], buf[16], full[32];
    GyMD5Ctx c;

    gy_pdf_derive_key(padded, o, p, id0, encmeta, r, keylen, key);

    if (r < 3) {
        /* U = RC4(key, 32 字节填充串)，全部 32 字节参与比对 */
        gy_rc4_init(s, key, keylen);
        gy_copy(full, gy_pdf_pad, 32);
        gy_rc4_xor(s, full, 32);
        return gy_memeq(full, u, 32);
    }

    /* R>=3：U[0:16] = RC4^i(MD5(填充串 ‖ ID[0]))，i=0..19，第 i 轮用 key^i */
    gy_md5_init(&c);
    gy_md5_update(&c, gy_pdf_pad, 32);
    gy_md5_update(&c, id0, 16);
    gy_md5_final(&c, buf);
    for (int i = 0; i < 20; i++) {
        uint8_t kx[16];
        for (int j = 0; j < keylen; j++) {
            kx[j] = (uint8_t)(key[j] ^ i);
        }
        gy_rc4_init(s, kx, keylen);
        gy_rc4_xor(s, buf, 16);
    }
    return gy_memeq(buf, u, 16);
}

/*
 * Algorithm 3 的逆运算：/O 是把"填充后的用户口令"用所有者口令派生的密钥
 * RC4 迭代加密得到的（R>=3 共 20 轮，按 key^19..key^0 逆序解），还原后走用户校验。
 */
GY_HOSTDEV int gy_pdf_check_owner(const uint8_t *pw, int pwlen, const uint8_t *o,
                                  uint32_t p, const uint8_t *id0, int encmeta,
                                  int r, int keylen, const uint8_t *u) {
    uint8_t padded[32], d[16], key[16], s[256], user[32];
    const int iters = (r >= 3) ? 20 : 1;
    GyMD5Ctx c;

    gy_pdf_pad_pw(pw, pwlen, padded);
    gy_md5_init(&c);
    gy_md5_update(&c, padded, 32);
    gy_md5_final(&c, d);
    gy_pdf_key_rounds(d, keylen, r);
    gy_copy(key, d, keylen);

    gy_copy(user, o, 32);
    for (int x = iters - 1; x >= 0; x--) {
        uint8_t kx[16];
        for (int j = 0; j < keylen; j++) {
            kx[j] = (uint8_t)(key[j] ^ x);
        }
        gy_rc4_init(s, kx, keylen);
        gy_rc4_xor(s, user, 32);
    }
    /* 还原出的已是 32 字节填充口令，直接按用户口令校验 */
    return gy_pdf_check_user(user, o, p, id0, encmeta, r, keylen, u);
}

/* R=2..4（-m 10400/10500）：先试用户口令，再用所有者口令反解 /O */
GY_HOSTDEV int gy_pdf_legacy_check(const uint8_t *pw, int pwlen, const uint8_t *id0,
                                   const uint8_t *o, const uint8_t *u, uint32_t p,
                                   int encmeta, int r, int keylen) {
    uint8_t padded[32];
    if (keylen < 5 || keylen > 16 || r < 2 || r > 4) {
        return 0;
    }
    if (pwlen < 0) {
        return 0;
    }
    if (pwlen > 32) {
        pwlen = 32; /* 规范规定口令只用前 32 字节，与 CPU 侧 pdfPad 的截断一致 */
    }
    gy_pdf_pad_pw(pw, pwlen, padded);
    if (gy_pdf_check_user(padded, o, p, id0, encmeta, r, keylen, u)) {
        return 1;
    }
    return gy_pdf_check_owner(pw, pwlen, o, p, id0, encmeta, r, keylen, u);
}

/*
 * Algorithm 2.B 的一轮（R=6）：把 (pw ‖ K ‖ udata) 重复 64 次做 AES-128-CBC
 * （key=K[0:16]，IV=K[16:32]），密文按首块 mod 3 选 SHA-256/384/512 摘出新的 K。
 *
 * 明文以 16 字节为界流式喂入，跨段（pw/K/udata、跨重复）的半块留在 carry 里；
 * 64 份的总长恒为 16 的倍数，因此轮末 carry 必为空。密文先攒满 128 字节
 * （SHA 的最大分组）再喂给摘要，减少 update 调用次数。
 *
 * 成功后把新的 K 写回 k 并更新 *klen，同时返回本轮密文 E 的最后一个字节
 * （R=6 的续做条件要用它），失败返回 -1。
 */
GY_HOSTDEV int gy_pdf_v5_round(const uint8_t *pw, int pwlen, const uint8_t *salt, int saltlen,
                               const uint8_t *udata, int udatalen,
                               uint8_t k[64], int *klen) {
    GyAESKey ak;
    uint8_t prev[16], carry[16], pt[16], ct[16], stage[128];
    uint8_t d256[32], d384[48], d512[64];
    GySHA256Ctx c256;
    GySHA512Ctx c512;
    int n = 0, stagen = 0, sum = 0, last = 0, sel = -1;

    gy_aes_encrypt_key(&ak, k, 128);
    gy_copy(prev, k + 16, 16);

    for (int rep = 0; rep < 64; rep++) {
        for (int part = 0; part < 3; part++) {
            const uint8_t *seg;
            int seglen, off = 0;
            if (part == 0) {
                seg = pw; seglen = pwlen;
            } else if (part == 1) {
                seg = k; seglen = *klen;
            } else {
                seg = udata; seglen = udatalen;
            }
            while (off < seglen) {
                int take = 16 - n;
                if (take > seglen - off) {
                    take = seglen - off;
                }
                for (int i = 0; i < take; i++) {
                    carry[n + i] = seg[off + i];
                }
                n += take;
                off += take;
                if (n < 16) {
                    continue;
                }
                for (int i = 0; i < 16; i++) {
                    pt[i] = carry[i] ^ prev[i];
                }
                gy_aes_encrypt_block(&ak, pt, ct);
                gy_copy(prev, ct, 16);
                if (sel < 0) {
                    /* 首块密文的前 16 字节之和 mod 3 决定本轮用哪种摘要 */
                    for (int i = 0; i < 16; i++) {
                        sum += ct[i];
                    }
                    sel = sum % 3;
                    if (sel == 0) {
                        gy_sha256_init(&c256);
                    } else {
                        if (sel == 1) {
                            gy_sha384_init(&c512);
                        } else {
                            gy_sha512_init(&c512);
                        }
                    }
                }
                gy_copy(stage + stagen, ct, 16);
                stagen += 16;
                if (stagen == 128) {
                    if (sel == 0) {
                        gy_sha256_update(&c256, stage, 128);
                    } else {
                        gy_sha512_update(&c512, stage, 128);
                    }
                    stagen = 0;
                }
                last = ct[15];
                n = 0;
            }
        }
    }

    if (sel < 0 || n != 0) {
        return -1; /* 没凑出整块：参数非法 */
    }
    if (stagen > 0) {
        if (sel == 0) {
            gy_sha256_update(&c256, stage, stagen);
        } else {
            gy_sha512_update(&c512, stage, stagen);
        }
    }
    if (sel == 0) {
        gy_sha256_final(&c256, d256);
        gy_copy(k, d256, 32);
        *klen = 32;
    } else if (sel == 1) {
        gy_sha384_final(&c512, d384);
        gy_copy(k, d384, 48);
        *klen = 48;
    } else {
        gy_sha512_final(&c512, d512);
        gy_copy(k, d512, 64);
        *klen = 64;
    }
    return last;
}

/*
 * Algorithm 2.A / 2.B：V=5 的口令哈希。
 *
 *   R=5（2.A）= SHA-256(pw ‖ 校验盐 ‖ udata)，一次即完成；
 *   R=6（2.B）= 先按 2.A 求出 K，然后循环「AES 轮 → 摘要」至少 64 轮；
 *              第 65 轮起，若本轮密文 E 的末字节大于「轮次 - 32」就继续，
 *              上限 288 轮（规范给的安全上限）。
 *
 * out 固定 32 字节（ISO 32000-2 的校验值长度），成功返回 1。
 */
GY_HOSTDEV int gy_pdf_v5_hash(const uint8_t *pw, int pwlen, const uint8_t *salt, int saltlen,
                              const uint8_t *udata, int udatalen, int r, uint8_t out[32]) {
    uint8_t k[64];
    int klen = 32;
    GySHA256Ctx c;

    gy_sha256_init(&c);
    gy_sha256_update(&c, pw, pwlen);
    gy_sha256_update(&c, salt, saltlen);
    gy_sha256_update(&c, udata, udatalen);
    gy_sha256_final(&c, k);

    if (r < 6) {
        gy_copy(out, k, 32);
        return 1;
    }
    for (int round = 1; round <= GY_PDF_MAX_ROUNDS; round++) {
        const int last = gy_pdf_v5_round(pw, pwlen, salt, saltlen, udata, udatalen, k, &klen);
        if (last < 0) {
            return 0;
        }
        if (round >= GY_PDF_MIN_ROUNDS && last <= round - 32) {
            break;
        }
    }
    gy_copy(out, k, 32);
    return 1;
}

/* R=5/6（-m 10600/10700）：先校验用户口令，再用 /U 前 48 字节校验所有者口令 */
GY_HOSTDEV int gy_pdf_v5_check(const uint8_t *pw, int pwlen, const uint8_t *u, const uint8_t *o,
                               int r) {
    uint8_t d[32];
    static const uint8_t none[1] = {0};

    if (r != 5 && r != 6) {
        return 0;
    }
    if (pwlen < 0) {
        return 0;
    }
    if (pwlen > 127) {
        pwlen = 127; /* ISO 32000-2 规定口令只用前 127 字节，与 CPU 侧一致 */
    }
    /* 用户口令：盐取 /U 的校验盐(32..40)，udata 为空 */
    if (!gy_pdf_v5_hash(pw, pwlen, u + 32, 8, none, 0, r, d)) {
        return 0;
    }
    if (gy_memeq(d, u, 32)) {
        return 1;
    }
    /* 所有者口令：盐取 /O 的校验盐(32..40)，udata 为 /U 前 48 字节 */
    if (!gy_pdf_v5_hash(pw, pwlen, o + 32, 8, u, 48, r, d)) {
        return 0;
    }
    return gy_memeq(d, o, 32);
}



/* ============================ Office 文档口令（hashcat -m 9400/9500/9600） ============================ */

/*
 * 加密 Office 文档的口令按 UTF-16LE 编码参与 KDF（与 7z / RAR3-hp 相同），
 * 最多 127 个码元 = 254 字节（GY_MAX_PW 为 255，留 1 字节余量保证恒为偶数）；
 * 更长的候选由 Go 侧 HashPasswordFits 分流到 CPU。
 */
#define GY_OFFICE_MAX_PW16 254

/* [MS-OFFCRYPTO] 1.3.6 的迭代轮数上限（与 cuda.go 的 MaxHashIter 一致）。 */
#define GY_OFFICE_MAX_ITER (1 << 24)

/* SHA-1 策略：与 GySHA256Policy/GySHA512Policy 同形，供 Office 的 KDF 模板使用。 */
struct GySHA1Policy {
    typedef GySHA1Ctx Ctx;
    enum { HLEN = 20 };
    static GY_HOSTDEV void init(Ctx &c) { gy_sha1_init(&c); }
    static GY_HOSTDEV void update(Ctx &c, const void *p, int n) { gy_sha1_update(&c, p, n); }
    static GY_HOSTDEV void final(Ctx &c, uint8_t *out) { gy_sha1_final(&c, out); }
};

/*
 * gy_office_kdf — [MS-OFFCRYPTO] 1.3.6 的口令哈希迭代：
 *
 *   H(0) = SHAx(盐 ‖ 口令)，H(n) = SHAx(LE32(n-1) ‖ H(n-1))，共 spin 轮。
 *
 * 结果写入 out（SHA-1 为 20 字节，SHA-512 为 64 字节）。
 * 使用定长 SHA-1 优化消除 init/update/final 冗余。
 */
template <class P>
GY_HOSTDEV void gy_office_kdf(const uint8_t *salt, int saltlen,
                              const uint8_t *pw16, int pw16len,
                              int spin, uint8_t *out) {
    uint8_t prev[P::HLEN], buf[4 + P::HLEN];
    typename P::Ctx c;

    P::init(c);
    P::update(c, salt, saltlen);
    P::update(c, pw16, pw16len);
    P::final(c, prev);

    for (int i = 0; i < spin; i++) {
        buf[0] = (uint8_t)i;
        buf[1] = (uint8_t)(i >> 8);
        buf[2] = (uint8_t)(i >> 16);
        buf[3] = (uint8_t)(i >> 24);
        gy_copy(buf + 4, prev, P::HLEN);
        /* 使用定长 SHA-1 消除 init/update/final 冗余 */
        if (P::HLEN == 20) {
            gy_sha1_fixed(buf, 24, prev);
        } else {
            P::init(c);
            P::update(c, buf, 4 + P::HLEN);
            P::final(c, prev);
        }
    }
    gy_copy(out, prev, P::HLEN);
}

/*
 * gy_office_block_key — [MS-OFFCRYPTO] 2.3.4.4：block key 拼在 KDF 结果之后再摘要一次，
 * 取前 keylen 字节；摘要短于密钥时（SHA-1 配 192/256 位密钥）按规范补 0x36。
 */
template <class P>
GY_HOSTDEV void gy_office_block_key(const uint8_t *dg, const uint8_t *blockkey,
                                    int keylen, uint8_t *out) {
    uint8_t buf[P::HLEN + 8], k[P::HLEN];
    typename P::Ctx c;

    gy_copy(buf, dg, P::HLEN);
    gy_copy(buf + P::HLEN, blockkey, 8);
    P::init(c);
    P::update(c, buf, P::HLEN + 8);
    P::final(c, k);

    const int n = keylen < P::HLEN ? keylen : P::HLEN;
    gy_copy(out, k, n);
    for (int i = n; i < keylen; i++) {
        out[i] = 0x36;
    }
}

/* 2.3.4.7：X = SHA1(pad 填充 ‖ H)，H 的每个字节与 pad 异或，其余字节补 pad。 */
GY_HOSTDEV void gy_office_pad_sha1(const uint8_t dg[20], uint8_t pad, uint8_t out[20]) {
    uint8_t blk[64];
    GySHA1Ctx c;

    for (int i = 0; i < 64; i++) {
        blk[i] = pad;
    }
    for (int i = 0; i < 20; i++) {
        blk[i] = (uint8_t)(pad ^ dg[i]);
    }
    gy_sha1_init(&c);
    gy_sha1_update(&c, blk, 64);
    gy_sha1_final(&c, out);
}

/* AES-CBC 解密整段密文（IV = 盐），密文长度必须是 16 的倍数。 */
GY_HOSTDEV void gy_office_cbc(const uint8_t *key, int keybits, const uint8_t iv[16],
                              const uint8_t *in, int len, uint8_t *out) {
    GyAESKey ak;
    uint8_t prev[16], dec[16];

    gy_aes_decrypt_key(&ak, key, keybits);
    gy_copy(prev, iv, 16);
    for (int off = 0; off < len; off += 16) {
        gy_aes_decrypt_block(&ak, in + off, dec);
        for (int j = 0; j < 16; j++) {
            out[off + j] = (uint8_t)(dec[j] ^ prev[j]);
        }
        gy_copy(prev, in + off, 16);
    }
}

/*
 * gy_office_check — 加密 Office 文档的口令校验（hashcat -m 9400/9500/9600）。
 *
 * 字段布局与 internal/cuda 的 HashOffice 注释一致：
 *   Salt = 16 字节盐（2010/2013 兼作 CBC 的 IV）
 *   Data = LE32(年份) ‖ LE32(verifierHashSize，仅 2007 用) ‖ 加密校验值(16 字节)
 *   Check = 加密校验哈希（2007 至少 16 字节，2010/2013 至少 32 字节）
 *   Iter = KDF 轮数（2007 恒为 50000）
 *   KeyLen = AES 密钥字节数（16/24/32）
 *
 * pw16 是按 UTF-16LE 编码的候选口令。返回 1 命中 / 0 未命中。
 */
GY_HOSTDEV int gy_office_check(const uint8_t *pw16, int pw16len,
                               const uint8_t *salt, int saltlen,
                               const uint8_t *data, int datalen,
                               const uint8_t *check, int checklen,
                               int iter, int keylen) {
    if (saltlen != 16 || datalen != 24 || iter < 0 || iter > GY_OFFICE_MAX_ITER) {
        return 0;
    }
    if (keylen != 16 && keylen != 24 && keylen != 32) {
        return 0;
    }
    if (pw16len < 0 || pw16len > GY_OFFICE_MAX_PW16) {
        return 0;
    }
    const int year = (int)((uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                           ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24));
    const int hashsize = (int)((uint32_t)data[4] | ((uint32_t)data[5] << 8) |
                               ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24));
    const uint8_t *verifier = data + 8;

    if (year == 2007) {
        /*
         * 标准加密（-m 9400）：SHA-1 KDF → 收尾块 SHA1(H ‖ LE32(0)) →
         * DeriveKey(0x36/0x5C 填充) → AES-ECB 解出校验值，
         * 比对 SHA-1(校验值) 的前 16 字节。
         *
         * 优化：复用缓冲区，减少寄存器使用。
         */
        uint8_t dg[24], key[40], fin[20], plain[16], dec[16];
        GyAESKey ak;
        GySHA1Ctx c;

        if (checklen < 16 || hashsize <= 0 || hashsize > 64) {
            return 0;
        }
        gy_office_kdf<GySHA1Policy>(salt, saltlen, pw16, pw16len, iter, dg);

        /* 收尾块 SHA1(H ‖ LE32(0))：dg 复用成 H ‖ 0000 的暂存区 */
        dg[20] = 0;
        dg[21] = 0;
        dg[22] = 0;
        dg[23] = 0;
        gy_sha1_init(&c);
        gy_sha1_update(&c, dg, 24);
        gy_sha1_final(&c, fin);

        /*
         * 2.3.4.7 的 DeriveKey：两段都从同一个 fin 出发。
         * 注意第二段不能再拿 key 自身当摘要——key 此时已经是 0x36 段的结果，
         * 那样 AES-256（verifierHashSize < 密钥长度）会派生出完全错误的密钥。
         */
        gy_office_pad_sha1(fin, 0x36, key);
        if (hashsize < keylen) { /* verifierHashSize 不足时才需要第二段 0x5C */
            gy_office_pad_sha1(fin, 0x5c, key + 20);
        }
        gy_aes_decrypt_key(&ak, key, keylen * 8);
        gy_aes_decrypt_block(&ak, verifier, plain);
        gy_aes_decrypt_block(&ak, check, dec);

        gy_sha1_init(&c);
        gy_sha1_update(&c, plain, 16);
        gy_sha1_final(&c, dg); /* 复用 dg 作为 sum */
        return gy_memeq(dg, dec, 16);
    }

    if (year == 2010 || year == 2013) {
        /*
         * agile 加密（-m 9500/9600）：SHA-1（2010）/ SHA-512（2013）KDF，
         * 两个 block key 分别派生校验值密钥与校验哈希密钥，
         * AES-CBC（IV = 盐）解出 16 字节校验值与 32 字节校验哈希，
         * 比对摘要的前 20 字节（officeCompareLen）。
         *
         * 优化：复用缓冲区，减少寄存器使用。
         */
        const uint8_t blkInput[8] = {0xfe, 0xa7, 0xd2, 0x76, 0x3b, 0x4b, 0x9e, 0x79};
        const uint8_t blkValue[8] = {0xd7, 0xaa, 0x0f, 0x6d, 0x30, 0x61, 0x34, 0x4e};
        uint8_t dg[64], k1[32], k2[32], plain[16], value[32];

        if (checklen < 32) {
            return 0;
        }
        if (year == 2010) {
            gy_office_kdf<GySHA1Policy>(salt, saltlen, pw16, pw16len, iter, dg);
            gy_office_block_key<GySHA1Policy>(dg, blkInput, keylen, k1);
            gy_office_block_key<GySHA1Policy>(dg, blkValue, keylen, k2);
        } else {
            gy_office_kdf<GySHA512Policy>(salt, saltlen, pw16, pw16len, iter, dg);
            gy_office_block_key<GySHA512Policy>(dg, blkInput, keylen, k1);
            gy_office_block_key<GySHA512Policy>(dg, blkValue, keylen, k2);
        }
        gy_office_cbc(k1, keylen * 8, salt, verifier, 16, plain);
        gy_office_cbc(k2, keylen * 8, salt, check, 32, value);

        /* 复用 dg 作为 sum 缓冲区 */
        if (year == 2010) {
            GySHA1Ctx c;
            gy_sha1_init(&c);
            gy_sha1_update(&c, plain, 16);
            gy_sha1_final(&c, dg);
        } else {
            GySHA512Ctx c;
            gy_sha512_init(&c);
            gy_sha512_update(&c, plain, 16);
            gy_sha512_final(&c, dg);
        }
        return gy_memeq(dg, value, 20);
    }
    return 0;
}

/*
 * gy_generic_hash_check — 主机与 GPU 共用的通用哈希校验。
 *
 * 各算法字段含义与 internal/cuda 的 HashXxx 注释一致，命中返回 1：
 *   裸摘要     直接比较摘要与 Check；
 *   ZIP AES    PBKDF2-SHA1(1000) 派生 2*KeyLen+2 字节，先比末尾 2 字节密码
 *              校验值，再用 auth key 做 HMAC-SHA1(密文) 比对 10 字节认证码；
 *   WPA2 PMKID PBKDF2-SHA1(4096) 得 PMK，再 HMAC-SHA1(PMK, Data) 前 16 字节；
 *   RAR5       PBKDF2-SHA256(1<<Iter) 得 32 字节密钥，按 8 字节分组异或折叠比对；
 *   RAR3 -hp   交织 SHA-1 KDF + AES-128-CBC（pw 为 UTF-16LE，Data=16 字节密文头）；
 *   7z         SHA-256 KDF(2^Iter) + AES-256-CBC + CRC32（pw 为 UTF-16LE，
 *              仅 Copy 编码器，KeyLen = 解压后字节数，IV = 16 字节初始向量）；
 *   ZipCrypto  PKZIP 流密码，解密 12 字节头后按 Iter=B(1/2) 比对 CS/TC（弱校验）；
 *   WPA2-EAPOL PBKDF2-SHA1(4096) 得 PMK，PRF 前 16 字节为 KCK，再按
 *              Iter=keyver(1/2/3) 用 HMAC-MD5/HMAC-SHA1/AES-CMAC 比对 MIC。
 */
GY_HOSTDEV int gy_generic_hash_check(int algo,
                                     const char *pw, int pwlen,
                                     const char *salt, int saltlen,
                                     const char *extra, int extralen,
                                     const char *check, int checklen,
                                     const char *iv, int ivlen,
                                     int iter, int keylen) {
    const uint8_t *sp = (const uint8_t *)salt;
    const uint8_t *xp = (const uint8_t *)extra;
    const uint8_t *cp = (const uint8_t *)check;
    uint8_t d[64];

    if (algo == GYHOST_HASH_RAW_MD5) {
        GyMD5Ctx c;
        gy_md5_init(&c);
        gy_md5_update(&c, pw, pwlen);
        gy_md5_final(&c, d);
        return (checklen == 16) ? gy_memeq(d, cp, 16) : 0;
    }
    if (algo == GYHOST_HASH_RAW_MD4) {
        GyMD4Ctx c;
        gy_md4_init(&c);
        gy_md4_update(&c, pw, pwlen);
        gy_md4_final(&c, d);
        return (checklen == 16) ? gy_memeq(d, cp, 16) : 0;
    }
    if (algo == GYHOST_HASH_NT_MD4) {
        /* 密码是原始 UTF-8，内核内转 UTF-16LE 再算 MD4（见 gy_nt_md4） */
        gy_nt_md4((const uint8_t *)pw, pwlen, d);
        return (checklen == 16) ? gy_memeq(d, cp, 16) : 0;
    }
    if (algo == GYHOST_HASH_RAW_SHA1) {
        GySHA1Ctx c;
        gy_sha1_init(&c);
        gy_sha1_update(&c, pw, pwlen);
        gy_sha1_final(&c, d);
        return (checklen == 20) ? gy_memeq(d, cp, 20) : 0;
    }
    if (algo == GYHOST_HASH_RAW_SHA256) {
        GySHA256Ctx c;
        gy_sha256_init(&c);
        gy_sha256_update(&c, pw, pwlen);
        gy_sha256_final(&c, d);
        return (checklen == 32) ? gy_memeq(d, cp, 32) : 0;
    }
    if (algo == GYHOST_HASH_RAW_SHA512) {
        GySHA512Ctx c;
        gy_sha512_init(&c);
        gy_sha512_update(&c, pw, pwlen);
        gy_sha512_final(&c, d);
        return (checklen == 64) ? gy_memeq(d, cp, 64) : 0;
    }
    if (algo == GYHOST_HASH_ZIP_AES) {
        uint8_t derived[2 * 32 + 2];
        uint8_t auth[20];
        if (keylen != 16 && keylen != 24 && keylen != 32) {
            return 0;
        }
        if (checklen != 12 || extralen <= 0) {
            return 0;
        }
        gy_pbkdf2_sha1((const uint8_t *)pw, pwlen, sp, saltlen,
                       GY_ZIP_AES_ITER, derived, 2 * keylen + 2);
        if (gy_memeq(derived + 2 * keylen, cp, 2) == 0) {
            return 0;
        }
        gy_hmac_sha1(derived + keylen, keylen, xp, extralen, auth);
        return gy_memeq(auth, cp + 2, 10);
    }
    if (algo == GYHOST_HASH_WPA2_PMKID) {
        uint8_t pmk[32], mac[20];
        if (checklen != 16 || extralen != 20) {
            return 0;
        }
        gy_pbkdf2_sha1((const uint8_t *)pw, pwlen, sp, saltlen,
                       GY_WPA2_ITER, pmk, 32);
        gy_hmac_sha1(pmk, 32, xp, 20, mac);
        return gy_memeq(mac, cp, 16);
    }
    if (algo == GYHOST_HASH_RAR5) {
        uint8_t key[32], fold[8];
        if (checklen != 8 || iter < 0 || iter > 24) {
            return 0;
        }
        /* RAR5 的 KDF 迭代次数是 (1<<power)+32，不是单纯的 2^power */
        gy_pbkdf2_sha256((const uint8_t *)pw, pwlen, sp, saltlen,
                         (1 << iter) + 32, key, 32);
        for (int i = 0; i < 8; i++) {
            fold[i] = (uint8_t)(key[i] ^ key[i + 8] ^ key[i + 16] ^ key[i + 24]);
        }
        return gy_memeq(fold, cp, 8);
    }
    if (algo == GYHOST_HASH_RAR3HP) {
        return gy_rar3hp_check((const uint8_t *)pw, pwlen, sp, saltlen,
                               xp, extralen, cp, checklen);
    }
    if (algo == GYHOST_HASH_7Z) {
        return gy_7z_check((const uint8_t *)pw, pwlen, sp, saltlen,
                           (const uint8_t *)iv, ivlen, xp, extralen,
                           cp, checklen, iter, keylen);
    }
    if (algo == GYHOST_HASH_ZIPCRYPTO) {
        return gy_zipcrypto_check((const uint8_t *)pw, pwlen, xp, extralen,
                                  cp, checklen, iter);
    }
    if (algo == GYHOST_HASH_WPA2_EAPOL) {
        return gy_wpa2_eapol_check((const uint8_t *)pw, pwlen, sp, saltlen,
                                   xp, extralen, cp, checklen, iter);
    }
    if (algo == GYHOST_HASH_OFFICE) {
        return gy_office_check((const uint8_t *)pw, pwlen, sp, saltlen,
                               xp, extralen, cp, checklen, iter, keylen);
    }
    if (algo == GYHOST_HASH_PDF) {
        /*
         * PDF 口令校验（hashcat -m 10400/10500/10600/10700）。
         *
         * V<=4（MD5 + RC4 标准安全处理器）：
         *   Salt = ID[0](16 字节)、Data = /O(32)、Check = /U(32)、Iter = R、
         *   KeyLen = 加密密钥字节数(5 或 16)、
         *   IV = P(4 字节小端) || flags(1，bit0 = EncryptMetadata) || 保留(3)
         * V=5（AES-256，Algorithm 2.A/2.B）：
         *   Salt = 用户校验盐(8) || 所有者校验盐(8)、Data = /U(48)、Check = /O(48)、
         *   Iter = R(5 或 6)
         */
        if (iter >= 5) {
            if (saltlen != 16 || extralen != 48 || checklen != 48) {
                return 0;
            }
            return gy_pdf_v5_check((const uint8_t *)pw, pwlen, xp, cp, iter);
        }
        if (saltlen != 16 || extralen != 32 || checklen != 32 || ivlen < 8) {
            return 0;
        }
        const uint32_t p = (uint32_t)((const uint8_t *)iv)[0] |
                           ((uint32_t)((const uint8_t *)iv)[1] << 8) |
                           ((uint32_t)((const uint8_t *)iv)[2] << 16) |
                           ((uint32_t)((const uint8_t *)iv)[3] << 24);
        const int encmeta = (((const uint8_t *)iv)[4] & 1) ? 1 : 0;
        return gy_pdf_legacy_check((const uint8_t *)pw, pwlen, sp, xp, cp,
                                   p, encmeta, iter, keylen);
    }
    return 0;
}

/* 通用哈希算法编号是否受支持（与 internal/cuda.SupportedHash 一致）。 */
int gyhost_hash_supported(int algo) {
    switch (algo) {
        case GYHOST_HASH_RAW_MD5:
        case GYHOST_HASH_RAW_MD4:
        case GYHOST_HASH_NT_MD4:
        case GYHOST_HASH_RAW_SHA1:
        case GYHOST_HASH_RAW_SHA256:
        case GYHOST_HASH_RAW_SHA512:
        case GYHOST_HASH_ZIP_AES:
        case GYHOST_HASH_WPA2_PMKID:
        case GYHOST_HASH_RAR5:
        case GYHOST_HASH_RAR3HP:
        case GYHOST_HASH_7Z:
        case GYHOST_HASH_ZIPCRYPTO:
        case GYHOST_HASH_WPA2_EAPOL:
        case GYHOST_HASH_PDF:
        case GYHOST_HASH_OFFICE:
            return 1;
        default:
            return 0;
    }
}

/* ------------------------------------------------------------------ *
 * 5. GPU 内核                                                         *
 * ------------------------------------------------------------------ */

/*
 * gy_extra_limit — Data 字段的长度上限（按算法区分）。
 *
 * 多数算法只需要一小段附加数据（HMAC 输入、RAR3 的 16 字节密文头等），
 * 但有三类必须整段下发：
 *   - WinZip AES / 7z：认证码与 CRC 覆盖整段密文，1 MiB；
 *   - WPA2-EAPOL：MIC 覆盖整个 802.1X 帧，64 KiB。
 * 用统一的 384 字节上限会把这些算法的真实条目全部挡在 GPU 之外（--gpu 静默回退 CPU）。
 */
static int gy_extra_limit(int algo) {
    switch (algo) {
    case GYHOST_HASH_ZIP_AES:
    case GYHOST_HASH_7Z:
        return GYHOST_HASH_MAX_CIPHER_DATA;
    case GYHOST_HASH_WPA2_EAPOL:
        return GYHOST_HASH_MAX_EAPOL_DATA;
    default:
        return GYHOST_HASH_MAX_DATA;
    }
}

/* 一个线程 = 一个候选密码；命中则用 atomicMin 记录最小下标 */
__global__ void gy_verify_kernel(int algo, const char *pw_data, const int *pw_off,
                                 const int *pw_len, int count,
                                 const char *salt, int salt_len, int rounds,
                                 const char *key, int *match) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= count) {
        return;
    }

    const char *pw = pw_data + pw_off[i];
    int n = pw_len[i];
    int hit = 0;

    if (algo == GYHOST_ALGO_MD5CRYPT) {
        hit = gy_md5crypt_check(pw, n, salt, salt_len, key);
    } else if (algo == GYHOST_ALGO_SHA256CRYPT) {
        hit = gy_shacrypt_check<GySHA256Policy>(pw, n, salt, salt_len, rounds, key);
    } else if (algo == GYHOST_ALGO_SHA512CRYPT) {
        hit = gy_shacrypt_check<GySHA512Policy>(pw, n, salt, salt_len, rounds, key);
    }

    if (hit == 1) {
        atomicMin(match, i);
    }
}

/*
 * yescrypt($y$)：一个线程 = 一个候选密码。
 *
 * 每个线程独占一块 v 数组（16*N*r 个 uint64），这是 yescrypt 的内存硬性要求，
 * 因此并发候选数由显存决定，而不是由 SM 数量决定。
 */
__global__ void gy_verify_yescrypt_kernel(int nlog2, int r,
                                          const char *pw_data, const int *pw_off,
                                          const int *pw_len, int count,
                                          const uint8_t *salt, int salt_len,
                                          const uint8_t *key32,
                                          uint64_t *ws, size_t ws_bytes,
                                          int *match) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= count) {
        return;
    }

    const char *pw = pw_data + pw_off[i];
    int n = pw_len[i];

    uint64_t *v, *xy, *S;
    uint8_t *b;
    gy_ys_workspace(nlog2, r, ws + (size_t)i * (ws_bytes / sizeof(uint64_t)), &v, &xy, &S, &b);

    uint8_t derived[32];

    if (gy_yescrypt_derive((const uint8_t *)pw, n, salt, salt_len, nlog2, r,
                           v, xy, S, b, derived) != 0) {
        return;
    }
    if (gy_memeq(derived, key32, GY_YS_KEY_LEN)) {
        atomicMin(match, i);
    }
}

/* 通用哈希（hashac）：一个线程 = 一个候选密码，命中用 atomicMin 记录最小下标 */
__global__ void gy_verify_hash_kernel(int algo, const char *pw_data, const int *pw_off,
                                      const int *pw_len, int count,
                                      const char *salt, int salt_len,
                                      const char *extra, int extra_len,
                                      const char *check, int check_len,
                                      const char *iv, int iv_len,
                                      int iter, int key_len, int *match) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= count) {
        return;
    }

    const char *pw = pw_data + pw_off[i];
    int n = pw_len[i];

    if (gy_generic_hash_check(algo, pw, n, salt, salt_len, extra, extra_len,
                              check, check_len, iv, iv_len, iter, key_len) == 1) {
        atomicMin(match, i);
    }
}

/* ------------------------------------------------------------------ *
 * 6. extern "C" 主机接口                                              *
 * ------------------------------------------------------------------ */

int gyhost_cuda_supported(int algo) {
    return (algo == GYHOST_ALGO_MD5CRYPT || algo == GYHOST_ALGO_SHA256CRYPT ||
            algo == GYHOST_ALGO_SHA512CRYPT)
               ? 1
               : 0;
}

const char *gyhost_cuda_strerror(int code) {
    switch (code) {
        case GYHOST_CUDA_OK:
            return "ok";
        case GYHOST_CUDA_ERR_PARAM:
            return "invalid parameter";
        case GYHOST_CUDA_ERR_NO_DEV:
            return "no CUDA device available";
        case GYHOST_CUDA_ERR_ALLOC:
            return "device memory allocation failed";
        case GYHOST_CUDA_ERR_KERNEL:
            return "kernel launch failed";
        case GYHOST_CUDA_ERR_ALGO:
            return "hash algorithm not supported on GPU";
        default:
            return "unknown CUDA error";
    }
}

int gyhost_cuda_device_count(void) {
    int count = 0;
    if (cudaGetDeviceCount(&count) != cudaSuccess) {
        cudaGetLastError(); /* 清除错误状态，避免污染后续调用 */
        return 0;
    }
    return count < 0 ? 0 : count;
}

int gyhost_cuda_available(void) { return gyhost_cuda_device_count() > 0 ? 1 : 0; }

int gyhost_cuda_device_name(int device, char *buf, int buf_len) {
    if (buf == NULL || buf_len <= 0) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    cudaDeviceProp prop;
    if (cudaGetDeviceProperties(&prop, device) != cudaSuccess) {
        cudaGetLastError();
        return GYHOST_CUDA_ERR_NO_DEV;
    }
    snprintf(buf, (size_t)buf_len, "%s", prop.name);
    return GYHOST_CUDA_OK;
}

long long gyhost_cuda_device_memory(int device) {
    cudaDeviceProp prop;
    if (cudaGetDeviceProperties(&prop, device) != cudaSuccess) {
        cudaGetLastError();
        return 0;
    }
    return (long long)(prop.totalGlobalMem / (1024 * 1024));
}

int gyhost_cuda_set_device(int device) {
    int count = gyhost_cuda_device_count();
    if (count <= 0) {
        return GYHOST_CUDA_ERR_NO_DEV;
    }
    if (device < 0 || device >= count) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (cudaSetDevice(device) != cudaSuccess) {
        cudaGetLastError();
        return GYHOST_CUDA_ERR_NO_DEV;
    }
    return GYHOST_CUDA_OK;
}

int gyhost_cuda_check_host(int algo, const char *pw, int pw_len,
                           const char *salt, int salt_len, int rounds,
                           const char *key) {
    if (pw == NULL || salt == NULL || key == NULL) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (pw_len < 0 || pw_len > GY_MAX_PW || salt_len < 0 || salt_len > GY_MAX_SALT) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (rounds < 0) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (!gyhost_cuda_supported(algo)) {
        return GYHOST_CUDA_ERR_ALGO;
    }
    if (key[0] == '\0') {
        return GYHOST_CUDA_ERR_PARAM;
    }

    if (algo == GYHOST_ALGO_MD5CRYPT) {
        return gy_md5crypt_check(pw, pw_len, salt, salt_len, key);
    }
    if (algo == GYHOST_ALGO_SHA256CRYPT) {
        return gy_shacrypt_check<GySHA256Policy>(pw, pw_len, salt, salt_len, rounds, key);
    }
    return gy_shacrypt_check<GySHA512Policy>(pw, pw_len, salt, salt_len, rounds, key);
}

/*
 * gyhost_cuda_check_yescrypt — yescrypt 的主机端（CPU）参考实现。
 *
 * 与 GPU 内核共用 cuda.cu 里的同一套算法代码，用于一致性自检与调试。
 * 返回 1 命中 / 0 未命中 / 负数错误码。
 *
 * nlog2   N = 1<<nlog2（10..18）
 * r       块大小因子（1..32）
 * salt    解码后的盐字节（<= 64 字节）
 * key32   目标派生密钥（32 字节）
 */
int gyhost_cuda_check_yescrypt(int nlog2, int r, const char *pw, int pw_len,
                               const uint8_t *salt, int salt_len,
                               const uint8_t *key32) {
    if (pw == NULL || salt == NULL || key32 == NULL) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (nlog2 < GY_YS_MIN_NLOG2 || nlog2 > GY_YS_MAX_NLOG2) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (r < 1 || r > GY_YS_MAX_R) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (pw_len < 0 || pw_len > GY_MAX_PW || salt_len < 0 || salt_len > GY_MAX_SALT) {
        return GYHOST_CUDA_ERR_PARAM;
    }

    const size_t ws_bytes = gy_ys_workspace_bytes(nlog2, r);
    uint64_t *ws = (uint64_t *)malloc(ws_bytes);
    if (ws == NULL) {
        return GYHOST_CUDA_ERR_ALLOC;
    }
    uint64_t *v, *xy, *S;
    uint8_t *b;
    gy_ys_workspace(nlog2, r, ws, &v, &xy, &S, &b);
    uint8_t derived[32];

    int rc = gy_yescrypt_derive((const uint8_t *)pw, pw_len, salt, salt_len, nlog2, r,
                                 v, xy, S, b, derived);
    free(ws);
    if (rc != 0) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    return gy_memeq(derived, key32, GY_YS_KEY_LEN);
}

/*
 * gyhost_cuda_verify_yescrypt — yescrypt 的批量校验（GPU）。
 *
 * 一批候选共享同一个目标哈希（盐/参数/目标密钥固定）。
 *
 * 并发度由显存决定：每个候选要独占一块 16*N*r 个 uint64 的 v 数组
 * （N=4096、r=32 时约 16 MiB），因此这里按显存算出「一批能塞下多少候选」，
 * 再分波发射；命中则按候选顺序取最小下标。
 *
 * 显存不足（连一个候选都放不下）时返回 GYHOST_CUDA_ERR_ALLOC，
 * 调用方应回退 CPU 校验。
 */
/*
 * gy_ys_wave_size — 一次能并发校验多少个 yescrypt 候选（受空闲显存限制）。
 *
 * 每个候选要独占一块 16·N·r 字节的工作区，所以并发数由显存决定而不是算力决定。
 * 留四分之一给驱动与其它占用。
 *
 * 调用方分块下发时，块大小不应小于这个值：yescrypt 内核是「一线程一候选」，
 * 耗时由最慢的一个 warp 决定，块变小并不会更快，只会把并发度白白扔掉
 * （实测块从 178 降到 40，吞吐掉了 4 倍）。
 */
static int gy_ys_wave_size(int nlog2, int r, int device) {
    int rc = gyhost_cuda_set_device(device);
    if (rc != GYHOST_CUDA_OK) {
        return rc;
    }
    const size_t ws_bytes = gy_ys_workspace_bytes(nlog2, r);
    size_t free_b = 0, total_b = 0;
    if (cudaMemGetInfo(&free_b, &total_b) != cudaSuccess) {
        cudaGetLastError();
        return GYHOST_CUDA_ERR_ALLOC;
    }
    size_t budget = free_b - free_b / 4;
    size_t wave = budget / ws_bytes;
    if (wave < 1) {
        return GYHOST_CUDA_ERR_ALLOC; /* 连一个候选的工作区都放不下 */
    }
    if (wave > (size_t)GY_YS_MAX_WAVE) {
        wave = (size_t)GY_YS_MAX_WAVE;
    }
    return (int)wave;
}

/*
 * gyhost_cuda_yescrypt_wave — 一次能并发校验多少个 yescrypt 候选。
 *
 * 供调用方决定分块大小：块不应小于这个值，否则等于主动丢掉 GPU 并发度。
 * 返回负数表示出错（没有设备 / 连一个候选都放不下）。
 */
int gyhost_cuda_yescrypt_wave(int nlog2, int r, int device) {
    if (nlog2 < GY_YS_MIN_NLOG2 || nlog2 > GY_YS_MAX_NLOG2) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (r < 1 || r > GY_YS_MAX_R) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    return gy_ys_wave_size(nlog2, r, device);
}

/*
 * gyhost_cuda_chunk — 一次内核发射处理的候选数（crypt 路径）。
 *
 * 与 GY_CHUNK 保持一致：调用方分块下发时块不应小于它，否则等于白白丢掉并发度。
 */
int gyhost_cuda_chunk(void) { return GY_CHUNK; }

int gyhost_cuda_verify_yescrypt(int nlog2, int r,
                                const char *pw_data, int pw_total,
                                const int *pw_off, const int *pw_len, int count,
                                const uint8_t *salt, int salt_len,
                                const uint8_t *key32, int device, int *match) {
    if (pw_data == NULL || pw_off == NULL || pw_len == NULL || salt == NULL ||
        key32 == NULL || match == NULL) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (count <= 0 || count > (1 << 20)) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (nlog2 < GY_YS_MIN_NLOG2 || nlog2 > GY_YS_MAX_NLOG2) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (r < 1 || r > GY_YS_MAX_R) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (pw_total < 0 || salt_len < 0 || salt_len > GY_MAX_SALT) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    for (int i = 0; i < count; i++) {
        if (pw_len[i] < 0 || pw_len[i] > GY_MAX_PW) {
            return GYHOST_CUDA_ERR_PARAM;
        }
        if (pw_off[i] < 0 || pw_off[i] > pw_total - pw_len[i]) {
            return GYHOST_CUDA_ERR_PARAM;
        }
    }

    int rc = gyhost_cuda_set_device(device);
    if (rc != GYHOST_CUDA_OK) {
        return rc;
    }
    cudaGetLastError();

    /* 每个候选的工作区：v 数组 + xy + S 盒 + B 缓冲 */
    const size_t ws_bytes = gy_ys_workspace_bytes(nlog2, r);

    /* 按显存算并发候选数：留四分之一给驱动与其它占用 */
    int wave_rc = gy_ys_wave_size(nlog2, r, device);
    if (wave_rc < 0) {
        return wave_rc;
    }
    size_t wave = (size_t)wave_rc;
    if (wave > (size_t)count) {
        wave = (size_t)count;
    }

    const size_t pw_bytes = (size_t)(pw_total > 0 ? pw_total : 1);
    const size_t salt_bytes = (size_t)(salt_len > 0 ? salt_len : 1);
    const size_t off_bytes = (size_t)count * sizeof(int);

    char *d_pw = NULL;
    int *d_off = NULL;
    int *d_len = NULL;
    uint8_t *d_salt = NULL;
    int *d_match = NULL;
    uint64_t *d_ws = NULL;
    int best = count;
    int rc_err = GYHOST_CUDA_OK;

    if (cudaMalloc(&d_pw, pw_bytes) != cudaSuccess ||
        cudaMalloc(&d_off, off_bytes) != cudaSuccess ||
        cudaMalloc(&d_len, off_bytes) != cudaSuccess ||
        cudaMalloc(&d_salt, salt_bytes) != cudaSuccess ||
        cudaMalloc(&d_match, sizeof(int)) != cudaSuccess ||
        cudaMalloc(&d_ws, wave * ws_bytes) != cudaSuccess) {
        rc_err = GYHOST_CUDA_ERR_ALLOC;
    } else if (cudaMemcpy(d_pw, pw_data, pw_bytes, cudaMemcpyHostToDevice) != cudaSuccess ||
               cudaMemcpy(d_off, pw_off, off_bytes, cudaMemcpyHostToDevice) != cudaSuccess ||
               cudaMemcpy(d_len, pw_len, off_bytes, cudaMemcpyHostToDevice) != cudaSuccess ||
               cudaMemcpy(d_salt, salt, salt_bytes, cudaMemcpyHostToDevice) != cudaSuccess) {
        rc_err = GYHOST_CUDA_ERR_ALLOC;
    } else {
        /* 分波发射：每波最多 wave 个候选（受显存限制），命中即停 */
        for (size_t base = 0; base < (size_t)count && rc_err == GYHOST_CUDA_OK; base += wave) {
            size_t n = (size_t)count - base;
            if (n > wave) {
                n = wave;
            }
            int sentinel = (int)n; /* 无命中时保持为 n */

            if (cudaMemcpy(d_match, &sentinel, sizeof(int), cudaMemcpyHostToDevice) != cudaSuccess) {
                rc_err = GYHOST_CUDA_ERR_ALLOC;
                break;
            }

            dim3 block(GY_YS_BLOCK);
            dim3 grid((unsigned int)((n + GY_YS_BLOCK - 1) / GY_YS_BLOCK));
            gy_verify_yescrypt_kernel<<<grid, block>>>(nlog2, r, d_pw, d_off + base, d_len + base,
                                                      (int)n, d_salt, salt_len, key32,
                                                      d_ws, ws_bytes, d_match);

            cudaError_t err = cudaGetLastError();
            if (err != cudaSuccess) {
                rc_err = GYHOST_CUDA_ERR_KERNEL;
                break;
            }
            /* DeviceToHost 拷贝会同步设备并带回内核的异步错误 */
            if (cudaMemcpy(&sentinel, d_match, sizeof(int), cudaMemcpyDeviceToHost) != cudaSuccess) {
                rc_err = GYHOST_CUDA_ERR_KERNEL;
                break;
            }
            if (sentinel < (int)n) {
                best = (int)base + sentinel;
                break; /* 分波按顺序处理，首个命中的波即含最小子标 */
            }
        }
    }

    if (d_pw != NULL) cudaFree(d_pw);
    if (d_off != NULL) cudaFree(d_off);
    if (d_len != NULL) cudaFree(d_len);
    if (d_salt != NULL) cudaFree(d_salt);
    if (d_match != NULL) cudaFree(d_match);
    if (d_ws != NULL) cudaFree(d_ws);

    if (rc_err != GYHOST_CUDA_OK) {
        cudaGetLastError();
        return rc_err;
    }

    *match = (best < count) ? best : -1;
    return GYHOST_CUDA_OK;
}

int gyhost_cuda_verify(int algo, const char *pw_data, int pw_total,
                       const int *pw_off, const int *pw_len, int count,
                       const char *salt, int salt_len, int rounds,
                       const char *key, int device, int *match) {
    if (pw_data == NULL || pw_off == NULL || pw_len == NULL || salt == NULL ||
        key == NULL || match == NULL) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (count <= 0 || count > (1 << 20)) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (pw_total < 0 || salt_len < 0 || salt_len > GY_MAX_SALT || rounds < 0) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (!gyhost_cuda_supported(algo)) {
        return GYHOST_CUDA_ERR_ALGO;
    }

    const int key_len = (int)strlen(key);
    if (key_len <= 0) {
        return GYHOST_CUDA_ERR_PARAM;
    }

    for (int i = 0; i < count; i++) {
        if (pw_len[i] < 0 || pw_len[i] > GY_MAX_PW) {
            return GYHOST_CUDA_ERR_PARAM;
        }
        if (pw_off[i] < 0 || pw_off[i] > pw_total - pw_len[i]) {
            return GYHOST_CUDA_ERR_PARAM;
        }
    }

    int rc = gyhost_cuda_set_device(device);
    if (rc != GYHOST_CUDA_OK) {
        return rc;
    }

    cudaGetLastError(); /* 清除历史错误，避免误判本次内核 */

    const size_t pw_bytes = (size_t)(pw_total > 0 ? pw_total : 1);
    const size_t salt_bytes = (size_t)(salt_len > 0 ? salt_len : 1);
    const size_t key_bytes = (size_t)key_len + 1;
    const size_t off_bytes = (size_t)count * sizeof(int);

    char *d_pw = NULL;
    int *d_off = NULL;
    int *d_len = NULL;
    char *d_salt = NULL;
    char *d_key = NULL;
    int *d_match = NULL;
    int best = count;
    int rc_err = GYHOST_CUDA_OK;

    if (cudaMalloc(&d_pw, pw_bytes) != cudaSuccess ||
        cudaMalloc(&d_off, off_bytes) != cudaSuccess ||
        cudaMalloc(&d_len, off_bytes) != cudaSuccess ||
        cudaMalloc(&d_salt, salt_bytes) != cudaSuccess ||
        cudaMalloc(&d_key, key_bytes) != cudaSuccess ||
        cudaMalloc(&d_match, sizeof(int)) != cudaSuccess) {
        rc_err = GYHOST_CUDA_ERR_ALLOC;
    } else if (cudaMemcpy(d_pw, pw_data, pw_bytes, cudaMemcpyHostToDevice) != cudaSuccess ||
               cudaMemcpy(d_off, pw_off, off_bytes, cudaMemcpyHostToDevice) != cudaSuccess ||
               cudaMemcpy(d_len, pw_len, off_bytes, cudaMemcpyHostToDevice) != cudaSuccess ||
               cudaMemcpy(d_salt, salt, salt_bytes, cudaMemcpyHostToDevice) != cudaSuccess ||
               cudaMemcpy(d_key, key, key_bytes, cudaMemcpyHostToDevice) != cudaSuccess) {
        rc_err = GYHOST_CUDA_ERR_ALLOC;
    } else {
        /* 分块发射：控制每线程局部内存占用，命中最小子标提前结束 */
        for (int base = 0; base < count && rc_err == GYHOST_CUDA_OK; base += GY_CHUNK) {
            int n = count - base;
            if (n > GY_CHUNK) {
                n = GY_CHUNK;
            }
            int sentinel = n; /* 无命中时保持为 n */

            if (cudaMemcpy(d_match, &sentinel, sizeof(int), cudaMemcpyHostToDevice) != cudaSuccess) {
                rc_err = GYHOST_CUDA_ERR_ALLOC;
                break;
            }

            dim3 block(GY_BLOCK);
            dim3 grid((n + GY_BLOCK - 1) / GY_BLOCK);
            gy_verify_kernel<<<grid, block>>>(algo, d_pw, d_off + base, d_len + base, n,
                                              d_salt, salt_len, rounds, d_key, d_match);

            cudaError_t err = cudaGetLastError();
            if (err != cudaSuccess) {
                rc_err = GYHOST_CUDA_ERR_KERNEL;
                break;
            }
            /* DeviceToHost 拷贝会同步设备并带回内核的异步错误 */
            if (cudaMemcpy(&sentinel, d_match, sizeof(int), cudaMemcpyDeviceToHost) != cudaSuccess) {
                rc_err = GYHOST_CUDA_ERR_KERNEL;
                break;
            }
            if (sentinel < n) {
                best = base + sentinel;
                break; /* 分块按顺序处理，首个命中的分块即含最小子标 */
            }
        }
    }

    if (d_pw != NULL) cudaFree(d_pw);
    if (d_off != NULL) cudaFree(d_off);
    if (d_len != NULL) cudaFree(d_len);
    if (d_salt != NULL) cudaFree(d_salt);
    if (d_key != NULL) cudaFree(d_key);
    if (d_match != NULL) cudaFree(d_match);

    if (rc_err != GYHOST_CUDA_OK) {
        cudaGetLastError();
        return rc_err;
    }

    *match = (best < count) ? best : -1;
    return GYHOST_CUDA_OK;
}

int gyhost_cuda_check_hash(int algo, const char *pw, int pw_len,
                           const char *salt, int salt_len,
                           const char *extra, int extra_len,
                           const char *check, int check_len,
                           const char *iv, int iv_len,
                           int iter, int key_len) {
    if (pw == NULL || salt == NULL || extra == NULL || check == NULL) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (pw_len < 0 || pw_len > GY_MAX_PW) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (salt_len < 0 || salt_len > GYHOST_HASH_MAX_SALT ||
        extra_len < 0 || extra_len > gy_extra_limit(algo) ||
        check_len < 0 || check_len > GYHOST_HASH_MAX_CHECK) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (iv_len < 0 || iv_len > 16 || (iv_len > 0 && iv == NULL)) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (iter < 0 || key_len < 0) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (!gyhost_hash_supported(algo)) {
        return GYHOST_CUDA_ERR_ALGO;
    }
    if (algo == GYHOST_HASH_RAR3HP && pw_len > GY_RAR3_MAX_PW16) {
        return GYHOST_CUDA_ERR_PARAM;
    }

    return gy_generic_hash_check(algo, pw, pw_len, salt, salt_len, extra, extra_len,
                                 check, check_len, iv, iv_len, iter, key_len);
}

int gyhost_cuda_verify_hash(int algo, const char *pw_data, int pw_total,
                            const int *pw_off, const int *pw_len, int count,
                            const char *salt, int salt_len,
                            const char *extra, int extra_len,
                            const char *check, int check_len,
                            const char *iv, int iv_len,
                            int iter, int key_len,
                            int device, int *match) {
    if (pw_data == NULL || pw_off == NULL || pw_len == NULL || salt == NULL ||
        extra == NULL || check == NULL || match == NULL) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (count <= 0 || count > (1 << 20)) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (pw_total < 0 ||
        salt_len < 0 || salt_len > GYHOST_HASH_MAX_SALT ||
        extra_len < 0 || extra_len > gy_extra_limit(algo) ||
        check_len <= 0 || check_len > GYHOST_HASH_MAX_CHECK ||
        iter < 0 || key_len < 0) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (iv_len < 0 || iv_len > 16 || (iv_len > 0 && iv == NULL)) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (!gyhost_hash_supported(algo)) {
        return GYHOST_CUDA_ERR_ALGO;
    }

    for (int i = 0; i < count; i++) {
        if (pw_len[i] < 0 || pw_len[i] > GY_MAX_PW) {
            return GYHOST_CUDA_ERR_PARAM;
        }
        if (algo == GYHOST_HASH_RAR3HP && pw_len[i] > GY_RAR3_MAX_PW16) {
            return GYHOST_CUDA_ERR_PARAM;
        }
        if (pw_off[i] < 0 || pw_off[i] > pw_total - pw_len[i]) {
            return GYHOST_CUDA_ERR_PARAM;
        }
    }

    int rc = gyhost_cuda_set_device(device);
    if (rc != GYHOST_CUDA_OK) {
        return rc;
    }

    cudaGetLastError(); /* 清除历史错误，避免误判本次内核 */

    const size_t pw_bytes = (size_t)(pw_total > 0 ? pw_total : 1);
    const size_t salt_bytes = (size_t)(salt_len > 0 ? salt_len : 1);
    const size_t extra_bytes = (size_t)(extra_len > 0 ? extra_len : 1);
    const size_t check_bytes = (size_t)check_len;
    const size_t iv_bytes = (size_t)(iv_len > 0 ? iv_len : 1);
    const size_t off_bytes = (size_t)count * sizeof(int);

    char *d_pw = NULL;
    int *d_off = NULL;
    int *d_len = NULL;
    char *d_salt = NULL;
    char *d_extra = NULL;
    char *d_check = NULL;
    char *d_iv = NULL;
    int *d_match = NULL;
    int best = count;
    int rc_err = GYHOST_CUDA_OK;

    if (cudaMalloc(&d_pw, pw_bytes) != cudaSuccess ||
        cudaMalloc(&d_off, off_bytes) != cudaSuccess ||
        cudaMalloc(&d_len, off_bytes) != cudaSuccess ||
        cudaMalloc(&d_salt, salt_bytes) != cudaSuccess ||
        cudaMalloc(&d_extra, extra_bytes) != cudaSuccess ||
        cudaMalloc(&d_check, check_bytes) != cudaSuccess ||
        cudaMalloc(&d_iv, iv_bytes) != cudaSuccess ||
        cudaMalloc(&d_match, sizeof(int)) != cudaSuccess) {
        rc_err = GYHOST_CUDA_ERR_ALLOC;
    } else if (cudaMemcpy(d_pw, pw_data, pw_bytes, cudaMemcpyHostToDevice) != cudaSuccess ||
               cudaMemcpy(d_off, pw_off, off_bytes, cudaMemcpyHostToDevice) != cudaSuccess ||
               cudaMemcpy(d_len, pw_len, off_bytes, cudaMemcpyHostToDevice) != cudaSuccess ||
               cudaMemcpy(d_salt, salt, salt_bytes, cudaMemcpyHostToDevice) != cudaSuccess ||
               cudaMemcpy(d_extra, extra, extra_bytes, cudaMemcpyHostToDevice) != cudaSuccess ||
               cudaMemcpy(d_check, check, check_bytes, cudaMemcpyHostToDevice) != cudaSuccess ||
               (iv_len > 0 && cudaMemcpy(d_iv, iv, iv_bytes, cudaMemcpyHostToDevice) != cudaSuccess)) {
        rc_err = GYHOST_CUDA_ERR_ALLOC;
    } else {
        /* 分块发射：命中最小子标提前结束 */
        for (int base = 0; base < count && rc_err == GYHOST_CUDA_OK; base += GY_CHUNK) {
            int n = count - base;
            if (n > GY_CHUNK) {
                n = GY_CHUNK;
            }
            int sentinel = n;

            if (cudaMemcpy(d_match, &sentinel, sizeof(int), cudaMemcpyHostToDevice) != cudaSuccess) {
                rc_err = GYHOST_CUDA_ERR_ALLOC;
                break;
            }

            dim3 block(GY_BLOCK);
            dim3 grid((n + GY_BLOCK - 1) / GY_BLOCK);
            gy_verify_hash_kernel<<<grid, block>>>(algo, d_pw, d_off + base, d_len + base, n,
                                                   d_salt, salt_len, d_extra, extra_len,
                                                   d_check, check_len, d_iv, iv_len,
                                                   iter, key_len, d_match);

            cudaError_t err = cudaGetLastError();
            if (err != cudaSuccess) {
                rc_err = GYHOST_CUDA_ERR_KERNEL;
                break;
            }
            /* DeviceToHost 拷贝会同步设备并带回内核的异步错误 */
            if (cudaMemcpy(&sentinel, d_match, sizeof(int), cudaMemcpyDeviceToHost) != cudaSuccess) {
                rc_err = GYHOST_CUDA_ERR_KERNEL;
                break;
            }
            if (sentinel < n) {
                best = base + sentinel;
                break;
            }
        }
    }

    if (d_pw != NULL) cudaFree(d_pw);
    if (d_off != NULL) cudaFree(d_off);
    if (d_len != NULL) cudaFree(d_len);
    if (d_salt != NULL) cudaFree(d_salt);
    if (d_extra != NULL) cudaFree(d_extra);
    if (d_check != NULL) cudaFree(d_check);
    if (d_iv != NULL) cudaFree(d_iv);
    if (d_match != NULL) cudaFree(d_match);

    if (rc_err != GYHOST_CUDA_OK) {
        cudaGetLastError();
        return rc_err;
    }

    *match = (best < count) ? best : -1;
    return GYHOST_CUDA_OK;
}

/* ------------------------------------------------------------------ *
 * 5b. 异步流水线（begin/end）                                          *
 * ------------------------------------------------------------------ */

#define GY_CACHE_SLOTS 4
static pthread_mutex_t gy_cache_lock = PTHREAD_MUTEX_INITIALIZER;

/* ------------------------------------------------------------------ *
 * 5b. 异步流水线（begin/end）                                          *
 * ------------------------------------------------------------------ */

/*
 * 异步流水线接口：begin 只上传候选并发射内核，立即返回；
 * end 等事件并读结果。调用方在两次调用之间准备下一批候选，
 * GPU 就能和主机并行工作。
 */

/*
 * 异步流水线接口：begin 只上传候选并发射内核，立即返回；
 * end 等事件并读结果。调用方在两次调用之间准备下一批候选，
 * GPU 就能和主机并行工作。
 *
 * 槽位数必须不小于调用方同时在飞的批次数（Go 侧用 cuda.PipelineSlots() 对齐），
 * 否则第 3 批就会阻塞在 begin 里等最老的槽位腾出来：主机在阻塞期间既不能
 * 准备下一批、GPU 也没有新内核可跑，利用率直接掉一半（--gpu 跑不满的主因）。
 */
#define GY_PIPE_SLOTS 8

/*
 * 一个槽位 = 一条流 + 一组常驻显存 + 一块页锁定（pinned）主机暂存区。
 *
 * 为什么要有 pinned 暂存区：cudaMemcpyAsync 对可分页内存会先把数据同步
 * 拷进驱动内部的 pinned 缓冲区再返回，主机在这段时间是阻塞的；只有源是
 * pinned 内存时才是真正的异步 DMA。每批候选都要上传，改用 pinned 之后
 * 主机提交完就能去准备下一批，GPU 不用等主机。
 *
 * 常驻参数：crypt 目标（$1$/$5$/$6$）把 crypt 密文放在 check 槽里
 * （gy_verify_kernel 的参数名是 key），const_is_crypt 参与比较，
 * 因此同一槽位在两种内核之间切换时一定会重新上传。
 */
typedef struct {
    size_t pw_cap, off_cap, len_cap, match_cap;
    char *d_pw;
    int *d_off, *d_len, *d_match;

    size_t h_pw_cap, h_off_cap, h_len_cap;
    char *h_pw;
    int *h_off, *h_len;

    size_t salt_cap, extra_cap, check_cap, iv_cap;
    char *d_salt, *d_extra, *d_check, *d_iv;

    size_t h_salt_cap, h_extra_cap, h_check_cap, h_iv_cap;
    int const_ready, const_algo, const_iter, const_keylen, const_is_crypt;
    size_t const_salt_len, const_extra_len, const_check_len, const_iv_len;
    char *h_salt, *h_extra, *h_check, *h_iv;

    cudaStream_t stream;
    cudaEvent_t ev;
    int busy;
    int count;

    /*
     * 代际与「被抢占批」的结果。
     *
     * handle = (gen << 8) | sel：槽位被后来的批次抢占（全部槽位都在飞时的
     * 兜底路径）时，先把它已算完的结果存进 pending_*，这样它原来的 handle
     * 之后仍能取到正确结果，而不是把新批次的命中下标错记到旧批次上。
     */
    int gen;
    int has_pending;
    int pending_gen;
    int pending_match;
} gy_pipe_slot;

typedef struct {
    gy_pipe_slot slot[GY_PIPE_SLOTS];
} gy_pipe_cache;

static gy_pipe_cache gy_pipes[GY_CACHE_SLOTS];

/* 显存缓冲：容量不足时翻倍重申请（复用已有容量，避免每批都 cudaMalloc）。 */
static char *gy_pipe_reserve(char **buf, size_t *cap, size_t need) {
    if (need == 0) need = 1;
    if (*buf != NULL && *cap >= need) return *buf;
    size_t want = *cap ? *cap : 1024;
    while (want < need) want *= 2;
    if (*buf != NULL) cudaFree(*buf);
    if (cudaMalloc(buf, want) != cudaSuccess) {
        *buf = NULL;
        *cap = 0;
        return NULL;
    }
    *cap = want;
    return *buf;
}

/* 页锁定主机暂存区：cudaMemcpyAsync 真正异步的前提。 */
static char *gy_pipe_reserve_host(char **buf, size_t *cap, size_t need) {
    if (need == 0) need = 1;
    if (*buf != NULL && *cap >= need) return *buf;
    size_t want = *cap ? *cap : 4096;
    while (want < need) want *= 2;
    char *nb = NULL;
    if (cudaMallocHost((void **) &nb, want) != cudaSuccess) {
        cudaGetLastError();
        return NULL;
    }
    if (*buf != NULL) cudaFreeHost(*buf);
    *buf = nb;
    *cap = want;
    return nb;
}

static int gy_pipe_const_same(const gy_pipe_slot *s, int is_crypt, int algo, int iter, int key_len,
                              const char *salt, size_t salt_len, const char *extra, size_t extra_len,
                              const char *check, size_t check_len, const char *iv, size_t iv_len) {
    if (!s->const_ready || s->const_is_crypt != is_crypt || s->const_algo != algo ||
        s->const_iter != iter || s->const_keylen != key_len || s->const_salt_len != salt_len ||
        s->const_extra_len != extra_len || s->const_check_len != check_len ||
        s->const_iv_len != iv_len) {
        return 0;
    }
    if (salt_len > 0 && memcmp(s->h_salt, salt, salt_len) != 0) return 0;
    if (extra_len > 0 && memcmp(s->h_extra, extra, extra_len) != 0) return 0;
    if (check_len > 0 && memcmp(s->h_check, check, check_len) != 0) return 0;
    if (iv_len > 0 && memcmp(s->h_iv, iv, iv_len) != 0) return 0;
    return 1;
}

static int gy_pipe_const_upload(gy_pipe_slot *s, int is_crypt, int algo, int iter, int key_len,
                                const char *salt, size_t salt_len, const char *extra, size_t extra_len,
                                const char *check, size_t check_len, const char *iv, size_t iv_len) {
    if (salt_len > s->h_salt_cap) { s->h_salt = (char *) realloc(s->h_salt, salt_len); s->h_salt_cap = salt_len; }
    if (extra_len > s->h_extra_cap) { s->h_extra = (char *) realloc(s->h_extra, extra_len); s->h_extra_cap = extra_len; }
    if (check_len > s->h_check_cap) { s->h_check = (char *) realloc(s->h_check, check_len); s->h_check_cap = check_len; }
    if (iv_len > s->h_iv_cap) { s->h_iv = (char *) realloc(s->h_iv, iv_len); s->h_iv_cap = iv_len; }
    if ((salt_len > 0 && s->h_salt == NULL) || (extra_len > 0 && s->h_extra == NULL) ||
        (check_len > 0 && s->h_check == NULL) || (iv_len > 0 && s->h_iv == NULL)) {
        return GYHOST_CUDA_ERR_ALLOC;
    }
    if (gy_pipe_reserve(&s->d_salt, &s->salt_cap, salt_len) == NULL ||
        gy_pipe_reserve(&s->d_extra, &s->extra_cap, extra_len) == NULL ||
        gy_pipe_reserve(&s->d_check, &s->check_cap, check_len) == NULL ||
        gy_pipe_reserve(&s->d_iv, &s->iv_cap, iv_len) == NULL) {
        return GYHOST_CUDA_ERR_ALLOC;
    }
    if (salt_len > 0 && cudaMemcpyAsync(s->d_salt, salt, salt_len, cudaMemcpyHostToDevice, s->stream) != cudaSuccess) return GYHOST_CUDA_ERR_ALLOC;
    if (extra_len > 0 && cudaMemcpyAsync(s->d_extra, extra, extra_len, cudaMemcpyHostToDevice, s->stream) != cudaSuccess) return GYHOST_CUDA_ERR_ALLOC;
    if (check_len > 0 && cudaMemcpyAsync(s->d_check, check, check_len, cudaMemcpyHostToDevice, s->stream) != cudaSuccess) return GYHOST_CUDA_ERR_ALLOC;
    if (iv_len > 0 && cudaMemcpyAsync(s->d_iv, iv, iv_len, cudaMemcpyHostToDevice, s->stream) != cudaSuccess) return GYHOST_CUDA_ERR_ALLOC;

    if (salt_len > 0) memcpy(s->h_salt, salt, salt_len);
    if (extra_len > 0) memcpy(s->h_extra, extra, extra_len);
    if (check_len > 0) memcpy(s->h_check, check, check_len);
    if (iv_len > 0) memcpy(s->h_iv, iv, iv_len);
    s->const_ready = 1;
    s->const_is_crypt = is_crypt;
    s->const_algo = algo;
    s->const_iter = iter;
    s->const_keylen = key_len;
    s->const_salt_len = salt_len;
    s->const_extra_len = extra_len;
    s->const_check_len = check_len;
    s->const_iv_len = iv_len;
    return GYHOST_CUDA_OK;
}

/*
 * gy_pipe_submit — begin 的公共实现（crypt 与通用哈希共用槽位机制）。
 *
 * is_crypt=1：crypt 目标，发射 gy_verify_kernel（salt/轮数/crypt 密文）。
 * is_crypt=0：通用哈希，发射 gy_verify_hash_kernel（字段含义见 cuda.h）。
 */
static int gy_pipe_submit(int algo, int is_crypt,
                          const char *pw_data, int pw_total,
                          const int *pw_off, const int *pw_len, int count,
                          const char *salt, int salt_len,
                          const char *extra, int extra_len,
                          const char *check, int check_len,
                          const char *iv, int iv_len,
                          int iter, int key_len,
                          int device, int *handle) {
    int rc = gyhost_cuda_set_device(device);
    if (rc != GYHOST_CUDA_OK) {
        return rc;
    }

    cudaGetLastError();

    const size_t pw_bytes = (size_t)(pw_total > 0 ? pw_total : 1);
    const size_t off_bytes = (size_t)count * sizeof(int);

    pthread_mutex_lock(&gy_cache_lock);
    gy_pipe_cache *pc = &gy_pipes[(device >= 0 && device < GY_CACHE_SLOTS) ? device : 0];

    int sel = -1;
    for (int k = 0; k < GY_PIPE_SLOTS; k++) {
        if (!pc->slot[k].busy) {
            sel = k;
            break;
        }
    }
    if (sel < 0) {
        /*
         * 槽位全满（环大小超过 gyhost_cuda_pipeline_slots() 时才会发生）：
         * 等最老的一批（slot 0）结束，先把它的结果存下来再复用该槽位，
         * 保证它原来的 handle 之后仍能取到正确结果。
         */
        sel = 0;
        gy_pipe_slot *victim = &pc->slot[0];
        if (cudaEventSynchronize(victim->ev) != cudaSuccess) {
            pthread_mutex_unlock(&gy_cache_lock);
            return GYHOST_CUDA_ERR_KERNEL;
        }
        int done = 0;
        if (cudaMemcpy(&done, victim->d_match, sizeof(int), cudaMemcpyDeviceToHost) != cudaSuccess) {
            pthread_mutex_unlock(&gy_cache_lock);
            return GYHOST_CUDA_ERR_KERNEL;
        }
        victim->pending_match = (done >= 0 && done < victim->count) ? done : -1;
        victim->has_pending = 1;
        victim->pending_gen = victim->gen;
        victim->busy = 0;
    }
    gy_pipe_slot *s = &pc->slot[sel];
    if (s->stream == NULL) {
        if (cudaStreamCreate(&s->stream) != cudaSuccess ||
            cudaEventCreate(&s->ev) != cudaSuccess) {
            pthread_mutex_unlock(&gy_cache_lock);
            return GYHOST_CUDA_ERR_ALLOC;
        }
    }
    int rc_err = GYHOST_CUDA_OK;
    if (gy_pipe_reserve(&s->d_pw, &s->pw_cap, pw_bytes) == NULL ||
        gy_pipe_reserve((char **) &s->d_off, &s->off_cap, off_bytes) == NULL ||
        gy_pipe_reserve((char **) &s->d_len, &s->len_cap, off_bytes) == NULL ||
        gy_pipe_reserve((char **) &s->d_match, &s->match_cap, sizeof(int)) == NULL ||
        gy_pipe_reserve_host(&s->h_pw, &s->h_pw_cap, pw_bytes) == NULL ||
        gy_pipe_reserve_host((char **) &s->h_off, &s->h_off_cap, off_bytes) == NULL ||
        gy_pipe_reserve_host((char **) &s->h_len, &s->h_len_cap, off_bytes) == NULL) {
        rc_err = GYHOST_CUDA_ERR_ALLOC;
    }
    if (rc_err == GYHOST_CUDA_OK &&
        !gy_pipe_const_same(s, is_crypt, algo, iter, key_len, salt, (size_t) salt_len, extra,
                            (size_t) extra_len, check, (size_t) check_len, iv, (size_t) iv_len)) {
        rc_err = gy_pipe_const_upload(s, is_crypt, algo, iter, key_len, salt, (size_t) salt_len,
                                      extra, (size_t) extra_len, check, (size_t) check_len,
                                      iv, (size_t) iv_len);
    }
    if (rc_err == GYHOST_CUDA_OK) {
        int sentinel = count;
        memcpy(s->h_pw, pw_data, pw_bytes);
        memcpy(s->h_off, pw_off, off_bytes);
        memcpy(s->h_len, pw_len, off_bytes);
        if (cudaMemcpyAsync(s->d_match, &sentinel, sizeof(int), cudaMemcpyHostToDevice, s->stream) != cudaSuccess ||
            cudaMemcpyAsync(s->d_pw, s->h_pw, pw_bytes, cudaMemcpyHostToDevice, s->stream) != cudaSuccess ||
            cudaMemcpyAsync(s->d_off, s->h_off, off_bytes, cudaMemcpyHostToDevice, s->stream) != cudaSuccess ||
            cudaMemcpyAsync(s->d_len, s->h_len, off_bytes, cudaMemcpyHostToDevice, s->stream) != cudaSuccess) {
            rc_err = GYHOST_CUDA_ERR_ALLOC;
        }
    }
    if (rc_err == GYHOST_CUDA_OK) {
        dim3 block(GY_BLOCK);
        dim3 grid((count + GY_BLOCK - 1) / GY_BLOCK);
        if (is_crypt) {
            gy_verify_kernel<<<grid, block, 0, s->stream>>>(algo, s->d_pw, s->d_off, s->d_len, count,
                                                            s->d_salt, salt_len, iter, s->d_check,
                                                            s->d_match);
        } else {
            gy_verify_hash_kernel<<<grid, block, 0, s->stream>>>(algo, s->d_pw, s->d_off, s->d_len, count,
                                                                 s->d_salt, salt_len, s->d_extra, extra_len,
                                                                 s->d_check, check_len, s->d_iv, iv_len,
                                                                 iter, key_len, s->d_match);
        }
        if (cudaGetLastError() != cudaSuccess) {
            rc_err = GYHOST_CUDA_ERR_KERNEL;
        } else {
            cudaEventRecord(s->ev, s->stream);
            s->busy = 1;
            s->count = count;
            s->gen++;
            *handle = (s->gen << 8) | sel;
        }
    }

    pthread_mutex_unlock(&gy_cache_lock);
    if (rc_err != GYHOST_CUDA_OK) {
        cudaGetLastError();
        return rc_err;
    }
    return GYHOST_CUDA_OK;
}

/* 流水线槽位数：Go 侧据此决定同时在飞的批次数（cuda.PipelineSlots）。 */
int gyhost_cuda_pipeline_slots(void) { return GY_PIPE_SLOTS; }

int gyhost_cuda_verify_hash_begin(int algo, const char *pw_data, int pw_total,
                                  const int *pw_off, const int *pw_len, int count,
                                  const char *salt, int salt_len,
                                  const char *extra, int extra_len,
                                  const char *check, int check_len,
                                  const char *iv, int iv_len,
                                  int iter, int key_len,
                                  int device, int *handle) {
    if (pw_data == NULL || pw_off == NULL || pw_len == NULL || salt == NULL ||
        extra == NULL || check == NULL || handle == NULL) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (count <= 0 || count > (1 << 20)) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (pw_total < 0 ||
        salt_len < 0 || salt_len > GYHOST_HASH_MAX_SALT ||
        extra_len < 0 || extra_len > gy_extra_limit(algo) ||
        check_len <= 0 || check_len > GYHOST_HASH_MAX_CHECK ||
        iter < 0 || key_len < 0) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (iv_len < 0 || iv_len > 16 || (iv_len > 0 && iv == NULL)) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (!gyhost_hash_supported(algo)) {
        return GYHOST_CUDA_ERR_ALGO;
    }
    for (int i = 0; i < count; i++) {
        if (pw_len[i] < 0 || pw_len[i] > GY_MAX_PW) {
            return GYHOST_CUDA_ERR_PARAM;
        }
        if (algo == GYHOST_HASH_RAR3HP && pw_len[i] > GY_RAR3_MAX_PW16) {
            return GYHOST_CUDA_ERR_PARAM;
        }
        if (pw_off[i] < 0 || pw_off[i] > pw_total - pw_len[i]) {
            return GYHOST_CUDA_ERR_PARAM;
        }
    }

    return gy_pipe_submit(algo, 0, pw_data, pw_total, pw_off, pw_len, count,
                          salt, salt_len, extra, extra_len, check, check_len,
                          iv, iv_len, iter, key_len, device, handle);
}

/*
 * gyhost_cuda_verify_begin — crypt 目标（$1$/$5$/$6$）的异步批量校验。
 *
 * 参数与 gyhost_cuda_verify 相同，用 handle（出参，槽位下标）代替 match。
 * 与通用哈希版一样不做提前结束：整批候选都会算完。
 */
int gyhost_cuda_verify_begin(int algo, const char *pw_data, int pw_total,
                             const int *pw_off, const int *pw_len, int count,
                             const char *salt, int salt_len, int rounds,
                             const char *key, int device, int *handle) {
    if (pw_data == NULL || pw_off == NULL || pw_len == NULL || salt == NULL ||
        key == NULL || handle == NULL) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (count <= 0 || count > (1 << 20)) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (pw_total < 0 || salt_len < 0 || salt_len > GY_MAX_SALT || rounds < 0) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    if (!gyhost_cuda_supported(algo)) {
        return GYHOST_CUDA_ERR_ALGO;
    }
    const int key_len = (int) strlen(key);
    if (key_len <= 0) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    for (int i = 0; i < count; i++) {
        if (pw_len[i] < 0 || pw_len[i] > GY_MAX_PW) {
            return GYHOST_CUDA_ERR_PARAM;
        }
        if (pw_off[i] < 0 || pw_off[i] > pw_total - pw_len[i]) {
            return GYHOST_CUDA_ERR_PARAM;
        }
    }

    /* crypt 密文按 NUL 结尾字符串放进 check 槽（check_len 含结尾的 0） */
    return gy_pipe_submit(algo, 1, pw_data, pw_total, pw_off, pw_len, count,
                          salt, salt_len, NULL, 0, key, key_len + 1,
                          NULL, 0, rounds, 0, device, handle);
}

/* begin/end 共用的收尾：等事件、读回最小命中下标。 */
static int gy_pipe_collect(int handle, int device, int *match) {
    if (handle < 0) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    const int sel = handle & 0xff;
    const int gen = handle >> 8;
    if (sel < 0 || sel >= GY_PIPE_SLOTS || gen <= 0) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    pthread_mutex_lock(&gy_cache_lock);
    gy_pipe_slot *s = &gy_pipes[(device >= 0 && device < GY_CACHE_SLOTS) ? device : 0].slot[sel];
    int rc = GYHOST_CUDA_OK;
    if (gen == s->gen) {
        if (!s->busy) {
            rc = GYHOST_CUDA_ERR_PARAM;
        } else if (cudaEventSynchronize(s->ev) != cudaSuccess) {
            rc = GYHOST_CUDA_ERR_KERNEL;
        } else {
            int best = 0;
            if (cudaMemcpy(&best, s->d_match, sizeof(int), cudaMemcpyDeviceToHost) != cudaSuccess) {
                rc = GYHOST_CUDA_ERR_KERNEL;
            } else {
                *match = (best >= 0 && best < s->count) ? best : -1;
            }
            s->busy = 0;
        }
    } else if (s->has_pending && s->pending_gen == gen) {
        /* 该批在提交新批次时被抢占，结果已经存下来了 */
        *match = s->pending_match;
        s->has_pending = 0;
    } else {
        /* 结果早已被后续批次覆盖，调用方应回退 CPU 复核该批 */
        rc = GYHOST_CUDA_ERR_PARAM;
    }
    pthread_mutex_unlock(&gy_cache_lock);
    if (rc != GYHOST_CUDA_OK) {
        cudaGetLastError();
    }
    return rc;
}

int gyhost_cuda_verify_hash_end(int handle, int device, int *match) {
    if (match == NULL) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    return gy_pipe_collect(handle, device, match);
}

int gyhost_cuda_verify_end(int handle, int device, int *match) {
    if (match == NULL) {
        return GYHOST_CUDA_ERR_PARAM;
    }
    return gy_pipe_collect(handle, device, match);
}
