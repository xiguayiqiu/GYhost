# 更新日志

本文件记录 GYhost 每个版本的变化。只列用户可感知的变化与影响使用/构建的决策，
实现细节请看代码与提交历史。版本号见 `internal/cli/root.go` 的 `const Version`。

格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

---

## [0.1.5] — 2026-12-16

### 新增

- **`winhash` —— 计算 Windows 密码哈希**：参考项目 pypykatz 的 `winhash` 模块，
  支持 LM / NT / NTLMv2 响应密钥 / DCC / DCC2 / NetNTLMv2 六种哈希，
  单条（`-p`，可重复）或批量列表（`-i`，可同时使用）两种输入；
  结果带类型标签输出，`-o` 可写文件。NetNTLMv2 直接给出 hashcat `-m 5600` /
  Responder 格式的完整行；DCC2 底层 PRF 为 SHA1（与 Windows NL$ 缓存算法一致）。
  算法逐字节对齐参考实现，单元测试期望值全部由参考实现（unicrypto 运行时）生成。
- **`winhash` 新增三个解密操作**（对齐 pypykatz 的 `crypto` 子命令）：
  `gppass`（Group Policy 密码，AES-256-CBC 固定密钥）、`vnc`（VNC 密码，DES-CBC 固定密钥）、
  `ofscan`（TrendMicro OfficeScan 配置，支持 `!CRYPT!` / `!CRYPTEX!` / `!CRYPTEX3!` 三种格式，
  给文件路径时按行解析、单条失败不中断）。`!CRYPT!` 的自定义位洗牌算法与 CRC 校验逐字节对齐
  参考实现（table 常量由脚本从 pypykatz 源码转录）。
- **`winhash` 新增取证提取**（对齐 pypykatz 的 `registry` 与 `lsadecryptor`）：
  - `gyhost winhash sam -i SAM.save -s SYSTEM.save` —— 从注册表 hive 提取 bootkey 与
    各本地账户的 LM/NT 哈希（自实现 regf hive 解析器，含 RC4/AES 的 hashed bootkey 派生与
    双 DES 的 rid 密钥解密），输出与 pypykatz 逐字节一致。
  - `gyhost winhash lsa -i lsass.dmp` —— 解析 minidump（MDMP）并遍历 LSA 登录会话，
    用 lsasrv.dll 中的 DES/AES 密钥解密凭证，输出 NT / SHA1 / DPAPI 哈希；完整覆盖
    pypykatz 的全部认证包：MSV（含会话内 CREDMAN）、WDIGEST、Kerberos（含 AES 密钥
    与票据元数据）、SSP、LiveSSP、TSPKG、DPAPI（masterkey 与 GUID）、CloudAP（PRT）。
    会话字段与各包输出均与 pypykatz 参考实现逐字段一致（单样本验证）。
  - `sam`/`lsa` 均支持 `-w [密码字典]`：提取 NT 哈希后用字典逐个校验，直接给出
    明文密码（内置 MD4 校验，逐行流式读取大字典，同哈希去重）。
  - **`-w` 破解支持 `--gpu` 加速**（CUDA）：NT 哈希的底层是 MD4(UTF-16LE(pw))，
    内核新增裸 MD4 实现（`internal/cuda`，标准向量校验通过）；`-g/--gpu` 时用
    多槽位异步流水线批量喂 GPU（与 hashac 相同管线），超长候选与 GPU 故障自动
    回退 CPU，GPU 命中仍由 CPU 复核。
  - **`-w --gpu` 提速到 1G+ 候选/秒**：NT 哈希改为密码以原始 UTF-8 下发、UTF-16LE
    转换在 GPU 内核内完成（`HashNTMD4`，ASCII 走快速路径），消除主机侧逐候选转码
    瓶颈；破解改为 hashcat 字典模式——整个字典一次读入并行建行索引，之后每批只
    切片提交（CPU 零逐候选处理、只有 DMA 上传）。实测打包路径可达 2G+ 候选/秒，
    GPU 不再被主机饿着。
  - **`-w` 破解进度条实时**：GPU 路径改为流式读入字典、边读边建索引（read 随读入
    实时增长，大字典不再长时间停在 0）；`tried` 在提交批次时即计入，GPU 在飞期间
    进度与速度实时反映。
  - **`lsa` 支持物理内存镜像与 live 模式**：
    - `-i` 自动识别 minidump 与物理内存镜像（VMware .vmem / qemu / dd raw）。
      物理镜像用自实现页表遍历（PML4 定位 + 四级 VA→PA + 签名反查），不依赖模块表。
    - `-l` 直接读取运行中的 LSASS 进程（仅 Windows，需管理员权限）：
      CreateToolhelp32Snapshot 定位 lsass.exe → OpenProcess → EnumProcessModules
      → ReadProcessMemory，无需任何 dump 文件即可提取并配合 `-w` 破解明文。
- **`shadow` 支持 `$y$` yescrypt 破解**：现代发行版（Debian 13 / Ubuntu 24.04+ 等）
  的 shadow 默认用 yescrypt，此前本项目只能走 CPU。现在 CPU 与 GPU 两条路径都能校验 `$y$`，
  并且 CPU 侧不再逐候选重新解析哈希（参数与盐只解析一次）。
- **`$y$` 的 CUDA 内核**（`internal/cuda`）：完整的 yescrypt 实现（PBKDF2-HMAC-SHA256 +
  pwxform + ROMix），与 libxcrypt 逐字节一致，用 libxcrypt 生成的测试向量校验通过，
  AddressSanitizer 下无越界。GPU 侧按显存能容纳的候选数分波下发，
  显存不够放一个候选时自动回退 CPU。
- `internal/pwdhash` 新增 `ParseYescrypt`：解析 `$y$` 的参数（N、r）与解码后的盐、目标密钥，
  供 GPU 复算使用。
- **`hashac` 支持 `$y$` yescrypt（`-m 36100`）**：CPU 校验复用 `internal/pwdhash`；
  `--gpu` 时走独立的 yescrypt 内核，按显存能容纳的候选数分波下发。
  每波真正算完才推进字典进度与速率统计，慢速目标不会出现进度虚高、速率持续下滑；
  显存不足或内核出错时自动回退 CPU，GPU 命中仍由 CPU 复核。
- **`shadow` 进度行新增字典枚举进度**：以前只显示「已读入多少候选」，看不出枚举到哪了；
  现在显示「已枚举/总数 + 完成百分比」，并在总数已知时给出剩余时间估算。
  掩码模式的总数是精确的 keyspace；字典模式的总行数在后台另开文件句柄统计，
  不耽误开跑，数完之前只显示已枚举数量。

### 变更

- **CLI 界面与 GYscan/Client 对齐**：启动横幅改为渐变 ASCII 艺术字 + 洋红信息块，
  根帮助改用 `Usage:` / `Available Commands:` / `Flags:` 标题，彩色分组标题
  （`[ 分组 ]` + 灰色分隔线 + 15 列命令名），每组带一句灰色提示；
  版本输出统一为 `GYhost version vX.Y.Z`。
- **新增 `--lang zh|en` 全局参数**：显式切换界面语言，缺省仍按 `GYHOST_LANG` /
  `LC_ALL` / `LANG` / `LANGUAGE` 探测；`-V` 与 `-v` 都可用于显示版本。
- **`hashcat` 给出 `$y$` yescrypt 的模式号**：`$y$` 现在映射到 `-m 36100`
  （hashcat v8.0.0 新增的原生模式）。此前按「无原生模式」只显示算法名，
  `--list` 对照表也同步更新。
- **`$7$`（scrypt-crypt）改为明确报「不支持」**：此前 `$7$` 会被当成「支持但永远不匹配」，
  在报告里表现为「没破解出来」，与「字典没覆盖」完全是两回事。现在会像其它不支持的算法一样
  出现在「跳过」列表里。
- 去掉 `shadow --gpu` 关于 `$y$` yescrypt 的运行期提示（并发度受显存限制、
  小显存卡上多核 CPU 往往更快等说明已移入 README 的实测表）。
- **构建系统从 CMake 迁回 Makefile**（`[0.1.3]` 曾从 Makefile 迁到 CMake）：
  - 恢复根 `Makefile`（`make` / `make cpu` / `make cuda-lib` / `make test` /
    `make test-gpu` / `make vet` / `make fmt` / `make clean` / `make help`），
    默认 `make` 自动探测 nvcc，找到就编 `internal/cuda/libgyhost_cuda.a` 并走
    `go build -tags cuda`，否则回退纯 CPU。
  - 恢复 `internal/cuda/Makefile`（`ARCH` 默认 `native`，可用 `make ARCH=sm_86`
    指定目标架构）。
  - 删除 `CMakeLists.txt`（根与 `internal/cuda`）与 `cmake/GYhostHelp.cmake`；
    `build.sh` 改为直接 `go build`（GPU 目标先 `make -C internal/cuda`），
    `clean.sh` 与 `.gitignore` 同步去掉 CMake 相关内容。

### 修复

- `shadow` 的 GPU 混合管线原先只按 crypt 类目标（`$1$`/`$5$`/`$6$`）决定是否开 GPU 通道，
  只有 `$y$` 目标时通道不会被创建，GPU 侧一个候选都没跑。现在 crypt 与 yescrypt 各走一条通道。
- **`shadow --gpu` 的进度显示失真**：
  - 速率一路下滑——GPU 路径原先在**下发**候选时就把整批（65536 个）记成「已校验」，
    速率因此先虚高到几万次/秒，之后 GPU 每秒只完成几十次校验而耗时照涨，平均速率持续下跌。
    现在改成校验真正完成后才计数。
  - 进度直接 100%——字典进度原先由「最先拿到批次的消费者」推进，分发顺序让快目标
    （`$5$`/`$6$`）抢先推进，字典读完的瞬间进度就满了，而慢的 `$y$` 目标其实才跑了一小段。
    现在字典进度取**所有待破解目标里最慢的那个**，混用快慢哈希时也不会被快目标带跑偏。
- `shadow` 的 GPU 路径按内核的一次发射粒度分块下发（crypt 为 GY_CHUNK、yescrypt 为显存能
  容纳的并发候选数）。此前一个批次 65536 个候选整体下发，`$y$` 默认参数下要跑 36 分钟，
  进度长时间不动；分块后每波（默认参数约 173 个候选）推进一次。
  注意块不能小于内核粒度：内核是「一线程一候选」、耗时由最慢的一个 warp 决定，
  块变小并不会更快，只会把 GPU 并发度白白扔掉（实测块从 173 降到 40，吞吐掉了 4 倍）。

---

## [0.1.3] — 2026-09-29

本版本新增三个方向：**网络抓包分析（`net`）**、**内存取证（`mem`）**、**进程分析（`proc`）**，
并把原来散在各模块里的公共能力下沉到 `internal/`。

### 新增

- **`net` —— 离线分析 pcap/cap 抓包**：协议/会话统计、DNS、TLS、HTTP 解析与明文安全发现。
- **`mem` —— 内存取证**：分析活体进程或内存转储，跨平台支持扫描、字符串、熵、哈希、文件雕取、
  行为分析；提供 `write`/`patch`/`restore` 内存操作（默认预览，写入前自动备份，可回滚）。
- **`proc` —— 进程分析（Linux / macOS）**：进程列表、父子树、命令行、环境变量、打开的文件、资源占用，
  支持过滤/排序、JSON 输出。
- **`proc -r` 从 `/proc` 恢复文件（Linux 专有）**：两段式恢复——先扫出带编号的候选清单，
  再按编号/关键字/`all` 指定恢复，并可用 `-O/--outdir` 指定输出目录。扫描覆盖
  `exe`、`fd`、`cwd`/`root`、`map_files`；重点是「已从磁盘删除但仍被进程持有」的文件。
- 新增内部库以复用跨模块能力：`internal/mem`、`internal/proc`、`internal/pcap`、
  `internal/cliflag`（值可省略的 flag，供 `mem -l` / `proc -r` 共用）、`internal/maclite`
  （macOS libSystem 的无 cgo 绑定，供 `mem` 与 `proc` 共用）。

### 变更

- **构建系统从 Makefile 迁移到 CMake**（原 `Makefile` 与 `internal/cuda/Makefile` 已删除）：
  - 入口 `cmake -S . -B build && cmake --build build`；版本号仍从 `internal/cli/root.go` 提取，
    与 `build.sh` 共用同一来源，不会漂移。
  - 开关 `GYHOST_GPU`（`AUTO`/`ON`/`OFF`）、`GYHOST_CUDA_ARCH`、`GYHOST_BUILD_TESTS`。
  - 目标：`gyhost`、`gyhost-cpu`、`cuda-lib`、`vet`、`fmt`、`test`。
  - 单元测试接入 CTest：`ctest --test-dir build`；启用 CUDA 时自动多注册一份 `-tags cuda`。
  - `build.sh`（多平台交叉编译）已完全改为调用 CMake：每个目标走
    `cmake -S . -B build-dist/<goos>-<goarch> -DGYHOST_TARGET_OS=... -DGYHOST_TARGET_ARCH=...
    -DGYHOST_OUTPUT=... -DGYHOST_TRIMPATH=ON` 再 `cmake --build --target release`，
    脚本不再直接调用 `go build`——「交叉编译用什么参数」只在 CMakeLists.txt 里定义一处。
    GPU 目标复用 `build-cuda/` 以避免重复编译 `cuda.cu`。
  - 迁移中修掉两个 CMake 陷阱：`option()` 只能存 BOOL，三态值需用 `CACHE STRING`，
    否则 `AUTO` 会被落成 `OFF`、明明装了 nvcc 却静默走 CPU 分支；CUDA 静态库必须落在
    `internal/cuda/`（cgo 的 `-L${SRCDIR}` 要求），已用 `ARCHIVE_OUTPUT_DIRECTORY` 指定。
  - 手写 `Makefile` 与 `internal/cuda/Makefile` 已全部删除，仓库里不再有 Makefile。
    其 11 个目标（`all`/`build`/`gpu`/`cpu`/`cuda-lib`/`test`/`test-gpu`/`vet`/`fmt`/`clean`/`help`）
    均有 CMake 对应实现，无任何脚本调用 `make`；`ARCH=sm_86` → `-DGYHOST_CUDA_ARCH=86`，
    `EXTRA_NVCCFLAGS` → `-DGYHOST_CUDA_FLAGS`。`internal/cuda` 两个 Go 文件里
    指向 `make -C internal/cuda` 的注释同步改为 CMake 命令。
    注意 in-source 配置（`cmake .` 不带 `-B`）会在同名路径生成 Makefile，看起来像没删干净，
    `.gitignore` 已按完整路径忽略，`clean.sh` 按首行判定只清这种生成物。
  - 新增 `clean.sh`：一条命令清光所有 CMake 与 `go build` 产物（构建目录、CUDA 静态库、
    CMake 缓存、in-source 残留、日志），`--all` 连 `dist/` 发布产物一并清。
    也可从 CMake 调用 `--target gyhost-distclean`。
  - 新增 `cmake/GYhostHelp.cmake` 与 `--target gyhost-help`，输出本项目自己的用法说明
    （构建目标、`-D` 选项、交叉编译示例、清理方式）；`cmake -P cmake/GYhostHelp.cmake`
    可在 configure 之前查看。
  - 修掉生成器的 `clean` 删不掉本项目二进制的问题：本工程产物出自 `add_custom_target` +
    `go build`，不像 `add_executable` 自动登记输出，故补 `--target gyhost-clean` 显式删除
    （实测加 `BYPRODUCTS` 无效，Makefile 与 Ninja 两种生成器的 clean 都不删自定义目标的 byproduct）。
- **`proc` 模块只在 Linux（不含 Android/Termux）与 macOS 上编译**：Windows 走 WMI/CIM、
  Termux 的 `/proc` 受限，这两个平台的产物里没有 `proc` 子命令（不是「有命令但报不支持」），
  也不带上它约 9 KB 的中英文案。原因见下「修复」。
- 平台相关的模块注册从 `main.go` 拆到 `internal/platformmods/`（`proc.go` / `proc_off.go`
  按构建标签二选一），以便不同平台注册不同模块。放子包而不是留在根目录的
  `package main`，是为了让 `main.go` 只剩一次普通导入调用，平台分支集中在自己的包里。
- `internal/i18n` 中 `proc.*` 文案拆到带构建标签的 `proc.go` / `proc_off.go`，
  无该模块的平台不编译这些文案。
- README 大幅扩充：补齐 `net`/`mem`/`proc` 三个方向的用法、平台能力边界与目录结构说明。
- `build.sh` 注释补充 Termux/Windows 产物不含 `proc` 的说明。

### 修复

- **`proc` 的构建约束必须显式写 `!android`**：`GOOS=android` 会同时满足 `linux` 标签，
  只写 `linux` 会让 Termux 构建误把 `proc` 编进去。
- 修正 `proc` 在 Windows 构建下会因找不到包而失败的问题（模块注册改为按平台分文件）。
- `proc` 恢复清单表头缺少 `proc.col.path` 文案定义，会直接显示成键名 `"proc.col.path"`。
- 英文文案表里 `proc.col.size` 被误填为中文「大小」。
- 恢复扫描的统计行误用「进程总数」作标签，改为「扫描结果」（该行是文件候选统计，不是进程数）。

### 新增测试

- `modules/proc/i18n_keys_test.go`：校验「源码引用的每个 `proc.*` 键在中文/英文表中都有定义」，
  且英文文案不混入中文——防止上面那类不会编译报错、只在界面静默出错的问题再次发生。

### 已知限制

- `proc` 的 macOS 行为仅做了交叉编译与 vet 验证，尚未在真实 macOS 硬件上跑通。
- Linux `map_files` 恢复需要 `CAP_SYS_ADMIN`/root，未对真实已删除映射实测。
- 跨进程 `mem` 写入仅在 `self` 与可写 dump 文件上验证过；受环境 ptrace 策略限制，未对其它进程写入。
- 恢复出的文件重名时可能相互覆盖（碰撞映射尚未传递到后端 `Recover`）。
- `-r` 的关键字匹配为子串匹配，尚不是文档中示例那样的 glob 语义。

### 构建

- 构建入口已换成 CMake，**不再提供 Makefile**。最小命令：

  ```bash
  cmake -S . -B build && cmake --build build   # 自动探测 nvcc，装了就带 GPU
  cmake -S . -B build -DGYHOST_GPU=OFF         # 强制纯 CPU
  ```

  完整用法见 `cmake -P cmake/GYhostHelp.cmake` 或 `--target gyhost-help`。
- 交叉编译目标不变：Windows(amd64/arm64)、Linux(amd64/arm64)、macOS(amd64/arm64)、Termux(android/arm64)，
  用 `./build.sh`（内部已全部改为调用 CMake）。

---

## [0.1.2]

- 上一版本（提交 `d74adc9`）。具体变化未单独记录。

## [0.1.1]

- 上一版本（提交 `bffe1a8`）。具体变化未单独记录。

[0.1.5]: https://github.com/xiguayiqiu/GYhost/releases/tag/v0.1.5
[0.1.3]: https://github.com/xiguayiqiu/GYhost/releases/tag/v0.1.3
[0.1.2]: https://github.com/xiguayiqiu/GYhost/releases/tag/v0.1.2
[0.1.1]: https://github.com/xiguayiqiu/GYhost/releases/tag/v0.1.1
