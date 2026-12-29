# Tajimari 保护能力与跨平台验证矩阵

本文档汇总 Tajimari 的架构分层、核心保护能力矩阵、Tajimari SDK API 契约、回归验证命令与跨平台测试矩阵。

## 1. 架构分层概览

| 架构层 | 核心模块 | 职责 |
| :--- | :--- | :--- |
| **容器与加解密层** | `binary.cpp` · `archive.cpp` · `crypto.hpp` · `compress.cpp` | PE32/PE32+、ELF32/ELF64、Mach-O 32/64/Fat 元数据解析与边界校验；Footer v3、壳镜像 SHA-256 绑定 wrapped master key、三区域独立密钥派生、RFC 8439 ChaCha20 与 LZSS 编解码 |
| **Tajimari Stack VM（TJVM v2）** | `vm.hpp` · `vm.cpp` | 64 位栈式虚拟寄存器机（125 种语义 × 2 随机变体 = 250 个不透明槽位）、加密相对分发链、逐字段随机 Cryptor 链、跨字段滚动密钥、双向字节流、拆分立即数、逐保护 ARM64/x86-64 JIT 原生 Handler 桩、`seal_program` 内存保护与虚拟化守卫 |
| **目标机器码翻译** | `targetvm.hpp` · `targetvm.cpp` | ARM64 / x86-64 用户代码节逐指令翻译、函数与指令级入口映射、`TJMB` v2 Bundle 序列化、原用户机器码擦除（`code-scrubbed`，自动保留内联跳转表）与加载器初始化表中和 |
| **壳运行时与回调桥** | `shell.cpp` · `platform.cpp` | 自解压启动、双重 FNV-1a 校验、动态加载与 ELF COPY 重定位修复、导入名擦除、数据节/虚表回调重定向、JIT 原生调用与回调跳转桩、无锁回调栈槽、运行时保留与反调试/反虚拟机检测 |
| **代码变异与原地注入** | `mutator.hpp/.cpp` · `injector.hpp/.cpp` | ARM64 / x86-64 原生代码变异（MBA/常量拆分/不透明谓词/基本块乱序）、Ultra IR 变异；Mach-O/ELF/PE 64 位可执行文件与动态库原地可执行节注入（`--in-place`，零运行时壳、零临时文件） |
| **外部符号、工程与水印** | `symbols.hpp/.cpp` · `project.hpp/.cpp` | macOS `.dSYM`/DWARF、ld64/GNU/MSVC `.map` 与纯 C++20 Windows MSF 7.0 `.pdb` 外部符号加载；`.tjproj` 工程文件与归档/原地双路径软件水印扫描 |
| **许可与运行时配置** | `license.cpp` · `ed25519.cpp` · `runtime_config.cpp` | `TJE1` Ed25519 公钥签名与 `TJ1` HMAC-SHA256 v2 串号（携带 `code_key`）、SHA-256 串号吊销黑名单、跨平台 HWID、`TJRT` v4 运行时配置 trailer、混淆水印、虚拟文件封装与负载级字符串/资源加解密 |
| **Tajimari SDK** | `sdk/tajimari_sdk.h` · `sdk/tajimari_sdk.cpp` | 独立原生代码节实现的保护标记、运行时自检、C++20 编译期字符串加密解密、串号/许可/离线激活与虚拟文件读取接口 |

## 2. 保护能力矩阵

| 保护能力 | Tajimari 实现 | 验证证据 | 说明与边界 |
| :--- | :--- | :--- | :--- |
| **全量用户函数虚拟化** | `targetvm::translate_entry` 将用户代码节（`.text` / `__text`）全部指令翻译为共享 `TJVM v2` 栈式字节码，并生成覆盖每条指令地址的入口表 | `tajimari_tests`: `target machine translation`, `translator extended instructions`, `flag semantics and translator fixes`; `tajimari_e2e`: `pack and run samples` | 默认对所有可翻译用户代码全量虚拟化；SDK 标记（`TajimariBegin*` / `TajimariEnd`）同样由调度器上报并受 VM 保护 |
| **多态字节码与操作数混淆（TJVM v2）** | 不透明 Handler 槽位随机置换（250 槽位）、32 位加密相对跳转分发链、逐字段 3–8 步随机 Cryptor 链、跨字段滚动密钥、随机正向/反向字节流、64 位立即数 4 份拆分与 64 位完整性标签 | `tajimari_tests`: `vm`（TJVM v2 编码、随机化序列化往返、篡改拒绝）；`tajimari_e2e`: `vm tools` | blob 中不保存 Handler 语义表、明文指令偏移表或密钥表；寄存器/栈为 VM 运行时内部状态 |
| **逐保护线程化 JIT 原生 Handler** | 每次保护按 `program salt` 派生 250 段独立变异的 ARM64 / x86-64 原生机器码桩与原生 `threaded_runner` 线程化循环，直接连续执行最多 64 条 JIT 语义指令（含栈/ALU/移位/乘法/`Load8..64`/`Store8..64`/`Nop` 共 25 种核心算子），每步校验不透明 token | `tajimari_tests`: `vm`, `mutator, ultra, multi-VM, TJMB v4, threaded JIT, PE64 reloc`; `tajimari_e2e`: 多架构目标执行 | 复杂标志、bounds-checked 沙箱访存、浮点/向量与原生桥接走跨平台运行时辅助路径；无法分配可执行内存时自动回退解释器 |
| **原生代码变异、Ultra 与多异构 VM** | `mutator::mutate_native_function` 对 ARM64/x86-64 函数执行 MBA 恒等式展开、常量拆分、不透明谓词与基本块乱序；Ultra 模式先对 TJVM IR 注入 MBA/不透明谓词再进入 TJVM v2；`--vm-count 1..8` 跨多套独立盐值/槽位/JIT 桩的异构 VM 分配函数（`TJMB` v4） | `tajimari_tests`: `mutator, ultra, multi-VM, TJMB v4, threaded JIT, PE64 reloc`; `tajimari_e2e`: `mutation, ultra, and multi-VM` | 支持全量与按函数混排（原生 / 变异 / 虚拟化 / 极致） |
| **加密级 Lock-to-Key 与串号吊销** | `--lock-function` + `--lock-key` 以 `code_key` 按函数 ChaCha20 加密 VM 子包（受保护文件中不含密钥），仅在 v2 串号验证返回 `OK` 后动态解密；`--revoke-serial` 将串号 SHA-256 存入 `TJRT` v4 并在命中时返回 `TAJIMARI_SERIAL_REVOKED` 且清零 `code_key` | `tajimari_tests`: `lock-to-key, revocation, symbols, project, in-place injector`; `tajimari_e2e`: `lock-to-key, revocation, and real-time CRC` | 私钥与 `code_key` 永不写入产物，无合法串号硬性阻断 |
| **实时内存/文件 CRC 与间接导入跳板** | `--memory-protection` 在内存封装 VM 视图基础上建立内存代码段与磁盘文件的 FNV-1a CRC 基线，于 `TajimariIsValidImageCRC()` 与每 1024 次原生桥调用中实时检测动态篡改；`--import-protection` 除擦除导入名称外还将已绑定可执行 GOT/IAT 指针包装为随机 XOR 掩码的 JIT 间接跳转桩 | `tajimari_e2e`: `lock-to-key, revocation, and real-time CRC`（验证篡改后 CRC `1 -> 0`）、`pack modes and inspect` | 自动过滤非可执行数据指针（如 `std::cout`），仅包装可执行导入函数指针 |
| **外部符号、工程文件与软件水印** | `symbols::load_external_symbols` 支持 `.dSYM`/DWARF、ld64/GNU/MSVC `.map` 与纯 C++20 Windows MSF 7.0 `.pdb` 并自动发现同目录符号；`project::save_project/load_project` 支持 `.tjproj`；`--watermark` 与 `watermark scan` 覆盖归档 `TJRT` v4 与原地注入产物 | `tajimari_tests`: `lock-to-key, revocation, symbols, project, in-place injector`; `tajimari_e2e`: `external symbols, project, watermark, and in-place injection` | 剥离符号表后的二进制可通过外部符号按函数名选择保护 |
| **原地节注入、Linux 无文件与 Windows PE64 映射** | `--in-place` 直接对 Mach-O 64 位（`__TEXT` 空隙洞 / `__TJM` 新段）、ELF 64 位（`PT_NOTE`→`PT_LOAD`）与 PE 64 位（`.tjm`）可执行文件与 `.dylib`/`.so`/`.dll` 动态库原地注入变异代码与水印（零运行时壳、零临时文件）；Linux 优先 `memfd_create` 纯内存加载；Windows 支持 PE64 `VirtualAlloc` + `BASERELOC` + `IMPORT` + `VirtualProtect` 手动映射 | `tajimari_tests`: `mutator...PE64 reloc`, `...in-place injector`（ELF64 + PE64）；`tajimari_e2e`: `...in-place injection`（Tier-1/Tier-2 可执行文件 + `.dylib` 动态库） | `--in-place` 专用于零外壳原生代码变异与动态库保护；全量 VM/许可/虚拟文件使用轻量壳容器 |
| **负载压缩与分区域加密** | 自包含 LZSS 压缩（`--no-compress` 可关闭）+ RFC 8439 ChaCha20 加密；master key 经 `SHA-256(shell 前缀) + nonce` 掩码封装为 `wrapped_key`，再按区域索引派生 payload / VM 守卫 / 目标 VM 三套独立密钥 | `tajimari_tests`: `compression`, `archive`, `footer corruption offsets`; `tajimari_e2e`: `pack modes and inspect` | Footer 不保存明文密钥；各区域不重叠且做严格尺寸与标志一致性校验 |
| **双重完整性校验与防篡改** | 启动时先由虚拟化 `TJVM` 守卫字节码对还原负载计算 FNV-1a（返回 `0` 方放行），再由原生层复核；结合壳镜像 SHA-256 密钥绑定与 Footer 边界校验拒绝任意篡改 | `tajimari_tests`: `crypto`, `archive`, `footer corruption offsets`; `tajimari_e2e`: `crafted bundle rejection` 与篡改负载/Footer 用例 | 覆盖静态篡改检测与畸形容器拒绝 |
| **原代码擦除与初始化中和** | `targetvm::scrub_user_code` 以确定性伪随机字节覆盖存储负载中的 `.text`/`__text`（自动保留内联跳转表），`neutralize_init_arrays` 中和加载器可见初始化元数据，Unix 加载后立即删除临时明文 payload | `tajimari_e2e`: 默认断言 `code-scrubbed` 与 `target-virtualization`; `archive` 边界测试 | 不重写节表/重定位以移除调试节；macOS 加载前对临时擦除负载自动执行 ad-hoc 重签名 |
| **导入保护** | `--import-protection`；`BinaryInfo::import_name_ranges` 记录 PE 导入库/函数名、ELF `.dynstr` 未定义符号名与 Mach-O `__LINKEDIT` 符号名，加载绑定后由 `targetvm::wipe_import_names` 清零 | `tajimari_tests`: `import name metadata and wiping`; `tajimari_e2e`: `pack modes and inspect`（`import-protected` 用例） | 依赖 `dlopen(RTLD_NOW)` / `LoadLibraryW` 完成 GOT/IAT 绑定后在内存中擦除名称字符串，不改写磁盘 IAT |
| **字符串保护** | `--string-protection` 经 `runtime::find_string_ranges` / `apply_payload_protection` 在存储负载中加密非执行数据节/`__cstring` 字符串并加载前恢复；SDK C++20 模板 `TajimariDecryptStringA` / `TajimariDecryptStringW` 在编译期将字面量加密为密文数组 | `tajimari_e2e`: `sdk licensing and virtual files` 验证受保护文件不含明文字面量、`payload string protection` 验证负载级隐藏与恢复 | 运行时解密经 `TAJIMARI_SDK_OP_DECRYPT_STRING` 或本地回退，`TajimariFreeString` 释放前安全清零 |
| **资源保护** | `--resource-protection`；`find_resource_ranges` + `apply_payload_protection` 对 PE `.rsrc` 节整段加密并在加载前恢复 | `tajimari_tests`: `license and runtime config`（PE `.rsrc` 范围与加解密往返）；`tajimari_e2e`: 负载保护范围恢复验证 | 仅针对 PE `.rsrc` 节；非 PE 或无资源节的目标不置位该标志 |
| **内存保护** | `--memory-protection`；`vm::seal_program` 使用每进程随机密钥异或混淆解码后的指令字段与 Handler 描述符，执行时逐步透明解码 | `tajimari_tests`: `vm`（密封后透明执行、禁止再序列化）；`tajimari_e2e`: `memory-protection` 用例 | 保护内存中的解码 VM 指令视图 |
| **反调试** | `--anti-debug`；`platform::debugger_present`（macOS `sysctl KERN_PROC` `P_TRACED`、Linux `/proc/self/status` `TracerPid`、Windows `IsDebuggerPresent` / `CheckRemoteDebuggerPresent`） | `tajimari_e2e`: `pack modes and inspect`（anti-debug 用例） | 用户态跨平台检测，Windows 走系统调试器 API |
| **反虚拟机** | `--anti-vm`；`platform::virtual_machine_present`（macOS `kern.hv_vmm_present`、Linux CPUID/DMI/`/sys/hypervisor`、Windows CPUID hypervisor bit） | `tajimari_e2e`: `pack modes and inspect`（anti-vm 用例按宿主环境断言结果） | 支持主流 hypervisor 环境识别 |
| **虚拟文件** | `--virtual-file <name>=<path>` 将文件按名称派生密钥混淆后嵌入加密 `TJRT` trailer；SDK `TajimariGetVirtualFileCount` / `TajimariGetVirtualFileName` / `TajimariGetVirtualFile` 枚举并读取 | `tajimari_tests`: `runtime trailer`; `tajimari_e2e`: `sdk licensing and virtual files` 验证名称、大小与内容 | 返回指针由壳运行时持有至进程退出，调用方无需手动释放 |
| **SDK 保护标记与工具 API** | `sdk/tajimari_sdk.h` / `.cpp` 编译进独立原生代码节（不参与虚拟化/擦除），通过壳导出 `tajimari_sdk_dispatch` 转发；未受保护构建安全回退至本地默认行为 | `tajimari_e2e`: `sdk licensing and virtual files`（覆盖 `examples/sdk_api.cpp` 与 `examples/sdk_full.cpp`，断言 `protected 1`、字符串/宽字符解密、HWID 与串号） | `TajimariIsValidImageCRC` 与归档 FNV-1a + VM 守卫协同；原生回退子进程下返回未受保护默认值 |
| **许可、串号与 HWID** | `TJE1` Ed25519 公钥签名串号（推荐，程序仅携带 32 字节公钥）与 `TJ1` HMAC-SHA256 兼容模式；校验签名、过期日、最大构建日、运行时长、HWID 绑定与最多 255 字节用户数据 | `tajimari_tests`: `license and runtime config`（RFC 8032 Ed25519 向量、串号往返、过期/HWID/运行时长/篡改拒绝）；`tajimari_e2e`: 同时验证 HMAC 与 Ed25519 打包与无效串号拒绝 | `TajimariGetCurrentHWID` 基于平台机器标识 SHA-256 派生（macOS `kern.uuid`、Linux `machine-id`/DMI UUID、Windows 计算机名+卷序列号） |
| **离线激活 / 反激活 API** | `TajimariActivateLicense`、`TajimariDeactivateLicense`、`TajimariGetOfflineActivationString`、`TajimariGetOfflineDeactivationString` | `tajimari_e2e`: `sdk_api.cpp` / `sdk_full.cpp` 验证离线激活字符串往返与缓冲区大小语义 | 采用确定性 `TJACT.` / `TJDACT.` 离线封装，不含远程激活服务器 |
| **跨平台多格式容器** | `binary::parse_binary` 原生支持 PE32/PE32+（含 64 位 thunk 与 COFF 符号表）、ELF32/ELF64（含 `.symtab`）、Mach-O 32/64/Fat（含 `LC_FUNCTION_STARTS`） | `tajimari_tests`: `binary parsers`, `import name metadata and wiping`, `target machine translation`; `tajimari_e2e`: 多格式端到端验证 | PE 通过导出表或 COFF 符号表发现 `main`；未发现入口时安全回退原生启动 |
| **静态初始化与析构** | 支持 Mach-O `__init_offsets`/`__mod_init_func`、ELF `.init_array`（中和 `DT_INIT`/`DT_FINI`/`INIT_ARRAYSZ`/`FINI_ARRAYSZ`）、PE `.CRT$XC*`/`.CRT$XI*`/`.ctors`/`.init_array`；`RetainedTargetRuntime` 保持运行时直至进程退出 | `tajimari_tests`: `license and runtime config`（PE CRT 发现与中和）；`tajimari_e2e`: `global_order`（`init` → `main` → `fini`）、`callback_fp` 延迟 `atexit` 回调 | PE 目标 VM 路径依赖可发现 `main`；未发现时回退原生启动 |
| **多线程、信号与回调桥** | 加载期永久重定向数据节/虚表（ELF `.data.rel.ro`/`.data`、Mach-O `__DATA_CONST,__const`/`__data`、PE `.rdata`/`.data`）中的已虚拟化函数指针，VM 桥 `resolve_vm_entry` 直接回流；非 `MAP_JIT` 平台懒桩独立分配 W^X 页避免跨线程竞态；RELRO 安全 ELF `R_*_COPY` 修复；原子步数预算与 8 个无锁回调栈槽；支持 4 KiB 结构体扫描（含只读 `const` 结构体）与 64 KiB 栈参数捕获 | `tajimari_e2e`: `callback`, `callback_fp`（线程、POSIX 信号、`atexit`、80 参数宽回调）, `concurrency_callbacks`（多线程与嵌套回调）, `atomic_simd`（4 线程并发 `std::thread` + 虚表异步派发 + `std::atomic`/`std::mutex`） | 信号回调为 best-effort 重入支持；结构体扫描不遍历可执行页或嵌套二级指针 |
| **入口约定与 ABI 建模** | 目标 VM 统一建模 `main(argc, argv)`；ARM64 `x0..x8`/`v0..v7` + 16 字节对齐 SP，x86-64 SysV/Windows ABI 寄存器、TLS（`fs`）基址模拟、递归 VM 合成返回地址槽（入口 `RSP % 16 == 8`，栈参数位于 `RSP+8`）与原生尾调用栈修正 | `tajimari_tests`: `target VM archive`, `target machine translation`; `tajimari_e2e`: 全部目标 VM 样例（含 Debug STL 排序与格式化调用） | 目标入口需可发现 `main`（Mach-O `LC_MAIN`、ELF 符号表、PE 导出/COFF 符号） |
| **指令集覆盖** | **ARM64**：整数、位域、条件比较、`ADC/ADCS/SBC/SBCS`、真实宿主原子与屏障（`LDAR*/STLR*/LDXR*/STXR*/LDXP/STXP/CLREX`、LSE `CAS*/CASP*/SWP*/LDADD*/LDCLR*/LDEOR*/LDSET*/LDSMAX*/LDSMIN*/LDUMAX*/LDUMIN*`、`DMB/DSB/ISB/SB`、`YIELD/WFE/WFI`）、SIMD 访存与 `LD1/ST1`（含 post-index）、完整 NEON 位运算/比较/算术/移位/加宽/转换与 `ADDV/ADDP/FADDP/SADDLV/UADDLV/DUP/UMOV/SMOV/CNT/ABS/NEG`、标量浮点（含 `FMAX*/FMIN*/FNMUL/FCSEL/FMADD*/FMSUB*/FRINT*`）、`CLZ`/`RBIT`/`REV*`/`SMULH`/`UMULH`/`SMADDL*`/`LSLV*`/`TBZ/TBNZ X`/`BRK`、Mach-O `__stubs`/`__auth_stubs`。<br>**x86-64**：整数、宽乘除、精确标志、真实宿主 `LOCK` 原子族（`ADD/SUB/AND/OR/XOR/ADC/SBB/INC/DEC/NOT/NEG/XADD/CMPXCHG/CMPXCHG8B/CMPXCHG16B/BTS/BTR/BTC`、内存 `XCHG`、`MFENCE/LFENCE/SFENCE/CLFLUSH`，未对齐地址互斥回退）、`BSWAP`/`POPCNT`/`BT*`/`SHLD/SHRD`、SSE/SSE2/SSSE3/SSE4.1 整数与浮点、`REP STOS`/`REP MOVS`、`BSF/BSR/LZCNT/TZCNT`、TLS、条件外部尾调用与内联跳转表保留 | `tajimari_tests`: `translator extended instructions`, `target machine translation`, `atomics, SIMD, and inline jump tables`; `tajimari_e2e`: `complex`, `stress`, `runtime_io`, `atomic_simd`（4 线程并发原子、128 位 CAS、自动向量化 NEON/SSE、`<bit>`、128 位算术、16 分支跳转表）在 macOS/Linux Release 与 Debug 下均与原生输出逐字节一致 | 子集之外指令将打印提示并安全回退原生进程启动 |

## 3. Tajimari SDK API 速查

头文件：[`sdk/tajimari_sdk.h`](../sdk/tajimari_sdk.h) · 实现：[`sdk/tajimari_sdk.cpp`](../sdk/tajimari_sdk.cpp)

| 分类 | 符号 / 类型 |
| :--- | :--- |
| **保护标记（Markers）** | `TajimariBegin` · `TajimariBeginVirtualization` · `TajimariBeginMutation` · `TajimariBeginUltra` · `TajimariBeginVirtualizationLockByKey` · `TajimariBeginUltraLockByKey` · `TajimariEnd` |
| **运行时与字符串工具** | `TajimariIsProtected` · `TajimariIsDebuggerPresent` · `TajimariIsVirtualMachinePresent` · `TajimariIsValidImageCRC` · `TajimariDecryptStringA` · `TajimariDecryptStringW` · `TajimariFreeString` |
| **串号状态（`TajimariSerialState`）** | `TAJIMARI_SERIAL_OK` · `TAJIMARI_SERIAL_CORRUPTED` · `TAJIMARI_SERIAL_INVALID` · `TAJIMARI_SERIAL_REVOKED` · `TAJIMARI_SERIAL_EXPIRED` · `TAJIMARI_SERIAL_TIME_LIMIT_EXCEEDED` · `TAJIMARI_SERIAL_HWID_MISMATCH` · `TAJIMARI_SERIAL_BUILD_EXPIRED` |
| **数据结构** | `TajimariDate`（`year`, `month`, `day`）· `TajimariSerialNumberData`（`state`, `user_name`, `email`, `expire`, `max_build`, `running_time`, `user_data_length`, `user_data`） |
| **许可与硬件指纹** | `TajimariSetSerialNumber` · `TajimariGetSerialNumberState` · `TajimariGetSerialNumberData` · `TajimariGetCurrentHWID` |
| **激活状态（`TajimariActivationStatus`）** | `TAJIMARI_ACTIVATION_OK` · `TAJIMARI_ACTIVATION_SMALL_BUFFER` · `TAJIMARI_ACTIVATION_NO_CONNECTION` · `TAJIMARI_ACTIVATION_BAD_REPLY` · `TAJIMARI_ACTIVATION_BANNED` · `TAJIMARI_ACTIVATION_CORRUPTED` · `TAJIMARI_ACTIVATION_BAD_CODE` · `TAJIMARI_ACTIVATION_ALREADY_USED` · `TAJIMARI_ACTIVATION_SERIAL_UNKNOWN` · `TAJIMARI_ACTIVATION_EXPIRED` · `TAJIMARI_ACTIVATION_NOT_AVAILABLE` |
| **激活接口** | `TajimariActivateLicense` · `TajimariDeactivateLicense` · `TajimariGetOfflineActivationString` · `TajimariGetOfflineDeactivationString` |
| **虚拟文件接口** | `TajimariGetVirtualFileCount` · `TajimariGetVirtualFileName` · `TajimariGetVirtualFile` |

## 4. 回归样例与验证命令

```bash
# 构建全部目标
xmake f -m release -y
xmake build -a

# 全部单元测试
xmake run tajimari_tests

# 全部端到端测试（含 target-virtualization、import/string/resource、licensing、
# SDK、complex / stress / runtime_io / concurrency_callbacks / atomic_simd、回调与信号等）
xmake run tajimari_e2e

# 手工复现 Tajimari 保护 + Ed25519 许可 + 虚拟文件 + SDK 流程
tajimari license keygen --seed 9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60
tajimari license generate --private-key <private-hex> --user alice --email a@example.com
tajimari pack <target> -o <out> --import-protection --string-protection \
    --memory-protection --license-public-key <public-hex> \
    --virtual-file greeting.txt=greeting.txt
<out> <serial>
```

## 5. 跨平台验证矩阵

| 平台 / 架构 / 模式 | 单元测试 | 端到端测试 | 说明 |
| :--- | :---: | :---: | :--- |
| macOS ARM64 Release | PASS | PASS | 含 `complex`、`stress`、`atomic_simd`、SDK/Ed25519、回调与信号 |
| macOS ARM64 Debug | PASS | PASS | 同上；覆盖 `__stubs` 翻译、`fmadd`、`rbit`、`frintp`、内联跳转表保留等 clang `-O0` 代码 |
| macOS x86-64 Release | PASS | PASS | 含 x86 原子 / SSE4.1 / `REP STOS` / `REP MOVS` / 条件外部尾调用翻译 |
| macOS x86-64 Debug | PASS | PASS | 同上；覆盖 x86 返回地址槽 / 尾调用栈布局与 `atomic_simd` |
| Linux ARM64 Release (g++ 13.3) | PASS | PASS | 含目标 VM、虚表重定向、`std::thread` 并发原子、NEON、SDK/Ed25519、`complex`/`stress`/`atomic_simd` |
| Linux ARM64 Debug (g++ 13.3) | PASS | PASS | 同上；覆盖 `-O0` ELF 目标全量虚拟化 |
| Linux x86-64 Release (g++ 13.3) | PASS | PASS | 含目标 VM、虚表重定向、`LOCK CMPXCHG16B`、SSE4.1、SDK/Ed25519、`complex`/`stress`/`atomic_simd` |
| Linux x86-64 Debug (g++ 13.3) | PASS | PASS | 同上；覆盖 RELRO 页 `R_X86_64_COPY` 修复与 `-O0` ELF 目标全量虚拟化 |
| Linux ARM64 ASan+UBSan | PASS | — | 全部单元测试（含未对齐 `LOCK XADD` 回退与原子/SIMD 翻译）无越界/UB |
