# VMProtect 3.5.1 功能对照与验证证据

本文逐项对照参考实现 `vmprotect-3.5.1-master` 的核心保护能力（`core/core.h` 的 `ProjectOption`、`core/script.cc`、`runtime/*` 与 `sdk/*`）与 Tajimari 的实现位置、测试证据和已知设计差异。

## 1. 保护功能对照

| VMProtect 功能 / 选项 | Tajimari 实现 | 验证证据 | 说明 / 设计差异 |
| :--- | :--- | :--- | :--- |
| 函数虚拟化（Virtualization） | `targetvm::translate_entry` 把用户 `.text` / `__text` 全部指令翻译为共享 TVM v2 栈 VM 字节码 | `tajimari_tests`: `target machine translation`, `translator extended instructions`, `flag semantics and translator fixes`; `tajimari_e2e`: `pack and run samples` | Tajimari 默认虚拟化全部用户代码（VMP 按标记/函数选择）；`VMProtectBeginVirtualization` 标记仍被 SDK 接受并上报 |
| Mutation / Ultra 模式 | 全部用户代码经过同一 TVM v2 解释器 + 每保护随机化 Handler 置换/Cryptor/native stub | 同上；`vm` 单元测试覆盖 `program salt` 随机化与序列化往返 | 以全量虚拟化覆盖 Mutation/Ultra 安全目标；SDK `BeginMutation` / `BeginUltra` / `LockByKey` 均可用 |
| 打包/压缩（`cpPack`） | `--no-compress` 反向控制；LZSS 压缩 + ChaCha20 加密负载 | `compression`, `archive`, `footer corruption offsets`; e2e `pack modes and inspect` | 等价 |
| 导入保护（`cpImportProtection`） | `--import-protection`；`BinaryInfo::import_name_ranges` + `targetvm::wipe_import_names` | `import name metadata and wiping`; e2e `pack modes and inspect` (`import-protected` case) | 在加载绑定后清零 PE/ELF/Mach-O 的导入库/符号名字符串；VMP 额外重写 IAT，Tajimari 依赖 loader 绑定后擦除名称 |
| 资源保护（`cpResourceProtection`） | `--resource-protection`；`find_resource_ranges` + `apply_payload_protection` | `license and runtime config`（PE `.rsrc` 范围与加解密往返）；e2e `payload string protection` 验证负载级范围恢复 | 当前对 PE `.rsrc` 整节加密并在加载前恢复，非 PE 无标准资源节时不置位 |
| 内存保护（`cpMemoryProtection` / `cpInternalMemoryProtection`） | `--memory-protection`；`vm::seal_program` 每进程随机密钥混淆指令字段与 Handler 描述符 | `vm`（密封后透明执行、禁止再序列化）；e2e `memory-protection` | 内存中解码视图封装；VMP 还包含更细粒度页权限处理 |
| 反调试（`cpCheckDebugger` / `cpCheckKernelDebugger`） | `--anti-debug`；`platform::debugger_present`（macOS `P_TRACED`、Linux `TracerPid`、Windows 调试 API） | e2e `pack modes and inspect` anti-debug 用例 | Kernel debugger 在用户态无通用可移植检测，Windows 走系统 API 检查 |
| 反虚拟机（`cpCheckVirtualMachine`） | `--anti-vm`；`platform::virtual_machine_present`（macOS `kern.hv_vmm_present`、Linux CPUID/DMI/`/sys/hypervisor`、Windows CPUID hypervisor bit） | e2e `pack modes and inspect` anti-vm 用例（按宿主是否虚拟化断言退出码/输出） | 等价检测目标 |
| 字符串保护（`VMProtectDecryptStringA/W` / `string_manager.cc`） | `--string-protection` + `runtime::find_string_ranges`/`apply_payload_protection`；SDK C++20 模板 `VMProtectDecryptStringA/W` 编译期加密 | e2e `sdk licensing and virtual files` 检查受保护可执行文件不含明文字面量；`payload string protection` 验证存储负载隐藏/恢复 | 运行时解密经 `TAJIMARI_SDK_OP_DECRYPT_STRING` 或本地回退，`VMProtectFreeString` 清零释放 |
| Virtual Files（`cpVirtualFiles` / `file_manager.cc`） | `--virtual-file <name>=<path>` 嵌入 `TJRT`；SDK `TajimariGetVirtualFile*` | e2e `sdk licensing and virtual files` 验证名称、大小与内容；`runtime trailer` 单元测试 | 文件内容用名称派生掩码混淆后写入加密配置 trailer；SDK 提供枚举和按名称读取 |
| SDK markers | `sdk/tajimari_sdk.h`：`VMProtectBegin*` / `VMProtectEnd` 全部声明并由独立原生代码节实现，调用壳导出调度器 | e2e `sdk licensing and virtual files` 执行全部 markers；`examples/sdk_api.cpp` 为样例 | markers 经调度器上报；翻译器虚拟化全部用户代码，因此每个 marker 区域均处于 VM 保护 |
| SDK 工具 API | `VMProtectIsProtected`、`IsDebuggerPresent`、`IsVirtualMachinePresent`、`IsValidImageCRC`、`DecryptStringA/W`、`FreeString` | 同上单元/e2e；e2e 断言 `protected 1`、字符串解密和宽字符解密；`HWID`/`serial` 输出校验 | `IsValidImageCRC` 在受保护运行时配合归档 FNV + VM 守卫完整性校验；未受保护构建返回安全默认值 |
| 许可 / 串号 / HWID（`licensing_manager.cc` / `hwid.cc`） | `TJE1` Ed25519 公钥签名串号与 `TJ1` HMAC 兼容模式；`VMProtectSetSerialNumber`/`GetSerialNumberState`/`GetSerialNumberData`/`GetCurrentHWID`；过期/最大构建日/运行时长/HWID/用户数据；离线激活/反激活 | `license and runtime config`（RFC 8032 Ed25519 向量、W/M 串号往返、过期/HWID/运行时长/篡改拒绝、PE CRT 表）；e2e `sdk licensing and virtual files` 同时跑 HMAC 与 Ed25519 打包/校验/无效串号 | 推荐 Ed25519 模式只嵌入公钥（私钥签发端保留）；`--license-secret` 保留对称兼容模式；错误码对齐 `SERIAL_STATE_*` |
| 激活 API（在线/离线） | `VMProtectActivateLicense`、`DeactivateLicense`、`GetOfflineActivationString`、`GetOfflineDeactivationString` | e2e `sdk_api.cpp` 验证离线激活字符串往返与缓冲区大小语义 | 离线激活采用确定性 `TJACT.`/`TJDACT.` 封装；未实现远程激活服务器 |
| 完整性校验（`cpRunnerCRC` / `cpLoaderCRC`） | 归档 payload FNV-1a、虚拟化 VM 守卫、Footer 区域边界/标志一致性、壳镜像 SHA-256 绑定 wrapped master key、文件篡改拒绝 | `crypto`, `archive`, `footer corruption offsets`; e2e `crafted bundle rejection`、篡改负载/Footer 用例 | 壳镜像摘要绑定密钥；明文 shell 本身开源，属于壳混淆/篡改检测模型 |
| 字节码/值加密（`cpEncryptBytecode` / `cpCryptValues` / `cpEncryptRegs`） | TVM v2 不透明槽位、加密相对分发链、逐字段随机 Cryptor 链、滚动密钥、双向字节流、拆分立即数；`--memory-protection` 运行时封装指令字段；寄存器/栈为 VM 内部状态 | `vm` 测试（VMP 风格编码、随机化序列化、seal_program）；e2e `vm tools` | 寄存器数组未做逐寄存器独立加密（由内存封装/随机化保护） |
| 原生 Handler 生成与变异 | 每保护 250 个独立 ARM64/x86-64 JIT 原生桩；17 种栈/无标志 ALU/移位/乘法算子直接由生成机器码执行 | `vm` 测试；e2e 多架构目标执行 | 复杂标志/访存/浮点/分支语义由运行时辅助函数执行，handler 仍负责 token 校验与分发 |
| Strip fixups / Strip debug info | 支持用户代码节擦除（`code-scrubbed`）、加载器初始化表中和、Unix 临时 payload 删除；归档解析严格校验元数据 | e2e 默认检查 `code-scrubbed` 与 `target-virtualization`；`archive` 解析边界测试 | 不重写节表/重定位以移除调试节；主要靠载荷加密、代码擦除与严格解析 |
| PE / ELF / Mach-O 容器 | `binary::parse_binary` 支持 PE32/PE32+、ELF32/64、Mach-O 32/64/fat；PE COFF 符号表、Mach-O `LC_FUNCTION_STARTS` 补充函数边界与入口发现 | `binary parsers`, `import name metadata and wiping`, `target machine translation`; e2e 多格式 | PE main 通过导出表或 COFF 符号表发现；无法发现时保留原生启动回退 |
| 静态初始化 / 析构 | Mach-O `__init_offsets`/`__mod_init_func`，ELF `.init_array`（中和 `DT_INIT/FINI/INIT_ARRAYSZ/FINI_ARRAYSZ`），PE `.CRT$XC*`/`.CRT$XI*`/`.ctors`/`.init_array`；`RetainedTargetRuntime` 支持 `atexit`/全局析构 | `license and runtime config`（PE CRT discover/neutralize）；e2e `global_order`（初始化/析构）、`callback_fp` 延迟 `atexit` 回调 | PE 目标 VM 路径要求发现 `main`；Windows 未发现入口时回退原生启动 |
| 多线程 / 信号 / 延迟回调 | 互斥保护懒生成桩/原生调用桩（非 `MAP_JIT` 平台运行时懒桩分配独立 W^X 页避免跨线程 NX 竞态）；加载期永久重定向目标数据节/虚表（ELF `.data.rel.ro`/`.data`、Mach-O `__DATA_CONST,__const`/`__data`、PE `.rdata`/`.data`）中的已虚拟化函数指针，并在 VM 桥 `resolve_vm_entry` 直接回流；RELRO 安全的 ELF `R_*_COPY` 修复；原子步数预算、8 个无锁回调栈槽；支持 `libstdc++`/`libc++` `std::thread` 并发、后台线程、`atexit`、POSIX 信号处理函数回调 | e2e `callback_fp`（线程、信号、atexit、80 参数栈回调）与 `atomic_simd`（4 线程并发 `std::thread` + 虚表异步派发 + `std::atomic` / `std::mutex`） | VM 内部执行仍会为深栈/临时对象分配内存，信号回调为 best-effort 重入支持 |
| 入口点 / ABI 约定 | 目标 VM 统一建模 `main(argc, argv)`；ARM64 `x0/x1` + SP、x86-64 SysV/Windows ABI 寄存器；TLS base（`fs`）模拟；x86-64 递归 VM 调用合成返回地址槽（入口 `RSP % 16 == 8`、栈参数位于 `RSP+8`）并在原生尾跳转前修正返回槽 | `target VM archive`, `target machine translation`; e2e 目标 VM 全部样例（含 Debug libc++ 排序/格式化调用） | 目标入口约定要求可发现 `main`（Mach-O `LC_MAIN`、ELF 符号表、PE 导出/COFF 符号） |
| 指令集覆盖 | ARM64：整数/位域/条件比较/`ADC/ADCS/SBC/SBCS`/真实宿主原子与屏障（`LDAR*/STLR*/LDXR*/STXR*/LDXP/STXP/CLREX`、LSE `CAS*/CASP*/SWP*/LDADD*/LDCLR*/LDEOR*/LDSET*/LDSMAX*/LDSMIN*/LDUMAX*/LDUMIN*`、`DMB/DSB/ISB/SB`、`YIELD/WFE/WFI`）/SIMD 访存与 `LD1/ST1`（含 post-index）/完整 NEON 位运算、比较、算术、移位、加宽、转换与 `ADDV/ADDP/FADDP/SADDLV/UADDLV/DUP/UMOV/SMOV/CNT/ABS/NEG`/标量浮点（含 `FMAX/FMIN/FMAXNM/FMINNM/FNMUL`/`FCSEL`/`FMADD/FMSUB/FNMADD/FNMSUB`/`FRINT*`）/`CLZ`/`RBIT`/`REV/REV16/REV32`/`SMULH`/`UMULH`/`SMADDL/SMSUBL/UMADDL/UMSUBL`（保留标志）/`LSLV/LSRV/ASRV/RORV`/`TBZ/TBNZ X`/`BRK`；x86-64：整数、乘除、标志、真实宿主 `LOCK` 原子族（`ADD/SUB/AND/OR/XOR/ADC/SBB/INC/DEC/NOT/NEG/XADD/CMPXCHG/CMPXCHG8B/CMPXCHG16B/BTS/BTR/BTC`、内存 `XCHG`、`MFENCE/LFENCE/SFENCE/CLFLUSH`，未对齐 `LOCK` 互斥回退）、`BSWAP`/`POPCNT`/`BT*`/`SHLD/SHRD`、SSE/SSE2/SSSE3/SSE4.1 整数与浮点（`PMULL*`/`PCMPEQ*`/`PCMPGT*`/`PABS*`/`PMIN*`/`PMAX*`/`PSRL*`/`PSRA*`/`PSLL*`/`PMOVSX*`/`PMOVZX*`/`BLEND*`/`ROUND*`/`INSERTPS`/`CMPPS/PD/SS/SD`/`CVT*`/`SHUF*`/`PSHUF*`/`UNPCK*`/`PUNPCK*`/`PACKSSDW` 保留标志/`PMOVMSKB`）、`REP STOS`/`REP MOVS`、BSF/BSR/LZCNT/TZCNT、TLS、条件尾调用到外部桩、内联跳转表自动识别与擦除保留、Mach-O `__stubs`/`__auth_stubs` 翻译与 x86 返回地址槽/尾调用栈布局 | `translator extended instructions`, `target machine translation`, `atomics, SIMD, and inline jump tables`; e2e `complex`、`stress` 与 `atomic_simd`（4 线程并发原子、128 位 CAS、自动向量化 NEON/SSE、`<bit>`、128 位算术、16 分支跳转表）在 macOS/Linux 的 Release 与 Debug 下均与原生输出逐字节一致 | 子集之外指令会打印 warning 并回退原生启动；支持的指令随测试样本持续扩展 |

## 2. 回归样例与验证命令

```bash
# 全部单元测试
xmake run tajimari_tests

# 全部端到端测试（含 target-virtualization、import/string/resource、licensing、SDK、
# complex 与 stress 复杂 C++ 样例、回调/信号/atexit 等）
xmake run tajimari_e2e

# 手工复现 VMP 风格保护 + SDK 流程
tajimari license keygen --seed 9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60
tajimari license generate --private-key <private-hex> --user alice --email a@example.com
tajimari pack <target> -o <out> --import-protection --string-protection \
    --memory-protection --license-public-key <public-hex> \
    --virtual-file greeting.txt=greeting.txt
<out> <serial>
```

### 跨平台验证矩阵

| 平台 / 架构 / 模式 | 单元测试 | 端到端测试 | 说明 |
| :--- | :---: | :---: | :--- |
| macOS ARM64 Release | PASS | PASS | 含 `complex`、`stress`、`atomic_simd`、SDK/Ed25519、回调信号 |
| macOS ARM64 Debug | PASS | PASS | 同上；覆盖 `__stubs` 翻译、`fmadd`、`rbit`、`frintp`、内联跳转表保留等 clang `-O0` 代码 |
| macOS x86-64 Release | PASS | PASS | 含 x86 原子/SSE4.1/`REP STOS`/`REP MOVS`/conditional tail stub 翻译 |
| macOS x86-64 Debug | PASS | PASS | 同上；覆盖 x86 返回地址槽/尾调用栈布局与 `atomic_simd` |
| Linux ARM64 Release (g++ 13.3) | PASS | PASS | 含目标 VM、虚表重定向、`std::thread` 并发原子、NEON、SDK/Ed25519、`complex`/`stress`/`atomic_simd` |
| Linux ARM64 Debug (g++ 13.3) | PASS | PASS | 同上；覆盖 `-O0` ELF 目标全量虚拟化 |
| Linux x86-64 Release (g++ 13.3) | PASS | PASS | 含目标 VM、虚表重定向、`LOCK CMPXCHG16B`、SSE4.1、SDK/Ed25519、`complex`/`stress`/`atomic_simd` |
| Linux x86-64 Debug (g++ 13.3) | PASS | PASS | 同上；覆盖 RELRO 页 `R_X86_64_COPY` 修复与 `-O0` ELF 目标全量虚拟化 |
| Linux ARM64 ASan+UBSan | PASS | — | 全部 14 组单元测试（含未对齐 `LOCK XADD` 回退与原子/SIMD 翻译）无越界/UB |

## 3. 参考源码对照点

- `core/core.h`: `ProjectOption` 中 `cpPack` / `cpImportProtection` / `cpCheckDebugger` / `cpCheckVirtualMachine` / `cpMemoryProtection` / `cpResourceProtection` / `cpVirtualFiles` / `cpLoaderCRC` / `cpEncryptBytecode`。
- `runtime/string_manager.cc`: `VirtualString`、`DecryptString`、`FreeString`；Tajimari 对应 `tajimari_sdk.h` 模板 + `TJRT` 字符串范围。
- `runtime/licensing_manager.cc` / `runtime/hwid.cc`: 串号状态、HWID、过期/运行时长；Tajimari 对应 `license.cpp`、`ed25519.cpp`。
- `runtime/resource_manager.cc`: 资源按需解密；Tajimari 对应 `--resource-protection` 的 `.rsrc` 负载级加密与加载前恢复。
- `runtime/file_manager.cc`: 内嵌文件；Tajimari 对应 `TJRT` 虚拟文件条目和 `TajimariGetVirtualFile*`。
- `sdk/sdk.h` / `sdk/sdk.def`: markers、工具、许可与激活 API 名称/错误码；Tajimari 提供对应声明。
