<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg">
  <img alt="Tajimari — Cross-Platform Executable Packer &amp; TJVM Stack Virtualizer" src="docs/assets/hero-dark.svg" width="100%">
</picture>

<br>

[![CI](https://img.shields.io/github/actions/workflow/status/MMitsuha/Tajimari/xmake.yml?branch=master&style=flat-square&label=CI)](https://github.com/MMitsuha/Tajimari/actions/workflows/xmake.yml)
![C++20](https://img.shields.io/badge/C%2B%2B-20-0284C7?style=flat-square&logo=cplusplus&logoColor=white)
![Build](https://img.shields.io/badge/build-xmake-4F46E5?style=flat-square)
![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-334155?style=flat-square)
[![License: AGPL v3](https://img.shields.io/badge/license-AGPL--3.0--or--later-D97706?style=flat-square)](LICENSE.txt)

<p>
  <strong>跨平台、零第三方依赖的纯 C++20 可执行文件壳与 TJVM 栈式虚拟化引擎</strong><br>
  内置多态指令编码、逐保护随机化原生 Handler 桩、逐字段操作数 Cryptor 与双重完整性校验，<br>
  实现<strong>目标可执行文件所有用户函数机器码逐指令虚拟化</strong>与递归宿主调用桥接。
</p>

<p>
  <a href="#核心特性">核心特性</a> ·
  <a href="#架构与运行流程">架构与流程</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#虚拟化引擎">虚拟化引擎</a> ·
  <a href="#目标机器码逐指令虚拟化">机器码虚拟化</a> ·
  <a href="#保护增强与-sdk">保护与 SDK</a> ·
  <a href="#命令行参考">命令行参考</a> ·
  <a href="#模块划分与样例">模块与样例</a> ·
  <a href="#当前边界与后续方向">边界与方向</a>
</p>

</div>

---

## 核心特性

| 维度 | 实现细节 |
| :--- | :--- |
| **零依赖 C++20** | 纯标准库实现，使用 [xmake](xmake.lua) 一键构建，无任何第三方库或外部工具链依赖 |
| **多模式函数保护（全量 / 按函数选择）** | 扫描目标用户代码节（`.text` / `__text`），支持全量虚拟化（`TJMB` v2）与 VMProtect 风格的**按函数逐一配置保护模式**（`TJMB` v3/v4）：支持**原生代码变异（Mutation）**（`--mutate-function`，ARM64/x86-64 MBA 算术恒等式展开、常量拆分、保标志不透明谓词与基本块乱序）、**虚拟化（Virtualization）**（`--virtualize-function`）、**极致模式（Ultra）**（`--ultra` / `--ultra-function`，先在 TJVM IR 层注入 MBA 与不透明谓词再随机化编码）、**多异构 VM 实例**（`--vm-count 1..8`，不同函数分派到各自独立盐值、槽位表与 JIT 桩的 VM 实例）以及**原地节注入**（`--in-place`，零运行时壳、零临时文件，直接对 Mach-O/ELF/PE 64 位可执行文件与 `.dylib`/`.so`/`.dll` 动态库注入可执行新节并原地跳转）；翻译/变异后擦除原函数机器码（`code-scrubbed`，自动保留内联跳转表数据） |
| **Tajimari Stack VM（TJVM v2 线程化 JIT）** | 64 位栈式虚拟寄存器机，**125 种语义指令 × 2 个随机变体 = 250 个 Handler**；TJVM v2 字节码采用**不透明 Handler 槽位、加密相对跳转分发链、逐字段随机 Cryptor 链 + 跨指令滚动密钥、随机正向/反向字节流与拆分立即数**；每次保护按 `program salt` 生成 250 个独立变异的**原生 Handler 桩代码**（ARM64 / x86-64 JIT），并内置原生**线程化执行器（Threaded-Code JIT Runner）**直接连续执行最多 64 条 JIT 语义指令（含栈操作、`Add/Sub/Xor/And/Or/Nor/Nand/Shl/Shr/Sar/Rol/Ror/Mul`、`Load8/16/32/64`、`Store8/16/32/64` 与 `Nop` 共 25 种核心算子），每步校验不透明 token，全程无需返回 C++ `switch` 分发；blob 内不保存 Handler 语义表、偏移表或密钥表；完整建模 CF/OF/ZF/SF 与 ARM C 标志、宽乘除与浮点扩展运算 |
| **递归宿主调用桥** | `HostNativeBridge` 按映像相对偏移查找地址表：命中任意已翻译指令地址（含间接函数指针调用）则递归进入共享 VM 执行，未命中（linker stub / 导入库）则经宿主 ABI Trampoline 原生调用 |
| **原生回调桩、虚表与结构体扫描** | 加载映像后自动将目标数据节（ELF `.data.rel.ro`/`.data`、Mach-O `__DATA_CONST,__const`/`__data`、PE `.rdata`/`.data`）中指向已虚拟化函数的重定位指针（如 C++ 虚表与静态回调表）永久重定向为 **JIT 原生回调桩**（VM 侧再次调用该桩地址时直接回流 VM 执行，无原生往返开销）；VM 调用原生库前同样自动改写整数参数寄存器与指向非可执行数据内存（4 KiB，含只读常量结构体）中内嵌的回调字段；ARM64 / x86-64 桩按宿主 ABI 保存**整数、浮点/向量参数寄存器与入栈参数**（捕获窗口 **64 KiB**），重新进入 VM 并回写整数与浮点返回值，使 `qsort`、`std::thread` 虚表异步线程入口、浮点回调、结构体回调与 80 参数宽回调在原代码擦除后均能正确执行 |
| **运行时保留、线程与静态初始化** | `HostNativeBridge` 使用原子步数预算与 8 个预分配无锁回调栈槽（避免回调/信号重入争用互斥量），懒生成桩与原生调用桩受互斥量保护，递归深度按线程隔离，支持多线程、POSIX 信号处理函数与 `atexit`/全局析构回调；`main` 返回后保留映像、VM 程序、Bridge、`argv` 与主栈直至进程退出；打包时中和加载器初始化元数据（Mach-O `__init_offsets`/`__mod_init_func`，ELF `DT_INIT`/`DT_FINI`/`INIT_ARRAYSZ`/`FINI_ARRAYSZ`，PE `.CRT$XC*`/`.CRT$XI*`/`.ctors`/`.init_array`）并在 VM 启动后按序执行静态初始化；ELF 加载后自动修复 `R_*_COPY` 符号；`--memory-protection` 在内存中封装指令与 Handler 视图，`--anti-vm` 提供平台 hypervisor 检测 |
| **导入/字符串/资源/实时 CRC 保护** | `--import-protection` 在绑定后既擦除加载映像中的 PE/ELF/Mach-O 导入库与符号名，还将已绑定的可执行 GOT/IAT 导入函数指针包装为随机 XOR 掩码的 ARM64/x86-64 **间接 JIT 跳板桩**以对抗导入表重建；`--memory-protection` 除内存封装指令视图外，还在启动时建立进程内存与磁盘文件的实时 FNV-1a CRC 基线，于 `TajimariIsValidImageCRC()` 与每 1024 次原生桥调用中持续校验防动态 Patch；`--string-protection` 与 `--resource-protection` 加密存储非执行数据节/`__cstring` 字符串与 PE `.rsrc` 并在加载前恢复；SDK 提供编译期字面量加密 `TajimariDecryptStringA/W` |
| **加密级密钥锁、吊销、外部符号、工程与水印** | **Lock-to-Key**（`--lock-function` + `--lock-key`）使用从 Ed25519 私钥/HMAC 密钥派生的 `code_key` 按函数 ChaCha20 加密 VM 子包（受保护文件内绝不保存解密密钥），仅在运行时通过合法 v2 串号验证后动态解密执行；支持**串号吊销黑名单**（`--revoke-serial`，SHA-256 存入 `TJRT` v4，返回 `TAJIMARI_SERIAL_REVOKED` 并清零 `code_key`）；支持外部调试符号自动发现与加载（`--symbols`，覆盖 macOS `.dSYM`/DWARF、Apple ld64/GNU ld/MSVC `.map` 与纯 C++20 Windows MSF 7.0 `.pdb` 解析器）；支持 `.tjproj` 工程配置（`--project`）与抗篡改**软件水印**（`--watermark` + `watermark scan`） |
| **Tajimari SDK / 许可 / 虚拟文件 / 内存加载** | [`sdk/tajimari_sdk.h`](sdk/tajimari_sdk.h) 与 [`sdk/tajimari_sdk.cpp`](sdk/tajimari_sdk.cpp) 位于独立原生代码节（不参与虚拟化/擦除），提供保护标记（`TajimariBegin*`/`TajimariEnd`）、运行时工具（`TajimariIsProtected`/`TajimariIsDebuggerPresent`/`TajimariIsVirtualMachinePresent`/`TajimariIsValidImageCRC`/`TajimariDecryptStringA`/`TajimariDecryptStringW`/`TajimariFreeString`）、完整串号/许可与离线激活 API（`TJE1` Ed25519 公钥签名与 `TJ1` HMAC-SHA256 兼容模式）以及虚拟文件读取 API；Linux 优先使用 **`memfd_create` 纯内存无文件加载**，Windows 支持 **PE64 手动内存映像映射**（`VirtualAlloc` + `BASERELOC` + `IMPORT` + `VirtualProtect`），全平台支持跨格式容器解析与 CI 验证矩阵（详见 [`docs/capabilities.md`](docs/capabilities.md)） |

---

## 架构与运行流程

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg">
  <img alt="Tajimari 保护容器布局与运行时虚拟化管线" src="docs/assets/architecture-dark.svg" width="100%">
</picture>

Tajimari 提供**工具与轻量运行时壳分离**的容器设计（同时保留 `--shell` 自定义与单二进制回退）：

1. **`tajimari`（命令行工具）** — 提供 `pack` / `inspect` / `license` / `vm` 打包、检查、许可签发与虚拟机汇编/反汇编/执行能力（若直接附加 Footer 仍可回退为自解压壳）。
2. **`tajimari_stub`（专用轻量隐蔽运行时壳）** — 打包时默认使用同目录 `tajimari_stub` 作为外壳，以 `-DTAJIMARI_STUB_BUILD`、`-fno-rtti`、`-fvisibility=hidden` 与段级死代码裁剪构建：仅保留解包与 TJVM 运行时，剔除 CLI 帮助文案、打包器、翻译器、守卫脚本源码、250 条 VM 指令助记符、工具品牌字符串与 C++ RTTI 类名；Footer 魔数经 Nonce 掩码存储，协议标签与 ChaCha20 常量经编译期混淆解码，macOS 下自动将外壳签名标识替换为目标程序名。附加 Footer v3 后被操作系统直接拉起，PE / ELF / Mach-O 加载器均忽略文件末尾追加数据，同一套容器布局可直接在 Windows、Linux 与 macOS 上工作。

### 壳启动生命周期

1. **尾部检测、反调试与反虚拟机** — 读取自身末尾 116 字节 `TJMR` Footer v3；若启用 `--anti-debug` 先行执行平台调试器检测，若启用 `--anti-vm` 则检查 hypervisor/虚拟化环境。
2. **密钥解包、解密与解压** — 对壳镜像前缀（`[0, payload_offset)`）计算 SHA-256 摘要，与 Footer Nonce 一起派生掩码并解包 wrapped master key；再由 master key、Nonce 与区域索引派生三个独立的 32 字节区域密钥后执行 ChaCha20 解密，并按需执行 LZSS 解压与尾随/尺寸边界校验。
3. **双重完整性复核** — 将还原后的负载地址、长度及期望哈希装入 VM 寄存器 `r0/r1/r5`，先由虚拟化 FNV-1a 守卫字节码校验（返回 `0` 才放行），再由原生层复核；同时校验各区域不重叠与 Footer 标志一致性。
4. **映像保护、加载与模式分发** — 若负载尾部带 `TJRT` 运行时配置 trailer，先提取并剔除 trailer，按配置中的 `string_ranges`/`resource_ranges` 与 payload key 恢复字符串/资源字节（`--string-protection`、`--resource-protection`），再解析二进制元数据并初始化 SDK 运行时（license 公钥/密钥、virtual files、HWID 与构建日期）。若存在目标 VM Bundle（`TJMB` v2），解密并解析共享 VM 程序、函数入口映射与逐指令地址映射；`--memory-protection` 启用时在内存中封装解码后的指令字段与 Handler 描述符视图。通过原生动态加载器（macOS/Linux `dlopen`、Windows `LoadLibraryW`）加载负载映像以获取实际 `host_base`；Linux 额外按 ELF COPY 重定位表修复被宿主 C++ 同名 COPY 符号遮蔽的数据；`--import-protection` 在加载后调用 `wipe_import_names` 清零已绑定的导入库/符号名字符串，并在 Unix 上加载后立即删除磁盘上的明文临时 payload。`code-scrubbed` 负载在加载前会于 macOS 上执行临时文件的 ad-hoc 重签名（Apple Silicon 代码签名要求）；Linux 临时负载会清除 `DF_1_PIE` 以允许加载 PIE。
5. **静态初始化与共享 VM 执行** — 加载器初始化元数据已在打包时中和，运行时按记录的初始化函数列表在 VM 内按序执行静态构造/`frame_dummy`（随后进入 `main`）；按目标 ABI 初始化虚拟寄存器与 1 MiB 虚拟栈（ARM64 SP 16 字节对齐，x86-64 入口 RSP % 16 == 8，并设置宿主 TLS 基址 scratch 寄存器）。每条 VM 指令先经该保护专属生成的原生 Handler 桩校验不透明 token 得到语义；核心栈/ALU/移位/乘法算子由桩内生成的原生机器码直接执行并更新 VM 状态，其余标志、访存、浮点与原生调用语义由解释器核心执行。遇到 `CallNative` / `CallNativeReg` 时经由线程安全的 `HostNativeBridge` 按地址表分发至递归 VM 调用或原生 ABI 桥。调用原生库前，命中已翻译代码地址的整数参数以及指针参数所指向非可执行数据内存（有界扫描 4 KiB，只读页临时开启写权限）中的回调字段会被改写为该入口专属的 **原生回调跳转桩**地址；原生库回调桩保存整数/向量参数与入栈参数，经无锁回调栈槽和原子步数预算重新进入 VM 执行，并将整数与浮点返回值回写宿主寄存器；原生调用返回后恢复未被改写的结构体字段与页保护。目标映像中的 SDK 桩位于独立原生代码节，通过壳导出的 `rt_svc_dispatch` 调用许可/虚拟文件/字符串解密服务。
6. **退出、延迟回调与回退** — 将入口函数返回值透传为进程退出码并清理临时文件；保留的 Runtime（映像、VM 程序、Bridge、`argv`、主栈、SDK 状态与回调 JIT 桩）在进程剩余生命周期内使 `atexit`、全局析构、后台线程与 POSIX 信号处理函数回调继续进入 VM。若未使用或不支持目标虚拟化，自动回退至原生进程启动（Unix `fork+execv` / Windows `CreateProcessW`）。

<details>
<summary><strong>展开查看：Footer v3（116 Bytes）二进制结构与标志位</strong></summary>

<br>

| 偏移 | 长度 | 字段 | 说明 |
| :---: | :---: | :--- | :--- |
| `0x00` | 4 B | `magic` | `0x524D4A54 XOR nonce[8..11]`（经 Footer 尾部 Nonce 掩码存储，磁盘上无明文 `"TJMR"` 签名） |
| `0x04` | 2 B | `version` | 格式版本 `3` |
| `0x06` | 2 B | `flags` | 位标志：`bit 0` 压缩 · `bit 1` 反调试 · `bit 2` VM 守卫 · `bit 3` 目标 VM · `bit 4` 原代码已擦除（`code-scrubbed`） · `bit 5` 反虚拟机 · `bit 6` 内存保护 · `bit 7` 导入保护 · `bit 8` 许可配置 · `bit 9` 虚拟文件 · `bit 10` 字符串保护 · `bit 11` 资源保护 |
| `0x08` | 8 B | `payload_offset` | 加密负载在壳镜像中的起始偏移 |
| `0x10` | 8 B | `payload_size` | 加密后负载字节数 |
| `0x18` | 8 B | `original_size` | 原始未压缩负载字节数 |
| `0x20` | 8 B | `vm_offset` | 加密 VM 守卫字节码偏移 |
| `0x28` | 8 B | `vm_size` | 加密 VM 守卫字节数 |
| `0x30` | 8 B | `target_vm_offset` | 加密目标 VM Bundle（`TJMB`）偏移 |
| `0x38` | 8 B | `target_vm_size` | 加密目标 VM Bundle 字节数 |
| `0x40` | 8 B | `fnv_hash` | 原始负载的 64 位 FNV-1a 校验值 |
| `0x48` | 32 B | `wrapped_key` | master key `XOR SHA-256("TJMR-v3/key-mask" ∥ SHA-256(shell) ∥ nonce)`；不保存明文 ChaCha20 密钥 |
| `0x68` | 12 B | `nonce` | 96-bit 基础 Nonce（用于解包密钥与派生区域密钥/Nonce） |

</details>

---

## 快速开始

### 环境要求

- **C++20 编译器**（Clang / GCC / MSVC）
- **[xmake](https://xmake.io/)** 构建工具

### 构建与运行测试

```bash
xmake f -m release -y
xmake build -a
xmake run tajimari_tests
xmake run tajimari_e2e
```

### Qt 6 桌面图形界面（可选）

为保持命令行工具 `tajimari` 与受保护自解压壳的**零第三方依赖**特性，Qt 6 图形工作台作为独立可选目标 `tajimari_gui` 提供（默认关闭，需本地安装 Qt 6 SDK）：

```bash
# 开启 Qt GUI 选项并构建（xmake 自动检测 ~/Qt 或系统 Qt SDK，也可用 --qt=<路径> 指定）
xmake f -m release --gui=y -y
xmake build tajimari_gui

# 启动桌面工作台（支持直接拖入可执行文件、.vmasm 或 .tvm）
xmake run tajimari_gui
# macOS 亦可直接打开打包好的 .app
open ./build/macosx/arm64/release/tajimari_gui.app
```

`tajimari_gui` 提供四个功能视图（支持深色/浅色主题切换）：
- **打包保护**：支持 `.tjproj` 工程打开/保存（含拖放）、外部调试符号（`.dSYM`/`.pdb`/`.map`）指定、原地节注入（`--in-place`）、全量模式（虚拟化 / 极致 Ultra）、异构 VM 实例数（1..8）、水印配置、Ed25519/HMAC 许可与 `Lock Key` + 串号吊销黑名单、虚拟文件列表；**函数选择**标签页提供类似 VMProtect 的逐函数 `保护模式`（`原生`/`变异`/`虚拟化`/`极致`）与 `密钥锁` 配置，自动定位无依赖轻量壳 `tajimari_stub`，实时预览等效 CLI 命令，后台异步打包并支持直接试运行产物。
- **镜像分析**：展示容器分区布局（Shell / Payload / VM Guard / Target VM / Footer v3）、保护标志、外部符号加载与一键**扫描水印**、可筛选的节表/函数表（标注每个函数为`代码变异`/`极致 Ultra`/`虚拟化`/`密钥锁`/`原生`，底部提供选中函数的原始字节与 ARM64 机器码预览）/导入表/导出表、`TJRT` v4 虚拟文件/吊销/水印概览与 `TJMB` v2/v3/v4 目标 VM 列表。
- **许可管理**：查看本机 HWID、生成 Ed25519 密钥对及其派生 `Lock Key`（一键应用到打包页）与随机 HMAC 密钥、签发与离线验证 `TJE1`/`TJ1` 串号。
- **TJVM 调试**：带语法高亮与内置模板（含 FNV-1a 守卫）的 `.vmasm` 编辑器、TJVM v2 汇编与 `.tvm` 导出、全指令反汇编筛选表以及支持内存窗口与寄存器检查的沙箱运行器。

### 端到端打包示例

以 macOS ARM64 为例，将自带的 `tajimari_sample` 打包为受保护可执行文件并直接运行：

```bash
./build/macosx/arm64/release/tajimari pack \
    ./build/macosx/arm64/release/tajimari_sample \
    -o ./sample_protected

./sample_protected hello vm-world
```

**打包输出摘要：**

```text
target VM     : 16555 encrypted bytes (1659 VM instructions, 7 virtualized user functions)
mode          : compressed, virtualized-guard, target-virtualization
```

**运行输出**（`main` 及本地辅助函数均逐指令在 VM 中执行，行为与原生完全一致）：

```text
Tajimari sample payload: hello from the protected executable!
argv[0] = ./sample_protected
arg[1] = hello
arg[2] = vm-world
```

**更多样例体验：**

```bash
# 递归调用桥验证（Fibonacci）
./build/macosx/arm64/release/tajimari pack \
    ./build/macosx/arm64/release/tajimari_fibonacci -o ./fib_protected
./fib_protected 20        # fib(20) = 6765

# 埃氏筛、静态 BSS 数组与字节读写验证
./build/macosx/arm64/release/tajimari pack \
    ./build/macosx/arm64/release/tajimari_primes -o ./primes_protected
./primes_protected 10000  # primes<=10000: 1229
```

---

## 虚拟化引擎

Tajimari 的虚拟机是一个 64 位栈式虚拟寄存器机（**Tajimari Stack VM / `TJVM`**），提供面向目标机器码翻译、精确标志语义与宿主 ABI 调用的指令原语：

| 指令类别 | 指令列表 |
| :--- | :--- |
| **栈与寄存器** | `PushImm` · `PushReg` · `PopReg` · `PushFlags` · `PopFlags` |
| **内存读写** | `Load8` · `Load16` · `Load32` · `Load64` · `Store8` · `Store16` · `Store32` · `Store64` |
| **基础算术逻辑移位** | `Add` · `Sub` · `Xor` · `And` · `Or` · `Nor` · `Nand` · `Shl` · `Shr` · `Sar` · `Rol` · `Ror` · `Mul` · `Div` |
| **精确标志运算** | `AddF/SubF/AdcF/SbbF`（8/16/32/64）· `AndF8..64` · `IncF/DecF`（保留 CF）· `ShlF/ShrF/SarF/RolF/RorF` · `Cmp` · `Cmp32` · `Cmp8` · `Cmp16` |
| **扩展乘除、原子与浮点** | `MulExtU/S` · `DivExtU/S`（8/16/32/64）· `Udiv32/64` · `Sdiv32/64` · `ExtOp`（SSE/SSE2 与 ARM 标量浮点、宿主原子与内存屏障选择器） |
| **分支** | `Jmp` · `Je` · `Jne` · `Jlt/Jgt/Jle/Jge` · `JSlt/JSle/JSgt/JSge` · `Jcs/Jcc/Jhi/Jls` · `Jmi/Jpl/Jvs/Jvc` |
| **调用与控制** | `Call` · `CallNative`（映像相对偏移）· `CallNativeReg`（寄存器绝对宿主地址）· `Trap` · `Ret` · `Nop` |

### 多态 Handler 与操作数混淆（TJVM v2）

TJVM v2 字节码编码面向静态分析对抗设计，确保无法从 blob 直接读出指令语义与边界：

- **不透明 Handler 槽位（每程序随机置换）**：125 种语义 × 2 变体共 250 个槽位；每次组装都由 `program salt` 派生全新的 `槽位 → (Kind, 变体)` 置换，blob 内**不保存任何 `Kind` 枚举或 Handler 表**。解析器必须先按当前槽位语义确定操作数宽度，才能继续向下解码。
- **加密相对跳转分发链**：不保存明文指令偏移表与显式 `encoded_id`；指令之间通过 32 位加密相对偏移串联（`slot_{i+1} = (slot_i + Δ) mod 251`），入口从哨兵槽位 `ENTRY_SLOT` 出发，末尾必须以回到 `ENTRY_SLOT` 的终止偏移收尾。
- **逐字段随机 Cryptor 链**：每个 Handler 槽位、字段位置与位宽都从密钥学派生一条 3–8 步随机可逆变换（`Add/Sub/Xor/Inc/Dec/Bswap/Rol/Ror/Not/Neg` 的随机组合），链参数从不写入 blob。
- **跨字段滚动密钥**：所有字段（分发偏移、立即数、寄存器号、分支目标）都在 XOR 滚动密钥后加密，滚动状态由**前一个字段的密文**与位置域共同更新；改动任意一个字节都会导致后续字段与完整性校验全部失配。
- **随机正向/反向字节流**：每个程序随机选择 `backward_direction`；反向流把各字段按大端写入后整体翻转，解析时从流尾向流头逆向读取，直接破坏线性反汇编假设。
- **拆分立即数**：64 位立即数（`PushImm` / `CallNative` / `ExtOp`）拆为 4 个 32 位加性份额字段，寄存器号与分支目标同样经过逐字段链式加密。
- **隐藏头部与完整性标签**：寄存器数、指令数、入口索引与方向标志均以派生掩码混淆存储；blob 末尾附带基于 `salt` 与内容哈希的 64 位标签，任何单字节篡改都会被拒绝。
- **逐保护原生 Handler 桩（JIT）**：每次保护由 `program salt` 派生 250 段互不相同的原生机器码桩（ARM64 使用 `MOVZ/MOVK/ADD/SUB/EOR`，x86-64 使用 `MOV/XOR/ADD/SUB/NOT`），混合随机数量、随机寄存器与随机常数的干扰指令，并经由随机算术链还原该槽位专属的 64 位不透明 token。桩代码通过平台可执行内存分配（macOS ARM64 `MAP_JIT` + `pthread_jit_write_protect_np`、Linux `mmap` + `mprotect`、Windows `VirtualAlloc` + `VirtualProtect`）在运行时生成并刷新指令缓存；解释器**逐条指令调用原生桩并校验 token** 后才分发语义，原生代码中不出现 `Kind` 枚举值，`token → Kind` 映射只存在于运行时派生表中。对于 17 种核心栈/无标志 ALU/移位/乘法算子，桩内直接生成读写 VM 寄存器与栈的语义机器码（同时为每个槽位保留纯 token 校验桩用于异常前置条件回退）；其余复杂语义由解释器核心执行。无法分配可执行内存时自动回退固定解释器路径。
- **共享程序入口**：`vm::execute_from` 支持从任意指令索引进入已解码程序，使同一程序内多个虚拟化函数共享指令流；`parse_blob`/`serialize_program` 保留 `encoding_salt` 与方向标志，支持字节级往返。

### VM 汇编 DSL 与虚拟化守卫

内置轻量级 VM 汇编 DSL，支持 `r0..r255` 寄存器、十进制/`0x` 立即数、标签跳转、`#` 注释与二元操作语法糖（自动展开为 `push/op/pop`），同时支持 `cmp32/cmp8/cmp16`、`addf*/subf*/adcf*/sbbf*/andf*/incf*/decf*`、`shlf*/shrf*/sarf*/rolf*/rorf*`、`udiv*/sdiv*/mulext*/divext*`、`pushflags/popflags`、`extop <selector>`、`trap`、各类条件跳转、`callnative`、`callnativereg` 及 `assemble_script_labeled` 标签映射：

```asm
mov r0, 5
mov r1, 7
add r0, r1        # 语法糖：自动展开为 push r0 / push r1 / add / pop r0
mul r0, 2
cmp r0, 24
je equal
ret r0
equal:
ret
```

<details>
<summary><strong>展开查看：打包时自动虚拟化的 FNV-1a 完整性守卫脚本</strong></summary>

`archive.cpp` 在打包时会自动编译并虚拟化以下守卫例程；运行时由壳装入 `r0`（负载基址）、`r1`（负载长度）与 `r5`（期望哈希），返回 `0` 才允许继续启动：

```asm
# Tajimari virtualized integrity guard
mov r2, 0xcbf29ce484222325   # FNV-1a offset basis
mov r3, 0                    # byte index
mov r7, 0x100000001b3        # FNV-1a prime
loop:
cmp r3, r1                   # index == length?
je done
load8 r4, r0, r3             # byte at payload[index]
xor r2, r4
mul r2, r7
add r3, 1
jmp loop
done:
cmp r2, r5                   # computed hash == expected?
je ok
mov r6, 1
ret r6
ok:
mov r6, 0
ret r6
```

</details>

---

## 目标机器码逐指令虚拟化

`targetvm::translate_entry` 负责将目标二进制中的用户函数整节提升到虚拟化执行环境：

1. **逐指令解码**：定位用户可执行代码节（`.text` / `__text`），逐条解码全部机器指令并翻译为等价 VM 字节码，为每个原指令地址生成 `L_<addr>` 标签；每个翻译块开头都会初始化翻译器常量 scratch 寄存器，使**任意一条已翻译指令地址**都可以作为合法 VM 入口。
2. **用户函数入口发现**：自动汇总程序入口点、代码节内全部直接调用目标（ARM64 `BL` / x86-64 `CALL rel`）、导出符号、符号表函数以及 Mach-O `LC_FUNCTION_STARTS` / PE COFF 符号表。
3. **打包为 `TJMB` v2 Bundle**：随机化生成共享 VM 程序，写入函数入口映射以及**覆盖全部已解码指令的逐指令地址映射**，再经按区域派生的 ChaCha20 密钥加密写入归档。
4. **原生调用桥与递归执行**：`HostNativeBridge::invoke` 计算 `host_address - image_base` 并检索函数入口与逐指令地址表——命中则递归调用 `vm::execute_from` 继续在 VM 内解释执行，回写 guest 可见整数与向量寄存器（含 `x1` / `RDX` 次返回值、`v0..v31` / `XMM0..XMM15` 浮点返回值），递归调用共享原子剩余步数预算并限制嵌套深度；递归深度按线程隔离，回调栈槽通过原子位图无锁分配。未命中（linker stub / 导入库）则经每个桥懒生成的 **JIT 宿主 ABI 调用 Trampoline** 转发：ARM64 保存 `x19..x24/x30`，装载 `x0..x8` 与 `q0..q7`，切换 SP 到 VM 虚拟栈传递栈参数并回收 `x0/x1` 与 `q0..q7`；x86-64 SysV / Windows x64 保存 callee-saved 寄存器、装载整数与 `XMM` 参数、切换 RSP 到虚拟栈并回收返回值（SysV 写入 varargs 向量计数 `AL=8`）。可执行内存不可用时回退至整数内联/类型化桥。
5. **原代码擦除（`code-scrubbed`）**：翻译成功后，`targetvm::scrub_user_code` 用确定性伪随机字节覆盖存储负载中的 `.text` / `__text`（自动保留内联跳转表、文件头、导入/导出元数据、`__stubs`、数据与展开信息），Footer 置位 `FLAG_SCRUBBED`。`targetvm::neutralize_init_arrays` 随后中和加载器可见的初始化元数据（保留初始化表数据供运行时读取）：Mach-O 清除 `__init_offsets`/`__mod_init_func` 节类型，ELF 重标记 `DT_INIT`/`DT_FINI` 并清零 `INIT_ARRAYSZ`/`FINI_ARRAYSZ`，PE 清零 `.CRT$XC*`/`.CRT$XI*`/`.ctors`/`.init_array`。壳在 macOS 上加载前对临时 payload 执行 `codesign --force --sign -` ad-hoc 重签名以满足 Apple Silicon 代码签名要求。
6. **原生回调跳转桩与结构体扫描**：进入原生库前，`HostNativeBridge` 检查整数参数寄存器（ARM64 `x0..x7`；x86-64 SysV `RDI/RSI/RDX/RCX/R8/R9` 或 Windows `RCX/RDX/R8/R9`），将命中已翻译指令偏移的参数替换为按入口懒生成的 JIT 原生回调桩；同时经平台内存区域查询（macOS `mach_vm_region` / Linux `/proc/self/maps` / Windows `VirtualQuery`）在指针参数指向的可读非可执行数据内存前 4 KiB 内扫描 8 字节对齐的已翻译代码指针并替换（通过 OS 级 `safe_read_memory` 避免越界读取，只读常量页经 `mprotect` / `VirtualProtect` 临时开放写权限并在返回后恢复未修改字段与页保护）。回调桩以 256 字节帧保存整数、浮点/向量参数与调用者栈参数指针，经 `HostNativeBridge::invoke_callback` 复制最多 **64 KiB** 入栈参数至 8 个无锁回调栈槽之一并重新进入 `vm::execute_from`，返回后回写整数与浮点返回值，完整覆盖多线程、`atexit`/全局析构与 POSIX 信号回调。
7. **静态初始化、运行时保留与内存保护**：打包阶段将入口、导出、符号表与初始化函数作为 x86-64 指令边界重同步变长解码并保存初始化函数偏移（Mach-O `__init_offsets`/`__mod_init_func`、ELF `.init_array`、PE `.CRT$XC*`/`.CRT$XI*`/`.ctors`/`.init_array`）。运行时在 `main` 前经 VM 按序执行初始化函数，ELF 加载后修复 `R_X86_64_COPY`/`R_AARCH64_COPY`，Unix 加载后立即删除磁盘明文 payload；`main` 返回后 `RetainedTargetRuntime` 保持 Bridge、JIT 桩、映像、`argv`、SDK 状态与主栈存活至进程退出；`--memory-protection` 调用 `vm::seal_program` 异或封装内存中解码后的指令字段与 Handler 描述符。

<details>
<summary><strong>ARM64 支持指令子集与 VM 寄存器映射</strong></summary>

<br>

**支持指令范围：**

- **数据传送与逻辑**：`MOVZ / MOVK / MOVN`；逻辑寄存器 `AND / ORR / EOR / BIC`（含 `MOV` 别名与 `LSL/LSR/ASR/ROR` 移位）、`ANDS / BICS`（`TST` 别名）；逻辑立即数 `AND / ORR / EOR / ANDS`（完整 `DecodeBitMasks`）
- **算术、原子与位域**：`ADD / SUB` 立即数、寄存器、移位寄存器（任意 `LSL/LSR/ASR/ROR` 立即数）与扩展寄存器族（含 `ADDS / SUBS`、`CMP / CMN`、`UXT*/SXT*` 与 `LSL #0..4`，精确 CF/OF/ZF/SF 与 ARM C 标志）；`ADC / ADCS / SBC / SBCS`、`CCMP / CCMN` 条件比较；`MADD / MSUB`（`MUL` 别名）、`SMADDL / SMSUBL / UMADDL / UMSUBL`（含 `SMULL / UMULL` 别名，保留标志）；`UDIV / SDIV`（除零返回 0，SDIV 处理 `INT_MIN / -1`）；`UBFM / SBFM / BFM`（`UBFX / SBFX / UBFIZ / SBFIZ / BFI / BFXIL / BFC`、立即数移位与符号扩展）；`CLZ`、`RBIT`、`REV / REV16 / REV32`、`LSLV / LSRV / ASRV / RORV`；真实宿主原子指令与内存屏障：`LDAR* / LDLAR* / LDAPR*`、`STLR* / STLLR*`、`LDXR* / LDAXR* / STXR* / STLXR*`、`LDXP / LDAXP / STXP / STLXP`、`CLREX`、LSE `CAS* / CASP* / SWP* / LDADD* / LDCLR* / LDEOR* / LDSET* / LDSMAX* / LDSMIN* / LDUMAX* / LDUMIN*`、`DMB / DSB / ISB / SB`、`YIELD / WFE / WFI / SEV / SEVL`
- **地址、访存与 NEON**：`ADR / ADRP`（基于 `r32` 宿主基址重算地址/页目标）；`EXTR`；`LDR / STR`（X/W/H/B 无符号缩放偏移与扩展寄存器偏移）、`LDRSB / LDRSH / LDRSW`、`LDUR / STUR / LDURSB / LDURSH / LDURSW`（含 pre/post-index 写回）；`LDP / STP` X/W（offset / pre-index / post-index，含 SP 更新）；`LDR / STR S/D/Q` 与 `LD1 / ST1`（含 post-index）；SIMD&FP `LDP / STP S/D/Q`；`MOVI / MVNI / FMOV` 向量修改立即数、`DUP`、`INS`、`UMOV / SMOV`；NEON 位运算（`AND / BIC / ORR / ORN / EOR / BSL / BIT / BIF / NOT`）、`CNT / ABS / NEG`、整数/浮点比较（`CMEQ / CMTST / CMGT / CMGE / CMHI / CMHS / FCMEQ / FCMGE / FCMGT`）、三同运算（`ADD / SUB / MUL / MLA / MLS / SMAX / UMAX / SMIN / UMIN / SABD / UABD / SABA / UABA / ADDP / FADDP / FADD / FSUB / FMUL / FDIV / FMLA / FMLS / FMAX / FMIN / FMAXNM / FMINNM`）、`ADDV / SADDLV / UADDLV`、向量移位（`SSHR / USHR / SHL / SHRN* / SSHLL / USHLL`）、加宽三不同运算（`SADDL/UADDL/SADDW/UADDW/SSUBL/USUBL/SSUBW/USUBW/SMULL/UMULL/SMLAL/UMLAL/SMLSL/UMLSL/SABDL/UABDL/SABAL/UABAL`）及类型/精度转换（`XTN* / FCVTN* / FCVTL* / SCVTF / UCVTF / FCVTZS / FCVTZU`）；`SMULH / UMULH`（保留标志）、`TBZ/TBNZ X`、`BRK` 映射为陷阱；`B`/`BL` 到 `.plt`/非 `.text` 代码映射为原生尾调用；`NOP`、`BTI`、`PACIASP/AUTIASP/PACIBSP/AUTIBSP`；自动识别并保留嵌入 `__text`/`.text` 的内联跳转表数据
- **控制流与条件选择**：`B`、`BL`（映射为 `CallNative`；跨节尾分支映射为 `CallNative` + `Ret`）、`B.cond`（EQ/NE、CS/CC、MI/PL、VS/VC、HI/LS、有符号 GE/LT/GT/LE、AL）、`BLR`（映射为 `CallNativeReg`）、`BR`、`CBZ / CBNZ X/W`、`TBZ / TBNZ`（内部保存/恢复标志）、`CSEL / CSINC / CSINV / CSNEG`（含 `CINC / CSET`）、`FCSEL`、`RET / RETAA / RETAB`
- **标量浮点**：`FADD / FSUB / FMUL / FDIV / FMAX / FMIN / FMAXNM / FMINNM / FNMUL / FSQRT / FABS / FNEG / FMOV`（寄存器及 8 位编码立即数）/ `FCMP`（S/D）、`FMADD / FMSUB / FNMADD / FNMSUB`（单轮舍入 `std::fma` 语义）、`FRINTN / FRINTP / FRINTM / FRINTZ / FRINTA / FRINTX / FRINTI`、`FCVT`、`SCVTF / UCVTF`、`FCVTZS / FCVTZU` 及 `FCVT*` 舍入转换族、GPR↔FP `FMOV`

**VM 寄存器布局（`main(argc, argv)` 入口约定）：**

| VM 寄存器 | 映射角色 | 初始值 |
| :--- | :--- | :--- |
| `r0 .. r30` | `x0 .. x30` | `x0 = argc`，`x1 = argv` 指针数组宿主地址 |
| `r31` | `SP` | 1 MiB 虚拟栈缓冲顶部指针 |
| `r32` | 宿主映像基址 | `dlopen` 后的实际 `host_base`（供 `ADR/ADRP` 使用） |
| `r33 .. r37` | Translator Scratch | `r33 = 0`（XZR）、`r34/r37` 临时地址/值、`r35 = 0` 丢弃、`r36 = 8`（LDP/STP 步进）；每个虚拟化函数入口自行初始化 |
| `r40 .. r103` | `V0 .. V31`（128 位） | 每个向量寄存器映射为一对 64 位 VM 寄存器 |

</details>

<details>
<summary><strong>x86-64 支持指令子集与 VM 寄存器映射</strong></summary>

<br>

**支持指令范围：**

- **前缀与数据传送**：REX（`W/R/X/B`）与 32/64 位语义、`66` 16 位前缀（含 `C7/81/69` 16 位立即数）；`MOV`（`B0+` 字节 / `B8+` 字立即数、`r/m ↔ reg`、`C6/C7`）；`LEA`、`MOVZX / MOVSX / MOVSXD`；完整支持 RIP-relative（基于 `host_base` 动态重算）与 SIB `base + index*scale + disp`；高字节寄存器 `AH/CH/DH/BH` 完整区分处理
- **算术逻辑、原子与位操作**：`ADD / ADC / SUB / SBB / XOR / OR / AND / CMP / TEST`（双向寄存器/内存含 8 位字节形式、`80/81/83` 立即数族、累加器立即数族），精确 CF/OF/ZF/SF；`IMUL`（`0F AF`、`69`、`6B`，含 16 位）；`F6/F7` 单操作数 `MUL / IMUL / DIV / IDIV`（全宽度 `RDX:RAX` 与溢出检查）；移位 `C0/C1` 与 `D0..D3`（含 CF/OF/ZF/SF、窄宽度 SAR、32 位 ROL/ROR）、`SHLD / SHRD`；`INC / DEC` 保留 CF；`CBW/CWDE/CDQE`、`CWD/CDQ/CQO`、`XCHG`（内存形式走原子交换）、`BSWAP`、`POPCNT`、`BT / BTS / BTR / BTC`、`LEAVE`；真实宿主原子 `LOCK` 前缀（覆盖内存 `ADD/SUB/AND/OR/XOR/ADC/SBB/INC/DEC/NOT/NEG/XADD/CMPXCHG/CMPXCHG8B/CMPXCHG16B/BTS/BTR/BTC`，未对齐地址自动回退互斥锁安全执行）、`MFENCE / LFENCE / SFENCE / CLFLUSH`
- **条件与栈控制**：`CMOVcc`、`SETcc`（经 VM 条件分支实现，不破坏标志，支持 JO/JNO/JS/JNS/JL/JGE/JLE/JG/JB/JAE/JBE/JA/JE/JNE）；`PUSH / POP` 寄存器与立即数（含 RSP 特例）；`FE/FF` INC/DEC、间接 CALL/PUSH/JMP；`F6/F7` TEST imm/NOT/NEG；`UD2`/`HLT` 映射为 VM `Trap`；短/近条件跳转、`JMP`、`CALL rel32`、跨 `.text` 尾跳转为原生尾调用（尾跳转在桥调用前恢复已存在返回地址槽的 RSP，保证 SysV/Windows 栈参数布局）、`RET`、`ENDBR64`、`NOP`；`INT3` 截断解码并自动识别/保留嵌入 `.text`/`__text` 的内联跳转表数据；无基址 SIB/绝对寻址按数值位移处理；`FS` 段覆盖基于宿主 TLS 基址模拟（支持 glibc `fs:[0x28]` canary）；按入口/导出/符号表函数边界重同步变长解码；递归 VM 调用为 x86-64 合成返回地址槽，使被调函数入口 `RSP % 16 == 8` 且栈参数位于 `RSP+8`
- **SSE/SSE2/SSSE3/SSE4.1 子集**：`MOVSS/MOVSD/MOVAPS/MOVUPS/MOVAPD/MOVUPD/MOVDQA/MOVDQU/MOVD/MOVQ/MOVHLPS/MOVLHPS/MOVLPS/MOVHPS/MOVLPD/MOVHPD/MOVSLDUP/MOVSHDUP/MOVDDUP`、`ADD/SUB/MUL/DIV/MIN/MAX/SQRT`（SS/SD/PS/PD）、`COMISS/COMISD/UCOMISS/UCOMISD`、`CMPPS/CMPPD/CMPSS/CMPSD`（全 8 种 IEEE-754 谓词）、`CVTSI2SS/SD`、`CVTSS2SD/CVTSD2SS`、`CVTTSS2SI/SD2SI`、`CVTSS2SI/SD2SI`、`CVTPS2PD/CVTPD2PS/CVTDQ2PD/CVTTPD2DQ/CVTPD2DQ/CVTDQ2PS/CVTPS2DQ/CVTTPS2DQ`、`ROUNDSS/ROUNDSD/ROUNDPS/ROUNDPD`、`ANDPS/ANDNPS/ORPS/XORPS/ANDPD/ORPD/XORPD/PAND/PANDN/POR/PXOR`、`PADD*/PSUB*/PMULLW/PMULHUW/PMULHW/PMULUDQ/PMULLD/PABSB/W/D/PMIN*/PMAX*`、`PCMPEQB/W/D/Q`、`PCMPGTB/W/D/Q`、`PSRLW/D/Q`、`PSRAW/D`、`PSLLW/D/Q`、`PSRLDQ/PSLLDQ`、`PMOVSX*/PMOVZX*`、`BLENDVPS/BLENDVPD/PBLENDVB/BLENDPS/BLENDPD/PBLENDW/INSERTPS`、`SHUFPS/SHUFPD/PSHUFD/PSHUFLW/PSHUFHW/UNPCK*/PUNPCK*`、`PACKSSDW`（保留 EFLAGS）、`PMOVMSKB`、`REP STOSB/W/D/Q`、`REP MOVSB/W/D/Q`、`BSF/BSR/LZCNT/TZCNT`

**VM 寄存器布局：**

| VM 寄存器 | 映射角色 |
| :--- | :--- |
| `r0 .. r7` | `RAX`, `RCX`, `RDX`, `RBX`, `RSP`, `RBP`, `RSI`, `RDI` |
| `r8 .. r15` | `R8 .. R15` |
| `r16` | 宿主映像基址（RIP-relative 重算基址） |
| `r17 .. r20` | 译码地址与临时值 Scratch 寄存器 |
| `r21 .. r25` | 翻译器扩展临时寄存器 |
| `r32 .. r63` | `XMM0 .. XMM15`（每个 XMM 映射为一对 64 位 VM 寄存器） |

</details>

---

## 保护增强与 SDK

### 导入 / 字符串 / 资源保护

- **`--import-protection`**：`binary::parse_binary` 为每个目标记录 `import_name_ranges`（PE 导入库与 `IMAGE_IMPORT_BY_NAME` 名称、ELF `.dynstr` 中未定义动态符号名称、Mach-O `__LINKEDIT` 字符串表中 `N_UNDF` 名称）。壳在映像由 `dlopen(RTLD_NOW)` / `LoadLibraryW` 完成绑定之后、初始化函数与 `main` 之前调用 `targetvm::wipe_import_names`，在临时 `mprotect`/`VirtualProtect` 写权限下清零这些名称字符串，目标仍通过已绑定的 GOT/IAT 正常调用库函数。
- **`--string-protection`**：`runtime::find_string_ranges` 扫描非执行数据节（含 Mach-O `__cstring`，跳过 PE `.rsrc`）中长度 ≥ 4 的可打印 ASCII NUL 结尾字符串，`runtime::apply_payload_protection` 使用每包随机 `payload_key` 与按范围派生的 ChaCha20 nonce 流加密存储负载，范围列表与密钥写入 `TJRT` 运行时配置 trailer；壳在加载前恢复原始字节。SDK 的 `TajimariDecryptStringA` / `TajimariDecryptStringW` 宏额外提供**编译期字面量加密**：C++20 结构类型非类型模板参数在编译期生成密文数组，二进制中不出现明文，运行时按需解密并在 `TajimariFreeString` 释放前清零。
- **`--resource-protection`**：对 PE `.rsrc` 节整段使用同一 payload key/流加密存入负载，运行时在映像加载前恢复；目标无 `.rsrc` 节时不置位。

### 运行时配置 trailer（`TJRT`）

启用许可、虚拟文件、字符串或资源保护时，打包器在存储负载末尾追加：

```text
[payload bytes][config blob][u32 config_size][u32 magic "TJRT"]
```

config blob 采用小端编码（version 3，兼容 version 2）：flags（license secret / payload key / license public key）、可选 32 字节 license secret、可选 32 字节 Ed25519 license 公钥、可选 32 字节 payload key、构建日期、虚拟文件列表（名称 + 长度 + 按名称派生密钥混淆的数据）、字符串保护范围列表与资源保护范围列表。trailer 整体位于归档加密负载中，壳解包后先提取并剥离，再恢复负载保护范围并解析目标二进制。

### Tajimari SDK API 与许可系统

[`sdk/tajimari_sdk.h`](sdk/tajimari_sdk.h) 提供可直接集成到目标工程的 C/C++ SDK（实现见 [`sdk/tajimari_sdk.cpp`](sdk/tajimari_sdk.cpp)）：

- **隔离的 SDK 代码节**：SDK 函数编译进独立原生可执行节（Mach-O `__TEXT,__tajimari_sdk`、ELF `.tajimari_sdk`），不进入 `.text`/`__text`，不会被 `scrub_user_code` 擦除或目标 VM 翻译；目标虚拟化代码经 `CallNative` 进入 SDK 桩，桩通过 `dlsym(RTLD_DEFAULT, "rt_svc_dispatch")`（Windows 经 `GetProcAddress(GetModuleHandleW(nullptr), ...)`）调用壳导出的调度器（Linux 壳以 `-rdynamic` 导出）。未受保护运行时 `dlsym` 返回空，SDK 自动回退到本地安全实现（`TajimariIsProtected() == 0`，字符串仍可本地解密）。
- **保护标记（Markers）**：`TajimariBegin`、`TajimariBeginVirtualization`、`TajimariBeginMutation`、`TajimariBeginUltra`、`TajimariBeginVirtualizationLockByKey`、`TajimariBeginUltraLockByKey`、`TajimariEnd` 均通过调度器上报给壳运行时；由于用户代码节全量逐指令虚拟化，所有标记区域均处于 VM 保护之下。
- **工具与加密字符串**：`TajimariIsProtected` 在目标 VM 运行时返回真；`TajimariIsDebuggerPresent`、`TajimariIsVirtualMachinePresent` 转发至平台检测；`TajimariIsValidImageCRC` 在受保护运行时返回真；`TajimariDecryptStringA` / `TajimariDecryptStringW` 与 `TajimariFreeString` 提供编译期字面量加密与按需解密释放。
- **串号、许可与硬件指纹**：支持 `TJE1.<base64url(payload)>.<base64url(Ed25519 signature)>`（推荐，程序仅嵌入 32 字节 Ed25519 公钥，私钥保留在签发端；通过 `tajimari license keygen` 与 `license generate --private-key` 签发）与兼容的 HMAC 模式 `TJ1.<base64url(payload)>.<base64url(HMAC-SHA256(secret, payload))>`（`--license-secret` / `--secret`）。payload 携带用户名、邮箱、过期日、最大构建日、运行时长限制、HWID 绑定与最多 255 字节用户数据：
  - **状态枚举 `TajimariSerialState`**：`TAJIMARI_SERIAL_OK`、`TAJIMARI_SERIAL_CORRUPTED`、`TAJIMARI_SERIAL_INVALID`、`TAJIMARI_SERIAL_REVOKED`、`TAJIMARI_SERIAL_EXPIRED`、`TAJIMARI_SERIAL_TIME_LIMIT_EXCEEDED`、`TAJIMARI_SERIAL_HWID_MISMATCH`、`TAJIMARI_SERIAL_BUILD_EXPIRED`。
  - **数据结构**：packed 结构体 `TajimariDate`（`year`、`month`、`day`）与 `TajimariSerialNumberData`（`state`、`user_name`、`email`、`expire`、`max_build`、`running_time`、`user_data_length`、`user_data`）。
  - **许可接口**：`TajimariSetSerialNumber`、`TajimariGetSerialNumberState`、`TajimariGetSerialNumberData`、`TajimariGetCurrentHWID`（平台机器标识的 SHA-256 十六进制串，返回含 NUL 的所需长度并写入缓冲区）。
- **激活接口（离线封装）**：`TajimariActivateLicense`、`TajimariDeactivateLicense`、`TajimariGetOfflineActivationString`、`TajimariGetOfflineDeactivationString` 提供可往返的离线激活码封装（`TJACT.` / `TJDACT.`），返回 `TajimariActivationStatus` 枚举值（`TAJIMARI_ACTIVATION_OK`、`TAJIMARI_ACTIVATION_SMALL_BUFFER`、`TAJIMARI_ACTIVATION_NO_CONNECTION`、`TAJIMARI_ACTIVATION_BAD_REPLY`、`TAJIMARI_ACTIVATION_BANNED`、`TAJIMARI_ACTIVATION_CORRUPTED`、`TAJIMARI_ACTIVATION_BAD_CODE`、`TAJIMARI_ACTIVATION_ALREADY_USED`、`TAJIMARI_ACTIVATION_SERIAL_UNKNOWN`、`TAJIMARI_ACTIVATION_EXPIRED`、`TAJIMARI_ACTIVATION_NOT_AVAILABLE`）。
- **虚拟文件接口**：打包时使用 `--virtual-file <name>=<path>`（可重复）嵌入文件，运行时经 `TajimariGetVirtualFileCount`、`TajimariGetVirtualFileName`、`TajimariGetVirtualFile` 枚举并读取（内容由壳永久持有，无需释放）。

---

## 命令行参考

```text
tajimari pack <executable> [-o <output>] [--project <file.tjproj>]
              [--symbols <path.dSYM|.pdb|.map>] [--in-place]
              [--anti-debug] [--anti-vm] [--memory-protection]
              [--import-protection] [--string-protection] [--resource-protection]
              [--license-secret <64-hex>] [--license-public-key <64-hex>]
              [--lock-key <64-hex>] [--revoke-serial <serial|64-hex>]
              [--watermark <text|hex:...>] [--virtual-file <name>=<path>]
              [--virtualize-function <name|0xaddr>]
              [--mutate-function <name|0xaddr>]
              [--ultra-function <name|0xaddr>]
              [--lock-function <name|0xaddr>]
              [--ultra] [--vm-count <1..8>]
              [--no-vm] [--no-target-vm] [--no-compress]
              [--shell <image>] [--seed <number>]
tajimari inspect <executable-or-protected-file> [--symbols <path>]
tajimari watermark scan <file> [--watermark <text|hex:...>]
tajimari license generate (--secret <64-hex> | --private-key <64-hex>)
                          [--user <name>]
                          [--email <email>] [--expire YYYYMMDD]
                          [--max-build YYYYMMDD] [--hwid <id>]
                          [--running-time <minutes>] [--data <hex>]
tajimari license keygen [--seed <64-hex>]
tajimari license hwid
tajimari vm assemble <script.vmasm> [-o <blob>] [--seed <number>]
tajimari vm disassemble <blob>
tajimari vm run <blob> [--data <file>] [--reg rN=<value>] [--limit <steps>]
```

### 常用选项说明

| 命令 / 选项 | 作用说明 |
| :--- | :--- |
| `pack <exe> [-o <out>]` | 打包目标可执行文件或动态库；未指定 `-o` 时默认输出 `<stem>_protected<ext>` |
| `--project <file.tjproj>` | 加载 `.tjproj` 工程文件配置，允许后续 CLI 参数覆盖 |
| `--symbols <path>` | 加载外部调试符号（`.dSYM`/DWARF、`.pdb`、`.map`），未指定时自动探测同目录符号文件 |
| `--in-place` | 原地节注入模式（Mach-O/ELF/PE 64 位可执行文件及 `.dylib`/`.so`/`.dll`）：直接将变异函数写入新可执行节并原地跳转，零运行时壳、零临时文件 |
| `--seed <number>` | 固定随机种子，使 Handler 置换、变异、加密、压缩与机器码翻译结果完全可复现 |
| `--anti-debug` / `--anti-vm` | 在壳启动早期启用平台调试器检测 / hypervisor 虚拟机检测 |
| `--memory-protection` | 内存封装解码后的 VM 指令/Handler 视图，并启用实时内存与磁盘文件 CRC 自检 |
| `--import-protection` | 擦除已绑定导入符号名，并将可执行 GOT/IAT 导入函数指针包装为随机 XOR 掩码的 JIT 间接跳板 |
| `--string-protection` / `--resource-protection` | 加密存储非执行数据节/`__cstring` 字符串与 PE `.rsrc` 资源节，加载前按 `TJRT` 恢复 |
| `--license-public-key` / `--license-secret` | 绑定 Ed25519 公钥（`TJE1`，推荐）或 HMAC 密钥（`TJ1`） |
| `--lock-key <64-hex>` | 指定 `Lock-to-Key` 加密密钥（由 `license keygen` 派生，绝不写入产物） |
| `--revoke-serial <serial\|64-hex>` | 将指定串号或其 SHA-256 加入 `TJRT` v4 吊销黑名单（可重复） |
| `--watermark <text\|hex:...>` | 嵌入混淆软件水印（支持归档 `TJRT` v4 与 `--in-place` 产物），可用 `watermark scan` 追踪 |
| `--virtual-file <name>=<path>` | 嵌入虚拟文件（可重复），供 SDK `TajimariGetVirtualFile*` 读取 |
| `--virtualize-function` / `--mutate-function` / `--ultra-function` / `--lock-function` | 按符号名、C++ 反修饰名或地址逐函数指定虚拟化、代码变异、极致（Ultra）或密钥锁定保护（生成 `TJMB` v3/v4） |
| `--ultra` / `--vm-count <1..8>` | 全量启用极致模式（IR 变异 + TJVM）；跨 1..8 个独立异构 VM 实例分配虚拟化函数 |
| `--no-target-vm` | 禁用目标用户函数虚拟化，仅保留加密/压缩与原生负载启动路径（导入/许可/虚拟文件 SDK 服务需要目标 VM 运行时） |
| `--no-vm` | 关闭虚拟化守卫，仅保留加密/压缩与原生 FNV-1a 校验 |
| `--no-compress` | 禁用 LZSS 压缩，直接加密原始负载 |
| `--shell <image>` | 指定自定义原生壳镜像替代默认的轻量运行时壳 `tajimari_stub` |
| `inspect <file>` | 解析普通 PE/ELF/Mach-O 元数据，或同时解析受保护文件的 Footer 与内部负载（先恢复字符串/资源保护范围） |
| `license keygen / generate / hwid` | 生成 Ed25519 密钥对、签发 Ed25519/HMAC 串号（可绑定 HWID/过期日/运行时长/用户数据）或打印当前机器 HWID |
| `vm assemble / disassemble / run` | 独立汇编 `.vmasm` 为 TJVM 字节码文件、反汇编查看指令流，或注入 `--data` 内存窗口与 `--reg` 执行 |

**独立 VM 工具示例：**

```bash
tajimari vm assemble guard.vmasm --seed 17 -o guard.tjvm
tajimari vm disassemble guard.tjvm
tajimari vm run guard.tjvm --data payload.bin --reg r5=0x<fnv-hash> --limit 1000000
```

---

## 模块划分与样例

### 核心代码结构

| 模块 | 源文件 | 职责 |
| :--- | :--- | :--- |
| **基础工具** | [`src/tajimari/base.hpp`](src/tajimari/base.hpp) | 小端/大端读写、FNV-1a 64、SplitMix64 随机数、边界检查 |
| **流加密与摘要** | [`src/tajimari/crypto.hpp`](src/tajimari/crypto.hpp) | RFC 8439 ChaCha20 对称流加密、SHA-256 与 HMAC-SHA256 实现 |
| **数据压缩** | [`src/tajimari/compress.hpp`](src/tajimari/compress.hpp) · [`.cpp`](src/tajimari/compress.cpp) | 自包含位打包 LZSS / LZ77 编解码器 |
| **容器解析** | [`src/tajimari/binary.hpp`](src/tajimari/binary.hpp) · [`.cpp`](src/tajimari/binary.cpp) | PE32/PE32+（64 位 thunk 与 COFF 符号表）、ELF32/ELF64（含 `.symtab` 与 `main` 发现）、Mach-O（含 Fat 首切片与 `LC_FUNCTION_STARTS`）只读元数据解析、严格边界校验与导入名范围提取 |
| **虚拟机引擎** | [`src/tajimari/vm.hpp`](src/tajimari/vm.hpp) · [`.cpp`](src/tajimari/vm.cpp) | VM 汇编 DSL、TJVM v2 多态字节码编码（不透明 Handler 槽位、加密分发链、随机 Cryptor 链、滚动密钥、双向字节流）、逐保护原生 Handler 桩 JIT（ARM64 / x86-64）、完整标志模型、扩展乘除/原子/浮点 `ExtOp`、内存封装、栈式解释器与 `NativeBridge` |
| **机器码翻译** | [`src/tajimari/targetvm.hpp`](src/tajimari/targetvm.hpp) · [`.cpp`](src/tajimari/targetvm.cpp) | ARM64 / x86-64 用户代码逐指令解码、函数入口发现、逐指令地址映射、`TJMB` v2 Bundle 序列化、`scrub_user_code` 原代码擦除与初始化表中和 |
| **壳归档** | [`src/tajimari/archive.hpp`](src/tajimari/archive.hpp) · [`.cpp`](src/tajimari/archive.cpp) | Footer v3、壳镜像绑定 wrapped key 与 SHA-256 区域密钥派生、加密压缩负载、VM 守卫生成、目标 VM Bundle 打包与解包 |
| **许可与运行时配置** | [`src/tajimari/license.hpp`](src/tajimari/license.hpp) · [`.cpp`](src/tajimari/license.cpp) · [`src/tajimari/ed25519.hpp`](src/tajimari/ed25519.hpp) · [`.cpp`](src/tajimari/ed25519.cpp) · [`src/tajimari/runtime_config.hpp`](src/tajimari/runtime_config.hpp) · [`.cpp`](src/tajimari/runtime_config.cpp) | `TJE1` Ed25519 / `TJ1` HMAC 串号编解码与校验、HWID、虚拟文件与 `TJRT` trailer 序列化、字符串/资源保护范围扫描与负载级加解密 |
| **Tajimari SDK** | [`sdk/tajimari_sdk.h`](sdk/tajimari_sdk.h) · [`sdk/tajimari_sdk.cpp`](sdk/tajimari_sdk.cpp) | Tajimari 原生保护标记、运行时工具、许可/激活 API、C++20 编译期加密字符串模板、虚拟文件访问与独立原生代码节实现 |
| **平台抽象层** | [`src/tajimari/platform.hpp`](src/tajimari/platform.hpp) · [`.cpp`](src/tajimari/platform.cpp) | 自路径获取、临时目录、动态映像加载（Linux 清除 `DF_1_PIE`）、macOS ad-hoc 重签名、可执行内存分配（JIT）、原生进程拉起、内存区域查询与只读页临时写权限、硬件标识、反调试/反虚拟机检测 |
| **壳运行时** | [`src/tajimari/shell.hpp`](src/tajimari/shell.hpp) · [`.cpp`](src/tajimari/shell.cpp) | Footer 启动检测、VM 守卫校验、载荷重签名、递归目标 VM 执行、逐指令/函数入口地址桥、回调跳转桩、SDK 调度与原生回退 |
| **代码变异引擎** | [`src/tajimari/mutator.hpp`](src/tajimari/mutator.hpp) · [`.cpp`](src/tajimari/mutator.cpp) | ARM64 / x86-64 原生代码变异（MBA 展开、常量拆分、不透明谓词、基本块乱序与重定位）及 Ultra 模式 TJVM IR 变异；运行时重定位应用为头文件内联，不增大 `tajimari_stub` |
| **原地节注入器** | [`src/tajimari/injector.hpp`](src/tajimari/injector.hpp) · [`.cpp`](src/tajimari/injector.cpp) | Mach-O 64 位（两级 `__TEXT` 空隙洞 / `__TJM` 新段）、ELF 64 位（`PT_NOTE`→`PT_LOAD`）与 PE 64 位（`.tjm` 新节）原地代码注入，覆盖可执行文件与 `.dylib`/`.so`/`.dll` 动态库 |
| **外部符号加载** | [`src/tajimari/symbols.hpp`](src/tajimari/symbols.hpp) · [`.cpp`](src/tajimari/symbols.cpp) | 自动发现与解析 macOS `.dSYM`/DWARF、Apple ld64 / GNU ld / MSVC `.map` 与纯 C++20 Windows MSF 7.0 `.pdb` 符号 |
| **工程与水印** | [`src/tajimari/project.hpp`](src/tajimari/project.hpp) · [`.cpp`](src/tajimari/project.cpp) | `.tjproj` 工程配置序列化/反序列化，以及覆盖归档 `TJRT` v4 与原地注入产物的软件水印解析与扫描 |
| **打包管线服务** | [`src/tajimari/packager.hpp`](src/tajimari/packager.hpp) · [`.cpp`](src/tajimari/packager.cpp) | 统一的可执行文件打包、原地注入与镜像分析管线（含进度回调），供 CLI 与 Qt GUI 共享 |
| **命令行入口** | [`src/tajimari/cli.hpp`](src/tajimari/cli.hpp) · [`.cpp`](src/tajimari/cli.cpp) · [`src/main.cpp`](src/main.cpp) | `pack` / `inspect` / `license` / `vm` 参数解析与命令分发 |
| **Qt 6 图形界面** | [`src/gui/`](src/gui) | 可选桌面工作台 `tajimari_gui`（打包保护、镜像分析、许可管理、TJVM 工作室），独立构建不影响 CLI 零依赖 |

### 内置样例程序

| 源文件 | xmake 目标 | 演示与覆盖场景 |
| :--- | :--- | :--- |
| [`examples/sample.cpp`](examples/sample.cpp) | `tajimari_sample` | 经典 Hello World、stdout 与 `argc/argv` 透传 |
| [`examples/fibonacci.cpp`](examples/fibonacci.cpp) | `tajimari_fibonacci` | 递归用户函数调用桥与循环计算 |
| [`examples/checksum.cpp`](examples/checksum.cpp) | `tajimari_checksum` | 命令行参数与标准输入流的 FNV-1a 64 校验和 |
| [`examples/sort.cpp`](examples/sort.cpp) | `tajimari_sort` | 有符号整数解析与插入排序 |
| [`examples/primes.cpp`](examples/primes.cpp) | `tajimari_primes` | 埃氏筛、静态 BSS 数组与字节级读写 |
| [`examples/exit_status.cpp`](examples/exit_status.cpp) | `tajimari_exit_status` | 入口返回值与进程退出码精确透传 |
| [`examples/callback.cpp`](examples/callback.cpp) | `tajimari_callback` | 将本地比较函数指针传给原生 `qsort`，验证回调跳转桩重新进入 VM |
| [`examples/callback_fp.cpp`](examples/callback_fp.cpp) | `tajimari_callback_fp` | 经原生共享库验证双精度/单精度回调、可写与只读 `const` 结构体内嵌回调、10 与 80 参数（>512 B 栈参数）回调、后台线程、POSIX 信号处理函数回调与延迟 `atexit` 回调 |
| [`examples/callback_native.cpp`](examples/callback_native.cpp) | `tajimari_callback_native` | 测试用原生共享库：接收并调用浮点函数指针、包含回调字段的结构体、嵌套回调与 80 参数回调 |
| [`examples/concurrency_callbacks.cpp`](examples/concurrency_callbacks.cpp) | `tajimari_concurrency_callbacks` | 多线程并发原生回调与深层嵌套整型/双精度回调往返 |
| [`examples/global_order.cpp`](examples/global_order.cpp) | `tajimari_global_order` | 验证虚拟化静态构造/析构、初始化函数调用链与延迟 `atexit` 回调顺序（`init` → `main` → `fini`） |
| [`examples/sdk_api.cpp`](examples/sdk_api.cpp) | `tajimari_sdk_sample` | 演示 Tajimari SDK 标记、编译期加密字符串（ASCII/宽字符）、受保护状态/HWID/许可串号数据、离线激活与虚拟文件读取 |
| [`examples/sdk_full.cpp`](examples/sdk_full.cpp) | `tajimari_sdk_full` | 完整覆盖 Tajimari SDK 许可校验、字段解码、离线激活/反激活、虚拟文件与边界错误码 |
| [`examples/lock_to_key.cpp`](examples/lock_to_key.cpp) | `tajimari_lock_to_key` | 演示 Ed25519 `Lock-to-Key` 加密函数锁定、串号吊销黑名单与实时 `TajimariIsValidImageCRC()` 磁盘篡改检测 |
| [`examples/runtime_io.cpp`](examples/runtime_io.cpp) | `tajimari_runtime_io` | 互递归、递归下降表达式解析、运行时 I/O 与综合控制流回归样例 |
| [`examples/complex.cpp`](examples/complex.cpp) | `tajimari_complex` | 覆盖 STL `vector`/`map`/`string`/`ostringstream`/虚函数/排序/浮点与 NEON/SSE 向量化循环的复杂 C++ 回归样例 |
| [`examples/stress.cpp`](examples/stress.cpp) | `tajimari_stress` | 覆盖 `unordered_map`、`std::function`、lambda、多态节点、字符串与浮点格式化/转换的宽覆盖 C++ 压力回归样例 |
| [`examples/atomic_simd.cpp`](examples/atomic_simd.cpp) | `tajimari_atomic_simd` | 覆盖 4 线程 `std::atomic` 8/16/32/64 位 RMW/CAS/`atomic_flag`/`std::mutex`、128 位 CAS、自动向量化 NEON/SSE 整数与浮点核、`<bit>` 位操作、128 位算术与 16 分支内联跳转表的并发与 SIMD 回归样例 |

---

## 跨平台支持与测试

| 平台 | 容器解析 | 原生映像加载 | 原生启动回退 | 反调试检测 | CI 构建与测试 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **macOS** | Mach-O 32/64（含 Fat） | `dlopen` + dyld 基址 | `fork` + `execv` | `sysctl KERN_PROC` `P_TRACED` | Release / Debug + Target VM E2E |
| **Linux** | ELF32 / ELF64（`.symtab`） | `dlopen`（清除 PIE 标志）+ `dl_iterate_phdr` + COPY 修复 | `fork` + `execv` | `/proc/self/status` `TracerPid` | Release / Debug + Target VM E2E + **ASan / UBSan** |
| **Windows** | PE32 / PE32+ | `LoadLibraryW` | `CreateProcessW` | `IsDebuggerPresent` / `CheckRemoteDebuggerPresent` | Release / Debug |

- **单元测试（[`tests/main.cpp`](tests/main.cpp)）**：覆盖容器解析（Mach-O zerofill、PE32+ 64 位导入/ordinal、无 shstrtab ELF、畸形 Mach-O/PE 头）、PE/ELF/Mach-O 导入名称范围与内存擦除、LZSS 往返与边界校验、ChaCha20 RFC 8439 / SHA-256 / HMAC-SHA256 / Ed25519 RFC 8032 测试向量、TJVM v2 标志模型/随机化序列化/内存封装（`seal_program`）、乘除/原子/浮点 `ExtOp`、归档分区域 Nonce/篡改/标志一致性校验、串号与 `TJRT` 配置往返、字符串/资源保护范围与加解密往返、PE CRT 初始化表发现与中和、ARM64 / x86-64 指令翻译与执行语义（含高字节寄存器、ADC/SBB、宽乘除、移位与 INC 标志、SDIV/BFM、ARM64/x86-64 原子操作与未对齐 `LOCK` 回退、NEON/SSE4.1/标量浮点、内联跳转表擦除保护、`execute_from` 与多函数递归调用桥）、平台内存区域查询与恶意 bundle 拒绝。
- **端到端测试（[`tests/e2e.cpp`](tests/e2e.cpp)）**：通过真实进程驱动 CLI 与全部样例（含 `tajimari_callback`、`tajimari_callback_fp`、`tajimari_concurrency_callbacks`、`tajimari_global_order`、`tajimari_sdk_sample`、`tajimari_sdk_full`、`tajimari_runtime_io`、`tajimari_complex`、`tajimari_stress`、`tajimari_atomic_simd`），逐项比对 stdout / stderr / 退出码，覆盖反调试、反虚拟机、内存保护、导入保护、字符串保护、Ed25519 与 HMAC 许可、虚拟文件、确定性种子打包、篡改拒绝、`vm` 子命令与错误路径；在 **macOS 与 Linux（ARM64 / x86-64）** 上显式要求走 `target-virtualization` 路径，在 Windows 上覆盖 `--no-target-vm` 原生回退路径。完整能力与验证矩阵见 [`docs/capabilities.md`](docs/capabilities.md)。
- **持续集成（[`.github/workflows/xmake.yml`](.github/workflows/xmake.yml)）**：在 Ubuntu / macOS / Windows 上以 Debug 与 Release 模式构建全部目标并执行全套测试，另在 Ubuntu 上以 GCC + ASan / UBSan 运行单元测试。

---

## 当前边界与后续方向

> [!NOTE]
> **函数发现、回调与静态初始化边界**：用户函数入口通过入口点、用户代码节内直接 `BL`/`CALL rel` 目标、导出符号、符号表函数地址以及 Mach-O `LC_FUNCTION_STARTS` / PE COFF 符号表发现；Mach-O `__stubs`/`__auth_stubs` 也纳入 VM 翻译范围，使弱符号/可重定位调用解析回映像内时重新进入 VM，解析到外部库时仍走原生桥；Bundle v2 额外的**逐指令地址映射**覆盖 `.text` / `__text` 中所有已解码指令，虚拟化代码经函数指针、`BLR`/`BR`、`CallNativeReg` 发起的间接调用均会重新进入 VM。原生库回调覆盖 ABI 寄存器参数（ARM64 `x0..x8` / `v0..v7`；SysV 6 个整数寄存器 / `XMM0..XMM7`；Windows 4 个整数寄存器 / `XMM0..XMM3`）、指针参数指向的前 4 KiB 非可执行数据页（不扫描可执行页、不跟随嵌套二级指针，原生调用返回后恢复未改写字段与只读页权限）以及最多 **64 KiB** 回调入栈参数；回调/信号重入使用原子步数预算与 8 个无锁回调栈槽；延迟/信号回调依赖进程内保留的 Runtime；静态初始化已支持 Mach-O/ELF/PE 的初始化表发现与中和。

> [!IMPORTANT]
> **指令集覆盖、保护模型与入口约定**
> - **ISA 覆盖**：ARM64 与 x86-64 覆盖上方列出的整数、位域、原子、SIMD/NEON/SSE4.1、标量浮点与控制流子集；子集之外的指令会打印提示并安全回退至原生启动路径。
> - **入口点统一**：目标 VM 入口统一建模 `main(argc, argv)`：Mach-O 使用 `LC_MAIN`；ELF 从 `.symtab`/`.dynsym` 查找 `main`（并修复 COPY 重定位）；PE 从导出表及 COFF 符号表查找 `main/wmain/WinMain/wWinMain`；无法发现入口时自动回退原生启动（亦可用 `--no-target-vm` 显式指定）。
> - **保护边界**：`--import-protection` 在已加载映像中擦除导入符号名字符串而不改写磁盘导入表/IAT；`--string-protection` 与 `--resource-protection` 在存储负载中加密封装并在加载前恢复（资源保护针对 PE `.rsrc` 节）；SDK 许可与虚拟文件服务依赖目标 VM 在壳进程内运行，原生回退子进程中返回未受保护默认值。
> - **安全模型定位**：采用“追加负载的自解压原生壳”模型，容器解析仅读元数据而不重写节表/重定位/导入表；Footer 保存与壳镜像 SHA-256 绑定并由 Nonce 掩码的 wrapped master key，payload、VM 守卫与目标 VM 各自使用派生独立密钥与 Nonce，启动时执行虚拟化 VM 守卫 + 原生 FNV-1a 校验；`TJRT` 运行时配置位于加密负载内部并在加载前剥离；许可系统推荐使用 **Ed25519 公钥签名**（仅嵌入 32 字节公钥）并保留 HMAC 兼容模式；TJVM v2 多态编码与 `--memory-protection` 内存封装共同保护运行时指令视图。
> - **Handler 语义分工**：每保护的 250 个原生 Handler 桩以变异机器码校验不透明 token 并驱动分发；17 种核心栈/无标志 ALU/移位/乘法算子（`PushImm/PushReg/PopReg/Add/Sub/Xor/And/Or/Nor/Nand/Shl/Shr/Sar/Rol/Ror/Mul/Nop`）直接生成进原生机器码并读写 VM 寄存器与栈，其余标志、访存、浮点/向量与原生桥接由跨平台运行时辅助例程执行。原生桩通过 `NativeHandlerArgs` 接收寄存器数组、VM 栈指针/长度与指令操作数，ARM64 与 x86-64 分别由独立机器码发射器实现。

---

## License

本项目采用 **GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)** 开源协议，详见 [LICENSE.txt](LICENSE.txt)。
