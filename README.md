<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg">
  <img alt="Tajimari — Cross-Platform Executable Packer &amp; VMProtect-Style Stack Virtualizer" src="docs/assets/hero-dark.svg" width="100%">
</picture>

<br>

[![CI](https://github.com/MMitsuha/Tajimari/actions/workflows/xmake.yml/badge.svg)](https://github.com/MMitsuha/Tajimari/actions/workflows/xmake.yml)
![C++20](https://img.shields.io/badge/C%2B%2B-20-0284C7?style=flat-square&logo=cplusplus&logoColor=white)
![Build](https://img.shields.io/badge/build-xmake-4F46E5?style=flat-square)
![Dependencies](https://img.shields.io/badge/dependencies-zero-10B981?style=flat-square)
![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-334155?style=flat-square)
[![License: AGPL v3](https://img.shields.io/badge/license-AGPL--3.0--or--later-D97706?style=flat-square)](LICENSE.txt)

<p>
  <strong>跨平台、零第三方依赖的纯 C++20 可执行文件壳与 VMProtect 风格栈式虚拟化引擎</strong><br>
  参考 VMProtect 3.5.1 的命令生成、随机化 Handler、操作数 Cryptor 与完整性校验思路，<br>
  实现<strong>目标可执行文件所有用户函数机器码逐指令虚拟化</strong>与递归宿主调用桥接。
</p>

<p>
  <a href="#核心特性">核心特性</a> ·
  <a href="#架构与运行流程">架构与流程</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#虚拟化引擎">虚拟化引擎</a> ·
  <a href="#目标机器码逐指令虚拟化">机器码虚拟化</a> ·
  <a href="#命令行参考">命令行参考</a> ·
  <a href="#模块划分与样例">模块与样例</a> ·
  <a href="#当前边界与后续方向">边界与方向</a>
</p>

</div>

---

## 核心特性

| 维度 | 实现细节 |
| :--- | :--- |
| **零依赖 C++20** | 纯标准库实现，使用 [xmake](xmake.lua) 一键构建；已完全移除旧版 `libpebliss`、MSVC 工程与 vcpkg 依赖 |
| **逐指令函数虚拟化** | 扫描目标用户代码节（`.text` / `__text`），将 `main` 与所有可发现用户函数翻译为共享 VM 字节码（`TJMB`）并建立函数入口映射 |
| **VMProtect 风格 VM** | 64 位栈式虚拟寄存器机，**125 种语义指令 × 2 个随机变体 = 250 个 Handler**，每个 Handler 具备独立的 `ROL → XOR → ADD` 操作数加密；完整建模 CF/OF/ZF/SF 与 ARM C 标志、宽乘除与浮点扩展运算 |
| **递归宿主调用桥** | `HostNativeBridge` 按映像相对偏移查找函数表：命中用户函数则递归进入共享 VM 执行，未命中（linker stub / 导入库）则经宿主 ABI Trampoline 原生调用 |
| **加密压缩与双守卫** | 内置 RFC 8439 **ChaCha20** 流加密与自包含 **LZSS** 编解码，启动时执行**虚拟化 VM 守卫 + 原生 FNV-1a** 双重完整性校验与可选反调试 |
| **跨平台多格式容器** | 原生元数据解析覆盖 **PE32/PE32+（含 64 位 thunk）、ELF32/ELF64（含 `.symtab`）、Mach-O 32/64（含 Fat Mach-O）**；CI 矩阵覆盖 Linux / macOS / Windows 与 ASan/UBSan |

---

## 架构与运行流程

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg">
  <img alt="Tajimari 保护容器布局与运行时虚拟化管线" src="docs/assets/architecture-dark.svg" width="100%">
</picture>

`tajimari` 可执行文件本身同时承担**双重角色**：

1. **未附加 Footer 时** — 作为命令行工具，提供 `pack` / `inspect` / `vm` 打包、检查与虚拟机汇编/反汇编/执行能力。
2. **附加 Footer v2 时** — 被操作系统直接拉起作为原生自解压壳；由于 PE / ELF / Mach-O 加载器均忽略文件末尾追加数据，同一套容器布局可直接在 Windows、Linux 与 macOS 上工作。

### 壳启动生命周期

1. **尾部检测与反调试** — 读取自身末尾 116 字节 `TJMR` Footer v2；若启用 `--anti-debug`，先行执行平台调试器检测。
2. **解密与解压** — 使用 Footer 中的 32 字节密钥与 12 字节基础 Nonce，为 payload、VM 守卫、目标 VM 三个区域分别派生独立 Nonce 后执行 ChaCha20 解密（避免 keystream 复用），并按需执行 LZSS 解压与尾随/尺寸边界校验。
3. **双重完整性复核** — 将还原后的负载地址、长度及期望哈希装入 VM 寄存器 `r0/r1/r5`，先由虚拟化 FNV-1a 守卫字节码校验（返回 `0` 才放行），再由原生层复核；同时校验各区域不重叠与 Footer 标志一致性。
4. **映像加载与模式分发** — 若存在目标 VM Bundle（`TJMB`），解密并解析共享 VM 程序与函数入口映射，通过原生动态加载器（macOS/Linux `dlopen`、Windows `LoadLibraryW`）加载负载映像以获取实际 `host_base`；Linux 临时负载会清除 `DF_1_PIE` 以允许加载 PIE。
5. **共享 VM 执行与桥接** — 按目标 ABI 初始化虚拟寄存器与 1 MiB 虚拟栈，从入口函数的 VM 索引开始逐指令解释执行；遇到 `CallNative` / `CallNativeReg` 时经由 `HostNativeBridge` 分发至递归 VM 调用或原生 ABI 桥。
6. **退出与回退** — 将入口函数返回值透传为进程退出码并清理临时文件；若未使用或不支持目标虚拟化，自动回退至原生进程启动（Unix `fork+execv` / Windows `CreateProcessW`）。

<details>
<summary><strong>展开查看：Footer v2（116 Bytes）二进制结构与标志位</strong></summary>

<br>

| 偏移 | 长度 | 字段 | 说明 |
| :---: | :---: | :--- | :--- |
| `0x00` | 4 B | `magic` | `0x524D4A54`（小端 ASCII `"TJMR"`） |
| `0x04` | 2 B | `version` | 格式版本 `2` |
| `0x06` | 2 B | `flags` | 位标志：`bit 0` 压缩 · `bit 1` 反调试 · `bit 2` VM 守卫 · `bit 3` 目标 VM |
| `0x08` | 8 B | `payload_offset` | 加密负载在壳镜像中的起始偏移 |
| `0x10` | 8 B | `payload_size` | 加密后负载字节数 |
| `0x18` | 8 B | `original_size` | 原始未压缩负载字节数 |
| `0x20` | 8 B | `vm_offset` | 加密 VM 守卫字节码偏移 |
| `0x28` | 8 B | `vm_size` | 加密 VM 守卫字节数 |
| `0x30` | 8 B | `target_vm_offset` | 加密目标 VM Bundle（`TJMB`）偏移 |
| `0x38` | 8 B | `target_vm_size` | 加密目标 VM Bundle 字节数 |
| `0x40` | 8 B | `fnv_hash` | 原始负载的 64 位 FNV-1a 校验值 |
| `0x48` | 32 B | `key` | ChaCha20 256-bit 密钥 |
| `0x68` | 12 B | `nonce` | ChaCha20 96-bit Nonce |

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

Tajimari 的虚拟机是一个 64 位栈式虚拟寄存器机（`TJVM`），核心指令集参考 VMProtect `IntelVMCommand`，并扩展了面向目标机器码翻译与宿主 ABI 调用的原语：

| 指令类别 | 指令列表 |
| :--- | :--- |
| **栈与寄存器** | `PushImm` · `PushReg` · `PopReg` · `PushFlags` · `PopFlags` |
| **内存读写** | `Load8` · `Load16` · `Load32` · `Load64` · `Store8` · `Store16` · `Store32` · `Store64` |
| **基础算术逻辑移位** | `Add` · `Sub` · `Xor` · `And` · `Or` · `Nor` · `Nand` · `Shl` · `Shr` · `Sar` · `Rol` · `Ror` · `Mul` · `Div` |
| **精确标志运算** | `AddF/SubF/AdcF/SbbF`（8/16/32/64）· `AndF8..64` · `IncF/DecF`（保留 CF）· `ShlF/ShrF/SarF/RolF/RorF` · `Cmp` · `Cmp32` · `Cmp8` · `Cmp16` |
| **扩展乘除与浮点** | `MulExtU/S` · `DivExtU/S`（8/16/32/64）· `Udiv32/64` · `Sdiv32/64` · `ExtOp`（SSE/SSE2 与 ARM 标量浮点选择器） |
| **分支** | `Jmp` · `Je` · `Jne` · `Jlt/Jgt/Jle/Jge` · `JSlt/JSle/JSgt/JSge` · `Jcs/Jcc/Jhi/Jls` · `Jmi/Jpl/Jvs/Jvc` |
| **调用与控制** | `Call` · `CallNative`（映像相对偏移）· `CallNativeReg`（寄存器绝对宿主地址）· `Trap` · `Ret` · `Nop` |

### 多态 Handler 与操作数混淆

- **250 个随机化 Handler**：125 种语义指令每种生成 2 个独立变体，编码 ID 在 `0..255` 间随机置换，字节码流中仅保留置换后的 `encoded_id`。
- **Per-Handler 操作数加密**：每个 Handler 拥有随机的 `rotation`、`xor_key` 与 `add_key`（对应 `OpcodeCryptor` / `ValueCryptor` 思路），编码时按操作数位宽执行 `((ROL(v, rot) ^ xor_key) + add_key) & mask`，覆盖立即数、寄存器号与跳转目标。
- **共享程序入口**：`vm::execute_from` 支持从任意指令索引进入字节码流，使同一程序内多个虚拟化函数共享一套 Handler 表与指令流。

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

1. **逐指令解码**：定位用户可执行代码节（`.text` / `__text`），逐条解码全部机器指令并翻译为等价 VM 字节码，为每个原指令地址生成 `L_<addr>` 标签。
2. **用户函数入口发现**：自动汇总程序入口点、代码节内全部直接调用目标（ARM64 `BL` / x86-64 `CALL rel`）以及落于代码节内的导出符号。
3. **打包为 `TJMB` Bundle**：随机化生成共享 VM 程序，将每个用户函数的映像相对偏移映射到对应的 VM 指令索引，再经 ChaCha20 加密写入归档。
4. **原生调用桥与递归执行**：`HostNativeBridge::invoke` 计算 `host_address - image_base` 并检索函数入口表——命中则递归调用 `vm::execute_from` 继续在 VM 内解释执行，回写 guest 可见寄存器（含 `x1` / `RDX` 次返回值），递归调用共享剩余步数预算并限制嵌套深度；未命中（如字符串 stub、ostream 方法、系统库导入）则通过宿主 ABI Trampoline 转发原生调用（ARM64 内联汇编将 LR 压栈并声明完整 caller-saved/`cc`/`memory` clobber，装载 `x0..x8` 并保留 `x8` sret 间接返回寄存器，回写 `x0/x1`；x86-64 按 SysV / Windows x64 整数寄存器约定桥接，SysV 同时回收 `RAX:RDX`）。

<details>
<summary><strong>ARM64 支持指令子集与 VM 寄存器映射</strong></summary>

<br>

**支持指令范围：**

- **数据传送与逻辑**：`MOVZ / MOVK / MOVN`；逻辑寄存器 `AND / ORR / EOR / BIC`（含 `MOV` 别名与 `LSL/LSR/ASR/ROR` 移位）、`ANDS / BICS`（`TST` 别名）；逻辑立即数 `AND / ORR / EOR / ANDS`（完整 `DecodeBitMasks`）
- **算术与位域**：`ADD / SUB` 立即数、寄存器与扩展寄存器族（含 `ADDS / SUBS`、`CMP / CMN`、`UXT*/SXT*` 与 `LSL #0..4`，精确 CF/OF/ZF/SF 与 ARM C 标志）；`MADD / MSUB`（`MUL` 别名）；`UDIV / SDIV`（除零返回 0，SDIV 处理 `INT_MIN / -1`）；`UBFM / SBFM / BFM`（`UBFX / SBFX / UBFIZ / SBFIZ / BFI / BFXIL / BFC`、立即数移位与符号扩展）
- **地址与访存**：`ADR / ADRP`（基于 `r32` 宿主基址重算地址/页目标）；`EXTR`；`LDR / STR`（X/W/H/B 无符号缩放偏移与扩展寄存器偏移）、`LDRSB / LDRSH / LDRSW`、`LDUR / STUR / LDURSB / LDURSH / LDURSW`（含 pre/post-index 写回）；`LDP / STP` X/W（offset / pre-index / post-index，含 SP 更新）；`LDR / STR S/D` 标量浮点访存
- **控制流与条件选择**：`B`、`BL`（映射为 `CallNative`）、`B.cond`（EQ/NE、CS/CC、MI/PL、VS/VC、HI/LS、有符号 GE/LT/GT/LE、AL）、`BLR`（映射为 `CallNativeReg`）、`BR`、`CBZ / CBNZ X/W`、`TBZ / TBNZ`（内部保存/恢复标志）、`CSEL / CSINC / CSINV / CSNEG`（含 `CINC / CSET`）、`RET`
- **标量浮点**：`FADD / FSUB / FMUL / FDIV / FSQRT / FABS / FNEG / FMOV / FCMP`（S/D）、`FCVT`、`SCVTF / UCVTF`、`FCVTZS / FCVTZU`、GPR↔FP `FMOV`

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
- **算术逻辑与移位**：`ADD / ADC / SUB / SBB / XOR / OR / AND / CMP / TEST`（双向寄存器/内存含 8 位字节形式、`80/81/83` 立即数族、累加器立即数族），精确 CF/OF/ZF/SF；`IMUL`（`0F AF`、`69`、`6B`，含 16 位）；`F6/F7` 单操作数 `MUL / IMUL / DIV / IDIV`（全宽度 `RDX:RAX` 与溢出检查）；移位 `C0/C1` 与 `D0..D3`（含 CF/OF/ZF/SF、窄宽度 SAR、32 位 ROL/ROR）；`INC / DEC` 保留 CF；`CBW/CWDE/CDQE`、`CWD/CDQ/CQO`、`XCHG`、`LEAVE`
- **条件与栈控制**：`CMOVcc`、`SETcc`（经 VM 条件分支实现，不破坏标志，支持 JO/JNO/JS/JNS/JL/JGE/JLE/JG/JB/JAE/JBE/JA/JE/JNE）；`PUSH / POP` 寄存器与立即数（含 RSP 特例）；`FE/FF` INC/DEC、间接 CALL/PUSH/JMP；`F6/F7` TEST imm/NOT/NEG；`UD2` 映射为 VM `Trap`；短/近条件跳转、`JMP`、`CALL rel32`、`RET`、`ENDBR64`、`NOP`
- **SSE/SSE2 子集**：`MOVSS/MOVSD/MOVAPS/MOVUPS/MOVAPD/MOVUPD/MOVDQA/MOVDQU/MOVD/MOVQ`、`ADD/SUB/MUL/DIV/MIN/MAX/SQRT`（SS/SD/PS/PD）、`COMISS/COMISD/UCOMISS/UCOMISD`、`CVTSI2SS/SD`、`CVTSS2SD/CVTSD2SS`、`CVTTSS2SI/SD2SI`、`CVTSS2SI/SD2SI`、`ANDPS/ANDNPS/ORPS/XORPS/ANDPD/ORPD/XORPD/PAND/PANDN/POR/PXOR`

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

## 命令行参考

```text
tajimari pack <executable> [-o <output>] [--anti-debug]
              [--no-vm] [--no-target-vm] [--no-compress]
              [--shell <image>] [--seed <number>]
tajimari inspect <executable-or-protected-file>
tajimari vm assemble <script.vmasm> [-o <blob>] [--seed <number>]
tajimari vm disassemble <blob>
tajimari vm run <blob> [--data <file>] [--reg rN=<value>] [--limit <steps>]
```

### 常用选项说明

| 命令 / 选项 | 作用说明 |
| :--- | :--- |
| `pack <exe> [-o <out>]` | 打包目标可执行文件；未指定 `-o` 时默认输出 `<stem>_protected<ext>` |
| `--seed <number>` | 固定随机种子，使 Handler 置换、加密、压缩与机器码翻译结果完全可复现 |
| `--anti-debug` | 在壳启动早期启用平台调试器检测 |
| `--no-target-vm` | 禁用目标用户函数虚拟化，仅保留加密/压缩与原生负载启动路径 |
| `--no-vm` | 关闭虚拟化守卫，仅保留加密/压缩与原生 FNV-1a 校验 |
| `--no-compress` | 禁用 LZSS 压缩，直接加密原始负载 |
| `--shell <image>` | 指定自定义原生壳镜像替代当前 `tajimari` 二进制 |
| `inspect <file>` | 解析普通 PE/ELF/Mach-O 元数据，或同时解析受保护文件的 Footer 与内部负载 |
| `vm assemble / disassemble / run` | 独立汇编 `.vmasm` 为 `.tvm`、反汇编查看指令流，或注入 `--data` 内存窗口与 `--reg` 执行 |

**独立 VM 工具示例：**

```bash
tajimari vm assemble guard.vmasm --seed 17 -o guard.tvm
tajimari vm disassemble guard.tvm
tajimari vm run guard.tvm --data payload.bin --reg r5=0x<fnv-hash> --limit 1000000
```

---

## 模块划分与样例

### 核心代码结构

| 模块 | 源文件 | 职责 |
| :--- | :--- | :--- |
| **基础工具** | [`src/tajimari/base.hpp`](src/tajimari/base.hpp) | 小端/大端读写、FNV-1a 64、SplitMix64 随机数、边界检查 |
| **流加密** | [`src/tajimari/crypto.hpp`](src/tajimari/crypto.hpp) | RFC 8439 ChaCha20 对称流加密实现 |
| **数据压缩** | [`src/tajimari/compress.hpp`](src/tajimari/compress.hpp) · [`.cpp`](src/tajimari/compress.cpp) | 自包含位打包 LZSS / LZ77 编解码器 |
| **容器解析** | [`src/tajimari/binary.hpp`](src/tajimari/binary.hpp) · [`.cpp`](src/tajimari/binary.cpp) | PE32/PE32+（64 位 thunk）、ELF32/ELF64（含 `.symtab` 与 `main` 发现）、Mach-O（含 Fat 首切片）只读元数据解析与严格边界校验 |
| **虚拟机引擎** | [`src/tajimari/vm.hpp`](src/tajimari/vm.hpp) · [`.cpp`](src/tajimari/vm.cpp) | VM 汇编 DSL、250 Handler 随机化、操作数 Cryptor、完整标志模型、扩展乘除/浮点 `ExtOp`、序列化、栈式解释器与 `NativeBridge` |
| **机器码翻译** | [`src/tajimari/targetvm.hpp`](src/tajimari/targetvm.hpp) · [`.cpp`](src/tajimari/targetvm.cpp) | ARM64 / x86-64 用户代码逐指令解码、函数入口发现、`TJMB` Bundle 序列化 |
| **壳归档** | [`src/tajimari/archive.hpp`](src/tajimari/archive.hpp) · [`.cpp`](src/tajimari/archive.cpp) | Footer v2、加密压缩负载、VM 守卫生成、目标 VM Bundle 打包与解包 |
| **平台抽象层** | [`src/tajimari/platform.hpp`](src/tajimari/platform.hpp) · [`.cpp`](src/tajimari/platform.cpp) | 自路径获取、临时目录、动态映像加载（Linux 清除 `DF_1_PIE`）、原生进程拉起与标准流继承、反调试检测 |
| **壳运行时** | [`src/tajimari/shell.hpp`](src/tajimari/shell.hpp) · [`.cpp`](src/tajimari/shell.cpp) | Footer 启动检测、VM 守卫校验、递归目标 VM 执行、原生回退 |
| **命令行入口** | [`src/tajimari/cli.hpp`](src/tajimari/cli.hpp) · [`.cpp`](src/tajimari/cli.cpp) · [`src/main.cpp`](src/main.cpp) | `pack` / `inspect` / `vm` 参数解析与命令分发 |

### 内置样例程序

| 源文件 | xmake 目标 | 演示与覆盖场景 |
| :--- | :--- | :--- |
| [`examples/sample.cpp`](examples/sample.cpp) | `tajimari_sample` | 经典 Hello World、stdout 与 `argc/argv` 透传 |
| [`examples/fibonacci.cpp`](examples/fibonacci.cpp) | `tajimari_fibonacci` | 递归用户函数调用桥与循环计算 |
| [`examples/checksum.cpp`](examples/checksum.cpp) | `tajimari_checksum` | 命令行参数与标准输入流的 FNV-1a 64 校验和 |
| [`examples/sort.cpp`](examples/sort.cpp) | `tajimari_sort` | 有符号整数解析与插入排序 |
| [`examples/primes.cpp`](examples/primes.cpp) | `tajimari_primes` | 埃氏筛、静态 BSS 数组与字节级读写 |
| [`examples/exit_status.cpp`](examples/exit_status.cpp) | `tajimari_exit_status` | 入口返回值与进程退出码精确透传 |

---

## 跨平台支持与测试

| 平台 | 容器解析 | 原生映像加载 | 原生启动回退 | 反调试检测 | CI 构建与测试 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **macOS** | Mach-O 32/64（含 Fat） | `dlopen` + dyld 基址 | `fork` + `execv` | 当前层返回未检测 | Release / Debug + Target VM E2E |
| **Linux** | ELF32 / ELF64（`.symtab`） | `dlopen`（清除 PIE 标志）+ `dl_iterate_phdr` | `fork` + `execv` | `/proc/self/status` `TracerPid` | Release / Debug + **ASan / UBSan** |
| **Windows** | PE32 / PE32+ | `LoadLibraryW` | `CreateProcessW` | `IsDebuggerPresent` / `CheckRemoteDebuggerPresent` | Release / Debug |

- **单元测试（[`tests/main.cpp`](tests/main.cpp)）**：覆盖容器解析（Mach-O zerofill、PE32+ 64 位导入/ordinal、无 shstrtab ELF、畸形 Mach-O/PE 头）、LZSS 往返与尾部/尺寸校验、ChaCha20 RFC 8439 测试向量、VM 标志模型与随机化/序列化、完整乘除与浮点 `ExtOp`、归档分区域 Nonce/篡改/标志一致性校验、ARM64 / x86-64 指令翻译与执行语义（含高字节寄存器、ADC/SBB、MUL/IMUL/DIV/IDIV、移位与 INC 标志、SDIV/BFM、SSE/ARM 标量浮点、`execute_from` 与多函数递归调用桥），以及恶意寄存器数 bundle 拒绝。
- **端到端测试（[`tests/e2e.cpp`](tests/e2e.cpp)）**：通过真实进程驱动 CLI 与全部 6 个样例，逐项比对 stdout / stderr / 退出码，覆盖参数与选项组合、带种子确定性打包、篡改负载/Footer 拒绝、`vm` 子命令、错误路径与恶意 bundle 拒绝；在 **macOS（ARM64 / x86-64）** 上显式要求走 `target-virtualization` 路径，在非 Mach-O 平台覆盖 `--no-target-vm` 原生回退路径。
- **持续集成（[`.github/workflows/xmake.yml`](.github/workflows/xmake.yml)）**：在 Ubuntu / macOS / Windows 上以 Debug 与 Release 模式构建全部目标并执行全套测试，另在 Ubuntu 上以 GCC + ASan / UBSan 运行单元测试。

---

## 当前边界与后续方向

> [!NOTE]
> **函数发现与回调边界**：用户函数入口通过入口点、用户代码节内直接 `BL`/`CALL rel` 目标及导出符号发现。仅经由间接函数指针或外部回调引用、且未出现在直接调用或导出表中的本地函数不会被单独映射（其代码仍被翻译在共享 VM 程序中，但原生调用桥仅在命中入口映射时转入 VM）。原生库主动回调用户函数时仍执行原映像原生代码。

> [!IMPORTANT]
> **指令集覆盖与入口约定**
> - **ISA 覆盖**：ARM64 支持上方列出的整数、位域、标量浮点与访存子集；x86-64 支持整数、扩展乘除、标志语义与常用 SSE/SSE2 子集。子集之外的指令与超寄存器数量的栈参数调用会自动提示并安全回退至原生启动路径。
> - **入口点统一**：目标 VM 入口统一建模 `main(argc, argv)`：Mach-O 使用 `LC_MAIN`；ELF 从 `.symtab`/`.dynsym` 查找 `main`，PE 从导出表查找 `main/wmain/WinMain`，找到时同样启用目标虚拟化（Linux 对临时负载清除 `DF_1_PIE` 后 `dlopen`）；无法发现 `main` 时自动退回原生启动（亦可用 `--no-target-vm` 显式指定）。
> - **安全模型定位**：当前采用“追加负载的自解压原生壳”模型，容器解析仅读元数据而不重写节表/重定位/导入表；payload、VM 守卫、目标 VM 使用独立派生 Nonce，ChaCha20 密钥存放于 Footer 供壳运行时解密，面向壳混淆与完整性校验场景，而非隐藏密钥的强密码学模型。

---

## License

本项目采用 **GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)** 开源协议，详见 [LICENSE.txt](LICENSE.txt)。
