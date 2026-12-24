# Tajimari

跨平台、纯 C++20 的可执行文件壳（packer）与 VMProtect 风格栈式虚拟化引擎，使用 **xmake** 构建。
重构参考了 VMProtect 3.5.1 源码中的 VM 命令生成、随机化 opcode handler、
opcode/value cryptor、loader 完整性校验思路，并实现了**目标可执行文件中所有用户函数
机器码逐指令虚拟化**。

## 重构后的总体架构

一个受保护的输出文件由五部分组成，追加在一个原生壳可执行文件的末尾：

```
[原生壳可执行文件镜像] + [加密负载（可选 LZSS 压缩）]
    + [加密 VM 守卫字节码] + [加密目标 VM bundle] + [Tajimari footer v2]
```

目标 VM bundle 内含：

- 一个共享 VM 程序：目标用户代码节（`.text` / `__text`）的所有指令逐条翻译成的 VM 字节码；
- 函数入口映射：`目标映像相对地址 -> VM 指令索引`，使每个用户函数都能从自己的入口
  进入同一个 VM 程序执行。

`tajimari` 本身同时扮演两种角色：

1. 不带 footer 时：命令行打包器 / 检查器 / VM 工具。
2. 带 footer 时：被操作系统直接启动的壳。

壳启动流程：

1. 读取自身尾部 footer。
2. ChaCha20 解密、LZSS 解压负载，并由原生 FNV-1a 校验与虚拟化 VM 完整性守卫复核。
3. 若存在目标 VM bundle，解密并解析共享 VM 程序与函数入口映射；
   将负载可执行映像加载为本机原生模块（macOS `dlopen`、Linux `dlopen`、Windows `LoadLibrary`），
   取得实际宿主映像基址。
4. 以目标 ABI 初始化 VM 寄存器，从入口函数的 VM 指令索引开始逐指令执行。
   `CallNative` / `CallNativeReg` 调用桥先查找函数入口映射：
   - 命中映射：该调用目标是一个已虚拟化的用户函数，递归进入同一 VM 程序对应入口，
     函数体逐指令由 VM 执行；
   - 未命中映射：目标为 linker stub、导入函数或库函数，通过宿主 ABI 桥调用原生函数。
5. 把入口函数的 VM 返回值作为进程退出码；临时文件与映像随后释放。
6. 如果目标用户代码指令不在当前支持子集内，`pack` 打印提示并退回原生负载启动路径。

PE、ELF、Mach-O 加载器都会忽略可执行文件末尾追加的数据，因此同一个壳镜像可以在
Windows、Linux、macOS 上作为输出容器。

## 模块划分

| 模块 | 文件 | 职责 |
|------|------|------|
| 基础工具 | `src/tajimari/base.hpp` | LE 读写、FNV-1a、随机数、边界检查 |
| 加密 | `src/tajimari/crypto.hpp` | RFC 8439 ChaCha20 流加密 |
| 压缩 | `src/tajimari/compress.hpp/.cpp` | 自包含 LZSS/LZ77 编解码 |
| 容器解析 | `src/tajimari/binary.hpp/.cpp` | PE / ELF / Mach-O（含 fat Mach-O 首切片）元数据解析 |
| 虚拟机 | `src/tajimari/vm.hpp/.cpp` | VM 汇编 DSL、handler 随机化、per-handler cryptor、字节码序列化/校验、栈式解释器、`execute_from`、宿主原生调用桥 |
| 机器码翻译 | `src/tajimari/targetvm.hpp/.cpp` | ARM64 / x86-64 用户代码逐指令解码、函数入口发现、目标 VM bundle 序列化 |
| 壳归档 | `src/tajimari/archive.hpp/.cpp` | footer v2、加密压缩负载、加密 VM guard、加密目标 VM bundle、打包与解包 |
| 平台层 | `src/tajimari/platform.hpp/.cpp` | 自路径获取、临时目录、原生映像加载、进程启动、可选反调试 |
| 壳运行时 | `src/tajimari/shell.hpp/.cpp` | footer 检测后的解包、VM guard、递归目标 VM 执行、原生启动回退 |
| CLI | `src/tajimari/cli.hpp/.cpp` | `pack` / `inspect` / `vm` 命令 |

旧版 `libpebliss`、MSVC 工程、`ShellcodeTemplate`、`TestTarget` 和 vcpkg 配置均已移除，
不依赖第三方库。

## 虚拟化引擎（VMProtect 风格）

VM 是一个 64 位栈式虚拟寄存器机。指令集合沿用 VMProtect `IntelVMCommand` 的核心思想，
并扩展到目标机器码翻译与宿主调用：

- 栈操作：`PushImm`、`PushReg`、`PopReg`
- 内存读写：`Load8/16/32/64`、`Store8/16/32/64`
- 算术/逻辑/移位：`Add`、`Sub`、`Xor`、`And`、`Or`、`Nor`、`Nand`、
  `Shl`、`Shr`、`Sar`、`Rol`、`Ror`、`Mul`、`Div`
- 比较与分支：`Cmp`（64 位，同时记录无符号/有符号标志）、`Cmp32`、
  `Jmp`、`Je`、`Jne`、`Jlt/Jgt/Jle/Jge`（无符号）、
  `JSlt/JSle/JSgt/JSge`（有符号）
- 调用：`Call`（VM 子例程）、`CallNative`（映像基址相对偏移的原生/虚拟化调用）、
  `CallNativeReg`（寄存器中宿主地址的原生/虚拟化调用）
- 其他：`Ret`、`Nop`

共 43 种语义指令、每种 4 个随机 handler 变体，合计 172 个 handler。打包编译时：

- handler 的 encoded id 在 0..255 中随机置换，字节码中只写 encoded id；
- 每个 handler 拥有随机 rotation、xor key、add key（对应 VMProtect 的
  `OpcodeCryptor`/`ValueCryptor` 思路），立即数、寄存器号、跳转目标均按操作数宽度加密；
- 每条指令随机选择一个 handler 变体；
- 整个 VM bundle 再由 ChaCha20 加密并写入 footer 归档。

解释器加载 handler 表建立 dispatch 表，解码每条指令的操作数并执行。`execute_from` 可从任意
指令索引进入共享程序，满足多个虚拟化函数共用一份 handler 表与字节码流的 VMProtect 式布局。

### 虚拟化守卫例程

打包时自动生成并虚拟化 FNV-1a 完整性守卫，壳把解密解压后的负载地址、长度与 footer 中的期望哈希
装入 `r0/r1/r5`，以 VM 字节码执行；返回 0 才允许继续启动。原生层也会复核哈希。

## 目标用户函数机器码逐指令虚拟化

`targetvm::translate_entry`：

1. 选择目标映像的用户可执行代码节（`.text` / `__text`），逐条解码全部机器指令；
2. 将每条指令翻译成 VM 指令，并给每个目标指令地址生成 `L_<addr>` VM 标签；
3. 收集用户函数入口：入口点、用户代码节内所有直接调用目标（ARM64 `BL` / x86-64
   `CALL rel`）、以及落在用户代码节内的导出符号地址；
4. 用 VM assembler 随机化 handler/cryptor，得到共享 VM 程序；
5. 把每个函数入口地址映射到对应 VM 标签的指令索引，序列化为 `TJMB` bundle；
6. bundle 经 ChaCha20 加密存入 footer。

因此样例中 `main` 与它调用的所有本地辅助函数（含格式化/ostream 辅助、未格式化辅助、
异常/清理辅助等）都进入同一个 VM 程序；只有 linker stub 和导入库函数保持原生。

### ARM64 支持子集

解码并翻译：

- `MOVZ / MOVK / MOVN`、逻辑寄存器 `AND/ORR/EOR/BIC`（含 `MOV` 寄存器别名与 LSL/LSR/ASR/ROR 立即数移位）、`ANDS/BICS`（`TST` 别名）
- 逻辑立即数 `AND/ORR/EOR/ANDS`（完整 `DecodeBitMasks`：`N/immr/imms` 元素尺寸、旋转与位模式复制）
- `ADD / SUB` 立即数、寄存器与扩展寄存器族（含 `ADDS/SUBS`；`SUBS Rd=31` 为 `CMP`，`ADDS Rd=31` 为 `CMN`；UXTB/UXTH/UXTW/UXTX/SXTB/SXTH/SXTW/SXTX 与 LSL #0..4）
- `MADD / MSUB`（`MUL` 别名）
- 通用位域 `UBFM / SBFM`（`UBFX/SBFX/UBFIZ/SBFIZ`、LSL/LSR/ASR 立即数、`SXTB/SXTH/SXTW`）
- `UDIV`（除零返回 0）
- `ADRP`（立即数页偏移，运行时使用 VM `r32` 宿主映像基址）
- `LDR/STR` 无符号立即数偏移：X 缩放 8、W 缩放 4、byte 缩放 1；`LDRSB` W/X 与 `LDRSW` 符号扩展加载
- `LDUR/STUR`、`LDURSB/LDURSW` 有符号 imm9 偏移、pre/post-index 写回，以及 `LDR/STR` 寄存器偏移（UXTB/UXTH/UXTW/UXTX/SXTB/SXTH/SXTW/SXTX 扩展与 S 位缩放）
- `LDRB/STRB` 与 byte 寄存器偏移（含 `wzr`/`xzr` 源与 `xzr` 目的寄存器语义）
- `LDP / STP` X/W 立即数 offset / post-index / pre-index，含 pre-index SP 更新与 post-index SP 更新
- `B`、`BL`、`B.cond`（EQ/NE、无符号 HS/LO/HI/LS、有符号 GE/LT/GT/LE、AL）、`BLR`、`BR`
- `CBZ / CBNZ`（X/W）、`TBZ / TBNZ`（位测试分支）
- `CSEL / CSINC`（X/W，含 `CINC/CSET` 别名；利用 VM 条件分支实现条件选择）
- `RET`

VM 寄存器布局：`r0..r30 = x0..x30`，`r31 = SP`，`r32 = 宿主映像基址`，
`r33` 为零 scratch、`r34` 地址/值 scratch、`r35` 丢弃 scratch、`r36` 为 8（LDP/STP 第二元素偏移）。

ARM64 入口函数（Mach-O `LC_MAIN` 的 `_main`）初始寄存器：

- `x0 = argc`，`x1 = argv 指针数组宿主地址`
- `r31 = 虚拟栈缓冲顶部指针`
- `r32 = 目标映像加载后的宿主基址`
- `r33=0, r35=0, r36=8`

`ADRP` 翻译为 `mov reg, r32; add reg, <虚拟页目标 - 映像基址>`，字面量池/GOT 访问落到实际
加载后的宿主地址。`BL` 翻译为映像相对偏移的 `CallNative`，`BLR` 翻译为 `CallNativeReg`。

### x86-64 支持子集

解码并翻译：

- REX 前缀（W/R/X/B）与 32/64 位宽度语义、`66` 16 位宽度
- `MOV` 立即数到寄存器（B8+）、`MOV r/m ↔ reg`、`C6/C7` 立即数写寄存器/内存
- `LEA`、MOVZX/MOVSX/MOVSXD，RIP-relative 寻址与 SIB base+index*scale+disp
- ADD/SUB/XOR/OR/AND/CMP/TEST，寄存器/内存双向形式（含 8 位字节形式）、80/81/83 立即数族与累加器立即数形式（04/05、0C/0D、24/25、2C/2D、34/35、3C/3D）
- `IMUL` 双操作数与立即数形式（`0F AF`、`69`、`6B`）
- `CMOVcc`、`SETcc` 条件传送/置位（使用 VM 条件分支，不破坏标志）
- 移位 C0/C1（立即数）、D0-D3（1 位 / CL）
- PUSH/POP 寄存器/立即数，`FF` INC/DEC/间接 CALL/PUSH/JMP、`F6/F7` TEST 立即数/NOT/NEG
- 短/近条件跳转（JB/JAE/JE/JNE/JBE/JA/JL/JGE/JLE/JG/JS/JNS）、短/近 JMP、CALL rel32
- `RET`、`ENDBR64`、`NOP`
- RIP-relative 地址按 `host_base + (目标虚拟地址 - 映像基址)` 计算

VM 寄存器布局沿用 x86-64 寄存器编码：`r0=RAX, r1=RCX, r2=RDX, r3=RBX, r4=RSP,
r5=RBP, r6=RSI, r7=RDI, r8..r15=R8..R15`，`r16=宿主映像基址`，`r17..r20` 为地址/值临时寄存器。

### 原生调用桥与递归虚拟化调用

`HostNativeBridge.invoke`：

1. 通过 `host_address - image_base` 算出映像相对偏移；
2. 在 `function_entries` 映射中查找：
   - 找到：调用目标是一个虚拟化用户函数，调用 `vm::execute_from` 从该函数入口索引递归执行
     VM 字节码，并把返回值写入调用方 VM `r0`；
   - 找不到：按宿主 ABI 调用目标映像中的原生函数/stub/库函数。

ARM64 宿主桥使用内联汇编 trampoline：装载 VM 寄存器 `x0..x8` 到实际 CPU 寄存器
（其中 `x8` 是 AAPCS64 大结构返回值的 indirect result 寄存器，如 `locale::getloc/use_facet`
stub 的 sret 指针）、`blr` 跳转到宿主地址、恢复 LR，并收回 `x0/x1`。
x86-64 SysV/Windows x64 通过对应的整数参数寄存器桥接。

样例中 `main` 调用 `0x100000664` 和 `0x1000007d0` 时命中函数入口映射，辅助函数本身也逐指令
在 VM 中执行；辅助函数内部的 `BLR`、字符串 stub、ostream 方法等未映射目标则通过宿主桥原生调用。

## VM 汇编 DSL

支持寄存器 `r0..r255`、十进制/`0x` 立即数、标签和 `#` 注释：

```text
mov r0, 5
mov r1, 7
add r0, r1        # 便利写法：push dst, push src, op, pop dst
mul r0, 2
cmp r0, 24
je equal
ret r0
equal:
ret
```

新增指令/API：`cmp32 dst,src`、`jslt/jsle/jsgt/jsge`、`callnative <映像相对偏移>`、
`callnativereg rN`、`sar dst,src`；`assemble_script_labeled` 返回标签到 VM 指令索引的映射。

## 跨平台与格式支持

- 容器解析：PE32/PE32+（导入、导出、节表）、ELF32/ELF64（段/节、动态符号导入导出）、
  Mach-O 32/64（段/节、LC_MAIN、符号表；fat Mach-O 取首切片）。
- 架构识别：x86-32、x86-64、arm-32、arm-64；目标用户代码翻译覆盖 64 位 ARM64 与 x86-64。
- 映像加载：macOS `dlopen` + `__mh_execute_header`/dyld 基址；Linux `dlopen` + `dl_iterate_phdr`
  取得 load bias；Windows `LoadLibraryW` 取得宿主模块基址。
- 壳启动回退：Unix `fork` + `execv`；Windows `CreateProcessW` 并转义命令行参数。
- 反调试：Windows `IsDebuggerPresent` / `CheckRemoteDebuggerPresent`；Linux `/proc/self/status`
  `TracerPid`；macOS 当前层返回未检测。
- CI：`.github/workflows/xmake.yml` 在 Ubuntu / macOS / Windows 上以 debug 与 release 模式构建全部目标，
  运行单元测试与端到端测试，另在 Ubuntu 上以 ASan/UBSan 运行单元测试。

## 构建与测试

要求：xmake 与 C++20 编译器。

```bash
xmake f -m release -y
xmake build -a
xmake run tajimari_tests
xmake run tajimari_e2e
```

单元测试覆盖容器解析（含 Mach-O zerofill 节）、LZSS 往返、ChaCha20 RFC 8439 向量、
VM 算术/分支/调用/内存读写、handler 随机化、字节码序列化往返、完整性守卫、归档加解密压缩、
篡改检测、footer 边界、ARM64/x86-64 机器码翻译与执行语义（含新增的 32 位分支/选择、乘加、
位域、扩展寄存器加法、UDIV、x86 IMUL/CMOVcc/SETcc/字节比较）、`execute_from`、
多函数 bundle 入口映射及递归调用桥、目标 VM bundle 归档加密往返。

端到端测试（`tajimari_e2e`）通过真实进程启动驱动 CLI 与受保护样例，覆盖：

- 样例打包后在受保护可执行文件中运行，逐项比对 stdout / stderr / 退出码，包括参数、
  标准输入、递归/循环、负数排序、筛法、错误参数路径
- `--no-vm`、`--no-target-vm`、`--no-compress`、`--anti-debug`、`--shell`、`--seed`
  模式组合以及默认输出命名
- `inspect` 输出、带种子打包的确定性、篡改加密负载与 footer 哈希后的启动拒绝
- `vm assemble` / `vm disassemble` / `vm run`，含寄存器覆盖、步数上限、数据内存窗口
  与虚拟化 FNV-1a 守卫校验
- CLI 帮助、未知命令与缺失/非法输入的错误处理

在 macOS（arm64 与 x86-64）上，e2e 断言样例确实走 `target-virtualization` 虚拟化路径；
ELF/PE 的入口点是 CRT 启动代码而非 Mach-O 风格的 `main(argc, argv)`，因此非 Mach-O
平台的 e2e 使用 `--no-target-vm` 覆盖壳的原生回退路径。

### 样例程序

`examples/` 中提供多个可直接打包运行的小程序：

| 样例 | 目标名 | 演示内容 |
|------|--------|----------|
| `examples/sample.cpp` | `tajimari_sample` | 经典 Hello World 与命令行参数 |
| `examples/fibonacci.cpp` | `tajimari_fibonacci` | 递归函数调用桥与循环计算 |
| `examples/checksum.cpp` | `tajimari_checksum` | 命令行参数/标准输入的 FNV-1a 64 校验和 |
| `examples/sort.cpp` | `tajimari_sort` | 有符号整数解析与插入排序 |
| `examples/primes.cpp` | `tajimari_primes` | 埃氏筛、静态 BSS 数组与字节读写 |
| `examples/exit_status.cpp` | `tajimari_exit_status` | 返回值/进程退出码透传 |

端到端示例：

```bash
xmake f -m release -y
xmake build -a
./build/macosx/arm64/release/tajimari pack \
    ./build/macosx/arm64/release/tajimari_sample \
    -o ./sample_protected
./sample_protected hello vm-world
```

打包摘要（样例）：

```
target VM     : 14566 encrypted bytes (1589 VM instructions, 7 virtualized user functions)
mode          : compressed, virtualized-guard, target-virtualization
```

运行输出保持不变，但用户代码节的所有 ARM64 指令被翻译为 1589 条 VM 指令，`main` 和
辅助函数调用均命中 VM 入口映射并逐指令执行，只有 stub/库函数走原生桥：

```
Tajimari sample payload: hello from the protected executable!
argv[0] = ./sample_protected
arg[1] = hello
arg[2] = vm-world
```

其他样例示例：

```bash
./build/macosx/arm64/release/tajimari pack \
    ./build/macosx/arm64/release/tajimari_fibonacci -o ./fib_protected
./fib_protected 20        # fib(20) = 6765
./build/macosx/arm64/release/tajimari pack \
    ./build/macosx/arm64/release/tajimari_primes -o ./primes_protected
./primes_protected 10000  # primes<=10000: 1229
```

## 命令

```text
tajimari pack <executable> [-o <output>] [--anti-debug]
              [--no-vm] [--no-target-vm] [--no-compress]
              [--shell <image>] [--seed <number>]
tajimari inspect <executable-or-protected-file>
tajimari vm assemble <script.vmasm> [-o <blob>] [--seed <number>]
tajimari vm disassemble <blob>
tajimari vm run <blob> [--data <file>] [--reg rN=<value>] [--limit <steps>]
```

`pack` 默认尝试将目标用户代码节中的所有可发现用户函数翻译为 VM bundle；`--no-target-vm`
禁用并退回原生负载启动。`--seed` 使 handler 随机化、加密、压缩与机器码翻译完全可复现。
`--no-vm` 只保留加密/压缩与原生哈希校验。`--anti-debug` 在壳启动时执行平台调试器检查。

VM 工具示例：

```bash
tajimari vm assemble guard.vmasm --seed 17 -o guard.tvm
tajimari vm disassemble guard.tvm
tajimari vm run guard.tvm --data payload.bin --reg r5=0x<fnv-hash> --limit 1000000
```

## 当前边界与后续方向

- 用户函数入口通过入口点、用户代码节内直接 `BL`/`CALL rel` 目标与导出符号发现。
  仅由间接函数指针/外部回调引用且未出现在直接调用或导出表中的本地函数，可能不会被单独映射；
  其代码仍在共享 VM 程序中翻译，但原生调用桥只有在命中入口映射时才转入 VM。
- 原生库回调进入目标用户函数时仍走原映像原生代码，除非调用经过 VM 或宿主调用桥。
- ARM64 解码不包含浮点/SIMD/异常展开、`SDIV`、`BFM` 与部分条件选择变体；
  x86-64 浮点/SIMD、复杂变长指令、`DIV/IDIV` 及超过寄存器参数数量的栈参数调用属于后续扩展。
  用户代码节出现不支持指令时自动回退原生启动。
- 目标 VM 入口初始化遵循 Mach-O `LC_MAIN` 的 `main(argc, argv)` 约定；ELF/PE 的入口点为
  CRT 启动代码时目标虚拟化通常不可用，`pack` 会退回原生负载启动路径（可用 `--no-target-vm`
  显式选择）。
- 壳采用“追加负载的自解压原生壳”模型，容器解析当前只读取元数据，不重写节表/重定位/导入表。
- 加密密钥存于 footer 用于壳解密，属于壳混淆/完整性模型而非隐藏密钥的强密码学模型。

## License

AGPL-3.0-or-later（见 `LICENSE.txt`）。
