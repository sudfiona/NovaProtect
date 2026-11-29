<div align="center">

![NovaProtect](ui/Assets/NovaProtect.png)

# NovaProtect

**Windows PE code protection workbench — section packing, x64 code virtualization, mutation and anti-analysis in one build plan.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/badge/release-3.2.7-brightgreen)](https://github.com/sudfiona/NovaProtect/releases)
[![Platform](https://img.shields.io/badge/platform-Windows%20x64-0078D4)](https://github.com/sudfiona/NovaProtect/releases)
[![.NET](https://img.shields.io/badge/.NET-10.0-512BD4)](https://dotnet.microsoft.com/)
[![Website](https://img.shields.io/badge/website-nova.fbi.plus-blue)](https://nova.fbi.plus)

[English](#english) · [中文](#中文)

</div>

---

## English

### What is NovaProtect

NovaProtect is a Windows code-protection workbench. You point it at a PE image, choose which code regions matter, and it translates those regions into a private instruction set executed by an interpreter shipped inside the protected image — combined with section packing, mutation, import protection and runtime environment checks.

Two ways to select protected code:

1. **SDK markers** — `NOVAPROTECT_BEGIN(name)` / `NOVAPROTECT_END()` around the function body (byte markers, no runtime dependency).
2. **Function scan** — the client reads the `.pdata` exception directory of an x64 target and lists every runtime function, including static ones. Tick what you want; no source change required.

Everything else (section packing, mutation, evasion profiles, license binding) is configured per project and recorded in a build plan JSON so a build can be reproduced later.

### Capability matrix

| Target | Status |
| --- | --- |
| Native x64 PE (EXE / DLL) | Full: virtualization, mutation, multi-region, runtime license and machine binding |
| Native x86 PE | Loader, section packing/encryption, import virtualization — no VM, license or binding |
| .NET / CLR EXE | CLR-safe encrypted envelope; **not** IL virtualization |
| ARM64 | Architecture identified only, no protection output |

Honest limits are listed in [`docs/manual.md`](docs/manual.md) and [`docs/REPOSITORY-SCOPE.md`](docs/REPOSITORY-SCOPE.md). If a capability is not wired into the packer yet, this README does not claim it.

### Core capabilities

**Code virtualization (x64).** The translator converts x86-64 into a 145-opcode wire ISA executed by `runtime/prot64.c`. On `NovaProtect.Engine.exe` as the reference target: 5,266 `.pdata` functions → 5,351 chunks, **100.0% of function bytes virtualized** (1,589,043 / 1,589,307), zero rejected buckets. Whole function bodies go in, including frame prologue and `ret`; instruction forms that cannot be lowered (AVX/VEX/EVEX, `cmpxchg8b/16b`, register-register `cmpxchg`, 16-bit `push`/`pop`, nested `enter`) stop the chunk and run through a **native bridge** between two VM regions, then virtualization resumes. Minimum virtualized region is **5 bytes**; skipped forms are counted per class in the build log (`VM skip summary`).

**Second-level virtualization.** `-revirt-level 0-4` nests the protection runtime itself inside the VM.

**Mutation.** A mutation kernel template (`runtime/mutkern.S`) is patched with four per-build 64-bit constants before emission, and the Ultra pipeline mutates code before translation.

**Deterministic or fresh builds.** One 64-bit seed drives payload keys, VM opcode permutation, the mutation engine, the protection runtime, IAT keys and the build id. Same seed ⇒ byte-identical image (`-evasion-seed <hex>`); no seed ⇒ different every build (`-evasion-reseed`).

**Evasion profiles.** `-evasion off|balanced|aggressive|paranoid` drives six generator families: junk code, anti-sandbox scoring, memory streaming decrypt, detonation delay, API unhook, staged environment probes. Every field can be overridden individually.

**Analysis-environment resistance (x64 runtime).** Cumulative sandbox scoring (`-sandbox-guard`), vendor-footprint evidence, interactive-desktop self-check (`-env-check`), process self-isolation via DACL rewrite plus `ThreadHideFromDebugger` plus extension-point lockdown (`-self-isolate`), and a delayed re-audit worker (`-audit-recheck`) that catches monitors attached *after* startup.

**Section packing and encryption.** Eligible code sections (and optionally resources) are packed, compressed when profitable, XOR-encoded when encryption is on, and restored by the matching-architecture loader at startup. Imports can be rebuilt at runtime instead of being statically visible.

**Runtime verification.** Payload/region integrity checks by target and configuration; on native x64, license data verification and 64-bit machine binding (`-activation`, `-machineid`).

**.NET envelope.** Supported managed EXEs get XTEA-based payload encryption with a dedicated host that decrypts, verifies and starts the original — CLR metadata and IL stay intact.

**Client.** WinUI 3 desktop app with three themes (Glass / Pop / Lab), full Chinese and English UI, project editing, live build log and update checking.

### Quick start

**Install.** Download `NovaProtect-Setup-3.2.7.exe` from [Releases](https://github.com/sudfiona/NovaProtect/releases) — 61,625,016 bytes (58.8 MiB), Windows 10/11 x64. The installer is Inno Setup based, installs to `C:\NovaProtect` by default and requests elevation.

**Mark a function.**

```cpp
#include "novaprotect_sdk.h"

int verify_license(const char* key)
{
    NOVAPROTECT_BEGIN("verify_license");
    unsigned h = 0x811C9DC5u;
    for (const char* p = key; *p; ++p) { h ^= (unsigned char)*p; h *= 0x01000193u; }
    NOVAPROTECT_END();
    return h == 0x4B1D3F2Au ? 1 : 0;
}
```

Compile, drop the EXE into the client, pick **Virtualization** or **Ultra**, build.

**Or skip the source change.** Client → Protect page → scan functions → select rows → build.

**Or drive the engine directly.**

```powershell
.\NovaProtect.Engine.exe app.exe -o app.protected.exe `
    -mode virtualization -vm 6 -mut 2 -revirt-level 1 `
    -imports -memory -evasion balanced -sandbox-guard -audit-recheck
```

Reproducible build with a recorded seed:

```powershell
.\NovaProtect.Engine.exe app.exe -o app.identical.exe -evasion-seed 9f2c41d0a7be5503
```

### CLI reference (most used flags)

| Flag | Meaning |
| --- | --- |
| `-o <file>` | Output image |
| `-mode` | `mutation`, `virtualization` or `ultra` |
| `-vm <0-10>` / `-mut <0-3>` | VM complexity / mutation strength |
| `-revirt <0-1>` / `-revirt-level <0-4>` | Second-level virtualization on-off / nesting depth |
| `-ad <0-3>` / `-avm <0-2>` | Anti-debug / anti-VM level |
| `-memory`, `-imports`, `-resources` | Memory integrity, import protection, resource protection |
| `-nopack`, `-noencrypt`, `-keepdebug` | Packing and encryption switches |
| `-stripreloc`, `-stripexport` | Strip relocation/export directory (EXE only) |
| `-stack-outer` | Secondary packing over an already-protected input |
| `-evasion <profile>`, `-no-evasion` | Evasion preset or full disable |
| `-evasion-seed <hex>`, `-evasion-reseed` | Reproduce / refresh the build signature |
| `-sandbox-guard`, `-env-check`, `-self-isolate`, `-audit-recheck` | Runtime environment gates |
| `-license <key>`, `-activation <id>`, `-machineid` | License and machine binding |
| `-region <spec>`, `-func <spec>`, `-funcfile <file>` | Region / scanned-function rules (`start-end-mode-vm-mut-lock`) |
| `-vf <file>`, `-listvf`, `-extractvf <name>` | Embed and read virtual files |
| `-info`, `-showwatermark`, `-evasion-audit`, `-hv-audit`, `-kernel-audit` | Inspection and host audits |

Full list: `.\NovaProtect.Engine.exe` with no arguments prints usage.

### Build from source

**Prerequisites**

- Windows 10 / 11 x64
- MinGW-w64 (`g++`, `gcc`, `ld`, `objcopy`, `windres`, `as`) — `build.ps1` prepends `C:\mingw\mingw64\bin`
- .NET 10 SDK + Visual Studio 2022 with MSBuild (for the WinUI 3 client)
- Inno Setup 6 or 7 (installer only)
- PHP 8.1+ CLI (website tests only)

**Build**

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser

.\build.ps1 -All            # stub blobs + protection runtime + mutation kernel + host + engine + client
.\build.ps1 -Cli            # engine only (fast loop)
.\build.ps1 -WinUi          # client only
```

`build.ps1` runs the version policy check first (`tools/version.ps1 -Action Check`), so a sealed `version-lock.json` must match the source tree.

**Outputs**

| Artifact | Path |
| --- | --- |
| Engine | `NovaProtect.Engine.exe` (repo root) |
| Managed host | `NovaProtect.ManagedHost.exe` |
| Client | `ui\bin\x64\Release\net10.0-windows10.0.19041.0\win-x64\NovaProtect.exe` |
| Installer | `artifacts\client-installer\<version>\NovaProtect-Setup-<version>.exe` |
| Website package | `artifacts\website-release\` |

**Commercial VMProtect SDK is optional.** `tools/resolve-vmprotect-sdk.ps1` looks for a vendored `third_party/vmprotect/` or a sibling install. When it is absent the build defines `NOVAPROTECT_VMP_STUB` and the marker call sites compile to no-ops — a clean clone builds without any VMProtect component:

```
[vmp] VMProtect SDK not found; building with no-op SDK markers (NOVAPROTECT_VMP_STUB)
[core] compiling NovaProtect.Engine.exe...
[cli] ok
build complete
```

### Testing

```powershell
# The suite needs the core regression harness built first
.\tools\build-regression-core.ps1

# Full regression (packer fixtures, PE facts, VM descriptors, tamper checks)
.\tests\regress.ps1

# Planner smoke (protection plan generation)
dotnet run -c Release --project .\tests\planner-smoke\NovaProtect.PlannerSmoke.csproj -- .

# Client update contract (GitHub API shapes, tag rules, redirect pinning)
dotnet run --project tests\update-client-smoke\NovaProtect.UpdateSmoke.csproj

# Website release-tag parser
php tests\releases_parse_test.php
```

The engine reports failures through exit codes; `regress.ps1` compares protected-vs-original program output for every fixture, so a behavior change shows up as a FAIL rather than a silent pass.

### Repository layout

```
NovaProtect/
├── src/            # protection engine: VM engine, revirtualizer, packer, mutation, evasion, crypto, client gate
├── include/        # engine headers: VM ISA, wire table, PE types, packer interfaces
├── runtime/        # x64 interpreter (prot64.c), boot stubs (stub.S / stub32.S), mutation kernel, managed host
├── sdk/            # NOVAPROTECT_BEGIN/END header, examples, SDK documentation
├── ui/             # WinUI 3 client (pages, services, controls, themes, assets)
├── website/        # static PHP site (public/ + lib/)
├── installer/      # Inno Setup scripts
├── tests/          # regression harness and fixtures
├── research/       # PE/encoding scanners, protector comparison tooling
├── tools/          # build, packaging, signing, version and audit scripts
└── docs/           # manual, repository scope, design notes, verification reports
```

### Versioning and releases

`VERSION` is authoritative for the client. `tools/version.ps1 -Action Sync` propagates it to `Directory.Build.props`, `src/product_version.h` and the installer include; `-Action Seal` writes `version-lock.json`; `-Action Check` enforces it.

Release tags follow one shared contract between the site (`website/lib/releases.php`) and the client (`ui/Services/UpdateClient.cs`): optional leading `v`, drop `+build` metadata, split at the first `-` into numeric core (`MAJOR.MINOR.PATCH`) and channel suffix (`beta`, `rc.1`, …). The core sorts and names the installer; the suffix only labels the build. `nightly`, `3.2`, `3.2.5.1`, `release-3.2.5` are rejected on both sides.

Client updates read GitHub Releases directly. Downloads are host-pinned per redirect hop (`github.com`, `objects.githubusercontent.com`, `*.githubusercontent.com`, HTTPS only) and verified against the asset `sha256:` digest, falling back to the version's `SHA256SUMS`.

```powershell
.\tools\package-client-release.ps1 -RunTests   # build → installer → release.json → update smoke
.\tools\package-website-php.ps1                # static PHP site package
.\tools\package-github-source.ps1              # public source archive (audited)
```

### Documentation

| Document | Contents |
| --- | --- |
| [`docs/manual.md`](docs/manual.md) | Product manual: modes, evasion layers, capability boundaries, release tooling |
| [`sdk/README.md`](sdk/README.md) | SDK API, marker byte patterns, virtualization coverage table, FAQ |
| [`docs/REPOSITORY-SCOPE.md`](docs/REPOSITORY-SCOPE.md) | What ships in the repository and what does not |
| [`docs/implementation-status.md`](docs/implementation-status.md) | Verified capability matrix per architecture |
| [`CHANGELOG.md`](CHANGELOG.md) | Per-version changes with verification results |
| [`STATUS.md`](STATUS.md) | Working status log |
| [`website/README.md`](website/README.md) | Site deployment and version-sync rules |

### Open-source scope

This repository is the complete source for engine, client, site, SDK, installer and release tooling, under MIT. Not redistributed:

| Excluded | Reason |
| --- | --- |
| `third_party/vmprotect/` (commercial SDK libraries) | Commercial license forbids redistribution; the build degrades automatically via `NOVAPROTECT_VMP_STUB` |
| Signing private keys (`client-integrity.key.xml`, `artifacts/private-signing/`) | One-shot issuance credentials |
| Engine/host binaries, installers, build snapshots | Build products, published through Releases |
| Packaged regression samples (`tests/_reg/`) | Outputs, not source; the driver scripts are included |

`tools/package-github-source.ps1` enforces the split at packaging time (it fails if engine sources are missing or if commercial SDK / private keys are present), and `tools/audit-github-source.ps1` independently re-checks the produced archive.

### Contributing

1. Fork the repository.
2. Create a branch: `git checkout -b feature/your-feature`.
3. Keep `.\build.ps1 -WinUi` and `.\tests\regress.ps1` green.
4. Commit, push, open a pull request.

UI changes must follow [`AGENTS.md`](AGENTS.md): theme brushes are mutated in place, value-type tokens are replaced as resources, and page XAML references `{ThemeResource ...}` instead of hard-coded colors, radii or fonts.

### Security

Report vulnerabilities privately through [GitHub Security Advisories](https://github.com/sudfiona/NovaProtect/security/advisories), not in a public issue.

### License

[MIT](LICENSE) © 2026 NovaProtect. Third-party components keep their own terms: VMProtect SDK (commercial, not distributed in this repository), Inno Setup 6/7, Windows App SDK and the .NET runtime.

---

## 中文

### NovaProtect 是什么

NovaProtect 是一款 Windows 代码保护工作台。你把 PE 文件交给它，指定哪些代码区域重要，它把这些区域翻译成自有指令集，交给随镜像分发的解释器执行，并叠加区段打包、变异、导入保护与运行时环境校验。

两种选取方式：

1. **SDK 标记** —— 在函数体外包一层 `NOVAPROTECT_BEGIN(name)` / `NOVAPROTECT_END()`（纯字节标记，不引入运行时依赖）。
2. **函数扫描** —— 客户端读取 x64 目标的 `.pdata` 异常目录，枚举全部运行时函数（含静态函数），勾选即可，不必改源码。

区段打包、变异、规避档位、许可绑定都按项目配置，并写进构建计划 JSON，事后可复现、可追溯。

### 能力矩阵

| 目标 | 状态 |
| --- | --- |
| 原生 x64 PE（EXE / DLL） | 完整支持：虚拟化、变异、多区域、运行时许可与机器绑定 |
| 原生 x86 PE | 加载器、区段打包/加密、导入虚拟化——无 VM、无许可、无绑定 |
| .NET / CLR EXE | CLR 兼容的加密封装；**不是** IL 虚拟化 |
| ARM64 | 只做架构识别，不产出保护结果 |

诚实边界写在 [`docs/manual.md`](docs/manual.md) 与 [`docs/REPOSITORY-SCOPE.md`](docs/REPOSITORY-SCOPE.md)。还没接进打包流程的能力，本文档不声称。

### 核心能力

**代码虚拟化（x64）**：翻译器把 x86-64 转成 145 个操作码的 wire 指令集，由 `runtime/prot64.c` 解释执行。以 `NovaProtect.Engine.exe` 自身为基准目标：5,266 个 `.pdata` 函数 → 5,351 个 chunk，**函数字节 100.0% 被虚拟化**（1,589,043 / 1,589,307），零拒绝桶。整段函数体进 VM，含帧序言与尾声/`ret`；降不下来的指令形态（AVX/VEX/EVEX、`cmpxchg8b/16b`、寄存器-寄存器 `cmpxchg`、16 位 `push`/`pop`、嵌套 `enter`）在该指令处切断，经**原生桥**在两个 VM 区之间原生执行，之后继续虚拟化。虚拟化区域最小 **5 字节**，被跳过的类别在构建日志里按类计数（`VM skip summary`）。

**再虚拟化**：`-revirt-level 0-4` 把保护运行时本身也压进 VM。

**变异**：变异核模板（`runtime/mutkern.S`）在发射前被四个按构建生成的 64 位常量补丁；Ultra 管线在翻译前先做代码变异。

**可复现构建 / 每次不同**：一颗 64 位种子贯穿载荷密钥、VM 操作码置换、变异引擎、保护运行时、IAT 密钥与构建 id。同一颗种子两次打包得到**逐字节相同**的镜像（`-evasion-seed <hex>`）；不指定种子则每次不同（`-evasion-reseed`）。

**规避档位**：`-evasion off|balanced|aggressive|paranoid` 驱动六族生成器——花指令、反沙箱评分、内存流式解密、引爆延迟、API unhook、分阶段环境探针；每个字段也能单独改。

**分析环境对抗（x64 运行时）**：累加式沙箱评分（`-sandbox-guard`）、厂商足迹证据、交互桌面自检（`-env-check`）、进程自隔离（改写进程 DACL + `ThreadHideFromDebugger` + 扩展点封锁，`-self-isolate`），以及启动后才布防的延时复测线程（`-audit-recheck`）——专抓启动之后才附加的监控。

**区段打包与加密**：符合条件的代码区段（可选资源区段）打包，按收益决定是否压缩，启用加密时做 XOR 编码，启动后由对应架构的加载器恢复。导入信息可改为运行时重建，静态看不到常规导入结构。

**运行时校验**：按目标架构与配置做载荷/区域完整性校验；原生 x64 另提供许可数据校验与 64 位机器绑定（`-activation`、`-machineid`）。

**.NET 封装**：受支持的托管 EXE 使用 XTEA 载荷加密，由专用宿主解密、校验并启动原程序，CLR 元数据与 IL 结构保持不变。

**客户端**：WinUI 3 桌面应用，三套主题（玻璃 / 波普 / 实验室），完整中英双语界面，含项目编辑、实时构建日志与更新检查。

### 快速开始

**安装**：从 [Releases](https://github.com/sudfiona/NovaProtect/releases) 下载 `NovaProtect-Setup-3.2.7.exe`——61,625,016 字节（58.8 MiB），Windows 10/11 x64。安装包基于 Inno Setup，默认安装到 `C:\NovaProtect`，需要管理员权限。

**标记函数**：

```cpp
#include "novaprotect_sdk.h"

int verify_license(const char* key)
{
    NOVAPROTECT_BEGIN("verify_license");
    unsigned h = 0x811C9DC5u;
    for (const char* p = key; *p; ++p) { h ^= (unsigned char)*p; h *= 0x01000193u; }
    NOVAPROTECT_END();
    return h == 0x4B1D3F2Au ? 1 : 0;
}
```

编译后把 EXE 拖进客户端，选「虚拟化」或「Ultra」，构建。

**不想改源码**：客户端 → 保护页 → 扫描函数 → 勾选 → 构建。

**直接调引擎**：

```powershell
.\NovaProtect.Engine.exe app.exe -o app.protected.exe `
    -mode virtualization -vm 6 -mut 2 -revirt-level 1 `
    -imports -memory -evasion balanced -sandbox-guard -audit-recheck
```

带记录种子的可复现构建：

```powershell
.\NovaProtect.Engine.exe app.exe -o app.identical.exe -evasion-seed 9f2c41d0a7be5503
```

### 命令行速查（常用项）

| 参数 | 含义 |
| --- | --- |
| `-o <file>` | 输出文件 |
| `-mode` | `mutation`、`virtualization` 或 `ultra` |
| `-vm <0-10>` / `-mut <0-3>` | VM 复杂度 / 变异强度 |
| `-revirt <0-1>` / `-revirt-level <0-4>` | 再虚拟化开关 / 嵌套层数 |
| `-ad <0-3>` / `-avm <0-2>` | 反调试 / 反虚拟机档位 |
| `-memory`、`-imports`、`-resources` | 内存完整性、导入保护、资源保护 |
| `-nopack`、`-noencrypt`、`-keepdebug` | 打包与加密开关 |
| `-stripreloc`、`-stripexport` | 裁剪重定位目录 / 导出目录（仅 EXE） |
| `-stack-outer` | 对已保护输入做二次叠壳 |
| `-evasion <profile>`、`-no-evasion` | 规避档位预置 / 全关 |
| `-evasion-seed <hex>`、`-evasion-reseed` | 复现 / 刷新构建签名 |
| `-sandbox-guard`、`-env-check`、`-self-isolate`、`-audit-recheck` | 运行时环境闸门 |
| `-license <key>`、`-activation <id>`、`-machineid` | 许可与机器绑定 |
| `-region <spec>`、`-func <spec>`、`-funcfile <file>` | 区域 / 扫描函数规则（`start-end-mode-vm-mut-lock`） |
| `-vf <file>`、`-listvf`、`-extractvf <name>` | 虚拟文件嵌入与读取 |
| `-info`、`-showwatermark`、`-evasion-audit`、`-hv-audit`、`-kernel-audit` | 文件检查与本机审计 |

完整清单：不带参数运行 `.\NovaProtect.Engine.exe` 会打印用法。

### 从源码构建

**前置要求**

- Windows 10 / 11 x64
- MinGW-w64（`g++`、`gcc`、`ld`、`objcopy`、`windres`、`as`）——`build.ps1` 会把 `C:\mingw\mingw64\bin` 前置到 PATH
- .NET 10 SDK，以及带 MSBuild 的 Visual Studio 2022（WinUI 3 客户端）
- Inno Setup 6 或 7（仅打包安装包时需要）
- PHP 8.1+ CLI（仅官网测试需要）

**构建**

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser

.\build.ps1 -All            # 引导桩 + 保护运行时 + 变异核 + 宿主 + 引擎 + 客户端
.\build.ps1 -Cli            # 只编引擎（快速迭代）
.\build.ps1 -WinUi          # 只编客户端
```

`build.ps1` 首先跑版本策略检查（`tools/version.ps1 -Action Check`），已封存的 `version-lock.json` 必须与源码树一致。

**产物位置**

| 产物 | 路径 |
| --- | --- |
| 引擎 | `NovaProtect.Engine.exe`（仓库根） |
| 托管宿主 | `NovaProtect.ManagedHost.exe` |
| 客户端 | `ui\bin\x64\Release\net10.0-windows10.0.19041.0\win-x64\NovaProtect.exe` |
| 安装包 | `artifacts\client-installer\<版本>\NovaProtect-Setup-<版本>.exe` |
| 官网包 | `artifacts\website-release\` |

**商业 VMProtect SDK 是可选项**：`tools/resolve-vmprotect-sdk.ps1` 会先找仓库内 `third_party/vmprotect/`，再找同级安装目录。找不到时构建自动定义 `NOVAPROTECT_VMP_STUB`，标记调用编译为空操作——干净克隆无需任何 VMProtect 组件即可构建：

```
[vmp] VMProtect SDK not found; building with no-op SDK markers (NOVAPROTECT_VMP_STUB)
[core] compiling NovaProtect.Engine.exe...
[cli] ok
build complete
```

### 测试

```powershell
# 回归需要先构建核心测试入口
.\tools\build-regression-core.ps1

# 完整回归（打包样本、PE 事实、VM 描述符、篡改检出）
.\tests\regress.ps1

# 保护计划冒烟测试
dotnet run -c Release --project .\tests\planner-smoke\NovaProtect.PlannerSmoke.csproj -- .

# 客户端更新契约（GitHub API 形状、tag 规则、重定向钉扎）
dotnet run --project tests\update-client-smoke\NovaProtect.UpdateSmoke.csproj

# 官网发布 tag 解析
php tests\releases_parse_test.php
```

每个样本都比较「保护后运行输出」与「保护前输出」，行为变化会以 FAIL 出现，而不是静默通过。

### 仓库布局

```
NovaProtect/
├── src/            # 保护引擎：VM 引擎、再虚拟化、打包器、变异、免杀体系、加密层、client gate
├── include/        # 引擎头文件：VM 指令集、线格式表、PE 结构定义、打包器接口
├── runtime/        # x64 解释器 prot64.c、引导桩 stub.S / stub32.S、变异核、托管宿主
├── sdk/            # NOVAPROTECT_BEGIN/END 头文件、示例与 SDK 文档
├── ui/             # WinUI 3 客户端（页面、服务、控件、主题、资源）
├── website/        # 纯静态 PHP 官网（public/ + lib/）
├── installer/      # Inno Setup 安装脚本
├── tests/          # 回归测试与样本
├── research/       # PE/编码扫描器、保护器对比工具
├── tools/          # 构建、打包、签名、版本与审计脚本
└── docs/           # 产品手册、仓库范围、设计记录、验证报告
```

### 版本与发布

`VERSION` 对客户端是权威来源。`tools/version.ps1 -Action Sync` 把它同步到 `Directory.Build.props`、`src/product_version.h` 与安装器 include；`-Action Seal` 写 `version-lock.json`；`-Action Check` 强制校验。

发布 tag 由官网（`website/lib/releases.php`）与客户端（`ui/Services/UpdateClient.cs`）共用一套契约：去掉一个前导 `v`、丢弃 `+build` 元数据、在第一个 `-` 处切成数字核心（`MAJOR.MINOR.PATCH`）与渠道后缀（`beta`、`rc.1` …）。数字核心用于排序、比较与安装包文件名；后缀只用于显示与「预发布」标记。`nightly`、`3.2`、`3.2.5.1`、`release-3.2.5` 两端一律拒绝。

客户端更新直读 GitHub Releases：下载逐跳校验主机（只接受 `github.com`、`objects.githubusercontent.com`、`*.githubusercontent.com`，且必须 HTTPS），并按资产自带 `sha256:` 摘要逐字节校验，缺失时回落到同版本 `SHA256SUMS`。

```powershell
.\tools\package-client-release.ps1 -RunTests   # 构建 → 安装包 → release.json → 更新冒烟
.\tools\package-website-php.ps1                # 纯静态 PHP 官网包
.\tools\package-github-source.ps1              # 公开源码包（含审计）
```

### 文档

| 文档 | 内容 |
| --- | --- |
| [`docs/manual.md`](docs/manual.md) | 产品手册：模式、规避分层、能力边界、发布工具 |
| [`sdk/README.md`](sdk/README.md) | SDK API、标记字节模式、虚拟化覆盖表、常见问题 |
| [`docs/REPOSITORY-SCOPE.md`](docs/REPOSITORY-SCOPE.md) | 仓库开源范围与不随仓库分发的内容 |
| [`docs/implementation-status.md`](docs/implementation-status.md) | 按架构列出的已验证能力矩阵 |
| [`CHANGELOG.md`](CHANGELOG.md) | 逐版本变更与验证结果 |
| [`STATUS.md`](STATUS.md) | 工作状态记录 |
| [`website/README.md`](website/README.md) | 站点部署与版本同步规则 |

### 开源范围

本仓库以 MIT 许可开源引擎、客户端、官网、SDK、安装器与发布工具的全部源码。以下内容不随仓库分发：

| 不包含 | 原因 |
| --- | --- |
| `third_party/vmprotect/`（商业 SDK 库） | 商业授权禁止再分发；缺失时构建自动降级为 `NOVAPROTECT_VMP_STUB` |
| 签名私钥（`client-integrity.key.xml`、`artifacts/private-signing/`） | 一次性签发凭据 |
| 引擎/宿主二进制、安装包、构建快照 | 构建产物，走 Releases 分发 |
| 打包后的回归样本（`tests/_reg/`） | 是输出不是源码；生成脚本已开源 |

`tools/package-github-source.ps1` 在打包环节强制执行这条边界（引擎源码缺失即失败、商业 SDK 或私钥混入即失败），`tools/audit-github-source.ps1` 对成品包独立复核。

### 贡献

1. Fork 本仓库。
2. 建分支：`git checkout -b feature/your-feature`。
3. 保持 `.\build.ps1 -WinUi` 与 `.\tests\regress.ps1` 全绿。
4. 提交、推送、开 Pull Request。

UI 改动需遵守 [`AGENTS.md`](AGENTS.md)：主题画刷原位变更、值类型 token 走资源替换、页面 XAML 一律引用 `{ThemeResource ...}`，不写死颜色、圆角与字体。

### 安全

安全问题请通过 [GitHub Security Advisories](https://github.com/sudfiona/NovaProtect/security/advisories) 私下报告，不要提交公开 Issue。

### 许可证

[MIT](LICENSE) © 2026 NovaProtect。第三方组件遵循各自条款：VMProtect SDK（商业授权，不随仓库分发）、Inno Setup 6/7、Windows App SDK 与 .NET 运行时。

---

<div align="center">

**Maintainer** [@sudfiona](https://github.com/sudfiona) · **Site** [nova.fbi.plus](https://nova.fbi.plus) · **Releases** [github.com/sudfiona/NovaProtect/releases](https://github.com/sudfiona/NovaProtect/releases)

</div>
