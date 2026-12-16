# Andarium / official KernelSU experimental builds

用于 Andarium 的 Darwin arm64 UML 内核适配与 CI 验证。KernelSU 来源仅为
[tiann/KernelSU](https://github.com/tiann/KernelSU)，不使用 KernelSU-Next 或 SukiSU。
固定源码版本由 `sources.lock.json` 管理。

## 构建边界

手动运行 **Darwin UML / official KernelSU development** workflow：

- `baseline`：构建未开启模块的 Android 内核，验证 Apple 工具链和原始源码回放。
- `module-probe`：构建开启模块的实验内核和独立 `.ko` 自测模块，暴露架构、链接和模块 ABI 问题。
  该 profile 还将受限的 AArch64 RELA 后端作为 Linux topic 接入，并运行算法单测及链接检查。
- `kprobe-probe`：在模块实验上接入 Darwin arm64 BRK/XOL 和 kretprobe 后端，
  验证解码、状态机、真实宿主信号及 RX 页替换，并构建、审计开启探针的 Android 内核。
- `kernelsu-compile-probe`：在同一后端上额外编译未修改的官方 KernelSU；
  单独记录 Kconfig 前提、实际编译和模块链接结果，失败保留原始诊断。
- `kernelsu-builtin-probe`：将同一固定官方版本通过可审查的 UML 适配内建到内核，
  明确保持 `CONFIG_MODULES=n`，保留 Manager、应用策略、SELinux 与 preinit，并审计
  真实对象和最终链接代码。
- `kernelsu-lkm-probe` 保留内置 KernelSU，同时启用 Linux 模块加载和卸载，
  使用同一构建目录生成 `kernarium_module_probe.ko`。仅允许仓库自测模块，
  禁用强制加载和强制卸载。构建回执绑定内核、配置及模块哈希。
  本项不生成 IPA，加载和卸载仍需在 Android guest 独立验证。

这些 profile 都不是可安装的 KernelSU 成品。内建 profile 已包含官方源码的 UML 适配，
但静态链接证据不代表内核能启动、Manager 能识别、授权策略能正确授予/撤销，或 iOS
签名内存权限可用；模块 profile 的 `.ko` 编译也不代表模块已能加载。

CI 使用 macOS arm64 和大小写敏感 APFS，调用 Kernarium 自己的依赖准备、源码回放
和内核构建入口；不使用 Ubuntu x86_64 UML 内核代替 Darwin 内核。只有显式的模块探测
profiles 对 `CONFIG_MODULES` 放开限制；`kernelsu-builtin-probe` 保留 Android 禁止项检查
并要求 `CONFIG_MODULES=n`。正式发布校验不改。
宿主工具、源码回放和内核编译是独立、有超时限制的 CI 步骤，便于定位失败阶段。

`build-report.json` 分别记录编译结果和未运行的验证项目。失败的构建保留诊断工件，
不会通过 `continue-on-error` 或空文件伪装成成功。工件不会发布为正式 release。
若编译已产生 ELF 但后续校验失败，以 `diagnostic-*` 名称保留原始二进制用于排错，
不会将它们标记为通过校验的实验产物。

## App 集成

Android 停止后，首页的「Root权限（KernelSU）」决定下一次启动使用哪个内核。新虚拟机默认关闭，
旧版 Magisk 的开关和安装记录不会启用 KernelSU。首次开启需要确认。**如果本次运行已经启动过另一个内核，
请完全退出 Andarium，重新打开后再启动 Android。** 只在 Android 内点重启无法更换内核。

- **关闭**时启动普通内核。两个内核共用同一个 Android 数据盘，切换不会卸载 Manager、删除应用或撤销已保存的授权。
- **开启**时启动内建 KernelSU 的内核。Andarium 按需安装随包的官方 KernelSU Manager v3.3.2（32767），
  安装后尝试打开它。每个应用的授权和撤销都在 Android 内的 Manager 中操作。再次开启后，原有授权可能恢复生效。
  首次启动时检查、安装和打开 Manager 共用 3 分钟的等待上限。安装成功和是否打开分别记录。用户自行卸载后，首页可提供「重新安装」。
- **恢复与回退**使用普通内核。启动记录确认 KernelSU 在 Android 就绪前发生指定故障时，首页会显示已暂停，
  后续启动使用普通内核，直到用户选择重试或关闭。进入恢复模式时如提示重新打开，请重开后再次选择恢复模式。

### 构建与资源

手动运行 `Experimental Andarium IPA and Android runtime`，传入成功的 `kernelsu-builtin-probe` 运行 ID。
Apple 构建从固定源码一起重建 Andarium 主程序和 runtime（API 66）。`ios` 任务生成未签名的实验 IPA，
`ios-simulator` 任务构建并运行模拟器测试。实验产物不更新正式发布描述文件。

`sources.lock.json` 固定 Kernarium 1.3 与官方 KernelSU 的 reviewed commit。`apple-assets.lock.json` 固定普通内核、Andarium 1.3 / Android 17 / LineageOS 24 r39 系统及其 AOT 输入。
`kernelsu-userspace.lock.json` 分别核验内核适配提交与官方 v3.3.2 Manager 对应的 release userspace 源码，并固定官方 Manager。构建逐一比对两份内核及其配置，检查 framework、
应用和 IPA 中的内核段与资源。应用使用原始系统盘、发布清单和启动文件，保留 AOT 绑定。
清单中保留原始元数据，应用不读取旧 Root 配置来选内核，也不打包 Magisk APK 或修改版启动镜像。
本流程不重编 Android ROM，也不改变已有实例的语言。

### 为新编译的 ROM 设置简体中文

在独立的 x86_64 Linux 构建环境准备源码。下面的选项只改 LineageOS 产品配置，
不影响 Apple 工作流使用的 r39 预编译镜像。默认使用新工作目录，不能覆盖现有源码。

```sh
python3 scripts/prepare_sources.py --work .work/rom-zh-cn --rom-zh-cn
```

`patches/kernarium-rom-zh-CN.patch` 在继承父产品之前加入 `PRODUCT_LOCALES += zh_CN`，
保留首次开机向导的语言页。`source-receipt.json` 记录补丁摘要。按生成的
`kernarium/android/lineage-24/README.md` 准备 AOSP 工作区并构建 `lineage_andarium`。
上游预检要求至少 64 GiB 内存和 400 GiB 可用空间。构建后将 `TARGET_FILES` 指向
`lineage_andarium-target_files.zip`，在本仓库根目录执行以下检查。

```sh
python3 scripts/check_rom_locale.py --target-files "$TARGET_FILES"
```

检查器要求系统和产品分区的 `ro.product.locale` 都是 `zh-CN`，并核对产品名和记录归档摘要。
发布前仍需通过上游完整校验，重新生成系统盘、发布清单和匹配的 AOT 文件，再更新 Apple 输入锁。
用空白数据盘验收向导的默认语言，另用已有实例检查用户选择是否保留。当前 r39 可在首次开机向导手动选简体中文。

### Simulator 验收

| 运行方式 | 冷启动顺序 | 检查内容 |
| --- | --- | --- |
| 默认 | KernelSU → 普通 | 新实例默认关闭、开启确认、应用自行安装并打开 Manager、切回普通内核后的包版本与安装记录 |
| `kernelsu_functional=true` | KernelSU → 普通 → KernelSU | 首次拒绝、Manager 授权后允许、保留授权切到普通内核后拒绝、切回后恢复允许、Manager 撤销后拒绝 |
| `livecontainer_compare=true`（仅模拟器） | LiveContainer、独立启动、首页点击 | 同一份 Andarium 构建、全新模拟器与数据盘；对照 Manager 首次用户空间安装记录 |

默认和 `kernelsu_functional` 模式都在首次启动时检查 Manager 自己报告的用户空间安装结果。CI 最多等 180 秒，在主动重开 Manager
或操作授权前，将当前启动的首条有效结果和日志读取状态写入 `guest-evidence.json`。只有
`manager_startup.first_result` 为 `success` 才继续。首次结果为 `failure` 时，即使之后重试成功也会停止。
没有读到有效结果时记为 `unknown`，同样停止。安装 APK、打开界面或后续授权成功都不能替代这条记录。

`apple-report.json` 中的 `manager_first_install` 单独记录首装结果。后续启动失败时，报告会结合
`simulator-run.json` 中的模拟器标识和数据盘标记复核首次启动的回执及 XCTest 摘要。切换和授权另行判定。

Andarium 错误报告中的 `andarium/manager-startup.txt` 还会读取 Android 的启动完成状态、客体实际内核版本和 SELinux 模式，并以只读 `stat` 观察 `/data` 与 `/data/adb` 的类型、权限和所有者。路径状态只保留格式化元数据或 `missing`、`permission-denied` 等分类，不带入原始命令输出；不可读或不完整时写 `unknown`。它是 Android shell 身份看到的 metadata，不表示 shell 可以读取目录内容，也不冒称 KernelSU 安装进程的底层 errno。

LiveContainer 对照要求手动设置 `platform=ios-simulator`、`simulator_profile=roomy` 和
`kernelsu_functional=false`。CI 在两台 iOS 27.2 模拟器上运行固定版本的 LiveContainer 和独立 Andarium，
分别记录 Manager 首次安装结果；比较结果及每组的启动阶段见 `livecontainer-comparison.json`、
`livecontainer/launch.json`、`livecontainer/guest.json`、`standalone/launch.json` 和
`standalone/guest.json`。该模式跳过常规内核切换测试，所以总报告中的 `manager_first_install` 不代表这两组结果。
第三台全新模拟器通过 XCUIAutomation 点击首页开关、确认和 Start。查看 `first-boot-ui/` 的 XCTest 摘要、截图和 `guest.json`。三组都检查 Android 启动完成、内核版本 6.18.67、SELinux Enforcing 和首条安装结果及耗时，并附带不具门槛效力的 Android shell 路径观察。
该对照只运行模拟器构建，不能证明 IPA 已在 iOS 真机执行，也不验证真机签名或内存权限。

常规内核切换测试每次启动使用独立宿主进程、同一台 Simulator 和同一份数据盘。报告核对 XCTest 摘要、数据标记、内核配置、
原版 ramdisk 和 SELinux Enforcing。功能测试只额外安装普通测试 APK 和检查工具，核对应用 UID 与五次原始结果。
本地 Python 测试使用合成回执，实际授权结论取自 Simulator 的功能测试。

`standard` 使用 2048 MiB，`constrained` 和 `roomy` 分别使用 1536 和 3072 MiB，均为 2 个 vCPU。
后两种配置移除两项内存 entitlement，检查无调试器时的 gadget 解释执行，并运行内存权限与地址空间判定单测。
功能测试设置 `KERNARIUM_DISPLAY_SCALE=1`，UI 树不可用时用 Vision OCR 并保留操作证据。
真机签名、Jetsam 和免 JIT 运行需要在设备上单独验收；本节的 LiveContainer 对照只适用于 iOS 模拟器。

18 Pro Max 512 GB 的真机初始配置建议见 [设备资源配置](docs/device-resource-budget.md)。

## 本地检查

```sh
python3 -m unittest discover -s tests -v
bash -n scripts/build-darwin.sh
bash -n scripts/build-apple.sh
cmake -S tests/relocation -B out/relocation-tests
cmake --build out/relocation-tests
ctest --test-dir out/relocation-tests --output-on-failure
```

`scripts/prepare_sources.py` 拉取固定 Git 提交并校验应用本仓库的构建补丁。
Linux 完整源码仅由 Kernarium 的准备入口在大小写敏感文件系统上回放。
`patches/kernarium-module-probe.patch` 是第一方构建工具和自测模块的 diff，
不是手改的 Linux generated patch series。

模块后端的 [topic 源码](topics/arm64-module-relocations/README.md) 在 macOS runner 上
创建真实 Git topic，再调用 Kernarium 的 `rebase-patches.sh` 刷新共享系列与 x86
userspace overlay，并通过 `verify-replay.sh --skip-build` 验证生成结果。内核仍只由
Kernarium 的 `build/build-kernel.sh` 构建；独立 CMake 工程仅用于算法单测。
超出 CALL26/JUMP26 范围的调用会拒绝加载，当前没有 PLT、MOVW 或 livepatch 支持。
因此即使后端单测和内核编译都通过，也不能当作 `.ko` 已运行或 KernelSU 已接入。

[kprobe topic](topics/arm64-uml-kprobes/README.md) 使用同一生成和回放流程。
`tests/kprobes` 的 Linux/macOS 算法测试启用 ASan/UBSan；Darwin 另运行不带 sanitizer
的真实 A64 BRK/XOL 测试。报告要求两个 CTest 的 JUnit 执行记录，而不是只看步骤退出码。
Linux registry、调度器和 stop-machine 在 harness 内仍是 test doubles；整内核探针执行
与签名 iOS text 替换必须另行验证，宿主 macOS 测试不提供这两项结论。

本仓库代码按 GPL-2.0-or-later 授权；第三方源码保留各自原有许可证。
