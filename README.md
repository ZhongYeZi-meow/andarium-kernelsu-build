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

这些 profile 都不是可安装的 KernelSU 成品。内建 profile 已包含官方源码的 UML 适配，
但静态链接证据不代表内核能启动、Manager 能识别、授权策略能正确授予/撤销，或 iOS
签名内存权限可用；模块 profile 的 `.ko` 编译也不代表模块已能加载。

CI 使用 macOS arm64 和大小写敏感 APFS，调用 Kernarium 自己的依赖准备、源码回放
和内核构建入口；不使用 Ubuntu x86_64 UML 内核代替 Darwin 内核。只有显式的模块探测
profiles 对 `CONFIG_MODULES` 放开限制；内建 KernelSU profile 保留 Android 禁止项检查
并要求 `CONFIG_MODULES=n`。正式发布校验不改。
宿主工具、源码回放和内核编译是独立、有超时限制的 CI 步骤，便于定位失败阶段。

`build-report.json` 分别记录编译结果和未运行的验证项目。失败的构建保留诊断工件，
不会通过 `continue-on-error` 或空文件伪装成成功。工件不会发布为正式 release。
若编译已产生 ELF 但后续校验失败，以 `diagnostic-*` 名称保留原始二进制用于排错，
不会将它们标记为通过校验的实验产物。

## App 集成

原 Andarium App 主程序可在 runtime ABI 兼容时复用。最终需要重建承载内核的
`KRuntime_Android_6_18_4K.framework`，替换到匹配版本的原 IPA，再重签、打包。
`Experimental Andarium IPA and Android runtime` workflow 接受内核 CI run ID，
在 Xcode 27 arm64 runner 上构建 device 与 Simulator runtime。device 任务输出需重新签名的
实验 IPA；Simulator 任务通过真实 Android 启动测试检查内建 KernelSU 配置及 SELinux。
两种产物都比对 framework 中的内核字节与输入 bundle，并保存阶段日志和审计报告。
Simulator 测试不证明真机 IPA 执行或 Manager 授权。实验 bundle 不更新 accepted descriptor。
`constrained` Simulator profile 移除两项内存 entitlement，在无调试器附着、CPU gadget
解释执行、1536 MiB guest 内存下检查启动，并运行现有的内存权限与地址空间判定单测。
报告检查实际启动记录和链接后的 entitlement；Simulator 不执行真机的签名、Jetsam 和地址空间限制，
此 profile 不代表 Apple ID 自签真机验证。
`roomy` profile 将 guest 内存增至 3072 MiB，仍使用 2 个 vCPU、gadget 引擎、无调试器
和无额外内存 entitlement，用于比较更充足内存下的功能结果；同样不代表真机可用额度。
启用 `kernelsu_functional` 时，CI 安装固定官方签名的 Manager 和普通权限测试 APK，
检查驱动 IOCTL、未授权访问拒绝，以及 Manager 界面的授权、`su`、撤销闭环。
用户态输入由 `kernelsu-userspace.lock.json` 固定并验证与内核的 UAPI、ksud 源码一致；
只有完整闭环的实际结果才标记 Manager 授权通过。
首次启动的 System UI 无响应弹窗会留存截图、内存和事件日志，再最多点击三次 Wait；
不会跳过 Manager 状态、普通应用 UID 或授权/撤销检查。
功能 UI 自动化使用已锁定的 `KERNARIUM_DISPLAY_SCALE=1` 降低 Android guest 显示分辨率；
普通 guest 启动测试仍使用默认显示配置。UI 树不可读取时使用 iOS Vision OCR，
并将页面身份、控件来源、点击位置与截图随测试工件保留。

18 Pro Max 512 GB 的真机初始配置建议见 [设备资源配置](docs/device-resource-budget.md)。

## 本地检查

```sh
python3 -m unittest discover -s tests -v
bash -n scripts/build-darwin.sh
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
