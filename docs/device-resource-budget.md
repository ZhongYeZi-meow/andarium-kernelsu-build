# 18 Pro Max 512 GB 的 Android 初始配置

建议从 Android RAM 3072 MiB、2 个虚拟 CPU、32 GiB 数据盘开始。需要较多游戏资源时，
数据盘可扩为 64 GiB；磁盘容量只增加存储空间。512 GB 是手机存储容量，不能用于推定
物理 RAM、iOS 给 Andarium 的进程内存额度或重签后的虚拟地址空间。

真机尚未运行这轮验收，因此 3072 MiB 是试运行起点，必须在 App 显示的可选范围内。
若重签后的 App 只允许更小的内存或报告地址空间不足，应使用它计算出的默认值，
而不是强制越过检查。图形分辨率先使用默认档，稳定后再尝试提高；CPU 可在需要时
比较 2 与 4 个虚拟 CPU 的实际速度和温度。

固定源码 `bed988d66df0b767f0b508db6bada10fbda86707` 的运行时通过
`task_info(TASK_VM_INFO)` 读取进程 footprint 与剩余额度，并另外检查可用地址空间。
`darwin/runtime/guest_memory_budget.hpp` 从这个额度扣除 Android RAM、App 本身、
执行缓存和预留空间，再决定图形预算。App 默认 RAM 不超过 4096 MiB，但这不是所有
设备的固定硬上限。

源码 `Andarium/Andarium/Preview/PreviewData.swift` 的 18 Pro Max 预览模型假设
进程额度为 5120 MiB，并给 Android 默认 3072 MiB。这是 UI 预览假设，不是该手机的
实测数据。按运行时公式，在同一假设、2 个虚拟 CPU、地址空间充足时：

| Android RAM | 其余固定预算和预留 | 剩余图形预算 |
| --- | --- | --- |
| 3072 MiB（3 GiB） | 734 MiB | 1314 MiB |
| 3584 MiB（3.5 GiB） | 734 MiB | 802 MiB |
| 4096 MiB（4 GiB） | 734 MiB | 290 MiB，低于 352 MiB 图形最低预算 |

因此先选 3 GiB；3.5 GiB 会挤占图形空间；在上述 5 GiB 进程额度假设下，4 GiB 会
触及运行时的内存压力警告。实机额度、图形负载、相机和长时间运行情况会改变结果。

数据盘是稀疏文件，实际占用随写入增加，现有存储流程只支持扩容。32 GiB 起步便于
以后按需要扩容；若选择 64 GiB，手机应保有足够空余空间容纳后续写入、更新和快照。

CI 的 `constrained` 为 1536 MiB / 2 vCPU；`roomy` 为 3072 MiB / 2 vCPU。
两者都禁用 CPU JIT、去掉两项额外内存 entitlement，并核对实际启动记录。Simulator
本轮使用软件图形路径，不执行真机的签名、Jetsam 和地址空间限制；其结果只证明对应
环境中的 Android / KernelSU 功能，不能替代重签后的真机验收。
