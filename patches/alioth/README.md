# patches/alioth — K40 (alioth) 本地补丁

本目录存放针对上游 ACK 6.18 树的本地补丁，编译前由 `scripts/build-ci.sh` 依次应用。

## 当前状态

| 补丁 | 内容 | 状态 |
|---|---|---|
| `50_add_susfs_6.18.patch` | susfs（susfs4ksu `gki-android16-6.12` 基线）移植到 ACK 6.18 | 组装中 |

## 为什么需要 50_add_susfs_6.18.patch

- susfs4ksu 上游分支最高为 `gki-android16-6.12`（6.12），没有 6.18。
- 把 6.12 补丁直接打到 psyche 6.18 树上实测：138 个 hunk 中 5 个冲突
  （`fs/namespace.c` ×2、`fs/stat.c` ×2、`scripts/kallsyms.c` ×1），35 个 hunk 以 fuzz 应用。
- 因此 6.18 版 = 6.12 补丁 + 5 处人工适配 + fragment 开关。

## 应用顺序（计划）

1. 拷入 susfs 新增文件：`fs/susfs.c`、`include/linux/susfs.h`、`include/linux/susfs_def.h`
2. 应用 `50_add_susfs_6.18.patch`
3. fragment 追加：`CONFIG_KSU_SUSFS=y` 及子项

## 约束

- 保持 BakaSU 内建（`CONFIG_KSU*` 不变），不整包替换 KernelSU，避免管理器版本不匹配。
- 产物固定 `6.18.68-Ikun-KirinNova`；刷入需搭配 `msm_kgsl.ko` + `alioth-init-wrap` 的 ramdisk。

## 构建链路验证记录

| 时间 (CST) | 事件 | 结果 |
|---|---|---|
| 2026-12-28 16:43 | fork 到 `Zongziyo/alioth-ack618` | 完成 |
| 2026-12-28 16:46 | push `1b3392a8`（本文件） | 未触发：fork 的 Actions 当时仍为禁用态 |
| 2026-12-28 16:48 | 仓库所有者启用 Actions（页面显示 `Actions Enabled.`） | 完成 |
| 2026-12-28 16:49 | 补推本次 commit | 基线构建：纯 6.18.68，无 susfs |
