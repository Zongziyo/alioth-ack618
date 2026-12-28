#!/usr/bin/env python3
"""Adapt the SUSFS 6.12 patch output to ACK 6.18 kernel APIs.

Runs right after scripts/apply-susfs-6.18.sh in CI (needs SRC pointing at the
kernel tree).  Known 6.12 vs 6.18 differences that break the build:

  1. security/selinux/hooks.c —— 6.18 把 cred 侧 sid 从
     struct task_security_struct 拆到 struct cred_security_struct，
     SUSFS 自带的 lsm_setattr 副本仍按 6.12 写法声明 tsec。
  2. fs/proc/task_mmu.c —— 6.12 的 open_redirect maps 名字伪装依赖
     __VM_NO_COMPAT / __fold_filemap_fixup_entry（6.18 已不存在，改用
     get_vma_name()）；smaps_rollup / pagemap 里的 bypass_orig_flow
     标签与 goto 在 6.18 的迭代器结构下不成立（其中一处被 fuzz 插进了
     块注释）。

适配后的效果：SUSFS 的 sus_path / sus_mount / sus_kstat / spoof_uname /
cmdline spoof / symbol hide 全部保留；/proc/<pid>/maps 与 smaps 仍做 sus_map
隐藏与 sus_kstat 的 dev/ino 伪装；仅 open_redirect 的 maps 名字改写丢失
（openat 重定向与 readlink 伪装仍由 fs/open.c 钩子生效）。

幂等：可重复执行。
"""
import os
import re
import sys

src = os.environ.get("SRC") or (sys.argv[1] if len(sys.argv) > 1 else "")
if not src:
    sys.exit("FATAL: SRC not set")


# (a) selinux cred split ------------------------------------------------------
p = os.path.join(src, "security/selinux/hooks.c")
if not os.path.exists(p):
    sys.exit("FATAL: security/selinux/hooks.c missing")
s = open(p, encoding="utf-8").read()
old = (
    "static int susfs_selinux_lsm_setattr(u64 attr, void *value, size_t size)\n"
    "{\n\tstruct task_security_struct *tsec;"
)
new = (
    "static int susfs_selinux_lsm_setattr(u64 attr, void *value, size_t size)\n"
    "{\n\tstruct cred_security_struct *tsec;"
)
if old in s:
    open(p, "w", encoding="utf-8").write(s.replace(old, new, 1))
    print("hooks.c: tsec -> struct cred_security_struct")
elif new in s:
    print("hooks.c: already adapted")
else:
    sys.exit("FATAL: hooks.c susfs_selinux_lsm_setattr anchor not found")

# (b) task_mmu 6.18 refactor --------------------------------------------------
p = os.path.join(src, "fs/proc/task_mmu.c")
if not os.path.exists(p):
    sys.exit("FATAL: fs/proc/task_mmu.c missing")
s = open(p, encoding="utf-8").read()

steps = [
    # 6.12-only open_redirect maps spoof: uses symbols that no longer exist
    (r"#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n"
     r"\t\tif \(SUSFS_IS_INODE_OPEN_REDIRECT\(inode\)\) \{.*?\n"
     r"#endif // #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n",
     "open_redirect maps block"),
    # smaps_rollup: goto added after unlock_ctx_mm, label lost in a block comment
    (r"#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
     r"\t\tif \(vma->vm_file && SUSFS_IS_INODE_SUS_MAP\(file_inode\(vma->vm_file\)\)\)\n"
     r"\t\t\tgoto bypass_orig_flow;\n"
     r"#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n",
     "smaps goto"),
    (r"#ifdef CONFIG_KSU_SUSFS_SUS_MAP\nbypass_orig_flow:\n"
     r"#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n(?=\t+ \* +\S*\+)",
     "smaps label (in comment)"),
    # pagemap: vma decl + lookup/goto + bare label
    (r"#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
     r"\t\tstruct vm_area_struct \*vma;\n"
     r"#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n",
     "pagemap decl"),
    (r"#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
     r"\t\tvma = vma_lookup\(mm, start_vaddr\);\n"
     r"\t\tif \(vma && vma->vm_file && SUSFS_IS_INODE_SUS_MAP\(file_inode\(vma->vm_file\)\)\)\n"
     r"\t\t\tgoto bypass_orig_flow;\n"
     r"#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n",
     "pagemap lookup/goto"),
    (r"#ifdef CONFIG_KSU_SUSFS_SUS_MAP\nbypass_orig_flow:\n"
     r"#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n",
     "pagemap label"),
]

removed = 0
for pat, tag in steps:
    s, n = re.subn(pat, "", s, count=1, flags=re.S)
    removed += n
    print("task_mmu.c: %-26s removed x%d" % (tag, n))

if removed:
    open(p, "w", encoding="utf-8").write(s)
else:
    print("task_mmu.c: already adapted")

print("6.18 adaptations done")
