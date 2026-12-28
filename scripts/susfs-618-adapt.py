#!/usr/bin/env python3
"""Adapt the SUSFS 6.12 patch output to ACK 6.18 kernel APIs.

Runs right after scripts/apply-susfs-6.18.sh in CI (needs SRC pointing at the
kernel tree).  Two known 6.12 vs 6.18 differences break the build:

  1. security/selinux/hooks.c —— 6.18 把 cred 侧 sid 从
     struct task_security_struct 拆到 struct cred_security_struct，
     SUSFS 自带的 lsm_setattr 副本仍按 6.12 写法声明 tsec。
  2. fs/proc/task_mmu.c —— 6.12 的 open_redirect maps 伪装依赖
     __VM_NO_COMPAT / __fold_filemap_fixup_entry（6.18 已不存在，改用
     get_vma_name()）；另外 fuzz 把 smaps_rollup 的 bypass_orig_flow
     标签插进了块注释里。open_redirect 的 openat 重定向与 readlink 伪装
     仍由 fs/open.c 钩子生效，/proc/<pid>/maps 只是不再伪装名字。

幂等：可重复执行。
"""
import os
import re
import sys

src = os.environ.get("SRC") or (sys.argv[1] if len(sys.argv) > 1 else "")
if not src:
    sys.exit("FATAL: SRC not set")


def read(rel):
    p = os.path.join(src, rel)
    if not os.path.exists(p):
        sys.exit("FATAL: %s missing" % rel)
    return p, open(p, encoding="utf-8").read()


# (a) selinux cred split ------------------------------------------------------
p, s = read("security/selinux/hooks.c")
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
    sys.exit("FATAL: hooks.c anchor not found")

# (b) task_mmu 6.18 refactor --------------------------------------------------
p, s = read("fs/proc/task_mmu.c")

s, n = re.subn(
    r"#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n"
    r"\t\tif \(SUSFS_IS_INODE_OPEN_REDIRECT\(inode\)\) \{.*?\n"
    r"#endif // #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n",
    "",
    s,
    flags=re.S,
)
print("task_mmu.c: dropped open_redirect maps block x%d" % n)

s, n2 = re.subn(
    r"#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
    r"\t\tif \(vma->vm_file && SUSFS_IS_INODE_SUS_MAP\(file_inode\(vma->vm_file\)\)\)\n"
    r"\t\t\tgoto bypass_orig_flow;\n"
    r"#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n",
    "",
    s,
)
print("task_mmu.c: dropped smaps goto x%d" % n2)

s, n3 = re.subn(
    r"#ifdef CONFIG_KSU_SUSFS_SUS_MAP\nbypass_orig_flow:\n"
    r"#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n",
    "",
    s,
)
print("task_mmu.c: dropped smaps label x%d" % n3)

if n + n2 + n3 == 0:
    print("task_mmu.c: already adapted")
else:
    open(p, "w", encoding="utf-8").write(s)

print("6.18 adaptations done")
