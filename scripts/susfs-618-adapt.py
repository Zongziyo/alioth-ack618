#!/usr/bin/env python3
"""Adapt the SUSFS 6.12 patch output to ACK 6.18 kernel APIs.

Runs right after scripts/apply-susfs-6.18.sh in CI (needs SRC pointing at the
kernel tree).  Known 6.12 vs 6.18 / KSU-vs-BakaSU differences fixed here:

  1. security/selinux/hooks.c —— 6.18 把 cred 侧 sid 从
     struct task_security_struct 拆到 struct cred_security_struct，
     SUSFS 自带的 lsm_setattr 副本仍按 6.12 写法声明 tsec。
  2. fs/proc/task_mmu.c —— 6.12 的 open_redirect maps 名字伪装依赖
     __VM_NO_COMPAT / __fold_filemap_fixup_entry（6.18 已不存在，改用
     get_vma_name()）；smaps_rollup / pagemap 里的 bypass_orig_flow
     标签与 goto 在 6.18 的迭代器结构下不成立（其中一处被 fuzz 插进了
     块注释）。
  3. fs/open.c —— fuzz 把 SUSFS 往 access_override_creds() 里插的三行
     extern 声明放到了 return 语句之后（不可达位置），导致 do_faccessat()
     看不到 ksu_su_compat_enabled / ksu_handle_faccessat 的声明。
  4. fs/stat.c —— SUSFS 移植来的 vfs_fstat hook 引用 KernelSU 旧 API
     ksu_is_init_rc_hook_enabled / ksu_handle_vfs_fstat，BakaSU 已不再提供；
     SUSFS 自己的 kstat 伪装在 vfs_getattr_nosec 里已经覆盖 stat()，
     这里退回原生 vfs_fstat。

适配后的效果：sus_path / sus_mount / sus_kstat / spoof_uname / cmdline spoof /
symbol hide 全部保留；/proc/<pid>/maps 与 smaps 仍做 sus_map 隐藏与 kstat 的
dev/ino 伪装；仅 open_redirect 的 maps 名字改写丢失（openat 重定向与 readlink
伪装仍由 fs/open.c 钩子生效）。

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
    sys.exit("FATAL: hooks.c susfs_selinux_lsm_setattr anchor not found")

# (b) task_mmu 6.18 refactor --------------------------------------------------
p, s = read("fs/proc/task_mmu.c")
steps = [
    (r"#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n"
     r"\t\tif \(SUSFS_IS_INODE_OPEN_REDIRECT\(inode\)\) \{.*?\n"
     r"#endif // #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n",
     "open_redirect maps block"),
    (r"#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
     r"\t\tif \(vma->vm_file && SUSFS_IS_INODE_SUS_MAP\(file_inode\(vma->vm_file\)\)\)\n"
     r"\t\t\tgoto bypass_orig_flow;\n"
     r"#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n",
     "smaps goto"),
    (r"#ifdef CONFIG_KSU_SUSFS_SUS_MAP\nbypass_orig_flow:\n"
     r"#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n(?=\t+ \* +\S*\+)",
     "smaps label (in comment)"),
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

# (c) fs/open.c: misplaced extern block --------------------------------------
p, s = read("fs/open.c")
blk = ("#ifdef CONFIG_KSU_SUSFS\n"
       "extern struct static_key_true ksu_su_compat_enabled;\n"
       "extern bool __ksu_is_allow_uid_for_current(uid_t uid);\n"
       "extern int ksu_handle_faccessat(int *dfd, struct filename **filename, int *mode, int *__unused_flags);\n"
       "#endif\n")
stuck = "\treturn override_creds(override_cred);\n" + blk + "\n}"
clean = "\treturn override_creds(override_cred);\n}"
if stuck in s:
    s = s.replace(stuck, clean, 1)
    print("open.c: pulled extern block out of access_override_creds()")
if "extern int ksu_handle_faccessat(int *dfd, struct filename **filename" not in s:
    incl = "#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs_def.h>\n#endif\n"
    if incl not in s:
        sys.exit("FATAL: fs/open.c susfs include anchor not found")
    s = s.replace(incl, incl + blk, 1)
    print("open.c: extern decls hoisted below includes")
else:
    print("open.c: extern decls already in scope")
open(p, "w", encoding="utf-8").write(s)

# (d) fs/stat.c: drop KSU vfs_fstat hook (API gone in BakaSU) ------------------
p, s = read("fs/stat.c")
dropped = 0
for frag in (
    "extern struct static_key_true ksu_is_init_rc_hook_enabled;\n",
    "extern void ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr);\n",
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\tif (!ret && static_branch_unlikely(&ksu_is_init_rc_hook_enabled))\n"
    "\t\tksu_handle_vfs_fstat(fd, &stat->size);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n",
):
    if frag in s:
        s = s.replace(frag, "", 1)
        dropped += 1
print("stat.c: dropped %d stale KSU vfs_fstat pieces" % dropped)
if dropped:
    open(p, "w", encoding="utf-8").write(s)
else:
    print("stat.c: already adapted")

print("6.18 adaptations done")
