#!/usr/bin/env bash
# apply-susfs-6.18.sh — 把 simonpunk/susfs4ksu (gki-android16-6.12) 的 SUSFS 移植到
# hqqian/alioth-ack618 所用的 psyche ACK 6.18 内核树（Redmi K40 / alioth）。
#
# 上游没有 6.18 分支，最高是 gki-android16-6.12。本地在 psyche@3d76c57d 上实测：
# 138 个 hunk 中 133 个可直接或 fuzz 应用，5 处冲突需 6.18 人工适配
# （fs/namespace.c x2、fs/stat.c x2、scripts/kallsyms.c x1），另有 2 处 fuzz 造成的
# 错位需纠正（kallsyms 选项行被插到 main() 之后、link-vmlinux 的 kallsymopt 顺序反了）。
# 幂等：可在干净 checkout 上重复执行。
set -euo pipefail

SRC="${SRC:?SRC must point to the ACK 6.18 kernel tree}"
REPO="${REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
REF="gki-android16-6.12"
RAW="https://gitlab.com/simonpunk/susfs4ksu/-/raw/$REF/kernel_patches"

if grep -qs 'susfs_add_sus_path' "$SRC/fs/susfs.c" 2>/dev/null \
   && grep -qs 'CONFIG_KSU_SUSFS_SUS_MOUNT' "$SRC/fs/namespace.c" 2>/dev/null; then
  echo "== susfs: already integrated, skipping =="
else
  echo "== susfs: fetch upstream sources ($REF) =="
  curl -sfL "$RAW/fs/susfs.c"                 -o "$SRC/fs/susfs.c"
  mkdir -p "$SRC/include/linux"
  curl -sfL "$RAW/include/linux/susfs.h"      -o "$SRC/include/linux/susfs.h"
  curl -sfL "$RAW/include/linux/susfs_def.h"  -o "$SRC/include/linux/susfs_def.h"
  curl -sfL "$RAW/50_add_susfs_in_$REF.patch" -o /tmp/susfs-6.12.patch

  echo "== susfs: apply main patch (fuzz=3; 5 hunks are expected to fail) =="
  if ! (cd "$SRC" && patch -p1 --fuzz=3 --no-backup-if-mismatch < /tmp/susfs-6.12.patch); then
    echo "   (expected) patch reported rejects; 6.18 hand-fixes follow"
  fi
  find "$SRC" -name '*.rej' -delete
  find "$SRC" -name '*.orig' -delete

  echo "== susfs: 6.18 hand-fixes =="
  python3 - "$SRC" <<'PY'
import os, sys
src = sys.argv[1]

def fix(rel, pairs):
    p = os.path.join(src, rel)
    s = open(p, encoding="utf-8").read()
    for old, new, tag in pairs:
        if old in s:
            s = s.replace(old, new, 1); print("  %s: %s patched" % (rel, tag))
        elif new in s:
            print("  %s: %s already present" % (rel, tag))
        else:
            raise SystemExit("FATAL: %s: anchor not found for %s" % (rel, tag))
    open(p, "w", encoding="utf-8").write(s)

# 1) scripts/kallsyms.c —— 变量声明 + usage 串 + 纠正 fuzz 错位的选项行
fix("scripts/kallsyms.c", [
 ("static unsigned char best_table_len[256];\n",
  "static unsigned char best_table_len[256];\n\nstatic int ksu_susfs_symbol_hide;\n",
  "hide-flag declaration"),
 ('fprintf(stderr, "Usage: kallsyms [--all-symbols] in.map > out.S\\n");',
  'fprintf(stderr, "Usage: kallsyms [--all-symbols] [--ksu-susfs-symbol-hide] in.map > out.S\\n");',
  "usage string"),
 ("\treturn 0;\n}\n\t\t\t{\"ksu-susfs-symbol-hide\",  no_argument, &ksu_susfs_symbol_hide,     1},\n",
  "\treturn 0;\n}\n", "drop dangling option row"),
 ("\t\t\t{\"all-symbols\",     no_argument, &all_symbols,     1},\n\t\t\t{},\n",
  "\t\t\t{\"all-symbols\",     no_argument, &all_symbols,     1},\n"
  "\t\t\t{\"ksu-susfs-symbol-hide\",  no_argument, &ksu_susfs_symbol_hide,     1},\n"
  "\t\t\t{},\n", "insert option row into long_options"),
])

# 2) fs/namespace.c —— mnt_alloc_group_id / vfs_create_mount
fix("fs/namespace.c", [
 ("static int mnt_alloc_group_id(struct mount *mnt)\n{\n\tint res = ida_alloc_min(&mnt_group_ida, 1, GFP_KERNEL);\n",
  "static int mnt_alloc_group_id(struct mount *mnt)\n{\n"
  "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
  "\tint res;\n\n"
  "\tif (susfs_is_current_ksu_domain()) {\n"
  "\t\tres = ida_alloc_min(&mnt_group_ida, DEFAULT_KSU_MNT_GROUP_ID, GFP_KERNEL);\n"
  "\t\tgoto bypass_orig_flow;\n\t}\n\n"
  "\tres = ida_alloc_min(&mnt_group_ida, 1, GFP_KERNEL);\n"
  "bypass_orig_flow:\n"
  "#else\n"
  "\tint res = ida_alloc_min(&mnt_group_ida, 1, GFP_KERNEL);\n"
  "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n",
  "mnt_alloc_group_id"),
 ("struct vfsmount *vfs_create_mount(struct fs_context *fc)\n{\n\tstruct mount *mnt;\n\n\tif (!fc->root)\n\t\treturn ERR_PTR(-EINVAL);\n\n\tmnt = alloc_vfsmnt(fc->source);\n",
  "struct vfsmount *vfs_create_mount(struct fs_context *fc)\n{\n\tstruct mount *mnt;\n\n\tif (!fc->root)\n\t\treturn ERR_PTR(-EINVAL);\n\n"
  "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
  "\tif (static_branch_unlikely(&susfs_is_sdcard_android_data_not_decrypted)) {\n"
  "\t\tif (susfs_is_current_ksu_domain()) {\n"
  "\t\t\tmnt = susfs_alloc_non_unshare_ksu_vfsmnt(fc->source ?: \"none\");\n"
  "\t\t\tgoto bypass_orig_flow;\n\t\t}\n\t}\n"
  "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n\n"
  "\tmnt = alloc_vfsmnt(fc->source);\n"
  "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
  "bypass_orig_flow:\n"
  "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n",
  "vfs_create_mount"),
])

# 3) fs/stat.c —— include、extern、vfs_getattr_nosec 的 SUS_KSTAT、错位的 fstat hook
fix("fs/stat.c", [
 ("#include <linux/iversion.h>\n",
  "#include <linux/iversion.h>\n\n#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs_def.h>\n#endif // #ifdef CONFIG_KSU_SUSFS\n",
  "include susfs_def.h"),
 ('#include "internal.h"\n#include "mount.h"\n',
  '#include "internal.h"\n#include "mount.h"\n\n'
  "#ifdef CONFIG_KSU_SUSFS\n"
  "extern struct static_key_true ksu_is_init_rc_hook_enabled;\n"
  "extern void ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr);\n"
  "extern struct static_key_true ksu_su_compat_enabled;\n"
  "extern bool __ksu_is_allow_uid_for_current(uid_t uid);\n"
  "extern int ksu_handle_stat(int *dfd, struct filename **filename, int *flags);\n"
  "#endif // #ifdef CONFIG_KSU_SUSFS\n"
  "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
  "extern bool susfs_is_inode_sus_kstat(struct inode *inode, bool *out_is_fuse);\n"
  "extern void susfs_sus_kstat_spoof_generic_fillattr(struct inode *inode, struct kstat *stat, u32 result_mask);\n"
  "extern u64 susfs_get_non_sus_mnt_id_unique_from_mnt(struct mount *orig_mnt);\n"
  "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n",
  "extern declarations"),
 ("\tidmap = mnt_idmap(path->mnt);\n\tif (inode->i_op->getattr) {\n\t\tint ret;\n\n\t\tret = inode->i_op->getattr(idmap, path, stat, request_mask,\n\t\t\t\tquery_flags);\n\t\tif (ret)\n\t\t\treturn ret;\n\t} else {\n\t\tgeneric_fillattr(idmap, request_mask, inode, stat);\n\t}\n",
  "\tidmap = mnt_idmap(path->mnt);\n"
  "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
  "\tif (susfs_is_current_app_uid()) {\n"
  "\t\tbool is_fuse = false;\n\n"
  "\t\tif (susfs_is_inode_sus_kstat(inode, &is_fuse)) {\n"
  "\t\t\tstat->mnt_id = real_mount(path->mnt)->mnt_id;\n"
  "\t\t\tif (is_fuse)\n"
  "\t\t\t\tstat->result_mask |= STATX_SUS_KSTAT_FUSE;\n"
  "\t\t\telse\n"
  "\t\t\t\tstat->result_mask |= STATX_SUS_KSTAT;\n"
  "\t\t}\n\t}\n"
  "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
  "\tif (inode->i_op->getattr) {\n\t\tint ret;\n\n"
  "\t\tret = inode->i_op->getattr(idmap, path, stat, request_mask,\n\t\t\t\tquery_flags);\n"
  "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
  "\t\tif (!ret) {\n"
  "\t\t\tif (stat->result_mask & STATX_SUS_KSTAT)\n"
  "\t\t\t\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT);\n"
  "\t\t\tif (stat->result_mask & STATX_SUS_KSTAT_FUSE)\n"
  "\t\t\t\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT_FUSE);\n"
  "\t\t}\n"
  "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
  "\t\tif (ret)\n\t\t\treturn ret;\n"
  "\t} else {\n\t\tgeneric_fillattr(idmap, request_mask, inode, stat);\n"
  "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
  "\t\tif (stat->result_mask & STATX_SUS_KSTAT)\n"
  "\t\t\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT);\n"
  "\t\tif (stat->result_mask & STATX_SUS_KSTAT_FUSE)\n"
  "\t\t\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT_FUSE);\n"
  "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
  "\t}\n",
  "vfs_getattr_nosec SUS_KSTAT"),
 ("\treturn 0;\n#ifdef CONFIG_KSU_SUSFS\n\tif (static_branch_unlikely(&ksu_is_init_rc_hook_enabled))\n\t\tksu_handle_vfs_fstat(fd, &stat->size);\n#endif // #ifdef CONFIG_KSU_SUSFS\n}\nEXPORT_SYMBOL(vfs_getattr_nosec);\n",
  "\treturn 0;\n}\nEXPORT_SYMBOL(vfs_getattr_nosec);\n",
  "drop misplaced fstat hook in vfs_getattr_nosec"),
 ("int vfs_fstat(int fd, struct kstat *stat)\n{\n\tCLASS(fd_raw, f)(fd);\n\tif (fd_empty(f))\n\t\treturn -EBADF;\n\treturn vfs_getattr(&fd_file(f)->f_path, stat, STATX_BASIC_STATS, 0);\n}\n",
  "int vfs_fstat(int fd, struct kstat *stat)\n{\n\tCLASS(fd_raw, f)(fd);\n\tint ret;\n\n"
  "\tif (fd_empty(f))\n\t\treturn -EBADF;\n"
  "\tret = vfs_getattr(&fd_file(f)->f_path, stat, STATX_BASIC_STATS, 0);\n"
  "#ifdef CONFIG_KSU_SUSFS\n"
  "\tif (!ret && static_branch_unlikely(&ksu_is_init_rc_hook_enabled))\n"
  "\t\tksu_handle_vfs_fstat(fd, &stat->size);\n"
  "#endif // #ifdef CONFIG_KSU_SUSFS\n"
  "\treturn ret;\n}\n",
  "vfs_fstat hook"),
])

# 4) scripts/link-vmlinux.sh —— --ksu-susfs-symbol-hide 必须传进 kallsyms 调用
fix("scripts/link-vmlinux.sh", [
 ("\tscripts/kallsyms ${kallsymopt} \"${1}\" > \"${2}.S\"\n\n\tinfo AS \"${2}.o\"\n"
  "\tif is_enabled CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS; then\n"
  "\t\tkallsymopt=\"${kallsymopt} --ksu-susfs-symbol-hide\"\n\tfi\n",
  "\tif is_enabled CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS; then\n"
  "\t\tkallsymopt=\"${kallsymopt} --ksu-susfs-symbol-hide\"\n\tfi\n"
  "\tscripts/kallsyms ${kallsymopt} \"${1}\" > \"${2}.S\"\n\n\tinfo AS \"${2}.o\"\n",
  "reorder kallsymopt before kallsyms call"),
])

print("  hand-fixes done")
PY
fi

# CI 侧接线：build-ci.sh 的 =y 校验清单里 CONFIG_KSU_TRACEPOINT_HOOK 与 CONFIG_KSU_SUSFS
# 是同一个 choice（互斥），这里把校验项同步换成 SUSFS（幂等，仅改工作区文件）。
BC="$REPO/scripts/build-ci.sh"
if [ -f "$BC" ]; then
  sed -i 's/CONFIG_KSU CONFIG_KSU_TRACEPOINT_HOOK /CONFIG_KSU CONFIG_KSU_SUSFS /' "$BC"
  grep -q 'CONFIG_KSU CONFIG_KSU_SUSFS ' "$BC" && echo "== susfs: build-ci.sh check list switched to CONFIG_KSU_SUSFS =="
fi

echo "== susfs: switch KSU hooking method to SUSFS Inline Hook in fragment =="
FRAG="$REPO/alioth-ack618.fragment"
if ! grep -qs '^CONFIG_KSU_SUSFS=y' "$FRAG"; then
  sed -i 's/^CONFIG_KSU_TRACEPOINT_HOOK=y$/# CONFIG_KSU_TRACEPOINT_HOOK is not set/' "$FRAG"
  cat >> "$FRAG" <<'EOF'

# ---- SUSFS Inline Hook (BakaSU choice "KernelSU Hooking Method") ----
# 三者互斥（KSU_TRACEPOINT_HOOK / KSU_MANUAL_HOOK / KSU_SUSFS），这里选 SUSFS。
# CONFIG_KSU_TRACEPOINT_HOOK 已在上方置为 not set。
CONFIG_KSU_SUSFS=y
CONFIG_KSU_SUSFS_SUS_PATH=y
CONFIG_KSU_SUSFS_SUS_MOUNT=y
CONFIG_KSU_SUSFS_SUS_KSTAT=y
CONFIG_KSU_SUSFS_SPOOF_UNAME=y
CONFIG_KSU_SUSFS_ENABLE_LOG=y
CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y
CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG=y
CONFIG_KSU_SUSFS_OPEN_REDIRECT=y
CONFIG_KSU_SUSFS_SUS_MAP=y
CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER=y
EOF
fi

echo "== susfs: sanity checks =="
for f in "$SRC/fs/susfs.c" "$SRC/include/linux/susfs.h" "$SRC/include/linux/susfs_def.h"; do
  [ -s "$f" ] || { echo "FATAL: $f missing/empty"; exit 1; }
done
grep -q 'obj-$(CONFIG_KSU_SUSFS) += susfs.o' "$SRC/fs/Makefile" \
  || { echo "FATAL: fs/Makefile lacks susfs.o rule"; exit 1; }
grep -q 'CONFIG_KSU_SUSFS_SUS_MOUNT' "$SRC/fs/namespace.c" \
  || { echo "FATAL: fs/namespace.c not patched"; exit 1; }
grep -q 'STATX_SUS_KSTAT' "$SRC/fs/stat.c" \
  || { echo "FATAL: fs/stat.c not patched"; exit 1; }
echo "== susfs: integration OK =="
