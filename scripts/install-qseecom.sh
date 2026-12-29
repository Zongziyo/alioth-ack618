#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="${SRC:?SRC must point to ACK 6.18 kernel tree}"

echo "=== Installing QSEECOM headers ==="
mkdir -p "$SRC/include/uapi/linux" "$SRC/include/linux" "$SRC/include/misc" "$SRC/include/soc/qcom"
cp "$REPO_ROOT/drivers/qseecom/uapi_qseecom.h" "$SRC/include/uapi/linux/qseecom.h"
cp "$REPO_ROOT/drivers/qseecom/uapi_qseecom.h" "$SRC/include/linux/qseecom.h"
cp "$REPO_ROOT/drivers/qseecom/qseecom_kernel.h" "$SRC/include/misc/qseecom_kernel.h"
cp "$REPO_ROOT/drivers/qseecom/qseecomi.h" "$SRC/include/soc/qcom/qseecomi.h"
cp "$REPO_ROOT/drivers/qseecom/qseecom_scm.h" "$SRC/include/soc/qcom/qseecom_scm.h"
cp "$REPO_ROOT/drivers/qseecom/qtee_shmbridge.h" "$SRC/include/linux/qtee_shmbridge.h"

# Minimal secure_buffer.h stub for qtee_shmbridge.h
cat << 'EOF' > "$SRC/include/soc/qcom/secure_buffer.h"
/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __QCOM_SECURE_BUFFER_H__
#define __QCOM_SECURE_BUFFER_H__
#define VMID_HLOS 0x3
#define VMID_CP_TOUCH 0x8
#define VMID_CP_BITSTREAM 0x9
#define VMID_CP_PIXEL 0xA
#define VMID_CP_NON_PIXEL 0xB
#define VMID_CP_CAMERA 0xD
#define VMID_HLOS_FREE 0xE
#define VMID_MSS_MSA 0xF
#define VMID_CP_SEC_DISPLAY 0x11
#define VMID_CP_APP 0x12
#define VMID_WLAN 0x18
#define VMID_WLAN_CE 0x19
#define VMID_INVAL -1
#define PERM_READ 0x4
#define PERM_WRITE 0x2
#define PERM_EXEC 0x1
#endif
EOF

echo "=== Exporting qcom_scm_qseecom_call from qcom_scm.c ==="
if ! grep -q "qcom_scm_get_qseecom_tzmem_pool" "$SRC/drivers/firmware/qcom/qcom_scm.c"; then
  cat << 'EOF' >> "$SRC/drivers/firmware/qcom/qcom_scm.c"

/* --- Exported helpers for alioth ACK 6.18 QSEECOM driver --- */
#include <soc/qcom/qseecom_scm.h>

struct qcom_tzmem_pool *qcom_scm_get_qseecom_tzmem_pool(void)
{
	return __scm ? __scm->mempool : NULL;
}
EXPORT_SYMBOL_GPL(qcom_scm_get_qseecom_tzmem_pool);

struct device *qcom_scm_get_device(void)
{
	return __scm ? __scm->dev : NULL;
}
EXPORT_SYMBOL_GPL(qcom_scm_get_device);

int qcom_scm_qseecom_call(u32 cmd_id, struct qseecom_scm_desc *qdesc, bool retry)
{
	struct qcom_scm_desc desc = {0};
	struct qcom_scm_res res = {0};
	int ret, i;

	if (!__scm || !qdesc)
		return -ENODEV;

	desc.owner = (cmd_id >> 24) & 0x3f;
	desc.svc = (cmd_id >> 8) & 0xff;
	desc.cmd = cmd_id & 0xff;
	desc.arginfo = qdesc->arginfo;
	for (i = 0; i < MAX_QCOM_SCM_ARGS; i++)
		desc.args[i] = qdesc->args[i];

	ret = qcom_scm_call(__scm->dev, &desc, &res);
	for (i = 0; i < MAX_QCOM_SCM_RETS; i++)
		qdesc->ret[i] = res.result[i];
	return ret;
}
EXPORT_SYMBOL_GPL(qcom_scm_qseecom_call);
EOF
fi

echo "=== Installing QSEECOM + shmbridge + ion_compat sources ==="
cp "$REPO_ROOT/drivers/qseecom/qseecom.c" "$SRC/drivers/misc/qseecom.c"
cat << 'EOF' > "$SRC/drivers/misc/compat_qseecom.h"
/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __COMPAT_QSEECOM_H_
#define __COMPAT_QSEECOM_H_
#include <linux/fs.h>
static inline long compat_qseecom_ioctl(struct file *file, unsigned int cmd,
					unsigned long arg)
{
	return -ENOTTY;
}
#endif
EOF
cp "$REPO_ROOT/drivers/qseecom/qtee_shmbridge_ack618.c" "$SRC/drivers/misc/qtee_shmbridge_ack618.c"
cp "$REPO_ROOT/drivers/qseecom/ion_compat.c" "$SRC/drivers/misc/ion_compat.c"

python3 "$REPO_ROOT/scripts/adapt-qseecom-618.py" "$SRC/drivers/misc/qseecom.c"

if ! grep -q "qtee_shmbridge_ack618.o" "$SRC/drivers/misc/Makefile"; then
  cat << 'EOF' >> "$SRC/drivers/misc/Makefile"
obj-$(CONFIG_QCOM_SCM) += qtee_shmbridge_ack618.o
obj-$(CONFIG_QCOM_SCM) += ion_compat.o
obj-$(CONFIG_QCOM_SCM) += qseecom.o
EOF
fi
echo "=== QSEECOM install complete ==="

echo "=== Installing per-UID uname()/proc-version spoof (SUSFS-equivalent) ==="
cat << 'ALIOTH_HDR' > "$SRC/include/linux/alioth_uts_spoof.h"
/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_ALIOTH_UTS_SPOOF_H
#define _LINUX_ALIOTH_UTS_SPOOF_H
#include <asm/current.h>
#include <linux/cred.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/utsname.h>
#define ALIOTH_SPOOF_UID_MIN 10000
#define ALIOTH_SPOOF_RELEASE "4.19.157-perf"
#define ALIOTH_SPOOF_VERSION "#1 SMP PREEMPT Mon Nov 4 12:00:00 UTC 2024"
static inline bool alioth_uts_spoof_wanted(void)
{
	return current_uid().val >= ALIOTH_SPOOF_UID_MIN;
}
static inline void alioth_uts_spoof(struct new_utsname *u)
{
	strscpy(u->release, ALIOTH_SPOOF_RELEASE, sizeof(u->release));
	strscpy(u->version, ALIOTH_SPOOF_VERSION, sizeof(u->version));
}
#endif
ALIOTH_HDR

cat << 'ALIOTH_VER' > "$SRC/fs/proc/version.c"
// SPDX-License-Identifier: GPL-2.0
#include <linux/alioth_uts_spoof.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/utsname.h>
#include "internal.h"

static int version_proc_show(struct seq_file *m, void *v)
{
	const struct new_utsname *u = utsname();

	if (alioth_uts_spoof_wanted()) {
		seq_printf(m, "Linux version %s (builder@buildhost) (gcc version 4.9.x 20150123 (prerelease) (GCC) ) %s\n",
			   ALIOTH_SPOOF_RELEASE, ALIOTH_SPOOF_VERSION);
		return 0;
	}
	seq_printf(m, linux_proc_banner, u->sysname, u->release, u->version);
	return 0;
}

static int __init proc_version_init(void)
{
	struct proc_dir_entry *pde;

	pde = proc_create_single("version", 0, NULL, version_proc_show);
	pde_make_permanent(pde);
	return 0;
}
fs_initcall(proc_version_init);
ALIOTH_VER

python3 - "$SRC/kernel/sys.c" << 'ALIOTH_SYS'
import sys
from pathlib import Path
p = Path(sys.argv[1])
s = p.read_text(encoding="utf-8")
OLD = "\tdown_read(&uts_sem);\n\tmemcpy(&tmp, utsname(), sizeof(tmp));\n\tup_read(&uts_sem);\n\tif (copy_to_user(name, &tmp, sizeof(tmp)))\n"
NEW = "\tdown_read(&uts_sem);\n\tmemcpy(&tmp, utsname(), sizeof(tmp));\n\tup_read(&uts_sem);\n\tif (alioth_uts_spoof_wanted())\n\t\talioth_uts_spoof(&tmp);\n\tif (copy_to_user(name, &tmp, sizeof(tmp)))\n"
if "alioth_uts_spoof.h" not in s:
    for anchor in ("#include <linux/syscalls.h>\n", "#include <linux/sys.h>\n"):
        if anchor in s:
            s = s.replace(anchor, anchor + "#include <linux/alioth_uts_spoof.h>\n", 1)
            break
    else:
        sys.exit("ERROR: no include anchor in kernel/sys.c")
if "alioth_uts_spoof_wanted" not in s:
    i = s.find("SYSCALL_DEFINE1(newuname, struct new_utsname __user *, name)")
    if i < 0:
        sys.exit("ERROR: newuname not found in kernel/sys.c")
    head, tail = s[:i], s[i:]
    if OLD not in tail:
        sys.exit("ERROR: newuname body unexpected in kernel/sys.c")
    s = head + tail.replace(OLD, NEW, 1)
p.write_text(s, encoding="utf-8", newline="\n")
print("patched uname() for per-uid spoof")
ALIOTH_SYS
