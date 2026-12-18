// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2026 Symantas
//
// Chatty's kernel guard: an eBPF LSM program, run by the kernel in ring 0.
//
// The kernel accepts LSM programs only under a GPL-compatible licence, so this
// one file is under GPL-2.0-only (for the rest of Chatty, all rights are
// reserved: see LICENSE). Build it with `bpf/build.sh`; Chatty embeds the result.
//
// What it does, once `chatty guard install` has loaded it (with your consent,
// as root):
//
//   * ptrace_access_check: no other process, root included, may debug a Chatty
//     process or read or write its memory. That one LSM hook covers ptrace
//     attach, /proc/<pid>/mem, process_vm_readv/writev, pidfd_getfd, perf on
//     the process, and /proc/<pid>/{maps,environ,...}.
//   * ptrace_traceme: a Chatty process may not ask to be traced by its parent.
//   * task_prctl: a harmless question any Chatty process can ask the kernel,
//     "am I protected?", and the one way the loader enrols Chatty's binary.
//
// "A Chatty process" is any process whose executable is a file the loader
// enrolled (by device and inode, as the kernel itself sees them), so every
// Chatty you run is covered from its first instruction, with no window in
// which it is unprotected and nothing to register at start-up.
//
// Each refusal is recorded (who, whom, when) for `chatty guard status`.

typedef unsigned char __u8;
typedef unsigned int __u32;
typedef int __s32;
typedef unsigned long long __u64;
typedef long long __s64;

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int(*name)[val]
#define __type(name, val) typeof(val) *name

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_ANY 0

#define EPERM 1
#define ENOSYS 38
#define ESTALE 116

// prctl(CHATTY_PRCTL, op): ops a Chatty process may use. The answers are all
// errno values, so none can be mistaken for a prctl the kernel ran; a kernel
// without the guard answers EINVAL, as for any prctl it does not know.
#define CHATTY_PRCTL 0x43485459 // "CHTY"
#define CHATTY_QUERY 1          // EALREADY: protected; ESTALE: guard loaded, this program not protected
#define CHATTY_ENROLL 2         // protect the caller's own executable (loader only): EALREADY, or EPERM
#define EALREADY 114

// What an LSM program returns from task_prctl for "not mine, carry on".
#define PRCTL_PASS (-ENOSYS)
#define PTRACE_MODE_ATTACH 0x02

#define EVENTS 32
#define KIND_PTRACE 1
#define KIND_TRACEME 2

// Helpers, by their stable numbers in the kernel's UAPI.
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_get_current_comm)(void *buf, __u32 size) = (void *)16;
static struct task_struct *(*bpf_get_current_task_btf)(void) = (void *)158;

// Only the fields we read. preserve_access_index makes these CO-RE relocations:
// the loader fixes each offset against the running kernel's BTF, so one build
// works on every kernel with BPF LSM.
struct super_block {
	__u32 s_dev;
} __attribute__((preserve_access_index));

struct inode {
	unsigned long i_ino;
	struct super_block *i_sb;
} __attribute__((preserve_access_index));

struct file {
	struct inode *f_inode;
} __attribute__((preserve_access_index));

struct mm_struct {
	struct file *exe_file;
} __attribute__((preserve_access_index));

struct task_struct {
	__s32 pid;
	__s32 tgid;
	struct mm_struct *mm;
} __attribute__((preserve_access_index));

struct exe_id {
	__u64 dev;
	__u64 ino;
};

struct config {
	__u64 enroll_tgid; // the loader, while it enrols; 0 otherwise
	__u64 cursor;      // next slot in events
	__u64 denied;      // refusals since load
};

struct event {
	__u64 time_ns; // CLOCK_MONOTONIC (boot time, without suspend)
	__u64 attacker_tgid;
	__u64 target_tgid;
	__u32 kind;
	__u32 mode;
	char comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16);
	__type(key, struct exe_id);
	__type(value, __u32);
} protected SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct config);
} config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, EVENTS);
	__type(key, __u32);
	__type(value, struct event);
} events SEC(".maps");

// The executable of `task`, as the kernel sees it. Kernel threads and exiting
// tasks have no mm: they are never Chatty.
static __attribute__((always_inline)) int exe_of(struct task_struct *task, struct exe_id *id)
{
	struct mm_struct *mm = task->mm;
	if (!mm)
		return 0;
	struct file *exe = mm->exe_file;
	if (!exe)
		return 0;
	struct inode *inode = exe->f_inode;
	if (!inode)
		return 0;
	struct super_block *sb = inode->i_sb;
	if (!sb)
		return 0;
	id->dev = sb->s_dev;
	id->ino = inode->i_ino;
	return 1;
}

static __attribute__((always_inline)) int is_protected(struct task_struct *task)
{
	struct exe_id id = {};
	if (!exe_of(task, &id))
		return 0;
	return bpf_map_lookup_elem(&protected, &id) != 0;
}

static __attribute__((always_inline)) void record(__u32 kind, __u32 mode, __u64 target_tgid)
{
	__u32 zero = 0;
	struct config *cfg = bpf_map_lookup_elem(&config, &zero);
	if (!cfg)
		return;
	__sync_fetch_and_add(&cfg->denied, 1);
	__u32 slot = __sync_fetch_and_add(&cfg->cursor, 1) % EVENTS;
	struct event *e = bpf_map_lookup_elem(&events, &slot);
	if (!e)
		return;
	e->time_ns = bpf_ktime_get_ns();
	e->attacker_tgid = bpf_get_current_pid_tgid() >> 32;
	e->target_tgid = target_tgid;
	e->kind = kind;
	e->mode = mode;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
}

// --- the decisions ----------------------------------------------------------------
//
// Kept apart from the hooks, so `bpf/check.sh` can run exactly this code on
// kernels that refuse LSM programs (see the end of the file).

// int ptrace_access_check(struct task_struct *child, unsigned int mode):
// every way to read, write or debug another process's memory asks this.
static __attribute__((always_inline)) int decide_ptrace_access(struct task_struct *child, __u32 mode)
{
	if (!is_protected(child))
		return 0;
	__u64 tgid = child->tgid;
	if ((bpf_get_current_pid_tgid() >> 32) == tgid)
		return 0; // a process may always look at itself
	record(KIND_PTRACE, mode, tgid);
	return -EPERM;
}

// int ptrace_traceme(struct task_struct *parent): the caller asks its parent to trace it.
static __attribute__((always_inline)) int decide_traceme(void)
{
	if (!is_protected(bpf_get_current_task_btf()))
		return 0;
	record(KIND_TRACEME, 0, bpf_get_current_pid_tgid() >> 32);
	return -EPERM;
}

// int task_prctl(int option, unsigned long arg2, ...)
static __attribute__((always_inline)) int decide_prctl(int option, __u64 op)
{
	if (option != CHATTY_PRCTL)
		return PRCTL_PASS;
	struct task_struct *self = bpf_get_current_task_btf();
	if (op == CHATTY_QUERY)
		return is_protected(self) ? -EALREADY : -ESTALE;
	if (op == CHATTY_ENROLL) {
		__u32 zero = 0;
		struct config *cfg = bpf_map_lookup_elem(&config, &zero);
		__u64 tgid = bpf_get_current_pid_tgid() >> 32;
		// Only the loader may enrol, while it holds the window it opened as root.
		if (!cfg || cfg->enroll_tgid == 0 || cfg->enroll_tgid != tgid)
			return -EPERM;
		struct exe_id id = {};
		if (!exe_of(self, &id))
			return -EPERM;
		__u32 on = 1;
		return bpf_map_update_elem(&protected, &id, &on, BPF_ANY) ? -EPERM : -EALREADY;
	}
	return PRCTL_PASS;
}

// --- the hooks --------------------------------------------------------------------
//
// LSM programs get their hook's arguments as an array of 64-bit words.

SEC("lsm/ptrace_access_check")
int chatty_ptrace_access_check(__u64 *ctx)
{
	return decide_ptrace_access((struct task_struct *)ctx[0], (__u32)ctx[1]);
}

SEC("lsm/ptrace_traceme")
int chatty_ptrace_traceme(__u64 *ctx)
{
	return decide_traceme();
}

SEC("lsm/task_prctl")
int chatty_task_prctl(__u64 *ctx)
{
	return decide_prctl((int)ctx[0], ctx[1]);
}

#ifdef CHATTY_GUARD_CHECK
// --- test build only (bpf/check.sh) -----------------------------------------------
//
// Some kernels refuse LSM programs (BPF LSM not in lsm=, or a sandbox forbids
// them) yet allow BTF tracepoints. There this runs the decisions above on the
// real system calls that reach the hooks, and notes each verdict instead of
// enforcing it: it tests the code the kernel would run, its CO-RE relocations
// and the verifier's acceptance; not enforcement, which is the kernel's own.
// x86-64 system call numbers.

struct pt_regs {
	unsigned long di;
	unsigned long si;
} __attribute__((preserve_access_index));

struct verdict {
	__s64 last;
	__u64 count;
};

#define VERDICT_PRCTL 0
#define VERDICT_PTRACE 1
#define VERDICT_VM_READ 2

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 3);
	__type(key, __u32);
	__type(value, struct verdict);
} verdicts SEC(".maps");

extern struct task_struct *bpf_task_from_pid(__s32 pid) __attribute__((section(".ksyms")));
extern void bpf_task_release(struct task_struct *p) __attribute__((section(".ksyms")));

static __attribute__((always_inline)) void note(__u32 slot, int verdict)
{
	struct verdict *v = bpf_map_lookup_elem(&verdicts, &slot);
	if (!v)
		return;
	v->last = verdict;
	__sync_fetch_and_add(&v->count, 1);
}

static __attribute__((always_inline)) void check_access(__u32 slot, __s32 pid)
{
	struct task_struct *child = bpf_task_from_pid(pid);
	if (!child)
		return;
	int verdict = decide_ptrace_access(child, PTRACE_MODE_ATTACH);
	bpf_task_release(child);
	if (verdict || slot == VERDICT_VM_READ)
		note(slot, verdict);
}

SEC("tp_btf/sys_enter")
int chatty_check_sys_enter(__u64 *ctx)
{
	struct pt_regs *regs = (struct pt_regs *)ctx[0];
	long id = (long)ctx[1];
	if (id == 157) { // prctl(option, arg2, ...)
		int option = (int)regs->di;
		if (option == CHATTY_PRCTL)
			note(VERDICT_PRCTL, decide_prctl(option, regs->si));
	} else if (id == 101) { // ptrace(request, pid, ...)
		check_access(VERDICT_PTRACE, (__s32)regs->si);
	} else if (id == 310) { // process_vm_readv(pid, ...)
		check_access(VERDICT_VM_READ, (__s32)regs->di);
	}
	return 0;
}
#endif

char LICENSE[] SEC("license") = "GPL";
