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
//     attach, /proc/<pid>/mem, process_vm_readv/writev, pidfd_getfd, and
//     /proc/<pid>/{maps,environ,...}.
//   * ptrace_traceme: a Chatty process may not ask to be traced by its parent.
//   * bprm_check_security, bprm_committed_creds: Chatty does not start in a
//     process that is already being debugged or profiled, because what was
//     attached before would stay attached. The first refuses to start it; the
//     second ends it, before its first instruction, if something got in since.
//   * perf_event_alloc, perf_event_read, perf_event_write: no other process may
//     profile a Chatty process. The kernel does not ask ptrace_access_check
//     about an administrator's perf, so these do. Nor may anyone profile a
//     whole processor in the ways that copy the stack or registers of
//     whatever runs there, or follow its stack, Chatty's included. Other
//     profiling is not affected.
//   * capable: closes the gap between perf_event_alloc and the moment the event
//     is attached, in which its target may have become Chatty.
//   * task_setrlimit, task_setscheduler, task_kill: no other process may lower a
//     Chatty process's limits, choose when its threads run, or halt it. Any
//     program of the same user could blind or starve Chatty's watchdog that way.
//     Ending Chatty stays possible: whoever may do that gets nothing from it.
//   * task_alloc: gives a Chatty process's new threads and children its label
//     (see `label` below).
//   * task_prctl: a harmless question any Chatty process can ask the kernel,
//     "am I protected?", and the one way the loader enrols Chatty's binary.
//
// "A Chatty process" is any process whose executable is a file the loader
// enrolled (by device and inode, as the kernel itself sees them), so every
// Chatty you run is covered from its first instruction, with no window in
// which it is unprotected and nothing to register at start-up.
//
// Each refusal is recorded (who, whom, when) for `chatty guard status`.
//
// Out of reach: whole-processor profiling that began before the guard was
// loaded, and whoever can run kernel code of their own (modules, other BPF
// programs, kernel probes).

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
#define BPF_MAP_TYPE_TASK_STORAGE 29
#define BPF_ANY 0
#define BPF_F_NO_PREALLOC (1U << 0)
#define BPF_LOCAL_STORAGE_GET_F_CREATE 1
#define BPF_F_RDONLY_PROG (1U << 7) // BPF programs may only read the map

#define EPERM 1
#define EBUSY 16
#define ENOSYS 38
#define ESTALE 116

// prctl(CHATTY_PRCTL, op): ops a Chatty process may use. The answers are all
// errno values, so none can be mistaken for a prctl the kernel ran; a kernel
// without the guard answers EINVAL, as for any prctl it does not know.
#define CHATTY_PRCTL 0x43485459 // "CHTY"
#define CHATTY_QUERY 1          // EALREADY: protected; ESTALE: guard loaded, this program not protected;
                                // EBUSY: protected, but already being debugged or profiled
#define CHATTY_ENROLL 2         // tell the loader the caller's own executable (loader only): EALREADY, or EPERM
#define EALREADY 114

// What an LSM program returns from task_prctl for "not mine, carry on".
#define PRCTL_PASS (-ENOSYS)
#define PTRACE_MODE_ATTACH 0x02
#define SIGKILL 9
#define SIGSTOP 19
#define SIGTSTP 20
#define SIGTTIN 21
#define SIGTTOU 22
#define CAP_SYS_ADMIN 21
#define CAP_PERFMON 38

// What a perf sample may hold of the interrupted program's own data.
#define PERF_SAMPLE_REGS_USER (1U << 12)
#define PERF_SAMPLE_STACK_USER (1U << 13)
#define PERF_SAMPLE_REGS_INTR (1U << 18)
#define PERF_COPIES_DATA (PERF_SAMPLE_REGS_USER | PERF_SAMPLE_STACK_USER | PERF_SAMPLE_REGS_INTR)
// The kernel follows the chain of saved frame pointers. In a program built
// without them, as Chatty is, it follows and copies whatever is there instead.
#define PERF_SAMPLE_CALLCHAIN (1U << 5)
#define PERF_EXCLUDE_CALLCHAIN_USER (1ULL << 22) // in the attr's flags, the word after read_format

#define EVENTS 32
#define KIND_PTRACE 1
#define KIND_TRACEME 2
#define KIND_START 3
#define KIND_PERF 4
#define KIND_PERF_CPU 5
#define KIND_LIMIT 6
#define KIND_SCHEDULER 7
#define KIND_HALT 8

struct task_struct;

// Helpers, by their stable numbers in the kernel's UAPI.
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_get_current_comm)(void *buf, __u32 size) = (void *)16;
static long (*bpf_probe_read_kernel)(void *to, __u32 size, const void *from) = (void *)113;
static void *(*bpf_task_storage_get)(void *map, struct task_struct *task, void *value, __u64 flags) = (void *)156;
static long (*bpf_task_storage_delete)(void *map, struct task_struct *task) = (void *)157;
static long (*bpf_send_signal)(__u32 sig) = (void *)109;
static struct task_struct *(*bpf_get_current_task_btf)(void) = (void *)158;

// Only the fields we read. preserve_access_index makes these CO-RE relocations:
// the loader fixes each offset against the running kernel's BTF, so one build
// works on every kernel with BPF LSM from Linux 5.11 on.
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

struct perf_event_context {
	int nr_events;
} __attribute__((preserve_access_index));

struct task_struct {
	__s32 pid;
	__s32 tgid;
	struct mm_struct *mm;
	struct task_struct *group_leader;
	unsigned int ptrace;
	struct perf_event_context *perf_event_ctxp; // since Linux 6.2
} __attribute__((preserve_access_index));

// The same struct before Linux 6.2 (what follows ___ is not part of the name):
// one context for hardware events and one for software events.
struct task_struct___before_6_2 {
	struct perf_event_context *perf_event_ctxp[2];
} __attribute__((preserve_access_index));

struct linux_binprm {
	struct file *file;
} __attribute__((preserve_access_index));

struct perf_event_attr {
	__u64 sample_type;
	__u64 read_format;
} __attribute__((preserve_access_index));

struct hw_perf_event {
	struct task_struct *target;
} __attribute__((preserve_access_index));

struct perf_event {
	struct perf_event_attr attr;
	struct hw_perf_event hw;
	struct perf_event *parent;
} __attribute__((preserve_access_index));

// Whether the running kernel's struct has this field, with this type.
#define field_exists(field) __builtin_preserve_field_info(field, 2)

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

// Written by the loader alone, before it freezes the map: from then on no
// system call changes it, and no BPF program ever could.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16);
	__uint(map_flags, BPF_F_RDONLY_PROG);
	__type(key, struct exe_id);
	__type(value, __u32);
} protected SEC(".maps");

// The answer to CHATTY_ENROLL: the caller's executable as the kernel knows it.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct exe_id);
} enrolled SEC(".maps");

// For a thread that is opening a perf event on another: that other thread (a
// struct task_struct *, which may be gone by the time it is looked at).
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u64);
} opening SEC(".maps");

// On each thread of a Chatty process: that it is one. A thread that is ending has
// given up its memory, and with it the way to its executable, but not yet its
// open files, nor its process's limits. The label goes only with the thread itself.
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u32);
} label SEC(".maps");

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

static __attribute__((always_inline)) int id_of(struct file *exe, struct exe_id *id)
{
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

// The executable of `task`, as the kernel sees it. Kernel threads and exiting
// tasks have no mm: they are never Chatty.
static __attribute__((always_inline)) int exe_of(struct task_struct *task, struct exe_id *id)
{
	struct mm_struct *mm = task->mm;
	if (!mm)
		return 0;
	return id_of(mm->exe_file, id);
}

static __attribute__((always_inline)) int is_protected(struct task_struct *task)
{
	struct exe_id id = {};
	if (!exe_of(task, &id))
		return 0;
	return bpf_map_lookup_elem(&protected, &id) != 0;
}

// As is_protected, also for a thread that is ending. `task` must be one that the
// kernel handed to the hook, or the current one.
static __attribute__((always_inline)) int is_chattys(struct task_struct *task)
{
	__u32 *labelled = bpf_task_storage_get(&label, task, 0, 0);
	return (labelled && *labelled) || is_protected(task);
}

// (Without memory for the label, is_protected still knows the task until it ends.)
static __attribute__((always_inline)) void put_label(struct task_struct *task)
{
	__u32 *labelled = bpf_task_storage_get(&label, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (labelled)
		*labelled = 1;
}

// Read a field of a kernel struct that may have been freed: 0 if it cannot be read.
#define read_stale(from, field)                                                             \
	({                                                                                  \
		typeof((from)->field) value = 0;                                            \
		bpf_probe_read_kernel(&value, sizeof(value),                                \
				      __builtin_preserve_access_index(&(from)->field));     \
		value;                                                                      \
	})

// As is_protected, for a task that may be gone.
static __attribute__((always_inline)) int is_protected_stale(struct task_struct *task)
{
	struct mm_struct *mm = read_stale(task, mm);
	struct file *exe = mm ? read_stale(mm, exe_file) : 0;
	struct inode *inode = exe ? read_stale(exe, f_inode) : 0;
	struct super_block *sb = inode ? read_stale(inode, i_sb) : 0;
	if (!sb)
		return 0;
	struct exe_id id = {};
	id.dev = read_stale(sb, s_dev);
	id.ino = read_stale(inode, i_ino);
	return bpf_map_lookup_elem(&protected, &id) != 0;
}

static __attribute__((always_inline)) int has_events(struct perf_event_context *ctx)
{
	// The context stays after its last event is closed: count the events.
	return ctx && ctx->nr_events > 0;
}

// Whether `task` is being debugged or profiled right now.
static __attribute__((always_inline)) int is_watched(struct task_struct *task)
{
	if (task->ptrace)
		return 1;
	if (field_exists(task->perf_event_ctxp))
		return has_events(task->perf_event_ctxp);
	struct task_struct___before_6_2 *old = (void *)task;
	return has_events(old->perf_event_ctxp[0]) || has_events(old->perf_event_ctxp[1]);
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
	if (!is_chattys(child))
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

// int bprm_check_security(struct linux_binprm *bprm): the caller is about to
// become the program `bprm->file`.
static __attribute__((always_inline)) int decide_start(struct linux_binprm *bprm)
{
	struct exe_id id = {};
	if (!id_of(bprm->file, &id) || !bpf_map_lookup_elem(&protected, &id))
		return 0;
	if (!is_watched(bpf_get_current_task_btf()))
		return 0;
	record(KIND_START, 0, bpf_get_current_pid_tgid() >> 32);
	return -EPERM;
}

// void bprm_committed_creds(const struct linux_binprm *bprm): the caller has
// become the new program, but not yet run any of it. The kernel holds off new
// debuggers from before this until ptrace_access_check covers it, and new
// profilers until decide_capable does.
static __attribute__((always_inline)) int decide_started(void)
{
	struct task_struct *self = bpf_get_current_task_btf();
	if (!is_protected(self)) {
		bpf_task_storage_delete(&label, self); // a child of Chatty's that became another program
		return 0;
	}
	put_label(self);
	if (!is_watched(self))
		return 0;
	record(KIND_START, 0, bpf_get_current_pid_tgid() >> 32);
	return -EPERM;
}

// int task_alloc(struct task_struct *task, unsigned long clone_flags): the caller
// is making a thread or a child process.
static __attribute__((always_inline)) void decide_label(struct task_struct *task)
{
	if (is_chattys(bpf_get_current_task_btf()))
		put_label(task);
}

// Whether to refuse the caller something that only a process itself may do, if `task` is Chatty's.
static __attribute__((always_inline)) int decide_control(struct task_struct *task, __u32 kind, __u32 mode)
{
	if (!is_chattys(task))
		return 0;
	__u64 tgid = task->tgid;
	if ((bpf_get_current_pid_tgid() >> 32) == tgid)
		return 0;
	record(kind, mode, tgid);
	return -EPERM;
}

// int task_setrlimit(struct task_struct *p, unsigned int resource, struct rlimit *new_rlim):
// setrlimit and prlimit, only when they change a limit. (task_prlimit comes earlier, but
// is not told which process it is about.)
static __attribute__((always_inline)) int decide_limit(struct task_struct *task, __u32 resource)
{
	return decide_control(task, KIND_LIMIT, resource);
}

// int task_kill(struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred):
// a signal from a program. The kernel's own, as from Ctrl-Z, are not asked about.
static __attribute__((always_inline)) int decide_signal(struct task_struct *task, int sig)
{
	if (sig != SIGSTOP && sig != SIGTSTP && sig != SIGTTIN && sig != SIGTTOU)
		return 0;
	return decide_control(task, KIND_HALT, sig);
}

// Another process's use of a perf event on a Chatty process.
static __attribute__((always_inline)) int decide_perf_use(struct perf_event *event)
{
	struct task_struct *target = event->hw.target;
	if (!target || !is_protected(target))
		return 0;
	__u64 tgid = target->tgid;
	if ((bpf_get_current_pid_tgid() >> 32) == tgid)
		return 0;
	record(KIND_PERF, 0, tgid);
	return -EPERM;
}

// int perf_event_alloc(struct perf_event *event): perf_event_open, on one
// process (the target) or, without a target, on all that a processor runs.
static __attribute__((always_inline)) int decide_perf_open(struct perf_event *event)
{
	struct task_struct *target = event->hw.target;
	if (target) {
		int refused = decide_perf_use(event);
		// An event with a parent is a copy for a new thread or process: attached already.
		if (refused || event->parent)
			return refused;
		// Not Chatty, but the kernel attaches the event only later: decide_capable looks again.
		__u64 *entry = bpf_task_storage_get(&opening, bpf_get_current_task_btf(), 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
		if (!entry)
			return -EPERM;
		*entry = (__u64)target;
		return 0;
	}
	__u64 sampled = event->attr.sample_type;
	if (!(sampled & PERF_COPIES_DATA)) {
		if (!(sampled & PERF_SAMPLE_CALLCHAIN))
			return 0;
		__u64 flags = 0;
		bpf_probe_read_kernel(&flags, sizeof(flags), __builtin_preserve_access_index(&event->attr.read_format) + 1);
		if (flags & PERF_EXCLUDE_CALLCHAIN_USER)
			return 0;
	}
	record(KIND_PERF_CPU, 0, 0);
	return -EPERM;
}

// int capable(const struct cred *cred, struct user_namespace *ns, int cap, ...):
// asked only about a capability that the caller has. Just before the kernel
// attaches a perf event, and with the target kept from becoming another program,
// it asks whether the caller has CAP_PERFMON, or else CAP_SYS_ADMIN. If the
// target is Chatty by now, say no: then it asks ptrace_access_check.
static __attribute__((always_inline)) int decide_capable(int cap)
{
	if (cap != CAP_PERFMON && cap != CAP_SYS_ADMIN)
		return 0;
	struct task_struct *self = bpf_get_current_task_btf();
	__u64 *entry = bpf_task_storage_get(&opening, self, 0, 0);
	if (!entry)
		return 0;
	int refused = is_protected_stale((struct task_struct *)*entry);
	// CAP_SYS_ADMIN is the last question; so is CAP_PERFMON where the answer is yes.
	if (!refused || cap == CAP_SYS_ADMIN)
		bpf_task_storage_delete(&opening, self);
	return refused ? -EPERM : 0;
}

// int task_prctl(int option, unsigned long arg2, ...)
static __attribute__((always_inline)) int decide_prctl(int option, __u64 op)
{
	if (option != CHATTY_PRCTL)
		return PRCTL_PASS;
	struct task_struct *self = bpf_get_current_task_btf();
	if (op == CHATTY_QUERY) {
		if (!is_protected(self))
			return -ESTALE;
		// Of the threads, only the caller and the first one: what debuggers and
		// profilers are pointed at. Later threads inherit it, if anything.
		return is_watched(self) || is_watched(self->group_leader) ? -EBUSY : -EALREADY;
	}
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
		return bpf_map_update_elem(&enrolled, &zero, &id, BPF_ANY) ? -EPERM : -EALREADY;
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

SEC("lsm/bprm_check_security")
int chatty_bprm_check_security(__u64 *ctx)
{
	return decide_start((struct linux_binprm *)ctx[0]);
}

SEC("lsm/bprm_committed_creds")
int chatty_bprm_committed_creds(__u64 *ctx)
{
	// Too late to refuse: the old program is gone.
	if (decide_started())
		bpf_send_signal(SIGKILL);
	return 0;
}

SEC("lsm/perf_event_alloc")
int chatty_perf_event_alloc(__u64 *ctx)
{
	return decide_perf_open((struct perf_event *)ctx[0]);
}

// An event opened on a process just as it became Chatty: of no use afterwards.
SEC("lsm/perf_event_read")
int chatty_perf_event_read(__u64 *ctx)
{
	return decide_perf_use((struct perf_event *)ctx[0]);
}

SEC("lsm/perf_event_write")
int chatty_perf_event_write(__u64 *ctx)
{
	return decide_perf_use((struct perf_event *)ctx[0]);
}

SEC("lsm/capable")
int chatty_capable(__u64 *ctx)
{
	return decide_capable((int)ctx[2]);
}

SEC("lsm/task_alloc")
int chatty_task_alloc(__u64 *ctx)
{
	decide_label((struct task_struct *)ctx[0]);
	return 0;
}

SEC("lsm/task_setrlimit")
int chatty_task_setrlimit(__u64 *ctx)
{
	return decide_limit((struct task_struct *)ctx[0], (__u32)ctx[1]);
}

// int task_setscheduler(struct task_struct *p): its policy, priority or processors.
SEC("lsm/task_setscheduler")
int chatty_task_setscheduler(__u64 *ctx)
{
	return decide_control((struct task_struct *)ctx[0], KIND_SCHEDULER, 0);
}

SEC("lsm/task_kill")
int chatty_task_kill(__u64 *ctx)
{
	return decide_signal((struct task_struct *)ctx[0], (int)ctx[2]);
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
	unsigned long dx;
} __attribute__((preserve_access_index));

struct verdict {
	__s64 last;
	__u64 count;
};

#define VERDICT_PRCTL 0
#define VERDICT_PTRACE 1
#define VERDICT_VM_READ 2
#define VERDICT_START 3
#define VERDICT_LIMIT 4
#define VERDICT_SCHEDULER 5
#define VERDICT_SIGNAL 6

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 7);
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

static __attribute__((always_inline)) void check_control(__u32 slot, __s32 pid, __u32 detail)
{
	struct task_struct *task = bpf_task_from_pid(pid);
	if (!task)
		return;
	int verdict = slot == VERDICT_LIMIT	 ? decide_limit(task, detail)
		      : slot == VERDICT_SIGNAL ? decide_signal(task, detail)
					       : decide_control(task, KIND_SCHEDULER, 0);
	bpf_task_release(task);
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
	} else if (id == 302 && regs->dx) { // prlimit64(pid, resource, new, old)
		check_control(VERDICT_LIMIT, (__s32)regs->di, regs->si);
	} else if (id == 144) { // sched_setscheduler(pid, ...)
		check_control(VERDICT_SCHEDULER, (__s32)regs->di, 0);
	} else if (id == 62) { // kill(pid, sig)
		check_control(VERDICT_SIGNAL, (__s32)regs->di, regs->si);
	}
	return 0;
}

// A process or thread was made: (parent, child). Later than the hook, but before it runs.
SEC("tp_btf/sched_process_fork")
int chatty_check_fork(__u64 *ctx)
{
	decide_label((struct task_struct *)ctx[1]);
	return 0;
}

// A program has started: (task, old pid, bprm). Later than the hooks, but
// whoever was watching the process still is.
SEC("tp_btf/sched_process_exec")
int chatty_check_exec(__u64 *ctx)
{
	int refused = decide_start((struct linux_binprm *)ctx[2]);
	int killed = decide_started();
	if (is_protected(bpf_get_current_task_btf()))
		note(VERDICT_START, refused == killed ? refused : 1);
	return 0;
}
#endif

char LICENSE[] SEC("license") = "GPL";
