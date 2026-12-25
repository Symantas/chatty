// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2026 Symantas
//
// Test the kernel guard's code on kernels that refuse LSM programs (BPF LSM
// not in lsm=, or a sandbox that forbids them), where `cargo test` can only
// skip its guard test. `bpf/check.sh` builds the guard with CHATTY_GUARD_CHECK,
// which adds a BTF tracepoint on system call entry that runs the guard's own
// decision functions on real ptrace, process_vm_readv, prctl and like calls and
// notes each verdict. This loads it with libbpf, as root, and checks:
//
//   * the kernel's verifier accepts the decision code, and its CO-RE relocations resolve;
//   * enrolment works only inside the loader's window, and protects its executable;
//   * a second process of the same program (the "victim") is protected from
//     its first instruction, and is told so;
//   * a program that starts while it is being debugged or profiled would be
//     refused, and one that starts normally is not;
//   * reaching into the victim's memory, or attaching to it, is refused, even
//     for root; a process reading itself, or an unprotected one, is not;
//   * so is changing its limits or its scheduling, or halting it, also once its
//     first thread has ended; ending it is not;
//   * each refusal is counted and recorded with who tried and whom.
//
// It does not test enforcement (the kernel acting on a refusal), which is the
// kernel's LSM framework; `cargo test` does, as root, where LSM programs are
// allowed. x86-64 only (system call numbers). One line per check; exits
// non-zero if any fails.

#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/perf_event.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHATTY_PRCTL 0x43485459
#define CHATTY_QUERY 1
#define CHATTY_ENROLL 2

static int failures;

static void check(int ok, const char *what)
{
	printf("%s %s\n", ok ? "ok  " : "FAIL", what);
	if (!ok)
		failures++;
}

static int guard_answer(unsigned long op)
{
	return prctl(CHATTY_PRCTL, op, 0, 0, 0) == 0 ? 0 : errno;
}

#define VERDICT_PRCTL 0
#define VERDICT_PTRACE 1
#define VERDICT_VM_READ 2
#define VERDICT_START 3
#define VERDICT_LIMIT 4
#define VERDICT_SCHEDULER 5
#define VERDICT_SIGNAL 6

static int verdicts_fd;

// The guard's last verdict for one kind of call, as a positive errno (0: allowed).
static long verdict(__u32 slot)
{
	__s64 v[2] = {0};
	bpf_map_lookup_elem(verdicts_fd, &slot, v);
	return -v[0];
}

static void read_memory(pid_t pid)
{
	char buffer[16];
	struct iovec local = {buffer, sizeof(buffer)}, remote = {(void *)0x10000, sizeof(buffer)};
	process_vm_readv(pid, &local, 1, &remote, 1, 0); // the verdict is what counts
}

// Start this program in a child that is traced, profiled or neither, and return
// the guard's verdict on that start (-1: it could not be tried).
static long start(int traced, int profiled)
{
	pid_t child = fork();
	if (child == 0) {
		if (profiled) {
			struct perf_event_attr attr = {.type = PERF_TYPE_SOFTWARE, .size = sizeof(attr), .config = PERF_COUNT_SW_CPU_CLOCK};
			int fd = syscall(SYS_perf_event_open, &attr, 0, -1, -1, 0);
			if (fd < 0)
				_exit(127);
			if (profiled == 2)
				close(fd); // once profiled, no longer
		}
		if (traced && ptrace(PTRACE_TRACEME, 0, 0, 0) != 0)
			_exit(127);
		execl("/proc/self/exe", "check", "nothing", (char *)NULL);
		_exit(127);
	}
	int status;
	waitpid(child, &status, 0);
	if (WIFSTOPPED(status)) { // traced: it stopped as it started
		ptrace(PTRACE_CONT, child, 0, 0);
		waitpid(child, &status, 0);
	}
	return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? verdict(VERDICT_START) : -1;
}

// Each call changes nothing (its own limits, policy) or, if the guard were
// loaded, would be refused: the verdict is what counts.
static int may_control(pid_t pid)
{
	struct rlimit limit;
	struct sched_param param = {0};
	getrlimit(RLIMIT_NOFILE, &limit);
	syscall(SYS_prlimit64, pid, RLIMIT_NOFILE, &limit, NULL);
	syscall(SYS_sched_setscheduler, pid, SCHED_OTHER, &param);
	kill(pid, SIGSTOP);
	kill(pid, SIGCONT);
	long limits = verdict(VERDICT_LIMIT), scheduler = verdict(VERDICT_SCHEDULER);
	kill(pid, SIGSTOP);
	long halt = verdict(VERDICT_SIGNAL);
	kill(pid, SIGCONT);
	if (verdict(VERDICT_SIGNAL) != 0)
		return -1; // only halting is refused
	return limits == 0 && scheduler == 0 && halt == 0 ? 1 : limits == EPERM && scheduler == EPERM && halt == EPERM ? 0 : -1;
}

static __attribute__((noreturn)) void *wait_for_ever(void *unused)
{
	(void)unused;
	usleep(200000); // until the first thread is gone
	printf("alone\n");
	fflush(stdout);
	for (;;)
		pause();
}

int main(int argc, char **argv)
{
	if (argc > 1 && strcmp(argv[1], "nothing") == 0)
		return 0;
	if (argc > 1 && strcmp(argv[1], "victim") == 0) {
		guard_answer(CHATTY_QUERY); // noted by the guard, at once
		printf("asked\n");
		fflush(stdout);
		pthread_t other;
		pthread_create(&other, NULL, wait_for_ever, NULL);
		syscall(SYS_exit, 0); // this thread alone
	}
	if (argc < 2) {
		fprintf(stderr, "usage: %s chatty_guard_check.bpf.o\n", argv[0]);
		return 2;
	}

	struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
	check(obj != NULL, "the object opens");
	if (!obj)
		return 1;
	struct bpf_program *prog;
	bpf_object__for_each_program(prog, obj)
	{
		// The LSM hooks are what this kernel refuses; their code runs in the tracepoint.
		if (strncmp(bpf_program__section_name(prog), "lsm/", 4) == 0)
			bpf_program__set_autoload(prog, false);
	}
	int loaded = bpf_object__load(obj) == 0;
	check(loaded, "the kernel's verifier accepts the guard's decisions (CO-RE relocations resolved)");
	if (!loaded)
		return 1;
	struct bpf_link *link = bpf_program__attach(bpf_object__find_program_by_name(obj, "chatty_check_sys_enter"));
	check(link != NULL, "attached to system call entry");
	struct bpf_link *made = bpf_program__attach(bpf_object__find_program_by_name(obj, "chatty_check_fork"));
	check(made != NULL, "attached to new processes and threads");
	struct bpf_link *exec = bpf_program__attach(bpf_object__find_program_by_name(obj, "chatty_check_exec"));
	check(exec != NULL, "attached to program starts");
	if (!link || !made || !exec)
		return 1;
	int config = bpf_object__find_map_fd_by_name(obj, "config");
	int events = bpf_object__find_map_fd_by_name(obj, "events");
	int enrolled = bpf_object__find_map_fd_by_name(obj, "enrolled");
	int protected = bpf_object__find_map_fd_by_name(obj, "protected");
	verdicts_fd = bpf_object__find_map_fd_by_name(obj, "verdicts");
	__u32 zero = 0;
	__u64 cfg[3] = {0};

	guard_answer(CHATTY_QUERY);
	check(verdict(VERDICT_PRCTL) == ESTALE, "a program not enrolled is told 'not protected'");
	guard_answer(CHATTY_ENROLL);
	check(verdict(VERDICT_PRCTL) == EPERM, "enrolment is refused outside the loader's window");
	__u64 key[2];
	check(bpf_map_get_next_key(protected, NULL, key) != 0, "and protected nothing");

	cfg[0] = getpid();
	bpf_map_update_elem(config, &zero, cfg, BPF_ANY);
	guard_answer(CHATTY_ENROLL);
	cfg[0] = 0;
	bpf_map_update_elem(config, &zero, cfg, BPF_ANY);
	check(verdict(VERDICT_PRCTL) == EALREADY, "the loader enrols its own executable");
	bpf_map_lookup_elem(enrolled, &zero, key);
	check(key[1] != 0, "which the guard tells it");
	__u32 on = 1;
	check(bpf_map_update_elem(protected, key, &on, BPF_ANY) == 0, "and the loader protects");
	guard_answer(CHATTY_QUERY);
	check(verdict(VERDICT_PRCTL) == EALREADY, "and is then told 'protected'");

	check(start(0, 0) == 0, "a normal start is allowed");
	check(start(1, 0) == EPERM, "a start under a debugger is refused");
	check(start(0, 1) == EPERM, "a start under a profiler is refused");
	check(start(0, 2) == 0, "a start where a profiler once was is allowed");

	int out[2];
	if (pipe(out) != 0)
		return 1;
	pid_t victim = fork();
	if (victim == 0) {
		dup2(out[1], 1);
		execl("/proc/self/exe", argv[0], "victim", (char *)NULL);
		_exit(127);
	}
	close(out[1]);
	char line[16] = {0};
	if (read(out[0], line, sizeof(line) - 1) <= 0)
		return 1;
	check(verdict(VERDICT_PRCTL) == EALREADY, "a new process of the same program is protected from its first instruction");

	check(may_control(victim) == 0, "root may not change its limits or its scheduling, or halt it");
	if (read(out[0], line, sizeof(line) - 1) <= 0)
		return 1;
	check(may_control(victim) == 0, "nor once its first thread has ended, and with that its memory");

	pid_t bystander = fork();
	if (bystander == 0) {
		execlp("sleep", "sleep", "30", (char *)NULL);
		_exit(127);
	}
	usleep(100000);
	check(may_control(bystander) == 1, "an unprotected process, and a child that became one, is not guarded");

	read_memory(victim);
	check(verdict(VERDICT_VM_READ) == EPERM, "root may not process_vm_readv a protected process");
	if (ptrace(PTRACE_SEIZE, victim, 0, 0) == 0)
		ptrace(PTRACE_DETACH, victim, 0, 0);
	check(verdict(VERDICT_PTRACE) == EPERM, "root may not attach a debugger to a protected process");
	read_memory(getpid());
	check(verdict(VERDICT_VM_READ) == 0, "a protected process may read itself");
	read_memory(bystander);
	check(verdict(VERDICT_VM_READ) == 0, "an unprotected process stays readable");

	bpf_map_lookup_elem(config, &zero, cfg);
	check(cfg[2] >= 2, "the refusals were counted");
	__u64 event[6];
	__u32 slot = (cfg[1] - 1) % 32;
	bpf_map_lookup_elem(events, &slot, event);
	check(event[1] == (__u64)getpid() && event[2] == (__u64)victim, "the last refusal names who tried and whom");

	bpf_link__destroy(exec);
	bpf_link__destroy(made);
	bpf_link__destroy(link);
	kill(victim, SIGKILL);
	kill(bystander, SIGKILL);
	waitpid(victim, NULL, 0);
	waitpid(bystander, NULL, 0);
	bpf_object__close(obj);
	printf("%s\n", failures ? "FAILED" : "all checks passed");
	return failures != 0;
}
