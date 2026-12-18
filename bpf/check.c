// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2026 Symantas
//
// Test the kernel guard's code on kernels that refuse LSM programs (BPF LSM
// not in lsm=, or a sandbox that forbids them), where `cargo test` can only
// skip its guard test. `bpf/check.sh` builds the guard with CHATTY_GUARD_CHECK,
// which adds a BTF tracepoint on system call entry that runs the guard's own
// decision functions on real ptrace, process_vm_readv and prctl calls and
// notes each verdict. This loads it with libbpf, as root, and checks:
//
//   * the kernel's verifier accepts the decision code, and its CO-RE relocations resolve;
//   * enrolment works only inside the loader's window, and protects its executable;
//   * a second process of the same program (the "victim") is protected from
//     its first instruction, and is told so;
//   * reaching into the victim's memory, or attaching to it, is refused, even
//     for root; a process reading itself, or an unprotected one, is not;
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
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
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

int main(int argc, char **argv)
{
	if (argc > 1 && strcmp(argv[1], "victim") == 0) {
		guard_answer(CHATTY_QUERY); // noted by the guard, at once
		printf("asked\n");
		fflush(stdout);
		pause();
		return 0;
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
	if (!link)
		return 1;
	int config = bpf_object__find_map_fd_by_name(obj, "config");
	int events = bpf_object__find_map_fd_by_name(obj, "events");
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
	check(bpf_map_get_next_key(protected, NULL, key) == 0, "which the guard now protects");
	guard_answer(CHATTY_QUERY);
	check(verdict(VERDICT_PRCTL) == EALREADY, "and is then told 'protected'");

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

	pid_t bystander = fork();
	if (bystander == 0) {
		execlp("sleep", "sleep", "30", (char *)NULL);
		_exit(127);
	}
	usleep(100000);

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

	bpf_link__destroy(link);
	kill(victim, SIGKILL);
	kill(bystander, SIGKILL);
	waitpid(victim, NULL, 0);
	waitpid(bystander, NULL, 0);
	bpf_object__close(obj);
	printf("%s\n", failures ? "FAILED" : "all checks passed");
	return failures != 0;
}
