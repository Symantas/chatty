// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Which system calls each part may make, as a program for the kernel (seccomp).
//!
//! The network part, the part for files and the key holder have a list of what they may call. Any other
//! call ends the process ([`Answer::End`]). The launcher starts other programs, which keep its limits: Tor,
//! lyrebird, the one for the clipboard. So it may make every call that Linux had when this was written, but
//! those that are only there to get into another program or into the kernel. (Into a program of yours it may
//! look as far as the system lets any other: `/proc/PID/mem` is a file, and `process_vm_readv` is not taken away.)
//!
//! Calls that are newer than this list are answered as an older kernel would: libraries try them, and go on
//! without. (`clone3` too. Its flags are in memory, where no filter can see them; those of `clone` are not.)
//!
//! What a filter can't tell: which file a path names, as that is in memory too. For files there is Landlock
//! (`super::files`), and what that does not cover is on no list: changing whose a file is, its mode by path,
//! its times or its extended attributes. The mode of a file that is open may be changed: to open one takes
//! Landlock's leave. Whether a file is there, and how large it is, every part can still ask.

use super::super::Part;

/// What is compared with a call's argument. All that are looked at here are 32 bits wide for the kernel, or
/// have nothing above that counts: so only the lower half is.
#[derive(Clone, Copy, Debug)]
enum Check {
    /// It is one of these.
    Is(u8, &'static [u32]),
    /// It is this, known only now.
    Equals(u8, u32),
    Not(u8, u32),
    /// Of the bits in the mask, exactly these are set.
    Bits {
        argument: u8,
        mask: u32,
        are: u32,
    },
}
use Check::{Bits, Equals, Is, Not};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    Allow,
    /// The process ends. (By SIGSYS, which says first which call it was.)
    End,
    /// The call fails with this error.
    Fail(libc::c_int),
}

/// The last call that this list knows. The numbers of later ones are the same on all processors.
const LAST: u32 = 470;

/// Calls that not every version of the `libc` crate names. (Those from 424 on have one number everywhere.)
mod number {
    pub const OPEN_TREE: i64 = 428;
    pub const MOVE_MOUNT: i64 = 429;
    pub const FSOPEN: i64 = 430;
    pub const FSCONFIG: i64 = 431;
    pub const FSMOUNT: i64 = 432;
    pub const FSPICK: i64 = 433;
    pub const PROCESS_MADVISE: i64 = 440;
    pub const EPOLL_PWAIT2: i64 = 441;
    pub const FUTEX_WAKE: i64 = 454;
    pub const FUTEX_WAIT: i64 = 455;
    pub const FUTEX_REQUEUE: i64 = 456;
    pub const OPEN_TREE_ATTR: i64 = 467;
}

/// Ways to use `ioctl`: what kind of file it is, the terminal's settings and size, and whether to wait.
/// None types into the terminal (TIOCSTI, TIOCLINUX), or has signals sent to others (FIOSETOWN).
const IOCTL_ANY: &[u32] = &[
    0x5401,      // TCGETS: whether it is a terminal
    0x802C_542A, // TCGETS2: the same, as newer C libraries ask
    0x5413,      // TIOCGWINSZ: the same, as musl asks
    0x5421,      // FIONBIO
    0x541B,      // FIONREAD
    0x5450,      // FIONCLEX
    0x5451,      // FIOCLEX
];
const IOCTL_TERMINAL: &[u32] = &[
    0x5402,
    0x5403,
    0x5404, // TCSETS, TCSETSW, TCSETSF
    0x402C_542B,
    0x402C_542C,
    0x402C_542D, // the same, as newer C libraries ask
    0x540C,
    0x540D,
    0x5440, // TIOCEXCL, TIOCNXCL, TIOCGEXCL: whether later programs may open it
    0x540F, // TIOCGPGRP
    0x540B, // TCFLSH
];
const TIOCSTI: u32 = 0x5412;
const TIOCLINUX: u32 = 0x541C;

/// Ways to use `fcntl`. None has signals sent to others (F_SETOWN, F_SETSIG).
const FCNTL: &[u32] = &[
    libc::F_DUPFD as u32,
    libc::F_DUPFD_CLOEXEC as u32,
    libc::F_GETFD as u32,
    libc::F_SETFD as u32,
    libc::F_GETFL as u32,
    libc::F_SETFL as u32,
    libc::F_GETLK as u32,
    libc::F_SETLK as u32,
    libc::F_SETLKW as u32,
    libc::F_OFD_GETLK as u32,
    libc::F_OFD_SETLK as u32,
    libc::F_OFD_SETLKW as u32,
];

/// Ways to use `prctl`: names of threads and of memory, and questions.
const PRCTL: &[u32] = &[
    2,                                 // PR_GET_PDEATHSIG
    3,                                 // PR_GET_DUMPABLE
    15,                                // PR_SET_NAME
    16,                                // PR_GET_NAME
    21,                                // PR_GET_SECCOMP
    39,                                // PR_GET_NO_NEW_PRIVS
    52,                                // PR_GET_SPECULATION_CTRL
    66,                                // PR_GET_MDWE
    0x5356_4d41,                       // PR_SET_VMA: glibc names its memory
    crate::guard::CHATTY_PRCTL as u32, // asks the kernel guard
];
const PR_SET_DUMPABLE: u32 = 4;

/// Options of connections: how long to wait, and not to hold small parts back. (Others would give the kernel a
/// program to run for each packet, or have it connect.)
const OPTIONS: &[&[Check]] = &[
    &[Equals(1, libc::SOL_SOCKET as u32), Is(2, &[libc::SO_RCVTIMEO as u32, libc::SO_SNDTIMEO as u32])],
    &[Equals(1, libc::IPPROTO_TCP as u32), Equals(2, libc::TCP_NODELAY as u32)],
];

/// Libraries may try these first, once they know them, and go on with the older ones on the list.
const AS_IF_UNKNOWN: &[i64] = &[number::EPOLL_PWAIT2, number::FUTEX_WAKE, number::FUTEX_WAIT, number::FUTEX_REQUEUE];

/// What every part needs to run at all, and to look after itself.
const ALWAYS: &[i64] = &[
    libc::SYS_brk,
    libc::SYS_clock_getres,
    libc::SYS_clock_gettime,
    libc::SYS_clock_nanosleep,
    libc::SYS_close,
    libc::SYS_close_range,
    libc::SYS_dup,
    libc::SYS_dup3,
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_pwait,
    libc::SYS_eventfd2,
    libc::SYS_exit,
    libc::SYS_exit_group,
    libc::SYS_fstat,
    libc::SYS_fstatfs,
    libc::SYS_ftruncate, // (a page for a key: `locked`)
    libc::SYS_futex,
    libc::SYS_futex_waitv,
    libc::SYS_getcpu,
    libc::SYS_getcwd,
    libc::SYS_getdents64,
    libc::SYS_getegid,
    libc::SYS_geteuid,
    libc::SYS_getgid,
    libc::SYS_getpgid,
    libc::SYS_getpid,
    libc::SYS_getppid,
    libc::SYS_getrandom,
    libc::SYS_getrlimit,
    libc::SYS_getrusage,
    libc::SYS_gettid,
    libc::SYS_gettimeofday,
    libc::SYS_getuid,
    libc::SYS_lseek,
    libc::SYS_madvise,
    libc::SYS_membarrier,
    libc::SYS_memfd_secret,
    libc::SYS_mincore,
    libc::SYS_mlock,
    libc::SYS_mlock2,
    libc::SYS_mremap,
    libc::SYS_mseal,
    libc::SYS_munlock,
    libc::SYS_munmap,
    libc::SYS_nanosleep,
    libc::SYS_newfstatat,
    libc::SYS_pipe2,
    libc::SYS_ppoll,
    libc::SYS_pread64,
    libc::SYS_pselect6,
    libc::SYS_read,
    libc::SYS_readlinkat,
    libc::SYS_readv,
    libc::SYS_restart_syscall,
    libc::SYS_rseq,
    libc::SYS_rt_sigpending,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_rt_sigsuspend,
    libc::SYS_rt_sigtimedwait,
    libc::SYS_sched_getaffinity,
    libc::SYS_sched_yield,
    libc::SYS_set_robust_list,
    libc::SYS_set_tid_address,
    libc::SYS_sigaltstack,
    libc::SYS_statx,
    libc::SYS_sysinfo,
    libc::SYS_uname,
    libc::SYS_write,
    libc::SYS_writev,
    // On connections that are there already:
    libc::SYS_getpeername,
    libc::SYS_getsockname,
    libc::SYS_getsockopt,
    libc::SYS_recvfrom,
    libc::SYS_recvmsg,
    libc::SYS_shutdown,
];

/// The same, by the names that only the older processors still have.
#[cfg(target_arch = "x86_64")]
const ALWAYS_OLD: &[i64] = &[
    libc::SYS_arch_prctl,
    libc::SYS_dup2,
    libc::SYS_epoll_create,
    libc::SYS_epoll_wait,
    libc::SYS_eventfd,
    libc::SYS_getpgrp,
    libc::SYS_lstat,
    libc::SYS_pipe,
    libc::SYS_poll,
    libc::SYS_readlink,
    libc::SYS_select,
    libc::SYS_stat,
    libc::SYS_time,
];
#[cfg(not(target_arch = "x86_64"))]
const ALWAYS_OLD: &[i64] = &[];

/// For files, where Landlock says which.
const WITH_FILES: &[i64] = &[
    libc::SYS_copy_file_range,
    libc::SYS_fadvise64,
    libc::SYS_fallocate,
    libc::SYS_fchmod, // (only of a file that is open, so not of one that Landlock keeps closed)
    libc::SYS_fdatasync,
    libc::SYS_flock,
    libc::SYS_fsync,
    libc::SYS_linkat,
    libc::SYS_mkdirat,
    libc::SYS_openat,
    libc::SYS_openat2,
    libc::SYS_pwrite64,
    libc::SYS_pwritev,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_sendfile,
    libc::SYS_splice,
    libc::SYS_statfs,
    libc::SYS_unlinkat,
];
#[cfg(target_arch = "x86_64")]
const WITH_FILES_OLD: &[i64] = &[libc::SYS_link, libc::SYS_mkdir, libc::SYS_open, libc::SYS_rename, libc::SYS_rmdir, libc::SYS_unlink];
#[cfg(not(target_arch = "x86_64"))]
const WITH_FILES_OLD: &[i64] = &[];

/// What would write, make or empty a file.
const OPENS_TO_WRITE: u32 = (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC | (libc::O_TMPFILE & !libc::O_DIRECTORY)) as u32;

/// These are there to get into another program, or into the kernel, or changes the system for all.
const NOT_FOR_THE_LAUNCHER: &[i64] = &[
    libc::SYS_acct,
    libc::SYS_chroot,
    libc::SYS_clock_settime,
    libc::SYS_delete_module,
    libc::SYS_finit_module,
    libc::SYS_init_module,
    libc::SYS_kcmp,
    libc::SYS_kexec_load,
    libc::SYS_mount,
    libc::SYS_mount_setattr,
    libc::SYS_open_by_handle_at,
    libc::SYS_perf_event_open,
    libc::SYS_pidfd_getfd,
    libc::SYS_pivot_root,
    libc::SYS_process_vm_writev,
    libc::SYS_ptrace,
    libc::SYS_quotactl,
    libc::SYS_quotactl_fd,
    libc::SYS_reboot,
    libc::SYS_setdomainname,
    libc::SYS_sethostname,
    libc::SYS_setns,
    libc::SYS_settimeofday,
    libc::SYS_swapoff,
    libc::SYS_swapon,
    libc::SYS_syslog,
    libc::SYS_umount2,
    libc::SYS_userfaultfd,
    libc::SYS_vhangup,
    number::FSCONFIG,
    number::FSMOUNT,
    number::FSOPEN,
    number::FSPICK,
    number::MOVE_MOUNT,
    number::OPEN_TREE,
    number::OPEN_TREE_ATTR,
    number::PROCESS_MADVISE,
];
#[cfg(target_arch = "x86_64")]
const NOT_FOR_THE_LAUNCHER_OLD: &[i64] = &[libc::SYS_ioperm, libc::SYS_iopl, libc::SYS_kexec_file_load, libc::SYS_modify_ldt];
#[cfg(not(target_arch = "x86_64"))]
const NOT_FOR_THE_LAUNCHER_OLD: &[i64] = &[];

/// Refused as well, but libraries of ordinary programs try them, and go on without. What goes through a
/// ring (io_uring), no filter sees.
const FAIL_FOR_THE_LAUNCHER: &[i64] = &[
    libc::SYS_add_key,
    libc::SYS_adjtimex,
    libc::SYS_bpf, // (another Chatty looks for its guard: it erases one)
    libc::SYS_clock_adjtime,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_io_uring_setup,
    libc::SYS_keyctl,
    libc::SYS_name_to_handle_at,
    libc::SYS_personality,
    libc::SYS_request_key,
    libc::SYS_unshare,
];

/// The flags of `clone` that make a new namespace.
const NAMESPACES: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET) as u32;

/// The kernel's numbers for the instructions used here (linux/bpf_common.h).
const LOAD: u16 = 0x20;
const AND: u16 = 0x54;
const IF_EQUAL: u16 = 0x15;
const IF_GREATER: u16 = 0x25;
const RETURN: u16 = 0x06;

/// Where things are in what a filter sees (struct seccomp_data), on a processor that keeps the lower half first.
const NUMBER: u32 = 0;
const PROCESSOR: u32 = 4;
const fn argument(n: u8) -> u32 {
    16 + 8 * n as u32
}

#[cfg(target_arch = "x86_64")]
const THIS_PROCESSOR: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const THIS_PROCESSOR: u32 = 0xC000_00B7;

struct Program(Vec<libc::sock_filter>);

impl Program {
    fn add(&mut self, code: u16, k: u32, yes: usize, no: usize) {
        let near = |steps: usize| u8::try_from(steps).expect("a check is a few steps long");
        self.0.push(libc::sock_filter { code, jt: near(yes), jf: near(no), k });
    }

    fn answer(&mut self, answer: Answer) {
        let value = match answer {
            Answer::Allow => libc::SECCOMP_RET_ALLOW,
            Answer::End => libc::SECCOMP_RET_TRAP,
            Answer::Fail(error) => libc::SECCOMP_RET_ERRNO | error as u32,
        };
        self.add(RETURN, value, 0, 0);
    }

    /// Give `answer` to `call`.
    fn call(&mut self, call: i64, answer: Answer) {
        self.add(IF_EQUAL, call as u32, 0, 1);
        self.answer(answer);
    }

    /// Give `answer` to `call` if one of `ways` fits, which is when all of its checks do. Else it ends the process.
    fn call_if(&mut self, call: i64, ways: &[&[Check]], answer: Answer) {
        self.call_or(call, ways, answer, Answer::End);
    }

    fn call_or(&mut self, call: i64, ways: &[&[Check]], answer: Answer, otherwise: Answer) {
        let mut body = Program(Vec::new());
        for way in ways {
            let mut checks = Vec::new();
            for check in way.iter().rev() {
                // (from the last to the first, so that each knows how far it is to the end)
                let mut one = Program(Vec::new());
                let after = checks.len() + 1; // the answer
                match *check {
                    Is(argument_, values) => {
                        one.add(LOAD, argument(argument_), 0, 0);
                        for (i, &value) in values.iter().enumerate() {
                            let left = values.len() - 1 - i;
                            one.add(IF_EQUAL, value, left, if left == 0 { after } else { 0 });
                        }
                    }
                    Equals(argument_, value) => {
                        one.add(LOAD, argument(argument_), 0, 0);
                        one.add(IF_EQUAL, value, 0, after);
                    }
                    Not(argument_, value) => {
                        one.add(LOAD, argument(argument_), 0, 0);
                        one.add(IF_EQUAL, value, after, 0);
                    }
                    Bits { argument: argument_, mask, are } => {
                        one.add(LOAD, argument(argument_), 0, 0);
                        one.add(AND, mask, 0, 0);
                        one.add(IF_EQUAL, are, 0, after);
                    }
                }
                one.0.append(&mut checks);
                checks = one.0;
            }
            body.0.append(&mut checks);
            body.answer(answer);
        }
        body.answer(otherwise);
        self.add(IF_EQUAL, call as u32, 0, body.0.len());
        self.0.append(&mut body.0);
    }
}

/// The filter for `part`, whose process is `pid`. `landlock`: that says which files it may open.
pub fn filter(part: Part, pid: u32, landlock: bool) -> Vec<libc::sock_filter> {
    let mut program = Program(Vec::new());
    program.add(LOAD, PROCESSOR, 0, 0);
    program.add(IF_EQUAL, THIS_PROCESSOR, 1, 0);
    program.add(RETURN, libc::SECCOMP_RET_KILL_PROCESS, 0, 0); // the calls of another processor have other numbers
    program.add(LOAD, NUMBER, 0, 0);
    #[cfg(target_arch = "x86_64")]
    {
        // Another set of numbers for the same calls (x32).
        program.add(IF_GREATER, 0x3FFF_FFFF, 0, 1);
        program.add(RETURN, libc::SECCOMP_RET_KILL_PROCESS, 0, 0);
    }
    program.add(IF_GREATER, LAST, 0, 1);
    program.answer(Answer::Fail(libc::ENOSYS));
    program.call(libc::SYS_clone3, Answer::Fail(libc::ENOSYS));
    match part {
        Part::Launcher => launcher(&mut program),
        _ => limited(&mut program, part, pid, landlock),
    }
    program.0
}

fn launcher(program: &mut Program) {
    for &call in NOT_FOR_THE_LAUNCHER.iter().chain(NOT_FOR_THE_LAUNCHER_OLD) {
        program.call(call, Answer::End);
    }
    for &call in FAIL_FOR_THE_LAUNCHER {
        program.call(call, Answer::Fail(libc::EPERM));
    }
    program.call_or(libc::SYS_ioctl, &[&[Is(1, &[TIOCSTI, TIOCLINUX])]], Answer::End, Answer::Allow);
    program.call_or(libc::SYS_clone, &[&[Bits { argument: 0, mask: NAMESPACES, are: 0 }]], Answer::Allow, Answer::Fail(libc::EPERM));
    program.answer(Answer::Allow);
}

fn limited(program: &mut Program, part: Part, pid: u32, landlock: bool) {
    use Answer::{Allow, Fail};
    for &call in ALWAYS.iter().chain(ALWAYS_OLD) {
        program.call(call, Allow);
    }
    for &call in AS_IF_UNKNOWN {
        program.call(call, Fail(libc::ENOSYS));
    }
    // To send can also be to connect.
    program.call_if(libc::SYS_sendto, &[&[Bits { argument: 3, mask: libc::MSG_FASTOPEN as u32, are: 0 }]], Allow);
    program.call_if(libc::SYS_sendmsg, &[&[Bits { argument: 2, mask: libc::MSG_FASTOPEN as u32, are: 0 }]], Allow);
    program.call_if(libc::SYS_setsockopt, OPTIONS, Allow);
    // A new thread, and no new process.
    program.call_if(libc::SYS_clone, &[&[Bits { argument: 0, mask: libc::CLONE_THREAD as u32, are: libc::CLONE_THREAD as u32 }]], Allow);
    // No memory that runs.
    const NOT_TO_RUN: &[Check] = &[Bits { argument: 2, mask: libc::PROT_EXEC as u32, are: 0 }];
    program.call_if(libc::SYS_mmap, &[NOT_TO_RUN], Allow);
    program.call_if(libc::SYS_mprotect, &[NOT_TO_RUN], Allow);
    // Signals, limits and memory: its own only. (The C library `musl` ends a process by a signal to the thread,
    // whose process can't be told from its number: it has another way for when that fails.)
    program.call_if(libc::SYS_kill, &[&[Equals(0, pid)]], Allow);
    program.call_if(libc::SYS_tgkill, &[&[Equals(0, pid)]], Allow);
    program.call(libc::SYS_tkill, Fail(libc::EPERM));
    program.call_if(libc::SYS_prlimit64, &[&[Equals(0, 0)], &[Equals(0, pid)]], Allow);
    program.call_if(libc::SYS_process_vm_readv, &[&[Equals(0, pid)]], Allow);
    // It can't undo that a forbidden call ends it, or open its memory again.
    program.call_if(libc::SYS_rt_sigaction, &[&[Not(0, libc::SIGSYS as u32)]], Allow);
    program.call_if(libc::SYS_prctl, &[&[Is(0, PRCTL)], &[Equals(0, PR_SET_DUMPABLE), Equals(1, 0)]], Allow);
    program.call_if(libc::SYS_fcntl, &[&[Is(1, FCNTL)]], Allow);
    // Two ends of a pipe within the process, as tokio has. (Not one that sends to an address: SOCK_DGRAM.)
    const PAIR: &[Check] = &[Is(0, &[libc::AF_UNIX as u32]), Bits { argument: 1, mask: 0xF, are: libc::SOCK_STREAM as u32 }];
    program.call_if(libc::SYS_socketpair, &[PAIR], Allow);
    match part {
        Part::KeyHolder => program.call_if(libc::SYS_ioctl, &[&[Is(1, IOCTL_ANY)], &[Is(1, IOCTL_TERMINAL)]], Allow),
        _ => program.call_if(libc::SYS_ioctl, &[&[Is(1, IOCTL_ANY)]], Allow),
    }
    if part == Part::Network {
        program.call(libc::SYS_accept4, Allow);
        // Its own code and /proc/self, which it looks at. Landlock says which files. Without that, only to read:
        // how `openat2` opens is in memory, where no filter can see it, so it gets the answer of an older kernel.
        program.call(libc::SYS_openat2, if landlock { Allow } else { Fail(libc::ENOSYS) });
        program.call_if(libc::SYS_openat, &[&[Bits { argument: 2, mask: OPENS_TO_WRITE, are: 0 }]], Allow);
        #[cfg(target_arch = "x86_64")]
        program.call_if(libc::SYS_open, &[&[Bits { argument: 1, mask: OPENS_TO_WRITE, are: 0 }]], Allow);
    } else {
        for &call in WITH_FILES.iter().chain(WITH_FILES_OLD) {
            program.call(call, Allow);
        }
    }
    program.answer(Answer::End);
}
