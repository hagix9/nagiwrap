//! Phase 3-3: the auth role's filters and the common rules added to every
//! role (P3-2-R2-A01 x32, A02 other processes, A03 descriptor passing).
//! Linux x86_64 only.
//!
//! Two kinds of checks:
//!
//! - the BPF programs themselves, run by a small evaluator of classic BPF
//!   written here (no unsafe code): what each system call number, argument
//!   and architecture gets, including numbers no program in this test can
//!   issue without unsafe code (x32: 512..=547 and bit 30; i386);
//! - the filters installed on a test thread (a filter applies to the thread
//!   that installs it and to what it creates, not to the test harness).
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use nagiwrap::sandbox::{apply, programs, Role};
use rustix::io::Errno;
use seccompiler::sock_filter;
use std::os::fd::AsFd;

const ARCH_X86_64: u32 = 0xC000_003E;
const ARCH_I386: u32 = 0x4000_0003;
const RET_ALLOW: u32 = 0x7fff_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_KILL_THREAD: u32 = 0;
const RET_TRAP: u32 = 0x0003_0000;

/// The seccomp_data the kernel gives a filter: nr, arch, ip, args[6].
fn data(nr: u32, arch: u32, args: [u64; 6]) -> [u8; 64] {
    let mut d = [0u8; 64];
    d[0..4].copy_from_slice(&nr.to_le_bytes());
    d[4..8].copy_from_slice(&arch.to_le_bytes());
    for (i, a) in args.iter().enumerate() {
        d[16 + 8 * i..24 + 8 * i].copy_from_slice(&a.to_le_bytes());
    }
    d
}

/// Classic BPF as seccomp runs it (the instructions seccompiler and the ABI
/// guard emit). Any other instruction fails the test.
fn run(p: &[sock_filter], d: &[u8; 64]) -> u32 {
    let (mut a, mut pc) = (0u32, 0usize);
    loop {
        let i = p.get(pc).expect("fell off the program");
        let k = i.k;
        match i.code {
            0x20 => {
                // LD | W | ABS
                let o = k as usize;
                a = u32::from_le_bytes(d[o..o + 4].try_into().unwrap());
                pc += 1;
            }
            0x54 => {
                // ALU | AND | K
                a &= k;
                pc += 1;
            }
            0x05 => pc += 1 + k as usize, // JMP | JA
            0x15 | 0x25 | 0x35 | 0x45 => {
                let t = match i.code {
                    0x15 => a == k,
                    0x25 => a > k,
                    0x35 => a >= k,
                    _ => a & k != 0,
                };
                pc += 1 + if t { i.jt as usize } else { i.jf as usize };
            }
            0x06 => return k, // RET | K
            c => panic!("instruction {:#x} not handled", c),
        }
    }
}

/// Precedence of an action (lower wins), as the kernel applies it across
/// the stacked filters.
fn rank(r: u32) -> u32 {
    match r & 0xffff_0000 {
        RET_KILL_PROCESS => 0,
        x if x == RET_KILL_THREAD && r & 0xffff == 0 => 1,
        RET_TRAP => 2,
        RET_ERRNO => 3,
        RET_ALLOW => 9,
        _ => 5,
    }
}

/// What all programs of a role give together: the action of highest
/// precedence; on a tie, the one installed last (the kernel runs the
/// newest filter first and keeps the first of equal precedence).
fn decide(role: Role, nr: u32, arch: u32, args: [u64; 6]) -> u32 {
    let d = data(nr, arch, args);
    let progs = programs(role).unwrap();
    let mut best: Option<u32> = None;
    for p in progs.iter().rev() {
        let r = run(p, &d);
        if best.is_none_or(|b| rank(r) < rank(b)) {
            best = Some(r);
        }
    }
    best.unwrap()
}

fn errno(e: i32) -> u32 {
    RET_ERRNO | e as u32
}

fn nr(n: i64) -> u32 {
    n as u32
}

const NO_ARGS: [u64; 6] = [0; 6];

#[test]
fn x32_numbers_are_refused_by_every_role() {
    for role in [Role::Web, Role::Auth] {
        // 512..=547: the x32 entries of kernels before 5.4 (without bit 30)
        for n in 512..=547u32 {
            assert_eq!(
                decide(role, n, ARCH_X86_64, NO_ARGS),
                errno(libc::ENOSYS),
                "{:?} {}",
                role,
                n
            );
        }
        // bit 30 (x32) on any number, also ones that are allowed in x86_64
        for base in [0u32, 1, 2, 41, 42, 43, 46, 47, 59, 512, 547] {
            assert_eq!(
                decide(role, 0x4000_0000 | base, ARCH_X86_64, NO_ARGS),
                errno(libc::ENOSYS),
                "{:?} x32 {}",
                role,
                base
            );
        }
        // the largest numbers too
        assert_eq!(
            decide(role, u32::MAX, ARCH_X86_64, NO_ARGS),
            errno(libc::ENOSYS)
        );
        // another architecture (i386 through int 0x80) is killed
        let r = decide(role, nr(libc::SYS_getpid), ARCH_I386, NO_ARGS);
        assert!(rank(r) <= 1, "{:?} i386 gives {:#x}", role, r);
        // ordinary calls are allowed
        for n in [
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_close,
            libc::SYS_futex,
            libc::SYS_mmap,
        ] {
            assert_eq!(
                decide(role, nr(n), ARCH_X86_64, NO_ARGS),
                RET_ALLOW,
                "{:?} {}",
                role,
                n
            );
        }
    }
}

#[test]
fn descriptor_passing_and_other_processes_are_refused() {
    for role in [Role::Web, Role::Auth] {
        for n in [
            libc::SYS_sendmsg,
            libc::SYS_recvmsg,
            libc::SYS_sendmmsg,
            libc::SYS_recvmmsg,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_pidfd_open,
            libc::SYS_pidfd_getfd,
            libc::SYS_pidfd_send_signal,
            libc::SYS_kcmp,
            libc::SYS_seccomp,
        ] {
            assert_eq!(
                decide(role, nr(n), ARCH_X86_64, NO_ARGS),
                errno(libc::EPERM),
                "{:?} {}",
                role,
                n
            );
        }
        // reading and writing a connection stay allowed
        for n in [
            libc::SYS_recvfrom,
            libc::SYS_sendto,
            libc::SYS_writev,
            libc::SYS_readv,
        ] {
            assert_eq!(
                decide(role, nr(n), ARCH_X86_64, NO_ARGS),
                RET_ALLOW,
                "{:?} {}",
                role,
                n
            );
        }
    }
    // the web may still accept on its listeners
    assert_eq!(
        decide(Role::Web, nr(libc::SYS_accept4), ARCH_X86_64, NO_ARGS),
        RET_ALLOW
    );
}

#[test]
fn auth_policy() {
    let d = |n: i64, a: [u64; 6]| decide(Role::Auth, nr(n), ARCH_X86_64, a);
    for n in [
        libc::SYS_open,
        libc::SYS_openat,
        libc::SYS_creat,
        libc::SYS_open_by_handle_at,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_fork,
        libc::SYS_vfork,
        libc::SYS_connect,
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_unlink,
        libc::SYS_unlinkat,
        libc::SYS_rename,
        libc::SYS_renameat2,
        libc::SYS_mkdir,
        libc::SYS_chmod,
        libc::SYS_fchmod,
        libc::SYS_chown,
        libc::SYS_truncate,
        libc::SYS_ftruncate,
        libc::SYS_link,
        libc::SYS_symlink,
        libc::SYS_mknod,
        libc::SYS_stat,
        libc::SYS_lstat,
        libc::SYS_access,
        libc::SYS_readlink,
        libc::SYS_inotify_add_watch,
        libc::SYS_mount,
        libc::SYS_chroot,
        libc::SYS_unshare,
        libc::SYS_setns,
    ] {
        assert_eq!(d(n, NO_ARGS), errno(libc::EPERM), "{}", n);
    }
    assert_eq!(d(libc::SYS_openat2, NO_ARGS), errno(libc::ENOSYS));
    assert_eq!(d(libc::SYS_clone3, NO_ARGS), errno(libc::ENOSYS));
    for n in [libc::SYS_socket, libc::SYS_socketpair] {
        for fam in [
            libc::AF_UNIX,
            libc::AF_INET,
            libc::AF_INET6,
            libc::AF_NETLINK,
        ] {
            assert_eq!(d(n, [fam as u64, 1, 0, 0, 0, 0]), errno(libc::EAFNOSUPPORT));
        }
    }
    // clone: a thread is allowed, a process is not, a namespace is not
    const THREAD: u64 = 0x3d0f00; // musl: VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|PARENT_SETTID|CHILD_CLEARTID
    assert_eq!(d(libc::SYS_clone, [THREAD, 0, 0, 0, 0, 0]), RET_ALLOW);
    assert_eq!(
        d(libc::SYS_clone, [0x11, 0, 0, 0, 0, 0]),
        errno(libc::EPERM),
        "fork-like clone"
    );
    assert_eq!(
        d(libc::SYS_clone, [0x4111, 0, 0, 0, 0, 0]),
        errno(libc::EPERM),
        "vfork-like clone"
    );
    assert_eq!(
        d(libc::SYS_clone, [THREAD | 0x4000_0000, 0, 0, 0, 0, 0]),
        errno(libc::EPERM),
        "CLONE_NEWNET"
    );
    // what it needs keeps working
    for n in [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_pread64,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_getsockopt,
        libc::SYS_futex,
        libc::SYS_exit_group,
        libc::SYS_rt_sigprocmask,
    ] {
        assert_eq!(d(n, NO_ARGS), RET_ALLOW, "{}", n);
    }
}

/// Phase 3-4: the view may start its CGI (fork/exec) but not write files,
/// connect, or change the system; the CGI child loses fork and kill.
#[test]
fn view_policy() {
    let d = |n: i64, a: [u64; 6]| decide(Role::View, nr(n), ARCH_X86_64, a);
    for n in [
        libc::SYS_connect,
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_mount,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_pidfd_open,
    ] {
        assert_eq!(d(n, NO_ARGS), errno(libc::EPERM), "{}", n);
    }
    for fam in [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6] {
        assert_eq!(
            d(libc::SYS_socket, [fam as u64, 1, 0, 0, 0, 0]),
            errno(libc::EAFNOSUPPORT)
        );
    }
    // write opens refused, read opens allowed (the CGI's loader needs them)
    const RD: u64 = libc::O_RDONLY as u64;
    for f in [
        libc::O_WRONLY,
        libc::O_RDWR,
        libc::O_CREAT,
        libc::O_TRUNC,
        libc::O_APPEND,
    ] {
        assert_eq!(
            d(libc::SYS_openat, [0, 0, RD | f as u64, 0, 0, 0]),
            errno(libc::EPERM),
            "{:o}",
            f
        );
        assert_eq!(
            d(libc::SYS_open, [0, RD | f as u64, 0, 0, 0, 0]),
            errno(libc::EPERM),
            "{:o}",
            f
        );
    }
    assert_eq!(d(libc::SYS_openat, [0, 0, RD, 0, 0, 0]), RET_ALLOW);
    assert_eq!(d(libc::SYS_openat2, NO_ARGS), errno(libc::ENOSYS));
    // it starts the CGI
    for n in [
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_fork,
        libc::SYS_clone,
        libc::SYS_vfork,
        libc::SYS_wait4,
        libc::SYS_kill,
        libc::SYS_pipe2,
        libc::SYS_read,
        libc::SYS_write,
    ] {
        assert_eq!(d(n, NO_ARGS), RET_ALLOW, "{}", n);
    }
    assert_eq!(d(libc::SYS_clone3, NO_ARGS), errno(libc::ENOSYS));
    // the child filter: no process, no signal, but the exec of the CGI
    let perm = nagiwrap::sandbox::child_programs().unwrap();
    let perm = perm.last().unwrap();
    for n in [
        libc::SYS_clone,
        libc::SYS_fork,
        libc::SYS_vfork,
        libc::SYS_kill,
        libc::SYS_seccomp,
    ] {
        assert_eq!(
            run(perm, &data(nr(n), ARCH_X86_64, NO_ARGS)),
            errno(libc::EPERM),
            "{}",
            n
        );
    }
    assert_eq!(
        run(perm, &data(nr(libc::SYS_execve), ARCH_X86_64, NO_ARGS)),
        RET_ALLOW
    );
    assert_eq!(
        run(perm, &data(nr(libc::SYS_read), ARCH_X86_64, NO_ARGS)),
        RET_ALLOW
    );
    // R5-R1 (R1-B01/R2-B01): the CGI child cannot clear or change the
    // parent-death signal the executor armed, cannot make itself dumpable,
    // keep capabilities, set securebits or ambient capabilities, and
    // cannot change personality; execveat stays refused (the one exec is
    // the executor's execve). prctl(PR_SET_NAME) stays allowed.
    for opt in [
        libc::PR_SET_PDEATHSIG,
        libc::PR_SET_SECCOMP,
        libc::PR_SET_DUMPABLE,
        libc::PR_SET_KEEPCAPS,
        libc::PR_SET_SECUREBITS,
        libc::PR_CAP_AMBIENT,
    ] {
        assert_eq!(
            run(
                perm,
                &data(
                    nr(libc::SYS_prctl),
                    ARCH_X86_64,
                    [opt as u64, 0, 0, 0, 0, 0]
                )
            ),
            errno(libc::EPERM),
            "prctl option {}",
            opt
        );
    }
    assert_eq!(
        run(
            perm,
            &data(
                nr(libc::SYS_prctl),
                ARCH_X86_64,
                [libc::PR_SET_NAME as u64, 0, 0, 0, 0, 0]
            )
        ),
        RET_ALLOW
    );
    assert_eq!(
        run(perm, &data(nr(libc::SYS_personality), ARCH_X86_64, NO_ARGS)),
        errno(libc::EPERM)
    );
    assert_eq!(
        run(perm, &data(nr(libc::SYS_execveat), ARCH_X86_64, NO_ARGS)),
        errno(libc::EPERM)
    );
    // Phase 4-6-R2 (P46R1-B01): the CGI child cannot leave the supervisor's
    // process group (the view's group check must see every residual
    // process) and cannot release the inherited admission-lock descriptor
    // (close/dup/dup2/dup3/fcntl/ioctl/flock on that fd, or any
    // close_range), while ordinary descriptors keep working.
    assert_eq!(nagiwrap::sandbox::ADMISSION_LOCK_FD, 9);
    let lock = nagiwrap::sandbox::ADMISSION_LOCK_FD as u64;
    let other = lock + 1;
    for n in [libc::SYS_setsid, libc::SYS_setpgid, libc::SYS_close_range] {
        assert_eq!(
            run(perm, &data(nr(n), ARCH_X86_64, NO_ARGS)),
            errno(libc::EPERM),
            "{}",
            n
        );
    }
    for n in [libc::SYS_close, libc::SYS_dup, libc::SYS_flock] {
        assert_eq!(
            run(perm, &data(nr(n), ARCH_X86_64, [lock, 0, 0, 0, 0, 0])),
            errno(libc::EPERM),
            "{} on lock fd",
            n
        );
        assert_eq!(
            run(perm, &data(nr(n), ARCH_X86_64, [other, 0, 0, 0, 0, 0])),
            RET_ALLOW,
            "{} on other fd",
            n
        );
    }
    for n in [libc::SYS_dup2, libc::SYS_dup3] {
        for args in [[lock, other, 0, 0, 0, 0], [other, lock, 0, 0, 0, 0]] {
            assert_eq!(
                run(perm, &data(nr(n), ARCH_X86_64, args)),
                errno(libc::EPERM),
                "{} involving lock fd",
                n
            );
        }
        assert_eq!(
            run(
                perm,
                &data(nr(n), ARCH_X86_64, [other, other + 1, 0, 0, 0, 0])
            ),
            RET_ALLOW,
            "{} on other fds",
            n
        );
    }
    for n in [libc::SYS_fcntl, libc::SYS_ioctl] {
        assert_eq!(
            run(
                perm,
                &data(
                    nr(n),
                    ARCH_X86_64,
                    [lock, libc::F_SETFD as u64, libc::FD_CLOEXEC as u64, 0, 0, 0]
                )
            ),
            errno(libc::EPERM),
            "{} on lock fd",
            n
        );
        assert_eq!(
            run(
                perm,
                &data(
                    nr(n),
                    ARCH_X86_64,
                    [
                        other,
                        libc::F_SETFD as u64,
                        libc::FD_CLOEXEC as u64,
                        0,
                        0,
                        0
                    ]
                )
            ),
            RET_ALLOW,
            "{} on other fd",
            n
        );
    }
}

/// The auth filters installed on a test thread: no file can be opened, no
/// socket made, no child process made, descriptors cannot be passed; what
/// was opened before keeps working and threads can still be made.
#[test]
fn auth_filters_in_a_thread() {
    use rustix::net::{socketpair, AddressFamily as Af, SocketFlags, SocketType as St};
    let held = std::fs::File::open("/proc/self/status").unwrap();
    let (a, b) = socketpair(Af::UNIX, St::STREAM, SocketFlags::CLOEXEC, None).unwrap();
    std::thread::spawn(move || {
        apply(Role::Auth).expect("the auth filters install without privileges");
        use rustix::fs::{openat, Mode, OFlags, CWD};
        for p in ["/", "/etc/passwd", "/proc/self/status", "/tmp"] {
            assert_eq!(
                openat(CWD, p, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).err(),
                Some(Errno::PERM),
                "open {}",
                p
            );
        }
        assert!(std::fs::File::open("/etc/hostname").is_err());
        assert!(nagiwrap::sandbox::sockets_refused().iter().all(|(_, r)| *r));
        assert!(
            nagiwrap::host::process_creation_refused(),
            "no child process"
        );
        // the held descriptor still reads (positioned)
        let mut buf = [0u8; 64];
        assert!(rustix::io::pread(&held, &mut buf, 0).unwrap() > 0);
        // a pre-made connection reads and writes, but passes no descriptor
        rustix::io::write(&a, b"x").unwrap();
        assert_eq!(rustix::io::read(&b, &mut buf).unwrap(), 1);
        let mut space = [std::mem::MaybeUninit::<u8>::uninit(); 64];
        let mut anc = rustix::net::SendAncillaryBuffer::new(&mut space);
        let fds = [held.as_fd()];
        assert!(anc.push(rustix::net::SendAncillaryMessage::ScmRights(&fds)));
        assert_eq!(
            rustix::net::sendmsg(
                &a,
                &[std::io::IoSlice::new(b"y")],
                &mut anc,
                rustix::net::SendFlags::empty()
            )
            .err(),
            Some(Errno::PERM),
            "SCM_RIGHTS cannot be sent"
        );
        let mut rspace = [std::mem::MaybeUninit::<u8>::uninit(); 64];
        let mut ranc = rustix::net::RecvAncillaryBuffer::new(&mut rspace);
        let mut rb = [0u8; 4];
        assert_eq!(
            rustix::net::recvmsg(
                &b,
                &mut [std::io::IoSliceMut::new(&mut rb)],
                &mut ranc,
                rustix::net::RecvFlags::DONTWAIT
            )
            .err(),
            Some(Errno::PERM),
            "SCM_RIGHTS cannot be received"
        );
        // threads are still possible (and restricted)
        std::thread::spawn(|| {
            assert!(nagiwrap::sandbox::sockets_refused().iter().all(|(_, r)| *r));
            assert!(std::fs::File::open("/etc/hostname").is_err());
        })
        .join()
        .unwrap();
        assert!(nagiwrap::sandbox::filters_locked());
    })
    .join()
    .unwrap();
    // the harness thread is not restricted
    assert!(
        std::fs::File::open("/etc/hostname").is_ok()
            || std::fs::File::open("/proc/self/status").is_ok()
    );
}

/// The web filters refuse descriptor passing too (P3-2-R2-A03), and its
/// other rules are unchanged (the Phase 3-2-R2 tests still run).
#[test]
fn web_filters_refuse_descriptor_passing() {
    use rustix::net::{socketpair, AddressFamily as Af, SocketFlags, SocketType as St};
    std::thread::spawn(|| {
        let (a, _b) = socketpair(Af::UNIX, St::STREAM, SocketFlags::CLOEXEC, None).unwrap();
        apply(Role::Web).unwrap();
        let f = std::fs::File::open("/proc/self/status").unwrap();
        let mut space = [std::mem::MaybeUninit::<u8>::uninit(); 64];
        let mut anc = rustix::net::SendAncillaryBuffer::new(&mut space);
        let fds = [f.as_fd()];
        assert!(anc.push(rustix::net::SendAncillaryMessage::ScmRights(&fds)));
        assert_eq!(
            rustix::net::sendmsg(
                &a,
                &[std::io::IoSlice::new(b"y")],
                &mut anc,
                rustix::net::SendFlags::empty()
            )
            .err(),
            Some(Errno::PERM)
        );
        // a socketpair made after the filters (tokio's signal pipe) still works
        let (c, d) = socketpair(Af::UNIX, St::STREAM, SocketFlags::CLOEXEC, None).unwrap();
        rustix::io::write(&c, b"z").unwrap();
        let mut b = [0u8; 1];
        assert_eq!(rustix::io::read(&d, &mut b).unwrap(), 1);
    })
    .join()
    .unwrap();
}

/// P3-2-R2-A02: the roles make themselves not dumpable (the web after its
/// self-check, the auth role at start); the kernel then refuses other
/// processes of the same user access to their memory, environment and
/// descriptors through /proc and ptrace. The flag is process-wide: set,
/// read back and restored here; the product processes are checked from
/// outside on the VMs (acceptance cases A02-*).
#[test]
fn not_dumpable_flag() {
    use rustix::process::{dumpable_behavior, set_dumpable_behavior, DumpableBehavior as D};
    set_dumpable_behavior(D::NotDumpable).unwrap();
    assert_eq!(dumpable_behavior().unwrap(), D::NotDumpable);
    set_dumpable_behavior(D::Dumpable).unwrap();
    assert_eq!(dumpable_behavior().unwrap(), D::Dumpable);
}
