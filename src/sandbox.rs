//! Common process isolation base (Phase 3-2-R2; P3-2-R1-F03, P3-1-B06,
//! P3-2-R1-A01). Design: `docs/phase3/10-phase3-2-r2-isolation.md`.
//!
//! Each role that runs with a reduced attack surface (today only the web
//! role; later auth and view, each with its own policy) installs its
//! seccomp filters itself, before it starts any other thread, instead of
//! trusting the unit file. systemd's own filters stay in the units where
//! systemd supports them (a second, independent layer); the product's
//! filters are the same on every OS, so CentOS 7, whose systemd is built
//! without seccomp, gets the same second layer as Rocky Linux 8 / 9 / 10.
//!
//! The filters are deny lists of the operations a role must never perform.
//! For the web role:
//!
//! - no new socket of any family (`socket` fails with `EAFNOSUPPORT`): no IPv4 /
//!   IPv6 / netlink / packet socket, and no UNIX socket, so no connection to
//!   any file-system or abstract UNIX socket of the host, known or unknown;
//! - `socketpair` only for `AF_UNIX` / `SOCK_STREAM` (the tokio signal
//!   driver needs one; the pair is connected only to itself);
//! - no `connect`, `bind`, `listen` (the listeners come from systemd);
//! - no namespace changes (`unshare`, `setns`, `clone` with a namespace flag),
//!   no `clone3` (its flags cannot be inspected; the C library falls back to
//!   `clone`), no `io_uring` (it can open sockets without `socket`);
//! - no access to other processes' memory or descriptors (`ptrace`,
//!   `process_vm_readv` / `writev`, `pidfd_open`, `pidfd_getfd`), no `bpf`,
//!   `perf_event_open`, `userfaultfd`;
//! - once the filters are installed, no further filter change: `seccomp` and
//!   `prctl(PR_SET_SECCOMP)` fail with `EPERM` (the rule is in the last
//!   program installed). The units of systemd 239+ allow `seccomp` only so
//!   that the web can install these filters (P3-2-R2-F01);
//! - every filter starts by refusing any other system call ABI: a foreign
//!   architecture (i386 through `int 0x80`) kills the caller, and any system
//!   call number of 512 or more (x32: bit 30 set, or 512..=547 on kernels
//!   before 5.4; P3-2-R2-A01) fails with `ENOSYS`, whatever the kernel's
//!   `CONFIG_X86_X32`;
//! - since Phase 3-3, no role can pass descriptors (`sendmsg` / `recvmsg` /
//!   `sendmmsg` / `recvmmsg` fail: no `SCM_RIGHTS`, P3-2-R2-A03) or reach
//!   another process (`ptrace`, `process_vm_*`, `pidfd_*`, `kcmp`;
//!   P3-2-R2-A02).
//!
//! The auth role (Phase 3-3) has a stricter policy: after its filters it
//! cannot open any file, run any program, make any child process or socket;
//! it keeps only the descriptors it opened before (see `auth()` below and
//! design `12` §7).
//!
//! seccomp cannot inspect the address `connect` points to, so no rule relies
//! on it: the web role simply cannot create a socket to connect with.
//!
//! The filters are inherited by every thread and child created afterwards
//! (kernel semantics; checked by the web's start-time self-check from inside
//! the production process). Installing needs `no_new_privs` and no
//! capability. A failure to install is a reason not to start.

/// A role with its own policy. The view role gets its own variant (and
/// policy) when it is built (Phase 3-4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Web,
    /// Phase 3-3: verifies passwords against the Nagios passwd file.
    Auth,
    /// Phase 3-4: runs the read-only Nagios CGIs for the web.
    View,
    /// Phase 3-5: writes validated external commands to the Nagios FIFO.
    Cmd,
}

/// Phase 4-6-R2 (P46R1-B01): the fixed descriptor number that carries the
/// view's admission-lock open file description into the supervisor,
/// executor and CGI. The CGI child filter refuses to close, duplicate,
/// unlock or make close-on-exec this one descriptor, so the kernel releases
/// the flock only when the last process sharing it has ended; a residual
/// CGI keeps the lock across view death or a systemd restart. It is above
/// the CGI descriptor (8) and otherwise unused by the view helpers.
pub const ADMISSION_LOCK_FD: i32 = 9;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod imp {
    use super::{Role, ADMISSION_LOCK_FD};
    use seccompiler::{
        sock_filter, BpfProgram, SeccompAction, SeccompCmpArgLen as Len, SeccompCmpOp as Op,
        SeccompCondition as Cond, SeccompFilter, SeccompRule, TargetArch,
    };
    use std::collections::BTreeMap;

    type Rules = BTreeMap<i64, Vec<SeccompRule>>;

    /// The first system call number that is never an x86_64 one (x32 used
    /// 512..=547 without bit 30 before Linux 5.4, and bit 30 since).
    pub const FIRST_FOREIGN_NR: u32 = 512;

    /// Namespace flags of `clone` (`CLONE_NEWNS`, `CLONE_NEWCGROUP`,
    /// `CLONE_NEWUTS`, `CLONE_NEWIPC`, `CLONE_NEWUSER`, `CLONE_NEWPID`,
    /// `CLONE_NEWNET`, and `CLONE_NEWTIME` = 0x80).
    const CLONE_NS_FLAGS: [u64; 8] = [
        0x0002_0000,
        0x0200_0000,
        0x0400_0000,
        0x0800_0000,
        0x1000_0000,
        0x2000_0000,
        0x4000_0000,
        0x0000_0080,
    ];

    /// `CLONE_THREAD`: a `clone` without it makes a process, not a thread.
    const CLONE_THREAD: u64 = 0x0001_0000;

    fn cond(arg: u8, op: Op, v: u64) -> Result<Cond, String> {
        Cond::new(arg, Len::Dword, op, v).map_err(|e| e.to_string())
    }

    fn rule(c: Vec<Cond>) -> Result<SeccompRule, String> {
        SeccompRule::new(c).map_err(|e| e.to_string())
    }

    /// `x86_64` is the only ABI a role may use. Prepended to each filter:
    /// any system call number of 512 or more fails with `ENOSYS` before
    /// anything else is looked at. That covers every x32 number (bit 30
    /// set, `0x4000_0000` and above) and also the numbers 512 to 547
    /// (P3-2-R2-A01): kernels before 5.4 also accepted the x32 system calls
    /// at those numbers without bit 30 on the x86_64 entry, so a filter
    /// that only tested bit 30 could let them through on such a kernel.
    /// No x86_64 system call has a number of 512 or more. The architecture
    /// is checked again by seccompiler's own prologue (other ABIs are
    /// killed).
    fn abi_guard() -> Vec<sock_filter> {
        const LD_NR: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS, offset 0 = nr
        const JGE: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
        const RET: u16 = 0x06; // BPF_RET | BPF_K
        vec![
            sock_filter {
                code: LD_NR,
                jt: 0,
                jf: 0,
                k: 0,
            },
            sock_filter {
                code: JGE,
                jt: 0,
                jf: 1,
                k: FIRST_FOREIGN_NR,
            },
            sock_filter {
                code: RET,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32),
            },
        ]
    }

    fn compile(rules: Rules, errno: i32) -> Result<BpfProgram, String> {
        let f = SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::Errno(errno as u32),
            TargetArch::x86_64,
        )
        .map_err(|e| e.to_string())?;
        let body: BpfProgram = f
            .try_into()
            .map_err(|e: seccompiler::BackendError| e.to_string())?;
        let mut p = abi_guard();
        p.extend(body);
        Ok(p)
    }

    fn web(
        errno_af: &mut Rules,
        errno_perm: &mut Rules,
        errno_nosys: &mut Rules,
    ) -> Result<(), String> {
        // socket: refused unconditionally (empty rule list = always matches)
        errno_af.insert(libc::SYS_socket, vec![]);
        // socketpair: refused unless AF_UNIX and SOCK_STREAM (low 4 bits of
        // the type; SOCK_NONBLOCK / SOCK_CLOEXEC are higher bits)
        let mut sp = vec![rule(vec![cond(0, Op::Ne, libc::AF_UNIX as u64)?])?];
        // (accept4 stays allowed: the listeners and, since Phase 3-3, the
        // auth connections come from descriptors made before the filters)
        for t in (0u64..16).filter(|t| *t != libc::SOCK_STREAM as u64) {
            sp.push(rule(vec![cond(1, Op::MaskedEq(0xf), t)?])?);
        }
        errno_af.insert(libc::SYS_socketpair, sp);
        for nr in [
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_userfaultfd,
        ] {
            errno_perm.insert(nr, vec![]);
        }
        common(errno_perm, errno_nosys, false)?;
        let mut cl = Vec::new();
        for f in CLONE_NS_FLAGS {
            cl.push(rule(vec![cond(0, Op::MaskedEq(f), f)?])?);
        }
        errno_perm.insert(libc::SYS_clone, cl);
        Ok(())
    }

    /// Rules of every role (Phase 3-3):
    ///
    /// - no descriptor passing (P3-2-R2-A03): `sendmsg`, `recvmsg`,
    ///   `sendmmsg`, `recvmmsg` fail with `EPERM`, so no role can send or
    ///   receive `SCM_RIGHTS` (or `SCM_CREDENTIALS`) on any socket it
    ///   holds. The roles read and write their connections with `read` /
    ///   `write` / `recvfrom` / `sendto` / `writev`, which carry no
    ///   ancillary data;
    /// - no access to other processes (P3-2-R2-A02): `ptrace`,
    ///   `process_vm_*`, `pidfd_*`, `kcmp`;
    /// - no further filter change: `seccomp` and `prctl(PR_SET_SECCOMP)`
    ///   (this program is installed last);
    /// - `clone3` and `io_uring` fail with `ENOSYS`.
    ///
    /// `allow_seccomp`: the view stacks the stricter child filter before the
    /// CGI's exec, so it must be able to call `seccomp` once more; the child
    /// filter's last program locks it. The web and the auth keep the lock in
    /// their own filter. A filter can only add restrictions, so allowing the
    /// view's own call cannot widen anything.
    fn common(
        errno_perm: &mut Rules,
        errno_nosys: &mut Rules,
        allow_seccomp: bool,
    ) -> Result<(), String> {
        if !allow_seccomp {
            errno_perm.insert(libc::SYS_seccomp, vec![]);
        }
        for nr in [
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
        ] {
            errno_perm.insert(nr, vec![]);
        }
        errno_perm.insert(
            libc::SYS_prctl,
            vec![rule(vec![cond(0, Op::Eq, libc::PR_SET_SECCOMP as u64)?])?],
        );
        for nr in [
            libc::SYS_clone3,
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
        ] {
            errno_nosys.insert(nr, vec![]);
        }
        Ok(())
    }

    /// The auth role (Phase 3-3, design `12` §7). Everything it needs is
    /// opened before the filters (the passwd file, `/proc/self/status`,
    /// its connections to the web); afterwards it can open no file at all,
    /// so its file-system access is exactly that list (an allowlist of
    /// descriptors, independent of the systemd version and of SELinux):
    ///
    /// - no `open` / `openat` / `creat` / `open_by_handle_at` (`EPERM`),
    ///   `openat2` (`ENOSYS`), no path lookups that tell about other files
    ///   (`stat`, `lstat`, `access`, `faccessat(2)`, `readlink(at)`);
    /// - no file-system change by path or descriptor (link, unlink, rename,
    ///   mkdir, rmdir, symlink, mknod, chmod, chown, truncate, times,
    ///   extended attributes, mount, chroot, inotify / fanotify);
    /// - no program and no child: `execve`, `execveat`, `fork`, `vfork`, and
    ///   `clone` without `CLONE_THREAD` fail (threads only);
    /// - no socket of any family, no `socketpair`, `connect`, `bind`,
    ///   `listen`, `accept`;
    /// - the rules of every role ([`common`]) and no namespace change.
    ///
    /// `newfstatat` / `statx` / `fstat` stay allowed (the C library and
    /// rustix use them for `fstat` of a held descriptor; seccomp cannot
    /// tell a path from an empty path): they give metadata, never content.
    fn auth(
        errno_af: &mut Rules,
        errno_perm: &mut Rules,
        errno_nosys: &mut Rules,
    ) -> Result<(), String> {
        errno_af.insert(libc::SYS_socket, vec![]);
        errno_af.insert(libc::SYS_socketpair, vec![]);
        for nr in [
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_accept,
            libc::SYS_accept4,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_userfaultfd,
            // files: nothing new is opened
            libc::SYS_open,
            libc::SYS_openat,
            libc::SYS_creat,
            libc::SYS_open_by_handle_at,
            libc::SYS_name_to_handle_at,
            libc::SYS_stat,
            libc::SYS_lstat,
            libc::SYS_access,
            libc::SYS_faccessat,
            libc::SYS_faccessat2,
            libc::SYS_readlink,
            libc::SYS_readlinkat,
            libc::SYS_chdir,
            libc::SYS_fchdir,
            // no change to any file
            libc::SYS_link,
            libc::SYS_linkat,
            libc::SYS_unlink,
            libc::SYS_unlinkat,
            libc::SYS_rename,
            libc::SYS_renameat,
            libc::SYS_renameat2,
            libc::SYS_mkdir,
            libc::SYS_mkdirat,
            libc::SYS_rmdir,
            libc::SYS_symlink,
            libc::SYS_symlinkat,
            libc::SYS_mknod,
            libc::SYS_mknodat,
            libc::SYS_chmod,
            libc::SYS_fchmod,
            libc::SYS_fchmodat,
            libc::SYS_chown,
            libc::SYS_fchown,
            libc::SYS_lchown,
            libc::SYS_fchownat,
            libc::SYS_truncate,
            libc::SYS_ftruncate,
            libc::SYS_fallocate,
            libc::SYS_utime,
            libc::SYS_utimes,
            libc::SYS_utimensat,
            libc::SYS_futimesat,
            libc::SYS_setxattr,
            libc::SYS_lsetxattr,
            libc::SYS_fsetxattr,
            libc::SYS_removexattr,
            libc::SYS_lremovexattr,
            libc::SYS_fremovexattr,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_chroot,
            libc::SYS_pivot_root,
            libc::SYS_inotify_init,
            libc::SYS_inotify_init1,
            libc::SYS_inotify_add_watch,
            libc::SYS_fanotify_init,
            libc::SYS_fanotify_mark,
            libc::SYS_acct,
            libc::SYS_swapon,
            libc::SYS_swapoff,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            // no program, no child process
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_fork,
            libc::SYS_vfork,
        ] {
            errno_perm.insert(nr, vec![]);
        }
        common(errno_perm, errno_nosys, false)?;
        let mut cl = vec![rule(vec![cond(0, Op::MaskedEq(CLONE_THREAD), 0)?])?];
        for f in CLONE_NS_FLAGS {
            cl.push(rule(vec![cond(0, Op::MaskedEq(f), f)?])?);
        }
        errno_perm.insert(libc::SYS_clone, cl);
        errno_nosys.insert(libc::SYS_openat2, vec![]);
        Ok(())
    }

    /// The view role (Phase 3-4, design `18` §5): runs the read-only CGIs.
    ///
    /// - no socket of any family, no `connect` / `bind` / `listen` / `accept`;
    /// - no write open (Q15): `open` / `openat` only when the flags carry no
    ///   write bit (`O_WRONLY`, `O_RDWR`, `O_CREAT`, `O_TRUNC`, `O_APPEND`,
    ///   `O_TMPFILE`), `openat2` refused (its flags are behind a pointer),
    ///   `creat` refused;
    /// - `execve` and `execveat` are allowed (the executor's one exec of
    ///   the CGI; Phase 4-6 corrected this comment, P3-5 NB06: the view's
    ///   filter refuses neither, see `tests/sandbox_p3_3.rs` `view_policy`);
    ///   `fork` / `clone` are allowed (the CGI is a child; the child gets
    ///   another filter, [`view_child`], which refuses `execveat`, `fork`,
    ///   `vfork` and new processes, and allows `clone` only for threads);
    /// - no file-system change, no namespace change, no `ptrace` /
    ///   `process_vm_*` / `pidfd_*` / `kcmp`, no `sendmsg` / `recvmsg`;
    /// - `kill` is allowed (the view ends its own child; it is not root).
    fn view(
        errno_af: &mut Rules,
        errno_perm: &mut Rules,
        errno_nosys: &mut Rules,
    ) -> Result<(), String> {
        errno_af.insert(libc::SYS_socket, vec![]);
        errno_af.insert(libc::SYS_socketpair, vec![]);
        for nr in [
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_accept,
            libc::SYS_accept4,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_userfaultfd,
            libc::SYS_creat,
            libc::SYS_open_by_handle_at,
            libc::SYS_name_to_handle_at,
            libc::SYS_stat,
            libc::SYS_lstat,
            libc::SYS_access,
            libc::SYS_faccessat,
            libc::SYS_faccessat2,
            libc::SYS_readlink,
            libc::SYS_readlinkat,
            libc::SYS_chdir,
            libc::SYS_fchdir,
            libc::SYS_link,
            libc::SYS_linkat,
            libc::SYS_unlink,
            libc::SYS_unlinkat,
            libc::SYS_rename,
            libc::SYS_renameat,
            libc::SYS_renameat2,
            libc::SYS_mkdir,
            libc::SYS_mkdirat,
            libc::SYS_rmdir,
            libc::SYS_symlink,
            libc::SYS_symlinkat,
            libc::SYS_mknod,
            libc::SYS_mknodat,
            libc::SYS_chmod,
            libc::SYS_fchmod,
            libc::SYS_fchmodat,
            libc::SYS_chown,
            libc::SYS_fchown,
            libc::SYS_lchown,
            libc::SYS_fchownat,
            libc::SYS_truncate,
            libc::SYS_ftruncate,
            libc::SYS_fallocate,
            libc::SYS_utime,
            libc::SYS_utimes,
            libc::SYS_utimensat,
            libc::SYS_futimesat,
            libc::SYS_setxattr,
            libc::SYS_lsetxattr,
            libc::SYS_fsetxattr,
            libc::SYS_removexattr,
            libc::SYS_lremovexattr,
            libc::SYS_fremovexattr,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_chroot,
            libc::SYS_pivot_root,
            libc::SYS_inotify_init,
            libc::SYS_inotify_init1,
            libc::SYS_inotify_add_watch,
            libc::SYS_fanotify_init,
            libc::SYS_fanotify_mark,
            libc::SYS_acct,
            libc::SYS_swapon,
            libc::SYS_swapoff,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_memfd_create,
        ] {
            errno_perm.insert(nr, vec![]);
        }
        errno_perm.insert(libc::SYS_openat, write_open_rules(2)?);
        errno_perm.insert(libc::SYS_open, write_open_rules(1)?);
        common(errno_perm, errno_nosys, true)?;
        errno_nosys.insert(libc::SYS_openat2, vec![]);
        Ok(())
    }

    /// The cmd helper (Phase 3-5, design `31` §7): the only role that may
    /// open the Nagios command FIFO for writing.
    ///
    /// - no socket of any family, no `connect` / `bind` / `listen` (the
    ///   listener comes from systemd or one checked bind before the
    ///   filters; `accept4` on it stays allowed);
    /// - `open` / `openat` refuse every write-making flag except
    ///   `O_WRONLY` (the FIFO open; the code opens exactly the configured
    ///   command file that way and everything else read-only): `O_RDWR`,
    ///   `O_CREAT`, `O_TRUNC`, `O_APPEND`, `O_TMPFILE` fail; `creat` and
    ///   `openat2` fail;
    /// - no program and no child process: `execve` / `execveat` / `fork` /
    ///   `vfork` fail, `clone` only as a thread;
    /// - no file-system change, no namespace change, no signalling or
    ///   ptrace of other processes, no descriptor passing;
    /// - `stat` family stays allowed (the helper checks the FIFO and the
    ///   configuration files by path; `newfstatat`/`statx`/`fstat` are
    ///   also what the C library uses for held descriptors).
    fn cmd(
        errno_af: &mut Rules,
        errno_perm: &mut Rules,
        errno_nosys: &mut Rules,
    ) -> Result<(), String> {
        errno_af.insert(libc::SYS_socket, vec![]);
        errno_af.insert(libc::SYS_socketpair, vec![]);
        for nr in [
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_userfaultfd,
            libc::SYS_creat,
            libc::SYS_open_by_handle_at,
            libc::SYS_name_to_handle_at,
            libc::SYS_readlink,
            libc::SYS_readlinkat,
            libc::SYS_chdir,
            libc::SYS_fchdir,
            libc::SYS_link,
            libc::SYS_linkat,
            libc::SYS_unlink,
            libc::SYS_unlinkat,
            libc::SYS_rename,
            libc::SYS_renameat,
            libc::SYS_renameat2,
            libc::SYS_mkdir,
            libc::SYS_mkdirat,
            libc::SYS_rmdir,
            libc::SYS_symlink,
            libc::SYS_symlinkat,
            libc::SYS_mknod,
            libc::SYS_mknodat,
            libc::SYS_chmod,
            libc::SYS_fchmod,
            libc::SYS_fchmodat,
            libc::SYS_chown,
            libc::SYS_fchown,
            libc::SYS_lchown,
            libc::SYS_fchownat,
            libc::SYS_truncate,
            libc::SYS_ftruncate,
            libc::SYS_fallocate,
            libc::SYS_utime,
            libc::SYS_utimes,
            libc::SYS_utimensat,
            libc::SYS_futimesat,
            libc::SYS_setxattr,
            libc::SYS_lsetxattr,
            libc::SYS_fsetxattr,
            libc::SYS_removexattr,
            libc::SYS_lremovexattr,
            libc::SYS_fremovexattr,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_chroot,
            libc::SYS_pivot_root,
            libc::SYS_inotify_init,
            libc::SYS_inotify_init1,
            libc::SYS_inotify_add_watch,
            libc::SYS_fanotify_init,
            libc::SYS_fanotify_mark,
            libc::SYS_acct,
            libc::SYS_swapon,
            libc::SYS_swapoff,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_memfd_create,
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_fork,
            libc::SYS_vfork,
            libc::SYS_kill,
            libc::SYS_tkill,
            libc::SYS_tgkill,
        ] {
            errno_perm.insert(nr, vec![]);
        }
        // write opens: O_WRONLY is the one allowed write (the FIFO);
        // O_RDWR and every create/truncate/append form fail
        let cmd_open = |flag_arg: u8| -> Result<Vec<SeccompRule>, String> {
            let bits: [u64; 5] = [
                libc::O_RDWR as u64,
                libc::O_CREAT as u64,
                libc::O_TRUNC as u64,
                libc::O_APPEND as u64,
                0x40_0000, // O_TMPFILE
            ];
            let mut v = Vec::new();
            for b in bits {
                v.push(rule(vec![cond(flag_arg, Op::MaskedEq(b), b)?])?);
            }
            Ok(v)
        };
        errno_perm.insert(libc::SYS_openat, cmd_open(2)?);
        errno_perm.insert(libc::SYS_open, cmd_open(1)?);
        common(errno_perm, errno_nosys, false)?;
        let mut cl = vec![rule(vec![cond(0, Op::MaskedEq(CLONE_THREAD), 0)?])?];
        for f in CLONE_NS_FLAGS {
            cl.push(rule(vec![cond(0, Op::MaskedEq(f), f)?])?);
        }
        errno_perm.insert(libc::SYS_clone, cl);
        errno_nosys.insert(libc::SYS_openat2, vec![]);
        Ok(())
    }

    /// Bits of an open flag word that make it a write: any one of them refuses
    /// the call (one rule per bit; the rules of a syscall are alternatives).
    fn write_open_rules(flag_arg: u8) -> Result<Vec<SeccompRule>, String> {
        let bits: [u64; 6] = [
            libc::O_WRONLY as u64,
            libc::O_RDWR as u64,
            libc::O_CREAT as u64,
            libc::O_TRUNC as u64,
            libc::O_APPEND as u64,
            0x40_0000, // O_TMPFILE (__O_TMPFILE | O_DIRECTORY)
        ];
        let mut v = Vec::new();
        for b in bits {
            v.push(rule(vec![cond(flag_arg, Op::MaskedEq(b), b)?])?);
        }
        Ok(v)
    }

    /// Extra rules for the CGI child, on top of the view's own filter: it
    /// can make no process (`clone` only with `CLONE_THREAD` and without a
    /// namespace flag: threads are allowed; Phase 4-6 corrected this
    /// comment, P3-5 NB06), cannot signal anyone, drop
    /// privileges or install another filter. `execveat` is refused; the one
    /// exec of the CGI is `execve` on the held descriptor's path, performed
    /// by the executor before it hands over. After that exec the same
    /// filters, `no_new_privs`, uid/gids and mount namespace persist, and
    /// the units hide every executable directory except the CGI directory
    /// (design 29 §2), so a further `execve` can only re-enter the fixed
    /// CGI table under identical restrictions: it cannot widen access.
    /// `prctl` may not change the parent-death signal (R1-B01/R2-B01): the
    /// executor arms `PR_SET_PDEATHSIG` under the view filter, before this
    /// filter is installed; from here on the CGI cannot clear it, so the
    /// kernel kills the CGI task when the supervisor dies. The other
    /// refused options (dumpable, keepcaps, securebits, ambient
    /// capabilities) cannot widen the CGI either.
    ///
    /// Phase 4-6-R2 (P46R1-B01): the CGI also cannot leave the supervisor's
    /// process group (`setsid`, `setpgid` refused: the view's group check
    /// must see every residual process), and it cannot close, duplicate,
    /// re-flag, unlock or otherwise release the inherited admission lock
    /// descriptor ([`ADMISSION_LOCK_FD`]): `close`, `dup`, `dup2`, `dup3`,
    /// `fcntl`, `ioctl` and `flock` are refused on that descriptor (only),
    /// and `close_range` is refused altogether. This keeps the flock held
    /// by the CGI task itself even if the view and supervisor end, so a new
    /// view process cannot run a CGI concurrently with a residual one.
    fn view_child(errno_perm: &mut Rules, errno_nosys: &mut Rules) -> Result<(), String> {
        let mut cl = vec![rule(vec![cond(0, Op::MaskedEq(CLONE_THREAD), 0)?])?];
        for f in CLONE_NS_FLAGS {
            cl.push(rule(vec![cond(0, Op::MaskedEq(f), f)?])?);
        }
        errno_perm.insert(libc::SYS_clone, cl);
        errno_perm.insert(libc::SYS_clone3, vec![]);
        for nr in [
            libc::SYS_fork,
            libc::SYS_vfork,
            // the one exec is execve; execveat is never used after it
            libc::SYS_execveat,
            libc::SYS_kill,
            libc::SYS_tkill,
            libc::SYS_tgkill,
            libc::SYS_setuid,
            libc::SYS_setgid,
            libc::SYS_setreuid,
            libc::SYS_setregid,
            libc::SYS_setresuid,
            libc::SYS_setresgid,
            libc::SYS_setfsuid,
            libc::SYS_setfsgid,
            libc::SYS_setgroups,
            libc::SYS_capset,
            libc::SYS_seccomp,
            libc::SYS_setrlimit,
            libc::SYS_personality,
            // stay in the supervisor's process group (P46R1-B01)
            libc::SYS_setsid,
            libc::SYS_setpgid,
            // no range close that could bypass the single-fd rule
            libc::SYS_close_range,
        ] {
            errno_perm.insert(nr, vec![]);
        }
        errno_perm.insert(
            libc::SYS_prctl,
            vec![
                rule(vec![cond(0, Op::Eq, libc::PR_SET_SECCOMP as u64)?])?,
                rule(vec![cond(0, Op::Eq, libc::PR_SET_PDEATHSIG as u64)?])?,
                rule(vec![cond(0, Op::Eq, libc::PR_SET_DUMPABLE as u64)?])?,
                rule(vec![cond(0, Op::Eq, libc::PR_SET_KEEPCAPS as u64)?])?,
                rule(vec![cond(0, Op::Eq, libc::PR_SET_SECUREBITS as u64)?])?,
                rule(vec![cond(0, Op::Eq, libc::PR_CAP_AMBIENT as u64)?])?,
            ],
        );
        // The admission lock descriptor cannot be closed, duplicated,
        // re-flagged, unlocked or detached from the CGI task.
        let lock_fd = ADMISSION_LOCK_FD as u64;
        let on_lock_fd = |arg: u8| -> Result<Vec<SeccompRule>, String> {
            Ok(vec![rule(vec![cond(arg, Op::Eq, lock_fd)?])?])
        };
        errno_perm.insert(libc::SYS_close, on_lock_fd(0)?);
        errno_perm.insert(libc::SYS_dup, on_lock_fd(0)?);
        for nr in [libc::SYS_dup2, libc::SYS_dup3] {
            let mut rules = on_lock_fd(0)?;
            rules.extend(on_lock_fd(1)?);
            errno_perm.insert(nr, rules);
        }
        for nr in [libc::SYS_fcntl, libc::SYS_ioctl, libc::SYS_flock] {
            errno_perm.insert(nr, on_lock_fd(0)?);
        }
        let _ = errno_nosys;
        Ok(())
    }

    /// The BPF programs of a role, in installation order. The `EPERM`
    /// program, which refuses `seccomp` itself, is installed last.
    pub fn programs(role: Role) -> Result<Vec<BpfProgram>, String> {
        let (mut af, mut perm, mut nosys) = (Rules::new(), Rules::new(), Rules::new());
        match role {
            Role::Web => web(&mut af, &mut perm, &mut nosys)?,
            Role::Auth => auth(&mut af, &mut perm, &mut nosys)?,
            Role::View => view(&mut af, &mut perm, &mut nosys)?,
            Role::Cmd => cmd(&mut af, &mut perm, &mut nosys)?,
        }
        Ok(vec![
            compile(af, libc::EAFNOSUPPORT)?,
            compile(nosys, libc::ENOSYS)?,
            compile(perm, libc::EPERM)?,
        ])
    }

    /// The additional filters of the CGI child of the view role (installed
    /// by the child itself, after the fork, before the exec).
    pub fn child_programs() -> Result<Vec<BpfProgram>, String> {
        let (mut perm, mut nosys) = (Rules::new(), Rules::new());
        view_child(&mut perm, &mut nosys)?;
        Ok(vec![
            compile(nosys, libc::ENOSYS)?,
            compile(perm, libc::EPERM)?,
        ])
    }

    /// Install the role's filters on the calling thread (and so on every
    /// thread and child it creates afterwards).
    pub fn apply(role: Role) -> Result<(), &'static str> {
        let progs = programs(role).map_err(|_| "sandbox_build_failed")?;
        for p in &progs {
            seccompiler::apply_filter(p).map_err(|_| "sandbox_failed")?;
        }
        Ok(())
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use imp::{apply, child_programs, programs, FIRST_FOREIGN_NR};

/// Other targets: no filter can be built, so a role that needs one does not
/// start.
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub fn apply(_role: Role) -> Result<(), &'static str> {
    Err("sandbox_unsupported_platform")
}

/// Hidden argument of the inheritance probe.
pub const PROBE_ARG: &str = "__sandbox-probe";

/// Families a role with no network access must not be able to open. Each
/// is tried with `socket()`; all must fail with `EAFNOSUPPORT`.
#[cfg(target_os = "linux")]
pub fn sockets_refused() -> Vec<(&'static str, bool)> {
    use rustix::net::{socket, AddressFamily as Af, SocketType as St};
    [
        (Af::INET, St::STREAM, "inet_stream"),
        (Af::INET, St::DGRAM, "inet_dgram"),
        (Af::INET6, St::STREAM, "inet6_stream"),
        (Af::INET6, St::DGRAM, "inet6_dgram"),
        (Af::NETLINK, St::DGRAM, "netlink"),
        (Af::PACKET, St::DGRAM, "packet"),
        (Af::UNIX, St::STREAM, "unix_stream"),
        (Af::UNIX, St::DGRAM, "unix_dgram"),
    ]
    .into_iter()
    .map(|(af, ty, n)| {
        (
            n,
            matches!(socket(af, ty, None), Err(rustix::io::Errno::AFNOSUPPORT)),
        )
    })
    .collect()
}

/// Whether this thread can no longer change its seccomp filters: installing
/// an allow-everything filter (which would change nothing) must fail.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn filters_locked() -> bool {
    let allow_all = vec![seccompiler::sock_filter {
        code: 0x06, // BPF_RET | BPF_K
        jt: 0,
        jf: 0,
        k: libc::SECCOMP_RET_ALLOW,
    }];
    seccompiler::apply_filter(&allow_all).is_err()
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub fn filters_locked() -> bool {
    false
}

/// The probe: exit 0 when this process (a child of a filtered role) runs
/// with `no_new_privs`, in seccomp filter mode, cannot open any socket and
/// cannot change its filters; 1 otherwise. It prints nothing and touches
/// nothing.
pub fn probe_main() -> i32 {
    #[cfg(target_os = "linux")]
    {
        let st = crate::safefs::read_text("/proc/self/status", 64 * 1024).unwrap_or_default();
        let ok = parse_seccomp(&st) == Some(2)
            && st
                .lines()
                .any(|l| l.split_whitespace().eq(["NoNewPrivs:", "1"]))
            && sockets_refused().iter().all(|(_, r)| *r)
            && filters_locked();
        if ok {
            return 0;
        }
    }
    1
}

/// The number of threads of this process, from `/proc/self/status`
/// (`Threads:`). The filters are installed while it is 1, so that no thread
/// escapes them.
pub fn parse_threads(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Threads:"))
        .and_then(|v| v.trim().parse().ok())
}

/// The `Seccomp:` mode of `/proc/self/status` (2 = filter).
pub fn parse_seccomp(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Seccomp:"))
        .and_then(|v| v.trim().parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_fields() {
        let s = "Name:\tx\nThreads:\t1\nSeccomp:\t2\n";
        assert_eq!(parse_threads(s), Some(1));
        assert_eq!(parse_seccomp(s), Some(2));
        assert_eq!(parse_threads("Threads:\tx\n"), None);
        assert_eq!(parse_seccomp("Name:\tx\n"), None);
    }

    /// The Linux tests that install the filters (on their own thread) and
    /// run the probe as a child are in `tests/sandbox_p3_2r2.rs`.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn programs_start_with_the_abi_guard() {
        for p in programs(Role::Web)
            .unwrap()
            .into_iter()
            .chain(programs(Role::Auth).unwrap())
        {
            assert_eq!((p[0].code, p[0].k), (0x20, 0));
            // any number >= 512 (x32 with or without bit 30, P3-2-R2-A01)
            assert_eq!((p[1].code, p[1].k), (0x35, 512));
            assert_eq!(p[2].k, libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32);
            // seccompiler's architecture check follows
            assert_eq!((p[3].code, p[3].k), (0x20, 4));
            assert!(p.len() < 4096);
        }
    }
}
