//! The formal layout (Phase 4-2, design `docs/phase4/07` §2, P42-G02):
//! the one list of everything `apply` creates. `apply` builds its steps
//! from it, and the reconciliation and the orphan detection of `plan`,
//! `status`, `rollback` and `uninstall` look at exactly the same list, so
//! the deployed assets and the checked assets cannot drift apart.
//!
//! Pure: no I/O. Ownership is never inferred from a name: an entry here
//! only says where Nagiwrap would put something; whether an object found
//! there is Nagiwrap's is decided by the change ledger.

use crate::ledger::AssetType;

/// The product binary the units run (a verified copy made by apply). Not
/// under /usr/bin, /usr/sbin or /usr/libexec: the view unit makes those
/// inaccessible.
pub const LIBEXEC_DIR: &str = "/usr/local/libexec/nagiwrap";
pub const BINARY: &str = "/usr/local/libexec/nagiwrap/nagiwrap";
pub const CONF_DIR: &str = "/etc/nagiwrap";
pub const WEB_CONF: &str = "/etc/nagiwrap/web.conf";
pub const TLS_DIR: &str = "/var/lib/nagiwrap/tls";
pub const VIEW_DIR: &str = "/var/lib/nagiwrap/view";
/// Phase 4-2-EL7-R1 (P42-EL7-B04): on EL8 to EL10 the view's mount point of
/// the RPM CGI directory (`BindReadOnlyPaths=/usr/lib64/nagios/cgi-bin:`
/// this). An empty directory apply makes, so systemd never creates a mount
/// point inside the view's tmpfs over `/usr/lib64/nagios` (SELinux denies
/// that to `init_t`: the tmpfs is labelled `lib_t`).
pub const VIEW_CGI_DIR: &str = "/var/lib/nagiwrap/view-cgi";
pub const UNIT_DIR: &str = "/etc/systemd/system";
/// Phase 1 coexistence: the minimal backup of the stock Apache Nagios
/// configuration (`/etc/httpd/conf.d/nagios.conf`) and the placeholder that
/// replaces it while coexistence is applied.
pub const APACHE_DIR: &str = "/var/lib/nagiwrap/apache";
pub const APACHE_CONF_BACKUP: &str = "/var/lib/nagiwrap/apache/nagios.conf.orig";
pub const NAGIOS_APACHE_CONF: &str = "/etc/httpd/conf.d/nagios.conf";
/// The Apache configuration file's managed placeholder: comments only, no
/// directive.  It must never change across Nagiwrap versions, so that an
/// update/refresh recognizes the recorded file by its SHA-256.
pub const NAGIOS_APACHE_PLACEHOLDER: &str =
    "# Managed by Nagiwrap (v0.2.0 coexistence): Nagios Apache publication is disabled.\n\
     # The original configuration is preserved and recorded in the change ledger.\n";

/// The two installation modes. Dedicated is v0.1.1's original mode (Apache
/// is masked and stopped; Nagiwrap owns 443/80). Coexist leaves Apache and
/// other applications running and publishes Nagiwrap on an explicitly
/// selected port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Dedicated,
    Coexist,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Dedicated => "dedicated",
            Mode::Coexist => "coexist",
        }
    }
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "dedicated" => Some(Mode::Dedicated),
            "coexist" => Some(Mode::Coexist),
            _ => None,
        }
    }
}

/// The explicitly selected listen ports of coexistence mode (Phase 1
/// supports port separation only; the address is systemd's wildcard).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoexistSpec {
    pub https_port: u16,
    pub http_port: Option<u16>,
}

impl CoexistSpec {
    pub fn valid(&self) -> bool {
        self.https_port != 0
            && self
                .http_port
                .is_none_or(|p| p != 0 && p != self.https_port)
    }
}

/// Runtime directories systemd makes (sockets, `RuntimeDirectory=`).
pub const RUN_DIR: &str = "/run/nagiwrap";
pub const RUN_WEB_DIR: &str = "/run/nagiwrap-web";
/// The view's serialization lock file (made by the view at run time).
pub const VIEW_LOCK: &str = "cgi.lock";
/// The view's second lock (`viewd::effective_lock_b_path`: the lock path
/// with `.b`), held by the CGI task itself.
pub const VIEW_LOCK_B: &str = "cgi.lock.b";
/// The view's lock files in `VIEW_DIR`. Phase 4-2-R3 (P42-R2-B01): apply
/// creates them (exclusively, as the view's own empty 0600 files) and
/// registers them with their creation evidence; the view only opens them
/// (it creates one only when it is missing, and such a file is not
/// Nagiwrap's evidence-backed asset).
pub const VIEW_LOCKS: [&str; 2] = [VIEW_LOCK, VIEW_LOCK_B];
/// The paths of the lock files apply creates (the TLS store's two locks and
/// the view's two locks). A lock in use is never removed.
pub const LOCK_FILES: [&str; 4] = [
    "/var/lib/nagiwrap/tls/lock",
    "/var/lib/nagiwrap/tls/reload-lock",
    "/var/lib/nagiwrap/view/cgi.lock",
    "/var/lib/nagiwrap/view/cgi.lock.b",
];

/// The units whose publication Nagiwrap takes over (masked by apply,
/// stopped by apply, shown by `systemctl show`, started again by a
/// restoration when they were active before).
pub const MASKED_UNITS: [&str; 2] = ["httpd.service", "httpd.socket"];

/// Phase 4-3-R1 (P43-A02): the unit names apply masks with a link to
/// `/dev/null` in the unit directory: the units above, and the template of
/// the instance service (`httpd@.service`, shipped by httpd on EL8 to
/// EL10; absent on EL7, where the mask then only reserves the name). A
/// template cannot be shown, started or stopped itself, so it is not in
/// [`MASKED_UNITS`]; an instance (`httpd@NAME.service`) loads from the
/// template and is masked with it, unless a unit file of that very instance
/// exists, which apply refuses (`apache_instances`).
pub const MASK_UNITS: [&str; 3] = ["httpd.service", "httpd.socket", "httpd@.service"];

/// Which unit set the OS needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    /// EL8: systemd 239.
    El8,
    /// EL9 and EL10: systemd 252 and later.
    El9Plus,
    /// EL7: systemd 219 (Phase 4-2-EL7): the view runs in a minimal root
    /// ([`EL7_ROOT`]) built from mount units, with verified CGI and HTML
    /// copies ([`EL7_STORE`]).
    El7,
}

/// The dedicated accounts: (name, supplementary group). Each has a group
/// of the same name, created first.
pub const ACCOUNTS: [(&str, Option<&str>); 4] = [
    ("nagiwrap-web", None),
    ("nagiwrap-auth", None),
    ("nagiwrap-view", Some("nagios")),
    ("nagiwrap-cmd", Some("nagios")),
];

/// The formal units, in installation order: (name, EL9+ text, EL8 text,
/// EL7 text).
const UNITS: [(&str, &str, &str, &str); 8] = [
    (
        "nagiwrap-tls-stage.service",
        include_str!("../assets/units/nagiwrap-tls-stage.service"),
        include_str!("../assets/units/nagiwrap-tls-stage.service"),
        include_str!("../assets/units/nagiwrap-tls-stage.service"),
    ),
    (
        "nagiwrap-web.socket",
        include_str!("../assets/units/nagiwrap-web.socket"),
        include_str!("../assets/units/nagiwrap-web.socket"),
        include_str!("../assets/units/nagiwrap-web.socket"),
    ),
    (
        "nagiwrap-web.service",
        include_str!("../assets/units/nagiwrap-web.service"),
        include_str!("../assets/units/nagiwrap-web.el8.service"),
        include_str!("../assets/units/nagiwrap-web.el7.service"),
    ),
    (
        "nagiwrap-auth.service",
        include_str!("../assets/units/nagiwrap-auth.service"),
        include_str!("../assets/units/nagiwrap-auth.el8.service"),
        include_str!("../assets/units/nagiwrap-auth.el7.service"),
    ),
    (
        "nagiwrap-view.socket",
        include_str!("../assets/units/nagiwrap-view.socket"),
        include_str!("../assets/units/nagiwrap-view.socket"),
        include_str!("../assets/units/nagiwrap-view.el7.socket"),
    ),
    (
        "nagiwrap-view@.service",
        include_str!("../assets/units/nagiwrap-view@.service"),
        include_str!("../assets/units/nagiwrap-view@.el8.service"),
        include_str!("../assets/units/nagiwrap-view@.el7.service"),
    ),
    (
        "nagiwrap-cmd.socket",
        include_str!("../assets/units/nagiwrap-cmd.socket"),
        include_str!("../assets/units/nagiwrap-cmd.socket"),
        include_str!("../assets/units/nagiwrap-cmd.socket"),
    ),
    (
        "nagiwrap-cmd.service",
        include_str!("../assets/units/nagiwrap-cmd.service"),
        include_str!("../assets/units/nagiwrap-cmd.el8.service"),
        include_str!("../assets/units/nagiwrap-cmd.el7.service"),
    ),
];

/// Unit names Nagiwrap installs on every variant.
pub fn unit_names() -> Vec<&'static str> {
    UNITS.iter().map(|u| u.0).collect()
}

/// Unit names Nagiwrap installs on the variant: the formal units, and on
/// EL7 the mount units of the view root.
pub fn unit_names_for(v: Variant) -> Vec<&'static str> {
    let mut n = unit_names();
    if v == Variant::El7 {
        n.extend(EL7_MOUNTS.iter().map(|m| m.0));
    }
    n
}

/// The unit file text for the variant (a mount unit only on EL7).
pub fn unit_text(name: &str, v: Variant) -> Option<&'static str> {
    if let Some(m) = EL7_MOUNTS.iter().find(|m| m.0 == name) {
        return (v == Variant::El7).then_some(m.2);
    }
    UNITS.iter().find(|u| u.0 == name).map(|u| match v {
        Variant::El9Plus => u.1,
        Variant::El8 => u.2,
        Variant::El7 => u.3,
    })
}

/// Phase 4-2-EL7: the minimal root the EL7 view runs in
/// (`RootDirectory=`). Its directories are made by apply (one registered
/// directory; the skeleton inside is listed in [`EL7_ROOT_DIRS`] and checked
/// and removed only when nothing is mounted below it).
pub const EL7_ROOT: &str = "/var/lib/nagiwrap/rootfs";
/// Phase 4-2-EL7: the verified CGI and HTML copies with their manifest and
/// the store's own record (one registered directory; the content is shown
/// to be Nagiwrap's by the record, as the TLS store's is).
pub const EL7_STORE: &str = "/var/lib/nagiwrap/el7";
/// The Nagios configuration directory whose group write apply removes on
/// EL7 (Owner decision, Phase 4-2-EL7): the strict path rule for cgi.cfg and
/// the passwd file. Restored by rollback/uninstall only when unchanged.
pub const NAGIOS_CONF_DIR: &str = "/etc/nagios";

/// The skeleton of the view root, relative to [`EL7_ROOT`], parents first:
/// the mount points of the mount units and the empty directories the view
/// needs. Every directory is root's, 0755, and holds nothing but what is
/// listed here (and, while mounted, what is mounted on it).
pub const EL7_ROOT_DIRS: [&str; 28] = [
    "usr",
    "usr/lib64",
    "usr/local",
    "usr/local/libexec",
    "usr/local/libexec/nagiwrap",
    "usr/share",
    "usr/share/nagios",
    "usr/share/nagios/html",
    "lib64",
    "etc",
    "etc/nagios",
    "etc/nagiwrap",
    "var",
    "var/spool",
    "var/spool/nagios",
    "var/log",
    "var/log/nagios",
    "var/lib",
    "var/lib/nagiwrap",
    "var/lib/nagiwrap/view",
    "var/lib/nagiwrap/el7",
    "var/lib/nagiwrap/rpmsrc",
    "var/tmp",
    "tmp",
    "dev",
    "proc",
    "run",
    "run/systemd",
];
/// The one file mount point of the view root (the time zone), an empty
/// 0644 file of root's.
pub const EL7_ROOT_FILES: [&str; 1] = ["etc/localtime"];

/// The EL7 mount units of the view root: (name, unit file path, text).
/// Started by the view instances (`Requires=`), stopped by rollback and
/// uninstall after the services and sockets, deepest first.
pub const EL7_MOUNTS: [(&str, &str, &str); 20] = [
    (
        "var-lib-nagiwrap-rootfs-usr-lib64.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-usr-lib64.mount",
        include_str!("../assets/units/el7/var-lib-nagiwrap-rootfs-usr-lib64.mount"),
    ),
    (
        "var-lib-nagiwrap-rootfs-usr-lib64-nagios.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-usr-lib64-nagios.mount",
        include_str!("../assets/units/el7/var-lib-nagiwrap-rootfs-usr-lib64-nagios.mount"),
    ),
    (
        "var-lib-nagiwrap-rootfs-lib64.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-lib64.mount",
        include_str!("../assets/units/el7/var-lib-nagiwrap-rootfs-lib64.mount"),
    ),
    (
        "var-lib-nagiwrap-rootfs-lib64-nagios.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-lib64-nagios.mount",
        include_str!("../assets/units/el7/var-lib-nagiwrap-rootfs-lib64-nagios.mount"),
    ),
    (
        "var-lib-nagiwrap-rootfs-usr-local-libexec-nagiwrap.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-usr-local-libexec-nagiwrap.mount",
        include_str!(
            "../assets/units/el7/var-lib-nagiwrap-rootfs-usr-local-libexec-nagiwrap.mount"
        ),
    ),
    (
        "var-lib-nagiwrap-rootfs-etc-nagios.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-etc-nagios.mount",
        include_str!("../assets/units/el7/var-lib-nagiwrap-rootfs-etc-nagios.mount"),
    ),
    (
        "var-lib-nagiwrap-rootfs-etc-nagios-objects.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-etc-nagios-objects.mount",
        include_str!("../assets/units/el7/var-lib-nagiwrap-rootfs-etc-nagios-objects.mount"),
    ),
    (
        "var-lib-nagiwrap-rootfs-etc-nagios-private.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-etc-nagios-private.mount",
        include_str!("../assets/units/el7/var-lib-nagiwrap-rootfs-etc-nagios-private.mount"),
    ),
    (
        "var-lib-nagiwrap-rootfs-etc-nagiwrap.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-etc-nagiwrap.mount",
        include_str!("../assets/units/el7/var-lib-nagiwrap-rootfs-etc-nagiwrap.mount"),
    ),
    (
        "var-lib-nagiwrap-rootfs-etc-localtime.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-etc-localtime.mount",
        include_str!("../assets/units/el7/var-lib-nagiwrap-rootfs-etc-localtime.mount"),
    ),
    (
        "var-lib-nagiwrap-rootfs-var-spool-nagios.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-var-spool-nagios.mount",
        include_str!("../assets/units/el7/var-lib-nagiwrap-rootfs-var-spool-nagios.mount"),
    ),
    (
        "var-lib-nagiwrap-rootfs-var-spool-nagios-cmd.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-var-spool-nagios-cmd.mount",
        include_str!("../assets/units/el7/var-lib-nagiwrap-rootfs-var-spool-nagios-cmd.mount"),
    ),
    (
        "var-lib-nagiwrap-rootfs-var-spool-nagios-checkresults.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-var-spool-nagios-checkresults.mount",
        include_str!(
            "../assets/units/el7/var-lib-nagiwrap-rootfs-var-spool-nagios-checkresults.mount"
        ),
    ),
    (
        "var-lib-nagiwrap-rootfs-var-log-nagios.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-var-log-nagios.mount",
        include_str!("../assets/units/el7/var-lib-nagiwrap-rootfs-var-log-nagios.mount"),
    ),
    (
        "var-lib-nagiwrap-rootfs-var-lib-nagiwrap-view.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-var-lib-nagiwrap-view.mount",
        include_str!("../assets/units/el7/var-lib-nagiwrap-rootfs-var-lib-nagiwrap-view.mount"),
    ),
    (
        "var-lib-nagiwrap-rootfs-var-lib-nagiwrap-el7.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-var-lib-nagiwrap-el7.mount",
        include_str!("../assets/units/el7/var-lib-nagiwrap-rootfs-var-lib-nagiwrap-el7.mount"),
    ),
    (
        "var-lib-nagiwrap-rootfs-usr-share-nagios-html.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-usr-share-nagios-html.mount",
        include_str!("../assets/units/el7/var-lib-nagiwrap-rootfs-usr-share-nagios-html.mount"),
    ),
    (
        "var-lib-nagiwrap-rootfs-proc.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-proc.mount",
        include_str!("../assets/units/el7/var-lib-nagiwrap-rootfs-proc.mount"),
    ),
    (
        "var-lib-nagiwrap-rootfs-run-systemd.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-run-systemd.mount",
        include_str!("../assets/units/el7/var-lib-nagiwrap-rootfs-run-systemd.mount"),
    ),
    (
        "var-lib-nagiwrap-rootfs-var-lib-nagiwrap-rpmsrc.mount",
        "/etc/systemd/system/var-lib-nagiwrap-rootfs-var-lib-nagiwrap-rpmsrc.mount",
        include_str!("../assets/units/el7/var-lib-nagiwrap-rootfs-var-lib-nagiwrap-rpmsrc.mount"),
    ),
];

/// The mount point (`Where=`) of a mount unit text.
pub fn el7_mount_where(text: &str) -> Option<&str> {
    text.lines().find_map(|l| l.strip_prefix("Where="))
}

/// The EL7 mount units in their stop order: deepest mount point first (a
/// mask before the bind it is on).
pub fn el7_mount_stop_order() -> Vec<&'static str> {
    let mut m: Vec<(&'static str, &'static str)> = EL7_MOUNTS
        .iter()
        .map(|(n, _, t)| (*n, el7_mount_where(t).unwrap_or("")))
        .collect();
    m.sort_by_key(|(n, w)| (std::cmp::Reverse(w.matches('/').count()), *n));
    m.into_iter().map(|(n, _)| n).collect()
}

/// The sockets, started first and on their own: `systemctl start` returns
/// once they listen (on EL7 the view socket after its view root is
/// mounted), so that the web, which connects to the view only when it
/// starts, never starts before the view socket listens (Phase 4-3-R1:
/// started together, the web of a CentOS 7 refresh started first and its
/// CGI pages stayed 503).
pub const START_SOCKETS: [&str; 3] = [
    "nagiwrap-cmd.socket",
    "nagiwrap-view.socket",
    "nagiwrap-web.socket",
];

/// The services, started after the sockets (systemd orders the rest by
/// their dependencies).
pub const START_SERVICES: [&str; 3] = [
    "nagiwrap-auth.service",
    "nagiwrap-cmd.service",
    "nagiwrap-web.service",
];

/// Everything stopped by rollback/uninstall: the services first, then the
/// sockets (so nothing re-activates a stopped service).
pub const STOP_ORDER: [&str; 8] = [
    "nagiwrap-web.service",
    "nagiwrap-auth.service",
    "nagiwrap-cmd.service",
    "nagiwrap-tls-stage.service",
    "nagiwrap-view@*.service",
    "nagiwrap-web.socket",
    "nagiwrap-view.socket",
    "nagiwrap-cmd.socket",
];

/// Who owns a created object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    Root,
    /// The group (or user) of this name, resolved after the accounts exist.
    Account(&'static str),
}

/// What a created file contains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Content {
    /// A unit file from [`unit_text`].
    Unit(&'static str),
    /// The generated `web.conf`.
    WebConf,
    /// The verified copy of the running binary.
    Binary,
    /// Phase 4-2-R3: a lock file. Its content is a random line written
    /// once when apply creates it (nothing writes to a lock file after):
    /// the ledger's recorded hash then tells it from a file of the same
    /// name and attributes that somebody else made, also when the file
    /// system gives that file the same device/inode (XFS reuses the inode
    /// number of a deleted file at once).
    Lock,
    /// The generated `nagiwrap-web.socket` (dedicated output is the
    /// historical static unit byte for byte; coexistence writes the
    /// explicitly selected ports).
    WebSocket,
    /// The managed copy of the original stock Apache Nagios configuration
    /// (coexistence mode only).
    ApacheConfBackup,
}

/// One created directory or file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathItem {
    pub path: &'static str,
    pub asset_type: AssetType,
    /// Phase 4-2-R3: the owning user (root, or a dedicated account for the
    /// view's lock files).
    pub owner: Owner,
    pub group: Owner,
    pub mode: u32,
    pub content: Option<Content>,
    /// Phase 4-2-EL7: made only on this variant (`None`: on every variant).
    /// Every item is still observed on every variant (the orphan detection
    /// and the removal look at the whole list).
    pub only: &'static [Variant],
}

/// One publication link (enable or mask).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkItem {
    pub path: String,
    pub target: String,
}

/// The wants directories the enable links live in. Created by apply only
/// when absent (then a managed directory, removed by uninstall only when
/// empty).
pub const WANTS_DIRS: [&str; 2] = [
    "/etc/systemd/system/sockets.target.wants",
    "/etc/systemd/system/multi-user.target.wants",
];

/// The files and directories apply creates, in creation order (a
/// directory before what it holds). Accounts come before all of them.
pub fn path_items() -> Vec<PathItem> {
    let mut v = vec![
        PathItem {
            path: LIBEXEC_DIR,
            asset_type: AssetType::Directory,
            owner: Owner::Root,
            group: Owner::Root,
            mode: 0o755,
            content: None,
            only: &[],
        },
        PathItem {
            path: BINARY,
            asset_type: AssetType::File,
            owner: Owner::Root,
            group: Owner::Root,
            mode: 0o755,
            content: Some(Content::Binary),
            only: &[],
        },
        PathItem {
            path: CONF_DIR,
            asset_type: AssetType::Directory,
            owner: Owner::Root,
            group: Owner::Root,
            mode: 0o755,
            content: None,
            only: &[],
        },
        PathItem {
            path: WEB_CONF,
            asset_type: AssetType::File,
            owner: Owner::Root,
            group: Owner::Root,
            mode: 0o644,
            content: Some(Content::WebConf),
            only: &[],
        },
        PathItem {
            path: TLS_DIR,
            asset_type: AssetType::Directory,
            owner: Owner::Root,
            group: Owner::Account("nagiwrap-web"),
            mode: 0o750,
            content: None,
            only: &[],
        },
        PathItem {
            path: VIEW_DIR,
            asset_type: AssetType::Directory,
            owner: Owner::Root,
            group: Owner::Account("nagiwrap-view"),
            // Phase 4-2-R3: apply makes the view's lock files, so the view
            // needs no write access to the directory (only to its two
            // files); a directory nobody but root can change is also what
            // the strict path rules require to observe and remove them
            mode: 0o750,
            content: None,
            only: &[],
        },
    ];
    // Phase 4-2-EL7-R1: the mount point of the CGI directory (EL8 to EL10)
    v.push(PathItem {
        path: VIEW_CGI_DIR,
        asset_type: AssetType::Directory,
        owner: Owner::Root,
        group: Owner::Root,
        mode: 0o755,
        content: None,
        only: &[Variant::El8, Variant::El9Plus],
    });
    // Phase 4-2-EL7: the verified copies and the view root (EL7 only)
    for path in [EL7_STORE, EL7_ROOT] {
        v.push(PathItem {
            path,
            asset_type: AssetType::Directory,
            owner: Owner::Root,
            group: Owner::Root,
            mode: 0o755,
            content: None,
            only: &[Variant::El7],
        });
    }
    // Phase 4-2-R3 (P42-R2-B01): the lock files, made by apply with their
    // creation evidence (never adopted from what exists)
    for (i, path) in LOCK_FILES.into_iter().enumerate() {
        let who = if i < 2 {
            Owner::Root
        } else {
            Owner::Account("nagiwrap-view")
        };
        v.push(PathItem {
            path,
            asset_type: AssetType::File,
            owner: who,
            group: who,
            mode: 0o600,
            content: Some(Content::Lock),
            only: &[],
        });
    }
    for (name, _, _, _) in UNITS {
        v.push(PathItem {
            path: unit_path(name),
            asset_type: if name.ends_with(".socket") {
                AssetType::Socket
            } else {
                AssetType::Unit
            },
            owner: Owner::Root,
            group: Owner::Root,
            mode: 0o644,
            content: Some(if name == "nagiwrap-web.socket" {
                Content::WebSocket
            } else {
                Content::Unit(name)
            }),
            only: &[],
        });
    }
    for (name, path, _) in EL7_MOUNTS {
        v.push(PathItem {
            path,
            asset_type: AssetType::Unit,
            owner: Owner::Root,
            group: Owner::Root,
            mode: 0o644,
            content: Some(Content::Unit(name)),
            only: &[Variant::El7],
        });
    }
    v
}

/// The files and directories this mode creates, including the backup of
/// the stock Apache Nagios configuration in coexistence mode.
pub fn path_items_for(mode: Mode) -> Vec<PathItem> {
    let mut v = path_items();
    if mode == Mode::Coexist {
        v.push(PathItem {
            path: APACHE_DIR,
            asset_type: AssetType::Directory,
            owner: Owner::Root,
            group: Owner::Root,
            mode: 0o700,
            content: None,
            only: &[],
        });
        v.push(PathItem {
            path: APACHE_CONF_BACKUP,
            asset_type: AssetType::File,
            owner: Owner::Root,
            group: Owner::Root,
            mode: 0o600,
            content: Some(Content::ApacheConfBackup),
            only: &[],
        });
    }
    v
}

/// The publication links for a mode: the enable links of the formal units
/// and, in dedicated mode only, the Apache masks. Coexistence never masks
/// Apache.
pub fn links_for(mode: Mode) -> Vec<LinkItem> {
    let mut v = links();
    if mode == Mode::Coexist {
        v.retain(|l| !is_mask(l));
    }
    v
}

/// `/etc/systemd/system/<name>` for a known unit name (static).
fn unit_path(name: &str) -> &'static str {
    match name {
        "nagiwrap-tls-stage.service" => "/etc/systemd/system/nagiwrap-tls-stage.service",
        "nagiwrap-web.socket" => "/etc/systemd/system/nagiwrap-web.socket",
        "nagiwrap-web.service" => "/etc/systemd/system/nagiwrap-web.service",
        "nagiwrap-auth.service" => "/etc/systemd/system/nagiwrap-auth.service",
        "nagiwrap-view.socket" => "/etc/systemd/system/nagiwrap-view.socket",
        "nagiwrap-view@.service" => "/etc/systemd/system/nagiwrap-view@.service",
        "nagiwrap-cmd.socket" => "/etc/systemd/system/nagiwrap-cmd.socket",
        "nagiwrap-cmd.service" => "/etc/systemd/system/nagiwrap-cmd.service",
        _ => "/nonexistent",
    }
}

/// The publication links: the enable links of the formal units (their
/// `[Install]` sections; the view template has no instance and is
/// activated by its socket) and the masks of the Apache units.
pub fn links() -> Vec<LinkItem> {
    let mut v = Vec::new();
    for u in [
        "nagiwrap-web.socket",
        "nagiwrap-view.socket",
        "nagiwrap-cmd.socket",
    ] {
        v.push(LinkItem {
            path: format!("{}/{}", WANTS_DIRS[0], u),
            target: format!("{UNIT_DIR}/{u}"),
        });
    }
    for u in [
        "nagiwrap-web.service",
        "nagiwrap-auth.service",
        "nagiwrap-cmd.service",
    ] {
        v.push(LinkItem {
            path: format!("{}/{}", WANTS_DIRS[1], u),
            target: format!("{UNIT_DIR}/{u}"),
        });
    }
    for u in MASK_UNITS {
        v.push(LinkItem {
            path: format!("{UNIT_DIR}/{u}"),
            target: "/dev/null".to_string(),
        });
    }
    v
}

/// Whether a link is one of the Apache masks.
pub fn is_mask(l: &LinkItem) -> bool {
    l.target == "/dev/null"
}

/// Every path the formal layout can hold (the orphan detection looks at
/// all of them): created paths, links, runtime directories. The wants
/// directories are not included (they normally exist without Nagiwrap).
pub fn known_paths() -> Vec<String> {
    let mut v: Vec<String> = path_items().iter().map(|p| p.path.to_string()).collect();
    v.extend(links().into_iter().filter(|l| !is_mask(l)).map(|l| l.path));
    v.push(RUN_DIR.to_string());
    v.push(RUN_WEB_DIR.to_string());
    // Phase 1 coexistence: a leftover backup or its directory without a
    // ledger is something under Nagiwrap's formal layout too.
    v.push(APACHE_DIR.to_string());
    v.push(APACHE_CONF_BACKUP.to_string());
    v
}

/// The generated `web.conf`. `names` are the server names (validated by
/// the caller with the web's own parser before anything is written).
/// The generated `web.conf` for a mode. Dedicated output is byte-for-byte
/// the v0.1.1 text; coexistence writes the explicitly selected ports and
/// only enables HTTP redirection when a port was given.
#[allow(clippy::too_many_arguments)]
pub fn web_conf_for(
    mode: Mode,
    spec: Option<CoexistSpec>,
    names: &[String],
    web_uid: u32,
    web_gid: u32,
    auth_uid: u32,
    auth_passwd: &str,
    v: Variant,
) -> String {
    let (https_port, http_port, http_redirect) = match (mode, spec) {
        (Mode::Dedicated, _) | (_, None) => (443u16, 80u16, true),
        (Mode::Coexist, Some(s)) => (
            s.https_port,
            s.http_port.unwrap_or(80),
            s.http_port.is_some(),
        ),
    };
    // Phase 4-2-EL7: the view runs the verified copies (checked against
    // their manifest and their RPM source on every request) and the web
    // serves the verified HTML copies
    let el7 = if v == Variant::El7 {
        format!(
            "nagios_cgi_dir = {EL7_STORE}/cgi-bin\n\
             nagios_cgi_manifest = {EL7_STORE}/cgi-manifest\n\
             nagios_cgi_source_dir = /var/lib/nagiwrap/rpmsrc\n\
             nagios_html = {EL7_STORE}/html\n"
        )
    } else {
        // Phase 4-2-EL7-R1: the RPM CGI directory as the view's unit binds it
        format!("nagios_cgi_dir = {VIEW_CGI_DIR}\n")
    };
    format!(
        "# Generated by `nagiwrap apply` (Phase 4-2). Managed by the change ledger.\n\
         server_names = {}\n\
         https_port = {https_port}\n\
         http_port = {http_port}\n\
         http_redirect = {http_redirect}\n\
         tls_dir = {TLS_DIR}\n\
         tls_source = self-signed\n\
         tls_group = {web_gid}\n\
         status_dir = {RUN_WEB_DIR}\n\
         web_uid = {web_uid}\n\
         auth_ipc = {RUN_DIR}/auth-ipc.sock\n\
         auth_passwd = {auth_passwd}\n\
         auth_uid = {auth_uid}\n\
         view_ipc = {RUN_DIR}/view.sock\n\
         cmd_ipc = {RUN_DIR}/cmd.sock\n\
         nagios_main_cfg = /etc/nagios/nagios.cfg\n\
         nagios_cgi_cfg = /etc/nagios/cgi.cfg\n\
         {el7}",
        names.join(", ")
    )
}

/// The generated web socket unit for a mode: dedicated is the historical
/// static unit unchanged; coexistence has the explicit HTTPS listener and,
/// only when requested, the HTTP redirect listener.
pub fn web_socket_text(mode: Mode, spec: Option<CoexistSpec>) -> Option<String> {
    let base = include_str!("../assets/units/nagiwrap-web.socket");
    match (mode, spec) {
        (Mode::Dedicated, _) | (_, None) => Some(base.to_string()),
        (Mode::Coexist, Some(s)) if s.valid() => {
            let mut t = base.replace(
                "ListenStream=443",
                &format!("ListenStream={}", s.https_port),
            );
            match s.http_port {
                Some(p) => t = t.replace("ListenStream=80", &format!("ListenStream={p}")),
                None => t = t.replace("ListenStream=80\n", ""),
            }
            Some(t)
        }
        _ => None,
    }
}

pub fn web_conf(
    names: &[String],
    web_uid: u32,
    web_gid: u32,
    auth_uid: u32,
    auth_passwd: &str,
    v: Variant,
) -> String {
    web_conf_for(
        Mode::Dedicated,
        None,
        names,
        web_uid,
        web_gid,
        auth_uid,
        auth_passwd,
        v,
    )
}
