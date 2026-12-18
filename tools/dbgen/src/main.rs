#![forbid(unsafe_code)]
//! `nagiwrap-dbgen`: see `docs/phase2/04-dbgen-and-distribution.md`.

use nagiwrap_dbgen::{build, fetch, raw, sign};
use std::path::{Path, PathBuf};
use std::process::exit;

const USAGE: &str = "usage:
  nagiwrap-dbgen select-vex --archive DIR --raw DIR --archive-date YYYY-MM-DD
  nagiwrap-dbgen fetch --raw DIR [--only kev,epel,rocky,vex-delta] [--max-vex N]
  nagiwrap-dbgen build --raw DIR --serial N --generated-at TIME --epoch N --out FILE
                       [--validity-days 7] [--alerts FILE] [--stats FILE]
                       [--previous FILE --min-remaining-hours 48]
  nagiwrap-dbgen build-release --raw DIR --serial N --generated-at TIME --epoch N --out FILE
                       [--validity-days 7] [--alerts FILE] [--stats FILE]
                       [--previous FILE --min-remaining-hours 48]
  nagiwrap-dbgen sign-test --doc FILE --seed SEED --epoch N --rev-seq N [--revoke 1,2] --out FILE
  nagiwrap-dbgen revocation-test --seed SEED --seq N --issued-at TIME [--revoke 1,2] [--min-valid N] --out FILE
  nagiwrap-dbgen test-public --seed SEED --out DIR
  nagiwrap-dbgen file-test-public --label LABEL --seed SEED --out FILE
  nagiwrap-dbgen sign-file-test --file FILE --label LABEL --seed SEED --comment TEXT --out FILE
  nagiwrap-dbgen verify-file --file FILE --sig FILE --pub FILE
  nagiwrap-dbgen assemble --doc F --doc-sig F --cert F --cert-sig F [--cert F --cert-sig F]
                          --rev F --rev-sig F --out FILE
  nagiwrap-dbgen verify --bundle FILE --root-pub FILE [--now TIME]
  nagiwrap-dbgen verify-release --bundle FILE --root-pub FILE [--now TIME]
exit codes: 0 done, 1 error, 2 usage, 3 build: content unchanged (nothing written)";

struct Args(Vec<(String, String)>);

impl Args {
    fn parse(a: &[String]) -> Args {
        let mut v = Vec::new();
        let mut i = 0;
        while i < a.len() {
            let k = a[i]
                .strip_prefix("--")
                .unwrap_or_else(|| usage(&format!("unexpected {}", a[i])));
            let val = a
                .get(i + 1)
                .cloned()
                .unwrap_or_else(|| usage(&format!("--{} needs a value", k)));
            v.push((k.to_string(), val));
            i += 2;
        }
        Args(v)
    }
    fn opt(&self, k: &str) -> Option<&str> {
        self.0.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_str())
    }
    fn all(&self, k: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(x, _)| x == k)
            .map(|(_, v)| v.as_str())
            .collect()
    }
    fn req(&self, k: &str) -> &str {
        self.opt(k)
            .unwrap_or_else(|| usage(&format!("--{} is required", k)))
    }
    fn num(&self, k: &str) -> u64 {
        self.req(k)
            .parse()
            .unwrap_or_else(|_| usage(&format!("--{}: not a number", k)))
    }
    fn time(&self, k: &str) -> i64 {
        nagiwrap::parse::parse_utc(self.req(k))
            .unwrap_or_else(|| usage(&format!("--{}: not a UTC time (YYYY-MM-DDTHH:MM:SSZ)", k)))
    }
}

fn usage(msg: &str) -> ! {
    eprintln!("nagiwrap-dbgen: {}\n{}", msg, USAGE);
    exit(2)
}

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("nagiwrap-dbgen: {}", msg);
    exit(1)
}

fn read(p: &str, max: usize) -> String {
    raw::read_limited(Path::new(p), max).unwrap_or_else(|e| fail(e))
}

fn write_new(p: &str, text: &str) {
    use std::io::Write as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(p)
        .unwrap_or_else(|e| fail(format!("{}: {}", p, e.kind())));
    f.write_all(text.as_bytes())
        .and_then(|_| f.sync_all())
        .unwrap_or_else(|e| fail(format!("{}: {}", p, e.kind())));
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_else(|_| fail("system clock before 1970"))
}

fn run_build(a: &Args, release: bool) {
    let p = build::Params {
        serial: a.num("serial"),
        generated_at: a.time("generated-at"),
        validity_days: a
            .opt("validity-days")
            .map(|v| v.parse().unwrap_or_else(|_| usage("--validity-days")))
            .unwrap_or(7),
        signing_epoch: a.num("epoch"),
    };
    if !(1..=31).contains(&p.validity_days) {
        usage("--validity-days: 1..31");
    }
    let alerts = a
        .opt("alerts")
        .map(|f| build::parse_alerts(&read(f, 1024 * 1024)).unwrap_or_else(|e| fail(e)))
        .unwrap_or_default();
    let b = if release {
        build::build_release(Path::new(a.req("raw")), &p, &alerts)
    } else {
        build::build(Path::new(a.req("raw")), &p, &alerts)
    }
    .unwrap_or_else(|e| fail(e));
    if let Some(prev) = a.opt("previous") {
        let (pserial, pexp, pdigest) =
            build::content_sha256_of(&read(prev, nagiwrap::dbsig::MAX_DB_DOC))
                .unwrap_or_else(|e| fail(e));
        if p.serial <= pserial {
            fail(format!(
                "--serial {} must be greater than the previous serial {}",
                p.serial, pserial
            ));
        }
        let min_h: i64 = a
            .opt("min-remaining-hours")
            .map(|v| v.parse().unwrap_or_else(|_| usage("--min-remaining-hours")))
            .unwrap_or(48);
        if pdigest == b.content_sha256 && pexp - p.generated_at > min_h * 3600 {
            eprintln!(
                "content unchanged and the previous DB is valid for more than {} hours: no new DB",
                min_h
            );
            exit(3);
        }
    }
    write_new(a.req("out"), &b.doc);
    let mut stats = serde_json::Map::new();
    for (k, v) in &b.stats {
        stats.insert(k.clone(), serde_json::json!(v));
    }
    let summary = serde_json::json!({
        "serial": p.serial, "content_sha256": b.content_sha256,
        "doc_sha256": raw::sha256_hex(b.doc.as_bytes()), "doc_bytes": b.doc.len(),
        "stats": stats,
        "sources": b.sources.iter().map(|s| serde_json::json!({"name": s.name, "status": s.status, "errors": s.errors.len()})).collect::<Vec<_>>(),
    });
    let text = format!(
        "{}\n",
        serde_json::to_string_pretty(&summary).unwrap_or_default()
    );
    match a.opt("stats") {
        Some(f) => write_new(f, &text),
        None => print!("{}", text),
    }
}

fn run_verify(a: &Args, release: bool) {
    let b = read(a.req("bundle"), nagiwrap::dbsig::MAX_BUNDLE as usize);
    let roots: Vec<String> = read(a.req("root-pub"), 65536)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("untrusted comment"))
        .map(String::from)
        .collect();
    let t = a.opt("now").map(|_| a.time("now")).unwrap_or_else(now);
    let r = if release {
        sign::verify_release(&b, &roots, t)
    } else {
        sign::verify(&b, &roots, t)
    };
    match r {
        Ok(v) => println!("{}", v),
        Err(e) => fail(e),
    }
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = argv.first() else {
        usage("no command")
    };
    let a = Args::parse(&argv[1..]);
    match cmd.as_str() {
        "select-vex" => {
            let rawd = PathBuf::from(a.req("raw"));
            let t = nagiwrap::parse::parse_utc(&format!("{}T00:00:00Z", a.req("archive-date")))
                .unwrap_or_else(|| usage("--archive-date: YYYY-MM-DD"));
            let s =
                raw::select_vex(Path::new(a.req("archive")), &rawd, t).unwrap_or_else(|e| fail(e));
            let mut all = raw::read_manifest_or_new(&rawd).unwrap_or_else(|e| fail(e));
            all.retain(|x| x.name != s.name);
            eprintln!(
                "rhel-vex: {} documents selected, status {}",
                s.files.len(),
                s.status
            );
            all.push(s);
            all.sort_by(|x, y| x.name.cmp(&y.name));
            raw::commit_manifest(&rawd, &all).unwrap_or_else(|e| fail(e));
        }
        "fetch" => {
            let rawd = PathBuf::from(a.req("raw"));
            let only: Vec<&str> = a
                .opt("only")
                .unwrap_or("kev,epel,rocky,vex-delta")
                .split(',')
                .collect();
            let f = fetch::Fetcher::new("nagiwrap-dbgen/0.1")
                .unwrap_or_else(|e| fail(format!("cannot load OS CA bundle: {e}")));
            let t = now();
            let mut all = raw::read_manifest_or_new(&rawd).unwrap_or_else(|e| fail(e));
            let put = |s: raw::SourceRaw, all: &mut Vec<raw::SourceRaw>| {
                eprintln!(
                    "{}: status {}, {} files, {} errors",
                    s.name,
                    s.status,
                    s.files.len(),
                    s.errors.len()
                );
                all.retain(|x| x.name != s.name);
                all.push(s);
            };
            for o in only {
                match o {
                    "kev" => put(raw::fetch_kev(&f, &rawd, t), &mut all),
                    "epel" => put(raw::fetch_bodhi(&f, &rawd, t), &mut all),
                    "rocky" => put(raw::fetch_rocky(&f, &rawd, t), &mut all),
                    "vex-delta" => {
                        let prev = all
                            .iter()
                            .find(|x| x.name == "rhel-vex")
                            .cloned()
                            .unwrap_or_else(|| {
                                fail("vex-delta needs a selection (select-vex) first")
                            });
                        let max = a
                            .opt("max-vex")
                            .map(|m| m.parse().unwrap_or_else(|_| usage("--max-vex")))
                            .unwrap_or(5000);
                        put(raw::vex_delta(&f, &rawd, &prev, t, max), &mut all)
                    }
                    x => usage(&format!("unknown source {}", x)),
                }
            }
            all.sort_by(|x, y| x.name.cmp(&y.name));
            raw::commit_manifest(&rawd, &all).unwrap_or_else(|e| fail(e));
        }
        "build" => run_build(&a, false),
        "build-release" => run_build(&a, true),
        "sign-test" => {
            let doc = read(a.req("doc"), nagiwrap::dbsig::MAX_DB_DOC);
            let d = nagiwrap::dbdoc::parse(&doc).unwrap_or_else(|e| fail(e));
            let epoch = a.num("epoch");
            if d.signing_epoch != epoch {
                fail("--epoch differs from the document's signing_epoch");
            }
            let keys = sign::TestKeys::new(a.req("seed"));
            let revoked: Vec<u64> = a
                .opt("revoke")
                .map(|r| {
                    r.split(',')
                        .map(|x| x.parse().unwrap_or_else(|_| usage("--revoke")))
                        .collect()
                })
                .unwrap_or_default();
            let cert = keys.cert(epoch, d.generated_at - 86_400, d.generated_at + 90 * 86_400);
            let rev = keys.revocations(a.num("rev-seq"), d.generated_at, &revoked, 0);
            let dsig = keys.signer(epoch).sign(doc.as_bytes(), "nagiwrap test DB");
            write_new(
                a.req("out"),
                &sign::assemble((&doc, &dsig), &[cert], (&rev.0, &rev.1)),
            );
        }
        "revocation-test" => {
            // a revocation-only bundle (design 01 §6.2) signed by the test root
            let keys = sign::TestKeys::new(a.req("seed"));
            let revoked: Vec<u64> = a
                .opt("revoke")
                .map(|r| {
                    r.split(',')
                        .map(|x| x.parse().unwrap_or_else(|_| usage("--revoke")))
                        .collect()
                })
                .unwrap_or_default();
            let min: u64 = a
                .opt("min-valid")
                .map(|m| m.parse().unwrap_or_else(|_| usage("--min-valid")))
                .unwrap_or(0);
            let (rev, sig) = keys.revocations(a.num("seq"), a.time("issued-at"), &revoked, min);
            write_new(
                a.req("out"),
                &nagiwrap::dbsig::encode_revocation_bundle((rev.as_bytes(), &sig)),
            );
        }
        "test-public" => {
            sign::write_test_public(Path::new(a.req("out")), &sign::TestKeys::new(a.req("seed")))
                .unwrap_or_else(|e| fail(e));
        }
        "file-test-public" => {
            let key = sign::TestKey::derive(a.req("label"), a.req("seed"));
            write_new(a.req("out"), &format!("{}\n", key.public_line()));
        }
        "sign-file-test" => {
            let p = a.req("file");
            let meta =
                std::fs::metadata(p).unwrap_or_else(|e| fail(format!("{}: {}", p, e.kind())));
            if !meta.is_file() {
                fail(format!("{}: not a regular file", p));
            }
            let data = std::fs::read(p).unwrap_or_else(|e| fail(format!("{}: {}", p, e.kind())));
            let key = sign::TestKey::derive(a.req("label"), a.req("seed"));
            write_new(a.req("out"), &key.sign(&data, a.req("comment")));
        }
        "verify-file" => {
            let p = a.req("file");
            let data = std::fs::read(p).unwrap_or_else(|e| fail(format!("{}: {}", p, e.kind())));
            let sig = read(a.req("sig"), 8192);
            let pubk = read(a.req("pub"), 8192);
            sign::verify_file(&data, &sig, &pubk).unwrap_or_else(|e| fail(e));
            println!("VERIFY=OK");
        }
        "assemble" => {
            let max = nagiwrap::dbsig::MAX_DB_DOC;
            let doc = read(a.req("doc"), max);
            let dsig = read(a.req("doc-sig"), 4096);
            let certs: Vec<&str> = a.all("cert");
            let csigs: Vec<&str> = a.all("cert-sig");
            if certs.is_empty() || certs.len() != csigs.len() {
                usage("each --cert needs a --cert-sig");
            }
            let pairs: Vec<(String, String)> = certs
                .iter()
                .zip(&csigs)
                .map(|(c, s)| (read(c, 65536), read(s, 4096)))
                .collect();
            let rev = read(a.req("rev"), 1024 * 1024);
            let rsig = read(a.req("rev-sig"), 4096);
            write_new(
                a.req("out"),
                &sign::assemble((&doc, &dsig), &pairs, (&rev, &rsig)),
            );
        }
        "verify" => run_verify(&a, false),
        "verify-release" => run_verify(&a, true),
        _ => usage("unknown command"),
    }
}
