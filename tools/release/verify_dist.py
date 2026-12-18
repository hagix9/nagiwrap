#!/usr/bin/env python3
"""Verify a Nagiwrap distribution directory (and optional archive).

Signed mode (default) checks minisign signature file structure/key id and
public key presence in addition to the common integrity checks; cryptographic
signature verification is performed separately with `nagiwrap-dbgen
verify-file` (or minisign). Unsigned mode (--unsigned) requires an unsigned
package with no KEYS/, .minisig or synthetic test-key warning, and verifies
SHA256SUMS integrity only. Unsigned mode never claims cryptographic signature
verification.

Common checks: required contents, absence of forbidden files/images/private
material, SHA256SUMS consistency, SBOM consistency with the product
Cargo.lock/scope classification, license bundle completeness, absence of
local paths/user/host/secrets in text and binary strings, and optional
deterministic archive contents.
"""
import argparse, base64, hashlib, json, os, re, subprocess, sys, tarfile
from pathlib import Path

TEXT_EXT = {".txt", ".md", ".json", ".tsv", ".toml", ".lock", ".pub", ".minisig", ""}
IMAGE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff", ".ico",
             ".svg", ".pdf", ".mp4", ".mov", ".webm", ".avi", ".mkv", ".woff", ".woff2", ".ttf", ".otf"}
FORBIDDEN_NAMES = {".git", ".env", "id_rsa", "id_ed25519"}
DEFAULT_FORBIDDEN_RE = (
    r"(/Users/[^/\s]+|/Volumes/[^/\s]+|C:\\\\Users\\\\[^\\\s]+|/private/tmp/|/var/folders/|"
    r"192\.168\.\d+\.\d+|"
    r"172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|/data/projects\b|/data/backup\b|/data/hostshare\b|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})"
)
REQUIRED_TOP = [
    "nagiwrap", "LICENSE-MIT", "LICENSE-APACHE", "ATTRIBUTION", "THIRD_PARTY_LICENSES.md",
    "THIRD_PARTY_LICENSES/MANIFEST.tsv", "THIRD_PARTY_LICENSES/README.txt",
    "SBOM.cdx.json", "SBOM-README.txt", "VERIFYING.txt", "BUILD-FROM-SOURCE.txt",
    "SOURCE-INFO.txt", "DISTRIBUTION-README.txt", "Cargo.toml", "Cargo.lock",
    "vuln-snapshot.json", "VULN-SNAPSHOT-README.txt",
    "SHA256SUMS",
]
SIGNED_DOC_MARKERS = (
    "This package is signed with a minisign ED",
    "The package contains two detached signatures",
    "SHA256SUMS.minisig signs SHA256SUMS inside this directory",
    "Public key file: KEYS/",
    "Detached minisign ED signature of SHA256SUMS",
)
SIGNED_SOURCE_INFO = {
    "signature_algorithm": "minisign ED (Ed25519 + BLAKE2b-512 prehash)",
}
UNSIGNED_SOURCE_INFO = {
    "signature_algorithm": "none (unsigned distribution)",
    "signature_key_kind": "none (unsigned; no production or synthetic test signing key)",
    "signature_key_id": "NONE",
    "signature_public_key_file": "NONE",
    "signature_public_key_sha256": "NONE",
    "distribution_authentication": "SHA256SUMS integrity only (no signature)",
}


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fail(msg: str):
    raise SystemExit("VERIFY-DIST=FAIL: " + msg)


def parse_info_values(text: str):
    vals = {}
    for line in text.splitlines():
        if ": " in line:
            k, v = line.split(": ", 1)
            vals[k.strip()] = v.strip()
    return vals


def check_signing_mode(dist: Path, unsigned: bool):
    """Validate signed/unsigned mode declarations and artifacts."""
    src_info_p = dist / "SOURCE-INFO.txt"
    readme_p = dist / "DISTRIBUTION-README.txt"
    verify_p = dist / "VERIFYING.txt"
    for p in (src_info_p, readme_p, verify_p):
        if not p.is_file():
            fail(f"missing signing-mode document {p.name}")
    src_info = src_info_p.read_text(encoding="utf-8")
    vals = parse_info_values(src_info)
    readme = readme_p.read_text(encoding="utf-8")
    verify = verify_p.read_text(encoding="utf-8")
    readme_norm = " ".join(readme.split())
    verify_norm = " ".join(verify.split())
    if unsigned:
        for p in dist.rglob("*"):
            rel = p.relative_to(dist).as_posix()
            if rel == "KEYS" or rel.startswith("KEYS/"):
                fail(f"unsigned distribution must not contain KEYS/ material: {rel}")
            if rel.endswith(".minisig"):
                fail(f"unsigned distribution must not contain signature files: {rel}")
            if p.is_file() and p.name == "TEST-KEY-WARNING.txt":
                fail(f"unsigned distribution must not contain synthetic test-key warning: {rel}")
            if p.is_file() and p.suffix.lower() == ".pub":
                fail(f"unsigned distribution must not contain public key files: {rel}")
        for k, expected in UNSIGNED_SOURCE_INFO.items():
            if vals.get(k) != expected:
                fail(f"unsigned SOURCE-INFO.txt field {k} missing or mismatched")
        if "This is an unsigned package." not in readme_norm:
            fail("unsigned DISTRIBUTION-README.txt missing unsigned statement")
        if "SHA256SUMS is not cryptographically signed" not in readme_norm:
            fail("unsigned DISTRIBUTION-README.txt missing integrity-only statement")
        if "This package is unsigned." not in verify_norm:
            fail("unsigned VERIFYING.txt missing unsigned statement")
        if "No signature verification step" not in verify_norm:
            fail("unsigned VERIFYING.txt missing no-signature-verification statement")
        if "not a cryptographic signature" not in verify_norm:
            fail("unsigned VERIFYING.txt missing cryptographic-signature disclaimer")
        for marker in SIGNED_DOC_MARKERS:
            if marker in readme_norm or marker in verify_norm:
                fail("unsigned distribution documentation contains signed-package claim")
    else:
        if not (dist / "SHA256SUMS.minisig").is_file():
            fail("missing required file SHA256SUMS.minisig")
        if not (dist / "KEYS").is_dir():
            fail("missing required directory KEYS/")
        for k, expected in SIGNED_SOURCE_INFO.items():
            if vals.get(k) != expected:
                fail(f"signed SOURCE-INFO.txt field {k} missing or mismatched")
        if vals.get("signature_key_kind") in (None, "") or vals.get("signature_key_kind", "").startswith("none"):
            fail("signed distribution has unsigned/missing signature_key_kind")
        if "This is an unsigned package." in readme_norm or "This package is unsigned." in verify_norm:
            fail("unsigned documentation found in signed-mode distribution (use --unsigned)")
        for marker in ("This package is signed with a minisign ED",
                       "The package contains two detached signatures"):
            if marker not in verify_norm:
                fail("signed VERIFYING.txt missing signed-package statement")


def parse_lock(path: Path):
    pkgs = []
    cur = None
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s == "[[package]]":
            if cur:
                pkgs.append(cur)
            cur = {}
        elif cur is not None and "=" in s and not s.startswith("#"):
            k, v = s.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"')
            if k in ("name", "version", "source", "checksum"):
                cur[k] = v
    if cur:
        pkgs.append(cur)
    return [p for p in pkgs if "name" in p and "version" in p]


def root_version(cargo_toml: Path) -> str:
    for line in cargo_toml.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s.startswith("version") and "=" in s and not s.startswith("version."):
            return s.split("=", 1)[1].strip().strip('"')
    fail("cannot read package version from Cargo.toml")


def classify_target(metadata: dict) -> dict:
    """Return {(name, version): set(scope)} for the filtered target metadata."""
    pkgs = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    root = next(p for p in metadata["packages"] if p["name"] == "nagiwrap")
    scopes = {}
    seen = set()

    def walk(pid, scope):
        key = (pid, scope)
        if key in seen:
            return
        seen.add(key)
        p = pkgs[pid]
        if p["name"] != "nagiwrap":
            scopes.setdefault((p["name"], p["version"]), set()).add(scope)
        for dep in nodes[pid].get("deps", []):
            kinds = dep.get("dep_kinds") or [{}]
            for dk in kinds:
                kind = dk.get("kind")
                if scope == "dev-test" or kind == "dev":
                    nxt = "dev-test"
                elif scope == "build" or kind == "build":
                    nxt = "build"
                else:
                    nxt = "runtime"
                if dep["pkg"] in nodes:
                    walk(dep["pkg"], nxt)

    walk(root["id"], "runtime")
    return scopes


def check_elf_static_x86_64(p: Path):
    b = p.read_bytes()
    if len(b) < 64 or b[:4] != b"\x7fELF":
        fail("nagiwrap is not an ELF file")
    if b[4] != 2 or b[5] != 1:
        fail("nagiwrap is not 64-bit little-endian ELF")
    e_type = int.from_bytes(b[16:18], "little")
    e_machine = int.from_bytes(b[18:20], "little")
    if e_machine != 62:
        fail(f"nagiwrap ELF machine is {e_machine}, expected 62 (x86_64)")
    if e_type not in (2, 3):
        fail(f"nagiwrap ELF type {e_type} is not EXEC/DYN")
    e_phoff = int.from_bytes(b[32:40], "little")
    e_phentsize = int.from_bytes(b[54:56], "little")
    e_phnum = int.from_bytes(b[56:58], "little")
    has_interp = False
    dyn = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(b):
            break
        p_type = int.from_bytes(b[off:off + 4], "little")
        p_offset = int.from_bytes(b[off + 8:off + 16], "little")
        p_filesz = int.from_bytes(b[off + 32:off + 40], "little")
        if p_type == 3:
            has_interp = True
        elif p_type == 2:
            dyn.append((p_offset, p_filesz))
    if has_interp:
        fail("nagiwrap has PT_INTERP (not statically linked)")
    needed = 0
    for off, size in dyn:
        for i in range(0, size, 16):
            if off + i + 16 > len(b):
                break
            tag = int.from_bytes(b[off + i:off + i + 8], "little")
            if tag == 0:
                break
            if tag == 1:
                needed += 1
    if needed:
        fail(f"nagiwrap has {needed} DT_NEEDED dynamic dependencies (not static)")
    if re.search(rb"GLIBC_[0-9]", b):
        fail("nagiwrap contains GLIBC symbol version strings")
    return f"ELF64 x86_64 type={'EXEC' if e_type == 2 else 'DYN'} PT_INTERP=no DT_NEEDED=0"



def parse_pubkey_text(text: str):
    lines = [l for l in text.splitlines() if l.strip()]
    line = lines[1].strip() if len(lines) == 2 and lines[0].startswith("untrusted comment: ") else lines[0].strip()
    b = base64.b64decode(line, validate=True)
    if len(b) != 42 or b[:2] != b"Ed":
        fail("public key is not minisign Ed25519")
    return b[2:10][::-1].hex().upper()


def check_signature_syntax(sig_path: Path, pub_path: Path):
    text = sig_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    if len(lines) != 4:
        fail(f"{sig_path.name}: expected 4 lines")
    if not lines[0].startswith("untrusted comment: "):
        fail(f"{sig_path.name}: missing untrusted comment")
    if not lines[2].startswith("trusted comment: "):
        fail(f"{sig_path.name}: missing trusted comment")
    try:
        b1 = base64.b64decode(lines[1], validate=True)
        b2 = base64.b64decode(lines[3], validate=True)
    except Exception:
        fail(f"{sig_path.name}: invalid base64")
    if len(b1) != 74 or b1[:2] != b"ED":
        fail(f"{sig_path.name}: not a minisign ED signature")
    if len(b2) != 64:
        fail(f"{sig_path.name}: bad global signature length")
    kid = b1[2:10][::-1].hex().upper()
    pkid = parse_pubkey_text(pub_path.read_text(encoding="utf-8"))
    if kid != pkid:
        fail(f"{sig_path.name}: key id {kid} does not match public key id {pkid}")
    return kid, lines[2]


def split_sum_line(line: str):
    m = re.match(r"^([0-9a-f]{64})  \./(.+)$", line)
    if not m:
        return None
    return m.group(1), m.group(2)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dist", required=True)
    ap.add_argument("--archive", default="")
    ap.add_argument("--repo", default=None)
    ap.add_argument("--forbid", action="append", default=[],
                    help="extra regex (local-only environment identifier) checked in text and binary; not stored in repo")
    ap.add_argument("--binary-forbid", action="append", default=[],
                    help="extra ASCII substring for local-only environment identifier in binary")
    ap.add_argument("--target", default="x86_64-unknown-linux-musl",
                    help="release build target triple (must match SBOM/license bundle and SOURCE-INFO)")
    ap.add_argument("--unsigned", action="store_true",
                    help="verify an unsigned package (SHA256SUMS integrity only; no KEYS/, .minisig or test key)")
    args = ap.parse_args()
    target = args.target
    if not target or any(c.isspace() for c in target):
        fail("invalid --target")
    forbid_re = re.compile(DEFAULT_FORBIDDEN_RE + ("" if not args.forbid else "|" + "|".join(args.forbid)))
    dist = Path(args.dist)
    if not dist.is_dir():
        fail(f"dist directory missing: {dist}")
    # 1. Required files and forbidden content.
    for req in REQUIRED_TOP:
        if not (dist / req).is_file():
            fail(f"missing required file {req}")
    check_signing_mode(dist, args.unsigned)
    if not os.access(dist / "nagiwrap", os.X_OK):
        fail("nagiwrap is not executable")
    all_files = sorted(p for p in dist.rglob("*") if p.is_file() or p.is_symlink())
    for p in all_files:
        if p.is_symlink():
            fail(f"symlink in distribution: {p}")
        if any(part in FORBIDDEN_NAMES for part in p.parts):
            fail(f"forbidden path in distribution: {p}")
        if p.suffix.lower() in IMAGE_EXT:
            fail(f"forbidden image/media extension in distribution: {p}")
        rel = p.relative_to(dist).as_posix()
        if rel.startswith("tools/") or "/target/" in "/" + rel or rel.endswith(".key") or rel.endswith(".pem"):
            fail(f"forbidden file in distribution: {rel}")
    # 2. ELF checks and binary strings hygiene.
    elf_summary = check_elf_static_x86_64(dist / "nagiwrap")
    binary = (dist / "nagiwrap").read_bytes()
    if b"TEST KEY - never use" in binary:
        fail("test key warning string found in binary")
    pat_bytes = [b"/Users/", b"/Volumes/", b"192.168."] + [x.encode() for x in args.binary_forbid]
    for pat in pat_bytes:
        if pat in binary:
            fail(f"local path/host marker class found in binary (value omitted)")
    # 3. Text hygiene and placeholder scan.
    for p in all_files:
        rel = p.relative_to(dist).as_posix()
        if rel.startswith("KEYS/") and p.suffix == ".pub":
            continue  # base64 key line is expected
        try:
            raw = p.read_bytes()
        except Exception as e:
            fail(f"read {rel}: {e}")
        if b"\x00" in raw:
            continue
        text = raw.decode("utf-8", "replace")
        m = forbid_re.search(text)
        if m:
            fail(f"local path/host/private marker class found in {rel} (value redacted)")
        if re.search(r"@[A-Z0-9_]+@", text):
            fail(f"unreplaced template placeholder in {rel}")
    # 4. Public key and signature structure (signed mode only).
    pub = None
    kid = None
    trusted_comment = None
    if not args.unsigned:
        keys = sorted((dist / "KEYS").glob("*.pub"))
        if len(keys) != 1:
            fail(f"expected exactly one public key in KEYS/, found {len(keys)}")
        pub = keys[0]
        kid, trusted_comment = check_signature_syntax(dist / "SHA256SUMS.minisig", pub)
    # 5. SHA256SUMS consistency.
    sum_lines = (dist / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    listed = {}
    for line in sum_lines:
        if not line.strip():
            continue
        kv = split_sum_line(line)
        if not kv:
            fail(f"bad SHA256SUMS line: {line[:20]}")
        h, rel = kv
        if rel.startswith("/") or ".." in Path(rel).parts:
            fail(f"unsafe path in SHA256SUMS: {rel}")
        if rel in listed:
            fail(f"duplicate path in SHA256SUMS: {rel}")
        listed[rel] = h
    actual = {p.relative_to(dist).as_posix(): sha256_file(p) for p in all_files if p.is_file()}
    excluded = {"SHA256SUMS"} if args.unsigned else {"SHA256SUMS", "SHA256SUMS.minisig"}
    expected = {k: v for k, v in actual.items() if k not in excluded}
    if set(listed) != set(expected):
        missing = sorted(set(expected) - set(listed))
        extra = sorted(set(listed) - set(expected))
        fail(f"SHA256SUMS file set mismatch missing={missing[:5]} extra={extra[:5]}")
    for rel, h in listed.items():
        if actual[rel] != h:
            fail(f"SHA256SUMS hash mismatch: {rel}")
    # 6. Embedded snapshot transparency copy consistency (dynamic).
    snap_path = dist / "vuln-snapshot.json"
    snap_bytes = snap_path.read_bytes()
    snap_sha = sha256_bytes(snap_bytes)
    try:
        snap = json.loads(snap_bytes.decode("utf-8"))
    except Exception as e:
        fail(f"vuln-snapshot.json is not valid JSON: {e}")
    if snap.get("format") != "nagiwrap-embedded-snapshot" or snap.get("schema_version") != 1:
        fail("vuln-snapshot.json format/schema mismatch")
    if snap.get("scope", {}).get("complete") is not False:
        fail("vuln-snapshot.json must declare curated incomplete scope")
    if not isinstance(snap.get("attribution"), str) or not snap["attribution"].strip():
        fail("vuln-snapshot.json attribution missing")
    snap_sources = snap.get("sources")
    if not isinstance(snap_sources, list) or not snap_sources:
        fail("vuln-snapshot.json sources missing")
    for src in snap_sources:
        if not isinstance(src, dict) or not src.get("license") or not src.get("name") or not src.get("kind"):
            fail("vuln-snapshot.json source missing name/kind/license")
    snap_vulns = snap.get("vulnerabilities")
    snap_records = snap.get("records")
    if not isinstance(snap_vulns, list) or not snap_vulns or not isinstance(snap_records, list) or not snap_records:
        fail("vuln-snapshot.json vulnerabilities/records empty")
    snap_cves = {v.get("cve") for v in snap_vulns if isinstance(v, dict)}
    if len(snap_cves) != len(snap_vulns) or None in snap_cves:
        fail("vuln-snapshot.json duplicate/invalid CVE entry")
    for r in snap_records:
        if not isinstance(r, dict) or r.get("cve") not in snap_cves:
            fail("vuln-snapshot.json record references unknown CVE")
    sc = snap.get("self_check", {})
    if sc.get("component") != "nagiwrap" or sc.get("version") != root_version(dist / "Cargo.toml"):
        fail("vuln-snapshot.json self_check component/version mismatch")
    if sc.get("dependency_lockfile_sha256") != sha256_file(dist / "Cargo.lock"):
        fail("vuln-snapshot.json self_check lockfile hash mismatch")
    snap_rt_list = sc.get("runtime_dependencies")
    if not isinstance(snap_rt_list, list) or sc.get("runtime_dependency_count") != len(snap_rt_list):
        fail("vuln-snapshot.json self_check runtime dependency count mismatch")
    snap_runtime = {(x.get("name"), x.get("version")) for x in snap_rt_list if isinstance(x, dict)}
    if len(snap_runtime) != len(snap_rt_list) or len(snap_runtime) == 0:
        fail("vuln-snapshot.json self_check has duplicate/invalid runtime dependency entry")
    snap_readme = (dist / "VULN-SNAPSHOT-README.txt").read_text(encoding="utf-8")
    if f"Snapshot SHA-256: {snap_sha}" not in snap_readme:
        fail("VULN-SNAPSHOT-README.txt snapshot SHA-256 does not match vuln-snapshot.json")
    if f"Baseline date: {snap.get('baseline_at')}" not in snap_readme:
        fail("VULN-SNAPSHOT-README.txt baseline does not match vuln-snapshot.json")
    binary_bytes = (dist / "nagiwrap").read_bytes()
    if snap_bytes not in binary_bytes:
        fail("distributed vuln-snapshot.json is not the exact snapshot embedded in the binary")

    # 7. License manifest consistency (dynamic against SBOM/release target).
    lock_pkgs = parse_lock(dist / "Cargo.lock")
    third = {(p["name"], p["version"]) for p in lock_pkgs if p.get("name") != "nagiwrap"}
    if not third:
        fail("Cargo.lock has no third-party packages")
    lic_dir = dist / "THIRD_PARTY_LICENSES"
    man_lines = (lic_dir / "MANIFEST.tsv").read_text(encoding="utf-8").splitlines()
    if not man_lines or not man_lines[0].startswith("crate\tversion\t"):
        fail("bad license MANIFEST.tsv header")
    bundle_crates = {}
    bundle_files = set()
    for line in man_lines[1:]:
        cols = line.split("\t")
        if len(cols) != 6:
            fail(f"bad MANIFEST.tsv row: {line[:40]}")
        crate, ver, lic, scope, files, missing = cols
        if (crate, ver) in bundle_crates:
            fail(f"duplicate crate in license manifest: {crate} {ver}")
        if scope != f"build-inputs-{target}":
            fail(f"license manifest scope {scope!r} does not match release target {target}")
        bundle_crates[(crate, ver)] = (lic, scope, files, missing)
        for f in files.split(","):
            rel = f"{crate}-{ver}/{f}"
            fp = lic_dir / rel
            if not fp.is_file() or fp.stat().st_size == 0:
                fail(f"license file missing/empty: {rel}")
            bundle_files.add(rel)
    actual_bundle_files = {p.relative_to(lic_dir).as_posix() for p in lic_dir.rglob("*")
                           if p.is_file() and p.name not in ("MANIFEST.tsv", "README.txt")}
    if actual_bundle_files != bundle_files:
        fail("license directory has unlisted or missing files")
    if not bundle_crates:
        fail("license bundle is empty")

    # 8. SBOM consistency and the same release-target resolve graph.
    sbom = json.loads((dist / "SBOM.cdx.json").read_text(encoding="utf-8"))
    if sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.5":
        fail("SBOM is not CycloneDX 1.5")
    root = sbom.get("metadata", {}).get("component", {})
    if root.get("name") != "nagiwrap" or root.get("licenses") != [{"expression": "MIT OR Apache-2.0"}]:
        fail("SBOM root component/license mismatch")
    md_props = {x["name"]: x["value"] for x in sbom.get("metadata", {}).get("properties", [])}
    if md_props.get("nagiwrap:release_target") != target:
        fail("SBOM metadata release_target does not match --target")
    comps = sbom.get("components", [])
    sb_third = set()
    scopes_by_key = {}
    counts = {}
    linux_bundle_expected = set()
    sbom_runtime = set()
    for c in comps:
        key = (c["name"], c["version"])
        if key in sb_third:
            fail(f"duplicate SBOM component: {key}")
        sb_third.add(key)
        props = {x["name"]: x["value"] for x in c.get("properties", [])}
        sc = props.get("nagiwrap:dependency_scope")
        if not sc:
            fail(f"SBOM component missing scope: {c['name']}")
        scopes = set(sc.split(","))
        if not scopes or not scopes <= {"runtime", "build", "dev-test", "target-specific-only"}:
            fail(f"SBOM component has unsupported scope: {sc}")
        if "target-specific-only" in scopes and scopes != {"target-specific-only"}:
            fail(f"target-specific-only combined with other scope: {c['name']}")
        if props.get("nagiwrap:release_target") != target:
            fail(f"SBOM component release_target mismatch: {c['name']}")
        if not c.get("licenses") or not c["licenses"][0].get("expression"):
            fail(f"SBOM component missing license: {c['name']}")
        bt = props.get("nagiwrap:release_target_build_input")
        if bt not in ("true", "false"):
            fail(f"SBOM component missing release_target_build_input: {c['name']}")
        is_build_input = "target-specific-only" not in scopes
        if (bt == "true") != is_build_input:
            fail(f"SBOM build-input flag disagrees with scope: {c['name']}")
        if is_build_input:
            linux_bundle_expected.add(key)
            if "runtime" in scopes:
                sbom_runtime.add(key)
        scopes_by_key[key] = scopes
        for x in scopes:
            counts[x] = counts.get(x, 0) + 1
    if sb_third != third:
        fail("SBOM components do not match product Cargo.lock")
    count_props = {
        "runtime": "nagiwrap:runtime_dependency_count",
        "build": "nagiwrap:build_dependency_count",
        "dev-test": "nagiwrap:dev_test_dependency_count",
        "target-specific-only": "nagiwrap:target_specific_only_count",
    }
    for scope_name, prop_name in count_props.items():
        counts.setdefault(scope_name, 0)
        if md_props.get(prop_name) != str(counts[scope_name]):
            fail(f"SBOM metadata count mismatch for scope {scope_name}")
    if set(bundle_crates) != linux_bundle_expected:
        fail("license bundle crate set does not match SBOM release-target build-input components")
    if snap_runtime != sbom_runtime:
        fail("snapshot runtime dependency set does not match SBOM runtime components for release target")
    if md_props.get("nagiwrap:lockfile_sha256") != sha256_file(dist / "Cargo.lock"):
        fail("SBOM lockfile_sha256 mismatch")

    # 9. Source/README key consistency and repository cross-checks.
    src_info = (dist / "SOURCE-INFO.txt").read_text(encoding="utf-8")
    needles = [f"binary_sha256: {sha256_file(dist / 'nagiwrap')}",
               f"target: {target} ", f"vuln_snapshot_sha256: {snap_sha}",
               f"vuln_snapshot_baseline: {snap.get('baseline_at')}"]
    if not args.unsigned:
        needles += [f"signature_key_id: {kid}",
                    f"signature_public_key_sha256: {sha256_file(pub)}"]
    for needle in needles:
        if needle not in src_info:
            fail(f"SOURCE-INFO.txt missing consistency line: {needle}")
    if args.repo:
        repo = Path(args.repo).resolve()
        for rel, local in (("vuln-snapshot.json", repo / "assets/vuln-snapshot.json"),
                           ("VULN-SNAPSHOT-README.txt", repo / "assets/VULN-SNAPSHOT-README.txt")):
            if not local.is_file() or (dist / rel).read_bytes() != local.read_bytes():
                fail(f"distribution {rel} differs from repository assets/{local.name}")
        snap_tool = repo / "tools/snapshot/build_snapshot.py"
        if snap_tool.is_file():
            try:
                subprocess.check_call([sys.executable, str(snap_tool), "--repo", str(repo), "--check"],
                                      stdout=subprocess.DEVNULL)
            except subprocess.CalledProcessError:
                fail("build_snapshot.py --check failed")
        fuzz_lock = repo / "fuzz/Cargo.lock"
        if fuzz_lock.is_file():
            product_names = {n for n, _ in third}
            fuzz_pkgs = parse_lock(fuzz_lock)
            fuzz_only = {(p["name"], p["version"]) for p in fuzz_pkgs if p.get("name") != "nagiwrap" and p["name"] not in product_names}
            if fuzz_only:
                overlap = [(n, v) for (n, v) in fuzz_only if (n, v) in sb_third]
                if overlap:
                    fail(f"fuzz-only dependency present in SBOM: {overlap[:3]}")
        # Compare SBOM scopes with fresh cargo metadata for the release target.
        try:
            mj = json.loads(subprocess.check_output(
                ["cargo", "metadata", "--offline", "--locked", "--format-version", "1",
                 "--filter-platform", target], cwd=repo))
            expected_scopes = classify_target(mj)
            lthird = {(p["name"], p["version"]) for p in mj["packages"] if p["name"] != "nagiwrap"}
            if lthird != linux_bundle_expected:
                fail("SBOM release-target build-input set differs from cargo metadata")
            for key in third:
                exp_scopes = expected_scopes.get(key, {"target-specific-only"})
                if scopes_by_key.get(key) != exp_scopes:
                    fail(f"SBOM scope for {key} differs from cargo metadata resolve graph: "
                         f"sbom={sorted(scopes_by_key.get(key, []))} expected={sorted(exp_scopes)}")
        except FileNotFoundError:
            pass
    # 9. Optional archive content check.
    archive_summary = "none"
    if args.archive:
        apath = Path(args.archive)
        if not apath.is_file():
            fail(f"archive missing: {apath}")
        top = dist.name
        with tarfile.open(apath, "r:gz") as tf:
            members = tf.getmembers()
            anames = set()
            for m in members:
                if m.issym() or m.islnk() or m.isdir():
                    if m.isdir():
                        continue
                    fail(f"archive has symlink/hardlink: {m.name}")
                if not m.isfile():
                    fail(f"archive has non-regular file: {m.name}")
                n = m.name
                if n.startswith("/") or ".." in Path(n).parts:
                    fail(f"unsafe archive member: {n}")
                if not n.startswith(top + "/"):
                    fail(f"archive member not under {top}/: {n}")
                rel = n[len(top) + 1:]
                anames.add(rel)
                if rel not in actual:
                    fail(f"archive has extra file: {rel}")
                data = tf.extractfile(m).read()
                if hashlib.sha256(data).hexdigest() != actual[rel]:
                    fail(f"archive content differs from dist dir: {rel}")
                if m.mode not in (0o644, 0o755):
                    fail(f"archive unexpected mode {oct(m.mode)} for {rel}")
                if m.uid != 0 or m.gid != 0 or m.uname or m.gname:
                    fail(f"archive member has non-reproducible ownership: {rel}")
            if anames != set(actual):
                fail(f"archive file set mismatch missing={sorted(set(actual)-anames)[:3]}")
        archive_summary = f"{apath} bytes={apath.stat().st_size} sha256={sha256_file(apath)}"
    print("VERIFY-DIST=OK")
    print(f"signing_mode={'unsigned' if args.unsigned else 'signed'}")
    print(f"files={len(actual)} sha256sums={len(listed)} license_crates={len(bundle_crates)} "
          f"sbom_components={len(comps)} scope_counts={counts} elf=[{elf_summary}]")
    if args.unsigned:
        print("signing=none (unsigned; SHA256SUMS integrity only; no cryptographic signature verification)")
        print(f"binary_sha256={sha256_file(dist / 'nagiwrap')} "
              f"binary_bytes={(dist / 'nagiwrap').stat().st_size}")
    else:
        print(f"key_id={kid} pubkey_sha256={sha256_file(pub)} binary_sha256={sha256_file(dist / 'nagiwrap')} "
              f"binary_bytes={(dist / 'nagiwrap').stat().st_size}")
    print(f"archive={archive_summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
