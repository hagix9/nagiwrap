#!/usr/bin/env python3
"""Assemble the Nagiwrap Linux x86_64 distribution directory.

Steps: copy binary/licenses/Cargo metadata, collect third-party license texts,
generate CycloneDX SBOM, render verification and reproducible-build
instructions, write SHA256SUMS, and (in signed mode) add the public key and
notes. The SHA256SUMS.minisig signature is created separately (minisign CLI
or synthetic dbgen helper for test candidates); then
tools/release/pack_distribution.py creates the deterministic archive.

Pass --unsigned for an unsigned formal distribution: no KEYS/ directory, no
public key, no minisign signatures and no synthetic test key/warning are
included. SHA256SUMS remains the integrity manifest and is not a signature.
"""
import argparse, base64, hashlib, json, os, shutil, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEMPL = ROOT / "tools/release/templates"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def render(text: str, vals: dict) -> str:
    for k, v in vals.items():
        text = text.replace("@" + k + "@", str(v))
    if "@" in text:
        import re
        left = sorted(set(re.findall(r"@[A-Z0-9_]+@", text)))
        if left:
            raise SystemExit(f"unreplaced template placeholders: {left}")
    return text


def parse_pubkey(text: str):
    lines = [l for l in text.splitlines() if l.strip()]
    if len(lines) == 2 and lines[0].startswith("untrusted comment: "):
        line = lines[1].strip()
    elif len(lines) == 1:
        line = lines[0].strip()
    else:
        raise SystemExit("public key file: not a minisign public key (expected one key line)")
    try:
        b = base64.b64decode(line, validate=True)
    except Exception:
        raise SystemExit("public key file: invalid base64")
    if len(b) != 42 or b[:2] != b"Ed":
        raise SystemExit("public key file: not an Ed25519 minisign public key")
    key_id = b[2:10][::-1].hex().upper()
    return line, key_id


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=ROOT)
    ap.add_argument("--binary", required=True)
    ap.add_argument("--dist", required=True)
    ap.add_argument("--version", default="0.1.1")
    ap.add_argument("--commit", required=True)
    ap.add_argument("--epoch", required=True, type=int)
    ap.add_argument("--source-archive", required=False, default="")
    ap.add_argument("--source-archive-sha256", required=False, default="")
    ap.add_argument("--build-info", required=False, default="", help="JSON file with toolchain/ABI/build facts")
    ap.add_argument("--pubkey", default="",
                    help="public key file for signed mode (required unless --unsigned)")
    ap.add_argument("--key-name", default="nagiwrap-release")
    ap.add_argument("--synthetic-test-key", action="store_true")
    ap.add_argument("--unsigned", action="store_true",
                    help="unsigned formal distribution: SHA256SUMS only; no KEYS/, public key, .minisig or test-key warning")
    ap.add_argument("--package-status", default=None)
    ap.add_argument("--target", default="x86_64-unknown-linux-musl",
                    help="release build target triple used for SBOM and license bundle")
    args = ap.parse_args()
    if args.unsigned and (args.pubkey or args.synthetic_test_key):
        raise SystemExit("--unsigned cannot be combined with --pubkey or --synthetic-test-key")
    if not args.unsigned and not args.pubkey:
        raise SystemExit("--pubkey is required unless --unsigned is given")
    if args.package_status is None:
        args.package_status = (
            "formal release (unsigned; SHA256SUMS integrity only)"
            if args.unsigned else
            "candidate (signed with synthetic test key; not a formal public release)")
    target = args.target
    if not target or any(c.isspace() for c in target):
        raise SystemExit("invalid --target")
    repo = Path(args.repo).resolve()
    dist = Path(args.dist)
    if dist.exists():
        shutil.rmtree(dist)
    dist.mkdir(parents=True)
    binary = Path(args.binary)
    if not binary.is_file():
        raise SystemExit(f"binary not found: {binary}")
    bin_sha = sha256_file(binary)
    bin_size = binary.stat().st_size
    info = {}
    if args.build_info:
        info = json.loads(Path(args.build_info).read_text(encoding="utf-8"))

    # Copy binary and static license/metadata materials.
    shutil.copyfile(binary, dist / "nagiwrap")
    os.chmod(dist / "nagiwrap", 0o755)
    for name in ("LICENSE-MIT", "LICENSE-APACHE", "ATTRIBUTION", "THIRD_PARTY_LICENSES.md",
                 "Cargo.toml", "Cargo.lock"):
        shutil.copyfile(repo / name, dist / name)
    os.chmod(dist / "Cargo.toml", 0o644)
    os.chmod(dist / "Cargo.lock", 0o644)
    # Transparency copy of the vulnerability snapshot embedded in the binary.
    shutil.copyfile(repo / "assets/vuln-snapshot.json", dist / "vuln-snapshot.json")
    shutil.copyfile(repo / "assets/VULN-SNAPSHOT-README.txt", dist / "VULN-SNAPSHOT-README.txt")
    snap = json.loads((repo / "assets/vuln-snapshot.json").read_text(encoding="utf-8"))
    snap_sha = sha256_file(repo / "assets/vuln-snapshot.json")

    # License bundle and SBOM via the shared generators, same release target.
    subprocess.check_call([sys.executable, str(repo / "tools/release/collect_licenses.py"),
                           "--repo", str(repo), "--out", str(dist / "THIRD_PARTY_LICENSES"),
                           "--target", target])
    env = dict(os.environ)
    env["SOURCE_DATE_EPOCH"] = str(args.epoch)
    subprocess.check_call([sys.executable, str(repo / "tools/release/make_sbom.py"),
                           "--repo", str(repo), "--out", str(dist / "SBOM.cdx.json"),
                           "--readme", str(dist / "SBOM-README.txt"),
                           "--target", target], env=env)

    # Public key and key notes (signed mode only).
    key_id = "NONE"
    pub_sha = "NONE"
    if not args.unsigned:
        pub_text = Path(args.pubkey).read_text(encoding="utf-8")
        key_line, key_id = parse_pubkey(pub_text)
        keys_dir = dist / "KEYS"
        keys_dir.mkdir()
        pub_dest = keys_dir / f"{args.key_name}.pub"
        pub_dest.write_text(f"untrusted comment: Nagiwrap distribution key\n{key_line}\n", encoding="utf-8")
        pub_sha = sha256_file(pub_dest)
        synthetic_note = ""
        if args.synthetic_test_key:
            (keys_dir / "TEST-KEY-WARNING.txt").write_text(
                "TEST KEY - never use it for a real release\n"
                "This public key and the signatures in this package come from a\n"
                "synthetic test key generated for development verification.\n"
                "They do NOT authenticate a production release.\n", encoding="utf-8")
            synthetic_note = "SYNTHETIC TEST KEY: this package is not signed with a production key."
        (keys_dir / "README.txt").write_text(render(
            (TEMPL / "KEYS-README.txt").read_text(encoding="utf-8"),
            {"KEY_NAME": args.key_name, "KEY_ID": key_id, "PUBKEY_FILE": f"{args.key_name}.pub",
             "PUBKEY_SHA256": pub_sha, "PUBKEY_SHA256_A": pub_sha[:32], "PUBKEY_SHA256_B": pub_sha[32:],
             "SYNTHETIC_NOTE": synthetic_note}), encoding="utf-8")

    archive_name = f"nagiwrap-{args.version}-linux-x86_64.tar.gz"
    archive_sig_name = archive_name + ".minisig"
    so_archive_name = args.source_archive or f"nagiwrap-{args.version}-source.tar.gz"
    so_archive_sha = args.source_archive_sha256 or (info.get("source_archive_sha256") or "NOT-APPLICABLE-NO-SOURCE-ARCHIVE")
    toolchain = info.get("toolchain", {})
    vals = {
        "VERSION": args.version,
        "COMMIT": args.commit,
        "LOCK_SHA256": sha256_file(dist / "Cargo.lock"),
        "SOURCE_ARCHIVE_NAME": so_archive_name,
        "SOURCE_ARCHIVE_SHA256": so_archive_sha,
        "RUSTC_VERSION": toolchain.get("rustc", "see SOURCE-INFO.txt"),
        "RUSTC_HOST": toolchain.get("host", "unknown"),
        "CARGO_VERSION": toolchain.get("cargo", "see SOURCE-INFO.txt"),
        "CC_VERSION": info.get("gcc", "see SOURCE-INFO.txt"),
        "BINUTILS_VERSION": info.get("binutils", "see SOURCE-INFO.txt"),
        "SOURCE_DATE_EPOCH": args.epoch,
        "BINARY_SIZE": bin_size,
        "BINARY_SHA256": bin_sha,
        "ELF_SUMMARY": info.get("elf", "see SOURCE-INFO.txt"),
        "PACKAGE_STATUS": args.package_status,
        "KEY_NAME": args.key_name,
        "KEY_ID": key_id,
        "PUBKEY_SHA256": pub_sha,
        "PUBKEY_SHA256_A": pub_sha[:32],
        "PUBKEY_SHA256_B": pub_sha[32:],
        "ARCHIVE_NAME": archive_name,
        "ARCHIVE_SIG_NAME": archive_sig_name,
        "TARGET": target,
        "SNAPSHOT_BASELINE": snap.get("baseline_at", "unknown"),
        "SNAPSHOT_SHA256": snap_sha,
        "VERIFY_KIND": "checksum" if args.unsigned else "checksum/signature",
    }
    if args.unsigned:
        template_pairs = (
            ("DISTRIBUTION-README-UNSIGNED.txt", "DISTRIBUTION-README.txt"),
            ("VERIFYING-UNSIGNED.txt", "VERIFYING.txt"),
            ("BUILD-FROM-SOURCE.txt", "BUILD-FROM-SOURCE.txt"),
        )
    else:
        template_pairs = (
            ("DISTRIBUTION-README.txt", "DISTRIBUTION-README.txt"),
            ("VERIFYING.txt", "VERIFYING.txt"),
            ("BUILD-FROM-SOURCE.txt", "BUILD-FROM-SOURCE.txt"),
        )
    for src, dst in template_pairs:
        (dist / dst).write_text(render((TEMPL / src).read_text(encoding="utf-8"), vals), encoding="utf-8")

    info_lines = [
        "Nagiwrap distribution source and build information",
        "==================================================",
        f"version: {args.version}",
        f"target: {target} (statically linked Linux x86_64 ABI)",
        f"source_commit: {args.commit}",
        f"source_archive: {so_archive_name}",
        f"source_archive_sha256: {so_archive_sha}",
        f"cargo_lock_sha256: {vals['LOCK_SHA256']}",
        f"vuln_snapshot_sha256: {snap_sha}",
        f"vuln_snapshot_baseline: {snap.get('baseline_at', 'unknown')}",
        f"vuln_snapshot_format: {snap.get('format', 'unknown')} schema {snap.get('schema_version', 'unknown')}",
        f"product_license: MIT OR Apache-2.0",
        f"publish: false",
        f"source_date_epoch: {args.epoch}",
        f"binary_size_bytes: {bin_size}",
        f"binary_sha256: {bin_sha}",
        f"rustc: {toolchain.get('rustc', 'unknown')}",
        f"rustc_host: {toolchain.get('host', 'unknown')}",
        f"cargo: {toolchain.get('cargo', 'unknown')}",
        f"rustup_target: {target}",
        f"c_compiler_musl: {info.get('gcc', 'unknown')}",
        f"binutils: {info.get('binutils', 'unknown')}",
        f"vendor_checksum_files: {info.get('vendor_checksum_files', 'unknown')}",
        f"elf_summary: {info.get('elf', 'unknown')}",
        f"abi: static musl, no PT_INTERP, no DT_NEEDED, no GLIBC symbol versions",
        f"reproducible_a_b: {info.get('reproducible_ab', 'unknown')}",
        f"binary_a_sha256: {info.get('nagiwrap_a_sha256', bin_sha)}",
        f"binary_b_sha256: {info.get('nagiwrap_b_sha256', bin_sha)}",
    ]
    if args.unsigned:
        info_lines += [
            "signature_algorithm: none (unsigned distribution)",
            "signature_key_kind: none (unsigned; no production or synthetic test signing key)",
            "signature_key_id: NONE",
            "signature_public_key_file: NONE",
            "signature_public_key_sha256: NONE",
            "distribution_authentication: SHA256SUMS integrity only (no signature)",
        ]
    else:
        info_lines += [
            "signature_algorithm: minisign ED (Ed25519 + BLAKE2b-512 prehash)",
            f"signature_key_kind: {'synthetic test key (NOT production)' if args.synthetic_test_key else 'release key (authenticate out of band)'}",
            f"signature_key_id: {key_id}",
            f"signature_public_key_file: KEYS/{args.key_name}.pub",
            f"signature_public_key_sha256: {pub_sha}",
        ]
    info_lines += [
        f"distribution_archive_name: {archive_name}",
        f"distribution_status: {args.package_status}",
        "",
        "Distribution files are listed in SHA256SUMS. The source archive path/hash",
        "identifies the exact source+vendor input used for the reproducible A/B build.",
    ]
    (dist / "SOURCE-INFO.txt").write_text("\n".join(info_lines) + "\n", encoding="utf-8")

    # Deterministic SHA256SUMS over every file except itself and its signature.
    files = sorted(p for p in dist.rglob("*") if p.is_file())
    rows = []
    for p in files:
        rel = p.relative_to(dist).as_posix()
        if rel in ("SHA256SUMS", "SHA256SUMS.minisig"):
            continue
        rows.append(f"{sha256_file(p)}  ./{rel}")
    (dist / "SHA256SUMS").write_text("\n".join(rows) + "\n", encoding="utf-8")
    print(f"prepared {dist}: {len(rows)} files in SHA256SUMS; binary={bin_sha} ({bin_size} bytes)")
    if args.unsigned:
        print("mode: unsigned (SHA256SUMS integrity only; no key/signature); "
              "next: pack_distribution.py --unsigned")
    else:
        print("next: sign SHA256SUMS to SHA256SUMS.minisig, then pack_distribution.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
