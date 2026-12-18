#!/usr/bin/env python3
"""Collect third-party license texts for the product release build.

Inputs: product cargo metadata (offline, locked, filtered to the release
target, default x86_64-unknown-linux-musl; override with --target). Output: a deterministic directory of per-crate
license/notice files plus MANIFEST.tsv and README.txt. The script is a
build-time helper only; it adds no runtime dependency to Nagiwrap.

Missing license files: a crate whose published archive contains no license
file cannot have its text copied. Known case: asn1-rs-impl 0.2.0. For such
crates the script writes a NOTE.txt and copies the project's canonical MIT
and Apache-2.0 license texts; the note records the crate name/version,
declared license expression, repository and the fact that the published
crate has no license file.
"""
import argparse, hashlib, json, os, shutil, subprocess, sys
from pathlib import Path

LICENSE_PREFIXES = ("LICEN", "COPYING", "NOTICE", "UNLICENSE", "COPYRIGHT")
CANONICAL = {
    "MIT/Apache-2.0": ["LICENSE-MIT", "LICENSE-APACHE"],
    "MIT OR Apache-2.0": ["LICENSE-MIT", "LICENSE-APACHE"],
    "Apache-2.0/MIT": ["LICENSE-MIT", "LICENSE-APACHE"],
}
SKIP_DIRS = {"target", ".git"}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def metadata(repo: Path, target: str) -> dict:
    out = subprocess.check_output(
        ["cargo", "metadata", "--offline", "--locked", "--format-version", "1",
         "--filter-platform", target],
        cwd=repo,
    )
    return json.loads(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=Path(__file__).resolve().parents[2])
    ap.add_argument("--out", required=True)
    ap.add_argument("--target", default="x86_64-unknown-linux-musl",
                    help="release build target triple used for the resolve graph")
    args = ap.parse_args()
    target = args.target
    if not target or any(c.isspace() for c in target):
        print("invalid --target", file=sys.stderr)
        return 2
    repo = Path(args.repo).resolve()
    out = Path(args.out)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    md = metadata(repo, target)
    pkgs = sorted(
        (p for p in md["packages"] if p["name"] != "nagiwrap"),
        key=lambda p: (p["name"], p["version"]),
    )
    if not pkgs:
        print(f"no third-party packages resolved for target {target}", file=sys.stderr)
        return 1
    rows = ["crate\tversion\tdeclared_license\tscope\tfiles\tmissing_in_published_crate"]
    total_files = 0
    missing_crates = []
    for p in pkgs:
        name, ver = p["name"], p["version"]
        lic = p.get("license") or "NOASSERTION"
        src_dir = Path(p["manifest_path"]).parent
        cdir = out / f"{name}-{ver}"
        cdir.mkdir()
        found = []
        for root, dirs, files in os.walk(src_dir):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and d not in ("tests", "benches", "examples") and not d.startswith(".")]
            rel = Path(root).relative_to(src_dir)
            if rel != Path(".") and rel.parts[0] not in ("LICENSES", "LICENSES.md"):
                dirs[:] = []
                # still inspect files at top level only
            if rel != Path(".") and rel.parts[0] not in ("LICENSES",):
                continue
            if len(rel.parts) > 2:
                dirs[:] = []
                continue
            for f in sorted(files):
                if f.upper().startswith(LICENSE_PREFIXES):
                    found.append(Path(root) / f)
        found = sorted(set(found))
        copied = []
        if found:
            for f in found:
                rel = f.relative_to(src_dir)
                dest = cdir / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(f, dest)
                copied.append(str(rel))
        else:
            missing_crates.append((name, ver, lic, p.get("repository") or ""))
            note = [
                f"Crate: {name} {ver}",
                f"Declared license: {lic}",
                f"Repository: {p.get('repository') or 'unknown'}",
                "The published crate archive has no license/notice file.",
                "The crate metadata declares the license expression above; the",
                "canonical MIT and Apache-2.0 license texts are included in this",
                "directory as LICENSE-MIT and LICENSE-APACHE for reference.",
                "No copyright text was added or invented by the bundler.",
            ]
            (cdir / "NOTE.txt").write_text("\n".join(note) + "\n", encoding="utf-8")
            copied.append("NOTE.txt")
            canon = CANONICAL.get(lic)
            if not canon:
                print(f"no canonical texts for missing license of {name} {ver} ({lic})", file=sys.stderr)
                return 1
            for cf in canon:
                shutil.copyfile(repo / cf, cdir / cf)
                copied.append(cf)
        # Ensure every copied file is readable and non-empty.
        for rel in copied:
            fp = cdir / rel
            if not fp.is_file() or fp.stat().st_size == 0:
                print(f"empty/missing license file {fp}", file=sys.stderr)
                return 1
            total_files += 1
        rows.append("\t".join([
            name, ver, lic, f"build-inputs-{target}",
            ",".join(copied),
            "yes" if not found else "no",
        ]))
    (out / "MANIFEST.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")
    readme = f"""Third-party Rust crate license texts (Nagiwrap distribution)
==========================================================

Release target: {target}

This directory contains the license and notice files found in the published
crate archives of the {len(pkgs)} third-party Rust crates that resolve for the
Nagiwrap product build on {target}. It is generated from the
locked product Cargo.lock and the local cargo registry source tree by
tools/release/collect_licenses.py. The broader inventory of all resolved
Cargo.lock packages (including target-specific crates not built for the
release target) is in ../THIRD_PARTY_LICENSES.md.

Directory layout
----------------
<manifest>:  <crate>-<version>/<file from the published crate>
MANIFEST.tsv: one row per crate with version, declared license expression,
              scope, bundled file names and missing_in_published_crate.

No license text was rewritten. Every copied file is byte-identical to the file
in the published crate archive. Crates that declare a license expression but
ship no license file are recorded in MANIFEST.tsv and have a NOTE.txt plus the
canonical MIT and Apache-2.0 texts (LICENSE-MIT, LICENSE-APACHE) in their
directory; no copyright holder text was invented.

Missing license file in the published crate: {len(missing_crates)}
"""
    for name, ver, lic, repo_url in missing_crates:
        readme += f"  - {name} {ver} ({lic}); repository: {repo_url or 'unknown'}\n"
    readme += f"""
Counts: {len(pkgs)} crates, {total_files} license/notice/note files.
Fuzzing-only dependencies (fuzz/Cargo.lock) are not part of the product and
are not listed here. The generator tools/dbgen is a separate unpublished
crate and is not part of the user distribution.
"""
    (out / "README.txt").write_text(readme, encoding="utf-8")
    print(f"collected {len(pkgs)} crates for {target}, {total_files} files, {len(missing_crates)} missing-in-crate")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
