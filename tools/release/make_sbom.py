#!/usr/bin/env python3
"""Generate a deterministic CycloneDX 1.5 JSON SBOM for the Nagiwrap product.

The SBOM is derived from the product Cargo.lock via offline cargo metadata.
Every third-party crate in the product lock is listed with explicit scope
properties:
  - runtime: reachable through normal dependencies for the release target
    (default x86_64-unknown-linux-musl; pass --target for another build)
  - build: reachable only through build-dependencies for that target
  - dev-test: reachable through dev-dependencies (the product has none)
  - target-specific-only: in the product Cargo.lock but not resolved for the
    release target (for example Windows/UEFI-only crates); not built into the release.
The fuzz/ crate has its own lockfile and is excluded. tools/dbgen is a
separate unpublished crate and is not part of the user distribution; if it
is distributed later it needs its own SBOM.
"""
import argparse, hashlib, json, os, subprocess, sys
from pathlib import Path

DEFINITIONS = (
    "Scope values are recorded in nagiwrap:dependency_scope. runtime/build "
    "come from the release target resolve graph (nagiwrap:release_target) of "
    "the product Cargo.lock; dev-test is the dev-dependency class (zero "
    "packages here); target-specific-only packages are present in Cargo.lock "
    "but excluded from the release target resolve graph. Fuzzing-only crates "
    "from fuzz/ and the separate tools/dbgen crate are not in this SBOM. "
    "License expressions are the package metadata expressions with '/' "
    "normalized to ' OR ' for SPDX JSON compatibility; the original is in "
    "nagiwrap:declared_license. The license text bundle is in "
    "THIRD_PARTY_LICENSES/ and covers all build-input packages for the "
    "release target."
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def md(repo: Path, args):
    return json.loads(subprocess.check_output(
        ["cargo", "metadata", "--offline", "--locked", "--format-version", "1"] + args,
        cwd=repo,
    ))


def norm_expr(lic):
    if not lic:
        return "NOASSERTION"
    return " ".join(lic.replace("/", " OR ").split())


def package_key(p):
    return (p["name"], p["version"])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=Path(__file__).resolve().parents[2])
    ap.add_argument("--out", required=True)
    ap.add_argument("--readme", default=None)
    ap.add_argument("--target", default="x86_64-unknown-linux-musl",
                    help="release build target triple used for the resolve graph")
    args = ap.parse_args()
    target = args.target
    if not target or any(c.isspace() for c in target):
        print("invalid --target", file=sys.stderr)
        return 2
    repo = Path(args.repo).resolve()
    allmd = md(repo, [])
    linuxmd = md(repo, ["--filter-platform", target])
    all_pkgs = {(p["name"], p["version"]): p for p in allmd["packages"] if p["name"] != "nagiwrap"}
    root = next(p for p in linuxmd["packages"] if p["name"] == "nagiwrap")
    lpkgs = {p["id"]: p for p in linuxmd["packages"]}
    nodes = {n["id"]: n for n in linuxmd["resolve"]["nodes"]}
    root_id = root["id"]

    scopes = {}
    seen = set()

    def walk(pid, scope):
        key = (pid, scope)
        if key in seen:
            return
        seen.add(key)
        p = lpkgs[pid]
        if p["name"] != "nagiwrap":
            scopes.setdefault(package_key(p), set()).add(scope)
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

    walk(root_id, "runtime")
    # Every package in the target-filtered metadata must be classified or root.
    target_third = {package_key(p) for p in linuxmd["packages"] if p["name"] != "nagiwrap"}
    if set(scopes) != target_third:
        print("internal error: release-target dependency classification mismatch", file=sys.stderr)
        return 1
    components = []
    for (name, ver), p in sorted(all_pkgs.items(), key=lambda kv: kv[0]):
        key = (name, ver)
        if key in scopes:
            dep_scopes = sorted(scopes[key])
            linux_build = True
        else:
            dep_scopes = ["target-specific-only"]
            linux_build = False
        scope_val = ",".join(dep_scopes)
        purl = f"pkg:cargo/{name}@{ver}"
        expr = norm_expr(p.get("license"))
        comp = {
            "type": "library",
            "bom-ref": purl,
            "name": name,
            "version": ver,
            "purl": purl,
            "licenses": [{"expression": expr}],
            "properties": [
                {"name": "nagiwrap:declared_license", "value": p.get("license") or "NOASSERTION"},
                {"name": "nagiwrap:dependency_scope", "value": scope_val},
                {"name": "nagiwrap:release_target_build_input", "value": "true" if linux_build else "false"},
                {"name": "nagiwrap:release_target", "value": target},
                {"name": "nagiwrap:in_product_cargo_lock", "value": "true"},
            ],
        }
        if p.get("repository"):
            comp["externalReferences"] = [{"type": "vcs", "url": p["repository"]}]
        if linux_build:
            comp["properties"].append({
                "name": "nagiwrap:license_bundle_directory",
                "value": f"THIRD_PARTY_LICENSES/{name}-{ver}",
            })
        components.append(comp)

    root_purl = f"pkg:cargo/{root['name']}@{root['version']}"
    root_comp = {
        "type": "application",
        "bom-ref": root_purl,
        "name": root["name"],
        "version": root["version"],
        "purl": root_purl,
        "licenses": [{"expression": "MIT OR Apache-2.0"}],
        "properties": [
            {"name": "nagiwrap:product_license", "value": "MIT OR Apache-2.0"},
            {"name": "nagiwrap:publish", "value": "false"},
            {"name": "nagiwrap:release_target", "value": target},
        ],
    }
    dependencies = [{
        "ref": root_purl,
        "dependsOn": sorted(
            f"pkg:cargo/{k[0]}@{k[1]}" for k in scopes
        ),
    }]
    counts = {}
    for key, ss in scopes.items():
        for s in ss:
            counts[s] = counts.get(s, 0) + 1
    counts["target-specific-only"] = sum(1 for c in components if c["properties"][1]["value"] == "target-specific-only")
    md_props = [
        {"name": "nagiwrap:lockfile_sha256", "value": sha256_file(repo / "Cargo.lock")},
        {"name": "nagiwrap:release_target", "value": target},
        {"name": "nagiwrap:scope_definitions", "value": DEFINITIONS},
        {"name": "nagiwrap:runtime_dependency_count", "value": str(counts.get("runtime", 0))},
        {"name": "nagiwrap:build_dependency_count", "value": str(counts.get("build", 0))},
        {"name": "nagiwrap:dev_test_dependency_count", "value": str(counts.get("dev-test", 0))},
        {"name": "nagiwrap:target_specific_only_count", "value": str(counts["target-specific-only"])},
        {"name": "nagiwrap:fuzz_dependencies_excluded", "value": "true"},
        {"name": "nagiwrap:dbgen_separate_not_distributed", "value": "true"},
    ]
    timestamp = os.environ.get("SOURCE_DATE_EPOCH")
    metadata = {
        "component": root_comp,
        "properties": md_props,
    }
    if timestamp:
        import datetime
        metadata["timestamp"] = datetime.datetime.utcfromtimestamp(int(timestamp)).strftime("%Y-%m-%dT%H:%M:%SZ")
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": metadata,
        "components": components,
        "dependencies": dependencies,
    }
    out = Path(args.out)
    out.write_text(json.dumps(sbom, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.readme:
        readme = f"""SBOM companion notes (Nagiwrap {root['version']}, release target {target})
================================================================

Machine-readable SBOM: SBOM.cdx.json (CycloneDX 1.5 JSON).
Generated by tools/release/make_sbom.py from the locked product Cargo.lock
and offline cargo metadata for --target {target} (no network, no runtime
dependency added).

Component counts in SBOM.cdx.json: {len(components)} third-party packages.
  runtime dependencies ({target}): {counts.get('runtime', 0)}
  build dependencies ({target}):   {counts.get('build', 0)}
  dev/test dependencies:           {counts.get('dev-test', 0)}
  target-specific-only lock entries: {counts['target-specific-only']}

Interpretation
--------------
- runtime: reachable through normal dependencies in the
  {target} resolve graph; linked into the release binary.
- build: reachable through build-dependencies for that target (build scripts,
  procedural macros); inputs to the build, not runtime libraries.
- dev/test: test-only dependencies; the product has no [dev-dependencies].
- target-specific-only: packages in Cargo.lock for other targets (Windows,
  WASI, UEFI etc.) that are not in the {target} resolve graph and
  are not built into the release. Their license expressions remain in the
  inventory THIRD_PARTY_LICENSES.md; license texts for the release-target
  runtime/build inputs are bundled under THIRD_PARTY_LICENSES/.
- Fuzzing-only crates in fuzz/Cargo.lock (libfuzzer-sys etc.) are excluded.
- tools/dbgen is a separate unpublished crate and is not part of this user
  distribution; if distributed later it needs a separate SBOM.
- License expressions are package metadata expressions with '/' normalized to
  ' OR ' for SPDX JSON compatibility; nagiwrap:declared_license keeps the
  original string. The r-efi LGPL exception applies only to the non-distributed
  UEFI target-specific crate.
"""
        Path(args.readme).write_text(readme, encoding="utf-8")
    print(f"wrote {out}: {len(components)} components, counts={counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
