#!/usr/bin/env python3
"""Build/validate the embedded Nagiwrap vulnerability snapshot (Phase 5-1B).

Input: tools/snapshot/source.json (curated baseline, source metadata,
vulnerabilities and package records). Output: assets/vuln-snapshot.json and
assets/VULN-SNAPSHOT-README.txt (canonical, deterministic).

The script is a release-time helper only. It performs no network access and
adds no runtime dependency to the product. Runtime dependency names/versions
and the product lockfile hash are read from the locked repository so the
snapshot's self-check statement is tied to the actual release build.
"""
import argparse, hashlib, json, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FORMAT = "nagiwrap-embedded-snapshot"
SCHEMA = 1
OSES = {"el7", "el8", "el9", "el10"}
DISTS = {"centos", "rocky", "rhel"}
PKGS = {"nagios", "nagios-common", "nagios-selinux", "httpd", "httpd-core",
        "httpd-tools", "mod_ssl", "mod_http2", "php", "php-fpm", "php-cli",
        "php-common", "apr", "apr-util", "audit"}
STATUSES = {"affected", "fixed", "not_affected", "unknown"}
URGENCIES = {"critical", "important", "moderate", "low", "unknown"}
CONDS = {"nagiwrap_protected", "nagiwrap_cmd_path", "nagiwrap_cgi_path", "outside_wrapper_scope"}
BASES = {"mitigated", "partially_mitigated", "not_mitigated", "unverified", "not_applicable"}
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
EVR_RE = re.compile(r"^[0-9A-Za-z._+~^:-]+-[0-9A-Za-z._+~^]+$")


def die(msg):
    raise SystemExit("BUILD-SNAPSHOT=FAIL: " + msg)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def runtime_dependencies(repo: Path):
    md = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--offline", "--locked", "--format-version", "1",
         "--filter-platform", "x86_64-unknown-linux-musl"], cwd=repo))
    pkgs = {p["id"]: p for p in md["packages"]}
    nodes = {n["id"]: n for n in md["resolve"]["nodes"]}
    root = next(p for p in md["packages"] if p["name"] == "nagiwrap")
    seen, stack = set(), [root["id"]]
    while stack:
        pid = stack.pop()
        for dep in nodes[pid].get("deps", []):
            kinds = dep.get("dep_kinds") or [{}]
            if any(k.get("kind") is None for k in kinds):
                q = dep["pkg"]
                if q not in seen:
                    seen.add(q)
                    stack.append(q)
    out = []
    for pid in seen:
        p = pkgs[pid]
        if p["name"] != "nagiwrap":
            out.append({"name": p["name"], "version": p["version"]})
    out.sort(key=lambda x: (x["name"], x["version"]))
    return root, out


def validate(src: dict, root, deps):
    required = {"baseline_at", "stale_after_days", "scope", "attribution", "sources", "self_check", "vulnerabilities", "records"}
    if set(src) != required:
        die(f"source fields mismatch: {sorted(set(src) ^ required)}")
    if not UTC_RE.match(src["baseline_at"]):
        die("baseline_at must be UTC YYYY-MM-DDTHH:MM:SSZ")
    if not isinstance(src["stale_after_days"], int) or not (1 <= src["stale_after_days"] <= 365):
        die("stale_after_days must be 1..365")
    scope = src["scope"]
    for k in ("description", "os", "distributions", "packages", "components", "complete", "limitations"):
        if k not in scope:
            die(f"scope missing {k}")
    if set(scope["os"]) - OSES:
        die("scope.os has unsupported OS tag")
    if set(scope["distributions"]) - DISTS:
        die("scope.distributions has unsupported distribution")
    if set(scope["packages"]) - PKGS:
        die("scope.packages has unsupported package")
    if scope["complete"] is not False:
        die("curated baseline must declare complete=false")
    if not isinstance(scope["limitations"], list) or not scope["limitations"]:
        die("scope.limitations must be a non-empty list")
    if not isinstance(src["attribution"], str) or not src["attribution"]:
        die("attribution missing")
    srcs = src["sources"]
    if not isinstance(srcs, list) or not srcs:
        die("sources missing")
    names = set()
    for s in srcs:
        for k in ("name", "kind", "url", "license", "notes"):
            if k not in s:
                die(f"source missing {k}")
        if not re.match(r"^[a-z0-9._-]+$", s["name"]) or s["name"] in names:
            die("bad/duplicate source name")
        names.add(s["name"])
        if s["url"] is not None and not s["url"].startswith("https://"):
            die("source url must be https or null")
        if not s["license"] or not s["notes"]:
            die("source license/notes empty")
    vulns = src["vulnerabilities"]
    if not isinstance(vulns, list) or not vulns:
        die("vulnerabilities missing")
    vmap = {}
    for v in vulns:
        for k in ("cve", "kev", "urgency", "summary", "impact", "affected_condition",
                  "fixed_condition", "countermeasures", "references", "sources", "coverage_note"):
            if k not in v:
                die(f"vulnerability missing {k}")
        cve = v["cve"]
        if not CVE_RE.match(cve) or cve in vmap:
            die(f"bad/duplicate CVE {cve}")
        if not isinstance(v["kev"], bool) or v["urgency"] not in URGENCIES:
            die(f"{cve}: bad kev/urgency")
        for k in ("summary", "impact", "affected_condition", "fixed_condition", "coverage_note"):
            if not isinstance(v[k], str) or not v[k]:
                die(f"{cve}: empty {k}")
        if not isinstance(v["references"], list) or not v["references"]:
            die(f"{cve}: references missing")
        for u in v["references"]:
            if not isinstance(u, str) or not u.startswith("https://"):
                die(f"{cve}: reference not https")
        if not isinstance(v["sources"], list) or not v["sources"] or set(v["sources"]) - names:
            die(f"{cve}: bad sources")
        if not isinstance(v["countermeasures"], list) or not v["countermeasures"]:
            die(f"{cve}: countermeasures missing")
        for r in v["countermeasures"]:
            for k in ("surface", "condition", "base", "description", "residual", "verified_scope"):
                if k not in r or not isinstance(r[k], str) or not r[k]:
                    die(f"{cve}: countermeasure missing {k}")
            if r["condition"] not in CONDS or r["base"] not in BASES:
                die(f"{cve}: unsupported countermeasure condition/base")
        vmap[cve] = v
    recs = src["records"]
    if not isinstance(recs, list) or not recs:
        die("records missing")
    seen = set()
    for r in recs:
        for k in ("cve", "os", "minor", "distribution", "package", "stream", "repository",
                  "arch", "status", "fixed_evr", "advisory", "source", "rationale"):
            if k not in r:
                die(f"record missing {k}")
        if r["cve"] not in vmap:
            die(f"record CVE {r['cve']} not in vulnerabilities")
        if r["os"] not in OSES or (r["distribution"] is not None and r["distribution"] not in DISTS):
            die(f"{r['cve']}: bad os/distribution")
        if r["package"] not in PKGS or r["status"] not in STATUSES:
            die(f"{r['cve']}: bad package/status")
        if r["source"] not in names:
            die(f"{r['cve']}: record source unknown")
        if r["repository"] not in (None, "epel"):
            die(f"{r['cve']}: unsupported repository")
        if r["stream"] is not None and not isinstance(r["stream"], str):
            die(f"{r['cve']}: bad stream")
        if r["arch"] not in (None, "x86_64", "noarch"):
            die(f"{r['cve']}: bad arch")
        if r["status"] == "fixed":
            if not r["fixed_evr"] or not EVR_RE.match(r["fixed_evr"]):
                die(f"{r['cve']}: fixed without valid fixed_evr")
        elif r["fixed_evr"] is not None:
            die(f"{r['cve']}: fixed_evr with non-fixed status")
        key = (r["cve"], r["os"], r["minor"], r["distribution"], r["package"], r["stream"],
               r["repository"], r["arch"])
        if key in seen:
            die(f"duplicate record {key}")
        seen.add(key)
    sc = src["self_check"]
    if sc.get("component") != "nagiwrap" or sc.get("version") != root["version"]:
        die("self_check component/version mismatch")
    if sc.get("known_advisories") != []:
        die("known_advisories must be empty for this release; handle advisories before building")
    if not sc.get("checked_sources") or not sc.get("note"):
        die("self_check sources/note missing")
    return vmap


def check_rust_constant(repo: Path, sha: str):
    rs = repo / "src/snapshot.rs"
    if not rs.is_file():
        die("src/snapshot.rs missing for EMBEDDED_SHA256 check")
    text = rs.read_text(encoding="utf-8")
    m = re.search(r'pub const EMBEDDED_SHA256:\s*&str\s*=\s*"([0-9a-f]{64})";', text)
    if not m:
        die("src/snapshot.rs has no EMBEDDED_SHA256 constant")
    if m.group(1) != sha:
        die(f"EMBEDDED_SHA256 in src/snapshot.rs is {m.group(1)}, expected {sha}; update it with the asset")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=ROOT)
    ap.add_argument("--source", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--readme", default=None)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    repo = Path(args.repo).resolve()
    source_path = Path(args.source) if args.source else repo / "tools/snapshot/source.json"
    out_path = Path(args.out) if args.out else repo / "assets/vuln-snapshot.json"
    readme_path = Path(args.readme) if args.readme else repo / "assets/VULN-SNAPSHOT-README.txt"
    src = json.loads(source_path.read_text(encoding="utf-8"))
    root, deps = runtime_dependencies(repo)
    validate(src, root, deps)
    self_check = dict(src["self_check"])
    self_check["baseline_at"] = src["baseline_at"]
    self_check["dependency_lockfile_sha256"] = sha256(repo / "Cargo.lock")
    self_check["runtime_dependency_count"] = len(deps)
    self_check["runtime_dependencies"] = deps
    out = {
        "format": FORMAT,
        "schema_version": SCHEMA,
        "baseline_at": src["baseline_at"],
        "stale_after_days": src["stale_after_days"],
        "scope": src["scope"],
        "attribution": src["attribution"],
        "sources": src["sources"],
        "self_check": self_check,
        "vulnerabilities": src["vulnerabilities"],
        "records": src["records"],
    }
    out_text = json.dumps(out, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    out_bytes = out_text.encode("utf-8")
    snap_sha = hashlib.sha256(out_bytes).hexdigest()
    template = (repo / "tools/snapshot/VULN-SNAPSHOT-README.txt").read_text(encoding="utf-8")
    source_lines = "\n".join(
        f"- {s['name']} ({s['kind']}): {s['license']}; URL: {s['url'] or 'not applicable'}. {s['notes']}"
        for s in src["sources"])
    repl = {
        "@BASELINE@": src["baseline_at"],
        "@STALE_DAYS@": str(src["stale_after_days"]),
        "@SNAPSHOT_SHA256@": snap_sha,
        "@VULN_COUNT@": str(len(src["vulnerabilities"])),
        "@RECORD_COUNT@": str(len(src["records"])),
        "@RUNTIME_COUNT@": str(len(deps)),
        "@LOCK_SHA256@": self_check["dependency_lockfile_sha256"],
        "@SCOPE@": json.dumps(src["scope"], ensure_ascii=False, indent=2),
        "@LIMITATIONS@": "\n".join("- " + x for x in src["scope"]["limitations"]),
        "@SOURCES@": source_lines,
        "@ATTRIBUTION@": src["attribution"],
    }
    readme = template
    for k, v in repl.items():
        readme = readme.replace(k, v)
    if "@" in re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+", "", readme):
        die("unreplaced template placeholder in README")
    if args.check:
        if not out_path.is_file() or out_path.read_text(encoding="utf-8") != out_text:
            die("assets/vuln-snapshot.json is not in sync with source.json")
        if not readme_path.is_file() or readme_path.read_text(encoding="utf-8") != readme:
            die("assets/VULN-SNAPSHOT-README.txt is not in sync with template/source")
        check_rust_constant(repo, snap_sha)
        print(f"BUILD-SNAPSHOT=OK (check) sha256={snap_sha} vulnerabilities={len(src['vulnerabilities'])} records={len(src['records'])} runtime_deps={len(deps)}")
        return 0
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(out_bytes)
    readme_path.write_text(readme, encoding="utf-8")
    check_rust_constant(repo, snap_sha)
    print(f"wrote {out_path}: sha256={snap_sha} bytes={len(out_bytes)} vulnerabilities={len(src['vulnerabilities'])} records={len(src['records'])} runtime_deps={len(deps)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
