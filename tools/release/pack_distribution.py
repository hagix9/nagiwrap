#!/usr/bin/env python3
"""Create a deterministic tar.gz archive of a distribution directory.

Signed mode (default) requires SHA256SUMS and SHA256SUMS.minisig.
Unsigned mode (--unsigned) requires SHA256SUMS and forbids signature files,
KEYS/ and synthetic test-key warnings in the distribution directory."""
import argparse, gzip, hashlib, io, os, tarfile
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dist", required=True)
    ap.add_argument("--archive", required=True)
    ap.add_argument("--epoch", required=True, type=int)
    ap.add_argument("--unsigned", action="store_true",
                    help="package an unsigned distribution (SHA256SUMS only; no KEYS/ or .minisig)")
    args = ap.parse_args()
    dist = Path(args.dist)
    if args.unsigned:
        if not (dist / "SHA256SUMS").is_file():
            raise SystemExit("missing SHA256SUMS; unsigned package requires the integrity manifest")
        if (dist / "SHA256SUMS.minisig").exists() or any(dist.rglob("*.minisig")):
            raise SystemExit("unsigned archive must not contain signature files (*.minisig)")
        if (dist / "KEYS").exists():
            raise SystemExit("unsigned archive must not contain KEYS/ or public keys")
        if any(p.name == "TEST-KEY-WARNING.txt" for p in dist.rglob("*")):
            raise SystemExit("unsigned archive must not contain TEST-KEY-WARNING.txt")
    else:
        for req in ("SHA256SUMS", "SHA256SUMS.minisig"):
            if not (dist / req).is_file():
                raise SystemExit(f"missing {req}; sign SHA256SUMS first")
    if any(p.is_symlink() for p in dist.rglob("*")):
        raise SystemExit("distribution directory contains a symlink")
    files = sorted(p for p in dist.rglob("*") if p.is_file())
    top = dist.name
    out = Path(args.archive)
    out.parent.mkdir(parents=True, exist_ok=True)
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=args.epoch) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tf:
            for p in files:
                rel = p.relative_to(dist).as_posix()
                ti = tarfile.TarInfo(f"{top}/{rel}")
                ti.size = p.stat().st_size
                ti.mtime = args.epoch
                ti.uid = 0
                ti.gid = 0
                ti.uname = ""
                ti.gname = ""
                ti.mode = 0o755 if os.access(p, os.X_OK) else 0o644
                with p.open("rb") as f:
                    tf.addfile(ti, f)
    raw = buf.getvalue()
    out.write_bytes(raw)
    h = hashlib.sha256(raw).hexdigest()
    print(f"archive {out}: {len(raw)} bytes sha256={h}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
