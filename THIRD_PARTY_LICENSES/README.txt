Third-party Rust crate license texts (Nagiwrap distribution)
==========================================================

Release target: x86_64-unknown-linux-musl

This directory contains the license and notice files found in the published
crate archives of the 110 third-party Rust crates that resolve for the
Nagiwrap product build on x86_64-unknown-linux-musl. It is generated from the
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

Missing license file in the published crate: 1
  - asn1-rs-impl 0.2.0 (MIT/Apache-2.0); repository: https://github.com/rusticata/asn1-rs.git

Counts: 110 crates, 214 license/notice/note files.
Fuzzing-only dependencies (fuzz/Cargo.lock) are not part of the product and
are not listed here. The generator tools/dbgen is a separate unpublished
crate and is not part of the user distribution.
