Nagiwrap @VERSION@ distribution package (Linux x86_64, unsigned)
================================================================

Nagiwrap is a minimal security wrapper for an existing Nagios Core (EPEL)
installation. This package contains the release binary, license and notice
materials, third-party license texts, a machine-readable SBOM, the embedded
vulnerability snapshot transparency copy with its sources/attribution,
checksums and instructions for verification and reproducible building.

This is an unsigned package. It contains no KEYS/ directory, no minisign
signature file and no production or synthetic test signing key. Integrity is
provided by SHA256SUMS only; SHA256SUMS is not cryptographically signed and
does not by itself prove authenticity.

Package status: @PACKAGE_STATUS@

Contents
--------
nagiwrap                         statically linked x86_64 Linux (musl) binary
LICENSE-MIT, LICENSE-APACHE      Nagiwrap's own licenses (MIT OR Apache-2.0)
ATTRIBUTION                      Third-party data attribution and notices
THIRD_PARTY_LICENSES.md          Inventory of third-party Rust crates
THIRD_PARTY_LICENSES/            License texts/notices of Linux x86_64 deps
SBOM.cdx.json                    CycloneDX 1.5 SBOM (machine-readable)
SBOM-README.txt                  SBOM scope/count explanation
vuln-snapshot.json               Copy of the vulnerability/countermeasure snapshot
                                 compiled into the nagiwrap binary (transparency;
                                 the binary never reads this file)
VULN-SNAPSHOT-README.txt         Snapshot baseline, freshness, scope, sources,
                                 licenses and limitations
VERIFYING.txt                    Checksum and inspection steps (unsigned)
BUILD-FROM-SOURCE.txt            Reproducible build instructions
SOURCE-INFO.txt                  Source revision, toolchain, hashes and ABI
Cargo.toml, Cargo.lock           Package metadata and locked dependency graph
SHA256SUMS                       SHA-256 of every file other than itself

Release target: @TARGET@. Snapshot baseline: @SNAPSHOT_BASELINE@
(snapshot SHA-256 @SNAPSHOT_SHA256@). Normal vulnerability checks use the
embedded snapshot without a DB, key, network or registration; existing signed
DB support remains optional.

Nagios Core is not included in this package. Nagiwrap operates with the
Nagios Core installation already present on the user's system. See
ATTRIBUTION for the data/snapshot attribution and the Nagios
non-redistribution note.
