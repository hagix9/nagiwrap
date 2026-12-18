Nagiwrap embedded vulnerability and countermeasure snapshot
=========================================================

This file describes the vulnerability and countermeasure snapshot embedded in
the Nagiwrap release binary (assets/vuln-snapshot.json in the source tree; a
copy is included in this distribution for transparency). Nagiwrap never reads
the snapshot from a writable user location: the binary uses the copy compiled
into it. The distribution SHA256SUMS provides integrity checking for the whole
package, including the binary and this copy. This release is unsigned and
contains no cryptographic signature.

Baseline and freshness
----------------------
- Format: nagiwrap-embedded-snapshot schema 1
- Baseline date: @BASELINE@
- Freshness window: @STALE_DAYS@ days from the baseline
- Snapshot SHA-256: @SNAPSHOT_SHA256@
- Curated vulnerability entries: @VULN_COUNT@
- Curated package records: @RECORD_COUNT@
- Runtime dependency entries checked at release: @RUNTIME_COUNT@
- Cargo.lock SHA-256: @LOCK_SHA256@

The baseline date is the date of the recorded facts, not the date of
installation. After the freshness window, known findings are still shown but
the snapshot is marked stale and is not presented as a current safety
confirmation. Vulnerabilities published after the baseline are not detected
until a newer Nagiwrap release or an explicitly imported signed DB is used.
Absence of a record is not evidence of safety; the snapshot's coverage is
curated and incomplete by design, and unverified packages/scope are shown as
unverified.

Scope
-----
@SCOPE@

Limitations
-----------
@LIMITATIONS@

Sources and attribution
-----------------------
@SOURCES@

@ATTRIBUTION@

No network access is needed or performed to read this snapshot. Nagiwrap does
not operate a vulnerability-data distribution service; the snapshot is part of
each product release. Existing signed DB support is retained separately and is
not required for normal operation.
