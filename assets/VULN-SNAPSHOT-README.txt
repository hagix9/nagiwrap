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
- Baseline date: 2026-12-06T12:52:22Z
- Freshness window: 90 days from the baseline
- Snapshot SHA-256: f6925ab729cb3463bc853e119efa859c18fc5e85229226f50db72fb5db3480f3
- Curated vulnerability entries: 15
- Curated package records: 128
- Runtime dependency entries checked at release: 104
- Cargo.lock SHA-256: 4706cb9c5614ab761a301f22f2f3fca94fcc2a906c6c18ba0a1973b309452d4a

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
{
  "complete": false,
  "components": [
    "nagios-core",
    "nagios-cgi",
    "apache-httpd",
    "php",
    "nagiwrap",
    "nagiwrap-runtime-dependencies",
    "protective-os-packages"
  ],
  "description": "Nagios Core/CGI, Apache/PHP public path, Nagiwrap itself/runtime dependencies, and OS packages directly used by the protected stack. Curated baseline; not exhaustive OS vulnerability management.",
  "distributions": [
    "centos",
    "rocky"
  ],
  "limitations": [
    "Curated baseline, not an exhaustive CVE list for every package or every OS package.",
    "Absence of a record is not evidence of safety; packages without complete coverage remain unverified.",
    "CentOS 7 is EOL; RHEL 7 is outside the verified target and remains unverified.",
    "Rocky Linux 8/9/10 and CentOS records are distribution-specific; RHEL VEX statements are never applied to Rocky/CentOS.",
    "New vulnerabilities published after the baseline date are not detected until the product snapshot is updated.",
    "epel-bodhi and rocky-apollo database redistribution terms remain unconfirmed; this embedded snapshot contains project-authored records and references official advisory facts, not copies of those databases."
  ],
  "os": [
    "el7",
    "el8",
    "el9",
    "el10"
  ],
  "packages": [
    "nagios",
    "nagios-common",
    "nagios-selinux",
    "httpd",
    "httpd-core",
    "httpd-tools",
    "mod_ssl",
    "mod_http2",
    "php",
    "php-fpm",
    "php-cli",
    "php-common",
    "apr",
    "apr-util",
    "audit"
  ]
}

Limitations
-----------
- Curated baseline, not an exhaustive CVE list for every package or every OS package.
- Absence of a record is not evidence of safety; packages without complete coverage remain unverified.
- CentOS 7 is EOL; RHEL 7 is outside the verified target and remains unverified.
- Rocky Linux 8/9/10 and CentOS records are distribution-specific; RHEL VEX statements are never applied to Rocky/CentOS.
- New vulnerabilities published after the baseline date are not detected until the product snapshot is updated.
- epel-bodhi and rocky-apollo database redistribution terms remain unconfirmed; this embedded snapshot contains project-authored records and references official advisory facts, not copies of those databases.

Sources and attribution
-----------------------
- nagiwrap-curated (curated_analysis): Project-authored annotations and minimal facts; MIT OR Apache-2.0 for Nagiwrap-authored text; third-party facts and trademarks remain with their owners.; URL: not applicable. Baseline curated from official upstream/vendor advisories and existing Nagiwrap Phase 0/3 research; no external database bulk copy.
- cisa-kev (cisa_kev): CC0 1.0 Universal; URL: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json. Used only as a reference KEV flag; CISA/DHS logos not used and no endorsement implied.
- rhel-vex (vendor_advisory): CC BY 4.0; URL: https://security.access.redhat.com/data/csaf/v2/vex/. Approved source for formal DB; not bulk-distributed in this embedded curated snapshot.

Nagiwrap embedded vulnerability and countermeasure snapshot. Project-authored summary and countermeasure annotations; source URLs and CISA KEV flags are recorded per vulnerability. See VULN-SNAPSHOT-README.txt and ATTRIBUTION.

No network access is needed or performed to read this snapshot. Nagiwrap does
not operate a vulnerability-data distribution service; the snapshot is part of
each product release. Existing signed DB support is retained separately and is
not required for normal operation.
