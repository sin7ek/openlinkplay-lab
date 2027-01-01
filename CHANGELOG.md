# Changelog

## 0.3.8
- Fresh explicitly observed vendor OTA connections trigger bounded 120-second local read-only polling windows (5-second target interval, 24 starts maximum, 180-second per-IP cooldown).
- Shared priority scheduler: no concurrent reads per device, at most four simultaneous jobs, reserved urgent capacity, regular and manual polling preserved.
- Reuse the known API route; store allowlisted status/image snapshots and public URL leads, with dashboard/JSON visibility and persistent CLI opt-out. No new device commands or compose/watchdog changes.

## 0.3.7
- Opt-in continuous selective OTA capture for eight scoped devices; bounded TCP prebuffer, private temporary per-flow capture, automatic promotion by transfer size and OTA/CDN correlation.
- Per-flow metadata for small discarded checks, capture status and explicit purge in CLI/dashboard; no raw data in exports.
- 512 MiB per flow, 2 GiB automatic quota, no compose/watchdog changes. No TLS decryption, no update commands or background fetching.

## 0.3.6
- Opt-in one-device live capture windows (30 minutes, 256 MiB, 1 million packets, 1 GiB total quota), local private PCAP and observer-readiness status; normal monitoring remains metadata-only.
- Bounded in-order TCP header assembly, OTA/CDN flow timeline, 10 MiB thresholds, and faster read-only polling of the armed device.
- Exact credential-free firmware URL leads from plaintext GET, read-only OTA info and explicit owner-log scans; user-confirmed bounded package download with public-IP pinning, SHA-256 and provenance. No credentials, redirects or TLS decryption.
- Added Rakoit third-party Fosi manifest probe; no compose/watchdog changes or firmware reanalysis.

## 0.3.5
- Read-only authenticated pywiim fallback for the two configured Audio Pro MkII IPs; request scope enforced and redirects rejected.
- Show API backend, authentication failure status, raw firmware/WMRM fields (allowlisted), and installed pywiim version.
- Pin pywiim 3.0.18 in shared requirements; weekly Dependabot PRs, tests on PRs before publishing on main.
- No compose, firmware analyzer, database schema, or host watchdog changes.

## 0.3.4
- Host watchdog checks SSH/observer children, container restarts and live session heartbeat, even during idle capture.
- Separate server traffic and possible OTA-transfer views; persistent, bounded observed OTA leads and WiiM GVA endpoint.
- Fixed-scope Audio Pro API fallback diagnostics; preserves last known inventory.
- Additive monitor DB schema; existing compose and firmware analyzer revision unchanged.

## 0.3.3
- Dedicated read-only OTA monitor for eight fixed LAN addresses, project/build and firmware/WMRM fields, OTA status and timestamped changes.
- Passive Ethernet IPv4 PCAP stream consumer, allowlisted host metadata and hourly IP traffic totals; no raw capture/payload persistence.
- One-shot public archive probe inventory, including old 7688 servers, release CDN and documented China S3 bucket.
- New monitor tab, JSON export, separate SQLite DB and Portainer service; existing firmware analyzer revision 5 unchanged.
- Static Arylic UART tool evidence; no executable included or run.

## 0.3.2
- Bounded lightweight metadata for ELF files regardless of path in UBIFS, ZIP, tar and CPIO: architecture, hashes, direct dependencies and fixed protocol/audio indicators.
- Broaden detailed component selection to Quasar and audio executables; preserve WMRM evidence checks and legacy A31 analysis.
- FDT hardware metadata and kernel magic hints, selected configuration hashes and fixed token indicators without exporting raw file content.
- Searchable per-image inventory and Deep ELF CSV export; analyzer revision 5.

## 0.3.1
- Recognize LPF2 containers and the observed A98/A118 v2 partition table, independent of file extension.
- Validate partition bounds, overlap, names and apparent SHA-1; record SHA-256; recurse into verified UBI/ZIP payloads using existing limits.
- Show LPF2 platform, partition inventory, checksum states and trailing/gap byte counts in details and JSON exports.
- Bump analyzer revision to 4 for automatic reanalysis of archived images.
- Add synthetic LPF2 and wrapped UBI/ZIP tests; real five firmware files remain on the archive server.

## 0.3.0
- Public Quasar snapshot: 19 firmware packages, 39 companion/catalog JSON documents, expected SHA-256 and exact sizes.
- Hardware documentation and product photographs; Audio Pro WiiM Edition release-note leads.
- Resumable batch in the sense of skipping already verified complete files; no overwrite, no partial-file continuation.
- Bounded static nested archive analysis (ZIP, tar, gzip, xz, zstd, newc/CRC CPIO); UBI/UBIFS selected-file reader; format/member report.
- Integrate extracted WMRM/ELF metadata with existing comparison/index; document and metadata imports separately.
- Source filters, archive verification status and JSON report exports.
- Add synthetic nested-package, safe path, catalog integrity and optional UBI/UBIFS integration tests.
