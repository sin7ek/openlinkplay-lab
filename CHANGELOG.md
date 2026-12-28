# Changelog

## 0.3.0
- Public Quasar snapshot: 19 firmware packages, 39 companion/catalog JSON documents, expected SHA-256 and exact sizes.
- Hardware documentation and product photographs; Audio Pro WiiM Edition release-note leads.
- Resumable batch in the sense of skipping already verified complete files; no overwrite, no partial-file continuation.
- Bounded static nested archive analysis (ZIP, tar, gzip, xz, zstd, newc/CRC CPIO); UBI/UBIFS selected-file reader; format/member report.
- Integrate extracted WMRM/ELF metadata with existing comparison/index; document and metadata imports separately.
- Source filters, archive verification status and JSON report exports.
- Add synthetic nested-package, safe path, catalog integrity and optional UBI/UBIFS integration tests.
