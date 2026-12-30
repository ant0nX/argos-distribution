# ARGOS Distribution

Official public distribution repository for ARGOS release artifacts and feed catalogs.

## Downloads

- [GitHub Releases](https://github.com/ant0nX/argos-distribution/releases)
- [Pankratis signatures](pankratis/signatures/latest.json) — candidate releases
- [Pankratis production signatures](pankratis/signatures/production-latest.json)
- [Stable signatures](stable/latest.json)
- [Pankritis signatures](pankritis/signatures/latest.json)
- [Pankratis GeoIP / ASN data](pankratis/geo/2026-12/manifest.json)

## Catalogs

- [Feed List Manager registry](catalog/feed-lists.v1.json)
- [Domain-category source catalog](catalog/domain-category-enrichment.v1.json)

Catalogs contain source metadata, not feed contents or activation authorization.

## Distribution contracts

- [Pankratis signatures](pankratis/signatures/README.md)
- [Stable signatures](stable/README.md)

Verify artifact integrity and applicable authenticity requirements before activation.

## Attribution

IP geolocation data (`pankratis/geo/`) is provided by [DB-IP](https://db-ip.com) under the [Creative Commons Attribution 4.0 International licence (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/). The data has been converted to ARGOS's binary format (`geo4.bin.gz`, `geo6.bin.gz`). Third-party feed sources remain subject to their respective licenses and terms.
