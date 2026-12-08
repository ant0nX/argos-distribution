# Argos Pankratis — signature distribution

Proposed coordination contract, see [issue #1](https://github.com/ant0nX/argos-distribution/issues/1). This directory is reserved for **Argos Pankratis (OpenWrt)**, not Argos Pankritis (Hub/LuCI).

- Discovery: `pankratis/signatures/latest.json` (not published until an exact verified release is available).
- Immutable release tag: `pankratis-signatures-vYYYY.MM.DD.N-bN`.
- Versioned assets: `release-manifest.json`, `argos-signatures-argdom3.bin`, `SHA256SUMS.txt`.
- Discovery document must be byte-identical to the versioned release manifest.
- Manifest schema: `ARGOS-GITHUB-SIGNATURE-RELEASE-2`; product: `argos-pankratis`; channel: `candidate`; artifact_type: `unified_runtime_signatures`; compatibility: `pankratis-argospk1-argdom3-app-ips-v1`; repository: `ant0nX/argos-distribution`; container_format: `ARGOSPK1`; domains_format: `ARGDOM3`; runtime_rules_format: `APP_RULE_V1,IPS_RULE_V1`. Require version/build/tag agreement, asset bytes and SHA256, signed=false and production_importable=false for the existing unsigned candidate trust contract. No claim of publisher authenticity.
- Runtime derives the fixed release asset URLs from the validated tag; no generic GitHub latest or release-list fallback.
- Verify native compatibility and exact public manifest/bundle/checksum downloads before a single atomic discovery update. Never overwrite published release assets. Existing b8 is a candidate, not production qualified.
- Existing `signatures-v*` release tags and `catalog/*` metadata URLs stay intact. Continue legacy tag publication for old clients until coordinated retirement; maintain visibility in the existing 30-release discovery window. Never move or repoint the old stable endpoint to Pankratis bytes.
- TI/IPS provider feeds and local operator sources are not this signature distribution. Existing catalog metadata is not an authenticated feed body or activation authorization.
- Pankritis must use its own `pankritis/` endpoints and release tags. Shared artifacts require an explicit qualified compatibility contract.
- No router deployment or restart is implied by publishing.

Do not create a placeholder latest.json, nor advance discovery before exact immutable assets exist.
