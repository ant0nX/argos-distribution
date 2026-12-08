# Argos Pankratis — signature distribution

Permanent distribution contract, see [issue #1](https://github.com/ant0nX/argos-distribution/issues/1). This directory is reserved for **Argos Pankratis (OpenWrt)**, not Argos Pankritis (Hub/LuCI).

- Discovery: `pankratis/signatures/latest.json` (advanced only after exact public downloads).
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

## Publishing

The existing legacy publisher continues to publish `signatures-v*` for installed clients. Submit a versioned JSON request under `pankratis/signatures/publish-requests/` with the exact legacy manifest SHA256, bundle SHA256 and byte count after native qualification. Use `2026.12.07.1-b8.json` as the template. The dedicated `publish-pankratis.yml` Actions workflow uses its own repository-scoped GITHUB_TOKEN (Contents:write), mirrors the exact legacy bytes into a product-specific prerelease, generates the schema-2 manifest, verifies every public release download, then commits only the Pankratis latest pointer. No PAT, official Ed25519 key, signed envelope, or Pankritis-specific variables required. Retry with workflow_dispatch for the same version-build; no overwrite, no pointer rollback, no global latest. Local preflight: `python3 scripts/publish_pankratis_candidate.py --request-version 2026.12.07.1-b8`.
