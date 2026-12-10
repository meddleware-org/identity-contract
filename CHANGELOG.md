# Changelog

All notable changes to `identity-contract` are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); until the platform's mainnet launch every
release is a patch bump, breaking changes included.

## [Unreleased]

## [0.0.7] - 2026-12-10

### Added

- `vectors/jws.json`: shared signature-layer vectors (21 cases: valid RS256, ES256 and EdDSA, a tampered payload, a truncated signature, `alg: none`, the HS256 key-confusion forgery, an algorithm outside the caller's list, an unknown or wrong-type key, a key stated for another algorithm, an encryption key, a key with a private member, a 1024-bit key, a DER ES256 signature, and malformed tokens), held by both `verifier/vectors_test.go` and `rust/tests/vectors.rs` to the same verdict and refusal code. `vectors/gen/main.go` regenerates them on purpose; the tests only read the file (FU-0190).

### Changed

- The Rust crate pins `serde` 1.0.230 (1.0.229 was yanked) and `serde_json` 1.0.157 (RUSTSEC-2026-0649, 0650 and 0659).
- The vectors found three differences between the two implementations, now closed (and written into `docs/CONTRACT.md` section 2): the Go verifier now refuses a key whose JWK states another algorithm (`KeySet.KeyFor`, `JWK.Alg`; the Rust crate already did); the Rust crate now ignores a published key that carries a private member (`d`) and reports an RSA modulus outside 2048 to 8192 bits as no usable key (code `key`) instead of a bad signature; the Go verifier reports a key of the wrong type for the algorithm as `key` (it said `signature`), as the Rust crate does.

## [0.0.6] - 2026-11-27

### Added
- `rust/`: the crate `meddleware-identity`, the Rust half of the contract, for the two operator consoles (content-hub-service, link-in-bio-service), which until now each carried their own copy of an RS256-only verifier. Pure logic (no network, clock or storage): JWK sets and signature checks with pinned algorithms (RS256, ES256, EdDSA), the key-cache refresh rules (unknown key at most every 30 s, never older than an hour), the discovery document check (contract section 1), the ID token and the back-channel logout token (section 3, with a replay cache), PKCE and the one-time values of a login, the AuthZEN request and decision cache (section 4), and session identifiers and the exact `__Host-` cookie attributes. 23 tests (97 % of lines), RS256 and ES256 vectors for every refusal, `cargo-deny`, clippy with the documentation lints as errors. Consumed by git tag. CI: `rust-ci.yml`.

## [0.0.5] - 2026-11-27

### Changed
- `conformance`: the AuthZEN tests send `CONF_AUTHZEN_TOKEN` as a Bearer token when it is set (a PDP with pre-shared-key authentication). The suite now passes against the live Keycloak and OpenFGA of the Meddleware instance.

## [0.0.4] - 2026-11-27

### Added
- `conformance`: `TestAuthZENDecisions` and `TestAuthZENFailsClosed` (contract section 4) against a live policy decision point; OpenFGA 1.23 with the AuthZEN experiment passes (allow, deny, and an
  unreachable PDP or a missing store both end in `ErrUnavailable`).

## [0.0.3] - 2026-11-27

### Added
- Package `conformance`: the contract's behavioural tests against a live provider, driven by environment variables (`CONF_ISSUER` and the rest; every test skips when none is set). Discovery, the
  machine client's DPoP-bound RFC 9068 token and the refusal of bad client assertions, S256-only PKCE by behaviour, and the ID token and back-channel logout token a real browser sign-in produced.
  First provider to pass it: Keycloak 26.8.2 (`k8s/base/auth/tests/keycloak-spike` in the workspace).

### Changed
- `verifier.ParseDiscovery` no longer refuses a document that lists `plain` next to `S256`: Keycloak lists it globally while refusing it for a client configured for S256. The behaviour is proved by
  `conformance.TestPKCEOnlyS256`. Contract section 1 and section 3 say so.
- Contract section 3: `amr` is optional (Keycloak emits none); the required assurance is `acr` = `phr`.

## [0.0.2] - 2026-11-27

### Added
- `verifier.VerifyIDToken` and `verifier.VerifyLogoutToken` (contract section 3): the checks a console's backend makes after the code exchange and on back-channel logout, with configurable `acr` and `amr` requirements.
- Package `authzen` (contract section 4): the AuthZEN 1.0 Access Evaluation client, with the 30-second and 5-second cache lifetimes and the fail-closed rule.

## [0.0.1] - 2026-11-27

### Added
- The contract, draft v1 (`docs/CONTRACT.md`).
- Package `verifier` (standard library only): discovery checks, the bounded JWKS cache with the 30-second refresh rule, RFC 9068 access-token verification with a pinned algorithm list,
  RFC 9449 DPoP proof verification with a replay cache, RFC 7638 thumbprints and the uniform RFC 9457 error response. Not yet: the AuthZEN client, the console backend's ID-token and logout
  checks and the conformance suite against a live provider.
