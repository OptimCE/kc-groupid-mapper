# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2026-11-29

### Changed

- Built against the Keycloak **26.8.2** SPI (was 26.5.1). Every API the mapper
  uses is unchanged, so the claim is identical; checked on a migrated realm.
- Compiled with `maven.compiler.release` 17 (Keycloak's own target); the 26.8.2
  server image runs JDK 21.
- The standalone `Dockerfile` builds on `quay.io/keycloak/keycloak:26.8.2`,
  pinned by digest.

### Added

- Unit tests (JUnit 5 + Mockito) for the claim: loose and strict modes, a
  community root without a role, several communities with de-duplicated roles,
  a non-root `orgsRootPath`, and an empty membership.

### Fixed

- CI never cut a release: the version check compared `pom.xml` with
  `origin/main`, which on a push to `main` is the pushed commit itself. It now
  compares with the commit before the push.

### Removed

- The unused private method `findOrgRootGroup` (no behaviour change).

## [1.0.0] - 2026-02-17

### Added

- Initial release of the Keycloak OIDC protocol mapper
  `oidc-orgs-with-roles-mapper` ("Organizations (id/path) with roles").
- Emits an organizations claim shaped as
  `[{ "orgId", "orgPath", "roles": [...] }]`, derived from the user's group
  membership under a configurable root path.
- Configuration options: `claimName` (target JWT claim), `orgsRootPath`
  (group path whose children are organizations), and `rolesMode` with `strict`
  (`/orgs/<org>/roles/<ROLE>`) and `loose` (also `/orgs/<org>/<ROLE>`) behavior.
- Support for adding the claim to the access token, ID token, UserInfo
  response, and token introspection.
- Built for Keycloak 26.5.1 on JDK 17.
