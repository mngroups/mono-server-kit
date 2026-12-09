# Changelog

## [0.4.2](https://github.com/mngroups/mono-server-kit/compare/v0.4.1...v0.4.2) (2026-12-09)

### Fixed

* presign uploads as a signed PUT so Backblaze B2 accepts them ([#10](https://github.com/mngroups/mono-server-kit/issues/10)) ([ee00670](https://github.com/mngroups/mono-server-kit/commit/ee0067005b0a3f17452e0d3c98c912664f140441))

## [0.4.1](///compare/v0.4.0...v0.4.1) (2026-11-23)

## [0.4.0](///compare/v0.3.1...v0.4.0) (2026-11-21)


### Added

* send org_hint on the authorize URL ([#5](undefined/undefined/undefined/issues/5)) 3a0eef6

## [0.3.1](///compare/v0.3.0...v0.3.1) (2026-11-21)


### Added

* return the active org from auth check ([#4](undefined/undefined/undefined/issues/4)) edb1929

## [0.3.0](///compare/v0.2.0...v0.3.0) (2026-11-21)


### Added

* org switching and grant refusal reasons (0.3.0) ([#3](undefined/undefined/undefined/issues/3)) a7f9c2b

## [0.2.0](///compare/v0.1.0...v0.2.0) (2026-11-21)

## 0.1.0 (2026-11-21)


### Added

* add AppError and envelope error handler 1fd620a
* add auth plugin with credentials mode and RBAC 1ac0e33
* add defineEnv helper 821b6fa
* add dev OIDC stub issuer d4f06e6
* add health plugin and graceful start ea2a0a9
* add OIDC client with 401/503 error mapping f504333
* add S3 presign helper 49b838e
* add sso mode (authorization code + PKCE) 6eec897
* scaffold server-kit with envelope and request id cab1498
* verify central JWTs against JWKS cb84c13


### Fixed

* address final review findings f041960
* resolve @mono/auth from the GitLab registry facbfca
