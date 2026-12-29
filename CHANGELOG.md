# Changelog

All notable changes to kuukura are listed here, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions are calendar versions (`YEAR.MONTH.N`).
A release is a tag: its section is copied into the GitHub release notes.

## [Unreleased]

### Added

- The website offers a simulated CLI walkthrough, guided diagrams, a full-screen menu and a guide to the vault architecture.
- `ku workspace invite <name> --machine` takes `--read-only` (a key with the read scope only, 8 hours unless
  `--ttl` is given) and `--ttl <1h-90d>` (`8h`, `36h`, `30d`). The default key is unchanged: read and write, 90 days.
  The API's machine invite accepts `read_only` and `ttl`, and the key's audit entry records its scopes and lifetime.
- `ku run --keep-env <NAME>[,<NAME>]` passes removed variables (see below) on to the command; the flag may be repeated.

### Changed

- The homepage now lets visitors compare vault behavior and opens the docs overview. A separate interactive terminal replaces the multiple-choice exercise.

- The landing page frames each top-nav section under the sticky header, marks the active section in the top nav and the mobile menu, raises the listed mobile text sizes, and replays diagram motion when a diagram enters the viewport.
- The landing page keeps Custody and Self-host centered on short desktop viewports, restores the dark accent text colour, adds air on mobile, and moves keyboard focus to the section heading after a nav activation.
- Public site URLs now use `https://kuukura.com` (README, the website canonical, Open Graph, sitemap and robots, the server pages' install and docs links, deploy templates, the Homebrew homepage and Docker labels).
- The product brand is T1 · Ubuntu Humanist (Kura Threshold): a lowercase `ku` mark with a vermilion underline,
  the `kuukura` wordmark, vermilion as the only accent, Ubuntu and IBM Plex Mono, and five canonical 24×24 icons.
- **Breaking for nested `ku`:** `ku run` no longer passes the inherited `KU_TOKEN` and `KU_URL`, nor the loader and
  interpreter hook variables it already refuses as secret names (`LD_PRELOAD`, `NODE_OPTIONS`, `PYTHONPATH`,
  `JAVA_TOOL_OPTIONS`, any `DYLD_*`, and the rest of that list), to the command it starts. `PATH` and the other
  variables stay, and the selected secrets are added as before. A command that calls `ku` itself needs
  `--keep-env KU_TOKEN,KU_URL` (`KU_TOKEN` is read only together with `KU_URL`). CI or scripts that relied on an
  inherited `NODE_OPTIONS`, `PYTHONPATH` or another listed hook variable reaching the command must pass it with
  `--keep-env <NAME>`. `KU_PROFILE` is not removed and removing it would not be a boundary.
- `ku run` now refuses a selected secret named `KU_TOKEN` or `KU_URL` (before anything runs), as it already does for
  hook variable names.
- The agent guide, the skill and the threat model now say plainly that an agent can print every value it is
  given, that isolation (another OS user, or a container without your home, keyring or Docker socket) is for you to
  set up, that a machine cannot receive a `requires_authorize` secret, that a machine reads only what its owner can
  read, and when a machine key suits an agent better than a person's session.
- Public copy uses one vocabulary: people-first positioning, coding agents as a named lane with the
  print-what-is-injected limit, hash-chained audit log, machine tokens, and kuukura in lowercase. SECURITY.md
  notes that govulncheck currently reports no vulnerabilities.

### Security

- Update pgx to v5.14.1 for GHSA-j38q-h3ph-jjpq, GHSA-95fj-3fxw-g62g, GHSA-w9rp-vfrh-q8vv,
  GHSA-6h54-xp68-7vc5, GHSA-w722-7wvf-5whx, GHSA-xj8m-whmx-jxhc, and GHSA-m6r9-8553-h4xj.
  PostgreSQL deployments now require version 15 or newer. The driver checks the hostname with
  `sslmode=verify-ca` when using system trust roots without a configured CA.
- Update the Anchore SBOM and OpenSSF Scorecard actions to pick up security fixes in their bundled dependencies.
- Update Sharp in the website build and in Miniflare to pick up security fixes in bundled image libraries.
- Dependency refresh: Go 1.27.5 (`golang:1.27-alpine`); `modernc.org/sqlite` v1.64.0; `github.com/aws/aws-sdk-go-v2` v1.51.3, `config` v1.34.4, `service/kms` v1.66.1; `astro` 7.5.4, `@astrojs/starlight` 0.43.4, `@astrojs/markdown-remark` 7.4.0, `@astrojs/check` 0.9.12, `wrangler` 4.177.0; GitHub Actions `softprops/action-gh-release` v3.1.1, `sigstore/cosign-installer` v4.1.4, `github/codeql-action/upload-sarif` v4.39.7, `pnpm/action-setup` v6.1.1, `docker/login-action` v4.8.0; `gosec` v2.31.0 so lint can read Go 1.27 packages. Transitive npm patches via overrides (`parse5`, `domutils`, `css-what`, `postcss-selector-parser`, `semver`, `fast-uri`). `govulncheck` and `pnpm audit` report no known vulnerabilities.
- `github.com/labstack/echo/v4` v4.16.6 (GO-2026-6872 and GO-2026-6875). Also `github.com/aws/aws-sdk-go-v2` v1.47.4, `github.com/aws/aws-sdk-go-v2/config` v1.33.10, `github.com/aws/aws-sdk-go-v2/service/kms` v1.61.6, and `modernc.org/sqlite` v1.61.0.
- `golang.org/x/net` v0.65.0 (GO-2026-7052) and `github.com/go-jose/go-jose/v4` v4.1.9 (GO-2026-6813, GO-2026-6812, and GO-2026-6810). Also `golang.org/x/crypto` v0.61.0, `golang.org/x/term` v0.49.0, `golang.org/x/sync` v0.25.0, `golang.org/x/sys` v0.51.0, and `golang.org/x/text` v0.45.0.

## [2026.10.16] - 2026-10-28

### Changed

- The Kuukura agent skill now lives in `skills/kuukura/SKILL.md` so skills CLI installs include only the skill,
  with scoped execution, command inspection, leak response and explicit access boundaries. The agent guide now
  covers skills.sh installation, updates and pinning to release tags; releases package an attested skill archive
  alongside the CLI downloads using the same release version.

## [2026.10.15] - 2026-10-22

### Changed

- When `ku run` or `ku secret get` finds several secrets with the same name, each row now says which tag picks it
  (`add ~role:worker to pick this one`), and the example repeats the tags you typed. When one tag is not enough it
  suggests the few that are (`add ~role:api ~role:worker`), and a row says which other secrets its tags would leave
  out of the run (`also leaves out SENTRY_DSN`); the example uses a suggestion that leaves nothing out when there is
  one. Before, the example dropped the tags you typed (`ku run app:shop` suggested `ku run env:dev`, which selects
  `env:dev` of every app) and rewrote your command without its quoting. The other commands no longer print an example.
- When two or more names are duplicated at once, the error is about the first by name every time; before it could
  name either one from one run to the next.

## [2026.10.14] - 2026-10-21

### Added

- A selector can leave out a tag: `ku run app:shop env:dev ~role:worker -- ...` skips the secrets tagged `role:worker`
  (also in `ku secret list|get|update|revoke|archive` and `ku workspace audit`). The API takes `not_tags` in a
  selector and `not` in `GET /secrets` and `GET /workspace/audit`.

### Changed

- When several secrets share a name and the first one has only tags the others also have, the error now suggests
  leaving out a tag of another one (`~role:worker`) instead of a generic `key:value`.

## [2026.10.13] - 2026-10-21

### Changed

- The "all set" page suggests the inviter's profile name when the invite came from `ku workspace invite`; an invite
  from `ku-server user invite` (no inviter alias) keeps the `<alias>` placeholder.

## [2026.10.12] - 2026-10-21

### Added

- `ku logout` ends the session on the server and forgets it on this machine.

### Changed

- The "all set" and server home pages show `ku profile add <alias> --url ...`: each person picks their own profile
  name. Pasted unchanged the shell rejects the `<`, and `ku profile add` refuses `<alias>` or `alias` with a hint.

### Fixed

- Behind Cloudflare the invite page could still show "[email protected]": the address now also carries a `<wbr>`
  after the "@", so the obfuscation scanner does not match it (it looks and copies the same).
- Deploy templates (Docker, Dokploy, Coolify) pass `VAULT_TRUSTED_PROXIES` to the container; before, setting it in the
  platform had no effect.

## [2026.10.11] - 2026-10-20

### Added

- `VAULT_TRUSTED_PROXIES` (CIDRs, or `cloudflare`) so the audit log and rate limits see the real client IP behind a CDN
  or load balancer.

## [2026.10.10] - 2026-10-20

### Added

- `ku link <app>` creates the app when it is new and gives you write access; an existing app still needs an admin's
  grant.

## [2026.10.9] - 2026-10-20

### Fixed

- `ku secret` commands now use the linked folder's app tag, like `ku run`; a denied write says which tags and how to
  get access.

## [2026.10.8] - 2026-10-20

### Security

- A CLI sign-in link works once: after the sign-in completes, reopening it shows 'already used' instead of starting
  another sign-in.

## [2026.10.7] - 2026-10-20

### Fixed

- Behind Cloudflare, the invite and sign-in pages showed "[email protected]": addresses are now marked so a CDN's email
  obfuscation leaves them alone (its decoding script is, correctly, blocked by the pages' CSP).
- Docs: deploying behind a cloud load balancer that terminates TLS, and HTTPS behind Cloudflare.

## [2026.10.6] - 2026-10-20

### Added

- A page at `/` that shows how to connect the CLI; a readable page when a browser reaches the server over plain HTTP.

### Fixed

- The image includes a minimal shell (busybox) so platform terminals (Dokploy, Coolify) can run `ku-server` commands.

## [2026.10.5] - 2026-10-20

### Changed

- Release images build much faster: Go cross-compiles for arm64 instead of running under emulation, with layer caching.

## [2026.10.4] - 2026-10-20

### Security

- `golang.org/x/crypto` v0.58.0; SECURITY.md explains the one govulncheck advisory that does not apply.
- Website: strict Content-Security-Policy and HSTS.

### Added

- Install scripts are tested on macOS, Linux and Windows (PowerShell 7 and 5.1) on every change and weekly.

### Fixed

- Deploy templates, checked by running them: render.yaml uses the current plan id `0.5c-512mb` and Render's port 10000; the Swarm stack documents the `proxy` network it requires; the Dokploy and Coolify docs say what the platform leaves to you (HTTPS and `VAULT_DOMAIN` on Dokploy, a bare domain on Coolify).

## [2026.10.3] - 2026-10-20

### Added

- Website and docs site (apps/web, Astro + Starlight), deployed to Cloudflare Workers:
  https://kuukura.com
- `mise run db:new <name>` creates a migration pair (sqlite and postgres).

### Changed

- Repository layout: apps/ (ku, ku-server, web), internal/ (shared Go code), packages/ (brand, shared across languages); conventions in CONTRIBUTING.md and AGENTS.md, enforced by a dependency-rules test.
- Code organized by capability: one concern per file; key rotation and start-up key checks live in internal/masterkey.
- Install scripts and the Homebrew formula build from the same tag as everything else; no release number is written in docs.

### Removed

- Two build artifacts that had been committed by mistake.

## [2026.10.2] - 2026-10-20

### Security

- Releases carry build provenance, a keyless cosign signature on the image and an SBOM; CI tools and actions are
  pinned by version or SHA.
- `ku run` refuses secret names that load code (`LD_PRELOAD`, `DYLD_*`, `PATH`, `NODE_OPTIONS`, `PYTHONPATH`,
  `BASH_ENV` and a few more) and forwards only `TERM` and `HUP` to the command.
- `ku` opens links from the server in the browser only when they point at the profile's own server.
- Unknown `--flags` are rejected; an argument with a colon that is not a valid `key:value` tag is refused and never
  echoed back.
- The master key is checked at start-up: the server refuses a key that cannot open the data, and start-up errors name
  their cause without credentials.
- A secret the caller may not read behaves like a missing one; the denial is still audited.
- The audit log hashes the canonical form of the client IP (other forms verify as tampering).
- Confirmations have their own rate limit; failed confirmations are audited; an enrollment code cannot be replayed.
- A database error while checking admin rights is reported instead of being treated as a denial.
- Postgres: a role that is a member of the table owner is refused.
- The image's base images are pinned by digest and kept current by Dependabot.

### Added

- `ku-server` commands as `noun verb`: `key init|rotate|show`, `user list|invite|disable|enable|reset-factors`,
  `audit verify`. Host actions are audited under a reserved `ku-server` principal.
- The server can generate the master key on first start (`VAULT_MASTER_KEY_GENERATE`); `key show` prints it once per
  version. A bare base64 or hex key is accepted.
- `ku workspace enable` (and enabling a person through the API), next to `disable`.
- `ku-server audit verify` prints the row count and head hash.
- Deploy templates for Dokploy, Coolify and Render that generate the master key; `/keys` in the image.
- Install scripts for macOS, Linux and Windows (`scripts/install.sh`, `scripts/install.ps1`) and a Homebrew tap
  (`brew install victorlunam/tap/kuukura`).
- Public project files: README, LICENSE, contributing guide, issue and pull request templates, release notes
  configuration, social preview, SECURITY.md, OpenSSF Scorecard.
- Docs: API problem table, key rotation by new KMS ARN, release verification, exit codes.

### Changed

- Passkeys and authenticator apps are called that in every page, message and doc (the commands call them factors);
  "second step" is gone. The API problem code `second-factor-required` is now `factor-required`.
- `ku` and `ku-server` share one error style: `ku` prints `✗ Sentence.` and, when one command fixes it,
  `  Run: <command>`; `ku-server` prints `ku-server: Sentence.`. Wrong arguments print the command's own usage line and
  exit 2. Both helps list one `noun verb` line per command.
- `ku` status lines go to stderr, so stdout carries only data.
- Key rotation and its audit row commit together; `rotate-key` is audited with the rewrap.
- Invite expiry is shown in RFC 3339.
- CI runs the SQLite and Postgres tests as separate jobs; releases are built with Go 1.26.
- A new brand: a vault-door mark, one palette and geometry for the logo, favicon, banner, illustrations and icons.
- The Go domain packages live under `internal/`; `cmd/` holds the two binaries.
- `github.com/fxamacker/cbor/v2` 2.9.6.

### Fixed

- Concurrent secret updates lose cleanly with a retryable clash instead of failing.
- Removing factors at the same time always leaves the account at least one.
- KMS reads data under its stored ARN, so rotation by a new ARN works; wrap errors keep the AWS error code.
- An unreadable session is no longer reported as logged out; `ku login` saves the session before the page says
  signed in.
- Problem responses are really sent as `application/problem+json`.
- The confirmation page says what it confirms; the add-factor link needs its button.

### Removed

- `ku workspace remove`, replaced by `disable` and `enable`.
- The age export of the master key (`key show` replaces it).
- `second-factor-required` (see `factor-required`).

## [2026.10.1] - 2026-10-19

### Added

- One second factor is the default: sign-in and confirmation pages offer its method first
  (`ku account factor default <id>`); removing it hands the mark to another factor.

## [2026.10.0] - 2026-10-19

First release.

### Added

- Server: secrets with envelope encryption (AES-256-GCM data keys wrapped by a master key from a file, an environment
  variable or AWS KMS), key rotation, an insert-only hash-chained audit log, per-tag read and write grants, groups and
  admins, invite-only accounts, SQLite and Postgres storage.
- Sign-in with Google (OIDC), passkeys, authenticator apps (TOTP) and recovery codes; confirmation pages for reveals,
  file downloads and turning confirmation off.
- `ku` CLI for macOS, Linux and Windows: profiles, `login`, `secret`, `workspace`, `account factor`, `link`,
  `run -- cmd` to inject secrets as environment variables or temporary files; the session lives in the system keychain
  or a private file.
- Machine tokens for CI, limited by their own grants and their owner's, never able to reveal a value.
- Agent skill (`SKILL.md`), Dockerfile, deploy templates for Docker Compose with Caddy, Dokploy and Docker Swarm,
  release workflow, local development mode, threat model and an ASVS level 2 checklist.
- macOS binaries signed with a Developer ID when the signing secrets exist.

[Unreleased]: https://github.com/victorlunam/kuukura/compare/v2026.10.15...HEAD
[2026.10.15]: https://github.com/victorlunam/kuukura/compare/v2026.10.14...v2026.10.15
[2026.10.14]: https://github.com/victorlunam/kuukura/compare/v2026.10.13...v2026.10.14
[2026.10.13]: https://github.com/victorlunam/kuukura/compare/v2026.10.12...v2026.10.13
[2026.10.12]: https://github.com/victorlunam/kuukura/compare/v2026.10.11...v2026.10.12
[2026.10.11]: https://github.com/victorlunam/kuukura/compare/v2026.10.10...v2026.10.11
[2026.10.10]: https://github.com/victorlunam/kuukura/compare/v2026.10.9...v2026.10.10
[2026.10.9]: https://github.com/victorlunam/kuukura/compare/v2026.10.8...v2026.10.9
[2026.10.8]: https://github.com/victorlunam/kuukura/compare/v2026.10.7...v2026.10.8
[2026.10.7]: https://github.com/victorlunam/kuukura/compare/v2026.10.6...v2026.10.7
[2026.10.6]: https://github.com/victorlunam/kuukura/compare/v2026.10.5...v2026.10.6
[2026.10.5]: https://github.com/victorlunam/kuukura/compare/v2026.10.4...v2026.10.5
[2026.10.4]: https://github.com/victorlunam/kuukura/compare/v2026.10.3...v2026.10.4
[2026.10.3]: https://github.com/victorlunam/kuukura/compare/v2026.10.2...v2026.10.3
[2026.10.2]: https://github.com/victorlunam/kuukura/compare/v2026.10.1...v2026.10.2
[2026.10.1]: https://github.com/victorlunam/kuukura/compare/v2026.10.0...v2026.10.1
[2026.10.0]: https://github.com/victorlunam/kuukura/releases/tag/v2026.10.0
