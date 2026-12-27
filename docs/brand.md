# kuukura brand

**Idea:** Dir 1 · Bóveda Precisa. The mark is a precision vault wheel: a circular vault-door ring with a gap at the
top, a copper index at 12 o'clock, three spokes and a hub. It is the part of a safe a person turns, so custody reads
as operated by the team, on a server they control. The wordmark is lowercase `kuukura`, outlined from Instrument Sans.
Positioning: **Self-hosted secrets vault for teams that want tighter control.**

| Asset | File |
|---|---|
| Mark (adaptive standalone wheel) | [`packages/brand/assets/mark.svg`](../packages/brand/assets/mark.svg) |
| Mark on light / on dark | [`mark-light.svg`](../packages/brand/assets/mark-light.svg) / [`mark-dark.svg`](../packages/brand/assets/mark-dark.svg) |
| Mark, one color (`currentColor`) | [`packages/brand/assets/mark-mono.svg`](../packages/brand/assets/mark-mono.svg) |
| Logo (mark + wordmark, adaptive) | [`packages/brand/assets/logo.svg`](../packages/brand/assets/logo.svg) |
| Logo on light / on dark | [`logo-light.svg`](../packages/brand/assets/logo-light.svg) / [`logo-dark.svg`](../packages/brand/assets/logo-dark.svg) |
| Favicon (optical wheel on a `#0F0E0D` tile) | [`packages/brand/assets/favicon.svg`](../packages/brand/assets/favicon.svg) |
| Favicon rasters | [`png/favicon-16.png`](../packages/brand/assets/png/favicon-16.png), [`favicon-32.png`](../packages/brand/assets/png/favicon-32.png), [`favicon-64.png`](../packages/brand/assets/png/favicon-64.png) |
| Banner (1280x640, README hero) | [`packages/brand/assets/banner.svg`](../packages/brand/assets/banner.svg) |
| Social preview (the banner rendered, 1280x640 PNG) | [`docs/social-preview.png`](social-preview.png) |
| Illustrations: empty vault, passkey, custody, vault at rest, alert, confirm | [`packages/brand/art/`](../packages/brand/art) |
| Canonical icons (vault custody, `ku run` injection, tag grants, audit log, agent/CI lane) | [`packages/brand/icons/`](../packages/brand/icons) |
| Icon sprite (canonical icons plus Google, fingerprint, key, copy, download, check, terminal, phone, lifebuoy) | [`packages/brand/sprite.svg`](../packages/brand/sprite.svg) |
| Design tokens | [`packages/brand/tokens.css`](../packages/brand/tokens.css), [`packages/brand/tokens.json`](../packages/brand/tokens.json) |
| Dokploy template logo (a copy of the mark) | [`deploy/dokploy/kuukura.svg`](../deploy/dokploy/kuukura.svg) |

The server serves the mark, logo, favicon and banner at `/favicon.svg` and `/assets/<name>.svg`. The pages inline the
mark. The website loads Instrument Sans and JetBrains Mono; the server pages keep the system fallbacks from the token
stacks so the strict CSP (`default-src 'none'`) still holds.

## Palette

Copper is the only accent. Semantic colors are for state text and status dots only. Status is text plus a dot or
label, never a checkmark badge.

| Role | Light | Dark |
|---|---|---|
| Canvas (`--k-canvas`) | `#F6F4EF` | `#0F0E0D` |
| Surface (`--k-surface`) | `#FFFFFF` | `#191715` |
| Surface raised (`--k-surface-raised`) | `#EFEBE3` | `#221F1C` |
| Ink (`--k-ink`) | `#1A1816` | `#F3EFE8` |
| Muted (`--k-ink-muted`) | `#5C5752` | `#A39E96` |
| Hairline (`--k-hairline`) | `#DDD8CF` | `#3A3530` |
| Accent text / links (`--k-accent-text`) | `#9C4E1A` | `#E08E52` |
| Accent graphic (`--k-accent-graphic`) | `#C26D2E` | `#E08E52` |
| Danger / success / warning | `#9B3A2A` / `#3F6B45` / `#8A5A12` | `#E58B7A` / `#8FBF8A` / `#E3B341` |

Contrast rules:

- On light, `#C26D2E` is **graphics only** (3.46:1 on `#F6F4EF`, 3.80:1 on `#FFFFFF`). Never use it for text.
- On light, accent text, links and the mark index use `#9C4E1A` (5.43:1 on `#F6F4EF`, 5.97:1 on `#FFFFFF`).
- On dark, `#E08E52` works for text and graphics (7.49:1 on `#0F0E0D`).
- All text pairs meet WCAG 2.1 AA or better.

These are the values of [`packages/brand/tokens.css`](../packages/brand/tokens.css), which the server's `style.css`
repeats (a test keeps them equal).

## Type

- **Instrument Sans** for display, headings, UI and body.
- **JetBrains Mono** for CLI, `ku run`, secrets, tags, audit rows and eyebrows, with tabular numbers.
- Wordmark: outlined paths inside the lockup SVGs, never live text.

## Logo

- Clearspace: the hub diameter of the wheel on every side.
- Minimum size: lockup 96 px wide; mark 16 px. Below 24 px use the favicon.
- Light backgrounds: `*-light` files. Dark backgrounds: `*-dark` files. Adaptive files only where the host follows
  `prefers-color-scheme`.
- Place the light/dark/adaptive marks on their canvas (`#F6F4EF` or `#0F0E0D`), or use the mono mark on other
  backgrounds. Inline the mono mark as SVG; inside an `<img>` tag `currentColor` falls back to black.
- Favicon: optical drawing on a `#0F0E0D` rounded tile.

## Icons

Five canonical 24×24 icons, stroke 1.75, round caps and joins, `currentColor`:

1. Vault / Custody — `icons/vault-custody.svg`
2. `ku run` Injection — `icons/ku-run-injection.svg`
3. Tag Grants — `icons/tag-grants.svg`
4. Audit Log — `icons/audit-log.svg`
5. Agent / CI Lane — `icons/agent-ci-lane.svg`

## Rules for new assets

- Copy the frozen logo, mark, favicon and banner files. Do not redraw, recolor, trace or rebuild the mark or wordmark.
- Colors come only from the tokens above. Do not add palette values.
- No padlocks, no shields, no compliance stamps, seals or checkmark badges, no closed-safe clichés.
- No unverified claims such as "zero .env" or "no .env on disk".
- Do not animate the logo geometry. At most one fade of its wrapper.
- The mark's geometry is pinned in `packages/brand/brand_test.go`, in `apps/ku-server/api/art_test.go` (the pages) and,
  for the CLI's "signed in" page, in `apps/ku/login_pages_test.go` (it must match `mark.svg` exactly). Change the file
  and the tests together, then copy the mark to `deploy/dokploy/kuukura.svg`.
- `docs/social-preview.png` is the frozen 1280×640 render of the banner.

**Voice:** short, plain, calm. Say what happened and what to do next.
