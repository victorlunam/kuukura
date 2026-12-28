# kuukura brand

**Idea:** T1 · Ubuntu Humanist (Kura Threshold). The square mark is lowercase `ku` in Ubuntu Bold with a flat vermilion underline aligned to the ink bounds of `ku`. The full wordmark is `ku` (Bold + underline) stepping into `ukura` (Medium). All vector marks are outlined SVG paths. Positioning: **Self-hosted secrets vault for teams that want tighter control.**

| Asset | File |
|---|---|
| Mark (adaptive square `ku`) | [`packages/brand/assets/mark.svg`](../packages/brand/assets/mark.svg) |
| Mark on light / on dark | [`mark-light.svg`](../packages/brand/assets/mark-light.svg) / [`mark-dark.svg`](../packages/brand/assets/mark-dark.svg) |
| Mark, one color (`currentColor`) | [`packages/brand/assets/mark-mono.svg`](../packages/brand/assets/mark-mono.svg) |
| Logo (adaptive wordmark) | [`packages/brand/assets/logo.svg`](../packages/brand/assets/logo.svg) |
| Logo on light / on dark | [`logo-light.svg`](../packages/brand/assets/logo-light.svg) / [`logo-dark.svg`](../packages/brand/assets/logo-dark.svg) |
| Logo, one color (`currentColor`) | [`packages/brand/assets/logo-mono.svg`](../packages/brand/assets/logo-mono.svg) |
| Favicon (`ku` on a `#141311` tile) | [`packages/brand/assets/favicon.svg`](../packages/brand/assets/favicon.svg) |
| Favicon rasters | [`png/favicon-16.png`](../packages/brand/assets/png/favicon-16.png), [`favicon-32.png`](../packages/brand/assets/png/favicon-32.png), [`favicon.ico`](../packages/brand/assets/png/favicon.ico) |
| App / PWA icons | [`apple-touch-icon-180.png`](../packages/brand/assets/png/apple-touch-icon-180.png), [`icon-192.png`](../packages/brand/assets/png/icon-192.png), [`icon-512.png`](../packages/brand/assets/png/icon-512.png) |
| Social preview (1280×640 PNG) | [`docs/social-preview.png`](social-preview.png) |
| Open Graph image (1200×630 PNG) | [`packages/brand/assets/og-image.png`](../packages/brand/assets/og-image.png) |
| Illustrations: empty vault, passkey, custody, vault at rest, alert, confirm | [`packages/brand/art/`](../packages/brand/art) |
| Canonical icons (vault custody, `ku run` injection, tag grants, audit log, agent/CI lane) | [`packages/brand/icons/`](../packages/brand/icons) |
| Icon sprite (canonical icons plus Google, fingerprint, key, copy, download, check, terminal, phone, lifebuoy) | [`packages/brand/sprite.svg`](../packages/brand/sprite.svg) |
| Design tokens | [`packages/brand/tokens.css`](../packages/brand/tokens.css), [`packages/brand/tokens.json`](../packages/brand/tokens.json) |
| Dokploy template logo (a copy of the mark) | [`deploy/dokploy/kuukura.svg`](../deploy/dokploy/kuukura.svg) |

The server serves the mark, logo and favicon at `/favicon.svg` and `/assets/<name>.svg`. The pages inline the
mark. The website loads Ubuntu and IBM Plex Mono; the server pages keep the system fallbacks from the token
stacks so the strict CSP (`default-src 'none'`) still holds.

## Palette

Vermilion is the only accent. `#E05A42` is used only on dark grounds. Semantic colors are for state text and
status dots only. Status is text plus a dot or label, never a checkmark badge.

| Role | Light | Dark |
|---|---|---|
| Canvas (`--k-canvas`) | `#F5F2EB` | `#141311` |
| Surface (`--k-surface`) | `#FFFFFF` | `#1E1C19` |
| Plaster (`--k-surface-plaster`) | `#E6E0D4` | `#26231F` |
| Ink (`--k-ink`) | `#1A1917` | `#F5F2EB` |
| Soft ink (`--k-ink-soft`) | `#23211E` | `#E6E0D4` |
| Muted (`--k-ink-muted`) | `#4A453E` | `#B8B1A4` |
| Hairline (`--k-hairline`) | `#D4CEC2` | `#322E29` |
| Accent (`--k-accent`) | `#A63320` | `#E05A42` |
| Danger / success / warning | `#9B2C1E` / `#2F6440` / `#82530E` | `#E56B55` / `#7BB888` / `#E0AD45` |

Contrast rules:

- On light, accent text, links and the mark bar use `#A63320` (6.03:1 on `#F5F2EB`, 5.13:1 on `#E6E0D4`).
- On dark, `#E05A42` works for text and graphics (5.05:1 on `#141311`).
- All text pairs meet WCAG 2.1 AA or better.

These are the values of [`packages/brand/tokens.css`](../packages/brand/tokens.css), which the server's `style.css`
repeats (a test keeps them equal).

## Type

- **Ubuntu** (400, 500, 700) for display, headings, UI and body.
- **IBM Plex Mono** (400, 500) for CLI, `ku run`, secrets, tags, audit rows and eyebrows, with tabular numbers.
- Wordmark: outlined paths inside the lockup SVGs, never live text.

## Logo

- Clearspace: the height of the lowercase `u` on every side.
- Minimum size: wordmark 96 px wide (~28 px tall); square mark 16 px. Below 96 px wide, use the square `ku` mark.
- Light backgrounds: `*-light` files. Dark backgrounds: `*-dark` files. Adaptive files only where the host follows
  `prefers-color-scheme`.
- Place the light/dark/adaptive marks on their canvas (`#F5F2EB` or `#141311`), or use the mono mark on other
  backgrounds. Inline the mono mark as SVG; inside an `<img>` tag `currentColor` falls back to black.
- Favicon: `ku` on a `#141311` rounded tile.

## Icons

Five canonical 24×24 icons, stroke 1.75, round caps and joins, `currentColor`:

1. Vault / Custody — `icons/vault-custody.svg`
2. `ku run` Injection — `icons/ku-run-injection.svg`
3. Tag Grants — `icons/tag-grants.svg`
4. Audit Log — `icons/audit-log.svg`
5. Agent / CI Lane — `icons/agent-ci-lane.svg`

## Rules for new assets

- Copy the frozen logo, mark and favicon files. Do not redraw, recolor, trace or rebuild the mark or wordmark.
- Colors come only from the tokens above. Do not add palette values.
- No padlocks, no shields, no safe dials, no compliance stamps, seals or checkmark badges.
- No unverified claims such as "zero .env" or "no .env on disk".
- Do not animate the logo geometry. At most one fade of its wrapper.
- The mark's geometry is pinned in `packages/brand/brand_test.go`, in `apps/ku-server/api/art_test.go` (the pages) and,
  for the CLI's "signed in" page, in `apps/ku/login_pages_test.go` (it must match `mark.svg` exactly). Change the file
  and the tests together, then copy the mark to `deploy/dokploy/kuukura.svg`.
- `docs/social-preview.png` is the frozen 1280×640 GitHub social preview. The website Open Graph image is the frozen
  1200×630 render.

**Voice:** short, plain, calm. Say what happened and what to do next.
