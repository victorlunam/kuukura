package main

import "html"

// signedInPage is what the browser shows once `ku login` has exchanged the code and saved the session.
func signedInPage(profile string) string {
	return loginResultPage(profile, "Signed in", "You're signed in", "You can close this tab and go back to your terminal.",
		"")
}

// signInFailedPage is what it shows when the exchange or the saving failed, so the tab never contradicts the terminal.
func signInFailedPage(profile string) string {
	return loginResultPage(profile, "Sign-in failed", "Sign-in did not finish", "Go back to your terminal and run ku login again.",
		"bad")
}

// loginResultPage is self-contained (inline mark and styles); same look and brand as the server's pages.
func loginResultPage(profile, title, heading, text, class string) string {
	label := ""
	if profile != "" {
		label = `<small>` + html.EscapeString(profile) + `</small>`
	}
	return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">
<title>` + title + ` · kuukura</title>
<style>
:root{color-scheme:light dark;--k-canvas:#F6F4EF;--k-surface:#FFFFFF;--k-ink:#1A1816;--k-ink-muted:#5C5752;--k-hairline:#DDD8CF;--k-accent:#9C4E1A}
@media(prefers-color-scheme:dark){:root{--k-canvas:#0F0E0D;--k-surface:#191715;--k-ink:#F3EFE8;--k-ink-muted:#A39E96;--k-hairline:#3A3530;--k-accent:#E08E52}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:var(--k-canvas);color:var(--k-ink);font:16px/1.55 "Instrument Sans",system-ui,-apple-system,"Segoe UI",sans-serif}
.c{width:100%;max-width:26rem;background:var(--k-surface);border:1px solid var(--k-hairline);border-radius:16px;padding:28px}
.b{display:flex;align-items:center;gap:10px;margin:0 0 22px}.b svg{width:30px;height:30px}.b span{font-weight:600;letter-spacing:-.02em}.b small{margin-left:auto;color:var(--k-ink-muted);font-size:.78rem}
h1{font-size:1.6rem;letter-spacing:-.025em;margin:0 0 8px;text-align:center}h1.bad{color:#9B3A2A}p{margin:0;color:var(--k-ink-muted);text-align:center}
@media(prefers-color-scheme:dark){h1.bad{color:#E58B7A}}
</style></head><body><main class="c">
<div class="b"><svg viewBox="0 0 32 32" width="32" height="32" fill="none" aria-hidden="true"><style>.ring{fill:#1A1816;stroke:#1A1816}.idx{fill:#9C4E1A}.hole{fill:#F6F4EF}@media (prefers-color-scheme: dark){.ring{fill:#F3EFE8;stroke:#F3EFE8}.idx{fill:#E08E52}.hole{fill:#0F0E0D}}</style><path d="M19.12 1.33 A15 15 0 1 1 12.88 1.33 L13.67 5.04 A11.2 11.2 0 1 0 18.33 5.04 Z" class="ring"/><rect x="14.4" y="0.2" width="3.2" height="4.6" rx="0.5" class="idx"/><line x1="18.4" y1="16" x2="28" y2="16" class="ring" stroke-width="3.2"/><line x1="14.8" y1="18.08" x2="10" y2="26.39" class="ring" stroke-width="3.2"/><line x1="14.8" y1="13.92" x2="10" y2="5.61" class="ring" stroke-width="3.2"/><circle cx="16" cy="16" r="4.4" class="ring"/><circle cx="16" cy="16" r="1.8" class="hole"/></svg><span>kuukura</span>` + label + `</div>
<h1 class="` + class + `">` + heading + `</h1><p>` + text + `</p>
</main></body></html>`
}
