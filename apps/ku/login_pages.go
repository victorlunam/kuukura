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
:root{color-scheme:light dark;--k-canvas:#F5F2EB;--k-surface:#FFFFFF;--k-ink:#1A1917;--k-ink-muted:#4A453E;--k-hairline:#D4CEC2;--k-accent:#A63320}
@media(prefers-color-scheme:dark){:root{--k-canvas:#141311;--k-surface:#1E1C19;--k-ink:#F5F2EB;--k-ink-muted:#B8B1A4;--k-hairline:#322E29;--k-accent:#E05A42}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:var(--k-canvas);color:var(--k-ink);font:16px/1.55 "Ubuntu",system-ui,-apple-system,"Segoe UI",sans-serif}
.c{width:100%;max-width:26rem;background:var(--k-surface);border:1px solid var(--k-hairline);border-radius:16px;padding:28px}
.b{display:flex;align-items:center;gap:10px;margin:0 0 22px}.b svg{width:30px;height:30px}.b span{font-weight:500;letter-spacing:-.02em}.b small{margin-left:auto;color:var(--k-ink-muted);font-size:.78rem}
h1{font-size:1.6rem;letter-spacing:-.025em;margin:0 0 8px;text-align:center}h1.bad{color:#9B2C1E}p{margin:0;color:var(--k-ink-muted);text-align:center}
@media(prefers-color-scheme:dark){h1.bad{color:#E56B55}}
</style></head><body><main class="c">
<div class="b"><svg viewBox="0 0 32 32" width="32" height="32" fill="none" aria-hidden="true"><title>kuukura icon - T1 Ubuntu Humanist (adaptive)</title><style>
    .k-ink { fill: #1A1917; }
    .k-bar { fill: #A63320; }
    @media (prefers-color-scheme: dark) {
      .k-ink { fill: #F5F2EB; }
      .k-bar { fill: #E05A42; }
    }
  </style><path d="M9.88 14.78Q10.25 14.37 10.65 13.93Q11.05 13.49 11.43 13.06Q11.8 12.62 12.13 12.23Q12.46 11.84 12.7 11.55H15.71Q14.81 12.59 13.95 13.53Q13.09 14.48 12.07 15.48Q12.58 15.94 13.13 16.58Q13.67 17.21 14.18 17.89Q14.69 18.57 15.12 19.25Q15.54 19.93 15.83 20.49H12.92Q12.65 20.05 12.3 19.52Q11.95 18.98 11.56 18.45Q11.17 17.91 10.74 17.42Q10.3 16.92 9.88 16.58V20.49H7.35V7.71L9.88 7.3Z" class="k-ink"/><path d="M24.65 20.19Q24.01 20.38 22.99 20.54Q21.97 20.7 20.84 20.7Q19.71 20.7 18.95 20.39Q18.19 20.09 17.75 19.53Q17.31 18.98 17.12 18.22Q16.93 17.45 16.93 16.53V11.55H19.47V16.23Q19.47 17.45 19.79 18Q20.11 18.54 21 18.54Q21.27 18.54 21.58 18.51Q21.88 18.49 22.12 18.45V11.55H24.65Z" class="k-ink"/><path d="M7.35 22.3H24.65V24.7H7.35Z" class="k-bar"/></svg><span>kuukura</span>` + label + `</div>
<h1 class="` + class + `">` + heading + `</h1><p>` + text + `</p>
</main></body></html>`
}
