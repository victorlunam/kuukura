package brand

import (
	"encoding/xml"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
)

func file(t *testing.T, name string) string {
	t.Helper()
	b, err := FS.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// One mark everywhere: the T1 square ku (Ubuntu Bold paths plus a flat vermilion underline) is the same
// drawing in the app icon, the favicon tile and the Dokploy template. The server's pages and
// apps/ku/login_pages_test.go pin their copies to the same file.
func TestBrandMarkIsOneDrawing(t *testing.T) {
	mark := file(t, "assets/mark.svg")
	ku := []string{
		`d="M9.88 14.78Q10.25 14.37 10.65 13.93Q11.05 13.49 11.43 13.06Q11.8 12.62 12.13 12.23Q12.46 11.84 12.7 11.55H15.71Q14.81 12.59 13.95 13.53Q13.09 14.48 12.07 15.48Q12.58 15.94 13.13 16.58Q13.67 17.21 14.18 17.89Q14.69 18.57 15.12 19.25Q15.54 19.93 15.83 20.49H12.92Q12.65 20.05 12.3 19.52Q11.95 18.98 11.56 18.45Q11.17 17.91 10.74 17.42Q10.3 16.92 9.88 16.58V20.49H7.35V7.71L9.88 7.3Z"`,
		`d="M24.65 20.19Q24.01 20.38 22.99 20.54Q21.97 20.7 20.84 20.7Q19.71 20.7 18.95 20.39Q18.19 20.09 17.75 19.53Q17.31 18.98 17.12 18.22Q16.93 17.45 16.93 16.53V11.55H19.47V16.23Q19.47 17.45 19.79 18Q20.11 18.54 21 18.54Q21.27 18.54 21.58 18.51Q21.88 18.49 22.12 18.45V11.55H24.65Z"`,
		`d="M7.35 22.3H24.65V24.7H7.35Z"`,
	}
	for _, name := range []string{"assets/mark.svg", "assets/mark-light.svg", "assets/mark-dark.svg", "assets/mark-mono.svg", "assets/favicon.svg"} {
		s := file(t, name)
		for _, p := range ku {
			if !strings.Contains(s, p) {
				t.Fatalf("%s lacks the mark geometry %q", name, p)
			}
		}
	}
	if !strings.Contains(mark, `viewBox="0 0 32 32"`) || !strings.Contains(mark, "prefers-color-scheme: dark") {
		t.Fatal("mark.svg is the adaptive 32-grid ku mark")
	}
	if b, err := os.ReadFile("../../deploy/dokploy/kuukura.svg"); err != nil || string(b) != mark {
		t.Fatalf("deploy/dokploy/kuukura.svg must be a copy of mark.svg (%v)", err)
	}
	fav := file(t, "assets/favicon.svg")
	if !strings.Contains(fav, `rx="7"`) || !strings.Contains(fav, `fill="#141311"`) || !strings.Contains(fav, `fill="#E05A42"`) {
		t.Fatal("favicon: the ku mark on the #141311 rounded tile")
	}
	for _, name := range []string{"assets/logo.svg", "assets/logo-light.svg", "assets/logo-dark.svg", "assets/logo-mono.svg"} {
		s := file(t, name)
		if !strings.Contains(s, `viewBox="0 0 375.1 107.8"`) {
			t.Fatalf("%s is not the T1 wordmark viewBox", name)
		}
		if strings.Contains(s, "<text") {
			t.Fatalf("%s: the wordmark is outlined paths, never live text", name)
		}
		if !strings.Contains(s, `d="M4 91.3H105.8V103.8H4Z"`) {
			t.Fatalf("%s lacks the ku underline", name)
		}
	}
}

func TestCanonicalTokensAndIcons(t *testing.T) {
	css := file(t, "tokens.css")
	for _, want := range []string{"#F5F2EB", "#E6E0D4", "#1A1917", "#141311", "#A63320", "#E05A42", "Ubuntu", "IBM Plex Mono"} {
		if !strings.Contains(css, want) {
			t.Fatalf("tokens.css lacks %s", want)
		}
	}
	if strings.Contains(css, "#0e9384") || strings.Contains(css, "#f5a524") || strings.Contains(css, "#E08E52") || strings.Contains(css, "Instrument Sans") {
		t.Fatal("tokens.css still carries a previous palette or type stack")
	}
	sprite := file(t, "sprite.svg")
	for _, id := range []string{"i-vault-custody", "i-ku-run-injection", "i-tag-grants", "i-audit-log", "i-agent-ci-lane"} {
		if !strings.Contains(sprite, `id="`+id+`"`) {
			t.Fatalf("sprite.svg lacks %s", id)
		}
	}
	if strings.Contains(sprite, `id="i-shield"`) {
		t.Fatal("sprite.svg must not carry a shield icon")
	}
	for _, name := range []string{"icons/vault-custody.svg", "icons/ku-run-injection.svg", "icons/tag-grants.svg", "icons/audit-log.svg", "icons/agent-ci-lane.svg"} {
		s := file(t, name)
		if !strings.Contains(s, `viewBox="0 0 24 24"`) || !strings.Contains(s, `stroke-width="1.75"`) {
			t.Fatalf("%s is not a 24x24 stroke-1.75 icon", name)
		}
	}
}

// Every brand SVG must render on its own (opened directly or used as <img>).
// An art file that uses a class its own <style> does not define renders as an empty picture.
func TestSVGsAreSelfContained(t *testing.T) {
	classRE := regexp.MustCompile(`class="([^"]+)"`)
	defRE := regexp.MustCompile(`\.([a-z][a-z0-9-]*)\s*\{`)

	check := func(path string) {
		s := file(t, path)
		var v struct{ XMLName xml.Name }
		if err := xml.Unmarshal([]byte(s), &v); err != nil || v.XMLName.Local != "svg" {
			t.Fatalf("%s is not well-formed SVG: %v", path, err)
		}
		if !strings.Contains(s, `xmlns="http://www.w3.org/2000/svg"`) || !strings.Contains(s, "viewBox=") {
			t.Fatalf("%s needs xmlns and viewBox to render standalone", path)
		}
		if strings.Contains(s, "http://") && strings.Count(s, "http://") > 1 || strings.Contains(s, "https://") {
			t.Fatalf("%s references an external resource", path)
		}
		style := ""
		if i := strings.Index(s, "<style>"); i >= 0 {
			style = s[i : i+strings.Index(s[i:], "</style>")]
		}
		defined := map[string]bool{}
		for _, m := range defRE.FindAllStringSubmatch(style, -1) {
			defined[m[1]] = true
		}
		for _, m := range classRE.FindAllStringSubmatch(s, -1) {
			for _, c := range strings.Fields(m[1]) {
				if c == "pulse" || c == "word" || c == "bg" {
					continue // animation hook / logo-local classes
				}
				if !defined[c] {
					t.Fatalf("%s uses class %q that its own <style> does not define (it would render empty)", path, c)
				}
			}
		}
	}

	for _, dir := range []string{"art", "assets", "icons"} {
		entries, err := fs.ReadDir(FS, dir)
		if err != nil || len(entries) == 0 {
			t.Fatalf("%s: %v", dir, err)
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if strings.HasSuffix(e.Name(), ".svg") {
				check(dir + "/" + e.Name())
			}
		}
	}
}
