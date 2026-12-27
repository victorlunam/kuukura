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

// One mark everywhere: the Dir 1 vault wheel (ring with a gap at 12 o'clock, copper index, three spokes,
// hub with a knocked-out center) is the same drawing in the app icon, the logo, the banner and the
// Dokploy template. The server's pages and apps/ku/login_pages_test.go pin their copies to the same file.
func TestBrandMarkIsOneDrawing(t *testing.T) {
	mark := file(t, "assets/mark.svg")
	wheel := []string{
		`d="M19.12 1.33 A15 15 0 1 1 12.88 1.33 L13.67 5.04 A11.2 11.2 0 1 0 18.33 5.04 Z"`,
		`<rect x="14.4" y="0.2" width="3.2" height="4.6" rx="0.5"`,
		`<circle cx="16" cy="16" r="4.4"`,
		`<circle cx="16" cy="16" r="1.8"`,
	}
	for _, name := range []string{"assets/mark.svg", "assets/logo.svg", "assets/banner.svg", "assets/mark-light.svg", "assets/mark-dark.svg", "assets/logo-light.svg", "assets/logo-dark.svg"} {
		s := file(t, name)
		for _, p := range wheel {
			if !strings.Contains(s, p) {
				t.Fatalf("%s lacks the mark geometry %q", name, p)
			}
		}
	}
	if !strings.Contains(mark, `viewBox="0 0 32 32"`) || !strings.Contains(mark, "prefers-color-scheme: dark") {
		t.Fatal("mark.svg is the adaptive 32-grid wheel")
	}
	if b, err := os.ReadFile("../../deploy/dokploy/kuukura.svg"); err != nil || string(b) != mark {
		t.Fatalf("deploy/dokploy/kuukura.svg must be a copy of mark.svg (%v)", err)
	}
	fav := file(t, "assets/favicon.svg")
	if !strings.Contains(fav, `rx="7"`) || !strings.Contains(fav, `fill="#0F0E0D"`) || !strings.Contains(fav, `fill="#E08E52"`) {
		t.Fatal("favicon: the optical wheel on the #0F0E0D rounded tile")
	}
	word := regexp.MustCompile(`d="(M1\.39334228515625 0\.0V-15\.913342285156249[^"]+)"`)
	logo, banner := word.FindStringSubmatch(file(t, "assets/logo.svg")), word.FindStringSubmatch(file(t, "assets/banner.svg"))
	if logo == nil || banner == nil || logo[1] != banner[1] {
		t.Fatal("logo and banner must carry the same outlined wordmark")
	}
	if strings.Contains(file(t, "assets/logo.svg"), "<text") || strings.Contains(file(t, "assets/banner.svg"), "<text") {
		t.Fatal("the wordmark and banner copy are outlined paths, never live text")
	}
	if !strings.Contains(file(t, "assets/banner.svg"), `viewBox="0 0 1280 640"`) {
		t.Fatal("the banner is 1280x640 (it is also rendered to docs/social-preview.png)")
	}
}

func TestCanonicalTokensAndIcons(t *testing.T) {
	css := file(t, "tokens.css")
	for _, want := range []string{"#F6F4EF", "#9C4E1A", "#C26D2E", "#0F0E0D", "#E08E52", "Instrument Sans", "JetBrains Mono"} {
		if !strings.Contains(css, want) {
			t.Fatalf("tokens.css lacks %s", want)
		}
	}
	if strings.Contains(css, "#0e9384") || strings.Contains(css, "#f5a524") {
		t.Fatal("tokens.css still carries the previous teal/amber palette")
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
