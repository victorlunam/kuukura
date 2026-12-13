package api_test

import (
	"strings"
	"testing"
	"time"

	"github.com/victorlunam/kuukura/internal/storage"
	"github.com/victorlunam/kuukura/internal/storage/storagetest"
)

// `read_only` and `ttl` narrow a machine key at invite time. The default key is unchanged, and a read-only key
// is refused on every write route by its scope alone (nothing else is stored about the machine).
func TestMachineInviteReadOnlyAndTTL(t *testing.T) {
	storagetest.Each(t, func(t *testing.T, kind string, p storage.Provider) {
		e := setup(t, p)
		admin, _ := e.admin()
		write := map[string]any{"name": "SOME_KEY", "tags": []string{"team:pay"}, "value": "fake-value", "create": true}
		expires := func(r resp) time.Duration {
			ts, err := time.Parse(time.RFC3339, r.json()["expires_at"].(string))
			if err != nil {
				t.Fatal(err)
			}
			return time.Until(ts)
		}

		// default key: read and write scope, about 90 days (a write is not refused for its scope)
		def := e.do("POST", "/workspace/invites", admin, map[string]any{"name": "ci-default", "machine": true})
		if def.Code != 201 || expires(def) < 89*24*time.Hour {
			t.Fatalf("default: %d %s", def.Code, def.Body)
		}
		if r := e.do("POST", "/secrets/versions", def.json()["token"].(string), write); r.Code == 401 {
			t.Fatalf("a default key has the write scope: %d %s", r.Code, r.Body)
		}

		// read-only: the read scope alone and about 8 hours; reading works, writing is refused
		ro := e.do("POST", "/workspace/invites", admin, map[string]any{"name": "agent-ro", "machine": true, "read_only": true})
		key, _ := ro.json()["token"].(string)
		if ro.Code != 201 || !strings.HasPrefix(key, "ku_") || expires(ro) > 8*time.Hour || expires(ro) < 7*time.Hour {
			t.Fatalf("read-only: %d %s", ro.Code, ro.Body)
		}
		e.problem(e.do("POST", "/secrets/versions", key, write), 401, "unauthorized")
		e.problem(e.do("POST", "/run", key, map[string]any{"name": "NO_SUCH_SECRET"}), 404, "not-found")

		// an explicit ttl, with and without read_only
		short := e.do("POST", "/workspace/invites", admin, map[string]any{"name": "agent-ro-2", "machine": true, "read_only": true, "ttl": "2h"})
		if d := expires(short); short.Code != 201 || d > 2*time.Hour || d < time.Hour+50*time.Minute {
			t.Fatalf("ttl 2h: %d %s", short.Code, short.Body)
		}
		days := e.do("POST", "/workspace/invites", admin, map[string]any{"name": "ci-30d", "machine": true, "ttl": "30d"})
		if d := expires(days); days.Code != 201 || d > 30*24*time.Hour || d < 29*24*time.Hour {
			t.Fatalf("ttl 30d: %d %s", days.Code, days.Body)
		}

		// out of range or unreadable values, and the options without machine, are refused with a clear problem
		for _, body := range []map[string]any{
			{"name": "bad-1", "machine": true, "ttl": "30m"},
			{"name": "bad-2", "machine": true, "ttl": "91d"},
			{"name": "bad-3", "machine": true, "ttl": "soon"},
			{"email": "new@example.test", "read_only": true},
			{"email": "new@example.test", "ttl": "8h"},
		} {
			e.problem(e.do("POST", "/workspace/invites", admin, body), 400, "invalid-request")
		}
	})
}
