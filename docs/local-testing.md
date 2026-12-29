# Testing locally (real Google login, real Touch ID)

WebAuthn works on `localhost` without HTTPS, so you can exercise the full login and Touch ID flow on your machine.
`VAULT_DEV_HTTP=true` allows plain HTTP, and it is accepted **only** when `VAULT_DOMAIN=localhost`.

Use a POSIX shell with `ku` and `ku-server` on your path. From a checkout with Go installed, you can
install both with `go install ./apps/ku ./apps/ku-server`. Use a fresh folder for the demo.

1. Google Cloud: create an OAuth client of type "Web application". Authorized redirect URI:
   `http://localhost:8080/auth/callback`. (The OAuth consent screen can stay in "Testing" with your own account as a test user.)
2. Set `VAULT_OIDC_CLIENT_ID` and `VAULT_OIDC_CLIENT_SECRET` in your environment. Replace the example
   email with your Google address. Keep the link private and wait for the server to start before opening it.

   ```sh
   demo=$(mktemp -d)
   export VAULT_DOMAIN=localhost VAULT_DEV_HTTP=true VAULT_ADDR=127.0.0.1:8080
   export VAULT_STORAGE=sqlite VAULT_SQLITE_PATH="$demo/kuukura.db" VAULT_MASTER_KEY_FILE="$demo/master_key"
   ku-server key init
   ku-server user invite you@gmail.com --admin
   ku-server serve
   ```
3. Open the invitation within 15 minutes. Register a passkey in the browser (Touch ID on macOS).
   In a second terminal, use a new local profile and create the demo app to get write access.

   ```sh
   ku profile add local --url http://localhost:8080
   ku profile use local
   ku login
   ku link demo
   ku secret set DEMO_KEY env:dev --generate --yes
   ku secret list env:dev
   ku secret update DEMO_KEY env:dev --authorize on
   ku run DEMO_KEY env:dev -- sh -c 'test -n "$DEMO_KEY"'
   ```

   The last command asks for browser confirmation. After approval the child exits with status 0 if it
   received a nonempty value. Use Chrome or Safari recent enough for `PublicKeyCredential.parseCreationOptionsFromJSON`.
   This setup keeps the database and key together in a temporary directory. Use only disposable test data.

The CLI accepts `http://` server URLs only for `localhost`, `127.0.0.1` and `::1`.

**macOS asks for your keychain password ("ku wants to access key ...")?** That is the Keychain protecting the saved
session. It ties each item to the program that created it, and a CLI you just built is a different, unsigned program
every time you rebuild it. Choose **Always Allow** once per build. A release binary signed with a Developer ID keeps its
identity across versions, so it asks once and then stops. The release workflow signs the macOS binaries when the
`MACOS_CERT_P12` secrets exist; otherwise `scripts/sign-macos.sh <tag>` signs a published release afterwards.

To try the CLI with a throwaway configuration, set `XDG_CONFIG_HOME` (for example `export XDG_CONFIG_HOME=/tmp/ku-test`).
Do not change `HOME`: the macOS Keychain lives under it, and the CLI would fail to store the session
("A keychain cannot be found to store ...").
