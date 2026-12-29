# Architecture

kuukura runs one vault per organization. The CLI sends requests to your server. Only the server needs
database access and permission to unwrap data keys.

## Components

| Component | Responsibility |
| --- | --- |
| [ku](../apps/ku) | Resolves profiles and folder links, manages the local session, calls the HTTP API and starts child processes. |
| [ku-server](../apps/ku-server) | Loads configuration, runs migrations, checks the key provider and serves the API and browser pages. The same binary runs operator commands on the host. |
| [HTTP handlers](../apps/ku-server/api) | Check transport, rate limits and bearer credentials, validate requests and return data or problem responses. |
| [Domain services](../internal) | Handle sign-in, identities, grants, secret versions, key rotation and audit entries. |
| [Storage](../internal/storage) | Provides SQLite and PostgreSQL backends with paired migrations. Both store identities, grants, encrypted versions and the audit chain. |

The [public website](../apps/web) hosts these docs and a [CLI playground](https://kuukura.com/playground/).
The playground walks through a profile, sign-in, linking an app, generating and listing a secret, and
running a program. It compares commands locally with built-in examples. It never starts a shell,
connects to a vault or creates credentials. Your own server hosts the
invitation, sign-in and confirmation pages. The website has no role in a real vault request.

## Sign-in and trust boundaries

1. **Device to server.** After enrollment, `ku login` opens the server's login page. Google verifies identity
   and the vault checks a second factor. The browser returns a one-time code to a loopback listener on the
   device. The CLI exchanges it with a PKCE verifier at `POST /auth/token` and [stores the session locally](install.md#how-the-session-is-kept).
2. **Network to host.** In production a reverse proxy terminates HTTPS. It can see bearer tokens and
   plaintext responses. Keep the backend listener private and restrict which proxies the server trusts.
3. **Server to storage.** Each secret version has a fresh data key. The database holds the encrypted value
   and wrapped data key. Names, tags and audit metadata remain visible to a database reader. Keep manual
   keys and backups separate from the database, or use AWS KMS. A compromised server can still request
   decryption and read plaintext.

## Follow a run request

For a signed-in user with access to a demo secret, this POSIX shell command tests that the value reaches
the child without printing it.

```sh
ku run DEMO_KEY app:shop env:dev -- sh -c 'test -n "$DEMO_KEY"'
```

1. `ku` sends the name and tags to `POST /run` with the bearer token. The shell command stays on the device.
2. The server filters matches by grants. All grant tags must be present, and write includes read.
   Admin status alone grants no secret access. For CI, the token scope, machine grants and owner's grants
   must all permit the operation. No readable match, a blocked match or duplicate readable names stop the run.
3. If a selected secret requires confirmation, a person approves the operation in the browser with a passkey
   or authenticator app. The CLI polls for completion and retries with a single-use `X-Step-Up` grant bound
   to the person, purpose and selector. Machines cannot complete this step.
4. The [secret service](../internal/secrets/reveal.go) decrypts the selected versions and appends a
   `read` entry per version. The transaction commits before the response returns. An audit entry records
   server access even if the child later fails to start.
5. The CLI rejects reserved connection and known loader hook names, filters inherited environment variables
   and starts the child. Text values become environment variables. File values go into temporary files
   whose paths become environment variables. The CLI normally removes the files when the child exits.
   **The child can copy or log anything it receives.** Isolate [coding agents](agents.md) accordingly.

## Operating the vault

Host commands such as `ku-server user reset-factors` and `ku-server audit verify` open the configured
database directly and can run pending migrations. Protect shell and container access. The host operator
can issue invitations and reset factors without a CLI session.

Run `ku-server audit verify` regularly and keep the row count and head hash outside the database.
A database owner could truncate the chain or replace it entirely. See the [threat model](threat-model.md),
[deployment guide](deploy.md), [rotation drill](runbook-key-rotation-drill.md) and [HTTP API](api.md).
