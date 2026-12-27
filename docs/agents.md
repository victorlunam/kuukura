# Coding agents and kuukura

There is no MCP server and no credential proxy. An agent uses `ku run` to start a command with secrets in its
environment, and `ku secret list` to see which secrets exist. It does so under either a person's session or a
machine key (see below). The [kuukura skill](../skills/kuukura/SKILL.md) teaches discovery,
scoped execution, safe handling of file secrets, and stopping on access or confirmation errors.

## Install the skill

Requires Node.js and npm compatible with the [skills CLI](https://skills.sh/docs/cli). From the project where
you use your coding agent:

```sh
npx skills add victorlunam/kuukura --skill kuukura
```

Choose your agent in the installer, or specify one:

```sh
npx skills add victorlunam/kuukura --skill kuukura --agent claude-code
npx skills add victorlunam/kuukura --skill kuukura --agent codex
```

Installation is project-local by default. Add `--global` to make it available across projects. Review the
skill before installing. It installs instructions only, not `ku`, a server, credentials, grants or a session.
Install the [CLI](install.md) separately, configure a profile, sign in, and link your app yourself before
asking an agent to use secrets. Never include credentials in the installation command.

The source is `skills/kuukura/SKILL.md`, so installing does not copy the server or website into your project.
Discover it on [skills.sh](https://skills.sh/victorlunam/kuukura/kuukura).

## Versions and updates

The skill shares kuukura's release tags: the Git tag is its version, not a separately maintained frontmatter
number. The default install follows the repository's default branch and may include unreleased changes.
For a released snapshot, choose a tag from [Releases](https://github.com/victorlunam/kuukura/releases), set
`KUUKURA_TAG` to that exact tag, and install:

```sh
npx skills add "https://github.com/victorlunam/kuukura/tree/${KUUKURA_TAG}/skills/kuukura" --skill kuukura
```

Use the same command with a different tag to upgrade or roll back a pinned installation. Do not move published
tags. For stronger source immutability, use a full commit SHA instead of a tag in the URL. Commit the generated
`skills-lock.json` when sharing project skills; review skill and lockfile diffs during upgrades. A lockfile
records installed content but is not a substitute for selecting an explicit source ref.

For installations tracking the default branch:

```sh
npx skills check
npx skills update kuukura
```

Remove with `npx skills remove kuukura` (add `--global` for a global installation).
New releases also attach `kuukura-skill.tar.gz`, containing only `kuukura/SKILL.md`, to the GitHub release;
its SHA-256 is in `checksums.txt` and is covered by the release's artifact attestation. Releases made before
this packaging change do not have that asset or the new skill path; inspect their source before pinning them.

### Publishing and maintenance

There is no separate npm package or `skills publish` step. The public GitHub repository is the distribution
source. [skills.sh's FAQ](https://skills.sh/docs/faq) says directory discovery happens automatically through
installation telemetry; listing and ranking are not guaranteed immediately after pushing a commit.
`DISABLE_TELEMETRY=1` or `DO_NOT_TRACK=1` disables telemetry and security-audit requests in the skills CLI.

Maintainers update the skill, this guide and the Unreleased changelog together. CI checks the skill's format
and safety instructions. A normal kuukura release tag versions the skill and packages the download through
[release.yml](../.github/workflows/release.yml); no second release counter or registry credential is needed.

## Accepted residual risk

`ku run` puts values in the child process's environment (and file secrets in a private temp file). **An agent can
print every value it is given**: it can make the command print its environment, or read the temp file. The skill
asks agents not to; nothing technical stops a determined or confused agent. Revealing a value by hand
(`ku secret get --reveal`) needs a confirmation with your passkey or authenticator app, which an
agent cannot give, but by default `ku run` does not (a secret marked `requires_authorize` does ask, see below).

## Isolation is your job

kuukura does not sandbox agents. A coding agent that runs as your OS user can read your config and session store,
call `ku` with `--profile` or `KU_PROFILE`, and use anything else you can reach. Stripping `KU_PROFILE` from the
environment would not change that, so `ku run` does not, and it is not a security control. The boundary has to come
from outside kuukura: run the agent as **another OS user**, or in a **container** that does not mount your home
folder, your keyring or the Docker socket, and give that environment only the machine key described below.

## What to do about it

- Give agents **low-value dev secrets** only: a dev tag set, test API keys, sandbox credentials. Keep production tags out
  of the folders where agents work.
- Treat anything an agent could print as exposed if a transcript leaks. **Rotate on leak** (`ku secret revoke`, then `ku secret set`).
- Mark sensitive secrets `requires_authorize` (`ku secret update NAME --authorize on`): `ku run` then needs a confirmation
  (passkey or authenticator app) that an agent cannot provide. A **machine cannot receive** a `requires_authorize`
  secret at all, because it can never confirm.

## A machine key or a person's session

- **A person's session** carries everything that person may read, can confirm nothing without them present, and ends
  after 8 hours. It is the right choice for an agent working at your side in your terminal, with the isolation caveat
  above: the agent shares your identity. You cannot narrow it per agent.
- **A machine key** is a separate identity you can give narrow grants, disable on its own, and limit in time. A machine
  reads only what its owner (the admin who invited it) can read **and** what it was granted, so grant it on a few
  tags only; it can never reveal a value or confirm anything.
- The audit log records the person or machine whose session or key was used, not the agent.

Create a narrower key for an agent:

```sh
ku workspace invite agent-dev --machine --read-only --ttl 8h
ku workspace grant agent-dev read app:shop env:dev
```

- `--read-only` issues the read scope only (reading and running; every write is refused). Without `--ttl` it lasts
  8 hours.
- `--ttl <duration>` sets the key's lifetime, from `1h` to `90d` (`36h`, `30d`). It works with or without
  `--read-only`.
- Both need `--machine`. Plain `ku workspace invite <name> --machine` is unchanged: read and write, 90 days.
- The choice lives only in the token's scopes and expiry. There is no stored flag; the audit entry for the key records
  the scopes and lifetime.

## What `ku run` passes to the command

`ku run` starts the command with your environment minus these inherited names:

- `KU_TOKEN` and `KU_URL` (so a nested `ku` or an agent does not inherit the connection of the process that ran
  `ku run`);
- the loader and interpreter hook variables that `ku run` already refuses as secret names: `LD_PRELOAD`,
  `LD_LIBRARY_PATH`, `LD_AUDIT`, `BASH_ENV`, `NODE_OPTIONS`, `PYTHONPATH`, `PYTHONSTARTUP`, `RUBYOPT`, `RUBYLIB`,
  `PERL5OPT`, `PERL5LIB`, `JAVA_TOOL_OPTIONS`, and any name starting with `DYLD_`.

`PATH` and everything else stay (names match case-insensitively on Windows). Only inherited variables are filtered:
the secrets you selected are added afterwards as before. `KU_PROFILE` is not removed (see "Isolation is your job").
A selected secret named `KU_TOKEN` or `KU_URL` is refused, like one named like a hook variable or `PATH`: the run
fails before anything starts and names the secret. (Otherwise a planted `KU_URL` secret next to
`--keep-env KU_TOKEN` would send the inherited token to a server of someone else's choosing.)

**Breaking change for nested `ku`:** a command that itself calls `ku` with `KU_URL` and `KU_TOKEN` in the environment
no longer finds them. A nested `ku` needs both, since `KU_TOKEN` is read only together with `KU_URL`. Pass names back
with `--keep-env`:

```sh
ku run app:shop env:dev --keep-env KU_TOKEN,KU_URL -- ./script-that-calls-ku.sh
ku run app:shop env:dev --keep-env NODE_OPTIONS -- node build.js
```

`--keep-env` takes a comma-separated list, and may be repeated (`--keep-env KU_TOKEN --keep-env KU_URL`). Empty items
are ignored. Every name must be one of the names removed above; anything else, even inside a list, is a usage error
and nothing runs. Keep only what the command needs: each kept name is passed to everything the command starts.

CI or scripts that relied on an inherited `NODE_OPTIONS`, `PYTHONPATH` or another hook variable reaching the command
must now pass it with `--keep-env <NAME>`.
