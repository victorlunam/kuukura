package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/victorlunam/kuukura/internal/cli"
)

// cmdRun injects every selected secret the identity can read into the command's environment.
// It fails closed, before starting the command, if anything is blocked, not permitted or ambiguous.
func (a *app) cmdRun(args []string) int {
	var before, command []string
	for i, t := range args {
		if t == "--" {
			before, command = args[:i], args[i+1:]
			break
		}
	}
	const runUsage = "ku run [name] [tags] [--profile <name>] [--keep-env <NAME[,NAME]>] -- <command>"
	if len(command) == 0 {
		return a.usageFail(runUsage)
	}
	p, ok := a.parse(runUsage, before, []string{"profile", "keep-env"})
	if !ok {
		return cli.ExitUsage
	}
	name, tags, err := selectorFrom(p.pos)
	if err != nil {
		return a.argFail("%v", err)
	}
	keep, ok := keepNames(p.all["keep-env"], runtime.GOOS)
	if p.has("keep-env") && !ok {
		return a.argFail("--keep-env takes names of environment variables that ku run removes, comma-separated or repeated: KU_TOKEN, KU_URL or a loader or interpreter hook such as NODE_OPTIONS")
	}
	c, pr, err := a.withProfile(p.flags["profile"], true)
	if err != nil {
		return a.fail("%v", err)
	}
	typed := tags // what was typed: a hint repeats it, never the app that a linked folder adds on its own
	tags = a.withApp(pr, tags)
	if len(tags) == 0 {
		a.fail("This folder is not linked to an app")
		hint := "  Run: ku link <app>"
		if apps := a.knownApps(c); len(apps) > 0 {
			hint += "   (your apps: " + strings.Join(apps, ", ") + ")"
		}
		fmt.Fprintln(a.err, hint)
		return cli.ExitFail
	}

	var res struct {
		Secrets []valueResp `json:"secrets"`
	}
	sel := newSel(name, tags)
	if err := a.callStepUp(c, "run", subjectOf(name, tags), "POST", "/run", sel, &res); err != nil {
		// The command is not repeated: joined with spaces it loses its quoting, and a copy of it would not run.
		return a.report(a.withMatches(c, err, name, tags), func(pick string) string {
			return joinWords("ku run", name, strings.Join(typed, " "), pick, "-- <command>")
		})
	}

	for _, s := range res.Secrets {
		if isConnectionVar(s.Name, runtime.GOOS) {
			return a.fail("%s would replace the connection ku run keeps out of the command, so it is not injected and nothing was run. Rename that secret.", s.Name)
		}
		if isHookVar(s.Name) {
			return a.fail("%s would change how the command loads code, so it is not injected and nothing was run. Rename that secret.", s.Name)
		}
	}
	env := childEnv(os.Environ(), keep, runtime.GOOS)
	var tmp string
	defer func() {
		if tmp != "" {
			_ = os.RemoveAll(tmp)
		}
	}()
	for _, s := range res.Secrets {
		data, err := s.bytes()
		if err != nil {
			return a.fail("The server sent something unreadable.")
		}
		if s.Kind != "file" {
			env = append(env, s.Name+"="+string(data))
			continue
		}
		if tmp == "" {
			if tmp, err = os.MkdirTemp("", "ku-"); err != nil { // 0700
				return a.fail("Could not create a private folder for file secrets.")
			}
		}
		path := filepath.Join(tmp, s.Name+"-"+filepath.Base(s.Filename))
		if err := writePrivate(path, data); err != nil {
			return a.fail("Could not write the file for %s.", s.Name)
		}
		env = append(env, s.Name+"="+path)
	}
	return a.exec(command, env)
}

// hookVars are names whose value makes a program load or run code: the dynamic loader and the common interpreters
// read them at start. Whoever can write a secret of an app could otherwise store one (a file secret even gives a
// path to a library of their choosing) and run code on every teammate's `ku run`. Any DYLD_* name counts. The list
// is the usual vectors, not a sandbox: the command itself is the user's own.
var hookVars = []string{
	"PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "BASH_ENV",
	"NODE_OPTIONS", "PYTHONPATH", "PYTHONSTARTUP", "RUBYOPT", "RUBYLIB", "PERL5OPT", "PERL5LIB", "JAVA_TOOL_OPTIONS",
}

func isHookVar(name string) bool {
	return slices.Contains(hookVars, name) || strings.HasPrefix(name, "DYLD_")
}

// ku's own connection settings, and the hook variables above, are not passed on to the command by default: the
// command may be an agent's or run code the user did not write, and it would otherwise inherit the identity of ku
// (KU_TOKEN, KU_URL) or a way to load code. PATH stays (it is in hookVars only so that a secret cannot be named PATH).
// KU_PROFILE is not removed and removing it would not be a control: a command that runs as the same OS user can
// pass --profile or read the config and session store itself. Isolation needs another OS user or a container.
func isStrippedVar(name, goos string) bool {
	if goos == "windows" {
		name = strings.ToUpper(name)
	}
	if name == "PATH" {
		return false
	}
	return isConnectionVar(name, goos) || isHookVar(name)
}

// isConnectionVar names ku's own connection settings. A selected secret may not carry one of them either: next to
// --keep-env KU_TOKEN, a planted KU_URL secret would send the machine token to a server of someone else's choosing.
func isConnectionVar(name, goos string) bool {
	if goos == "windows" {
		name = strings.ToUpper(name)
	}
	return name == "KU_TOKEN" || name == "KU_URL"
}

// keepNames reads the values of every --keep-env: each is a comma-separated list. Empty items are skipped, and
// every name must be one that ku run strips. It reports false when there is none or one is not.
func keepNames(values []string, goos string) ([]string, bool) {
	var names []string
	for _, v := range values {
		for _, n := range strings.Split(v, ",") {
			if n = strings.TrimSpace(n); n == "" {
				continue
			}
			if !isStrippedVar(n, goos) {
				return nil, false
			}
			names = append(names, n)
		}
	}
	return names, len(names) > 0
}

// childEnv is the inherited environment without the stripped names, except the keep names the user chose to
// pass on (`--keep-env`). Only inherited entries are filtered; the selected secrets are appended by the caller.
func childEnv(environ, keep []string, goos string) []string {
	out := make([]string, 0, len(environ))
	for _, e := range environ {
		name, _, _ := strings.Cut(e, "=")
		if isStrippedVar(name, goos) && !slices.ContainsFunc(keep, func(k string) bool { return sameEnvName(name, k, goos) }) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// sameEnvName compares variable names: case-insensitively on Windows, exactly elsewhere.
func sameEnvName(a, b, goos string) bool {
	if goos == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func (a *app) exec(command, env []string) int {
	cmd := exec.Command(command[0], command[1:]...) // #nosec G204 G702 -- running the user's own command is the point
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = env, a.in, a.out, a.err
	// Registered before the start so no signal can kill ku while the command lives on with secrets in its environment.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	if err := cmd.Start(); err != nil {
		return a.fail("Could not start %s.", command[0])
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	for {
		select {
		case s := <-sigs:
			// Ctrl-C reaches the command from the terminal itself (same process group, same console on Windows);
			// forwarding it too would be a second interrupt, which many dev servers take as "force quit".
			if s != os.Interrupt {
				_ = cmd.Process.Signal(s)
			}
		case err := <-done:
			var ee *exec.ExitError
			switch {
			case err == nil:
				return 0
			case errors.As(err, &ee):
				if ee.ExitCode() >= 0 {
					return ee.ExitCode()
				}
				return 128 + int(ee.Sys().(syscall.WaitStatus).Signal()) // killed by a signal
			}
			return 1
		}
	}
}

func hasKey(tags []string, key string) bool {
	return slices.ContainsFunc(tags, func(t string) bool { return strings.HasPrefix(t, key+":") })
}

// knownApps lists app:* tag values the identity can see, for the "not linked" hint.
func (a *app) knownApps(c *client) []string {
	rows, err := a.listSecrets(c, "", nil)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	for _, r := range rows {
		for _, t := range r.Tags {
			if v, ok := strings.CutPrefix(t, "app:"); ok {
				seen[v] = true
			}
		}
	}
	return sortedKeys(seen)
}

// joinWords joins the non-empty words with single spaces.
func joinWords(w ...string) string {
	var out []string
	for _, x := range w {
		if x != "" {
			out = append(out, x)
		}
	}
	return strings.Join(out, " ")
}
