package mgmt

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"strings"
)

// Cmd is one command to run.
type Cmd struct {
	Name  string
	Args  []string
	Stdin io.Reader
	// Out receives stdout and stderr as they come (nil: collected in the Result).
	Out io.Writer
	// Managed sets EASYCORE_MANAGED_BY=easymanager, which lets the kit's
	// guard (deploy/lib.sh) accept a change while an owner exists.
	Managed bool
}

// Result is a finished command.
type Result struct {
	Output   string
	ExitCode int
}

// Runner runs commands. The real one execs; tests use a fake.
type Runner interface {
	Run(ctx context.Context, c Cmd) (Result, error)
}

// ExecRunner runs commands on the host.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, c Cmd) (Result, error) {
	cmd := exec.CommandContext(ctx, c.Name, c.Args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	if c.Managed {
		cmd.Env = append(cmd.Env, "EASYCORE_MANAGED_BY=easymanager")
	}
	cmd.Stdin = c.Stdin
	var buf bytes.Buffer
	var w io.Writer = &buf
	if c.Out != nil {
		w = io.MultiWriter(&buf, c.Out)
	}
	cmd.Stdout, cmd.Stderr = w, w
	err := cmd.Run()
	r := Result{Output: buf.String()}
	if ee, ok := err.(*exec.ExitError); ok {
		r.ExitCode = ee.ExitCode()
	} else if err != nil {
		r.ExitCode = -1
	}
	return r, err
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
