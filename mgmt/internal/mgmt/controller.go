package mgmt

// The HA controller's own state: whether the easycore-ha process that runs is the binary that is installed.
//
// An upgrade (pair.sh controller) replaces /usr/local/bin/easycore-ha, but a running controller keeps the old
// binary until it restarts: its /proc/<pid>/exe then reads "... (deleted)". The API reports that as
// controller {running_version, installed_version, stale}, and restarts a stale controller by itself, but only on a
// standby node: a restart on the active node would drop the service. The active node's controller is refreshed
// the next time that node is the standby, with no manual step.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ControllerState is the controller block of the HA status.
type ControllerState struct {
	// RunningVersion is the version the running process has. It is only known when the process runs the installed
	// binary; a stale process is older and its version is not readable, so it is left out.
	RunningVersion   string `json:"running_version,omitempty"`
	InstalledVersion string `json:"installed_version,omitempty"`
	Stale            bool   `json:"stale"`
	// StaleReason says why: "binary" (the installed binary was replaced) or "config" (/etc/epdg/ha/epdg.yaml was
	// written after the process started, so it still judges the ePDG by the old settings). Empty when not stale.
	StaleReason string `json:"stale_reason,omitempty"`
	// Running is false when the unit has no process (nothing to restart).
	Running bool `json:"running"`
	pid     int
}

// controllerState reads the installed version (easycore-ha version) and whether the process behind the unit runs a
// binary that was replaced on disk (its /proc/<pid>/exe link ends in " (deleted)"). The API runs as root, so the
// link of any process is readable.
func (s *Server) controllerState(ctx context.Context) ControllerState {
	var c ControllerState
	if o, err := s.sh(ctx, "easycore-ha", "version"); err == nil {
		c.InstalledVersion = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(o), "easycore-ha"))
	}
	o, err := s.sh(ctx, "systemctl", "show", "-p", "MainPID", "--value", "easycore-ha.service")
	pid, _ := strconv.Atoi(strings.TrimSpace(o))
	if err != nil || pid <= 0 {
		return c
	}
	c.pid, c.Running = pid, true
	exe, err := s.sh(ctx, "readlink", "/proc/"+strconv.Itoa(pid)+"/exe")
	if err != nil {
		return c
	}
	if c.Stale = strings.HasSuffix(strings.TrimSpace(exe), " (deleted)"); c.Stale {
		c.StaleReason = "binary"
		return c
	}
	c.RunningVersion = c.InstalledVersion
	if s.controllerConfigNewer(ctx, pid) {
		c.Stale, c.StaleReason = true, "config"
	}
	return c
}

// controllerConfigSlack absorbs the clock and rounding difference between the process age (whole seconds) and the
// file's modification time.
const controllerConfigSlack = 2 * time.Second

// controllerConfigNewer reports whether the controller's configuration file was written after the process
// started. The process start is now minus its elapsed seconds (ps -o etimes=); when that cannot be read, or the
// file is missing, the controller is not called stale.
func (s *Server) controllerConfigNewer(ctx context.Context, pid int) bool {
	o, err := s.sh(ctx, "ps", "-o", "etimes=", "-p", strconv.Itoa(pid))
	if err != nil {
		return false
	}
	secs, err := strconv.ParseInt(strings.TrimSpace(o), 10, 64)
	if err != nil || secs < 0 {
		return false
	}
	fi, err := os.Stat(s.haConfigPath())
	if err != nil {
		return false
	}
	started := s.cfg.Now().Add(-time.Duration(secs) * time.Second)
	return fi.ModTime().After(started.Add(controllerConfigSlack))
}

// haConfigPath is the controller's configuration file (next to the pair key).
func (s *Server) haConfigPath() string {
	return filepath.Join(filepath.Dir(s.cfg.HAPairKey), "epdg.yaml")
}

// restartControllerJob queues the restart of easycore-ha (the one job both the endpoint and the automatic
// restart run).
func (s *Server) restartControllerJob(kind string) (*Job, error) {
	return s.jobs.Submit(kind, "Restart the HA controller", func(ctx context.Context, jc *JobCtx) error {
		if err := s.step(ctx, jc, "restart easycore-ha.service", Cmd{Name: "systemctl", Args: []string{"restart", "easycore-ha.service"}}); err != nil {
			return err
		}
		// wait up to 60 s for the new process to run the installed binary (and its config) and say it is not stale
		settle, poll := controllerSettle, controllerPoll
		if s.ctlSettle > 0 {
			settle = s.ctlSettle
		}
		if s.ctlPoll > 0 {
			poll = s.ctlPoll
		}
		var c ControllerState
		for deadline := time.Now().Add(settle); ; {
			if c = s.controllerState(ctx); c.Running && !c.Stale {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("the controller restarted but is still not current after %s (running %v, stale %v %s)", settle, c.Running, c.Stale, c.StaleReason)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(poll):
			}
		}
		jc.SetResult("running_version", c.RunningVersion)
		jc.SetResult("stale", false)
		return nil
	})
}

const controllerSettle, controllerPoll = 60 * time.Second, 2 * time.Second

// reconcileController restarts a stale controller on a standby node. It never touches the active node, and it
// tries each stale process once (a failed restart does not repeat every 15 seconds): the next attempt is for a
// new process or a newer installed version.
func (s *Server) reconcileController(ctx context.Context) {
	st, ok := s.haStatus(ctx)
	if !ok || st["role"] != "standby" {
		return
	}
	c := s.controllerState(ctx)
	if !c.Stale || !c.Running {
		return
	}
	key := strconv.Itoa(c.pid) + "/" + c.InstalledVersion + "/" + c.StaleReason
	s.ctlMu.Lock()
	done := s.ctlTried == key
	s.ctlTried = key
	s.ctlMu.Unlock()
	if done {
		return
	}
	j, err := s.restartControllerJob("restart_controller.auto")
	d := map[string]any{"pid": c.pid, "installed_version": c.InstalledVersion, "stale_reason": c.StaleReason}
	if err != nil {
		s.audit.Write(AuditEntry{Action: "restart_controller.auto", Result: "failed", Detail: d})
		s.ctlMu.Lock()
		s.ctlTried = "" // the job queue was busy: try again at the next tick
		s.ctlMu.Unlock()
		return
	}
	s.audit.Write(AuditEntry{Action: "restart_controller.auto", Target: j.ID, Result: "queued", Detail: d})
	s.log.Info("restarting the stale HA controller on the standby", "pid", c.pid, "installed", c.InstalledVersion)
}

// controllerLoop checks every 15 seconds (an upgrade may replace the binary at any time).
func (s *Server) controllerLoop(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.reconcileController(ctx)
	}
}
