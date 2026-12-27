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
	if c.Stale = strings.HasSuffix(strings.TrimSpace(exe), " (deleted)"); !c.Stale {
		c.RunningVersion = c.InstalledVersion
	}
	return c
}

// restartControllerJob queues the restart of easycore-ha (the one job both the endpoint and the automatic
// restart run).
func (s *Server) restartControllerJob(kind string) (*Job, error) {
	return s.jobs.Submit(kind, "Restart the HA controller", func(ctx context.Context, jc *JobCtx) error {
		return s.step(ctx, jc, "restart easycore-ha.service", Cmd{Name: "systemctl", Args: []string{"restart", "easycore-ha.service"}})
	})
}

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
	key := strconv.Itoa(c.pid) + "/" + c.InstalledVersion
	s.ctlMu.Lock()
	done := s.ctlTried == key
	s.ctlTried = key
	s.ctlMu.Unlock()
	if done {
		return
	}
	j, err := s.restartControllerJob("restart_controller.auto")
	d := map[string]any{"pid": c.pid, "installed_version": c.InstalledVersion}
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
