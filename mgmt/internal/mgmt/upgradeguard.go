package mgmt

// The upgrade guard of an active pair node.
//
// The HA controller reads its health check (status_url) and the sockets it expects (listen) from
// /etc/epdg/ha/epdg.yaml, which pair.sh render writes. An upgrade that changes what pair.sh renders there would leave
// the running controller judging the new daemon by the old settings, and the controller is only restarted by itself
// on a standby (controller.go). So on the ACTIVE node such an upgrade is refused with a 409 and the order is the
// documented one: upgrade the standby, make it active, then upgrade this node (EasyManager's upgrade job does that,
// so it is never refused). "force": true overrides the refusal.

import (
	"context"
	"net/http"
	"regexp"
	"strings"
)

// controllerGen is the generator of the controller's configuration in pair.sh: the function that writes
// /etc/epdg/ha/epdg.yaml (floating addresses, routes, listen sockets, status_url, sync lists).
var controllerGen = regexp.MustCompile(`(?s)\ngen_epdg_yaml\(\) \{\n.*?\n\}\n`)

// controllerConfigDiffers reports whether two versions of pair.sh render a different controller configuration.
// It compares the generator's text, which is conservative: a comment change counts. A script without the
// generator (an old kit) counts as different from one with it.
func controllerConfigDiffers(oldPair, newPair string) bool {
	return strings.TrimSpace(controllerGen.FindString(oldPair)) != strings.TrimSpace(controllerGen.FindString(newPair))
}

// upgradePreflight fetches the target (the same fetch the job does) and, on an active paired node, refuses when the
// target's pair.sh would change the controller's configuration. A fetch that fails is not a refusal: the job reports
// it itself.
func (s *Server) upgradePreflight(ctx context.Context, in upgradeIn, ha bool) *ProblemDoc {
	if !ha || in.Force || in.DryRun {
		return nil
	}
	if st, ok := s.haStatus(ctx); !ok || st["role"] != "active" {
		return nil
	}
	var sum string
	var err error
	switch {
	case in.Release != "":
		sr, e := s.readStaged(in.Release)
		if e != nil {
			return nil
		}
		_, err = s.git(ctx, nil, "fetch", "--quiet", s.releaseDir(sr.Version)+"/kit.bundle", "HEAD")
	case in.bundle != "":
		_, err = s.git(ctx, nil, "fetch", "--quiet", in.bundle, in.Ref)
	default:
		_, err = s.git(ctx, nil, "fetch", "--quiet", "origin", in.Ref)
	}
	if err != nil {
		return nil
	}
	if sum, err = s.git(ctx, nil, "rev-parse", "FETCH_HEAD^{commit}"); err != nil {
		return nil
	}
	cur, err := s.git(ctx, nil, "show", "HEAD:deploy/pair.sh")
	if err != nil {
		return nil
	}
	next, err := s.git(ctx, nil, "show", sum+":deploy/pair.sh")
	if err != nil || !controllerConfigDiffers(cur, next) {
		return nil
	}
	return &ProblemDoc{Status: http.StatusConflict, Code: "upgrade.active_controller_config",
		Detail: "this upgrade changes the HA controller's configuration (status_url or listen entries), and this node is the active one: its running controller would judge the new ePDG by the old settings. Upgrade the standby, make it active, then upgrade this node (or send \"force\": true to do it anyway)"}
}

// ProblemDoc is a problem answer the guard hands back to the handler.
type ProblemDoc struct {
	Status int
	Code   string
	Detail string
}
