package api

import (
	"context"
	"fmt"
	"time"

	"github.com/danielgtaylor/huma/v2"
)

// releaseMaxWait bounds how long a release waits behind a request of ours still outstanding on the IKE SA.
const releaseMaxWait = 10 * time.Second

type releaseInput struct {
	IMSI string `path:"imsi" doc:"Subscriber IMSI"`
	Body ReleaseRequest
}

func (s *Server) registerIKE(api huma.API) {
	huma.Get(api, basePath+"/unknown-spi", func(ctx context.Context, _ *struct{}) (*struct{ Body UnknownSPIResponse }, error) {
		if s.ike == nil {
			return nil, huma.Error503ServiceUnavailable("the IKE server is not connected")
		}
		entries, total := s.ike.UnknownSPI()
		return &struct{ Body UnknownSPIResponse }{UnknownSPIResponse{Total: total, Entries: entries}}, nil
	})

	// Release by IMSI: every tunnel of the subscriber is torn down cleanly (S2b Delete Session, SWm STR) and the UE
	// gets the IKE Delete, with REACTIVATION_REQUESTED_CAUSE unless cause is "none".
	huma.Post(api, basePath+"/clients/{imsi}/release", func(ctx context.Context, in *releaseInput) (*struct{ Body ReleaseResponse }, error) {
		if s.ike == nil {
			return nil, huma.Error503ServiceUnavailable("the IKE server is not connected")
		}
		cause := in.Body.Cause
		if cause == "" {
			cause = "reactivation"
		}
		res := s.ike.ReleaseByIMSI(in.IMSI, cause == "reactivation", releaseMaxWait)
		if len(res) == 0 {
			return nil, huma.Error404NotFound(fmt.Sprintf("no tunnel found for IMSI %s", in.IMSI))
		}
		if s.log != nil {
			s.log.Info("admin release", "imsi", in.IMSI, "cause", cause, "tunnels", len(res))
		}
		return &struct{ Body ReleaseResponse }{ReleaseResponse{IMSI: in.IMSI, Cause: cause, Released: res}}, nil
	})
}
