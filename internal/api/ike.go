package api

import (
	"context"
	"fmt"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"vectorcore-epdg/internal/events"
	"vectorcore-epdg/internal/ikev2"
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

type swuAcceptInput struct {
	Addr string `path:"addr" doc:"An IKE listen (SWu) address"`
	Body SWuAcceptRequest
}

type swuReleaseInput struct {
	Addr string `path:"addr" doc:"An IKE listen (SWu) address"`
	Body SWuReleaseRequest
}

func (s *Server) registerEvents(api huma.API) {
	huma.Get(api, basePath+"/events", func(ctx context.Context, in *struct {
		After uint64 `query:"after" default:"0" doc:"return the events with a seq greater than this; 0: from the oldest kept"`
		Limit int    `query:"limit" default:"1000" minimum:"1" maximum:"10000" doc:"most events in the answer"`
	}) (*struct{ Body events.Page }, error) {
		if s.events == nil {
			return nil, huma.Error503ServiceUnavailable("the event history is not running")
		}
		return &struct{ Body events.Page }{s.events.Since(in.After, in.Limit)}, nil
	})
}

// registerSWuAddresses adds the per-SWu-address routes the HA bucket manager uses to move one service address
// between two nodes (EasyCore active-active, Phase B).
func (s *Server) registerSWuAddresses(api huma.API) {
	huma.Get(api, basePath+"/swu-addresses", func(ctx context.Context, in *struct {
		QuietSec int    `query:"quiet_sec" default:"30" minimum:"1" maximum:"120" doc:"window of the active-media check"`
		RTPBps   uint64 `query:"rtp_bps" default:"8000" doc:"ESP bit rate above which an SA has active media"`
	}) (*struct{ Body SWuAddressesResponse }, error) {
		if s.ike == nil {
			return nil, huma.Error503ServiceUnavailable("the IKE server is not connected")
		}
		out := SWuAddressesResponse{Addresses: []SWuAddressEntry{}}
		for _, a := range s.ike.SWuAddresses(time.Duration(in.QuietSec)*time.Second, in.RTPBps) {
			out.Addresses = append(out.Addresses, SWuAddressEntry{
				Address: a.Address, Local: a.Local, Accepting: a.Accepting, IKESAs: a.IKESAs, Sessions: a.Sessions,
				Calls: a.Calls, ActiveMedia: a.ActiveMedia, Linked: a.Linked, InitDropped: a.InitDropped,
			})
		}
		return &struct{ Body SWuAddressesResponse }{out}, nil
	})

	huma.Post(api, basePath+"/swu-addresses/{addr}/accept", func(ctx context.Context, in *swuAcceptInput) (*struct{ Body SWuAcceptResponse }, error) {
		if s.ike == nil {
			return nil, huma.Error503ServiceUnavailable("the IKE server is not connected")
		}
		if !s.ike.SetAccepting(in.Addr, in.Body.Accept) {
			return nil, huma.Error404NotFound(fmt.Sprintf("%s is not an IKE listen address", in.Addr))
		}
		return &struct{ Body SWuAcceptResponse }{SWuAcceptResponse{Address: in.Addr, Accepting: in.Body.Accept}}, nil
	})

	huma.Post(api, basePath+"/swu-addresses/{addr}/release", func(ctx context.Context, in *swuReleaseInput) (*struct{ Body SWuReleaseResponse }, error) {
		if s.ike == nil {
			return nil, huma.Error503ServiceUnavailable("the IKE server is not connected")
		}
		b := in.Body
		res, ok := s.ike.ReleaseAddress(in.Addr, ikev2.AddrReleaseOpts{
			Reactivation: b.Cause != "none",
			SkipCalls:    b.SkipCalls == nil || *b.SkipCalls, // default true
			Quiet:        time.Duration(b.QuietSec) * time.Second,
			RTPBps:       b.RTPBps,
			Parallel:     b.Parallel,
			Deadline:     time.Duration(b.DeadlineMS) * time.Millisecond,
			Reason:       b.Reason,
		})
		if !ok {
			return nil, huma.Error404NotFound(fmt.Sprintf("%s is not an IKE listen address", in.Addr))
		}
		return &struct{ Body SWuReleaseResponse }{SWuReleaseResponse{
			Released: res.Released, SkippedCalls: res.SkippedCalls, Failed: res.Failed, DurationMS: res.DurationMS}}, nil
	})
}
