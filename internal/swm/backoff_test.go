package swm

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	"vectorcore-epdg/internal/config"
	"vectorcore-epdg/internal/diameter"
)

func TestBackoffGrowsCapsAndJitters(t *testing.T) {
	lo := &backoff{rand: func(int64) int64 { return 0 }}
	hi := &backoff{rand: func(n int64) int64 { return n - 1 }}
	wantCur := []time.Duration{1, 2, 4, 8, 16, 30, 30, 30}
	for i, c := range wantCur {
		c *= time.Second
		if got := lo.next(); got != c/2 {
			t.Fatalf("step %d: low draw = %v, want %v", i, got, c/2)
		}
		if got := hi.next(); got != c {
			t.Fatalf("step %d: high draw = %v, want %v", i, got, c)
		}
	}
	lo.reset()
	if got := lo.next(); got != backoffMin/2 {
		t.Fatalf("after reset = %v, want %v", got, backoffMin/2)
	}
	real := newBackoff()
	for i := 0; i < 50; i++ {
		d := real.next()
		if d < backoffMin/2 || d > backoffMax {
			t.Fatalf("draw %v outside [%v, %v]", d, backoffMin/2, backoffMax)
		}
	}
}

// The CER carries the same Origin-State-Id on every connection of one process (RFC 6733 8.16).
func TestOriginStateIDStableAcrossReconnects(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ids := make(chan uint32, 4)
	go func() {
		for i := 0; i < 2; i++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			cer, err := diameter.DecodeMessage(conn)
			if err != nil {
				conn.Close()
				return
			}
			id, _ := diameter.AVPUint32(cer.AVPs, diameter.AVPOriginStateID, 0)
			ids <- id
			cea := cer
			cea.Flags &^= diameter.FlagRequest
			cea.AVPs = []diameter.AVP{diameter.Uint32AVP(diameter.AVPResultCode, 0, 2001)}
			_, _ = conn.Write(cea.Encode())
			conn.Close() // drop it: the client reconnects
		}
	}()
	cfg := *config.Default()
	cfg.SWM.Proto = "tcp"
	cfg.SWM.PeerAddr = "127.0.0.1"
	cfg.SWM.PeerPort = ln.Addr().(*net.TCPAddr).Port
	c := NewClient(cfg, slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = c.Start(ctx)
	defer c.Stop()
	var got []uint32
	for len(got) < 2 {
		select {
		case id := <-ids:
			got = append(got, id)
		case <-time.After(5 * time.Second):
			t.Fatalf("saw %d CERs, want 2", len(got))
		}
	}
	if got[0] != got[1] || got[0] != OriginStateID() || got[0] == 0 {
		t.Fatalf("Origin-State-Id per CER = %v, want %d twice", got, OriginStateID())
	}
}
