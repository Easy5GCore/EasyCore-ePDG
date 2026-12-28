package main

import (
	"context"
	"log/slog"
	"net"
	"strconv"
	"time"
)

// holdUDP binds addr:port and discards what arrives (EasyCore, gtp.hold_address): while S2b runs on the node's
// own address, the HA controller still checks the service address's GTP ports, and anything a PGW still sends
// there (sessions of an earlier process) gets no answer, so the PGW sees the path fail and cleans up.
func holdUDP(ctx context.Context, addr string, port int, what string, log *slog.Logger) error {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(addr), Port: port})
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		c.Close()
	}()
	go func() {
		buf := make([]byte, 2048)
		var n uint64
		var last time.Time
		for {
			_, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			n++
			if time.Since(last) >= time.Minute {
				last = time.Now()
				log.Info(what+" on the held service address discarded: S2b runs on the node address",
					"listen", net.JoinHostPort(addr, strconv.Itoa(port)), "from", from.String(), "discarded_total", n)
			}
		}
	}()
	return nil
}
