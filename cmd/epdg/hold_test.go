package main

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"
)

// A held port is bound, answers nothing, and is released with the context.
func TestHoldUDPBindsAndDiscards(t *testing.T) {
	probe, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()
	ctx, cancel := context.WithCancel(context.Background())
	if err := holdUDP(ctx, "127.0.0.1", port, "GTP-C", slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if _, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}); err == nil {
		t.Fatal("the held port is not bound")
	}
	c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte{0x40, 0x01, 0x00, 0x09, 0, 0, 1, 0, 3, 0, 1, 0, 1}) // a GTPv2 Echo Request
	_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := c.Read(make([]byte, 64)); err == nil {
		t.Fatalf("the held port answered %d bytes", n)
	}
	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for {
		l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err == nil {
			l.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the held port was not released")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
