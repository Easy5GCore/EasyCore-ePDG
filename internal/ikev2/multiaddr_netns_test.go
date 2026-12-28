package ikev2

// Multi-address SWu (EasyCore) against real sockets and the real kernel XFRM tables, in a fresh network namespace:
// the server listens on two addresses (and a third that is not on the host, bound with IP_FREEBIND), two UEs each
// reach a different one, and each UE's IKE replies, the ePDG's own requests (the MOBIKE return routability check)
// and the UE's ESP SAs use the address that UE connected to. Skipped without root (no namespace).
//
// Everything that touches netlink runs on the test's locked thread, which is in the namespace: the IKE_SA_INIT
// handlers run in the server's worker goroutines, but with bound sockets they make no route lookup.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/free5gc/ike/message"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"vectorcore-epdg/internal/session"
	"vectorcore-epdg/internal/xfrm"
)

func inFreshNetnsIKE(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	ns, err := netns.New()
	if err != nil {
		t.Skipf("cannot create a network namespace (needs root): %v", err)
	}
	t.Cleanup(func() { ns.Close() })
}

func addLoopbackAddrs(t *testing.T, addrs ...string) {
	t.Helper()
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("lo: %v", err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatalf("lo up: %v", err)
	}
	for _, a := range addrs {
		ad, err := netlink.ParseAddr(a + "/32")
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.AddrAdd(lo, ad); err != nil {
			t.Fatalf("add %s: %v", a, err)
		}
	}
}

// ikeSAInitRequest is a minimal IKE_SA_INIT from a UE at ue to the ePDG at epdg, with NAT detection.
func ikeSAInitRequest(t *testing.T, spiI uint64, ue, epdg *net.UDPAddr) []byte {
	t.Helper()
	var pl message.IKEPayloadContainer
	pl = append(pl, buildIKEOffer(ecdh256Group, encrAesCbc256, integSha256_128, prfSha256))
	priv, err := ecdh256Group.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pl.BuildKeyExchange(ecdh256Group.TransformID(), ecdh256Group.PublicKey(priv))
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	pl.BuildNonce(nonce)
	pl.BuildNotification(message.TypeNone, message.NAT_DETECTION_SOURCE_IP, nil, natHash(spiI, 0, ue.IP, uint16(ue.Port)))
	pl.BuildNotification(message.TypeNone, message.NAT_DETECTION_DESTINATION_IP, nil, natHash(spiI, 0, epdg.IP, uint16(epdg.Port)))
	b, err := message.NewMessage(spiI, 0, message.IKE_SA_INIT, false, true, 0, pl).Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func readFrom(t *testing.T, c *net.UDPConn) ([]byte, *net.UDPAddr) {
	t.Helper()
	buf := make([]byte, 65536)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := c.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("no message at %v: %v", c.LocalAddr(), err)
	}
	return buf[:n], from
}

func udpOn(t *testing.T, ip string) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		t.Fatalf("listen %s: %v", ip, err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestMultiAddressSWuNetns(t *testing.T) {
	inFreshNetnsIKE(t)
	const (
		epdgA, epdgB, epdgAbsent = "192.0.2.1", "192.0.2.2", "192.0.2.9"
		ue1IP, ue2IP, ue1MovedIP = "198.51.100.1", "198.51.100.2", "198.51.100.3"
	)
	addLoopbackAddrs(t, epdgA, epdgB, ue1IP, ue2IP, ue1MovedIP)

	srv := NewServer(&Config{ListenAddrs: []string{epdgA, epdgB, epdgAbsent}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv.sessions = session.NewManager()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.ListenAndServe(ctx); err != nil {
		t.Fatalf("ListenAndServe: %v", err)
	}
	defer srv.Close()
	if got := srv.ListenAddrs(); len(got) != 3 || got[0] != epdgA || got[1] != epdgB || got[2] != epdgAbsent {
		t.Fatalf("listening on %v, want %s %s %s (the last one not on the host: IP_FREEBIND)", got, epdgA, epdgB, epdgAbsent)
	}

	type ue struct {
		conn, moved *net.UDPConn
		epdg        string
		spiI        uint64
		paa         string
		inSPI       uint32
		outSPI      uint32
		sa          *ikeSA
	}
	ues := []*ue{
		{conn: udpOn(t, ue1IP), moved: udpOn(t, ue1MovedIP), epdg: epdgA, spiI: 0x1111000011110000, paa: "10.45.0.1", inSPI: 0xc1000001, outSPI: 0xc2000001},
		{conn: udpOn(t, ue2IP), epdg: epdgB, spiI: 0x2222000022220000, paa: "10.45.0.2", inSPI: 0xc1000002, outSPI: 0xc2000002},
	}

	// IKE_SA_INIT: the reply comes from the address the UE sent to, with NAT detection over that address, and
	// the IKE SA records it.
	for _, u := range ues {
		to := &net.UDPAddr{IP: net.ParseIP(u.epdg), Port: ikePort}
		if _, err := u.conn.WriteToUDP(ikeSAInitRequest(t, u.spiI, u.conn.LocalAddr().(*net.UDPAddr), to), to); err != nil {
			t.Fatal(err)
		}
		resp, from := readFrom(t, u.conn)
		if !from.IP.Equal(to.IP) || from.Port != ikePort {
			t.Fatalf("UE %v: IKE_SA_INIT reply from %v, want %v", u.conn.LocalAddr(), from, to)
		}
		hdr, err := message.ParseHeader(resp)
		if err != nil {
			t.Fatal(err)
		}
		m := new(message.IKEMessage)
		m.IKEHeader = hdr
		if err := m.DecodePayload(resp[message.IKE_HEADER_LEN:]); err != nil {
			t.Fatal(err)
		}
		var natSrc []byte
		for _, p := range m.Payloads {
			if n, ok := p.(*message.Notification); ok && n.NotifyMessageType == message.NAT_DETECTION_SOURCE_IP {
				natSrc = n.NotificationData
			}
		}
		if want := natHash(u.spiI, hdr.ResponderSPI, to.IP, ikePort); !bytes.Equal(natSrc, want) {
			t.Fatalf("UE %v: NAT_DETECTION_SOURCE_IP is not over %v", u.conn.LocalAddr(), to)
		}
		u.sa = srv.lookupSA(u.spiI)
		if u.sa == nil {
			t.Fatalf("no IKE SA for %#x", u.spiI)
		}
		if !u.sa.localIP.Equal(to.IP) || u.sa.lst == nil || u.sa.lst.conn500.LocalAddr().(*net.UDPAddr).IP.String() != u.epdg {
			t.Fatalf("SA localIP %v listener %v, want %s", u.sa.localIP, u.sa.lst, u.epdg)
		}
		if info, ok := srv.SAInfo(u.spiI); !ok || info.LocalAddr != u.epdg {
			t.Fatalf("SAInfo local_addr = %q, want %s", info.LocalAddr, u.epdg)
		}
	}

	// The CHILD SAs, installed the way IKE_AUTH does it (LocalIP = sa.localIP), with known IKE keys so the test
	// can speak for the UE.
	for _, u := range ues {
		sa := u.sa
		sa.mu.Lock()
		key := randomKey(t, encrAesCbc256.KeyLen())
		ik := randomKey(t, integSha256_128.KeyLen())
		sa.saKey.SK_ei, sa.saKey.SK_er, sa.saKey.SK_ai, sa.saKey.SK_ar = key, key, ik, ik
		sa.state, sa.mobikeEnabled = ikeStateEstablished, true
		sa.espProp = &childProposal{encr: encrAesCbc256, integ: integSha256_128}
		sa.localESPSPI, sa.peerESPSPI = u.inSPI, u.outSPI
		sa.sessionID = "s-" + u.paa
		addSess(srv.sessions, sa.sessionID, "00101000000000"+u.paa[len(u.paa)-1:], u.paa, u.spiI, session.StateActive)
		encrName, integName, trunc := childAlgNames(sa.espProp)
		ei, ii, eo, iOut := deriveChildSAKeys(sa.saKey, sa.nonceI, sa.nonceR, sa.espProp.encr.KeyLen(), sa.espProp.integKeyLen())
		_, localTS, _ := net.ParseCIDR("0.0.0.0/0")
		if err := xfrm.InstallChildSA(xfrm.ChildSAParams{
			LocalIP: sa.localIP, RemoteIP: sa.remoteAddr.IP, InboundSPI: sa.localESPSPI, OutboundSPI: sa.peerESPSPI,
			EncKeyIn: ei, IntKeyIn: ii, EncKeyOut: eo, IntKeyOut: iOut, EncAlgName: encrName, IntAlgName: integName,
			IntTruncBits: trunc, NATT: sa.natT, NATTSrcPort: nattPort, NATTDstPort: sa.remoteAddr.Port,
			LocalTS: localTS, RemoteTS: &net.IPNet{IP: net.ParseIP(u.paa).To4(), Mask: net.CIDRMask(32, 32)}, IfID: xfrm.IfID,
		}); err != nil {
			sa.mu.Unlock()
			t.Fatalf("install CHILD SA: %v", err)
		}
		sa.xfrmInstalled = true
		sa.mu.Unlock()
	}

	// UE 1 moves (MOBIKE): the answer and the return routability request come from UE 1's ePDG address, and the
	// migrated ESP SAs keep it.
	u := ues[0]
	env := &mobikeTestEnv{srv: srv, srvConn: u.sa.lst.conn500, ueOld: u.conn, ueNew: u.moved, sa: u.sa}
	pkt, hdr := env.ueMessage(t, 2, false, updateSAAddresses())
	env.deliver(t, u.moved, pkt, hdr)
	if resp, from := readFrom(t, u.moved); resp[19]&message.ResponseBitCheck == 0 || from.IP.String() != epdgA {
		t.Fatalf("UPDATE_SA_ADDRESSES answer from %v (flags %#x), want a response from %s", from, resp[19], epdgA)
	}
	rr, from := readFrom(t, u.moved)
	if from.IP.String() != epdgA {
		t.Fatalf("return routability request from %v, want %s", from, epdgA)
	}
	cookie, ok := respNotify(t, u.sa, rr, message.COOKIE2)
	if !ok {
		t.Fatal("return routability request carries no COOKIE2")
	}
	env.answer(t, u.moved, binary.BigEndian.Uint32(rr[20:24]), cookie)
	if !u.sa.remoteAddr.IP.Equal(net.ParseIP(ue1MovedIP)) {
		t.Fatalf("UE 1 not migrated: remote %v", u.sa.remoteAddr)
	}

	states, err := netlink.XfrmStateList(netlink.FAMILY_V4)
	if err != nil {
		t.Fatal(err)
	}
	want := map[int][2]string{ // SPI -> src, dst
		int(ues[0].inSPI): {ue1MovedIP, epdgA}, int(ues[0].outSPI): {epdgA, ue1MovedIP},
		int(ues[1].inSPI): {ue2IP, epdgB}, int(ues[1].outSPI): {epdgB, ue2IP},
	}
	if len(states) != len(want) {
		t.Fatalf("%d XFRM states, want %d", len(states), len(want))
	}
	for _, st := range states {
		w, ok := want[st.Spi]
		if !ok || st.Src.String() != w[0] || st.Dst.String() != w[1] {
			t.Fatalf("XFRM state SPI %#x %v -> %v, want %s -> %s", st.Spi, st.Src, st.Dst, w[0], w[1])
		}
	}
	pols, err := netlink.XfrmPolicyList(netlink.FAMILY_V4)
	if err != nil {
		t.Fatal(err)
	}
	for _, pol := range pols {
		for _, tm := range pol.Tmpls {
			local := tm.Dst
			if pol.Dir == netlink.XFRM_DIR_OUT {
				local = tm.Src
			}
			if s := local.String(); s != epdgA && s != epdgB {
				t.Fatalf("policy dir %v template %v -> %v: the ePDG end is not one of its SWu addresses", pol.Dir, tm.Src, tm.Dst)
			}
		}
	}

	// UE 2's DPD probe goes out from UE 2's ePDG address.
	ues[1].sa.mu.Lock()
	srv.sendDPDProbe(ues[1].sa)
	ues[1].sa.mu.Unlock()
	if _, from := readFrom(t, ues[1].conn); from.IP.String() != epdgB {
		t.Fatalf("DPD probe from %v, want %s", from, epdgB)
	}
}
