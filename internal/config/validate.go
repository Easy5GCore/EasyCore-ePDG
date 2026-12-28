package config

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

func (c *Config) Validate() error {
	var errs []error
	require(&errs, c.EPDG.Name, "epdg.name")
	require(&errs, c.EPDG.Realm, "epdg.realm")
	require(&errs, c.EPDG.MCC, "epdg.mcc")
	require(&errs, c.EPDG.MNC, "epdg.mnc")
	if c.EPDG.MNCLength != 2 && c.EPDG.MNCLength != 3 {
		errs = append(errs, fmt.Errorf("epdg.mnc_length must be 2 or 3"))
	}
	switch c.Logging.Level {
	case "debug", "info", "warn", "warning", "error":
	default:
		errs = append(errs, fmt.Errorf("logging.level must be one of debug, info, warn, error"))
	}

	requireIP(&errs, c.SWM.LocalAddr, "swm.local_addr")
	requireIP(&errs, c.SWM.PeerAddr, "swm.peer_addr")
	requirePort(&errs, c.SWM.PeerPort, "swm.peer_port")
	switch strings.ToLower(c.SWM.Proto) {
	case "tcp", "sctp":
	default:
		errs = append(errs, fmt.Errorf("swm.proto must be tcp or sctp"))
	}
	if c.SWM.WatchdogIntervalSeconds <= 0 {
		errs = append(errs, fmt.Errorf("swm.watchdog_interval_seconds must be greater than 0"))
	}
	if c.SWM.WatchdogTimeoutSeconds <= 0 {
		errs = append(errs, fmt.Errorf("swm.watchdog_timeout_seconds must be greater than 0"))
	}
	require(&errs, c.SWM.OriginHost, "swm.origin_host")
	require(&errs, c.SWM.OriginRealm, "swm.origin_realm")
	require(&errs, c.SWM.DestinationRealm, "swm.destination_realm")

	requireIP(&errs, c.GTP.LocalGTPC, "gtp.local_gtpc")
	requireIP(&errs, c.GTP.LocalGTPU, "gtp.local_gtpu")
	requirePort(&errs, c.GTP.LocalPort, "gtp.local_port")
	requireIP(&errs, c.GTP.PGWGTPC, "gtp.pgw_gtpc")
	if c.GTP.MTU < 576 || c.GTP.MTU > 9000 {
		errs = append(errs, fmt.Errorf("gtp.mtu must be between 576 and 9000"))
	}

	if c.GTP.HoldAddress != "" {
		requireIP(&errs, c.GTP.HoldAddress, "gtp.hold_address")
	}
	if _, err := ParseNodes(c.EPDG.Nodes); err != nil {
		errs = append(errs, err)
	}
	seen := map[string]bool{}
	for _, a := range c.IKEv2.ListenAddrs {
		ip := net.ParseIP(a)
		if ip == nil {
			errs = append(errs, fmt.Errorf("ikev2.listen_addrs: %q is not an IP address", a))
			continue
		}
		if seen[ip.String()] {
			errs = append(errs, fmt.Errorf("ikev2.listen_addrs: %s is listed twice", a))
		}
		seen[ip.String()] = true
	}

	require(&errs, c.APN.Default, "apn.default")

	if c.Shutdown.TimeoutSeconds <= 0 {
		errs = append(errs, fmt.Errorf("shutdown.timeout_seconds must be greater than 0"))
	}
	switch c.GTP.BPF.XDPAttachMode {
	case "generic", "native", "offload":
	default:
		errs = append(errs, fmt.Errorf("bpf.xdp_attach_mode must be generic, native, or offload"))
	}
	if c.GTP.BPF.MapMaxEntries <= 0 {
		errs = append(errs, fmt.Errorf("bpf.map_max_entries must be greater than 0"))
	}
	require(&errs, c.GTP.BPF.XDPInterface, "bpf.xdp_interface")

	if c.API.Enabled {
		requireIP(&errs, c.API.ListenAddress, "api.listen_address")
		requirePort(&errs, c.API.ListenPort, "api.listen_port")
		if c.API.EventsRing < 100 || c.API.EventsRing > 5000000 {
			errs = append(errs, fmt.Errorf("api.events_ring must be between 100 and 5000000"))
		}
		if c.API.LegacyListenAddress != "" {
			requireIP(&errs, c.API.LegacyListenAddress, "api.legacy_listen_address")
		}
	}

	return errors.Join(errs...)
}

func require(errs *[]error, value, name string) {
	if value == "" {
		*errs = append(*errs, fmt.Errorf("%s is required", name))
	}
}

func requireIP(errs *[]error, value, name string) {
	require(errs, value, name)
	if value != "" && net.ParseIP(value) == nil {
		*errs = append(*errs, fmt.Errorf("%s must be an IP address", name))
	}
}

func requirePort(errs *[]error, value int, name string) {
	if value <= 0 || value > 65535 {
		*errs = append(*errs, fmt.Errorf("%s must be between 1 and 65535", name))
	}
}
