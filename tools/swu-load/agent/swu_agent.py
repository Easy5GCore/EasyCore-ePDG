#!/usr/bin/env python3
"""swu-agent: one synthetic Wi-Fi Calling UE (or the self-test responder).

Runs inside the swu-load container. It starts charon (strongSwan), keeps the
SWu tunnel up like a phone would and writes its state under /state:

  status.json   current state, refreshed every second
  events.jsonl  one line per drop / re-establishment (the host CLI reads it)
  control.json  written by the host CLI (traffic on/off)

Roles:  ue (default), responder, responder-delete.
"""
import json
import os
import random
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

STATE = os.environ.get("SWU_STATE", "/state")
CHARON = "/opt/ss/libexec/ipsec/charon"
LOGFILE = "/var/log/charon.log"
CONN = "ue"
CHILD = "ims"

STRONGSWAN_CONF = """charon {
    install_virtual_ip = yes
    retransmit_tries = %(tries)d
    retransmit_timeout = %(rto)s
    retransmit_base = %(base)s
    swu_reactivation = %(react)s
%(idr)s    filelog {
        charonlog {
            path = /var/log/charon.log
            default = 0
            ike = 1
            enc = 1
            cfg = 1
            knl = 0
            net = 0
            flush_line = yes
            ike_name = yes
        }
    }
    plugins {
%(plugins)s
    }
}
"""


def log(msg):
    sys.stdout.write("swu-agent: %s\n" % msg)
    sys.stdout.flush()


def jwrite(path, obj):
    tmp = "%s.%d.tmp" % (path, threading.get_ident())
    with open(tmp, "w") as f:
        json.dump(obj, f)
    os.replace(tmp, path)


def s(v):
    """vici values come back as bytes."""
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace")
    return v


def write_strongswan_conf(tries=4, rto="2.0", base="1.8", react="no", plugins="", apn=None):
    with open("/etc/strongswan.conf", "w") as f:
        f.write(STRONGSWAN_CONF % dict(tries=tries, rto=rto, base=base, react=react, plugins=plugins,
                                         idr=("    swu_idr = %s\n" % apn) if apn else ""))


def start_charon():
    open(LOGFILE, "w").close()
    proc = subprocess.Popen([CHARON], stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    proc.logfile = LOGFILE
    return proc


def follow(proc):
    """Yield charon log lines as they are written (the file logger flushes per line)."""
    with open(proc.logfile) as f:
        while proc.poll() is None:
            line = f.readline()
            if line:
                yield line
            else:
                time.sleep(0.02)


def vici_session(wait=20):
    import vici
    end = time.time() + wait
    while True:
        try:
            return vici.Session()
        except Exception:
            if time.time() > end:
                raise
            time.sleep(0.3)


# --------------------------------------------------------------------------
# UE role
# --------------------------------------------------------------------------
class UE:
    def __init__(self, cfg):
        self.cfg = cfg
        self.name = cfg["name"]
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.wake = threading.Event()
        self.state = "starting"
        self.since = time.time()
        self.epdg = None
        self.inner_ip = None
        self.pcscf = []
        self.reconnects = 0
        self.last_reconnect_s = None
        self.down_ts = None
        self.cause = None
        self.fail_count = 0
        self.attempts = 0
        self.next_delay = 0.0
        self.pin_addr = None  # reconnect to exactly this address (reactivation)
        self.last_addr = None
        self.flags = {"react": 0.0, "delete": 0.0, "giveup": 0.0}
        self.traffic = {"on": False, "kbps": 0, "dst": None, "tx": 0}
        self.charon = None
        self.sess = None

    # ---- state / events -------------------------------------------------
    def set_state(self, st):
        with self.lock:
            if st != self.state:
                self.state = st
                self.since = time.time()

    def event(self, **kw):
        kw.update(ts=round(time.time(), 3), ue=self.name)
        with open(os.path.join(STATE, "events.jsonl"), "a") as f:
            f.write(json.dumps(kw) + "\n")
        log("event %s" % json.dumps(kw))

    def write_status(self):
        with self.lock:
            now = time.time()
            outage = None
            if self.state in ("down", "connecting") and self.down_ts:
                outage = round(now - self.down_ts, 3)
            st = {
                "name": self.name, "imsi": self.cfg["imsi"], "state": self.state,
                "since": round(self.since, 3), "epdg": self.epdg, "inner_ip": self.inner_ip,
                "pcscf": self.pcscf, "reconnects": self.reconnects,
                "last_reconnect_s": self.last_reconnect_s, "outage_s": outage,
                "cause": self.cause, "failed_attempts": self.fail_count,
                "traffic": dict(self.traffic), "updated": round(now, 3),
            }
        jwrite(os.path.join(STATE, "status.json"), st)

    # ---- charon log parsing --------------------------------------------
    def log_reader(self):
        for line in follow(self.charon):
            sys.stdout.write(line)
            sys.stdout.flush()
            now = time.time()
            m = re.search(r"received P-CSCF server IP (\S+)", line)
            if m and m.group(1) not in self.pcscf:
                self.pcscf.append(m.group(1))
            # parsed INFORMATIONAL request N [ D N(40961) ]  (TS 24.302 7.2.4.2).
            # strongSwan knows type 40961 under the private name BEET_MODE and prints that.
            if "parsed INFORMATIONAL request" in line and re.search(r"N\((40961|BEET_MODE)\)", line):
                self.flags["react"] = now
            if "received DELETE for IKE_SA" in line:
                self.flags["delete"] = now
            if "giving up after" in line:
                self.flags["giveup"] = now

    # ---- vici events ----------------------------------------------------
    def vici_events(self):
        import vici
        sess = vici.Session()
        while not self.stop.is_set():
            try:
                for name, msg in sess.listen(["ike-updown"], timeout=1):
                    if self.stop.is_set():
                        return
                    if name is None:
                        continue
                    if s(msg.get("up")) != "yes":
                        self.on_ike_down()
            except Exception as e:  # noqa
                log("vici event loop: %s" % e)
                time.sleep(1)
                try:
                    sess = vici.Session()
                except Exception:
                    pass

    def on_ike_down(self):
        now = time.time()
        for _ in range(40):  # let the charon log reader catch up with the lines that explain the drop
            if max(self.flags["delete"], self.flags["giveup"]) > now - 5:
                time.sleep(0.03)
                break
            time.sleep(0.01)
        with self.lock:
            if self.state != "up":
                return
            if now - self.flags["react"] < 5:
                cause, delay, pin = "reactivation", 0.0, self.last_addr
            elif now - self.flags["delete"] < 5:
                cause, delay, pin = "delete", float(self.cfg.get("delete_delay", 1.0)), None
            elif now - self.flags["giveup"] < 5:
                cause, delay, pin = "dpd", 0.0, None
            else:
                cause, delay, pin = "lost", 0.0, None
            self.state = "down"
            self.since = now
            self.down_ts = now
            self.cause = cause
            self.next_delay = delay
            self.pin_addr = pin
            self.inner_ip = None
            addr = self.epdg
        self.event(ev="down", cause=cause, addr=addr)
        self.write_status()
        self.wake.set()

    # ---- address choice -------------------------------------------------
    def resolve(self):
        import dns.resolver
        r = dns.resolver.Resolver(configure=False)
        r.nameservers = [self.cfg["dns"]]
        r.lifetime = 3
        ans = r.resolve(self.cfg["epdg_name"], "A")
        return [a.address for a in ans]

    def pick_addr(self):
        if self.pin_addr:
            return self.pin_addr
        if self.cfg.get("epdg_name"):
            try:
                recs = self.resolve()
            except Exception as e:
                log("dns %s: %s" % (self.cfg["epdg_name"], e))
                recs = []
            if recs:
                if self.last_addr is None:  # first connect: spread the UEs
                    return recs[self.cfg.get("index", 0) % len(recs)]
                # like a phone: first answer, rotate to the next one after failures
                return recs[self.fail_count % len(recs)]
            if self.last_addr:
                return self.last_addr
            raise RuntimeError("no ePDG address (DNS failed)")
        addrs = self.cfg["addrs"]
        return addrs[self.fail_count % len(addrs)]

    # ---- connect --------------------------------------------------------
    def conn_cfg(self, addr):
        c = self.cfg
        return {CONN: {
            "version": "2",
            "local_addrs": ["0.0.0.0"],
            "remote_addrs": [addr],
            "vips": ["0.0.0.0"],
            "proposals": ["aes256-sha256-prfsha256-ecp256"],
            "dpd_delay": "%ds" % c.get("dpd", 15),
            "dpd_timeout": "%ds" % c.get("dpd_timeout", 30),
            "encap": "yes",
            "fragmentation": "yes",
            "mobike": "no",
            "unique": "no",
            "rekey_time": "0s",
            "reauth_time": "0s",
            "local": {"auth": "eap-aka", "id": c["idi"], "eap_id": c["idi"]},
            # The UE always offers EAP-only authentication (RFC 5998); an ePDG that takes it authenticates with the
            # EAP MSK instead of its certificate, so the remote round must allow it (--epdg-auth eap, the default).
            "remote": {"auth": c.get("epdg_auth", "eap")},
            "children": {CHILD: {
                "esp_proposals": ["aes256-sha256-ecp256", "aes256-sha256"],
                "local_ts": ["dynamic"], "remote_ts": ["0.0.0.0/0"],
                "mode": "tunnel", "start_action": "none", "dpd_action": "none",
                "rekey_time": "1h", "close_action": "none",
            }},
        }}

    def connect(self, addr):
        import vici
        self.attempts += 1
        self.set_state("connecting")
        self.epdg = addr
        self.pcscf = []
        t0 = time.time()
        self.write_status()
        sess = self.sess
        try:
            sess.load_conn(self.conn_cfg(addr))
            for _ in sess.initiate({"ike": CONN, "child": CHILD, "timeout": 120000}):
                pass
        except Exception as e:
            self.fail_count += 1
            log("initiate to %s failed: %s" % (addr, e))
            self.event(ev="fail", addr=addr, err=str(e)[:120])
            try:
                list(sess.terminate({"ike": CONN, "force": "yes", "timeout": 3000}))
            except Exception:
                pass
            self.pin_addr = None
            self.next_delay = min(2.0 * (2 ** min(self.fail_count - 1, 4)), 30.0) * random.uniform(0.9, 1.1)
            self.set_state("down")
            if self.down_ts is None:
                self.down_ts = t0
            return False
        ip = self.read_vip(sess)
        for _ in range(10):  # the P-CSCF line comes from the charon log
            if self.pcscf:
                break
            time.sleep(0.05)
        now = time.time()
        with self.lock:
            first = self.down_ts is None
            dur = round(now - (self.down_ts or t0), 3)
            self.inner_ip = ip
            self.last_addr = addr
            self.state = "up"
            self.since = now
            cause = self.cause
            self.fail_count = 0
            if not first:
                self.reconnects += 1
                self.last_reconnect_s = dur
            self.down_ts = None
        if first:
            self.event(ev="up", initial=True, addr=addr, ip=ip, pcscf=self.pcscf, connect_s=dur)
        else:
            self.event(ev="up", initial=False, addr=addr, ip=ip, pcscf=self.pcscf,
                       reconnect_s=dur, cause=cause)
        self.write_status()
        return True

    def read_vip(self, sess):
        try:
            for sa in sess.list_sas({"ike": CONN}):
                for _, body in sa.items():
                    vips = body.get("local-vips") or []
                    if vips:
                        return s(vips[0])
        except Exception as e:
            log("list-sas: %s" % e)
        return None

    # ---- traffic --------------------------------------------------------
    def traffic_loop(self):
        sock = None
        bound = None
        seq = 0
        ssrc = random.getrandbits(32)
        nxt = time.time()
        ctl_path = os.path.join(STATE, "control.json")
        ctl_mtime = 0
        want = {}
        while not self.stop.is_set():
            try:
                m = os.path.getmtime(ctl_path)
                if m != ctl_mtime:
                    ctl_mtime = m
                    with open(ctl_path) as f:
                        want = json.load(f).get("traffic") or {}
            except Exception:
                pass
            on = bool(want.get("on")) and self.state == "up" and self.inner_ip
            dst = want.get("dst") or (self.pcscf[0] if self.pcscf else None)
            if not on or not dst:
                with self.lock:
                    self.traffic.update(on=False, kbps=want.get("kbps", 0), dst=dst)
                if sock:
                    sock.close()
                    sock = None
                time.sleep(0.5)
                nxt = time.time()
                continue
            if sock is None or bound != self.inner_ip:
                if sock:
                    sock.close()
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    sock.bind((self.inner_ip, 0))
                except OSError as e:
                    log("traffic bind: %s" % e)
                    sock = None
                    time.sleep(0.5)
                    continue
                bound = self.inner_ip
            kbps = float(want.get("kbps") or 40)
            size = max(12, int(round(kbps * 1000 / 8 / 50)))  # 50 packets/s, RTP-like cadence
            hdr = struct.pack("!BBHII", 0x80, 0, seq & 0xFFFF, (seq * 160) & 0xFFFFFFFF, ssrc)
            try:
                sock.sendto(hdr + b"\x00" * (size - 12), (dst, 40000))
                with self.lock:
                    self.traffic.update(on=True, kbps=kbps, dst=dst, tx=self.traffic["tx"] + 1)
            except OSError:
                pass
            seq += 1
            nxt += 0.02
            d = nxt - time.time()
            if d > 0:
                time.sleep(d)
            else:
                nxt = time.time()

    # ---- main -----------------------------------------------------------
    def run(self):
        c = self.cfg
        plugins = ""
        write_strongswan_conf(tries=c.get("retransmit_tries", 4), rto=c.get("retransmit_timeout", "2.0"),
                              base=c.get("retransmit_base", "1.8"), apn=c["apn"])
        self.charon = start_charon()
        threading.Thread(target=self.log_reader, daemon=True).start()
        self.sess = vici_session()
        with open(c["ca"], "rb") as f:
            self.sess.load_cert({"type": "X509", "flag": "CA", "data": f.read()})
        self.sess.load_shared({"id": "ue-aka", "type": "EAP", "owners": [c["idi"]],
                               "data": bytes.fromhex(c["k"] + c["opc"])})
        threading.Thread(target=self.vici_events, daemon=True).start()
        threading.Thread(target=self.traffic_loop, daemon=True).start()
        threading.Thread(target=self.status_loop, daemon=True).start()
        self.set_state("connecting")
        # small per-UE stagger so many UEs do not hit the ePDG in the same millisecond
        time.sleep(c.get("stagger", 0))
        while not self.stop.is_set():
            if self.state in ("up",):
                self.wake.wait(0.5)
                self.wake.clear()
                continue
            if self.next_delay > 0:
                self.stop.wait(self.next_delay)
                self.next_delay = 0
            if self.stop.is_set():
                break
            try:
                addr = self.pick_addr()
            except Exception as e:
                log(str(e))
                self.fail_count += 1
                self.stop.wait(2)
                continue
            self.pin_addr = None
            self.connect(addr)
        self.shutdown()

    def status_loop(self):
        while not self.stop.is_set():
            self.write_status()
            time.sleep(1)

    def shutdown(self):
        self.set_state("stopped")
        self.write_status()
        try:
            list(self.sess.terminate({"ike": CONN, "force": "no", "timeout": 5000}))
        except Exception:
            pass
        self.charon.terminate()


# --------------------------------------------------------------------------
# Responder role (self-test only): an ePDG-like strongSwan responder
# --------------------------------------------------------------------------
def run_responder(cfg):
    write_strongswan_conf(plugins="        attr {\n            p-cscf = %s\n        }" % cfg["pcscf"])
    charon = start_charon()
    threading.Thread(target=lambda: [sys.stdout.write(l) or sys.stdout.flush() for l in follow(charon)],
                     daemon=True).start()
    sess = vici_session()
    with open(cfg["ca"], "rb") as f:
        sess.load_cert({"type": "X509", "flag": "CA", "data": f.read()})
    with open(cfg["cert"], "rb") as f:
        sess.load_cert({"type": "X509", "data": f.read()})
    with open(cfg["key"], "rb") as f:
        sess.load_key({"type": "any", "data": f.read()})
    for i, u in enumerate(cfg["subs"]):
        ident = "0%s@nai.epc.mnc%s.mcc%s.3gppnetwork.org" % (u["imsi"], cfg["mnc"], cfg["mcc"])
        sess.load_shared({"id": "sub%d" % i, "type": "EAP", "owners": [ident, ident[1:]],
                          "data": bytes.fromhex(u["k"] + u["opc"])})
    sess.load_pool({"uepool": {"addrs": cfg["pool"]}})
    sess.load_conn({"epdg": {
        "version": "2", "local_addrs": ["0.0.0.0"], "pools": ["uepool"],
        "proposals": ["aes256-sha256-prfsha256-ecp256"], "unique": "replace",
        "dpd_delay": "10s", "send_certreq": "no", "encap": "yes",
        "local": {"auth": "pubkey", "id": cfg["apn"]},  # stock strongSwan answers with the IDr it was asked for (the APN)
        "remote": {"auth": "eap-aka", "eap_id": "%any"},
        "children": {"ims": {"esp_proposals": ["aes256-sha256-ecp256", "aes256-sha256"],
                             "local_ts": ["0.0.0.0/0"], "mode": "tunnel"}},
    }})
    log("responder ready")
    signal.signal(signal.SIGTERM, lambda *a: (charon.terminate(), sys.exit(0)))
    while True:
        time.sleep(1)


def responder_delete(react):
    """Responder-initiated IKE Delete of every UE SA (optionally with REACTIVATION_REQUESTED_CAUSE)."""
    with open(os.path.join(STATE, "agent.json")) as f:
        cfg = json.load(f)
    write_strongswan_conf(react="yes" if react else "no",
                          plugins="        attr {\n            p-cscf = %s\n        }" % cfg["pcscf"])
    sess = vici_session(3)
    sess.reload_settings()
    n = 0
    sas = list(sess.list_sas())
    for sa in sas:
        for name, body in sa.items():
            list(sess.terminate({"ike-id": s(body["uniqueid"]), "timeout": 5000}))
            n += 1
    log("terminated %d IKE_SA (reactivation=%s)" % (n, react))


def main():
    role = sys.argv[1] if len(sys.argv) > 1 else "ue"
    if role == "responder-delete":
        return responder_delete("--react" in sys.argv)
    with open(os.path.join(STATE, "agent.json")) as f:
        cfg = json.load(f)
    if role == "responder":
        return run_responder(cfg)
    ue = UE(cfg)

    def term(*a):
        ue.stop.set()
        ue.wake.set()

    signal.signal(signal.SIGTERM, term)
    signal.signal(signal.SIGINT, term)
    ue.run()


if __name__ == "__main__":
    main()
