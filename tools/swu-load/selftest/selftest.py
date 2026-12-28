#!/usr/bin/env python3
"""Self-test: swu-load UEs against a strongSwan responder that plays the ePDG.

Proves: tunnels come up (inner IPv4 + P-CSCF), a responder-initiated IKE Delete
(plain, and with REACTIVATION_REQUESTED_CAUSE) is followed by re-establishment
and the reconnect time is reported, and the call-traffic generator sends.
All state is in a temp dir outside the repo; everything is removed at the end.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.realpath(__file__))
CLI = os.path.join(HERE, "..", "swu-load")
IMAGE = os.environ.get("SWU_LOAD_IMAGE", "swu-load:latest")
NUM = 3
WORK = tempfile.mkdtemp(prefix="swu-selftest-", dir="/var/tmp")
STATE = os.path.join(WORK, "state")
ENV = dict(os.environ, SWU_LOAD_STATE=STATE, SWU_LOAD_NETWORK="swu-selftest", SWU_LOAD_IMAGE=IMAGE,
           SELFTEST_DIR=WORK, SWU_IMAGE=IMAGE)
EPDG_FQDN = "epdg.selftest.example.org"
failures = []


def sh(*a, check=True, **kw):
    r = subprocess.run(a, env=ENV, capture_output=True, text=True, **kw)
    if check and r.returncode:
        raise SystemExit("FAILED: %s\n%s%s" % (" ".join(a), r.stdout, r.stderr))
    return r


def cli(*a, check=True):
    return sh(sys.executable, CLI, *a, check=check)


def ok(cond, msg):
    print(("PASS  " if cond else "FAIL  ") + msg)
    if not cond:
        failures.append(msg)


def status():
    return json.loads(cli("status", "--json", "--full-imsi").stdout)["ues"]


def wait(pred, what, timeout=90):
    end = time.time() + timeout
    while time.time() < end:
        st = status()
        if pred(st):
            return st
        time.sleep(1)
    print("TIMEOUT waiting for " + what)
    print(cli("status", check=False).stdout)
    for c in ("swu-selftest-responder", "swu-ue-01", "swu-ue-02"):
        print("---- logs " + c)
        print(sh("docker", "logs", "--tail", "40", c, check=False).stdout[-3000:])
        print(sh("docker", "logs", "--tail", "40", c, check=False).stderr[-1500:])
    return status()


def start_dns():
    """Answer A queries for EPDG_FQDN with the responder address, on the bridge gateway."""
    import socket
    import struct
    import threading
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("198.51.100.1", 53))

    def serve():
        while True:
            try:
                data, peer = sock.recvfrom(512)
            except OSError:
                return
            q = data[12:]
            end = q.index(b"\0") + 5
            resp = data[:2] + b"\x81\x80" + data[4:6] + b"\x00\x01\x00\x00\x00\x00" + q[:end]
            resp += b"\xc0\x0c\x00\x01\x00\x01" + struct.pack("!IH", 30, 4) + bytes([198, 51, 100, 2])
            sock.sendto(resp, peer)

    threading.Thread(target=serve, daemon=True).start()
    return sock


def gen_pki():
    ca_key, ca = os.path.join(WORK, "ca.key"), os.path.join(WORK, "ca.pem")
    key, csr, crt = (os.path.join(WORK, "srv." + e) for e in ("key", "csr", "pem"))
    ext = os.path.join(WORK, "ext.cnf")
    sh("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", ca_key)
    sh("openssl", "req", "-x509", "-new", "-key", ca_key, "-days", "2", "-subj", "/CN=swu-selftest-ca",
       "-addext", "basicConstraints=critical,CA:TRUE", "-out", ca)
    sh("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key)
    sh("openssl", "req", "-new", "-key", key, "-subj", "/CN=" + EPDG_FQDN, "-out", csr)
    with open(ext, "w") as f:
        f.write("subjectAltName=DNS:%s,DNS:ims\nextendedKeyUsage=serverAuth,1.3.6.1.5.5.7.3.17\n" % EPDG_FQDN)
    sh("openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial", "-days", "2",
       "-extfile", ext, "-out", crt)
    return ca, key, crt


def main():
    try:
        os.makedirs(os.path.join(WORK, "responder"), mode=0o700)
        ca, key, crt = gen_pki()
        subs = [{"imsi": "00101%010d" % (900000000 + i), "k": os.urandom(16).hex(), "opc": os.urandom(16).hex(),
                 "amf": "8000"} for i in range(1, NUM + 1)]
        sfile = os.path.join(WORK, "subs.json")
        with open(sfile, "w") as f:
            json.dump({"plmn": "00101", "apn": "ims", "subscribers": subs}, f)
        for fn in (ca, key, crt):
            shutil.copy(fn, os.path.join(WORK, "responder", os.path.basename(fn)))
        with open(os.path.join(WORK, "responder", "agent.json"), "w") as f:
            json.dump({"ca": "/state/ca.pem", "cert": "/state/srv.pem", "key": "/state/srv.key",
                       "subs": subs, "mcc": "001", "mnc": "001", "pcscf": "192.0.2.10",
                       "pool": "10.10.88.0/24", "epdg_id": EPDG_FQDN, "apn": "ims"}, f)
        sh("docker", "compose", "-f", os.path.join(HERE, "docker-compose.yml"), "up", "-d")
        time.sleep(3)
        cli("up", str(NUM), "--subscribers", sfile, "--ca", ca, "--epdg", "198.51.100.2",
            "--dpd", "5", "--dpd-timeout", "15", "--stagger", "0.2")

        st = wait(lambda s: len(s) == NUM and all(u["state"] == "up" for u in s), "all UEs up")
        ok(len(st) == NUM and all(u["state"] == "up" for u in st), "%d UEs established the tunnel" % NUM)
        ok(all(u["inner_ip"] and u["inner_ip"].startswith("10.10.88.") for u in st), "inner IPv4 assigned from the pool")
        ok(all(u["pcscf"] == ["192.0.2.10"] for u in st), "P-CSCF received in the configuration payload")
        print(cli("status").stdout)

        # a) plain IKE Delete from the responder
        cli("mark", "plain-delete")
        sh("docker", "exec", "swu-selftest-responder", "python3", "/usr/local/bin/swu-agent", "responder-delete")
        st = wait(lambda s: all(u["state"] == "up" and u["reconnects"] >= 1 for u in s), "re-establish after delete")
        rep = json.loads(cli("report", "--json").stdout)
        ok(rep["reestablished"] == NUM and "delete" in rep["by_cause"], "plain Delete: %d UEs re-established (cause delete)" % NUM)
        print(cli("report").stdout)

        # b) Delete with REACTIVATION_REQUESTED_CAUSE
        before = {u["ue"]: u["epdg"] for u in st}
        cli("mark", "reactivation")
        sh("docker", "exec", "swu-selftest-responder", "python3", "/usr/local/bin/swu-agent", "responder-delete", "--react")
        st = wait(lambda s: all(u["state"] == "up" and u["reconnects"] >= 2 for u in s), "re-establish after reactivation")
        rep = json.loads(cli("report", "--json").stdout)
        ok("reactivation" in rep["by_cause"] and rep["by_cause"]["reactivation"]["n"] == NUM,
           "Delete + REACTIVATION_REQUESTED_CAUSE detected and followed by re-establishment")
        ok({u["ue"]: u["epdg"] for u in st} == before, "UEs came back to the same ePDG address")
        if "reactivation" in rep["by_cause"]:
            ok(rep["by_cause"]["reactivation"]["p50"] < 5, "reactivation reconnect p50 %.2fs" % rep["by_cause"]["reactivation"]["p50"])
        print(cli("report").stdout)

        # c) silent loss of the ePDG (address gone, nothing answers): DPD detects it, UEs retry until it is back
        cli("mark", "dpd")
        sh("docker", "pause", "swu-selftest-responder")
        wait(lambda s: all(u["state"] != "up" for u in s), "DPD to detect the loss", 120)
        time.sleep(3)
        sh("docker", "unpause", "swu-selftest-responder")
        wait(lambda s: all(u["state"] == "up" for u in s), "re-establish after the outage", 120)
        rep = json.loads(cli("report", "--json").stdout)
        ok("dpd" in rep["by_cause"] and rep["by_cause"]["dpd"]["n"] == NUM,
           "silent loss: DPD failure detected, tunnels re-established (reconnect p50 %.1fs)" %
           (rep["by_cause"].get("dpd") or {"p50": 0})["p50"])
        print(cli("report").stdout)

        # d) per-UE assignment by DNS name (tiny DNS server on the bridge gateway)
        cli("down", "--purge")
        srv = start_dns()
        try:
            cli("up", "2", "--subscribers", sfile, "--ca", ca, "--epdg-name", EPDG_FQDN, "--dns", "198.51.100.1",
                "--dpd", "5", "--stagger", "0.2")
            st = wait(lambda s: len(s) == 2 and all(u["state"] == "up" for u in s), "UEs up via DNS")
            ok(len(st) == 2 and all(u["state"] == "up" and u["epdg"] == "198.51.100.2" for u in st),
               "ePDG address resolved from %s via --dns" % EPDG_FQDN)
        finally:
            srv.close()

        # e) call traffic
        cli("traffic", "--call", "1", "--kbps", "40")
        time.sleep(4)
        t = [u for u in status() if u["ue"] == 1][0]["traffic"]
        ok(t.get("on") and t.get("tx", 0) > 50, "call traffic running (%s packets sent)" % t.get("tx"))
        cli("traffic", "--stop")
    finally:
        keep = bool(os.environ.get("SWU_SELFTEST_KEEP"))
        if keep:
            print("kept: %s (state %s); remove with swu-load down --purge and docker compose down" % (WORK, STATE))
        else:
            cleanup()
    print("\nSELFTEST " + ("FAILED (%d)" % len(failures) if failures else "PASSED"))
    return 1 if failures else 0


def cleanup():
    cli("down", "--purge", check=False)
    sh("docker", "compose", "-f", os.path.join(HERE, "docker-compose.yml"), "down", "-v", check=False)
    sh("docker", "network", "rm", "swu-selftest", check=False)
    shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
