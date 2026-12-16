"""Direct TCP control for the two private LANs in run_isolated.sh."""

import json
import socket
import socketserver
import subprocess
import sys
import time
from contextlib import closing

HOST = "10.194.1.10"
OLD = "10.194.1.30"
NEW = "10.194.2.30"
ECHO = (HOST, 47622)
PAYLOAD = bytes(range(256)) * 32


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(20)
        try:
            while chunk := self.request.recv(8192):
                self.request.sendall(chunk)
        except OSError:
            return


def run(*args):
    return subprocess.check_output(args, text=True)


def exchange(sock):
    sock.sendall(PAYLOAD)
    with closing(sock.makefile("rb")) as source:
        if source.read(len(PAYLOAD)) != PAYLOAD:
            raise RuntimeError("direct TCP payload mismatch")


def route(gateway):
    run("ip", "route", "replace", HOST + "/32", "via", gateway, "src", NEW)


def switch_path(profile):
    link = json.loads(run("ip", "-j", "route", "get", "10.194.2.10"))[0]["dev"]
    run("ip", "link", "set", "dev", link, "mtu", "1280")
    if json.loads(run("ip", "-j", "link", "show", "dev", link))[0]["mtu"] != 1280:
        raise RuntimeError("mobile MTU was not applied")
    print("Mobile MTU 1280 verified")
    # Some rootless kernels lack sch_netem. Always test MTU and route loss.
    delay, jitter, rate = {
        "mobile": ("90ms", "20ms", "512kbit"),
        "slow": ("300ms", "50ms", "128kbit"),
    }[profile]
    shape = subprocess.run(
        ["tc", "qdisc", "replace", "dev", link, "root", "netem",
         "limit", "32", "delay", delay, jitter, "rate", rate],
        capture_output=True, check=profile == "slow",
    )
    if shape.returncode:
        print("Kernel netem unavailable, skipped uplink delay and rate shaping")
    else:
        applied = run("tc", "qdisc", "show", "dev", link).lower()
        if not all(token in applied for token in ("netem", delay, jitter, rate, "limit 32")):
            raise RuntimeError("mobile traffic settings were not applied")
        print(f"Verified uplink delay {delay} +/- {jitter}, rate {rate} and queue limit 32")

    with socket.create_connection(ECHO, timeout=2) as old:
        if old.getsockname()[0] != OLD:
            raise RuntimeError("unexpected initial TCP source")
        exchange(old)
        # Both interfaces stay up. The old source loses its path and the
        # new one temporarily has no working next hop (VPN transition).
        run("ip", "rule", "add", "priority", "100", "from", OLD, "to", HOST, "blackhole")
        route("10.194.2.254")
        start = time.monotonic()
        try:
            with socket.create_connection(ECHO, timeout=0.6):
                raise RuntimeError("unexpected direct connection during outage")
        except TimeoutError:
            print(f"Direct TCP dial timed out during outage in {time.monotonic()-start:.3f}s")

        # Restore the route only once the real peer is trying to dial.
        # This exercises a SYN already in flight on the unusable route.
        while time.monotonic() - start < 10:
            pending = run("ss", "-tnH", "state", "syn-sent", "dport", "=", ":47621")
            if NEW + ":" in pending:
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("no pending mesh TCP dial from the mobile address")
        print(f"Mesh TCP dial pending after {time.monotonic()-start:.3f}s")
        route("10.194.2.10")
        restored = time.monotonic()
        with socket.create_connection(ECHO, timeout=2) as fresh:
            if fresh.getsockname()[0] != NEW:
                raise RuntimeError("new TCP connection used the retired address")
            connected = time.monotonic()
            exchange(fresh)
            print(f"Direct TCP redial {connected-restored:.3f}s, "
                  f"8 KiB echo {time.monotonic()-restored:.3f}s from route restoration")
        old.settimeout(0.5)
        try:
            old.sendall(b"x")
            print("Old TCP socket still accepted a local write")
            if old.recv(1):
                raise RuntimeError("old TCP path still works despite source policy")
            print("Old direct TCP socket closed")
        except TimeoutError:
            print("No reply on the old socket within 500 ms")
        except OSError:
            print("Old direct TCP socket reported a transport error")


if __name__ == "__main__":
    if sys.argv[1:] == ["server"]:
        with socketserver.ThreadingTCPServer(ECHO, Echo) as server:
            server.serve_forever()
    elif sys.argv[1:2] == ["switch"]:
        switch_path(sys.argv[2])
    else:
        sys.exit("expected server or switch")
