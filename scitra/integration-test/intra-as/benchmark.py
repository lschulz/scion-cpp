#!/bin/env python3
# Copyright (c) 2024-2026 Lars-Christian Schulz
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

import argparse
import json
import subprocess
import time
from pathlib import Path
from subprocess import DEVNULL, PIPE, STDOUT


def parse_arguments():
    parser = argparse.ArgumentParser(description="Scitra-TUN intra-AS benchmark")
    parser.add_argument("scitra", type=Path, help="Path to Scitra-TUN binary")
    parser.add_argument("-b", "--udp-bw", type=float, default=2.0e9,
        help="UDP send bandwidth per stream (default: 2.0e9 / 2.0 Gbit/s)")
    return parser.parse_args()


class ScitraTUN:
    def __init__(self, binary):
        self.binary = binary

    def start(self, threads=1, queues=1):
        self.host0_scitra = subprocess.Popen([
            "ip", "netns", "exec", "host0",
            self.binary, "-x", "-a", "fd00:10fc::2/64", "-t", "fd00::2",
            "-d", "[fd00:10fc::1]:30255", "--scmp", "-p", "5201",
            "-T", str(threads), "-q", str(queues)
        ], stdout=PIPE, stderr=STDOUT)
        time.sleep(0.5)
        if self.host0_scitra.poll():
            print(self.host0_scitra.stdout.read().decode(), end="")
            raise ChildProcessError()

        self.host1_scitra = subprocess.Popen([
            "ip", "netns", "exec", "host1",
            self.binary, "-x", "-a", "fd00:10fc::3/64", "-t", "fd00::3",
            "-d", "[fd00:10fc::1]:30255", "--scmp", "-p", "5201",
            "-T", str(threads), "-q", str(queues)
        ], stdout=PIPE, stderr=STDOUT)
        time.sleep(0.5)
        if self.host1_scitra.poll():
            self.host0_scitra.terminate()
            print(self.host1_scitra.stdout.read().decode(), end="")
            raise ChildProcessError()

    def stop(self):
        self.host0_scitra.terminate()
        self.host1_scitra.terminate()
        self.host0_scitra.communicate()
        self.host1_scitra.communicate()


def benchmark_udp(bw=1e9, parallel=1):
    host0_client = subprocess.run([
        "ip", "netns", "exec", "host0",
        "iperf3", "-c", "fc00:10fc::3", "-R", "-O2", "-t10", "-u",
        "-b", str(int(bw)), "-P", str(parallel), "-i60", "-J"
    ], stdout=PIPE, stderr=DEVNULL, check=True, timeout=30)
    res = json.loads(host0_client.stdout.decode())
    rcvd = res["end"]["sum_received"]
    bps = rcvd["bits_per_second"]
    pps = (rcvd["packets"] - rcvd["lost_packets"]) / rcvd["seconds"]
    return (bps, pps)


def benchmark_tcp(parallel=1):
    host0_client = subprocess.run([
        "ip", "netns", "exec", "host0",
        "iperf3", "-c", "fc00:10fc::3", "-R", "-O2", "-t10", "-P", str(parallel),
        "-i60", "-J"
    ], stdout=PIPE, stderr=DEVNULL, check=True, timeout=30)
    res = json.loads(host0_client.stdout.decode())
    return res["end"]["sum_received"]["bits_per_second"]


def fmt(x, unit):
    if x > 1e9:
        return f"{1e-9*x:.2f} G{unit}"
    elif x > 1e6:
        return f"{1e-6*x:.2f} M{unit}"
    elif x > 1e3:
        return f"{1e-3*x:.2f} k{unit}"
    else:
        return f"{x:.2f} {unit}"


if __name__ == "__main__":
    args = parse_arguments()

    print("| t,q | P | TCP bandwidth | UDP bandwidth |  UDP pkts/sec |")
    print("|-----|---|---------------|---------------|---------------|")

    scitra = ScitraTUN(args.scitra)
    for n in [1, 2, 3, 4, 6]:
        scitra.start(threads=n, queues=n)
        host1_server = subprocess.Popen([
            "ip", "netns", "exec", "host1", "iperf3", "-s", "-B", "fd00::3"],
            stdout=DEVNULL, stderr=DEVNULL)
        try:
            for p in [1, 2, 4, 8]:
                if (n+2) < p:
                    continue
                time.sleep(1)
                udp_bps, udp_pps = benchmark_udp(bw=args.udp_bw, parallel=p)
                time.sleep(1)
                tcp_bps = benchmark_tcp(parallel=p)
                print(f"|  {n}  | {p} | {fmt(tcp_bps, "bps"):>13} | {fmt(udp_bps, "bps"):>13} | {fmt(udp_pps, "pps"):>13} |")

        finally:
            scitra.stop()
            host1_server.terminate()
