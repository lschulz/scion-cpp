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
import os
import subprocess
import time
import unittest
from pathlib import Path
from subprocess import DEVNULL, PIPE, STDOUT


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Runs Scitra-TUN intra-AS test")
    parser.add_argument("-s", "--scion", type=Path, default=Path.home() / "scionproto-scion",
        help="Absolute path to local copy of scionproto/scion from which to run the test network")
    parser.add_argument("-b", "--build", type=Path, default="build",
        help="Path to CMake build directory")
    parser.add_argument("--use-existing", action='store_true',
        help="Use existing test fixture")
    return parser.parse_args()


def setUpNetwork(args):
    """
    Sets up a virtual network and runs local SCION infrastructure in it.
    """
    if args.use_existing:
        return
    print("Set up network namespaces and links")
    subprocess.run(["sudo", str(Path(__file__).with_name("setup.sh"))], check=True)
    print("Starting local topology")
    subprocess.run([str(Path(__file__).with_name("run_scion.sh"))],
        env={"SCION_ROOT": args.scion, **os.environ}, check=True)
    print("Wait for beacons")
    time.sleep(5)


def tearDownNetwork(args):
    """
    Stops SCION and removes the virtual network.
    """
    if args.use_existing:
        return
    print("Stopping local topology")
    subprocess.run([str(Path(__file__).with_name("stop_scion.sh"))],
        env={"SCION_ROOT": args.scion, **os.environ}, check=True)
    print("Remove links and namespaces")
    res = subprocess.run(["sudo", str(Path(__file__).with_name("teardown.sh"))],
        stdout=PIPE, stderr=STDOUT)
    if res.returncode != 0:
        print("Error during teardown")
        print(res.stdout.decode(), end="")
        print("End of error messages")


class ScitraBase:
    """Base for tests that require Scitra-TUN to be running"""
    def __init__(self, methodName, build_dir):
        super().__init__(methodName)
        self.scitra_tun = Path(build_dir) / "scitra/Debug/scitra-tun-d"

    def setUp(self, **args):
        self.scitra_inst0 = subprocess.Popen([
            "sudo", "ip", "netns", "exec", "host0",
            self.scitra_tun, "-x", "-a", "fd00:10fc::2/64", "-t", "fd00::2",
            "-d", "[fd00:10fc::1]:30255", "--scmp", "-p", "5201", "-l", "debug",
            "-T", str(args.get("threads", 1)), "-q", str(args.get("queues", 1))
        ], stdout=PIPE, stderr=STDOUT)
        self.scitra_inst1 = subprocess.Popen([
            "sudo", "ip", "netns", "exec", "host1",
            self.scitra_tun, "-x", "-a", "fd00:10fc::3/64", "-t", "fd00::3",
            "-d", "[fd00:10fc::1]:30255", "--scmp", "-p", "5201", "-l", "debug",
            "-T", str(args.get("threads", 1)), "-q", str(args.get("queues", 1))
        ], stdout=PIPE, stderr=STDOUT)
        time.sleep(0.5)

    def tearDown(self):
        self.scitra_inst0.terminate()
        self.scitra_inst1.terminate()
        self.scitra_inst0.communicate()
        self.scitra_inst1.communicate()


class Ping(ScitraBase, unittest.TestCase):
    def __init__(self, methodName, build_dir="build"):
        super().__init__(methodName, build_dir)

    def setUp(self, **args):
        super().setUp(threads=1, queues=1)

    def test_ping(self):
        """Test ICMP ping"""
        res = subprocess.run([
            "sudo", "ip", "netns", "exec", "host0",
            "ping", "fc00:10fc::3", "-pABCD", "-e52651", "-W1", "-c2"
        ], stdout=PIPE, stderr=STDOUT)
        self.assertEqual(res.returncode, 0)
        self.assertIn("2 packets transmitted, 2 received", res.stdout.decode())
        res = subprocess.run([
            "sudo", "ip", "netns", "exec", "host1",
            "ping", "fc00:10fc::2", "-pABCD", "-e52651", "-W1", "-c2"
        ], stdout=PIPE, stderr=STDOUT)
        self.assertEqual(res.returncode, 0)
        self.assertIn("2 packets transmitted, 2 received", res.stdout.decode())


class Iperf3(ScitraBase, unittest.TestCase):
    def __init__(self, methodName, build_dir="build"):
        super().__init__(methodName, build_dir)
        self.command = "iperf3"

    def setUp(self, **args):
        super().setUp(threads=4, queues=4)
        self.server = subprocess.Popen([
            "sudo", "ip", "netns", "exec", "host1",
            self.command, "-s", "-B", "fd00::3"
        ], stdout=DEVNULL, stderr=DEVNULL)

    def tearDown(self):
        self.server.terminate()
        self.server.wait()
        super().tearDown()

    def test_iperf3(self):
        """Test iperf3 UDP"""
        client = subprocess.run([
            "sudo", "ip", "netns", "exec", "host0",
            self.command, "-c", "fc00:10fc::3", "-R", "-u", "-b", "100M",
            "-t", "5", "-J"
        ], stdout=PIPE, stderr=DEVNULL, check=True, timeout=10)
        res = json.loads(client.stdout.decode())
        recv_rate = float(res["end"]["sum_received"]["bits_per_second"])
        self.assertGreater(recv_rate, 80e6) # > 80 Mbit/s


def suite(build_dir):
    suite = unittest.TestSuite()
    suite.addTest(Ping("test_ping", build_dir))
    suite.addTest(Iperf3("test_iperf3", build_dir))
    return suite


if __name__ == "__main__":
    args = parse_arguments()
    if not args.scion.exists():
        print(f"Directory {args.scion} does not exist")
        exit(1)
    if not args.build.exists():
        print("Build directory not found (override with --build)")
        exit(1)
    runner = unittest.TextTestRunner()
    setUpNetwork(args)
    try:
        ret = not runner.run(suite(args.build)).wasSuccessful()
    finally:
        tearDownNetwork(args)
    exit(ret)
