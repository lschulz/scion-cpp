Scitra-TUN Intra-AS Benchmark Harness
=====================================

This topology connects two network namespace to the same AS through a bridge. It is useful for
measuring the performance of Scitra-TUN without any influence from the border routers. The SCION
SCION control service only runs to provide a control plane interface to Scitra-TUN. Its paths are
not used.

```
                    +--------+
+-------+           |        |
| host0 |<-veth0:1->|        |     +--------+
+-------+           |        |     | SCION  |
                    | Bridge |<--->| Border |
+-------+           |        |     | Router |
| host1 |<-veth2:3->|        |     +--------+
+-------+           |        |
                    +--------+
\___________________________________________/
                  AS 1-64512
```
* SCION border routers and control services are running in the default namespace.
* The underlay is UDP/IPv6.
* Uses underlay prefix translation to make intra-AS SCION routing work with IPv6.

## Test Procedure ##

### Step 1: Set up the network ###

```bash
sudo ./setup.sh
./run_scion.sh
```

### Step 2: Run Scitra-TUN ###

Increase `net.core.rmem_max`.
```bash
sudo sysctl -w net.core.rmem_max=8388608 # 8 MiB
```

Benchmark script:
```bash
sudo ./benchmark.py ../../../build/scitra/Release/scitra-tun
```

Run Scitra-TUN in both namespaces.

Host 0:
```bash
sudo ip netns exec host0 sudo -u $USER bash
build/scitra/Release/scitra-tun -x -a fd00:10fc::2/64 -t fd00::2 -d [fd00:10fc::1]:30255 \
    --scmp -p 5201 -l debug
```

Host 1:
```bash
sudo ip netns exec host1 sudo -u $USER bash
build/scitra/Release/scitra-tun -x -a fd00:10fc::3/64 -t fd00::3 -d [fd00:10fc::1]:30255 \
    --scmp -p 5201 -l debug
```

### Step 3: Benchmark ###

iperf3 server in `host1`:
```bash
iperf3 -s -B fd00::3
```

iperf3 client in `host0`:
```bash
iperf3 -c fc00:10fc::3 -R
iperf3 -c fc00:10fc::3 -R -u -b 1.3G
```

Simulate network latency:
```bash
# Set netem qdisc
sudo tc qdisc add dev veth1 root handle 1: netem delay 10ms
sudo tc qdisc add dev veth3 root handle 1: netem delay 10ms
# Change delay
sudo tc qdisc change dev veth1 handle 1: netem delay 20ms limit 2000
sudo tc qdisc change dev veth3 handle 1: netem delay 20ms limit 2000
```

### Step 4: Teardown ###

```bash
./stop_scion.sh
sudo ./teardown.sh
```
