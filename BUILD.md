# Building and running the SDN firewall

This project is two Python programs, so there is no compile step. "Building" it
means giving it the Linux runtime it needs: **Mininet** (network emulator) and
**Ryu** (OpenFlow controller).

| File | Role |
| --- | --- |
| `firewall.py` | Ryu application: default-deny policy, proactive drop/allow flows, ARP guard, MAC learning |
| `sdn_topology.py` | Mininet topology: `h1` -- `s1` -- `h2`, with a remote controller on `127.0.0.1:6633` |
| `Dockerfile` | Linux image with Mininet, Open vSwitch and Ryu |
| `demo.sh` | Starts the controller on loopback, boots the topology, runs the tests, dumps the flow table |
| `run.sh` / `Run Demo.bat` | One-command launchers (WSL2/Linux and Windows) |
| `run.ps1` | Docker Desktop launcher |
| `tools/install_ryu.sh` | Creates an isolated `.venv` and installs Ryu 4.34 correctly |
| `tools/patch_ryu_wsgi.py` | Patches Ryu 4.34 for modern eventlet (run automatically) |
| `tests/test_firewall_logic.py` | Offline unit tests for the policy and flow installation (no Linux needed) |

## Why this cannot run natively on Windows

Mininet is not a simulator in userspace. It builds real network namespaces,
`veth` pairs, and an Open vSwitch datapath, which requires a Linux kernel and
root. Ryu itself also fails to install on current Python/Windows builds
(its `setup.py` depends on a setuptools API removed in 2020).

So pick one of the three runtimes below. **WSL2 is the most reliable option on
Windows**, because the WSL2 kernel ships the `openvswitch` module that Mininet
needs. Docker Desktop is more convenient but its kernel may not provide it.

---

## Option A - WSL2 (already installed on this machine)

Double-click **`Run Demo.bat`** in this folder, or from PowerShell:

```powershell
wsl --cd "<path to this folder>" -d Ubuntu-22.04 -- bash run.sh
```

`run.sh`:

1. installs `mininet`, `openvswitch-switch` and `python3-venv` with `apt` if
   they are missing;
2. creates `.venv` and runs `tools/install_ryu.sh` if Ryu is not there yet;
3. runs `demo.sh` as root with the venv's `ryu-manager` on `PATH`.

If WSL is missing on another machine: `wsl --install -d Ubuntu-22.04`, then
reboot.

### Manual install (if you do not want `run.sh` to do it)

```bash
sudo apt-get update
sudo apt-get install -y mininet openvswitch-switch python3-venv
bash tools/install_ryu.sh
source .venv/bin/activate
sudo env "PATH=$PATH" bash demo.sh
```

Do **not** `pip install -r requirements.txt` into a modern system Python. Ryu
4.34 needs `setuptools<58` at build time; `tools/install_ryu.sh` handles that
inside `.venv`.

## Option B - Docker Desktop

1. Install [Docker Desktop](https://www.docker.com/products/docker-desktop/)
   and make sure it is using the **Linux** container engine.
2. In PowerShell, from this folder:

   ```powershell
   .\run.ps1
   ```

That builds the image from `Dockerfile` and runs `demo.sh` inside a privileged
container. The entrypoint starts Open vSwitch and warns you if the Docker
kernel cannot provide the OVS module - in that case use Option A.

To poke around by hand instead:

```powershell
docker run --rm -it --privileged sdn-firewall bash
# inside the container:
ryu-manager --ofp-listen-host 127.0.0.1 firewall.py &
python3 sdn_topology.py
```

## Option C - native Linux

Same as Option A: `bash run.sh`.

---

## Running it by hand (any Linux runtime)

Two terminals, both from this folder:

```bash
# terminal 1
ryu-manager --ofp-listen-host 127.0.0.1 firewall.py

# terminal 2
sudo python3 sdn_topology.py
```

Then at the Mininet prompt:

```text
mininet> h1 ping h2          # blocked by the ICMP echo rule
mininet> pingall             # 100% dropped
mininet> h2 python3 -m http.server 80 &
mininet> h1 curl -m 3 http://10.0.0.2/      # blocked (port 80)
mininet> h2 python3 -m http.server 8080 &
mininet> h1 curl -m 3 http://10.0.0.2:8080/ # allowed
mininet> sh ovs-ofctl -O OpenFlow13 dump-flows s1
```

Drops are printed by the controller as `[DROP #n] ...`, then installed as
high-priority drop flows. The flow table shows the enforcement.

---

## Expected output of `demo.sh`

```text
=== 1/4  Starting Ryu controller (firewall.py) ===
    controller listening on 127.0.0.1:6633

=== 2/4  Booting topology and running tests ===
--- ICMP: h1 ping h2 (expect 100% packet loss) ---
2 packets transmitted, 0 received, 100% packet loss
--- TCP/80: blocked port (expect http_code=000 exit=28) ---
http_code=000 exit=28
--- TCP/8080: allowed port (expect http_code=200 exit=0) ---
http_code=200 exit=0
--- pingall ---
*** Results: 100% dropped (0/2 received)

--- flow table (priority 100 = drop, 50 = allow) ---
priority=100,ipv6 actions=drop
priority=100,icmp,nw_src=10.0.0.1,nw_dst=10.0.0.2,icmp_type=8 actions=drop
priority=100,tcp,tp_dst=80 actions=drop
priority=50,tcp,nw_src=10.0.0.2,nw_dst=10.0.0.1,tp_src=8080,tp_dst=52452 actions=output:1
priority=50,tcp,nw_src=10.0.0.1,nw_dst=10.0.0.2,tp_src=52452,tp_dst=8080 actions=output:2
priority=0 actions=CONTROLLER:65535

=== 3/4  Packets dropped by the controller ===
[DROP #1] ICMP echo request 10.0.0.1 -> 10.0.0.2
[DROP #2] blocked TCP destination port 80 (10.0.0.1 -> 10.0.0.2)
[DROP #3] ICMP echo request 10.0.0.2 -> 10.0.0.1
```

`http_code=200` on port 8080 proves the network itself is healthy - only the
configured rules are blocking traffic. The flow lines above are trimmed for
readability; a real `ovs-ofctl` dump also carries `cookie`, `duration`,
`n_packets` and `n_bytes`, and those counters show that the second ping and the
curl retries are handled by the switch, not the controller.

---

## Tuning the rules

Edit the policy at the top of `firewall.py`:

```python
self.blocked_ips = []              # exact addresses
self.blocked_cidrs = []            # e.g. ['10.0.0.0/24']
self.blocked_ports = [22, 80]      # ints, (8000, 8100), or '80-90'
self.allowed_ports = [8080]        # default-deny allowlist
self.block_icmp_echo = True
self.default_deny = True
```

Then restart the controller. For Docker, rebuild:

```powershell
docker build -t sdn-firewall .   # or: .\run.ps1
```

Allow flows expire after 60 seconds of inactivity; drop flows after 30. A
policy change therefore takes effect for new flows immediately and for cached
flows after the timeout (or after a controller restart).

---

## Changes made to the upstream code

The upstream repo did not run as documented. Fixes applied:

1. **`blocked_ips` defaulted to `10.0.0.1`**, which is `h1`'s address in the
   topology. Every packet from `h1` was dropped by the IP rule, so the ICMP and
   port rules could never be observed. The list now defaults to empty, with an
   example in a comment.
2. **`firewall.py` could not forward any packet.** The `OFPPacketOut` call never
   passed `data=msg.data`. Open vSwitch reports `n_buffers=0`, so packet-ins
   always arrive with `OFP_NO_BUFFER` and the switch had nothing to transmit.
   ARP never resolved and the network was dead, which made the ping "pass" for
   the wrong reason. The handler now echoes `msg.data` when the packet is
   unbuffered.
3. **`sdn_topology.py`**: hosts get explicit addresses (`10.0.0.1/24`,
   `10.0.0.2/24`), deterministic MACs, and `net.waitConnected()` so the switch
   attaches before tests start. The topology also passed `controller=None` so
   Mininet does not silently add a second, duplicate controller alongside `c0`.
4. **Install instructions**: the README's `apt install python3-ryu` does not
   exist in any Ubuntu suite. `Dockerfile` / `requirements.txt` use the pinned
   pip route that works with Ryu 4.34, and `tools/install_ryu.sh` isolates it
   in a venv.
5. **Added** `Dockerfile`, `docker-entrypoint.sh`, `demo.sh`, `run.ps1`,
   `run.sh`, and this file. The README was rewritten to document the actual
   policy, the verified results, and the remaining limitations.
6. **The controller listened on `0.0.0.0`.** `demo.sh` now passes
   `--ofp-listen-host 127.0.0.1`, so the unauthenticated OpenFlow channel is not
   exposed on every interface. The README's loopback claim is now true.
7. **ICMP blocking was too broad.** `ip.proto == 1` dropped every ICMP type,
   including destination-unreachable and fragmentation-needed. The policy now
   drops only echo requests (`type 8`) and allows error types 3, 11 and 12.
8. **Blocked packets still hit the controller for every packet.** The firewall
   now installs priority-100 drop flows with `idle_timeout=30`, and priority-50
   allow flows with `idle_timeout=60`. The first packet is logged; the rest are
   handled by the switch.
9. **Default-allow and IPv6 bypass.** The policy is now default-deny for IPv4;
   IPv6 is explicitly dropped at priority 100 instead of falling through.
10. **No MAC learning.** `mac_to_port` is now populated and used for unicast
    output; `OFPP_FLOOD` is only used when the destination is unknown and for
    ARP.
11. **No ARP protection.** ARP requests/replies are inspected; a conflicting
    IP-to-MAC claim is dropped and a drop flow is installed. Entries expire
    after 300 seconds or when the controller restarts.
12. **Malformed packets could disconnect the switch.** Parsing is wrapped in
    `try/except`, counted in `errors`, and logged instead of propagating.
13. **Unbounded drop logging.** Logging is rate-limited to one message per
    second, with a count of suppressed messages.
14. **Ryu 4.34 vs eventlet 0.31+**: `ryu/app/wsgi.py` imports
    `eventlet.wsgi.ALREADY_HANDLED`, which no longer exists, so `ryu-manager`
    crashed on start. `tools/patch_ryu_wsgi.py` makes that import optional and
    is applied by `Dockerfile` and `tools/install_ryu.sh`.

---

## Quick logic check (works on Windows)

The firewall's decision logic can be tested without Mininet or Ryu:

```powershell
python tests\test_firewall_logic.py
```

It stubs the Ryu modules and asserts the policy decisions and the flows that
are installed. 26 tests, all passing.

---

## Verification status

Verified end-to-end on this machine in **WSL2 (Ubuntu 22.04.5 LTS, kernel
6.18.33.2-microsoft-standard-WSL2)**:

- `python -m py_compile firewall.py sdn_topology.py tools/patch_ryu_wsgi.py`
  passes.
- `python tests\test_firewall_logic.py` passes (26/26), covering ICMP, ports,
  ranges, IP/CIDR, default-deny, MAC learning, ARP spoofing, malformed packets,
  IPv6, unknown EtherTypes, counters and rate-limited logging.
- GitHub Actions also runs the **Mininet end-to-end demo** on Ubuntu 22.04
  (install Mininet/OVS, create the Ryu venv, run `demo.sh`), so the green CI
  badge covers the real data plane, not only the stubbed unit tests.
- `bash demo.sh` exits 0 and produces:

  | Test | Result |
  | --- | --- |
  | `h1 ping h2` | 100% packet loss (ICMP echo blocked) |
  | `curl :80` | `http_code=000 exit=28` (port blocked, times out) |
  | `curl :8080` | `http_code=200 exit=0` (allowed) |
  | `pingall` | 100% dropped (0/2 received) |
  | controller log | 3 `[DROP]` entries for ICMP and TCP/80 |
  | flow table | priority-100 drop flows and priority-50 allow flows with output ports |

The Docker route was not exercised locally (Docker is not installed), but it
uses the same code, packages and patch script. The native Mininet path is
covered by the GitHub Actions integration job.
