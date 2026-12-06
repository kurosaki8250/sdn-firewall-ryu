# SDN Firewall with Ryu and Mininet

A **default-deny** OpenFlow 1.3 firewall that runs as an SDN controller. The
switch starts with only a table-miss rule; the first packet of every flow is
sent to `firewall.py`, which decides whether to allow or drop it and then
installs a flow so the switch handles the rest at line rate.

Built with **Ryu 4.34**, **Mininet 2.3.0** and **Open vSwitch 2.17** on
**Ubuntu 22.04**.

---

## What it does

| Capability | Implementation | Result |
| --- | --- | --- |
| Default-deny IPv4 | `default_deny = True`; only `allowed_ports` pass | Unlisted traffic is dropped |
| Allowlist ports | `allowed_ports = [8080]` | TCP/8080 returns HTTP 200 |
| Block TCP/UDP ports | `blocked_ports`, including ranges such as `(8000, 8100)` or `'80-90'` | TCP/80 times out |
| Block IPs and networks | `blocked_ips` and `blocked_cidrs` (`10.0.0.0/24`) | Exact and CIDR matches |
| Block ping without breaking PMTU | Drop ICMP **echo request** (`type 8`) only; allow types 3, 11, 12 | `ping` fails, ICMP errors still pass |
| ARP spoof guard | Learn `IP -> MAC` from ARP; drop a conflicting claim | A second MAC for a known IP is dropped |
| IPv6 policy | Explicit default-deny (`eth_type=0x86dd`) | No silent IPv6 bypass |
| Malformed packet safety | `try/except` around parsing; counted in `errors` | A bad frame does not kill the switch connection |
| MAC learning | `mac_to_port[dpid]` | Learned destinations are unicast, not flooded |
| Proactive enforcement | Priority-100 drop flows and priority-50 allow flows with idle timeouts | First packet is logged; later packets are handled by the switch |

Policy is plain Python at the top of `firewall.py`, so changing it is a
one-line edit.

---

## Verified output

Real output from `bash run.sh` on Ubuntu 22.04 (WSL2, kernel
`6.18.33.2-microsoft-standard-WSL2`):

```text
=== 1/4  Starting Ryu controller (firewall.py) ===
    controller listening on 127.0.0.1:6633

=== 2/4  Booting topology and running tests ===
--- ICMP: h1 ping h2 (expect 100% packet loss) ---
2 packets transmitted, 0 received, 100% packet loss, time 1027ms

--- TCP/80: blocked port (expect http_code=000 exit=28) ---
http_code=000 exit=28

--- TCP/8080: allowed port (expect http_code=200 exit=0) ---
http_code=200 exit=0

--- pingall ---
*** Results: 100% dropped (0/2 received)

--- flow table (priority 100 = drop, 50 = allow) ---
priority=100,ipv6 actions=drop
priority=100,icmp,nw_src=10.0.0.1,nw_dst=10.0.0.2,icmp_type=8 actions=drop
priority=100,icmp,nw_src=10.0.0.2,nw_dst=10.0.0.1,icmp_type=8 actions=drop
priority=100,tcp,tp_dst=80 actions=drop
priority=50,tcp,nw_src=10.0.0.2,nw_dst=10.0.0.1,tp_src=8080,tp_dst=52452 actions=output:1
priority=50,tcp,nw_src=10.0.0.1,nw_dst=10.0.0.2,tp_src=52452,tp_dst=8080 actions=output:2
priority=0 actions=CONTROLLER:65535
```

The important comparison is **port 80 vs port 8080**: same host, same cable,
same switch. Port 8080 returns `http_code=200`, which proves the network is
healthy and only the configured rules are blocking traffic.

The flow lines are trimmed for readability; the raw `ovs-ofctl` dump also shows
`cookie`, `duration`, `n_packets`, `n_bytes` and the flow's idle timeout.

`exit=28` is curl's timeout — the SYN was *silently dropped*. A closed port
would have produced `exit=7` (connection refused, an RST from the kernel).

The flow table is the point of the rewrite: blocked traffic is not punted to
the controller forever. The first packet installs a high-priority drop flow;
later packets match it and never reach Python. Allowed flows get a lower-
priority flow with the learned output port, so replies are unicast.

Controller drops are logged once per flow, then rate-limited:

```text
[DROP #1] ICMP echo request 10.0.0.1 -> 10.0.0.2
[DROP #2] blocked TCP destination port 80 (10.0.0.1 -> 10.0.0.2)
[DROP #3] ICMP echo request 10.0.0.2 -> 10.0.0.1
```

---

## Architecture

```text
        +----------------------------------+
        |  Ryu controller                  |
        |  firewall.py                     |
        |  control plane                   |
        |  127.0.0.1:6633 (loopback only)  |
        +---------------+------------------+
                        |  OpenFlow 1.3
                        |
                +-------+--------+
                |      s1        |  Open vSwitch
                |  flow table    |  data plane
                +--+----------+--+
                   |          |
              +----+----+ +---+-----+
              |   h1    | |   h2    |
              | 10.0.0.1| | 10.0.0.2|
              +---------+ +---------+
```

Two hosts, one switch, one controller. The controller binds to loopback; Ryu's
default of `0.0.0.0` would expose the unauthenticated OpenFlow channel on every
interface.

### The packet lifecycle

1. `s1` connects and sends `OFPSwitchFeatures`.
2. Ryu installs a **table-miss** flow: anything unmatched → controller, no
   buffering (`priority=0`, `OFPP_CONTROLLER`, `OFPCML_NO_BUFFER`).
3. Ryu also installs an explicit IPv6 drop (`eth_type=0x86dd`, `priority=100`).
4. The first packet of every other flow arrives as `EventOFPPacketIn`.
5. `packet_in_handler` parses safely, learns the source MAC, and applies policy:
   - ARP: inspect for spoofing, then forward;
   - blocked IP/CIDR: drop and install a drop flow;
   - blocked port/range: drop and install a drop flow;
   - ICMP echo request: drop; ICMP errors: allow;
   - allowlisted port: allow and install an allow flow;
   - anything else: default-deny and install a drop flow.
6. Blocked traffic is dropped by returning no packet-out. The first packet also
   installs a priority-100 drop flow with `idle_timeout=30`.
7. Allowed traffic gets a priority-50 allow flow with the learned output port
   and `idle_timeout=60`, then the current packet is sent with `data=msg.data`.

A full walkthrough — including the OpenFlow handshake, the ARP guard, and the
buffer bug that broke the original code — is in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Quick start

### Windows (WSL2) — recommended

WSL2's kernel ships the `openvswitch` module that Mininet needs. Double-click
**`Run Demo.bat`**, or:

```powershell
wsl --cd "<path to this folder>" -d Ubuntu-22.04 -- bash run.sh
```

`run.sh` installs Mininet/OVS with `apt` if missing, creates an isolated
`.venv` with Ryu 4.34, patches Ryu for modern eventlet, and runs the demo.
If WSL is missing: `wsl --install -d Ubuntu-22.04`, then reboot.

### Docker

```powershell
.\run.ps1
```

Builds the image from `Dockerfile` and runs the demo in a privileged container.
Docker Desktop's kernel may not provide the `openvswitch` module; the entrypoint
warns you if so.

### Native Linux

```bash
bash run.sh
```

### Manual, two terminals

```bash
# terminal 1 — controller, loopback only
ryu-manager --ofp-listen-host 127.0.0.1 firewall.py

# terminal 2 — network
sudo python3 sdn_topology.py
```

Then at the `mininet>` prompt:

```text
mininet> h1 ping h2                              # blocked
mininet> h2 python3 -m http.server 80 &
mininet> h1 curl -m 3 http://10.0.0.2/           # blocked, times out
mininet> h2 python3 -m http.server 8080 &
mininet> h1 curl -m 3 http://10.0.0.2:8080/      # allowed, HTTP 200
mininet> pingall
mininet> sh ovs-ofctl -O OpenFlow13 dump-flows s1
mininet> exit
```

---

## Changing the policy

Edit the top of `firewall.py`:

```python
self.blocked_ips = []              # exact addresses
self.blocked_cidrs = []            # e.g. ['10.0.0.0/24']
self.blocked_ports = [22, 80]      # ints, (8000, 8100), or '80-90'
self.allowed_ports = [8080]        # default-deny allowlist
self.block_icmp_echo = True
self.default_deny = True
```

`blocked_ports` and `allowed_ports` match both source and destination ports.
`blocked_ports` wins over `allowed_ports`. Allow flows expire after 60 seconds
of inactivity; drop flows after 30. Restart the controller for an immediate,
clean policy change.

Set `default_deny = False` to get the old blacklist behavior (forward anything
not explicitly blocked) — useful for comparing the two designs, not for a
real firewall.

---

## Testing

The firewall's decision logic is plain Python, so it can be tested without
Mininet or Ryu on any OS:

```bash
python tests/test_firewall_logic.py
```

```text
Ran 26 tests in 0.002s
OK
```

The suite stubs the Ryu modules and checks:

- table-miss and IPv6 drop installation;
- ICMP echo request drop and ICMP error allow (PMTU);
- blocked TCP/UDP ports, bare `(low, high)` tuples and `'80-90'` ranges;
- allowlisted ports and default-deny;
- bounded/unbounded packet-out payload handling;
- MAC learning and unicast output;
- exact-IP and CIDR blocking;
- ARP forwarding and ARP spoof rejection;
- malformed packets, IPv6 and unknown EtherTypes;
- drop counters and rate-limited logging.

CI runs the same suite on Python 3.10–3.12, plus the full Mininet
controller/topology demo on Ubuntu 22.04 — see
[`.github/workflows/tests.yml`](.github/workflows/tests.yml).

---

## Project structure

```text
.
├── firewall.py                 Ryu application — the firewall itself
├── sdn_topology.py             Mininet topology (h1, h2, s1, remote controller)
├── demo.sh                     End-to-end demo: controller + topology + tests
├── run.sh                      One-command launcher for WSL2 / Linux
├── Run Demo.bat                Double-click launcher for Windows
├── run.ps1                     Docker Desktop launcher
├── Dockerfile                  Ubuntu 22.04 + Mininet + OVS + Ryu
├── docker-entrypoint.sh        Starts OVS inside the container
├── requirements.txt            Pinned Ryu / eventlet / dnspython
├── tools/
│   ├── install_ryu.sh          Isolated venv install for Ryu 4.34
│   └── patch_ryu_wsgi.py       Compatibility patch for Ryu 4.34 + eventlet
├── tests/
│   └── test_firewall_logic.py  Offline unit tests (no Linux required)
├── docs/
│   └── ARCHITECTURE.md         Deep dive: SDN, OpenFlow, the bugs
├── BUILD.md                    Setup details and changelog
└── LICENSE                     MIT
```

---

## Design notes and limitations

This is still a teaching implementation. It is now correct and testable, but
these trade-offs remain:

1. **Stateless.** There is no connection tracking, so "allow replies to
   outbound flows" is expressed by matching ports in both directions. A
   production firewall would use conntrack or a multi-table pipeline.
2. **Port rules are global.** `blocked_ports` / `allowed_ports` apply to every
   host, not per source/destination pair.
3. **Allow flows are per 5-tuple.** A port scan can create many short-lived
   flows. Idle timeouts (30/60 s) bound the table, but a determined scan still
   costs controller work. A production design would use a default-drop flow in
   a separate table.
4. **ARP guard is first-come, first-served.** It detects a conflicting claim
   for an IP already learned, but an attacker who speaks first wins until the
   entry expires or the controller restarts. It is not cryptographic ARP
   security (802.1X / DAI / static bindings).
5. **IPv6 is default-denied, not implemented.** That is explicit policy, not
   an accidental bypass. Adding IPv6 means adding IPv6 matches and tests.
6. **Policy is in memory.** Restarting Ryu resets the policy and learned state.
7. **The OpenFlow channel is loopback-only but unauthenticated.** It is not
   exposed on the network, but there is no TLS. For a remote controller, use
   OpenFlow TLS (`--ctl-privkey`, `--ctl-cert`, `--ca-certs`).
8. **Ryu 4.34 is old.** `tools/install_ryu.sh` pins an isolated venv with
   `setuptools<58`, `pbr`, and `eventlet` versions that work. Do not install
   Ryu into the system Python.
9. **MAC learning is per-dpid and flat.** No VLANs, no port security, no STP.
10. **`OFPP_FLOOD` is still used for unknown destinations and ARP.** That is
    correct for a single-switch learning bridge; a real fabric needs a
    controller-driven topology or a proper L2 protocol.

---

## Troubleshooting

| Symptom | Cause |
| --- | --- |
| `Cannot import name 'ALREADY_HANDLED'` | Ryu 4.34 vs eventlet ≥ 0.31 — run `tools/install_ryu.sh` |
| `ryu-manager: command not found` | Ryu not installed — use `run.sh`, which creates `.venv` |
| Mininet hangs at "Waiting for switches to connect" | Controller not listening on 6633; check `--ofp-listen-host` |
| `openvswitch` module missing | Kernel without OVS — use WSL2 rather than Docker Desktop |
| Everything drops, no `[DROP]` lines | Packet-out without `data=` — see `docs/ARCHITECTURE.md` |
| `ovs-ofctl: ... is not a bridge` inside Mininet | Run `sh ovs-ofctl -O OpenFlow13 dump-flows s1` from the Mininet CLI |
| A host is blocked after changing its MAC | ARP guard has the old mapping; restart the controller or wait for the TTL |

---

## Why this cannot run natively on Windows

Mininet is not a userspace simulator. It builds real network namespaces, `veth`
pairs and an Open vSwitch datapath, which needs a Linux kernel and root. Ryu
also fails to install on current Python/Windows builds because its `setup.py`
depends on a setuptools API removed in 2020.

Use WSL2, Docker, or Linux. WSL2 is the most reliable on Windows.

---

## Credits

Based on [ebongemma007/SDN-Firewall](https://github.com/ebongemma007/SDN-Firewall)
by Emmanuel Ebong (MIT).

The original code did not run as documented. This repository fixes the
functional defects and adds the runtime harness, tests and documentation:

1. **`blocked_ips` defaulted to `10.0.0.1`** — that is `h1`'s own address, so
   every packet was dropped by the IP rule and the ICMP/port rules could never
   be observed.
2. **`OFPPacketOut` never passed `data=msg.data`** — OVS reports `n_buffers=0`,
   so packet-ins arrive with `OFP_NO_BUFFER`. Without the payload the switch had
   nothing to transmit, ARP never resolved, and the network was dead.
3. **A duplicate controller** was created by passing `controller=RemoteController`
   *and* calling `addController()`.
4. **The controller listened on `0.0.0.0`** — it now binds loopback only.
5. **"Block ICMP" blocked every ICMP type**, including PMTU and traceroute
   errors. It now drops only echo requests and allows error types.
6. **Blocked packets still hit the controller forever.** The firewall now
   installs priority-100 drop flows with idle timeouts.
7. **Default-allow / IPv6 bypass.** The policy is now default-deny, and IPv6 is
   explicitly dropped instead of falling through.
8. **No MAC learning or ARP inspection.** Both are now implemented.
9. **Malformed packets could disconnect the switch.** Parsing is guarded and
   counted.
10. **Ryu was patched in system site-packages.** It is now installed in an
    isolated `.venv` by `tools/install_ryu.sh`.

Also fixed: the README's `apt install python3-ryu` package does not exist in any
Ubuntu suite, and Ryu 4.34 crashes on modern eventlet (`ALREADY_HANDLED`).
See [`BUILD.md`](BUILD.md) for the full changelog.

---

## License

MIT — see [LICENSE](LICENSE). Original work © Emmanuel Ebong; modifications
© the contributors of this repository.
